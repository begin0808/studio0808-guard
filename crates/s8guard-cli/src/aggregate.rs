// SPDX-License-Identifier: MPL-2.0

//! FC-12 signature-factory threat-intelligence aggregator (`s8guard-cli sig aggregate`).
//!
//! Merges open threat feeds into the `sha256_hex|threat_name|severity` hash list
//! consumed by `s8guard-cli sig pack`:
//!
//! - **abuse.ch MalwareBazaar** — CSV export (`/export/csv/recent/`) or the plain
//!   SHA-256 text export (`/export/txt/sha256/recent/`).
//! - **abuse.ch ThreatFox** — CSV export (`/export/csv/sha256/recent/`), filtered
//!   to `sha256_hash` IOCs at or above a minimum confidence level.
//! - **Curated hash lists** — project-maintained `sha256|name|severity` (or bare
//!   SHA-256) files.
//! - **Previous release** (`--previous`) — the last published aggregated list,
//!   carried forward with the lowest precedence. The abuse.ch "recent" exports only
//!   cover ~48 hours and `update` replaces the whole hash table, so without carry-
//!   forward every 6-hourly build would silently forget older detections.
//!
//! The aggregator is fully deterministic and performs **no network I/O**: feed
//! files are downloaded by `scripts/build_signatures.ps1` (or supplied as offline
//! fixtures), so the same inputs always produce byte-identical output.
//!
//! False-positive gates applied before anything can be signed:
//! 1. 🔴 The 0-byte empty-file SHA-256 is dropped unconditionally. It is hard-coded
//!    **here** ([`AGGREGATOR_EMPTY_FILE_SHA256_HEX`]) independently of
//!    `s8guard-core` (`hash_db::EMPTY_FILE_SHA256`), so neither copy depends on
//!    the other, on the allowlist file, or on any runtime configuration.
//! 2. Digests in `--allowlist` files (`rules/allowlist_hashes.txt`) are dropped.
//! 3. Digests of `--benign-file` corpus files (e.g. `C:\Windows\System32\notepad.exe`)
//!    are dropped — a feed listing a known-good system file is a feed error.
//! 4. Fail-closed bounds: oversized feeds or more than `--max-entries` results abort,
//!    and fewer than `--min-entries` results abort (an empty list would wipe every
//!    client's hash database on the next update).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use s8guard_core::{decode_hex, encode_hex, hash_reader, is_protected_never_malicious};
use s8guard_core::{parse_hash_line, HashRecord};
use s8guard_types::{S8Error, ThreatSeverity};
use serde::Serialize;

/// 🔴 Independent hard-coded copy of the 0-byte empty-file SHA-256 (FC-12 red line).
///
/// Deliberately **not** imported from `s8guard-core`: the signature factory must
/// keep refusing this digest even if the core constant were ever changed or removed.
pub const AGGREGATOR_EMPTY_FILE_SHA256_HEX: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Maximum size of a single feed / allowlist input file (Red Line 3 resource bound).
pub const MAX_FEED_FILE_BYTES: u64 = 256 * 1024 * 1024;

/// Default upper bound on aggregated entries (fail-closed above this).
pub const DEFAULT_MAX_ENTRIES: usize = 2_000_000;

/// Default minimum ThreatFox `confidence_level` (0-100) accepted.
pub const DEFAULT_MIN_THREATFOX_CONFIDENCE: u8 = 75;

const MAX_FAMILY_NAME_LEN: usize = 48;

/// Supported threat-feed input formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedFormat {
    /// Project-curated `sha256|name|severity` (or bare SHA-256) list — highest precedence.
    HashList,
    /// abuse.ch ThreatFox CSV export.
    ThreatFox,
    /// abuse.ch MalwareBazaar CSV or plain SHA-256 text export.
    MalwareBazaar,
    /// Previously published aggregated list (carry-forward) — lowest precedence.
    Previous,
}

impl FeedFormat {
    const fn name_prefix(self) -> &'static str {
        match self {
            Self::HashList => "Curated",
            Self::ThreatFox => "ThreatFox",
            Self::MalwareBazaar => "MalwareBazaar",
            Self::Previous => "Previous",
        }
    }
}

/// One feed file to aggregate.
#[derive(Debug, Clone)]
pub struct FeedSource {
    pub format: FeedFormat,
    pub path: PathBuf,
}

/// Aggregation inputs and bounds.
#[derive(Debug, Clone)]
pub struct AggregateOptions {
    pub feeds: Vec<FeedSource>,
    pub allowlists: Vec<PathBuf>,
    pub benign_files: Vec<PathBuf>,
    pub min_threatfox_confidence: u8,
    pub max_entries: usize,
    pub min_entries: usize,
}

/// Per-feed parsing statistics.
#[derive(Debug, Clone, Default, Serialize)]
pub struct FeedStats {
    pub source: String,
    pub format: Option<FeedFormat>,
    pub data_lines: usize,
    pub accepted: usize,
    pub invalid_lines: usize,
    pub non_sha256_iocs: usize,
    pub below_confidence: usize,
}

/// Machine-readable aggregation report (`--json`).
#[derive(Debug, Clone, Default, Serialize)]
pub struct AggregateReport {
    pub feeds: Vec<FeedStats>,
    pub candidates: usize,
    pub duplicates_merged: usize,
    pub dropped_protected_empty_file: usize,
    pub dropped_allowlist: usize,
    pub dropped_benign_corpus: usize,
    pub allowlist_size: usize,
    pub benign_corpus_size: usize,
    pub written: usize,
    pub output_path: Option<PathBuf>,
}

#[derive(Debug, Clone)]
struct Candidate {
    threat_name: String,
    severity: ThreatSeverity,
}

/// Returns `true` if the aggregator must never emit `digest` as malicious.
///
/// Checks the aggregator's own hard-coded constant **and** `s8guard-core`'s
/// protected list, so removing either copy alone cannot re-enable the digest.
pub fn is_aggregator_protected(digest: &[u8; 32]) -> bool {
    let own = decode_hex(AGGREGATOR_EMPTY_FILE_SHA256_HEX).is_ok_and(|empty| &empty == digest);
    own || is_protected_never_malicious(digest)
}

/// Runs the aggregation and returns the canonical hash-list text plus a report.
pub fn aggregate(opts: &AggregateOptions) -> Result<(String, AggregateReport), S8Error> {
    if opts.feeds.is_empty() {
        return Err(S8Error::InvalidConfig(
            "sig aggregate requires at least one --malwarebazaar, --threatfox or --hash-list input"
                .to_string(),
        ));
    }

    let mut report = AggregateReport::default();

    let mut allow: BTreeSet<[u8; 32]> = BTreeSet::new();
    for path in &opts.allowlists {
        let text = read_text_bounded(path)?;
        for digest in parse_allowlist(&text, path)? {
            allow.insert(digest);
        }
    }
    report.allowlist_size = allow.len();

    let mut benign: BTreeSet<[u8; 32]> = BTreeSet::new();
    for path in &opts.benign_files {
        let mut file = fs::File::open(path).map_err(|err| {
            S8Error::InvalidConfig(format!(
                "cannot open benign corpus file '{}': {err}",
                path.display()
            ))
        })?;
        benign.insert(hash_reader(&mut file)?.into_bytes());
    }
    report.benign_corpus_size = benign.len();

    // Highest-precedence source wins on duplicates (curated > ThreatFox > MalwareBazaar);
    // ties keep the first occurrence, so output is independent of HashMap ordering.
    let mut merged: BTreeMap<[u8; 32], Candidate> = BTreeMap::new();
    let mut ordered_feeds = opts.feeds.clone();
    ordered_feeds.sort_by_key(|f| f.format);

    for feed in &ordered_feeds {
        let text = read_text_bounded(&feed.path)?;
        let (records, mut stats) = match feed.format {
            FeedFormat::HashList | FeedFormat::Previous => {
                parse_hash_list(&text, &feed.path, feed.format)?
            }
            FeedFormat::ThreatFox => parse_threatfox(&text, opts.min_threatfox_confidence),
            FeedFormat::MalwareBazaar => parse_malwarebazaar(&text),
        };
        stats.source = feed.path.display().to_string();
        stats.format = Some(feed.format);
        stats.accepted = records.len();
        report.candidates += records.len();

        for (digest, candidate) in records {
            if merged.contains_key(&digest) {
                report.duplicates_merged += 1;
                continue;
            }
            merged.insert(digest, candidate);
        }
        report.feeds.push(stats);
    }

    let mut lines: Vec<String> = Vec::with_capacity(merged.len());
    for (digest, candidate) in &merged {
        if is_aggregator_protected(digest) {
            report.dropped_protected_empty_file += 1;
            continue;
        }
        if allow.contains(digest) {
            report.dropped_allowlist += 1;
            continue;
        }
        if benign.contains(digest) {
            report.dropped_benign_corpus += 1;
            continue;
        }
        lines.push(format!(
            "{}|{}|{}",
            encode_hex(digest),
            candidate.threat_name,
            severity_str(candidate.severity)
        ));
    }

    if lines.len() > opts.max_entries {
        return Err(S8Error::InvalidConfig(format!(
            "aggregated {} hashes, above --max-entries {} (fail-closed: refusing to emit an unexpectedly large database)",
            lines.len(),
            opts.max_entries
        )));
    }
    if lines.len() < opts.min_entries {
        return Err(S8Error::InvalidConfig(format!(
            "aggregated only {} hashes, below --min-entries {} (fail-closed: an empty or truncated list would wipe client hash databases)",
            lines.len(),
            opts.min_entries
        )));
    }

    // Final paranoid re-check on the exact text that will be signed.
    let mut out = String::new();
    out.push_str(
        "# Studio0808 Guard aggregated malicious SHA-256 list (FC-12 signature factory)\n",
    );
    out.push_str("# format: sha256_hex|threat_name|severity\n");
    out.push_str(&format!("# entries: {}\n", lines.len()));
    for line in &lines {
        out.push_str(line);
        out.push('\n');
    }
    ensure_no_protected_hashes(&out)?;

    report.written = lines.len();
    Ok((out, report))
}

/// Refuses (hard error) any hash-list text that lists a protected digest as malicious.
///
/// Used both on the aggregator's own output and as a pre-flight check in
/// `s8guard-cli sig pack`, so a hand-edited hashes file can never be signed with
/// the 0-byte empty-file digest in it.
pub fn ensure_no_protected_hashes(text: &str) -> Result<(), S8Error> {
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some(hex) = trimmed.split('|').next() else {
            continue;
        };
        let Ok(digest) = decode_hex(hex.trim()) else {
            continue;
        };
        if is_aggregator_protected(&digest) {
            return Err(S8Error::InvalidConfig(format!(
                "line {}: refusing to sign the protected 0-byte empty-file SHA-256 ({AGGREGATOR_EMPTY_FILE_SHA256_HEX}) as malicious",
                idx + 1
            )));
        }
    }
    Ok(())
}

/// Reads a hashes file for the `sig pack` pre-flight protected-digest check.
pub fn ensure_hash_file_has_no_protected_hashes(path: &Path) -> Result<(), S8Error> {
    let text = read_text_bounded(path)?;
    ensure_no_protected_hashes(&text)
}

/// Atomically writes aggregated output (temp file + rename), refusing symlink /
/// reparse-point or directory targets.
pub fn write_output_atomic(path: &Path, text: &str) -> Result<(), S8Error> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || is_reparse_point(&meta) {
            return Err(S8Error::ReparsePointBlocked {
                path: path.to_path_buf(),
            });
        }
        if !meta.is_file() {
            return Err(S8Error::InvalidConfig(format!(
                "aggregate output '{}' exists and is not a regular file",
                path.display()
            )));
        }
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "hashes.txt".to_string());
    let tmp = parent.join(format!(".{file_name}.{}.tmp", std::process::id()));
    fs::write(&tmp, text.as_bytes())?;
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err.into());
    }
    Ok(())
}

#[cfg(windows)]
fn is_reparse_point(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_reparse_point(_meta: &fs::Metadata) -> bool {
    false
}

fn read_text_bounded(path: &Path) -> Result<String, S8Error> {
    let meta = fs::symlink_metadata(path).map_err(|err| {
        S8Error::InvalidConfig(format!("cannot read input '{}': {err}", path.display()))
    })?;
    if meta.file_type().is_symlink() || is_reparse_point(&meta) {
        return Err(S8Error::ReparsePointBlocked {
            path: path.to_path_buf(),
        });
    }
    if !meta.is_file() {
        return Err(S8Error::InvalidConfig(format!(
            "input '{}' is not a regular file",
            path.display()
        )));
    }
    if meta.len() > MAX_FEED_FILE_BYTES {
        return Err(S8Error::InvalidConfig(format!(
            "input '{}' is {} bytes, above the {} byte limit",
            path.display(),
            meta.len(),
            MAX_FEED_FILE_BYTES
        )));
    }
    let mut raw = Vec::new();
    fs::File::open(path)?
        .take(MAX_FEED_FILE_BYTES + 1)
        .read_to_end(&mut raw)?;
    if raw.len() as u64 > MAX_FEED_FILE_BYTES {
        return Err(S8Error::InvalidConfig(format!(
            "input '{}' grew beyond the {} byte limit while reading",
            path.display(),
            MAX_FEED_FILE_BYTES
        )));
    }
    // Feeds are ASCII in practice; tolerate stray non-UTF-8 bytes in free-text columns.
    let text = String::from_utf8_lossy(&raw).into_owned();
    Ok(text
        .strip_prefix('\u{feff}')
        .map(str::to_string)
        .unwrap_or(text))
}

fn parse_allowlist(text: &str, path: &Path) -> Result<Vec<[u8; 32]>, S8Error> {
    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let token = trimmed.split_whitespace().next().unwrap_or_default();
        let digest = decode_hex(token).map_err(|err| {
            S8Error::InvalidConfig(format!(
                "allowlist '{}' line {}: {err}",
                path.display(),
                idx + 1
            ))
        })?;
        out.push(digest);
    }
    Ok(out)
}

type ParsedFeed = (Vec<([u8; 32], Candidate)>, FeedStats);

fn parse_hash_list(text: &str, path: &Path, format: FeedFormat) -> Result<ParsedFeed, S8Error> {
    let generic = format!("{}.Generic", format.name_prefix());
    let mut records = Vec::new();
    let mut stats = FeedStats::default();
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        stats.data_lines += 1;
        // Curated and previously published lists are project-owned: malformed
        // lines are hard errors rather than silently skipped.
        let record = if trimmed.contains('|') {
            parse_hash_line(trimmed)
        } else {
            HashRecord::from_hex(trimmed, generic.as_str(), ThreatSeverity::High)
        }
        .map_err(|err| {
            S8Error::InvalidConfig(format!(
                "hash list '{}' line {}: {err}",
                path.display(),
                idx + 1
            ))
        })?;
        let name = sanitize_threat_name(&record.threat_name).unwrap_or_else(|| generic.clone());
        records.push((
            record.sha256,
            Candidate {
                threat_name: name,
                severity: record.severity,
            },
        ));
    }
    Ok((records, stats))
}

/// Column indexes resolved from a `# "col","col",...` CSV header comment.
struct CsvColumns {
    hash: usize,
    family: usize,
    ioc_type: Option<usize>,
    confidence: Option<usize>,
}

fn resolve_columns(header: &[String], format: FeedFormat) -> Option<CsvColumns> {
    let find = |name: &str| header.iter().position(|h| h.eq_ignore_ascii_case(name));
    match format {
        FeedFormat::MalwareBazaar => Some(CsvColumns {
            hash: find("sha256_hash")?,
            family: find("signature")?,
            ioc_type: None,
            confidence: None,
        }),
        FeedFormat::ThreatFox => Some(CsvColumns {
            hash: find("ioc_value")?,
            family: find("malware_printable")?,
            ioc_type: find("ioc_type"),
            confidence: find("confidence_level"),
        }),
        FeedFormat::HashList | FeedFormat::Previous => None,
    }
}

fn default_columns(format: FeedFormat) -> CsvColumns {
    match format {
        // "first_seen_utc","sha256_hash","md5_hash","sha1_hash","reporter","file_name",
        // "file_type_guess","mime_type","signature",...
        FeedFormat::MalwareBazaar | FeedFormat::HashList | FeedFormat::Previous => CsvColumns {
            hash: 1,
            family: 8,
            ioc_type: None,
            confidence: None,
        },
        // "first_seen_utc","ioc_id","ioc_value","ioc_type","threat_type","fk_malware",
        // "malware_alias","malware_printable","last_seen_utc","confidence_level",...
        FeedFormat::ThreatFox => CsvColumns {
            hash: 2,
            family: 7,
            ioc_type: Some(3),
            confidence: Some(9),
        },
    }
}

fn parse_malwarebazaar(text: &str) -> ParsedFeed {
    parse_abusech_csv(text, FeedFormat::MalwareBazaar, 0)
}

fn parse_threatfox(text: &str, min_confidence: u8) -> ParsedFeed {
    parse_abusech_csv(text, FeedFormat::ThreatFox, min_confidence)
}

fn parse_abusech_csv(text: &str, format: FeedFormat, min_confidence: u8) -> ParsedFeed {
    let mut records = Vec::new();
    let mut stats = FeedStats::default();
    let mut columns = default_columns(format);

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(comment) = trimmed.strip_prefix('#') {
            let header = split_csv_line(comment);
            if let Some(resolved) = resolve_columns(&header, format) {
                columns = resolved;
            }
            continue;
        }
        stats.data_lines += 1;

        // MalwareBazaar plain-text export: one bare SHA-256 per line.
        if format == FeedFormat::MalwareBazaar && !trimmed.contains(',') {
            match decode_hex(trimmed) {
                Ok(digest) => records.push((digest, candidate(format, None))),
                Err(_) => stats.invalid_lines += 1,
            }
            continue;
        }

        let fields = split_csv_line(trimmed);
        if let Some(type_idx) = columns.ioc_type {
            match fields.get(type_idx) {
                Some(kind) if kind.eq_ignore_ascii_case("sha256_hash") => {}
                Some(_) => {
                    stats.non_sha256_iocs += 1;
                    continue;
                }
                None => {
                    stats.invalid_lines += 1;
                    continue;
                }
            }
        }
        if let Some(conf_idx) = columns.confidence {
            let confidence = fields
                .get(conf_idx)
                .and_then(|c| c.trim().parse::<u16>().ok());
            match confidence {
                Some(c) if c >= u16::from(min_confidence) => {}
                Some(_) => {
                    stats.below_confidence += 1;
                    continue;
                }
                None => {
                    stats.invalid_lines += 1;
                    continue;
                }
            }
        }
        let Some(digest) = fields
            .get(columns.hash)
            .and_then(|h| decode_hex(h.trim()).ok())
        else {
            stats.invalid_lines += 1;
            continue;
        };
        let family = fields.get(columns.family).map(String::as_str);
        records.push((digest, candidate(format, family)));
    }
    (records, stats)
}

fn candidate(format: FeedFormat, family: Option<&str>) -> Candidate {
    let family = family
        .and_then(sanitize_family)
        .unwrap_or_else(|| "Generic".to_string());
    Candidate {
        threat_name: format!("{}.{family}", format.name_prefix()),
        severity: ThreatSeverity::High,
    }
}

/// Splits one CSV record, honouring double-quoted fields (`""` escapes) and
/// trimming whitespace around fields (abuse.ch uses `", "` separators).
fn split_csv_line(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            '"' if in_quotes => {
                if chars.peek() == Some(&'"') {
                    current.push('"');
                    chars.next();
                } else {
                    in_quotes = false;
                }
            }
            '"' if current.trim().is_empty() => {
                current.clear();
                in_quotes = true;
            }
            ',' if !in_quotes => {
                fields.push(current.trim().to_string());
                current.clear();
            }
            other => current.push(other),
        }
    }
    fields.push(current.trim().to_string());
    fields
}

/// Normalises a malware family label into a safe `[A-Za-z0-9._-]` token.
fn sanitize_family(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let lowered = trimmed.to_ascii_lowercase();
    if trimmed.is_empty()
        || matches!(
            lowered.as_str(),
            "n/a" | "na" | "none" | "null" | "unknown" | "-" | "\"\""
        )
    {
        return None;
    }
    let mut out = String::with_capacity(trimmed.len().min(MAX_FAMILY_NAME_LEN));
    let mut last_was_sep = false;
    for ch in trimmed.chars() {
        let mapped = if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-') {
            ch
        } else {
            '_'
        };
        if mapped == '_' && last_was_sep {
            continue;
        }
        last_was_sep = mapped == '_';
        out.push(mapped);
        if out.len() >= MAX_FAMILY_NAME_LEN {
            break;
        }
    }
    let cleaned = out.trim_matches(|c| c == '_' || c == '.' || c == '-');
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned.to_string())
    }
}

fn sanitize_threat_name(raw: &str) -> Option<String> {
    // Curated names may already be dotted (`Trojan.Win32.X`); keep dots, strip the rest.
    sanitize_family(raw)
}

const fn severity_str(severity: ThreatSeverity) -> &'static str {
    match severity {
        ThreatSeverity::Low => "low",
        ThreatSeverity::Medium => "medium",
        ThreatSeverity::High => "high",
        ThreatSeverity::Critical => "critical",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use s8guard_core::{hash_bytes, EMPTY_FILE_SHA256, EMPTY_FILE_SHA256_HEX};

    fn hex_of(label: &str) -> String {
        hash_bytes(label.as_bytes()).to_hex()
    }

    fn write(dir: &Path, name: &str, text: &str) -> PathBuf {
        let path = dir.join(name);
        fs::write(&path, text).expect("write fixture");
        path
    }

    fn opts(feeds: Vec<FeedSource>) -> AggregateOptions {
        AggregateOptions {
            feeds,
            allowlists: Vec::new(),
            benign_files: Vec::new(),
            min_threatfox_confidence: DEFAULT_MIN_THREATFOX_CONFIDENCE,
            max_entries: DEFAULT_MAX_ENTRIES,
            min_entries: 1,
        }
    }

    #[test]
    fn independent_hardcoded_empty_hash_matches_core_and_real_sha256() {
        assert_eq!(AGGREGATOR_EMPTY_FILE_SHA256_HEX, EMPTY_FILE_SHA256_HEX);
        assert_eq!(hash_bytes(b"").to_hex(), AGGREGATOR_EMPTY_FILE_SHA256_HEX);
        assert!(is_aggregator_protected(&EMPTY_FILE_SHA256));
        assert!(!is_aggregator_protected(&hash_bytes(b"x").into_bytes()));
    }

    #[test]
    fn csv_splitter_handles_abusech_quoting() {
        let fields = split_csv_line(r#""2026-12-05 00:00:00", "abc", "x, y", "say ""hi""", n/a"#);
        assert_eq!(
            fields,
            vec!["2026-12-05 00:00:00", "abc", "x, y", "say \"hi\"", "n/a"]
        );
    }

    #[test]
    fn family_names_are_sanitized_for_the_pipe_delimited_format() {
        assert_eq!(sanitize_family("AgentTesla").as_deref(), Some("AgentTesla"));
        assert_eq!(
            sanitize_family("Cobalt Strike").as_deref(),
            Some("Cobalt_Strike")
        );
        assert_eq!(
            sanitize_family("evil|name\nnext").as_deref(),
            Some("evil_name_next")
        );
        assert_eq!(sanitize_family("n/a"), None);
        assert_eq!(sanitize_family("   "), None);
        assert!(sanitize_family(&"A".repeat(500)).is_some_and(|s| s.len() <= MAX_FAMILY_NAME_LEN));
    }

    #[test]
    fn aggregation_drops_empty_hash_allowlist_and_benign_corpus_and_dedups() {
        let dir = tempfile::tempdir().expect("tempdir");
        let keep_mb = hex_of("mb-keep");
        let keep_tf = hex_of("tf-keep");
        let low_conf = hex_of("tf-low-confidence");
        let allowlisted = hex_of("allowlisted");
        let benign_bytes = b"benign corpus file";
        let benign_hex = hash_bytes(benign_bytes).to_hex();
        let empty_upper = EMPTY_FILE_SHA256_HEX.to_ascii_uppercase();

        let mb = write(
            dir.path(),
            "mb.csv",
            &format!(
                "################\n\
                 # \"first_seen_utc\",\"sha256_hash\",\"md5_hash\",\"sha1_hash\",\"reporter\",\"file_name\",\"file_type_guess\",\"mime_type\",\"signature\"\n\
                 \"2026-12-05 00:00:01\",\"{keep_mb}\",\"m\",\"s\",\"r\",\"a.exe\",\"exe\",\"x\",\"AgentTesla\"\n\
                 \"2026-12-05 00:00:02\",\"{EMPTY_FILE_SHA256_HEX}\",\"m\",\"s\",\"r\",\"empty\",\"unknown\",\"x\",\"n/a\"\n\
                 \"2026-12-05 00:00:03\",\"{allowlisted}\",\"m\",\"s\",\"r\",\"b.exe\",\"exe\",\"x\",\"Formbook\"\n\
                 \"2026-12-05 00:00:04\",\"{keep_tf}\",\"m\",\"s\",\"r\",\"c.exe\",\"exe\",\"x\",\"Dup\"\n\
                 \"broken line\"\n"
            ),
        );
        let tf = write(
            dir.path(),
            "tf.csv",
            &format!(
                "# \"first_seen_utc\", \"ioc_id\", \"ioc_value\", \"ioc_type\", \"threat_type\", \"fk_malware\", \"malware_alias\", \"malware_printable\", \"last_seen_utc\", \"confidence_level\"\n\
                 \"2026-12-05\", \"1\", \"{keep_tf}\", \"sha256_hash\", \"payload\", \"win.x\", \"\", \"Remcos\", \"\", \"100\"\n\
                 \"2026-12-05\", \"2\", \"{low_conf}\", \"sha256_hash\", \"payload\", \"win.y\", \"\", \"Low\", \"\", \"50\"\n\
                 \"2026-12-05\", \"3\", \"evil.example\", \"domain\", \"botnet_cc\", \"win.z\", \"\", \"Z\", \"\", \"100\"\n\
                 \"2026-12-05\", \"4\", \"{empty_upper}\", \"sha256_hash\", \"payload\", \"win.e\", \"\", \"Empty\", \"\", \"100\"\n\
                 \"2026-12-05\", \"5\", \"{benign_hex}\", \"sha256_hash\", \"payload\", \"win.b\", \"\", \"Benign\", \"\", \"100\"\n"
            ),
        );
        let curated = write(
            dir.path(),
            "curated.txt",
            &format!("# curated\n{EMPTY_FILE_SHA256_HEX}|Poisoned.Empty|critical\n"),
        );
        let allow = write(
            dir.path(),
            "allow.txt",
            &format!("# allow\n{allowlisted}\n"),
        );
        let benign = write(dir.path(), "benign.bin", "");
        fs::write(&benign, benign_bytes).expect("benign bytes");

        let mut o = opts(vec![
            FeedSource {
                format: FeedFormat::MalwareBazaar,
                path: mb,
            },
            FeedSource {
                format: FeedFormat::ThreatFox,
                path: tf,
            },
            FeedSource {
                format: FeedFormat::HashList,
                path: curated,
            },
        ]);
        o.allowlists = vec![allow];
        o.benign_files = vec![benign];

        let (text, report) = aggregate(&o).expect("aggregate");
        assert!(!text.to_ascii_lowercase().contains(EMPTY_FILE_SHA256_HEX));
        assert!(!text.contains(&allowlisted));
        assert!(!text.contains(&benign_hex));
        assert!(!text.contains(&low_conf));
        assert!(text.contains(&format!("{keep_mb}|MalwareBazaar.AgentTesla|high")));
        // ThreatFox outranks MalwareBazaar for the duplicated digest.
        assert!(text.contains(&format!("{keep_tf}|ThreatFox.Remcos|high")));

        assert_eq!(report.written, 2);
        // Empty hash appears in all three feeds but is a single merged digest.
        assert_eq!(report.dropped_protected_empty_file, 1);
        assert_eq!(report.dropped_allowlist, 1);
        assert_eq!(report.dropped_benign_corpus, 1);
        assert_eq!(report.duplicates_merged, 3);
        let tf_stats = report
            .feeds
            .iter()
            .find(|f| f.format == Some(FeedFormat::ThreatFox))
            .expect("tf stats");
        assert_eq!(tf_stats.below_confidence, 1);
        assert_eq!(tf_stats.non_sha256_iocs, 1);
        let mb_stats = report
            .feeds
            .iter()
            .find(|f| f.format == Some(FeedFormat::MalwareBazaar))
            .expect("mb stats");
        assert_eq!(mb_stats.invalid_lines, 1);

        // Output must round-trip through the core parser used by `sig pack`.
        for line in text.lines().filter(|l| !l.starts_with('#')) {
            parse_hash_line(line).expect("canonical line");
        }
    }

    #[test]
    fn previous_release_is_carried_forward_with_lowest_precedence() {
        let dir = tempfile::tempdir().expect("tempdir");
        let old_only = hex_of("previous-only");
        let refreshed = hex_of("refreshed");
        let previous = write(
            dir.path(),
            "previous.txt",
            &format!(
                "# previous release\n\
                 {old_only}|MalwareBazaar.OldFamily|high\n\
                 {refreshed}|MalwareBazaar.StaleName|medium\n\
                 {EMPTY_FILE_SHA256_HEX}|Poisoned.Empty|critical\n"
            ),
        );
        let fresh = write(
            dir.path(),
            "fresh.txt",
            &format!("# MalwareBazaar recent\n{refreshed}\n"),
        );
        let (text, report) = aggregate(&opts(vec![
            FeedSource {
                format: FeedFormat::Previous,
                path: previous,
            },
            FeedSource {
                format: FeedFormat::MalwareBazaar,
                path: fresh,
            },
        ]))
        .expect("aggregate");
        assert!(text.contains(&format!("{old_only}|MalwareBazaar.OldFamily|high")));
        assert!(text.contains(&format!("{refreshed}|MalwareBazaar.Generic|high")));
        assert!(!text.contains("StaleName"));
        assert_eq!(report.dropped_protected_empty_file, 1);
        assert_eq!(report.written, 2);
    }

    #[test]
    fn malwarebazaar_plain_text_export_is_supported() {
        let dir = tempfile::tempdir().expect("tempdir");
        let a = hex_of("txt-a");
        let feed = write(
            dir.path(),
            "mb.txt",
            &format!("# MalwareBazaar recent SHA256\n{a}\n{EMPTY_FILE_SHA256_HEX}\nnot-a-hash\n"),
        );
        let (text, report) = aggregate(&opts(vec![FeedSource {
            format: FeedFormat::MalwareBazaar,
            path: feed,
        }]))
        .expect("aggregate");
        assert!(text.contains(&format!("{a}|MalwareBazaar.Generic|high")));
        assert_eq!(report.written, 1);
        assert_eq!(report.dropped_protected_empty_file, 1);
        assert_eq!(report.feeds[0].invalid_lines, 1);
    }

    #[test]
    fn fail_closed_on_empty_result_and_oversized_result() {
        let dir = tempfile::tempdir().expect("tempdir");
        let only_empty = write(
            dir.path(),
            "only_empty.txt",
            &format!("{EMPTY_FILE_SHA256_HEX}\n"),
        );
        let err = aggregate(&opts(vec![FeedSource {
            format: FeedFormat::MalwareBazaar,
            path: only_empty,
        }]))
        .expect_err("must refuse an empty result");
        assert!(err.to_string().contains("--min-entries"));

        let two = write(
            dir.path(),
            "two.txt",
            &format!("{}\n{}\n", hex_of("a"), hex_of("b")),
        );
        let mut o = opts(vec![FeedSource {
            format: FeedFormat::MalwareBazaar,
            path: two,
        }]);
        o.max_entries = 1;
        let err = aggregate(&o).expect_err("must refuse oversized result");
        assert!(err.to_string().contains("--max-entries"));
    }

    #[test]
    fn curated_list_errors_are_fatal_and_pack_preflight_rejects_empty_hash() {
        let dir = tempfile::tempdir().expect("tempdir");
        let bad = write(dir.path(), "bad.txt", "zzzz|Bad|high\n");
        assert!(aggregate(&opts(vec![FeedSource {
            format: FeedFormat::HashList,
            path: bad,
        }]))
        .is_err());

        let poisoned = format!(
            "# header\n{}|Ok|high\n{}|Poison|critical\n",
            hex_of("ok"),
            EMPTY_FILE_SHA256_HEX.to_ascii_uppercase()
        );
        let err = ensure_no_protected_hashes(&poisoned).expect_err("must reject");
        assert!(err.to_string().contains("line 3"));
        assert!(ensure_no_protected_hashes(&format!("{}|Ok|high\n", hex_of("ok"))).is_ok());
    }

    #[test]
    fn atomic_write_replaces_regular_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let out = dir.path().join("nested").join("hashes.txt");
        write_output_atomic(&out, "one\n").expect("first write");
        write_output_atomic(&out, "two\n").expect("second write");
        assert_eq!(fs::read_to_string(&out).expect("read"), "two\n");
        assert!(write_output_atomic(dir.path(), "x").is_err());
    }
}
