// SPDX-License-Identifier: MPL-2.0

//! Signature bundle packing (`s8db-v{version}.bundle.zst`) and anti-bomb Zstd+Tar
//! extraction for Studio0808 Guard (`s8guard-updater`).
//!
//! Archive format (`ARCHITECTURE.md` Section 6.2):
//! Zstandard-compressed POSIX tar archive containing:
//! - `hashes.txt`: newline-delimited `sha256_hex|threat_name|severity` records
//! - `rules.yar`: validated YARA-X rule source text (extraction also supports `rules/*.yar`)
//! - `killswitch_allow.txt`: newline-delimited 64-char hex SHA-256 emergency whitelist digests
//!
//! Anti-DoS / Anti-Zip-Bomb / Anti-Tar-Slip defenses (Red Line 3):
//! - Hard compressed size cap (default `200 MiB`).
//! - Hard streaming decompressed output cap (default `512 MiB`).
//! - Streaming expansion-ratio guard (default `100:1` once decompressed output exceeds `10 MiB`).
//! - Entry count cap, regular-file-only enforcement (no symlinks/hardlinks/devices), and strict
//!   relative-path validation rejecting `..`, absolute paths, backslashes, drive prefixes, and NUL.

use std::collections::BTreeSet;
use std::io::{self, Cursor, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};

use chrono::Utc;
use ed25519_dalek::SigningKey;
use s8guard_core::{
    decode_hex, encode_hex, hash_bytes, parse_hash_line, HashRecord, YaraEngine, YaraRuleSource,
};
use s8guard_types::S8Error;
use walkdir::WalkDir;

use crate::crypto::sign_bytes_hex;
use crate::fs_safety::{
    ensure_safe_dir, is_meta_reparse_or_symlink, read_file_bounded_safe, verify_existing_safe_dir,
    write_atomic_safe,
};
use crate::manifest::{UpdateManifest, MANIFEST_FILENAME, MANIFEST_SIG_FILENAME};

/// Entry path inside `.bundle.zst` for malicious SHA-256 hash records.
pub const BUNDLE_HASHES_ENTRY: &str = "hashes.txt";

/// Entry path inside `.bundle.zst` for merged YARA-X rules.
pub const BUNDLE_RULES_ENTRY: &str = "rules.yar";

/// Entry path inside `.bundle.zst` for Kill-Switch whitelist SHA-256 hashes.
pub const BUNDLE_KILLSWITCH_ENTRY: &str = "killswitch_allow.txt";

/// Default maximum compressed `.bundle.zst` size (`200 MiB`, per FC-06).
pub const DEFAULT_MAX_BUNDLE_COMPRESSED_BYTES: u64 = 200 * 1024 * 1024;

/// Default maximum total decompressed bytes allowed from a single `.bundle.zst` (`512 MiB`, Red Line 3).
pub const DEFAULT_MAX_BUNDLE_DECOMPRESSED_BYTES: u64 = 512 * 1024 * 1024;

/// Default maximum expansion ratio (`100:1`, Red Line 3).
pub const DEFAULT_MAX_BUNDLE_EXPANSION_RATIO: u64 = 100;

/// Minimum decompressed output before enforcing the expansion ratio (`10 MiB`),
/// preventing false alarms on tiny legitimate signature bundles.
pub const DEFAULT_RATIO_CHECK_MIN_BYTES: u64 = 10 * 1024 * 1024;

/// Default maximum number of tar entries permitted inside a signature bundle.
pub const DEFAULT_MAX_BUNDLE_ENTRIES: usize = 4_096;

/// Default base URL used when packing bundles if no `--bundle-url-base` is specified.
pub const DEFAULT_BUNDLE_URL_BASE: &str = "https://begin0808.github.io/studio0808-guard/guard";

/// Default application download URL embedded in manifests when not explicitly provided.
pub const DEFAULT_APP_DOWNLOAD_URL: &str = "https://github.com/begin0808/studio0808-guard/releases";

/// Anti-DoS and anti-decompression-bomb limits applied during bundle download & extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BundleLimits {
    /// Maximum accepted compressed bundle size in bytes (default `200 MiB`).
    pub max_compressed_bytes: u64,
    /// Maximum total decompressed byte stream allowed (default `512 MiB`).
    pub max_decompressed_bytes: u64,
    /// Maximum allowed ratio of `decompressed_bytes / compressed_bytes` (default `100`).
    pub max_expansion_ratio: u64,
    /// Minimum decompressed bytes before enforcing `max_expansion_ratio` (default `10 MiB`).
    pub ratio_check_min_bytes: u64,
    /// Maximum tar archive entries permitted (default `4,096`).
    pub max_entries: usize,
}

impl Default for BundleLimits {
    fn default() -> Self {
        Self {
            max_compressed_bytes: DEFAULT_MAX_BUNDLE_COMPRESSED_BYTES,
            max_decompressed_bytes: DEFAULT_MAX_BUNDLE_DECOMPRESSED_BYTES,
            max_expansion_ratio: DEFAULT_MAX_BUNDLE_EXPANSION_RATIO,
            ratio_check_min_bytes: DEFAULT_RATIO_CHECK_MIN_BYTES,
            max_entries: DEFAULT_MAX_BUNDLE_ENTRIES,
        }
    }
}

/// Parameters for [`pack_and_sign_bundle`].
#[derive(Debug, Clone)]
pub struct PackBundleRequest {
    /// Optional path to a text file with `sha256_hex|threat_name|severity` lines.
    pub hashes_path: Option<PathBuf>,
    /// Optional directory containing `.yar` / `.yara` rule files.
    pub yara_dir: Option<PathBuf>,
    /// Optional path to a text file with one 64-char hex SHA-256 Kill-Switch whitelist hash per line.
    pub whitelist_path: Option<PathBuf>,
    /// Strictly positive monotonically increasing database version number.
    pub db_version: u64,
    /// Base URL prefixed onto `s8db-v{db_version}.bundle.zst` in `manifest.json`.
    pub bundle_url_base: String,
    /// Minimum compatible application SemVer string.
    pub min_app_version: String,
    /// Latest available application SemVer string.
    pub latest_app_version: String,
    /// Signed official application installer download URL.
    pub app_download_url: String,
    /// Optional SHA-256 checksum of the latest official application installer.
    pub app_installer_sha256: Option<String>,
    /// Optional human-readable release notes summary.
    pub release_notes: Option<String>,
}

impl PackBundleRequest {
    /// Creates a new [`PackBundleRequest`] with sensible defaults for version `db_version`.
    #[must_use]
    pub fn new(db_version: u64) -> Self {
        let pkg_ver = env!("CARGO_PKG_VERSION").to_string();
        Self {
            hashes_path: None,
            yara_dir: None,
            whitelist_path: None,
            db_version,
            bundle_url_base: DEFAULT_BUNDLE_URL_BASE.to_string(),
            min_app_version: pkg_ver.clone(),
            latest_app_version: pkg_ver,
            app_download_url: DEFAULT_APP_DOWNLOAD_URL.to_string(),
            app_installer_sha256: None,
            release_notes: None,
        }
    }
}

/// Output artifact paths and metadata produced by [`pack_and_sign_bundle`].
#[derive(Debug, Clone)]
pub struct PackedBundleOutput {
    /// Path to `s8db-v{db_version}.bundle.zst`.
    pub bundle_path: PathBuf,
    /// Path to `manifest.json`.
    pub manifest_path: PathBuf,
    /// Path to `manifest.json.sig`.
    pub signature_path: PathBuf,
    /// Signed manifest structure written to `manifest.json`.
    pub manifest: UpdateManifest,
    /// Number of validated malicious hash records packed.
    pub hash_count: usize,
    /// Number of validated YARA rule files merged and packed.
    pub yara_file_count: usize,
    /// Number of validated Kill-Switch whitelist digests packed.
    pub whitelist_count: usize,
    /// Compressed byte size of the `.bundle.zst` file.
    pub bundle_size_bytes: u64,
}

/// Decoded contents of a verified and safely decompressed signature bundle.
#[derive(Debug, Clone)]
pub struct UnpackedBundle {
    /// Validated malicious SHA-256 records from `hashes.txt`.
    pub hashes: Vec<HashRecord>,
    /// YARA-X rule sources (`(origin, source_text)`) extracted from `rules.yar` / `rules/*.yar`.
    pub yara_sources: Vec<(String, String)>,
    /// Validated Kill-Switch emergency whitelist SHA-256 digests from `killswitch_allow.txt`.
    pub killswitch_hashes: Vec<[u8; 32]>,
    /// Total decompressed stream bytes processed.
    pub decompressed_bytes: u64,
}

/// Validates inputs, builds a Zstd-compressed signature bundle (`s8db-v{version}.bundle.zst`),
/// generates `manifest.json`, and signs its exact raw bytes into `manifest.json.sig`.
pub fn pack_and_sign_bundle(
    req: &PackBundleRequest,
    signing_key: &SigningKey,
    out_dir: &Path,
) -> Result<PackedBundleOutput, S8Error> {
    if req.db_version == 0 {
        return Err(S8Error::InvalidConfig(
            "db_version must be greater than 0".to_string(),
        ));
    }

    let safe_out_dir = ensure_safe_dir(out_dir)?;

    // 1. Load & validate hashes file.
    let (canonical_hashes_txt, hash_count) = match &req.hashes_path {
        Some(path) => {
            let raw = read_file_bounded_safe(path, DEFAULT_MAX_BUNDLE_DECOMPRESSED_BYTES)?;
            let text = std::str::from_utf8(&raw).map_err(|_| {
                S8Error::Database(format!(
                    "hashes file '{}' is not valid UTF-8",
                    path.display()
                ))
            })?;
            parse_and_canonicalize_hashes(text)?
        }
        None => (String::new(), 0),
    };

    // 2. Load & validate Kill-Switch whitelist file.
    let (canonical_whitelist_txt, whitelist_hex_list) = match &req.whitelist_path {
        Some(path) => {
            let raw = read_file_bounded_safe(path, 64 * 1024 * 1024)?;
            let text = std::str::from_utf8(&raw).map_err(|_| {
                S8Error::Database(format!(
                    "whitelist file '{}' is not valid UTF-8",
                    path.display()
                ))
            })?;
            parse_and_canonicalize_whitelist(text)?
        }
        None => (String::new(), Vec::new()),
    };

    // 3. Collect & strictly validate YARA rules before signing so broken rules can never ship.
    let (merged_rules_yar, yara_file_count) = match &req.yara_dir {
        Some(dir) => collect_and_validate_yara_dir(dir)?,
        None => (String::new(), 0),
    };

    // 4. Build deterministic tar archive and compress with Zstd.
    let bundle_bytes = build_zstd_tar_bundle(
        canonical_hashes_txt.as_bytes(),
        merged_rules_yar.as_bytes(),
        canonical_whitelist_txt.as_bytes(),
    )?;

    let bundle_sha256 = hash_bytes(&bundle_bytes).to_hex();
    let bundle_filename = format!("s8db-v{}.bundle.zst", req.db_version);
    let trimmed_base = req.bundle_url_base.trim().trim_end_matches('/');
    let bundle_url = if trimmed_base.is_empty() {
        format!("{DEFAULT_BUNDLE_URL_BASE}/{bundle_filename}")
    } else {
        format!("{trimmed_base}/{bundle_filename}")
    };

    let manifest = UpdateManifest {
        db_version: req.db_version,
        published_at: Utc::now(),
        bundle_sha256,
        bundle_url,
        min_app_version: req.min_app_version.clone(),
        latest_app_version: req.latest_app_version.clone(),
        app_download_url: req.app_download_url.clone(),
        app_installer_sha256: req.app_installer_sha256.clone(),
        release_notes: req.release_notes.clone(),
        killswitch_whitelist_hashes: whitelist_hex_list.clone(),
    };
    manifest.validate()?;

    let mut manifest_bytes = serde_json::to_vec_pretty(&manifest).map_err(|err| {
        S8Error::Engine(format!("failed to serialize update manifest JSON: {err}"))
    })?;
    manifest_bytes.push(b'\n');

    // Sign the exact raw bytes of `manifest.json`.
    let sig_hex = sign_bytes_hex(signing_key, &manifest_bytes);
    let sig_contents = format!("{sig_hex}\n");

    let bundle_path = safe_out_dir.join(&bundle_filename);
    let manifest_path = safe_out_dir.join(MANIFEST_FILENAME);
    let signature_path = safe_out_dir.join(MANIFEST_SIG_FILENAME);

    write_atomic_safe(&bundle_path, &bundle_bytes)?;
    write_atomic_safe(&manifest_path, &manifest_bytes)?;
    write_atomic_safe(&signature_path, sig_contents.as_bytes())?;

    Ok(PackedBundleOutput {
        bundle_path,
        manifest_path,
        signature_path,
        manifest,
        hash_count,
        yara_file_count,
        whitelist_count: whitelist_hex_list.len(),
        bundle_size_bytes: bundle_bytes.len() as u64,
    })
}

/// Verifies the compressed bundle's SHA-256 digest against `expected_sha256_hex` and
/// extracts its contents through an anti-decompression-bomb Zstd+Tar reader.
///
/// Any SHA-256 mismatch returns [`S8Error::SignatureInvalid`] (per FC-06 acceptance criteria).
/// Any decompression bomb or Tar-Slip attempt returns [`S8Error::ArchiveBombDetected`].
pub fn extract_verified_bundle(
    bundle_bytes: &[u8],
    expected_sha256_hex: &str,
    limits: BundleLimits,
) -> Result<UnpackedBundle, S8Error> {
    let compressed_len = bundle_bytes.len() as u64;
    if compressed_len > limits.max_compressed_bytes {
        return Err(S8Error::FileTooLarge {
            size_bytes: compressed_len,
            max_bytes: limits.max_compressed_bytes,
        });
    }

    let expected_digest =
        decode_hex(expected_sha256_hex).map_err(|_| S8Error::SignatureInvalid {
            reason: format!("invalid expected bundle SHA-256 hex: '{expected_sha256_hex}'"),
        })?;
    let actual_digest = hash_bytes(bundle_bytes);
    if !constant_time_eq_32(actual_digest.as_bytes(), &expected_digest) {
        return Err(S8Error::SignatureInvalid {
            reason: format!(
                "bundle SHA-256 mismatch: expected {}, got {}",
                encode_hex(&expected_digest),
                actual_digest.to_hex()
            ),
        });
    }

    let decoder = zstd::stream::read::Decoder::new(Cursor::new(bundle_bytes)).map_err(|err| {
        S8Error::Engine(format!("failed to initialize Zstd bundle decoder: {err}"))
    })?;

    let bomb_reason: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let total_read: Arc<Mutex<u64>> = Arc::new(Mutex::new(0));
    let guard = BombGuardReader {
        inner: decoder,
        compressed_len: compressed_len.max(1),
        total_decompressed: 0,
        limits,
        bomb_reason: Arc::clone(&bomb_reason),
        total_out: Arc::clone(&total_read),
    };

    let mut archive = tar::Archive::new(guard);
    let entries = archive
        .entries()
        .map_err(|err| map_tar_io_err(err, &bomb_reason))?;

    let mut hashes = Vec::new();
    let mut yara_sources = Vec::new();
    let mut killswitch_hashes = Vec::new();
    let mut entry_count: usize = 0;

    for entry_res in entries {
        let mut entry = entry_res.map_err(|err| map_tar_io_err(err, &bomb_reason))?;
        entry_count = entry_count.saturating_add(1);
        if entry_count > limits.max_entries {
            return Err(S8Error::ArchiveBombDetected {
                reason: format!(
                    "bundle entry count exceeded limit of {}",
                    limits.max_entries
                ),
            });
        }

        let entry_type = entry.header().entry_type();
        if entry_type.is_dir() {
            continue;
        }
        if !entry_type.is_file() {
            return Err(S8Error::ArchiveBombDetected {
                reason: format!(
                    "bundle contains disallowed non-regular tar entry type: {entry_type:?}"
                ),
            });
        }

        let raw_path = entry
            .path()
            .map_err(|err| map_tar_io_err(err, &bomb_reason))?;
        let normalized_name = validate_tar_entry_path(&raw_path)?;

        let mut content = Vec::new();
        entry
            .read_to_end(&mut content)
            .map_err(|err| map_tar_io_err(err, &bomb_reason))?;

        if normalized_name == BUNDLE_HASHES_ENTRY {
            let text = std::str::from_utf8(&content).map_err(|_| {
                S8Error::Database("bundle hashes.txt is not valid UTF-8".to_string())
            })?;
            for line in text.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                hashes.push(parse_hash_line(trimmed)?);
            }
        } else if normalized_name == BUNDLE_KILLSWITCH_ENTRY {
            let text = std::str::from_utf8(&content).map_err(|_| {
                S8Error::Database("bundle killswitch_allow.txt is not valid UTF-8".to_string())
            })?;
            for line in text.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                killswitch_hashes.push(decode_hex(trimmed)?);
            }
        } else if normalized_name == BUNDLE_RULES_ENTRY || is_bundle_yara_entry(&normalized_name) {
            let text = String::from_utf8(content).map_err(|_| {
                S8Error::Engine(format!(
                    "bundle YARA rule entry '{normalized_name}' is not valid UTF-8"
                ))
            })?;
            if !text.trim().is_empty() {
                yara_sources.push((normalized_name, text));
            }
        }
    }

    if let Some(reason) = take_bomb_reason(&bomb_reason) {
        return Err(S8Error::ArchiveBombDetected { reason });
    }

    let decompressed_bytes = total_read.lock().map(|g| *g).unwrap_or(0);

    Ok(UnpackedBundle {
        hashes,
        yara_sources,
        killswitch_hashes,
        decompressed_bytes,
    })
}

/// Validates a tar entry path against Tar-Slip (`..`, absolute paths, drive prefixes,
/// backslashes, or NUL bytes) and returns a canonical `/` separated relative name.
pub(crate) fn validate_tar_entry_path(path: &Path) -> Result<String, S8Error> {
    let raw_str = path.to_str().ok_or_else(|| S8Error::ArchiveBombDetected {
        reason: "bundle entry path is not valid UTF-8".to_string(),
    })?;

    if raw_str.contains('\0')
        || raw_str.contains('\\')
        || raw_str.starts_with('/')
        || raw_str.contains(':')
    {
        return Err(S8Error::ArchiveBombDetected {
            reason: format!("unsafe bundle entry path rejected (Tar-Slip): '{raw_str}'"),
        });
    }

    let mut clean_parts = Vec::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(part) => {
                let s = part.to_str().ok_or_else(|| S8Error::ArchiveBombDetected {
                    reason: "bundle entry path component is not valid UTF-8".to_string(),
                })?;
                if s.is_empty() {
                    continue;
                }
                clean_parts.push(s);
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(S8Error::ArchiveBombDetected {
                    reason: format!("unsafe bundle entry path rejected (Tar-Slip): '{raw_str}'"),
                });
            }
        }
    }

    if clean_parts.is_empty() {
        return Err(S8Error::ArchiveBombDetected {
            reason: "bundle contains empty entry path".to_string(),
        });
    }

    Ok(clean_parts.join("/"))
}

fn is_bundle_yara_entry(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    (lower.starts_with("rules/") || !lower.contains('/'))
        && (lower.ends_with(".yar") || lower.ends_with(".yara"))
}

/// Streaming reader wrapper that enforces decompression byte caps and expansion-ratio caps
/// before bytes ever reach the tar parser.
struct BombGuardReader<R> {
    inner: R,
    compressed_len: u64,
    total_decompressed: u64,
    limits: BundleLimits,
    bomb_reason: Arc<Mutex<Option<String>>>,
    total_out: Arc<Mutex<u64>>,
}

impl<R: Read> Read for BombGuardReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n == 0 {
            return Ok(0);
        }

        self.total_decompressed = self.total_decompressed.saturating_add(n as u64);
        if let Ok(mut out) = self.total_out.lock() {
            *out = self.total_decompressed;
        }

        if self.total_decompressed > self.limits.max_decompressed_bytes {
            let reason = format!(
                "decompressed bundle size exceeded limit of {} bytes",
                self.limits.max_decompressed_bytes
            );
            record_bomb_reason(&self.bomb_reason, &reason);
            return Err(io::Error::other(reason));
        }

        if self.total_decompressed > self.limits.ratio_check_min_bytes {
            let max_by_ratio = self
                .compressed_len
                .saturating_mul(self.limits.max_expansion_ratio);
            if self.total_decompressed > max_by_ratio {
                let ratio = self.total_decompressed / self.compressed_len.max(1);
                let reason = format!(
                    "bundle decompression expansion ratio {ratio}:1 exceeded limit of {}:1",
                    self.limits.max_expansion_ratio
                );
                record_bomb_reason(&self.bomb_reason, &reason);
                return Err(io::Error::other(reason));
            }
        }

        Ok(n)
    }
}

fn record_bomb_reason(slot: &Arc<Mutex<Option<String>>>, reason: &str) {
    if let Ok(mut guard) = slot.lock() {
        if guard.is_none() {
            *guard = Some(reason.to_string());
        }
    }
}

fn take_bomb_reason(slot: &Arc<Mutex<Option<String>>>) -> Option<String> {
    slot.lock().ok().and_then(|mut g| g.take())
}

fn map_tar_io_err(err: io::Error, bomb_reason: &Arc<Mutex<Option<String>>>) -> S8Error {
    if let Some(reason) = take_bomb_reason(bomb_reason) {
        return S8Error::ArchiveBombDetected { reason };
    }
    S8Error::Engine(format!("failed to extract signature bundle archive: {err}"))
}

fn build_zstd_tar_bundle(
    hashes_bytes: &[u8],
    rules_bytes: &[u8],
    whitelist_bytes: &[u8],
) -> Result<Vec<u8>, S8Error> {
    let mut tar_buf = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_buf);
        append_deterministic_entry(&mut builder, BUNDLE_HASHES_ENTRY, hashes_bytes)?;
        append_deterministic_entry(&mut builder, BUNDLE_RULES_ENTRY, rules_bytes)?;
        append_deterministic_entry(&mut builder, BUNDLE_KILLSWITCH_ENTRY, whitelist_bytes)?;
        builder.finish()?;
    }

    let mut encoder = zstd::stream::write::Encoder::new(Vec::new(), 3).map_err(|err| {
        S8Error::Engine(format!("failed to initialize Zstd bundle encoder: {err}"))
    })?;
    encoder.write_all(&tar_buf)?;
    let compressed = encoder
        .finish()
        .map_err(|err| S8Error::Engine(format!("failed to finalize Zstd bundle stream: {err}")))?;
    Ok(compressed)
}

fn append_deterministic_entry<W: Write>(
    builder: &mut tar::Builder<W>,
    name: &str,
    data: &[u8],
) -> Result<(), S8Error> {
    let mut header = tar::Header::new_gnu();
    header.set_size(data.len() as u64);
    header.set_mode(0o644);
    header.set_uid(0);
    header.set_gid(0);
    header.set_mtime(0);
    header.set_entry_type(tar::EntryType::Regular);
    header.set_cksum();
    builder.append_data(&mut header, name, data)?;
    Ok(())
}

fn parse_and_canonicalize_hashes(text: &str) -> Result<(String, usize), S8Error> {
    let mut out = String::new();
    let mut count = 0usize;

    for (line_idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let rec = parse_hash_line(trimmed).map_err(|err| {
            S8Error::Database(format!("hashes file line {}: {err}", line_idx + 1))
        })?;
        let sev = match rec.severity {
            s8guard_types::ThreatSeverity::Low => "low",
            s8guard_types::ThreatSeverity::Medium => "medium",
            s8guard_types::ThreatSeverity::High => "high",
            s8guard_types::ThreatSeverity::Critical => "critical",
        };
        out.push_str(&encode_hex(&rec.sha256));
        out.push('|');
        out.push_str(rec.threat_name.trim());
        out.push('|');
        out.push_str(sev);
        out.push('\n');
        count = count.saturating_add(1);
    }

    Ok((out, count))
}

fn parse_and_canonicalize_whitelist(text: &str) -> Result<(String, Vec<String>), S8Error> {
    let mut unique = BTreeSet::new();

    for (line_idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let digest = decode_hex(trimmed).map_err(|err| {
            S8Error::Database(format!("whitelist file line {}: {err}", line_idx + 1))
        })?;
        unique.insert(encode_hex(&digest));
    }

    let mut out = String::new();
    let mut list = Vec::with_capacity(unique.len());
    for hex in unique {
        out.push_str(&hex);
        out.push('\n');
        list.push(hex);
    }

    Ok((out, list))
}

fn collect_and_validate_yara_dir(dir: &Path) -> Result<(String, usize), S8Error> {
    let safe_dir = verify_existing_safe_dir(dir)?;
    let mut rule_files: Vec<(String, String)> = Vec::new();

    for entry_res in WalkDir::new(&safe_dir)
        .follow_links(false)
        .sort_by_file_name()
    {
        let entry = entry_res
            .map_err(|err| S8Error::Engine(format!("failed walking YARA directory: {err}")))?;
        let path = entry.path();
        let meta = std::fs::symlink_metadata(path)?;
        if is_meta_reparse_or_symlink(&meta) {
            return Err(S8Error::ReparsePointBlocked {
                path: path.to_path_buf(),
            });
        }
        if !meta.is_file() {
            continue;
        }
        let is_yara = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("yar") || ext.eq_ignore_ascii_case("yara"));
        if !is_yara {
            continue;
        }

        let raw = read_file_bounded_safe(path, 32 * 1024 * 1024)?;
        let source = String::from_utf8(raw).map_err(|_| {
            S8Error::Engine(format!(
                "YARA rule file '{}' is not valid UTF-8",
                path.display()
            ))
        })?;
        let rel = path
            .strip_prefix(&safe_dir)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        rule_files.push((rel, source));
    }

    // Strict compile validation before packing so syntactically invalid rules cannot be signed.
    if !rule_files.is_empty() {
        let sources: Vec<YaraRuleSource<'_>> = rule_files
            .iter()
            .map(|(origin, src)| YaraRuleSource::new(origin.as_str(), src.as_str()))
            .collect();
        let _ = YaraEngine::from_sources_strict(&sources)?;
    }

    let mut merged = String::new();
    for (origin, src) in &rule_files {
        merged.push_str("// --- source: ");
        merged.push_str(origin);
        merged.push_str(" ---\n");
        merged.push_str(src);
        if !src.ends_with('\n') {
            merged.push('\n');
        }
        merged.push('\n');
    }

    Ok((merged, rule_files.len()))
}

/// Constant-time 32-byte equality comparison.
fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}
