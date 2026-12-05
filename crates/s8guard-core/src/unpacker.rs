// SPDX-License-Identifier: MPL-2.0

//! Pure-memory, anti-zip-bomb, anti-Zip-Slip archive unpacker for Studio0808 Guard.
//!
//! Security guarantees (Red Line 3 & FC-04):
//! 1. **Magic-byte detection**: identifies ZIP archives by `PK\x03\x04` regardless of
//!    filename extension spoofing (e.g. a `.zip` renamed to `.jpg`).
//! 2. **Zero disk writes**: archive entries are extracted exclusively into bounded
//!    in-memory buffers; entry paths are used solely as display breadcrumbs
//!    (e.g. `outer.zip -> inner.zip -> payload.exe`), structurally preventing Zip Slip
//!    filesystem writes.
//! 3. **Path-traversal rejection**: defense-in-depth validation rejects any entry whose
//!    name contains `..`, absolute roots (`/` or `\`), drive letters (`C:`), or NUL bytes.
//! 4. **Four hard anti-bomb valves**:
//!    - Nesting depth `<= config.max_archive_depth` (clamped `<= 5`).
//!    - Real streamed byte caps enforced via [`std::io::Read::take`] (`limit + 1`) so
//!      spoofed ZIP header `uncompressed_size` fields are never trusted.
//!    - Streaming expansion ratio checks (both per-entry and whole-archive aggregate)
//!      triggered once extracted data exceeds `10 MiB` with ratio `> 100:1`.
//!    - Entry count cap to defend against millions-of-empty-entries CPU exhaustion.

use std::io::{Cursor, Read};

use s8guard_types::{
    AppConfig, S8Error, MAX_ALLOWED_ARCHIVE_DEPTH, MAX_ALLOWED_ARCHIVE_EXTRACT_MB,
};
use zip::result::ZipError;
use zip::ZipArchive;

/// ZIP Local File Header magic bytes (`PK\x03\x04`).
pub const ZIP_LOCAL_HEADER_MAGIC: [u8; 4] = [0x50, 0x4B, 0x03, 0x04];

/// Default maximum single-entry extraction size in bytes (64 MiB).
pub const DEFAULT_MAX_SINGLE_ENTRY_BYTES: u64 = 64 * 1024 * 1024;

/// Default maximum single OOXML XML/rels entry size in bytes (32 MiB) to allow
/// legitimate large Office documents without memory exhaustion.
pub const DEFAULT_MAX_OOXML_XML_ENTRY_BYTES: u64 = 32 * 1024 * 1024;

/// Default maximum allowed compression expansion ratio (`100:1`, Red Line 3).
pub const DEFAULT_MAX_EXPANSION_RATIO: u64 = 100;

/// Minimum extracted byte count before enforcing the expansion ratio check (`10 MiB`, FC-04).
pub const DEFAULT_RATIO_CHECK_MIN_BYTES: u64 = 10 * 1024 * 1024;

/// Default maximum total archive entries inspected across one top-level container.
pub const DEFAULT_MAX_ARCHIVE_ENTRIES: usize = 10_000;

/// Streaming chunk size for bounded decompression reads (64 KiB).
const UNPACK_READ_CHUNK_BYTES: usize = 64 * 1024;

/// Maximum initial `Vec` pre-allocation for an archive entry (never trusts header size).
const MAX_INITIAL_ENTRY_CAPACITY: usize = 64 * 1024;

/// Fast O(1) magic-byte check: returns `true` iff `bytes` begins with `PK\x03\x04`.
#[must_use]
pub fn is_zip_magic(bytes: &[u8]) -> bool {
    bytes.starts_with(&ZIP_LOCAL_HEADER_MAGIC)
}

/// Hard safety limits governing recursive in-memory archive inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveLimits {
    /// Maximum allowed archive nesting depth (`1..=5`).
    pub max_depth: u8,
    /// Maximum cumulative extracted bytes across an entire top-level archive tree.
    pub max_total_extract_bytes: u64,
    /// Maximum extracted bytes for a single non-XML entry.
    pub max_single_entry_bytes: u64,
    /// Maximum extracted bytes for a single `.xml`/`.rels` entry inside an OOXML document.
    pub max_ooxml_xml_entry_bytes: u64,
    /// Maximum allowed expansion ratio (`uncompressed / compressed`, default `100`).
    pub max_expansion_ratio: u64,
    /// Extracted byte threshold above which `max_expansion_ratio` is enforced (default `10 MiB`).
    pub ratio_check_min_bytes: u64,
    /// Maximum cumulative entries processed across one archive tree.
    pub max_entries: usize,
}

impl Default for ArchiveLimits {
    fn default() -> Self {
        Self::from_config(&AppConfig::default())
    }
}

impl ArchiveLimits {
    /// Derives hardened [`ArchiveLimits`] from [`AppConfig`], clamping all bounds against
    /// Red Line 3 hard ceilings even if `config` was not pre-validated.
    #[must_use]
    pub fn from_config(config: &AppConfig) -> Self {
        let max_depth = config.max_archive_depth.clamp(1, MAX_ALLOWED_ARCHIVE_DEPTH);
        let max_extract_mb = config
            .max_archive_extract_mb
            .clamp(1, MAX_ALLOWED_ARCHIVE_EXTRACT_MB);
        let max_total_extract_bytes = max_extract_mb.saturating_mul(1024 * 1024);

        Self {
            max_depth,
            max_total_extract_bytes,
            max_single_entry_bytes: DEFAULT_MAX_SINGLE_ENTRY_BYTES.min(max_total_extract_bytes),
            max_ooxml_xml_entry_bytes: DEFAULT_MAX_OOXML_XML_ENTRY_BYTES
                .min(max_total_extract_bytes),
            max_expansion_ratio: DEFAULT_MAX_EXPANSION_RATIO,
            ratio_check_min_bytes: DEFAULT_RATIO_CHECK_MIN_BYTES,
            max_entries: DEFAULT_MAX_ARCHIVE_ENTRIES,
        }
    }
}

/// Control-flow signal returned by caller callbacks during archive traversal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveTraversalAction {
    /// Continue unpacking remaining entries and nested archives.
    Continue,
    /// Stop traversal immediately (e.g. a malicious payload was already confirmed).
    Stop,
}

/// Borrowed view of a single extracted archive entry kept strictly in RAM.
#[derive(Debug)]
pub struct ExtractedEntry<'a> {
    /// Display-only breadcrumb path (e.g. `"outer.zip -> inner.zip -> payload.exe"`).
    /// Must NEVER be used as a filesystem destination path.
    pub display_path: &'a str,
    /// Raw entry name inside its immediate archive container.
    pub entry_name: &'a str,
    /// Nesting depth of the archive containing this entry (`1` = top-level archive).
    pub depth: u8,
    /// Decompressed entry bytes bounded by [`ArchiveLimits`].
    pub bytes: &'a [u8],
}

/// Diagnostic summary returned after inspecting a ZIP archive buffer.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UnpackSummary {
    /// Total file entries successfully extracted and passed to the callback.
    pub entries_inspected: usize,
    /// Total decompressed bytes streamed across the entire archive tree.
    pub total_extracted_bytes: u64,
    /// Maximum archive nesting depth reached during inspection.
    pub max_depth_reached: u8,
    /// Count of encrypted or unsupported-compression entries gracefully skipped.
    pub skipped_entries: usize,
    /// `true` if traversal halted early because the callback returned [`ArchiveTraversalAction::Stop`].
    pub stopped_early: bool,
    /// `true` if the container appeared to be an OOXML Office document (`.docx`/`.xlsx`/`.pptx`).
    pub is_ooxml: bool,
}

struct ArchiveState {
    total_extracted_bytes: u64,
    entries_inspected: usize,
    skipped_entries: usize,
    max_depth_reached: u8,
    stopped_early: bool,
    root_compressed_bytes: u64,
    root_is_ooxml: bool,
}

/// Safely unpacks a ZIP byte buffer strictly in memory, invoking `on_entry` for every regular
/// entry and recursing into nested ZIP archives up to [`ArchiveLimits::max_depth`].
///
/// Returns `Err(S8Error::ArchiveBombDetected { .. })` immediately upon any depth, byte-budget,
/// expansion-ratio, entry-count, or Zip Slip violation.
pub fn inspect_zip_bytes<F>(
    archive_bytes: &[u8],
    container_label: &str,
    limits: &ArchiveLimits,
    mut on_entry: F,
) -> Result<UnpackSummary, S8Error>
where
    F: FnMut(&ExtractedEntry<'_>) -> Result<ArchiveTraversalAction, S8Error>,
{
    if !is_zip_magic(archive_bytes) {
        return Ok(UnpackSummary::default());
    }

    let mut state = ArchiveState {
        total_extracted_bytes: 0,
        entries_inspected: 0,
        skipped_entries: 0,
        max_depth_reached: 0,
        stopped_early: false,
        root_compressed_bytes: (archive_bytes.len() as u64).max(1),
        root_is_ooxml: false,
    };

    inspect_zip_recursive(
        archive_bytes,
        container_label,
        1,
        limits,
        &mut state,
        &mut on_entry,
    )?;

    Ok(UnpackSummary {
        entries_inspected: state.entries_inspected,
        total_extracted_bytes: state.total_extracted_bytes,
        max_depth_reached: state.max_depth_reached,
        skipped_entries: state.skipped_entries,
        stopped_early: state.stopped_early,
        is_ooxml: state.root_is_ooxml,
    })
}

fn inspect_zip_recursive<F>(
    archive_bytes: &[u8],
    container_label: &str,
    depth: u8,
    limits: &ArchiveLimits,
    state: &mut ArchiveState,
    on_entry: &mut F,
) -> Result<(), S8Error>
where
    F: FnMut(&ExtractedEntry<'_>) -> Result<ArchiveTraversalAction, S8Error>,
{
    if depth > limits.max_depth {
        return Err(S8Error::ArchiveBombDetected {
            reason: format!(
                "archive nesting depth {depth} exceeds maximum allowed depth of {} at '{container_label}'",
                limits.max_depth
            ),
        });
    }

    let cursor = Cursor::new(archive_bytes);
    let mut archive = match ZipArchive::new(cursor) {
        Ok(archive) => archive,
        // Truncated or non-ZIP data that happens to start with PK\x03\x04 is not a bomb;
        // let subsequent YARA-X scanning inspect the raw bytes safely.
        Err(ZipError::InvalidArchive(_) | ZipError::UnsupportedArchive(_) | ZipError::Io(_)) => {
            return Ok(());
        }
        Err(_) => return Ok(()),
    };

    if depth > state.max_depth_reached {
        state.max_depth_reached = depth;
    }

    let is_ooxml = detect_ooxml_container(&archive);
    if depth == 1 {
        state.root_is_ooxml = is_ooxml;
    }

    let archive_len = (archive_bytes.len() as u64).max(1);
    let entry_count = archive.len();

    for idx in 0..entry_count {
        if state.stopped_early {
            break;
        }

        // Enforce entry-count cap before opening the entry to defeat millions-of-files DoS.
        let total_seen = state
            .entries_inspected
            .saturating_add(state.skipped_entries);
        if total_seen >= limits.max_entries {
            return Err(S8Error::ArchiveBombDetected {
                reason: format!(
                    "archive entry count exceeds maximum allowed limit of {} at '{container_label}'",
                    limits.max_entries
                ),
            });
        }

        let (entry_name, breadcrumb, entry_bytes) = {
            let entry = match archive.by_index(idx) {
                Ok(entry) => entry,
                Err(ZipError::UnsupportedArchive(_)) => {
                    state.skipped_entries = state.skipped_entries.saturating_add(1);
                    continue;
                }
                Err(_) => {
                    state.skipped_entries = state.skipped_entries.saturating_add(1);
                    continue;
                }
            };

            let raw_name = match entry.name() {
                Ok(name) => name.into_owned(),
                Err(_) => String::from_utf8_lossy(entry.name_raw()).into_owned(),
            };
            validate_entry_name(&raw_name, container_label)?;

            if entry.is_dir() {
                continue;
            }

            let breadcrumb = format!("{container_label} -> {raw_name}");
            // Never trust a spoofed huge compressed_size header: cap denominator at actual archive size.
            let effective_compressed = entry.compressed_size().min(archive_len).max(1);

            let remaining_total = limits
                .max_total_extract_bytes
                .saturating_sub(state.total_extracted_bytes);
            let single_cap = if is_ooxml && is_ooxml_xml_entry(&raw_name) {
                limits.max_ooxml_xml_entry_bytes
            } else {
                limits.max_single_entry_bytes
            };
            let entry_limit = remaining_total.min(single_cap);

            let Some(bytes) = read_entry_bounded(
                entry,
                entry_limit,
                effective_compressed,
                &breadcrumb,
                limits,
                state,
            )?
            else {
                // Single entry exceeded per-entry RAM cap (`64 MiB` / `32 MiB` OOXML) without
                // violating whole-archive budget or expansion ratio: skip this oversized entry
                // cleanly instead of raising a false-positive ArchiveBombDetected verdict.
                state.skipped_entries = state.skipped_entries.saturating_add(1);
                continue;
            };

            (raw_name, breadcrumb, bytes)
        };

        state.entries_inspected = state.entries_inspected.saturating_add(1);

        let extracted = ExtractedEntry {
            display_path: &breadcrumb,
            entry_name: &entry_name,
            depth,
            bytes: &entry_bytes,
        };

        match on_entry(&extracted)? {
            ArchiveTraversalAction::Continue => {}
            ArchiveTraversalAction::Stop => {
                state.stopped_early = true;
                break;
            }
        }

        if is_zip_magic(&entry_bytes) {
            if depth >= limits.max_depth {
                return Err(S8Error::ArchiveBombDetected {
                    reason: format!(
                        "nested archive at '{breadcrumb}' exceeds maximum nesting depth of {}",
                        limits.max_depth
                    ),
                });
            }

            inspect_zip_recursive(
                &entry_bytes,
                &breadcrumb,
                depth.saturating_add(1),
                limits,
                state,
                on_entry,
            )?;
        }
    }

    Ok(())
}

/// Reads an archive entry using `Read::take(entry_limit + 1)` so header-declared sizes are
/// completely ignored and memory consumption is strictly bounded.
fn read_entry_bounded<R: Read>(
    reader: R,
    entry_limit: u64,
    effective_entry_compressed: u64,
    breadcrumb: &str,
    limits: &ArchiveLimits,
    state: &mut ArchiveState,
) -> Result<Option<Vec<u8>>, S8Error> {
    let take_cap = entry_limit.saturating_add(1);
    let mut limited = reader.take(take_cap);

    let mut out = Vec::with_capacity(
        usize::try_from(entry_limit.min(MAX_INITIAL_ENTRY_CAPACITY as u64)).unwrap_or(0),
    );
    let mut chunk = [0u8; UNPACK_READ_CHUNK_BYTES];
    let mut entry_bytes_read: u64 = 0;

    loop {
        let n = match limited.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => {
                return Err(S8Error::Engine(format!(
                    "failed to decompress archive entry '{breadcrumb}': {err}"
                )));
            }
        };

        let n_u64 = n as u64;
        entry_bytes_read = entry_bytes_read.saturating_add(n_u64);
        state.total_extracted_bytes = state.total_extracted_bytes.saturating_add(n_u64);

        // Valve 2b: Whole-archive cumulative byte budget (`512 MiB` default) -> true bomb/cap violation.
        if state.total_extracted_bytes > limits.max_total_extract_bytes {
            return Err(S8Error::ArchiveBombDetected {
                reason: format!(
                    "archive cumulative extracted size exceeded limit of {} bytes at '{breadcrumb}'",
                    limits.max_total_extract_bytes
                ),
            });
        }

        // Valve 3a: Per-entry streaming expansion ratio guard (>10 MiB and >100:1).
        if entry_bytes_read > limits.ratio_check_min_bytes {
            let max_allowed_for_entry =
                effective_entry_compressed.saturating_mul(limits.max_expansion_ratio);
            if entry_bytes_read > max_allowed_for_entry {
                let observed_ratio = entry_bytes_read / effective_entry_compressed.max(1);
                return Err(S8Error::ArchiveBombDetected {
                    reason: format!(
                        "suspicious expansion ratio ({observed_ratio}:1 > {}:1) after {entry_bytes_read} bytes in '{breadcrumb}'",
                        limits.max_expansion_ratio
                    ),
                });
            }
        }

        // Valve 3b: Whole-archive aggregate expansion ratio guard (defeats multi-file 42.zip bombs).
        if state.total_extracted_bytes > limits.ratio_check_min_bytes {
            let max_allowed_for_root = state
                .root_compressed_bytes
                .saturating_mul(limits.max_expansion_ratio);
            if state.total_extracted_bytes > max_allowed_for_root {
                let observed_ratio =
                    state.total_extracted_bytes / state.root_compressed_bytes.max(1);
                return Err(S8Error::ArchiveBombDetected {
                    reason: format!(
                        "archive aggregate expansion ratio ({observed_ratio}:1 > {}:1) after {} bytes at '{breadcrumb}'",
                        limits.max_expansion_ratio, state.total_extracted_bytes
                    ),
                });
            }
        }

        // Valve 2a: Per-entry RAM cap (`64 MiB` / `32 MiB` OOXML) when whole-archive budget and
        // expansion ratios are still healthy -> skip this single large entry without false positive.
        if entry_bytes_read > entry_limit {
            return Ok(None);
        }

        if let Some(slice) = chunk.get(..n) {
            out.extend_from_slice(slice);
        }
    }

    Ok(Some(out))
}

/// Validates an archive entry name against Zip Slip traversal and absolute path indicators.
pub fn validate_entry_name(raw_name: &str, container_label: &str) -> Result<(), S8Error> {
    if raw_name.contains('\0') {
        return Err(S8Error::ArchiveBombDetected {
            reason: format!("archive entry contains NUL byte in '{container_label}'"),
        });
    }

    if raw_name.starts_with('/') || raw_name.starts_with('\\') {
        return Err(S8Error::ArchiveBombDetected {
            reason: format!(
                "Zip Slip absolute path entry '{raw_name}' rejected in '{container_label}'"
            ),
        });
    }

    // Reject Windows drive-letter prefixes such as `C:\...` or `C:foo`.
    let bytes = raw_name.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(S8Error::ArchiveBombDetected {
            reason: format!(
                "Zip Slip drive-qualified path entry '{raw_name}' rejected in '{container_label}'"
            ),
        });
    }

    for segment in raw_name.split(['/', '\\']) {
        if segment == ".." {
            return Err(S8Error::ArchiveBombDetected {
                reason: format!(
                    "Zip Slip parent traversal entry '{raw_name}' rejected in '{container_label}'"
                ),
            });
        }
    }

    Ok(())
}

/// Detects whether a ZIP container has the structural markers of an Office Open XML document
/// (`.docx`, `.xlsx`, `.pptx`) without trusting the outer filename extension.
fn detect_ooxml_container(archive: &ZipArchive<Cursor<&[u8]>>) -> bool {
    let mut has_content_types = false;
    let mut has_office_dir = false;

    for name in archive.file_names().flatten() {
        if name.eq_ignore_ascii_case("[Content_Types].xml") {
            has_content_types = true;
        } else {
            let lower = name.to_ascii_lowercase();
            if lower.starts_with("word/") || lower.starts_with("xl/") || lower.starts_with("ppt/") {
                has_office_dir = true;
            }
        }

        if has_content_types && has_office_dir {
            return true;
        }
    }

    false
}

fn is_ooxml_xml_entry(entry_name: &str) -> bool {
    let lower = entry_name.to_ascii_lowercase();
    lower.ends_with(".xml") || lower.ends_with(".rels")
}
