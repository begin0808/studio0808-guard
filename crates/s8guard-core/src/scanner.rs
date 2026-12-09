// SPDX-License-Identifier: MPL-2.0

//! Four-stage rapid scan funnel, hot-swappable engine snapshot, and controlled
//! multi-threaded directory scanner for Studio0808 Guard (`s8guard-core`).
//!
//! Pipeline order (`ARCHITECTURE.md` Section 5 — early short-circuit on every hit):
//! - **Stage 0 (Boundary & Safety Fast Filter)**:
//!   Reparse point / symlink check, safe read-only handle open (`FileLocked` ->
//!   `SkippedLocked`), empty-file (`Clean`) and `max_file_size_mb` (`SkippedTooLarge`) caps.
//! - **Stage 1 (Streaming SHA-256, Kill-Switch & Trusted Signer Fast Filter)**:
//!   Single-pass bounded read + streaming SHA-256, emergency Kill-Switch whitelist
//!   short-circuit, and OS code-signature verification (`TrustedOsVendor` ->
//!   `WhitelistedTrustedSigner`).
//! - **Stage 2 (Two-Tier Malicious Hash Instant Verdict)**:
//!   RAM Bloom Filter O(1) rejection (~99.9% clean files, zero SQLite I/O) followed
//!   by exact SQLite confirmation (`Malicious(HashExact)`).
//! - **Stage 3 (Deep Content Analysis)**:
//!   Pure-memory anti-zip-bomb archive unpacking (`PK\x03\x04`), YARA-X compiled
//!   ruleset matching, static PE heuristics (`goblin`), and optional privacy-preserving
//!   cloud SHA-256 reputation lookup via `s8guard-cloud` (FC-11; hard-blocked when
//!   `offline_mode == true`; only unsigned PE and opt-in script files are eligible).

use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, TrySendError};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use chrono::Utc;
use s8guard_cloud::classify_for_cloud;
use s8guard_pal::{PlatformSecurity, SignatureTrust};
use s8guard_types::{
    AppConfig, DetectionSource, FileScanReport, S8Error, ScanSummary, ScanType, ScanVerdict,
    ThreatSeverity,
};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use walkdir::WalkDir;

use crate::document_inspect::{
    inspect_7z_bytes, inspect_gzip_bytes, inspect_iso9660_bytes, inspect_lnk_bytes,
    inspect_ole2_macro_bytes, inspect_ooxml_member, inspect_pdf_bytes, inspect_tar_bytes,
    is_7z_magic, is_gzip_magic, is_iso9660_magic, is_lnk_magic, is_ole2_magic, is_pdf_magic,
    is_tar_magic,
};
use crate::hash_db::{
    hash_bytes, HashLookupOutcome, Sha256Digest, SignatureHashStore, HASH_READ_BUFFER_SIZE,
};
use crate::pe_heuristics::{analyze_pe_bytes, is_pe_magic};
use crate::scan_cache::CleanFileCache;
use crate::unpacker::{inspect_zip_bytes, is_zip_magic, ArchiveLimits, ArchiveTraversalAction};
use crate::yara_engine::YaraEngine;

/// Maximum default worker threads for directory scanning (keeps UI and host responsive).
pub const MAX_DEFAULT_WORKER_THREADS: usize = 4;

/// Optional privacy-preserving cloud reputation lookup hook (implemented by `s8guard-cloud` in FC-11).
///
/// Red Line 4 contract: callers MUST ONLY pass the 64-character hex SHA-256 digest and a coarse
/// file type tag (e.g. `"pe"`). Never pass file contents, local paths, or user identities.
pub trait CloudReputationProvider: Send + Sync {
    /// Queries cloud reputation for a 64-character lowercase hex SHA-256 digest and file type code.
    ///
    /// Returning `Ok(None)` indicates an unknown/neutral reputation.
    fn query_sha256(
        &self,
        sha256_hex: &str,
        file_type_code: &str,
    ) -> Result<Option<ScanVerdict>, S8Error>;
}

/// Immutable, thread-safe snapshot of the active scan engine state.
///
/// Held behind `Arc<RwLock<Arc<EngineSnapshot>>>` inside [`ScanEngine`] so `FC-06` can
/// atomically hot-swap updated signature databases, YARA-X rules, and configuration in
/// sub-millisecond time without interrupting in-flight scan jobs.
pub struct EngineSnapshot {
    /// Two-tier SHA-256 malicious hash store and Kill-Switch whitelist.
    pub hash_store: Arc<SignatureHashStore>,
    /// Compiled immutable YARA-X ruleset.
    pub yara_engine: Arc<YaraEngine>,
    /// Active runtime configuration and safety thresholds.
    pub config: AppConfig,
    /// Optional cloud reputation provider (hard-bypassed whenever `config.offline_mode == true`).
    cloud_provider: Option<Arc<dyn CloudReputationProvider>>,
    /// Optional incremental clean-file scan cache (invalidated automatically when
    /// `db_version`, `config.heuristic_sensitivity`, size, or mtime changes).
    clean_cache: Option<Arc<CleanFileCache>>,
    /// Active signature database version tag paired with `clean_cache`.
    db_version: u64,
}

impl EngineSnapshot {
    /// Creates a new validated [`EngineSnapshot`] without an attached cloud provider.
    pub fn new(
        hash_store: Arc<SignatureHashStore>,
        yara_engine: Arc<YaraEngine>,
        config: AppConfig,
    ) -> Result<Self, S8Error> {
        config.validate()?;
        Ok(Self {
            hash_store,
            yara_engine,
            config,
            cloud_provider: None,
            clean_cache: None,
            db_version: 0,
        })
    }

    /// Attaches an optional [`CloudReputationProvider`] for Stage 3 online lookups.
    #[must_use]
    pub fn with_cloud_provider(mut self, provider: Arc<dyn CloudReputationProvider>) -> Self {
        self.cloud_provider = Some(provider);
        self
    }

    /// Attaches an optional incremental [`CleanFileCache`] paired with `db_version`.
    #[must_use]
    pub fn with_clean_cache(mut self, cache: Arc<CleanFileCache>, db_version: u64) -> Self {
        self.clean_cache = Some(cache);
        self.db_version = db_version;
        self
    }

    /// Returns the attached cloud reputation provider, if any.
    #[must_use]
    pub fn cloud_provider(&self) -> Option<&Arc<dyn CloudReputationProvider>> {
        self.cloud_provider.as_ref()
    }
}

/// Options controlling a multi-threaded directory/path scan job.
#[derive(Clone)]
pub struct DirectoryScanOptions {
    /// Unique identifier for the scan job (propagated into [`ScanSummary`] and progress events).
    pub job_id: Uuid,
    /// Scan scope classification (`Quick`, `Full`, `Custom`).
    pub scan_type: ScanType,
    /// Optional explicit worker thread count override. Defaults to `min(num_cpus / 2, 4)` (min 1).
    pub worker_threads: Option<usize>,
    /// Optional shared cancellation token. Setting it to `true` stops scanning cleanly.
    pub cancel_flag: Option<Arc<AtomicBool>>,
}

impl Default for DirectoryScanOptions {
    fn default() -> Self {
        Self {
            job_id: Uuid::new_v4(),
            scan_type: ScanType::Custom,
            worker_threads: None,
            cancel_flag: None,
        }
    }
}

impl DirectoryScanOptions {
    /// Attaches an external cancellation flag to this scan job.
    #[must_use]
    pub fn with_cancel_flag(mut self, flag: Arc<AtomicBool>) -> Self {
        self.cancel_flag = Some(flag);
        self
    }

    /// Overrides the worker thread pool size (clamped to `>= 1`).
    #[must_use]
    pub fn with_worker_threads(mut self, threads: usize) -> Self {
        self.worker_threads = Some(threads.max(1));
        self
    }

    /// Sets the [`ScanType`] reported in [`ScanSummary`].
    #[must_use]
    pub const fn with_scan_type(mut self, scan_type: ScanType) -> Self {
        self.scan_type = scan_type;
        self
    }
}

/// Live progress update emitted by [`ScanEngine::scan_paths`] after each file completes.
#[derive(Debug, Clone)]
pub struct ScanProgressEvent {
    /// Active scan job identifier.
    pub job_id: Uuid,
    /// Cumulative count of files processed so far.
    pub scanned_files: u64,
    /// Cumulative count of confirmed malicious threats detected so far.
    pub threats_found: u64,
    /// Cumulative count of suspicious files detected so far.
    pub suspicious_found: u64,
    /// Cumulative count of skipped files (reparse point, locked, too large).
    pub skipped_files: u64,
    /// Cumulative count of I/O or engine errors encountered so far.
    pub errors: u64,
    /// Path of the file most recently processed.
    pub current_path: PathBuf,
    /// Detailed per-file scan report for `current_path`.
    pub report: FileScanReport,
}

/// Final outcome of a directory or multi-path scan job.
#[derive(Debug, Clone)]
pub struct DirectoryScanOutcome {
    /// Aggregate summary matching the IPC [`ScanSummary`] contract.
    pub summary: ScanSummary,
    /// All actionable findings (`Malicious` and `Suspicious`) collected during the scan.
    pub findings: Vec<FileScanReport>,
}

/// Computes the default throttled worker pool size: `min(num_cpus / 2, 4)` with a floor of `1`.
#[must_use]
pub fn default_worker_threads() -> usize {
    let cpus = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(2);
    (cpus / 2).clamp(1, MAX_DEFAULT_WORKER_THREADS)
}

/// Primary thread-safe scanning engine implementing the 4-stage funnel and zero-downtime
/// snapshot hot-swapping.
pub struct ScanEngine {
    pal: Arc<dyn PlatformSecurity>,
    snapshot: Arc<RwLock<Arc<EngineSnapshot>>>,
}

impl ScanEngine {
    /// Creates a new [`ScanEngine`] bound to `pal` and an initial validated [`EngineSnapshot`].
    pub fn new(pal: Arc<dyn PlatformSecurity>, snapshot: EngineSnapshot) -> Result<Self, S8Error> {
        snapshot.config.validate()?;
        Ok(Self {
            pal,
            snapshot: Arc::new(RwLock::new(Arc::new(snapshot))),
        })
    }

    /// Returns a cloned [`Arc<EngineSnapshot>`] currently active for new scan operations.
    pub fn snapshot(&self) -> Result<Arc<EngineSnapshot>, S8Error> {
        let guard = self.snapshot.read().map_err(|_| snapshot_lock_err())?;
        Ok(Arc::clone(&guard))
    }

    /// Atomically swaps in a brand-new [`EngineSnapshot`] without blocking or interrupting
    /// in-flight scans (which retain their own `Arc<EngineSnapshot>` until completion).
    pub fn swap_snapshot(&self, new_snapshot: EngineSnapshot) -> Result<(), S8Error> {
        new_snapshot.config.validate()?;
        let next = Arc::new(new_snapshot);
        let mut guard = self.snapshot.write().map_err(|_| snapshot_lock_err())?;
        *guard = next;
        Ok(())
    }

    /// Atomically updates the active [`AppConfig`] while retaining the current signature stores.
    pub fn update_config(&self, config: AppConfig) -> Result<(), S8Error> {
        config.validate()?;
        let mut guard = self.snapshot.write().map_err(|_| snapshot_lock_err())?;
        let current = Arc::clone(&guard);
        let next = EngineSnapshot {
            hash_store: Arc::clone(&current.hash_store),
            yara_engine: Arc::clone(&current.yara_engine),
            config,
            cloud_provider: current.cloud_provider.clone(),
            clean_cache: current.clean_cache.clone(),
            db_version: current.db_version,
        };
        *guard = Arc::new(next);
        Ok(())
    }

    /// Atomically attaches, replaces, or detaches (`None`) the Stage 3.4 cloud reputation
    /// provider while preserving signature stores and configuration (FC-11).
    pub fn set_cloud_provider(
        &self,
        provider: Option<Arc<dyn CloudReputationProvider>>,
    ) -> Result<(), S8Error> {
        let mut guard = self.snapshot.write().map_err(|_| snapshot_lock_err())?;
        let current = Arc::clone(&guard);
        let next = EngineSnapshot {
            hash_store: Arc::clone(&current.hash_store),
            yara_engine: Arc::clone(&current.yara_engine),
            config: current.config.clone(),
            cloud_provider: provider,
            clean_cache: current.clean_cache.clone(),
            db_version: current.db_version,
        };
        *guard = Arc::new(next);
        Ok(())
    }

    /// Atomically updates the signature database version tag tracked by the incremental
    /// clean-file cache so stale entries are bypassed immediately after a hot reload.
    pub fn set_db_version(&self, db_version: u64) -> Result<(), S8Error> {
        let mut guard = self.snapshot.write().map_err(|_| snapshot_lock_err())?;
        let current = Arc::clone(&guard);
        let next = EngineSnapshot {
            hash_store: Arc::clone(&current.hash_store),
            yara_engine: Arc::clone(&current.yara_engine),
            config: current.config.clone(),
            cloud_provider: current.cloud_provider.clone(),
            clean_cache: current.clean_cache.clone(),
            db_version,
        };
        *guard = Arc::new(next);
        Ok(())
    }

    /// Atomically hot-reloads signature databases (`SignatureHashStore` + `YaraEngine`) while
    /// preserving the active configuration and cloud provider (designed for `FC-06`).
    pub fn update_signatures(
        &self,
        hash_store: Arc<SignatureHashStore>,
        yara_engine: Arc<YaraEngine>,
    ) -> Result<(), S8Error> {
        let mut guard = self.snapshot.write().map_err(|_| snapshot_lock_err())?;
        let current = Arc::clone(&guard);
        let next = EngineSnapshot {
            hash_store,
            yara_engine,
            config: current.config.clone(),
            cloud_provider: current.cloud_provider.clone(),
            clean_cache: current.clean_cache.clone(),
            db_version: current.db_version,
        };
        *guard = Arc::new(next);
        Ok(())
    }

    /// Scans a single file on disk through the complete Stage 0 -> Stage 3 funnel.
    #[must_use]
    pub fn scan_file(&self, path: &Path) -> FileScanReport {
        let started = Instant::now();
        let snap = match self.snapshot() {
            Ok(snap) => snap,
            Err(err) => {
                return build_report(
                    path.to_path_buf(),
                    0,
                    None,
                    started,
                    ScanVerdict::Error {
                        message: err.to_string(),
                    },
                );
            }
        };

        self.scan_file_with_snapshot(path, &snap)
    }

    /// Scans a single file on disk using a caller-held [`EngineSnapshot`].
    #[must_use]
    pub fn scan_file_with_snapshot(&self, path: &Path, snap: &EngineSnapshot) -> FileScanReport {
        let started = Instant::now();
        let path_buf = path.to_path_buf();

        // ---------------------------------------------------------------------
        // Stage 0: Boundary & Safety Fast Filter
        // ---------------------------------------------------------------------
        match self.pal.is_reparse_or_symlink(path) {
            Ok(true) => {
                return build_report(path_buf, 0, None, started, ScanVerdict::SkippedReparsePoint);
            }
            Ok(false) => {}
            Err(err) => {
                return build_report(path_buf, 0, None, started, map_stage0_error(err));
            }
        }

        if is_path_excluded(path, &snap.config.excluded_paths) {
            return build_report(path_buf, 0, None, started, ScanVerdict::Clean);
        }

        let mut file = match self.pal.open_safe_readonly(path) {
            Ok(file) => file,
            Err(err) => {
                return build_report(path_buf, 0, None, started, map_stage0_error(err));
            }
        };

        let meta = match file.metadata() {
            Ok(meta) => meta,
            Err(err) => {
                return build_report(
                    path_buf,
                    0,
                    None,
                    started,
                    map_stage0_error(S8Error::Io(err)),
                );
            }
        };

        if !meta.is_file() {
            return build_report(
                path_buf,
                0,
                None,
                started,
                ScanVerdict::Error {
                    message: format!("path is not a regular file: {}", path.display()),
                },
            );
        }

        let declared_size = meta.len();
        if declared_size == 0 {
            return build_report(path_buf, 0, None, started, ScanVerdict::Clean);
        }

        let mtime = meta.modified().ok();
        if let (Some(cache), Some(file_mtime)) = (&snap.clean_cache, mtime) {
            if cache.is_clean_hit(
                path,
                declared_size,
                file_mtime,
                snap.db_version,
                snap.config.heuristic_sensitivity,
            ) {
                return build_report(path_buf, declared_size, None, started, ScanVerdict::Clean);
            }
        }

        let max_file_bytes = snap.config.max_file_size_mb.saturating_mul(1024 * 1024);
        if declared_size > max_file_bytes {
            return build_report(
                path_buf,
                declared_size,
                None,
                started,
                ScanVerdict::SkippedTooLarge {
                    size_bytes: declared_size,
                },
            );
        }

        // ---------------------------------------------------------------------
        // Stage 1: Single-Pass Streaming SHA-256, Kill-Switch & Trusted Signer
        // ---------------------------------------------------------------------
        let (bytes, digest) = match read_and_hash_bounded(&mut file, max_file_bytes, path) {
            Ok(ReadHashOutcome::Data { bytes, digest }) => (bytes, digest),
            Ok(ReadHashOutcome::TooLarge { observed_bytes }) => {
                return build_report(
                    path_buf,
                    observed_bytes,
                    None,
                    started,
                    ScanVerdict::SkippedTooLarge {
                        size_bytes: observed_bytes,
                    },
                );
            }
            Err(err) => {
                return build_report(
                    path_buf,
                    declared_size,
                    None,
                    started,
                    map_stage0_error(err),
                );
            }
        };

        let actual_size = bytes.len() as u64;
        if bytes.is_empty() {
            return build_report(path_buf, 0, None, started, ScanVerdict::Clean);
        }

        let sha256_hex = digest.to_hex();

        match snap.hash_store.is_killswitch_whitelisted(digest.as_bytes()) {
            Ok(true) => {
                return build_report(
                    path_buf,
                    actual_size,
                    Some(sha256_hex),
                    started,
                    ScanVerdict::WhitelistedCloudKillSwitch,
                );
            }
            Ok(false) => {}
            Err(err) => {
                return build_report(
                    path_buf,
                    actual_size,
                    Some(sha256_hex),
                    started,
                    ScanVerdict::Error {
                        message: err.to_string(),
                    },
                );
            }
        }

        // Verify Authenticode / OS code signature only on executable formats.
        let sig_trust = if is_pe_magic(&bytes) || has_signed_executable_extension(path) {
            match self.pal.verify_code_signature(path) {
                Ok(SignatureTrust::TrustedOsVendor { subject }) => {
                    if let (Some(cache), Some(file_mtime)) = (&snap.clean_cache, mtime) {
                        cache.record_clean(
                            path,
                            actual_size,
                            file_mtime,
                            snap.db_version,
                            snap.config.heuristic_sensitivity,
                        );
                    }
                    return build_report(
                        path_buf,
                        actual_size,
                        Some(sha256_hex),
                        started,
                        ScanVerdict::WhitelistedTrustedSigner { signer: subject },
                    );
                }
                Ok(other_trust) => other_trust,
                Err(S8Error::ReparsePointBlocked { .. }) => {
                    return build_report(
                        path_buf,
                        actual_size,
                        Some(sha256_hex),
                        started,
                        ScanVerdict::SkippedReparsePoint,
                    );
                }
                Err(S8Error::FileLocked { .. }) => {
                    return build_report(
                        path_buf,
                        actual_size,
                        Some(sha256_hex),
                        started,
                        ScanVerdict::SkippedLocked,
                    );
                }
                Err(_) => SignatureTrust::Unsigned,
            }
        } else {
            SignatureTrust::Unsigned
        };

        // ---------------------------------------------------------------------
        // Stage 2: Two-Tier Hash Instant Verdict (Bloom Filter + SQLite)
        // ---------------------------------------------------------------------
        match snap.hash_store.lookup(digest.as_bytes()) {
            Ok(HashLookupOutcome::WhitelistedKillSwitch) => {
                return build_report(
                    path_buf,
                    actual_size,
                    Some(sha256_hex),
                    started,
                    ScanVerdict::WhitelistedCloudKillSwitch,
                );
            }
            Ok(HashLookupOutcome::Malicious(hit)) => {
                return build_report(
                    path_buf,
                    actual_size,
                    Some(sha256_hex),
                    started,
                    ScanVerdict::Malicious {
                        threat_name: hit.threat_name,
                        severity: hit.severity,
                        source: DetectionSource::HashExact,
                    },
                );
            }
            Ok(HashLookupOutcome::Clean) => {}
            Err(err) => {
                return build_report(
                    path_buf,
                    actual_size,
                    Some(sha256_hex),
                    started,
                    ScanVerdict::Error {
                        message: err.to_string(),
                    },
                );
            }
        }

        // ---------------------------------------------------------------------
        // Stage 3: Deep Content Analysis
        // ---------------------------------------------------------------------
        let display_label = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.display().to_string());

        let mut verdict = analyze_content_stage3(&bytes, &digest, &sig_trust, &display_label, snap);
        if matches!(verdict, ScanVerdict::Clean) {
            if let Some(ads_verdict) = self.inspect_ntfs_ads(path, &display_label, snap) {
                verdict = ads_verdict;
            }
        }
        if matches!(
            verdict,
            ScanVerdict::Clean | ScanVerdict::WhitelistedTrustedSigner { .. }
        ) {
            if let (Some(cache), Some(file_mtime)) = (&snap.clean_cache, mtime) {
                cache.record_clean(
                    path,
                    actual_size,
                    file_mtime,
                    snap.db_version,
                    snap.config.heuristic_sensitivity,
                );
            }
        }
        build_report(path_buf, actual_size, Some(sha256_hex), started, verdict)
    }

    /// Scans a raw in-memory process buffer with the live YARA-X ruleset (`v1.7.0`).
    ///
    /// Returns `(threat_name, severity, rule_name)` on the highest-severity match.
    #[must_use]
    pub fn scan_memory_buffer(&self, bytes: &[u8]) -> Option<(String, ThreatSeverity, String)> {
        if bytes.is_empty() {
            return None;
        }
        let snap = self.snapshot().ok()?;
        let report = snap.yara_engine.scan_bytes(bytes).ok()?;
        let primary = report.primary_match()?;
        Some((
            primary.threat_name.clone(),
            primary.severity,
            primary.rule_name.clone(),
        ))
    }

    /// Inspects non-default NTFS Alternate Data Streams (ADS) attached to `path` (`v1.7.0`).
    ///
    /// Ignores benign `Zone.Identifier` / metadata streams and inspects up to 8 hidden
    /// data streams (each bounded to 4 MiB) for embedded executables, scripts, hashes,
    /// `.lnk` lures, or YARA-X rule matches.
    fn inspect_ntfs_ads(
        &self,
        path: &Path,
        display_label: &str,
        snap: &EngineSnapshot,
    ) -> Option<ScanVerdict> {
        const MAX_ADS_STREAMS: usize = 8;
        const MAX_ADS_READ_BYTES: u64 = 4 * 1024 * 1024;

        let streams = self.pal.list_alternate_data_streams(path).ok()?;
        for stream in streams.into_iter().take(MAX_ADS_STREAMS) {
            let lower = stream.name.to_ascii_lowercase();
            // Skip standard browser/OS metadata streams (never executable payloads).
            if lower.is_empty()
                || lower == "zone.identifier"
                || lower == "smartscreen"
                || lower == "encryptable"
                || lower.starts_with("dropbox")
                || lower.starts_with("onedrive")
                || lower.starts_with("com.dropbox")
            {
                continue;
            }
            if stream.size_bytes == 0 || stream.size_bytes > MAX_ADS_READ_BYTES {
                continue;
            }
            let Ok(buf) =
                self.pal
                    .read_alternate_data_stream(path, &stream.name, MAX_ADS_READ_BYTES)
            else {
                continue;
            };
            if buf.is_empty() || (buf.len() as u64) > MAX_ADS_READ_BYTES {
                continue;
            }
            let breadcrumb = format!("{display_label}:{}", stream.name);
            let verdict = scan_archive_member_bytes(&buf, &breadcrumb, snap);
            match verdict {
                ScanVerdict::Malicious {
                    threat_name,
                    severity,
                    source,
                } => {
                    return Some(ScanVerdict::Malicious {
                        threat_name: format!("{threat_name} (ADS:{})", stream.name),
                        severity,
                        source,
                    });
                }
                ScanVerdict::Suspicious {
                    threat_name,
                    score,
                    reasons,
                } => {
                    return Some(ScanVerdict::Suspicious {
                        threat_name: format!("{threat_name} (ADS:{})", stream.name),
                        score,
                        reasons,
                    });
                }
                _ => {
                    // Hidden executable (`MZ` PE) tucked inside an NTFS Alternate Data Stream
                    // is a classic defense-evasion technique.
                    if is_pe_magic(&buf) {
                        return Some(ScanVerdict::Malicious {
                            threat_name: format!(
                                "Heuristic.NTFS.HiddenExecutableADS ({})",
                                stream.name
                            ),
                            severity: ThreatSeverity::High,
                            source: DetectionSource::Heuristic {
                                score: 90,
                                reasons: vec![format!(
                                    "Hidden PE executable embedded inside NTFS Alternate Data Stream ':{}'",
                                    stream.name
                                )],
                            },
                        });
                    }
                }
            }
        }
        None
    }

    /// Scans an in-memory byte buffer through the full content funnel without touching disk.
    ///
    /// Ideal for Red Line 5 EICAR memory tests, archive payloads, and stream inspection.
    #[must_use]
    pub fn scan_bytes(&self, bytes: &[u8], display_name: &str) -> FileScanReport {
        let started = Instant::now();
        let path_buf = PathBuf::from(display_name);
        let size_bytes = bytes.len() as u64;

        let snap = match self.snapshot() {
            Ok(snap) => snap,
            Err(err) => {
                return build_report(
                    path_buf,
                    size_bytes,
                    None,
                    started,
                    ScanVerdict::Error {
                        message: err.to_string(),
                    },
                );
            }
        };

        self.scan_bytes_with_snapshot(bytes, display_name, &snap)
    }

    /// Scans an in-memory byte buffer using a caller-held [`EngineSnapshot`].
    #[must_use]
    pub fn scan_bytes_with_snapshot(
        &self,
        bytes: &[u8],
        display_name: &str,
        snap: &EngineSnapshot,
    ) -> FileScanReport {
        let started = Instant::now();
        let path_buf = PathBuf::from(display_name);
        let size_bytes = bytes.len() as u64;

        if bytes.is_empty() {
            return build_report(path_buf, 0, None, started, ScanVerdict::Clean);
        }

        let max_file_bytes = snap.config.max_file_size_mb.saturating_mul(1024 * 1024);
        if size_bytes > max_file_bytes {
            return build_report(
                path_buf,
                size_bytes,
                None,
                started,
                ScanVerdict::SkippedTooLarge { size_bytes },
            );
        }

        let digest = hash_bytes(bytes);
        let sha256_hex = digest.to_hex();

        match snap.hash_store.lookup(digest.as_bytes()) {
            Ok(HashLookupOutcome::WhitelistedKillSwitch) => {
                return build_report(
                    path_buf,
                    size_bytes,
                    Some(sha256_hex),
                    started,
                    ScanVerdict::WhitelistedCloudKillSwitch,
                );
            }
            Ok(HashLookupOutcome::Malicious(hit)) => {
                return build_report(
                    path_buf,
                    size_bytes,
                    Some(sha256_hex),
                    started,
                    ScanVerdict::Malicious {
                        threat_name: hit.threat_name,
                        severity: hit.severity,
                        source: DetectionSource::HashExact,
                    },
                );
            }
            Ok(HashLookupOutcome::Clean) => {}
            Err(err) => {
                return build_report(
                    path_buf,
                    size_bytes,
                    Some(sha256_hex),
                    started,
                    ScanVerdict::Error {
                        message: err.to_string(),
                    },
                );
            }
        }

        let verdict = analyze_content_stage3(
            bytes,
            &digest,
            &SignatureTrust::Unsigned,
            display_name,
            snap,
        );
        build_report(path_buf, size_bytes, Some(sha256_hex), started, verdict)
    }

    /// Recursively scans a single directory (or file path) using a controlled worker pool.
    pub fn scan_directory<F>(
        &self,
        root: &Path,
        options: DirectoryScanOptions,
        on_progress: F,
    ) -> Result<DirectoryScanOutcome, S8Error>
    where
        F: Fn(ScanProgressEvent) + Send + Sync,
    {
        self.scan_paths(&[root.to_path_buf()], options, on_progress)
    }

    /// Recursively scans one or more root paths using `walkdir` (`follow_links(false)`) and a
    /// bounded worker thread pool (`min(num_cpus / 2, 4)` by default), supporting lock-free
    /// cancellation and live progress callbacks.
    pub fn scan_paths<F>(
        &self,
        roots: &[PathBuf],
        options: DirectoryScanOptions,
        on_progress: F,
    ) -> Result<DirectoryScanOutcome, S8Error>
    where
        F: Fn(ScanProgressEvent) + Send + Sync,
    {
        let started = Instant::now();
        let snap = self.snapshot()?;
        let worker_count = options
            .worker_threads
            .unwrap_or_else(default_worker_threads)
            .max(1);
        let cancel_flag = options
            .cancel_flag
            .unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
        let job_id = options.job_id;

        let scanned_files = AtomicU64::new(0);
        let threats_found = AtomicU64::new(0);
        let suspicious_found = AtomicU64::new(0);
        let skipped_files = AtomicU64::new(0);
        let errors = AtomicU64::new(0);
        let findings: Mutex<Vec<FileScanReport>> = Mutex::new(Vec::new());

        let (tx, rx) = mpsc::sync_channel::<PathBuf>(worker_count.saturating_mul(16).max(16));
        let shared_rx = Arc::new(Mutex::new(rx));
        let callback = &on_progress;

        std::thread::scope(|scope| {
            // Spawn bounded worker threads. Only workers own `Arc` handles to `rx`, ensuring
            // the channel disconnects immediately if all workers exit early on cancellation.
            for _ in 0..worker_count {
                let worker_rx = Arc::clone(&shared_rx);
                let worker_snap = Arc::clone(&snap);
                let worker_cancel = Arc::clone(&cancel_flag);
                let scanned_ref = &scanned_files;
                let threats_ref = &threats_found;
                let suspicious_ref = &suspicious_found;
                let skipped_ref = &skipped_files;
                let errors_ref = &errors;
                let findings_ref = &findings;

                scope.spawn(move || loop {
                    if worker_cancel.load(Ordering::Acquire) {
                        break;
                    }

                    let next_path = {
                        let Ok(guard) = worker_rx.lock() else {
                            break;
                        };
                        guard.recv()
                    };

                    let Ok(path) = next_path else {
                        break;
                    };

                    if worker_cancel.load(Ordering::Acquire) {
                        break;
                    }

                    let report = self.scan_file_with_snapshot(&path, &worker_snap);

                    let total_scanned = scanned_ref.fetch_add(1, Ordering::AcqRel) + 1;
                    match &report.verdict {
                        ScanVerdict::Malicious { .. } => {
                            threats_ref.fetch_add(1, Ordering::AcqRel);
                            if let Ok(mut list) = findings_ref.lock() {
                                list.push(report.clone());
                            }
                        }
                        ScanVerdict::Suspicious { .. } => {
                            suspicious_ref.fetch_add(1, Ordering::AcqRel);
                            if let Ok(mut list) = findings_ref.lock() {
                                list.push(report.clone());
                            }
                        }
                        ScanVerdict::SkippedTooLarge { .. }
                        | ScanVerdict::SkippedLocked
                        | ScanVerdict::SkippedReparsePoint => {
                            skipped_ref.fetch_add(1, Ordering::AcqRel);
                        }
                        ScanVerdict::Error { .. } => {
                            errors_ref.fetch_add(1, Ordering::AcqRel);
                        }
                        ScanVerdict::Clean
                        | ScanVerdict::WhitelistedTrustedSigner { .. }
                        | ScanVerdict::WhitelistedCloudKillSwitch => {}
                    }

                    let event = ScanProgressEvent {
                        job_id,
                        scanned_files: total_scanned,
                        threats_found: threats_ref.load(Ordering::Acquire),
                        suspicious_found: suspicious_ref.load(Ordering::Acquire),
                        skipped_files: skipped_ref.load(Ordering::Acquire),
                        errors: errors_ref.load(Ordering::Acquire),
                        current_path: path,
                        report,
                    };
                    callback(event);
                });
            }

            // Drop parent's handle to `shared_rx` so channel closure depends solely on workers.
            drop(shared_rx);

            // Producer: walk all requested roots without following symlinks/junctions.
            'roots: for root in roots {
                if cancel_flag.load(Ordering::Acquire) {
                    break;
                }

                if is_path_excluded(root, &snap.config.excluded_paths) {
                    continue;
                }

                // Anti-LPE/Anti-symlink guard on the root itself before descending.
                match self.pal.is_reparse_or_symlink(root) {
                    Ok(true) => {
                        if !enqueue_with_cancel(&tx, root.clone(), &cancel_flag) {
                            break 'roots;
                        }
                        continue;
                    }
                    Ok(false) => {}
                    Err(_) => {
                        // Let `scan_file` record the exact error or locked status.
                        if !enqueue_with_cancel(&tx, root.clone(), &cancel_flag) {
                            break 'roots;
                        }
                        continue;
                    }
                }

                let walker = WalkDir::new(root)
                    .follow_links(false)
                    .into_iter()
                    .filter_entry(|e| {
                        if e.depth() == 0 {
                            return true;
                        }
                        if is_path_excluded(e.path(), &snap.config.excluded_paths) {
                            return false;
                        }
                        if e.file_type().is_dir()
                            && matches!(self.pal.is_reparse_or_symlink(e.path()), Ok(true))
                        {
                            skipped_files.fetch_add(1, Ordering::AcqRel);
                            return false;
                        }
                        true
                    });
                for entry_res in walker {
                    if cancel_flag.load(Ordering::Acquire) {
                        break 'roots;
                    }

                    let entry = match entry_res {
                        Ok(entry) => entry,
                        Err(err) => {
                            let is_locked = err.io_error().is_some_and(is_locked_io_error);
                            if is_locked {
                                skipped_files.fetch_add(1, Ordering::AcqRel);
                            } else {
                                errors.fetch_add(1, Ordering::AcqRel);
                            }
                            continue;
                        }
                    };

                    let ft = entry.file_type();
                    if (ft.is_symlink() || ft.is_file())
                        && !enqueue_with_cancel(&tx, entry.into_path(), &cancel_flag)
                    {
                        break 'roots;
                    }
                }
            }

            // Close the channel so all workers finish cleanly once queued items drain.
            drop(tx);
        });

        let collected_findings = findings
            .into_inner()
            .map_err(|_| S8Error::Engine("findings mutex poisoned during scan".to_string()))?;

        let summary = ScanSummary {
            job_id,
            scan_type: options.scan_type,
            scanned_files: scanned_files.load(Ordering::Acquire),
            threats_found: threats_found.load(Ordering::Acquire),
            suspicious_found: suspicious_found.load(Ordering::Acquire),
            skipped_files: skipped_files.load(Ordering::Acquire),
            errors: errors.load(Ordering::Acquire),
            duration_ms: duration_ms_u64(started.elapsed()),
            cancelled: cancel_flag.load(Ordering::Acquire),
            completed_at: Utc::now(),
        };

        Ok(DirectoryScanOutcome {
            summary,
            findings: collected_findings,
        })
    }
}

/// Deadlock-free bounded channel enqueue that periodically checks `cancel_flag`.
fn enqueue_with_cancel(
    tx: &mpsc::SyncSender<PathBuf>,
    mut path: PathBuf,
    cancel_flag: &AtomicBool,
) -> bool {
    loop {
        if cancel_flag.load(Ordering::Acquire) {
            return false;
        }
        match tx.try_send(path) {
            Ok(()) => return true,
            Err(TrySendError::Full(returned)) => {
                path = returned;
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(TrySendError::Disconnected(_)) => return false,
        }
    }
}

enum ReadHashOutcome {
    Data {
        bytes: Vec<u8>,
        digest: Sha256Digest,
    },
    TooLarge {
        observed_bytes: u64,
    },
}

/// Single-pass bounded reader + streaming SHA-256 calculator.
/// Enforces `max_file_bytes` dynamically to defeat TOCTOU file growth attacks.
fn read_and_hash_bounded<R: Read>(
    reader: R,
    max_file_bytes: u64,
    path: &Path,
) -> Result<ReadHashOutcome, S8Error> {
    let mut limited = reader.take(max_file_bytes.saturating_add(1));
    let mut hasher = Sha256::new();
    let mut bytes = Vec::new();
    let mut buf = [0u8; HASH_READ_BUFFER_SIZE];
    let mut total_read: u64 = 0;

    loop {
        let n = match limited.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) if is_locked_io_error(&err) => {
                return Err(S8Error::FileLocked {
                    path: path.to_path_buf(),
                });
            }
            Err(err) => return Err(S8Error::Io(err)),
        };

        total_read = total_read.saturating_add(n as u64);
        if total_read > max_file_bytes {
            return Ok(ReadHashOutcome::TooLarge {
                observed_bytes: total_read,
            });
        }

        if let Some(chunk) = buf.get(..n) {
            hasher.update(chunk);
            bytes.extend_from_slice(chunk);
        }
    }

    let raw: [u8; 32] = hasher.finalize().into();
    Ok(ReadHashOutcome::Data {
        bytes,
        digest: Sha256Digest::from_bytes(raw),
    })
}

/// Executes Stage 3 deep content analysis (archive inspection, YARA-X, PE heuristics, optional cloud).
fn analyze_content_stage3(
    bytes: &[u8],
    digest: &Sha256Digest,
    sig_trust: &SignatureTrust,
    display_label: &str,
    snap: &EngineSnapshot,
) -> ScanVerdict {
    let mut best_suspicious: Option<ScanVerdict> = None;

    // 3.1 Safe pure-memory ZIP archive inspection (magic-byte detected).
    if is_zip_magic(bytes) {
        let limits = ArchiveLimits::from_config(&snap.config);
        let mut archive_malicious: Option<ScanVerdict> = None;

        let unpack_res = inspect_zip_bytes(bytes, display_label, &limits, |entry| {
            let member_verdict = scan_archive_member_bytes(entry.bytes, entry.display_path, snap);
            match member_verdict {
                ScanVerdict::Malicious {
                    threat_name,
                    severity,
                    source,
                } => {
                    archive_malicious = Some(ScanVerdict::Malicious {
                        threat_name: format!("{threat_name} ({})", entry.display_path),
                        severity,
                        source,
                    });
                    Ok(ArchiveTraversalAction::Stop)
                }
                ScanVerdict::Suspicious {
                    threat_name,
                    score,
                    reasons,
                } => {
                    let candidate = ScanVerdict::Suspicious {
                        threat_name: format!("{threat_name} ({})", entry.display_path),
                        score,
                        reasons,
                    };
                    update_best_suspicious(&mut best_suspicious, candidate);
                    Ok(ArchiveTraversalAction::Continue)
                }
                _ => Ok(ArchiveTraversalAction::Continue),
            }
        });

        if let Some(verdict) = archive_malicious {
            return verdict;
        }

        if let Err(err) = unpack_res {
            match err {
                S8Error::ArchiveBombDetected { reason } => {
                    if let Some(verdict) = classify_archive_guard_error(display_label, reason) {
                        return verdict;
                    }
                    // Safe DoS resource cap hit on a benign structured container (e.g. Krita `.kra`
                    // blank canvas or Java `rt.jar` >10,000 entries): unpacking has already been
                    // bounded safely without raising a false-positive Malicious verdict.
                }
                other => {
                    return ScanVerdict::Error {
                        message: other.to_string(),
                    };
                }
            }
        }
    }

    // 3.1b Pure-memory ISO 9660, POSIX TAR, GZIP/.tar.gz & 7-Zip phishing container inspection.
    if is_iso9660_magic(bytes) || is_tar_magic(bytes) || is_gzip_magic(bytes) || is_7z_magic(bytes)
    {
        let limits = ArchiveLimits::from_config(&snap.config);
        let mut container_malicious: Option<ScanVerdict> = None;

        let mut handle_member =
            |breadcrumb: &str, member_bytes: &[u8]| -> Result<ArchiveTraversalAction, S8Error> {
                let member_verdict = scan_archive_member_bytes(member_bytes, breadcrumb, snap);
                match member_verdict {
                    ScanVerdict::Malicious {
                        threat_name,
                        severity,
                        source,
                    } => {
                        container_malicious = Some(ScanVerdict::Malicious {
                            threat_name: format!("{threat_name} ({breadcrumb})"),
                            severity,
                            source,
                        });
                        Ok(ArchiveTraversalAction::Stop)
                    }
                    ScanVerdict::Suspicious {
                        threat_name,
                        score,
                        reasons,
                    } => {
                        update_best_suspicious(
                            &mut best_suspicious,
                            ScanVerdict::Suspicious {
                                threat_name: format!("{threat_name} ({breadcrumb})"),
                                score,
                                reasons,
                            },
                        );
                        Ok(ArchiveTraversalAction::Continue)
                    }
                    _ => Ok(ArchiveTraversalAction::Continue),
                }
            };

        let container_res = if is_iso9660_magic(bytes) {
            inspect_iso9660_bytes(bytes, display_label, &limits, &mut handle_member)
        } else if is_7z_magic(bytes) {
            inspect_7z_bytes(bytes, display_label, &limits, &mut handle_member)
        } else if is_gzip_magic(bytes) {
            inspect_gzip_bytes(bytes, display_label, &limits, &mut handle_member)
        } else {
            inspect_tar_bytes(bytes, display_label, &limits, &mut handle_member)
        };

        if let Some(verdict) = container_malicious {
            return verdict;
        }
        if let Err(S8Error::ArchiveBombDetected { reason }) = container_res {
            if let Some(verdict) = classify_archive_guard_error(display_label, reason) {
                return verdict;
            }
        }
    }

    // 3.1c Static PDF, legacy Office OLE2 macro & Windows `.lnk` shortcut analysis.
    if is_pdf_magic(bytes) {
        if let Some(verdict) = inspect_pdf_bytes(bytes) {
            return verdict;
        }
    } else if is_ole2_magic(bytes) {
        if let Some(verdict) = inspect_ole2_macro_bytes(bytes) {
            return verdict;
        }
    } else if is_lnk_magic(bytes) {
        if let Some(verdict) = inspect_lnk_bytes(bytes) {
            return verdict;
        }
    }

    // 3.2 YARA-X compiled rule matching.
    match snap.yara_engine.scan_bytes(bytes) {
        Ok(report) => {
            if let Some(primary) = report.primary_match() {
                return primary.to_verdict();
            }
        }
        Err(err) => {
            return ScanVerdict::Error {
                message: err.to_string(),
            };
        }
    }

    // 3.3 Static PE heuristic scoring (for Windows PE binaries).
    //
    // A heuristic-only `Malicious` verdict is held back until after 3.4 so the global
    // cloud Kill-Switch whitelist can rescue a heuristic false positive (FC-11). Without
    // a cloud provider (or when offline) the result is identical to returning directly.
    let is_pe = is_pe_magic(bytes);
    let mut heuristic_malicious: Option<ScanVerdict> = None;
    if is_pe {
        if let Some(report) = analyze_pe_bytes(bytes, sig_trust) {
            match report.to_verdict(snap.config.heuristic_sensitivity) {
                Ok(verdict @ ScanVerdict::Malicious { .. }) => heuristic_malicious = Some(verdict),
                Ok(verdict @ ScanVerdict::Suspicious { .. }) => {
                    update_best_suspicious(&mut best_suspicious, verdict);
                }
                Ok(ScanVerdict::WhitelistedTrustedSigner { signer }) => {
                    return ScanVerdict::WhitelistedTrustedSigner { signer };
                }
                Ok(_) => {}
                Err(err) => {
                    return ScanVerdict::Error {
                        message: err.to_string(),
                    };
                }
            }
        }
    }

    // 3.4 Optional cloud SHA-256 reputation check (Red Line 4: strictly blocked in offline_mode).
    //
    // Only unknown executables (PE content) and, if `cloud_query_scripts` is enabled,
    // script files are eligible. Plain text, images, audio/video and any file that
    // passed OS code-signature verification are never sent. Only the 64-hex digest and
    // a coarse type code cross this boundary.
    let is_signature_trusted = matches!(
        sig_trust,
        SignatureTrust::TrustedOsVendor { .. } | SignatureTrust::TrustedThirdParty { .. }
    );
    if !snap.config.offline_mode && !is_signature_trusted {
        if let (Some(cloud), Some(file_type)) = (
            &snap.cloud_provider,
            classify_for_cloud(is_pe, display_label, snap.config.cloud_query_scripts),
        ) {
            let sha256_hex = digest.to_hex();
            if let Ok(Some(verdict)) = cloud.query_sha256(&sha256_hex, file_type.as_code()) {
                match verdict {
                    ScanVerdict::Malicious { .. } | ScanVerdict::WhitelistedCloudKillSwitch => {
                        return verdict;
                    }
                    ScanVerdict::Suspicious { .. } => {
                        update_best_suspicious(&mut best_suspicious, verdict);
                    }
                    _ => {}
                }
            }
        }
    }

    if let Some(verdict) = heuristic_malicious {
        return verdict;
    }
    best_suspicious.unwrap_or(ScanVerdict::Clean)
}

/// Runs the in-memory Stage 1 -> Stage 3 checks on a single unpacked archive member
/// (nested ZIP recursion itself is handled directly by [`inspect_zip_bytes`]).
fn scan_archive_member_bytes(bytes: &[u8], breadcrumb: &str, snap: &EngineSnapshot) -> ScanVerdict {
    if bytes.is_empty() {
        return ScanVerdict::Clean;
    }

    if let Some(verdict) = inspect_ooxml_member(breadcrumb, bytes) {
        return verdict;
    }
    if is_pdf_magic(bytes) {
        if let Some(verdict) = inspect_pdf_bytes(bytes) {
            return verdict;
        }
    } else if is_ole2_magic(bytes) {
        if let Some(verdict) = inspect_ole2_macro_bytes(bytes) {
            return verdict;
        }
    } else if is_lnk_magic(bytes) {
        if let Some(verdict) = inspect_lnk_bytes(bytes) {
            return verdict;
        }
    }

    let digest = hash_bytes(bytes);

    match snap.hash_store.lookup(digest.as_bytes()) {
        Ok(HashLookupOutcome::WhitelistedKillSwitch) => {
            return ScanVerdict::WhitelistedCloudKillSwitch;
        }
        Ok(HashLookupOutcome::Malicious(hit)) => {
            return ScanVerdict::Malicious {
                threat_name: hit.threat_name,
                severity: hit.severity,
                source: DetectionSource::HashExact,
            };
        }
        Ok(HashLookupOutcome::Clean) => {}
        Err(err) => {
            return ScanVerdict::Error {
                message: err.to_string(),
            };
        }
    }

    match snap.yara_engine.scan_bytes(bytes) {
        Ok(report) => {
            if let Some(primary) = report.primary_match() {
                return primary.to_verdict();
            }
        }
        Err(err) => {
            return ScanVerdict::Error {
                message: err.to_string(),
            };
        }
    }

    if is_pe_magic(bytes) {
        if let Some(report) = analyze_pe_bytes(bytes, &SignatureTrust::Unsigned) {
            if let Ok(verdict) = report.to_verdict(snap.config.heuristic_sensitivity) {
                return verdict;
            }
        }
    }

    ScanVerdict::Clean
}

fn update_best_suspicious(current: &mut Option<ScanVerdict>, candidate: ScanVerdict) {
    let candidate_score = match &candidate {
        ScanVerdict::Suspicious { score, .. } => *score,
        _ => return,
    };

    let replace = match current {
        None => true,
        Some(ScanVerdict::Suspicious { score, .. }) => candidate_score > *score,
        Some(_) => true,
    };

    if replace {
        *current = Some(candidate);
    }
}

fn map_stage0_error(err: S8Error) -> ScanVerdict {
    match err {
        S8Error::ReparsePointBlocked { .. } => ScanVerdict::SkippedReparsePoint,
        S8Error::FileLocked { .. } => ScanVerdict::SkippedLocked,
        S8Error::FileTooLarge { size_bytes, .. } => ScanVerdict::SkippedTooLarge { size_bytes },
        S8Error::Io(ref io_err) if is_locked_io_error(io_err) => ScanVerdict::SkippedLocked,
        other => ScanVerdict::Error {
            message: other.to_string(),
        },
    }
}

/// Cross-platform check for sharing/lock violation I/O errors (e.g. `ERROR_SHARING_VIOLATION` 32,
/// `ERROR_LOCK_VIOLATION` 33, `ERROR_USER_MAPPED_FILE` 1224 on Windows).
fn is_locked_io_error(err: &io::Error) -> bool {
    if err.kind() == io::ErrorKind::WouldBlock {
        return true;
    }

    #[cfg(windows)]
    {
        matches!(err.raw_os_error(), Some(32 | 33 | 1224))
    }

    #[cfg(not(windows))]
    {
        let _ = err;
        false
    }
}

fn has_signed_executable_extension(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };

    matches!(
        ext.to_ascii_lowercase().as_str(),
        "exe" | "dll" | "sys" | "msi" | "ocx" | "scr" | "cpl" | "drv"
    )
}

fn build_report(
    path: PathBuf,
    size_bytes: u64,
    sha256: Option<String>,
    started: Instant,
    verdict: ScanVerdict,
) -> FileScanReport {
    FileScanReport {
        path,
        size_bytes,
        sha256,
        duration_ms: duration_ms_u64(started.elapsed()),
        verdict,
    }
}

fn duration_ms_u64(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

fn snapshot_lock_err() -> S8Error {
    S8Error::Engine("internal EngineSnapshot synchronization lock poisoned".to_string())
}

/// Normalizes a filesystem path into a canonical forward-slash representation
/// for safe prefix-boundary exclusion matching.
fn normalize_exclusion_key(raw: &str) -> String {
    let trimmed = raw.trim();
    let without_verbatim = trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed);
    let mut normalized = without_verbatim.replace('\\', "/");
    while normalized.len() > 1 && normalized.ends_with('/') {
        // Keep drive roots such as `C:/` intact if ever supplied.
        if normalized.len() == 3 && normalized.as_bytes().get(1) == Some(&b':') {
            break;
        }
        normalized.pop();
    }
    #[cfg(windows)]
    {
        normalized.make_ascii_lowercase();
    }
    normalized
}

/// Returns `true` when `path` equals or resides inside any configured exclusion
/// entry, strictly enforcing path-separator boundaries so `C:\Dev` never matches
/// `C:\DevTools`.
pub(crate) fn is_path_excluded(path: &Path, excluded_paths: &[String]) -> bool {
    if excluded_paths.is_empty() {
        return false;
    }
    let Some(target_str) = path.to_str() else {
        return false;
    };
    let target = normalize_exclusion_key(target_str);
    if target.is_empty() {
        return false;
    }

    for raw_excl in excluded_paths {
        let excl = normalize_exclusion_key(raw_excl);
        if excl.is_empty() {
            continue;
        }
        if target == excl {
            return true;
        }
        if target.len() > excl.len()
            && target.starts_with(&excl)
            && target.as_bytes().get(excl.len()) == Some(&b'/')
        {
            return true;
        }
    }
    false
}

/// Decides whether an `ArchiveBombDetected` safety-cap abort should surface as a
/// `Malicious` verdict or be treated as a clean DoS-bounded stop (`None`).
///
/// - Zip Slip / path-traversal / NUL-byte attacks are **always** `Malicious`.
/// - Hitting the entry-count cap (e.g. Java `rt.jar` with >10,000 `.class` files)
///   stops unpacking safely without falsely flagging the library as malware.
/// - Known structured creative/document/package archive formats (`.kra`, `.jar`,
///   Office OOXML/ODF, `.nupkg`, `.vsix`, `.whl`, etc.) legitimately reach >100:1
///   compression on blank canvases or repetitive XML; hitting the ratio/budget cap
///   bounds RAM/CPU cleanly without a false positive.
fn classify_archive_guard_error(display_label: &str, reason: String) -> Option<ScanVerdict> {
    let is_zip_slip = reason.contains("Zip Slip") || reason.contains("NUL byte");
    if is_zip_slip {
        return Some(ScanVerdict::Malicious {
            threat_name: format!("ArchiveBombDetected: {reason}"),
            severity: ThreatSeverity::High,
            source: DetectionSource::Heuristic {
                score: 95,
                reasons: vec![format!("ArchiveBombDetected: {reason}")],
            },
        });
    }

    if reason.contains("entry count exceeds maximum allowed limit") {
        return None;
    }

    if is_structured_benign_container_ext(display_label) {
        return None;
    }

    Some(ScanVerdict::Malicious {
        threat_name: format!("ArchiveBombDetected: {reason}"),
        severity: ThreatSeverity::High,
        source: DetectionSource::Heuristic {
            score: 95,
            reasons: vec![format!("ArchiveBombDetected: {reason}")],
        },
    })
}

fn is_structured_benign_container_ext(label: &str) -> bool {
    let lower = label.to_ascii_lowercase();
    const STRUCTURED_EXTS: &[&str] = &[
        ".kra", ".ora", ".odt", ".ods", ".odp", ".odg", ".epub", ".docx", ".xlsx", ".pptx",
        ".dotx", ".dotm", ".xltx", ".xltm", ".potx", ".potm", ".jar", ".war", ".ear", ".jmod",
        ".vsix", ".nupkg", ".whl", ".xpi", ".crx",
    ];
    STRUCTURED_EXTS.iter().any(|ext| lower.ends_with(ext))
}

#[cfg(test)]
mod exclusion_tests {
    use super::*;

    #[test]
    fn path_exclusion_respects_directory_boundaries() {
        let exclusions = vec![
            r"C:\Dev\Projects".to_string(),
            r"D:\Tools\safe.exe".to_string(),
        ];

        assert!(is_path_excluded(Path::new(r"C:\Dev\Projects"), &exclusions));
        assert!(is_path_excluded(
            Path::new(r"C:\Dev\Projects\app\main.exe"),
            &exclusions
        ));
        assert!(is_path_excluded(
            Path::new(r"\\?\C:\Dev\Projects\sub.dll"),
            &exclusions
        ));
        assert!(is_path_excluded(
            Path::new(r"D:\Tools\safe.exe"),
            &exclusions
        ));

        // Sibling prefix must NOT match.
        assert!(!is_path_excluded(
            Path::new(r"C:\Dev\Projects2\evil.exe"),
            &exclusions
        ));
        assert!(!is_path_excluded(
            Path::new(r"D:\Tools\safe.exe.bat"),
            &exclusions
        ));
        assert!(!is_path_excluded(
            Path::new(r"C:\Users\alice\Downloads\file.exe"),
            &exclusions
        ));
    }

    #[cfg(windows)]
    #[test]
    fn path_exclusion_is_case_and_slash_insensitive_on_windows() {
        let exclusions = vec![r"C:\Dev\MyApp\".to_string()];
        assert!(is_path_excluded(
            Path::new("c:/dev/myapp/bin/test.exe"),
            &exclusions
        ));
    }
}
