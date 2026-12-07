// SPDX-License-Identifier: MPL-2.0
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::todo)
)]

//! Platform-independent scanning pipeline and encrypted quarantine engine
//! for Studio0808 Guard.
//!
//! Implemented incrementally across FC-03, FC-04, and FC-05:
//! - `hash_db` (FC-03): streaming SHA-256, RAM Bloom Filter + SQLite hash database,
//!   and Kill-Switch emergency whitelist.
//! - `pe_heuristics` (FC-03): safe static Windows PE parser and heuristic scoring engine.
//! - `yara_engine` (FC-04): pure-Rust YARA-X rule compiler, built-in zero-FP ruleset,
//!   and thread-safe scanner with per-file timeout enforcement.
//! - `unpacker` (FC-04): pure-memory anti-zip-bomb and anti-Zip-Slip ZIP archive inspector.
//! - `scanner` (FC-04): four-stage scan funnel, hot-swappable `EngineSnapshot`, and
//!   cancellable worker-pool directory scanner.
//! - `quarantine` (FC-05): ChaCha20-Poly1305 AEAD encrypted quarantine vault (`.s8q`),
//!   SQLite index (`quarantine_index.sqlite`), crash-safe quarantine/restore, and
//!   persistent local exclusions.
//! - `behavior_rules` (FC-10): cross-platform process & command-line behavioral
//!   detection engine with UTF-16LE Base64 PowerShell deobfuscation and LOLBins rules.
//! - `cloud` (FC-11): bridge from `s8guard-cloud::CloudReputationClient` to the Stage 3.4
//!   `CloudReputationProvider` hook.

pub mod behavior_rules;
mod builtin_yara_masked;
pub mod cloud;
pub mod document_inspect;
pub mod hash_db;
pub mod history_store;
pub mod pe_heuristics;
pub mod quarantine;
pub mod scan_cache;
pub mod scanner;
pub mod unpacker;
pub mod yara_engine;

pub use behavior_rules::{
    decode_powershell_encoded_command, decode_utf16le_base64, evaluate_process_spawn,
    evaluate_to_scan_verdict, format_alert_summary, truncate_utf8_safe, BehaviorEvaluation,
    BehaviorMatch, DecodedCommand, ProcessSpawnEvent, MAX_ALERT_DECODED_PREVIEW_BYTES,
    MAX_ALERT_SUMMARY_BYTES, MAX_ENCODED_COMMAND_B64_BYTES, RULE_BHV_001, RULE_BHV_002,
    RULE_BHV_003, RULE_BHV_004, RULE_BHV_005,
};

pub use cloud::cloud_verdict_to_scan_verdict;
pub use document_inspect::{
    inspect_7z_bytes, inspect_gzip_bytes, inspect_iso9660_bytes, inspect_lnk_bytes,
    inspect_ole2_macro_bytes, inspect_ooxml_member, inspect_pdf_bytes, inspect_tar_bytes,
    is_7z_magic, is_gzip_magic, is_iso9660_magic, is_lnk_magic, is_ole2_magic, is_pdf_magic,
    is_tar_magic, LNK_MAGIC, OLE2_MAGIC, SEVENZ_MAGIC,
};
pub use hash_db::{
    decode_hex, encode_hex, hash_bytes, hash_reader, hash_reader_counted,
    is_protected_never_malicious, parse_hash_line, BloomFilter, BloomStats, HashLookupOutcome,
    HashRecord, MaliciousHashMatch, Sha256Digest, SignatureHashStore, DEFAULT_FALSE_POSITIVE_RATE,
    EMPTY_FILE_SHA256, EMPTY_FILE_SHA256_HEX, HASH_READ_BUFFER_SIZE, MIN_BLOOM_ITEMS,
    PROTECTED_NEVER_MALICIOUS_SHA256,
};
pub use history_store::{ScanHistoryStore, MAX_SCAN_HISTORY_ROWS};
pub use pe_heuristics::{
    analyze_pe_bytes, classify_score, is_pe_magic, shannon_entropy, HeuristicClassification,
    HeuristicSensitivity, PeHeuristicReport, SectionSummary, HIGH_ENTROPY_THRESHOLD,
    IMAGE_SCN_CNT_CODE, IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_WRITE, MIN_ENTROPY_SAMPLE_BYTES,
};
pub use quarantine::{
    LocalExclusion, QuarantineConfig, QuarantinePruneStats, QuarantineVault,
    RestoreCollisionPolicy, RestoreOptions, RestoreResult, QUARANTINE_INDEX_FILENAME,
    S8Q_AUTH_TAG_LEN, S8Q_FILE_EXTENSION, S8Q_FORMAT_VERSION, S8Q_HEADER_LEN, S8Q_MAGIC,
    S8Q_MIN_FILE_LEN, S8Q_NONCE_LEN, VAULT_KEY_FILENAME,
};
pub use scan_cache::{CleanFileCache, MAX_CLEAN_CACHE_ENTRIES};
pub use scanner::{
    default_worker_threads, CloudReputationProvider, DirectoryScanOptions, DirectoryScanOutcome,
    EngineSnapshot, ScanEngine, ScanProgressEvent, MAX_DEFAULT_WORKER_THREADS,
};
pub use unpacker::{
    inspect_zip_bytes, is_zip_magic, validate_entry_name, ArchiveLimits, ArchiveTraversalAction,
    ExtractedEntry, UnpackSummary, DEFAULT_MAX_ARCHIVE_ENTRIES, DEFAULT_MAX_EXPANSION_RATIO,
    DEFAULT_MAX_OOXML_XML_ENTRY_BYTES, DEFAULT_MAX_SINGLE_ENTRY_BYTES,
    DEFAULT_RATIO_CHECK_MIN_BYTES, ZIP_LOCAL_HEADER_MAGIC,
};
pub use yara_engine::{
    builtin_yara_sources, YaraCompileReport, YaraEngine, YaraMatch, YaraRuleSource, YaraScanReport,
    YaraSourceError, BUILTIN_YARA_FILE_COUNT, DEFAULT_YARA_SCAN_TIMEOUT,
};
