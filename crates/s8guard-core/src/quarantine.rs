// SPDX-License-Identifier: MPL-2.0

//! ChaCha20-Poly1305 encrypted quarantine vault, SQLite index, crash-safe file
//! quarantine/restore workflow, and user-approved local exclusions store.
//!
//! # Cryptographic Envelope (`.s8q`)
//! Each quarantined payload is stored under `<vault_dir>/<uuid>.s8q` (stripping
//! any original executable extension such as `.exe`/`.dll`/`.bat`) using the
//! following versioned binary format:
//! - Bytes `0..4`: Magic `b"S8QV"`
//! - Byte `4`: Format version (`1u8`)
//! - Bytes `5..17`: Fresh 96-bit random Nonce generated from `OsRng`
//! - Bytes `17..`: `ChaCha20Poly1305` ciphertext followed by 16-byte Poly1305 tag
//!
//! The AEAD Additional Authenticated Data (AAD) binds `b"S8QV" || version || uuid`
//! (21 bytes), preventing cross-entry `.s8q` file swapping as well as header or
//! ciphertext tampering.
//!
//! # Crash-Safety & Anti-LPE
//! - `s8guard-core` enforces `#![forbid(unsafe_code)]`; all OS-level deletion
//!   and restore operations are delegated to [`PlatformSecurity`].
//! - [`QuarantineVault::quarantine_file`] first reads the target safely via
//!   `pal.open_safe_readonly`, seals and `sync_all()`s `<uuid>.s8q` to disk, and
//!   persists the SQLite index entry *before* calling `pal.safe_extract_and_delete`.
//!   If removing the original file fails for any reason (e.g., locked file,
//!   hard-link refusal, or TOCTOU reparse-point swap), the `.s8q` file and SQLite
//!   index row are automatically rolled back.

use std::collections::HashSet;
use std::ffi::OsString;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::{Mutex, RwLock};

use chacha20poly1305::aead::{Aead, KeyInit, OsRng, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use chrono::{DateTime, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use s8guard_pal::PlatformSecurity;
use s8guard_types::{
    AppConfig, QuarantineEntry, S8Error, ThreatSeverity, DEFAULT_MAX_FILE_SIZE_MB,
    MAX_ALLOWED_FILE_SIZE_MB,
};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::hash_db::{decode_hex, hash_bytes, HASH_READ_BUFFER_SIZE};

/// Four-byte magic prefix identifying an encrypted Studio0808 Guard quarantine file.
pub const S8Q_MAGIC: [u8; 4] = *b"S8QV";

/// Current binary format version for `.s8q` quarantine envelopes.
pub const S8Q_FORMAT_VERSION: u8 = 1;

/// Length in bytes of the random ChaCha20-Poly1305 nonce.
pub const S8Q_NONCE_LEN: usize = 12;

/// Total byte length of the `.s8q` header (`magic` + `version` + `nonce`).
pub const S8Q_HEADER_LEN: usize = S8Q_MAGIC.len() + 1 + S8Q_NONCE_LEN;

/// Length in bytes of the Poly1305 authentication tag appended to ciphertext.
pub const S8Q_AUTH_TAG_LEN: usize = 16;

/// Minimum valid byte length of an `.s8q` file (header + 16-byte tag for empty plaintext).
pub const S8Q_MIN_FILE_LEN: usize = S8Q_HEADER_LEN + S8Q_AUTH_TAG_LEN;

/// File extension used for all encrypted vault blobs (original extensions are stripped).
pub const S8Q_FILE_EXTENSION: &str = "s8q";

/// Filename of the SQLite index database inside the vault directory.
pub const QUARANTINE_INDEX_FILENAME: &str = "quarantine_index.sqlite";

/// Filename of the 256-bit vault master key file inside the vault directory.
pub const VAULT_KEY_FILENAME: &str = "vault.key";

const KEY_FILE_MAGIC: [u8; 4] = *b"S8QK";
const KEY_FILE_VERSION: u8 = 1;
const KEY_BYTES_LEN: usize = 32;
const KEY_FILE_LEN: usize = KEY_FILE_MAGIC.len() + 1 + KEY_BYTES_LEN;

/// Length of the AAD bound into ChaCha20-Poly1305 (`S8QV` + version + 16-byte UUID).
const AAD_LEN: usize = S8Q_MAGIC.len() + 1 + 16;

/// Upper bound on safe-rename collision retries (`file.restored.2.ext` .. `.100.ext`).
const MAX_SAFE_RENAME_ATTEMPTS: usize = 100;

const SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS quarantine_entries (
    id TEXT PRIMARY KEY,
    original_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    threat_name TEXT NOT NULL,
    severity INTEGER NOT NULL,
    original_size_bytes INTEGER NOT NULL,
    quarantined_at_utc TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_quarantine_entries_time
    ON quarantine_entries (quarantined_at_utc DESC);

CREATE TABLE IF NOT EXISTS local_exclusions (
    sha256 TEXT PRIMARY KEY,
    reason TEXT NOT NULL,
    original_path TEXT,
    added_at_utc TEXT NOT NULL
);
";

/// Configuration for [`QuarantineVault`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuarantineConfig {
    /// Maximum single-file size in MiB eligible for quarantine and decryption.
    /// Defaults to [`DEFAULT_MAX_FILE_SIZE_MB`] (256 MiB) per Red Line 3.
    pub max_file_size_mb: u64,
}

impl Default for QuarantineConfig {
    fn default() -> Self {
        Self {
            max_file_size_mb: DEFAULT_MAX_FILE_SIZE_MB,
        }
    }
}

impl From<&AppConfig> for QuarantineConfig {
    fn from(config: &AppConfig) -> Self {
        Self {
            max_file_size_mb: config.max_file_size_mb,
        }
    }
}

impl QuarantineConfig {
    /// Validates configuration bounds and returns the maximum file size in bytes.
    pub fn max_file_size_bytes(&self) -> Result<u64, S8Error> {
        if self.max_file_size_mb == 0 || self.max_file_size_mb > MAX_ALLOWED_FILE_SIZE_MB {
            return Err(S8Error::InvalidConfig(format!(
                "quarantine max_file_size_mb must be between 1 and {MAX_ALLOWED_FILE_SIZE_MB}, got {}",
                self.max_file_size_mb
            )));
        }
        self.max_file_size_mb
            .checked_mul(1024 * 1024)
            .ok_or_else(|| S8Error::InvalidConfig("quarantine max_file_size_mb overflow".into()))
    }
}

/// Strategy when restoring a quarantined file and a file already exists at the destination path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RestoreCollisionPolicy {
    /// Strict anti-LPE default: refuse to overwrite any existing file at the destination path.
    #[default]
    RefuseOverwrite,
    /// Restore alongside the existing file using a safe non-colliding name such as
    /// `file.restored.exe` (never overwriting any existing file).
    SafeRename,
}

/// Options controlling [`QuarantineVault::restore_file`].
#[derive(Debug, Clone, Default)]
pub struct RestoreOptions {
    /// Optional custom destination path. When `None`, restores to `entry.original_path`.
    pub destination: Option<PathBuf>,
    /// Policy when a file already exists at the destination path.
    /// Defaults to [`RestoreCollisionPolicy::RefuseOverwrite`].
    pub collision_policy: RestoreCollisionPolicy,
    /// When `true`, records the restored file's SHA-256 in the vault's Local Exclusions
    /// table so future scans will not immediately re-quarantine a confirmed false positive.
    pub add_to_local_exclusions: bool,
    /// Optional human-readable reason recorded when `add_to_local_exclusions` is `true`.
    pub exclusion_reason: Option<String>,
}

impl RestoreOptions {
    /// Configures a custom safe restore destination path.
    #[must_use]
    pub fn with_destination(mut self, destination: impl Into<PathBuf>) -> Self {
        self.destination = Some(destination.into());
        self
    }

    /// Configures the collision policy for existing destination files.
    #[must_use]
    pub const fn with_collision_policy(mut self, policy: RestoreCollisionPolicy) -> Self {
        self.collision_policy = policy;
        self
    }

    /// Enables adding the restored file's SHA-256 to Local Exclusions upon successful restore.
    #[must_use]
    pub fn with_local_exclusion(mut self, reason: impl Into<String>) -> Self {
        self.add_to_local_exclusions = true;
        self.exclusion_reason = Some(reason.into());
        self
    }
}

/// Summary of entries removed during automatic quarantine retention pruning (`v1.6.0`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct QuarantinePruneStats {
    /// Number of expired or over-quota vault entries permanently deleted.
    pub removed_count: u64,
    /// Total original bytes reclaimed by deleting those entries.
    pub reclaimed_bytes: u64,
}

/// Result returned when [`QuarantineVault::restore_file`] succeeds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreResult {
    /// Original IPC-compatible quarantine metadata entry that was restored.
    pub entry: QuarantineEntry,
    /// Actual filesystem path where the verified plaintext file was written.
    pub restored_path: PathBuf,
    /// Whether the file's SHA-256 digest was added to the Local Exclusions store.
    pub added_to_exclusions: bool,
}

/// User-approved local exclusion entry persisted in the quarantine SQLite database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalExclusion {
    /// Lowercase 64-character hex SHA-256 digest of the excluded file.
    pub sha256: String,
    /// Human-readable reason for the exclusion.
    pub reason: String,
    /// Optional original path associated with the excluded file.
    pub original_path: Option<PathBuf>,
    /// UTC timestamp when the exclusion was added or updated.
    pub added_at: DateTime<Utc>,
}

/// 256-bit vault master key automatically zeroized on drop and redacted in `Debug`.
struct MasterKey(Zeroizing<[u8; KEY_BYTES_LEN]>);

impl MasterKey {
    fn new(raw: [u8; KEY_BYTES_LEN]) -> Self {
        Self(Zeroizing::new(raw))
    }

    fn as_bytes(&self) -> &[u8; KEY_BYTES_LEN] {
        &self.0
    }
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey([REDACTED])")
    }
}

/// Thread-safe (`Send + Sync`) encrypted quarantine vault backed by ChaCha20-Poly1305
/// `.s8q` envelopes and a WAL-mode SQLite index (`quarantine_index.sqlite`).
///
/// Lock acquisition order (never inverted, preventing deadlocks):
/// `conn` -> `exclusions_cache`.
pub struct QuarantineVault {
    vault_dir: PathBuf,
    master_key: MasterKey,
    max_file_size_bytes: u64,
    conn: Mutex<Connection>,
    exclusions_cache: RwLock<HashSet<[u8; 32]>>,
}

impl fmt::Debug for QuarantineVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuarantineVault")
            .field("vault_dir", &self.vault_dir)
            .field("master_key", &self.master_key)
            .field("max_file_size_bytes", &self.max_file_size_bytes)
            .finish_non_exhaustive()
    }
}

impl QuarantineVault {
    /// Opens or initializes a [`QuarantineVault`] at `vault_dir` with default limits
    /// (`max_file_size_mb = 256`).
    pub fn open(vault_dir: &Path) -> Result<Self, S8Error> {
        Self::open_with_config(vault_dir, QuarantineConfig::default())
    }

    /// Opens or initializes a [`QuarantineVault`] at `vault_dir` with explicit [`QuarantineConfig`].
    pub fn open_with_config(vault_dir: &Path, config: QuarantineConfig) -> Result<Self, S8Error> {
        let max_file_size_bytes = config.max_file_size_bytes()?;

        let resolved_vault_dir = absolutize_without_following(vault_dir)?;
        ensure_no_reparse_ancestors(&resolved_vault_dir)?;

        fs::create_dir_all(&resolved_vault_dir)?;
        ensure_not_reparse_dir(&resolved_vault_dir)?;

        let key_path = resolved_vault_dir.join(VAULT_KEY_FILENAME);
        let master_key = load_or_create_master_key(&key_path)?;

        let db_path = resolved_vault_dir.join(QUARANTINE_INDEX_FILENAME);
        ensure_path_not_reparse_if_exists(&db_path)?;

        let conn = Connection::open(&db_path).map_err(map_sqlite_err)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA busy_timeout = 5000;
             PRAGMA temp_store = MEMORY;",
        )
        .map_err(map_sqlite_err)?;
        conn.execute_batch(SCHEMA_SQL).map_err(map_sqlite_err)?;

        let exclusions_cache = load_exclusions_cache(&conn)?;

        Ok(Self {
            vault_dir: resolved_vault_dir,
            master_key,
            max_file_size_bytes,
            conn: Mutex::new(conn),
            exclusions_cache: RwLock::new(exclusions_cache),
        })
    }

    /// Returns the root directory of this quarantine vault.
    #[must_use]
    pub fn vault_dir(&self) -> &Path {
        &self.vault_dir
    }

    /// Returns the configured maximum single-file size in bytes.
    #[must_use]
    pub const fn max_file_size_bytes(&self) -> u64 {
        self.max_file_size_bytes
    }

    /// Computes the on-disk `.s8q` envelope path for a quarantine entry UUID.
    #[must_use]
    pub fn vault_file_path(&self, id: Uuid) -> PathBuf {
        self.vault_dir.join(format!("{id}.{S8Q_FILE_EXTENSION}"))
    }

    /// Quarantines `target_path` in a crash-safe, anti-LPE sequence:
    ///
    /// 1. Rejects any symlink / NTFS reparse point via `pal.is_reparse_or_symlink`.
    /// 2. Safely opens and streams the file bounded by `max_file_size_mb` via
    ///    `pal.open_safe_readonly` (releasing the handle immediately afterward).
    /// 3. Encrypts with `ChaCha20Poly1305` using a fresh 96-bit `OsRng` nonce and
    ///    entry-UUID AAD, writes `<vault_dir>/<uuid>.s8q`, and calls `sync_all()`.
    /// 4. Persists the index record in `quarantine_index.sqlite`.
    /// 5. Removes the original file via `pal.safe_extract_and_delete(target_path)`.
    ///    If deletion fails, automatically rolls back both the SQLite record and
    ///    the `.s8q` vault file so no orphaned state remains and no user data is lost.
    pub fn quarantine_file(
        &self,
        pal: &dyn PlatformSecurity,
        target_path: &Path,
        threat_name: &str,
        severity: ThreatSeverity,
    ) -> Result<QuarantineEntry, S8Error> {
        let trimmed_threat = threat_name.trim();
        if trimmed_threat.is_empty() {
            return Err(S8Error::InvalidConfig(
                "threat_name must not be empty when quarantining a file".to_string(),
            ));
        }

        // Step 1: Reject reparse points / symlinks before touching the file.
        if pal.is_reparse_or_symlink(target_path)? {
            return Err(S8Error::ReparsePointBlocked {
                path: target_path.to_path_buf(),
            });
        }

        let stored_original_path = absolutize_without_following(target_path)?;
        let stored_original_path_str = path_to_utf8(&stored_original_path)?.to_string();

        // Step 2: Safely read the file bounded by max_file_size_bytes, then drop
        // the read handle before later invoking `safe_extract_and_delete`.
        let (plaintext, sha256_hex) = {
            let file = pal.open_safe_readonly(target_path)?;
            read_and_hash_bounded(file, self.max_file_size_bytes)?
        };

        let id = Uuid::new_v4();
        let quarantined_at = Utc::now();
        let mut entry = QuarantineEntry {
            id,
            original_path: stored_original_path,
            sha256: sha256_hex,
            threat_name: trimmed_threat.to_string(),
            quarantined_at,
            original_size_bytes: plaintext.len() as u64,
        };

        // Step 3: Encrypt and durably persist `<uuid>.s8q` (`sync_all`) before
        // removing the original file.
        let s8q_path = self.vault_file_path(id);
        ensure_not_reparse_dir(&self.vault_dir)?;
        let envelope = seal_s8q_envelope(&self.master_key, &id, &plaintext)?;
        write_new_file_synced(&s8q_path, &envelope)?;

        // Step 4: Persist metadata in SQLite. Roll back `.s8q` if DB write fails.
        if let Err(db_err) = self.insert_entry_row(&entry, &stored_original_path_str, severity) {
            let _ = remove_regular_file_if_exists(&s8q_path);
            return Err(db_err);
        }

        // Step 5: Atomically delete the original file via the platform layer.
        // If deletion fails, roll back both SQLite row and `.s8q` envelope.
        let deleted_bytes = match pal.safe_extract_and_delete(target_path) {
            Ok(bytes) => Zeroizing::new(bytes),
            Err(delete_err) => {
                let _ = self.delete_entry_row(id);
                let _ = remove_regular_file_if_exists(&s8q_path);
                return Err(delete_err);
            }
        };

        // TOCTOU fidelity guard: if a concurrent process modified the target file
        // between `open_safe_readonly` and `safe_extract_and_delete`, refresh the
        // sealed `.s8q` envelope and SQLite record using the exact deleted bytes
        // (provided they still fit within `max_file_size_bytes`).
        let deleted_sha256 = hash_bytes(&deleted_bytes).to_hex();
        if deleted_sha256 != entry.sha256
            && (deleted_bytes.len() as u64) <= self.max_file_size_bytes
        {
            let refreshed_envelope = seal_s8q_envelope(&self.master_key, &id, &deleted_bytes)?;
            let tmp_path = self
                .vault_dir
                .join(format!("{id}.{S8Q_FILE_EXTENSION}.tmp"));
            if write_new_file_synced(&tmp_path, &refreshed_envelope).is_ok() {
                if fs::rename(&tmp_path, &s8q_path).is_ok() {
                    let updated_size = deleted_bytes.len() as u64;
                    if self
                        .update_entry_hash_and_size(id, &deleted_sha256, updated_size)
                        .is_ok()
                    {
                        entry.sha256 = deleted_sha256;
                        entry.original_size_bytes = updated_size;
                    }
                } else {
                    let _ = remove_regular_file_if_exists(&tmp_path);
                }
            }
        }

        // `plaintext` and `deleted_bytes` are wrapped in `Zeroizing` and wiped on drop.
        drop(plaintext);
        drop(deleted_bytes);

        Ok(entry)
    }

    /// Decrypts, authenticates, and safely restores a quarantined file via
    /// `pal.safe_restore_file`.
    ///
    /// - Rejects any tampered, truncated, wrong-version, or swapped `.s8q` file with
    ///   [`S8Error::SignatureInvalid`] before touching the destination filesystem.
    /// - Preserves the `.s8q` file and SQLite entry intact if decryption or
    ///   `pal.safe_restore_file` fails (e.g., destination already exists or parent
    ///   was replaced with an NTFS Junction / symlink).
    /// - Upon success, removes the `.s8q` blob and SQLite index record and optionally
    ///   adds the file's SHA-256 to Local Exclusions.
    pub fn restore_file(
        &self,
        pal: &dyn PlatformSecurity,
        id: Uuid,
        options: RestoreOptions,
    ) -> Result<RestoreResult, S8Error> {
        let entry = self
            .get_entry(id)?
            .ok_or_else(|| S8Error::Engine(format!("quarantine entry not found: {id}")))?;

        let s8q_path = self.vault_file_path(id);
        let plaintext = self.decrypt_and_verify_entry(&entry, &s8q_path)?;

        let base_dest = options
            .destination
            .unwrap_or_else(|| entry.original_path.clone());

        let restored_path =
            restore_with_collision_policy(pal, &base_dest, &plaintext, options.collision_policy)?;

        drop(plaintext);

        // Atomically record optional Local Exclusion and remove the quarantine index row.
        let exclusion_reason = options
            .exclusion_reason
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Restored from quarantine by user");

        self.finalize_restore_in_db(
            &entry,
            options.add_to_local_exclusions,
            exclusion_reason,
            &restored_path,
        )?;

        // Remove the encrypted `.s8q` file after DB commit.
        remove_regular_file_if_exists(&s8q_path)?;

        Ok(RestoreResult {
            entry,
            restored_path,
            added_to_exclusions: options.add_to_local_exclusions,
        })
    }

    /// Permanently destroys a quarantined entry, deleting both its encrypted `.s8q`
    /// file and its SQLite index record.
    pub fn delete_entry(&self, id: Uuid) -> Result<QuarantineEntry, S8Error> {
        let entry = self
            .get_entry(id)?
            .ok_or_else(|| S8Error::Engine(format!("quarantine entry not found: {id}")))?;

        let s8q_path = self.vault_file_path(id);
        remove_regular_file_if_exists(&s8q_path)?;
        self.delete_entry_row(id)?;

        Ok(entry)
    }

    /// Verifies the AEAD authentication tag, UUID AAD binding, and SHA-256 digest of
    /// a quarantined `.s8q` file without writing plaintext to disk.
    pub fn verify_entry_integrity(&self, id: Uuid) -> Result<(), S8Error> {
        let entry = self
            .get_entry(id)?
            .ok_or_else(|| S8Error::Engine(format!("quarantine entry not found: {id}")))?;
        let s8q_path = self.vault_file_path(id);
        let plaintext = self.decrypt_and_verify_entry(&entry, &s8q_path)?;
        drop(plaintext);
        Ok(())
    }

    /// Returns all currently quarantined entries, ordered newest-first.
    pub fn list_entries(&self) -> Result<Vec<QuarantineEntry>, S8Error> {
        let conn = self.conn.lock().map_err(|_| lock_poisoned_err())?;
        let mut stmt = conn
            .prepare(
                "SELECT id, original_path, sha256, threat_name, original_size_bytes, quarantined_at_utc
                 FROM quarantine_entries
                 ORDER BY quarantined_at_utc DESC",
            )
            .map_err(map_sqlite_err)?;

        let rows = stmt
            .query_map([], |row| {
                let id_str: String = row.get(0)?;
                let original_path: String = row.get(1)?;
                let sha256: String = row.get(2)?;
                let threat_name: String = row.get(3)?;
                let original_size_raw: i64 = row.get(4)?;
                let quarantined_at_str: String = row.get(5)?;
                Ok((
                    id_str,
                    original_path,
                    sha256,
                    threat_name,
                    original_size_raw,
                    quarantined_at_str,
                ))
            })
            .map_err(map_sqlite_err)?;

        let mut entries = Vec::new();
        for row_res in rows {
            let (id_str, original_path, sha256, threat_name, original_size_raw, quarantined_at_str) =
                row_res.map_err(map_sqlite_err)?;
            entries.push(decode_entry_row(
                &id_str,
                original_path,
                sha256,
                threat_name,
                original_size_raw,
                &quarantined_at_str,
            )?);
        }

        Ok(entries)
    }

    /// Fetches a single [`QuarantineEntry`] by UUID, returning `Ok(None)` if absent.
    pub fn get_entry(&self, id: Uuid) -> Result<Option<QuarantineEntry>, S8Error> {
        let conn = self.conn.lock().map_err(|_| lock_poisoned_err())?;
        let row: Option<(String, String, String, String, i64, String)> = conn
            .query_row(
                "SELECT id, original_path, sha256, threat_name, original_size_bytes, quarantined_at_utc
                 FROM quarantine_entries
                 WHERE id = ?1",
                params![id.to_string()],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                    ))
                },
            )
            .optional()
            .map_err(map_sqlite_err)?;

        match row {
            Some((
                id_str,
                original_path,
                sha256,
                threat_name,
                original_size_raw,
                quarantined_at_str,
            )) => Ok(Some(decode_entry_row(
                &id_str,
                original_path,
                sha256,
                threat_name,
                original_size_raw,
                &quarantined_at_str,
            )?)),
            None => Ok(None),
        }
    }

    /// Fetches the persisted [`ThreatSeverity`] associated with a quarantine entry UUID.
    pub fn get_entry_severity(&self, id: Uuid) -> Result<Option<ThreatSeverity>, S8Error> {
        let conn = self.conn.lock().map_err(|_| lock_poisoned_err())?;
        let raw: Option<i64> = conn
            .query_row(
                "SELECT severity FROM quarantine_entries WHERE id = ?1",
                params![id.to_string()],
                |row| row.get(0),
            )
            .optional()
            .map_err(map_sqlite_err)?;

        match raw {
            Some(code) => Ok(Some(decode_severity(code)?)),
            None => Ok(None),
        }
    }

    /// Returns the total number of active entries in the quarantine index.
    pub fn count_entries(&self) -> Result<u64, S8Error> {
        let conn = self.conn.lock().map_err(|_| lock_poisoned_err())?;
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM quarantine_entries", [], |row| {
                row.get(0)
            })
            .map_err(map_sqlite_err)?;
        u64::try_from(count)
            .map_err(|_| S8Error::Database("negative quarantine entry count".into()))
    }

    /// Adds or updates a SHA-256 digest in the Local Exclusions store.
    pub fn add_local_exclusion(
        &self,
        sha256_hex: &str,
        reason: &str,
        original_path: Option<&Path>,
    ) -> Result<LocalExclusion, S8Error> {
        let digest = decode_hex(sha256_hex)?;
        let normalized_hex = sha256_hex.trim().to_ascii_lowercase();
        let trimmed_reason = reason.trim();
        if trimmed_reason.is_empty() {
            return Err(S8Error::InvalidConfig(
                "local exclusion reason must not be empty".to_string(),
            ));
        }

        let original_path_str = match original_path {
            Some(p) => Some(path_to_utf8(p)?.to_string()),
            None => None,
        };
        let added_at = Utc::now();
        let added_at_str = added_at.to_rfc3339();

        let conn = self.conn.lock().map_err(|_| lock_poisoned_err())?;
        conn.execute(
            "INSERT INTO local_exclusions (sha256, reason, original_path, added_at_utc)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(sha256) DO UPDATE SET
                 reason = excluded.reason,
                 original_path = COALESCE(excluded.original_path, local_exclusions.original_path),
                 added_at_utc = excluded.added_at_utc",
            params![
                normalized_hex,
                trimmed_reason,
                original_path_str,
                added_at_str
            ],
        )
        .map_err(map_sqlite_err)?;

        let mut cache = self
            .exclusions_cache
            .write()
            .map_err(|_| lock_poisoned_err())?;
        cache.insert(digest);

        Ok(LocalExclusion {
            sha256: normalized_hex,
            reason: trimmed_reason.to_string(),
            original_path: original_path.map(Path::to_path_buf),
            added_at,
        })
    }

    /// Enforces retention age (`max_days`, `0` = unlimited) and cumulative disk quota
    /// (`max_size_mb`, `0` = unlimited), deleting the oldest entries first via
    /// [`Self::delete_entry`].
    pub fn prune_by_retention(
        &self,
        max_days: u16,
        max_size_mb: u64,
    ) -> Result<QuarantinePruneStats, S8Error> {
        if max_days == 0 && max_size_mb == 0 {
            return Ok(QuarantinePruneStats::default());
        }

        let mut entries = self.list_entries()?;
        entries.reverse();

        let mut stats = QuarantinePruneStats::default();
        let cutoff = if max_days > 0 {
            Some(Utc::now() - chrono::Duration::days(i64::from(max_days)))
        } else {
            None
        };

        let mut survivors = Vec::with_capacity(entries.len());
        for entry in entries {
            let expired = cutoff.is_some_and(|c| entry.quarantined_at < c);
            if expired {
                if self.delete_entry(entry.id).is_ok() {
                    stats.removed_count = stats.removed_count.saturating_add(1);
                    stats.reclaimed_bytes = stats
                        .reclaimed_bytes
                        .saturating_add(entry.original_size_bytes);
                }
            } else {
                survivors.push(entry);
            }
        }

        if max_size_mb > 0 {
            let max_bytes = max_size_mb.saturating_mul(1024 * 1024);
            let mut total_bytes: u64 = survivors
                .iter()
                .fold(0u64, |acc, e| acc.saturating_add(e.original_size_bytes));
            for entry in survivors {
                if total_bytes <= max_bytes {
                    break;
                }
                if self.delete_entry(entry.id).is_ok() {
                    total_bytes = total_bytes.saturating_sub(entry.original_size_bytes);
                    stats.removed_count = stats.removed_count.saturating_add(1);
                    stats.reclaimed_bytes = stats
                        .reclaimed_bytes
                        .saturating_add(entry.original_size_bytes);
                }
            }
        }

        Ok(stats)
    }

    /// Removes a SHA-256 digest from the Local Exclusions store.
    /// Returns `Ok(true)` if an exclusion existed and was removed.
    pub fn remove_local_exclusion(&self, sha256_hex: &str) -> Result<bool, S8Error> {
        let digest = decode_hex(sha256_hex)?;
        let normalized_hex = sha256_hex.trim().to_ascii_lowercase();

        let conn = self.conn.lock().map_err(|_| lock_poisoned_err())?;
        let deleted = conn
            .execute(
                "DELETE FROM local_exclusions WHERE sha256 = ?1",
                params![normalized_hex],
            )
            .map_err(map_sqlite_err)?;

        let mut cache = self
            .exclusions_cache
            .write()
            .map_err(|_| lock_poisoned_err())?;
        cache.remove(&digest);

        Ok(deleted > 0)
    }

    /// Fast O(1) in-memory check for whether a hex SHA-256 digest is locally excluded.
    pub fn is_locally_excluded(&self, sha256_hex: &str) -> Result<bool, S8Error> {
        let digest = decode_hex(sha256_hex)?;
        self.is_digest_locally_excluded(&digest)
    }

    /// Fast O(1) zero-allocation check for whether a 32-byte SHA-256 digest is locally excluded.
    pub fn is_digest_locally_excluded(&self, sha256: &[u8; 32]) -> Result<bool, S8Error> {
        let cache = self
            .exclusions_cache
            .read()
            .map_err(|_| lock_poisoned_err())?;
        Ok(cache.contains(sha256))
    }

    /// Returns all persisted Local Exclusions, ordered newest-first.
    pub fn list_local_exclusions(&self) -> Result<Vec<LocalExclusion>, S8Error> {
        let conn = self.conn.lock().map_err(|_| lock_poisoned_err())?;
        let mut stmt = conn
            .prepare(
                "SELECT sha256, reason, original_path, added_at_utc
                 FROM local_exclusions
                 ORDER BY added_at_utc DESC",
            )
            .map_err(map_sqlite_err)?;

        let rows = stmt
            .query_map([], |row| {
                let sha256: String = row.get(0)?;
                let reason: String = row.get(1)?;
                let original_path: Option<String> = row.get(2)?;
                let added_at_str: String = row.get(3)?;
                Ok((sha256, reason, original_path, added_at_str))
            })
            .map_err(map_sqlite_err)?;

        let mut exclusions = Vec::new();
        for row_res in rows {
            let (sha256, reason, original_path, added_at_str) = row_res.map_err(map_sqlite_err)?;
            let added_at = parse_rfc3339_utc(&added_at_str)?;
            exclusions.push(LocalExclusion {
                sha256,
                reason,
                original_path: original_path.map(PathBuf::from),
                added_at,
            });
        }

        Ok(exclusions)
    }

    fn decrypt_and_verify_entry(
        &self,
        entry: &QuarantineEntry,
        s8q_path: &Path,
    ) -> Result<Zeroizing<Vec<u8>>, S8Error> {
        ensure_not_reparse_dir(&self.vault_dir)?;
        ensure_path_not_reparse_if_exists(s8q_path)?;

        let max_envelope_bytes = self
            .max_file_size_bytes
            .saturating_add(S8Q_MIN_FILE_LEN as u64);

        let file = File::open(s8q_path)?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(S8Error::SignatureInvalid {
                reason: format!("vault entry is not a regular file: {}", s8q_path.display()),
            });
        }
        if meta.len() > max_envelope_bytes {
            return Err(S8Error::FileTooLarge {
                size_bytes: meta.len(),
                max_bytes: max_envelope_bytes,
            });
        }

        let mut envelope = Vec::with_capacity(
            usize::try_from(meta.len().min(HASH_READ_BUFFER_SIZE as u64))
                .unwrap_or(HASH_READ_BUFFER_SIZE),
        );
        let mut bounded = file.take(max_envelope_bytes.saturating_add(1));
        bounded.read_to_end(&mut envelope)?;
        if (envelope.len() as u64) > max_envelope_bytes {
            return Err(S8Error::FileTooLarge {
                size_bytes: envelope.len() as u64,
                max_bytes: max_envelope_bytes,
            });
        }

        let plaintext = open_s8q_envelope(&self.master_key, &entry.id, &envelope)?;

        // Defense-in-depth: also verify the decrypted plaintext matches the indexed SHA-256.
        let actual_sha256 = hash_bytes(&plaintext).to_hex();
        if actual_sha256 != entry.sha256 {
            return Err(S8Error::SignatureInvalid {
                reason: format!(
                    "decrypted payload SHA-256 mismatch for quarantine entry {}",
                    entry.id
                ),
            });
        }

        Ok(plaintext)
    }

    fn insert_entry_row(
        &self,
        entry: &QuarantineEntry,
        original_path_str: &str,
        severity: ThreatSeverity,
    ) -> Result<(), S8Error> {
        let size_i64 = i64::try_from(entry.original_size_bytes).map_err(|_| {
            S8Error::Database("original_size_bytes exceeds SQLite integer range".to_string())
        })?;
        let conn = self.conn.lock().map_err(|_| lock_poisoned_err())?;
        conn.execute(
            "INSERT INTO quarantine_entries
             (id, original_path, sha256, threat_name, severity, original_size_bytes, quarantined_at_utc)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                entry.id.to_string(),
                original_path_str,
                entry.sha256,
                entry.threat_name,
                encode_severity(severity),
                size_i64,
                entry.quarantined_at.to_rfc3339(),
            ],
        )
        .map_err(map_sqlite_err)?;
        Ok(())
    }

    fn update_entry_hash_and_size(
        &self,
        id: Uuid,
        sha256: &str,
        original_size_bytes: u64,
    ) -> Result<(), S8Error> {
        let size_i64 = i64::try_from(original_size_bytes).map_err(|_| {
            S8Error::Database("original_size_bytes exceeds SQLite integer range".to_string())
        })?;
        let conn = self.conn.lock().map_err(|_| lock_poisoned_err())?;
        conn.execute(
            "UPDATE quarantine_entries SET sha256 = ?1, original_size_bytes = ?2 WHERE id = ?3",
            params![sha256, size_i64, id.to_string()],
        )
        .map_err(map_sqlite_err)?;
        Ok(())
    }

    fn delete_entry_row(&self, id: Uuid) -> Result<(), S8Error> {
        let conn = self.conn.lock().map_err(|_| lock_poisoned_err())?;
        conn.execute(
            "DELETE FROM quarantine_entries WHERE id = ?1",
            params![id.to_string()],
        )
        .map_err(map_sqlite_err)?;
        Ok(())
    }

    fn finalize_restore_in_db(
        &self,
        entry: &QuarantineEntry,
        add_exclusion: bool,
        exclusion_reason: &str,
        restored_path: &Path,
    ) -> Result<(), S8Error> {
        let digest = if add_exclusion {
            Some(decode_hex(&entry.sha256)?)
        } else {
            None
        };
        let normalized_hex = entry.sha256.trim().to_ascii_lowercase();
        let restored_path_str = path_to_utf8(restored_path).ok().map(str::to_string);
        let added_at_str = Utc::now().to_rfc3339();

        let mut conn = self.conn.lock().map_err(|_| lock_poisoned_err())?;
        let tx = conn.transaction().map_err(map_sqlite_err)?;

        if add_exclusion {
            tx.execute(
                "INSERT INTO local_exclusions (sha256, reason, original_path, added_at_utc)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(sha256) DO UPDATE SET
                     reason = excluded.reason,
                     original_path = COALESCE(excluded.original_path, local_exclusions.original_path),
                     added_at_utc = excluded.added_at_utc",
                params![
                    normalized_hex,
                    exclusion_reason,
                    restored_path_str,
                    added_at_str
                ],
            )
            .map_err(map_sqlite_err)?;
        }

        tx.execute(
            "DELETE FROM quarantine_entries WHERE id = ?1",
            params![entry.id.to_string()],
        )
        .map_err(map_sqlite_err)?;

        tx.commit().map_err(map_sqlite_err)?;

        if let Some(digest_bytes) = digest {
            let mut cache = self
                .exclusions_cache
                .write()
                .map_err(|_| lock_poisoned_err())?;
            cache.insert(digest_bytes);
        }

        Ok(())
    }
}

/// Builds the 21-byte AAD binding magic, format version, and quarantine entry UUID.
fn build_aad(version: u8, id: &Uuid) -> [u8; AAD_LEN] {
    let mut aad = [0u8; AAD_LEN];
    aad[..4].copy_from_slice(&S8Q_MAGIC);
    aad[4] = version;
    aad[5..].copy_from_slice(id.as_bytes());
    aad
}

/// Encrypts `plaintext` into a versioned `.s8q` binary envelope with a fresh random
/// 96-bit nonce and UUID-bound AAD.
fn seal_s8q_envelope(
    master_key: &MasterKey,
    id: &Uuid,
    plaintext: &[u8],
) -> Result<Vec<u8>, S8Error> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(master_key.as_bytes()));
    let mut nonce_bytes = [0u8; S8Q_NONCE_LEN];
    chacha20poly1305::aead::rand_core::RngCore::fill_bytes(&mut OsRng, &mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let aad = build_aad(S8Q_FORMAT_VERSION, id);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| S8Error::Engine("ChaCha20-Poly1305 encryption failed".to_string()))?;

    let mut out = Vec::with_capacity(S8Q_HEADER_LEN.saturating_add(ciphertext.len()));
    out.extend_from_slice(&S8Q_MAGIC);
    out.push(S8Q_FORMAT_VERSION);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Parses and authenticates an `.s8q` binary envelope, returning zeroizing plaintext bytes.
fn open_s8q_envelope(
    master_key: &MasterKey,
    id: &Uuid,
    envelope: &[u8],
) -> Result<Zeroizing<Vec<u8>>, S8Error> {
    if envelope.len() < S8Q_MIN_FILE_LEN {
        return Err(S8Error::SignatureInvalid {
            reason: format!(
                "quarantine file is truncated ({} bytes, minimum {S8Q_MIN_FILE_LEN})",
                envelope.len()
            ),
        });
    }

    if envelope[..4] != S8Q_MAGIC {
        return Err(S8Error::SignatureInvalid {
            reason: "invalid quarantine vault magic header".to_string(),
        });
    }

    let version = envelope[4];
    if version != S8Q_FORMAT_VERSION {
        return Err(S8Error::SignatureInvalid {
            reason: format!("unsupported quarantine vault format version: {version}"),
        });
    }

    let nonce = Nonce::from_slice(&envelope[5..S8Q_HEADER_LEN]);
    let ciphertext_and_tag = &envelope[S8Q_HEADER_LEN..];
    let aad = build_aad(version, id);

    let cipher = ChaCha20Poly1305::new(Key::from_slice(master_key.as_bytes()));
    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext_and_tag,
                aad: &aad,
            },
        )
        .map_err(|_| S8Error::SignatureInvalid {
            reason: format!(
                "ChaCha20-Poly1305 authentication failed for quarantine entry {id} (tampered or swapped vault file)"
            ),
        })?;

    Ok(Zeroizing::new(plaintext))
}

/// Attempts `pal.safe_restore_file` with the requested collision policy.
fn restore_with_collision_policy(
    pal: &dyn PlatformSecurity,
    base_dest: &Path,
    plaintext: &[u8],
    policy: RestoreCollisionPolicy,
) -> Result<PathBuf, S8Error> {
    match pal.safe_restore_file(base_dest, plaintext) {
        Ok(()) => Ok(base_dest.to_path_buf()),
        Err(S8Error::Io(ref err))
            if err.kind() == io::ErrorKind::AlreadyExists
                && policy == RestoreCollisionPolicy::SafeRename =>
        {
            for attempt in 1..=MAX_SAFE_RENAME_ATTEMPTS {
                let candidate = safe_renamed_path(base_dest, attempt)?;
                match pal.safe_restore_file(&candidate, plaintext) {
                    Ok(()) => return Ok(candidate),
                    Err(S8Error::Io(ref next_err))
                        if next_err.kind() == io::ErrorKind::AlreadyExists =>
                    {
                        continue;
                    }
                    Err(other) => return Err(other),
                }
            }
            Err(S8Error::Io(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!(
                    "exhausted {MAX_SAFE_RENAME_ATTEMPTS} safe-rename attempts for {}",
                    base_dest.display()
                ),
            )))
        }
        Err(other) => Err(other),
    }
}

/// Constructs a safe non-overwriting sibling path (e.g. `foo.restored.exe` for `attempt == 1`,
/// `foo.restored.2.exe` for `attempt == 2`).
fn safe_renamed_path(base_dest: &Path, attempt: usize) -> Result<PathBuf, S8Error> {
    let parent = base_dest.parent().ok_or_else(|| {
        S8Error::Platform(format!(
            "destination path has no parent directory: {}",
            base_dest.display()
        ))
    })?;
    let file_name = base_dest.file_name().ok_or_else(|| {
        S8Error::Platform(format!(
            "destination path has no file name: {}",
            base_dest.display()
        ))
    })?;

    let suffix = if attempt <= 1 {
        ".restored".to_string()
    } else {
        format!(".restored.{attempt}")
    };

    let stem = base_dest.file_stem();
    let ext = base_dest.extension();

    let mut new_name = OsString::new();
    match (stem, ext) {
        (Some(stem_part), Some(ext_part)) => {
            new_name.push(stem_part);
            new_name.push(&suffix);
            new_name.push(".");
            new_name.push(ext_part);
        }
        _ => {
            new_name.push(file_name);
            new_name.push(&suffix);
        }
    }

    Ok(parent.join(new_name))
}

/// Reads an opened file up to `max_bytes` in a single streaming pass while computing SHA-256.
fn read_and_hash_bounded(
    file: File,
    max_bytes: u64,
) -> Result<(Zeroizing<Vec<u8>>, String), S8Error> {
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(S8Error::Platform(
            "quarantine target is not a regular file".to_string(),
        ));
    }
    if meta.len() > max_bytes {
        return Err(S8Error::FileTooLarge {
            size_bytes: meta.len(),
            max_bytes,
        });
    }

    let initial_cap = usize::try_from(meta.len().min(HASH_READ_BUFFER_SIZE as u64))
        .unwrap_or(HASH_READ_BUFFER_SIZE);
    let mut plaintext = Zeroizing::new(Vec::with_capacity(initial_cap));
    let mut hasher = Sha256::new();
    let mut buf = Zeroizing::new([0u8; HASH_READ_BUFFER_SIZE]);
    let mut total_read: u64 = 0;

    let mut limited = file.take(max_bytes.saturating_add(1));
    loop {
        let n = limited.read(&mut buf[..])?;
        if n == 0 {
            break;
        }
        total_read = total_read.saturating_add(n as u64);
        if total_read > max_bytes {
            return Err(S8Error::FileTooLarge {
                size_bytes: total_read,
                max_bytes,
            });
        }
        hasher.update(&buf[..n]);
        plaintext.extend_from_slice(&buf[..n]);
    }

    let digest: [u8; 32] = hasher.finalize().into();
    let sha256_hex = crate::hash_db::encode_hex(&digest);
    Ok((plaintext, sha256_hex))
}

/// Loads the persisted 256-bit vault master key or atomically generates and persists
/// a fresh random key on first initialization.
fn load_or_create_master_key(key_path: &Path) -> Result<MasterKey, S8Error> {
    ensure_path_not_reparse_if_exists(key_path)?;

    match fs::symlink_metadata(key_path) {
        Ok(meta) => {
            if !meta.is_file() {
                return Err(S8Error::SignatureInvalid {
                    reason: format!(
                        "vault key path is not a regular file: {}",
                        key_path.display()
                    ),
                });
            }
            read_existing_master_key(key_path)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            let mut key_bytes = Zeroizing::new([0u8; KEY_BYTES_LEN]);
            chacha20poly1305::aead::rand_core::RngCore::fill_bytes(&mut OsRng, &mut *key_bytes);

            let mut file_buf = Zeroizing::new([0u8; KEY_FILE_LEN]);
            file_buf[..4].copy_from_slice(&KEY_FILE_MAGIC);
            file_buf[4] = KEY_FILE_VERSION;
            file_buf[5..].copy_from_slice(&*key_bytes);

            match write_new_key_file_synced(key_path, &*file_buf) {
                Ok(()) => Ok(MasterKey::new(*key_bytes)),
                Err(S8Error::Io(ref io_err)) if io_err.kind() == io::ErrorKind::AlreadyExists => {
                    // Another concurrent initializer created the key first; load theirs.
                    ensure_path_not_reparse_if_exists(key_path)?;
                    read_existing_master_key(key_path)
                }
                Err(other) => Err(other),
            }
        }
        Err(err) => Err(S8Error::Io(err)),
    }
}

fn read_existing_master_key(key_path: &Path) -> Result<MasterKey, S8Error> {
    let file = File::open(key_path)?;
    let mut raw = Zeroizing::new(Vec::with_capacity(KEY_FILE_LEN));
    file.take((KEY_FILE_LEN as u64).saturating_add(1))
        .read_to_end(&mut raw)?;

    if raw.len() != KEY_FILE_LEN {
        return Err(S8Error::SignatureInvalid {
            reason: format!(
                "invalid vault key length ({} bytes, expected {KEY_FILE_LEN})",
                raw.len()
            ),
        });
    }
    if raw[..4] != KEY_FILE_MAGIC {
        return Err(S8Error::SignatureInvalid {
            reason: "invalid vault key magic header".to_string(),
        });
    }
    if raw[4] != KEY_FILE_VERSION {
        return Err(S8Error::SignatureInvalid {
            reason: format!("unsupported vault key format version: {}", raw[4]),
        });
    }

    let mut key_bytes = [0u8; KEY_BYTES_LEN];
    key_bytes.copy_from_slice(&raw[5..]);
    Ok(MasterKey::new(key_bytes))
}

fn write_new_key_file_synced(path: &Path, bytes: &[u8]) -> Result<(), S8Error> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts.open(path)?;
    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(S8Error::Io(err));
    }
    Ok(())
}

fn write_new_file_synced(path: &Path, bytes: &[u8]) -> Result<(), S8Error> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts.open(path)?;
    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(S8Error::Io(err));
    }
    Ok(())
}

fn remove_regular_file_if_exists(path: &Path) -> Result<(), S8Error> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if is_metadata_reparse_or_symlink(&meta) {
                return Err(S8Error::ReparsePointBlocked {
                    path: path.to_path_buf(),
                });
            }
            if !meta.is_file() {
                return Err(S8Error::Platform(format!(
                    "refusing to remove non-regular vault file: {}",
                    path.display()
                )));
            }
            match fs::remove_file(path) {
                Ok(()) => Ok(()),
                Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(err) => Err(S8Error::Io(err)),
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(S8Error::Io(err)),
    }
}

fn is_metadata_reparse_or_symlink(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        false
    }
}

fn ensure_no_reparse_ancestors(path: &Path) -> Result<(), S8Error> {
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component.as_os_str());
        if !matches!(component, Component::Normal(_)) {
            continue;
        }
        match fs::symlink_metadata(&current) {
            Ok(meta) if is_metadata_reparse_or_symlink(&meta) => {
                return Err(S8Error::ReparsePointBlocked { path: current });
            }
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => break,
            Err(err) => return Err(S8Error::Io(err)),
        }
    }
    Ok(())
}

fn ensure_not_reparse_dir(path: &Path) -> Result<(), S8Error> {
    let meta = fs::symlink_metadata(path)?;
    if is_metadata_reparse_or_symlink(&meta) {
        return Err(S8Error::ReparsePointBlocked {
            path: path.to_path_buf(),
        });
    }
    if !meta.is_dir() {
        return Err(S8Error::Platform(format!(
            "quarantine vault path is not a directory: {}",
            path.display()
        )));
    }
    Ok(())
}

fn ensure_path_not_reparse_if_exists(path: &Path) -> Result<(), S8Error> {
    match fs::symlink_metadata(path) {
        Ok(meta) if is_metadata_reparse_or_symlink(&meta) => Err(S8Error::ReparsePointBlocked {
            path: path.to_path_buf(),
        }),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(S8Error::Io(err)),
    }
}

fn absolutize_without_following(path: &Path) -> Result<PathBuf, S8Error> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(std::env::current_dir()?.join(path))
    }
}

fn path_to_utf8(path: &Path) -> Result<&str, S8Error> {
    path.to_str().ok_or_else(|| {
        S8Error::Engine(format!(
            "path contains invalid UTF-8 and cannot be safely persisted: {}",
            path.display()
        ))
    })
}

fn load_exclusions_cache(conn: &Connection) -> Result<HashSet<[u8; 32]>, S8Error> {
    let mut stmt = conn
        .prepare("SELECT sha256 FROM local_exclusions")
        .map_err(map_sqlite_err)?;
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(map_sqlite_err)?;

    let mut set = HashSet::new();
    for row_res in rows {
        let hex = row_res.map_err(map_sqlite_err)?;
        let digest = decode_hex(&hex)?;
        set.insert(digest);
    }
    Ok(set)
}

fn decode_entry_row(
    id_str: &str,
    original_path: String,
    sha256: String,
    threat_name: String,
    original_size_raw: i64,
    quarantined_at_str: &str,
) -> Result<QuarantineEntry, S8Error> {
    let id = Uuid::parse_str(id_str)
        .map_err(|err| S8Error::Database(format!("invalid quarantine UUID '{id_str}': {err}")))?;
    let original_size_bytes = u64::try_from(original_size_raw).map_err(|_| {
        S8Error::Database(format!(
            "negative original_size_bytes ({original_size_raw}) for entry {id}"
        ))
    })?;
    let quarantined_at = parse_rfc3339_utc(quarantined_at_str)?;

    Ok(QuarantineEntry {
        id,
        original_path: PathBuf::from(original_path),
        sha256,
        threat_name,
        quarantined_at,
        original_size_bytes,
    })
}

fn parse_rfc3339_utc(value: &str) -> Result<DateTime<Utc>, S8Error> {
    DateTime::parse_from_rfc3339(value)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|err| S8Error::Database(format!("invalid UTC timestamp '{value}': {err}")))
}

const fn encode_severity(severity: ThreatSeverity) -> i64 {
    match severity {
        ThreatSeverity::Low => 1,
        ThreatSeverity::Medium => 2,
        ThreatSeverity::High => 3,
        ThreatSeverity::Critical => 4,
    }
}

fn decode_severity(raw: i64) -> Result<ThreatSeverity, S8Error> {
    match raw {
        1 => Ok(ThreatSeverity::Low),
        2 => Ok(ThreatSeverity::Medium),
        3 => Ok(ThreatSeverity::High),
        4 => Ok(ThreatSeverity::Critical),
        other => Err(S8Error::Database(format!(
            "invalid threat severity code in quarantine_entries: {other}"
        ))),
    }
}

fn map_sqlite_err(err: rusqlite::Error) -> S8Error {
    S8Error::Database(err.to_string())
}

fn lock_poisoned_err() -> S8Error {
    S8Error::Engine("internal lock poisoned in QuarantineVault".to_string())
}
