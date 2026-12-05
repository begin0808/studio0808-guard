// SPDX-License-Identifier: MPL-2.0

//! Two-tier malicious SHA-256 hash engine (RAM Bloom Filter + SQLite) and
//! high-priority Kill-Switch emergency whitelist.
//!
//! Lookup flow:
//! 1. In-memory Kill-Switch whitelist (`HashSet<[u8; 32]>`) — overrides all detections.
//! 2. In-memory Bloom Filter — O(1) rejection of ~99.9% of clean files with zero disk I/O.
//! 3. Exact SQLite lookup (`malicious_hashes`) — eliminates the remaining ~0.1% Bloom
//!    false positives and returns the exact threat name and severity.

pub mod bloom;
pub mod sha256;

use std::collections::HashSet;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, RwLock};

use rusqlite::{params, Connection, OptionalExtension};
use s8guard_types::{S8Error, ThreatSeverity};

pub use bloom::{BloomFilter, BloomStats, DEFAULT_FALSE_POSITIVE_RATE, MIN_BLOOM_ITEMS};
pub use sha256::{
    decode_hex, encode_hex, hash_bytes, hash_reader, hash_reader_counted, Sha256Digest,
    HASH_READ_BUFFER_SIZE,
};

const SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS malicious_hashes (
    sha256 BLOB PRIMARY KEY,
    threat_name TEXT NOT NULL,
    severity INTEGER NOT NULL
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS killswitch_whitelist (
    sha256 BLOB PRIMARY KEY
) WITHOUT ROWID;
";

/// SHA-256 digest of the zero-length (0-byte) input / empty file
/// (`e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`).
///
/// 🔴 FC-12 permanent protection: every empty file on every machine shares this
/// digest. A signature database that marks it malicious would flag (and possibly
/// quarantine) millions of harmless files at once, so it is hard-coded here as
/// **never malicious**, independently of any signed bundle, Kill-Switch list or
/// runtime configuration. The signature-factory aggregator (`s8guard-cli sig
/// aggregate`) carries its own independent hard-coded copy (defense in depth).
pub const EMPTY_FILE_SHA256: [u8; 32] = [
    0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
    0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
];

/// Lowercase hex form of [`EMPTY_FILE_SHA256`].
pub const EMPTY_FILE_SHA256_HEX: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Digests that can **never** be stored as, or reported as, malicious — regardless
/// of what a (possibly compromised or buggy) signature bundle claims.
pub const PROTECTED_NEVER_MALICIOUS_SHA256: &[[u8; 32]] = &[EMPTY_FILE_SHA256];

/// Returns `true` when `sha256` is permanently protected from malicious verdicts
/// (currently: the 0-byte empty-file digest).
#[must_use]
pub fn is_protected_never_malicious(sha256: &[u8; 32]) -> bool {
    PROTECTED_NEVER_MALICIOUS_SHA256
        .iter()
        .any(|protected| protected == sha256)
}

/// A single malicious hash signature entry for batch import or storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashRecord {
    /// Raw 32-byte SHA-256 digest of the malicious sample.
    pub sha256: [u8; 32],
    /// Canonical threat identifier (e.g. `Trojan.Win32.Generic`).
    pub threat_name: String,
    /// Severity level associated with this threat.
    pub severity: ThreatSeverity,
}

impl HashRecord {
    /// Constructs a new [`HashRecord`] from a raw 32-byte digest.
    #[must_use]
    pub fn new(sha256: [u8; 32], threat_name: impl Into<String>, severity: ThreatSeverity) -> Self {
        Self {
            sha256,
            threat_name: threat_name.into(),
            severity,
        }
    }

    /// Constructs a new [`HashRecord`] by decoding a 64-character hex SHA-256 string.
    pub fn from_hex(
        sha256_hex: &str,
        threat_name: impl Into<String>,
        severity: ThreatSeverity,
    ) -> Result<Self, S8Error> {
        let sha256 = decode_hex(sha256_hex)?;
        Ok(Self::new(sha256, threat_name, severity))
    }
}

/// Exact malicious match confirmed against the SQLite signature database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaliciousHashMatch {
    /// Raw 32-byte SHA-256 digest that matched.
    pub sha256: [u8; 32],
    /// Threat name stored in the signature database.
    pub threat_name: String,
    /// Severity stored in the signature database.
    pub severity: ThreatSeverity,
}

/// Complete outcome of querying [`SignatureHashStore::lookup`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HashLookupOutcome {
    /// Hash matched the emergency Kill-Switch whitelist (overrides all detections).
    WhitelistedKillSwitch,
    /// Hash matched an exact malicious entry in SQLite.
    Malicious(MaliciousHashMatch),
    /// Hash is not known to be malicious (rejected in RAM by Bloom or confirmed absent in SQLite).
    Clean,
}

/// Parses a single text-bundle signature line in `sha256_hex|threat_name|severity` format
/// (per `ARCHITECTURE.md` section 6.2).
pub fn parse_hash_line(line: &str) -> Result<HashRecord, S8Error> {
    let trimmed = line.trim();
    let mut parts = trimmed.split('|');

    let hex_part = parts.next().ok_or_else(|| {
        S8Error::Database("malformed hash record line: missing sha256 field".to_string())
    })?;
    let name_part = parts
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            S8Error::Database("malformed hash record line: missing threat_name field".to_string())
        })?;
    let severity_part = parts
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            S8Error::Database("malformed hash record line: missing severity field".to_string())
        })?;

    if parts.next().is_some() {
        return Err(S8Error::Database(
            "malformed hash record line: unexpected extra '|' delimiter".to_string(),
        ));
    }

    let sha256 = decode_hex(hex_part)?;
    let severity = parse_severity_str(severity_part)?;
    Ok(HashRecord {
        sha256,
        threat_name: name_part.to_string(),
        severity,
    })
}

/// Thread-safe (`Send + Sync`) two-tier signature hash database and Kill-Switch store.
///
/// Lock acquisition order (never inverted, preventing deadlocks):
/// `conn` -> `bloom` / `killswitch`. Read-only lookups never hold more than one lock at a time.
pub struct SignatureHashStore {
    conn: Mutex<Connection>,
    bloom: RwLock<BloomFilter>,
    killswitch: RwLock<HashSet<[u8; 32]>>,
    bloom_fp_rate: f64,
    sqlite_lookups: AtomicU64,
}

impl SignatureHashStore {
    /// Opens (or creates) a disk-backed SQLite signature database at `path` and
    /// warms the in-memory Bloom Filter and Kill-Switch whitelist.
    pub fn open(path: &Path) -> Result<Self, S8Error> {
        Self::open_with_fp_rate(path, DEFAULT_FALSE_POSITIVE_RATE)
    }

    /// Opens (or creates) a disk-backed SQLite signature database with a custom
    /// Bloom Filter target false-positive rate.
    pub fn open_with_fp_rate(path: &Path, fp_rate: f64) -> Result<Self, S8Error> {
        let conn = Connection::open(path).map_err(map_sqlite_err)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA temp_store = MEMORY;",
        )
        .map_err(map_sqlite_err)?;
        Self::from_connection(conn, fp_rate)
    }

    /// Creates an ephemeral in-memory signature database (ideal for unit tests
    /// and transient staging).
    pub fn open_in_memory() -> Result<Self, S8Error> {
        Self::open_in_memory_with_fp_rate(DEFAULT_FALSE_POSITIVE_RATE)
    }

    /// Creates an ephemeral in-memory signature database with a custom Bloom
    /// Filter target false-positive rate.
    pub fn open_in_memory_with_fp_rate(fp_rate: f64) -> Result<Self, S8Error> {
        let conn = Connection::open_in_memory().map_err(map_sqlite_err)?;
        Self::from_connection(conn, fp_rate)
    }

    fn from_connection(conn: Connection, fp_rate: f64) -> Result<Self, S8Error> {
        conn.execute_batch(SCHEMA_SQL).map_err(map_sqlite_err)?;

        // FC-12 self-heal: purge permanently protected digests that a legacy or
        // tampered on-disk database may still contain, before warming the Bloom Filter.
        for protected in PROTECTED_NEVER_MALICIOUS_SHA256 {
            conn.execute(
                "DELETE FROM malicious_hashes WHERE sha256 = ?1",
                params![protected.as_slice()],
            )
            .map_err(map_sqlite_err)?;
        }

        let bloom = build_bloom_from_conn(&conn, fp_rate)?;
        let killswitch = load_killswitch_from_conn(&conn)?;

        Ok(Self {
            conn: Mutex::new(conn),
            bloom: RwLock::new(bloom),
            killswitch: RwLock::new(killswitch),
            bloom_fp_rate: fp_rate,
            sqlite_lookups: AtomicU64::new(0),
        })
    }

    /// Checks whether a SHA-256 digest is present in the high-priority in-memory
    /// Kill-Switch emergency whitelist.
    pub fn is_killswitch_whitelisted(&self, sha256: &[u8; 32]) -> Result<bool, S8Error> {
        let guard = self.killswitch.read().map_err(|_| lock_poisoned_err())?;
        Ok(guard.contains(sha256))
    }

    /// Performs the full two-tier lookup for a 32-byte SHA-256 digest:
    /// 0. Hard-coded protected digests (0-byte empty file) — always `Clean`.
    /// 1. In-memory Kill-Switch whitelist (highest data-driven priority).
    /// 2. In-memory Bloom Filter (rejects ~99.9% of clean files without touching SQLite).
    /// 3. Exact SQLite lookup to confirm and fetch threat metadata.
    pub fn lookup(&self, sha256: &[u8; 32]) -> Result<HashLookupOutcome, S8Error> {
        // Priority 0 (FC-12 red line): the 0-byte empty-file digest can NEVER be
        // malicious, whatever the database contains. Checked before any lock.
        if is_protected_never_malicious(sha256) {
            return Ok(HashLookupOutcome::Clean);
        }

        // Priority 1: Emergency Kill-Switch whitelist overrides everything.
        {
            let ks_guard = self.killswitch.read().map_err(|_| lock_poisoned_err())?;
            if ks_guard.contains(sha256) {
                return Ok(HashLookupOutcome::WhitelistedKillSwitch);
            }
        }

        // Priority 2: O(1) RAM Bloom Filter eliminates ~99.9% of clean files with zero disk I/O.
        {
            let bloom_guard = self.bloom.read().map_err(|_| lock_poisoned_err())?;
            if !bloom_guard.contains(sha256) {
                return Ok(HashLookupOutcome::Clean);
            }
        }

        // Priority 3: Exact SQLite verification for Bloom positives.
        self.sqlite_lookups.fetch_add(1, Ordering::Relaxed);
        let conn = self.conn.lock().map_err(|_| lock_poisoned_err())?;
        let row: Option<(String, i64)> = conn
            .query_row(
                "SELECT threat_name, severity FROM malicious_hashes WHERE sha256 = ?1",
                params![sha256.as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(map_sqlite_err)?;

        match row {
            Some((threat_name, raw_severity)) => {
                let severity = decode_severity(raw_severity)?;
                Ok(HashLookupOutcome::Malicious(MaliciousHashMatch {
                    sha256: *sha256,
                    threat_name,
                    severity,
                }))
            }
            None => Ok(HashLookupOutcome::Clean),
        }
    }

    /// Convenience lookup returning `Ok(Some(match))` only when malicious and
    /// **not** overridden by the Kill-Switch whitelist.
    pub fn lookup_malicious(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<MaliciousHashMatch>, S8Error> {
        match self.lookup(sha256)? {
            HashLookupOutcome::Malicious(hit) => Ok(Some(hit)),
            HashLookupOutcome::WhitelistedKillSwitch | HashLookupOutcome::Clean => Ok(None),
        }
    }

    /// Convenience wrapper that decodes a 64-character hex SHA-256 string before lookup.
    pub fn lookup_hex(&self, sha256_hex: &str) -> Result<HashLookupOutcome, S8Error> {
        let digest = decode_hex(sha256_hex)?;
        self.lookup(&digest)
    }

    /// High-throughput SQLite transactional batch upsert of malicious hashes.
    ///
    /// Automatically updates or rebuilds the in-memory Bloom Filter so there are
    /// never false negatives and the target false-positive rate is preserved.
    ///
    /// Records whose digest is permanently protected (see
    /// [`is_protected_never_malicious`], e.g. the 0-byte empty file) are silently
    /// dropped; the returned count only includes records actually stored.
    pub fn import_malicious_hashes<'a, I>(&self, records: I) -> Result<usize, S8Error>
    where
        I: IntoIterator<Item = &'a HashRecord>,
    {
        let mut conn = self.conn.lock().map_err(|_| lock_poisoned_err())?;
        let tx = conn.transaction().map_err(map_sqlite_err)?;

        let mut imported_hashes = Vec::new();
        {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT OR REPLACE INTO malicious_hashes (sha256, threat_name, severity)
                     VALUES (?1, ?2, ?3)",
                )
                .map_err(map_sqlite_err)?;

            for record in records {
                // FC-12 red line: permanently protected digests (0-byte empty
                // file) are dropped and never reach SQLite or the Bloom Filter.
                if is_protected_never_malicious(&record.sha256) {
                    continue;
                }
                let trimmed_name = record.threat_name.trim();
                if trimmed_name.is_empty() {
                    return Err(S8Error::Database(
                        "malicious hash record has an empty threat_name".to_string(),
                    ));
                }
                let sev_code = encode_severity(record.severity);
                stmt.execute(params![record.sha256.as_slice(), trimmed_name, sev_code])
                    .map_err(map_sqlite_err)?;
                imported_hashes.push(record.sha256);
            }
        }
        tx.commit().map_err(map_sqlite_err)?;

        let inserted_count = imported_hashes.len();
        if inserted_count == 0 {
            return Ok(0);
        }

        let total_rows = count_malicious_rows(&conn)?;
        let must_rebuild = {
            let bloom_guard = self.bloom.read().map_err(|_| lock_poisoned_err())?;
            let stats = bloom_guard.stats();
            stats.bit_len == 0 || total_rows > stats.target_capacity
        };

        if must_rebuild {
            let rebuilt = build_bloom_from_conn(&conn, self.bloom_fp_rate)?;
            let mut bloom_guard = self.bloom.write().map_err(|_| lock_poisoned_err())?;
            *bloom_guard = rebuilt;
        } else {
            let mut bloom_guard = self.bloom.write().map_err(|_| lock_poisoned_err())?;
            for hash in &imported_hashes {
                bloom_guard.insert(hash);
            }
        }

        Ok(inserted_count)
    }

    /// Atomically replaces the entire `malicious_hashes` table inside a single
    /// SQLite transaction and swaps in a freshly sized Bloom Filter.
    ///
    /// Designed for full signature bundle reloads in `s8guard-updater` (`FC-06`).
    /// Protected digests (0-byte empty file) are dropped exactly like in
    /// [`Self::import_malicious_hashes`], so one poisoned bundle entry can neither
    /// be stored nor block the rest of the update.
    pub fn replace_malicious_hashes<'a, I>(&self, records: I) -> Result<usize, S8Error>
    where
        I: IntoIterator<Item = &'a HashRecord>,
    {
        let mut conn = self.conn.lock().map_err(|_| lock_poisoned_err())?;
        let tx = conn.transaction().map_err(map_sqlite_err)?;

        tx.execute("DELETE FROM malicious_hashes", [])
            .map_err(map_sqlite_err)?;

        let mut inserted = Vec::new();
        {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT OR REPLACE INTO malicious_hashes (sha256, threat_name, severity)
                     VALUES (?1, ?2, ?3)",
                )
                .map_err(map_sqlite_err)?;

            for record in records {
                // FC-12 red line: permanently protected digests (0-byte empty
                // file) are dropped and never reach SQLite or the Bloom Filter.
                if is_protected_never_malicious(&record.sha256) {
                    continue;
                }
                let trimmed_name = record.threat_name.trim();
                if trimmed_name.is_empty() {
                    return Err(S8Error::Database(
                        "malicious hash record has an empty threat_name".to_string(),
                    ));
                }
                let sev_code = encode_severity(record.severity);
                stmt.execute(params![record.sha256.as_slice(), trimmed_name, sev_code])
                    .map_err(map_sqlite_err)?;
                inserted.push(record.sha256);
            }
        }
        tx.commit().map_err(map_sqlite_err)?;

        let new_bloom = if inserted.is_empty() {
            BloomFilter::empty(self.bloom_fp_rate)
        } else {
            let mut filter = BloomFilter::with_rate(inserted.len(), self.bloom_fp_rate);
            for hash in &inserted {
                filter.insert(hash);
            }
            filter
        };

        let mut bloom_guard = self.bloom.write().map_err(|_| lock_poisoned_err())?;
        *bloom_guard = new_bloom;

        Ok(inserted.len())
    }

    /// Explicitly rebuilds the in-memory Bloom Filter from the authoritative
    /// `malicious_hashes` SQLite table and returns its updated [`BloomStats`].
    pub fn rebuild_bloom_filter(&self) -> Result<BloomStats, S8Error> {
        let conn = self.conn.lock().map_err(|_| lock_poisoned_err())?;
        let rebuilt = build_bloom_from_conn(&conn, self.bloom_fp_rate)?;
        let stats = rebuilt.stats();
        let mut bloom_guard = self.bloom.write().map_err(|_| lock_poisoned_err())?;
        *bloom_guard = rebuilt;
        Ok(stats)
    }

    /// Adds a single SHA-256 digest to the emergency Kill-Switch whitelist
    /// (persisted to SQLite and mirrored in RAM).
    pub fn add_killswitch_hash(&self, sha256: [u8; 32]) -> Result<(), S8Error> {
        let conn = self.conn.lock().map_err(|_| lock_poisoned_err())?;
        conn.execute(
            "INSERT OR IGNORE INTO killswitch_whitelist (sha256) VALUES (?1)",
            params![sha256.as_slice()],
        )
        .map_err(map_sqlite_err)?;

        let mut ks_guard = self.killswitch.write().map_err(|_| lock_poisoned_err())?;
        ks_guard.insert(sha256);
        Ok(())
    }

    /// Batch-adds SHA-256 digests to the emergency Kill-Switch whitelist in one
    /// SQLite transaction and mirrors them into RAM.
    pub fn add_killswitch_hashes<I>(&self, hashes: I) -> Result<usize, S8Error>
    where
        I: IntoIterator<Item = [u8; 32]>,
    {
        let mut conn = self.conn.lock().map_err(|_| lock_poisoned_err())?;
        let tx = conn.transaction().map_err(map_sqlite_err)?;

        let mut added = Vec::new();
        {
            let mut stmt = tx
                .prepare_cached("INSERT OR IGNORE INTO killswitch_whitelist (sha256) VALUES (?1)")
                .map_err(map_sqlite_err)?;
            for hash in hashes {
                stmt.execute(params![hash.as_slice()])
                    .map_err(map_sqlite_err)?;
                added.push(hash);
            }
        }
        tx.commit().map_err(map_sqlite_err)?;

        let count = added.len();
        let mut ks_guard = self.killswitch.write().map_err(|_| lock_poisoned_err())?;
        for hash in added {
            ks_guard.insert(hash);
        }
        Ok(count)
    }

    /// Atomically replaces the entire Kill-Switch whitelist in both SQLite and RAM.
    pub fn replace_killswitch_whitelist<I>(&self, hashes: I) -> Result<usize, S8Error>
    where
        I: IntoIterator<Item = [u8; 32]>,
    {
        let mut conn = self.conn.lock().map_err(|_| lock_poisoned_err())?;
        let tx = conn.transaction().map_err(map_sqlite_err)?;

        tx.execute("DELETE FROM killswitch_whitelist", [])
            .map_err(map_sqlite_err)?;

        let mut new_set = HashSet::new();
        {
            let mut stmt = tx
                .prepare_cached("INSERT OR IGNORE INTO killswitch_whitelist (sha256) VALUES (?1)")
                .map_err(map_sqlite_err)?;
            for hash in hashes {
                stmt.execute(params![hash.as_slice()])
                    .map_err(map_sqlite_err)?;
                new_set.insert(hash);
            }
        }
        tx.commit().map_err(map_sqlite_err)?;

        let count = new_set.len();
        let mut ks_guard = self.killswitch.write().map_err(|_| lock_poisoned_err())?;
        *ks_guard = new_set;
        Ok(count)
    }

    /// Removes a SHA-256 digest from the Kill-Switch whitelist. Returns `true` if
    /// the digest had been present.
    pub fn remove_killswitch_hash(&self, sha256: &[u8; 32]) -> Result<bool, S8Error> {
        let conn = self.conn.lock().map_err(|_| lock_poisoned_err())?;
        let rows = conn
            .execute(
                "DELETE FROM killswitch_whitelist WHERE sha256 = ?1",
                params![sha256.as_slice()],
            )
            .map_err(map_sqlite_err)?;

        let mut ks_guard = self.killswitch.write().map_err(|_| lock_poisoned_err())?;
        let removed_ram = ks_guard.remove(sha256);
        Ok(rows > 0 || removed_ram)
    }

    /// Returns the total number of malicious hash entries currently stored in SQLite.
    pub fn malicious_count(&self) -> Result<usize, S8Error> {
        let conn = self.conn.lock().map_err(|_| lock_poisoned_err())?;
        count_malicious_rows(&conn)
    }

    /// Returns the number of entries currently in the in-memory Kill-Switch whitelist.
    pub fn killswitch_count(&self) -> Result<usize, S8Error> {
        let ks_guard = self.killswitch.read().map_err(|_| lock_poisoned_err())?;
        Ok(ks_guard.len())
    }

    /// Returns current sizing and memory usage diagnostics of the RAM Bloom Filter.
    pub fn bloom_stats(&self) -> Result<BloomStats, S8Error> {
        let bloom_guard = self.bloom.read().map_err(|_| lock_poisoned_err())?;
        Ok(bloom_guard.stats())
    }

    /// Returns the cumulative number of second-tier SQLite queries executed
    /// (diagnostic counter for verifying Bloom Filter short-circuit efficiency).
    #[must_use]
    pub fn sqlite_lookup_count(&self) -> u64 {
        self.sqlite_lookups.load(Ordering::Relaxed)
    }

    /// Resets the diagnostic SQLite query counter to zero.
    pub fn reset_sqlite_lookup_count(&self) {
        self.sqlite_lookups.store(0, Ordering::Relaxed);
    }
}

fn count_malicious_rows(conn: &Connection) -> Result<usize, S8Error> {
    let raw: i64 = conn
        .query_row("SELECT COUNT(*) FROM malicious_hashes", [], |row| {
            row.get(0)
        })
        .map_err(map_sqlite_err)?;
    usize::try_from(raw)
        .map_err(|_| S8Error::Database(format!("invalid negative row count from SQLite: {raw}")))
}

fn build_bloom_from_conn(conn: &Connection, fp_rate: f64) -> Result<BloomFilter, S8Error> {
    let count = count_malicious_rows(conn)?;
    if count == 0 {
        return Ok(BloomFilter::empty(fp_rate));
    }

    let mut filter = BloomFilter::with_rate(count, fp_rate);
    let mut stmt = conn
        .prepare("SELECT sha256 FROM malicious_hashes")
        .map_err(map_sqlite_err)?;
    let mut rows = stmt.query([]).map_err(map_sqlite_err)?;

    while let Some(row) = rows.next().map_err(map_sqlite_err)? {
        let blob: Vec<u8> = row.get(0).map_err(map_sqlite_err)?;
        let digest = blob_to_sha256(&blob)?;
        filter.insert(&digest);
    }

    Ok(filter)
}

fn load_killswitch_from_conn(conn: &Connection) -> Result<HashSet<[u8; 32]>, S8Error> {
    let mut set = HashSet::new();
    let mut stmt = conn
        .prepare("SELECT sha256 FROM killswitch_whitelist")
        .map_err(map_sqlite_err)?;
    let mut rows = stmt.query([]).map_err(map_sqlite_err)?;

    while let Some(row) = rows.next().map_err(map_sqlite_err)? {
        let blob: Vec<u8> = row.get(0).map_err(map_sqlite_err)?;
        let digest = blob_to_sha256(&blob)?;
        set.insert(digest);
    }

    Ok(set)
}

fn blob_to_sha256(blob: &[u8]) -> Result<[u8; 32], S8Error> {
    blob.try_into().map_err(|_| {
        S8Error::Database(format!(
            "corrupted SHA-256 blob length in SQLite: expected 32 bytes, got {}",
            blob.len()
        ))
    })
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
            "invalid severity integer in malicious_hashes table: {other}"
        ))),
    }
}

fn parse_severity_str(raw: &str) -> Result<ThreatSeverity, S8Error> {
    match raw.to_ascii_lowercase().as_str() {
        "1" | "low" => Ok(ThreatSeverity::Low),
        "2" | "medium" => Ok(ThreatSeverity::Medium),
        "3" | "high" => Ok(ThreatSeverity::High),
        "4" | "critical" => Ok(ThreatSeverity::Critical),
        other => Err(S8Error::Database(format!(
            "unrecognized threat severity value: '{other}'"
        ))),
    }
}

fn map_sqlite_err(err: rusqlite::Error) -> S8Error {
    S8Error::Database(err.to_string())
}

fn lock_poisoned_err() -> S8Error {
    S8Error::Engine("internal synchronization lock poisoned in SignatureHashStore".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest_of(label: &str) -> [u8; 32] {
        hash_bytes(label.as_bytes()).into_bytes()
    }

    #[test]
    fn empty_file_constants_match_streaming_sha256_of_zero_bytes() {
        assert_eq!(hash_bytes(b"").into_bytes(), EMPTY_FILE_SHA256);
        assert_eq!(encode_hex(&EMPTY_FILE_SHA256), EMPTY_FILE_SHA256_HEX);
        assert!(is_protected_never_malicious(&EMPTY_FILE_SHA256));
        assert!(!is_protected_never_malicious(&digest_of("not-empty")));
    }

    #[test]
    fn import_drops_empty_file_hash_and_lookup_never_reports_it_malicious() {
        let store = SignatureHashStore::open_in_memory().expect("store");
        let real = digest_of("fc12-real-malicious-fixture");
        let records = vec![
            HashRecord::new(
                EMPTY_FILE_SHA256,
                "Poisoned.EmptyFile",
                ThreatSeverity::Critical,
            ),
            HashRecord::new(real, "Trojan.Fixture.Real", ThreatSeverity::High),
            HashRecord::from_hex(
                &EMPTY_FILE_SHA256_HEX.to_ascii_uppercase(),
                "Poisoned.EmptyFile.Upper",
                ThreatSeverity::Critical,
            )
            .expect("hex record"),
        ];

        let inserted = store.import_malicious_hashes(&records).expect("import");
        assert_eq!(inserted, 1, "only the non-protected record may be stored");
        assert_eq!(store.malicious_count().expect("count"), 1);

        assert_eq!(
            store.lookup(&EMPTY_FILE_SHA256).expect("lookup empty"),
            HashLookupOutcome::Clean
        );
        assert_eq!(
            store
                .lookup_hex(EMPTY_FILE_SHA256_HEX)
                .expect("lookup empty hex"),
            HashLookupOutcome::Clean
        );
        assert!(store
            .lookup_malicious(&EMPTY_FILE_SHA256)
            .expect("lookup_malicious")
            .is_none());
        assert!(matches!(
            store.lookup(&real).expect("lookup real"),
            HashLookupOutcome::Malicious(_)
        ));
    }

    #[test]
    fn replace_drops_empty_file_hash_without_blocking_the_rest_of_the_bundle() {
        let store = SignatureHashStore::open_in_memory().expect("store");
        let a = digest_of("fc12-replace-a");
        let b = digest_of("fc12-replace-b");
        let bundle = vec![
            HashRecord::new(a, "Trojan.Fixture.A", ThreatSeverity::High),
            HashRecord::new(
                EMPTY_FILE_SHA256,
                "Poisoned.EmptyFile",
                ThreatSeverity::Critical,
            ),
            HashRecord::new(b, "Trojan.Fixture.B", ThreatSeverity::Medium),
        ];

        assert_eq!(store.replace_malicious_hashes(&bundle).expect("replace"), 2);
        assert_eq!(store.malicious_count().expect("count"), 2);
        assert_eq!(
            store.lookup(&EMPTY_FILE_SHA256).expect("lookup empty"),
            HashLookupOutcome::Clean
        );
        assert!(store.lookup_malicious(&a).expect("a").is_some());
        assert!(store.lookup_malicious(&b).expect("b").is_some());
    }

    #[test]
    fn lookup_guard_holds_even_if_raw_sqlite_row_was_planted() {
        // Simulate a legacy / tampered database that already contains the empty-file
        // digest (bypassing the import filter) and verify both defensive layers:
        // the open-time purge and the lookup-time guard.
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("poisoned.db");
        {
            let conn = Connection::open(&db_path).expect("raw open");
            conn.execute_batch(SCHEMA_SQL).expect("schema");
            conn.execute(
                "INSERT INTO malicious_hashes (sha256, threat_name, severity) VALUES (?1, ?2, ?3)",
                params![EMPTY_FILE_SHA256.as_slice(), "Poisoned.EmptyFile", 4_i64],
            )
            .expect("plant poisoned row");
        }

        let store = SignatureHashStore::open(&db_path).expect("open poisoned db");
        assert_eq!(
            store.malicious_count().expect("count"),
            0,
            "open() must purge protected digests from disk"
        );
        assert_eq!(
            store.lookup(&EMPTY_FILE_SHA256).expect("lookup"),
            HashLookupOutcome::Clean
        );

        // Plant it again *after* open (bypassing every API) and force it into the
        // Bloom Filter: the lookup guard alone must still return Clean.
        {
            let conn = store.conn.lock().expect("conn lock");
            conn.execute(
                "INSERT INTO malicious_hashes (sha256, threat_name, severity) VALUES (?1, ?2, ?3)",
                params![EMPTY_FILE_SHA256.as_slice(), "Poisoned.EmptyFile", 4_i64],
            )
            .expect("re-plant poisoned row");
        }
        store.rebuild_bloom_filter().expect("rebuild bloom");
        assert_eq!(
            store
                .lookup(&EMPTY_FILE_SHA256)
                .expect("lookup after replant"),
            HashLookupOutcome::Clean
        );
        assert!(store
            .lookup_malicious(&EMPTY_FILE_SHA256)
            .expect("lookup_malicious")
            .is_none());
    }
}
