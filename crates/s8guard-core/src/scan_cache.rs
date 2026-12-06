// SPDX-License-Identifier: MPL-2.0

//! Persistent incremental Clean File Cache backed by SQLite (`s8guard-core`).
//!
//! Records verified-clean files keyed by `(normalized_path)` alongside their
//! `(size_bytes, mtime_secs, mtime_nanos, db_version, heuristic_sensitivity)`.
//! A cache hit short-circuits Stage 1–3 only when every single attribute matches
//! the active scan snapshot; any file modification, signature database update,
//! or sensitivity increase automatically causes a cache miss and full rescan.
//!
//! Security & safety invariants:
//! - `#![forbid(unsafe_code)]`.
//! - Never caches `Malicious`, `Suspicious`, `Skipped*`, or `Error` verdicts.
//! - Bounded table size (`MAX_CLEAN_CACHE_ENTRIES`) so disk growth is capped.
//! - All I/O errors degrade silently to cache misses (fail-open to full scan).

use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, OptionalExtension};
use s8guard_types::S8Error;

/// Maximum number of cached clean-file rows before oldest entries are pruned.
pub const MAX_CLEAN_CACHE_ENTRIES: i64 = 200_000;

/// Number of oldest rows pruned in a single maintenance pass when the cap is hit.
const PRUNE_BATCH_SIZE: i64 = 20_000;

const SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS clean_file_cache (
    path_key TEXT PRIMARY KEY,
    size_bytes INTEGER NOT NULL,
    mtime_secs INTEGER NOT NULL,
    mtime_nanos INTEGER NOT NULL,
    db_version INTEGER NOT NULL,
    sensitivity INTEGER NOT NULL,
    cached_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_clean_cache_db_ver
    ON clean_file_cache (db_version);

CREATE INDEX IF NOT EXISTS idx_clean_cache_cached_at
    ON clean_file_cache (cached_at);
";

/// Thread-safe incremental clean-file scan cache backed by SQLite.
pub struct CleanFileCache {
    conn: Mutex<Connection>,
    writes_since_prune: Mutex<u64>,
}

impl CleanFileCache {
    /// Opens or creates a persistent clean-file cache database at `path`.
    pub fn open(path: &Path) -> Result<Self, S8Error> {
        let conn = Connection::open(path).map_err(|e| S8Error::Database(e.to_string()))?;
        Self::init_connection(conn)
    }

    /// Creates an in-memory clean-file cache (for tests).
    pub fn open_in_memory() -> Result<Self, S8Error> {
        let conn = Connection::open_in_memory().map_err(|e| S8Error::Database(e.to_string()))?;
        Self::init_connection(conn)
    }

    fn init_connection(conn: Connection) -> Result<Self, S8Error> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA temp_store = MEMORY;
             PRAGMA busy_timeout = 2000;",
        )
        .map_err(|e| S8Error::Database(e.to_string()))?;
        conn.execute_batch(SCHEMA_SQL)
            .map_err(|e| S8Error::Database(e.to_string()))?;
        Ok(Self {
            conn: Mutex::new(conn),
            writes_since_prune: Mutex::new(0),
        })
    }

    /// Returns `true` only if `path` was previously verified clean with the exact
    /// same `size_bytes`, `mtime`, `db_version`, and `sensitivity`.
    #[must_use]
    pub fn is_clean_hit(
        &self,
        path: &Path,
        size_bytes: u64,
        mtime: SystemTime,
        db_version: u64,
        sensitivity: u8,
    ) -> bool {
        let Some(key) = normalize_cache_path(path) else {
            return false;
        };
        let Some((mtime_secs, mtime_nanos)) = system_time_parts(mtime) else {
            return false;
        };
        let Ok(size_i64) = i64::try_from(size_bytes) else {
            return false;
        };
        let Ok(ver_i64) = i64::try_from(db_version) else {
            return false;
        };
        let Ok(guard) = self.conn.lock() else {
            return false;
        };

        struct CacheRow {
            size_bytes: i64,
            mtime_secs: i64,
            mtime_nanos: i64,
            db_version: i64,
            sensitivity: i64,
        }

        let row = guard
            .query_row(
                "SELECT size_bytes, mtime_secs, mtime_nanos, db_version, sensitivity
                 FROM clean_file_cache
                 WHERE path_key = ?1",
                params![key],
                |r| {
                    Ok(CacheRow {
                        size_bytes: r.get(0)?,
                        mtime_secs: r.get(1)?,
                        mtime_nanos: r.get(2)?,
                        db_version: r.get(3)?,
                        sensitivity: r.get(4)?,
                    })
                },
            )
            .optional();

        match row {
            Ok(Some(r)) => {
                r.size_bytes == size_i64
                    && r.mtime_secs == mtime_secs
                    && r.mtime_nanos == mtime_nanos
                    && r.db_version == ver_i64
                    && r.sensitivity == i64::from(sensitivity)
            }
            _ => false,
        }
    }

    /// Records a verified-clean file entry in the cache. Errors are silently ignored
    /// because cache writes are purely an optimization.
    pub fn record_clean(
        &self,
        path: &Path,
        size_bytes: u64,
        mtime: SystemTime,
        db_version: u64,
        sensitivity: u8,
    ) {
        let Some(key) = normalize_cache_path(path) else {
            return;
        };
        let Some((mtime_secs, mtime_nanos)) = system_time_parts(mtime) else {
            return;
        };
        let Ok(size_i64) = i64::try_from(size_bytes) else {
            return;
        };
        let Ok(ver_i64) = i64::try_from(db_version) else {
            return;
        };
        let now_secs = system_time_parts(SystemTime::now())
            .map(|(s, _)| s)
            .unwrap_or(0);

        let Ok(guard) = self.conn.lock() else {
            return;
        };
        let _ = guard.execute(
            "INSERT OR REPLACE INTO clean_file_cache
             (path_key, size_bytes, mtime_secs, mtime_nanos, db_version, sensitivity, cached_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                key,
                size_i64,
                mtime_secs,
                mtime_nanos,
                ver_i64,
                i64::from(sensitivity),
                now_secs
            ],
        );

        let should_prune = self
            .writes_since_prune
            .lock()
            .map(|mut count| {
                *count = count.saturating_add(1);
                if *count >= 2_000 {
                    *count = 0;
                    true
                } else {
                    false
                }
            })
            .unwrap_or(false);

        if should_prune {
            prune_excess_rows(&guard);
        }
    }

    /// Removes cache rows belonging to older signature database versions after a
    /// signature hot-reload.
    pub fn prune_older_versions(&self, current_db_version: u64) -> u64 {
        let Ok(ver_i64) = i64::try_from(current_db_version) else {
            return 0;
        };
        let Ok(guard) = self.conn.lock() else {
            return 0;
        };
        guard
            .execute(
                "DELETE FROM clean_file_cache WHERE db_version != ?1",
                params![ver_i64],
            )
            .map(|n| n as u64)
            .unwrap_or(0)
    }

    /// Returns the total number of cached entries currently stored.
    #[must_use]
    pub fn entry_count(&self) -> u64 {
        let Ok(guard) = self.conn.lock() else {
            return 0;
        };
        guard
            .query_row("SELECT COUNT(*) FROM clean_file_cache", [], |r| {
                r.get::<_, i64>(0)
            })
            .ok()
            .and_then(|v| u64::try_from(v).ok())
            .unwrap_or(0)
    }
}

fn prune_excess_rows(conn: &Connection) {
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM clean_file_cache", [], |r| r.get(0))
        .unwrap_or(0);
    if count > MAX_CLEAN_CACHE_ENTRIES {
        let _ = conn.execute(
            "DELETE FROM clean_file_cache
             WHERE path_key IN (
                 SELECT path_key FROM clean_file_cache
                 ORDER BY cached_at ASC
                 LIMIT ?1
             )",
            params![PRUNE_BATCH_SIZE],
        );
    }
}

fn normalize_cache_path(path: &Path) -> Option<String> {
    let raw = path.to_str()?;
    let trimmed = raw.strip_prefix(r"\\?\").unwrap_or(raw);
    if trimmed.is_empty() {
        return None;
    }
    #[cfg(windows)]
    {
        Some(trimmed.to_ascii_lowercase())
    }
    #[cfg(not(windows))]
    {
        Some(trimmed.to_string())
    }
}

fn system_time_parts(t: SystemTime) -> Option<(i64, i64)> {
    let dur = t.duration_since(UNIX_EPOCH).ok()?;
    let secs = i64::try_from(dur.as_secs()).ok()?;
    let nanos = i64::from(dur.subsec_nanos());
    Some((secs, nanos))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn clean_cache_hits_and_invalidates_on_any_dimension_change() {
        let cache = CleanFileCache::open_in_memory().expect("in-memory cache");
        let path = Path::new(r"C:\Users\alice\Documents\report.pdf");
        let mtime = UNIX_EPOCH + Duration::new(1_700_000_000, 123_456);

        assert!(!cache.is_clean_hit(path, 4096, mtime, 202612060817, 2));

        cache.record_clean(path, 4096, mtime, 202612060817, 2);
        assert_eq!(cache.entry_count(), 1);
        assert!(cache.is_clean_hit(path, 4096, mtime, 202612060817, 2));

        // Any change in size, mtime, db_version, or heuristic sensitivity MUST miss.
        assert!(!cache.is_clean_hit(path, 4097, mtime, 202612060817, 2));
        assert!(!cache.is_clean_hit(path, 4096, mtime + Duration::from_secs(1), 202612060817, 2));
        assert!(!cache.is_clean_hit(path, 4096, mtime, 202612061617, 2));
        assert!(!cache.is_clean_hit(path, 4096, mtime, 202612060817, 3));

        // Pruning after a DB version bump clears stale entries.
        let removed = cache.prune_older_versions(202612061617);
        assert_eq!(removed, 1);
        assert_eq!(cache.entry_count(), 0);
    }
}
