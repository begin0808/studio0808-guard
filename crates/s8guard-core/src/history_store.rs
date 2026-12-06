// SPDX-License-Identifier: MPL-2.0

//! Persistent SQLite scan history store (`s8guard-core`, `v1.6.0`).
//!
//! Stores completed [`ScanSummary`] records durably inside the daemon's data
//! directory so scan audit history survives UI restarts, browser cache clears,
//! and headless service runs, and can be exported into HTML/CSV/JSON reports.

use std::path::Path;
use std::sync::Mutex;

use chrono::{DateTime, Utc};
use rusqlite::{params, Connection};
use s8guard_types::{S8Error, ScanSummary, ScanType};
use uuid::Uuid;

/// Hard maximum number of retained scan summary rows before oldest entries are pruned.
pub const MAX_SCAN_HISTORY_ROWS: i64 = 500;

const SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS scan_history (
    job_id TEXT PRIMARY KEY,
    scan_type TEXT NOT NULL,
    scanned_files INTEGER NOT NULL,
    threats_found INTEGER NOT NULL,
    suspicious_found INTEGER NOT NULL,
    skipped_files INTEGER NOT NULL,
    errors INTEGER NOT NULL,
    duration_ms INTEGER NOT NULL,
    cancelled INTEGER NOT NULL,
    completed_at_utc TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_scan_history_completed
    ON scan_history (completed_at_utc DESC);
";

/// Thread-safe SQLite store for completed [`ScanSummary`] records.
pub struct ScanHistoryStore {
    conn: Mutex<Connection>,
}

impl ScanHistoryStore {
    /// Opens or creates a persistent scan history database at `path`.
    pub fn open(path: &Path) -> Result<Self, S8Error> {
        let conn = Connection::open(path).map_err(|e| S8Error::Database(e.to_string()))?;
        Self::init(conn)
    }

    /// Creates an in-memory scan history database (for tests).
    pub fn open_in_memory() -> Result<Self, S8Error> {
        let conn = Connection::open_in_memory().map_err(|e| S8Error::Database(e.to_string()))?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> Result<Self, S8Error> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 2000;",
        )
        .map_err(|e| S8Error::Database(e.to_string()))?;
        conn.execute_batch(SCHEMA_SQL)
            .map_err(|e| S8Error::Database(e.to_string()))?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Records a completed [`ScanSummary`] and prunes rows beyond [`MAX_SCAN_HISTORY_ROWS`].
    pub fn record(&self, summary: &ScanSummary) -> Result<(), S8Error> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| S8Error::Engine("scan history lock poisoned".to_string()))?;
        let scan_type_str = match summary.scan_type {
            ScanType::Quick => "Quick",
            ScanType::Full => "Full",
            ScanType::Custom => "Custom",
        };
        conn.execute(
            "INSERT OR REPLACE INTO scan_history (
                job_id, scan_type, scanned_files, threats_found, suspicious_found,
                skipped_files, errors, duration_ms, cancelled, completed_at_utc
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                summary.job_id.to_string(),
                scan_type_str,
                i64::try_from(summary.scanned_files).unwrap_or(i64::MAX),
                i64::try_from(summary.threats_found).unwrap_or(i64::MAX),
                i64::try_from(summary.suspicious_found).unwrap_or(i64::MAX),
                i64::try_from(summary.skipped_files).unwrap_or(i64::MAX),
                i64::try_from(summary.errors).unwrap_or(i64::MAX),
                i64::try_from(summary.duration_ms).unwrap_or(i64::MAX),
                i64::from(summary.cancelled),
                summary.completed_at.to_rfc3339(),
            ],
        )
        .map_err(|e| S8Error::Database(e.to_string()))?;

        let _ = conn.execute(
            "DELETE FROM scan_history
             WHERE job_id NOT IN (
                 SELECT job_id FROM scan_history
                 ORDER BY completed_at_utc DESC
                 LIMIT ?1
             )",
            params![MAX_SCAN_HISTORY_ROWS],
        );

        Ok(())
    }

    /// Returns up to `limit` most recent [`ScanSummary`] rows, ordered newest-first.
    pub fn list(&self, limit: usize) -> Result<Vec<ScanSummary>, S8Error> {
        let capped = i64::try_from(limit.clamp(1, 500)).unwrap_or(100);
        let conn = self
            .conn
            .lock()
            .map_err(|_| S8Error::Engine("scan history lock poisoned".to_string()))?;
        let mut stmt = conn
            .prepare(
                "SELECT job_id, scan_type, scanned_files, threats_found, suspicious_found,
                        skipped_files, errors, duration_ms, cancelled, completed_at_utc
                 FROM scan_history
                 ORDER BY completed_at_utc DESC
                 LIMIT ?1",
            )
            .map_err(|e| S8Error::Database(e.to_string()))?;

        struct RawRow {
            job_id: String,
            scan_type: String,
            scanned_files: i64,
            threats_found: i64,
            suspicious_found: i64,
            skipped_files: i64,
            errors: i64,
            duration_ms: i64,
            cancelled: i64,
            completed_at: String,
        }

        let rows = stmt
            .query_map(params![capped], |r| {
                Ok(RawRow {
                    job_id: r.get(0)?,
                    scan_type: r.get(1)?,
                    scanned_files: r.get(2)?,
                    threats_found: r.get(3)?,
                    suspicious_found: r.get(4)?,
                    skipped_files: r.get(5)?,
                    errors: r.get(6)?,
                    duration_ms: r.get(7)?,
                    cancelled: r.get(8)?,
                    completed_at: r.get(9)?,
                })
            })
            .map_err(|e| S8Error::Database(e.to_string()))?;

        let mut out = Vec::new();
        for row_res in rows {
            let r = row_res.map_err(|e| S8Error::Database(e.to_string()))?;
            let Ok(job_id) = Uuid::parse_str(&r.job_id) else {
                continue;
            };
            let scan_type = match r.scan_type.as_str() {
                "Quick" => ScanType::Quick,
                "Full" => ScanType::Full,
                _ => ScanType::Custom,
            };
            let completed_at = DateTime::parse_from_rfc3339(&r.completed_at)
                .map(|dt| dt.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now());
            out.push(ScanSummary {
                job_id,
                scan_type,
                scanned_files: u64::try_from(r.scanned_files).unwrap_or(0),
                threats_found: u64::try_from(r.threats_found).unwrap_or(0),
                suspicious_found: u64::try_from(r.suspicious_found).unwrap_or(0),
                skipped_files: u64::try_from(r.skipped_files).unwrap_or(0),
                errors: u64::try_from(r.errors).unwrap_or(0),
                duration_ms: u64::try_from(r.duration_ms).unwrap_or(0),
                cancelled: r.cancelled != 0,
                completed_at,
            });
        }
        Ok(out)
    }

    /// Deletes all recorded scan history rows.
    pub fn clear(&self) -> Result<(), S8Error> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| S8Error::Engine("scan history lock poisoned".to_string()))?;
        conn.execute("DELETE FROM scan_history", [])
            .map_err(|e| S8Error::Database(e.to_string()))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    fn sample_summary(offset_secs: i64, scan_type: ScanType, scanned: u64) -> ScanSummary {
        ScanSummary {
            job_id: Uuid::new_v4(),
            scan_type,
            scanned_files: scanned,
            threats_found: 0,
            suspicious_found: 0,
            skipped_files: 1,
            errors: 0,
            duration_ms: 420,
            cancelled: false,
            completed_at: Utc::now() + Duration::seconds(offset_secs),
        }
    }

    #[test]
    fn scan_history_persists_orders_newest_first_and_clears() {
        let store = ScanHistoryStore::open_in_memory().expect("open");
        let older = sample_summary(-60, ScanType::Quick, 120);
        let newer = sample_summary(0, ScanType::Full, 999);
        store.record(&older).expect("record older");
        store.record(&newer).expect("record newer");

        let list = store.list(10).expect("list");
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].job_id, newer.job_id);
        assert_eq!(list[1].job_id, older.job_id);
        assert_eq!(list[0].scanned_files, 999);

        store.clear().expect("clear");
        assert!(store.list(10).expect("empty").is_empty());
    }
}
