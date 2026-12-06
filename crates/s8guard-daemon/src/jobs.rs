// SPDX-License-Identifier: MPL-2.0

//! Concurrent scan job registry, cancellation coordination, graceful shutdown
//! draining, and `Quick` / `Full` / `Custom` target path resolution.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use s8guard_types::{S8Error, ScanType};
use tokio::task::JoinHandle;
use tracing::warn;
use uuid::Uuid;

/// Hard upper bound on simultaneously active scan jobs to prevent CPU/I/O DoS.
pub const MAX_CONCURRENT_SCAN_JOBS: usize = 4;

struct JobEntry {
    cancel_flag: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

/// Thread-safe registry tracking active background scan jobs and their
/// lock-free cancellation flags.
#[derive(Default)]
pub struct ScanJobManager {
    jobs: Mutex<HashMap<Uuid, JobEntry>>,
}

impl ScanJobManager {
    /// Creates an empty [`ScanJobManager`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Reserves a slot for a new scan job and returns its `(job_id, cancel_flag)`.
    ///
    /// Returns [`S8Error::Engine`] if [`MAX_CONCURRENT_SCAN_JOBS`] are already running.
    pub fn register_job(&self) -> Result<(Uuid, Arc<AtomicBool>), S8Error> {
        let mut guard = self
            .jobs
            .lock()
            .map_err(|_| S8Error::Engine("scan job registry lock poisoned".to_string()))?;

        if guard.len() >= MAX_CONCURRENT_SCAN_JOBS {
            return Err(S8Error::Engine(format!(
                "maximum concurrent scan jobs reached ({MAX_CONCURRENT_SCAN_JOBS})"
            )));
        }

        let job_id = Uuid::new_v4();
        let cancel_flag = Arc::new(AtomicBool::new(false));
        guard.insert(
            job_id,
            JobEntry {
                cancel_flag: Arc::clone(&cancel_flag),
                handle: None,
            },
        );
        Ok((job_id, cancel_flag))
    }

    /// Associates the spawned background [`JoinHandle`] with a registered job.
    pub fn attach_handle(&self, job_id: Uuid, handle: JoinHandle<()>) {
        if let Ok(mut guard) = self.jobs.lock() {
            if let Some(entry) = guard.get_mut(&job_id) {
                entry.handle = Some(handle);
            }
        }
    }

    /// Removes a completed or failed job from the registry.
    pub fn finish_job(&self, job_id: Uuid) {
        if let Ok(mut guard) = self.jobs.lock() {
            guard.remove(&job_id);
        }
    }

    /// Signals cancellation for `job_id`. Returns `true` if the job was active.
    #[must_use]
    pub fn cancel_job(&self, job_id: Uuid) -> bool {
        if let Ok(guard) = self.jobs.lock() {
            if let Some(entry) = guard.get(&job_id) {
                entry.cancel_flag.store(true, Ordering::Release);
                return true;
            }
        }
        false
    }

    /// Returns the number of currently active scan jobs.
    #[must_use]
    pub fn active_count(&self) -> u32 {
        self.jobs
            .lock()
            .map(|guard| u32::try_from(guard.len()).unwrap_or(u32::MAX))
            .unwrap_or(0)
    }

    /// Cancels every active scan job and awaits their completion up to `timeout`
    /// during graceful daemon shutdown.
    ///
    /// Returns the number of jobs that were signalled to stop.
    pub async fn cancel_all_and_drain(&self, timeout: Duration) -> usize {
        let handles: Vec<(Uuid, JoinHandle<()>)> = {
            let Ok(mut guard) = self.jobs.lock() else {
                return 0;
            };
            let mut extracted = Vec::with_capacity(guard.len());
            for (job_id, entry) in guard.iter_mut() {
                entry.cancel_flag.store(true, Ordering::Release);
                if let Some(handle) = entry.handle.take() {
                    extracted.push((*job_id, handle));
                }
            }
            extracted
        };

        let count = handles.len();
        if count == 0 {
            return 0;
        }

        let drain_fut = async {
            for (job_id, handle) in handles {
                if let Err(err) = handle.await {
                    warn!(%job_id, error = %err, "scan task join error during shutdown");
                }
            }
        };

        if tokio::time::timeout(timeout, drain_fut).await.is_err() {
            warn!(
                active_jobs = count,
                timeout_secs = timeout.as_secs(),
                "timed out waiting for active scan jobs to drain during shutdown"
            );
        }

        count
    }
}

/// Resolves scan target roots according to [`ScanType`] (`FC-07` Section 2.3):
/// - `Custom`: requires explicit non-empty `paths`.
/// - `Quick`: uses explicit `paths` if supplied; otherwise resolves high-risk
///   user locations (`Downloads`, `Desktop`, `Temp`, `Startup`).
/// - `Full`: uses explicit `paths` if supplied; otherwise discovers mounted
///   system drives (`C:\`..`Z:\` on Windows, `/` on Unix).
pub fn resolve_scan_targets(
    paths: &[PathBuf],
    scan_type: ScanType,
) -> Result<Vec<PathBuf>, S8Error> {
    if !paths.is_empty() {
        return Ok(dedup_paths(paths.iter().cloned()));
    }

    match scan_type {
        ScanType::Custom => Err(S8Error::InvalidConfig(
            "Custom scan requires at least one target path".to_string(),
        )),
        ScanType::Quick => {
            let candidates = default_quick_scan_paths();
            let existing: Vec<PathBuf> = candidates.into_iter().filter(|p| p.exists()).collect();
            if existing.is_empty() {
                return Err(S8Error::Engine(
                    "no default Quick Scan directories were found on this host".to_string(),
                ));
            }
            Ok(dedup_paths(existing))
        }
        ScanType::Full => {
            let roots = default_full_scan_roots();
            if roots.is_empty() {
                return Err(S8Error::Engine(
                    "no scan roots were found for Full Scan".to_string(),
                ));
            }
            Ok(roots)
        }
    }
}

fn dedup_paths(iter: impl IntoIterator<Item = PathBuf>) -> Vec<PathBuf> {
    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut out = Vec::new();
    for p in iter {
        if seen.insert(p.clone()) {
            out.push(p);
        }
    }
    out
}

#[cfg(windows)]
fn default_quick_scan_paths() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(profile) = std::env::var("USERPROFILE") {
        let base = PathBuf::from(profile);
        out.push(base.join("Downloads"));
        out.push(base.join("Desktop"));
    }
    for var in ["TEMP", "TMP"] {
        if let Ok(tmp) = std::env::var(var) {
            if !tmp.trim().is_empty() {
                out.push(PathBuf::from(tmp));
            }
        }
    }
    if let Ok(appdata) = std::env::var("APPDATA") {
        out.push(
            PathBuf::from(appdata)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Startup"),
        );
    }
    if let Ok(program_data) = std::env::var("ProgramData") {
        out.push(
            PathBuf::from(program_data)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Startup"),
        );
    }
    // Include resolved Windows Registry Run/RunOnce & Scheduled Task executables in Quick Scans.
    for entry in s8guard_pal_win::enumerate_startup_entries() {
        if let Some(exe) = entry.resolved_path {
            if exe.is_file() {
                out.push(exe);
            }
        }
    }
    out
}

#[cfg(not(windows))]
fn default_quick_scan_paths() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(home) = std::env::var("HOME") {
        let base = PathBuf::from(home);
        out.push(base.join("Downloads"));
        out.push(base.join("Desktop"));
    }
    out.push(PathBuf::from("/tmp"));
    out
}

#[cfg(windows)]
fn default_full_scan_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    // Put C:\ first if present, then probe remaining drive letters.
    let c_drive = PathBuf::from(r"C:\");
    if c_drive.exists() {
        roots.push(c_drive);
    }
    for letter in b'A'..=b'Z' {
        if letter == b'C' {
            continue;
        }
        let drive = PathBuf::from(format!("{}:\\", letter as char));
        if drive.exists() {
            roots.push(drive);
        }
    }
    roots
}

#[cfg(not(windows))]
fn default_full_scan_roots() -> Vec<PathBuf> {
    vec![PathBuf::from("/")]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custom_scan_rejects_empty_paths() {
        let err = resolve_scan_targets(&[], ScanType::Custom).expect_err("must require paths");
        assert!(matches!(err, S8Error::InvalidConfig(_)));
    }

    #[test]
    fn quick_scan_resolves_at_least_one_existing_folder() {
        let roots = resolve_scan_targets(&[], ScanType::Quick).expect("quick scan roots");
        assert!(!roots.is_empty());
        assert!(roots.iter().all(|p| p.exists()));
    }
}
