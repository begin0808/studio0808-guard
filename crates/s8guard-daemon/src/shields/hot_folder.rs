// SPDX-License-Identifier: MPL-2.0

//! Hot-folder real-time shield runtime (Windows).
//!
//! Thread layout (all joined on [`HotFolderShield::stop`]):
//!
//! ```text
//! watcher threads (1 per folder) --WatchMsg--> coordinator --ScanRequest--> scan worker
//!   ReadDirectoryChangesW             300 ms debounce,            (path,size,mtime) cache,
//!                                     exclusions, policy,          ScanEngine::scan_file,
//!                                     write-completion probe       ShieldAlert / quarantine
//! ```
//!
//! Anti-feedback-loop rules: the guard's own data, quarantine, database and
//! log directories and every canary decoy are excluded before debouncing;
//! the watch filter has no last-access bit, so the shield's own read-only
//! scans never generate notifications; and unchanged files that were already
//! scanned are skipped by the recent-scan cache.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use s8guard_pal_win::{
    known_folder_path, DirChangeKind, DirectoryWatcher, KnownFolder, WatchFilter, WindowsPlatform,
};
use s8guard_types::{IpcEvent, S8Error, ScanVerdict, ThreatSeverity};
use tracing::{debug, info, warn};

use super::canary_content::{is_canary_derivative_name, is_canary_file_name};
use super::debounce::{
    classify_candidate, key_is_under, looks_like_pe, path_key, CandidateDecision, EventDebouncer,
    FileStamp, HotFolderPolicy, HotFolderSpec, PathExclusions, ReadyFile, RecentScanCache,
    RecordOutcome, MAX_PENDING_PATHS, MAX_WRITE_DEFER, WRITE_LOCK_RECHECK,
};
use super::watch_thread::{spawn_watchers, WatchMsg};
use super::{HotFolderStats, ShieldContext, HOT_FOLDER_SHIELD};

/// Idle wait of the coordinator and worker loops.
const IDLE_POLL: Duration = Duration::from_millis(200);

/// Bounded hand-off queue between coordinator and scan worker.
const SCAN_QUEUE_CAPACITY: usize = 512;

/// Retry delay when the scan queue is full.
const QUEUE_FULL_RETRY: Duration = Duration::from_millis(100);

/// After a kernel buffer overflow, files modified this recently are rescanned.
const OVERFLOW_RESCAN_WINDOW: Duration = Duration::from_secs(120);

/// Upper bound of directory entries inspected after an overflow.
const OVERFLOW_RESCAN_MAX_ENTRIES: usize = 512;

/// Maximum number of queued messages drained per coordinator wake-up.
const MAX_DRAIN_PER_WAKE: usize = 4096;

#[derive(Debug, Clone)]
struct WatchedRoot {
    root: PathBuf,
    root_key: String,
    spec: HotFolderSpec,
}

#[derive(Debug)]
struct ScanRequest {
    path: PathBuf,
    events: u32,
    first_seen: Instant,
}

/// Running hot-folder shield.
pub(crate) struct HotFolderShield {
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
    roots: Vec<PathBuf>,
}

/// Default hot folders: Downloads and Desktop (all files at top level, risky
/// types below), `%TEMP%` (risky types / PE images only) and the per-user and
/// all-users Startup folders (all files).
pub(crate) fn default_hot_folder_specs() -> Vec<HotFolderSpec> {
    let mut out = Vec::new();
    for folder in [KnownFolder::Downloads, KnownFolder::Desktop] {
        match known_folder_path(folder) {
            Ok(path) => out.push(HotFolderSpec {
                path,
                recursive: true,
                top_level: HotFolderPolicy::AllFiles,
                nested: HotFolderPolicy::RiskyTypesOnly,
            }),
            Err(err) => {
                debug!(?folder, error = %err, "known folder unavailable for hot-folder shield")
            }
        }
    }
    let mut temps = vec![std::env::temp_dir()];
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        if !local.trim().is_empty() {
            temps.push(PathBuf::from(local.trim()).join("Temp"));
        }
    }
    for temp in temps {
        out.push(HotFolderSpec {
            path: temp,
            recursive: true,
            top_level: HotFolderPolicy::RiskyTypesOnly,
            nested: HotFolderPolicy::RiskyTypesOnly,
        });
    }
    for folder in [KnownFolder::Startup, KnownFolder::CommonStartup] {
        if let Ok(path) = known_folder_path(folder) {
            out.push(HotFolderSpec {
                path,
                recursive: false,
                top_level: HotFolderPolicy::AllFiles,
                nested: HotFolderPolicy::AllFiles,
            });
        }
    }
    out.retain(|spec| spec.path.is_dir());
    out
}

/// The guard's own directories, excluded from hot-folder scanning to prevent
/// self-triggered scan loops (quarantine writes, SQLite journals, logs).
pub(crate) fn build_exclusions(ctx: &ShieldContext) -> PathExclusions {
    let platform = WindowsPlatform::new();
    let mut ex = PathExclusions::new();
    let mut candidates = vec![ctx.data_dir.clone()];
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        if !local.trim().is_empty() {
            let base = PathBuf::from(local.trim());
            candidates.push(base.join("Studio0808Guard"));
            candidates.push(base.join("com.studio0808.guard"));
        }
    }
    for path in candidates {
        ex.add(&path);
        // Also exclude the real location (8.3 names, redirected folders).
        if let Ok(real) = platform.resolve_final_path(&path) {
            ex.add(&real);
        }
    }
    ex
}

fn is_decoy(path: &Path) -> bool {
    path.file_name()
        .map(|n| n.to_string_lossy())
        .is_some_and(|n| is_canary_file_name(&n) || is_canary_derivative_name(&n))
}

impl HotFolderShield {
    /// Opens watchers for `specs` and starts the shield threads.
    pub(crate) fn start(
        ctx: &ShieldContext,
        specs: Vec<HotFolderSpec>,
        exclusions: PathExclusions,
        window: Duration,
        stats: Arc<HotFolderStats>,
    ) -> Result<Self, S8Error> {
        let mut watchers = Vec::new();
        let mut roots: Vec<WatchedRoot> = Vec::new();
        for spec in specs {
            if exclusions.contains(&spec.path) {
                warn!(path = %spec.path.display(), "hot folder lies inside a guard directory; skipped");
                continue;
            }
            match DirectoryWatcher::open(&spec.path, spec.recursive, WatchFilter::content_changes())
            {
                Ok(w) => {
                    let root = w.root().to_path_buf();
                    let root_key = path_key(&root);
                    if roots.iter().any(|r| r.root_key == root_key) {
                        continue; // %TEMP% and %LOCALAPPDATA%\Temp are often the same.
                    }
                    roots.push(WatchedRoot {
                        root,
                        root_key,
                        spec,
                    });
                    watchers.push(w);
                }
                Err(err) => {
                    warn!(path = %spec.path.display(), error = %err, "cannot watch hot folder");
                }
            }
        }
        if watchers.is_empty() {
            return Err(S8Error::Platform(
                "no hot folder could be watched".to_string(),
            ));
        }

        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel::<WatchMsg>();
        let armed = spawn_watchers(watchers, "hot", &tx, &stop);
        drop(tx);
        if armed.is_empty() {
            return Err(S8Error::Platform(
                "no hot-folder watcher could be armed".to_string(),
            ));
        }
        let active_roots: Vec<PathBuf> = armed.iter().map(|a| a.root.clone()).collect();
        let mut threads: Vec<JoinHandle<()>> = armed.into_iter().map(|a| a.handle).collect();

        let (scan_tx, scan_rx) = mpsc::sync_channel::<ScanRequest>(SCAN_QUEUE_CAPACITY);
        let coordinator = Coordinator {
            rx,
            scan_tx,
            roots,
            exclusions,
            debouncer: EventDebouncer::new(window, MAX_WRITE_DEFER, MAX_PENDING_PATHS),
            stats: Arc::clone(&stats),
            ctx: ctx.clone(),
            platform: WindowsPlatform::new(),
        };
        let coord_stop = Arc::clone(&stop);
        let spawned = thread::Builder::new()
            .name("s8g-hot-coordinator".to_string())
            .spawn(move || coordinator.run(&coord_stop));
        match spawned {
            Ok(h) => threads.push(h),
            Err(err) => {
                stop.store(true, Ordering::Release);
                for t in threads {
                    let _ = t.join();
                }
                return Err(S8Error::Platform(format!(
                    "cannot spawn hot-folder coordinator: {err}"
                )));
            }
        }

        let worker_ctx = ctx.clone();
        let worker_stop = Arc::clone(&stop);
        let spawned = thread::Builder::new()
            .name("s8g-hot-scanner".to_string())
            .spawn(move || run_scan_worker(&scan_rx, &worker_ctx, &stats, &worker_stop));
        match spawned {
            Ok(h) => threads.push(h),
            Err(err) => {
                stop.store(true, Ordering::Release);
                for t in threads {
                    let _ = t.join();
                }
                return Err(S8Error::Platform(format!(
                    "cannot spawn hot-folder scan worker: {err}"
                )));
            }
        }

        Ok(Self {
            stop,
            threads,
            roots: active_roots,
        })
    }

    /// Normalised roots actually being watched.
    pub(crate) fn roots(&self) -> &[PathBuf] {
        &self.roots
    }

    /// Stops and joins every shield thread (returns within ~`WATCH_POLL`).
    pub(crate) fn stop(self) {
        self.stop.store(true, Ordering::Release);
        for t in self.threads {
            if t.join().is_err() {
                warn!("hot-folder shield thread panicked during shutdown");
            }
        }
    }
}

struct Coordinator {
    rx: Receiver<WatchMsg>,
    scan_tx: SyncSender<ScanRequest>,
    roots: Vec<WatchedRoot>,
    exclusions: PathExclusions,
    debouncer: EventDebouncer,
    stats: Arc<HotFolderStats>,
    ctx: ShieldContext,
    platform: WindowsPlatform,
}

impl Coordinator {
    fn run(mut self, stop: &AtomicBool) {
        while !stop.load(Ordering::Acquire) {
            let now = Instant::now();
            let wait = self
                .debouncer
                .next_due()
                .map_or(IDLE_POLL, |due| due.saturating_duration_since(now))
                .min(IDLE_POLL);
            match self.rx.recv_timeout(wait) {
                Ok(msg) => {
                    self.handle(msg);
                    for _ in 0..MAX_DRAIN_PER_WAKE {
                        match self.rx.try_recv() {
                            Ok(more) => self.handle(more),
                            Err(_) => break,
                        }
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
            for ready in self.debouncer.take_ready(Instant::now()) {
                self.process_ready(ready);
            }
        }
    }

    fn handle(&mut self, msg: WatchMsg) {
        match msg {
            WatchMsg::Change { change } => {
                self.stats.events_received.fetch_add(1, Ordering::Relaxed);
                if self.exclusions.contains(&change.path) || is_decoy(&change.path) {
                    self.stats.events_excluded.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                match change.kind {
                    DirChangeKind::Added | DirChangeKind::Modified | DirChangeKind::RenamedNew => {
                        match self.debouncer.record(change.path, Instant::now()) {
                            RecordOutcome::Queued => {}
                            RecordOutcome::Coalesced => {
                                self.stats.events_coalesced.fetch_add(1, Ordering::Relaxed);
                            }
                            RecordOutcome::Dropped => {
                                self.stats.events_dropped.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                    DirChangeKind::Removed | DirChangeKind::RenamedOld => {
                        self.debouncer.forget(&change.path);
                    }
                    DirChangeKind::Other(_) => {}
                }
            }
            WatchMsg::Overflow { root } => {
                self.stats.overflows.fetch_add(1, Ordering::Relaxed);
                if let Some(r) = self.roots.get(root) {
                    warn!(root = %r.root.display(), "hot-folder notification buffer overflow; rescanning recent files");
                    let dir = r.root.clone();
                    self.rescan_recent(&dir);
                }
            }
            WatchMsg::Failed { root, error } => {
                if let Some(r) = self.roots.get(root) {
                    warn!(root = %r.root.display(), %error, "hot-folder watcher stopped after repeated errors");
                }
            }
        }
    }

    fn rescan_recent(&mut self, dir: &Path) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        let now = Instant::now();
        for entry in entries.flatten().take(OVERFLOW_RESCAN_MAX_ENTRIES) {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            let recent = meta
                .modified()
                .ok()
                .and_then(|m| SystemTime::now().duration_since(m).ok())
                .is_some_and(|age| age <= OVERFLOW_RESCAN_WINDOW);
            if meta.is_file() && recent && !self.exclusions.contains(&path) && !is_decoy(&path) {
                let _ = self.debouncer.record(path, now);
            }
        }
    }

    fn root_for(&self, path: &Path) -> Option<&WatchedRoot> {
        let key = path_key(path);
        self.roots
            .iter()
            .filter(|r| key_is_under(&key, &r.root_key))
            .max_by_key(|r| r.root_key.len())
    }

    fn process_ready(&mut self, ready: ReadyFile) {
        let path = ready.path.clone();
        let Some(root) = self.root_for(&path).cloned() else {
            return;
        };
        if FileStamp::of(&path).is_none() {
            return; // Deleted meanwhile, a directory, or a symlink.
        }
        let decision = classify_candidate(&path, &root.root, &root.spec);
        if decision == CandidateDecision::SkipTransient {
            self.stats.skipped_transient.fetch_add(1, Ordering::Relaxed);
            return;
        }

        // Write-completion detection: wait while a writer still holds it.
        if matches!(self.platform.is_file_write_locked(&path), Ok(true))
            && self
                .debouncer
                .defer(ready.clone(), Instant::now(), WRITE_LOCK_RECHECK)
        {
            self.stats.write_deferrals.fetch_add(1, Ordering::Relaxed);
            return;
        }

        if decision == CandidateDecision::SniffHeader && !self.sniff_pe(&path) {
            self.stats.skipped_policy.fetch_add(1, Ordering::Relaxed);
            return;
        }

        let request = ScanRequest {
            path,
            events: ready.events,
            first_seen: ready.first_seen,
        };
        match self.scan_tx.try_send(request) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                if !self
                    .debouncer
                    .defer(ready, Instant::now(), QUEUE_FULL_RETRY)
                {
                    self.stats.events_dropped.fetch_add(1, Ordering::Relaxed);
                    warn!("hot-folder scan queue saturated; dropping a stale request");
                }
            }
            Err(TrySendError::Disconnected(_)) => {}
        }
    }

    fn sniff_pe(&self, path: &Path) -> bool {
        let Ok(file) = self.ctx.pal.open_safe_readonly(path) else {
            return false;
        };
        let mut header = Vec::with_capacity(2);
        if file.take(2).read_to_end(&mut header).is_err() {
            return false;
        }
        looks_like_pe(&header)
    }
}

fn run_scan_worker(
    rx: &Receiver<ScanRequest>,
    ctx: &ShieldContext,
    stats: &HotFolderStats,
    stop: &AtomicBool,
) {
    let mut cache = RecentScanCache::default();
    while !stop.load(Ordering::Acquire) {
        let request = match rx.recv_timeout(IDLE_POLL) {
            Ok(r) => r,
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => break,
        };
        let Some(stamp) = FileStamp::of(&request.path) else {
            continue;
        };
        let now = Instant::now();
        if cache.is_fresh_clean(&request.path, &stamp, now) {
            stats.cache_hits.fetch_add(1, Ordering::Relaxed);
            continue;
        }

        let report = ctx.scan_engine.scan_file(&request.path);
        stats.scans_performed.fetch_add(1, Ordering::Relaxed);
        debug!(
            path = %request.path.display(),
            coalesced_events = request.events,
            latency_ms = request.first_seen.elapsed().as_millis() as u64,
            verdict = ?report.verdict,
            "hot-folder scan finished"
        );

        match &report.verdict {
            ScanVerdict::Clean
            | ScanVerdict::WhitelistedTrustedSigner { .. }
            | ScanVerdict::WhitelistedCloudKillSwitch
            | ScanVerdict::SkippedTooLarge { .. } => cache.insert(&request.path, stamp, now),
            ScanVerdict::Malicious {
                threat_name,
                severity,
                ..
            } => {
                // Remember (path, stamp) so an unchanged detected file does not
                // re-alert on every touch; any change rescans it.
                cache.insert(&request.path, stamp, now);
                let action = respond_to_malicious(ctx, &report.path, threat_name, *severity);
                ctx.publish(IpcEvent::ThreatDetected {
                    job_id: None,
                    report: report.clone(),
                });
                warn!(path = %report.path.display(), threat = %threat_name, %action, "hot-folder shield detection");
                ctx.alert(HOT_FOLDER_SHIELD, &report.path, None, action);
                stats.alerts_raised.fetch_add(1, Ordering::Relaxed);
            }
            ScanVerdict::Suspicious { .. } => {
                cache.insert(&request.path, stamp, now);
                ctx.publish(IpcEvent::ThreatDetected {
                    job_id: None,
                    report: report.clone(),
                });
            }
            ScanVerdict::SkippedLocked
            | ScanVerdict::SkippedReparsePoint
            | ScanVerdict::Error { .. } => {}
        }
    }
}

fn respond_to_malicious(
    ctx: &ShieldContext,
    path: &Path,
    threat_name: &str,
    severity: ThreatSeverity,
) -> String {
    let auto_quarantine = ctx
        .config_snapshot()
        .is_some_and(|c| c.auto_quarantine_critical);
    if auto_quarantine && severity == ThreatSeverity::Critical {
        match ctx
            .quarantine
            .quarantine_file(ctx.pal.as_ref(), path, threat_name, severity)
        {
            Ok(entry) => {
                info!(entry_id = %entry.id, path = %path.display(), "hot-folder shield auto-quarantined critical threat");
                format!("QUARANTINED {threat_name} (entry {})", entry.id)
            }
            Err(err) => {
                format!("DETECTED {threat_name} ({severity:?}); auto-quarantine failed: {err}")
            }
        }
    } else {
        format!("DETECTED {threat_name} ({severity:?}); awaiting user action")
    }
}
