// SPDX-License-Identifier: MPL-2.0

//! Ransomware canary shield runtime (Windows).
//!
//! Lifecycle:
//! 1. **Deploy**: stale decoys from a previous run are removed via the
//!    manifest, then a fresh decoy set (random 256-bit marker) is created in
//!    each protected folder with the PAL's anti-junction create-new write
//!    (`safe_restore_file`) and hidden through a verified handle. The
//!    manifest is written into the restricted-DACL shield state directory.
//! 2. **Watch**: one non-recursive `ReadDirectoryChangesW` watcher per folder;
//!    events are handled immediately (no debounce: every millisecond counts).
//! 3. **Respond**: a modified decoy is re-hashed (any difference, exclusive
//!    lock or reparse replacement is tampering); deletes, renames and
//!    encrypted derivative copies (`*.locked`) are tampering outright. The
//!    holders of the folder's decoys are attributed with Restart Manager,
//!    checked against PID reuse and the hard protection list, and frozen
//!    with `WindowsPlatform::suspend_process_verified`; protected processes
//!    only raise an alert. Every outcome is broadcast as `ShieldAlert`.
//! 4. **Heal**: tampered decoys are re-deployed after a cool-down.
//! 5. **Clean up**: disabling the shield, daemon shutdown, or
//!    `s8guard-daemon --cleanup-canaries` removes every decoy (and derivative
//!    copies) recorded in the manifest, accepting only decoy file names.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use chrono::Utc;
use s8guard_core::{hash_bytes, Sha256Digest};
use s8guard_pal::{PlatformSecurity, SignatureTrust};
use s8guard_pal_win::{
    is_protected_process_name, is_self_product_image, known_folder_path, processes_using_files,
    query_process_identity, DirChangeKind, DirectoryWatcher, FileLockingProcess, KnownFolder,
    ProcessIdentity, WatchFilter, WindowsPlatform,
};
use s8guard_types::{S8Error, ThreatSeverity};
use tracing::{debug, info, warn};

use super::canary_content::{
    build_canary_bytes, generate_canary_token, is_canary_derivative_name, is_canary_file_name,
    CanaryManifest, CanaryManifestEntry, CanarySpec, CANARY_MANIFEST_VERSION, CANARY_SPECS,
};
use super::debounce::{key_is_under, path_key};
use super::watch_thread::{spawn_watchers, WatchMsg};
use super::{
    is_system_location, CanaryStats, FrozenProcess, ShieldContext, TerminationOutcome,
    CANARY_SHIELD,
};
use crate::config_store::{read_file_bounded_safe, write_atomic_safe};

/// Largest decoy (or derivative copy) the shield will read or delete.
const MAX_DECOY_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum manifest size / entries accepted on cleanup.
const MAX_MANIFEST_BYTES: u64 = 512 * 1024;
const MAX_MANIFEST_ENTRIES: usize = 4096;
/// Directory entries inspected per folder when sweeping derivative copies.
const MAX_SWEEP_ENTRIES: usize = 20_000;

/// Events for a decoy during our own (re)deployment are verified after this.
const SELF_WRITE_GRACE: Duration = Duration::from_millis(1500);
/// A `RenamedOld` without a paired `RenamedNew` within this window means the
/// decoy was moved out of the folder.
const RENAME_PAIR_WINDOW: Duration = Duration::from_millis(150);
/// Minimum spacing of responses for the same decoy without new evidence.
const RESPONSE_THROTTLE: Duration = Duration::from_millis(250);
/// Restart Manager attribution retries (the writer may be between calls).
const ATTRIBUTION_DELAYS_MS: [u64; 4] = [0, 25, 50, 100];
/// Recent non-decoy activity in a protected folder kept as suspects.
const SUSPECT_WINDOW: Duration = Duration::from_secs(3);
const MAX_SUSPECT_PATHS: usize = 32;
/// Tampered decoys are re-deployed after this cool-down.
pub(crate) const DEFAULT_HEAL_DELAY: Duration = Duration::from_secs(10);
const HEAL_TICK: Duration = Duration::from_secs(1);
const MAX_HEAL_FAILURES: u32 = 3;
const IDLE_POLL: Duration = Duration::from_millis(200);
/// Threat name used when quarantining the image of a terminated process.
const CANARY_THREAT_NAME: &str = "Behavior.Ransomware.CanaryTrap";
/// Names of core processes expected under `%SystemRoot%`.
const CORE_SYSTEM_NAMES: &[&str] = &[
    "svchost.exe",
    "csrss.exe",
    "lsass.exe",
    "services.exe",
    "smss.exe",
    "wininit.exe",
    "winlogon.exe",
    "dwm.exe",
    "explorer.exe",
    "searchindexer.exe",
    "sihost.exe",
    "ctfmon.exe",
    "taskhostw.exe",
    "fontdrvhost.exe",
    "runtimebroker.exe",
];

/// Default protected folders: Documents, Pictures and Desktop of the user the
/// daemon runs as (system profile locations are excluded).
pub(crate) fn default_canary_dirs() -> Vec<PathBuf> {
    let mut out = Vec::new();
    for folder in [
        KnownFolder::Documents,
        KnownFolder::Pictures,
        KnownFolder::Desktop,
    ] {
        match known_folder_path(folder) {
            Ok(p) if p.is_dir() && !is_system_location(&p) => out.push(p),
            Ok(p) => debug!(?folder, path = %p.display(), "skipping canary folder"),
            Err(err) => debug!(?folder, error = %err, "known folder unavailable for canary shield"),
        }
    }
    out
}

/// Why a decoy is considered tampered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TamperKind {
    Modified,
    Deleted,
    Renamed,
    MovedAway,
    EncryptedCopy,
}

impl std::fmt::Display for TamperKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Modified => "modified",
            Self::Deleted => "deleted",
            Self::Renamed => "renamed",
            Self::MovedAway => "moved away",
            Self::EncryptedCopy => "encrypted copy created",
        })
    }
}

/// What to do with a process attributed to a tampered decoy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ResponseDecision {
    /// Suspend it.
    Freeze,
    /// Report only (protected process); the string explains why.
    AlertOnly(String),
}

fn under_system_root(path: &Path) -> bool {
    let root = std::env::var("SystemRoot")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| r"C:\Windows".to_string());
    key_is_under(&path_key(path), &path_key(Path::new(root.trim())))
}

/// Hard protection policy (pure): never freeze system-core, shell, indexer,
/// Defender or Studio0808 Guard processes; flag protected names running
/// outside `%SystemRoot%` as a possible masquerade.
pub(crate) fn decide_response(identity: &ProcessIdentity) -> ResponseDecision {
    if is_protected_process_name(&identity.image_name) {
        let lower = identity.image_name.to_ascii_lowercase();
        if CORE_SYSTEM_NAMES.contains(&lower.as_str()) && !under_system_root(&identity.image_path) {
            return ResponseDecision::AlertOnly(format!(
                "protected system name running from an unexpected location ({}), possible masquerade",
                identity.image_path.display()
            ));
        }
        return ResponseDecision::AlertOnly("protected system/shell process".to_string());
    }
    if is_self_product_image(&identity.image_path) {
        return ResponseDecision::AlertOnly("Studio0808 Guard component".to_string());
    }
    ResponseDecision::Freeze
}

#[derive(Debug, Clone)]
struct CanaryRecord {
    path: PathBuf,
    key: String,
    dir_key: String,
    spec: &'static CanarySpec,
    expected: Sha256Digest,
    self_write_until: Option<Instant>,
    tampered_at: Option<Instant>,
    last_response: Option<Instant>,
    heal_failures: u32,
}

impl CanaryRecord {
    fn new(path: PathBuf, spec: &'static CanarySpec, expected: Sha256Digest) -> Self {
        let key = path_key(&path);
        let dir_key = path.parent().map(path_key).unwrap_or_default();
        Self {
            path,
            key,
            dir_key,
            spec,
            expected,
            self_write_until: None,
            tampered_at: None,
            last_response: None,
            heal_failures: 0,
        }
    }

    fn in_self_write(&self, now: Instant) -> bool {
        self.self_write_until.is_some_and(|t| now < t)
    }
}

/// Deletes a decoy or derivative copy through the PAL's anti-junction,
/// handle-based delete. Refuses anything that is not a decoy name or is
/// unexpectedly large. Returns `Ok(false)` if the file does not exist.
fn remove_decoy_file(platform: &WindowsPlatform, path: &Path) -> Result<bool, S8Error> {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    if !(is_canary_file_name(&name) || is_canary_derivative_name(&name)) {
        return Err(S8Error::Platform(format!(
            "refusing to delete non-decoy file {}",
            path.display()
        )));
    }
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(S8Error::Io(err)),
    };
    if !meta.is_file() || meta.len() > MAX_DECOY_BYTES {
        return Err(S8Error::Platform(format!(
            "refusing to delete unexpected decoy object {}",
            path.display()
        )));
    }
    match platform.safe_extract_and_delete(path) {
        Ok(_) => Ok(true),
        Err(S8Error::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err),
    }
}

fn deploy_one(
    platform: &WindowsPlatform,
    dir: &Path,
    spec: &'static CanarySpec,
    token: &str,
) -> Result<CanaryRecord, S8Error> {
    let path = dir.join(spec.file_name);
    if fs::symlink_metadata(&path).is_ok() {
        remove_decoy_file(platform, &path)?;
    }
    let bytes = build_canary_bytes(spec.kind, token)?;
    platform.safe_restore_file(&path, &bytes)?;
    if let Err(err) = platform.set_hidden_attribute(&path) {
        warn!(path = %path.display(), error = %err, "could not hide canary decoy");
    }
    Ok(CanaryRecord::new(path, spec, hash_bytes(&bytes)))
}

fn validate_canary_dir(dir: &Path, ctx: &ShieldContext) -> Result<(), String> {
    if !dir.is_absolute() {
        return Err("not an absolute path".to_string());
    }
    let meta = fs::symlink_metadata(dir).map_err(|e| e.to_string())?;
    if !meta.is_dir() {
        return Err("not a directory (or a symlink)".to_string());
    }
    if is_system_location(dir) {
        return Err("system location".to_string());
    }
    if key_is_under(&path_key(dir), &path_key(&ctx.data_dir)) {
        return Err("inside the guard data directory".to_string());
    }
    Ok(())
}

fn write_manifest(path: &Path, records: &[CanaryRecord]) -> Result<(), S8Error> {
    let manifest = CanaryManifest {
        version: CANARY_MANIFEST_VERSION,
        deployed_at: Utc::now(),
        files: records
            .iter()
            .map(|r| CanaryManifestEntry {
                path: r.path.clone(),
                sha256: r.expected.to_hex(),
            })
            .collect(),
    };
    let bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|err| S8Error::Engine(format!("cannot serialize canary manifest: {err}")))?;
    write_atomic_safe(path, &bytes)
}

/// Outcome of a manifest-driven cleanup.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct CleanupReport {
    pub(crate) removed: usize,
    pub(crate) failed: usize,
}

/// Removes every decoy in the manifest plus derivative copies in the same
/// folders, then deletes the manifest if nothing failed.
pub(crate) fn cleanup_from_manifest(manifest_path: &Path) -> CleanupReport {
    let mut report = CleanupReport::default();
    let manifest = match read_file_bounded_safe(manifest_path, MAX_MANIFEST_BYTES).and_then(|b| {
        serde_json::from_slice::<CanaryManifest>(&b)
            .map_err(|err| S8Error::InvalidConfig(format!("invalid canary manifest: {err}")))
    }) {
        Ok(m) => m,
        Err(err) => {
            warn!(path = %manifest_path.display(), error = %err, "cannot read canary manifest; nothing removed");
            report.failed += 1;
            return report;
        }
    };

    let platform = WindowsPlatform::new();
    let mut dirs: Vec<PathBuf> = Vec::new();
    for entry in manifest.files.iter().take(MAX_MANIFEST_ENTRIES) {
        let name = entry
            .path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if !entry.path.is_absolute() || !is_canary_file_name(&name) {
            warn!(path = %entry.path.display(), "manifest entry is not a decoy; refusing to delete");
            report.failed += 1;
            continue;
        }
        match remove_decoy_file(&platform, &entry.path) {
            Ok(true) => report.removed += 1,
            Ok(false) => {}
            Err(err) => {
                warn!(path = %entry.path.display(), error = %err, "failed to remove canary decoy");
                report.failed += 1;
            }
        }
        if let Some(parent) = entry.path.parent() {
            if !dirs.iter().any(|d| path_key(d) == path_key(parent)) {
                dirs.push(parent.to_path_buf());
            }
        }
    }

    for dir in dirs {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten().take(MAX_SWEEP_ENTRIES) {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !is_canary_derivative_name(&name) {
                continue;
            }
            match remove_decoy_file(&platform, &entry.path()) {
                Ok(true) => report.removed += 1,
                Ok(false) => {}
                Err(err) => {
                    warn!(path = %entry.path().display(), error = %err, "failed to remove decoy derivative");
                    report.failed += 1;
                }
            }
        }
    }

    if report.failed == 0 {
        if let Err(err) = fs::remove_file(manifest_path) {
            if err.kind() != std::io::ErrorKind::NotFound {
                warn!(error = %err, "failed to remove canary manifest");
            }
        }
    }
    info!(
        removed = report.removed,
        failed = report.failed,
        "canary decoy cleanup finished"
    );
    report
}

/// Running canary shield.
pub(crate) struct CanaryShield {
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
    deployed: Vec<PathBuf>,
    manifest_path: PathBuf,
}

impl CanaryShield {
    /// Deploys decoys into `dirs`, starts watching them and spawns the
    /// response coordinator.
    pub(crate) fn start(
        ctx: &ShieldContext,
        dirs: Vec<PathBuf>,
        stats: Arc<CanaryStats>,
        heal_delay: Duration,
    ) -> Result<Self, S8Error> {
        let manifest_path = ctx.manifest_path();
        if manifest_path.exists() {
            let stale = cleanup_from_manifest(&manifest_path);
            info!(
                removed = stale.removed,
                "removed stale canary decoys from a previous run"
            );
        }

        let platform = WindowsPlatform::new();
        let token = generate_canary_token();

        // Open watchers first so decoys are keyed by the watcher's
        // normalised root (the same form events are reported in).
        let mut watchers = Vec::new();
        let mut roots = Vec::new();
        for dir in dirs {
            if let Err(reason) = validate_canary_dir(&dir, ctx) {
                warn!(path = %dir.display(), %reason, "skipping canary folder");
                continue;
            }
            match DirectoryWatcher::open(&dir, false, WatchFilter::content_changes()) {
                Ok(w) => {
                    let root = w.root().to_path_buf();
                    if roots
                        .iter()
                        .any(|r: &PathBuf| path_key(r) == path_key(&root))
                    {
                        continue;
                    }
                    roots.push(root);
                    watchers.push(w);
                }
                Err(err) => {
                    warn!(path = %dir.display(), error = %err, "cannot watch canary folder")
                }
            }
        }
        if watchers.is_empty() {
            return Err(S8Error::Platform(
                "no canary folder could be watched".to_string(),
            ));
        }

        let mut records = Vec::new();
        for root in &roots {
            for spec in CANARY_SPECS {
                match deploy_one(&platform, root, spec, &token) {
                    Ok(rec) => records.push(rec),
                    Err(err) => {
                        warn!(dir = %root.display(), file = spec.file_name, error = %err, "failed to deploy canary decoy");
                    }
                }
            }
        }
        if records.is_empty() {
            return Err(S8Error::Platform(
                "no canary decoy could be deployed".to_string(),
            ));
        }
        if let Err(err) = write_manifest(&manifest_path, &records) {
            for rec in &records {
                let _ = remove_decoy_file(&platform, &rec.path);
            }
            return Err(err);
        }

        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel::<WatchMsg>();
        let armed = spawn_watchers(watchers, "canary", &tx, &stop);
        drop(tx);
        if armed.is_empty() {
            let _ = cleanup_from_manifest(&manifest_path);
            return Err(S8Error::Platform(
                "no canary watcher could be armed".to_string(),
            ));
        }
        let mut threads: Vec<JoinHandle<()>> = armed.into_iter().map(|a| a.handle).collect();

        let deployed: Vec<PathBuf> = records.iter().map(|r| r.path.clone()).collect();
        let coordinator = CanaryCoordinator {
            ctx: ctx.clone(),
            platform,
            records,
            token,
            stats,
            manifest_path: manifest_path.clone(),
            deferred: Vec::new(),
            pending_rename: None,
            recent_activity: Vec::new(),
            last_heal: Instant::now(),
            heal_delay,
        };
        let coord_stop = Arc::clone(&stop);
        match thread::Builder::new()
            .name("s8g-canary-coordinator".to_string())
            .spawn(move || coordinator.run(&rx, &coord_stop))
        {
            Ok(h) => threads.push(h),
            Err(err) => {
                stop.store(true, Ordering::Release);
                for t in threads {
                    let _ = t.join();
                }
                let _ = cleanup_from_manifest(&manifest_path);
                return Err(S8Error::Platform(format!(
                    "cannot spawn canary coordinator: {err}"
                )));
            }
        }

        Ok(Self {
            stop,
            threads,
            deployed,
            manifest_path,
        })
    }

    pub(crate) fn deployed_paths(&self) -> &[PathBuf] {
        &self.deployed
    }

    /// Stops watching, then removes every decoy (clean disable / shutdown).
    pub(crate) fn stop_and_cleanup(self, _ctx: &ShieldContext) {
        self.stop.store(true, Ordering::Release);
        for t in self.threads {
            if t.join().is_err() {
                warn!("canary shield thread panicked during shutdown");
            }
        }
        let _ = cleanup_from_manifest(&self.manifest_path);
    }
}

struct CanaryCoordinator {
    ctx: ShieldContext,
    platform: WindowsPlatform,
    records: Vec<CanaryRecord>,
    token: String,
    stats: Arc<CanaryStats>,
    manifest_path: PathBuf,
    deferred: Vec<(usize, Instant)>,
    pending_rename: Option<(usize, Instant)>,
    recent_activity: Vec<(PathBuf, String, Instant)>,
    last_heal: Instant,
    heal_delay: Duration,
}

enum ContentState {
    Intact,
    Tampered(&'static str),
    Unknown,
}

impl CanaryCoordinator {
    fn run(mut self, rx: &Receiver<WatchMsg>, stop: &AtomicBool) {
        while !stop.load(Ordering::Acquire) {
            let now = Instant::now();
            let mut wait = IDLE_POLL;
            if let Some(due) = self.deferred.iter().map(|(_, d)| *d).min() {
                wait = wait.min(due.saturating_duration_since(now));
            }
            if let Some((_, at)) = self.pending_rename {
                wait = wait.min((at + RENAME_PAIR_WINDOW).saturating_duration_since(now));
            }
            match rx.recv_timeout(wait) {
                Ok(msg) => {
                    self.handle(msg);
                    while let Ok(more) = rx.try_recv() {
                        self.handle(more);
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
            let now = Instant::now();
            if let Some((idx, at)) = self.pending_rename {
                if now.saturating_duration_since(at) >= RENAME_PAIR_WINDOW {
                    self.pending_rename = None;
                    self.trigger(idx, TamperKind::MovedAway, Vec::new());
                }
            }
            self.run_due_verifications(now);
            if now.saturating_duration_since(self.last_heal) >= HEAL_TICK {
                self.last_heal = now;
                self.heal(now);
            }
        }
    }

    fn handle(&mut self, msg: WatchMsg) {
        let change = match msg {
            WatchMsg::Change { change } => change,
            WatchMsg::Overflow { .. } => {
                // Changes were lost: verify every decoy right away.
                for idx in 0..self.records.len() {
                    self.verify_and_maybe_trigger(idx, TamperKind::Modified);
                }
                return;
            }
            WatchMsg::Failed { error, .. } => {
                warn!(%error, "canary folder watcher stopped after repeated errors");
                return;
            }
        };
        let now = Instant::now();
        let key = path_key(&change.path);

        if let Some(idx) = self.records.iter().position(|r| r.key == key) {
            if self.records[idx].in_self_write(now) {
                let until = self.records[idx].self_write_until.unwrap_or(now);
                self.defer_verification(idx, until);
                return;
            }
            match change.kind {
                DirChangeKind::Removed => self.trigger(idx, TamperKind::Deleted, Vec::new()),
                DirChangeKind::RenamedOld => {
                    if let Some((prev, _)) = self.pending_rename.take() {
                        self.trigger(prev, TamperKind::MovedAway, Vec::new());
                    }
                    self.pending_rename = Some((idx, now));
                }
                DirChangeKind::Modified
                | DirChangeKind::Added
                | DirChangeKind::RenamedNew
                | DirChangeKind::Other(_) => {
                    self.verify_and_maybe_trigger(idx, TamperKind::Modified);
                }
            }
            return;
        }

        let name = change
            .path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let dir_key = change.path.parent().map(path_key).unwrap_or_default();

        if change.kind == DirChangeKind::RenamedNew {
            if let Some((idx, _)) = self.pending_rename.take() {
                self.trigger(idx, TamperKind::Renamed, vec![change.path]);
                return;
            }
        }
        let creates = matches!(
            change.kind,
            DirChangeKind::Added | DirChangeKind::Modified | DirChangeKind::RenamedNew
        );
        if creates && is_canary_derivative_name(&name) {
            let lower = name.to_ascii_lowercase();
            let idx = self
                .records
                .iter()
                .position(|r| {
                    r.dir_key == dir_key && lower.contains(&r.spec.file_name.to_ascii_lowercase())
                })
                .or_else(|| self.records.iter().position(|r| r.dir_key == dir_key));
            if let Some(idx) = idx {
                self.trigger(idx, TamperKind::EncryptedCopy, vec![change.path]);
            }
            return;
        }
        if creates {
            self.recent_activity.push((change.path, dir_key, now));
            self.recent_activity
                .retain(|(_, _, at)| now.saturating_duration_since(*at) <= SUSPECT_WINDOW);
            if self.recent_activity.len() > MAX_SUSPECT_PATHS * 2 {
                let excess = self.recent_activity.len() - MAX_SUSPECT_PATHS * 2;
                self.recent_activity.drain(..excess);
            }
        }
    }

    fn defer_verification(&mut self, idx: usize, due: Instant) {
        if !self.deferred.iter().any(|(i, _)| *i == idx) {
            self.deferred.push((idx, due));
        }
    }

    fn run_due_verifications(&mut self, now: Instant) {
        let (due, later): (Vec<_>, Vec<_>) =
            self.deferred.drain(..).partition(|(_, at)| *at <= now);
        self.deferred = later;
        for (idx, _) in due {
            self.verify_and_maybe_trigger(idx, TamperKind::Modified);
        }
    }

    fn check_content(&self, idx: usize) -> ContentState {
        let Some(rec) = self.records.get(idx) else {
            return ContentState::Unknown;
        };
        match self.platform.open_safe_readonly(&rec.path) {
            Ok(file) => {
                let mut buf = Vec::new();
                if file
                    .take(MAX_DECOY_BYTES.saturating_add(1))
                    .read_to_end(&mut buf)
                    .is_err()
                {
                    return ContentState::Unknown;
                }
                if hash_bytes(&buf) == rec.expected {
                    ContentState::Intact
                } else {
                    ContentState::Tampered("content changed")
                }
            }
            Err(S8Error::FileLocked { .. }) => {
                ContentState::Tampered("locked exclusively by another process")
            }
            Err(S8Error::ReparsePointBlocked { .. }) => {
                ContentState::Tampered("replaced by a reparse point")
            }
            Err(S8Error::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => {
                ContentState::Tampered("deleted")
            }
            Err(err) => {
                debug!(path = %rec.path.display(), error = %err, "cannot verify canary decoy");
                ContentState::Unknown
            }
        }
    }

    fn verify_and_maybe_trigger(&mut self, idx: usize, kind: TamperKind) {
        match self.check_content(idx) {
            ContentState::Intact | ContentState::Unknown => {}
            ContentState::Tampered(reason) => {
                debug!(reason, "canary decoy verification failed");
                let kind = if reason == "deleted" {
                    TamperKind::Deleted
                } else {
                    kind
                };
                self.trigger(idx, kind, Vec::new());
            }
        }
    }

    /// Restart Manager attribution with short retries.
    fn attribute(paths: &[PathBuf]) -> Vec<FileLockingProcess> {
        let own = std::process::id();
        for delay in ATTRIBUTION_DELAYS_MS {
            if delay > 0 {
                thread::sleep(Duration::from_millis(delay));
            }
            match processes_using_files(paths) {
                Ok(list) => {
                    let list: Vec<FileLockingProcess> =
                        list.into_iter().filter(|p| p.pid != own).collect();
                    if !list.is_empty() {
                        return list;
                    }
                }
                Err(err) => warn!(error = %err, "Restart Manager attribution failed"),
            }
        }
        Vec::new()
    }

    fn trigger(&mut self, idx: usize, kind: TamperKind, extra_paths: Vec<PathBuf>) {
        let now = Instant::now();
        let Some(rec) = self.records.get_mut(idx) else {
            return;
        };
        if extra_paths.is_empty()
            && rec
                .last_response
                .is_some_and(|t| now.saturating_duration_since(t) < RESPONSE_THROTTLE)
        {
            return;
        }
        rec.last_response = Some(now);
        rec.tampered_at = Some(now);
        let canary_path = rec.path.clone();
        let dir_key = rec.dir_key.clone();
        self.stats.incidents.fetch_add(1, Ordering::Relaxed);
        warn!(decoy = %canary_path.display(), %kind, "RANSOMWARE CANARY TAMPERED");

        let mut strong: Vec<PathBuf> = self
            .records
            .iter()
            .filter(|r| r.dir_key == dir_key)
            .map(|r| r.path.clone())
            .collect();
        strong.extend(extra_paths);

        let mut handled_pids: Vec<u32> = Vec::new();
        for locker in Self::attribute(&strong) {
            if handled_pids.contains(&locker.pid) || matches!(locker.pid, 0 | 4) {
                continue;
            }
            handled_pids.push(locker.pid);
            if self.ctx.frozen.contains(locker.pid) {
                continue;
            }
            self.respond_to_locker(&canary_path, kind, &locker);
        }

        if handled_pids.is_empty() {
            let suspects = self.describe_suspects(&dir_key);
            self.stats.alert_only.fetch_add(1, Ordering::Relaxed);
            self.ctx.alert(
                CANARY_SHIELD,
                &canary_path,
                None,
                format!("ALERT_ONLY canary {kind}: no process currently holds the decoy{suspects}"),
            );
        }
    }

    fn respond_to_locker(&self, canary_path: &Path, kind: TamperKind, locker: &FileLockingProcess) {
        let pid = locker.pid;
        let identity = match query_process_identity(pid) {
            Ok(id) => id,
            Err(err) => {
                self.stats.alert_only.fetch_add(1, Ordering::Relaxed);
                self.ctx.alert(
                    CANARY_SHIELD,
                    canary_path,
                    Some(pid),
                    format!(
                        "ALERT_ONLY canary {kind}: holder {} (pid {pid}) cannot be inspected: {err}",
                        locker.app_name
                    ),
                );
                return;
            }
        };
        if identity.creation_time != locker.start_time {
            debug!(pid, "canary holder exited and its PID was reused; ignoring");
            return;
        }
        match decide_response(&identity) {
            ResponseDecision::AlertOnly(reason) => {
                self.stats.alert_only.fetch_add(1, Ordering::Relaxed);
                warn!(pid, image = %identity.image_name, %reason, "canary holder is protected; alert only");
                self.ctx.alert(
                    CANARY_SHIELD,
                    canary_path,
                    Some(pid),
                    format!(
                        "ALERT_ONLY {} (pid {pid}) touched canary ({kind}); not frozen: {reason}",
                        identity.image_name
                    ),
                );
            }
            ResponseDecision::Freeze => {
                match self
                    .platform
                    .suspend_process_verified(pid, Some(identity.creation_time))
                {
                    Ok(()) => {
                        self.stats.processes_frozen.fetch_add(1, Ordering::Relaxed);
                        self.ctx.frozen.insert(FrozenProcess {
                            pid,
                            image_path: identity.image_path.clone(),
                            image_name: identity.image_name.clone(),
                            creation_time: identity.creation_time,
                            canary_path: canary_path.to_path_buf(),
                            frozen_at: Utc::now(),
                        });
                        warn!(pid, image = %identity.image_path.display(), "ransomware suspect FROZEN by canary shield");
                        self.ctx.alert(
                            CANARY_SHIELD,
                            canary_path,
                            Some(pid),
                            format!(
                                "SUSPENDED {} (pid {pid}) after canary {kind}; choose terminate+quarantine or resume",
                                identity.image_name
                            ),
                        );
                    }
                    Err(err) => {
                        self.stats.alert_only.fetch_add(1, Ordering::Relaxed);
                        warn!(pid, error = %err, "failed to freeze canary holder");
                        self.ctx.alert(
                            CANARY_SHIELD,
                            canary_path,
                            Some(pid),
                            format!(
                                "FREEZE_FAILED {} (pid {pid}) after canary {kind}: {err}",
                                identity.image_name
                            ),
                        );
                    }
                }
            }
        }
    }

    /// Report-only list of processes holding *other* recently written files
    /// in the folder (never frozen: they might be the user's own editor).
    fn describe_suspects(&self, dir_key: &str) -> String {
        let now = Instant::now();
        let paths: Vec<PathBuf> = self
            .recent_activity
            .iter()
            .filter(|(_, d, at)| {
                d == dir_key && now.saturating_duration_since(*at) <= SUSPECT_WINDOW
            })
            .map(|(p, _, _)| p.clone())
            .rev()
            .take(MAX_SUSPECT_PATHS)
            .collect();
        if paths.is_empty() {
            return String::new();
        }
        let own = std::process::id();
        let names: Vec<String> = processes_using_files(&paths)
            .unwrap_or_default()
            .into_iter()
            .filter(|p| p.pid != own)
            .take(5)
            .map(|p| format!("{} (pid {})", p.app_name, p.pid))
            .collect();
        if names.is_empty() {
            String::new()
        } else {
            format!("; recent writers nearby: {}", names.join(", "))
        }
    }

    fn heal(&mut self, now: Instant) {
        let mut changed = false;
        for idx in 0..self.records.len() {
            let ready = {
                let rec = &self.records[idx];
                rec.heal_failures < MAX_HEAL_FAILURES
                    && rec
                        .tampered_at
                        .is_some_and(|t| now.saturating_duration_since(t) >= self.heal_delay)
            };
            if !ready {
                continue;
            }
            let path = self.records[idx].path.clone();
            if !path.parent().is_some_and(Path::is_dir) {
                continue;
            }
            self.records[idx].self_write_until = Some(now + SELF_WRITE_GRACE);
            let result = remove_decoy_file(&self.platform, &path).and_then(|_| {
                let bytes = build_canary_bytes(self.records[idx].spec.kind, &self.token)?;
                self.platform.safe_restore_file(&path, &bytes)?;
                Ok(hash_bytes(&bytes))
            });
            match result {
                Ok(digest) => {
                    if let Err(err) = self.platform.set_hidden_attribute(&path) {
                        debug!(error = %err, "could not hide re-deployed decoy");
                    }
                    let rec = &mut self.records[idx];
                    rec.expected = digest;
                    rec.tampered_at = None;
                    rec.heal_failures = 0;
                    self.stats.redeployed.fetch_add(1, Ordering::Relaxed);
                    info!(decoy = %path.display(), "canary decoy re-deployed");
                    changed = true;
                }
                Err(err) => {
                    let rec = &mut self.records[idx];
                    rec.heal_failures += 1;
                    rec.tampered_at = Some(now);
                    debug!(decoy = %path.display(), error = %err, "canary re-deployment deferred");
                }
            }
        }
        if changed {
            if let Err(err) = write_manifest(&self.manifest_path, &self.records) {
                warn!(error = %err, "failed to update canary manifest after re-deployment");
            }
        }
    }
}

/// Resumes a frozen process after re-checking its identity.
pub(crate) fn resume_frozen(ctx: &ShieldContext, record: &FrozenProcess) -> Result<(), S8Error> {
    let current = query_process_identity(record.pid);
    if !matches!(&current, Ok(id) if id.creation_time == record.creation_time) {
        ctx.frozen.remove(record.pid);
        return Err(S8Error::Platform(format!(
            "frozen process {} (pid {}) no longer exists",
            record.image_name, record.pid
        )));
    }
    WindowsPlatform::new().resume_process(record.pid)?;
    warn!(pid = record.pid, image = %record.image_name, "AUDIT: frozen process resumed by user decision");
    ctx.alert(
        CANARY_SHIELD,
        &record.canary_path,
        Some(record.pid),
        format!(
            "RESUMED {} (pid {}) by user decision",
            record.image_name, record.pid
        ),
    );
    Ok(())
}

/// Why the image of a terminated process must not be quarantined, if any.
fn image_quarantine_refusal(ctx: &ShieldContext, image: &Path) -> Option<String> {
    if is_system_location(image) {
        return Some("image lives in a Windows/Program Files directory".to_string());
    }
    match ctx.pal.verify_code_signature(image) {
        Ok(SignatureTrust::TrustedOsVendor { subject }) => {
            Some(format!("image is an OS vendor-signed binary ({subject})"))
        }
        _ => None,
    }
}

/// Terminates a frozen process (identity-pinned) and optionally quarantines
/// its image.
pub(crate) fn terminate_frozen(
    ctx: &ShieldContext,
    record: &FrozenProcess,
    quarantine_image: bool,
) -> Result<TerminationOutcome, S8Error> {
    let platform = WindowsPlatform::new();
    platform.terminate_process_verified(record.pid, Some(record.creation_time))?;
    warn!(pid = record.pid, image = %record.image_path.display(), "AUDIT: frozen process terminated by user decision");

    let mut outcome = TerminationOutcome {
        process: record.clone(),
        quarantined: None,
        quarantine_note: None,
    };
    if quarantine_image {
        if let Some(reason) = image_quarantine_refusal(ctx, &record.image_path) {
            outcome.quarantine_note = Some(reason);
        } else {
            // The image stays locked until the process object is gone.
            let mut last_err = None;
            for _ in 0..20 {
                match ctx.quarantine.quarantine_file(
                    ctx.pal.as_ref(),
                    &record.image_path,
                    CANARY_THREAT_NAME,
                    ThreatSeverity::Critical,
                ) {
                    Ok(entry) => {
                        outcome.quarantined = Some(entry);
                        last_err = None;
                        break;
                    }
                    Err(err) => {
                        last_err = Some(err);
                        thread::sleep(Duration::from_millis(100));
                    }
                }
            }
            if let Some(err) = last_err {
                outcome.quarantine_note = Some(format!("quarantine failed: {err}"));
            }
        }
    }

    let action = match (&outcome.quarantined, &outcome.quarantine_note) {
        (Some(entry), _) => format!(
            "TERMINATED {} (pid {}) and quarantined its image (entry {})",
            record.image_name, record.pid, entry.id
        ),
        (None, Some(note)) => format!(
            "TERMINATED {} (pid {}); image not quarantined: {note}",
            record.image_name, record.pid
        ),
        (None, None) => format!("TERMINATED {} (pid {})", record.image_name, record.pid),
    };
    ctx.alert(CANARY_SHIELD, &record.canary_path, Some(record.pid), action);
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity(path: &str) -> ProcessIdentity {
        let image_path = PathBuf::from(path);
        ProcessIdentity {
            pid: 1234,
            image_name: image_path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default(),
            image_path,
            creation_time: 1,
        }
    }

    #[test]
    fn protected_processes_are_alert_only() {
        let sysroot = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        for path in [
            format!(r"{sysroot}\explorer.exe"),
            format!(r"{sysroot}\System32\svchost.exe"),
            format!(r"{sysroot}\System32\csrss.exe"),
            format!(r"{sysroot}\System32\lsass.exe"),
            format!(r"{sysroot}\System32\services.exe"),
            format!(r"{sysroot}\System32\dwm.exe"),
            format!(r"{sysroot}\System32\SearchIndexer.exe"),
        ] {
            match decide_response(&identity(&path)) {
                ResponseDecision::AlertOnly(reason) => {
                    assert!(!reason.contains("masquerade"), "{path}: {reason}");
                }
                ResponseDecision::Freeze => panic!("{path} must never be frozen"),
            }
        }
        assert!(matches!(
            decide_response(&identity(r"C:\Program Files\Studio0808\s8guard-ui.exe")),
            ResponseDecision::AlertOnly(_)
        ));
    }

    #[test]
    fn masquerading_system_names_are_reported_not_frozen() {
        match decide_response(&identity(r"C:\Users\x\AppData\Local\Temp\svchost.exe")) {
            ResponseDecision::AlertOnly(reason) => assert!(reason.contains("masquerade")),
            ResponseDecision::Freeze => panic!("protected names are never frozen"),
        }
    }

    #[test]
    fn ordinary_processes_are_frozen() {
        for path in [
            r"C:\Users\x\Downloads\invoice_viewer.exe",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            r"C:\Windows\System32\cmd.exe",
        ] {
            assert_eq!(
                decide_response(&identity(path)),
                ResponseDecision::Freeze,
                "{path}"
            );
        }
    }

    #[test]
    fn tamper_kinds_render() {
        assert_eq!(
            TamperKind::EncryptedCopy.to_string(),
            "encrypted copy created"
        );
        assert_eq!(TamperKind::Modified.to_string(), "modified");
    }

    #[test]
    fn only_decoy_names_can_be_deleted() {
        let dir = tempfile::tempdir().expect("tempdir");
        let victim = dir.path().join("important.docx");
        fs::write(&victim, b"user data").expect("write");
        let platform = WindowsPlatform::new();
        assert!(remove_decoy_file(&platform, &victim).is_err());
        assert!(victim.exists());

        let decoy = dir.path().join(CANARY_SPECS[0].file_name);
        fs::write(&decoy, b"decoy").expect("write decoy");
        assert!(remove_decoy_file(&platform, &decoy).expect("delete decoy"));
        assert!(!decoy.exists());
        assert!(!remove_decoy_file(&platform, &decoy).expect("already gone"));
        assert!(
            crate::shields::canary_content::canary_spec_for_name(CANARY_SPECS[0].file_name)
                .is_some()
        );
    }
}
