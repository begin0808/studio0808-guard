// SPDX-License-Identifier: MPL-2.0

//! Platform-independent building blocks of the FC-09 hot-folder shield:
//!
//! * [`EventDebouncer`]: coalesces bursts of change notifications per path
//!   into a single scan request once the path has been quiet for the
//!   debounce window (default 300 ms), with write-completion deferral.
//! * [`RecentScanCache`]: `(path, size, mtime)` cache of recently scanned
//!   clean files so unchanged files are never rescanned (CPU saver and the
//!   last line of the anti-feedback-loop defence).
//! * [`PathExclusions`]: case-insensitive subtree exclusion (the guard's own
//!   data / quarantine / database / log directories and canary decoys).
//! * [`classify_candidate`]: per-folder scan policy (all files vs. risky
//!   types only, transient download names).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

/// Quiet period after the last event for a path before it is scanned.
pub const DEFAULT_DEBOUNCE_WINDOW: Duration = Duration::from_millis(300);

/// Re-check interval while a file is still held open by a writer.
pub const WRITE_LOCK_RECHECK: Duration = Duration::from_millis(250);

/// Longest a path is deferred because a writer still holds it; after this
/// the file is scanned anyway (the scanner opens with full sharing).
pub const MAX_WRITE_DEFER: Duration = Duration::from_secs(30);

/// Upper bound on distinct paths waiting for their debounce window.
pub const MAX_PENDING_PATHS: usize = 8192;

/// Capacity of the recent clean-file cache.
pub const RECENT_CACHE_CAPACITY: usize = 4096;

/// Lifetime of a recent clean-file cache entry.
pub const RECENT_CACHE_TTL: Duration = Duration::from_secs(30 * 60);

/// Names of in-progress downloads; the final rename triggers the real scan.
const TRANSIENT_EXTENSIONS: &[&str] = &[
    "crdownload",
    "part",
    "partial",
    "download",
    "opdownload",
    "!ut",
    "tmp_download",
];

/// Executable, script, archive and macro-document types that are always
/// scanned even under the [`HotFolderPolicy::RiskyTypesOnly`] policy.
const RISKY_EXTENSIONS: &[&str] = &[
    "exe",
    "dll",
    "scr",
    "com",
    "pif",
    "cpl",
    "sys",
    "drv",
    "ocx",
    "msi",
    "msp",
    "msix",
    "appx",
    "appxbundle",
    "msixbundle",
    "bat",
    "cmd",
    "ps1",
    "psm1",
    "psd1",
    "vbs",
    "vbe",
    "js",
    "jse",
    "wsf",
    "wsh",
    "hta",
    "lnk",
    "url",
    "scf",
    "jar",
    "zip",
    "rar",
    "7z",
    "cab",
    "iso",
    "img",
    "vhd",
    "vhdx",
    "docm",
    "dotm",
    "xlsm",
    "xltm",
    "xlam",
    "pptm",
    "potm",
    "ppam",
    "one",
    "chm",
    "reg",
    "inf",
    "application",
    "gadget",
    "msc",
    "settingcontent-ms",
];

/// Case-insensitive comparison key for a Windows (or Unix) path.
///
/// Strips the `\\?\` verbatim prefix, unifies separators and drops trailing
/// separators, so `\\?\C:\Users\X\Temp\` and `c:/users/x/temp` compare equal.
#[must_use]
pub fn path_key(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let mut s: String = if cfg!(windows) {
        raw.replace('/', "\\")
    } else {
        raw.into_owned()
    };
    if cfg!(windows) {
        if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
            s = format!(r"\\{rest}");
        } else if let Some(rest) = s.strip_prefix(r"\\?\") {
            s = rest.to_string();
        }
    }
    let sep = std::path::MAIN_SEPARATOR;
    while s.len() > 1 && s.ends_with(sep) && !s.ends_with(&format!(":{sep}")) {
        s.pop();
    }
    if cfg!(windows) {
        s.to_lowercase()
    } else {
        s
    }
}

/// `true` if `key` equals `root_key` or lies inside it.
#[must_use]
pub fn key_is_under(key: &str, root_key: &str) -> bool {
    if key == root_key {
        return true;
    }
    let sep = std::path::MAIN_SEPARATOR;
    key.len() > root_key.len()
        && key.starts_with(root_key)
        && (root_key.ends_with(sep) || key[root_key.len()..].starts_with(sep))
}

/// Set of excluded directory subtrees and individual files.
#[derive(Debug, Clone, Default)]
pub struct PathExclusions {
    keys: Vec<String>,
}

impl PathExclusions {
    /// Creates an empty exclusion set.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Excludes `path` and everything below it.
    pub fn add(&mut self, path: &Path) {
        let key = path_key(path);
        if !key.is_empty() && !self.keys.contains(&key) {
            self.keys.push(key);
        }
    }

    /// `true` if `path` is excluded.
    #[must_use]
    pub fn contains(&self, path: &Path) -> bool {
        let key = path_key(path);
        self.keys.iter().any(|root| key_is_under(&key, root))
    }

    /// Number of exclusion roots.
    #[must_use]
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// `true` if nothing is excluded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

/// Size and last-modified time of a file, used to detect real changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileStamp {
    /// File length in bytes.
    pub size: u64,
    /// Last modification time, if the platform reports one.
    pub modified: Option<SystemTime>,
}

impl FileStamp {
    /// Reads the stamp of `path` without following a terminal symlink.
    /// Returns `None` for missing paths, directories and symlinks.
    #[must_use]
    pub fn of(path: &Path) -> Option<Self> {
        let meta = std::fs::symlink_metadata(path).ok()?;
        if !meta.is_file() {
            return None;
        }
        Some(Self {
            size: meta.len(),
            modified: meta.modified().ok(),
        })
    }
}

/// Outcome of [`EventDebouncer::record`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordOutcome {
    /// First event for this path; a scan is now pending.
    Queued,
    /// Merged into an already pending scan for this path.
    Coalesced,
    /// The pending table is full; the event was dropped.
    Dropped,
}

#[derive(Debug, Clone)]
struct PendingEntry {
    path: PathBuf,
    first_seen: Instant,
    due: Instant,
    events: u32,
}

/// A path whose debounce window has elapsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadyFile {
    /// Path to scan.
    pub path: PathBuf,
    /// Number of raw events coalesced into this request.
    pub events: u32,
    /// When the first event for this request arrived.
    pub first_seen: Instant,
}

/// Per-path time-window coalescing of change notifications.
#[derive(Debug)]
pub struct EventDebouncer {
    window: Duration,
    max_defer: Duration,
    max_pending: usize,
    pending: HashMap<String, PendingEntry>,
    dropped: u64,
}

impl Default for EventDebouncer {
    fn default() -> Self {
        Self::new(DEFAULT_DEBOUNCE_WINDOW, MAX_WRITE_DEFER, MAX_PENDING_PATHS)
    }
}

impl EventDebouncer {
    /// Creates a debouncer with explicit limits.
    #[must_use]
    pub fn new(window: Duration, max_defer: Duration, max_pending: usize) -> Self {
        Self {
            window,
            max_defer,
            max_pending: max_pending.max(1),
            pending: HashMap::new(),
            dropped: 0,
        }
    }

    /// Records one change event for `path` at `now`; the path becomes ready
    /// once no further event has arrived for a full window.
    pub fn record(&mut self, path: PathBuf, now: Instant) -> RecordOutcome {
        let key = path_key(&path);
        let due = now + self.window;
        if let Some(entry) = self.pending.get_mut(&key) {
            entry.events = entry.events.saturating_add(1);
            entry.due = entry.due.max(due);
            entry.path = path;
            return RecordOutcome::Coalesced;
        }
        if self.pending.len() >= self.max_pending {
            self.dropped = self.dropped.saturating_add(1);
            return RecordOutcome::Dropped;
        }
        self.pending.insert(
            key,
            PendingEntry {
                path,
                first_seen: now,
                due,
                events: 1,
            },
        );
        RecordOutcome::Queued
    }

    /// Drops any pending request for `path` (deleted or renamed away).
    pub fn forget(&mut self, path: &Path) {
        self.pending.remove(&path_key(path));
    }

    /// Removes and returns every path whose window has elapsed at `now`.
    pub fn take_ready(&mut self, now: Instant) -> Vec<ReadyFile> {
        let ready_keys: Vec<String> = self
            .pending
            .iter()
            .filter(|(_, e)| e.due <= now)
            .map(|(k, _)| k.clone())
            .collect();
        let mut out = Vec::with_capacity(ready_keys.len());
        for key in ready_keys {
            if let Some(e) = self.pending.remove(&key) {
                out.push(ReadyFile {
                    path: e.path,
                    events: e.events,
                    first_seen: e.first_seen,
                });
            }
        }
        out.sort_by_key(|r| r.first_seen);
        out
    }

    /// Puts a ready path back because a writer still holds it. Returns
    /// `false` (and does not requeue) once the path has waited longer than
    /// the maximum write deferral; the caller should then scan it anyway.
    pub fn defer(&mut self, ready: ReadyFile, now: Instant, delay: Duration) -> bool {
        if now.saturating_duration_since(ready.first_seen) >= self.max_defer {
            return false;
        }
        let key = path_key(&ready.path);
        let due = now + delay;
        match self.pending.get_mut(&key) {
            Some(entry) => {
                entry.first_seen = entry.first_seen.min(ready.first_seen);
                entry.events = entry.events.saturating_add(ready.events);
                entry.due = entry.due.max(due);
            }
            None => {
                self.pending.insert(
                    key,
                    PendingEntry {
                        path: ready.path,
                        first_seen: ready.first_seen,
                        due,
                        events: ready.events,
                    },
                );
            }
        }
        true
    }

    /// Earliest instant at which a pending path becomes ready.
    #[must_use]
    pub fn next_due(&self) -> Option<Instant> {
        self.pending.values().map(|e| e.due).min()
    }

    /// Number of paths currently waiting.
    #[must_use]
    pub fn len(&self) -> usize {
        self.pending.len()
    }

    /// `true` if nothing is pending.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    /// Events dropped because the pending table was full.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.dropped
    }
}

/// Bounded cache of files recently found clean, keyed by path and stamp.
#[derive(Debug)]
pub struct RecentScanCache {
    capacity: usize,
    ttl: Duration,
    entries: HashMap<String, (FileStamp, Instant)>,
}

impl Default for RecentScanCache {
    fn default() -> Self {
        Self::new(RECENT_CACHE_CAPACITY, RECENT_CACHE_TTL)
    }
}

impl RecentScanCache {
    /// Creates a cache with explicit capacity and entry lifetime.
    #[must_use]
    pub fn new(capacity: usize, ttl: Duration) -> Self {
        Self {
            capacity: capacity.max(1),
            ttl,
            entries: HashMap::new(),
        }
    }

    /// `true` if `path` was found clean with exactly this `stamp` recently.
    #[must_use]
    pub fn is_fresh_clean(&self, path: &Path, stamp: &FileStamp, now: Instant) -> bool {
        self.entries
            .get(&path_key(path))
            .is_some_and(|(s, at)| s == stamp && now.saturating_duration_since(*at) < self.ttl)
    }

    /// Records a clean verdict for `path` at `stamp`.
    pub fn insert(&mut self, path: &Path, stamp: FileStamp, now: Instant) {
        if self.entries.len() >= self.capacity {
            let ttl = self.ttl;
            self.entries
                .retain(|_, (_, at)| now.saturating_duration_since(*at) < ttl);
        }
        if self.entries.len() >= self.capacity {
            if let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, (_, at))| *at)
                .map(|(k, _)| k.clone())
            {
                self.entries.remove(&oldest);
            }
        }
        self.entries.insert(path_key(path), (stamp, now));
    }

    /// Forgets `path` (e.g. after a detection or deletion).
    pub fn invalidate(&mut self, path: &Path) {
        self.entries.remove(&path_key(path));
    }

    /// Number of cached entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// `true` if the cache is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Which files in a watched location are scanned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HotFolderPolicy {
    /// Every new or modified file is scanned.
    AllFiles,
    /// Only risky types (executables, scripts, archives, macro documents)
    /// and files whose header is a PE image (`MZ`).
    RiskyTypesOnly,
}

/// A watched hot folder and its scan policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HotFolderSpec {
    /// Directory to watch.
    pub path: PathBuf,
    /// Watch the whole subtree.
    pub recursive: bool,
    /// Policy for files directly inside `path`.
    pub top_level: HotFolderPolicy,
    /// Policy for files in sub-directories.
    pub nested: HotFolderPolicy,
}

impl HotFolderSpec {
    /// Every file at every depth is scanned (used for explicit test/custom folders).
    #[must_use]
    pub fn all_files(path: PathBuf) -> Self {
        Self {
            path,
            recursive: true,
            top_level: HotFolderPolicy::AllFiles,
            nested: HotFolderPolicy::AllFiles,
        }
    }
}

/// Decision for one debounced candidate path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CandidateDecision {
    /// Scan it.
    Scan,
    /// Scan only if the header is a PE image.
    SniffHeader,
    /// In-progress download name; wait for the final rename.
    SkipTransient,
}

fn lowercase_extension(path: &Path) -> Option<String> {
    path.extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
}

/// `true` for in-progress download names (`.crdownload`, `.part`, ...).
#[must_use]
pub fn is_transient_download(path: &Path) -> bool {
    lowercase_extension(path).is_some_and(|ext| TRANSIENT_EXTENSIONS.contains(&ext.as_str()))
}

/// `true` for executable / script / archive / macro-document extensions.
#[must_use]
pub fn is_risky_extension(path: &Path) -> bool {
    lowercase_extension(path).is_some_and(|ext| RISKY_EXTENSIONS.contains(&ext.as_str()))
}

/// `true` if `header` starts with the DOS/PE `MZ` signature.
#[must_use]
pub fn looks_like_pe(header: &[u8]) -> bool {
    header.starts_with(b"MZ")
}

/// Applies the folder policy of `spec` to `path` (which lies under `root`,
/// the watcher's normalised root).
#[must_use]
pub fn classify_candidate(path: &Path, root: &Path, spec: &HotFolderSpec) -> CandidateDecision {
    if is_transient_download(path) {
        return CandidateDecision::SkipTransient;
    }
    let top_level = path
        .parent()
        .is_some_and(|parent| path_key(parent) == path_key(root));
    let policy = if top_level {
        spec.top_level
    } else {
        spec.nested
    };
    match policy {
        HotFolderPolicy::AllFiles => CandidateDecision::Scan,
        HotFolderPolicy::RiskyTypesOnly if is_risky_extension(path) => CandidateDecision::Scan,
        HotFolderPolicy::RiskyTypesOnly => CandidateDecision::SniffHeader,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> PathBuf {
        PathBuf::from(s)
    }

    #[test]
    fn burst_of_twenty_events_coalesces_into_one_ready_scan() {
        let mut d = EventDebouncer::default();
        let t0 = Instant::now();
        let path = p(r"C:\Users\x\Downloads\setup.exe");
        assert_eq!(d.record(path.clone(), t0), RecordOutcome::Queued);
        for i in 1..20u64 {
            assert_eq!(
                d.record(path.clone(), t0 + Duration::from_millis(5 * i)),
                RecordOutcome::Coalesced
            );
        }
        // Not ready inside the window after the last event.
        assert!(d
            .take_ready(t0 + Duration::from_millis(95 + 299))
            .is_empty());
        let ready = d.take_ready(t0 + Duration::from_millis(95 + 300));
        assert_eq!(ready.len(), 1);
        assert_eq!(ready[0].events, 20);
        assert!(d.is_empty());
    }

    #[test]
    fn separate_paths_are_independent_and_case_insensitive_on_windows() {
        let mut d = EventDebouncer::default();
        let t0 = Instant::now();
        d.record(p(r"C:\a\one.bin"), t0);
        d.record(p(r"C:\a\two.bin"), t0);
        if cfg!(windows) {
            assert_eq!(d.record(p(r"c:\A\ONE.bin"), t0), RecordOutcome::Coalesced);
        }
        assert_eq!(d.take_ready(t0 + DEFAULT_DEBOUNCE_WINDOW).len(), 2);
    }

    #[test]
    fn forget_and_capacity_limit() {
        let mut d = EventDebouncer::new(Duration::from_millis(10), MAX_WRITE_DEFER, 2);
        let t0 = Instant::now();
        d.record(p("/w/a"), t0);
        d.record(p("/w/b"), t0);
        assert_eq!(d.record(p("/w/c"), t0), RecordOutcome::Dropped);
        assert_eq!(d.dropped(), 1);
        d.forget(Path::new("/w/a"));
        assert_eq!(d.len(), 1);
        assert_eq!(d.next_due(), Some(t0 + Duration::from_millis(10)));
    }

    #[test]
    fn write_locked_files_are_deferred_until_the_cap() {
        let mut d = EventDebouncer::new(Duration::from_millis(300), Duration::from_secs(2), 16);
        let t0 = Instant::now();
        d.record(p("/w/big.iso"), t0);
        let ready = d.take_ready(t0 + Duration::from_millis(300)).remove(0);
        assert!(d.defer(ready, t0 + Duration::from_millis(300), WRITE_LOCK_RECHECK));
        assert!(d.take_ready(t0 + Duration::from_millis(400)).is_empty());
        let again = d.take_ready(t0 + Duration::from_millis(550)).remove(0);
        // Past the 2 s cap the caller must scan regardless.
        assert!(!d.defer(again, t0 + Duration::from_secs(3), WRITE_LOCK_RECHECK));
        assert!(d.is_empty());
    }

    #[test]
    fn recent_cache_detects_unchanged_files_and_expires() {
        let mut c = RecentScanCache::new(2, Duration::from_secs(10));
        let t0 = Instant::now();
        let stamp = FileStamp {
            size: 10,
            modified: Some(SystemTime::UNIX_EPOCH + Duration::from_secs(5)),
        };
        let path = p("/w/clean.txt");
        c.insert(&path, stamp, t0);
        assert!(c.is_fresh_clean(&path, &stamp, t0 + Duration::from_secs(1)));
        let changed = FileStamp { size: 11, ..stamp };
        assert!(!c.is_fresh_clean(&path, &changed, t0 + Duration::from_secs(1)));
        assert!(!c.is_fresh_clean(&path, &stamp, t0 + Duration::from_secs(11)));

        c.insert(&p("/w/b"), stamp, t0 + Duration::from_secs(1));
        c.insert(&p("/w/c"), stamp, t0 + Duration::from_secs(2));
        assert_eq!(c.len(), 2, "oldest entry evicted at capacity");
        assert!(!c.is_fresh_clean(&path, &stamp, t0 + Duration::from_secs(2)));
        c.invalidate(&p("/w/b"));
        assert_eq!(c.len(), 1);
    }

    #[cfg(windows)]
    #[test]
    fn exclusions_cover_subtrees_case_and_verbatim_insensitively() {
        let mut ex = PathExclusions::new();
        ex.add(Path::new(r"\\?\C:\ProgramData\Studio0808Guard\"));
        assert!(ex.contains(Path::new(r"c:\programdata\studio0808guard")));
        assert!(ex.contains(Path::new(
            r"C:\ProgramData\Studio0808Guard\quarantine\x.s8q"
        )));
        assert!(!ex.contains(Path::new(r"C:\ProgramData\Studio0808GuardEvil\x.exe")));
        assert!(!ex.contains(Path::new(r"C:\ProgramData\other.exe")));
        assert_eq!(path_key(Path::new(r"C:\")), r"c:\");
    }

    #[test]
    fn folder_policies() {
        let root = p(if cfg!(windows) { r"C:\T" } else { "/t" });
        let spec = HotFolderSpec {
            path: root.clone(),
            recursive: true,
            top_level: HotFolderPolicy::AllFiles,
            nested: HotFolderPolicy::RiskyTypesOnly,
        };
        assert_eq!(
            classify_candidate(&root.join("notes.txt"), &root, &spec),
            CandidateDecision::Scan
        );
        assert_eq!(
            classify_candidate(&root.join("sub").join("notes.txt"), &root, &spec),
            CandidateDecision::SniffHeader
        );
        assert_eq!(
            classify_candidate(&root.join("sub").join("Setup.EXE"), &root, &spec),
            CandidateDecision::Scan
        );
        assert_eq!(
            classify_candidate(&root.join("big.iso.crdownload"), &root, &spec),
            CandidateDecision::SkipTransient
        );
        assert!(looks_like_pe(b"MZ\x90\x00"));
        assert!(!looks_like_pe(b"PK\x03\x04"));
    }
}
