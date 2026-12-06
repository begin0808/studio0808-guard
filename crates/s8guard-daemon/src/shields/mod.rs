// SPDX-License-Identifier: MPL-2.0

//! FC-09 real-time shields hosted by `s8guard-daemon`:
//!
//! * **Hot-folder shield** ([`HOT_FOLDER_SHIELD`]): watches Downloads, Desktop,
//!   `%TEMP%` and the Startup folders, coalesces change bursts (300 ms),
//!   waits for writers to release files, skips unchanged clean files and
//!   scans everything else through the shared [`ScanEngine`]; malicious
//!   results raise `IpcEvent::ShieldAlert` (and optional auto-quarantine).
//! * **Canary shield** ([`CANARY_SHIELD`]): deploys hidden, realistic decoy
//!   documents into Documents / Pictures / Desktop, watches them, and on
//!   tampering attributes the holder through Restart Manager and freezes it
//!   with `WindowsPlatform::suspend_process_verified` unless it is on the
//!   hard protection list (alert only).
//!
//! [`ShieldManager`] starts and stops both shields from the live
//! [`AppConfig`] (`realtime_hot_folders_enabled`, `canary_shield_enabled`),
//! so `IpcRequest::UpdateConfig` toggles them immediately, and reports their
//! *actual* running state for `DaemonStatus`. This module is free of
//! `unsafe`; all Win32 work is delegated to `s8guard-pal-win`.

pub mod canary_content;
pub mod debounce;

#[cfg(windows)]
mod behavior;
#[cfg(windows)]
mod canary;
#[cfg(windows)]
mod hot_folder;
#[cfg(windows)]
mod usb;
#[cfg(windows)]
mod watch_thread;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use chrono::{DateTime, Utc};
use s8guard_core::{QuarantineVault, ScanEngine};
use s8guard_pal::PlatformSecurity;
use s8guard_types::{AppConfig, IpcEvent, QuarantineEntry, S8Error};
use serde::Deserialize;
use tokio::sync::broadcast;
use tracing::{info, warn};

use crate::config_store::{ensure_safe_dir, read_file_bounded_safe};
use debounce::HotFolderSpec;

/// `shield_type` of hot-folder alerts.
pub const HOT_FOLDER_SHIELD: &str = "HotFolderShield";
/// `shield_type` of canary alerts.
pub const CANARY_SHIELD: &str = "CanaryShield";
/// `shield_type` of process & command-line behavior shield alerts (FC-10).
pub const BEHAVIOR_SHIELD: &str = "BehaviorShield";
/// `shield_type` of removable USB drive auto-scan shield alerts (`v1.3.0`).
pub const USB_SHIELD: &str = "UsbShield";

/// Sub-directory of the data directory holding shield state
/// (restricted DACL on Windows).
pub const SHIELD_STATE_DIRNAME: &str = "shields";
/// Persisted decoy manifest (inside [`SHIELD_STATE_DIRNAME`]).
pub const CANARY_MANIFEST_FILENAME: &str = "canary_manifest.json";
/// Optional custom folder settings (inside [`SHIELD_STATE_DIRNAME`]).
pub const SHIELD_SETTINGS_FILENAME: &str = "shield_settings.json";

/// Maximum size of shield JSON files read from disk.
const MAX_SHIELD_FILE_BYTES: u64 = 256 * 1024;
/// Maximum number of entries per custom folder list.
const MAX_CUSTOM_FOLDERS: usize = 32;

/// Embedding / test overrides for the shields (production uses `None`).
#[derive(Debug, Clone, Default)]
pub struct ShieldOptions {
    /// Replace the default hot folders (every file at every depth is scanned).
    pub hot_folders: Option<Vec<PathBuf>>,
    /// Replace the default canary folders.
    pub canary_dirs: Option<Vec<PathBuf>>,
    /// Override the 300 ms debounce window.
    pub debounce_window: Option<Duration>,
    /// Override the 10 s cool-down before a tampered decoy is re-deployed.
    pub canary_heal_delay: Option<Duration>,
    /// Override the FC-10 behavior shield process polling interval.
    pub behavior_poll_interval: Option<Duration>,
    /// Override whether FC-10 auto-suspends processes hitting Critical rules.
    pub behavior_auto_suspend: Option<bool>,
}

/// Custom additions/removals persisted in `shields/shield_settings.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ShieldSettings {
    /// Additional hot folders (all files scanned).
    pub extra_hot_folders: Vec<PathBuf>,
    /// Default hot folders to skip.
    pub excluded_hot_folders: Vec<PathBuf>,
    /// Additional folders that receive canary decoys.
    pub extra_canary_dirs: Vec<PathBuf>,
    /// Default canary folders to skip.
    pub excluded_canary_dirs: Vec<PathBuf>,
    /// Whether the FC-10 behavior shield should suspend Critical-rule hits.
    pub behavior_auto_suspend: bool,
}

/// Actual (not configured) shield state, as reported in `DaemonStatus`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ShieldStatus {
    /// The hot-folder shield is running with at least one watched folder.
    pub realtime_active: bool,
    /// The canary shield is running with at least one deployed decoy.
    pub canary_active: bool,
    /// The FC-10 process & command-line behavior shield is running.
    pub behavior_active: bool,
    /// The removable USB drive auto-scan shield is running.
    pub usb_active: bool,
}

/// Counters of the hot-folder shield.
#[derive(Debug, Default)]
pub struct HotFolderStats {
    pub(crate) events_received: AtomicU64,
    pub(crate) events_coalesced: AtomicU64,
    pub(crate) events_excluded: AtomicU64,
    pub(crate) events_dropped: AtomicU64,
    pub(crate) overflows: AtomicU64,
    pub(crate) write_deferrals: AtomicU64,
    pub(crate) skipped_transient: AtomicU64,
    pub(crate) skipped_policy: AtomicU64,
    pub(crate) cache_hits: AtomicU64,
    pub(crate) scans_performed: AtomicU64,
    pub(crate) alerts_raised: AtomicU64,
}

/// Point-in-time copy of [`HotFolderStats`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HotFolderStatsSnapshot {
    /// Raw change notifications received.
    pub events_received: u64,
    /// Notifications merged into an already pending scan.
    pub events_coalesced: u64,
    /// Notifications for excluded paths (guard data, decoys).
    pub events_excluded: u64,
    /// Notifications dropped because the pending table was full.
    pub events_dropped: u64,
    /// Kernel buffer overflows.
    pub overflows: u64,
    /// Scans postponed because a writer still held the file.
    pub write_deferrals: u64,
    /// In-progress download names skipped.
    pub skipped_transient: u64,
    /// Files skipped by the folder policy.
    pub skipped_policy: u64,
    /// Files skipped because they were recently found clean and unchanged.
    pub cache_hits: u64,
    /// Files actually scanned.
    pub scans_performed: u64,
    /// `ShieldAlert` events raised.
    pub alerts_raised: u64,
}

impl HotFolderStats {
    fn snapshot(&self) -> HotFolderStatsSnapshot {
        let get = |c: &AtomicU64| c.load(Ordering::Relaxed);
        HotFolderStatsSnapshot {
            events_received: get(&self.events_received),
            events_coalesced: get(&self.events_coalesced),
            events_excluded: get(&self.events_excluded),
            events_dropped: get(&self.events_dropped),
            overflows: get(&self.overflows),
            write_deferrals: get(&self.write_deferrals),
            skipped_transient: get(&self.skipped_transient),
            skipped_policy: get(&self.skipped_policy),
            cache_hits: get(&self.cache_hits),
            scans_performed: get(&self.scans_performed),
            alerts_raised: get(&self.alerts_raised),
        }
    }
}

/// Counters of the canary shield.
#[derive(Debug, Default)]
pub struct CanaryStats {
    pub(crate) incidents: AtomicU64,
    pub(crate) processes_frozen: AtomicU64,
    pub(crate) alert_only: AtomicU64,
    pub(crate) redeployed: AtomicU64,
}

/// Point-in-time copy of [`CanaryStats`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CanaryStatsSnapshot {
    /// Decoy tampering incidents handled.
    pub incidents: u64,
    /// Processes frozen.
    pub processes_frozen: u64,
    /// Alerts raised without freezing (protected / unattributed).
    pub alert_only: u64,
    /// Decoys re-deployed after tampering.
    pub redeployed: u64,
}

impl CanaryStats {
    fn snapshot(&self) -> CanaryStatsSnapshot {
        let get = |c: &AtomicU64| c.load(Ordering::Relaxed);
        CanaryStatsSnapshot {
            incidents: get(&self.incidents),
            processes_frozen: get(&self.processes_frozen),
            alert_only: get(&self.alert_only),
            redeployed: get(&self.redeployed),
        }
    }
}

/// Counters of the FC-10 process & command-line behavior shield.
#[derive(Debug, Default)]
pub struct BehaviorStats {
    pub(crate) polls_completed: AtomicU64,
    pub(crate) processes_inspected: AtomicU64,
    pub(crate) decoded_commands: AtomicU64,
    pub(crate) alerts_raised: AtomicU64,
    pub(crate) processes_frozen: AtomicU64,
    pub(crate) alert_only: AtomicU64,
}

/// Point-in-time copy of [`BehaviorStats`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BehaviorStatsSnapshot {
    /// Process-table poll cycles completed.
    pub polls_completed: u64,
    /// Newly spawned processes inspected by the behavior engine.
    pub processes_inspected: u64,
    /// PowerShell `-EncodedCommand` payloads decoded.
    pub decoded_commands: u64,
    /// Behavioral `ShieldAlert` events emitted.
    pub alerts_raised: u64,
    /// Processes suspended after hitting a Critical behavioral rule.
    pub processes_frozen: u64,
    /// Behavioral alerts emitted without freezing.
    pub alert_only: u64,
}

impl BehaviorStats {
    fn snapshot(&self) -> BehaviorStatsSnapshot {
        let get = |c: &AtomicU64| c.load(Ordering::Relaxed);
        BehaviorStatsSnapshot {
            polls_completed: get(&self.polls_completed),
            processes_inspected: get(&self.processes_inspected),
            decoded_commands: get(&self.decoded_commands),
            alerts_raised: get(&self.alerts_raised),
            processes_frozen: get(&self.processes_frozen),
            alert_only: get(&self.alert_only),
        }
    }
}

/// A process frozen by the canary shield, awaiting the user's decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrozenProcess {
    /// Process ID.
    pub pid: u32,
    /// Full image path.
    pub image_path: PathBuf,
    /// Image file name.
    pub image_name: String,
    /// Creation time (FILETIME ticks) pinning the process instance.
    pub creation_time: u64,
    /// Decoy whose tampering triggered the freeze.
    pub canary_path: PathBuf,
    /// When the process was frozen.
    pub frozen_at: DateTime<Utc>,
}

/// Registry of processes frozen by the canary shield. Only processes in this
/// registry can be resumed or terminated through the shield API, so the API
/// cannot be abused to suspend or kill arbitrary processes.
#[derive(Debug, Default)]
pub struct FrozenProcessRegistry {
    inner: Mutex<HashMap<u32, FrozenProcess>>,
}

impl FrozenProcessRegistry {
    pub(crate) fn insert(&self, record: FrozenProcess) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.insert(record.pid, record);
        }
    }

    pub(crate) fn contains(&self, pid: u32) -> bool {
        self.inner
            .lock()
            .map(|g| g.contains_key(&pid))
            .unwrap_or(false)
    }

    pub(crate) fn get(&self, pid: u32) -> Option<FrozenProcess> {
        self.inner.lock().ok().and_then(|g| g.get(&pid).cloned())
    }

    pub(crate) fn remove(&self, pid: u32) -> Option<FrozenProcess> {
        self.inner.lock().ok().and_then(|mut g| g.remove(&pid))
    }

    /// All currently frozen processes, oldest first.
    #[must_use]
    pub fn list(&self) -> Vec<FrozenProcess> {
        let mut out: Vec<FrozenProcess> = self
            .inner
            .lock()
            .map(|g| g.values().cloned().collect())
            .unwrap_or_default();
        out.sort_by_key(|p| p.frozen_at);
        out
    }
}

/// Result of [`ShieldManager::terminate_frozen_process`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminationOutcome {
    /// The terminated process.
    pub process: FrozenProcess,
    /// Quarantine entry for its image, if it was quarantined.
    pub quarantined: Option<QuarantineEntry>,
    /// Why the image was not quarantined, if it was requested but skipped.
    pub quarantine_note: Option<String>,
}

/// Shared handles the shields need from the daemon.
#[derive(Clone)]
pub(crate) struct ShieldContext {
    pub(crate) scan_engine: Arc<ScanEngine>,
    pub(crate) quarantine: Arc<QuarantineVault>,
    pub(crate) pal: Arc<dyn PlatformSecurity>,
    pub(crate) event_tx: broadcast::Sender<IpcEvent>,
    pub(crate) config: Arc<RwLock<AppConfig>>,
    pub(crate) data_dir: PathBuf,
    pub(crate) state_dir: PathBuf,
    pub(crate) frozen: Arc<FrozenProcessRegistry>,
}

impl ShieldContext {
    pub(crate) fn publish(&self, event: IpcEvent) {
        let _ = self.event_tx.send(event);
    }

    pub(crate) fn alert(&self, shield: &str, path: &Path, pid: Option<u32>, action: String) {
        self.publish(IpcEvent::ShieldAlert {
            shield_type: shield.to_string(),
            path: path.to_path_buf(),
            pid,
            action_taken: action,
        });
    }

    pub(crate) fn config_snapshot(&self) -> Option<AppConfig> {
        self.config.read().ok().map(|g| g.clone())
    }

    pub(crate) fn manifest_path(&self) -> PathBuf {
        self.state_dir.join(CANARY_MANIFEST_FILENAME)
    }
}

#[derive(Default)]
struct ShieldSlots {
    #[cfg(windows)]
    hot: Option<hot_folder::HotFolderShield>,
    #[cfg(windows)]
    canary: Option<canary::CanaryShield>,
    #[cfg(windows)]
    canary_dirs_active: Vec<PathBuf>,
    #[cfg(windows)]
    behavior: Option<behavior::BehaviorShield>,
    #[cfg(windows)]
    usb: Option<usb::UsbShield>,
}

/// Owns the hot-folder, canary, and behavior shields of one daemon instance.
pub struct ShieldManager {
    ctx: ShieldContext,
    options: ShieldOptions,
    slots: Mutex<ShieldSlots>,
    realtime_active: AtomicBool,
    canary_active: AtomicBool,
    behavior_active: AtomicBool,
    usb_active: AtomicBool,
    hot_stats: Arc<HotFolderStats>,
    canary_stats: Arc<CanaryStats>,
    behavior_stats: Arc<BehaviorStats>,
}

impl ShieldManager {
    /// Prepares the shield state directory (restricted DACL on Windows).
    pub(crate) fn new(
        scan_engine: Arc<ScanEngine>,
        quarantine: Arc<QuarantineVault>,
        pal: Arc<dyn PlatformSecurity>,
        event_tx: broadcast::Sender<IpcEvent>,
        config: Arc<RwLock<AppConfig>>,
        data_dir: &Path,
        options: ShieldOptions,
    ) -> Result<Self, S8Error> {
        let state_dir = ensure_safe_dir(&data_dir.join(SHIELD_STATE_DIRNAME))?;
        #[cfg(windows)]
        {
            // The decoy manifest decides which files the (possibly SYSTEM)
            // daemon deletes on cleanup, so low-privilege users must not be
            // able to edit it.
            let scope = s8guard_pal_win::protect_restricted_directory(&state_dir)?;
            info!(path = %state_dir.display(), acl_scope = ?scope, "applied restricted DACL to shield state directory");
        }
        Ok(Self {
            ctx: ShieldContext {
                scan_engine,
                quarantine,
                pal,
                event_tx,
                config,
                data_dir: data_dir.to_path_buf(),
                state_dir,
                frozen: Arc::new(FrozenProcessRegistry::default()),
            },
            options,
            slots: Mutex::new(ShieldSlots::default()),
            realtime_active: AtomicBool::new(false),
            canary_active: AtomicBool::new(false),
            behavior_active: AtomicBool::new(false),
            usb_active: AtomicBool::new(false),
            hot_stats: Arc::new(HotFolderStats::default()),
            canary_stats: Arc::new(CanaryStats::default()),
            behavior_stats: Arc::new(BehaviorStats::default()),
        })
    }

    /// Actual running state of all shields (lock-free).
    #[must_use]
    pub fn status(&self) -> ShieldStatus {
        ShieldStatus {
            realtime_active: self.realtime_active.load(Ordering::Acquire),
            canary_active: self.canary_active.load(Ordering::Acquire),
            behavior_active: self.behavior_active.load(Ordering::Acquire),
            usb_active: self.usb_active.load(Ordering::Acquire),
        }
    }

    /// Hot-folder shield counters (cumulative for the daemon's lifetime).
    #[must_use]
    pub fn hot_folder_stats(&self) -> HotFolderStatsSnapshot {
        self.hot_stats.snapshot()
    }

    /// Canary shield counters (cumulative for the daemon's lifetime).
    #[must_use]
    pub fn canary_stats(&self) -> CanaryStatsSnapshot {
        self.canary_stats.snapshot()
    }

    /// FC-10 behavior shield counters (cumulative for the daemon's lifetime).
    #[must_use]
    pub fn behavior_stats(&self) -> BehaviorStatsSnapshot {
        self.behavior_stats.snapshot()
    }

    /// Hot folders currently watched (normalised paths).
    #[must_use]
    pub fn watched_hot_folders(&self) -> Vec<PathBuf> {
        #[cfg(windows)]
        {
            if let Ok(slots) = self.slots.lock() {
                if let Some(hot) = slots.hot.as_ref() {
                    return hot.roots().to_vec();
                }
            }
        }
        Vec::new()
    }

    /// Decoy files currently deployed.
    #[must_use]
    pub fn deployed_canaries(&self) -> Vec<PathBuf> {
        #[cfg(windows)]
        {
            if let Ok(slots) = self.slots.lock() {
                if let Some(c) = slots.canary.as_ref() {
                    return c.deployed_paths().to_vec();
                }
            }
        }
        Vec::new()
    }

    /// Processes currently frozen by the canary shield.
    #[must_use]
    pub fn frozen_processes(&self) -> Vec<FrozenProcess> {
        self.ctx.frozen.list()
    }

    /// Starts or stops each shield so that it matches `cfg`. Blocking: call
    /// from `spawn_blocking`. Failures are logged and leave the shield
    /// inactive (reflected in [`Self::status`]); they never stop the daemon.
    pub fn reconcile(&self, cfg: &AppConfig) {
        let Ok(mut slots) = self.slots.lock() else {
            warn!("shield slot lock poisoned; skipping reconcile");
            return;
        };
        #[cfg(windows)]
        {
            let mut settings = self.load_settings();
            for raw in &cfg.custom_canary_paths {
                if settings.extra_canary_dirs.len() >= MAX_CUSTOM_FOLDERS {
                    break;
                }
                let p = PathBuf::from(raw.trim());
                if p.is_absolute() && p.is_dir() && !is_system_location(&p) {
                    settings.extra_canary_dirs.push(p);
                }
            }
            self.reconcile_hot_folder(&mut slots, cfg.realtime_hot_folders_enabled, &settings);
            self.reconcile_canary(&mut slots, cfg.canary_shield_enabled, &settings);
            self.reconcile_behavior(&mut slots, cfg.behavior_shield_enabled, &settings);
            self.reconcile_usb(&mut slots, cfg.usb_shield_enabled);
        }
        #[cfg(not(windows))]
        {
            let _ = &mut slots;
            if cfg.realtime_hot_folders_enabled
                || cfg.canary_shield_enabled
                || cfg.behavior_shield_enabled
            {
                warn!("real-time hot-folder, canary, and behavior shields are only implemented on Windows");
            }
        }
    }

    /// Stops all shields and removes every deployed decoy (daemon shutdown).
    pub fn shutdown(&self) {
        let Ok(mut slots) = self.slots.lock() else {
            return;
        };
        #[cfg(windows)]
        {
            if let Some(hot) = slots.hot.take() {
                hot.stop();
            }
            self.realtime_active.store(false, Ordering::Release);
            if let Some(canary) = slots.canary.take() {
                canary.stop_and_cleanup(&self.ctx);
            }
            slots.canary_dirs_active.clear();
            self.canary_active.store(false, Ordering::Release);
            if let Some(beh) = slots.behavior.take() {
                beh.stop();
            }
            self.behavior_active.store(false, Ordering::Release);
            if let Some(usb_shield) = slots.usb.take() {
                usb_shield.stop();
            }
            self.usb_active.store(false, Ordering::Release);
            let frozen = self.ctx.frozen.list();
            if !frozen.is_empty() {
                warn!(
                    count = frozen.len(),
                    "daemon stopping with processes still frozen by shields; they stay suspended"
                );
            }
        }
        #[cfg(not(windows))]
        {
            let _ = &mut slots;
        }
    }

    #[cfg(windows)]
    fn reconcile_hot_folder(
        &self,
        slots: &mut ShieldSlots,
        enabled: bool,
        settings: &ShieldSettings,
    ) {
        match (enabled, slots.hot.is_some()) {
            (true, false) => {
                let specs = self.hot_folder_specs(settings);
                let exclusions = hot_folder::build_exclusions(&self.ctx);
                let window = self
                    .options
                    .debounce_window
                    .unwrap_or(debounce::DEFAULT_DEBOUNCE_WINDOW);
                match hot_folder::HotFolderShield::start(
                    &self.ctx,
                    specs,
                    exclusions,
                    window,
                    Arc::clone(&self.hot_stats),
                ) {
                    Ok(shield) => {
                        info!(folders = ?shield.roots(), "hot-folder real-time shield started");
                        slots.hot = Some(shield);
                        self.realtime_active.store(true, Ordering::Release);
                    }
                    Err(err) => {
                        warn!(error = %err, "hot-folder real-time shield could not start");
                        self.realtime_active.store(false, Ordering::Release);
                    }
                }
            }
            (false, true) => {
                if let Some(hot) = slots.hot.take() {
                    hot.stop();
                }
                self.realtime_active.store(false, Ordering::Release);
                info!("hot-folder real-time shield stopped");
            }
            _ => {}
        }
    }

    #[cfg(windows)]
    fn reconcile_canary(&self, slots: &mut ShieldSlots, enabled: bool, settings: &ShieldSettings) {
        let desired_dirs = if enabled {
            self.canary_dirs(settings)
        } else {
            Vec::new()
        };
        let needs_restart =
            enabled && slots.canary.is_some() && slots.canary_dirs_active != desired_dirs;
        if needs_restart {
            if let Some(canary) = slots.canary.take() {
                canary.stop_and_cleanup(&self.ctx);
            }
            slots.canary_dirs_active.clear();
            self.canary_active.store(false, Ordering::Release);
            info!("reloading ransomware canary shield with updated protected folders");
        }

        match (enabled, slots.canary.is_some()) {
            (true, false) => {
                let heal_delay = self
                    .options
                    .canary_heal_delay
                    .unwrap_or(canary::DEFAULT_HEAL_DELAY);
                match canary::CanaryShield::start(
                    &self.ctx,
                    desired_dirs.clone(),
                    Arc::clone(&self.canary_stats),
                    heal_delay,
                ) {
                    Ok(shield) => {
                        info!(
                            decoys = shield.deployed_paths().len(),
                            folders = desired_dirs.len(),
                            "ransomware canary shield started"
                        );
                        slots.canary = Some(shield);
                        slots.canary_dirs_active = desired_dirs;
                        self.canary_active.store(true, Ordering::Release);
                    }
                    Err(err) => {
                        warn!(error = %err, "ransomware canary shield could not start");
                        slots.canary_dirs_active.clear();
                        self.canary_active.store(false, Ordering::Release);
                    }
                }
            }
            (false, true) => {
                if let Some(canary) = slots.canary.take() {
                    canary.stop_and_cleanup(&self.ctx);
                }
                slots.canary_dirs_active.clear();
                self.canary_active.store(false, Ordering::Release);
                info!("ransomware canary shield stopped and decoys removed");
            }
            _ => {}
        }
    }

    #[cfg(windows)]
    fn reconcile_behavior(
        &self,
        slots: &mut ShieldSlots,
        enabled: bool,
        settings: &ShieldSettings,
    ) {
        match (enabled, slots.behavior.is_some()) {
            (true, false) => {
                let poll_interval = self
                    .options
                    .behavior_poll_interval
                    .unwrap_or(behavior::DEFAULT_BEHAVIOR_POLL_INTERVAL);
                match behavior::BehaviorShield::start(
                    &self.ctx,
                    poll_interval,
                    self.options.behavior_auto_suspend,
                    settings.behavior_auto_suspend,
                    Arc::clone(&self.behavior_stats),
                ) {
                    Ok(shield) => {
                        info!("process & command-line behavior shield started");
                        slots.behavior = Some(shield);
                        self.behavior_active.store(true, Ordering::Release);
                    }
                    Err(err) => {
                        warn!(error = %err, "process & command-line behavior shield could not start");
                        self.behavior_active.store(false, Ordering::Release);
                    }
                }
            }
            (false, true) => {
                if let Some(beh) = slots.behavior.take() {
                    beh.stop();
                }
                self.behavior_active.store(false, Ordering::Release);
                info!("process & command-line behavior shield stopped");
            }
            _ => {}
        }
    }

    #[cfg(windows)]
    fn reconcile_usb(&self, slots: &mut ShieldSlots, enabled: bool) {
        match (enabled, slots.usb.is_some()) {
            (true, false) => match usb::UsbShield::start(&self.ctx, usb::DEFAULT_USB_POLL_INTERVAL)
            {
                Ok(shield) => {
                    info!("removable USB auto-scan shield started");
                    slots.usb = Some(shield);
                    self.usb_active.store(true, Ordering::Release);
                }
                Err(err) => {
                    warn!(error = %err, "removable USB auto-scan shield could not start");
                    self.usb_active.store(false, Ordering::Release);
                }
            },
            (false, true) => {
                if let Some(shield) = slots.usb.take() {
                    shield.stop();
                }
                self.usb_active.store(false, Ordering::Release);
                info!("removable USB auto-scan shield stopped");
            }
            _ => {}
        }
    }

    fn load_settings(&self) -> ShieldSettings {
        let path = self.ctx.state_dir.join(SHIELD_SETTINGS_FILENAME);
        if !path.exists() {
            return ShieldSettings::default();
        }
        let parsed = read_file_bounded_safe(&path, MAX_SHIELD_FILE_BYTES).and_then(|bytes| {
            serde_json::from_slice::<ShieldSettings>(&bytes).map_err(|err| {
                S8Error::InvalidConfig(format!("invalid {SHIELD_SETTINGS_FILENAME}: {err}"))
            })
        });
        match parsed {
            Ok(settings) => sanitize_settings(settings),
            Err(err) => {
                warn!(error = %err, "ignoring shield settings file");
                ShieldSettings::default()
            }
        }
    }

    #[cfg(windows)]
    fn hot_folder_specs(&self, settings: &ShieldSettings) -> Vec<HotFolderSpec> {
        let mut specs = match &self.options.hot_folders {
            Some(list) => list.iter().cloned().map(HotFolderSpec::all_files).collect(),
            None => hot_folder::default_hot_folder_specs(),
        };
        specs.retain(|spec| !path_in_list(&spec.path, &settings.excluded_hot_folders));
        specs.extend(
            settings
                .extra_hot_folders
                .iter()
                .cloned()
                .map(HotFolderSpec::all_files),
        );
        dedup_specs(specs)
    }

    #[cfg(windows)]
    fn canary_dirs(&self, settings: &ShieldSettings) -> Vec<PathBuf> {
        let mut dirs = match &self.options.canary_dirs {
            Some(list) => list.clone(),
            None => canary::default_canary_dirs(),
        };
        dirs.retain(|d| !path_in_list(d, &settings.excluded_canary_dirs));
        dirs.extend(settings.extra_canary_dirs.iter().cloned());
        let mut seen = Vec::new();
        dirs.retain(|d| {
            let key = debounce::path_key(d);
            if seen.contains(&key) {
                false
            } else {
                seen.push(key);
                true
            }
        });
        dirs
    }

    /// Resumes a process frozen by the canary shield (user chose "allow").
    ///
    /// # Errors
    /// [`S8Error::Platform`] if `pid` was not frozen by the shield, its
    /// identity changed, or resuming fails.
    pub fn resume_frozen_process(&self, pid: u32) -> Result<FrozenProcess, S8Error> {
        let record = self.ctx.frozen.get(pid).ok_or_else(|| {
            S8Error::Platform(format!("pid {pid} is not frozen by the canary shield"))
        })?;
        #[cfg(windows)]
        {
            canary::resume_frozen(&self.ctx, &record)?;
            self.ctx.frozen.remove(pid);
            Ok(record)
        }
        #[cfg(not(windows))]
        {
            let _ = record;
            Err(S8Error::Platform(
                "process control is only implemented on Windows".to_string(),
            ))
        }
    }

    /// Terminates a process frozen by the canary shield and optionally
    /// quarantines its image (user chose "terminate and quarantine").
    ///
    /// # Errors
    /// [`S8Error::Platform`] if `pid` was not frozen by the shield, its
    /// identity changed, or termination fails.
    pub fn terminate_frozen_process(
        &self,
        pid: u32,
        quarantine_image: bool,
    ) -> Result<TerminationOutcome, S8Error> {
        let record = self.ctx.frozen.get(pid).ok_or_else(|| {
            S8Error::Platform(format!("pid {pid} is not frozen by the canary shield"))
        })?;
        #[cfg(windows)]
        {
            let outcome = canary::terminate_frozen(&self.ctx, &record, quarantine_image)?;
            self.ctx.frozen.remove(pid);
            Ok(outcome)
        }
        #[cfg(not(windows))]
        {
            let _ = (record, quarantine_image);
            Err(S8Error::Platform(
                "process control is only implemented on Windows".to_string(),
            ))
        }
    }
}

/// Removes every decoy recorded in the manifest under `data_dir` (uninstall /
/// `--cleanup-canaries`). Returns the number of files removed.
///
/// # Errors
/// [`S8Error::Platform`] on non-Windows targets.
pub fn cleanup_canaries_in_data_dir(data_dir: &Path) -> Result<usize, S8Error> {
    let manifest = data_dir
        .join(SHIELD_STATE_DIRNAME)
        .join(CANARY_MANIFEST_FILENAME);
    #[cfg(windows)]
    {
        if !manifest.exists() {
            return Ok(0);
        }
        Ok(canary::cleanup_from_manifest(&manifest).removed)
    }
    #[cfg(not(windows))]
    {
        let _ = manifest;
        Err(S8Error::Platform(
            "canary decoys are only deployed on Windows".to_string(),
        ))
    }
}

fn path_in_list(path: &Path, list: &[PathBuf]) -> bool {
    let key = debounce::path_key(path);
    list.iter().any(|p| debounce::path_key(p) == key)
}

#[cfg(windows)]
fn dedup_specs(specs: Vec<HotFolderSpec>) -> Vec<HotFolderSpec> {
    let mut seen: Vec<String> = Vec::new();
    let mut out = Vec::new();
    for spec in specs {
        let key = debounce::path_key(&spec.path);
        if !seen.contains(&key) {
            seen.push(key);
            out.push(spec);
        }
    }
    out
}

/// Drops custom entries that are not absolute local-disk paths, contain
/// traversal, or point into system directories, and bounds list sizes.
fn sanitize_settings(settings: ShieldSettings) -> ShieldSettings {
    let clean = |list: Vec<PathBuf>, allow_system: bool| -> Vec<PathBuf> {
        list.into_iter()
            .filter(|p| match crate::state::validate_daemon_local_path(p) {
                Ok(()) => allow_system || !is_system_location(p),
                Err(err) => {
                    warn!(path = %p.display(), error = %err, "ignoring custom shield folder");
                    false
                }
            })
            .take(MAX_CUSTOM_FOLDERS)
            .collect()
    };
    ShieldSettings {
        extra_hot_folders: clean(settings.extra_hot_folders, true),
        excluded_hot_folders: clean(settings.excluded_hot_folders, true),
        // Decoys are *written* by the daemon: never into system locations.
        extra_canary_dirs: clean(settings.extra_canary_dirs, false),
        excluded_canary_dirs: clean(settings.excluded_canary_dirs, true),
        behavior_auto_suspend: settings.behavior_auto_suspend,
    }
}

/// `true` for Windows system and program directories that must never
/// receive decoy files.
pub(crate) fn is_system_location(path: &Path) -> bool {
    let key = debounce::path_key(path);
    let mut roots: Vec<String> = Vec::new();
    for var in [
        "SystemRoot",
        "windir",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramW6432",
    ] {
        if let Ok(v) = std::env::var(var) {
            if !v.trim().is_empty() {
                roots.push(debounce::path_key(Path::new(v.trim())));
            }
        }
    }
    if cfg!(windows) {
        roots.push(debounce::path_key(Path::new(r"C:\Windows")));
    }
    roots.iter().any(|root| debounce::key_is_under(&key, root))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_reject_unknown_fields_and_bad_paths() {
        assert!(serde_json::from_str::<ShieldSettings>(r#"{"evil": []}"#).is_err());
        let parsed: ShieldSettings = serde_json::from_str("{}").expect("defaults");
        assert_eq!(parsed, ShieldSettings::default());

        #[cfg(windows)]
        {
            let raw = ShieldSettings {
                extra_hot_folders: vec![
                    PathBuf::from(r"D:\Incoming"),
                    PathBuf::from(r"\\attacker\share"),
                    PathBuf::from("relative"),
                ],
                extra_canary_dirs: vec![
                    PathBuf::from(r"C:\Windows\System32"),
                    PathBuf::from(r"D:\Projects"),
                ],
                ..ShieldSettings::default()
            };
            let clean = sanitize_settings(raw);
            assert_eq!(clean.extra_hot_folders, vec![PathBuf::from(r"D:\Incoming")]);
            assert_eq!(clean.extra_canary_dirs, vec![PathBuf::from(r"D:\Projects")]);
        }
    }

    #[cfg(windows)]
    #[test]
    fn system_locations_are_detected() {
        assert!(is_system_location(Path::new(
            r"C:\Windows\System32\drivers"
        )));
        assert!(!is_system_location(Path::new(
            r"C:\Users\someone\Documents"
        )));
    }

    #[test]
    fn frozen_registry_lifecycle() {
        let reg = FrozenProcessRegistry::default();
        let rec = FrozenProcess {
            pid: 4242,
            image_path: PathBuf::from("ransom.exe"),
            image_name: "ransom.exe".to_string(),
            creation_time: 7,
            canary_path: PathBuf::from("decoy.xlsx"),
            frozen_at: Utc::now(),
        };
        reg.insert(rec.clone());
        assert!(reg.contains(4242));
        assert_eq!(reg.list(), vec![rec.clone()]);
        assert_eq!(reg.remove(4242), Some(rec));
        assert!(reg.list().is_empty());
    }
}
