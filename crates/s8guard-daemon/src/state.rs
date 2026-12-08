// SPDX-License-Identifier: MPL-2.0

//! Core `DaemonState` uniting `s8guard-core` (`ScanEngine`, `QuarantineVault`),
//! `s8guard-updater` (`SignatureUpdater`), `s8guard-cloud` (`CloudReputationClient`, FC-11),
//! `s8guard-pal` / `s8guard-pal-win`, configuration persistence, audit logging, and scan
//! job orchestration.

use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use chrono::{DateTime, Local, Timelike, Utc};
use s8guard_cloud::{CloudClientOptions, CloudReputationClient};
use s8guard_core::{
    builtin_yara_sources, decode_hex, hash_reader_counted, CleanFileCache, CloudReputationProvider,
    DirectoryScanOptions, EngineSnapshot, QuarantineConfig, QuarantineVault, RestoreOptions,
    ScanEngine, ScanHistoryStore, SignatureHashStore, YaraEngine, YaraRuleSource,
};
use s8guard_pal::{PlatformSecurity, SignatureTrust};
use s8guard_types::{
    AppConfig, ClipboardInspectionResult, DaemonStatus, FileAuthenticityReport, FrozenProcessInfo,
    HostsAuditSummary, HostsEntryItem, IpcEvent, IpcRequest, IpcResponse, MemoryScanFinding,
    MemoryScanSummary, NetworkAuditSummary, NetworkConnectionItem, ProcessAuditSummary,
    ProcessMasqueradeItem, S8Error, SafeCleanupCategory, SafeCleanupSummary, ScanSummary, ScanType,
    ScanVerdict, SecurityPostureCheck, SecurityPostureReport, StartupAuditItem, ThreatSeverity,
    UsbRescueSummary, MAX_EXCLUDED_PATHS,
};
use s8guard_updater::{SignatureUpdater, UpdateOptions, VerifyingKey};
use tokio::sync::{broadcast, Mutex as AsyncMutex, Semaphore};
use tracing::{debug, error, info, warn};
use uuid::Uuid;

use crate::config_store::{
    cleanup_stale_updater_generations, load_or_init_config, save_config_atomic, DaemonPaths,
};
use crate::ipc_protocol::DEFAULT_IPC_ENDPOINT;
use crate::jobs::{resolve_scan_targets, ScanJobManager};
use crate::shields::{FrozenProcess, ShieldManager, ShieldOptions, TerminationOutcome};

/// Default background automatic signature update interval (6 hours per `FC-07`).
pub const DEFAULT_UPDATE_CHECK_INTERVAL: Duration = Duration::from_secs(6 * 3600);

/// Default delay after daemon startup before running the initial automatic
/// signature update check so newly installed or short-session machines stay
/// up to date without waiting 6 hours (strictly skipped in `offline_mode`).
pub const DEFAULT_STARTUP_UPDATE_DELAY: Duration = Duration::from_secs(20);

/// Default maximum wait time when draining in-flight scans on graceful shutdown.
pub const DEFAULT_SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

/// Broadcast channel capacity for live [`IpcEvent`] fan-out across IPC clients.
pub const EVENT_BROADCAST_CAPACITY: usize = 1024;

/// Minimum interval between progress broadcasts after the initial burst of files
/// so large directory scans do not flood IPC clients.
const PROGRESS_THROTTLE_INTERVAL: Duration = Duration::from_millis(50);

/// Always emit progress unconditionally for the first N scanned files so small
/// scans and tests observe every single progress step.
const PROGRESS_UNTHROTTLED_INITIAL_FILES: u64 = 25;

/// Calling client identity attached to each IPC connection for security audit logs
/// and privilege-tiered access control (`v1.11.0`, P3-10 / R-05 / R-06).
#[derive(Debug, Clone, Default)]
pub struct PeerIdentity {
    /// Local OS process ID of the connected IPC client (from `GetNamedPipeClientProcessId`).
    pub pid: Option<u32>,
    /// `true` when this connection arrived via the kernel-enforced High-Integrity
    /// Admin Named Pipe (`\\.\pipe\s8guard-ipc-admin-v1`, `v1.11.0`).
    pub is_admin_pipe: bool,
    /// `true` when the client's captured impersonation token passed both
    /// `TokenElevationTypeFull` and `BUILTIN\Administrators` (`S-1-5-32-544`) checks.
    pub is_elevated_admin: bool,
    /// Impersonation token captured directly from the live Named Pipe via
    /// `ImpersonateNamedPipeClient` → `OpenThreadToken` → `RevertToSelf`.
    #[cfg(windows)]
    pub client_token: Option<Arc<std::os::windows::io::OwnedHandle>>,
}

/// Initialization options for [`DaemonState`] and [`crate::server::DaemonServer`].
pub struct DaemonOptions {
    /// Base data directory (`config.json`, `quarantine/`, `updater/`, `db/`).
    pub data_dir: PathBuf,
    /// Local IPC endpoint (`\\.\pipe\s8guard-ipc-v1` on Windows).
    pub ipc_endpoint: String,
    /// Background automatic signature update check period (default 6 hours).
    pub update_check_interval: Duration,
    /// Optional delay before running an automatic signature check shortly after startup
    /// (defaults to `Some(20s)`; set to `None` to disable startup auto-check).
    pub startup_update_delay: Option<Duration>,
    /// Graceful shutdown deadline for cancelling and draining active scan jobs.
    pub shutdown_drain_timeout: Duration,
    /// Optional initial [`AppConfig`] override (if `None`, loaded from `config.json`).
    pub initial_config: Option<AppConfig>,
    /// Optional platform implementation override (defaults to `WindowsPlatform` on Windows).
    pub pal: Option<Arc<dyn PlatformSecurity>>,
    /// Optional Ed25519 verifying key override (defaults to built-in official key).
    pub verifying_key: Option<VerifyingKey>,
    /// Optional custom updater options.
    pub update_options: UpdateOptions,
    /// Optional additional YARA rule sources compiled alongside built-in rules when
    /// no persisted signature bundle exists yet.
    pub extra_yara_sources: Vec<(String, String)>,
    /// Optional override for scan worker thread count (`None` uses throttled default).
    pub scan_worker_threads: Option<usize>,
    /// FC-09 shield overrides (hot folders, canary folders, debounce window).
    pub shields: ShieldOptions,
    /// FC-11 cloud reputation client tuning (timeouts, cache, BYOK endpoints).
    pub cloud_options: CloudClientOptions,
}

impl DaemonOptions {
    /// Creates default production options rooted at `data_dir`.
    #[must_use]
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
            ipc_endpoint: DEFAULT_IPC_ENDPOINT.to_string(),
            update_check_interval: DEFAULT_UPDATE_CHECK_INTERVAL,
            startup_update_delay: Some(DEFAULT_STARTUP_UPDATE_DELAY),
            shutdown_drain_timeout: DEFAULT_SHUTDOWN_DRAIN_TIMEOUT,
            initial_config: None,
            pal: None,
            verifying_key: None,
            update_options: UpdateOptions::default(),
            extra_yara_sources: Vec::new(),
            scan_worker_threads: None,
            shields: ShieldOptions::default(),
            cloud_options: CloudClientOptions::default(),
        }
    }
}

/// Deferred scan job launch returned by [`DaemonState::dispatch_request`] when
/// handling [`IpcRequest::StartScan`], allowing the IPC transport to flush
/// `IpcResponse::ScanStarted` BEFORE the worker broadcasts `ScanProgress`.
pub struct DeferredScanLaunch {
    state: Arc<DaemonState>,
    job_id: Uuid,
    targets: Vec<PathBuf>,
    scan_type: ScanType,
    cancel_flag: Arc<std::sync::atomic::AtomicBool>,
}

impl DeferredScanLaunch {
    /// Spawns the prepared scan job on Tokio's blocking thread pool and registers
    /// its [`tokio::task::JoinHandle`] with [`ScanJobManager`].
    pub fn spawn(self) {
        let state = Arc::clone(&self.state);
        let job_id = self.job_id;
        let targets = self.targets;
        let scan_type = self.scan_type;
        let cancel_flag = self.cancel_flag;

        let handle = tokio::task::spawn_blocking(move || {
            run_scan_job_blocking(&state, job_id, &targets, scan_type, cancel_flag);
        });
        self.state.jobs.attach_handle(job_id, handle);
    }
}

/// Outcome of handling a single [`IpcRequest`].
pub struct DispatchOutcome {
    /// Direct response to send back to the requesting IPC client.
    pub response: IpcResponse,
    /// Optional background scan job to launch immediately AFTER `response` is flushed.
    pub deferred_scan: Option<DeferredScanLaunch>,
}

#[derive(Default)]
struct C2BlocklistCache {
    ips: HashSet<Ipv4Addr>,
    domains: HashSet<String>,
    updated_at: Option<DateTime<Utc>>,
}

/// Shared runtime state of `s8guard-daemon`.
pub struct DaemonState {
    paths: DaemonPaths,
    pal: Arc<dyn PlatformSecurity>,
    scan_engine: Arc<ScanEngine>,
    quarantine: Arc<QuarantineVault>,
    updater: Arc<SignatureUpdater>,
    config: Arc<RwLock<AppConfig>>,
    db_version: Arc<AtomicU64>,
    last_update_at: Arc<RwLock<Option<DateTime<Utc>>>>,
    update_lock: Arc<AsyncMutex<()>>,
    event_tx: broadcast::Sender<IpcEvent>,
    jobs: Arc<ScanJobManager>,
    started_at: Instant,
    scan_worker_threads: Option<usize>,
    shields: Arc<ShieldManager>,
    cloud: Arc<CloudReputationClient>,
    clean_cache: Option<Arc<CleanFileCache>>,
    history_store: Option<Arc<ScanHistoryStore>>,
    realtime_paused_until: Arc<RwLock<Option<DateTime<Utc>>>>,
    last_scheduled_scan_at: Arc<RwLock<Option<DateTime<Utc>>>>,
    c2_blocklist: Arc<RwLock<C2BlocklistCache>>,
    file_auth_sem: Arc<Semaphore>,
}

impl DaemonState {
    /// Initializes directories (with Windows restricted DACLs), configuration,
    /// signature stores, encrypted quarantine vault, and scan engine.
    pub fn initialize(options: &DaemonOptions) -> Result<Arc<Self>, S8Error> {
        let paths = DaemonPaths::prepare(&options.data_dir)?;

        let config = match &options.initial_config {
            Some(cfg) => {
                save_config_atomic(&paths.config_path, cfg)?;
                cfg.clone()
            }
            None => load_or_init_config(&paths.config_path)?,
        };

        let pal: Arc<dyn PlatformSecurity> = match &options.pal {
            Some(custom) => Arc::clone(custom),
            None => default_platform(),
        };

        let updater = match options.verifying_key {
            Some(vk) => SignatureUpdater::with_verifying_key(&paths.updater_dir, vk)?,
            None => SignatureUpdater::new(&paths.updater_dir)?,
        }
        .with_options(options.update_options.clone());

        // Cold-start hygiene: clean orphaned versioned SQLite/YARA artifacts not
        // referenced by `active_state.json` (FC-06 report recommendation).
        let cleaned = cleanup_stale_updater_generations(&paths.updater_dir);
        if cleaned > 0 {
            info!(
                removed_files = cleaned,
                "cleaned stale historical updater signature artifacts"
            );
        }

        let (hash_store, yara_engine, db_version, last_update_at) =
            match updater.load_persisted_signatures()? {
                Some((store, yara)) => {
                    let manifest = updater.current_manifest()?;
                    let ver = manifest.as_ref().map_or(0, |m| m.db_version);
                    let updated_at = manifest.map(|m| m.published_at);
                    info!(
                        db_version = ver,
                        yara_rules = yara.rule_count(),
                        "loaded persisted signed signature database"
                    );
                    (store, yara, ver, updated_at)
                }
                None => {
                    let store = Arc::new(SignatureHashStore::open(&paths.fallback_hash_db_path)?);
                    let yara = Arc::new(compile_initial_yara(&options.extra_yara_sources)?);
                    info!(
                        yara_rules = yara.rule_count(),
                        "initialized baseline signature database with built-in YARA rules"
                    );
                    (store, yara, 0, None)
                }
            };

        let vault_cfg = QuarantineConfig {
            max_file_size_mb: config.max_file_size_mb,
        };
        let quarantine = Arc::new(QuarantineVault::open_with_config(
            &paths.quarantine_dir,
            vault_cfg,
        )?);

        // Sync user-approved local exclusions from the quarantine vault into the
        // active hash store whitelist (FC-05 report recommendation).
        sync_local_exclusions_into_store(&quarantine, &hash_store);

        // FC-11: privacy-preserving cloud reputation client. No network activity happens
        // here; `offline_mode` is enforced inside the client and again in Stage 3.4.
        let cloud = Arc::new(
            CloudReputationClient::new(&config, options.cloud_options.clone())
                .map_err(S8Error::from)?,
        );
        info!(
            offline_mode = config.offline_mode,
            byok_malwarebazaar = config.cloud_byok.malwarebazaar_api_key.is_some(),
            byok_virustotal = config.cloud_byok.virustotal_api_key.is_some(),
            "initialized cloud reputation client"
        );

        let clean_cache_path = paths.db_dir.join("clean_cache.sqlite");
        let clean_cache = match CleanFileCache::open(&clean_cache_path) {
            Ok(cache) => {
                info!(
                    cached_files = cache.entry_count(),
                    "opened incremental clean-file scan cache"
                );
                Some(Arc::new(cache))
            }
            Err(err) => {
                warn!(
                    error = %err,
                    "incremental clean-file cache unavailable; continuing without cache"
                );
                None
            }
        };

        let history_store_path = paths.db_dir.join("scan_history.sqlite");
        let history_store = match ScanHistoryStore::open(&history_store_path) {
            Ok(store) => Some(Arc::new(store)),
            Err(err) => {
                warn!(
                    error = %err,
                    "scan history SQLite store unavailable; continuing without durable history"
                );
                None
            }
        };

        let mut snapshot = EngineSnapshot::new(hash_store, yara_engine, config.clone())?
            .with_cloud_provider(Arc::clone(&cloud) as Arc<dyn CloudReputationProvider>);
        if let Some(ref cache) = clean_cache {
            snapshot = snapshot.with_clean_cache(Arc::clone(cache), db_version);
        }
        let scan_engine = Arc::new(ScanEngine::new(Arc::clone(&pal), snapshot)?);

        let (event_tx, _) = broadcast::channel(EVENT_BROADCAST_CAPACITY);
        let config = Arc::new(RwLock::new(config));

        let shields = Arc::new(ShieldManager::new(
            Arc::clone(&scan_engine),
            Arc::clone(&quarantine),
            Arc::clone(&pal),
            event_tx.clone(),
            Arc::clone(&config),
            &paths.data_dir,
            options.shields.clone(),
        )?);

        let c2_cache_path = paths.db_dir.join("c2_blocklist.txt");
        let domain_cache_path = paths.db_dir.join("malicious_domains.txt");
        let initial_c2 = load_cached_c2_blocklist(&c2_cache_path, &domain_cache_path);
        let last_sched_path = paths.db_dir.join("scheduled_scan_last_run.txt");
        let initial_last_sched = load_persisted_timestamp(&last_sched_path);

        Ok(Arc::new(Self {
            paths,
            pal,
            scan_engine,
            quarantine,
            updater: Arc::new(updater),
            config,
            db_version: Arc::new(AtomicU64::new(db_version)),
            last_update_at: Arc::new(RwLock::new(last_update_at)),
            update_lock: Arc::new(AsyncMutex::new(())),
            event_tx,
            jobs: Arc::new(ScanJobManager::new()),
            started_at: Instant::now(),
            scan_worker_threads: options.scan_worker_threads,
            shields,
            cloud,
            clean_cache,
            history_store,
            realtime_paused_until: Arc::new(RwLock::new(None)),
            last_scheduled_scan_at: Arc::new(RwLock::new(initial_last_sched)),
            c2_blocklist: Arc::new(RwLock::new(initial_c2)),
            file_auth_sem: Arc::new(Semaphore::new(1)),
        }))
    }

    /// Returns the FC-11 cloud reputation client shared by every engine snapshot.
    #[must_use]
    pub fn cloud_client(&self) -> &Arc<CloudReputationClient> {
        &self.cloud
    }

    /// Re-attaches the cloud provider if a signature hot reload produced a snapshot
    /// without one (defensive: `update_signatures` already preserves it).
    fn ensure_cloud_provider_attached(&self) {
        match self.scan_engine.snapshot() {
            Ok(snap) if snap.cloud_provider().is_some() => {}
            Ok(_) => {
                let provider = Arc::clone(&self.cloud) as Arc<dyn CloudReputationProvider>;
                match self.scan_engine.set_cloud_provider(Some(provider)) {
                    Ok(()) => info!("re-attached cloud reputation provider after hot reload"),
                    Err(err) => warn!(error = %err, "failed to re-attach cloud provider"),
                }
            }
            Err(err) => warn!(error = %err, "failed to inspect engine snapshot"),
        }
    }

    /// Returns the FC-09 shield manager (hot-folder + canary shields).
    #[must_use]
    pub fn shields(&self) -> &Arc<ShieldManager> {
        &self.shields
    }

    /// Starts/stops the real-time shields to match the active configuration
    /// (honouring any active temporary real-time pause timer).
    /// Runs the blocking work on Tokio's blocking pool.
    pub async fn reconcile_shields(&self) {
        let Ok(mut cfg) = self.current_config() else {
            return;
        };
        if self.active_realtime_pause_until().is_some() {
            cfg.realtime_hot_folders_enabled = false;
        }
        let shields = Arc::clone(&self.shields);
        if let Err(err) = tokio::task::spawn_blocking(move || shields.reconcile(&cfg)).await {
            warn!(error = %err, "shield reconcile task failed");
        }
    }

    /// Returns the active temporary real-time pause deadline if it has not yet expired.
    fn active_realtime_pause_until(&self) -> Option<DateTime<Utc>> {
        let now = Utc::now();
        let current = self.realtime_paused_until.read().ok().and_then(|g| *g)?;
        if current > now {
            Some(current)
        } else {
            None
        }
    }

    /// Auto-resumes the real-time hot-folder shield once a temporary pause expires (`v1.7.0`).
    pub async fn check_realtime_pause_expiry(&self) {
        let expired = {
            let Ok(mut guard) = self.realtime_paused_until.write() else {
                return;
            };
            match *guard {
                Some(until) if until <= Utc::now() => {
                    *guard = None;
                    true
                }
                _ => false,
            }
        };
        if expired {
            info!("temporary real-time shield pause expired; resuming protection");
            self.reconcile_shields().await;
        }
    }

    /// Stops both shields and removes all canary decoys (daemon shutdown).
    pub async fn shutdown_shields(&self) {
        let shields = Arc::clone(&self.shields);
        if let Err(err) = tokio::task::spawn_blocking(move || shields.shutdown()).await {
            warn!(error = %err, "shield shutdown task failed");
        }
    }

    /// Processes currently frozen by the canary shield, awaiting a decision.
    #[must_use]
    pub fn frozen_processes(&self) -> Vec<FrozenProcess> {
        self.shields.frozen_processes()
    }

    /// "Allow": resumes a process frozen by the canary shield.
    pub async fn resume_frozen_process(&self, pid: u32) -> Result<FrozenProcess, S8Error> {
        let shields = Arc::clone(&self.shields);
        tokio::task::spawn_blocking(move || shields.resume_frozen_process(pid))
            .await
            .map_err(|err| S8Error::Engine(format!("resume task failed: {err}")))?
    }

    /// "Terminate (and quarantine)": kills a process frozen by the canary
    /// shield and optionally quarantines its executable image.
    pub async fn terminate_frozen_process(
        &self,
        pid: u32,
        quarantine_image: bool,
    ) -> Result<TerminationOutcome, S8Error> {
        let shields = Arc::clone(&self.shields);
        tokio::task::spawn_blocking(move || shields.terminate_frozen_process(pid, quarantine_image))
            .await
            .map_err(|err| S8Error::Engine(format!("terminate task failed: {err}")))?
    }

    /// Returns a subscription to all live [`IpcEvent`] broadcasts.
    #[must_use]
    pub fn subscribe_events(&self) -> broadcast::Receiver<IpcEvent> {
        self.event_tx.subscribe()
    }

    /// Broadcasts an [`IpcEvent`] to all currently connected clients (no-op if none).
    pub fn publish_event(&self, event: IpcEvent) {
        let _ = self.event_tx.send(event);
    }

    /// Returns a reference to the underlying [`ScanEngine`] (e.g. for direct inspection/tests).
    #[must_use]
    pub fn scan_engine(&self) -> &Arc<ScanEngine> {
        &self.scan_engine
    }

    /// Returns a reference to the underlying [`QuarantineVault`].
    #[must_use]
    pub fn quarantine(&self) -> &Arc<QuarantineVault> {
        &self.quarantine
    }

    /// Returns a reference to the [`ScanJobManager`].
    #[must_use]
    pub fn jobs(&self) -> &Arc<ScanJobManager> {
        &self.jobs
    }

    /// Returns the resolved daemon directory layout.
    #[must_use]
    pub fn paths(&self) -> &DaemonPaths {
        &self.paths
    }

    /// Returns the last recorded signature update timestamp, if any.
    #[must_use]
    pub fn last_update_at(&self) -> Option<DateTime<Utc>> {
        self.last_update_at.read().ok().and_then(|g| *g)
    }

    /// Returns a cloned snapshot of the active [`AppConfig`].
    pub fn current_config(&self) -> Result<AppConfig, S8Error> {
        self.config
            .read()
            .map(|guard| guard.clone())
            .map_err(|_| S8Error::Engine("daemon config lock poisoned".to_string()))
    }

    /// Builds the current [`DaemonStatus`] snapshot.
    pub fn build_status(&self) -> Result<DaemonStatus, S8Error> {
        let cfg = self.current_config()?;
        let shield_status = self.shields.status();
        let (host_on_battery, host_fullscreen_busy) = query_host_env();
        Ok(DaemonStatus {
            version: env!("CARGO_PKG_VERSION").to_string(),
            db_version: self.db_version.load(Ordering::Acquire),
            offline_mode: cfg.offline_mode,
            active_scan_jobs: self.jobs.active_count(),
            // FC-09 / v1.3.0: report what is actually running, not what is configured.
            realtime_shield_active: shield_status.realtime_active,
            canary_shield_active: shield_status.canary_active,
            usb_shield_active: shield_status.usb_active,
            host_on_battery,
            host_fullscreen_busy,
            realtime_paused_until: self.active_realtime_pause_until(),
            last_scheduled_scan_at: self.last_scheduled_scan_at.read().ok().and_then(|g| *g),
            uptime_seconds: self.started_at.elapsed().as_secs(),
        })
    }

    /// Dispatches a single validated [`IpcRequest`] and returns its [`DispatchOutcome`].
    pub async fn dispatch_request(
        self: &Arc<Self>,
        request: IpcRequest,
        peer: PeerIdentity,
    ) -> DispatchOutcome {
        match request {
            IpcRequest::GetStatus => match self.build_status() {
                Ok(status) => DispatchOutcome {
                    response: IpcResponse::Status(status),
                    deferred_scan: None,
                },
                Err(err) => err_outcome(err),
            },

            IpcRequest::StartScan { paths, scan_type } => {
                for p in &paths {
                    if let Err(err) = validate_daemon_local_path(p) {
                        return err_outcome(err);
                    }
                }
                let resolved = match resolve_scan_targets(&paths, scan_type) {
                    Ok(targets) => targets,
                    Err(err) => return err_outcome(err),
                };
                let (job_id, cancel_flag) = match self.jobs.register_job() {
                    Ok(pair) => pair,
                    Err(err) => return err_outcome(err),
                };
                info!(
                    %job_id,
                    ?scan_type,
                    target_count = resolved.len(),
                    client_pid = ?peer.pid,
                    "scheduled scan job"
                );
                DispatchOutcome {
                    response: IpcResponse::ScanStarted { job_id },
                    deferred_scan: Some(DeferredScanLaunch {
                        state: Arc::clone(self),
                        job_id,
                        targets: resolved,
                        scan_type,
                        cancel_flag,
                    }),
                }
            }

            IpcRequest::CancelScan { job_id } => {
                let cancelled = self.jobs.cancel_job(job_id);
                info!(
                    %job_id,
                    cancelled,
                    client_pid = ?peer.pid,
                    "processed CancelScan request"
                );
                DispatchOutcome {
                    response: IpcResponse::ScanCancelled { job_id, cancelled },
                    deferred_scan: None,
                }
            }

            IpcRequest::ListQuarantine => {
                let vault = Arc::clone(&self.quarantine);
                match tokio::task::spawn_blocking(move || vault.list_entries()).await {
                    Ok(Ok(entries)) => DispatchOutcome {
                        response: IpcResponse::QuarantineList { entries },
                        deferred_scan: None,
                    },
                    Ok(Err(err)) => err_outcome(err),
                    Err(err) => err_outcome(S8Error::Engine(format!(
                        "quarantine list task failed: {err}"
                    ))),
                }
            }

            IpcRequest::QuarantineFile { path, threat_name } => {
                if let Err(err) = validate_daemon_local_path(&path) {
                    return err_outcome(err);
                }
                info!(
                    path = %path.display(),
                    threat_name = %threat_name,
                    client_pid = ?peer.pid,
                    "AUDIT: QuarantineFile requested"
                );
                let vault = Arc::clone(&self.quarantine);
                let pal = Arc::clone(&self.pal);
                match tokio::task::spawn_blocking(move || {
                    vault.quarantine_file(pal.as_ref(), &path, &threat_name, ThreatSeverity::High)
                })
                .await
                {
                    Ok(Ok(entry)) => DispatchOutcome {
                        response: IpcResponse::Quarantined { entry },
                        deferred_scan: None,
                    },
                    Ok(Err(err)) => err_outcome(err),
                    Err(err) => err_outcome(S8Error::Engine(format!(
                        "quarantine file task failed: {err}"
                    ))),
                }
            }

            IpcRequest::RestoreQuarantine { id } => {
                warn!(
                    entry_id = %id,
                    client_pid = ?peer.pid,
                    "AUDIT: RestoreQuarantine requested"
                );
                let vault = Arc::clone(&self.quarantine);
                let pal = Arc::clone(&self.pal);
                match tokio::task::spawn_blocking(move || {
                    vault.restore_file(pal.as_ref(), id, RestoreOptions::default())
                })
                .await
                {
                    Ok(Ok(res)) => DispatchOutcome {
                        response: IpcResponse::Restored {
                            id: res.entry.id,
                            restored_path: res.restored_path,
                        },
                        deferred_scan: None,
                    },
                    Ok(Err(err)) => err_outcome(err),
                    Err(err) => err_outcome(S8Error::Engine(format!(
                        "restore quarantine task failed: {err}"
                    ))),
                }
            }

            IpcRequest::RestoreAndExcludeQuarantine { id } => {
                warn!(
                    entry_id = %id,
                    client_pid = ?peer.pid,
                    "AUDIT: RestoreAndExcludeQuarantine requested"
                );
                let resp = self.execute_restore_and_exclude(id, peer).await;
                DispatchOutcome {
                    response: resp,
                    deferred_scan: None,
                }
            }

            IpcRequest::DeleteQuarantine { id } => {
                warn!(
                    entry_id = %id,
                    client_pid = ?peer.pid,
                    "AUDIT: DeleteQuarantine requested"
                );
                let vault = Arc::clone(&self.quarantine);
                match tokio::task::spawn_blocking(move || vault.delete_entry(id)).await {
                    Ok(Ok(_deleted)) => DispatchOutcome {
                        response: IpcResponse::Deleted { id },
                        deferred_scan: None,
                    },
                    Ok(Err(err)) => err_outcome(err),
                    Err(err) => err_outcome(S8Error::Engine(format!(
                        "delete quarantine task failed: {err}"
                    ))),
                }
            }

            IpcRequest::CheckAndApplyUpdates => {
                info!(client_pid = ?peer.pid, "manual signature update check requested");
                let resp = self.execute_update_check(false).await;
                DispatchOutcome {
                    response: resp,
                    deferred_scan: None,
                }
            }

            IpcRequest::ApplyOfflineUpdate { bundle_dir } => {
                if let Err(err) = validate_daemon_local_path(&bundle_dir) {
                    return err_outcome(err);
                }
                info!(
                    client_pid = ?peer.pid,
                    bundle_dir = %bundle_dir.display(),
                    "AUDIT: offline local signature bundle import requested"
                );
                let resp = self.execute_offline_update(bundle_dir).await;
                DispatchOutcome {
                    response: resp,
                    deferred_scan: None,
                }
            }

            IpcRequest::CheckAppUpdate => {
                let resp = self.execute_app_update_check().await;
                DispatchOutcome {
                    response: resp,
                    deferred_scan: None,
                }
            }

            IpcRequest::DownloadAppUpdate { version } => {
                info!(
                    version = %version,
                    client_pid = ?peer.pid,
                    "AUDIT: verified app installer self-update download requested"
                );
                let resp = self.execute_download_app_update(&version).await;
                DispatchOutcome {
                    response: resp,
                    deferred_scan: None,
                }
            }

            IpcRequest::ScanProcessMemory => {
                info!(client_pid = ?peer.pid, "live process memory YARA-X scan requested");
                let resp = self.execute_process_memory_scan().await;
                DispatchOutcome {
                    response: resp,
                    deferred_scan: None,
                }
            }

            IpcRequest::PauseRealtime { minutes } => {
                let mins = minutes.clamp(1, 240);
                let until = Utc::now() + chrono::Duration::minutes(i64::from(mins));
                if let Ok(mut guard) = self.realtime_paused_until.write() {
                    *guard = Some(until);
                }
                warn!(
                    minutes = mins,
                    until = %until,
                    client_pid = ?peer.pid,
                    "AUDIT: temporary real-time shield pause requested"
                );
                self.reconcile_shields().await;
                DispatchOutcome {
                    response: IpcResponse::Ack,
                    deferred_scan: None,
                }
            }

            IpcRequest::ResumeRealtime => {
                if let Ok(mut guard) = self.realtime_paused_until.write() {
                    *guard = None;
                }
                info!(client_pid = ?peer.pid, "AUDIT: real-time shield resumed");
                self.reconcile_shields().await;
                DispatchOutcome {
                    response: IpcResponse::Ack,
                    deferred_scan: None,
                }
            }

            IpcRequest::ListFrozenProcesses => {
                let processes = self
                    .frozen_processes()
                    .into_iter()
                    .map(|p| FrozenProcessInfo {
                        pid: p.pid,
                        image_name: p.image_name,
                        image_path: p.image_path,
                        canary_path: p.canary_path,
                        frozen_at: p.frozen_at,
                    })
                    .collect();
                DispatchOutcome {
                    response: IpcResponse::FrozenProcesses { processes },
                    deferred_scan: None,
                }
            }

            IpcRequest::ResumeFrozenProcess { pid } => {
                warn!(
                    target_pid = pid,
                    client_pid = ?peer.pid,
                    "AUDIT: ResumeFrozenProcess requested"
                );
                match self.resume_frozen_process(pid).await {
                    Ok(_) => DispatchOutcome {
                        response: IpcResponse::FrozenProcessResolved {
                            pid,
                            action: "resumed".to_string(),
                            quarantined: false,
                        },
                        deferred_scan: None,
                    },
                    Err(err) => err_outcome(err),
                }
            }

            IpcRequest::TerminateFrozenProcess {
                pid,
                quarantine_image,
            } => {
                warn!(
                    target_pid = pid,
                    quarantine_image,
                    client_pid = ?peer.pid,
                    "AUDIT: TerminateFrozenProcess requested"
                );
                match self.terminate_frozen_process(pid, quarantine_image).await {
                    Ok(outcome) => DispatchOutcome {
                        response: IpcResponse::FrozenProcessResolved {
                            pid,
                            action: "terminated".to_string(),
                            quarantined: outcome.quarantined.is_some(),
                        },
                        deferred_scan: None,
                    },
                    Err(err) => err_outcome(err),
                }
            }

            IpcRequest::AuditStartupItems => {
                info!(client_pid = ?peer.pid, "startup persistence audit requested");
                let resp = self.execute_startup_audit().await;
                DispatchOutcome {
                    response: resp,
                    deferred_scan: None,
                }
            }

            IpcRequest::AuditNetworkConnections => {
                info!(client_pid = ?peer.pid, "active network & C2 connection audit requested");
                let resp = self.execute_network_audit().await;
                DispatchOutcome {
                    response: resp,
                    deferred_scan: None,
                }
            }

            IpcRequest::AuditSecurityPosture => {
                info!(client_pid = ?peer.pid, "Windows security posture health check requested");
                let resp = self.execute_security_posture_audit().await;
                DispatchOutcome {
                    response: resp,
                    deferred_scan: None,
                }
            }

            IpcRequest::AuditProcessMasquerading => {
                info!(client_pid = ?peer.pid, "process masquerading & fake system binary audit requested");
                let resp = self.execute_process_masquerading_audit().await;
                DispatchOutcome {
                    response: resp,
                    deferred_scan: None,
                }
            }

            IpcRequest::AuditHostsAndDns => {
                info!(client_pid = ?peer.pid, "Windows hosts file & DNS hijack audit requested");
                let resp = self.execute_hosts_and_dns_audit().await;
                DispatchOutcome {
                    response: resp,
                    deferred_scan: None,
                }
            }

            IpcRequest::ResetHostsFile => {
                info!(
                    client_pid = ?peer.pid,
                    admin_pipe = peer.is_admin_pipe,
                    elevated_admin = peer.is_elevated_admin,
                    "AUDIT: ResetHostsFile requested"
                );
                if let Err(msg) = check_machine_write_authorization(&peer) {
                    return DispatchOutcome {
                        response: IpcResponse::Error { message: msg },
                        deferred_scan: None,
                    };
                }
                let resp = self.execute_reset_hosts_file().await;
                DispatchOutcome {
                    response: resp,
                    deferred_scan: None,
                }
            }

            IpcRequest::ListRemovableDrives => {
                let resp = self.execute_list_removable_drives().await;
                DispatchOutcome {
                    response: resp,
                    deferred_scan: None,
                }
            }

            IpcRequest::RescueUsbDrive { drive_root } => {
                info!(
                    drive = %drive_root.display(),
                    client_pid = ?peer.pid,
                    "AUDIT: RescueUsbDrive requested"
                );
                let resp = self.execute_rescue_usb_drive(drive_root).await;
                DispatchOutcome {
                    response: resp,
                    deferred_scan: None,
                }
            }

            IpcRequest::ApplyPostureFix { check_id } => {
                info!(
                    check_id = %check_id,
                    client_pid = ?peer.pid,
                    admin_pipe = peer.is_admin_pipe,
                    elevated_admin = peer.is_elevated_admin,
                    "AUDIT: ApplyPostureFix requested"
                );
                if check_id != "explorer_extensions" {
                    if let Err(msg) = check_machine_write_authorization(&peer) {
                        return DispatchOutcome {
                            response: IpcResponse::Error { message: msg },
                            deferred_scan: None,
                        };
                    }
                }
                let resp = self.execute_apply_posture_fix(check_id).await;
                DispatchOutcome {
                    response: resp,
                    deferred_scan: None,
                }
            }

            IpcRequest::InspectClipboard => {
                let resp = self.execute_inspect_clipboard().await;
                DispatchOutcome {
                    response: resp,
                    deferred_scan: None,
                }
            }

            IpcRequest::ClearClipboard => {
                info!(client_pid = ?peer.pid, "AUDIT: ClearClipboard requested");
                let resp = self.execute_clear_clipboard().await;
                DispatchOutcome {
                    response: resp,
                    deferred_scan: None,
                }
            }

            IpcRequest::InspectFileAuthenticity { path } => {
                if let Err(err) = validate_daemon_local_path(&path) {
                    return err_outcome(err);
                }
                info!(
                    path = %path.display(),
                    client_pid = ?peer.pid,
                    "InspectFileAuthenticity requested"
                );
                let resp = self.execute_inspect_file_authenticity(path, peer).await;
                DispatchOutcome {
                    response: resp,
                    deferred_scan: None,
                }
            }

            IpcRequest::ScanSafeCleanup => {
                let resp = self.execute_safe_cleanup(false).await;
                DispatchOutcome {
                    response: resp,
                    deferred_scan: None,
                }
            }

            IpcRequest::RunSafeCleanup => {
                info!(client_pid = ?peer.pid, "AUDIT: RunSafeCleanup requested");
                let resp = self.execute_safe_cleanup(true).await;
                DispatchOutcome {
                    response: resp,
                    deferred_scan: None,
                }
            }

            IpcRequest::ListScanHistory { limit } => {
                let entries = match &self.history_store {
                    Some(store) => {
                        let store = Arc::clone(store);
                        let cap = usize::try_from(limit).unwrap_or(100);
                        tokio::task::spawn_blocking(move || store.list(cap))
                            .await
                            .ok()
                            .and_then(Result::ok)
                            .unwrap_or_default()
                    }
                    None => Vec::new(),
                };
                DispatchOutcome {
                    response: IpcResponse::ScanHistory { entries },
                    deferred_scan: None,
                }
            }

            IpcRequest::ClearScanHistory => {
                if let Some(store) = &self.history_store {
                    let store = Arc::clone(store);
                    let _ = tokio::task::spawn_blocking(move || store.clear()).await;
                }
                DispatchOutcome {
                    response: IpcResponse::Ack,
                    deferred_scan: None,
                }
            }

            IpcRequest::PruneQuarantine => {
                let resp = self.execute_prune_quarantine().await;
                DispatchOutcome {
                    response: resp,
                    deferred_scan: None,
                }
            }

            IpcRequest::GetConfig => match self.current_config() {
                // FC-11: BYOK API keys never leave the daemon; clients see a placeholder.
                Ok(cfg) => DispatchOutcome {
                    response: IpcResponse::Config(cfg.redacted_for_ipc()),
                    deferred_scan: None,
                },
                Err(err) => err_outcome(err),
            },

            IpcRequest::UpdateConfig { config } => {
                let resp = self.apply_config_update(config, peer).await;
                DispatchOutcome {
                    response: resp,
                    deferred_scan: None,
                }
            }
        }
    }

    /// Runs a scheduled background update check.
    ///
    /// Strictly honours `offline_mode == true` by returning immediately without
    /// issuing any network requests (Red Line 4).
    pub async fn run_scheduled_update_check(self: &Arc<Self>) {
        let Ok(cfg) = self.current_config() else {
            return;
        };
        if cfg.offline_mode {
            debug!("scheduled auto-update skipped because offline_mode is enabled");
            return;
        }
        info!("starting scheduled background signature update check");
        let _ = self.execute_update_check(true).await;
        let _ = self.execute_prune_quarantine().await;
        self.refresh_c2_blocklist_if_stale().await;
    }

    async fn execute_prune_quarantine(self: &Arc<Self>) -> IpcResponse {
        let Ok(cfg) = self.current_config() else {
            return IpcResponse::QuarantinePruned {
                removed_count: 0,
                reclaimed_bytes: 0,
            };
        };
        if cfg.quarantine_max_days == 0 && cfg.quarantine_max_size_mb == 0 {
            return IpcResponse::QuarantinePruned {
                removed_count: 0,
                reclaimed_bytes: 0,
            };
        }
        let vault = Arc::clone(&self.quarantine);
        let max_days = cfg.quarantine_max_days;
        let max_size_mb = cfg.quarantine_max_size_mb;
        match tokio::task::spawn_blocking(move || vault.prune_by_retention(max_days, max_size_mb))
            .await
        {
            Ok(Ok(stats)) => {
                if stats.removed_count > 0 {
                    info!(
                        removed = stats.removed_count,
                        reclaimed_bytes = stats.reclaimed_bytes,
                        "pruned expired/over-quota quarantine entries"
                    );
                }
                IpcResponse::QuarantinePruned {
                    removed_count: stats.removed_count,
                    reclaimed_bytes: stats.reclaimed_bytes,
                }
            }
            Ok(Err(err)) => IpcResponse::Error {
                message: err.to_string(),
            },
            Err(err) => IpcResponse::Error {
                message: format!("quarantine prune task failed: {err}"),
            },
        }
    }

    /// Checks whether a user-configured scheduled quick scan is due at the
    /// current local wall-clock time and launches one if no other scan is active.
    pub async fn try_run_scheduled_scan(
        self: &Arc<Self>,
        last_run_local: &mut Option<DateTime<Local>>,
    ) {
        let Ok(cfg) = self.current_config() else {
            return;
        };
        if last_run_local.is_none() {
            if let Ok(guard) = self.last_scheduled_scan_at.read() {
                if let Some(prev_utc) = *guard {
                    *last_run_local = Some(prev_utc.with_timezone(&Local));
                }
            }
        }
        let now_local = Local::now();
        if !is_scheduled_scan_due(&cfg, now_local, *last_run_local) {
            return;
        }
        if self.jobs.active_count() > 0 {
            debug!("scheduled quick scan deferred because another scan is already active");
            return;
        }
        let (on_battery, fullscreen_busy) = query_host_env();
        if cfg.pause_scheduled_on_battery && on_battery {
            debug!("scheduled quick scan deferred because host is running on battery power");
            return;
        }
        if cfg.dnd_fullscreen_enabled && fullscreen_busy {
            debug!("scheduled quick scan deferred because a fullscreen app is active");
            return;
        }
        let targets = match resolve_scan_targets(&[], ScanType::Quick) {
            Ok(targets) => targets,
            Err(err) => {
                warn!(error = %err, "scheduled quick scan skipped: could not resolve targets");
                return;
            }
        };
        let (job_id, cancel_flag) = match self.jobs.register_job() {
            Ok(pair) => pair,
            Err(err) => {
                warn!(error = %err, "scheduled quick scan could not register job");
                return;
            }
        };

        let now_utc = now_local.with_timezone(&Utc);
        *last_run_local = Some(now_local);
        if let Ok(mut guard) = self.last_scheduled_scan_at.write() {
            *guard = Some(now_utc);
        }
        let persist_path = self.paths.db_dir.join("scheduled_scan_last_run.txt");
        let _ = std::fs::write(&persist_path, now_utc.to_rfc3339().as_bytes());
        info!(
            %job_id,
            hour = cfg.scheduled_scan_hour,
            interval_days = cfg.scheduled_scan_interval_days,
            target_count = targets.len(),
            "starting scheduled automatic quick scan"
        );
        DeferredScanLaunch {
            state: Arc::clone(self),
            job_id,
            targets,
            scan_type: ScanType::Quick,
            cancel_flag,
        }
        .spawn();
    }

    async fn execute_restore_and_exclude(
        self: &Arc<Self>,
        id: Uuid,
        peer: PeerIdentity,
    ) -> IpcResponse {
        let vault = Arc::clone(&self.quarantine);
        let pal = Arc::clone(&self.pal);
        let engine = Arc::clone(&self.scan_engine);

        let restore_res = tokio::task::spawn_blocking(move || {
            let opts =
                RestoreOptions::default().with_local_exclusion("user restored and excluded via UI");
            let restored = vault.restore_file(pal.as_ref(), id, opts)?;
            if let Ok(snap) = engine.snapshot() {
                sync_local_exclusions_into_store(&vault, &snap.hash_store);
            }
            Ok::<_, S8Error>(restored)
        })
        .await;

        let res = match restore_res {
            Ok(Ok(res)) => res,
            Ok(Err(err)) => {
                return IpcResponse::Error {
                    message: err.to_string(),
                };
            }
            Err(err) => {
                return IpcResponse::Error {
                    message: format!("restore and exclude task failed: {err}"),
                };
            }
        };

        // Also persist the restored path into `config.excluded_paths` so YARA/heuristic
        // detections do not re-quarantine it and the user can review/remove it in Settings.
        if let Some(path_str) = res.restored_path.to_str() {
            if let Ok(mut cfg) = self.current_config() {
                let already_present = cfg
                    .excluded_paths
                    .iter()
                    .any(|existing| existing.eq_ignore_ascii_case(path_str));
                if !already_present && cfg.excluded_paths.len() < MAX_EXCLUDED_PATHS {
                    cfg.excluded_paths.push(path_str.to_string());
                    if cfg.validate().is_ok() {
                        let _ = self.apply_config_update(cfg, peer).await;
                    }
                }
            }
        }

        IpcResponse::Restored {
            id: res.entry.id,
            restored_path: res.restored_path,
        }
    }

    async fn execute_update_check(self: &Arc<Self>, is_scheduled: bool) -> IpcResponse {
        let _guard = self.update_lock.lock().await;

        let cfg = match self.current_config() {
            Ok(c) => c,
            Err(err) => {
                return IpcResponse::Error {
                    message: err.to_string(),
                };
            }
        };

        let current_ver = self.db_version.load(Ordering::Acquire);

        // Red Line 4: Hard short-circuit before touching network stack when offline.
        if cfg.offline_mode {
            self.publish_event(IpcEvent::UpdateStatus {
                in_progress: false,
                current_db_version: current_ver,
                latest_db_version: None,
                message: "skipped: offline_mode is enabled".to_string(),
            });
            return if is_scheduled {
                IpcResponse::UpdateResult {
                    updated: false,
                    current_db_version: current_ver,
                    message: "offline_mode is enabled; update skipped".to_string(),
                }
            } else {
                IpcResponse::Error {
                    message: S8Error::OfflineModeBlocked.to_string(),
                }
            };
        }

        self.publish_event(IpcEvent::UpdateStatus {
            in_progress: true,
            current_db_version: current_ver,
            latest_db_version: None,
            message: "checking for signed signature database updates...".to_string(),
        });

        let updater = Arc::clone(&self.updater);
        let engine = Arc::clone(&self.scan_engine);
        let vault = Arc::clone(&self.quarantine);

        let result = tokio::task::spawn_blocking(move || {
            let update_res = updater.check_and_apply_online(&cfg, Some(engine.as_ref()))?;
            if let Ok(snap) = engine.snapshot() {
                sync_local_exclusions_into_store(&vault, &snap.hash_store);
            }
            Ok::<_, S8Error>(update_res)
        })
        .await;

        match result {
            Ok(Ok(res)) => {
                self.ensure_cloud_provider_attached();
                self.db_version.store(res.new_db_version, Ordering::Release);
                let _ = self.scan_engine.set_db_version(res.new_db_version);
                if let Some(ref cache) = self.clean_cache {
                    let cache_bg = Arc::clone(cache);
                    let ver = res.new_db_version;
                    drop(tokio::task::spawn_blocking(move || {
                        cache_bg.prune_older_versions(ver)
                    }));
                }
                if let Ok(mut guard) = self.last_update_at.write() {
                    *guard = Some(Utc::now());
                }
                let msg = format!(
                    "updated signature database from v{} to v{} ({} hashes, {} YARA rules)",
                    res.previous_db_version,
                    res.new_db_version,
                    res.hashes_loaded,
                    res.yara_rules_loaded
                );
                info!("{msg}");
                self.publish_event(IpcEvent::UpdateStatus {
                    in_progress: false,
                    current_db_version: res.new_db_version,
                    latest_db_version: Some(res.new_db_version),
                    message: msg.clone(),
                });
                IpcResponse::UpdateResult {
                    updated: true,
                    current_db_version: res.new_db_version,
                    message: msg,
                }
            }
            Ok(Err(S8Error::RollbackDetected { current, incoming })) if incoming == current => {
                let msg = format!("signature database is already up to date (v{current})");
                debug!("{msg}");
                self.publish_event(IpcEvent::UpdateStatus {
                    in_progress: false,
                    current_db_version: current,
                    latest_db_version: Some(current),
                    message: msg.clone(),
                });
                IpcResponse::UpdateResult {
                    updated: false,
                    current_db_version: current,
                    message: msg,
                }
            }
            Ok(Err(err)) => {
                let msg = format!("signature update failed: {err}");
                warn!("{msg}");
                self.publish_event(IpcEvent::UpdateStatus {
                    in_progress: false,
                    current_db_version: current_ver,
                    latest_db_version: None,
                    message: msg.clone(),
                });
                IpcResponse::Error { message: msg }
            }
            Err(join_err) => {
                let msg = format!("signature update task failed: {join_err}");
                error!("{msg}");
                self.publish_event(IpcEvent::UpdateStatus {
                    in_progress: false,
                    current_db_version: current_ver,
                    latest_db_version: None,
                    message: msg.clone(),
                });
                IpcResponse::Error { message: msg }
            }
        }
    }

    async fn execute_offline_update(self: &Arc<Self>, bundle_dir: PathBuf) -> IpcResponse {
        let _guard = self.update_lock.lock().await;
        let current_ver = self.db_version.load(Ordering::Acquire);

        self.publish_event(IpcEvent::UpdateStatus {
            in_progress: true,
            current_db_version: current_ver,
            latest_db_version: None,
            message: format!(
                "verifying and importing offline signature bundle from {}...",
                bundle_dir.display()
            ),
        });

        let updater = Arc::clone(&self.updater);
        let engine = Arc::clone(&self.scan_engine);
        let vault = Arc::clone(&self.quarantine);

        let result = tokio::task::spawn_blocking(move || {
            let update_res = updater.apply_from_local_dir(&bundle_dir, Some(engine.as_ref()))?;
            if let Ok(snap) = engine.snapshot() {
                sync_local_exclusions_into_store(&vault, &snap.hash_store);
            }
            Ok::<_, S8Error>(update_res)
        })
        .await;

        match result {
            Ok(Ok(res)) => {
                self.ensure_cloud_provider_attached();
                self.db_version.store(res.new_db_version, Ordering::Release);
                let _ = self.scan_engine.set_db_version(res.new_db_version);
                if let Some(ref cache) = self.clean_cache {
                    let cache_bg = Arc::clone(cache);
                    let ver = res.new_db_version;
                    drop(tokio::task::spawn_blocking(move || {
                        cache_bg.prune_older_versions(ver)
                    }));
                }
                if let Ok(mut guard) = self.last_update_at.write() {
                    *guard = Some(Utc::now());
                }
                let msg = format!(
                    "imported offline signature bundle v{} -> v{} ({} hashes, {} YARA rules)",
                    res.previous_db_version,
                    res.new_db_version,
                    res.hashes_loaded,
                    res.yara_rules_loaded
                );
                info!("{msg}");
                self.publish_event(IpcEvent::UpdateStatus {
                    in_progress: false,
                    current_db_version: res.new_db_version,
                    latest_db_version: Some(res.new_db_version),
                    message: msg.clone(),
                });
                IpcResponse::UpdateResult {
                    updated: true,
                    current_db_version: res.new_db_version,
                    message: msg,
                }
            }
            Ok(Err(err)) => {
                let msg = format!("offline signature import failed: {err}");
                warn!("{msg}");
                self.publish_event(IpcEvent::UpdateStatus {
                    in_progress: false,
                    current_db_version: current_ver,
                    latest_db_version: None,
                    message: msg.clone(),
                });
                IpcResponse::Error { message: msg }
            }
            Err(join_err) => {
                let msg = format!("offline signature import task failed: {join_err}");
                error!("{msg}");
                self.publish_event(IpcEvent::UpdateStatus {
                    in_progress: false,
                    current_db_version: current_ver,
                    latest_db_version: None,
                    message: msg.clone(),
                });
                IpcResponse::Error { message: msg }
            }
        }
    }

    /// Checks GitHub Releases for a newer desktop installer (`vX.Y.Z`), strictly
    /// obeying `offline_mode == true` (zero outbound packets when offline).
    async fn execute_app_update_check(self: &Arc<Self>) -> IpcResponse {
        const RELEASES_API_URL: &str =
            "https://api.github.com/repos/begin0808/studio0808-guard/releases?per_page=15";
        const ALLOWED_RELEASE_PREFIX: &str =
            "https://github.com/begin0808/studio0808-guard/releases/";
        const FALLBACK_RELEASE_URL: &str = "https://github.com/begin0808/studio0808-guard/releases";

        let cfg = match self.current_config() {
            Ok(c) => c,
            Err(err) => {
                return IpcResponse::Error {
                    message: err.to_string(),
                };
            }
        };

        if cfg.offline_mode {
            return IpcResponse::Error {
                message: S8Error::OfflineModeBlocked.to_string(),
            };
        }

        let current_str = env!("CARGO_PKG_VERSION").to_string();
        let current_for_bg = current_str.clone();

        let outcome =
            tokio::task::spawn_blocking(move || -> Result<(String, bool, String), String> {
                #[derive(serde::Deserialize)]
                struct GhAsset {
                    name: String,
                }
                #[derive(serde::Deserialize)]
                struct GhRelease {
                    tag_name: String,
                    #[serde(default)]
                    draft: bool,
                    #[serde(default)]
                    prerelease: bool,
                    #[serde(default)]
                    html_url: String,
                    #[serde(default)]
                    assets: Vec<GhAsset>,
                }

                let client = reqwest::blocking::Client::builder()
                    .timeout(Duration::from_secs(6))
                    .redirect(reqwest::redirect::Policy::limited(3))
                    .user_agent(format!("s8guard-daemon/{current_for_bg}"))
                    .build()
                    .map_err(|err| format!("failed to build HTTP client: {err}"))?;

                let resp = client
                    .get(RELEASES_API_URL)
                    .header("Accept", "application/vnd.github+json")
                    .send()
                    .map_err(|err| format!("app update check failed: {err}"))?;

                if !resp.status().is_success() {
                    return Err(format!(
                        "app update check returned HTTP {}",
                        resp.status().as_u16()
                    ));
                }

                // Enforce a 512 KiB response cap before JSON parsing to prevent memory DoS.
                use std::io::Read;
                let mut body = Vec::new();
                resp.take(512 * 1024)
                    .read_to_end(&mut body)
                    .map_err(|err| format!("failed reading release metadata: {err}"))?;

                let releases: Vec<GhRelease> = serde_json::from_slice(&body)
                    .map_err(|err| format!("invalid release metadata JSON: {err}"))?;

                let current_ver = semver::Version::parse(&current_for_bg)
                    .map_err(|err| format!("invalid local version: {err}"))?;

                for rel in releases {
                    if rel.draft || rel.prerelease {
                        continue;
                    }
                    let Some(stripped) = rel.tag_name.strip_prefix('v') else {
                        continue;
                    };
                    let Ok(candidate_ver) = semver::Version::parse(stripped) else {
                        continue;
                    };
                    let has_installer = rel
                        .assets
                        .iter()
                        .any(|a| a.name.to_ascii_lowercase().ends_with("-setup.exe"));
                    if !has_installer {
                        continue;
                    }
                    let url = if rel.html_url.starts_with(ALLOWED_RELEASE_PREFIX) {
                        rel.html_url
                    } else {
                        FALLBACK_RELEASE_URL.to_string()
                    };
                    let available = candidate_ver > current_ver;
                    return Ok((candidate_ver.to_string(), available, url));
                }

                Ok((current_for_bg, false, FALLBACK_RELEASE_URL.to_string()))
            })
            .await;

        match outcome {
            Ok(Ok((latest_version, update_available, release_url))) => IpcResponse::AppUpdateInfo {
                current_version: current_str,
                latest_version,
                update_available,
                release_url,
            },
            Ok(Err(message)) => IpcResponse::Error { message },
            Err(join_err) => IpcResponse::Error {
                message: format!("app update check task failed: {join_err}"),
            },
        }
    }

    /// Downloads the official GitHub Release installer (`Studio0808.Guard_<ver>_x64-setup.exe`)
    /// and verifies its streaming SHA-256 digest against `SHA256SUMS.txt` before committing
    /// it into `<data_dir>/updates/` (`v1.7.0`). Hard-blocked when `offline_mode == true`.
    async fn execute_download_app_update(self: &Arc<Self>, version: &str) -> IpcResponse {
        const MAX_INSTALLER_BYTES: u64 = 100 * 1024 * 1024;
        const MAX_SUMS_BYTES: u64 = 64 * 1024;

        let cfg = match self.current_config() {
            Ok(c) => c,
            Err(err) => {
                return IpcResponse::Error {
                    message: err.to_string(),
                };
            }
        };
        if cfg.offline_mode {
            return IpcResponse::Error {
                message: S8Error::OfflineModeBlocked.to_string(),
            };
        }

        let clean_ver = version.trim().trim_start_matches('v');
        let parsed = match semver::Version::parse(clean_ver) {
            Ok(v) if v.pre.is_empty() && v.build.is_empty() => v.to_string(),
            _ => {
                return IpcResponse::Error {
                    message: format!("invalid release version format: {version}"),
                };
            }
        };

        let updates_dir = self.paths.data_dir.join("updates");
        let ver_for_bg = parsed.clone();

        let res = tokio::task::spawn_blocking(move || -> Result<(PathBuf, String, u64), String> {
            use std::io::{Read, Write};

            std::fs::create_dir_all(&updates_dir)
                .map_err(|err| format!("failed to prepare updates directory: {err}"))?;

            let asset_name = format!("Studio0808.Guard_{ver_for_bg}_x64-setup.exe");
            let base_url = format!(
                "https://github.com/begin0808/studio0808-guard/releases/download/v{ver_for_bg}"
            );
            let sums_url = format!("{base_url}/SHA256SUMS.txt");
            let installer_url = format!("{base_url}/{asset_name}");

            let client = reqwest::blocking::Client::builder()
                .timeout(Duration::from_secs(120))
                .redirect(reqwest::redirect::Policy::limited(5))
                .user_agent(format!("s8guard-daemon/{}", env!("CARGO_PKG_VERSION")))
                .build()
                .map_err(|err| format!("failed to build HTTP client: {err}"))?;

            // 1. Download and parse SHA256SUMS.txt first (fail closed if missing).
            let sums_resp = client
                .get(&sums_url)
                .send()
                .map_err(|err| format!("failed to fetch SHA256SUMS.txt: {err}"))?;
            if !sums_resp.status().is_success() {
                return Err(format!(
                    "SHA256SUMS.txt returned HTTP {}",
                    sums_resp.status().as_u16()
                ));
            }
            let mut sums_raw = Vec::new();
            sums_resp
                .take(MAX_SUMS_BYTES)
                .read_to_end(&mut sums_raw)
                .map_err(|err| format!("failed reading SHA256SUMS.txt: {err}"))?;
            let sums_text = String::from_utf8_lossy(&sums_raw);
            let expected_sha = parse_expected_sha256(&sums_text, &asset_name)
                .ok_or_else(|| format!("SHA256SUMS.txt does not list {asset_name}"))?;

            // 2. Stream installer into a `.part` file bounded to 100 MiB.
            let final_path = updates_dir.join(&asset_name);
            let part_path = updates_dir.join(format!("{asset_name}.part"));
            let _ = std::fs::remove_file(&part_path);

            let mut inst_resp = client
                .get(&installer_url)
                .send()
                .map_err(|err| format!("failed to download installer: {err}"))?;
            if !inst_resp.status().is_success() {
                return Err(format!(
                    "installer download returned HTTP {}",
                    inst_resp.status().as_u16()
                ));
            }

            {
                let mut out = std::fs::File::create(&part_path)
                    .map_err(|err| format!("failed to create installer file: {err}"))?;
                let mut buf = [0u8; 64 * 1024];
                let mut total: u64 = 0;
                loop {
                    let n = inst_resp
                        .read(&mut buf)
                        .map_err(|err| format!("installer download interrupted: {err}"))?;
                    if n == 0 {
                        break;
                    }
                    total = total.saturating_add(n as u64);
                    if total > MAX_INSTALLER_BYTES {
                        drop(out);
                        let _ = std::fs::remove_file(&part_path);
                        return Err("installer exceeded 100 MiB safety limit".to_string());
                    }
                    if let Some(slice) = buf.get(..n) {
                        out.write_all(slice)
                            .map_err(|err| format!("failed writing installer: {err}"))?;
                    }
                }
                out.sync_all()
                    .map_err(|err| format!("failed flushing installer: {err}"))?;
            }

            // 3. Verify exact SHA-256 digest before renaming into place.
            let mut part_file = std::fs::File::open(&part_path)
                .map_err(|err| format!("failed reopening installer for hash check: {err}"))?;
            let (actual_digest, size_bytes) = hash_reader_counted(&mut part_file)
                .map_err(|err| format!("failed hashing downloaded installer: {err}"))?;
            drop(part_file);
            let actual_hex = actual_digest.to_hex();
            if !actual_hex.eq_ignore_ascii_case(&expected_sha) {
                let _ = std::fs::remove_file(&part_path);
                return Err(format!(
                    "SHA-256 verification failed (expected {expected_sha}, got {actual_hex})"
                ));
            }

            let _ = std::fs::remove_file(&final_path);
            std::fs::rename(&part_path, &final_path)
                .map_err(|err| format!("failed finalizing verified installer: {err}"))?;

            Ok((final_path, actual_hex, size_bytes))
        })
        .await;

        match res {
            Ok(Ok((installer_path, sha256, size_bytes))) => {
                info!(
                    version = %parsed,
                    size_bytes,
                    sha256 = %sha256,
                    path = %installer_path.display(),
                    "verified app installer update ready to launch"
                );
                IpcResponse::AppUpdateDownloaded {
                    version: parsed,
                    installer_path,
                    sha256,
                    size_bytes,
                }
            }
            Ok(Err(message)) => IpcResponse::Error { message },
            Err(join_err) => IpcResponse::Error {
                message: format!("app update download task failed: {join_err}"),
            },
        }
    }

    /// Runs an on-demand read-only YARA-X scan over committed `MEM_PRIVATE` executable
    /// memory regions of running user-space processes (`v1.7.0`).
    async fn execute_process_memory_scan(self: &Arc<Self>) -> IpcResponse {
        #[cfg(windows)]
        {
            let engine = Arc::clone(&self.scan_engine);
            let started = Instant::now();
            let res = tokio::task::spawn_blocking(move || {
                const MAX_FINDINGS: usize = 64;
                let mut findings: Vec<MemoryScanFinding> = Vec::new();
                let stats = s8guard_pal_win::scan_live_process_memory(|chunk| {
                    if findings.len() >= MAX_FINDINGS {
                        return false;
                    }
                    if let Some((threat_name, severity, rule_name)) =
                        engine.scan_memory_buffer(chunk.bytes)
                    {
                        findings.push(MemoryScanFinding {
                            pid: chunk.pid,
                            process_name: chunk.process_name.to_string(),
                            image_path: chunk.image_path.cloned(),
                            region_base: chunk.region_base,
                            region_size: chunk.bytes.len() as u64,
                            threat_name,
                            severity,
                            rule_name,
                        });
                        // One primary hit per process is sufficient; advance to next PID.
                        return false;
                    }
                    true
                });

                MemoryScanSummary {
                    scanned_processes: stats.scanned_processes,
                    skipped_processes: stats.skipped_processes,
                    scanned_regions: stats.scanned_regions,
                    scanned_bytes: stats.scanned_bytes,
                    duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    findings,
                }
            })
            .await;

            match res {
                Ok(summary) => {
                    info!(
                        scanned_processes = summary.scanned_processes,
                        scanned_regions = summary.scanned_regions,
                        scanned_bytes = summary.scanned_bytes,
                        findings = summary.findings.len(),
                        duration_ms = summary.duration_ms,
                        "live process memory scan completed"
                    );
                    IpcResponse::ProcessMemoryScan(summary)
                }
                Err(err) => IpcResponse::Error {
                    message: format!("process memory scan task failed: {err}"),
                },
            }
        }
        #[cfg(not(windows))]
        {
            IpcResponse::ProcessMemoryScan(MemoryScanSummary {
                scanned_processes: 0,
                skipped_processes: 0,
                scanned_regions: 0,
                scanned_bytes: 0,
                duration_ms: 0,
                findings: Vec::new(),
            })
        }
    }

    /// Refreshes free abuse.ch threat intelligence feeds (Feodo Tracker C2 IPs,
    /// ThreatFox recent IP:port & domains, URLhaus malicious hostfile) if stale (> 6 hours)
    /// and `offline_mode == false` (`v1.9.0`). Fails open to cached data on network error.
    async fn refresh_c2_blocklist_if_stale(self: &Arc<Self>) {
        const FEODO_URL: &str =
            "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt";
        const THREATFOX_IP_URL: &str = "https://threatfox.abuse.ch/export/csv/ip-port/recent/";
        const THREATFOX_DOMAINS_URL: &str = "https://threatfox.abuse.ch/export/csv/domains/recent/";
        const URLHAUS_HOSTS_URL: &str = "https://urlhaus.abuse.ch/downloads/hostfile/";
        const MAX_FEED_BYTES: u64 = 2 * 1024 * 1024;
        const MAX_CACHED_IPS: usize = 50_000;
        const MAX_CACHED_DOMAINS: usize = 100_000;

        let Ok(cfg) = self.current_config() else {
            return;
        };
        if cfg.offline_mode {
            return;
        }
        let needs_refresh = self.c2_blocklist.read().ok().is_none_or(|g| {
            (g.ips.is_empty() && g.domains.is_empty())
                || g.updated_at
                    .is_none_or(|ts| Utc::now().signed_duration_since(ts).num_hours() >= 6)
        });
        if !needs_refresh {
            return;
        }

        let ip_cache_path = self.paths.db_dir.join("c2_blocklist.txt");
        let domain_cache_path = self.paths.db_dir.join("malicious_domains.txt");
        let fetched =
            tokio::task::spawn_blocking(move || -> Option<(HashSet<Ipv4Addr>, HashSet<String>)> {
                use std::io::Read;
                let client = reqwest::blocking::Client::builder()
                    .timeout(Duration::from_secs(6))
                    .redirect(reqwest::redirect::Policy::limited(3))
                    .user_agent(format!("s8guard-daemon/{}", env!("CARGO_PKG_VERSION")))
                    .build()
                    .ok()?;

                let fetch_text = |url: &str| -> Option<String> {
                    let resp = client.get(url).send().ok()?;
                    if !resp.status().is_success() {
                        return None;
                    }
                    let mut body = Vec::new();
                    resp.take(MAX_FEED_BYTES).read_to_end(&mut body).ok()?;
                    Some(String::from_utf8_lossy(&body).into_owned())
                };

                let mut ips = HashSet::new();
                if let Some(text) = fetch_text(FEODO_URL) {
                    ips.extend(parse_ipv4_blocklist(&text));
                }
                if let Some(text) = fetch_text(THREATFOX_IP_URL) {
                    ips.extend(parse_threatfox_ip_port_csv(&text));
                }

                let mut domains = HashSet::new();
                if let Some(text) = fetch_text(URLHAUS_HOSTS_URL) {
                    domains.extend(parse_urlhaus_hostfile(&text));
                }
                if let Some(text) = fetch_text(THREATFOX_DOMAINS_URL) {
                    domains.extend(parse_threatfox_domains_csv(&text));
                }

                if ips.is_empty() && domains.is_empty() {
                    return None;
                }

                if ips.len() > MAX_CACHED_IPS {
                    ips = ips.into_iter().take(MAX_CACHED_IPS).collect();
                }
                if domains.len() > MAX_CACHED_DOMAINS {
                    domains = domains.into_iter().take(MAX_CACHED_DOMAINS).collect();
                }

                if !ips.is_empty() {
                    let mut ip_lines: Vec<String> = ips.iter().map(ToString::to_string).collect();
                    ip_lines.sort_unstable();
                    let _ = std::fs::write(&ip_cache_path, ip_lines.join("\n").as_bytes());
                }
                if !domains.is_empty() {
                    let mut dom_lines: Vec<&str> = domains.iter().map(String::as_str).collect();
                    dom_lines.sort_unstable();
                    let _ = std::fs::write(&domain_cache_path, dom_lines.join("\n").as_bytes());
                }
                Some((ips, domains))
            })
            .await
            .ok()
            .flatten();

        if let Some((ips, domains)) = fetched {
            let ip_count = ips.len();
            let domain_count = domains.len();
            if let Ok(mut guard) = self.c2_blocklist.write() {
                if !ips.is_empty() {
                    guard.ips = ips;
                }
                if !domains.is_empty() {
                    guard.domains = domains;
                }
                guard.updated_at = Some(Utc::now());
            }
            info!(
                c2_ips = ip_count,
                malicious_domains = domain_count,
                "updated abuse.ch Feodo + ThreatFox + URLhaus threat-intel cache"
            );
        }
    }

    async fn execute_network_audit(self: &Arc<Self>) -> IpcResponse {
        self.refresh_c2_blocklist_if_stale().await;

        let (c2_ips, domain_count, updated_at) = self
            .c2_blocklist
            .read()
            .map(|g| (g.ips.clone(), g.domains.len(), g.updated_at))
            .unwrap_or_else(|_| (HashSet::new(), 0, None));
        let c2_intel_count = u32::try_from(c2_ips.len()).unwrap_or(u32::MAX);
        let domain_intel_count = u32::try_from(domain_count).unwrap_or(u32::MAX);
        let started = Instant::now();

        #[cfg(windows)]
        {
            let res = tokio::task::spawn_blocking(move || {
                let raw = s8guard_pal_win::enumerate_outbound_tcp_connections(&c2_ips);
                let connections: Vec<NetworkConnectionItem> = raw
                    .into_iter()
                    .map(|c| NetworkConnectionItem {
                        pid: c.pid,
                        process_name: c.process_name,
                        image_path: c.image_path,
                        local_addr: c.local_addr,
                        local_port: c.local_port,
                        remote_addr: c.remote_addr,
                        remote_port: c.remote_port,
                        state: c.state,
                        risk_level: c.risk_level,
                        risk_reason: c.risk_reason,
                    })
                    .collect();
                let total_connections = u32::try_from(connections.len()).unwrap_or(u32::MAX);
                let flagged_count = u32::try_from(
                    connections
                        .iter()
                        .filter(|c| c.risk_level != "safe")
                        .count(),
                )
                .unwrap_or(u32::MAX);
                NetworkAuditSummary {
                    total_connections,
                    flagged_count,
                    c2_intel_count,
                    domain_intel_count,
                    c2_intel_updated_at: updated_at,
                    duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    connections,
                }
            })
            .await;

            match res {
                Ok(summary) => IpcResponse::NetworkAudit(summary),
                Err(err) => IpcResponse::Error {
                    message: format!("network audit task failed: {err}"),
                },
            }
        }
        #[cfg(not(windows))]
        {
            IpcResponse::NetworkAudit(NetworkAuditSummary {
                total_connections: 0,
                flagged_count: 0,
                c2_intel_count,
                domain_intel_count,
                c2_intel_updated_at: updated_at,
                duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                connections: Vec::new(),
            })
        }
    }

    async fn execute_security_posture_audit(self: &Arc<Self>) -> IpcResponse {
        let shield_status = self.shields.status();
        let db_ver = self.db_version.load(Ordering::Acquire);
        let paused = self.active_realtime_pause_until().is_some();

        let s8_check = {
            let active_shields = u8::from(shield_status.realtime_active && !paused)
                + u8::from(shield_status.canary_active)
                + u8::from(shield_status.usb_active);
            if active_shields >= 2 && db_ver > 0 {
                SecurityPostureCheck {
                    id: "s8guard_shields".to_string(),
                    status: "pass".to_string(),
                    score: 10,
                    max_score: 10,
                    detail_zh: format!(
                        "Studio0808 Guard 即時護盾運作中（啟用 {active_shields} 項、病毒碼 v{db_ver}）"
                    ),
                    detail_en: format!(
                        "Studio0808 Guard active shields running ({active_shields} enabled, DB v{db_ver})"
                    ),
                    remediation_zh: None,
                    remediation_en: None,
                    fixable: false,
                }
            } else if active_shields >= 1 || db_ver > 0 {
                SecurityPostureCheck {
                    id: "s8guard_shields".to_string(),
                    status: "warn".to_string(),
                    score: 5,
                    max_score: 10,
                    detail_zh: "Studio0808 Guard 部分即時護盾或病毒碼尚未完全就緒".to_string(),
                    detail_en: "Some Studio0808 Guard shields or signatures are not yet active"
                        .to_string(),
                    remediation_zh: Some(
                        "建議於「防護設定」開啟即時資料夾與勒索誘餌護盾，並確認病毒碼已更新"
                            .to_string(),
                    ),
                    remediation_en: Some(
                        "Enable real-time and ransomware canary shields in Protection Settings and update signatures"
                            .to_string(),
                    ),
                    fixable: false,
                }
            } else {
                SecurityPostureCheck {
                    id: "s8guard_shields".to_string(),
                    status: "fail".to_string(),
                    score: 0,
                    max_score: 10,
                    detail_zh: "Studio0808 Guard 即時護盾皆未開啟且尚未載入病毒碼".to_string(),
                    detail_en:
                        "Studio0808 Guard real-time shields are off and signature DB is missing"
                            .to_string(),
                    remediation_zh: Some(
                        "請開啟即時防護與勒索誘餌，並點選「檢查病毒碼更新」".to_string(),
                    ),
                    remediation_en: Some(
                        "Turn on real-time shields and update the signature database".to_string(),
                    ),
                    fixable: false,
                }
            }
        };

        #[cfg(windows)]
        {
            let res = tokio::task::spawn_blocking(move || {
                let mut checks = s8guard_pal_win::evaluate_windows_posture_checks();
                checks.push(s8_check);
                let total_score: u8 = checks
                    .iter()
                    .map(|c| c.score)
                    .fold(0u8, u8::saturating_add)
                    .min(100);
                let grade = s8guard_pal_win::posture_grade(total_score).to_string();
                SecurityPostureReport {
                    score: total_score,
                    grade,
                    checked_at: Utc::now(),
                    checks,
                }
            })
            .await;

            match res {
                Ok(report) => IpcResponse::SecurityPosture(report),
                Err(err) => IpcResponse::Error {
                    message: format!("security posture check failed: {err}"),
                },
            }
        }
        #[cfg(not(windows))]
        {
            let total_score = s8_check.score;
            IpcResponse::SecurityPosture(SecurityPostureReport {
                score: total_score,
                grade: "D".to_string(),
                checked_at: Utc::now(),
                checks: vec![s8_check],
            })
        }
    }

    async fn execute_process_masquerading_audit(self: &Arc<Self>) -> IpcResponse {
        let started = Instant::now();
        #[cfg(windows)]
        {
            let res = tokio::task::spawn_blocking(move || {
                let raw = s8guard_pal_win::audit_process_masquerading();
                let findings: Vec<ProcessMasqueradeItem> = raw
                    .findings
                    .into_iter()
                    .map(|f| ProcessMasqueradeItem {
                        pid: f.pid,
                        process_name: f.process_name,
                        image_path: f.image_path,
                        expected_location: f.expected_location,
                        signer_status: f.signer_status,
                        risk_level: f.risk_level,
                        reason_zh: f.reason_zh,
                        reason_en: f.reason_en,
                    })
                    .collect();
                let flagged_count = u32::try_from(findings.len()).unwrap_or(u32::MAX);
                ProcessAuditSummary {
                    total_processes: raw.total_processes,
                    verified_system_processes: raw.verified_system_processes,
                    skipped_protected: raw.skipped_protected,
                    flagged_count,
                    duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    findings,
                }
            })
            .await;

            match res {
                Ok(summary) => IpcResponse::ProcessAudit(summary),
                Err(err) => IpcResponse::Error {
                    message: format!("process masquerading audit failed: {err}"),
                },
            }
        }
        #[cfg(not(windows))]
        {
            IpcResponse::ProcessAudit(ProcessAuditSummary {
                total_processes: 0,
                verified_system_processes: 0,
                skipped_protected: 0,
                flagged_count: 0,
                duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                findings: Vec::new(),
            })
        }
    }

    async fn execute_hosts_and_dns_audit(self: &Arc<Self>) -> IpcResponse {
        self.refresh_c2_blocklist_if_stale().await;

        let (c2_ips, malicious_domains) = self
            .c2_blocklist
            .read()
            .map(|g| (g.ips.clone(), g.domains.clone()))
            .unwrap_or_else(|_| (HashSet::new(), HashSet::new()));
        let domain_intel_count = u32::try_from(malicious_domains.len()).unwrap_or(u32::MAX);
        let started = Instant::now();

        #[cfg(windows)]
        {
            let res = tokio::task::spawn_blocking(move || {
                let raw = s8guard_pal_win::audit_windows_hosts_and_dns(&c2_ips, &malicious_domains);
                let entries: Vec<HostsEntryItem> = raw
                    .entries
                    .into_iter()
                    .map(|e| HostsEntryItem {
                        line_number: e.line_number,
                        ip: e.ip,
                        hostname: e.hostname,
                        risk_level: e.risk_level,
                        reason_zh: e.reason_zh,
                        reason_en: e.reason_en,
                    })
                    .collect();
                HostsAuditSummary {
                    hosts_path: raw.hosts_path,
                    total_entries: raw.total_entries,
                    flagged_count: raw.flagged_count,
                    dns_servers: raw.dns_servers,
                    suspicious_dns_servers: raw.suspicious_dns_servers,
                    domain_intel_count,
                    duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    entries,
                }
            })
            .await;

            match res {
                Ok(summary) => IpcResponse::HostsAudit(summary),
                Err(err) => IpcResponse::Error {
                    message: format!("hosts & DNS audit failed: {err}"),
                },
            }
        }
        #[cfg(not(windows))]
        {
            IpcResponse::HostsAudit(HostsAuditSummary {
                hosts_path: PathBuf::from("/etc/hosts"),
                total_entries: 0,
                flagged_count: 0,
                dns_servers: Vec::new(),
                suspicious_dns_servers: Vec::new(),
                domain_intel_count,
                duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                entries: Vec::new(),
            })
        }
    }

    async fn execute_reset_hosts_file(self: &Arc<Self>) -> IpcResponse {
        #[cfg(windows)]
        {
            let backup_dir = self.paths.data_dir.join("backups");
            let tag = Utc::now().format("%Y%m%d-%H%M%S").to_string();
            let res = tokio::task::spawn_blocking(move || {
                s8guard_pal_win::reset_windows_hosts_file(&backup_dir, &tag)
            })
            .await;

            match res {
                Ok(Ok(backup_path)) => {
                    info!(backup = %backup_path.display(), "AUDIT: Windows hosts file backed up and reset");
                    IpcResponse::HostsReset { backup_path }
                }
                Ok(Err(err)) => IpcResponse::Error {
                    message: err.to_string(),
                },
                Err(err) => IpcResponse::Error {
                    message: format!("hosts reset task failed: {err}"),
                },
            }
        }
        #[cfg(not(windows))]
        {
            IpcResponse::Error {
                message: "hosts reset is only supported on Windows".to_string(),
            }
        }
    }

    async fn execute_list_removable_drives(self: &Arc<Self>) -> IpcResponse {
        #[cfg(windows)]
        {
            match tokio::task::spawn_blocking(s8guard_pal_win::list_removable_drives).await {
                Ok(drives) => IpcResponse::RemovableDrives { drives },
                Err(err) => IpcResponse::Error {
                    message: format!("list removable drives task failed: {err}"),
                },
            }
        }
        #[cfg(not(windows))]
        {
            IpcResponse::RemovableDrives { drives: Vec::new() }
        }
    }

    async fn execute_rescue_usb_drive(self: &Arc<Self>, drive_root: PathBuf) -> IpcResponse {
        #[cfg(windows)]
        {
            let vault = Arc::clone(&self.quarantine);
            let pal = Arc::clone(&self.pal);
            let started = Instant::now();
            let res = tokio::task::spawn_blocking(move || {
                let raw = s8guard_pal_win::rescue_removable_usb_drive(&drive_root)?;
                let detected_lures =
                    u32::try_from(raw.suspicious_lure_paths.len()).unwrap_or(u32::MAX);
                let mut quarantined_lures: u32 = 0;
                let mut failed_lures: u32 = 0;
                let mut failed_lure_paths: Vec<String> = Vec::new();
                for lure_path in &raw.suspicious_lure_paths {
                    match vault.quarantine_file(
                        pal.as_ref(),
                        lure_path,
                        "USB.ShortcutWorm.Lure",
                        ThreatSeverity::High,
                    ) {
                        Ok(_) => {
                            quarantined_lures = quarantined_lures.saturating_add(1);
                        }
                        Err(err) => {
                            failed_lures = failed_lures.saturating_add(1);
                            if failed_lure_paths.len() < 16 {
                                failed_lure_paths.push(lure_path.display().to_string());
                            }
                            warn!(
                                path = %lure_path.display(),
                                error = %err,
                                "failed to quarantine suspicious USB lure file"
                            );
                        }
                    }
                }
                Ok::<_, S8Error>(UsbRescueSummary {
                    drive_root: raw.drive_root,
                    unhidden_folders: raw.unhidden_folders,
                    unhidden_files: raw.unhidden_files,
                    quarantined_lures,
                    detected_lures,
                    failed_lures,
                    failed_lure_paths,
                    skipped_system: raw.skipped_system,
                    duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    rescued_names: raw.rescued_names,
                })
            })
            .await;

            match res {
                Ok(Ok(summary)) => {
                    info!(
                        drive = %summary.drive_root.display(),
                        unhidden_folders = summary.unhidden_folders,
                        unhidden_files = summary.unhidden_files,
                        quarantined_lures = summary.quarantined_lures,
                        "USB hidden-folder rescue completed"
                    );
                    IpcResponse::UsbRescued(summary)
                }
                Ok(Err(err)) => IpcResponse::Error {
                    message: err.to_string(),
                },
                Err(err) => IpcResponse::Error {
                    message: format!("USB rescue task failed: {err}"),
                },
            }
        }
        #[cfg(not(windows))]
        {
            let _ = drive_root;
            IpcResponse::Error {
                message: "USB rescue is only supported on Windows".to_string(),
            }
        }
    }

    async fn execute_apply_posture_fix(self: &Arc<Self>, check_id: String) -> IpcResponse {
        #[cfg(windows)]
        {
            if check_id == "explorer_extensions" && is_system_service_context() {
                return IpcResponse::Error {
                    message: "檔案總管顯示副檔名屬於個別使用者設定，必須由桌面應用程式（s8guard-ui）直接執行".to_string(),
                };
            }
            let id_bg = check_id.clone();
            let res = tokio::task::spawn_blocking(move || {
                s8guard_pal_win::apply_posture_remediation(&id_bg)
            })
            .await;

            match res {
                Ok(Ok((message_zh, message_en))) => {
                    info!(check_id = %check_id, "AUDIT: Windows security posture remediation applied");
                    IpcResponse::PostureFixed {
                        check_id,
                        message_zh,
                        message_en,
                    }
                }
                Ok(Err(err)) => IpcResponse::Error {
                    message: err.to_string(),
                },
                Err(err) => IpcResponse::Error {
                    message: format!("posture remediation task failed: {err}"),
                },
            }
        }
        #[cfg(not(windows))]
        {
            let _ = check_id;
            IpcResponse::Error {
                message: "posture remediation is only supported on Windows".to_string(),
            }
        }
    }

    async fn execute_inspect_clipboard(self: &Arc<Self>) -> IpcResponse {
        #[cfg(windows)]
        {
            if is_system_service_context() {
                return IpcResponse::Error {
                    message: "剪貼簿檢驗需於互動式桌面工作階段執行，請透過 Studio0808 Guard 桌面應用程式操作".to_string(),
                };
            }
            match tokio::task::spawn_blocking(s8guard_pal_win::inspect_clipboard_for_threats).await
            {
                Ok(Some(threat)) => IpcResponse::ClipboardInspection(ClipboardInspectionResult {
                    threat_detected: true,
                    threat_type: Some(threat.threat_type),
                    risk_level: threat.risk_level,
                    reason_zh: Some(threat.reason_zh),
                    reason_en: Some(threat.reason_en),
                    snippet_preview: Some(threat.snippet_preview),
                }),
                Ok(None) => IpcResponse::ClipboardInspection(ClipboardInspectionResult {
                    threat_detected: false,
                    threat_type: None,
                    risk_level: "safe".to_string(),
                    reason_zh: None,
                    reason_en: None,
                    snippet_preview: None,
                }),
                Err(err) => IpcResponse::Error {
                    message: format!("clipboard inspection task failed: {err}"),
                },
            }
        }
        #[cfg(not(windows))]
        {
            IpcResponse::ClipboardInspection(ClipboardInspectionResult {
                threat_detected: false,
                threat_type: None,
                risk_level: "safe".to_string(),
                reason_zh: None,
                reason_en: None,
                snippet_preview: None,
            })
        }
    }

    async fn execute_clear_clipboard(self: &Arc<Self>) -> IpcResponse {
        #[cfg(windows)]
        {
            if is_system_service_context() {
                return IpcResponse::Error {
                    message: "清空剪貼簿需於互動式桌面工作階段執行，請透過 Studio0808 Guard 桌面應用程式操作".to_string(),
                };
            }
            match tokio::task::spawn_blocking(s8guard_pal_win::clear_windows_clipboard).await {
                Ok(Ok(())) => IpcResponse::Ack,
                Ok(Err(err)) => IpcResponse::Error {
                    message: err.to_string(),
                },
                Err(err) => IpcResponse::Error {
                    message: format!("clear clipboard task failed: {err}"),
                },
            }
        }
        #[cfg(not(windows))]
        {
            IpcResponse::Ack
        }
    }

    async fn execute_inspect_file_authenticity(
        self: &Arc<Self>,
        path: PathBuf,
        peer: PeerIdentity,
    ) -> IpcResponse {
        const MAX_FILE_AUTH_BYTES: u64 = 512 * 1024 * 1024;
        let Ok(_permit) = self.file_auth_sem.try_acquire() else {
            return IpcResponse::Error {
                message: "已有另一個檔案真身檢驗正在執行，請稍候片刻再試".to_string(),
            };
        };

        let pal = Arc::clone(&self.pal);
        let engine = Arc::clone(&self.scan_engine);
        let started = Instant::now();

        let res =
            tokio::task::spawn_blocking(move || -> Result<FileAuthenticityReport, S8Error> {
                // Single-handle open + immediate caller token AccessCheck on THAT EXACT
                // handle before reading/hashing (closes R-05 PID-reuse & R-06 double-open TOCTOU).
                let mut file = pal.open_safe_readonly(&path)?;
                #[cfg(windows)]
                {
                    if let Some(ref token) = peer.client_token {
                        s8guard_pal_win::verify_token_can_read_handle(token, &file)?;
                    } else if is_system_service_context() {
                        return Err(S8Error::Platform(
                            "無法驗證呼叫端存取權杖，已拒絕於系統服務情境下檢驗此檔案".to_string(),
                        ));
                    } else if let Some(pid) = peer.pid {
                        s8guard_pal_win::verify_pid_can_read_file(pid, &path)?;
                    }
                }
                #[cfg(not(windows))]
                {
                    let _ = &peer;
                }

                // Fail closed if metadata cannot be read (N-09).
                let meta_len = file.metadata().map_err(S8Error::Io)?.len();
                if meta_len > MAX_FILE_AUTH_BYTES {
                    return Err(S8Error::InvalidConfig(format!(
                        "檔案大小超過檔案真身檢驗上限（512 MB），已略過雜湊計算以免拖慢系統 I/O（實際 {} MB）",
                        meta_len / (1024 * 1024)
                    )));
                }
                // Enforce a strict streaming byte cap even if the file grows while reading (N-09).
                let mut bounded = std::io::Read::take(&mut file, MAX_FILE_AUTH_BYTES + 1);
                let (digest, size_bytes) = hash_reader_counted(&mut bounded)?;
                if size_bytes > MAX_FILE_AUTH_BYTES {
                    return Err(S8Error::InvalidConfig(
                        "檔案大小超過檔案真身檢驗 512 MB 安全上限，已中止雜湊計算".to_string(),
                    ));
                }
                drop(file);

                let (signer_status, signer_subject) = match pal.verify_code_signature(&path) {
                    Ok(SignatureTrust::TrustedOsVendor { subject }) => {
                        ("trusted_os".to_string(), Some(subject))
                    }
                    Ok(SignatureTrust::TrustedThirdParty { subject }) => {
                        ("trusted_third_party".to_string(), Some(subject))
                    }
                    Ok(SignatureTrust::Unsigned) => ("unsigned".to_string(), None),
                    Ok(SignatureTrust::InvalidOrRevoked { reason }) => {
                        ("invalid".to_string(), Some(reason))
                    }
                    Err(err) => ("unknown".to_string(), Some(err.to_string())),
                };

                let scan_report = engine.scan_file(&path);
                let file_name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| path.display().to_string());

                Ok(FileAuthenticityReport {
                    path,
                    file_name,
                    size_bytes,
                    sha256: digest.to_hex(),
                    signer_status,
                    signer_subject,
                    scan_verdict: scan_report.verdict,
                    duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                })
            })
            .await;

        match res {
            Ok(Ok(report)) => IpcResponse::FileAuthenticity(report),
            Ok(Err(err)) => IpcResponse::Error {
                message: err.to_string(),
            },
            Err(err) => IpcResponse::Error {
                message: format!("file authenticity inspection task failed: {err}"),
            },
        }
    }

    async fn execute_safe_cleanup(self: &Arc<Self>, execute: bool) -> IpcResponse {
        let started = Instant::now();
        #[cfg(windows)]
        {
            if is_system_service_context() {
                return IpcResponse::Error {
                    message: "基於安全考量，安全空間清理禁止由系統服務（SYSTEM）執行；請使用 Studio0808 Guard 桌面應用程式以目前使用者權限執行".to_string(),
                };
            }
            let res = tokio::task::spawn_blocking(move || {
                let raw = if execute {
                    s8guard_pal_win::execute_safe_cleanup()
                } else {
                    s8guard_pal_win::scan_safe_cleanup_targets()
                };
                let categories = raw
                    .categories
                    .into_iter()
                    .map(|c| SafeCleanupCategory {
                        id: c.id,
                        label_zh: c.label_zh,
                        label_en: c.label_en,
                        file_count: c.file_count,
                        total_bytes: c.total_bytes,
                        skipped_locked: c.skipped_locked,
                    })
                    .collect();
                SafeCleanupSummary {
                    executed: raw.executed,
                    total_files: raw.total_files,
                    total_bytes: raw.total_bytes,
                    skipped_locked: raw.skipped_locked,
                    duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    categories,
                }
            })
            .await;

            match res {
                Ok(summary) => {
                    if summary.executed {
                        info!(
                            total_files = summary.total_files,
                            reclaimed_bytes = summary.total_bytes,
                            skipped_locked = summary.skipped_locked,
                            "safe temp & browser cache cleanup completed"
                        );
                    }
                    IpcResponse::SafeCleanup(summary)
                }
                Err(err) => IpcResponse::Error {
                    message: format!("safe cleanup task failed: {err}"),
                },
            }
        }
        #[cfg(not(windows))]
        {
            IpcResponse::SafeCleanup(SafeCleanupSummary {
                executed: execute,
                total_files: 0,
                total_bytes: 0,
                skipped_locked: 0,
                duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                categories: Vec::new(),
            })
        }
    }

    async fn execute_startup_audit(self: &Arc<Self>) -> IpcResponse {
        #[cfg(windows)]
        {
            let engine = Arc::clone(&self.scan_engine);
            let res = tokio::task::spawn_blocking(move || {
                let raw_entries = s8guard_pal_win::enumerate_startup_entries();
                let mut items: Vec<StartupAuditItem> = Vec::with_capacity(raw_entries.len());
                for entry in raw_entries {
                    let scan_verdict = entry.resolved_path.as_ref().and_then(|p| {
                        if p.is_file() {
                            Some(engine.scan_file(p).verdict)
                        } else {
                            None
                        }
                    });
                    items.push(StartupAuditItem {
                        source: entry.source,
                        name: entry.name,
                        command: entry.command,
                        resolved_path: entry.resolved_path,
                        suspicious_reason: entry.suspicious_reason,
                        scan_verdict,
                    });
                }
                // Surface malicious/suspicious entries first for immediate triage.
                items.sort_by_key(|item| {
                    let rank = match &item.scan_verdict {
                        Some(ScanVerdict::Malicious { .. }) => 0u8,
                        Some(ScanVerdict::Suspicious { .. }) => 1u8,
                        _ if item.suspicious_reason.is_some() => 2u8,
                        _ => 3u8,
                    };
                    (rank, item.source.clone(), item.name.clone())
                });
                items
            })
            .await;

            match res {
                Ok(items) => IpcResponse::StartupAudit { items },
                Err(err) => IpcResponse::Error {
                    message: format!("startup audit task failed: {err}"),
                },
            }
        }

        #[cfg(not(windows))]
        {
            IpcResponse::StartupAudit { items: Vec::new() }
        }
    }

    async fn apply_config_update(
        self: &Arc<Self>,
        mut new_cfg: AppConfig,
        peer: PeerIdentity,
    ) -> IpcResponse {
        if let Err(err) = new_cfg.validate() {
            return IpcResponse::Error {
                message: err.to_string(),
            };
        }

        let old_cfg = match self.current_config() {
            Ok(c) => c,
            Err(err) => {
                return IpcResponse::Error {
                    message: err.to_string(),
                };
            }
        };

        // FC-11: clients only ever see redacted BYOK keys; an echoed placeholder means
        // "keep the stored key". Then apply the stricter cloud endpoint validation.
        new_cfg.restore_redacted_secrets(&old_cfg);
        if let Err(err) = CloudReputationClient::validate_config(&new_cfg) {
            return IpcResponse::Error {
                message: S8Error::from(err).to_string(),
            };
        }

        log_sensitive_config_audit(&old_cfg, &new_cfg, peer);

        // Persist atomically to disk before switching in-memory state.
        let config_path = self.paths.config_path.clone();
        let cfg_for_disk = new_cfg.clone();
        let save_res =
            tokio::task::spawn_blocking(move || save_config_atomic(&config_path, &cfg_for_disk))
                .await;

        match save_res {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                return IpcResponse::Error {
                    message: err.to_string(),
                };
            }
            Err(err) => {
                return IpcResponse::Error {
                    message: format!("config persistence task failed: {err}"),
                };
            }
        }

        // FC-11: sync the cloud client first so switching to offline_mode blocks new
        // lookups immediately (Stage 3.4 also re-checks the snapshot config).
        self.cloud.apply_config(&new_cfg);

        if let Err(err) = self.scan_engine.update_config(new_cfg.clone()) {
            return IpcResponse::Error {
                message: err.to_string(),
            };
        }

        match self.config.write() {
            Ok(mut guard) => {
                *guard = new_cfg;
            }
            Err(_) => {
                return IpcResponse::Error {
                    message: "daemon config lock poisoned".to_string(),
                };
            }
        }

        // FC-09: start/stop the real-time shields immediately so the next
        // `GetStatus` reflects the new state.
        self.reconcile_shields().await;
        IpcResponse::Ack
    }
}

fn err_outcome(err: S8Error) -> DispatchOutcome {
    DispatchOutcome {
        response: IpcResponse::Error {
            message: err.to_string(),
        },
        deferred_scan: None,
    }
}

/// Rejects UNC (`\\attacker\share`, `\\?\UNC\...`), device (`\\.\...`), relative,
/// parent-traversal (`..`), or control-character paths at the daemon IPC boundary so
/// a privileged `SYSTEM` service can never be coerced into outbound SMB/NTLM auth.
pub(crate) fn validate_daemon_local_path(path: &std::path::Path) -> Result<(), S8Error> {
    use std::path::{Component, Prefix};

    let raw = path
        .to_str()
        .ok_or_else(|| S8Error::InvalidConfig("IPC path must be valid UTF-8".to_string()))?;
    if raw.trim().is_empty() {
        return Err(S8Error::InvalidConfig(
            "IPC path cannot be empty".to_string(),
        ));
    }
    if raw.chars().any(char::is_control) {
        return Err(S8Error::InvalidConfig(
            "IPC path contains control characters".to_string(),
        ));
    }
    if !path.is_absolute() {
        return Err(S8Error::InvalidConfig(format!(
            "IPC path must be absolute: {raw}"
        )));
    }

    for component in path.components() {
        match component {
            Component::Prefix(prefix) => match prefix.kind() {
                Prefix::Disk(_) | Prefix::VerbatimDisk(_) => {}
                _ => {
                    return Err(S8Error::InvalidConfig(format!(
                        "network (UNC) and device paths are blocked: {raw}"
                    )));
                }
            },
            Component::ParentDir => {
                return Err(S8Error::InvalidConfig(format!(
                    "parent traversal ('..') is blocked in IPC path: {raw}"
                )));
            }
            Component::RootDir | Component::CurDir | Component::Normal(_) => {}
        }
    }

    if raw.starts_with("//") || raw.starts_with(r"\\") {
        let is_verbatim_disk = raw.len() > 6
            && raw.starts_with(r"\\?\")
            && raw.as_bytes().get(5).is_some_and(|b| *b == b':');
        if !is_verbatim_disk {
            return Err(S8Error::InvalidConfig(format!(
                "network (UNC) and device paths are blocked: {raw}"
            )));
        }
    }

    Ok(())
}

fn log_sensitive_config_audit(old: &AppConfig, new: &AppConfig, peer: PeerIdentity) {
    if old.realtime_hot_folders_enabled && !new.realtime_hot_folders_enabled {
        warn!(
            client_pid = ?peer.pid,
            "AUDIT: realtime_hot_folders_enabled was DISABLED via IPC"
        );
    }
    if old.canary_shield_enabled && !new.canary_shield_enabled {
        warn!(
            client_pid = ?peer.pid,
            "AUDIT: canary_shield_enabled was DISABLED via IPC"
        );
    }
    if old.clipboard_guard_enabled != new.clipboard_guard_enabled {
        info!(
            client_pid = ?peer.pid,
            clipboard_guard_enabled = new.clipboard_guard_enabled,
            "AUDIT: clipboard_guard_enabled changed via IPC"
        );
    }
    if old.offline_mode != new.offline_mode {
        info!(
            client_pid = ?peer.pid,
            old_offline_mode = old.offline_mode,
            new_offline_mode = new.offline_mode,
            "AUDIT: offline_mode changed via IPC"
        );
    }
    if old.auto_quarantine_critical != new.auto_quarantine_critical {
        info!(
            client_pid = ?peer.pid,
            old_auto_quarantine = old.auto_quarantine_critical,
            new_auto_quarantine = new.auto_quarantine_critical,
            "AUDIT: auto_quarantine_critical changed via IPC"
        );
    }
    if old.cloud_byok.malwarebazaar_api_key != new.cloud_byok.malwarebazaar_api_key {
        info!(
            client_pid = ?peer.pid,
            configured = new.cloud_byok.malwarebazaar_api_key.is_some(),
            "AUDIT: BYOK MalwareBazaar API key changed via IPC"
        );
    }
    if old.cloud_byok.virustotal_api_key != new.cloud_byok.virustotal_api_key {
        info!(
            client_pid = ?peer.pid,
            configured = new.cloud_byok.virustotal_api_key.is_some(),
            "AUDIT: BYOK VirusTotal API key changed via IPC"
        );
    }
    if old.cloud_query_scripts != new.cloud_query_scripts {
        info!(
            client_pid = ?peer.pid,
            cloud_query_scripts = new.cloud_query_scripts,
            "AUDIT: cloud_query_scripts changed via IPC"
        );
    }
    if old.excluded_paths != new.excluded_paths {
        info!(
            client_pid = ?peer.pid,
            old_count = old.excluded_paths.len(),
            new_count = new.excluded_paths.len(),
            "AUDIT: scan exclusion list modified via IPC"
        );
    }
    if old.scheduled_scan_enabled != new.scheduled_scan_enabled
        || old.scheduled_scan_interval_days != new.scheduled_scan_interval_days
        || old.scheduled_scan_hour != new.scheduled_scan_hour
    {
        info!(
            client_pid = ?peer.pid,
            enabled = new.scheduled_scan_enabled,
            interval_days = new.scheduled_scan_interval_days,
            hour = new.scheduled_scan_hour,
            "AUDIT: scheduled scan settings modified via IPC"
        );
    }
    if old.cloud_endpoint_url != new.cloud_endpoint_url
        || old.update_manifest_url != new.update_manifest_url
    {
        warn!(
            client_pid = ?peer.pid,
            update_manifest_url = %new.update_manifest_url,
            cloud_endpoint_url = %new.cloud_endpoint_url,
            "AUDIT: remote endpoint URLs modified via IPC"
        );
    }
}

fn run_scan_job_blocking(
    state: &Arc<DaemonState>,
    job_id: Uuid,
    targets: &[PathBuf],
    scan_type: ScanType,
    cancel_flag: Arc<std::sync::atomic::AtomicBool>,
) {
    let mut scan_opts = DirectoryScanOptions {
        job_id,
        scan_type,
        worker_threads: state.scan_worker_threads,
        cancel_flag: Some(Arc::clone(&cancel_flag)),
    };
    if let Some(threads) = state.scan_worker_threads {
        scan_opts = scan_opts.with_worker_threads(threads);
    }

    let auto_quarantine_critical = state
        .current_config()
        .map(|c| c.auto_quarantine_critical)
        .unwrap_or(false);

    let last_progress_emit = std::sync::Mutex::new(Instant::now() - PROGRESS_THROTTLE_INTERVAL);

    let outcome = state.scan_engine.scan_paths(targets, scan_opts, |ev| {
        let is_threat = matches!(
            ev.report.verdict,
            ScanVerdict::Malicious { .. } | ScanVerdict::Suspicious { .. }
        );

        let should_emit_progress = ev.scanned_files <= PROGRESS_UNTHROTTLED_INITIAL_FILES
            || is_threat
            || last_progress_emit
                .lock()
                .map(|mut last| {
                    if last.elapsed() >= PROGRESS_THROTTLE_INTERVAL {
                        *last = Instant::now();
                        true
                    } else {
                        false
                    }
                })
                .unwrap_or(true);

        if should_emit_progress {
            state.publish_event(IpcEvent::ScanProgress {
                job_id: ev.job_id,
                scanned_files: ev.scanned_files,
                threats_found: ev.threats_found,
                current_path: ev.current_path.clone(),
            });
        }

        if is_threat {
            state.publish_event(IpcEvent::ThreatDetected {
                job_id: Some(ev.job_id),
                report: ev.report.clone(),
            });

            if auto_quarantine_critical {
                if let ScanVerdict::Malicious {
                    ref threat_name,
                    severity: ThreatSeverity::Critical,
                    ..
                } = ev.report.verdict
                {
                    match state.quarantine.quarantine_file(
                        state.pal.as_ref(),
                        &ev.report.path,
                        threat_name,
                        ThreatSeverity::Critical,
                    ) {
                        Ok(entry) => {
                            info!(
                                entry_id = %entry.id,
                                path = %entry.original_path.display(),
                                threat = %entry.threat_name,
                                "auto-quarantined critical threat"
                            );
                        }
                        Err(err) => {
                            warn!(
                                path = %ev.report.path.display(),
                                error = %err,
                                "auto-quarantine of critical threat failed"
                            );
                        }
                    }
                }
            }
        }
    });

    state.jobs.finish_job(job_id);

    match outcome {
        Ok(done) => {
            info!(
                %job_id,
                scanned_files = done.summary.scanned_files,
                threats_found = done.summary.threats_found,
                cancelled = done.summary.cancelled,
                duration_ms = done.summary.duration_ms,
                "scan job finished"
            );
            if let Some(ref store) = state.history_store {
                if let Err(err) = store.record(&done.summary) {
                    warn!(error = %err, "failed to persist completed scan summary");
                }
            }
            state.publish_event(IpcEvent::ScanCompleted {
                summary: done.summary,
            });
        }
        Err(err) => {
            error!(%job_id, error = %err, "scan job aborted with engine error");
            state.publish_event(IpcEvent::ScanCompleted {
                summary: ScanSummary {
                    job_id,
                    scan_type,
                    scanned_files: 0,
                    threats_found: 0,
                    suspicious_found: 0,
                    skipped_files: 0,
                    errors: 1,
                    duration_ms: 0,
                    cancelled: cancel_flag.load(Ordering::Acquire),
                    completed_at: Utc::now(),
                },
            });
        }
    }
}

fn compile_initial_yara(extra_sources: &[(String, String)]) -> Result<YaraEngine, S8Error> {
    if extra_sources.is_empty() {
        return YaraEngine::with_builtin_rules();
    }
    let decoded_builtins = builtin_yara_sources();
    let mut sources: Vec<YaraRuleSource<'_>> = decoded_builtins
        .iter()
        .map(|(origin, src)| YaraRuleSource::new(origin, src.as_str()))
        .collect();
    for (origin, src) in extra_sources {
        sources.push(YaraRuleSource::new(origin.as_str(), src.as_str()));
    }
    let report = YaraEngine::from_sources_isolated(&sources)?;
    Ok(report.engine)
}

fn sync_local_exclusions_into_store(vault: &QuarantineVault, store: &SignatureHashStore) {
    let Ok(exclusions) = vault.list_local_exclusions() else {
        return;
    };
    if exclusions.is_empty() {
        return;
    }
    let digests: Vec<[u8; 32]> = exclusions
        .iter()
        .filter_map(|item| decode_hex(&item.sha256).ok())
        .collect();
    if digests.is_empty() {
        return;
    }
    match store.add_killswitch_hashes(digests) {
        Ok(count) => debug!(
            count,
            "synced local quarantine exclusions into signature store"
        ),
        Err(err) => warn!(error = %err, "failed to sync local exclusions into signature store"),
    }
}

/// Pure wall-clock predicate deciding whether a scheduled quick scan should fire
/// during the current local hour or as an overdue catch-up when the host missed
/// the configured window (e.g. powered off overnight).
pub(crate) fn is_scheduled_scan_due(
    cfg: &AppConfig,
    now_local: DateTime<Local>,
    last_run_local: Option<DateTime<Local>>,
) -> bool {
    if !cfg.scheduled_scan_enabled {
        return false;
    }
    let interval = i64::from(cfg.scheduled_scan_interval_days.max(1));
    let target_hour = u32::from(cfg.scheduled_scan_hour);
    let at_or_past_hour = now_local.hour() >= target_hour;
    match last_run_local {
        None => at_or_past_hour,
        Some(prev) => {
            let elapsed_days = (now_local.date_naive() - prev.date_naive()).num_days();
            if elapsed_days > interval {
                true
            } else {
                elapsed_days >= interval && at_or_past_hour
            }
        }
    }
}

/// Enforces kernel + token privilege tiering for machine-wide Windows system
/// writes (`ResetHostsFile`, HKLM `ApplyPostureFix`) when running as a privileged
/// Windows Service (`v1.11.0`, P3-10).
fn check_machine_write_authorization(peer: &PeerIdentity) -> Result<(), String> {
    #[cfg(windows)]
    {
        check_machine_write_authorization_with_mode(peer, is_system_service_context())
    }
    #[cfg(not(windows))]
    {
        let _ = peer;
        Ok(())
    }
}

#[cfg(windows)]
pub(crate) fn check_machine_write_authorization_with_mode(
    peer: &PeerIdentity,
    service_mode: bool,
) -> Result<(), String> {
    if !service_mode {
        return Ok(());
    }
    if peer.is_admin_pipe && peer.is_elevated_admin {
        return Ok(());
    }
    Err(format!(
        "{} 此全機系統設定變更需要系統管理員權限，請透過 UAC 授權確認後執行",
        s8guard_pal_win::ADMIN_ELEVATION_REQUIRED_PREFIX
    ))
}

/// Detects whether this process is executing in Session 0 or under a non-interactive
/// system service account (`LocalSystem` / `LocalService` / `NetworkService`) (`v1.10.2`, N-07).
///
/// Uses fail-closed Win32 Token / Session inspection first, with environment-path
/// checking as defense-in-depth.
#[cfg(windows)]
fn is_system_service_context() -> bool {
    if s8guard_pal_win::is_system_or_session_zero() {
        return true;
    }
    let temp_is_sys = std::env::var("TEMP")
        .map(|v| s8guard_pal_win::is_forbidden_system_cleanup_root(std::path::Path::new(v.trim())))
        .unwrap_or(false);
    let local_is_sys = std::env::var("LOCALAPPDATA")
        .map(|v| s8guard_pal_win::is_forbidden_system_cleanup_root(std::path::Path::new(v.trim())))
        .unwrap_or(false);
    temp_is_sys || local_is_sys
}

#[cfg(windows)]
fn query_host_env() -> (bool, bool) {
    let env = s8guard_pal_win::query_host_environment();
    (env.on_battery, env.fullscreen_busy)
}

#[cfg(not(windows))]
fn query_host_env() -> (bool, bool) {
    (false, false)
}

#[cfg(windows)]
fn default_platform() -> Arc<dyn PlatformSecurity> {
    Arc::new(s8guard_pal_win::WindowsPlatform::new())
}

#[cfg(not(windows))]
fn default_platform() -> Arc<dyn PlatformSecurity> {
    Arc::new(s8guard_pal::StdTestPlatform::default())
}

/// Parses a plain-text IPv4 threat-intel blocklist (ignoring `#` comments and invalid lines).
fn parse_ipv4_blocklist(text: &str) -> HashSet<Ipv4Addr> {
    let mut set = HashSet::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Ok(ip) = trimmed.parse::<Ipv4Addr>() {
            if !ip.is_private() && !ip.is_loopback() && !ip.is_unspecified() {
                set.insert(ip);
            }
        }
    }
    set
}

/// Extracts public IPv4 indicators from abuse.ch ThreatFox `ip-port` CSV exports.
fn parse_threatfox_ip_port_csv(text: &str) -> HashSet<Ipv4Addr> {
    let mut set = HashSet::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some(col2) = trimmed.split(',').nth(2) else {
            continue;
        };
        let ioc = col2.trim().trim_matches('"');
        let host = ioc.split(':').next().unwrap_or("").trim();
        if let Ok(ip) = host.parse::<Ipv4Addr>() {
            if !ip.is_private() && !ip.is_loopback() && !ip.is_unspecified() {
                set.insert(ip);
            }
        }
    }
    set
}

/// Extracts malicious hostnames from abuse.ch URLhaus hostfile exports (`127.0.0.1 <domain>`).
fn parse_urlhaus_hostfile(text: &str) -> HashSet<String> {
    let mut set = HashSet::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(_ip) = parts.next() else {
            continue;
        };
        if let Some(domain) = parts.next() {
            let norm = domain.trim().trim_end_matches('.').to_ascii_lowercase();
            if is_valid_intel_domain(&norm) {
                set.insert(norm);
            }
        }
    }
    set
}

/// Extracts malicious hostnames from abuse.ch ThreatFox `domains` CSV exports.
fn parse_threatfox_domains_csv(text: &str) -> HashSet<String> {
    let mut set = HashSet::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some(col2) = trimmed.split(',').nth(2) else {
            continue;
        };
        let norm = col2
            .trim()
            .trim_matches('"')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if is_valid_intel_domain(&norm) {
            set.insert(norm);
        }
    }
    set
}

fn parse_plain_domain_list(text: &str) -> HashSet<String> {
    let mut set = HashSet::new();
    for line in text.lines() {
        let norm = line.trim().trim_end_matches('.').to_ascii_lowercase();
        if is_valid_intel_domain(&norm) {
            set.insert(norm);
        }
    }
    set
}

fn is_valid_intel_domain(domain: &str) -> bool {
    domain.len() >= 4
        && domain.len() <= 253
        && domain.contains('.')
        && domain != "localhost"
        && domain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

fn load_persisted_timestamp(path: &std::path::Path) -> Option<DateTime<Utc>> {
    let text = std::fs::read_to_string(path).ok()?;
    DateTime::parse_from_rfc3339(text.trim())
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
}

/// Loads any previously cached C2 IP and malicious domain blocklists from disk on daemon startup.
fn load_cached_c2_blocklist(
    ip_path: &std::path::Path,
    domain_path: &std::path::Path,
) -> C2BlocklistCache {
    let mut ips = HashSet::new();
    let mut domains = HashSet::new();
    let mut updated_at = None;

    if let Ok(meta) = std::fs::metadata(ip_path) {
        if meta.len() <= 4 * 1024 * 1024 {
            if let Ok(text) = std::fs::read_to_string(ip_path) {
                ips = parse_ipv4_blocklist(&text);
                updated_at = meta.modified().ok().map(DateTime::<Utc>::from);
            }
        }
    }
    if let Ok(meta) = std::fs::metadata(domain_path) {
        if meta.len() <= 8 * 1024 * 1024 {
            if let Ok(text) = std::fs::read_to_string(domain_path) {
                domains = parse_plain_domain_list(&text);
                if updated_at.is_none() {
                    updated_at = meta.modified().ok().map(DateTime::<Utc>::from);
                }
            }
        }
    }

    C2BlocklistCache {
        ips,
        domains,
        updated_at,
    }
}

/// Parses a `SHA256SUMS.txt` manifest (`<64-hex>  <filename>`) and extracts the
/// lowercase 64-character SHA-256 hex digest for `asset_name`.
/// Handles filenames containing spaces (e.g. `Studio0808 Guard_1.7.0_x64-setup.exe`)
/// matched against GitHub Release dot-normalized asset names (`Studio0808.Guard_1.7.0_x64-setup.exe`).
fn parse_expected_sha256(sums_text: &str, asset_name: &str) -> Option<String> {
    let normalized_target = asset_name.replace(' ', ".");
    for line in sums_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((hex, rest)) = trimmed.split_once(char::is_whitespace) else {
            continue;
        };
        let clean_name = rest.trim_start().trim_start_matches('*');
        let base_name = clean_name.rsplit(['/', '\\']).next().unwrap_or(clean_name);
        let matches_asset = base_name.eq_ignore_ascii_case(asset_name)
            || base_name
                .replace(' ', ".")
                .eq_ignore_ascii_case(&normalized_target);
        if matches_asset && hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Some(hex.to_ascii_lowercase());
        }
    }
    None
}

#[cfg(test)]
mod scheduled_scan_tests {
    use super::*;
    use chrono::TimeZone;

    fn local_dt(y: i32, m: u32, d: u32, hour: u32, min: u32) -> DateTime<Local> {
        Local
            .with_ymd_and_hms(y, m, d, hour, min, 0)
            .earliest()
            .expect("valid test local datetime")
    }

    #[test]
    fn scheduled_scan_predicate_respects_enabled_hour_and_interval() {
        let mut cfg = AppConfig {
            scheduled_scan_enabled: false,
            scheduled_scan_hour: 3,
            scheduled_scan_interval_days: 1,
            ..AppConfig::default()
        };

        assert!(!is_scheduled_scan_due(
            &cfg,
            local_dt(2026, 5, 1, 3, 15),
            None
        ));

        cfg.scheduled_scan_enabled = true;
        // Before scheduled hour (02:00 < 03:00): does not fire yet.
        assert!(!is_scheduled_scan_due(
            &cfg,
            local_dt(2026, 5, 1, 2, 30),
            None
        ));
        // At scheduled hour (03:00) or catch-up later same day (04:00): fires.
        assert!(is_scheduled_scan_due(
            &cfg,
            local_dt(2026, 5, 1, 3, 0),
            None
        ));
        assert!(is_scheduled_scan_due(
            &cfg,
            local_dt(2026, 5, 1, 4, 0),
            None
        ));

        // Same day later in the same hour must not fire again.
        let run1 = local_dt(2026, 5, 1, 3, 0);
        assert!(!is_scheduled_scan_due(
            &cfg,
            local_dt(2026, 5, 1, 3, 30),
            Some(run1)
        ));
        // Next day at 03:05 fires for daily schedule.
        assert!(is_scheduled_scan_due(
            &cfg,
            local_dt(2026, 5, 2, 3, 5),
            Some(run1)
        ));

        // Weekly schedule (7 days) skips day 2..7 and fires on day 8.
        cfg.scheduled_scan_interval_days = 7;
        assert!(!is_scheduled_scan_due(
            &cfg,
            local_dt(2026, 5, 7, 3, 0),
            Some(run1)
        ));
        assert!(is_scheduled_scan_due(
            &cfg,
            local_dt(2026, 5, 8, 3, 0),
            Some(run1)
        ));
    }

    #[test]
    fn parses_sha256sums_manifest_strictly() {
        let digest = "A".repeat(64);
        let sums = format!(
            "{digest}  Studio0808 Guard_1.7.0_x64-setup.exe\n\
             0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef *s8guard-cli.exe\n"
        );
        assert_eq!(
            parse_expected_sha256(&sums, "Studio0808.Guard_1.7.0_x64-setup.exe"),
            Some("a".repeat(64))
        );
        assert_eq!(
            parse_expected_sha256(&sums, "Studio0808 Guard_1.7.0_x64-setup.exe"),
            Some("a".repeat(64))
        );
        assert_eq!(parse_expected_sha256(&sums, "missing.exe"), None);
    }

    #[test]
    fn scheduled_scan_catches_up_when_overdue_past_interval() {
        let cfg = AppConfig {
            scheduled_scan_enabled: true,
            scheduled_scan_hour: 3,
            scheduled_scan_interval_days: 7,
            ..AppConfig::default()
        };
        let run1 = local_dt(2026, 5, 1, 3, 0);
        // Day 8 at 02:00 (before scheduled hour 03:00, elapsed_days == 7): waits until 03:00.
        assert!(!is_scheduled_scan_due(
            &cfg,
            local_dt(2026, 5, 8, 2, 0),
            Some(run1)
        ));
        // Day 8 at 14:00 (past scheduled hour 03:00 on due day): catches up same day!
        assert!(is_scheduled_scan_due(
            &cfg,
            local_dt(2026, 5, 8, 14, 0),
            Some(run1)
        ));
        // Day 9 at 01:00 (elapsed_days = 8 > 7): overdue -> catches up immediately!
        assert!(is_scheduled_scan_due(
            &cfg,
            local_dt(2026, 5, 9, 1, 0),
            Some(run1)
        ));
    }

    #[test]
    fn parses_threatfox_and_urlhaus_feeds_safely() {
        let tf_ip = "\
# header
\"2026-12-01 00:00:00\",\"123\",\"198.51.100.42:443\",\"ip:port\",\"botnet_cc\",\"LummaStealer\"
\"2026-12-01 00:00:01\",\"124\",\"127.0.0.1:8080\",\"ip:port\",\"botnet_cc\",\"Local\"
";
        let ips = parse_threatfox_ip_port_csv(tf_ip);
        assert!(ips.contains(&Ipv4Addr::new(198, 51, 100, 42)));
        assert!(!ips.contains(&Ipv4Addr::new(127, 0, 0, 1)));

        let urlhaus = "\
# URLhaus hostfile
127.0.0.1 bad-dropper.example.org
127.0.0.1 localhost
";
        let uh_domains = parse_urlhaus_hostfile(urlhaus);
        assert!(uh_domains.contains("bad-dropper.example.org"));
        assert!(!uh_domains.contains("localhost"));

        let tf_dom = "\"2026-12-01\",\"555\",\"c2.stealer.invalid\",\"domain\",\"botnet_cc\"\n";
        let tf_domains = parse_threatfox_domains_csv(tf_dom);
        assert!(tf_domains.contains("c2.stealer.invalid"));
    }

    #[cfg(windows)]
    #[test]
    fn machine_write_authorization_requires_admin_pipe_and_elevated_token_in_service_mode() {
        let standard_peer = PeerIdentity {
            pid: Some(1234),
            is_admin_pipe: false,
            is_elevated_admin: false,
            client_token: None,
        };
        assert!(check_machine_write_authorization_with_mode(&standard_peer, false).is_ok());
        let err = check_machine_write_authorization_with_mode(&standard_peer, true)
            .expect_err("service mode must reject standard pipe");
        assert!(err.starts_with(s8guard_pal_win::ADMIN_ELEVATION_REQUIRED_PREFIX));

        let admin_pipe_unverified = PeerIdentity {
            pid: Some(1234),
            is_admin_pipe: true,
            is_elevated_admin: false,
            client_token: None,
        };
        assert!(check_machine_write_authorization_with_mode(&admin_pipe_unverified, true).is_err());

        let elevated_std_pipe = PeerIdentity {
            pid: Some(1234),
            is_admin_pipe: false,
            is_elevated_admin: true,
            client_token: None,
        };
        assert!(check_machine_write_authorization_with_mode(&elevated_std_pipe, true).is_err());

        let authorized = PeerIdentity {
            pid: Some(1234),
            is_admin_pipe: true,
            is_elevated_admin: true,
            client_token: None,
        };
        assert!(check_machine_write_authorization_with_mode(&authorized, true).is_ok());
    }
}
