// SPDX-License-Identifier: MPL-2.0

//! Tauri commands exposed to the webview. Every command validates its input,
//! maps to exactly one `s8guard_types::IpcRequest` and returns typed data or a
//! structured [`UiError`]. Each command is also gated by an explicit
//! capability permission (see `build.rs` + `capabilities/main-window.json`).

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use s8guard_types::{
    AppConfig, ClipboardInspectionResult, DaemonStatus, FileAuthenticityReport, FrozenProcessInfo,
    HostsAuditSummary, IpcRequest, IpcResponse, MemoryScanSummary, NetworkAuditSummary,
    ProcessAuditSummary, QuarantineEntry, SafeCleanupCategory, SafeCleanupSummary, ScanSummary,
    ScanType, SecurityPostureReport, StartupAuditItem, UsbRescueSummary,
};
use serde::Serialize;
use tauri::{AppHandle, State};

use crate::bridge::{Bridge, ConnectionState, UPDATE_RPC_TIMEOUT};
use crate::daemon_launcher::{self, LaunchInfo, LaunchOutcome, LAUNCH_READY_TIMEOUT};
use crate::error::{UiError, UiResult};
use crate::validation::{
    parse_uuid, validate_local_path, validate_scan_targets, validate_threat_name,
};

/// Holds an optional local path passed via `--scan <path>` when the primary UI
/// process was launched directly from Windows Explorer's right-click menu.
#[derive(Clone, Default)]
pub struct PendingScanState {
    path: Arc<Mutex<Option<String>>>,
}

impl PendingScanState {
    #[must_use]
    pub fn with_initial(path: Option<String>) -> Self {
        Self {
            path: Arc::new(Mutex::new(path)),
        }
    }

    fn take(&self) -> Option<String> {
        self.path.lock().ok().and_then(|mut g| g.take())
    }
}

/// Tracks interactive user-session clipboard ClickFix guard state (`v1.10.1`, P1-02 fix).
#[derive(Clone)]
pub struct ClipboardGuardState {
    enabled: Arc<AtomicBool>,
    last_seq: Arc<AtomicU32>,
}

impl Default for ClipboardGuardState {
    fn default() -> Self {
        Self::new()
    }
}

impl ClipboardGuardState {
    #[must_use]
    pub fn new() -> Self {
        #[cfg(windows)]
        let initial_seq = s8guard_pal_win::clipboard_sequence_number();
        #[cfg(not(windows))]
        let initial_seq = 0;
        Self {
            // Default closed until synced from daemon config (`v1.10.2`, N-08 fix).
            enabled: Arc::new(AtomicBool::new(false)),
            last_seq: Arc::new(AtomicU32::new(initial_seq)),
        }
    }

    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Release);
    }

    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn last_seq(&self) -> u32 {
        self.last_seq.load(Ordering::Acquire)
    }

    pub fn store_seq(&self, seq: u32) {
        self.last_seq.store(seq, Ordering::Release);
    }
}

/// Tracks the background daemon process launched by this UI (if any).
#[derive(Clone, Default)]
pub struct LauncherState {
    child: Arc<Mutex<Option<std::process::Child>>>,
    launch_lock: Arc<tokio::sync::Mutex<()>>,
}

impl LauncherState {
    /// Returns `true` if a previously launched child is still running.
    pub(crate) fn child_alive(&self) -> bool {
        match self.child.lock() {
            Ok(mut guard) => match guard.as_mut().map(std::process::Child::try_wait) {
                Some(Ok(None)) => true,
                Some(_) => {
                    *guard = None;
                    false
                }
                None => false,
            },
            Err(_) => false,
        }
    }

    fn exit_status(&self) -> Option<String> {
        let mut guard = self.child.lock().ok()?;
        match guard.as_mut()?.try_wait() {
            Ok(Some(status)) => Some(status.to_string()),
            _ => None,
        }
    }

    pub(crate) fn store(&self, child: std::process::Child) {
        if let Ok(mut guard) = self.child.lock() {
            *guard = Some(child);
        }
    }

    /// Serializes startup auto-launch and manual button clicks so two daemon
    /// processes are never spawned concurrently.
    pub(crate) async fn lock_launch(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.launch_lock.lock().await
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppUpdateDownloadOutcome {
    pub version: String,
    pub installer_path: String,
    pub sha256: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateOutcome {
    pub updated: bool,
    pub current_db_version: u64,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppUpdateOutcome {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub release_url: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FrozenDispositionOutcome {
    pub pid: u32,
    pub action: String,
    pub quarantined: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct QuarantinePruneOutcome {
    pub removed_count: u64,
    pub reclaimed_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PostureFixOutcome {
    pub check_id: String,
    pub message_zh: String,
    pub message_en: String,
}

fn unexpected(expected: &str, actual: &IpcResponse) -> UiError {
    let tag = serde_json::to_value(actual)
        .ok()
        .and_then(|v| match v {
            serde_json::Value::String(s) => Some(s),
            serde_json::Value::Object(map) => map.keys().next().cloned(),
            _ => None,
        })
        .unwrap_or_else(|| "unknown".to_string());
    UiError::Protocol(format!("expected {expected} response, got {tag}"))
}

#[tauri::command]
pub fn connection_state(bridge: State<'_, Bridge>) -> ConnectionState {
    bridge.connection_state()
}

#[tauri::command]
pub async fn get_status(app: AppHandle, bridge: State<'_, Bridge>) -> UiResult<DaemonStatus> {
    match bridge.request(&app, IpcRequest::GetStatus).await? {
        IpcResponse::Status(status) => {
            crate::tray::update_fullscreen_busy(status.host_fullscreen_busy);
            if status.active_scan_jobs > 0 {
                crate::tray::set_tray_state(&app, crate::tray::TrayVisualState::Scanning);
            } else if status.realtime_paused_until.is_some() {
                crate::tray::set_tray_state(&app, crate::tray::TrayVisualState::Paused);
            } else {
                crate::tray::set_tray_state(&app, crate::tray::TrayVisualState::Protected);
            }
            Ok(status)
        }
        other => Err(unexpected("Status", &other)),
    }
}

#[tauri::command]
pub async fn get_config(
    app: AppHandle,
    bridge: State<'_, Bridge>,
    clip_state: State<'_, ClipboardGuardState>,
) -> UiResult<AppConfig> {
    match bridge.request(&app, IpcRequest::GetConfig).await? {
        IpcResponse::Config(cfg) => {
            crate::tray::update_dnd_enabled(cfg.dnd_fullscreen_enabled);
            clip_state.set_enabled(cfg.clipboard_guard_enabled);
            Ok(cfg)
        }
        other => Err(unexpected("Config", &other)),
    }
}

#[tauri::command]
pub async fn update_config(
    app: AppHandle,
    bridge: State<'_, Bridge>,
    clip_state: State<'_, ClipboardGuardState>,
    config: AppConfig,
) -> UiResult<AppConfig> {
    config.validate()?;
    match bridge
        .request(
            &app,
            IpcRequest::UpdateConfig {
                config: config.clone(),
            },
        )
        .await?
    {
        IpcResponse::Ack => {
            crate::tray::update_dnd_enabled(config.dnd_fullscreen_enabled);
            clip_state.set_enabled(config.clipboard_guard_enabled);
            Ok(config)
        }
        other => Err(unexpected("Ack", &other)),
    }
}

#[tauri::command]
pub async fn start_scan(
    app: AppHandle,
    bridge: State<'_, Bridge>,
    scan_type: ScanType,
    paths: Vec<String>,
) -> UiResult<String> {
    let paths = match scan_type {
        ScanType::Custom => {
            let validated = validate_scan_targets(&paths)?;
            if validated.is_empty() {
                return Err(UiError::InvalidInput(
                    "custom scan requires at least one file or folder".to_string(),
                ));
            }
            validated
        }
        // Quick/Full targets are resolved by the daemon itself.
        ScanType::Quick | ScanType::Full => Vec::new(),
    };
    match bridge
        .request(&app, IpcRequest::StartScan { paths, scan_type })
        .await?
    {
        IpcResponse::ScanStarted { job_id } => Ok(job_id.to_string()),
        other => Err(unexpected("ScanStarted", &other)),
    }
}

#[tauri::command]
pub async fn cancel_scan(
    app: AppHandle,
    bridge: State<'_, Bridge>,
    job_id: String,
) -> UiResult<bool> {
    let job_id = parse_uuid(&job_id)?;
    match bridge
        .request(&app, IpcRequest::CancelScan { job_id })
        .await?
    {
        IpcResponse::ScanCancelled { cancelled, .. } => Ok(cancelled),
        other => Err(unexpected("ScanCancelled", &other)),
    }
}

#[tauri::command]
pub async fn list_quarantine(
    app: AppHandle,
    bridge: State<'_, Bridge>,
) -> UiResult<Vec<QuarantineEntry>> {
    match bridge.request(&app, IpcRequest::ListQuarantine).await? {
        IpcResponse::QuarantineList { entries } => Ok(entries),
        other => Err(unexpected("QuarantineList", &other)),
    }
}

#[tauri::command]
pub async fn quarantine_file(
    app: AppHandle,
    bridge: State<'_, Bridge>,
    path: String,
    threat_name: String,
) -> UiResult<QuarantineEntry> {
    let path = validate_local_path(&path)?;
    let threat_name = validate_threat_name(&threat_name)?;
    match bridge
        .request(&app, IpcRequest::QuarantineFile { path, threat_name })
        .await?
    {
        IpcResponse::Quarantined { entry } => Ok(entry),
        other => Err(unexpected("Quarantined", &other)),
    }
}

#[tauri::command]
pub async fn restore_quarantine(
    app: AppHandle,
    bridge: State<'_, Bridge>,
    id: String,
) -> UiResult<String> {
    let id = parse_uuid(&id)?;
    match bridge
        .request(&app, IpcRequest::RestoreQuarantine { id })
        .await?
    {
        IpcResponse::Restored { restored_path, .. } => Ok(restored_path.display().to_string()),
        other => Err(unexpected("Restored", &other)),
    }
}

#[tauri::command]
pub async fn restore_and_exclude_quarantine(
    app: AppHandle,
    bridge: State<'_, Bridge>,
    id: String,
) -> UiResult<String> {
    let id = parse_uuid(&id)?;
    match bridge
        .request(&app, IpcRequest::RestoreAndExcludeQuarantine { id })
        .await?
    {
        IpcResponse::Restored { restored_path, .. } => Ok(restored_path.display().to_string()),
        other => Err(unexpected("Restored", &other)),
    }
}

#[tauri::command]
pub async fn delete_quarantine(
    app: AppHandle,
    bridge: State<'_, Bridge>,
    id: String,
) -> UiResult<()> {
    let id = parse_uuid(&id)?;
    match bridge
        .request(&app, IpcRequest::DeleteQuarantine { id })
        .await?
    {
        IpcResponse::Deleted { .. } => Ok(()),
        other => Err(unexpected("Deleted", &other)),
    }
}

fn into_update_outcome(resp: &IpcResponse) -> UiResult<UpdateOutcome> {
    match resp {
        IpcResponse::UpdateResult {
            updated,
            current_db_version,
            message,
        } => Ok(UpdateOutcome {
            updated: *updated,
            current_db_version: *current_db_version,
            message: message.clone(),
        }),
        other => Err(unexpected("UpdateResult", other)),
    }
}

#[tauri::command]
pub async fn check_and_apply_updates(
    app: AppHandle,
    bridge: State<'_, Bridge>,
) -> UiResult<UpdateOutcome> {
    let resp = bridge
        .isolated_request(&app, IpcRequest::CheckAndApplyUpdates, UPDATE_RPC_TIMEOUT)
        .await?;
    into_update_outcome(&resp)
}

/// Imports a signed offline signature bundle directory and hot-reloads it
/// without restarting the daemon (`IpcRequest::ApplyOfflineUpdate`). Works even
/// when `offline_mode == true`; Ed25519 + SHA-256 + anti-rollback checks are
/// enforced daemon-side by `s8guard-updater`.
#[tauri::command]
pub async fn apply_offline_update(
    app: AppHandle,
    bridge: State<'_, Bridge>,
    bundle_dir: String,
) -> UiResult<UpdateOutcome> {
    let bundle_dir = validate_local_path(&bundle_dir)?;
    let resp = bridge
        .isolated_request(
            &app,
            IpcRequest::ApplyOfflineUpdate { bundle_dir },
            UPDATE_RPC_TIMEOUT,
        )
        .await?;
    into_update_outcome(&resp)
}

#[tauri::command]
pub fn take_pending_scan(pending: State<'_, PendingScanState>) -> Option<String> {
    pending.take()
}

#[tauri::command]
pub async fn list_frozen_processes(
    app: AppHandle,
    bridge: State<'_, Bridge>,
) -> UiResult<Vec<FrozenProcessInfo>> {
    match bridge
        .request(&app, IpcRequest::ListFrozenProcesses)
        .await?
    {
        IpcResponse::FrozenProcesses { processes } => Ok(processes),
        other => Err(unexpected("FrozenProcesses", &other)),
    }
}

#[tauri::command]
pub async fn resume_frozen_process(
    app: AppHandle,
    bridge: State<'_, Bridge>,
    pid: u32,
) -> UiResult<FrozenDispositionOutcome> {
    if pid == 0 {
        return Err(UiError::InvalidInput("PID must be non-zero".to_string()));
    }
    match bridge
        .request(&app, IpcRequest::ResumeFrozenProcess { pid })
        .await?
    {
        IpcResponse::FrozenProcessResolved {
            pid,
            action,
            quarantined,
        } => Ok(FrozenDispositionOutcome {
            pid,
            action,
            quarantined,
        }),
        other => Err(unexpected("FrozenProcessResolved", &other)),
    }
}

#[tauri::command]
pub async fn terminate_frozen_process(
    app: AppHandle,
    bridge: State<'_, Bridge>,
    pid: u32,
    quarantine_image: bool,
) -> UiResult<FrozenDispositionOutcome> {
    if pid == 0 {
        return Err(UiError::InvalidInput("PID must be non-zero".to_string()));
    }
    match bridge
        .request(
            &app,
            IpcRequest::TerminateFrozenProcess {
                pid,
                quarantine_image,
            },
        )
        .await?
    {
        IpcResponse::FrozenProcessResolved {
            pid,
            action,
            quarantined,
        } => Ok(FrozenDispositionOutcome {
            pid,
            action,
            quarantined,
        }),
        other => Err(unexpected("FrozenProcessResolved", &other)),
    }
}

#[tauri::command]
pub async fn audit_startup_items(
    app: AppHandle,
    bridge: State<'_, Bridge>,
) -> UiResult<Vec<StartupAuditItem>> {
    match bridge.request(&app, IpcRequest::AuditStartupItems).await? {
        IpcResponse::StartupAudit { items } => Ok(items),
        other => Err(unexpected("StartupAudit", &other)),
    }
}

/// Audits active outbound TCP connections against abuse.ch Feodo Tracker C2 IP
/// threat intelligence and LOLBin/port heuristics (`v1.8.0`).
#[tauri::command]
pub async fn audit_network_connections(
    app: AppHandle,
    bridge: State<'_, Bridge>,
) -> UiResult<NetworkAuditSummary> {
    match bridge
        .isolated_request(
            &app,
            IpcRequest::AuditNetworkConnections,
            std::time::Duration::from_secs(20),
        )
        .await?
    {
        IpcResponse::NetworkAudit(summary) => Ok(summary),
        other => Err(unexpected("NetworkAudit", &other)),
    }
}

/// Runs a Windows host security posture assessment (0–100 score + grade, `v1.10.1`).
/// Replaces the per-user `explorer_extensions` check with the real interactive user's
/// `HKCU` reading so Session 0 `LocalSystem` never reports stale `.DEFAULT` state (P1-03).
#[tauri::command]
pub async fn audit_security_posture(
    app: AppHandle,
    bridge: State<'_, Bridge>,
) -> UiResult<SecurityPostureReport> {
    match bridge
        .request(&app, IpcRequest::AuditSecurityPosture)
        .await?
    {
        IpcResponse::SecurityPosture(mut report) => {
            #[cfg(windows)]
            {
                let user_ext = tokio::task::spawn_blocking(
                    s8guard_pal_win::evaluate_explorer_extensions_check,
                )
                .await
                .map_err(|err| UiError::Daemon(format!("posture HKCU check failed: {err}")))?;
                if let Some(slot) = report
                    .checks
                    .iter_mut()
                    .find(|c| c.id == "explorer_extensions")
                {
                    *slot = user_ext;
                } else {
                    report.checks.push(user_ext);
                }
                let total_score: u8 = report
                    .checks
                    .iter()
                    .map(|c| c.score)
                    .fold(0u8, u8::saturating_add)
                    .min(100);
                report.score = total_score;
                report.grade = s8guard_pal_win::posture_grade(total_score).to_string();
            }
            Ok(report)
        }
        other => Err(unexpected("SecurityPosture", &other)),
    }
}

/// Hunts for Windows system process path/signature masquerading and typo-squatting (`v1.9.0`).
#[tauri::command]
pub async fn audit_process_masquerading(
    app: AppHandle,
    bridge: State<'_, Bridge>,
) -> UiResult<ProcessAuditSummary> {
    match bridge
        .isolated_request(
            &app,
            IpcRequest::AuditProcessMasquerading,
            std::time::Duration::from_secs(30),
        )
        .await?
    {
        IpcResponse::ProcessAudit(summary) => Ok(summary),
        other => Err(unexpected("ProcessAudit", &other)),
    }
}

/// Audits the Windows `hosts` file and interface DNS servers for hijacking and IOC matches (`v1.9.0`).
#[tauri::command]
pub async fn audit_hosts_and_dns(
    app: AppHandle,
    bridge: State<'_, Bridge>,
) -> UiResult<HostsAuditSummary> {
    match bridge
        .isolated_request(
            &app,
            IpcRequest::AuditHostsAndDns,
            std::time::Duration::from_secs(20),
        )
        .await?
    {
        IpcResponse::HostsAudit(summary) => Ok(summary),
        other => Err(unexpected("HostsAudit", &other)),
    }
}

/// Backs up the current Windows `hosts` file and restores the clean Microsoft default (`v1.9.0`).
#[tauri::command]
pub async fn reset_hosts_file(app: AppHandle, bridge: State<'_, Bridge>) -> UiResult<String> {
    match bridge.request(&app, IpcRequest::ResetHostsFile).await {
        Ok(IpcResponse::HostsReset { backup_path }) => Ok(backup_path.display().to_string()),
        Ok(other) => Err(unexpected("HostsReset", &other)),
        #[cfg(windows)]
        Err(UiError::Daemon(msg))
            if msg.starts_with(s8guard_pal_win::ADMIN_ELEVATION_REQUIRED_PREFIX) =>
        {
            tokio::task::spawn_blocking(|| {
                s8guard_pal_win::launch_elevated_self_action("reset_hosts")
            })
            .await
            .map_err(|err| UiError::Daemon(format!("UAC helper task failed: {err}")))?
            .map_err(|err| UiError::Daemon(err.to_string()))?;
            Ok(r"C:\Windows\System32\drivers\etc\hosts.s8guard.bak".to_string())
        }
        Err(err) => Err(err),
    }
}

/// Lists mounted removable USB drive roots (`v1.10.0`).
#[tauri::command]
pub async fn list_removable_drives(
    app: AppHandle,
    bridge: State<'_, Bridge>,
) -> UiResult<Vec<String>> {
    match bridge
        .request(&app, IpcRequest::ListRemovableDrives)
        .await?
    {
        IpcResponse::RemovableDrives { drives } => Ok(drives
            .into_iter()
            .map(|p| p.display().to_string())
            .collect()),
        other => Err(unexpected("RemovableDrives", &other)),
    }
}

/// Rescues hidden folders/files on a removable USB drive and quarantines shortcut-worm lures (`v1.10.0`).
#[tauri::command]
pub async fn rescue_usb_drive(
    app: AppHandle,
    bridge: State<'_, Bridge>,
    drive_root: String,
) -> UiResult<UsbRescueSummary> {
    let drive_root = validate_local_path(&drive_root)?;
    match bridge
        .isolated_request(
            &app,
            IpcRequest::RescueUsbDrive { drive_root },
            std::time::Duration::from_secs(30),
        )
        .await?
    {
        IpcResponse::UsbRescued(summary) => Ok(summary),
        other => Err(unexpected("UsbRescued", &other)),
    }
}

/// Applies an allowlisted Windows security posture one-click fix (`v1.10.1`).
/// `explorer_extensions` writes directly to the logged-in user's `HKCU` in `s8guard-ui`
/// (P1-03 fix); machine-wide `HKLM` fixes go through `s8guard-daemon`.
#[tauri::command]
pub async fn apply_posture_fix(
    app: AppHandle,
    bridge: State<'_, Bridge>,
    check_id: String,
) -> UiResult<PostureFixOutcome> {
    let clean_id = check_id.trim().to_string();
    if !matches!(
        clean_id.as_str(),
        "explorer_extensions" | "smbv1" | "firewall" | "smartscreen"
    ) {
        return Err(UiError::InvalidInput(format!(
            "unsupported posture remediation check_id: {clean_id}"
        )));
    }
    #[cfg(windows)]
    if clean_id == "explorer_extensions" {
        let (message_zh, message_en) =
            tokio::task::spawn_blocking(s8guard_pal_win::fix_explorer_extensions_current_user)
                .await
                .map_err(|err| UiError::Daemon(format!("HKCU fix task failed: {err}")))?
                .map_err(|err| UiError::Daemon(err.to_string()))?;
        return Ok(PostureFixOutcome {
            check_id: clean_id,
            message_zh,
            message_en,
        });
    }
    match bridge
        .request(
            &app,
            IpcRequest::ApplyPostureFix {
                check_id: clean_id.clone(),
            },
        )
        .await
    {
        Ok(IpcResponse::PostureFixed {
            check_id,
            message_zh,
            message_en,
        }) => Ok(PostureFixOutcome {
            check_id,
            message_zh,
            message_en,
        }),
        Ok(other) => Err(unexpected("PostureFixed", &other)),
        #[cfg(windows)]
        Err(UiError::Daemon(msg))
            if msg.starts_with(s8guard_pal_win::ADMIN_ELEVATION_REQUIRED_PREFIX) =>
        {
            let action = match clean_id.as_str() {
                "smbv1" => "posture_smbv1",
                "firewall" => "posture_firewall",
                "smartscreen" => "posture_smartscreen",
                _ => {
                    return Err(UiError::InvalidInput(format!(
                        "unsupported elevated posture fix: {clean_id}"
                    )));
                }
            };
            tokio::task::spawn_blocking(move || {
                s8guard_pal_win::launch_elevated_self_action(action)
            })
            .await
            .map_err(|err| UiError::Daemon(format!("UAC helper task failed: {err}")))?
            .map_err(|err| UiError::Daemon(err.to_string()))?;

            let (message_zh, message_en) = match clean_id.as_str() {
                "smbv1" => (
                    "已透過系統管理員權限停用老舊 SMBv1 伺服器與用戶端驅動並同步更新 Workstation 相依設定，請重新啟動電腦使設定完全生效".to_string(),
                    "Disabled legacy SMBv1 server & client driver and updated LanmanWorkstation dependencies with Administrator approval; reboot required".to_string(),
                ),
                "firewall" => (
                    "已透過系統管理員權限重新啟用 Windows 防火牆（私人與公用網路設定檔）".to_string(),
                    "Re-enabled Windows Firewall on Private and Public profiles with Administrator approval".to_string(),
                ),
                "smartscreen" => (
                    "已透過系統管理員權限重新開啟 Windows SmartScreen 應用程式信譽警示（標準警告模式）".to_string(),
                    "Re-enabled Windows SmartScreen application reputation filter with Administrator approval".to_string(),
                ),
                _ => (
                    "已透過系統管理員權限完成系統安全修復".to_string(),
                    "Completed system security remediation with Administrator approval".to_string(),
                ),
            };
            Ok(PostureFixOutcome {
                check_id: clean_id,
                message_zh,
                message_en,
            })
        }
        Err(err) => Err(err),
    }
}

/// Inspects the interactive desktop user's Windows clipboard transiently in RAM
/// for ClickFix / malicious shell cradles (`v1.10.1`, P1-02 fix).
#[tauri::command]
pub async fn inspect_clipboard() -> UiResult<ClipboardInspectionResult> {
    #[cfg(windows)]
    {
        match tokio::task::spawn_blocking(s8guard_pal_win::inspect_clipboard_outcome).await {
            Ok(s8guard_pal_win::ClipboardReadOutcome::Threat(threat)) => {
                Ok(ClipboardInspectionResult {
                    threat_detected: true,
                    threat_type: Some(threat.threat_type),
                    risk_level: threat.risk_level,
                    reason_zh: Some(threat.reason_zh),
                    reason_en: Some(threat.reason_en),
                    snippet_preview: Some(threat.snippet_preview),
                })
            }
            Ok(s8guard_pal_win::ClipboardReadOutcome::Clean) => Ok(ClipboardInspectionResult {
                threat_detected: false,
                threat_type: None,
                risk_level: "safe".to_string(),
                reason_zh: None,
                reason_en: None,
                snippet_preview: None,
            }),
            Ok(s8guard_pal_win::ClipboardReadOutcome::Busy) => Err(UiError::Daemon(
                "剪貼簿正被其他程式占用，請稍後再試".to_string(),
            )),
            Err(err) => Err(UiError::Daemon(format!(
                "clipboard inspection task failed: {err}"
            ))),
        }
    }
    #[cfg(not(windows))]
    {
        Ok(ClipboardInspectionResult {
            threat_detected: false,
            threat_type: None,
            risk_level: "safe".to_string(),
            reason_zh: None,
            reason_en: None,
            snippet_preview: None,
        })
    }
}

/// Empties the interactive desktop user's Windows clipboard safely (`v1.10.1`, P1-02 fix).
#[tauri::command]
pub async fn clear_clipboard(clip_state: State<'_, ClipboardGuardState>) -> UiResult<()> {
    #[cfg(windows)]
    {
        tokio::task::spawn_blocking(s8guard_pal_win::clear_windows_clipboard)
            .await
            .map_err(|err| UiError::Daemon(format!("clear clipboard task failed: {err}")))?
            .map_err(|err| UiError::Daemon(err.to_string()))?;
        clip_state.store_seq(s8guard_pal_win::clipboard_sequence_number());
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = clip_state;
        Ok(())
    }
}

/// Computes SHA-256, verifies offline Authenticode signature, and scans a chosen local file (`v1.10.1`).
/// Verifies that the logged-in user has read access and enforces the 512 MiB cap BEFORE
/// calling `s8guard-daemon` (P2-01 & P2-03 fix — prevents SYSTEM hash oracle & DoS).
#[tauri::command]
pub async fn inspect_file_authenticity(
    app: AppHandle,
    bridge: State<'_, Bridge>,
    path: String,
) -> UiResult<FileAuthenticityReport> {
    const MAX_FILE_AUTH_BYTES: u64 = 512 * 1024 * 1024;
    let path = validate_local_path(&path)?;
    let path_check = path.clone();
    tokio::task::spawn_blocking(move || -> UiResult<()> {
        let file = std::fs::File::open(&path_check).map_err(|err| {
            UiError::InvalidInput(format!("目前登入使用者無權讀取此檔案或檔案不存在：{err}"))
        })?;
        let len = file
            .metadata()
            .map_err(|err| UiError::InvalidInput(format!("無法讀取檔案大小資訊：{err}")))?
            .len();
        if len > MAX_FILE_AUTH_BYTES {
            return Err(UiError::InvalidInput(format!(
                "檔案大小（{} MB）超過檔案真身檢驗 512 MB 安全上限，已略過以避免拖慢系統",
                len / (1024 * 1024)
            )));
        }
        Ok(())
    })
    .await
    .map_err(|err| UiError::Daemon(format!("file permission pre-check failed: {err}")))??;

    match bridge
        .isolated_request(
            &app,
            IpcRequest::InspectFileAuthenticity { path },
            std::time::Duration::from_secs(30),
        )
        .await?
    {
        IpcResponse::FileAuthenticity(report) => Ok(report),
        other => Err(unexpected("FileAuthenticity", &other)),
    }
}

/// Performs a read-only dry-run scan of the current user's `%TEMP%` and browser caches
/// directly under standard user privileges in `s8guard-ui` (`v1.10.1`, P0-01 / P1-01 fix).
#[tauri::command]
pub async fn scan_safe_cleanup() -> UiResult<SafeCleanupSummary> {
    run_user_safe_cleanup(false).await
}

/// Cleans the current user's regenerable temp files and browser image/code caches
/// directly under standard user privileges with handle-pinned anti-reparse deletion
/// (`v1.10.1`, P0-01 / P1-01 fix — never executes as `LocalSystem`).
#[tauri::command]
pub async fn run_safe_cleanup() -> UiResult<SafeCleanupSummary> {
    run_user_safe_cleanup(true).await
}

async fn run_user_safe_cleanup(execute: bool) -> UiResult<SafeCleanupSummary> {
    let started = Instant::now();
    #[cfg(windows)]
    {
        tokio::task::spawn_blocking(move || {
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
        .await
        .map_err(|err| UiError::Daemon(format!("safe cleanup task failed: {err}")))
    }
    #[cfg(not(windows))]
    {
        Ok(SafeCleanupSummary {
            executed: execute,
            total_files: 0,
            total_bytes: 0,
            skipped_locked: 0,
            duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            categories: Vec::new(),
        })
    }
}

#[tauri::command]
pub async fn list_scan_history(
    app: AppHandle,
    bridge: State<'_, Bridge>,
    limit: Option<u32>,
) -> UiResult<Vec<ScanSummary>> {
    let cap = limit.unwrap_or(100).clamp(1, 500);
    match bridge
        .request(&app, IpcRequest::ListScanHistory { limit: cap })
        .await?
    {
        IpcResponse::ScanHistory { entries } => Ok(entries),
        other => Err(unexpected("ScanHistory", &other)),
    }
}

#[tauri::command]
pub async fn clear_scan_history(app: AppHandle, bridge: State<'_, Bridge>) -> UiResult<()> {
    match bridge.request(&app, IpcRequest::ClearScanHistory).await? {
        IpcResponse::Ack => Ok(()),
        other => Err(unexpected("Ack", &other)),
    }
}

#[tauri::command]
pub async fn prune_quarantine(
    app: AppHandle,
    bridge: State<'_, Bridge>,
) -> UiResult<QuarantinePruneOutcome> {
    match bridge.request(&app, IpcRequest::PruneQuarantine).await? {
        IpcResponse::QuarantinePruned {
            removed_count,
            reclaimed_bytes,
        } => Ok(QuarantinePruneOutcome {
            removed_count,
            reclaimed_bytes,
        }),
        other => Err(unexpected("QuarantinePruned", &other)),
    }
}

/// Safely exports a security report or configuration backup to a user-selected
/// local `.html`, `.csv`, or `.json` file (strictly bounded to 4 MiB).
#[tauri::command]
pub fn save_text_export(path: String, content: String) -> UiResult<()> {
    const MAX_EXPORT_BYTES: usize = 4 * 1024 * 1024;
    if content.len() > MAX_EXPORT_BYTES {
        return Err(UiError::InvalidInput(
            "export payload exceeds 4 MiB limit".to_string(),
        ));
    }
    let target = validate_local_path(&path)?;
    let ext = target
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    if !matches!(ext.as_str(), "html" | "csv" | "json") {
        return Err(UiError::InvalidInput(
            "only .html, .csv, and .json exports are allowed".to_string(),
        ));
    }
    std::fs::write(&target, content.as_bytes())
        .map_err(|err| UiError::Protocol(format!("failed to write export file: {err}")))?;
    Ok(())
}

/// Reads and strictly validates a user-selected JSON configuration backup file
/// (bounded to 256 KiB) before the frontend applies it through `update_config`.
#[tauri::command]
pub fn read_config_backup(path: String) -> UiResult<AppConfig> {
    use std::io::Read;
    const MAX_CONFIG_BACKUP_BYTES: u64 = 256 * 1024;

    let target = validate_local_path(&path)?;
    let ext = target
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    if ext != "json" {
        return Err(UiError::InvalidInput(
            "configuration backup must be a .json file".to_string(),
        ));
    }
    let file = std::fs::File::open(&target)
        .map_err(|err| UiError::Protocol(format!("failed to open backup file: {err}")))?;
    let mut raw = Vec::new();
    file.take(MAX_CONFIG_BACKUP_BYTES.saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|err| UiError::Protocol(format!("failed to read backup file: {err}")))?;
    if (raw.len() as u64) > MAX_CONFIG_BACKUP_BYTES {
        return Err(UiError::InvalidInput(
            "backup file exceeds 256 KiB limit".to_string(),
        ));
    }
    let cfg: AppConfig = serde_json::from_slice(&raw)
        .map_err(|err| UiError::InvalidInput(format!("invalid backup JSON: {err}")))?;
    cfg.validate()?;
    Ok(cfg)
}

/// Checks GitHub Releases (through `s8guard-daemon`, strictly honouring
/// `offline_mode`) for a newer desktop installer release.
#[tauri::command]
pub async fn check_app_update(
    app: AppHandle,
    bridge: State<'_, Bridge>,
) -> UiResult<AppUpdateOutcome> {
    match bridge.request(&app, IpcRequest::CheckAppUpdate).await? {
        IpcResponse::AppUpdateInfo {
            current_version,
            latest_version,
            update_available,
            release_url,
        } => Ok(AppUpdateOutcome {
            current_version,
            latest_version,
            update_available,
            release_url,
        }),
        other => Err(unexpected("AppUpdateInfo", &other)),
    }
}

/// Opens the official GitHub Releases page in the default browser after
/// verifying the URL strictly matches the Studio0808 Guard releases prefix.
#[tauri::command]
pub fn open_release_url(url: String) -> UiResult<()> {
    const ALLOWED_PREFIX: &str = "https://github.com/begin0808/studio0808-guard/releases";
    let trimmed = url.trim();
    if !trimmed.starts_with(ALLOWED_PREFIX)
        || trimmed.len() > 256
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~:/?#[]@!$&'()*+,;=%".contains(&b))
    {
        return Err(UiError::InvalidInput(
            "only official Studio0808 Guard release URLs may be opened".to_string(),
        ));
    }

    #[cfg(windows)]
    {
        std::process::Command::new("explorer.exe")
            .arg(trimmed)
            .spawn()
            .map_err(|err| UiError::Launch(format!("failed to open browser: {err}")))?;
    }
    Ok(())
}

/// Runs an on-demand read-only YARA-X scan over live user-space process memory (`v1.7.0`).
#[tauri::command]
pub async fn scan_process_memory(
    app: AppHandle,
    bridge: State<'_, Bridge>,
) -> UiResult<MemoryScanSummary> {
    match bridge
        .isolated_request(
            &app,
            IpcRequest::ScanProcessMemory,
            std::time::Duration::from_secs(90),
        )
        .await?
    {
        IpcResponse::ProcessMemoryScan(summary) => Ok(summary),
        other => Err(unexpected("ProcessMemoryScan", &other)),
    }
}

/// Temporarily pauses the real-time hot-folder shield for `minutes` (1..=240) with
/// automatic resume when the timer expires (`v1.7.0`).
#[tauri::command]
pub async fn pause_realtime(
    app: AppHandle,
    bridge: State<'_, Bridge>,
    minutes: u32,
) -> UiResult<()> {
    let mins = minutes.clamp(1, 240);
    match bridge
        .request(&app, IpcRequest::PauseRealtime { minutes: mins })
        .await?
    {
        IpcResponse::Ack => {
            crate::tray::set_tray_state(&app, crate::tray::TrayVisualState::Paused);
            Ok(())
        }
        other => Err(unexpected("Ack", &other)),
    }
}

/// Immediately resumes the real-time hot-folder shield (`v1.7.0`).
#[tauri::command]
pub async fn resume_realtime(app: AppHandle, bridge: State<'_, Bridge>) -> UiResult<()> {
    match bridge.request(&app, IpcRequest::ResumeRealtime).await? {
        IpcResponse::Ack => {
            crate::tray::set_tray_state(&app, crate::tray::TrayVisualState::Protected);
            Ok(())
        }
        other => Err(unexpected("Ack", &other)),
    }
}

/// Downloads the official GitHub Release installer through `s8guard-daemon`, verifies
/// its SHA-256 against `SHA256SUMS.txt`, and launches the verified setup wizard (`v1.7.0`).
#[tauri::command]
pub async fn download_and_launch_app_update(
    app: AppHandle,
    bridge: State<'_, Bridge>,
    version: String,
) -> UiResult<AppUpdateDownloadOutcome> {
    let clean = version.trim().trim_start_matches('v').to_string();
    if clean.is_empty()
        || clean.len() > 24
        || !clean.bytes().all(|b| b.is_ascii_digit() || b == b'.')
    {
        return Err(UiError::InvalidInput(
            "invalid release version string".to_string(),
        ));
    }

    match bridge
        .isolated_request(
            &app,
            IpcRequest::DownloadAppUpdate { version: clean },
            std::time::Duration::from_secs(180),
        )
        .await?
    {
        IpcResponse::AppUpdateDownloaded {
            version,
            installer_path,
            sha256,
            size_bytes,
        } => {
            let file_name = installer_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default();
            if !installer_path.is_file()
                || !file_name.starts_with("Studio0808.Guard_")
                || !file_name.ends_with("_x64-setup.exe")
            {
                return Err(UiError::Protocol(
                    "verified installer path failed safety validation".to_string(),
                ));
            }
            #[cfg(windows)]
            {
                std::process::Command::new(&installer_path)
                    .spawn()
                    .map_err(|err| {
                        UiError::Launch(format!("failed to launch verified installer: {err}"))
                    })?;
            }
            Ok(AppUpdateDownloadOutcome {
                version,
                installer_path: installer_path.display().to_string(),
                sha256,
                size_bytes,
            })
        }
        other => Err(unexpected("AppUpdateDownloaded", &other)),
    }
}

/// Opens the VirusTotal file reputation page for a strictly validated 64-hex SHA-256
/// digest in the user's browser (zero file upload, `v1.7.0`).
#[tauri::command]
pub fn open_virustotal_hash(sha256: String) -> UiResult<()> {
    let clean = sha256.trim().to_ascii_lowercase();
    if clean.len() != 64 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(UiError::InvalidInput(
            "SHA-256 must be exactly 64 hexadecimal characters".to_string(),
        ));
    }
    let url = format!("https://www.virustotal.com/gui/file/{clean}");
    #[cfg(windows)]
    {
        std::process::Command::new("explorer.exe")
            .arg(&url)
            .spawn()
            .map_err(|err| UiError::Launch(format!("failed to open browser: {err}")))?;
    }
    Ok(())
}

#[tauri::command]
pub fn daemon_launch_info() -> LaunchInfo {
    daemon_launcher::launch_info()
}

/// Launches `s8guard-daemon --console` in the background (standard user
/// privileges) and waits until its IPC pipe answers.
#[tauri::command]
pub async fn launch_daemon(
    app: AppHandle,
    bridge: State<'_, Bridge>,
    launcher: State<'_, LauncherState>,
) -> UiResult<LaunchOutcome> {
    let _guard = launcher.lock_launch().await;
    if bridge
        .main_client(&app, std::time::Duration::from_millis(300))
        .await
        .is_ok()
    {
        return Err(UiError::Launch(
            "s8guard-daemon is already running".to_string(),
        ));
    }
    if launcher.child_alive() {
        // A previous launch is still starting up; just wait for it.
        if bridge
            .wait_until_reachable(&app, LAUNCH_READY_TIMEOUT)
            .await
        {
            return Err(UiError::Launch(
                "s8guard-daemon is already running".to_string(),
            ));
        }
    }

    let (outcome, child) = daemon_launcher::spawn_daemon()?;
    launcher.store(child);

    if bridge
        .wait_until_reachable(&app, LAUNCH_READY_TIMEOUT)
        .await
    {
        return Ok(outcome);
    }
    let exit = launcher
        .exit_status()
        .map(|s| format!(" (process exited: {s})"))
        .unwrap_or_default();
    let log_hint = outcome
        .log_file
        .as_deref()
        .map(|p| format!("; see log: {p}"))
        .unwrap_or_default();
    Err(UiError::Launch(format!(
        "daemon (pid {}) did not open its IPC pipe within {}s{exit}{log_hint}",
        outcome.pid,
        LAUNCH_READY_TIMEOUT.as_secs()
    )))
}
