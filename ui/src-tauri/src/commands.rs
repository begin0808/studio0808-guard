// SPDX-License-Identifier: MPL-2.0

//! Tauri commands exposed to the webview. Every command validates its input,
//! maps to exactly one `s8guard_types::IpcRequest` and returns typed data or a
//! structured [`UiError`]. Each command is also gated by an explicit
//! capability permission (see `build.rs` + `capabilities/main-window.json`).

use std::sync::{Arc, Mutex};

use s8guard_types::{AppConfig, DaemonStatus, IpcRequest, IpcResponse, QuarantineEntry, ScanType};
use serde::Serialize;
use tauri::{AppHandle, State};

use crate::bridge::{Bridge, ConnectionState, UPDATE_RPC_TIMEOUT};
use crate::daemon_launcher::{self, LaunchInfo, LaunchOutcome, LAUNCH_READY_TIMEOUT};
use crate::error::{UiError, UiResult};
use crate::validation::{
    parse_uuid, validate_local_path, validate_scan_targets, validate_threat_name,
};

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
pub struct UpdateOutcome {
    pub updated: bool,
    pub current_db_version: u64,
    pub message: String,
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
        IpcResponse::Status(status) => Ok(status),
        other => Err(unexpected("Status", &other)),
    }
}

#[tauri::command]
pub async fn get_config(app: AppHandle, bridge: State<'_, Bridge>) -> UiResult<AppConfig> {
    match bridge.request(&app, IpcRequest::GetConfig).await? {
        IpcResponse::Config(cfg) => Ok(cfg),
        other => Err(unexpected("Config", &other)),
    }
}

#[tauri::command]
pub async fn update_config(
    app: AppHandle,
    bridge: State<'_, Bridge>,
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
        IpcResponse::Ack => Ok(config),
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
