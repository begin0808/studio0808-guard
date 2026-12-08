// SPDX-License-Identifier: MPL-2.0
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::todo)
)]

//! Studio0808 Guard desktop UI bridge (`s8guard-ui`, Tauri v2).
//!
//! Runs with standard user privileges and talks to the privileged
//! `s8guard-daemon` exclusively over the local NDJSON Named Pipe IPC. Links only
//! against `s8guard-types` (L0 contracts) — never the scan engine.

pub mod bridge;
pub mod commands;
pub mod daemon_launcher;
pub mod error;
pub mod ipc_client;
pub mod single_instance;
pub mod tray;
pub mod validation;

use std::process::ExitCode;
use std::time::Duration;

use tauri::WindowEvent;

use crate::bridge::Bridge;
use crate::commands::{ClipboardGuardState, LauncherState, PendingScanState};
use crate::daemon_launcher::LAUNCH_READY_TIMEOUT;
use crate::ipc_client::DEFAULT_IPC_ENDPOINT;
use crate::single_instance::{
    acquire_or_focus_existing, extract_cli_admin_action, extract_cli_scan_path, has_minimized_flag,
    AcquireOutcome,
};

/// Builds and runs the Tauri application.
pub fn run() -> ExitCode {
    // One-shot UAC-elevated admin action mode (`v1.11.0`, P3-10): runs headless
    // over the High-Integrity Admin Named Pipe and exits without touching the
    // standard-user UI instance or opening any window.
    if let Some(admin_action) = extract_cli_admin_action() {
        return run_elevated_admin_action(&admin_action);
    }

    let initial_scan_path = extract_cli_scan_path();
    let start_minimized = has_minimized_flag() && initial_scan_path.is_none();

    // Prevent duplicate UI windows / tray icons: if an instance is already
    // running (including hidden in the system tray), focus it (unless launched
    // silently with `--minimized`) and forward any `--scan <path>` target.
    let instance_guard = match tauri::async_runtime::block_on(async {
        acquire_or_focus_existing(initial_scan_path.as_deref(), !start_minimized)
    }) {
        AcquireOutcome::Primary(guard) => guard,
        AcquireOutcome::AlreadyRunning => return ExitCode::SUCCESS,
    };

    let bridge = Bridge::new(resolve_endpoint());
    let supervisor_bridge = bridge.clone();
    let autostart_bridge = bridge.clone();
    let launcher = LauncherState::default();
    let autostart_launcher = launcher.clone();
    let pending_scan = PendingScanState::with_initial(initial_scan_path);
    let clipboard_guard = ClipboardGuardState::new();
    let monitor_clipboard_guard = clipboard_guard.clone();
    let startup_clipboard_guard = clipboard_guard.clone();

    let result = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(bridge)
        .manage(launcher)
        .manage(pending_scan)
        .manage(clipboard_guard)
        .invoke_handler(tauri::generate_handler![
            commands::connection_state,
            commands::get_status,
            commands::get_config,
            commands::update_config,
            commands::start_scan,
            commands::cancel_scan,
            commands::list_quarantine,
            commands::quarantine_file,
            commands::restore_quarantine,
            commands::restore_and_exclude_quarantine,
            commands::delete_quarantine,
            commands::check_and_apply_updates,
            commands::apply_offline_update,
            commands::check_app_update,
            commands::download_and_launch_app_update,
            commands::scan_process_memory,
            commands::pause_realtime,
            commands::resume_realtime,
            commands::open_virustotal_hash,
            commands::list_frozen_processes,
            commands::resume_frozen_process,
            commands::terminate_frozen_process,
            commands::audit_startup_items,
            commands::audit_network_connections,
            commands::audit_security_posture,
            commands::audit_process_masquerading,
            commands::audit_hosts_and_dns,
            commands::reset_hosts_file,
            commands::list_removable_drives,
            commands::rescue_usb_drive,
            commands::apply_posture_fix,
            commands::inspect_clipboard,
            commands::clear_clipboard,
            commands::inspect_file_authenticity,
            commands::scan_safe_cleanup,
            commands::run_safe_cleanup,
            commands::list_scan_history,
            commands::clear_scan_history,
            commands::prune_quarantine,
            commands::save_text_export,
            commands::read_config_backup,
            commands::open_release_url,
            commands::take_pending_scan,
            commands::daemon_launch_info,
            commands::launch_daemon,
        ])
        .setup(move |app| {
            tray::install(app)?;
            if !start_minimized {
                tray::show_main_window(app.handle());
            }
            let handle = app.handle().clone();
            instance_guard.spawn_listener(handle.clone());
            supervisor_bridge.spawn_supervisor(handle.clone());
            // Auto-start s8guard-daemon in the background if the Windows
            // Service isn't already listening (e.g. portable/dev runs or
            // after manual service stop) and sync user settings (clipboard guard + DND)
            // even when launched silently via `--minimized` at login (N-03 / N-08).
            let clipboard_handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                run_user_clipboard_monitor(clipboard_handle, monitor_clipboard_guard).await;
            });
            tauri::async_runtime::spawn(async move {
                ensure_daemon_running(
                    handle,
                    autostart_bridge,
                    autostart_launcher,
                    startup_clipboard_guard,
                )
                .await;
            });
            Ok(())
        })
        .on_window_event(|window, event| {
            // Closing the main window minimises to the system tray; protection
            // keeps running and "完全退出" in the tray menu really quits.
            if let WindowEvent::CloseRequested { api, .. } = event {
                if window.label() == "main" {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })
        .run(tauri::generate_context!());

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("s8guard-ui failed to start: {err}");
            ExitCode::FAILURE
        }
    }
}

/// Runs a lightweight interactive-session clipboard ClickFix guard inside `s8guard-ui`
/// (`v1.10.1`, P1-02 fix — inspects the real desktop user's `WinSta0` clipboard instead of
/// Session 0, and retries cleanly if another app momentarily holds `OpenClipboard`).
async fn run_user_clipboard_monitor(app: tauri::AppHandle, state: ClipboardGuardState) {
    #[cfg(windows)]
    {
        let mut ticker = tokio::time::interval(Duration::from_secs(3));
        ticker.tick().await;
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            ticker.tick().await;
            if !state.is_enabled() {
                continue;
            }
            let seq = s8guard_pal_win::clipboard_sequence_number();
            if seq == 0 || seq == state.last_seq() {
                continue;
            }
            let outcome =
                tokio::task::spawn_blocking(s8guard_pal_win::inspect_clipboard_outcome).await;
            match outcome {
                Ok(s8guard_pal_win::ClipboardReadOutcome::Busy) | Err(_) => {}
                Ok(s8guard_pal_win::ClipboardReadOutcome::Clean) => {
                    state.store_seq(seq);
                }
                Ok(s8guard_pal_win::ClipboardReadOutcome::Threat(threat)) => {
                    state.store_seq(seq);
                    let shield_type = if threat.risk_level == "suspicious" {
                        "clipboard_clickfix_suspicious"
                    } else {
                        "clipboard_clickfix"
                    };
                    let ev = s8guard_types::IpcEvent::ShieldAlert {
                        shield_type: shield_type.to_string(),
                        path: std::path::PathBuf::from(threat.threat_type),
                        pid: None,
                        action_taken: format!("{} ({})", threat.reason_zh, threat.snippet_preview),
                    };
                    // Route through unified tray/Toast/window notification pipeline (N-01 / N-10).
                    bridge::dispatch_local_event(&app, &ev);
                }
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (app, state);
    }
}

/// Automatically launches `s8guard-daemon --console` when the UI opens if no
/// daemon (Windows Service or console instance) is already listening on IPC,
/// then immediately synchronizes `clipboard_guard_enabled` and `dnd_fullscreen_enabled`
/// so silent `--minimized` autostart honors the user's persisted preferences (N-03 / N-08).
async fn ensure_daemon_running(
    app: tauri::AppHandle,
    bridge: Bridge,
    launcher: LauncherState,
    clipboard_guard: ClipboardGuardState,
) {
    let _guard = launcher.lock_launch().await;
    if bridge
        .main_client(&app, Duration::from_millis(400))
        .await
        .is_ok()
    {
        sync_startup_config(&app, &bridge, &clipboard_guard).await;
        return;
    }

    // Brief grace period in case the Windows Service is finishing startup right
    // after system boot or installation.
    tokio::time::sleep(Duration::from_millis(600)).await;
    if bridge
        .main_client(&app, Duration::from_millis(400))
        .await
        .is_ok()
    {
        sync_startup_config(&app, &bridge, &clipboard_guard).await;
        return;
    }

    if launcher.child_alive() {
        if bridge
            .wait_until_reachable(&app, LAUNCH_READY_TIMEOUT)
            .await
        {
            sync_startup_config(&app, &bridge, &clipboard_guard).await;
        }
        return;
    }

    if let Ok((_outcome, child)) = daemon_launcher::spawn_daemon() {
        launcher.store(child);
        if bridge
            .wait_until_reachable(&app, LAUNCH_READY_TIMEOUT)
            .await
        {
            sync_startup_config(&app, &bridge, &clipboard_guard).await;
        }
    }
}

async fn sync_startup_config(
    app: &tauri::AppHandle,
    bridge: &Bridge,
    clipboard_guard: &ClipboardGuardState,
) {
    if let Ok(s8guard_types::IpcResponse::Config(cfg)) = bridge
        .request(app, s8guard_types::IpcRequest::GetConfig)
        .await
    {
        clipboard_guard.set_enabled(cfg.clipboard_guard_enabled);
        tray::update_dnd_enabled(cfg.dnd_fullscreen_enabled);
    }
}

/// Executes a single allowlisted machine-wide admin IPC request over the
/// kernel-enforced High-Integrity Admin Named Pipe (`v1.11.0`, P3-10).
fn run_elevated_admin_action(action: &str) -> ExitCode {
    let req = match action {
        "reset_hosts" => s8guard_types::IpcRequest::ResetHostsFile,
        "posture_smbv1" => s8guard_types::IpcRequest::ApplyPostureFix {
            check_id: "smbv1".to_string(),
        },
        "posture_firewall" => s8guard_types::IpcRequest::ApplyPostureFix {
            check_id: "firewall".to_string(),
        },
        "posture_smartscreen" => s8guard_types::IpcRequest::ApplyPostureFix {
            check_id: "smartscreen".to_string(),
        },
        _ => return ExitCode::from(2),
    };

    #[cfg(windows)]
    let endpoint = s8guard_pal_win::admin_pipe_name_for(&resolve_endpoint());
    #[cfg(not(windows))]
    let endpoint = resolve_endpoint();

    let ok = tauri::async_runtime::block_on(async move {
        let client = crate::ipc_client::IpcClient::connect(&endpoint, Duration::from_secs(5))
            .await
            .ok()?;
        let resp = client.request(&req, Duration::from_secs(20)).await.ok()?;
        match resp {
            s8guard_types::IpcResponse::HostsReset { .. }
            | s8guard_types::IpcResponse::PostureFixed { .. } => Some(()),
            _ => None,
        }
    });

    if ok.is_some() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// Resolves the daemon IPC endpoint; `S8GUARD_IPC_ENDPOINT` may override it for
/// development, but on Windows only with a *local* `\\.\pipe\...` name.
fn resolve_endpoint() -> String {
    match std::env::var("S8GUARD_IPC_ENDPOINT") {
        Ok(custom) if cfg!(not(windows)) && !custom.trim().is_empty() => custom,
        Ok(custom) if ipc_client::validate_local_pipe_name(&custom).is_ok() => custom,
        _ => DEFAULT_IPC_ENDPOINT.to_string(),
    }
}
