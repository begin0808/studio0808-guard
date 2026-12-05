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
pub mod tray;
pub mod validation;

use std::process::ExitCode;

use tauri::WindowEvent;

use crate::bridge::Bridge;
use crate::commands::LauncherState;
use crate::ipc_client::DEFAULT_IPC_ENDPOINT;

/// Builds and runs the Tauri application.
pub fn run() -> ExitCode {
    let bridge = Bridge::new(resolve_endpoint());
    let supervisor_bridge = bridge.clone();

    let result = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(bridge)
        .manage(LauncherState::default())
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
            commands::delete_quarantine,
            commands::check_and_apply_updates,
            commands::apply_offline_update,
            commands::daemon_launch_info,
            commands::launch_daemon,
        ])
        .setup(move |app| {
            tray::install(app)?;
            supervisor_bridge.spawn_supervisor(app.handle().clone());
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

/// Resolves the daemon IPC endpoint; `S8GUARD_IPC_ENDPOINT` may override it for
/// development, but on Windows only with a *local* `\\.\pipe\...` name.
fn resolve_endpoint() -> String {
    match std::env::var("S8GUARD_IPC_ENDPOINT") {
        Ok(custom) if cfg!(not(windows)) && !custom.trim().is_empty() => custom,
        Ok(custom) if ipc_client::validate_local_pipe_name(&custom).is_ok() => custom,
        _ => DEFAULT_IPC_ENDPOINT.to_string(),
    }
}
