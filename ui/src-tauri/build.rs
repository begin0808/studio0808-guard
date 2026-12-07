// SPDX-License-Identifier: MPL-2.0
#![forbid(unsafe_code)]

//! Generates Tauri context + per-command ACL permissions. Every app command is
//! registered in the app manifest so that it is *denied by default* and only
//! callable when granted in `capabilities/main-window.json`.

const APP_COMMANDS: &[&str] = &[
    "connection_state",
    "get_status",
    "get_config",
    "update_config",
    "start_scan",
    "cancel_scan",
    "list_quarantine",
    "quarantine_file",
    "restore_quarantine",
    "restore_and_exclude_quarantine",
    "delete_quarantine",
    "check_and_apply_updates",
    "apply_offline_update",
    "check_app_update",
    "download_and_launch_app_update",
    "scan_process_memory",
    "pause_realtime",
    "resume_realtime",
    "open_virustotal_hash",
    "list_frozen_processes",
    "resume_frozen_process",
    "terminate_frozen_process",
    "audit_startup_items",
    "audit_network_connections",
    "audit_security_posture",
    "audit_process_masquerading",
    "audit_hosts_and_dns",
    "reset_hosts_file",
    "list_removable_drives",
    "rescue_usb_drive",
    "apply_posture_fix",
    "inspect_clipboard",
    "clear_clipboard",
    "inspect_file_authenticity",
    "scan_safe_cleanup",
    "run_safe_cleanup",
    "list_scan_history",
    "clear_scan_history",
    "prune_quarantine",
    "save_text_export",
    "read_config_backup",
    "open_release_url",
    "take_pending_scan",
    "daemon_launch_info",
    "launch_daemon",
];

fn main() {
    let attributes = tauri_build::Attributes::new()
        .app_manifest(tauri_build::AppManifest::new().commands(APP_COMMANDS));
    if let Err(err) = tauri_build::try_build(attributes) {
        eprintln!("tauri-build failed: {err:#}");
        std::process::exit(1);
    }
}
