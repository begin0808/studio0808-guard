// SPDX-License-Identifier: MPL-2.0

//! Lightweight, zero-`unsafe` single-instance guard + Explorer context-menu
//! `--scan <path>` forwarder for `s8guard-ui`.
//!
//! Closing the main window hides Studio0808 Guard to the system tray. When a
//! user launches the desktop/Start Menu shortcut or right-clicks a file/folder/
//! USB drive in Explorer ("使用 Studio0808 Guard 掃描"), this module detects
//! the already-running UI instance over a local-only Named Pipe, signals it to
//! unhide and focus its main window (and optionally forwards the validated scan
//! path), and lets the duplicate process exit cleanly.

#[cfg(windows)]
use std::io::ErrorKind;
use std::time::Duration;

use tauri::{AppHandle, Emitter};

use crate::tray;
use crate::validation::validate_local_path;

/// Frontend event emitted when Explorer's right-click menu forwards a path to scan.
pub const EVENT_SCAN_REQUEST: &str = "s8guard://scan-request";

#[cfg(windows)]
const SINGLE_INSTANCE_PIPE_PREFIX: &str = r"\\.\pipe\s8guard-ui-single-instance-v1";
const WAKE_COMMAND: &[u8] = b"SHOW\n";
const SCAN_PREFIX: &str = "SCAN\t";
const WAKE_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_MESSAGE_BYTES: usize = 4096;

/// Outcome of acquiring the single-instance lock at process startup.
pub enum AcquireOutcome {
    /// This process is the primary UI instance; keep the guard alive and spawn
    /// [`InstanceGuard::spawn_listener`] once Tauri setup completes.
    Primary(InstanceGuard),
    /// Another UI instance is already running and has been asked to focus its
    /// main window (and scan `scan_path` if supplied); exit with `SUCCESS`.
    AlreadyRunning,
}

/// Holds the primary single-instance Named Pipe server until Tauri setup hands
/// it off to the background wake listener.
pub struct InstanceGuard {
    #[cfg(windows)]
    pipe_name: String,
    #[cfg(windows)]
    initial_server: tokio::net::windows::named_pipe::NamedPipeServer,
    #[cfg(not(windows))]
    _marker: (),
}

/// Extracts and strictly validates an optional `--scan <path>` CLI argument.
#[must_use]
pub fn extract_cli_scan_path() -> Option<String> {
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--scan" {
            if let Some(raw_path) = args.next() {
                if let Ok(valid) = validate_local_path(&raw_path) {
                    return Some(valid.to_string_lossy().into_owned());
                }
            }
        }
    }
    None
}

/// Returns `true` when `s8guard-ui` was launched with `--minimized` (e.g. Windows
/// startup auto-launch into the system tray so clipboard guard runs silently, N-03).
#[must_use]
pub fn has_minimized_flag() -> bool {
    std::env::args().skip(1).any(|arg| arg == "--minimized")
}

/// Extracts an optional one-shot `--admin-action <action>` flag used when
/// `s8guard-ui.exe` is elevated via UAC (`ShellExecuteExW` `"runas"`) to execute
/// a single machine-wide admin IPC request over the High-Integrity Admin Named Pipe
/// and exit immediately (`v1.11.0`, P3-10).
#[must_use]
pub fn extract_cli_admin_action() -> Option<String> {
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--admin-action" {
            if let Some(action) = args.next() {
                return Some(action);
            }
        }
    }
    None
}

#[cfg(windows)]
fn default_pipe_name() -> String {
    let raw_user = std::env::var("USERNAME").unwrap_or_else(|_| "user".to_string());
    let safe_user: String = raw_user
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .take(32)
        .collect();
    let suffix = if safe_user.is_empty() {
        "user"
    } else {
        safe_user.as_str()
    };
    format!("{SINGLE_INSTANCE_PIPE_PREFIX}-{suffix}")
}

#[cfg(windows)]
fn build_payload(scan_path: Option<&str>) -> Vec<u8> {
    match scan_path {
        Some(p) if !p.is_empty() && !p.contains('\n') && !p.contains('\r') => {
            let mut out = format!("{SCAN_PREFIX}{p}\n").into_bytes();
            if out.len() <= MAX_MESSAGE_BYTES {
                return out;
            }
            out.clear();
            WAKE_COMMAND.to_vec()
        }
        _ => WAKE_COMMAND.to_vec(),
    }
}

/// Attempts to acquire the primary UI instance lock.
///
/// When `focus_existing` is `false` (used for silent `--minimized` autostart),
/// an already-running primary instance is left undisturbed in the background.
///
/// Must be called from a Tokio runtime context.
#[must_use]
pub fn acquire_or_focus_existing(scan_path: Option<&str>, focus_existing: bool) -> AcquireOutcome {
    #[cfg(windows)]
    {
        acquire_or_focus_on_pipe(&default_pipe_name(), scan_path, focus_existing)
    }
    #[cfg(not(windows))]
    {
        let _ = (scan_path, focus_existing);
        AcquireOutcome::Primary(InstanceGuard { _marker: () })
    }
}

#[cfg(windows)]
fn acquire_or_focus_on_pipe(
    pipe_name: &str,
    scan_path: Option<&str>,
    focus_existing: bool,
) -> AcquireOutcome {
    use tokio::net::windows::named_pipe::ServerOptions;

    let created = ServerOptions::new()
        .first_pipe_instance(true)
        .reject_remote_clients(true)
        .in_buffer_size(MAX_MESSAGE_BYTES as u32)
        .out_buffer_size(256)
        .create(pipe_name);

    match created {
        Ok(server) => AcquireOutcome::Primary(InstanceGuard {
            pipe_name: pipe_name.to_string(),
            initial_server: server,
        }),
        Err(err)
            if matches!(
                err.kind(),
                ErrorKind::PermissionDenied | ErrorKind::AlreadyExists
            ) =>
        {
            if focus_existing || scan_path.is_some() {
                notify_existing_instance(pipe_name, &build_payload(scan_path));
            }
            AcquireOutcome::AlreadyRunning
        }
        Err(_) => {
            if let Ok(server) = ServerOptions::new()
                .reject_remote_clients(true)
                .in_buffer_size(MAX_MESSAGE_BYTES as u32)
                .out_buffer_size(256)
                .create(pipe_name)
            {
                AcquireOutcome::Primary(InstanceGuard {
                    pipe_name: pipe_name.to_string(),
                    initial_server: server,
                })
            } else {
                if focus_existing || scan_path.is_some() {
                    notify_existing_instance(pipe_name, &build_payload(scan_path));
                }
                AcquireOutcome::AlreadyRunning
            }
        }
    }
}

#[cfg(windows)]
fn notify_existing_instance(pipe_name: &str, payload: &[u8]) {
    use std::fs::OpenOptions;
    use std::io::Write;

    let deadline = std::time::Instant::now() + WAKE_TIMEOUT;
    while std::time::Instant::now() < deadline {
        match OpenOptions::new().write(true).open(pipe_name) {
            Ok(mut pipe) => {
                let _ = pipe.write_all(payload);
                let _ = pipe.flush();
                return;
            }
            Err(_) => std::thread::sleep(Duration::from_millis(40)),
        }
    }
}

fn parse_scan_request(raw: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(raw).ok()?.trim();
    let path_str = text.strip_prefix(SCAN_PREFIX)?;
    let validated = validate_local_path(path_str).ok()?;
    Some(validated.to_string_lossy().into_owned())
}

impl InstanceGuard {
    /// Spawns a background listener that shows and focuses the main window
    /// (and forwards validated `--scan` targets) whenever a secondary
    /// `s8guard-ui` launch connects.
    pub fn spawn_listener(self, app: AppHandle) {
        #[cfg(windows)]
        {
            use tokio::io::AsyncReadExt;
            use tokio::net::windows::named_pipe::ServerOptions;

            let pipe_name = self.pipe_name;
            let mut current_server = self.initial_server;
            tauri::async_runtime::spawn(async move {
                loop {
                    if current_server.connect().await.is_err() {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }

                    let next_server = match ServerOptions::new()
                        .reject_remote_clients(true)
                        .in_buffer_size(MAX_MESSAGE_BYTES as u32)
                        .out_buffer_size(256)
                        .create(&pipe_name)
                    {
                        Ok(s) => s,
                        Err(_) => break,
                    };

                    let mut connected = std::mem::replace(&mut current_server, next_server);
                    let mut buf = vec![0u8; MAX_MESSAGE_BYTES];
                    let bytes_read = match tokio::time::timeout(
                        Duration::from_millis(500),
                        connected.read(&mut buf),
                    )
                    .await
                    {
                        Ok(Ok(n)) => n,
                        _ => 0,
                    };

                    tray::show_main_window(&app);
                    if let Some(scan_path) = parse_scan_request(&buf[..bytes_read]) {
                        let _ = app.emit(EVENT_SCAN_REQUEST, scan_path);
                    }
                }
            });
        }
        #[cfg(not(windows))]
        {
            let _ = app;
        }
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn second_acquire_on_same_pipe_detects_already_running_and_forwards_scan() {
        let pipe = format!(
            r"\\.\pipe\s8guard-ui-si-test-{}",
            uuid::Uuid::new_v4().simple()
        );
        let first = acquire_or_focus_on_pipe(&pipe, None, true);
        let guard = match first {
            AcquireOutcome::Primary(g) => g,
            AcquireOutcome::AlreadyRunning => panic!("first instance should be primary"),
        };

        let accept_task = tokio::spawn(async move {
            let mut server = guard.initial_server;
            let _ = server.connect().await;
            let mut buf = vec![0u8; MAX_MESSAGE_BYTES];
            let n = tokio::io::AsyncReadExt::read(&mut server, &mut buf)
                .await
                .unwrap_or(0);
            (server, buf[..n].to_vec())
        });

        let target = r"C:\Users\Public\Downloads";
        let second = tokio::task::spawn_blocking({
            let pipe = pipe.clone();
            move || acquire_or_focus_on_pipe(&pipe, Some(target), true)
        })
        .await
        .expect("blocking task");

        assert!(matches!(second, AcquireOutcome::AlreadyRunning));
        let (_server, payload) = accept_task.await.expect("accept task");
        assert_eq!(parse_scan_request(&payload).as_deref(), Some(target));
    }
}
