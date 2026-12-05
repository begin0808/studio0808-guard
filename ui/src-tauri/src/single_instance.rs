// SPDX-License-Identifier: MPL-2.0

//! Lightweight, zero-`unsafe` single-instance guard for `s8guard-ui`.
//!
//! Closing the main window hides Studio0808 Guard to the system tray. When a
//! user launches the desktop or Start Menu shortcut again, this module detects
//! the already-running UI instance over a local-only Named Pipe, signals it to
//! unhide and focus its main window, and lets the duplicate process exit
//! cleanly before creating a second window or tray icon.

#[cfg(windows)]
use std::io::ErrorKind;
use std::time::Duration;

use tauri::AppHandle;

use crate::tray;

#[cfg(windows)]
const SINGLE_INSTANCE_PIPE_PREFIX: &str = r"\\.\pipe\s8guard-ui-single-instance-v1";
const WAKE_COMMAND: &[u8] = b"SHOW\n";
const WAKE_TIMEOUT: Duration = Duration::from_secs(2);

/// Outcome of acquiring the single-instance lock at process startup.
pub enum AcquireOutcome {
    /// This process is the primary UI instance; keep the guard alive and spawn
    /// [`InstanceGuard::spawn_listener`] once Tauri setup completes.
    Primary(InstanceGuard),
    /// Another UI instance is already running and has been asked to focus its
    /// main window; this process should exit with `ExitCode::SUCCESS`.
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

/// Computes a per-user local pipe name so multiple Windows desktop sessions on
/// the same machine do not collide.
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

/// Attempts to acquire the primary UI instance lock.
///
/// Must be called from a Tokio runtime context (or creates a temporary
/// single-thread runtime when called before `tauri::Builder::run`).
#[must_use]
pub fn acquire_or_focus_existing() -> AcquireOutcome {
    #[cfg(windows)]
    {
        acquire_or_focus_on_pipe(&default_pipe_name())
    }
    #[cfg(not(windows))]
    {
        AcquireOutcome::Primary(InstanceGuard { _marker: () })
    }
}

#[cfg(windows)]
fn acquire_or_focus_on_pipe(pipe_name: &str) -> AcquireOutcome {
    use tokio::net::windows::named_pipe::ServerOptions;

    let created = ServerOptions::new()
        .first_pipe_instance(true)
        .reject_remote_clients(true)
        .in_buffer_size(256)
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
            notify_existing_instance(pipe_name);
            AcquireOutcome::AlreadyRunning
        }
        Err(_) => {
            // Unexpected OS error: fail open so the user can still open the UI
            // rather than silently refusing to launch.
            if let Ok(server) = ServerOptions::new()
                .reject_remote_clients(true)
                .create(pipe_name)
            {
                AcquireOutcome::Primary(InstanceGuard {
                    pipe_name: pipe_name.to_string(),
                    initial_server: server,
                })
            } else {
                notify_existing_instance(pipe_name);
                AcquireOutcome::AlreadyRunning
            }
        }
    }
}

#[cfg(windows)]
fn notify_existing_instance(pipe_name: &str) {
    use std::fs::OpenOptions;
    use std::io::Write;

    // Best-effort short retry in case the primary instance is cycling between
    // two pipe handles.
    let deadline = std::time::Instant::now() + WAKE_TIMEOUT;
    while std::time::Instant::now() < deadline {
        match OpenOptions::new().write(true).open(pipe_name) {
            Ok(mut pipe) => {
                let _ = pipe.write_all(WAKE_COMMAND);
                let _ = pipe.flush();
                return;
            }
            Err(_) => std::thread::sleep(Duration::from_millis(40)),
        }
    }
}

impl InstanceGuard {
    /// Spawns a background listener that shows and focuses the main window
    /// whenever a secondary `s8guard-ui` launch connects.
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

                    // Immediately open the next server instance before handling
                    // this connection so rapid double-clicks never race.
                    let next_server = match ServerOptions::new()
                        .reject_remote_clients(true)
                        .in_buffer_size(256)
                        .out_buffer_size(256)
                        .create(&pipe_name)
                    {
                        Ok(s) => s,
                        Err(_) => break,
                    };

                    let mut connected = std::mem::replace(&mut current_server, next_server);
                    let mut buf = [0u8; 32];
                    let _ =
                        tokio::time::timeout(Duration::from_millis(500), connected.read(&mut buf))
                            .await;
                    tray::show_main_window(&app);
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
    async fn second_acquire_on_same_pipe_detects_already_running() {
        let pipe = format!(
            r"\\.\pipe\s8guard-ui-si-test-{}",
            uuid::Uuid::new_v4().simple()
        );
        let first = acquire_or_focus_on_pipe(&pipe);
        let guard = match first {
            AcquireOutcome::Primary(g) => g,
            AcquireOutcome::AlreadyRunning => panic!("first instance should be primary"),
        };

        // Spawn a single accept on the test pipe so notify_existing_instance
        // completes immediately instead of waiting for WAKE_TIMEOUT.
        let accept_task = tokio::spawn(async move {
            let mut server = guard.initial_server;
            let _ = server.connect().await;
            let mut buf = [0u8; 16];
            let n = tokio::io::AsyncReadExt::read(&mut server, &mut buf)
                .await
                .unwrap_or(0);
            (server, buf[..n].to_vec())
        });

        let second = tokio::task::spawn_blocking({
            let pipe = pipe.clone();
            move || acquire_or_focus_on_pipe(&pipe)
        })
        .await
        .expect("blocking task");

        assert!(matches!(second, AcquireOutcome::AlreadyRunning));
        let (_server, payload) = accept_task.await.expect("accept task");
        assert_eq!(payload, WAKE_COMMAND);
    }
}
