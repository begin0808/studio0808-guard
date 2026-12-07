// SPDX-License-Identifier: MPL-2.0

//! Connection supervisor between the Tauri frontend and `s8guard-daemon`.
//!
//! - Keeps one long-lived "main" IPC connection whose push events
//!   (`ScanProgress`, `ThreatDetected`, `ScanCompleted`, `UpdateStatus`,
//!   `ShieldAlert`) are forwarded verbatim to the webview as
//!   [`EVENT_DAEMON`].
//! - Long-running RPCs (online/offline signature updates) run on a dedicated
//!   short-lived connection so they never stall status polling or event
//!   delivery on the main connection (the daemon serves one request at a time
//!   per connection).
//! - A background supervisor re-probes the pipe every few seconds and emits
//!   [`EVENT_CONNECTION`] whenever reachability changes.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use s8guard_types::{IpcRequest, IpcResponse};
use serde::Serialize;
use tauri::{AppHandle, Emitter};
use tokio::sync::{broadcast, Mutex};

use crate::error::{UiError, UiResult};
use crate::ipc_client::IpcClient;
use crate::tray;

/// Frontend event carrying a raw `s8guard_types::IpcEvent`.
pub const EVENT_DAEMON: &str = "s8guard://daemon-event";
/// Frontend event carrying a [`ConnectionState`].
pub const EVENT_CONNECTION: &str = "s8guard://connection";

/// Timeout for the quick background reachability probe.
const PROBE_CONNECT_TIMEOUT: Duration = Duration::from_millis(400);
/// Interval between supervisor reachability probes while disconnected.
const SUPERVISOR_INTERVAL: Duration = Duration::from_secs(2);
/// Default timeout for ordinary RPCs.
pub const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(30);
/// Timeout for signature updates (download + Ed25519 verify + YARA-X compile).
pub const UPDATE_RPC_TIMEOUT: Duration = Duration::from_secs(600);

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionState {
    pub connected: bool,
    pub endpoint: String,
}

struct Inner {
    endpoint: String,
    main: Mutex<Option<IpcClient>>,
    generation: AtomicU64,
    connected: AtomicBool,
}

/// Cloneable handle managed as Tauri state.
#[derive(Clone)]
pub struct Bridge {
    inner: Arc<Inner>,
}

impl Bridge {
    #[must_use]
    pub fn new(endpoint: impl Into<String>) -> Self {
        Self {
            inner: Arc::new(Inner {
                endpoint: endpoint.into(),
                main: Mutex::new(None),
                generation: AtomicU64::new(0),
                connected: AtomicBool::new(false),
            }),
        }
    }

    #[must_use]
    pub fn endpoint(&self) -> &str {
        &self.inner.endpoint
    }

    #[must_use]
    pub fn connection_state(&self) -> ConnectionState {
        ConnectionState {
            connected: self.inner.connected.load(Ordering::Acquire),
            endpoint: self.inner.endpoint.clone(),
        }
    }

    fn set_connected(&self, app: &AppHandle, connected: bool) {
        let previous = self.inner.connected.swap(connected, Ordering::AcqRel);
        if previous != connected {
            let _ = app.emit(EVENT_CONNECTION, self.connection_state());
            tray::set_tray_state(
                app,
                if connected {
                    tray::TrayVisualState::Protected
                } else {
                    tray::TrayVisualState::Disconnected
                },
            );
        }
    }

    /// Returns the live main client, connecting (and wiring event forwarding)
    /// on demand.
    pub async fn main_client(&self, app: &AppHandle, timeout: Duration) -> UiResult<IpcClient> {
        let mut guard = self.inner.main.lock().await;
        if let Some(client) = guard.as_ref() {
            if !client.is_closed() {
                return Ok(client.clone());
            }
        }
        *guard = None;

        let client = match IpcClient::connect(&self.inner.endpoint, timeout).await {
            Ok(c) => c,
            Err(err) => {
                drop(guard);
                self.set_connected(app, false);
                return Err(UiError::DaemonUnavailable(err.to_string()));
            }
        };

        let generation = self.inner.generation.fetch_add(1, Ordering::AcqRel) + 1;
        self.spawn_event_forwarder(app.clone(), &client, generation);
        *guard = Some(client.clone());
        drop(guard);
        self.set_connected(app, true);
        Ok(client)
    }

    fn spawn_event_forwarder(&self, app: AppHandle, client: &IpcClient, generation: u64) {
        let mut events = client.subscribe_events();
        let mut closed = client.closed_watch();
        let bridge = self.clone();
        tauri::async_runtime::spawn(async move {
            loop {
                tokio::select! {
                    ev = events.recv() => match ev {
                        Ok(ev) => {
                            let urgent = handle_tray_and_notifications(&app, &ev);
                            let _ = app.emit(EVENT_DAEMON, &ev);
                            if urgent {
                                tray::show_main_window(&app);
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => break,
                    },
                    changed = closed.changed() => {
                        if changed.is_err() || *closed.borrow() {
                            break;
                        }
                    }
                }
            }
            bridge.on_connection_lost(&app, generation).await;
        });
    }

    async fn on_connection_lost(&self, app: &AppHandle, generation: u64) {
        let mut guard = self.inner.main.lock().await;
        if self.inner.generation.load(Ordering::Acquire) == generation {
            *guard = None;
            drop(guard);
            self.set_connected(app, false);
        }
    }

    /// Sends `req` on the main connection.
    pub async fn request(&self, app: &AppHandle, req: IpcRequest) -> UiResult<IpcResponse> {
        let client = self.main_client(app, PROBE_CONNECT_TIMEOUT).await?;
        match client.request(&req, DEFAULT_RPC_TIMEOUT).await {
            Ok(IpcResponse::Error { message }) => Err(UiError::Daemon(message)),
            Ok(resp) => Ok(resp),
            Err(err) => {
                if client.is_closed() {
                    self.set_connected(app, false);
                    Err(UiError::DaemonUnavailable(err.to_string()))
                } else {
                    Err(UiError::Protocol(err.to_string()))
                }
            }
        }
    }

    /// Sends a long-running `req` on a dedicated, short-lived connection.
    pub async fn isolated_request(
        &self,
        app: &AppHandle,
        req: IpcRequest,
        timeout: Duration,
    ) -> UiResult<IpcResponse> {
        // Make sure the main connection (and its event forwarding) is alive so
        // the UI still receives `UpdateStatus` push events for this operation.
        let _main = self.main_client(app, PROBE_CONNECT_TIMEOUT).await?;
        let client = IpcClient::connect(&self.inner.endpoint, PROBE_CONNECT_TIMEOUT)
            .await
            .map_err(|err| UiError::DaemonUnavailable(err.to_string()))?;
        match client.request(&req, timeout).await {
            Ok(IpcResponse::Error { message }) => Err(UiError::Daemon(message)),
            Ok(resp) => Ok(resp),
            Err(err) => Err(UiError::Protocol(err.to_string())),
        }
    }

    /// Polls until the daemon becomes reachable or `deadline` elapses.
    pub async fn wait_until_reachable(&self, app: &AppHandle, deadline: Duration) -> bool {
        let start = tokio::time::Instant::now();
        while start.elapsed() < deadline {
            if self.main_client(app, PROBE_CONNECT_TIMEOUT).await.is_ok() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        false
    }

    /// Spawns the background reachability supervisor.
    pub fn spawn_supervisor(&self, app: AppHandle) {
        let bridge = self.clone();
        tauri::async_runtime::spawn(async move {
            loop {
                if !bridge.inner.connected.load(Ordering::Acquire) {
                    let _ = bridge.main_client(&app, PROBE_CONNECT_TIMEOUT).await;
                }
                tokio::time::sleep(SUPERVISOR_INTERVAL).await;
            }
        });
    }
}

/// Updates the system tray shield state and dispatches Windows native Toast
/// notifications for daemon or UI-local push events. Returns `true` when the
/// main window should also be woken to the foreground (`v1.10.2`, N-01 / N-10).
pub(crate) fn dispatch_local_event(app: &AppHandle, ev: &s8guard_types::IpcEvent) {
    let urgent = handle_tray_and_notifications(app, ev);
    let _ = app.emit(EVENT_DAEMON, ev);
    if urgent {
        tray::show_main_window(app);
    }
}

fn handle_tray_and_notifications(app: &AppHandle, ev: &s8guard_types::IpcEvent) -> bool {
    match ev {
        s8guard_types::IpcEvent::ScanProgress { .. } => {
            tray::set_tray_state(app, tray::TrayVisualState::Scanning);
            false
        }
        s8guard_types::IpcEvent::ThreatDetected { report, .. } => {
            tray::set_tray_state(app, tray::TrayVisualState::Threat);
            let name = report
                .path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("檔案");
            tray::show_native_notification(
                "Studio0808 Guard — 偵測到威脅",
                &format!("掃描發現異常項目「{name}」，請立即開啟視窗處理。"),
                true,
            );
            true
        }
        s8guard_types::IpcEvent::ScanCompleted { summary } => {
            if summary.threats_found > 0 || summary.suspicious_found > 0 {
                tray::set_tray_state(app, tray::TrayVisualState::Threat);
                tray::show_native_notification(
                    "Studio0808 Guard — 掃描發現威脅",
                    &format!(
                        "共掃描 {} 個檔案，發現 {} 個惡意威脅、{} 個可疑項目。",
                        summary.scanned_files, summary.threats_found, summary.suspicious_found
                    ),
                    true,
                );
            } else {
                tray::set_tray_state(app, tray::TrayVisualState::Protected);
                if !summary.cancelled
                    && summary.scanned_files > 0
                    && !tray::is_main_window_visible(app)
                {
                    tray::show_native_notification(
                        "Studio0808 Guard — 背景掃描完成",
                        &format!(
                            "已安全完成 {} 個檔案檢查，未發現任何威脅。",
                            summary.scanned_files
                        ),
                        false,
                    );
                }
            }
            false
        }
        s8guard_types::IpcEvent::ShieldAlert {
            shield_type,
            path,
            action_taken,
            ..
        } => {
            if action_taken == "usb_inserted_scanning" {
                tray::set_tray_state(app, tray::TrayVisualState::Scanning);
                false
            } else if action_taken.starts_with("usb_scan_clean:") {
                tray::set_tray_state(app, tray::TrayVisualState::Protected);
                tray::show_native_notification(
                    "Studio0808 Guard — 隨身碟掃描安全",
                    &format!("裝置 {} 已檢查完畢，未發現威脅。", path.display()),
                    false,
                );
                false
            } else if action_taken.starts_with("usb_scan_threats:") {
                tray::set_tray_state(app, tray::TrayVisualState::Threat);
                tray::show_native_notification(
                    "Studio0808 Guard — 隨身碟發現威脅！",
                    &format!(
                        "裝置 {} 偵測到惡意檔案，請立即開啟視窗檢視。",
                        path.display()
                    ),
                    true,
                );
                true
            } else if shield_type == "clipboard_clickfix" {
                tray::set_tray_state(app, tray::TrayVisualState::Threat);
                tray::show_native_notification(
                    "Studio0808 Guard — 剪貼簿攔截釣魚指令！",
                    &format!(
                        "偵測到疑似假驗證碼惡意指令（{}），切勿貼到執行視窗 (Win+R)！",
                        path.display()
                    ),
                    true,
                );
                true
            } else if shield_type == "clipboard_clickfix_suspicious" {
                // Non-urgent reminder for official developer install scripts / internal UNC shares (N-10).
                tray::show_native_notification(
                    "Studio0808 Guard — 剪貼簿遠端腳本提醒",
                    &format!(
                        "偵測到遠端安裝或區網指令（{}），貼上執行前請確認來源可信。",
                        path.display()
                    ),
                    false,
                );
                false
            } else {
                tray::set_tray_state(app, tray::TrayVisualState::Threat);
                tray::show_native_notification(
                    "Studio0808 Guard — 即時防護攔截異常",
                    &format!("{shield_type} 已攔截：{}", path.display()),
                    true,
                );
                true
            }
        }
        s8guard_types::IpcEvent::UpdateStatus { .. } => false,
    }
}
