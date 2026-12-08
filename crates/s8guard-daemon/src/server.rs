// SPDX-License-Identifier: MPL-2.0

//! Asynchronous hardened Named Pipe (Windows) / Unix Domain Socket (non-Windows)
//! IPC server, background auto-update scheduler, and graceful shutdown
//! coordinator for `s8guard-daemon`.
//!
//! Security guarantees:
//! - `#![forbid(unsafe_code)]`: Windows SDDL/DACL Named Pipe creation
//!   (`PIPE_REJECT_REMOTE_CLIENTS` + `IPC_PIPE_SDDL`) and client PID lookup are
//!   delegated to `s8guard-pal-win`.
//! - First pipe instance created with `FILE_FLAG_FIRST_PIPE_INSTANCE` to block
//!   pre-startup pipe squatting.
//! - Every client connection enforces the 1 MiB NDJSON frame limit via
//!   [`read_bounded_ndjson_line`] (`AsyncReadExt::take(1_048_577)`). Oversized
//!   frames receive `IpcResponse::Error { message: "payload exceeds 1MB limit" }`
//!   and only that offending connection is closed; the daemon and all other
//!   clients continue uninterrupted.
//! - Single-client disconnect or error is isolated per task and never crashes
//!   the accept loop.

use std::sync::Arc;
use std::time::Duration;

use s8guard_types::{IpcRequest, IpcResponse, S8Error, IPC_PAYLOAD_LIMIT_ERROR};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{broadcast, watch};
use tokio::task::{JoinHandle, JoinSet};
use tracing::{debug, error, info, warn};

use crate::ipc_protocol::{read_bounded_ndjson_line, ReadLineOutcome};
use crate::state::{DaemonOptions, DaemonState, PeerIdentity};

/// Maximum time to wait for active client I/O tasks to close after jobs drain.
const CLIENT_SHUTDOWN_GRACE: Duration = Duration::from_secs(2);

/// Tick cadence for scheduled scan checks and realtime-pause expiry recovery.
const SCHEDULED_SCAN_POLL_INTERVAL: Duration = Duration::from_secs(15);

/// Running `s8guard-daemon` server instance with a graceful shutdown handle.
pub struct RunningDaemon {
    endpoint: String,
    state: Arc<DaemonState>,
    shutdown_tx: watch::Sender<bool>,
    server_task: JoinHandle<()>,
}

impl RunningDaemon {
    /// Starts the daemon (initializes directories, DACLs, engine, vault,
    /// binds the first IPC server instance synchronously so callers can connect
    /// immediately, and spawns the accept loop + background update scheduler).
    pub async fn start(options: DaemonOptions) -> Result<Self, S8Error> {
        let state = DaemonState::initialize(&options)?;
        let endpoint = options.ipc_endpoint.clone();

        // FC-09: bring up the hot-folder / canary shields enabled in config.
        state.reconcile_shields().await;
        let update_interval = options.update_check_interval;
        let startup_update_delay = options.startup_update_delay;
        let drain_timeout = options.shutdown_drain_timeout;

        // Bind the initial IPC listener synchronously BEFORE returning so
        // callers / integration tests can connect immediately without sleeping.
        let listener = IpcListener::bind(&endpoint)?;
        // Bind the companion High-Integrity Admin-only Named Pipe (`v1.11.0`, P3-10).
        // Always succeeds under Windows Service (`LocalSystem`) or elevated admin;
        // gracefully omitted when running non-elevated in `--console` / unit tests.
        let admin_listener = IpcListener::try_bind_admin(&endpoint);
        info!(
            endpoint = %endpoint,
            admin_pipe_active = admin_listener.is_some(),
            data_dir = %state.paths().data_dir.display(),
            update_interval_secs = update_interval.as_secs(),
            startup_update_delay_secs = ?startup_update_delay.map(|d| d.as_secs()),
            "s8guard-daemon IPC server listening"
        );

        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let server_state = Arc::clone(&state);
        let server_task = tokio::spawn(run_daemon_supervisor(
            listener,
            admin_listener,
            server_state,
            shutdown_rx,
            update_interval,
            startup_update_delay,
            drain_timeout,
        ));

        Ok(Self {
            endpoint,
            state,
            shutdown_tx,
            server_task,
        })
    }

    /// Returns the IPC endpoint string the server is bound to.
    #[must_use]
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Returns a reference to the shared [`DaemonState`].
    #[must_use]
    pub fn state(&self) -> &Arc<DaemonState> {
        &self.state
    }

    /// Triggers graceful shutdown: stops accepting new clients, cancels and
    /// drains all active scan jobs, closes client connections cleanly, and
    /// awaits full supervisor exit.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        if let Err(err) = self.server_task.await {
            warn!(error = %err, "daemon supervisor task join error during shutdown");
        }
        info!(endpoint = %self.endpoint, "s8guard-daemon shut down cleanly");
    }

    /// Returns a clone of the shutdown signal sender (useful for signal/SCM bridges).
    #[must_use]
    pub fn shutdown_sender(&self) -> watch::Sender<bool> {
        self.shutdown_tx.clone()
    }

    /// Waits for the daemon supervisor to exit after shutdown has been triggered
    /// externally via [`Self::shutdown_sender`].
    pub async fn wait_for_exit(self) {
        if let Err(err) = self.server_task.await {
            warn!(error = %err, "daemon supervisor task join error");
        }
        info!(endpoint = %self.endpoint, "s8guard-daemon exited cleanly");
    }
}

async fn run_daemon_supervisor(
    mut listener: IpcListener,
    mut admin_listener: Option<IpcListener>,
    state: Arc<DaemonState>,
    mut shutdown_rx: watch::Receiver<bool>,
    update_interval: Duration,
    startup_update_delay: Option<Duration>,
    drain_timeout: Duration,
) {
    // Phase-2 shutdown signal for active client connections, fired AFTER
    // in-flight scan jobs finish cancelling so clients receive the final
    // `ScanCompleted { cancelled: true }` event.
    let (client_stop_tx, client_stop_rx) = watch::channel(false);

    // Spawn the background periodic auto-update scheduler.
    let scheduler_state = Arc::clone(&state);
    let scheduler_shutdown = shutdown_rx.clone();
    let scheduler_handle = tokio::spawn(run_auto_update_scheduler(
        scheduler_state,
        scheduler_shutdown,
        update_interval,
        startup_update_delay,
    ));

    // Spawn the background scheduled quick-scan checker (15s local-clock tick).
    // Note: interactive clipboard ClickFix monitoring runs exclusively inside `s8guard-ui`
    // in the desktop user's session so Session 0 and `--console` modes never duplicate alerts (N-08).
    let scan_scheduler_state = Arc::clone(&state);
    let scan_scheduler_shutdown = shutdown_rx.clone();
    let scan_scheduler_handle = tokio::spawn(run_scheduled_scan_scheduler(
        scan_scheduler_state,
        scan_scheduler_shutdown,
    ));

    let mut client_tasks: JoinSet<()> = JoinSet::new();

    loop {
        // Reap finished client tasks opportunistically so JoinSet never grows unbounded.
        while client_tasks.try_join_next().is_some() {}

        tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    info!("daemon shutdown signal received; stopping IPC listener");
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer)) => {
                        debug!(client_pid = ?peer.pid, "accepted local IPC client connection");
                        let conn_state = Arc::clone(&state);
                        let conn_stop = client_stop_rx.clone();
                        client_tasks.spawn(async move {
                            handle_client_connection(stream, conn_state, peer, conn_stop).await;
                        });
                    }
                    Err(err) => {
                        warn!(error = %err, "IPC accept error; retrying after brief backoff");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
            accepted_admin = accept_optional(&mut admin_listener), if admin_listener.is_some() => {
                match accepted_admin {
                    Ok((stream, peer)) => {
                        info!(client_pid = ?peer.pid, "accepted privileged admin IPC client connection");
                        let conn_state = Arc::clone(&state);
                        let conn_stop = client_stop_rx.clone();
                        client_tasks.spawn(async move {
                            handle_client_connection(stream, conn_state, peer, conn_stop).await;
                        });
                    }
                    Err(err) => {
                        warn!(error = %err, "admin IPC accept error; retrying after brief backoff");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        }
    }

    // Drop the listener immediately so no new clients can connect while draining.
    drop(listener);

    // FC-09: stop the real-time shields and remove canary decoys.
    state.shutdown_shields().await;

    // Stop the background schedulers.
    if let Err(err) = scheduler_handle.await {
        warn!(error = %err, "auto-update scheduler join error during shutdown");
    }
    if let Err(err) = scan_scheduler_handle.await {
        warn!(error = %err, "scheduled scan scheduler join error during shutdown");
    }

    // Phase 1: Cancel all active scan jobs and wait for clean completion/drain.
    let cancelled_jobs = state.jobs().cancel_all_and_drain(drain_timeout).await;
    if cancelled_jobs > 0 {
        info!(
            cancelled_jobs,
            "cancelled and drained active scan jobs during shutdown"
        );
        // Yield briefly so client writer tasks can flush final `ScanCompleted` frames.
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Phase 2: Close all remaining client connections cleanly.
    let _ = client_stop_tx.send(true);
    let drain_clients = async { while client_tasks.join_next().await.is_some() {} };
    if tokio::time::timeout(CLIENT_SHUTDOWN_GRACE, drain_clients)
        .await
        .is_err()
    {
        warn!("forcing remaining IPC client tasks to abort after shutdown grace period");
        client_tasks.abort_all();
    }
}

async fn run_auto_update_scheduler(
    state: Arc<DaemonState>,
    mut shutdown_rx: watch::Receiver<bool>,
    interval_duration: Duration,
    startup_delay: Option<Duration>,
) {
    // Clamp zero duration safely to prevent busy-spinning.
    let period = interval_duration.max(Duration::from_secs(1));

    // Run an initial update check shortly after startup (default 20s, capped to
    // `period` so short test intervals are never stalled) so newly installed or
    // short-session machines stay current without waiting 6 hours.
    if let Some(delay) = startup_delay {
        let initial_wait = delay.min(period);
        tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    debug!("auto-update scheduler stopping during startup delay");
                    return;
                }
            }
            () = tokio::time::sleep(initial_wait) => {
                state.run_scheduled_update_check().await;
            }
        }
    }

    let mut ticker = tokio::time::interval(period);
    // First tick fires immediately on creation; consume it so the next
    // scheduled check waits one full interval after the startup check.
    ticker.tick().await;
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    debug!("auto-update scheduler stopping on shutdown");
                    break;
                }
            }
            _ = ticker.tick() => {
                state.run_scheduled_update_check().await;
            }
        }
    }
}

async fn run_scheduled_scan_scheduler(
    state: Arc<DaemonState>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut ticker = tokio::time::interval(SCHEDULED_SCAN_POLL_INTERVAL);
    // Consume the immediate first tick so daemon startup is never interrupted.
    ticker.tick().await;
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let mut last_run_local = None;

    loop {
        tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    debug!("scheduled scan scheduler stopping on shutdown");
                    break;
                }
            }
            _ = ticker.tick() => {
                state.check_realtime_pause_expiry().await;
                state.try_run_scheduled_scan(&mut last_run_local).await;
            }
        }
    }
}

trait PipeTokenCapture {
    fn capture_client_identity(&self, peer: &mut PeerIdentity);
}

#[cfg(windows)]
impl PipeTokenCapture for tokio::net::windows::named_pipe::NamedPipeServer {
    fn capture_client_identity(&self, peer: &mut PeerIdentity) {
        if peer.client_token.is_some() {
            return;
        }
        if let Ok(token) = s8guard_pal_win::capture_named_pipe_client_token(self) {
            peer.is_elevated_admin =
                s8guard_pal_win::token_is_elevated_admin(&token).unwrap_or(false);
            peer.client_token = Some(Arc::new(token));
        }
    }
}

#[cfg(not(windows))]
impl PipeTokenCapture for tokio::net::UnixStream {
    fn capture_client_identity(&self, _peer: &mut PeerIdentity) {}
}

async fn handle_client_connection<S>(
    stream: S,
    state: Arc<DaemonState>,
    mut peer: PeerIdentity,
    mut stop_rx: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + PipeTokenCapture + Send + Unpin + 'static,
{
    let mut reader = BufReader::new(stream);
    let mut scratch = Vec::new();
    let mut event_rx = state.subscribe_events();

    loop {
        tokio::select! {
            biased;
            changed = stop_rx.changed() => {
                if changed.is_err() || *stop_rx.borrow() {
                    debug!(client_pid = ?peer.pid, "closing IPC connection on daemon shutdown");
                    break;
                }
            }
            ev_res = event_rx.recv() => {
                match ev_res {
                    Ok(event) => {
                        match event.to_ndjson_line() {
                            Ok(wire) => {
                                if let Err(err) = write_frame(reader.get_mut(), &wire).await {
                                    debug!(client_pid = ?peer.pid, error = %err, "IPC client disconnected during event push");
                                    break;
                                }
                            }
                            Err(err) => {
                                warn!(error = %err, "failed to encode IpcEvent; skipping");
                            }
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        warn!(
                            client_pid = ?peer.pid,
                            skipped,
                            "slow IPC client lagged behind event broadcast stream"
                        );
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
            read_res = read_bounded_ndjson_line(&mut reader, &mut scratch) => {
                match read_res {
                    Ok(ReadLineOutcome::Eof) => {
                        debug!(client_pid = ?peer.pid, "IPC client disconnected cleanly");
                        break;
                    }
                    Ok(ReadLineOutcome::Oversized) => {
                        warn!(
                            client_pid = ?peer.pid,
                            "rejected oversized IPC frame (>1MB); closing offending connection"
                        );
                        let err_resp = IpcResponse::Error {
                            message: IPC_PAYLOAD_LIMIT_ERROR.to_string(),
                        };
                        if let Ok(wire) = err_resp.to_ndjson_line() {
                            let _ = write_frame(reader.get_mut(), &wire).await;
                        }
                        break;
                    }
                    Ok(ReadLineOutcome::Line(line)) => {
                        // Capture the live pipe client's impersonation token on first read
                        // (Win32 guarantees `ImpersonateNamedPipeClient` works once data is read;
                        // closes R-05 PID-reuse race & enables P3-10 defense-in-depth).
                        reader.get_ref().capture_client_identity(&mut peer);
                        let outcome = match IpcRequest::from_ndjson_line(&line) {
                            Ok(req) => state.dispatch_request(req, peer.clone()).await,
                            Err(err) => crate::state::DispatchOutcome {
                                response: IpcResponse::Error {
                                    message: err.to_string(),
                                },
                                deferred_scan: None,
                            },
                        };

                        match outcome.response.to_ndjson_line() {
                            Ok(wire) => {
                                if let Err(err) = write_frame(reader.get_mut(), &wire).await {
                                    debug!(client_pid = ?peer.pid, error = %err, "IPC client disconnected before response flush");
                                    if let Some(deferred) = outcome.deferred_scan {
                                        deferred.spawn();
                                    }
                                    break;
                                }
                            }
                            Err(err) => {
                                error!(error = %err, "failed to encode IpcResponse");
                            }
                        }

                        // Launch scan AFTER `ScanStarted` has been flushed so the client
                        // strictly observes `ScanStarted` before `ScanProgress`/`ScanCompleted`.
                        if let Some(deferred) = outcome.deferred_scan {
                            deferred.spawn();
                        }
                    }
                    Err(err) => {
                        warn!(client_pid = ?peer.pid, error = %err, "IPC read error; closing connection");
                        let err_resp = IpcResponse::Error {
                            message: err.to_string(),
                        };
                        if let Ok(wire) = err_resp.to_ndjson_line() {
                            let _ = write_frame(reader.get_mut(), &wire).await;
                        }
                        break;
                    }
                }
            }
        }
    }

    let _ = reader.get_mut().shutdown().await;
}

async fn accept_optional(
    listener: &mut Option<IpcListener>,
) -> Result<(PlatformStream, PeerIdentity), S8Error> {
    match listener.as_mut() {
        Some(l) => l.accept().await,
        None => std::future::pending().await,
    }
}

async fn write_frame<W>(writer: &mut W, wire: &str) -> Result<(), S8Error>
where
    W: AsyncWrite + Unpin,
{
    writer
        .write_all(wire.as_bytes())
        .await
        .map_err(S8Error::Io)?;
    writer.flush().await.map_err(S8Error::Io)?;
    Ok(())
}

// ============================================================================
// Platform IPC Listener Abstraction (Windows Named Pipe / Unix Domain Socket)
// ============================================================================

#[cfg(windows)]
type PlatformStream = tokio::net::windows::named_pipe::NamedPipeServer;
#[cfg(not(windows))]
type PlatformStream = tokio::net::UnixStream;

#[cfg(windows)]
struct IpcListener {
    endpoint: String,
    is_admin: bool,
    next_server: tokio::net::windows::named_pipe::NamedPipeServer,
}

#[cfg(windows)]
impl IpcListener {
    fn bind(endpoint: &str) -> Result<Self, S8Error> {
        let server = s8guard_pal_win::create_secure_named_pipe_server(endpoint, true)?;
        Ok(Self {
            endpoint: endpoint.to_string(),
            is_admin: false,
            next_server: server,
        })
    }

    fn try_bind_admin(standard_endpoint: &str) -> Option<Self> {
        let admin_ep = s8guard_pal_win::admin_pipe_name_for(standard_endpoint);
        match s8guard_pal_win::create_secure_admin_named_pipe_server(&admin_ep, true) {
            Ok(server) => Some(Self {
                endpoint: admin_ep,
                is_admin: true,
                next_server: server,
            }),
            Err(err) => {
                debug!(
                    admin_endpoint = %admin_ep,
                    error = %err,
                    "high-integrity admin pipe not bound (expected in non-elevated console/test mode)"
                );
                None
            }
        }
    }

    async fn accept(
        &mut self,
    ) -> Result<
        (
            tokio::net::windows::named_pipe::NamedPipeServer,
            PeerIdentity,
        ),
        S8Error,
    > {
        self.next_server.connect().await.map_err(S8Error::Io)?;

        // Immediately prepare the next listening pipe instance so concurrent
        // clients never encounter a missing endpoint window.
        let replacement = if self.is_admin {
            s8guard_pal_win::create_secure_admin_named_pipe_server(&self.endpoint, false)?
        } else {
            s8guard_pal_win::create_secure_named_pipe_server(&self.endpoint, false)?
        };
        let connected = std::mem::replace(&mut self.next_server, replacement);

        let pid = s8guard_pal_win::named_pipe_client_pid(&connected).ok();
        Ok((
            connected,
            PeerIdentity {
                pid,
                is_admin_pipe: self.is_admin,
                is_elevated_admin: false,
                client_token: None,
            },
        ))
    }
}

#[cfg(not(windows))]
struct IpcListener {
    endpoint: String,
    listener: tokio::net::UnixListener,
}

#[cfg(not(windows))]
impl IpcListener {
    fn bind(endpoint: &str) -> Result<Self, S8Error> {
        use std::os::unix::fs::PermissionsExt;

        let path = std::path::Path::new(endpoint);
        if path.exists() {
            std::fs::remove_file(path)?;
        }
        let listener = tokio::net::UnixListener::bind(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        Ok(Self {
            endpoint: endpoint.to_string(),
            listener,
        })
    }

    fn try_bind_admin(_standard_endpoint: &str) -> Option<Self> {
        None
    }

    async fn accept(&mut self) -> Result<(tokio::net::UnixStream, PeerIdentity), S8Error> {
        let (stream, _addr) = self.listener.accept().await.map_err(S8Error::Io)?;
        let pid = stream
            .peer_cred()
            .ok()
            .and_then(|cred| cred.pid().and_then(|p| u32::try_from(p).ok()));
        Ok((
            stream,
            PeerIdentity {
                pid,
                is_admin_pipe: false,
                is_elevated_admin: false,
            },
        ))
    }
}

#[cfg(not(windows))]
impl Drop for IpcListener {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.endpoint);
    }
}
