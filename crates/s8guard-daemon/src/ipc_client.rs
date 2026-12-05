// SPDX-License-Identifier: MPL-2.0

//! Reusable, engine-free async IPC client for `s8guard-daemon`.
//!
//! Designed with **zero dependency on `s8guard-core` or `s8guard-updater`**
//! (depends solely on `s8guard-types`, `tokio`, and `ipc_protocol`) so that
//! `FC-08` (`ui/src-tauri`) and `s8guard-cli` can directly reuse this client
//! while staying lightweight and unprivileged.
//!
//! Features:
//! - Persistent duplex Named Pipe (Windows) / Unix Domain Socket (non-Windows)
//!   connection with `ERROR_PIPE_BUSY` backoff retry on connect.
//! - Cloneable `Send + Sync` client handle supporting concurrent callers (FIFO
//!   request/response multiplexing) alongside a live [`broadcast::Receiver<IpcEvent>`]
//!   push stream.
//! - Enforces the 1 MiB NDJSON message limit on both send and receive sides.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use s8guard_types::{
    AppConfig, DaemonStatus, IpcEvent, IpcRequest, IpcResponse, QuarantineEntry, S8Error, ScanType,
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{broadcast, mpsc, oneshot};
use uuid::Uuid;

use crate::ipc_protocol::{
    read_bounded_ndjson_line, ReadLineOutcome, ServerMessage, DEFAULT_IPC_ENDPOINT,
};

/// Default timeout waiting for a busy Named Pipe instance when connecting.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Default RPC request/response timeout.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Capacity of the client-side push event broadcast channel.
const CLIENT_EVENT_CHANNEL_CAPACITY: usize = 512;

/// Capacity of the client-side outbound request queue.
const CLIENT_COMMAND_QUEUE_CAPACITY: usize = 64;

struct PendingRpc {
    wire_line: String,
    reply_tx: oneshot::Sender<Result<IpcResponse, S8Error>>,
}

/// Cloneable async client connected to a running `s8guard-daemon` IPC server.
#[derive(Clone)]
pub struct IpcClient {
    endpoint: String,
    cmd_tx: mpsc::Sender<PendingRpc>,
    event_tx: broadcast::Sender<IpcEvent>,
}

impl IpcClient {
    /// Connects to the default platform daemon endpoint
    /// (`\\.\pipe\s8guard-ipc-v1` on Windows).
    pub async fn connect_default() -> Result<Self, S8Error> {
        Self::connect(DEFAULT_IPC_ENDPOINT).await
    }

    /// Connects to an explicit IPC endpoint using [`DEFAULT_CONNECT_TIMEOUT`].
    pub async fn connect(endpoint: impl Into<String>) -> Result<Self, S8Error> {
        Self::connect_with_timeout(endpoint, DEFAULT_CONNECT_TIMEOUT).await
    }

    /// Connects to `endpoint`, retrying cleanly on transient `ERROR_PIPE_BUSY`
    /// conditions up to `timeout`.
    pub async fn connect_with_timeout(
        endpoint: impl Into<String>,
        timeout: Duration,
    ) -> Result<Self, S8Error> {
        let endpoint = endpoint.into();
        let stream = connect_transport(&endpoint, timeout).await?;
        Ok(Self::from_stream(endpoint, stream))
    }

    fn from_stream<S>(endpoint: String, stream: S) -> Self
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let (cmd_tx, cmd_rx) = mpsc::channel::<PendingRpc>(CLIENT_COMMAND_QUEUE_CAPACITY);
        let (event_tx, _) = broadcast::channel::<IpcEvent>(CLIENT_EVENT_CHANNEL_CAPACITY);

        let driver_events = event_tx.clone();
        tokio::spawn(run_client_io_driver(stream, cmd_rx, driver_events));

        Self {
            endpoint,
            cmd_tx,
            event_tx,
        }
    }

    /// Returns the IPC endpoint string this client is connected to.
    #[must_use]
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Subscribes to real-time push [`IpcEvent`] notifications from the daemon
    /// (`ScanProgress`, `ThreatDetected`, `ScanCompleted`, `ShieldAlert`,
    /// `UpdateStatus`).
    ///
    /// Call this *before* invoking [`Self::start_scan`] to guarantee no early
    /// scan events are missed.
    #[must_use]
    pub fn subscribe_events(&self) -> broadcast::Receiver<IpcEvent> {
        self.event_tx.subscribe()
    }

    /// Sends an [`IpcRequest`] and awaits the corresponding [`IpcResponse`]
    /// using [`DEFAULT_REQUEST_TIMEOUT`].
    pub async fn request(&self, req: IpcRequest) -> Result<IpcResponse, S8Error> {
        self.request_with_timeout(req, DEFAULT_REQUEST_TIMEOUT)
            .await
    }

    /// Sends an [`IpcRequest`] and awaits the corresponding [`IpcResponse`]
    /// within `timeout`.
    pub async fn request_with_timeout(
        &self,
        req: IpcRequest,
        timeout: Duration,
    ) -> Result<IpcResponse, S8Error> {
        let wire_line = req.to_ndjson_line()?;
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(PendingRpc {
                wire_line,
                reply_tx,
            })
            .await
            .map_err(|_| S8Error::Ipc("IPC client connection closed".to_string()))?;

        match tokio::time::timeout(timeout, reply_rx).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(S8Error::Ipc(
                "IPC connection closed before response arrived".to_string(),
            )),
            Err(_) => Err(S8Error::Ipc(format!(
                "IPC request timed out after {}s",
                timeout.as_secs()
            ))),
        }
    }

    /// Fetches the current [`DaemonStatus`].
    pub async fn get_status(&self) -> Result<DaemonStatus, S8Error> {
        match self.request(IpcRequest::GetStatus).await? {
            IpcResponse::Status(status) => Ok(status),
            IpcResponse::Error { message } => Err(S8Error::Ipc(message)),
            other => Err(unexpected_response("Status", &other)),
        }
    }

    /// Starts an asynchronous scan job and returns its `job_id`.
    pub async fn start_scan(
        &self,
        paths: Vec<PathBuf>,
        scan_type: ScanType,
    ) -> Result<Uuid, S8Error> {
        match self
            .request(IpcRequest::StartScan { paths, scan_type })
            .await?
        {
            IpcResponse::ScanStarted { job_id } => Ok(job_id),
            IpcResponse::Error { message } => Err(S8Error::Ipc(message)),
            other => Err(unexpected_response("ScanStarted", &other)),
        }
    }

    /// Requests cancellation of an in-flight scan job.
    pub async fn cancel_scan(&self, job_id: Uuid) -> Result<bool, S8Error> {
        match self.request(IpcRequest::CancelScan { job_id }).await? {
            IpcResponse::ScanCancelled { cancelled, .. } => Ok(cancelled),
            IpcResponse::Error { message } => Err(S8Error::Ipc(message)),
            other => Err(unexpected_response("ScanCancelled", &other)),
        }
    }

    /// Lists all entries currently held in the encrypted quarantine vault.
    pub async fn list_quarantine(&self) -> Result<Vec<QuarantineEntry>, S8Error> {
        match self.request(IpcRequest::ListQuarantine).await? {
            IpcResponse::QuarantineList { entries } => Ok(entries),
            IpcResponse::Error { message } => Err(S8Error::Ipc(message)),
            other => Err(unexpected_response("QuarantineList", &other)),
        }
    }

    /// Moves `path` into the encrypted quarantine vault.
    pub async fn quarantine_file(
        &self,
        path: PathBuf,
        threat_name: impl Into<String>,
    ) -> Result<QuarantineEntry, S8Error> {
        match self
            .request(IpcRequest::QuarantineFile {
                path,
                threat_name: threat_name.into(),
            })
            .await?
        {
            IpcResponse::Quarantined { entry } => Ok(entry),
            IpcResponse::Error { message } => Err(S8Error::Ipc(message)),
            other => Err(unexpected_response("Quarantined", &other)),
        }
    }

    /// Restores a quarantined entry by UUID and returns its restored path.
    pub async fn restore_quarantine(&self, id: Uuid) -> Result<PathBuf, S8Error> {
        match self.request(IpcRequest::RestoreQuarantine { id }).await? {
            IpcResponse::Restored { restored_path, .. } => Ok(restored_path),
            IpcResponse::Error { message } => Err(S8Error::Ipc(message)),
            other => Err(unexpected_response("Restored", &other)),
        }
    }

    /// Permanently deletes a quarantined entry by UUID.
    pub async fn delete_quarantine(&self, id: Uuid) -> Result<(), S8Error> {
        match self.request(IpcRequest::DeleteQuarantine { id }).await? {
            IpcResponse::Deleted { .. } => Ok(()),
            IpcResponse::Error { message } => Err(S8Error::Ipc(message)),
            other => Err(unexpected_response("Deleted", &other)),
        }
    }

    /// Triggers an immediate signature database update check & hot reload.
    pub async fn check_and_apply_updates(&self) -> Result<(bool, u64, String), S8Error> {
        match self.request(IpcRequest::CheckAndApplyUpdates).await? {
            IpcResponse::UpdateResult {
                updated,
                current_db_version,
                message,
            } => Ok((updated, current_db_version, message)),
            IpcResponse::Error { message } => Err(S8Error::Ipc(message)),
            other => Err(unexpected_response("UpdateResult", &other)),
        }
    }

    /// Imports, strictly verifies (Ed25519 + anti-rollback + SHA-256), and hot-reloads
    /// a signed signature bundle from an offline local directory (works even when `offline_mode == true`).
    pub async fn apply_offline_update(
        &self,
        bundle_dir: PathBuf,
    ) -> Result<(bool, u64, String), S8Error> {
        match self
            .request(IpcRequest::ApplyOfflineUpdate { bundle_dir })
            .await?
        {
            IpcResponse::UpdateResult {
                updated,
                current_db_version,
                message,
            } => Ok((updated, current_db_version, message)),
            IpcResponse::Error { message } => Err(S8Error::Ipc(message)),
            other => Err(unexpected_response("UpdateResult", &other)),
        }
    }

    /// Fetches the active daemon [`AppConfig`].
    pub async fn get_config(&self) -> Result<AppConfig, S8Error> {
        match self.request(IpcRequest::GetConfig).await? {
            IpcResponse::Config(cfg) => Ok(cfg),
            IpcResponse::Error { message } => Err(S8Error::Ipc(message)),
            other => Err(unexpected_response("Config", &other)),
        }
    }

    /// Validates, persists, and activates a new [`AppConfig`] on the daemon.
    pub async fn update_config(&self, config: AppConfig) -> Result<(), S8Error> {
        match self.request(IpcRequest::UpdateConfig { config }).await? {
            IpcResponse::Ack => Ok(()),
            IpcResponse::Error { message } => Err(S8Error::Ipc(message)),
            other => Err(unexpected_response("Ack", &other)),
        }
    }
}

fn unexpected_response(expected: &str, actual: &IpcResponse) -> S8Error {
    S8Error::Ipc(format!(
        "unexpected IPC response: expected {expected}, got {actual:?}"
    ))
}

#[cfg(windows)]
async fn connect_transport(
    endpoint: &str,
    timeout: Duration,
) -> Result<tokio::net::windows::named_pipe::NamedPipeClient, S8Error> {
    use tokio::net::windows::named_pipe::ClientOptions;

    // Win32 ERROR_PIPE_BUSY (231) and ERROR_FILE_NOT_FOUND (2) during brief startup race.
    const ERROR_FILE_NOT_FOUND: i32 = 2;
    const ERROR_PIPE_BUSY: i32 = 231;

    s8guard_pal_win::validate_local_pipe_name(endpoint)?;

    let deadline = Instant::now() + timeout;
    let mut backoff = Duration::from_millis(15);

    loop {
        match ClientOptions::new().open(endpoint) {
            Ok(client) => return Ok(client),
            Err(err)
                if matches!(
                    err.raw_os_error(),
                    Some(ERROR_PIPE_BUSY | ERROR_FILE_NOT_FOUND)
                ) && Instant::now() < deadline =>
            {
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_millis(100));
            }
            Err(err) => return Err(S8Error::Io(err)),
        }
    }
}

#[cfg(not(windows))]
async fn connect_transport(
    endpoint: &str,
    timeout: Duration,
) -> Result<tokio::net::UnixStream, S8Error> {
    let deadline = Instant::now() + timeout;
    let mut backoff = Duration::from_millis(15);

    loop {
        match tokio::net::UnixStream::connect(endpoint).await {
            Ok(stream) => return Ok(stream),
            Err(_) if Instant::now() < deadline => {
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_millis(100));
            }
            Err(err) => return Err(S8Error::Io(err)),
        }
    }
}

async fn run_client_io_driver<S>(
    stream: S,
    mut cmd_rx: mpsc::Receiver<PendingRpc>,
    event_tx: broadcast::Sender<IpcEvent>,
) where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = BufReader::new(read_half);
    let mut scratch = Vec::new();
    let mut waiters: VecDeque<oneshot::Sender<Result<IpcResponse, S8Error>>> = VecDeque::new();

    let disconnect_reason: String = loop {
        tokio::select! {
            maybe_cmd = cmd_rx.recv() => {
                match maybe_cmd {
                    Some(cmd) => {
                        if let Err(err) = write_half.write_all(cmd.wire_line.as_bytes()).await {
                            let _ = cmd.reply_tx.send(Err(S8Error::Io(err)));
                            break "IPC write failed".to_string();
                        }
                        if let Err(err) = write_half.flush().await {
                            let _ = cmd.reply_tx.send(Err(S8Error::Io(err)));
                            break "IPC flush failed".to_string();
                        }
                        waiters.push_back(cmd.reply_tx);
                    }
                    None => {
                        break "IPC client dropped".to_string();
                    }
                }
            }
            read_res = read_bounded_ndjson_line(&mut reader, &mut scratch) => {
                match read_res {
                    Ok(ReadLineOutcome::Eof) => {
                        break "daemon closed IPC connection".to_string();
                    }
                    Ok(ReadLineOutcome::Oversized) => {
                        break "daemon sent oversized IPC frame (>1MB)".to_string();
                    }
                    Ok(ReadLineOutcome::Line(line)) => {
                        match ServerMessage::from_ndjson_line(&line) {
                            Ok(ServerMessage::Event(ev)) => {
                                let _ = event_tx.send(ev);
                            }
                            Ok(ServerMessage::Response(resp)) => {
                                if let Some(tx) = waiters.pop_front() {
                                    let _ = tx.send(Ok(resp));
                                }
                            }
                            Err(err) => {
                                if let Some(tx) = waiters.pop_front() {
                                    let _ = tx.send(Err(err));
                                }
                            }
                        }
                    }
                    Err(err) => {
                        break format!("IPC read error: {err}");
                    }
                }
            }
        }
    };

    while let Some(tx) = waiters.pop_front() {
        let _ = tx.send(Err(S8Error::Ipc(disconnect_reason.clone())));
    }
}
