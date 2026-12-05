// SPDX-License-Identifier: MPL-2.0

//! Lightweight, engine-free NDJSON IPC client for `s8guard-daemon`.
//!
//! This is a deliberately small re-implementation of the wire protocol defined
//! by `crates/s8guard-daemon/src/ipc_protocol.rs` and `ipc_client.rs` (`FC-07`)
//! so that the unprivileged Tauri UI executable links **only** against
//! `s8guard-types` + `tokio` and never pulls in `s8guard-core`, `yara-x`,
//! `rusqlite` or `s8guard-pal-win` (ARCHITECTURE.md §2, L3 `ui/src-tauri`).
//!
//! Wire format (identical to the daemon):
//! - Client → daemon: one [`IpcRequest`] per `\n`-terminated JSON line.
//! - Daemon → client: either an [`IpcResponse`] (FIFO-matched to requests) or a
//!   push [`IpcEvent`]; both enums have disjoint serde tags so an `untagged`
//!   wrapper decodes them without ambiguity.
//! - Every frame in both directions is hard-capped at `MAX_IPC_MESSAGE_BYTES`
//!   (1 MiB) using `AsyncReadExt::take` *before* any buffering or JSON parsing.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use s8guard_types::{
    decode_ndjson, IpcEvent, IpcRequest, IpcResponse, S8Error, MAX_IPC_MESSAGE_BYTES,
};
use serde::Deserialize;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::sync::{broadcast, mpsc, oneshot, watch};

/// Default daemon endpoint (`ARCHITECTURE.md` §7).
#[cfg(windows)]
pub const DEFAULT_IPC_ENDPOINT: &str = r"\\.\pipe\s8guard-ipc-v1";

/// Default daemon endpoint on non-Windows development hosts (`0600` socket).
#[cfg(not(windows))]
pub const DEFAULT_IPC_ENDPOINT: &str = "/tmp/s8guard-ipc-v1.sock";

/// Capacity of the client-side push event broadcast channel.
const EVENT_CHANNEL_CAPACITY: usize = 512;
/// Capacity of the outbound request queue.
const COMMAND_QUEUE_CAPACITY: usize = 64;
/// Shrink per-connection scratch buffers above this size after each frame.
const SCRATCH_SHRINK_THRESHOLD: usize = 64 * 1024;

/// A single NDJSON frame received from the daemon.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
pub enum ServerMessage {
    Response(IpcResponse),
    Event(IpcEvent),
}

/// Outcome of reading one bounded NDJSON frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadLineOutcome {
    Line(String),
    Oversized,
    Eof,
}

/// Reads one `\n`-delimited frame without ever buffering more than
/// `MAX_IPC_MESSAGE_BYTES + 1` bytes (anti-OOM, Red Line 3).
pub async fn read_bounded_ndjson_line<R>(
    reader: &mut R,
    scratch: &mut Vec<u8>,
) -> Result<ReadLineOutcome, S8Error>
where
    R: AsyncBufRead + Unpin,
{
    scratch.clear();
    if scratch.capacity() > SCRATCH_SHRINK_THRESHOLD {
        scratch.shrink_to(0);
    }

    let limit = (MAX_IPC_MESSAGE_BYTES as u64).saturating_add(1);
    let bytes_read = reader
        .take(limit)
        .read_until(b'\n', scratch)
        .await
        .map_err(S8Error::Io)?;

    if bytes_read == 0 {
        return Ok(ReadLineOutcome::Eof);
    }
    if scratch.len() > MAX_IPC_MESSAGE_BYTES {
        scratch.clear();
        scratch.shrink_to(0);
        return Ok(ReadLineOutcome::Oversized);
    }

    let text = std::str::from_utf8(scratch)
        .map_err(|err| S8Error::Ipc(format!("IPC frame is not valid UTF-8: {err}")))?
        .to_owned();
    Ok(ReadLineOutcome::Line(text))
}

/// Validates that `pipe_name` is a *local* named pipe path (`\\.\pipe\<name>`),
/// mirroring `s8guard_pal_win::validate_local_pipe_name` so the UI can never be
/// pointed at a remote SMB host (`\\evil\pipe\...`) that would leak NTLM creds.
pub fn validate_local_pipe_name(pipe_name: &str) -> Result<(), S8Error> {
    const PREFIX: &str = r"\\.\pipe\";
    let Some(head) = pipe_name.get(..PREFIX.len()) else {
        return Err(S8Error::Ipc(format!(
            "invalid local named pipe path: '{pipe_name}'"
        )));
    };
    if !head.eq_ignore_ascii_case(PREFIX) {
        return Err(S8Error::Ipc(format!(
            "named pipe must start with '{PREFIX}': '{pipe_name}'"
        )));
    }
    let tail = pipe_name.get(PREFIX.len()..).unwrap_or_default();
    if tail.is_empty()
        || tail.len() > 200
        || tail.contains(['\0', '\\', '/'])
        || tail.contains("..")
    {
        return Err(S8Error::Ipc(format!(
            "invalid named pipe identifier: '{pipe_name}'"
        )));
    }
    Ok(())
}

struct PendingRpc {
    wire_line: String,
    reply_tx: oneshot::Sender<Result<IpcResponse, S8Error>>,
}

/// Cloneable async client bound to a single daemon connection.
#[derive(Clone)]
pub struct IpcClient {
    cmd_tx: mpsc::Sender<PendingRpc>,
    event_tx: broadcast::Sender<IpcEvent>,
    closed_rx: watch::Receiver<bool>,
}

impl IpcClient {
    /// Connects to `endpoint`, retrying transient `ERROR_PIPE_BUSY` /
    /// not-yet-created conditions until `timeout` elapses.
    pub async fn connect(endpoint: &str, timeout: Duration) -> Result<Self, S8Error> {
        let stream = connect_transport(endpoint, timeout).await?;
        Ok(Self::from_stream(stream))
    }

    fn from_stream<S>(stream: S) -> Self
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let (cmd_tx, cmd_rx) = mpsc::channel::<PendingRpc>(COMMAND_QUEUE_CAPACITY);
        let (event_tx, _) = broadcast::channel::<IpcEvent>(EVENT_CHANNEL_CAPACITY);
        let (closed_tx, closed_rx) = watch::channel(false);
        tokio::spawn(run_io_driver(stream, cmd_rx, event_tx.clone(), closed_tx));
        Self {
            cmd_tx,
            event_tx,
            closed_rx,
        }
    }

    /// Subscribes to daemon push events on this connection.
    #[must_use]
    pub fn subscribe_events(&self) -> broadcast::Receiver<IpcEvent> {
        self.event_tx.subscribe()
    }

    /// Returns a watch receiver that flips to `true` once the connection dies.
    #[must_use]
    pub fn closed_watch(&self) -> watch::Receiver<bool> {
        self.closed_rx.clone()
    }

    /// `true` once the underlying I/O driver has terminated.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        *self.closed_rx.borrow() || self.cmd_tx.is_closed()
    }

    /// Sends `req` and awaits its FIFO-matched response within `timeout`.
    pub async fn request(
        &self,
        req: &IpcRequest,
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
            .map_err(|_| S8Error::Ipc("IPC connection closed".to_string()))?;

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
}

#[cfg(windows)]
async fn connect_transport(
    endpoint: &str,
    timeout: Duration,
) -> Result<tokio::net::windows::named_pipe::NamedPipeClient, S8Error> {
    use tokio::net::windows::named_pipe::ClientOptions;

    const ERROR_FILE_NOT_FOUND: i32 = 2;
    const ERROR_PIPE_BUSY: i32 = 231;

    validate_local_pipe_name(endpoint)?;

    let deadline = Instant::now() + timeout;
    let mut backoff = Duration::from_millis(15);
    loop {
        // `ClientOptions` opens with SECURITY_IDENTIFICATION by default, so the
        // daemon can identify (never impersonate) the UI user.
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

async fn run_io_driver<S>(
    stream: S,
    mut cmd_rx: mpsc::Receiver<PendingRpc>,
    event_tx: broadcast::Sender<IpcEvent>,
    closed_tx: watch::Sender<bool>,
) where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = BufReader::new(read_half);
    let mut scratch = Vec::new();
    // Timed-out callers drop their receiver but their slot stays queued so the
    // FIFO request/response pairing can never drift out of alignment.
    let mut waiters: VecDeque<oneshot::Sender<Result<IpcResponse, S8Error>>> = VecDeque::new();

    let reason: String = loop {
        tokio::select! {
            maybe_cmd = cmd_rx.recv() => {
                let Some(cmd) = maybe_cmd else {
                    break "IPC client dropped".to_string();
                };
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
            read_res = read_bounded_ndjson_line(&mut reader, &mut scratch) => {
                match read_res {
                    Ok(ReadLineOutcome::Eof) => break "daemon closed IPC connection".to_string(),
                    Ok(ReadLineOutcome::Oversized) => {
                        break "daemon sent oversized IPC frame (>1MB)".to_string();
                    }
                    Ok(ReadLineOutcome::Line(line)) => {
                        match decode_ndjson::<ServerMessage>(&line) {
                            Ok(ServerMessage::Event(ev)) => {
                                let _ = event_tx.send(ev);
                            }
                            Ok(ServerMessage::Response(resp)) => {
                                if let Some(tx) = waiters.pop_front() {
                                    let _ = tx.send(Ok(resp));
                                }
                            }
                            Err(err) => {
                                // A frame we cannot decode is a protocol violation;
                                // fail the oldest waiter rather than mis-pairing.
                                if let Some(tx) = waiters.pop_front() {
                                    let _ = tx.send(Err(err));
                                }
                            }
                        }
                    }
                    Err(err) => break format!("IPC read error: {err}"),
                }
            }
        }
    };

    while let Some(tx) = waiters.pop_front() {
        let _ = tx.send(Err(S8Error::Ipc(reason.clone())));
    }
    let _ = closed_tx.send(true);
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use s8guard_types::ScanType;
    use tokio::io::duplex;
    use uuid::Uuid;

    use super::*;

    #[test]
    fn local_pipe_validation_rejects_remote_and_traversal() {
        assert!(validate_local_pipe_name(r"\\.\pipe\s8guard-ipc-v1").is_ok());
        assert!(validate_local_pipe_name(r"\\.\PIPE\s8guard-ipc-v1").is_ok());
        assert!(validate_local_pipe_name(r"\\evil-host\pipe\s8guard-ipc-v1").is_err());
        assert!(validate_local_pipe_name(r"\\.\pipe\").is_err());
        assert!(validate_local_pipe_name(r"\\.\pipe\a\b").is_err());
        assert!(validate_local_pipe_name(r"\\.\pipe\..").is_err());
        assert!(validate_local_pipe_name("short").is_err());
    }

    #[test]
    fn server_message_decodes_responses_and_events() {
        let id = Uuid::new_v4();
        let resp = IpcResponse::ScanStarted { job_id: id };
        let wire = resp.to_ndjson_line().unwrap_or_default();
        assert_eq!(
            decode_ndjson::<ServerMessage>(&wire).ok(),
            Some(ServerMessage::Response(resp))
        );

        let ack = IpcResponse::Ack.to_ndjson_line().unwrap_or_default();
        assert_eq!(
            decode_ndjson::<ServerMessage>(&ack).ok(),
            Some(ServerMessage::Response(IpcResponse::Ack))
        );

        let ev = IpcEvent::ScanProgress {
            job_id: id,
            scanned_files: 3,
            threats_found: 0,
            current_path: PathBuf::from(r"C:\Users\demo\Downloads\a.txt"),
        };
        let wire = ev.to_ndjson_line().unwrap_or_default();
        assert_eq!(
            decode_ndjson::<ServerMessage>(&wire).ok(),
            Some(ServerMessage::Event(ev))
        );
    }

    #[tokio::test]
    async fn bounded_reader_rejects_oversized_frames() {
        let mut huge = vec![b'A'; MAX_IPC_MESSAGE_BYTES + 4096];
        huge.push(b'\n');
        let mut reader = tokio::io::BufReader::new(huge.as_slice());
        let mut scratch = Vec::new();
        let outcome = read_bounded_ndjson_line(&mut reader, &mut scratch).await;
        assert!(matches!(outcome, Ok(ReadLineOutcome::Oversized)));
        assert!(scratch.is_empty());
    }

    /// End-to-end over an in-memory duplex pipe: a fake daemon pushes an event
    /// *before* answering, and the client must route the event to subscribers
    /// and the response to the pending request.
    #[tokio::test]
    async fn client_routes_events_and_fifo_responses() {
        let (client_side, server_side) = duplex(64 * 1024);
        let client = IpcClient::from_stream(client_side);
        let mut events = client.subscribe_events();

        let job_id = Uuid::new_v4();
        let server = tokio::spawn(async move {
            let (rd, mut wr) = tokio::io::split(server_side);
            let mut reader = tokio::io::BufReader::new(rd);
            let mut scratch = Vec::new();
            let first = read_bounded_ndjson_line(&mut reader, &mut scratch).await;
            let Ok(ReadLineOutcome::Line(line)) = first else {
                return false;
            };
            let Ok(req) = IpcRequest::from_ndjson_line(&line) else {
                return false;
            };
            if !matches!(
                req,
                IpcRequest::StartScan {
                    scan_type: ScanType::Quick,
                    ..
                }
            ) {
                return false;
            }
            let ev = IpcEvent::UpdateStatus {
                in_progress: false,
                current_db_version: 1,
                latest_db_version: None,
                message: "hello".to_string(),
            };
            let ev_wire = ev.to_ndjson_line().unwrap_or_default();
            let resp_wire = IpcResponse::ScanStarted { job_id }
                .to_ndjson_line()
                .unwrap_or_default();
            wr.write_all(ev_wire.as_bytes()).await.is_ok()
                && wr.write_all(resp_wire.as_bytes()).await.is_ok()
                && wr.flush().await.is_ok()
        });

        let resp = client
            .request(
                &IpcRequest::StartScan {
                    paths: vec![],
                    scan_type: ScanType::Quick,
                },
                Duration::from_secs(5),
            )
            .await;
        assert!(matches!(resp, Ok(IpcResponse::ScanStarted { job_id: j }) if j == job_id));
        assert!(matches!(
            events.recv().await,
            Ok(IpcEvent::UpdateStatus {
                current_db_version: 1,
                ..
            })
        ));
        assert!(matches!(server.await, Ok(true)));
    }

    #[tokio::test]
    async fn client_reports_closed_when_daemon_hangs_up() {
        let (client_side, server_side) = duplex(1024);
        let client = IpcClient::from_stream(client_side);
        let mut closed = client.closed_watch();
        drop(server_side);
        let _ = tokio::time::timeout(Duration::from_secs(5), closed.wait_for(|c| *c)).await;
        assert!(client.is_closed());
        let res = client
            .request(&IpcRequest::GetStatus, Duration::from_secs(1))
            .await;
        assert!(res.is_err());
    }
}
