// SPDX-License-Identifier: MPL-2.0

//! Structured error type returned from every Tauri command to the frontend.
//!
//! Serialized as `{ "kind": "...", "message": "..." }` so the UI can branch on
//! `kind` (e.g. show the "start daemon" banner for `DaemonUnavailable`).

use s8guard_types::S8Error;
use serde::Serialize;

#[derive(Debug, thiserror::Error, Serialize)]
#[serde(tag = "kind", content = "message")]
pub enum UiError {
    /// No `s8guard-daemon` is listening on the local IPC endpoint.
    #[error("s8guard-daemon is not reachable: {0}")]
    DaemonUnavailable(String),
    /// The daemon answered with `IpcResponse::Error`.
    #[error("daemon rejected the request: {0}")]
    Daemon(String),
    /// Unexpected/garbled response or transport failure mid-request.
    #[error("IPC protocol error: {0}")]
    Protocol(String),
    /// The frontend supplied an argument that failed bridge-side validation.
    #[error("invalid input: {0}")]
    InvalidInput(String),
    /// Starting the background `s8guard-daemon --console` process failed.
    #[error("failed to launch daemon: {0}")]
    Launch(String),
}

impl From<S8Error> for UiError {
    fn from(err: S8Error) -> Self {
        match err {
            S8Error::InvalidConfig(msg) => Self::InvalidInput(msg),
            other => Self::Protocol(other.to_string()),
        }
    }
}

pub type UiResult<T> = Result<T, UiError>;
