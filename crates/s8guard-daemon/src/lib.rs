// SPDX-License-Identifier: MPL-2.0
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::todo)
)]

//! Studio0808 Guard (`s8guard-daemon`) background security service library.
//!
//! Integrates `s8guard-core` (4-stage scan funnel + ChaCha20-Poly1305 encrypted
//! quarantine vault), `s8guard-updater` (Ed25519 verified atomic hot reload),
//! and `s8guard-pal-win` (anti-junction PAL + SDDL/DACL Named Pipe security)
//! into an async `tokio` service with:
//! - Hardened Windows Named Pipe IPC (`PIPE_REJECT_REMOTE_CLIENTS` + protected DACL).
//! - Strict 1 MiB NDJSON frame limit (`AsyncReadExt::take(1_048_577)`).
//! - Concurrent scan job management, cancellation, and graceful shutdown draining.
//! - Periodic automatic signature update scheduler (respecting `offline_mode`).
//! - Reusable, engine-free [`ipc_client::IpcClient`] ready for `FC-08` Tauri UI.
//! - `FC-09` real-time shields ([`shields`]): hot-folder watcher with 300 ms
//!   debouncing and the ransomware canary trap with process freezing, started
//!   and stopped live from `AppConfig` and reported in `DaemonStatus`.

pub mod config_store;
pub mod ipc_client;
pub mod ipc_protocol;
pub mod jobs;
pub mod server;
pub mod shields;
pub mod state;

pub use config_store::{
    cleanup_stale_updater_generations, load_or_init_config, resolve_default_data_dir,
    save_config_atomic, DaemonPaths, CONFIG_FILENAME, MAX_CONFIG_FILE_BYTES,
};
pub use ipc_client::{IpcClient, DEFAULT_CONNECT_TIMEOUT, DEFAULT_REQUEST_TIMEOUT};
pub use ipc_protocol::{
    read_bounded_ndjson_line, ReadLineOutcome, ServerMessage, DEFAULT_IPC_ENDPOINT,
};
pub use jobs::{resolve_scan_targets, ScanJobManager, MAX_CONCURRENT_SCAN_JOBS};
pub use server::RunningDaemon;
pub use shields::{
    cleanup_canaries_in_data_dir, BehaviorStatsSnapshot, CanaryStatsSnapshot, FrozenProcess,
    HotFolderStatsSnapshot, ShieldManager, ShieldOptions, ShieldSettings, ShieldStatus,
    TerminationOutcome, BEHAVIOR_SHIELD, CANARY_SHIELD, HOT_FOLDER_SHIELD,
};
pub use state::{
    DaemonOptions, DaemonState, DeferredScanLaunch, DispatchOutcome, PeerIdentity,
    DEFAULT_SHUTDOWN_DRAIN_TIMEOUT, DEFAULT_UPDATE_CHECK_INTERVAL, EVENT_BROADCAST_CAPACITY,
};
