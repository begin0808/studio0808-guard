// SPDX-License-Identifier: MPL-2.0
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::todo)
)]

//! Studio0808 Guard (`s8guard-daemon`) background security service entry point.
//!
//! Supports two runtime modes (`FC-07` Section 2.1):
//! - `--console`: Foreground interactive/development mode with structured
//!   `tracing` logs and `Ctrl+C` graceful shutdown.
//! - `--service`: Windows Service mode integrated with the Service Control
//!   Manager (`SCM`) via `s8guard-pal-win` (handling `Start`, `Stop`,
//!   `Shutdown`, and `Interrogate`).

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;
use s8guard_daemon::{
    cleanup_canaries_in_data_dir, resolve_default_data_dir, DaemonOptions, RunningDaemon,
    DEFAULT_IPC_ENDPOINT, DEFAULT_UPDATE_CHECK_INTERVAL,
};
use s8guard_types::S8Error;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

#[cfg(windows)]
const DEFAULT_SERVICE_NAME: &str = s8guard_pal_win::DEFAULT_WINDOWS_SERVICE_NAME;
#[cfg(not(windows))]
const DEFAULT_SERVICE_NAME: &str = "S8GuardDaemon";

/// Studio0808 Guard background security daemon (`s8guard-daemon`).
#[derive(Debug, Parser)]
#[command(
    name = "s8guard-daemon",
    version,
    about = "Studio0808 Guard background security daemon (console & Windows Service modes)"
)]
struct DaemonCli {
    /// Run in foreground console mode with structured tracing logs and Ctrl+C graceful shutdown.
    #[arg(long, conflicts_with = "service")]
    console: bool,

    /// Run as a managed Windows Service under the Service Control Manager (SCM).
    #[arg(long, conflicts_with = "console")]
    service: bool,

    /// Remove every ransomware canary decoy recorded under the data directory
    /// (or, without `--data-dir`, under both the service and console default
    /// data directories) and exit. Intended for the uninstaller (FC-12).
    #[arg(long, conflicts_with_all = ["console", "service"])]
    cleanup_canaries: bool,

    /// Override base data directory (also reads `S8GUARD_DATA_DIR` environment variable).
    #[arg(long)]
    data_dir: Option<PathBuf>,

    /// Override local IPC endpoint (Windows Named Pipe or Unix Domain Socket).
    #[arg(long, default_value = DEFAULT_IPC_ENDPOINT)]
    pipe_name: String,

    /// Windows Service name registered with SCM (only used with `--service`).
    #[arg(long, default_value = DEFAULT_SERVICE_NAME)]
    service_name: String,

    /// Background automatic signature update check interval in seconds (default 6 hours).
    #[arg(long, default_value_t = DEFAULT_UPDATE_CHECK_INTERVAL.as_secs())]
    update_interval_secs: u64,

    /// Default log filter level when `RUST_LOG` is not set (error|warn|info|debug|trace).
    #[arg(long, default_value = "info")]
    log_level: String,
}

fn main() -> ExitCode {
    let cli = DaemonCli::parse();
    init_tracing(&cli.log_level);

    if cli.cleanup_canaries {
        return run_canary_cleanup(&cli);
    }

    if cli.service {
        match run_service_mode(cli) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                error!(error = %err, "s8guard-daemon service mode exited with error");
                ExitCode::FAILURE
            }
        }
    } else {
        if !cli.console {
            info!("no mode flag specified; defaulting to --console foreground mode");
        }
        match run_console_mode(cli) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                error!(error = %err, "s8guard-daemon console mode exited with error");
                ExitCode::FAILURE
            }
        }
    }
}

fn run_canary_cleanup(cli: &DaemonCli) -> ExitCode {
    let dirs = match &cli.data_dir {
        Some(dir) => vec![dir.clone()],
        None => vec![
            resolve_default_data_dir(None, true),
            resolve_default_data_dir(None, false),
        ],
    };
    let mut failed = false;
    for dir in dirs {
        match cleanup_canaries_in_data_dir(&dir) {
            Ok(removed) => {
                info!(data_dir = %dir.display(), removed, "canary decoy cleanup completed")
            }
            Err(err) => {
                error!(data_dir = %dir.display(), error = %err, "canary decoy cleanup failed");
                failed = true;
            }
        }
    }
    if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

fn init_tracing(default_level: &str) {
    let env_filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(format!("s8guard_daemon={default_level},info")));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_target(true)
        .try_init();
}

fn build_options(cli: &DaemonCli, service_mode: bool) -> DaemonOptions {
    let data_dir = resolve_default_data_dir(cli.data_dir.clone(), service_mode);
    let mut opts = DaemonOptions::new(data_dir);
    opts.ipc_endpoint = cli.pipe_name.clone();
    opts.update_check_interval = Duration::from_secs(cli.update_interval_secs.max(1));
    opts
}

fn run_console_mode(cli: DaemonCli) -> Result<(), S8Error> {
    let options = build_options(&cli, false);
    let runtime = build_tokio_runtime()?;

    runtime.block_on(async move {
        info!(
            version = env!("CARGO_PKG_VERSION"),
            endpoint = %options.ipc_endpoint,
            data_dir = %options.data_dir.display(),
            "starting s8guard-daemon in foreground --console mode"
        );

        let daemon = RunningDaemon::start(options).await?;
        wait_for_console_shutdown().await;
        info!("shutdown signal received in console mode; draining active jobs");
        daemon.shutdown().await;
        Ok(())
    })
}

async fn wait_for_console_shutdown() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};

        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            res = tokio::signal::ctrl_c() => {
                if let Err(err) = res {
                    warn!(error = %err, "failed to listen for Ctrl+C signal");
                }
            }
            _ = async {
                if let Some(ref mut s) = sigterm {
                    let _ = s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }

    #[cfg(not(unix))]
    {
        if let Err(err) = tokio::signal::ctrl_c().await {
            warn!(error = %err, "failed to listen for Ctrl+C signal");
        }
    }
}

#[cfg(windows)]
fn run_service_mode(cli: DaemonCli) -> Result<(), S8Error> {
    let service_name = cli.service_name.clone();
    let options = build_options(&cli, true);

    info!(
        version = env!("CARGO_PKG_VERSION"),
        service_name = %service_name,
        endpoint = %options.ipc_endpoint,
        data_dir = %options.data_dir.display(),
        "connecting s8guard-daemon to Windows Service Control Manager"
    );

    s8guard_pal_win::run_windows_service(&service_name, move |_args, reporter, stop_rx| {
        let runtime = match build_tokio_runtime() {
            Ok(rt) => rt,
            Err(err) => {
                error!(error = %err, "failed to create Tokio runtime in Windows Service mode");
                return 1;
            }
        };

        runtime.block_on(async move {
            let daemon = match RunningDaemon::start(options).await {
                Ok(d) => d,
                Err(err) => {
                    error!(error = %err, "failed to start s8guard-daemon in Windows Service mode");
                    return 1;
                }
            };

            if let Err(err) = reporter.set_running() {
                error!(error = %err, "failed to report SERVICE_RUNNING to SCM");
                daemon.shutdown().await;
                return 1;
            }
            info!("Windows Service transitioned to SERVICE_RUNNING");

            let shutdown_tx = daemon.shutdown_sender();
            let stop_reporter = reporter.clone();
            let scm_bridge = std::thread::spawn(move || {
                match stop_rx.recv() {
                    Ok(ev) => {
                        info!(event = ?ev, "received Windows SCM lifecycle control event");
                    }
                    Err(_) => {
                        warn!("Windows SCM control channel closed unexpectedly");
                    }
                }
                let _ = stop_reporter.set_stop_pending(Duration::from_secs(15));
                let _ = shutdown_tx.send(true);
            });

            daemon.wait_for_exit().await;
            let _ = scm_bridge.join();
            info!("Windows Service stopped cleanly");
            0
        })
    })
}

#[cfg(not(windows))]
fn run_service_mode(_cli: DaemonCli) -> Result<(), S8Error> {
    Err(S8Error::Platform(
        "--service (Windows Service Control Manager) is only supported on Windows".to_string(),
    ))
}

fn build_tokio_runtime() -> Result<tokio::runtime::Runtime, S8Error> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("s8guard-daemon")
        .build()
        .map_err(|err| S8Error::Engine(format!("failed to build Tokio runtime: {err}")))
}
