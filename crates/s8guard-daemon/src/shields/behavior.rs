// SPDX-License-Identifier: MPL-2.0

//! FC-10 Windows process & command-line behavior shield runtime.
//!
//! Zero `unsafe` code: delegates all Win32 process enumeration, command-line
//! inspection, and PID-reuse-pinned suspension to `s8guard-pal-win`, and
//! delegates all behavioral rule matching & UTF-16LE Base64 deobfuscation to
//! `s8guard-core::behavior_rules`.
//!
//! Reuses FC-09's hard protection policy ([`super::canary::decide_response`]),
//! [`super::FrozenProcessRegistry`], and `IpcEvent::ShieldAlert` broadcast bus.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use chrono::Utc;
use s8guard_core::{
    evaluate_process_spawn, format_alert_summary, ProcessSpawnEvent, MAX_ALERT_SUMMARY_BYTES,
};
use s8guard_pal_win::{ObservedProcessSpawn, ProcessIdentity, ProcessMonitor, WindowsPlatform};
use s8guard_types::S8Error;
use tracing::{debug, info, warn};

use super::canary::{decide_response, ResponseDecision};
use super::{BehaviorStats, FrozenProcess, ShieldContext, BEHAVIOR_SHIELD};

/// Default polling interval for user-mode process creation monitoring.
pub(crate) const DEFAULT_BEHAVIOR_POLL_INTERVAL: Duration = Duration::from_millis(150);

/// Sleep granularity while waiting for the next poll tick so shutdown stays snappy.
const STOP_CHECK_SLICE: Duration = Duration::from_millis(25);

/// Minimum allowed poll interval to prevent busy-spinning.
const MIN_POLL_INTERVAL: Duration = Duration::from_millis(20);

/// Running Windows process & command-line behavior shield.
pub(crate) struct BehaviorShield {
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl BehaviorShield {
    /// Captures the initial process baseline synchronously (so spawns right
    /// after `start()` returns are never missed) and launches the background
    /// monitor thread.
    pub(crate) fn start(
        ctx: &ShieldContext,
        poll_interval: Duration,
        auto_suspend_override: Option<bool>,
        settings_auto_suspend: bool,
        stats: Arc<BehaviorStats>,
    ) -> Result<Self, S8Error> {
        let monitor = ProcessMonitor::new()?;
        info!(
            privilege_mode = ?monitor.privilege_mode(),
            baseline_processes = monitor.tracked_process_count(),
            poll_ms = poll_interval.as_millis(),
            "process & command-line behavior shield initialized"
        );

        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let coordinator = BehaviorCoordinator {
            ctx: ctx.clone(),
            platform: WindowsPlatform::new(),
            monitor,
            poll_interval: poll_interval.max(MIN_POLL_INTERVAL),
            auto_suspend_override,
            settings_auto_suspend,
            stats,
        };

        let worker = thread::Builder::new()
            .name("s8g-behavior-monitor".to_string())
            .spawn(move || coordinator.run(&worker_stop))
            .map_err(|err| {
                S8Error::Platform(format!("cannot spawn behavior shield thread: {err}"))
            })?;

        Ok(Self {
            stop,
            worker: Some(worker),
        })
    }

    /// Signals the background monitor thread to exit and waits for it.
    pub(crate) fn stop(mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.worker.take() {
            if handle.join().is_err() {
                warn!("behavior shield thread panicked during shutdown");
            }
        }
    }
}

struct BehaviorCoordinator {
    ctx: ShieldContext,
    platform: WindowsPlatform,
    monitor: ProcessMonitor,
    poll_interval: Duration,
    auto_suspend_override: Option<bool>,
    settings_auto_suspend: bool,
    stats: Arc<BehaviorStats>,
}

impl BehaviorCoordinator {
    fn run(mut self, stop: &AtomicBool) {
        let mut consecutive_errors: u32 = 0;

        while !stop.load(Ordering::Acquire) {
            let tick_started = Instant::now();

            match self.monitor.poll_new_processes() {
                Ok(spawns) => {
                    consecutive_errors = 0;
                    self.stats.polls_completed.fetch_add(1, Ordering::Relaxed);
                    for spawn in spawns {
                        if stop.load(Ordering::Acquire) {
                            break;
                        }
                        self.handle_spawn(spawn);
                    }
                }
                Err(err) => {
                    consecutive_errors = consecutive_errors.saturating_add(1);
                    // Avoid log flooding if an OS transient error persists.
                    if consecutive_errors == 1 || consecutive_errors.is_multiple_of(50) {
                        warn!(
                            error = %err,
                            consecutive_errors,
                            "behavior shield process poll failed"
                        );
                    }
                }
            }

            let elapsed = tick_started.elapsed();
            let mut remaining = self.poll_interval.saturating_sub(elapsed);
            while !remaining.is_zero() && !stop.load(Ordering::Acquire) {
                let slice = remaining.min(STOP_CHECK_SLICE);
                thread::sleep(slice);
                remaining = remaining.saturating_sub(slice);
            }
        }
    }

    fn handle_spawn(&self, spawn: ObservedProcessSpawn) {
        self.stats
            .processes_inspected
            .fetch_add(1, Ordering::Relaxed);

        // Never evaluate or act on our own daemon PID.
        if spawn.pid == std::process::id() {
            return;
        }

        let event = ProcessSpawnEvent {
            pid: spawn.pid,
            ppid: spawn.ppid,
            parent_name: spawn.parent_name.clone(),
            image_path: spawn.image_path.to_string_lossy().into_owned(),
            command_line: spawn.command_line.clone(),
            user: spawn.user.clone(),
        };

        let eval = evaluate_process_spawn(&event);
        if eval.decoded_command.is_some() {
            self.stats.decoded_commands.fetch_add(1, Ordering::Relaxed);
        }
        if eval.is_clean() {
            return;
        }

        self.stats.alerts_raised.fetch_add(1, Ordering::Relaxed);

        let should_suspend = eval.has_critical() && self.auto_suspend_enabled();
        if !should_suspend {
            self.stats.alert_only.fetch_add(1, Ordering::Relaxed);
            let summary =
                format_alert_summary("ALERT_ONLY", &event, &eval, MAX_ALERT_SUMMARY_BYTES);
            warn!(
                pid = spawn.pid,
                ppid = spawn.ppid,
                image = %spawn.image_name,
                summary = %summary,
                "BEHAVIOR SHIELD ALERT"
            );
            self.ctx
                .alert(BEHAVIOR_SHIELD, &spawn.image_path, Some(spawn.pid), summary);
            return;
        }

        let identity = ProcessIdentity {
            pid: spawn.pid,
            image_path: spawn.image_path.clone(),
            image_name: spawn.image_name.clone(),
            creation_time: spawn.creation_time,
        };

        match decide_response(&identity) {
            ResponseDecision::AlertOnly(reason) => {
                self.stats.alert_only.fetch_add(1, Ordering::Relaxed);
                let prefix = format!("ALERT_ONLY (protected: {reason})");
                let summary = format_alert_summary(&prefix, &event, &eval, MAX_ALERT_SUMMARY_BYTES);
                warn!(
                    pid = spawn.pid,
                    image = %spawn.image_name,
                    %reason,
                    "behavior shield matched protected process; alert only"
                );
                self.ctx
                    .alert(BEHAVIOR_SHIELD, &spawn.image_path, Some(spawn.pid), summary);
            }
            ResponseDecision::Freeze => {
                if self.ctx.frozen.contains(spawn.pid) {
                    debug!(
                        pid = spawn.pid,
                        "process already frozen; skipping duplicate"
                    );
                    return;
                }
                match self
                    .platform
                    .suspend_process_verified(spawn.pid, Some(spawn.creation_time))
                {
                    Ok(()) => {
                        self.stats.processes_frozen.fetch_add(1, Ordering::Relaxed);
                        self.ctx.frozen.insert(FrozenProcess {
                            pid: spawn.pid,
                            image_path: spawn.image_path.clone(),
                            image_name: spawn.image_name.clone(),
                            creation_time: spawn.creation_time,
                            canary_path: spawn.image_path.clone(),
                            frozen_at: Utc::now(),
                        });
                        let summary = format_alert_summary(
                            "SUSPENDED",
                            &event,
                            &eval,
                            MAX_ALERT_SUMMARY_BYTES,
                        );
                        warn!(
                            pid = spawn.pid,
                            image = %spawn.image_path.display(),
                            summary = %summary,
                            "BEHAVIOR SHIELD FROZE CRITICAL PROCESS"
                        );
                        self.ctx.alert(
                            BEHAVIOR_SHIELD,
                            &spawn.image_path,
                            Some(spawn.pid),
                            summary,
                        );
                    }
                    Err(err) => {
                        self.stats.alert_only.fetch_add(1, Ordering::Relaxed);
                        let prefix = format!("FREEZE_FAILED ({err})");
                        let summary =
                            format_alert_summary(&prefix, &event, &eval, MAX_ALERT_SUMMARY_BYTES);
                        warn!(
                            pid = spawn.pid,
                            image = %spawn.image_name,
                            error = %err,
                            "behavior shield failed to suspend critical process"
                        );
                        self.ctx.alert(
                            BEHAVIOR_SHIELD,
                            &spawn.image_path,
                            Some(spawn.pid),
                            summary,
                        );
                    }
                }
            }
        }
    }

    fn auto_suspend_enabled(&self) -> bool {
        self.auto_suspend_override.unwrap_or_else(|| {
            self.settings_auto_suspend
                || self
                    .ctx
                    .config_snapshot()
                    .is_some_and(|cfg| cfg.auto_quarantine_critical)
        })
    }
}
