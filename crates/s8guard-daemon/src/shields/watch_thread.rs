// SPDX-License-Identifier: MPL-2.0

//! Dedicated watcher threads around `s8guard_pal_win::DirectoryWatcher`.
//!
//! Each watched directory gets one thread that *arms* its kernel read before
//! [`spawn_watchers`] returns (so no change between "shield started" and the
//! first `ReadDirectoryChangesW` is lost), then forwards change batches to a
//! single coordinator over an `mpsc` channel and exits promptly once the
//! shared stop flag is raised.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use s8guard_pal_win::{DirChange, DirectoryWatcher, WatchBatch};
use tracing::warn;

/// How long a watcher waits for kernel notifications before re-checking stop.
pub(crate) const WATCH_POLL: Duration = Duration::from_millis(200);

/// Time allowed for a watcher thread to arm its first kernel read.
const ARM_TIMEOUT: Duration = Duration::from_secs(3);

/// Consecutive kernel errors after which a watcher gives up (e.g. the
/// directory was deleted).
const MAX_CONSECUTIVE_ERRORS: u32 = 3;

/// Message from a watcher thread to its coordinator.
#[derive(Debug)]
pub(crate) enum WatchMsg {
    /// One change in a watched directory.
    Change { change: DirChange },
    /// The kernel buffer overflowed for `root`.
    Overflow { root: usize },
    /// The watcher for `root` stopped because of repeated errors.
    Failed { root: usize, error: String },
}

/// A watcher thread that armed successfully.
pub(crate) struct ArmedWatcher {
    /// Normalised root reported by the watcher.
    pub(crate) root: PathBuf,
    /// Thread handle.
    pub(crate) handle: JoinHandle<()>,
}

fn forward(batch: WatchBatch, index: usize, tx: &Sender<WatchMsg>) -> bool {
    match batch {
        WatchBatch::Changes(changes) => {
            for change in changes {
                if tx.send(WatchMsg::Change { change }).is_err() {
                    return false;
                }
            }
            true
        }
        WatchBatch::Overflow => tx.send(WatchMsg::Overflow { root: index }).is_ok(),
        WatchBatch::Timeout => true,
    }
}

/// Spawns one thread per watcher and waits until each has armed its first
/// kernel read. Watchers that fail to spawn or arm are dropped with a warning.
pub(crate) fn spawn_watchers(
    watchers: Vec<DirectoryWatcher>,
    label: &str,
    tx: &Sender<WatchMsg>,
    stop: &Arc<AtomicBool>,
) -> Vec<ArmedWatcher> {
    let mut armed = Vec::new();
    for (index, mut watcher) in watchers.into_iter().enumerate() {
        let root = watcher.root().to_path_buf();
        let (ready_tx, ready_rx) = mpsc::channel::<Result<(), String>>();
        let thread_tx = tx.clone();
        let thread_stop = Arc::clone(stop);
        let spawned = thread::Builder::new()
            .name(format!("s8g-{label}-watch-{index}"))
            .spawn(move || {
                // Arm on this thread: outstanding I/O is tied to its issuer.
                match watcher.next_batch(Duration::ZERO) {
                    Ok(first) => {
                        let _ = ready_tx.send(Ok(()));
                        if !forward(first, index, &thread_tx) {
                            return;
                        }
                    }
                    Err(err) => {
                        let _ = ready_tx.send(Err(err.to_string()));
                        return;
                    }
                }
                let mut errors = 0u32;
                while !thread_stop.load(Ordering::Acquire) {
                    match watcher.next_batch(WATCH_POLL) {
                        Ok(batch) => {
                            errors = 0;
                            if !forward(batch, index, &thread_tx) {
                                return;
                            }
                        }
                        Err(err) => {
                            errors += 1;
                            if errors >= MAX_CONSECUTIVE_ERRORS {
                                let _ = thread_tx.send(WatchMsg::Failed {
                                    root: index,
                                    error: err.to_string(),
                                });
                                return;
                            }
                            thread::sleep(WATCH_POLL);
                        }
                    }
                }
                // `watcher` drops here: pending kernel read cancelled and awaited.
            });
        let handle = match spawned {
            Ok(h) => h,
            Err(err) => {
                warn!(root = %root.display(), error = %err, "failed to spawn directory watcher thread");
                continue;
            }
        };
        match ready_rx.recv_timeout(ARM_TIMEOUT) {
            Ok(Ok(())) => armed.push(ArmedWatcher { root, handle }),
            Ok(Err(err)) => {
                warn!(root = %root.display(), error = %err, "directory watcher failed to arm");
                let _ = handle.join();
            }
            Err(_) => {
                warn!(root = %root.display(), "directory watcher did not arm in time");
                // Still keep the handle so it is joined on stop.
                armed.push(ArmedWatcher { root, handle });
            }
        }
    }
    armed
}
