// SPDX-License-Identifier: MPL-2.0

//! Removable USB drive auto-scan shield (`v1.3.0`).
//!
//! Monitors mounted Windows removable drives (`DRIVE_REMOVABLE`) using pure
//! user-mode polling (`s8guard_pal_win::list_removable_drives`). Whenever a
//! newly inserted USB drive appears, this shield immediately performs a bounded
//! high-priority scan of the drive — scanning `autorun.inf`, shortcut lures,
//! scripts and executables first — and broadcasts `IpcEvent::ShieldAlert` and
//! `IpcEvent::ThreatDetected` events (plus optional auto-quarantine for
//! Critical hits).

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use s8guard_types::{IpcEvent, ScanVerdict, ThreatSeverity};
use tracing::{debug, info, warn};
use walkdir::WalkDir;

use super::{ShieldContext, USB_SHIELD};

/// Default interval between removable-drive polls.
pub const DEFAULT_USB_POLL_INTERVAL: Duration = Duration::from_secs(2);
/// Maximum directory depth traversed during automatic USB insertion scans.
const USB_MAX_SCAN_DEPTH: usize = 4;
/// Maximum number of files scanned per automatic USB insertion (prevents huge
/// external media from saturating background I/O; users can always run a full
/// custom scan on the drive).
const USB_MAX_AUTO_SCAN_FILES: usize = 500;

/// Extensions prioritized at the front of an automatic USB scan because USB
/// worms typically drop root-level autorun files, shortcuts, scripts or EXEs.
const USB_PRIORITY_EXTENSIONS: &[&str] = &[
    "inf", "lnk", "vbs", "vbe", "js", "jse", "wsf", "hta", "bat", "cmd", "ps1", "exe", "dll",
    "scr", "pif", "com", "msi",
];

pub(crate) struct UsbShield {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl UsbShield {
    pub(crate) fn start(ctx: &ShieldContext, poll_interval: Duration) -> Result<Self, String> {
        Self::start_with_lister(
            ctx,
            poll_interval,
            Box::new(s8guard_pal_win::list_removable_drives),
        )
    }

    pub(crate) fn start_with_lister(
        ctx: &ShieldContext,
        poll_interval: Duration,
        lister: Box<dyn Fn() -> Vec<PathBuf> + Send + 'static>,
    ) -> Result<Self, String> {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let ctx_bg = ctx.clone();

        let handle = thread::Builder::new()
            .name("s8guard-usb-shield".to_string())
            .spawn(move || {
                run_usb_loop(ctx_bg, stop_bg, poll_interval, lister);
            })
            .map_err(|err| format!("failed to spawn usb shield thread: {err}"))?;

        Ok(Self {
            stop,
            handle: Some(handle),
        })
    }

    pub(crate) fn stop(mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn normalize_drive(path: &Path) -> String {
    path.to_string_lossy().to_ascii_uppercase()
}

fn run_usb_loop(
    ctx: ShieldContext,
    stop: Arc<AtomicBool>,
    poll_interval: Duration,
    lister: Box<dyn Fn() -> Vec<PathBuf> + Send + 'static>,
) {
    // Baseline: drives already plugged in before the daemon started do not
    // trigger a surprise scan on boot.
    let mut known: HashSet<String> = lister().iter().map(|p| normalize_drive(p)).collect();
    debug!(initial_drives = ?known, "usb shield initialized baseline removable drives");

    let sleep_step = Duration::from_millis(200);
    while !stop.load(Ordering::Acquire) {
        let mut waited = Duration::ZERO;
        while waited < poll_interval && !stop.load(Ordering::Acquire) {
            let chunk = (poll_interval - waited).min(sleep_step);
            thread::sleep(chunk);
            waited += chunk;
        }
        if stop.load(Ordering::Acquire) {
            break;
        }

        let current = lister();
        let current_keys: HashSet<String> = current.iter().map(|p| normalize_drive(p)).collect();

        for drive in &current {
            let key = normalize_drive(drive);
            if !known.contains(&key) {
                info!(drive = %drive.display(), "newly inserted removable drive detected; starting automatic USB scan");
                scan_inserted_drive(&ctx, drive, &stop);
            }
        }

        // Update known set so unplugging and re-plugging the same drive later
        // triggers a fresh automatic scan.
        known = current_keys;
    }
}

fn is_priority_usb_file(path: &Path) -> bool {
    if path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("autorun.inf"))
    {
        return true;
    }
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            USB_PRIORITY_EXTENSIONS
                .iter()
                .any(|p| ext.eq_ignore_ascii_case(p))
        })
}

fn collect_usb_candidates(drive: &Path) -> Vec<PathBuf> {
    let mut priority = Vec::new();
    let mut others = Vec::new();

    for entry in WalkDir::new(drive)
        .max_depth(USB_MAX_SCAN_DEPTH)
        .follow_links(false)
        .into_iter()
        .filter_map(Result::ok)
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.into_path();
        if is_priority_usb_file(&path) {
            priority.push(path);
        } else if others.len() < USB_MAX_AUTO_SCAN_FILES {
            others.push(path);
        }
        if priority.len() >= USB_MAX_AUTO_SCAN_FILES {
            break;
        }
    }

    priority.extend(others);
    priority.truncate(USB_MAX_AUTO_SCAN_FILES);
    priority
}

fn scan_inserted_drive(ctx: &ShieldContext, drive: &Path, stop: &AtomicBool) {
    ctx.alert(USB_SHIELD, drive, None, "usb_inserted_scanning".to_string());

    let candidates = collect_usb_candidates(drive);
    let auto_quarantine = ctx
        .config_snapshot()
        .is_some_and(|cfg| cfg.auto_quarantine_critical);

    let mut scanned = 0u64;
    let mut threats = 0u64;

    for path in candidates {
        if stop.load(Ordering::Acquire) {
            break;
        }
        scanned += 1;
        let report = ctx.scan_engine.scan_file(&path);
        match &report.verdict {
            ScanVerdict::Malicious {
                threat_name,
                severity,
                ..
            } => {
                threats += 1;
                let mut action = format!("usb_threat_detected:{threat_name}");
                if auto_quarantine && *severity == ThreatSeverity::Critical {
                    match ctx.quarantine.quarantine_file(
                        ctx.pal.as_ref(),
                        &path,
                        threat_name,
                        *severity,
                    ) {
                        Ok(_) => action = format!("usb_threat_quarantined:{threat_name}"),
                        Err(err) => warn!(
                            path = %path.display(),
                            error = %err,
                            "USB auto-quarantine failed"
                        ),
                    }
                }
                ctx.publish(IpcEvent::ThreatDetected {
                    job_id: None,
                    report: report.clone(),
                });
                ctx.alert(USB_SHIELD, &path, None, action);
            }
            ScanVerdict::Suspicious { threat_name, .. } => {
                threats += 1;
                ctx.publish(IpcEvent::ThreatDetected {
                    job_id: None,
                    report: report.clone(),
                });
                ctx.alert(
                    USB_SHIELD,
                    &path,
                    None,
                    format!("usb_suspicious_detected:{threat_name}"),
                );
            }
            _ => {}
        }
    }

    let summary = if threats > 0 {
        format!("usb_scan_threats:{threats}:{scanned}")
    } else {
        format!("usb_scan_clean:{scanned}")
    };
    info!(drive = %drive.display(), scanned, threats, "automatic USB insertion scan completed");
    ctx.alert(USB_SHIELD, drive, None, summary);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::{Mutex, RwLock};

    use s8guard_core::{QuarantineVault, ScanEngine};
    use s8guard_pal_win::WindowsPlatform;
    use s8guard_types::AppConfig;
    use tokio::sync::broadcast;

    use crate::shields::FrozenProcessRegistry;

    #[test]
    fn newly_inserted_usb_drive_is_automatically_scanned_and_emits_alerts() {
        let dir = tempfile::tempdir().expect("tempdir");
        let usb_root = dir.path().join("mock_usb");
        fs::create_dir_all(&usb_root).expect("create mock usb dir");

        // Plant a classic malicious autorun.inf matching S8C_USB_Autorun_Suspicious_Launch
        // (assembled at runtime cleanly) and a benign document.
        let autorun_path = usb_root.join("autorun.inf");
        fs::write(
            &autorun_path,
            "[autorun]\r\nopen=wscript.exe hidden_payload.vbs\r\n",
        )
        .expect("write autorun");
        fs::write(usb_root.join("notes.txt"), "hello world").expect("write notes");

        let data_dir = dir.path().join("data");
        let q_dir = data_dir.join("quarantine");
        let s_dir = data_dir.join("shields");
        fs::create_dir_all(&q_dir).expect("q_dir");
        fs::create_dir_all(&s_dir).expect("s_dir");

        let pal: Arc<dyn s8guard_pal::PlatformSecurity> = Arc::new(WindowsPlatform::new());
        let vault = Arc::new(QuarantineVault::open(&q_dir).expect("vault"));

        // Compile curated USB autorun rule into the test engine.
        let usb_rule = fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("..")
                .join("..")
                .join("rules")
                .join("core")
                .join("40_usb_autorun_lures.yar"),
        )
        .expect("read usb yara rule");
        let yara =
            Arc::new(s8guard_core::YaraEngine::from_source("usb.yar", &usb_rule).expect("yara"));
        let hash_store =
            Arc::new(s8guard_core::SignatureHashStore::open_in_memory().expect("hash_store"));
        let snapshot = s8guard_core::EngineSnapshot::new(hash_store, yara, AppConfig::default())
            .expect("snapshot");
        let engine = Arc::new(ScanEngine::new(Arc::clone(&pal), snapshot).expect("engine"));

        let (tx, mut rx) = broadcast::channel(64);
        let ctx = ShieldContext {
            scan_engine: engine,
            quarantine: vault,
            pal,
            event_tx: tx,
            config: Arc::new(RwLock::new(AppConfig::default())),
            data_dir,
            state_dir: s_dir,
            frozen: Arc::new(FrozenProcessRegistry::default()),
        };

        let drives: Arc<Mutex<Vec<PathBuf>>> = Arc::new(Mutex::new(Vec::new()));
        let drives_reader = Arc::clone(&drives);
        let shield = UsbShield::start_with_lister(
            &ctx,
            Duration::from_millis(50),
            Box::new(move || drives_reader.lock().map(|g| g.clone()).unwrap_or_default()),
        )
        .expect("start usb shield");

        // Simulate inserting the USB drive after startup baseline.
        thread::sleep(Duration::from_millis(80));
        drives.lock().expect("lock").push(usb_root.clone());

        let mut saw_start = false;
        let mut saw_threat = false;
        let mut saw_summary = false;
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < deadline && !(saw_start && saw_threat && saw_summary) {
            match rx.try_recv() {
                Ok(IpcEvent::ShieldAlert {
                    shield_type,
                    action_taken,
                    ..
                }) if shield_type == USB_SHIELD => {
                    if action_taken == "usb_inserted_scanning" {
                        saw_start = true;
                    } else if action_taken.starts_with("usb_scan_threats:") {
                        saw_summary = true;
                    }
                }
                Ok(IpcEvent::ThreatDetected { report, .. }) => {
                    if report.path == autorun_path {
                        saw_threat = true;
                    }
                }
                _ => thread::sleep(Duration::from_millis(25)),
            }
        }

        shield.stop();
        assert!(saw_start, "expected usb_inserted_scanning alert");
        assert!(
            saw_threat,
            "expected ThreatDetected on malicious autorun.inf"
        );
        assert!(saw_summary, "expected usb_scan_threats summary alert");
    }
}
