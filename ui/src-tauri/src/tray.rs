// SPDX-License-Identifier: MPL-2.0

//! System tray (notification area) integration: closing the main window hides
//! it to the tray instead of quitting, the tray icon dynamically reflects the
//! live protection state (green/blue/red/gray), and native Windows Toast
//! notifications alert the user on background scan/USB/threat events.

use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use tauri::image::Image;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{App, AppHandle, Emitter, Manager};

/// Frontend event carrying a tray quick action (`"quick-scan"` / `"check-update"`).
pub const EVENT_TRAY_ACTION: &str = "s8guard://tray-action";

const TRAY_ID: &str = "s8guard-tray";
const MENU_OPEN: &str = "s8guard-open";
const MENU_QUICK_SCAN: &str = "s8guard-quick-scan";
const MENU_CHECK_UPDATE: &str = "s8guard-check-update";
const MENU_PAUSE_15M: &str = "s8guard-pause-15m";
const MENU_PAUSE_60M: &str = "s8guard-pause-60m";
const MENU_RESUME_REALTIME: &str = "s8guard-resume-realtime";
const MENU_TOGGLE_DND: &str = "s8guard-toggle-dnd";
const MENU_QUIT: &str = "s8guard-quit";

/// Visual protection state displayed by the system tray shield icon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TrayVisualState {
    /// Connected to daemon, shields healthy, no active threats (Green).
    Protected = 0,
    /// Active manual, scheduled, or USB scan in progress (Blue).
    Scanning = 1,
    /// Threat or shield alert detected (Red).
    Threat = 2,
    /// Background daemon unreachable (Gray).
    Disconnected = 3,
    /// Real-time shield temporarily paused by user (Amber, `v1.7.0`).
    Paused = 4,
}

static LAST_TRAY_STATE: AtomicU8 = AtomicU8::new(u8::MAX);
static DND_FULLSCREEN_ENABLED: AtomicBool = AtomicBool::new(true);
static HOST_FULLSCREEN_BUSY: AtomicBool = AtomicBool::new(false);

/// Updates whether fullscreen Do-Not-Disturb is enabled in user settings.
pub fn update_dnd_enabled(enabled: bool) {
    DND_FULLSCREEN_ENABLED.store(enabled, Ordering::Release);
}

/// Updates the latest daemon-reported fullscreen activity state.
pub fn update_fullscreen_busy(busy: bool) {
    HOST_FULLSCREEN_BUSY.store(busy, Ordering::Release);
}

/// Shows, un-minimises and focuses the main window.
pub fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

/// Returns `true` when the main window is currently visible to the user.
#[must_use]
pub fn is_main_window_visible(app: &AppHandle) -> bool {
    app.get_webview_window("main")
        .and_then(|w| w.is_visible().ok())
        .unwrap_or(false)
}

/// Updates the system tray shield color and tooltip when the visual state changes.
pub fn set_tray_state(app: &AppHandle, state: TrayVisualState) {
    let raw = state as u8;
    if LAST_TRAY_STATE.swap(raw, Ordering::AcqRel) == raw {
        return;
    }
    let Some(tray) = app.tray_by_id(TRAY_ID) else {
        return;
    };
    let rgba = render_tray_shield_rgba(state);
    let _ = tray.set_icon(Some(Image::new_owned(rgba, 32, 32)));
    let tooltip = match state {
        TrayVisualState::Protected => "Studio0808 Guard — 防護運作中",
        TrayVisualState::Scanning => "Studio0808 Guard — 正在掃描中...",
        TrayVisualState::Threat => "Studio0808 Guard — 偵測到威脅，請立即查看",
        TrayVisualState::Disconnected => "Studio0808 Guard — 正在連線至背景防護服務",
        TrayVisualState::Paused => "Studio0808 Guard — 即時防護暫停中（將於到期後自動恢復）",
    };
    let _ = tray.set_tooltip(Some(tooltip));
}

/// Displays a native Windows Action Center Toast notification asynchronously
/// without blocking the Tokio runtime or opening a console window.
///
/// When `urgent == false`, suppresses the Toast if fullscreen Do-Not-Disturb is
/// enabled and the host is currently running a fullscreen game or presentation.
/// Urgent malware/ransomware alerts always notify.
///
/// Security: `title` and `body` are sanitized and passed strictly through child
/// environment variables (never interpolated into PowerShell source code) and
/// XML-escaped before constructing the Toast payload.
pub fn show_native_notification(title: &str, body: &str, urgent: bool) {
    if !urgent
        && DND_FULLSCREEN_ENABLED.load(Ordering::Acquire)
        && HOST_FULLSCREEN_BUSY.load(Ordering::Acquire)
    {
        return;
    }
    let safe_title = sanitize_toast_text(title, 120);
    let safe_body = sanitize_toast_text(body, 240);
    if safe_title.is_empty() && safe_body.is_empty() {
        return;
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const TOAST_SCRIPT: &str = concat!(
            "$ErrorActionPreference='SilentlyContinue';",
            "[Windows.UI.Notifications.ToastNotificationManager,Windows.UI.Notifications,ContentType=WindowsRuntime]|Out-Null;",
            "[Windows.Data.Xml.Dom.XmlDocument,Windows.Data.Xml.Dom.XmlDocument,ContentType=WindowsRuntime]|Out-Null;",
            "$t=[System.Security.SecurityElement]::Escape($env:S8_TOAST_TITLE);",
            "$b=[System.Security.SecurityElement]::Escape($env:S8_TOAST_BODY);",
            "$xml=\"<toast><visual><binding template='ToastGeneric'><text>$t</text><text>$b</text></binding></visual></toast>\";",
            "$doc=New-Object Windows.Data.Xml.Dom.XmlDocument;",
            "$doc.LoadXml($xml);",
            "$toast=[Windows.UI.Notifications.ToastNotification]::new($doc);",
            "$appId='{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\WindowsPowerShell\\v1.0\\powershell.exe';",
            "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($appId).Show($toast);"
        );

        let _ = std::thread::Builder::new()
            .name("s8-toast".to_string())
            .spawn(move || {
                let _ = std::process::Command::new("powershell.exe")
                    .args([
                        "-NoProfile",
                        "-NonInteractive",
                        "-WindowStyle",
                        "Hidden",
                        "-Command",
                        TOAST_SCRIPT,
                    ])
                    .env("S8_TOAST_TITLE", safe_title)
                    .env("S8_TOAST_BODY", safe_body)
                    .creation_flags(CREATE_NO_WINDOW)
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status();
            });
    }

    #[cfg(not(windows))]
    {
        let _ = (safe_title, safe_body);
    }
}

/// Strips control characters and caps Unicode scalar count for safe notification display.
#[must_use]
pub(crate) fn sanitize_toast_text(input: &str, max_chars: usize) -> String {
    input
        .trim()
        .chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Generates a crisp 32x32 RGBA shield icon in pure Rust for the given state.
#[must_use]
pub(crate) fn render_tray_shield_rgba(state: TrayVisualState) -> Vec<u8> {
    const SIZE: usize = 32;
    let mut buf = vec![0u8; SIZE * SIZE * 4];

    let (fill, border): ([u8; 4], [u8; 4]) = match state {
        TrayVisualState::Protected => ([46, 125, 50, 255], [27, 94, 32, 255]),
        TrayVisualState::Scanning => ([25, 118, 210, 255], [13, 71, 161, 255]),
        TrayVisualState::Threat => ([211, 47, 47, 255], [140, 20, 20, 255]),
        TrayVisualState::Disconnected => ([117, 117, 117, 255], [66, 66, 66, 255]),
        TrayVisualState::Paused => ([217, 119, 6, 255], [146, 64, 14, 255]),
    };
    let glyph: [u8; 4] = [255, 255, 255, 255];

    for y in 0..SIZE {
        for x in 0..SIZE {
            let inside = point_in_shield(x as f32 + 0.5, y as f32 + 0.5, 0.0);
            if !inside {
                continue;
            }
            let inner = point_in_shield(x as f32 + 0.5, y as f32 + 0.5, 2.0);
            let mut px = if inner { fill } else { border };

            if inner && point_in_glyph(state, x, y) {
                px = glyph;
            }

            let idx = (y * SIZE + x) * 4;
            if let Some(slot) = buf.get_mut(idx..idx + 4) {
                slot.copy_from_slice(&px);
            }
        }
    }
    buf
}

fn point_in_shield(x: f32, y: f32, inset: f32) -> bool {
    let top = 2.0 + inset;
    let bottom = 30.0 - inset;
    if y < top || y > bottom {
        return false;
    }
    let dx = (x - 16.0).abs();
    let half_width = if y < 15.0 {
        let t = ((y - top) / 3.0).clamp(0.0, 1.0);
        (10.5 + 1.5 * t - inset).max(0.0)
    } else {
        let t = ((y - 15.0) / (bottom - 15.0).max(1.0)).clamp(0.0, 1.0);
        // Smooth tapered shield bottom curve.
        (12.0 - inset).max(0.0) * (1.0 - t * t)
    };
    dx <= half_width
}

fn point_in_glyph(state: TrayVisualState, x: usize, y: usize) -> bool {
    match state {
        TrayVisualState::Protected => {
            // Checkmark: (10,16) -> (14,20) -> (22,11)
            let on_left = (10..=14).contains(&x) && {
                let target_y = 16 + (x - 10);
                y.abs_diff(target_y) <= 1
            };
            let on_right = (14..=22).contains(&x) && {
                let target_y = 20usize.saturating_sub(((x - 14) * 9) / 8);
                y.abs_diff(target_y) <= 1
            };
            on_left || on_right
        }
        TrayVisualState::Scanning => {
            // Circular radar ring centered at (16, 15.5)
            let dx = x as f32 + 0.5 - 16.0;
            let dy = y as f32 + 0.5 - 15.5;
            let r = (dx * dx + dy * dy).sqrt();
            (4.0..=6.2).contains(&r) && !(dx > 1.5 && dy < -1.5)
        }
        TrayVisualState::Threat => {
            // Exclamation mark '!'
            let bar = (15..=16).contains(&x) && (8..=17).contains(&y);
            let dot = (15..=16).contains(&x) && (20..=22).contains(&y);
            bar || dot
        }
        TrayVisualState::Disconnected => {
            // Horizontal dash '-'
            (11..=20).contains(&x) && (14..=16).contains(&y)
        }
        TrayVisualState::Paused => {
            // Two vertical pause bars '||'
            let left = (11..=13).contains(&x) && (9..=21).contains(&y);
            let right = (18..=20).contains(&x) && (9..=21).contains(&y);
            left || right
        }
    }
}

/// Installs the tray icon and its context menu.
pub fn install(app: &App) -> tauri::Result<()> {
    let handle = app.handle();
    let open = MenuItem::with_id(
        handle,
        MENU_OPEN,
        "開啟 Studio0808 Guard",
        true,
        None::<&str>,
    )?;
    let quick = MenuItem::with_id(
        handle,
        MENU_QUICK_SCAN,
        "立即電腦健檢（快速掃描）",
        true,
        None::<&str>,
    )?;
    let update = MenuItem::with_id(
        handle,
        MENU_CHECK_UPDATE,
        "檢查病毒碼更新",
        true,
        None::<&str>,
    )?;
    let pause15 = MenuItem::with_id(
        handle,
        MENU_PAUSE_15M,
        "暫停即時防護 15 分鐘",
        true,
        None::<&str>,
    )?;
    let pause60 = MenuItem::with_id(
        handle,
        MENU_PAUSE_60M,
        "暫停即時防護 1 小時",
        true,
        None::<&str>,
    )?;
    let resume = MenuItem::with_id(
        handle,
        MENU_RESUME_REALTIME,
        "立即恢復即時防護",
        true,
        None::<&str>,
    )?;
    let toggle_dnd = MenuItem::with_id(
        handle,
        MENU_TOGGLE_DND,
        "切換全螢幕勿擾模式",
        true,
        None::<&str>,
    )?;
    let quit = MenuItem::with_id(handle, MENU_QUIT, "完全退出", true, None::<&str>)?;
    let sep_a = PredefinedMenuItem::separator(handle)?;
    let sep_b = PredefinedMenuItem::separator(handle)?;
    let sep_c = PredefinedMenuItem::separator(handle)?;
    let menu = Menu::with_items(
        handle,
        &[
            &open,
            &sep_a,
            &quick,
            &update,
            &sep_b,
            &pause15,
            &pause60,
            &resume,
            &toggle_dnd,
            &sep_c,
            &quit,
        ],
    )?;

    let initial_icon = Image::new_owned(
        render_tray_shield_rgba(TrayVisualState::Disconnected),
        32,
        32,
    );
    LAST_TRAY_STATE.store(TrayVisualState::Disconnected as u8, Ordering::Release);

    let builder = TrayIconBuilder::with_id(TRAY_ID)
        .tooltip("Studio0808 Guard — 正在連線至背景防護服務")
        .icon(initial_icon)
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            MENU_OPEN => show_main_window(app),
            MENU_QUICK_SCAN => {
                show_main_window(app);
                let _ = app.emit(EVENT_TRAY_ACTION, "quick-scan");
            }
            MENU_CHECK_UPDATE => {
                show_main_window(app);
                let _ = app.emit(EVENT_TRAY_ACTION, "check-update");
            }
            MENU_PAUSE_15M => {
                let _ = app.emit(EVENT_TRAY_ACTION, "pause-15m");
            }
            MENU_PAUSE_60M => {
                let _ = app.emit(EVENT_TRAY_ACTION, "pause-60m");
            }
            MENU_RESUME_REALTIME => {
                let _ = app.emit(EVENT_TRAY_ACTION, "resume-realtime");
            }
            MENU_TOGGLE_DND => {
                let _ = app.emit(EVENT_TRAY_ACTION, "toggle-dnd");
            }
            MENU_QUIT => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main_window(tray.app_handle());
            }
        });

    builder.build(app)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tray_shield_renders_distinct_rgba_buffers_for_all_states() {
        let protected = render_tray_shield_rgba(TrayVisualState::Protected);
        let scanning = render_tray_shield_rgba(TrayVisualState::Scanning);
        let threat = render_tray_shield_rgba(TrayVisualState::Threat);
        let disconnected = render_tray_shield_rgba(TrayVisualState::Disconnected);
        let paused = render_tray_shield_rgba(TrayVisualState::Paused);

        for buf in [&protected, &scanning, &threat, &disconnected, &paused] {
            assert_eq!(buf.len(), 32 * 32 * 4);
            assert!(buf.iter().any(|&b| b > 0));
        }
        assert_ne!(protected, scanning);
        assert_ne!(protected, threat);
        assert_ne!(protected, disconnected);
        assert_ne!(protected, paused);
        assert_ne!(scanning, threat);
    }

    #[test]
    fn sanitize_toast_text_strips_controls_and_truncates() {
        let raw = "  Hello\r\n<script>&\"'World\0!  ";
        let sanitized = sanitize_toast_text(raw, 12);
        assert_eq!(sanitized, "Hello<script");
        assert!(!sanitized.chars().any(char::is_control));
    }
}
