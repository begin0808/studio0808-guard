// SPDX-License-Identifier: MPL-2.0

//! System tray (notification area) integration: closing the main window hides
//! it to the tray instead of quitting, and the tray menu offers quick actions.

use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{App, AppHandle, Emitter, Manager};

/// Frontend event carrying a tray quick action (`"quick-scan"` / `"check-update"`).
pub const EVENT_TRAY_ACTION: &str = "s8guard://tray-action";

const MENU_OPEN: &str = "s8guard-open";
const MENU_QUICK_SCAN: &str = "s8guard-quick-scan";
const MENU_CHECK_UPDATE: &str = "s8guard-check-update";
const MENU_QUIT: &str = "s8guard-quit";

/// Shows, un-minimises and focuses the main window.
pub fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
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
    let quit = MenuItem::with_id(handle, MENU_QUIT, "完全退出", true, None::<&str>)?;
    let sep_a = PredefinedMenuItem::separator(handle)?;
    let sep_b = PredefinedMenuItem::separator(handle)?;
    let menu = Menu::with_items(handle, &[&open, &sep_a, &quick, &update, &sep_b, &quit])?;

    let mut builder = TrayIconBuilder::with_id("s8guard-tray")
        .tooltip("Studio0808 Guard")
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

    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }
    builder.build(app)?;
    Ok(())
}
