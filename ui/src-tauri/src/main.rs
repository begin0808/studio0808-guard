// SPDX-License-Identifier: MPL-2.0
#![forbid(unsafe_code)]
// Hide the extra console window in release builds on Windows.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() -> std::process::ExitCode {
    s8guard_ui_lib::run()
}
