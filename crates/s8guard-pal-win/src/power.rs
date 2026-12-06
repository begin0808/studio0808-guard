// SPDX-License-Identifier: MPL-2.0

//! Windows host power & fullscreen Do-Not-Disturb environment queries (`v1.6.0`).
//!
//! Uses `GetSystemPowerStatus` (battery vs. AC power) and
//! `SHQueryUserNotificationState` (fullscreen Direct3D game / presentation mode)
//! so background scheduled scans and non-urgent notifications politely defer
//! without ever suppressing urgent malware or ransomware alerts.

use windows_sys::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
use windows_sys::Win32::UI::Shell::{
    SHQueryUserNotificationState, QUNS_BUSY, QUNS_PRESENTATION_MODE, QUNS_RUNNING_D3D_FULL_SCREEN,
};

/// Snapshot of host battery and fullscreen activity state.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HostEnvironmentState {
    /// `true` only when the machine is confirmed running on battery (`ACLineStatus == 0`).
    pub on_battery: bool,
    /// `true` when the user is in a fullscreen game, video, or presentation mode.
    pub fullscreen_busy: bool,
}

/// Queries the current Windows AC/battery state and fullscreen notification state.
/// Any Win32 query failure degrades safely to `false` (never blocks protection).
#[must_use]
pub fn query_host_environment() -> HostEnvironmentState {
    let on_battery = {
        let mut status: SYSTEM_POWER_STATUS = SYSTEM_POWER_STATUS {
            ACLineStatus: 255,
            BatteryFlag: 255,
            BatteryLifePercent: 255,
            SystemStatusFlag: 0,
            BatteryLifeTime: u32::MAX,
            BatteryFullLifeTime: u32::MAX,
        };
        // SAFETY: `status` is a valid mutable `SYSTEM_POWER_STATUS` out-parameter.
        let ok = unsafe { GetSystemPowerStatus(&mut status) };
        ok != 0 && status.ACLineStatus == 0
    };

    let fullscreen_busy = {
        let mut state: i32 = 0;
        // SAFETY: `state` is a valid mutable `QUERY_USER_NOTIFICATION_STATE` (`i32`) out-parameter.
        let hr = unsafe { SHQueryUserNotificationState(&mut state) };
        hr == 0
            && (state == QUNS_BUSY
                || state == QUNS_RUNNING_D3D_FULL_SCREEN
                || state == QUNS_PRESENTATION_MODE)
    };

    HostEnvironmentState {
        on_battery,
        fullscreen_busy,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_host_environment_never_panics() {
        let _env = query_host_environment();
    }
}
