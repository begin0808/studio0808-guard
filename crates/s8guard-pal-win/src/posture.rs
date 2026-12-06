// SPDX-License-Identifier: MPL-2.0

//! Read-only Windows host security posture assessor (`v1.8.0`).
//!
//! Inspects 6 high-impact OS hardening controls via `KEY_READ` Win32 Registry APIs
//! (zero shell execution, zero privilege elevation required):
//! 1. UAC (User Account Control) — 15 pts
//! 2. Windows Firewall (Standard & Public profiles) — 20 pts
//! 3. Windows Defender Real-Time Protection — 15 pts
//! 4. Remote Desktop (RDP) exposure & NLA — 15 pts
//! 5. SMBv1 legacy ransomware protocol disabled — 15 pts
//! 6. SmartScreen file/app reputation — 10 pts
//!
//! The daemon adds a 7th check for Studio0808 Guard's own shields worth 10 pts (100 total).

use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;

use s8guard_types::SecurityPostureCheck;
use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_DWORD,
    REG_EXPAND_SZ, REG_SZ,
};

struct RegKeyGuard(HKEY);

impl Drop for RegKeyGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was opened read-only by `RegOpenKeyExW`.
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }
}

fn encode_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn read_hklm_dword(subkey: &str, value_name: &str) -> Option<u32> {
    let wide_sub = encode_wide_null(subkey);
    let mut hkey: HKEY = std::ptr::null_mut();
    // SAFETY: read-only open of HKLM subkey wrapped in RAII `RegKeyGuard`.
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            wide_sub.as_ptr(),
            0,
            KEY_READ,
            &mut hkey,
        )
    };
    if status != ERROR_SUCCESS || hkey.is_null() {
        return None;
    }
    let guard = RegKeyGuard(hkey);

    let wide_val = encode_wide_null(value_name);
    let mut val_type: u32 = 0;
    let mut val: u32 = 0;
    let mut len = std::mem::size_of::<u32>() as u32;
    // SAFETY: `guard.0` is valid read-only HKEY, `val` is a 4-byte writable buffer.
    let q = unsafe {
        RegQueryValueExW(
            guard.0,
            wide_val.as_ptr(),
            std::ptr::null_mut(),
            &mut val_type,
            (&mut val as *mut u32).cast(),
            &mut len,
        )
    };
    if q == ERROR_SUCCESS && val_type == REG_DWORD {
        Some(val)
    } else {
        None
    }
}

fn read_hklm_string(subkey: &str, value_name: &str) -> Option<String> {
    let wide_sub = encode_wide_null(subkey);
    let mut hkey: HKEY = std::ptr::null_mut();
    // SAFETY: read-only open of HKLM subkey wrapped in RAII `RegKeyGuard`.
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            wide_sub.as_ptr(),
            0,
            KEY_READ,
            &mut hkey,
        )
    };
    if status != ERROR_SUCCESS || hkey.is_null() {
        return None;
    }
    let guard = RegKeyGuard(hkey);

    let wide_val = encode_wide_null(value_name);
    let mut val_type: u32 = 0;
    let mut buf = vec![0u8; 1024];
    let mut len = buf.len() as u32;
    // SAFETY: `guard.0` is valid read-only HKEY and `buf` is writable.
    let q = unsafe {
        RegQueryValueExW(
            guard.0,
            wide_val.as_ptr(),
            std::ptr::null_mut(),
            &mut val_type,
            buf.as_mut_ptr(),
            &mut len,
        )
    };
    if q != ERROR_SUCCESS || !matches!(val_type, REG_SZ | REG_EXPAND_SZ) {
        return None;
    }
    let slice = buf.get(..(len as usize))?;
    let utf16: Vec<u16> = slice
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .take_while(|&u| u != 0)
        .collect();
    Some(
        OsString::from_wide(&utf16)
            .to_string_lossy()
            .trim()
            .to_string(),
    )
}

/// Evaluates 6 Windows OS hardening controls (max 90 points; daemon adds 10 pts for Studio0808 Guard shields).
#[must_use]
pub fn evaluate_windows_posture_checks() -> Vec<SecurityPostureCheck> {
    vec![
        check_uac(),
        check_firewall(),
        check_defender(),
        check_rdp(),
        check_smbv1(),
        check_smartscreen(),
    ]
}

fn check_uac() -> SecurityPostureCheck {
    const SUBKEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
    let lua = read_hklm_dword(SUBKEY, "EnableLUA").unwrap_or(1);
    let prompt = read_hklm_dword(SUBKEY, "ConsentPromptBehaviorAdmin").unwrap_or(5);
    score_uac(lua, prompt)
}

fn check_firewall() -> SecurityPostureCheck {
    let std_fw = read_hklm_dword(
        r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile",
        "EnableFirewall",
    )
    .unwrap_or(1);
    let pub_fw = read_hklm_dword(
        r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile",
        "EnableFirewall",
    )
    .unwrap_or(1);
    score_firewall(std_fw == 1, pub_fw == 1)
}

fn check_defender() -> SecurityPostureCheck {
    let rt_disabled = read_hklm_dword(
        r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection",
        "DisableRealtimeMonitoring",
    )
    .unwrap_or(0);
    let policy_disabled = read_hklm_dword(
        r"SOFTWARE\Policies\Microsoft\Windows Defender",
        "DisableAntiSpyware",
    )
    .unwrap_or(0);
    score_defender(rt_disabled == 0 && policy_disabled == 0)
}

fn check_rdp() -> SecurityPostureCheck {
    let deny = read_hklm_dword(
        r"SYSTEM\CurrentControlSet\Control\Terminal Server",
        "fDenyTSConnections",
    )
    .unwrap_or(1);
    let nla = read_hklm_dword(
        r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp",
        "UserAuthentication",
    )
    .unwrap_or(1);
    score_rdp(deny != 0, nla == 1)
}

fn check_smbv1() -> SecurityPostureCheck {
    let server_smb1 = read_hklm_dword(
        r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
        "SMB1",
    )
    .unwrap_or(0);
    // `mrxsmb10` Start: absent or 4 (Disabled) = safe; 1/2/3 = legacy SMBv1 client enabled.
    let client_start = read_hklm_dword(r"SYSTEM\CurrentControlSet\Services\mrxsmb10", "Start");
    let client_enabled = matches!(client_start, Some(1..=3));
    score_smbv1(server_smb1 != 1 && !client_enabled)
}

fn check_smartscreen() -> SecurityPostureCheck {
    let val = read_hklm_string(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer",
        "SmartScreenEnabled",
    )
    .unwrap_or_else(|| "RequireAdmin".to_string());
    score_smartscreen(!val.eq_ignore_ascii_case("off"))
}

pub(crate) fn score_uac(enable_lua: u32, consent_prompt: u32) -> SecurityPostureCheck {
    if enable_lua == 1 && consent_prompt != 0 {
        SecurityPostureCheck {
            id: "uac".to_string(),
            status: "pass".to_string(),
            score: 15,
            max_score: 15,
            detail_zh: "UAC 使用者帳戶控制已啟用，可防止背景靜默提權".to_string(),
            detail_en: "User Account Control (UAC) is enabled with elevation prompts".to_string(),
            remediation_zh: None,
            remediation_en: None,
        }
    } else if enable_lua == 1 {
        SecurityPostureCheck {
            id: "uac".to_string(),
            status: "warn".to_string(),
            score: 8,
            max_score: 15,
            detail_zh: "UAC 處於「永不通知」模式，惡意程式可能無聲取得系統管理員權限".to_string(),
            detail_en: "UAC is set to never notify; silent elevation risk".to_string(),
            remediation_zh: Some(
                "請於「控制台 → 變更使用者帳戶控制設定」調回預設通知等級".to_string(),
            ),
            remediation_en: Some(
                "Raise UAC notification level in Control Panel -> User Account Control Settings"
                    .to_string(),
            ),
        }
    } else {
        SecurityPostureCheck {
            id: "uac".to_string(),
            status: "fail".to_string(),
            score: 0,
            max_score: 15,
            detail_zh: "UAC 使用者帳戶控制已完全停用（高風險）".to_string(),
            detail_en: "User Account Control (UAC) is completely disabled (High Risk)".to_string(),
            remediation_zh: Some(
                "請立即重新啟用 UAC 並重開機，防止木馬任意修改系統檔案".to_string(),
            ),
            remediation_en: Some(
                "Re-enable UAC immediately and reboot to prevent silent privilege abuse"
                    .to_string(),
            ),
        }
    }
}

pub(crate) fn score_firewall(standard_on: bool, public_on: bool) -> SecurityPostureCheck {
    if standard_on && public_on {
        SecurityPostureCheck {
            id: "firewall".to_string(),
            status: "pass".to_string(),
            score: 20,
            max_score: 20,
            detail_zh: "Windows 防火牆（私人與公用網路設定檔）均已開啟".to_string(),
            detail_en: "Windows Firewall is active on both Private and Public profiles".to_string(),
            remediation_zh: None,
            remediation_en: None,
        }
    } else if standard_on || public_on {
        SecurityPostureCheck {
            id: "firewall".to_string(),
            status: "warn".to_string(),
            score: 10,
            max_score: 20,
            detail_zh: "部分網路設定檔的 Windows 防火牆處於關閉狀態".to_string(),
            detail_en: "Windows Firewall is disabled on one network profile".to_string(),
            remediation_zh: Some(
                "請開啟「Windows 安全性 → 防火牆與網路保護」啟用所有網路設定檔".to_string(),
            ),
            remediation_en: Some(
                "Enable all firewall profiles in Windows Security -> Firewall & network protection"
                    .to_string(),
            ),
        }
    } else {
        SecurityPostureCheck {
            id: "firewall".to_string(),
            status: "fail".to_string(),
            score: 0,
            max_score: 20,
            detail_zh: "Windows 防火牆已全面停用，本機連接埠直接暴露於網路".to_string(),
            detail_en: "Windows Firewall is disabled across Private and Public profiles"
                .to_string(),
            remediation_zh: Some("請立即開啟 Windows 防火牆以封鎖未經授權的入站連線".to_string()),
            remediation_en: Some(
                "Turn on Windows Firewall immediately to block unauthorized inbound probes"
                    .to_string(),
            ),
        }
    }
}

pub(crate) fn score_defender(enabled: bool) -> SecurityPostureCheck {
    if enabled {
        SecurityPostureCheck {
            id: "defender".to_string(),
            status: "pass".to_string(),
            score: 15,
            max_score: 15,
            detail_zh: "Windows Defender 即時防護未被停用，可與 Studio0808 Guard 雙重協防"
                .to_string(),
            detail_en: "Windows Defender real-time monitoring is active alongside Studio0808 Guard"
                .to_string(),
            remediation_zh: None,
            remediation_en: None,
        }
    } else {
        SecurityPostureCheck {
            id: "defender".to_string(),
            status: "warn".to_string(),
            score: 5,
            max_score: 15,
            detail_zh: "偵測到 Windows Defender 即時保護被登錄檔或原則停用".to_string(),
            detail_en: "Windows Defender real-time monitoring appears disabled via registry/policy".to_string(),
            remediation_zh: Some("若未安裝其他核心防毒，建議於 Windows 安全性重新開啟即時保護".to_string()),
            remediation_en: Some("Re-enable Windows Defender Real-time protection unless another AV intentionally manages it".to_string()),
        }
    }
}

pub(crate) fn score_rdp(rdp_denied: bool, nla_enabled: bool) -> SecurityPostureCheck {
    if rdp_denied {
        SecurityPostureCheck {
            id: "rdp".to_string(),
            status: "pass".to_string(),
            score: 15,
            max_score: 15,
            detail_zh: "遠端桌面 (RDP) 已關閉，無暴力破解暴露面".to_string(),
            detail_en: "Remote Desktop (RDP) is disabled, eliminating RDP brute-force exposure"
                .to_string(),
            remediation_zh: None,
            remediation_en: None,
        }
    } else if nla_enabled {
        SecurityPostureCheck {
            id: "rdp".to_string(),
            status: "warn".to_string(),
            score: 10,
            max_score: 15,
            detail_zh: "遠端桌面 (RDP) 已開啟（已啟用 NLA 網路層級驗證）".to_string(),
            detail_en: "Remote Desktop (RDP) is enabled (NLA authentication active)".to_string(),
            remediation_zh: Some(
                "若無遠端連線需求建議關閉 RDP，或限制僅允許 VPN／區網存取 3389 埠".to_string(),
            ),
            remediation_en: Some(
                "Disable RDP if unused, or restrict port 3389 behind VPN/firewall rules"
                    .to_string(),
            ),
        }
    } else {
        SecurityPostureCheck {
            id: "rdp".to_string(),
            status: "fail".to_string(),
            score: 0,
            max_score: 15,
            detail_zh: "遠端桌面 (RDP) 已開啟且未強制 NLA 驗證（勒索軟體最常見入侵口）".to_string(),
            detail_en:
                "Remote Desktop (RDP) is open without Network Level Authentication (High Risk)"
                    .to_string(),
            remediation_zh: Some(
                "請立即關閉遠端桌面或勾選「僅允許使用網路層級驗證 (NLA) 的電腦連線」".to_string(),
            ),
            remediation_en: Some(
                "Disable RDP or enforce Network Level Authentication (NLA) immediately".to_string(),
            ),
        }
    }
}

pub(crate) fn score_smbv1(disabled: bool) -> SecurityPostureCheck {
    if disabled {
        SecurityPostureCheck {
            id: "smbv1".to_string(),
            status: "pass".to_string(),
            score: 15,
            max_score: 15,
            detail_zh: "老舊 SMBv1 檔案共享協定已停用，免受 EternalBlue 蠕蟲威脅".to_string(),
            detail_en: "Legacy SMBv1 protocol is disabled, blocking EternalBlue-class worms"
                .to_string(),
            remediation_zh: None,
            remediation_en: None,
        }
    } else {
        SecurityPostureCheck {
            id: "smbv1".to_string(),
            status: "fail".to_string(),
            score: 0,
            max_score: 15,
            detail_zh: "偵測到老舊 SMBv1 協定處於啟用狀態（高風險勒索蠕蟲漏洞面）".to_string(),
            detail_en: "Legacy SMBv1 protocol is enabled (High ransomware worm risk)".to_string(),
            remediation_zh: Some(
                "請於「開啟或關閉 Windows 功能」取消勾選 SMB 1.0/CIFS 檔案共用支援並重開機"
                    .to_string(),
            ),
            remediation_en: Some(
                "Disable 'SMB 1.0/CIFS File Sharing Support' in Windows Features and reboot"
                    .to_string(),
            ),
        }
    }
}

pub(crate) fn score_smartscreen(enabled: bool) -> SecurityPostureCheck {
    if enabled {
        SecurityPostureCheck {
            id: "smartscreen".to_string(),
            status: "pass".to_string(),
            score: 10,
            max_score: 10,
            detail_zh: "Windows SmartScreen 應用程式信譽檢查已啟用".to_string(),
            detail_en: "Windows SmartScreen app reputation filter is enabled".to_string(),
            remediation_zh: None,
            remediation_en: None,
        }
    } else {
        SecurityPostureCheck {
            id: "smartscreen".to_string(),
            status: "warn".to_string(),
            score: 0,
            max_score: 10,
            detail_zh: "Windows SmartScreen 檔案信譽檢查目前處於關閉狀態".to_string(),
            detail_en: "Windows SmartScreen filter is turned off".to_string(),
            remediation_zh: Some(
                "建議於「Windows 安全性 → 應用程式與瀏覽器控制」重新開啟 SmartScreen".to_string(),
            ),
            remediation_en: Some(
                "Enable SmartScreen under Windows Security -> App & browser control".to_string(),
            ),
        }
    }
}

/// Computes the letter grade (`A`/`B`/`C`/`D`) for a 0–100 security posture score.
#[must_use]
pub fn posture_grade(score: u8) -> &'static str {
    match score {
        85..=100 => "A",
        70..=84 => "B",
        50..=69 => "C",
        _ => "D",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn perfect_os_checks_total_90_points() {
        let checks = [
            score_uac(1, 5),
            score_firewall(true, true),
            score_defender(true),
            score_rdp(true, true),
            score_smbv1(true),
            score_smartscreen(true),
        ];
        let total: u8 = checks.iter().map(|c| c.score).sum();
        let max_total: u8 = checks.iter().map(|c| c.max_score).sum();
        assert_eq!(total, 90);
        assert_eq!(max_total, 90);
        assert_eq!(posture_grade(95), "A");
        assert_eq!(posture_grade(75), "B");
        assert_eq!(posture_grade(55), "C");
        assert_eq!(posture_grade(30), "D");
    }

    #[test]
    fn insecure_rdp_and_smbv1_report_remediation() {
        let rdp = score_rdp(false, false);
        assert_eq!(rdp.status, "fail");
        assert_eq!(rdp.score, 0);
        assert!(rdp.remediation_zh.is_some());

        let smb = score_smbv1(false);
        assert_eq!(smb.status, "fail");
        assert_eq!(smb.score, 0);
    }
}
