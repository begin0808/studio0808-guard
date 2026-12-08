// SPDX-License-Identifier: MPL-2.0

//! Windows host security posture assessor & allowlisted one-click remediations (`v1.10.1`).
//!
//! Inspects 7 high-impact OS hardening controls via `KEY_READ` Win32 Registry APIs:
//! 1. UAC (User Account Control) — 15 pts
//! 2. Windows Firewall (Standard & Public profiles, plus GPO check) — 15 pts
//! 3. Windows Defender Real-Time Protection — 15 pts
//! 4. Remote Desktop (RDP) exposure & NLA — 15 pts
//! 5. SMBv1 legacy ransomware protocol disabled (server & client) — 15 pts
//! 6. SmartScreen file/app reputation (plus GPO check) — 10 pts
//! 7. File Explorer show file extensions (`HKCU`, evaluated in user session) — 5 pts
//!
//! OS total = 90 pts; daemon adds Studio0808 Guard's own shields worth 10 pts (100 total).

use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;

use s8guard_types::{S8Error, SecurityPostureCheck};
use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY,
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, REG_DWORD, REG_EXPAND_SZ,
    REG_MULTI_SZ, REG_OPTION_NON_VOLATILE, REG_SZ,
};
use windows_sys::Win32::UI::Shell::{SHChangeNotify, SHCNE_ASSOCCHANGED, SHCNF_IDLIST};

struct RegKeyGuard(HKEY);

impl Drop for RegKeyGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was opened or created by `RegOpenKeyExW` / `RegCreateKeyExW`.
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }
}

fn encode_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn read_reg_dword(root: HKEY, subkey: &str, value_name: &str) -> Option<u32> {
    let wide_sub = encode_wide_null(subkey);
    let mut hkey: HKEY = std::ptr::null_mut();
    // SAFETY: read-only open of registry subkey wrapped in RAII `RegKeyGuard`.
    let status = unsafe { RegOpenKeyExW(root, wide_sub.as_ptr(), 0, KEY_READ, &mut hkey) };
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

fn read_hklm_dword(subkey: &str, value_name: &str) -> Option<u32> {
    read_reg_dword(HKEY_LOCAL_MACHINE, subkey, value_name)
}

fn write_reg_dword(root: HKEY, subkey: &str, value_name: &str, value: u32) -> Result<(), S8Error> {
    let wide_sub = encode_wide_null(subkey);
    let mut hkey: HKEY = std::ptr::null_mut();
    // SAFETY: Creating/opening target allowlisted registry key with `KEY_SET_VALUE`, wrapped in RAII `RegKeyGuard`.
    let status = unsafe {
        RegCreateKeyExW(
            root,
            wide_sub.as_ptr(),
            0,
            std::ptr::null_mut(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE,
            std::ptr::null(),
            &mut hkey,
            std::ptr::null_mut(),
        )
    };
    if status == ERROR_ACCESS_DENIED {
        return Err(S8Error::Platform(
            "此修復項目需要系統管理員權限（請以系統管理員身分執行或透過 Windows 安全性手動開啟）"
                .to_string(),
        ));
    }
    if status != ERROR_SUCCESS || hkey.is_null() {
        return Err(S8Error::Platform(format!(
            "無法開啟登錄檔設定（Win32 錯誤碼 {status}）"
        )));
    }
    let guard = RegKeyGuard(hkey);
    let wide_val = encode_wide_null(value_name);
    let bytes = value.to_le_bytes();
    // SAFETY: `guard.0` is a valid writable HKEY and `bytes` is a 4-byte REG_DWORD payload.
    let set_status = unsafe {
        RegSetValueExW(
            guard.0,
            wide_val.as_ptr(),
            0,
            REG_DWORD,
            bytes.as_ptr(),
            u32::try_from(bytes.len()).unwrap_or(4),
        )
    };
    if set_status == ERROR_ACCESS_DENIED {
        return Err(S8Error::Platform(
            "此修復項目需要系統管理員權限（請以系統管理員身分執行）".to_string(),
        ));
    }
    if set_status != ERROR_SUCCESS {
        return Err(S8Error::Platform(format!(
            "寫入登錄檔設定失敗（Win32 錯誤碼 {set_status}）"
        )));
    }
    Ok(())
}

fn write_reg_sz(root: HKEY, subkey: &str, value_name: &str, value: &str) -> Result<(), S8Error> {
    let wide_sub = encode_wide_null(subkey);
    let mut hkey: HKEY = std::ptr::null_mut();
    // SAFETY: Creating/opening allowlisted registry key with `KEY_SET_VALUE`, wrapped in RAII `RegKeyGuard`.
    let status = unsafe {
        RegCreateKeyExW(
            root,
            wide_sub.as_ptr(),
            0,
            std::ptr::null_mut(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE,
            std::ptr::null(),
            &mut hkey,
            std::ptr::null_mut(),
        )
    };
    if status == ERROR_ACCESS_DENIED {
        return Err(S8Error::Platform(
            "此修復項目需要系統管理員權限（請以系統管理員身分執行）".to_string(),
        ));
    }
    if status != ERROR_SUCCESS || hkey.is_null() {
        return Err(S8Error::Platform(format!(
            "無法開啟登錄檔設定（Win32 錯誤碼 {status}）"
        )));
    }
    let guard = RegKeyGuard(hkey);
    let wide_val = encode_wide_null(value_name);
    let wide_data = encode_wide_null(value);
    let byte_len = u32::try_from(wide_data.len() * 2).unwrap_or(0);
    // SAFETY: `wide_data` is NUL-terminated UTF-16 with exact byte length `byte_len`.
    let set_status = unsafe {
        RegSetValueExW(
            guard.0,
            wide_val.as_ptr(),
            0,
            REG_SZ,
            wide_data.as_ptr().cast(),
            byte_len,
        )
    };
    if set_status == ERROR_ACCESS_DENIED {
        return Err(S8Error::Platform(
            "此修復項目需要系統管理員權限（請以系統管理員身分執行）".to_string(),
        ));
    }
    if set_status != ERROR_SUCCESS {
        return Err(S8Error::Platform(format!(
            "寫入登錄檔設定失敗（Win32 錯誤碼 {set_status}）"
        )));
    }
    Ok(())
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

/// Reads a `REG_MULTI_SZ` value from HKLM (`v1.11.0`, R-07).
/// Returns:
/// - `Ok(None)` when the key or value does not exist (`ERROR_FILE_NOT_FOUND`),
/// - `Ok(Some(entries))` on valid parse,
/// - `Err(_)` if the value exists but is oversized, wrong type, or unreadable so callers
///   fail closed instead of silently skipping `LanmanWorkstation\DependOnService`.
fn read_hklm_multi_sz(subkey: &str, value_name: &str) -> Result<Option<Vec<String>>, S8Error> {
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
    if status == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if status != ERROR_SUCCESS || hkey.is_null() {
        return Err(S8Error::Platform(format!(
            "無法讀取服務相依登錄檔（Win32 錯誤碼 {status}）"
        )));
    }
    let guard = RegKeyGuard(hkey);

    let wide_val = encode_wide_null(value_name);
    let mut val_type: u32 = 0;
    let mut needed: u32 = 0;
    // SAFETY: probing required byte length of a `REG_MULTI_SZ` value with null buffer.
    let probe = unsafe {
        RegQueryValueExW(
            guard.0,
            wide_val.as_ptr(),
            std::ptr::null_mut(),
            &mut val_type,
            std::ptr::null_mut(),
            &mut needed,
        )
    };
    if probe == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if probe != ERROR_SUCCESS || val_type != REG_MULTI_SZ || needed == 0 || needed > 64 * 1024 {
        return Err(S8Error::Platform(format!(
            "服務相依設定格式異常或超出預期長度（status={probe}, type={val_type}, len={needed}），為安全起見已中止停用 mrxsmb10"
        )));
    }

    let mut buf = vec![0u8; needed as usize];
    let mut len = needed;
    // SAFETY: `guard.0` is valid read-only HKEY and `buf` is allocated to `needed` bytes.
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
    if q != ERROR_SUCCESS || val_type != REG_MULTI_SZ {
        return Err(S8Error::Platform(format!(
            "讀取服務相依設定失敗（Win32 錯誤碼 {q}），為安全起見已中止停用 mrxsmb10"
        )));
    }
    let Some(slice) = buf.get(..(len as usize)) else {
        return Err(S8Error::Platform(
            "服務相依設定回傳長度異常，已中止修改".to_string(),
        ));
    };
    Ok(Some(parse_multi_sz_bytes(slice)))
}

fn write_hklm_multi_sz(subkey: &str, value_name: &str, entries: &[String]) -> Result<(), S8Error> {
    let wide_sub = encode_wide_null(subkey);
    let mut hkey: HKEY = std::ptr::null_mut();
    // SAFETY: opening allowlisted HKLM subkey with `KEY_SET_VALUE`, wrapped in RAII `RegKeyGuard`.
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            wide_sub.as_ptr(),
            0,
            KEY_SET_VALUE,
            &mut hkey,
        )
    };
    if status == ERROR_ACCESS_DENIED {
        return Err(S8Error::Platform(
            "此修復項目需要系統管理員權限（請以系統管理員身分執行）".to_string(),
        ));
    }
    if status != ERROR_SUCCESS || hkey.is_null() {
        return Err(S8Error::Platform(format!(
            "無法開啟登錄檔設定（Win32 錯誤碼 {status}）"
        )));
    }
    let guard = RegKeyGuard(hkey);
    let wide_val = encode_wide_null(value_name);
    let wide_data = encode_multi_sz_wide(entries);
    let byte_len = u32::try_from(wide_data.len() * 2).unwrap_or(0);
    // SAFETY: `wide_data` is double-NUL-terminated UTF-16 with exact byte length `byte_len`.
    let set_status = unsafe {
        RegSetValueExW(
            guard.0,
            wide_val.as_ptr(),
            0,
            REG_MULTI_SZ,
            wide_data.as_ptr().cast(),
            byte_len,
        )
    };
    if set_status == ERROR_ACCESS_DENIED {
        return Err(S8Error::Platform(
            "此修復項目需要系統管理員權限（請以系統管理員身分執行）".to_string(),
        ));
    }
    if set_status != ERROR_SUCCESS {
        return Err(S8Error::Platform(format!(
            "寫入登錄檔設定失敗（Win32 錯誤碼 {set_status}）"
        )));
    }
    Ok(())
}

fn parse_multi_sz_bytes(bytes: &[u8]) -> Vec<String> {
    let utf16: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect();
    let mut entries = Vec::new();
    let mut current = Vec::new();
    for unit in utf16 {
        if unit == 0 {
            if !current.is_empty() {
                entries.push(OsString::from_wide(&current).to_string_lossy().into_owned());
                current.clear();
            }
            // Skip stray empty strings instead of truncating remaining entries (R-07).
        } else {
            current.push(unit);
        }
    }
    if !current.is_empty() {
        entries.push(OsString::from_wide(&current).to_string_lossy().into_owned());
    }
    entries
}

fn encode_multi_sz_wide(entries: &[String]) -> Vec<u16> {
    let mut out = Vec::new();
    for entry in entries {
        if entry.is_empty() {
            continue;
        }
        out.extend(entry.encode_utf16());
        out.push(0);
    }
    // `REG_MULTI_SZ` requires a terminating extra NUL (empty list = `[0, 0]`).
    if out.is_empty() {
        out.push(0);
    }
    out.push(0);
    out
}

/// Removes a service name (case-insensitive) from a `DependOnService` list (`v1.10.2`, N-02).
fn remove_service_dependency(entries: &[String], target: &str) -> (Vec<String>, bool) {
    let mut changed = false;
    let filtered: Vec<String> = entries
        .iter()
        .filter(|item| {
            if item.trim().eq_ignore_ascii_case(target) {
                changed = true;
                false
            } else {
                true
            }
        })
        .cloned()
        .collect();
    (filtered, changed)
}

/// Evaluates 7 Windows OS hardening controls (max 90 points; daemon adds 10 pts for Studio0808 Guard shields).
#[must_use]
pub fn evaluate_windows_posture_checks() -> Vec<SecurityPostureCheck> {
    vec![
        check_uac(),
        check_firewall(),
        check_defender(),
        check_rdp(),
        check_smbv1(),
        check_smartscreen(),
        check_explorer_extensions(),
    ]
}

/// Evaluates ONLY the per-user File Explorer extensions setting (`HKCU`, max 5 pts).
/// Call this from the interactive user process (`s8guard-ui`) so `HKEY_CURRENT_USER`
/// reads the actual logged-in desktop user instead of Session 0 `LocalSystem` (P1-03 fix).
#[must_use]
pub fn evaluate_explorer_extensions_check() -> SecurityPostureCheck {
    check_explorer_extensions()
}

/// Enables "Show file extensions" in the calling user's `HKCU` hive and notifies
/// Windows Shell immediately (`v1.10.1`, P1-03 fix).
pub fn fix_explorer_extensions_current_user() -> Result<(String, String), S8Error> {
    write_reg_dword(
        HKEY_CURRENT_USER,
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
        "HideFileExt",
        0,
    )?;
    // SAFETY: `SHChangeNotify` with null PIDLs safely notifies Explorer to refresh shell state.
    unsafe {
        SHChangeNotify(
            SHCNE_ASSOCCHANGED as i32,
            SHCNF_IDLIST,
            std::ptr::null(),
            std::ptr::null(),
        );
    }
    Ok((
        "已開啟檔案總管「顯示副檔名」，並通知桌面更新；以後可一眼辨識像「照片.jpg.exe」的偽裝執行檔".to_string(),
        "Enabled 'Show file extensions' in Windows Explorer and refreshed shell state to expose disguised executables like photo.jpg.exe".to_string(),
    ))
}

/// Applies a strictly allowlisted one-click hardening remediation (`v1.10.1`).
pub fn apply_posture_remediation(check_id: &str) -> Result<(String, String), S8Error> {
    match check_id {
        "explorer_extensions" => fix_explorer_extensions_current_user(),
        "smbv1" => {
            write_reg_dword(
                HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
                "SMB1",
                0,
            )?;
            // Also disable the legacy SMBv1 client driver (`mrxsmb10`) if present (P2-06 / N-02 fix).
            // Per Microsoft KB2696547, strip `MRxSmb10` from `LanmanWorkstation\DependOnService`
            // BEFORE disabling `mrxsmb10` so Workstation (network drives / shared folders / Netlogon)
            // never fails to start on next reboot!
            if read_hklm_dword(r"SYSTEM\CurrentControlSet\Services\mrxsmb10", "Start").is_some() {
                const WKSTA_KEY: &str = r"SYSTEM\CurrentControlSet\Services\LanmanWorkstation";
                // Fail closed if `DependOnService` exists but cannot be read/parsed (R-07).
                if let Some(deps) = read_hklm_multi_sz(WKSTA_KEY, "DependOnService")? {
                    let (updated, changed) = remove_service_dependency(&deps, "MRxSmb10");
                    if changed {
                        write_hklm_multi_sz(WKSTA_KEY, "DependOnService", &updated)?;
                    }
                }
                write_reg_dword(
                    HKEY_LOCAL_MACHINE,
                    r"SYSTEM\CurrentControlSet\Services\mrxsmb10",
                    "Start",
                    4,
                )?;
            }
            Ok((
                "已停用老舊 SMBv1 伺服器與用戶端驅動並同步更新 Workstation 相依設定，請重新啟動電腦使設定完全生效".to_string(),
                "Disabled legacy SMBv1 server & client driver and removed MRxSmb10 from LanmanWorkstation dependencies; reboot required to fully take effect".to_string(),
            ))
        }
        "firewall" => {
            write_reg_dword(
                HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile",
                "EnableFirewall",
                1,
            )?;
            write_reg_dword(
                HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile",
                "EnableFirewall",
                1,
            )?;
            Ok((
                "已重新啟用 Windows 防火牆（私人與公用網路設定檔）".to_string(),
                "Re-enabled Windows Firewall on Private and Public profiles".to_string(),
            ))
        }
        "smartscreen" => {
            write_reg_sz(
                HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer",
                "SmartScreenEnabled",
                "Warn",
            )?;
            Ok((
                "已重新開啟 Windows SmartScreen 應用程式信譽警示（標準警告模式）".to_string(),
                "Re-enabled Windows SmartScreen application reputation filter (standard Warn mode)"
                    .to_string(),
            ))
        }
        _ => Err(S8Error::InvalidConfig(format!(
            "此安全項目（{check_id}）不支援一鍵自動修改，請依建議手動調整"
        ))),
    }
}

fn check_explorer_extensions() -> SecurityPostureCheck {
    let hide_ext = read_reg_dword(
        HKEY_CURRENT_USER,
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
        "HideFileExt",
    )
    .unwrap_or(1);
    score_explorer_extensions(hide_ext == 0)
}

fn check_uac() -> SecurityPostureCheck {
    const SUBKEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
    let lua = read_hklm_dword(SUBKEY, "EnableLUA").unwrap_or(1);
    let prompt = read_hklm_dword(SUBKEY, "ConsentPromptBehaviorAdmin").unwrap_or(5);
    score_uac(lua, prompt)
}

fn check_firewall() -> SecurityPostureCheck {
    let gpo_std = read_hklm_dword(
        r"SOFTWARE\Policies\Microsoft\WindowsFirewall\StandardProfile",
        "EnableFirewall",
    );
    let gpo_pub = read_hklm_dword(
        r"SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile",
        "EnableFirewall",
    );
    let std_fw = gpo_std.unwrap_or_else(|| {
        read_hklm_dword(
            r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile",
            "EnableFirewall",
        )
        .unwrap_or(1)
    });
    let pub_fw = gpo_pub.unwrap_or_else(|| {
        read_hklm_dword(
            r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile",
            "EnableFirewall",
        )
        .unwrap_or(1)
    });
    let mut chk = score_firewall(std_fw == 1, pub_fw == 1);
    if (gpo_std == Some(0) || gpo_pub == Some(0)) && chk.status != "pass" {
        chk.fixable = false;
        chk.remediation_zh =
            Some("此設定由組織群組原則（GPO）強制控管，請聯繫系統管理員調整防火牆原則".to_string());
        chk.remediation_en = Some(
            "Controlled by Group Policy (GPO); contact your administrator to update firewall policy"
                .to_string(),
        );
    }
    chk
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

    // Also heal machines where `mrxsmb10` was disabled (`Start=4`) while `LanmanWorkstation`
    // still lists `MRxSmb10` in `DependOnService` (e.g. upgraded from v1.10.1, R-07).
    if client_start == Some(4) {
        if let Ok(Some(deps)) = read_hklm_multi_sz(
            r"SYSTEM\CurrentControlSet\Services\LanmanWorkstation",
            "DependOnService",
        ) {
            let has_dangling_dep = deps
                .iter()
                .any(|d| d.trim().eq_ignore_ascii_case("MRxSmb10"));
            if has_dangling_dep {
                return SecurityPostureCheck {
                    id: "smbv1".to_string(),
                    status: "fail".to_string(),
                    score: 0,
                    max_score: 15,
                    detail_zh: "偵測到 SMBv1 驅動（mrxsmb10）已停用，但 Workstation 服務相依清單仍殘留 MRxSmb10，可能導致重開機後網路共用失效".to_string(),
                    detail_en: "mrxsmb10 is disabled while LanmanWorkstation still depends on MRxSmb10, which may break network shares after reboot".to_string(),
                    remediation_zh: Some("請點選右側「一鍵修復」立即清理 LanmanWorkstation 相依設定".to_string()),
                    remediation_en: Some("Click 'One-Click Fix' to cleanly remove MRxSmb10 from LanmanWorkstation DependOnService".to_string()),
                    fixable: true,
                };
            }
        }
    }

    score_smbv1(server_smb1 != 1 && !client_enabled)
}

fn check_smartscreen() -> SecurityPostureCheck {
    let gpo_val = read_hklm_dword(
        r"SOFTWARE\Policies\Microsoft\Windows\System",
        "EnableSmartScreen",
    );
    if gpo_val == Some(0) {
        let mut chk = score_smartscreen(false);
        chk.fixable = false;
        chk.remediation_zh =
            Some("SmartScreen 由組織群組原則（GPO）強制關閉，請聯繫系統管理員調整原則".to_string());
        chk.remediation_en = Some(
            "SmartScreen is disabled by Group Policy (GPO); contact your administrator".to_string(),
        );
        return chk;
    }
    let val = read_hklm_string(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer",
        "SmartScreenEnabled",
    )
    .unwrap_or_else(|| "Warn".to_string());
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
            fixable: false,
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
            fixable: false,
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
            fixable: false,
        }
    }
}

pub(crate) fn score_firewall(standard_on: bool, public_on: bool) -> SecurityPostureCheck {
    if standard_on && public_on {
        SecurityPostureCheck {
            id: "firewall".to_string(),
            status: "pass".to_string(),
            score: 15,
            max_score: 15,
            detail_zh: "Windows 防火牆（私人與公用網路設定檔）均已開啟".to_string(),
            detail_en: "Windows Firewall is active on both Private and Public profiles".to_string(),
            remediation_zh: None,
            remediation_en: None,
            fixable: false,
        }
    } else if standard_on || public_on {
        SecurityPostureCheck {
            id: "firewall".to_string(),
            status: "warn".to_string(),
            score: 8,
            max_score: 15,
            detail_zh: "部分網路設定檔的 Windows 防火牆處於關閉狀態".to_string(),
            detail_en: "Windows Firewall is disabled on one network profile".to_string(),
            remediation_zh: Some(
                "請開啟「Windows 安全性 → 防火牆與網路保護」啟用所有網路設定檔".to_string(),
            ),
            remediation_en: Some(
                "Enable all firewall profiles in Windows Security -> Firewall & network protection"
                    .to_string(),
            ),
            fixable: true,
        }
    } else {
        SecurityPostureCheck {
            id: "firewall".to_string(),
            status: "fail".to_string(),
            score: 0,
            max_score: 15,
            detail_zh: "Windows 防火牆已全面停用，本機連接埠直接暴露於網路".to_string(),
            detail_en: "Windows Firewall is disabled across Private and Public profiles"
                .to_string(),
            remediation_zh: Some("請立即開啟 Windows 防火牆以封鎖未經授權的入站連線".to_string()),
            remediation_en: Some(
                "Turn on Windows Firewall immediately to block unauthorized inbound probes"
                    .to_string(),
            ),
            fixable: true,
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
            fixable: false,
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
            fixable: false,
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
            fixable: false,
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
            fixable: false,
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
            fixable: false,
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
            fixable: false,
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
                "請點選右側「一鍵修復」或於「開啟或關閉 Windows 功能」停用 SMB 1.0/CIFS".to_string(),
            ),
            remediation_en: Some(
                "Click 'One-Click Fix' or disable 'SMB 1.0/CIFS File Sharing Support' in Windows Features"
                    .to_string(),
            ),
            fixable: true,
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
            fixable: false,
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
                "建議點選「一鍵修復」或於「Windows 安全性 → 應用程式與瀏覽器控制」重新開啟 SmartScreen".to_string(),
            ),
            remediation_en: Some(
                "Click 'One-Click Fix' or enable SmartScreen under Windows Security -> App & browser control".to_string(),
            ),
            fixable: true,
        }
    }
}

pub(crate) fn score_explorer_extensions(visible: bool) -> SecurityPostureCheck {
    if visible {
        SecurityPostureCheck {
            id: "explorer_extensions".to_string(),
            status: "pass".to_string(),
            score: 5,
            max_score: 5,
            detail_zh: "檔案總管已開啟「顯示副檔名」，可防止偽裝假檔案（如 照片.jpg.exe）受騙".to_string(),
            detail_en: "Windows Explorer displays file extensions, protecting against double-extension lures".to_string(),
            remediation_zh: None,
            remediation_en: None,
            fixable: false,
        }
    } else {
        SecurityPostureCheck {
            id: "explorer_extensions".to_string(),
            status: "warn".to_string(),
            score: 0,
            max_score: 5,
            detail_zh: "檔案總管目前隱藏已知副檔名，容易誤點偽裝成文件或圖片的執行檔".to_string(),
            detail_en: "Windows Explorer hides known file extensions, making double-extension malware harder to spot".to_string(),
            remediation_zh: Some(
                "建議點選右側「一鍵修復」立即顯示副檔名（免系統管理員權限）".to_string(),
            ),
            remediation_en: Some(
                "Click 'One-Click Fix' to show file extensions immediately (no admin privileges needed)".to_string(),
            ),
            fixable: true,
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
            score_explorer_extensions(true),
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

    #[test]
    fn multi_sz_roundtrip_and_mrxsmb10_dependency_removal() {
        let deps = vec![
            "Bowser".to_string(),
            "MRxSmb10".to_string(),
            "MRxSmb20".to_string(),
            "NSI".to_string(),
        ];
        let (updated, changed) = remove_service_dependency(&deps, "MRxSmb10");
        assert!(changed);
        assert_eq!(updated, vec!["Bowser", "MRxSmb20", "NSI"]);

        let (unchanged, changed2) = remove_service_dependency(&updated, "mrxsmb10");
        assert!(!changed2);
        assert_eq!(unchanged, updated);

        let wide = encode_multi_sz_wide(&updated);
        let bytes: Vec<u8> = wide.iter().flat_map(|u| u.to_le_bytes()).collect();
        assert_eq!(parse_multi_sz_bytes(&bytes), updated);
    }
}
