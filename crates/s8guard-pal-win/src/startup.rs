// SPDX-License-Identifier: MPL-2.0

//! Read-only Windows startup persistence enumeration for `s8guard-daemon`.
//!
//! Audits four common malware persistence locations without requiring kernel
//! drivers or spawning external helper binaries (`schtasks.exe` / `reg.exe`):
//! 1. `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` & `RunOnce`
//! 2. `HKLM\Software\Microsoft\Windows\CurrentVersion\Run` & `RunOnce`
//! 3. User & Common Windows `Startup` folders
//! 4. Third-party / user Scheduled Task XML definitions under `C:\Windows\System32\Tasks`
//!
//! All Win32 registry handles are strictly read-only (`KEY_READ`) and wrapped in
//! an RAII [`RegKeyGuard`] that calls `RegCloseKey` on every exit path.

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::Read;
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};

use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW, RegQueryValueExW, HKEY,
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, REG_DWORD, REG_EXPAND_SZ, REG_SZ,
};

fn encode_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Hard ceiling on total startup entries returned in a single audit pass.
pub const MAX_STARTUP_ENTRIES: usize = 512;

/// Maximum bytes read from a single Scheduled Task XML file (64 KiB).
const MAX_TASK_XML_BYTES: u64 = 64 * 1024;

/// Single discovered Windows startup persistence item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawStartupEntry {
    pub source: String,
    pub name: String,
    pub command: String,
    pub resolved_path: Option<PathBuf>,
    pub suspicious_reason: Option<String>,
}

struct RegKeyGuard(HKEY);

impl Drop for RegKeyGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was opened by `RegOpenKeyExW` and is owned solely by this guard.
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }
}

/// Enumerates Windows startup persistence items across Registry Run/RunOnce keys,
/// Startup folders, and non-OS Scheduled Task XML definitions.
#[must_use]
pub fn enumerate_startup_entries() -> Vec<RawStartupEntry> {
    let mut entries = Vec::new();

    let reg_targets: &[(HKEY, &str, &str)] = &[
        (
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            r"HKCU\Run",
        ),
        (
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
            r"HKCU\RunOnce",
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            r"HKLM\Run",
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
            r"HKLM\RunOnce",
        ),
    ];

    for &(root, subkey, label) in reg_targets {
        if entries.len() >= MAX_STARTUP_ENTRIES {
            break;
        }
        collect_registry_run_key(root, subkey, label, &mut entries);
    }

    collect_startup_folders(&mut entries);
    collect_scheduled_task_xmls(&mut entries);
    collect_winlogon_hijacks(&mut entries);
    collect_ifeo_hijacks(&mut entries);
    collect_windows_services(&mut entries);
    collect_browser_extensions(&mut entries);

    entries.truncate(MAX_STARTUP_ENTRIES);
    entries
}

fn collect_registry_run_key(
    root: HKEY,
    subkey: &str,
    source_label: &str,
    out: &mut Vec<RawStartupEntry>,
) {
    let wide_subkey = encode_wide_null(subkey);
    let mut hkey: HKEY = std::ptr::null_mut();
    // SAFETY: `wide_subkey` is NUL-terminated UTF-16; `hkey` receives a read-only handle.
    let open_status = unsafe { RegOpenKeyExW(root, wide_subkey.as_ptr(), 0, KEY_READ, &mut hkey) };
    if open_status != ERROR_SUCCESS || hkey.is_null() {
        return;
    }
    let guard = RegKeyGuard(hkey);

    let mut index: u32 = 0;
    let mut name_buf = vec![0u16; 512];
    let mut data_buf = vec![0u8; 4096];

    while out.len() < MAX_STARTUP_ENTRIES {
        let mut name_len = u32::try_from(name_buf.len()).unwrap_or(512);
        let mut data_len = u32::try_from(data_buf.len()).unwrap_or(4096);
        let mut value_type: u32 = 0;

        // SAFETY: `guard.0` is a valid open HKEY; buffer lengths match allocated slices.
        let status = unsafe {
            RegEnumValueW(
                guard.0,
                index,
                name_buf.as_mut_ptr(),
                &mut name_len,
                std::ptr::null_mut(),
                &mut value_type,
                data_buf.as_mut_ptr(),
                &mut data_len,
            )
        };
        index = index.saturating_add(1);

        if status == ERROR_NO_MORE_ITEMS {
            break;
        }
        if status == ERROR_MORE_DATA {
            continue;
        }
        if status != ERROR_SUCCESS {
            break;
        }
        if value_type != REG_SZ && value_type != REG_EXPAND_SZ {
            continue;
        }

        let name_slice = name_buf.get(..name_len as usize).unwrap_or(&[]);
        let name = OsString::from_wide(name_slice)
            .to_string_lossy()
            .trim()
            .to_string();
        if name.is_empty() {
            continue;
        }

        let byte_slice = data_buf.get(..data_len as usize).unwrap_or(&[]);
        let command = decode_utf16le_sz(byte_slice);
        if command.is_empty() {
            continue;
        }

        let resolved_path = extract_executable_from_command(&command);
        let suspicious_reason =
            assess_startup_command_risk(source_label, &command, resolved_path.as_deref());
        out.push(RawStartupEntry {
            source: source_label.to_string(),
            name,
            command,
            resolved_path,
            suspicious_reason,
        });
    }
}

fn collect_startup_folders(out: &mut Vec<RawStartupEntry>) {
    let mut dirs: Vec<(String, PathBuf)> = Vec::new();
    if let Ok(appdata) = std::env::var("APPDATA") {
        let p = PathBuf::from(appdata)
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs")
            .join("Startup");
        dirs.push(("StartupFolder (User)".to_string(), p));
    }
    if let Ok(progdata) = std::env::var("ProgramData") {
        let p = PathBuf::from(progdata)
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs")
            .join("Startup");
        dirs.push(("StartupFolder (AllUsers)".to_string(), p));
    }

    for (label, dir) in dirs {
        if out.len() >= MAX_STARTUP_ENTRIES {
            break;
        }
        let Ok(read_dir) = fs::read_dir(&dir) else {
            continue;
        };
        for entry_res in read_dir {
            if out.len() >= MAX_STARTUP_ENTRIES {
                break;
            }
            let Ok(entry) = entry_res else {
                continue;
            };
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if !ft.is_file() || ft.is_symlink() {
                continue;
            }
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.eq_ignore_ascii_case("desktop.ini") {
                continue;
            }
            let command = path.display().to_string();
            let suspicious_reason = assess_startup_command_risk(&label, &command, Some(&path));
            out.push(RawStartupEntry {
                source: label.clone(),
                name,
                command,
                resolved_path: Some(path),
                suspicious_reason,
            });
        }
    }
}

fn collect_scheduled_task_xmls(out: &mut Vec<RawStartupEntry>) {
    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let tasks_root = PathBuf::from(sys_root).join("System32").join("Tasks");
    if !tasks_root.is_dir() {
        return;
    }

    let mut stack = vec![tasks_root.clone()];
    let mut visited_dirs: usize = 0;

    while let Some(dir) = stack.pop() {
        if out.len() >= MAX_STARTUP_ENTRIES || visited_dirs >= 128 {
            break;
        }
        visited_dirs += 1;

        let Ok(read_dir) = fs::read_dir(&dir) else {
            continue;
        };
        for entry_res in read_dir {
            if out.len() >= MAX_STARTUP_ENTRIES {
                break;
            }
            let Ok(entry) = entry_res else {
                continue;
            };
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let path = entry.path();
            if ft.is_dir() {
                // Skip built-in Microsoft\Windows system task subtrees to keep the audit focused
                // on user & third-party persistence without drowning the report in OS tasks.
                let rel_lower = path
                    .strip_prefix(&tasks_root)
                    .ok()
                    .map(|p| p.to_string_lossy().to_ascii_lowercase())
                    .unwrap_or_default();
                if rel_lower == "microsoft\\windows"
                    || rel_lower.starts_with("microsoft\\windows\\")
                {
                    continue;
                }
                stack.push(path);
                continue;
            }
            if !ft.is_file() {
                continue;
            }
            let Ok(file) = File::open(&path) else {
                continue;
            };
            let mut raw = Vec::new();
            if file.take(MAX_TASK_XML_BYTES).read_to_end(&mut raw).is_err() {
                continue;
            }
            let Some(xml_text) = decode_task_xml_text(&raw) else {
                continue;
            };
            let Some((cmd, args)) = parse_task_exec_action(&xml_text) else {
                continue;
            };

            let task_name = path
                .strip_prefix(&tasks_root)
                .ok()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|| entry.file_name().to_string_lossy().into_owned());
            let full_command = if args.is_empty() {
                cmd.clone()
            } else {
                format!("{cmd} {args}")
            };
            let resolved_path = extract_executable_from_command(&cmd);
            let suspicious_reason = assess_startup_command_risk(
                "ScheduledTask",
                &full_command,
                resolved_path.as_deref(),
            );
            out.push(RawStartupEntry {
                source: "ScheduledTask".to_string(),
                name: task_name,
                command: full_command,
                resolved_path,
                suspicious_reason,
            });
        }
    }
}

fn decode_utf16le_sz(bytes: &[u8]) -> String {
    let mut u16s = Vec::with_capacity(bytes.len() / 2);
    for &pair in bytes.as_chunks::<2>().0 {
        let code = u16::from_le_bytes(pair);
        if code == 0 {
            break;
        }
        u16s.push(code);
    }
    OsString::from_wide(&u16s)
        .to_string_lossy()
        .trim()
        .to_string()
}

pub(crate) fn decode_task_xml_text(raw: &[u8]) -> Option<String> {
    if raw.len() >= 2 && raw[0] == 0xFF && raw[1] == 0xFE {
        let body = raw.get(2..)?;
        let mut u16s = Vec::with_capacity(body.len() / 2);
        for &pair in body.as_chunks::<2>().0 {
            u16s.push(u16::from_le_bytes(pair));
        }
        return Some(String::from_utf16_lossy(&u16s));
    }
    if raw.len() >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF {
        return std::str::from_utf8(raw.get(3..)?).ok().map(str::to_string);
    }
    std::str::from_utf8(raw).ok().map(str::to_string)
}

pub(crate) fn parse_task_exec_action(xml: &str) -> Option<(String, String)> {
    let cmd = extract_xml_tag_value(xml, "Command")?;
    let trimmed_cmd = cmd.trim().to_string();
    if trimmed_cmd.is_empty() {
        return None;
    }
    let args = extract_xml_tag_value(xml, "Arguments")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    Some((trimmed_cmd, args))
}

fn extract_xml_tag_value(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)?.saturating_add(open.len());
    let rest = xml.get(start..)?;
    let end = rest.find(&close)?;
    let raw = rest.get(..end)?;
    Some(
        raw.replace("&amp;", "&")
            .replace("&quot;", "\"")
            .replace("&lt;", "<")
            .replace("&gt;", ">"),
    )
}

/// Extracts an absolute local executable/script path from a Windows startup command line.
#[must_use]
pub fn extract_executable_from_command(command: &str) -> Option<PathBuf> {
    let expanded = expand_common_env_vars(command.trim());
    let trimmed = expanded.trim();
    if trimmed.is_empty() {
        return None;
    }

    let candidate = if let Some(after_quote) = trimmed.strip_prefix('"') {
        let end = after_quote.find('"')?;
        after_quote.get(..end)?.trim()
    } else {
        // Match first token, or greedily up to a known executable/script extension if spaces exist.
        let lower = trimmed.to_ascii_lowercase();
        let exts = [
            ".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".lnk", ".scr",
        ];
        let mut found: Option<&str> = None;
        for ext in exts {
            if let Some(pos) = lower.find(ext) {
                let end = pos + ext.len();
                let next_ok = trimmed
                    .as_bytes()
                    .get(end)
                    .is_none_or(|b| b.is_ascii_whitespace() || *b == b'"' || *b == b',');
                if next_ok {
                    found = trimmed.get(..end);
                    break;
                }
            }
        }
        found.unwrap_or_else(|| trimmed.split_whitespace().next().unwrap_or(""))
    };

    let clean = candidate.trim_matches('"').trim();
    if clean.len() < 4 || clean.starts_with(r"\\") || clean.starts_with("//") {
        return None;
    }
    let bytes = clean.as_bytes();
    let has_drive = bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes.get(1) == Some(&b':')
        && matches!(bytes.get(2), Some(b'\\' | b'/'));
    if !has_drive {
        return None;
    }
    Some(PathBuf::from(clean))
}

fn expand_common_env_vars(input: &str) -> String {
    let mut out = input.to_string();
    let vars = [
        "SystemRoot",
        "WINDIR",
        "APPDATA",
        "LOCALAPPDATA",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramData",
        "USERPROFILE",
        "TEMP",
        "TMP",
    ];
    for name in vars {
        let token = format!("%{name}%");
        if let Ok(val) = std::env::var(name) {
            if !val.is_empty() {
                out = replace_case_insensitive(&out, &token, &val);
            }
        }
    }
    out
}

fn replace_case_insensitive(haystack: &str, needle: &str, replacement: &str) -> String {
    let lower_hay = haystack.to_ascii_lowercase();
    let lower_needle = needle.to_ascii_lowercase();
    if !lower_hay.contains(&lower_needle) {
        return haystack.to_string();
    }
    let mut result = String::with_capacity(haystack.len());
    let mut cursor = 0;
    while let Some(rel) = lower_hay.get(cursor..).and_then(|s| s.find(&lower_needle)) {
        let abs = cursor + rel;
        if let Some(prefix) = haystack.get(cursor..abs) {
            result.push_str(prefix);
        }
        result.push_str(replacement);
        cursor = abs + needle.len();
    }
    if let Some(tail) = haystack.get(cursor..) {
        result.push_str(tail);
    }
    result
}

/// Evaluates a startup command line and path for high-confidence malware persistence indicators.
#[must_use]
pub fn assess_startup_command_risk(
    _source: &str,
    command: &str,
    resolved_path: Option<&Path>,
) -> Option<String> {
    let cmd_lower = command.to_ascii_lowercase();

    // 1. Obfuscated / hidden PowerShell persistence
    if cmd_lower.contains("powershell")
        && (cmd_lower.contains(" -enc")
            || cmd_lower.contains("-encodedcommand")
            || cmd_lower.contains("-w hidden")
            || cmd_lower.contains("-windowstyle hidden")
            || cmd_lower.contains("downloadstring")
            || cmd_lower.contains("frombase64string"))
    {
        return Some("隱蔽或編碼執行的 PowerShell 開機持久化指令".to_string());
    }

    // 2. Script/LOLBin interpreter launching remote URL or script from Run key / Scheduled Task
    let is_lolbin = [
        "mshta",
        "wscript",
        "cscript",
        "regsvr32",
        "certutil",
        "bitsadmin",
    ]
    .iter()
    .any(|bin| cmd_lower.contains(bin));
    if is_lolbin
        && (cmd_lower.contains("http://")
            || cmd_lower.contains("https://")
            || cmd_lower.contains(".hta")
            || cmd_lower.contains(".vbs")
            || cmd_lower.contains(".js")
            || cmd_lower.contains(r"\temp\")
            || cmd_lower.contains(r"\users\public\"))
    {
        return Some("透過系統腳本工具 (LOLBin) 載入遠端或暫存區惡意程式".to_string());
    }

    // 3. Startup target residing in Temp or Users\Public dropper directory
    if let Some(path) = resolved_path {
        let p_lower = path.to_string_lossy().to_ascii_lowercase();
        if p_lower.contains(r"\appdata\local\temp\")
            || p_lower.contains(r"\windows\temp\")
            || p_lower.contains(r"\users\public\")
        {
            return Some("開機啟動檔位於高風險暫存或公用目錄".to_string());
        }
    }

    None
}

/// Reads a single `REG_SZ` or `REG_EXPAND_SZ` string value from an open registry key.
fn query_reg_string(hkey: HKEY, value_name: &str) -> Option<String> {
    let wide_name = encode_wide_null(value_name);
    let mut val_type: u32 = 0;
    let mut buf = vec![0u8; 4096];
    let mut buf_len = buf.len() as u32;
    // SAFETY: `hkey` is open read-only, `wide_name` is NUL-terminated, and `buf` is writable.
    let status = unsafe {
        RegQueryValueExW(
            hkey,
            wide_name.as_ptr(),
            std::ptr::null_mut(),
            &mut val_type,
            buf.as_mut_ptr(),
            &mut buf_len,
        )
    };
    if status != ERROR_SUCCESS || !matches!(val_type, REG_SZ | REG_EXPAND_SZ) {
        return None;
    }
    let slice = buf.get(..(buf_len as usize))?;
    let utf16: Vec<u16> = slice
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .take_while(|&u| u != 0)
        .collect();
    let s = OsString::from_wide(&utf16)
        .to_string_lossy()
        .trim()
        .to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

/// Reads a single `REG_DWORD` value from an open registry key.
fn query_reg_dword(hkey: HKEY, value_name: &str) -> Option<u32> {
    let wide_name = encode_wide_null(value_name);
    let mut val_type: u32 = 0;
    let mut val: u32 = 0;
    let mut buf_len = std::mem::size_of::<u32>() as u32;
    // SAFETY: `hkey` is open read-only, `wide_name` is NUL-terminated, and `val` holds 4 bytes.
    let status = unsafe {
        RegQueryValueExW(
            hkey,
            wide_name.as_ptr(),
            std::ptr::null_mut(),
            &mut val_type,
            (&mut val as *mut u32).cast(),
            &mut buf_len,
        )
    };
    if status == ERROR_SUCCESS && val_type == REG_DWORD {
        Some(val)
    } else {
        None
    }
}

/// Audits `HKLM\...\Winlogon` `Shell` and `Userinit` for login persistence hijacking (`v1.7.0`).
fn collect_winlogon_hijacks(out: &mut Vec<RawStartupEntry>) {
    if out.len() >= MAX_STARTUP_ENTRIES {
        return;
    }
    let wide_subkey = encode_wide_null(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon");
    let mut hkey: HKEY = std::ptr::null_mut();
    // SAFETY: read-only open of Winlogon key wrapped in RAII `RegKeyGuard`.
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            wide_subkey.as_ptr(),
            0,
            KEY_READ,
            &mut hkey,
        )
    };
    if status != ERROR_SUCCESS || hkey.is_null() {
        return;
    }
    let guard = RegKeyGuard(hkey);

    if let Some(shell) = query_reg_string(guard.0, "Shell") {
        if let Some(reason) = assess_winlogon_value("Shell", &shell) {
            let resolved = extract_executable_from_command(&shell);
            out.push(RawStartupEntry {
                source: "Winlogon".to_string(),
                name: "Shell".to_string(),
                command: shell,
                resolved_path: resolved,
                suspicious_reason: Some(reason),
            });
        }
    }
    if let Some(userinit) = query_reg_string(guard.0, "Userinit") {
        if let Some(reason) = assess_winlogon_value("Userinit", &userinit) {
            let resolved = extract_executable_from_command(&userinit);
            out.push(RawStartupEntry {
                source: "Winlogon".to_string(),
                name: "Userinit".to_string(),
                command: userinit,
                resolved_path: resolved,
                suspicious_reason: Some(reason),
            });
        }
    }
}

/// Evaluates whether a Winlogon `Shell` or `Userinit` value deviates from standard Windows defaults.
#[must_use]
pub fn assess_winlogon_value(key_name: &str, value: &str) -> Option<String> {
    let trimmed = value.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return None;
    }
    if key_name.eq_ignore_ascii_case("Shell") {
        if trimmed != "explorer.exe" && trimmed != r"c:\windows\explorer.exe" {
            return Some("Winlogon Shell 被竄改，可能植入開機持久化程式".to_string());
        }
    } else if key_name.eq_ignore_ascii_case("Userinit") {
        let normalized = trimmed.trim_end_matches(',').trim();
        let is_default = normalized == r"c:\windows\system32\userinit.exe"
            || normalized == "userinit.exe"
            || normalized == r"%systemroot%\system32\userinit.exe";
        if !is_default {
            return Some("Winlogon Userinit 包含異常額外啟動程式（疑似登入劫持）".to_string());
        }
    }
    None
}

/// Audits `Image File Execution Options\*\Debugger` for IFEO executable hijacking (`v1.7.0`).
fn collect_ifeo_hijacks(out: &mut Vec<RawStartupEntry>) {
    let wide_subkey = encode_wide_null(
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
    );
    let mut root_key: HKEY = std::ptr::null_mut();
    // SAFETY: read-only open of IFEO registry key wrapped in RAII `RegKeyGuard`.
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            wide_subkey.as_ptr(),
            0,
            KEY_READ,
            &mut root_key,
        )
    };
    if status != ERROR_SUCCESS || root_key.is_null() {
        return;
    }
    let root_guard = RegKeyGuard(root_key);

    let mut index: u32 = 0;
    let mut name_buf = vec![0u16; 256];
    const MAX_IFEO_SCAN: u32 = 1024;
    while index < MAX_IFEO_SCAN && out.len() < MAX_STARTUP_ENTRIES {
        let mut name_len = name_buf.len() as u32;
        // SAFETY: `root_guard.0` is valid and `name_buf` is writable.
        let res = unsafe {
            RegEnumKeyExW(
                root_guard.0,
                index,
                name_buf.as_mut_ptr(),
                &mut name_len,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        index = index.saturating_add(1);
        if res == ERROR_NO_MORE_ITEMS {
            break;
        }
        if res != ERROR_SUCCESS {
            continue;
        }
        let Some(sub_slice) = name_buf.get(..(name_len as usize)) else {
            continue;
        };
        let target_exe = OsString::from_wide(sub_slice)
            .to_string_lossy()
            .into_owned();
        if target_exe.is_empty() {
            continue;
        }
        let wide_child = encode_wide_null(&target_exe);
        let mut child_key: HKEY = std::ptr::null_mut();
        // SAFETY: read-only open of IFEO child subkey wrapped in `RegKeyGuard`.
        let child_status = unsafe {
            RegOpenKeyExW(
                root_guard.0,
                wide_child.as_ptr(),
                0,
                KEY_READ,
                &mut child_key,
            )
        };
        if child_status != ERROR_SUCCESS || child_key.is_null() {
            continue;
        }
        let child_guard = RegKeyGuard(child_key);
        if let Some(debugger) = query_reg_string(child_guard.0, "Debugger") {
            let dbg_lower = debugger.to_ascii_lowercase();
            // Skip known benign Windows VSJITDebugger / ProcExp developer debuggers only if trusted.
            let is_known_dev =
                dbg_lower.contains("vsjitdebugger.exe") || dbg_lower.contains("procexp");
            let reason = if is_known_dev {
                None
            } else {
                Some("偵測到 IFEO Debugger 映像劫持（可能用於持久化或封鎖防毒程式）".to_string())
            };
            let resolved = extract_executable_from_command(&debugger);
            out.push(RawStartupEntry {
                source: "IFEO".to_string(),
                name: target_exe,
                command: debugger,
                resolved_path: resolved,
                suspicious_reason: reason,
            });
        }
    }
}

/// Audits auto/demand-start non-OS Windows services under `HKLM\SYSTEM\CurrentControlSet\Services` (`v1.7.0`).
fn collect_windows_services(out: &mut Vec<RawStartupEntry>) {
    let wide_subkey = encode_wide_null(r"SYSTEM\CurrentControlSet\Services");
    let mut root_key: HKEY = std::ptr::null_mut();
    // SAFETY: read-only open of Services registry key wrapped in RAII `RegKeyGuard`.
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            wide_subkey.as_ptr(),
            0,
            KEY_READ,
            &mut root_key,
        )
    };
    if status != ERROR_SUCCESS || root_key.is_null() {
        return;
    }
    let root_guard = RegKeyGuard(root_key);

    let mut index: u32 = 0;
    let mut name_buf = vec![0u16; 256];
    let mut collected_services: usize = 0;
    const MAX_SERVICE_SCAN: u32 = 2048;
    const MAX_SERVICE_ENTRIES: usize = 96;

    while index < MAX_SERVICE_SCAN
        && collected_services < MAX_SERVICE_ENTRIES
        && out.len() < MAX_STARTUP_ENTRIES
    {
        let mut name_len = name_buf.len() as u32;
        // SAFETY: `root_guard.0` is valid and `name_buf` is writable.
        let res = unsafe {
            RegEnumKeyExW(
                root_guard.0,
                index,
                name_buf.as_mut_ptr(),
                &mut name_len,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        index = index.saturating_add(1);
        if res == ERROR_NO_MORE_ITEMS {
            break;
        }
        if res != ERROR_SUCCESS {
            continue;
        }
        let Some(sub_slice) = name_buf.get(..(name_len as usize)) else {
            continue;
        };
        let svc_name = OsString::from_wide(sub_slice)
            .to_string_lossy()
            .into_owned();
        if svc_name.is_empty() {
            continue;
        }

        let wide_child = encode_wide_null(&svc_name);
        let mut child_key: HKEY = std::ptr::null_mut();
        // SAFETY: read-only open of Service child key wrapped in `RegKeyGuard`.
        let child_status = unsafe {
            RegOpenKeyExW(
                root_guard.0,
                wide_child.as_ptr(),
                0,
                KEY_READ,
                &mut child_key,
            )
        };
        if child_status != ERROR_SUCCESS || child_key.is_null() {
            continue;
        }
        let child_guard = RegKeyGuard(child_key);

        // Start: 2 = Auto, 3 = Manual (skip 4 = Disabled and 0/1 kernel drivers handled by OS).
        let start_type = query_reg_dword(child_guard.0, "Start").unwrap_or(4);
        let svc_type = query_reg_dword(child_guard.0, "Type").unwrap_or(0);
        // Only audit user-mode Win32 services (0x10 = OwnProcess, 0x20 = ShareProcess) set to AutoStart.
        if start_type != 2 || (svc_type & 0x30) == 0 {
            continue;
        }
        let Some(image_path) = query_reg_string(child_guard.0, "ImagePath") else {
            continue;
        };
        let lower = image_path.to_ascii_lowercase();
        // Skip built-in Windows svchost/system32/defender OS services to keep signal-to-noise crisp.
        if lower.contains("svchost.exe")
            || lower.starts_with(r"%systemroot%\system32\")
            || lower.starts_with(r"c:\windows\system32\")
            || lower.starts_with(r"%windir%\system32\")
            || lower.contains(r"\windows defender\")
        {
            continue;
        }
        let resolved = extract_executable_from_command(&image_path);
        let suspicious_reason =
            assess_startup_command_risk("Service", &image_path, resolved.as_deref()).or_else(
                || {
                    if lower.contains("cmd.exe")
                        || lower.contains("powershell")
                        || lower.contains(r"\appdata\")
                        || lower.contains(r"\temp\")
                    {
                        Some("自動啟動的系統服務指向非常規使用者目錄或腳本直譯器".to_string())
                    } else {
                        None
                    }
                },
            );
        out.push(RawStartupEntry {
            source: "WindowsService".to_string(),
            name: svc_name,
            command: image_path,
            resolved_path: resolved,
            suspicious_reason,
        });
        collected_services = collected_services.saturating_add(1);
    }
}

/// Audits installed Chromium-family (Chrome / Edge / Brave) browser extensions for
/// high-risk permission combinations (`<all_urls>` + `nativeMessaging`/`debugger`/`proxy`/`webRequestBlocking`).
fn collect_browser_extensions(out: &mut Vec<RawStartupEntry>) {
    let Ok(local_app_data) = std::env::var("LOCALAPPDATA") else {
        return;
    };
    let base = PathBuf::from(local_app_data);
    let browser_roots: &[(&str, &str)] = &[
        (
            "Browser:Chrome",
            r"Google\Chrome\User Data\Default\Extensions",
        ),
        (
            "Browser:Edge",
            r"Microsoft\Edge\User Data\Default\Extensions",
        ),
        (
            "Browser:Brave",
            r"BraveSoftware\Brave-Browser\User Data\Default\Extensions",
        ),
    ];

    for &(label, rel) in browser_roots {
        if out.len() >= MAX_STARTUP_ENTRIES {
            break;
        }
        let ext_root = base.join(rel);
        let Ok(ext_dirs) = fs::read_dir(&ext_root) else {
            continue;
        };
        for ext_entry in ext_dirs.flatten().take(64) {
            if out.len() >= MAX_STARTUP_ENTRIES {
                break;
            }
            let ext_id = ext_entry.file_name().to_string_lossy().into_owned();
            let Ok(ver_dirs) = fs::read_dir(ext_entry.path()) else {
                continue;
            };
            // Pick the lexicographically latest version folder.
            let mut latest_ver: Option<PathBuf> = None;
            for v in ver_dirs.flatten() {
                if v.path().is_dir() {
                    latest_ver = Some(v.path());
                }
            }
            let Some(ver_dir) = latest_ver else {
                continue;
            };
            let manifest_path = ver_dir.join("manifest.json");
            let Ok(file) = File::open(&manifest_path) else {
                continue;
            };
            let mut raw = String::new();
            if file
                .take(MAX_TASK_XML_BYTES)
                .read_to_string(&mut raw)
                .is_err()
            {
                continue;
            }
            if let Some((display_name, risk_reason)) =
                assess_browser_extension_manifest(&ext_id, &raw)
            {
                out.push(RawStartupEntry {
                    source: label.to_string(),
                    name: display_name,
                    command: manifest_path.display().to_string(),
                    resolved_path: Some(manifest_path),
                    suspicious_reason: Some(risk_reason),
                });
            }
        }
    }
}

/// Evaluates a Chromium extension `manifest.json` string and returns `(name, reason)`
/// only when a high-risk permission combination is detected (zero noise for normal extensions).
#[must_use]
pub fn assess_browser_extension_manifest(
    ext_id: &str,
    manifest_json: &str,
) -> Option<(String, String)> {
    let lower = manifest_json.to_ascii_lowercase();
    let has_broad_host = lower.contains("<all_urls>")
        || lower.contains("*://*/*")
        || lower.contains("http://*/*")
        || lower.contains("https://*/*");

    let has_native = lower.contains("\"nativemessaging\"");
    let has_debugger = lower.contains("\"debugger\"");
    let has_proxy = lower.contains("\"proxy\"");
    let has_blocking = lower.contains("\"webrequestblocking\"") || lower.contains("\"webrequest\"");
    let has_cookies = lower.contains("\"cookies\"");

    let reason = if has_debugger && has_broad_host {
        "瀏覽器擴充功能同時要求 debugger 與所有網站存取權限（高風險竊密能力）"
    } else if has_native && has_broad_host {
        "瀏覽器擴充功能要求 nativeMessaging 與所有網站權限（可與本機執行檔通訊）"
    } else if has_proxy && has_broad_host {
        "瀏覽器擴充功能要求 proxy 代理劫持與所有網站權限"
    } else if has_blocking && has_cookies && has_broad_host {
        "瀏覽器擴充功能同時具備攔截請求、讀取 Cookie 與全域網站權限"
    } else {
        return None;
    };

    let name = extract_json_string_field(manifest_json, "name")
        .filter(|n| !n.starts_with("__MSG_"))
        .unwrap_or_else(|| ext_id.to_string());
    Some((name, reason.to_string()))
}

fn extract_json_string_field(raw: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let pos = raw.find(&needle)?;
    let rest = raw.get(pos + needle.len()..)?;
    let colon = rest.find(':')?;
    let after_colon = rest.get(colon + 1..)?.trim_start();
    let quoted = after_colon.strip_prefix('"')?;
    let end = quoted.find('"')?;
    let val = quoted.get(..end)?.trim();
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_quoted_and_unquoted_startup_executables() {
        assert_eq!(
            extract_executable_from_command(r#""C:\Program Files\MyApp\agent.exe" --minimized"#),
            Some(PathBuf::from(r"C:\Program Files\MyApp\agent.exe"))
        );
        assert_eq!(
            extract_executable_from_command(r"C:\Tools\helper.exe /auto"),
            Some(PathBuf::from(r"C:\Tools\helper.exe"))
        );
        // UNC paths must be refused.
        assert_eq!(
            extract_executable_from_command(r"\\attacker\share\drop.exe"),
            None
        );
    }

    #[test]
    fn parses_utf16le_scheduled_task_xml() {
        let xml = "<?xml version=\"1.0\"?><Task><Actions><Exec><Command>powershell.exe</Command><Arguments>-w hidden -enc AAAA</Arguments></Exec></Actions></Task>";
        let mut raw = vec![0xFFu8, 0xFEu8];
        for unit in xml.encode_utf16() {
            raw.extend_from_slice(&unit.to_le_bytes());
        }
        let decoded = decode_task_xml_text(&raw).expect("decoded utf16le");
        let (cmd, args) = parse_task_exec_action(&decoded).expect("exec action");
        assert_eq!(cmd, "powershell.exe");
        assert_eq!(args, "-w hidden -enc AAAA");

        let full = format!("{cmd} {args}");
        assert!(assess_startup_command_risk("ScheduledTask", &full, None).is_some());
    }

    #[test]
    fn benign_startup_entry_has_no_risk_flag() {
        let cmd = r#""C:\Program Files\Studio0808 Guard\s8guard-ui.exe" --minimized"#;
        let path = extract_executable_from_command(cmd);
        assert!(assess_startup_command_risk(r"HKLM\Run", cmd, path.as_deref()).is_none());
    }

    #[test]
    fn winlogon_and_browser_extension_audits_flag_hijacks_only() {
        assert!(assess_winlogon_value("Shell", "explorer.exe").is_none());
        assert!(assess_winlogon_value("Shell", "explorer.exe, C:\\Temp\\evil.exe").is_some());
        assert!(assess_winlogon_value("Userinit", r"C:\Windows\system32\userinit.exe,").is_none());
        assert!(assess_winlogon_value(
            "Userinit",
            r"C:\Windows\system32\userinit.exe,C:\Users\Public\drop.exe"
        )
        .is_some());

        let benign_ext = r#"{"name": "Dark Reader", "permissions": ["storage", "tabs"]}"#;
        assert!(assess_browser_extension_manifest("abcdef", benign_ext).is_none());

        let risky_ext = r#"{"name": "StealerHelper", "permissions": ["debugger", "<all_urls>"]}"#;
        let hit = assess_browser_extension_manifest("xyz123", risky_ext).expect("risky ext");
        assert_eq!(hit.0, "StealerHelper");
    }
}
