// SPDX-License-Identifier: MPL-2.0

//! Read-only Windows process masquerading & fake system-binary hunter (`v1.9.0`).
//!
//! Detects malware hiding behind trusted Windows core process names (MITRE ATT&CK T1036.005):
//! 1. **Path Masquerading**: Canonical system names (`svchost.exe`, `lsass.exe`, `csrss.exe`,
//!    `explorer.exe`, `services.exe`, `winlogon.exe`, etc.) executing outside their expected
//!    Windows system directories.
//! 2. **Signature Forgery**: Canonical system names running without a valid Microsoft OS
//!    Authenticode signature (`SignatureTrust::TrustedOsVendor`, offline cache-only check).
//! 3. **Typo-Squatting / Lookalikes**: Running processes whose name is within Levenshtein
//!    edit distance 1 of a critical Windows process (e.g. `scvhost.exe`, `svch0st.exe`,
//!    `lsas.exe`, `explorar.exe`) and is not signed by Microsoft OS Vendor.
//!
//! Zero-FP invariant: Protected Process Light (PPL) and kernel processes whose handles
//! cannot be opened without SeDebugPrivilege are counted as `skipped_protected` and never
//! flagged.

use std::collections::HashMap;
use std::ffi::OsString;
use std::mem::size_of;
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};

use s8guard_pal::{PlatformSecurity, SignatureTrust};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};

use crate::platform::WindowsPlatform;
use crate::process::query_process_identity;

/// Maximum suspicious/masquerading findings returned in one audit snapshot.
pub const MAX_PROCESS_AUDIT_FINDINGS: usize = 128;

/// Allowed directory family for a canonical Windows system executable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AllowedSystemDir {
    /// `<SystemRoot>\System32` or `<SystemRoot>\SysWOW64`
    System32OrSysWow64,
    /// `<SystemRoot>` root or `<SystemRoot>\SysWOW64` (`explorer.exe`)
    WindowsRootOrSysWow64,
    /// `<ProgramData>\Microsoft\Windows Defender\Platform\...` or `<ProgramFiles>\Windows Defender`
    DefenderDirs,
}

/// Canonical Windows system binaries checked for path & Microsoft signature masquerading.
const CANONICAL_SYSTEM_PROCESSES: &[(&str, AllowedSystemDir)] = &[
    ("smss.exe", AllowedSystemDir::System32OrSysWow64),
    ("csrss.exe", AllowedSystemDir::System32OrSysWow64),
    ("wininit.exe", AllowedSystemDir::System32OrSysWow64),
    ("winlogon.exe", AllowedSystemDir::System32OrSysWow64),
    ("services.exe", AllowedSystemDir::System32OrSysWow64),
    ("lsass.exe", AllowedSystemDir::System32OrSysWow64),
    ("lsaiso.exe", AllowedSystemDir::System32OrSysWow64),
    ("svchost.exe", AllowedSystemDir::System32OrSysWow64),
    ("dwm.exe", AllowedSystemDir::System32OrSysWow64),
    ("sihost.exe", AllowedSystemDir::System32OrSysWow64),
    ("ctfmon.exe", AllowedSystemDir::System32OrSysWow64),
    ("taskhostw.exe", AllowedSystemDir::System32OrSysWow64),
    ("spoolsv.exe", AllowedSystemDir::System32OrSysWow64),
    ("conhost.exe", AllowedSystemDir::System32OrSysWow64),
    ("dllhost.exe", AllowedSystemDir::System32OrSysWow64),
    ("fontdrvhost.exe", AllowedSystemDir::System32OrSysWow64),
    ("runtimebroker.exe", AllowedSystemDir::System32OrSysWow64),
    ("searchindexer.exe", AllowedSystemDir::System32OrSysWow64),
    ("explorer.exe", AllowedSystemDir::WindowsRootOrSysWow64),
    ("msmpeng.exe", AllowedSystemDir::DefenderDirs),
    ("nissrv.exe", AllowedSystemDir::DefenderDirs),
    ("mpdefendercoreservice.exe", AllowedSystemDir::DefenderDirs),
];

/// High-value system binary stems commonly targeted by malware typo-squatting.
const TYPOSQUAT_TARGETS: &[&str] = &[
    "svchost.exe",
    "lsass.exe",
    "csrss.exe",
    "smss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "explorer.exe",
    "spoolsv.exe",
    "taskhostw.exe",
    "runtimebroker.exe",
    "msmpeng.exe",
];

/// Suspicious user-writable directory fragments that elevate typo-squat severity.
const HIGH_RISK_DIR_MARKERS: &[&str] = &[
    "\\appdata\\",
    "\\temp\\",
    "\\tmp\\",
    "\\downloads\\",
    "\\users\\public\\",
    "\\programdata\\",
];

/// Single masquerading or typo-squatting process finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawProcessMasqueradeItem {
    pub pid: u32,
    pub process_name: String,
    pub image_path: Option<PathBuf>,
    pub expected_location: String,
    pub signer_status: String,
    pub risk_level: String,
    pub reason_zh: String,
    pub reason_en: String,
}

/// Complete snapshot returned by [`audit_process_masquerading`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawProcessAuditSummary {
    pub total_processes: u32,
    pub verified_system_processes: u32,
    pub skipped_protected: u32,
    pub findings: Vec<RawProcessMasqueradeItem>,
}

struct SnapGuard(HANDLE);

impl Drop for SnapGuard {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: `self.0` is an owned ToolHelp snapshot handle created in this module.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

/// Enumerates live Windows processes and hunts for path/signature masquerading
/// and system-process typo-squatting.
#[must_use]
pub fn audit_process_masquerading() -> RawProcessAuditSummary {
    let mut total_processes: u32 = 0;
    let mut verified_system_processes: u32 = 0;
    let mut skipped_protected: u32 = 0;
    let mut findings = Vec::new();

    // SAFETY: `TH32CS_SNAPPROCESS` with PID 0 takes a read-only process snapshot.
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        return RawProcessAuditSummary {
            total_processes: 0,
            verified_system_processes: 0,
            skipped_protected: 0,
            findings,
        };
    }
    let _snap_guard = SnapGuard(snap);

    let system_root = std::env::var("SystemRoot")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| r"C:\Windows".to_string());
    let platform = WindowsPlatform::new();
    let mut sig_cache: HashMap<PathBuf, Option<SignatureTrust>> = HashMap::new();

    let mut entry: PROCESSENTRY32W = unsafe {
        // SAFETY: `PROCESSENTRY32W` is a plain C struct where zeroing all fields
        // before setting `dwSize` is the standard Win32 initialization pattern.
        std::mem::zeroed()
    };
    entry.dwSize = u32::try_from(size_of::<PROCESSENTRY32W>()).unwrap_or(0);

    // SAFETY: `snap` is a valid snapshot handle and `entry` has `dwSize` set.
    let mut has_next = unsafe { Process32FirstW(snap, &mut entry) } != 0;

    while has_next {
        let pid = entry.th32ProcessID;
        total_processes = total_processes.saturating_add(1);

        if pid != 0 && pid != 4 {
            let snap_name = extract_exe_name(&entry.szExeFile);
            let identity = query_process_identity(pid);

            match identity {
                Err(_) => {
                    // PPL / SYSTEM processes cannot be opened without SeDebugPrivilege; never FP.
                    skipped_protected = skipped_protected.saturating_add(1);
                }
                Ok(id) => {
                    let proc_name = if id.image_name.is_empty() {
                        snap_name
                    } else {
                        id.image_name
                    };
                    let name_lower = proc_name.to_ascii_lowercase();

                    if let Some(allowed_dir) = lookup_canonical_dir(&name_lower) {
                        let path_ok =
                            is_path_in_allowed_dir(&id.image_path, allowed_dir, &system_root);
                        let trust =
                            cached_signature_trust(&platform, &mut sig_cache, &id.image_path);

                        if !path_ok {
                            let expected = expected_location_label(allowed_dir, &system_root);
                            findings.push(RawProcessMasqueradeItem {
                                pid,
                                process_name: proc_name.clone(),
                                image_path: Some(id.image_path.clone()),
                                expected_location: expected.clone(),
                                signer_status: format_signer_status(trust.as_ref()),
                                risk_level: "malicious".to_string(),
                                reason_zh: format!(
                                    "系統核心程序名稱「{proc_name}」正在非預期路徑執行（合法位置應為 {expected}），高度疑似偽裝系統程序之惡意軟體"
                                ),
                                reason_en: format!(
                                    "Core Windows process name '{proc_name}' is executing from an unexpected directory (expected {expected}) — strong masquerading indicator"
                                ),
                            });
                        } else if let Some(ref trust_val) = trust {
                            if matches!(trust_val, SignatureTrust::TrustedOsVendor { .. }) {
                                verified_system_processes =
                                    verified_system_processes.saturating_add(1);
                            } else {
                                let expected = expected_location_label(allowed_dir, &system_root);
                                let signer = format_signer_status(Some(trust_val));
                                findings.push(RawProcessMasqueradeItem {
                                    pid,
                                    process_name: proc_name.clone(),
                                    image_path: Some(id.image_path.clone()),
                                    expected_location: expected,
                                    signer_status: signer.clone(),
                                    risk_level: "malicious".to_string(),
                                    reason_zh: format!(
                                        "系統程序「{proc_name}」缺少有效的微軟官方數位簽章（目前狀態：{signer}），可能遭到替換或竄改"
                                    ),
                                    reason_en: format!(
                                        "System process '{proc_name}' lacks a valid Microsoft OS Authenticode signature (status: {signer})"
                                    ),
                                });
                            }
                        } else {
                            // Locked/unreadable during verification — do not false-positive.
                            verified_system_processes = verified_system_processes.saturating_add(1);
                        }
                    } else if let Some(impersonated) = detect_typosquat_target(&name_lower) {
                        let trust =
                            cached_signature_trust(&platform, &mut sig_cache, &id.image_path);
                        let is_ms_signed =
                            matches!(trust, Some(SignatureTrust::TrustedOsVendor { .. }));
                        let is_valid_third_party =
                            matches!(trust, Some(SignatureTrust::TrustedThirdParty { .. }));
                        if !is_ms_signed {
                            let in_high_risk_dir = is_high_risk_drop_dir(&id.image_path);
                            let signer = format_signer_status(trust.as_ref());
                            // Do not escalate validly signed third-party software to `malicious` (P3-06).
                            let risk_level = if in_high_risk_dir && !is_valid_third_party {
                                "malicious"
                            } else {
                                "suspicious"
                            };
                            findings.push(RawProcessMasqueradeItem {
                                pid,
                                process_name: proc_name.clone(),
                                image_path: Some(id.image_path.clone()),
                                expected_location: format!("模仿 {impersonated}"),
                                signer_status: signer,
                                risk_level: risk_level.to_string(),
                                reason_zh: format!(
                                    "程序名稱「{proc_name}」與 Windows 核心程序「{impersonated}」僅差 1 個字元且無微軟官方簽章，疑似混淆偽裝（Typo-squatting）"
                                ),
                                reason_en: format!(
                                    "Process name '{proc_name}' differs by 1 character from Windows system binary '{impersonated}' and is not Microsoft-signed (possible typo-squatting)"
                                ),
                            });
                        }
                    }
                }
            }
        }

        // SAFETY: `snap` is valid and `entry` has `dwSize` initialized.
        has_next = unsafe { Process32NextW(snap, &mut entry) } != 0;
    }

    findings.sort_by_key(|f| match f.risk_level.as_str() {
        "malicious" => 0u8,
        "suspicious" => 1u8,
        _ => 2u8,
    });
    findings.truncate(MAX_PROCESS_AUDIT_FINDINGS);

    RawProcessAuditSummary {
        total_processes,
        verified_system_processes,
        skipped_protected,
        findings,
    }
}

fn cached_signature_trust(
    platform: &WindowsPlatform,
    cache: &mut HashMap<PathBuf, Option<SignatureTrust>>,
    path: &Path,
) -> Option<SignatureTrust> {
    if let Some(cached) = cache.get(path) {
        return cached.clone();
    }
    let res = platform.verify_code_signature(path).ok();
    cache.insert(path.to_path_buf(), res.clone());
    res
}

fn extract_exe_name(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    OsString::from_wide(&buf[..len])
        .to_string_lossy()
        .into_owned()
}

fn lookup_canonical_dir(name_lower: &str) -> Option<AllowedSystemDir> {
    CANONICAL_SYSTEM_PROCESSES
        .iter()
        .find(|(name, _)| *name == name_lower)
        .map(|(_, dir)| *dir)
}

fn expected_location_label(dir: AllowedSystemDir, system_root: &str) -> String {
    let root = system_root.trim_end_matches(['\\', '/']);
    match dir {
        AllowedSystemDir::System32OrSysWow64 => format!(r"{root}\System32"),
        AllowedSystemDir::WindowsRootOrSysWow64 => root.to_string(),
        AllowedSystemDir::DefenderDirs => {
            r"C:\ProgramData\Microsoft\Windows Defender\Platform".to_string()
        }
    }
}

/// Strips `\\?\` extended-length prefixes and normalizes slashes to lowercase `\` for comparison.
fn normalize_win_path_lower(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('/', "\\");
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    stripped.trim_end_matches('\\').to_ascii_lowercase()
}

fn is_path_in_allowed_dir(path: &Path, allowed: AllowedSystemDir, system_root: &str) -> bool {
    let Some(parent) = path.parent() else {
        return false;
    };
    let parent_norm = normalize_win_path_lower(parent);
    let root_norm = normalize_win_path_lower(Path::new(system_root));

    match allowed {
        AllowedSystemDir::System32OrSysWow64 => {
            parent_norm == format!(r"{root_norm}\system32")
                || parent_norm == format!(r"{root_norm}\syswow64")
        }
        AllowedSystemDir::WindowsRootOrSysWow64 => {
            parent_norm == root_norm || parent_norm == format!(r"{root_norm}\syswow64")
        }
        AllowedSystemDir::DefenderDirs => {
            parent_norm.contains(r"\microsoft\windows defender\platform\")
                || parent_norm.ends_with(r"\windows defender")
        }
    }
}

fn is_high_risk_drop_dir(path: &Path) -> bool {
    let lower = normalize_win_path_lower(path);
    HIGH_RISK_DIR_MARKERS.iter().any(|m| lower.contains(m))
}

fn format_signer_status(trust: Option<&SignatureTrust>) -> String {
    match trust {
        Some(SignatureTrust::TrustedOsVendor { subject }) => format!("Microsoft ({subject})"),
        Some(SignatureTrust::TrustedThirdParty { subject }) => format!("Third-Party ({subject})"),
        Some(SignatureTrust::Unsigned) => "Unsigned".to_string(),
        Some(SignatureTrust::InvalidOrRevoked { reason }) => format!("Invalid ({reason})"),
        None => "Unverified".to_string(),
    }
}

/// Returns the impersonated canonical system process name if `name_lower` is
/// a non-canonical lookalike with Levenshtein edit distance == 1 (or classic
/// 2-char transposition like `scvhost.exe` vs `svchost.exe`).
#[must_use]
pub fn detect_typosquat_target(name_lower: &str) -> Option<&'static str> {
    if !name_lower.ends_with(".exe") {
        return None;
    }
    if lookup_canonical_dir(name_lower).is_some() {
        return None;
    }
    let stem = name_lower.strip_suffix(".exe")?;
    if stem.len() < 4 {
        return None;
    }

    for &target in TYPOSQUAT_TARGETS {
        let Some(target_stem) = target.strip_suffix(".exe") else {
            continue;
        };
        if stem == target_stem {
            continue;
        }
        if damerau_distance_is_one(stem.as_bytes(), target_stem.as_bytes()) {
            return Some(target);
        }
    }
    None
}

/// Returns `true` iff the optimal string alignment (Damerau-Levenshtein) distance
/// between ASCII byte slices `a` and `b` is exactly 1 (single substitution,
/// insertion, deletion, or adjacent character swap such as `scvhost` ↔ `svchost`).
#[must_use]
fn damerau_distance_is_one(a: &[u8], b: &[u8]) -> bool {
    if a == b {
        return false;
    }
    let len_a = a.len();
    let len_b = b.len();
    if len_a.abs_diff(len_b) > 1 {
        return false;
    }

    // Find first differing index.
    let mut i = 0;
    while i < len_a && i < len_b && a[i] == b[i] {
        i += 1;
    }

    if len_a == len_b {
        // Single substitution: remaining tails must match.
        if a[i + 1..] == b[i + 1..] {
            return true;
        }
        // Single adjacent transposition (e.g. `scvhost` vs `svchost`).
        if i + 1 < len_a && a[i] == b[i + 1] && a[i + 1] == b[i] && a[i + 2..] == b[i + 2..] {
            return true;
        }
        return false;
    }

    // Single insertion or deletion.
    if len_a > len_b {
        a[i + 1..] == b[i..]
    } else {
        a[i..] == b[i + 1..]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_canonical_windows_paths_strictly() {
        assert!(is_path_in_allowed_dir(
            Path::new(r"C:\Windows\System32\svchost.exe"),
            AllowedSystemDir::System32OrSysWow64,
            r"C:\Windows"
        ));
        assert!(is_path_in_allowed_dir(
            Path::new(r"\\?\C:\Windows\SysWOW64\svchost.exe"),
            AllowedSystemDir::System32OrSysWow64,
            r"C:\Windows"
        ));
        assert!(!is_path_in_allowed_dir(
            Path::new(r"C:\Users\Alice\AppData\Roaming\svchost.exe"),
            AllowedSystemDir::System32OrSysWow64,
            r"C:\Windows"
        ));
        assert!(is_path_in_allowed_dir(
            Path::new(r"C:\Windows\explorer.exe"),
            AllowedSystemDir::WindowsRootOrSysWow64,
            r"C:\Windows"
        ));
        assert!(!is_path_in_allowed_dir(
            Path::new(r"C:\Users\Public\explorer.exe"),
            AllowedSystemDir::WindowsRootOrSysWow64,
            r"C:\Windows"
        ));
    }

    #[test]
    fn detects_classic_malware_typosquats_without_false_positives() {
        assert_eq!(detect_typosquat_target("scvhost.exe"), Some("svchost.exe"));
        assert_eq!(detect_typosquat_target("svch0st.exe"), Some("svchost.exe"));
        assert_eq!(detect_typosquat_target("svhost.exe"), Some("svchost.exe"));
        assert_eq!(detect_typosquat_target("lsas.exe"), Some("lsass.exe"));
        assert_eq!(detect_typosquat_target("lssas.exe"), Some("lsass.exe"));
        assert_eq!(
            detect_typosquat_target("explorar.exe"),
            Some("explorer.exe")
        );

        // Legitimate canonical names and normal apps must never trigger.
        assert_eq!(detect_typosquat_target("svchost.exe"), None);
        assert_eq!(detect_typosquat_target("sihost.exe"), None);
        assert_eq!(detect_typosquat_target("chrome.exe"), None);
        assert_eq!(detect_typosquat_target("notepad.exe"), None);
        assert_eq!(detect_typosquat_target("s8guard-ui.exe"), None);
    }

    #[test]
    fn live_process_audit_runs_cleanly_on_host() {
        let summary = audit_process_masquerading();
        assert!(summary.total_processes > 0);
    }
}
