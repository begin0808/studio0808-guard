// SPDX-License-Identifier: MPL-2.0

//! Read-only Windows `hosts` file hijack & DNS anomaly auditor + safe reset helper (`v1.9.0`).
//!
//! Detects:
//! 1. **AV / Windows Update Blinding**: Malware adding `0.0.0.0` / `127.0.0.1` entries for
//!    security vendors, Microsoft Update, GitHub, or Studio0808 Guard.
//! 2. **Phishing / Pharming Redirection**: Redirecting high-value banking, identity, cloud,
//!    or crypto domains (or any public FQDN) to non-loopback external IP addresses.
//! 3. **Threat-Intel IOC Matches**: `hosts` targets or active Windows interface DNS servers
//!    matching Feodo Tracker / ThreatFox C2 IPs or URLhaus / ThreatFox malicious domains.

use std::collections::HashSet;
use std::ffi::OsString;
use std::net::{IpAddr, Ipv4Addr};
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};

use s8guard_types::S8Error;
use windows_sys::Win32::Foundation::{ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE,
    KEY_READ, REG_EXPAND_SZ, REG_SZ,
};

use crate::net_audit::is_non_public_ipv4;

/// Maximum `hosts` file size inspected in memory (2 MiB).
const MAX_HOSTS_BYTES: u64 = 2 * 1024 * 1024;
/// Maximum parsed entries returned to IPC/UI to stay well under the 1 MiB NDJSON limit.
pub const MAX_HOSTS_ENTRIES: usize = 256;

/// Canonical clean default Windows `hosts` file written on user-confirmed reset.
pub const DEFAULT_WINDOWS_HOSTS_CONTENT: &str = "\
# Copyright (c) 1993-2009 Microsoft Corp.\r\n\
#\r\n\
# Restored to clean default by Studio0808 Guard.\r\n\
#\r\n\
# localhost name resolution is handled within DNS itself.\r\n\
#\t127.0.0.1       localhost\r\n\
#\t::1             localhost\r\n";

/// Security, AV, threat-intel, and OS update domains that malware commonly sinkholes.
/// Deliberately excludes broad `microsoft.com` / `github.com` roots so privacy telemetry
/// blocklists (`vortex.data.microsoft.com`, `watson.telemetry.microsoft.com`) and manual
/// GitHub mirror entries do not produce false `malicious` alarms (P2-08 fix).
const SECURITY_PROTECTED_DOMAINS: &[&str] = &[
    "windowsupdate.com",
    "windowsupdate.microsoft.com",
    "update.microsoft.com",
    "wdcp.microsoft.com",
    "definitionupdates.microsoft.com",
    "defender.microsoft.com",
    "security.microsoft.com",
    "virustotal.com",
    "malwarebytes.com",
    "kaspersky.com",
    "eset.com",
    "bitdefender.com",
    "avast.com",
    "avg.com",
    "norton.com",
    "mcafee.com",
    "trendmicro.com",
    "sophos.com",
    "crowdstrike.com",
    "abuse.ch",
    "studio0808",
    "begin0808.github.io",
];

/// High-value identity, banking, payment, and crypto domains targeted by pharming attacks.
const HIGH_VALUE_PHARMING_DOMAINS: &[&str] = &[
    "google.com",
    "accounts.google.com",
    "apple.com",
    "icloud.com",
    "paypal.com",
    "login.live.com",
    "login.microsoftonline.com",
    "binance.com",
    "coinbase.com",
    "kraken.com",
    "metamask.io",
    "facebook.com",
    "instagram.com",
    "line.me",
    "chase.com",
    "bankofamerica.com",
    "esunbank.com.tw",
    "cathaybk.com.tw",
    "ctbcbank.com",
    "fubon.com",
    "taishinbank.com.tw",
    "post.gov.tw",
    "bot.com.tw",
    "megabank.com.tw",
];

/// Local/development TLDs that legitimately map to private or custom IPs.
const LOCAL_DEV_TLDS: &[&str] = &[
    ".local",
    ".lan",
    ".internal",
    ".localhost",
    ".test",
    ".home",
    ".arpa",
    ".corp",
    ".intranet",
];

/// Single parsed active mapping from Windows `hosts`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawHostsEntry {
    pub line_number: u32,
    pub ip: String,
    pub hostname: String,
    pub risk_level: String,
    pub reason_zh: Option<String>,
    pub reason_en: Option<String>,
}

/// Complete Windows `hosts` and DNS audit snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawHostsAuditSummary {
    pub hosts_path: PathBuf,
    pub total_entries: u32,
    pub flagged_count: u32,
    pub dns_servers: Vec<String>,
    pub suspicious_dns_servers: Vec<String>,
    pub entries: Vec<RawHostsEntry>,
}

struct RegGuard(HKEY);

impl Drop for RegGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was opened read-only by `RegOpenKeyExW`.
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }
}

/// Returns the canonical Windows `hosts` path (`%SystemRoot%\System32\drivers\etc\hosts`).
#[must_use]
pub fn default_hosts_path() -> PathBuf {
    let root = std::env::var("SystemRoot")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| r"C:\Windows".to_string());
    PathBuf::from(root)
        .join("System32")
        .join("drivers")
        .join("etc")
        .join("hosts")
}

/// Audits the Windows `hosts` file and active network interface DNS servers
/// against `c2_ips` and `malicious_domains`.
#[must_use]
pub fn audit_windows_hosts_and_dns(
    c2_ips: &HashSet<Ipv4Addr>,
    malicious_domains: &HashSet<String>,
) -> RawHostsAuditSummary {
    let hosts_path = default_hosts_path();
    let content = read_bounded_hosts(&hosts_path).unwrap_or_default();
    let entries = parse_and_assess_hosts(&content, c2_ips, malicious_domains);

    let total_entries = u32::try_from(entries.len()).unwrap_or(u32::MAX);
    let flagged_count = u32::try_from(entries.iter().filter(|e| e.risk_level != "safe").count())
        .unwrap_or(u32::MAX);

    let dns_servers = enumerate_windows_dns_servers();
    let suspicious_dns_servers: Vec<String> = dns_servers
        .iter()
        .filter(|srv| {
            srv.parse::<Ipv4Addr>()
                .ok()
                .is_some_and(|ip| c2_ips.contains(&ip))
        })
        .cloned()
        .collect();

    RawHostsAuditSummary {
        hosts_path,
        total_entries,
        flagged_count,
        dns_servers,
        suspicious_dns_servers,
        entries,
    }
}

/// Backs up the current Windows `hosts` file into `backup_dir` and resets it to
/// Microsoft's clean default template.
pub fn reset_windows_hosts_file(
    backup_dir: &Path,
    timestamp_tag: &str,
) -> Result<PathBuf, S8Error> {
    let hosts_path = default_hosts_path();
    std::fs::create_dir_all(backup_dir)?;

    let safe_tag: String = timestamp_tag
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(32)
        .collect();
    let tag = if safe_tag.is_empty() {
        "backup".to_string()
    } else {
        safe_tag
    };
    let backup_path = backup_dir.join(format!("hosts-{tag}.bak"));

    if hosts_path.exists() {
        let existing = read_bounded_hosts(&hosts_path)?;
        std::fs::write(&backup_path, existing.as_bytes())?;
    } else {
        std::fs::write(&backup_path, b"")?;
    }

    std::fs::write(&hosts_path, DEFAULT_WINDOWS_HOSTS_CONTENT.as_bytes()).map_err(|err| {
        if err.kind() == std::io::ErrorKind::PermissionDenied {
            S8Error::Platform(
                "無法寫入系統 hosts 檔（需要系統管理員權限，請以系統管理員身分重啟服務或手動編輯 C:\\Windows\\System32\\drivers\\etc\\hosts）".to_string(),
            )
        } else {
            S8Error::Io(err)
        }
    })?;

    Ok(backup_path)
}

fn read_bounded_hosts(path: &Path) -> Result<String, S8Error> {
    let meta = std::fs::metadata(path)?;
    if meta.len() > MAX_HOSTS_BYTES {
        return Err(S8Error::Platform(format!(
            "hosts file exceeds safety size limit ({} bytes)",
            meta.len()
        )));
    }
    let bytes = std::fs::read(path)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// Parses raw `hosts` file text and scores each entry for hijacking / AV blinding / IOC matches.
#[must_use]
pub fn parse_and_assess_hosts(
    content: &str,
    c2_ips: &HashSet<Ipv4Addr>,
    malicious_domains: &HashSet<String>,
) -> Vec<RawHostsEntry> {
    let mut entries = Vec::new();

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = u32::try_from(idx.saturating_add(1)).unwrap_or(u32::MAX);
        let no_comment = raw_line.split('#').next().unwrap_or("").trim();
        if no_comment.is_empty() {
            continue;
        }
        let mut parts = no_comment.split_whitespace();
        let Some(ip_str) = parts.next() else {
            continue;
        };
        let Ok(parsed_ip) = ip_str.parse::<IpAddr>() else {
            continue;
        };

        for host in parts {
            let host_lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
            if host_lower.is_empty() {
                continue;
            }
            let (risk_level, reason_zh, reason_en) =
                assess_hosts_mapping(parsed_ip, &host_lower, c2_ips, malicious_domains);

            entries.push(RawHostsEntry {
                line_number: line_no,
                ip: ip_str.to_string(),
                hostname: host_lower,
                risk_level: risk_level.to_string(),
                reason_zh,
                reason_en,
            });
        }
    }

    entries.sort_by_key(|e| match e.risk_level.as_str() {
        "malicious" => 0u8,
        "suspicious" => 1u8,
        _ => 2u8,
    });
    entries.truncate(MAX_HOSTS_ENTRIES);
    entries
}

fn assess_hosts_mapping(
    ip: IpAddr,
    host_lower: &str,
    c2_ips: &HashSet<Ipv4Addr>,
    malicious_domains: &HashSet<String>,
) -> (&'static str, Option<String>, Option<String>) {
    let is_sinkhole = match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_unspecified(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified(),
    };
    let is_public_external = match ip {
        IpAddr::V4(v4) => !is_non_public_ipv4(v4),
        IpAddr::V6(v6) => is_public_external_ipv6(v6),
    };

    // 1. Target IP matches C2 threat-intel blocklist (Feodo Tracker / ThreatFox).
    if let IpAddr::V4(v4) = ip {
        if c2_ips.contains(&v4) {
            return (
                "malicious",
                Some(format!(
                    "目標 IP {v4} 命中已知惡意 C2 情資黑名單（Feodo / ThreatFox）"
                )),
                Some(format!(
                    "Target IP {v4} matches known C2 threat-intel blocklist (Feodo / ThreatFox)"
                )),
            );
        }
    }

    // 2. Hostname matches URLhaus / ThreatFox malicious domain intel AND redirects to non-sinkhole IP.
    if !is_sinkhole && malicious_domains.contains(host_lower) {
        return (
            "malicious",
            Some(format!(
                "網域「{host_lower}」命中惡意網域情資（URLhaus / ThreatFox）且指向外部 IP {ip}"
            )),
            Some(format!(
                "Domain '{host_lower}' matches malicious threat intel (URLhaus / ThreatFox) pointing to {ip}"
            )),
        );
    }

    // 3. Blocking or redirecting security / AV / Windows Update domains (classic AV-blinding malware).
    if matches_domain_list(host_lower, SECURITY_PROTECTED_DOMAINS) {
        return (
            "malicious",
            Some(format!(
                "安全防護或系統更新網域「{host_lower}」在 hosts 中被劫持至 {ip}（疑似木馬阻斷防毒更新）"
            )),
            Some(format!(
                "Security or OS update domain '{host_lower}' is hijacked to {ip} in hosts (classic AV-blinding behavior)"
            )),
        );
    }

    // 4. Redirecting high-value banking / identity / crypto domains to any non-sinkhole IP.
    if !is_sinkhole && matches_domain_list(host_lower, HIGH_VALUE_PHARMING_DOMAINS) {
        return (
            "malicious",
            Some(format!(
                "高價值金融／帳號網域「{host_lower}」被強制轉址至 {ip}（高度疑似釣魚劫持 Pharming）"
            )),
            Some(format!(
                "High-value banking/identity domain '{host_lower}' is redirected to {ip} (likely phishing/pharming hijack)"
            )),
        );
    }

    // 5. Redirecting any public-looking FQDN to an external routable IP.
    let looks_local = host_lower == "localhost"
        || !host_lower.contains('.')
        || LOCAL_DEV_TLDS.iter().any(|tld| host_lower.ends_with(tld));
    if is_public_external && !looks_local {
        return (
            "suspicious",
            Some(format!(
                "公開網域「{host_lower}」被手動覆寫導向外部公開 IP {ip}，請確認是否為本人設定"
            )),
            Some(format!(
                "Public domain '{host_lower}' is overridden to external IP {ip}; verify this entry is intentional"
            )),
        );
    }

    ("safe", None, None)
}

fn is_public_external_ipv6(v6: std::net::Ipv6Addr) -> bool {
    if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
        return false;
    }
    let segs = v6.segments();
    // Exclude ULA (`fc00::/7`) and link-local (`fe80::/10`) private LAN addresses (P3-07 fix).
    if (segs[0] & 0xfe00) == 0xfc00 || (segs[0] & 0xffc0) == 0xfe80 {
        return false;
    }
    if let Some(mapped_v4) = v6.to_ipv4_mapped() {
        return !is_non_public_ipv4(mapped_v4);
    }
    true
}

fn matches_domain_list(host: &str, patterns: &[&str]) -> bool {
    patterns.iter().any(|pat| {
        if pat.contains('.') {
            host == *pat || host.ends_with(&format!(".{pat}"))
        } else {
            host.contains(pat)
        }
    })
}

fn encode_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Enumerates configured IPv4/IPv6 DNS servers from Windows Registry TCP/IP interfaces.
#[must_use]
pub fn enumerate_windows_dns_servers() -> Vec<String> {
    const IFACES_KEY: &str = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces";
    let wide_root = encode_wide(IFACES_KEY);
    let mut root_hkey: HKEY = std::ptr::null_mut();
    // SAFETY: Read-only open of HKLM TCP/IP interfaces key wrapped in RAII `RegGuard`.
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            wide_root.as_ptr(),
            0,
            KEY_READ,
            &mut root_hkey,
        )
    };
    if status != ERROR_SUCCESS || root_hkey.is_null() {
        return Vec::new();
    }
    let root_guard = RegGuard(root_hkey);

    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let mut index: u32 = 0;

    loop {
        let mut name_buf = [0u16; 256];
        let mut name_len = u32::try_from(name_buf.len()).unwrap_or(256);
        // SAFETY: `root_guard.0` is valid read-only HKEY; `name_buf` holds `name_len` UTF-16 units.
        let enum_res = unsafe {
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
        if enum_res == ERROR_NO_MORE_ITEMS {
            break;
        }
        index = index.saturating_add(1);
        if enum_res != ERROR_SUCCESS {
            continue;
        }

        let sub_name = OsString::from_wide(&name_buf[..(name_len as usize).min(name_buf.len())])
            .to_string_lossy()
            .into_owned();
        let sub_wide = encode_wide(&sub_name);
        let mut sub_hkey: HKEY = std::ptr::null_mut();
        // SAFETY: Opening enumerated child key read-only under `root_guard.0`.
        let sub_status =
            unsafe { RegOpenKeyExW(root_guard.0, sub_wide.as_ptr(), 0, KEY_READ, &mut sub_hkey) };
        if sub_status != ERROR_SUCCESS || sub_hkey.is_null() {
            continue;
        }
        let sub_guard = RegGuard(sub_hkey);

        for value_name in ["NameServer", "DhcpNameServer"] {
            if let Some(raw_val) = read_reg_string(sub_guard.0, value_name) {
                for token in raw_val.split([',', ' ', ';']) {
                    let trimmed = token.trim();
                    if let Ok(ip) = trimmed.parse::<IpAddr>() {
                        let canonical = ip.to_string();
                        if seen.insert(canonical.clone()) {
                            out.push(canonical);
                        }
                    }
                }
            }
        }
    }

    out
}

fn read_reg_string(hkey: HKEY, value_name: &str) -> Option<String> {
    let wide_val = encode_wide(value_name);
    let mut val_type: u32 = 0;
    let mut byte_len: u32 = 0;
    // SAFETY: Querying required byte length with null data pointer.
    let probe = unsafe {
        RegQueryValueExW(
            hkey,
            wide_val.as_ptr(),
            std::ptr::null_mut(),
            &mut val_type,
            std::ptr::null_mut(),
            &mut byte_len,
        )
    };
    if probe != ERROR_SUCCESS
        || byte_len == 0
        || byte_len > 8192
        || (val_type != REG_SZ && val_type != REG_EXPAND_SZ)
    {
        return None;
    }

    let u16_len = (byte_len as usize).div_ceil(2);
    let mut buf = vec![0u16; u16_len];
    let mut actual_bytes = u32::try_from(buf.len() * 2).unwrap_or(byte_len);
    // SAFETY: `buf` has exact byte capacity `actual_bytes`.
    let read_res = unsafe {
        RegQueryValueExW(
            hkey,
            wide_val.as_ptr(),
            std::ptr::null_mut(),
            &mut val_type,
            buf.as_mut_ptr().cast(),
            &mut actual_bytes,
        )
    };
    if read_res != ERROR_SUCCESS {
        return None;
    }
    let valid_u16 = ((actual_bytes as usize) / 2).min(buf.len());
    let slice = &buf[..valid_u16];
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    let text = OsString::from_wide(&slice[..end])
        .to_string_lossy()
        .into_owned();
    if text.trim().is_empty() {
        None
    } else {
        Some(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_av_blinding_pharming_and_c2_hosts_entries() {
        let mut c2_ips = HashSet::new();
        c2_ips.insert(Ipv4Addr::new(198, 51, 100, 77));
        let mut bad_domains = HashSet::new();
        bad_domains.insert("evil-dropper.example".to_string());

        let sample = "\
# Comment line
127.0.0.1 localhost
0.0.0.0 windowsupdate.microsoft.com
203.0.113.55 login.microsoftonline.com
198.51.100.77 custom.local
203.0.113.99 some-random-site.org
192.168.1.50 devbox.local
";
        let entries = parse_and_assess_hosts(sample, &c2_ips, &bad_domains);
        assert_eq!(entries.len(), 6);

        let find = |host: &str| entries.iter().find(|e| e.hostname == host).expect("entry");
        assert_eq!(find("windowsupdate.microsoft.com").risk_level, "malicious");
        assert_eq!(find("login.microsoftonline.com").risk_level, "malicious");
        assert_eq!(find("custom.local").risk_level, "malicious");
        assert_eq!(find("some-random-site.org").risk_level, "suspicious");
        assert_eq!(find("localhost").risk_level, "safe");
        assert_eq!(find("devbox.local").risk_level, "safe");
    }

    #[test]
    fn does_not_false_positive_on_telemetry_sinkholes_github_or_ipv6_ula() {
        let sample = "\
0.0.0.0 vortex.data.microsoft.com
0.0.0.0 watson.telemetry.microsoft.com
140.82.112.3 github.com
fd00::10 nas.example.com
fe80::1 router.local
";
        let entries = parse_and_assess_hosts(sample, &HashSet::new(), &HashSet::new());
        let find = |host: &str| entries.iter().find(|e| e.hostname == host).expect("entry");
        assert_eq!(find("vortex.data.microsoft.com").risk_level, "safe");
        assert_eq!(find("watson.telemetry.microsoft.com").risk_level, "safe");
        assert_eq!(find("github.com").risk_level, "suspicious");
        assert_eq!(find("nas.example.com").risk_level, "safe");
        assert_eq!(find("router.local").risk_level, "safe");
    }

    #[test]
    fn enumerates_host_dns_and_hosts_file_without_error() {
        let summary = audit_windows_hosts_and_dns(&HashSet::new(), &HashSet::new());
        assert!(summary.hosts_path.ends_with("hosts"));
    }
}
