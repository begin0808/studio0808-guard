// SPDX-License-Identifier: MPL-2.0

//! Read-only Windows active outbound TCP connection enumerator & C2 risk auditor (`v1.8.0`).
//!
//! Uses `GetExtendedTcpTable` (`TCP_TABLE_OWNER_PID_ALL`, `AF_INET`) without kernel
//! firewall drivers or spawning `netstat.exe`. Correlates owning PIDs against process
//! paths, abuse.ch Feodo Tracker C2 IP blocklists, LOLBin outbound activity, and
//! high-risk reverse-shell ports.

use std::collections::{HashMap, HashSet};
use std::mem::size_of;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
};
use windows_sys::Win32::Networking::WinSock::AF_INET;

use crate::process::query_process_identity;

/// Maximum TCP table buffer size accepted from Windows IP Helper (4 MiB).
const MAX_TCP_TABLE_BYTES: u32 = 4 * 1024 * 1024;
/// Maximum connection entries returned to the UI in a single audit snapshot.
pub const MAX_NETWORK_AUDIT_ITEMS: usize = 256;

/// Single discovered active outbound TCP connection owned by a Windows process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawNetworkConnection {
    pub pid: u32,
    pub process_name: String,
    pub image_path: Option<PathBuf>,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub state: String,
    pub risk_level: String,
    pub risk_reason: Option<String>,
}

/// Enumerates active IPv4 remote TCP connections and evaluates each against `c2_ips`
/// and behavioral outbound heuristics.
#[must_use]
pub fn enumerate_outbound_tcp_connections(c2_ips: &HashSet<Ipv4Addr>) -> Vec<RawNetworkConnection> {
    let mut size: u32 = 0;
    // SAFETY: Querying required buffer size by passing null pointer and `size = 0`.
    let probe = unsafe {
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            u32::from(AF_INET),
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if (probe != ERROR_INSUFFICIENT_BUFFER && probe != NO_ERROR)
        || size == 0
        || size > MAX_TCP_TABLE_BYTES
    {
        return Vec::new();
    }

    // Add slack for connections added between the size probe and table fetch.
    let alloc_size = size.saturating_add(4096).min(MAX_TCP_TABLE_BYTES);
    let mut buf = vec![0u8; alloc_size as usize];
    let mut actual_size = alloc_size;

    // SAFETY: `buf` has exact length `actual_size` bytes and is valid for writing.
    let status = unsafe {
        GetExtendedTcpTable(
            buf.as_mut_ptr().cast(),
            &mut actual_size,
            0,
            u32::from(AF_INET),
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if status != NO_ERROR || (actual_size as usize) < size_of::<u32>() {
        return Vec::new();
    }

    let valid_len = (actual_size as usize).min(buf.len());
    // SAFETY: `valid_len >= 4`, reading the leading `dwNumEntries: u32` field.
    let num_entries = unsafe { std::ptr::read_unaligned(buf.as_ptr().cast::<u32>()) } as usize;
    let table_offset = std::mem::offset_of!(MIB_TCPTABLE_OWNER_PID, table);
    let row_size = size_of::<MIB_TCPROW_OWNER_PID>();
    let max_fit = valid_len.saturating_sub(table_offset) / row_size;
    let count = num_entries.min(max_fit);

    let mut pid_cache: HashMap<u32, (String, Option<PathBuf>)> = HashMap::new();
    let mut out = Vec::new();

    for idx in 0..count {
        let byte_off = table_offset + idx * row_size;
        let Some(row_slice) = buf.get(byte_off..byte_off + row_size) else {
            break;
        };
        // SAFETY: `row_slice` has exact length `size_of::<MIB_TCPROW_OWNER_PID>()`.
        let row: MIB_TCPROW_OWNER_PID =
            unsafe { std::ptr::read_unaligned(row_slice.as_ptr().cast()) };

        // Skip LISTEN (2) and CLOSED (1) sockets and zero remote addresses.
        if row.dwState == 1 || row.dwState == 2 || row.dwRemoteAddr == 0 {
            continue;
        }

        let local_ip = decode_ipv4(row.dwLocalAddr);
        let remote_ip = decode_ipv4(row.dwRemoteAddr);
        let local_port = decode_tcp_port(row.dwLocalPort);
        let remote_port = decode_tcp_port(row.dwRemotePort);

        // Skip loopback-only local IPC traffic to keep the audit focused on real external traffic.
        if remote_ip.is_loopback() {
            continue;
        }

        let pid = row.dwOwningPid;
        let (process_name, image_path) = pid_cache
            .entry(pid)
            .or_insert_with(|| resolve_pid_meta(pid))
            .clone();

        let (risk_level, risk_reason) = assess_connection_risk(
            &process_name,
            image_path.as_deref(),
            remote_ip,
            remote_port,
            c2_ips,
        );

        out.push(RawNetworkConnection {
            pid,
            process_name,
            image_path,
            local_addr: local_ip.to_string(),
            local_port,
            remote_addr: remote_ip.to_string(),
            remote_port,
            state: tcp_state_name(row.dwState).to_string(),
            risk_level: risk_level.to_string(),
            risk_reason,
        });
    }

    // Surface malicious and suspicious outbound connections at the very top.
    out.sort_by_key(|c| match c.risk_level.as_str() {
        "malicious" => 0u8,
        "suspicious" => 1u8,
        _ => 2u8,
    });
    out.truncate(MAX_NETWORK_AUDIT_ITEMS);
    out
}

fn resolve_pid_meta(pid: u32) -> (String, Option<PathBuf>) {
    if pid == 0 {
        return ("System Idle".to_string(), None);
    }
    if pid == 4 {
        return ("System".to_string(), None);
    }
    match query_process_identity(pid) {
        Ok(id) => (id.image_name, Some(id.image_path)),
        Err(_) => (format!("PID {pid}"), None),
    }
}

/// Converts a Win32 network-byte-order IPv4 `u32` into [`Ipv4Addr`].
#[must_use]
pub fn decode_ipv4(raw: u32) -> Ipv4Addr {
    Ipv4Addr::from(raw.to_ne_bytes())
}

/// Converts a Win32 `MIB_TCPROW_OWNER_PID` port field (big-endian in low 16 bits) into host `u16`.
#[must_use]
pub fn decode_tcp_port(raw: u32) -> u16 {
    u16::from_be((raw & 0xFFFF) as u16)
}

fn tcp_state_name(state: u32) -> &'static str {
    match state {
        1 => "CLOSED",
        2 => "LISTEN",
        3 => "SYN_SENT",
        4 => "SYN_RCVD",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => "UNKNOWN",
    }
}

/// Returns `true` when `ip` is private, loopback, link-local, or non-routable.
#[must_use]
pub fn is_non_public_ipv4(ip: Ipv4Addr) -> bool {
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_unspecified()
        || (ip.octets()[0] == 100 && (64..=127).contains(&ip.octets()[1]))
}

/// Evaluates an active outbound connection against the C2 IP blocklist and
/// high-confidence LOLBin / temp-dropper / C2-port heuristics.
#[must_use]
pub fn assess_connection_risk(
    process_name: &str,
    image_path: Option<&Path>,
    remote_ip: Ipv4Addr,
    remote_port: u16,
    c2_ips: &HashSet<Ipv4Addr>,
) -> (&'static str, Option<String>) {
    if is_non_public_ipv4(remote_ip) {
        return ("safe", None);
    }

    // 1. Direct hit against abuse.ch Feodo Tracker / curated C2 IP blocklist.
    if c2_ips.contains(&remote_ip) {
        return (
            "malicious",
            Some(format!(
                "遠端位址 {remote_ip}:{remote_port} 命中已知惡意 C2 殭屍網路情資黑名單（Feodo Tracker）"
            )),
        );
    }

    let proc_lower = process_name.to_ascii_lowercase();

    // 2. Scripting / LOLBin binary establishing an external internet TCP session.
    const OUTBOUND_LOLBINS: &[&str] = &[
        "powershell.exe",
        "pwsh.exe",
        "mshta.exe",
        "wscript.exe",
        "cscript.exe",
        "rundll32.exe",
        "regsvr32.exe",
        "certutil.exe",
        "bitsadmin.exe",
    ];
    if OUTBOUND_LOLBINS.contains(&proc_lower.as_str()) {
        return (
            "suspicious",
            Some(format!(
                "系統腳本工具 ({process_name}) 正在對外網 {remote_ip}:{remote_port} 建立連線"
            )),
        );
    }

    // 3. Executable residing in Temp or Users\Public reaching out to the internet.
    if let Some(path) = image_path {
        let p_lower = path.to_string_lossy().to_ascii_lowercase();
        if p_lower.contains(r"\appdata\local\temp\")
            || p_lower.contains(r"\windows\temp\")
            || p_lower.contains(r"\users\public\")
        {
            return (
                "suspicious",
                Some(format!(
                    "位於高風險暫存／公用目錄的執行檔正在對外連線 ({remote_ip}:{remote_port})"
                )),
            );
        }
    }

    // 4. Classic reverse-shell / Metasploit / IRC-bot C2 destination ports.
    const CLASSIC_C2_PORTS: &[u16] = &[4444, 5555, 1337, 6667, 31337];
    if CLASSIC_C2_PORTS.contains(&remote_port) {
        return (
            "suspicious",
            Some(format!(
                "連線至常見遠端控制／後門埠號 {remote_port}（{remote_ip}:{remote_port}）"
            )),
        );
    }

    ("safe", None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_win32_network_order_ip_and_port() {
        let raw_ip = u32::from_ne_bytes([198, 51, 100, 7]);
        assert_eq!(decode_ipv4(raw_ip), Ipv4Addr::new(198, 51, 100, 7));
        let raw_port = u32::from(443u16.to_be());
        assert_eq!(decode_tcp_port(raw_port), 443);
    }

    #[test]
    fn flags_c2_ip_lolbin_outbound_and_ignores_private_lan() {
        let c2_ip = Ipv4Addr::new(198, 51, 100, 42);
        let mut intel = HashSet::new();
        intel.insert(c2_ip);

        let (lvl, reason) = assess_connection_risk("svchost.exe", None, c2_ip, 443, &intel);
        assert_eq!(lvl, "malicious");
        assert!(reason.is_some());

        let (lvl_lol, _) = assess_connection_risk(
            "powershell.exe",
            None,
            Ipv4Addr::new(93, 184, 216, 34),
            443,
            &intel,
        );
        assert_eq!(lvl_lol, "suspicious");

        let (lvl_lan, _) = assess_connection_risk(
            "powershell.exe",
            None,
            Ipv4Addr::new(192, 168, 1, 10),
            443,
            &intel,
        );
        assert_eq!(lvl_lan, "safe");

        let (lvl_ok, _) = assess_connection_risk(
            "chrome.exe",
            Some(Path::new(r"C:\Program Files\Google\Chrome\chrome.exe")),
            Ipv4Addr::new(142, 250, 190, 46),
            443,
            &intel,
        );
        assert_eq!(lvl_ok, "safe");
    }
}
