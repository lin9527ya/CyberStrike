use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};
use std::time::{Duration, SystemTime};

use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::NetworkManagement::NetManagement::{
    NetApiBufferFree, NetUserEnum, NERR_Success, USER_INFO_0,
};
use windows_sys::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CLASSES_ROOT,
    HKEY_CURRENT_CONFIG, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ,
    KEY_WOW64_64KEY, REG_SZ, REG_EXPAND_SZ,
};
use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::pb;

pub fn os_build() -> String {
    std::env::var("OS").unwrap_or_else(|_| "windows".to_string())
}

fn wide_z(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn registry_hive(hive: &str) -> Option<HKEY> {
    match hive.trim().to_uppercase().as_str() {
        "HKLM" | "HKEY_LOCAL_MACHINE" => Some(HKEY_LOCAL_MACHINE),
        "HKCU" | "HKEY_CURRENT_USER" => Some(HKEY_CURRENT_USER),
        "HKCR" | "HKEY_CLASSES_ROOT" => Some(HKEY_CLASSES_ROOT),
        "HKU" | "HKEY_USERS" => Some(HKEY_USERS),
        "HKCC" | "HKEY_CURRENT_CONFIG" => Some(HKEY_CURRENT_CONFIG),
        _ => None,
    }
}

fn reg_open(hive: HKEY, path: &str) -> Result<HKEY, String> {
    let wpath = wide_z(path);
    let mut key: HKEY = std::ptr::null_mut();
    let rc = unsafe {
        RegOpenKeyExW(hive, wpath.as_ptr(), 0, KEY_READ | KEY_WOW64_64KEY, &mut key)
    };
    if rc != 0 {
        return Err(format!("RegOpenKeyExW failed with code {rc}"));
    }
    Ok(key)
}

fn reg_query_string(hive: HKEY, path: &str, name: &str) -> Option<String> {
    let key = reg_open(hive, path).ok()?;
    let wname = wide_z(name);
    let mut typ: u32 = 0;
    let mut size: u32 = 0;
    let rc = unsafe {
        RegQueryValueExW(key, wname.as_ptr(), std::ptr::null(), &mut typ, std::ptr::null_mut(), &mut size)
    };
    if rc != 0 || size == 0 {
        unsafe { RegCloseKey(key) };
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    let rc = unsafe {
        RegQueryValueExW(key, wname.as_ptr(), std::ptr::null(), &mut typ, buf.as_mut_ptr(), &mut size)
    };
    unsafe { RegCloseKey(key) };
    if rc != 0 {
        return None;
    }
    buf.truncate(size as usize);
    if typ == REG_SZ || typ == REG_EXPAND_SZ {
        let u16s: Vec<u16> = buf.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        let s = String::from_utf16_lossy(&u16s);
        return Some(s.trim_end_matches('\0').trim().to_string());
    }
    None
}

fn reg_utf16_bytes(buf: &[u8]) -> String {
    let u16s: Vec<u16> = buf.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    String::from_utf16_lossy(&u16s).trim_end_matches('\0').to_string()
}

pub fn reg_query(hive: &str, path: &str, name: &str) -> Result<serde_json::Value, String> {
    let base = registry_hive(hive).ok_or_else(|| format!("unsupported hive {hive:?}"))?;
    let key = reg_open(base, path)?;
    if !name.trim().is_empty() {
        let wname = wide_z(name);
        let mut typ: u32 = 0;
        let mut size: u32 = 0;
        let rc = unsafe {
            RegQueryValueExW(key, wname.as_ptr(), std::ptr::null(), &mut typ, std::ptr::null_mut(), &mut size)
        };
        if rc != 0 {
            unsafe { RegCloseKey(key) };
            return Err(format!("RegQueryValueExW failed with code {rc}"));
        }
        let mut buf = vec![0u8; size.max(2) as usize];
        let rc = unsafe {
            RegQueryValueExW(key, wname.as_ptr(), std::ptr::null(), &mut typ, buf.as_mut_ptr(), &mut size)
        };
        unsafe { RegCloseKey(key) };
        if rc != 0 {
            return Err(format!("RegQueryValueExW failed with code {rc}"));
        }
        buf.truncate(size as usize);
        let val = if typ == REG_SZ || typ == REG_EXPAND_SZ {
            serde_json::Value::String(reg_utf16_bytes(&buf))
        } else {
            serde_json::Value::String(format!("hex:{}", hex::encode(&buf)))
        };
        return Ok(serde_json::json!({"hive": hive, "path": path, "name": name, "type": typ, "value": val}));
    }
    let mut subkeys: Vec<String> = Vec::new();
    for idx in 0..256u32 {
        let mut name_buf = [0u16; 256];
        let mut name_len = name_buf.len() as u32;
        let rc = unsafe {
            RegEnumKeyExW(
                key, idx, name_buf.as_mut_ptr(), &mut name_len,
                std::ptr::null(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(),
            )
        };
        if rc != 0 {
            break;
        }
        let s = String::from_utf16_lossy(&name_buf[..name_len as usize]);
        if !s.is_empty() { subkeys.push(s); }
    }
    unsafe { RegCloseKey(key) };
    Ok(serde_json::json!({"hive": hive, "path": path, "subkeys": subkeys, "subkey_count": subkeys.len()}))
}

pub fn machine_id() -> String {
    reg_query_string(HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography", "MachineGuid")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| std::env::var("COMPUTERNAME").unwrap_or_default())
}

fn wide_ptr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    unsafe {
        while *ptr.add(len) != 0 && len < 512 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(ptr, len);
        String::from_utf16_lossy(slice)
    }
}

pub fn elevated() -> bool {
    unsafe {
        let process = GetCurrentProcess();
        let mut token = std::ptr::null_mut();
        if OpenProcessToken(process, TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elev: TOKEN_ELEVATION = std::mem::zeroed();
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elev as *mut TOKEN_ELEVATION as *mut core::ffi::c_void,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);
        ok != 0 && elev.TokenIsElevated != 0
    }
}

pub fn whoami() -> pb::WhoamiResult {
    let username = std::env::var("USERNAME").unwrap_or_default();
    let domain = std::env::var("USERDOMAIN")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("COMPUTERNAME").ok())
        .unwrap_or_default();
    let full = if username.contains('\\') || domain.is_empty() {
        username
    } else {
        format!("{domain}\\{username}")
    };
    pb::WhoamiResult { username: full, uid: 0, gid: 0, groups: Vec::new() }
}

pub fn process_list() -> pb::ProcessListResult {
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return pb::ProcessListResult { processes: Vec::new() };
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut procs = Vec::new();
        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                procs.push(pb::ProcessInfo {
                    pid: entry.th32ProcessID,
                    ppid: entry.th32ParentProcessID,
                    name: wide_ptr_to_string(entry.szExeFile.as_ptr()),
                    uid: 0,
                    cmdline: String::new(),
                });
                if procs.len() >= 4096 {
                    break;
                }
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
        pb::ProcessListResult { processes: procs }
    }
}

pub fn sysinfo() -> pb::SysInfoResult {
    let hostname = std::env::var("COMPUTERNAME").unwrap_or_default();
    let os_version = std::env::var("OS").unwrap_or_else(|_| "windows".to_string());
    let mut total_mem = 0u64;
    let mut uptime_sec = 0u64;
    unsafe {
        let mut ms: MEMORYSTATUSEX = std::mem::zeroed();
        ms.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
        if GlobalMemoryStatusEx(&mut ms) != 0 {
            total_mem = ms.ullTotalPhys;
        }
        let ticks = windows_sys::Win32::System::SystemInformation::GetTickCount64();
        uptime_sec = ticks / 1000;
    }
    let boot_time = if uptime_sec > 0 {
        SystemTime::now().checked_sub(Duration::from_secs(uptime_sec)).map(crate::capability::timestamp_from_system)
    } else {
        None
    };
    let domain = std::env::var("USERDNSDOMAIN").or_else(|_| std::env::var("USERDOMAIN")).unwrap_or_default();
    pb::SysInfoResult {
        hostname,
        os_family: "windows".into(),
        os_version: os_version.clone(),
        kernel: os_version,
        arch: if cfg!(target_arch = "x86_64") { "amd64".into() } else { std::env::consts::ARCH.to_string() },
        domain,
        cpu_model: std::env::var("PROCESSOR_IDENTIFIER").unwrap_or_default(),
        cpu_count: std::thread::available_parallelism().map(|n| n.get() as u32).unwrap_or(0),
        memory_total_bytes: total_mem,
        boot_time,
        uptime_sec,
    }
}

const AF_INET: u32 = 2;
const AF_INET6: u32 = 23;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

fn ip_helper_table(tcp: bool, af: u32, class: i32) -> Option<Vec<u8>> {
    unsafe {
        let mut size: u32 = 0;
        let first = if tcp {
            GetExtendedTcpTable(std::ptr::null_mut(), &mut size, 0, af, class, 0)
        } else {
            GetExtendedUdpTable(std::ptr::null_mut(), &mut size, 0, af, class, 0)
        };
        if first != ERROR_INSUFFICIENT_BUFFER && first != 0 {
            return None;
        }
        if size == 0 {
            return None;
        }
        for _ in 0..4 {
            let mut buf = vec![0u8; size as usize];
            let rc = if tcp {
                GetExtendedTcpTable(buf.as_mut_ptr() as *mut core::ffi::c_void, &mut size, 0, af, class, 0)
            } else {
                GetExtendedUdpTable(buf.as_mut_ptr() as *mut core::ffi::c_void, &mut size, 0, af, class, 0)
            };
            if rc == 0 {
                buf.truncate(size as usize);
                return Some(buf);
            }
            if rc != ERROR_INSUFFICIENT_BUFFER {
                return None;
            }
        }
        None
    }
}

fn tcp_state(code: u32) -> &'static str {
    match code {
        1 => "ESTABLISHED", 2 => "SYN_SENT", 3 => "SYN_RECEIVED", 4 => "FIN_WAIT_1",
        5 => "FIN_WAIT_2", 6 => "TIME_WAIT", 7 => "CLOSED", 8 => "CLOSE_WAIT",
        9 => "LAST_ACK", 10 => "LISTEN", 11 => "CLOSING", _ => "UNKNOWN",
    }
}

fn u16_be(b: &[u8]) -> u32 {
    u32::from(u16::from_be_bytes([b[0], b[1]]))
}
fn u16_le(b: &[u8]) -> u32 {
    u32::from(u16::from_le_bytes([b[0], b[1]]))
}
fn u32_le(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn parse_tcp4(buf: &[u8]) -> Vec<pb::ConnectionInfo> {
    let mut out = Vec::new();
    if buf.len() < 4 { return out; }
    let count = u32_le(&buf[0..4]);
    for i in 0..count as usize {
        let off = 4 + i * 24;
        if off + 24 > buf.len() { break; }
        let row = &buf[off..off + 24];
        out.push(pb::ConnectionInfo {
            protocol: "tcp".into(),
            local_address: Ipv4Addr::from([row[4], row[5], row[6], row[7]]).to_string(),
            local_port: u16_be(&row[8..10]),
            remote_address: Ipv4Addr::from([row[12], row[13], row[14], row[15]]).to_string(),
            remote_port: u16_be(&row[16..18]),
            state: tcp_state(u32_le(&row[0..4])).into(),
            pid: u32_le(&row[20..24]),
            process_name: String::new(),
        });
    }
    out
}

fn parse_tcp6(buf: &[u8]) -> Vec<pb::ConnectionInfo> {
    let mut out = Vec::new();
    if buf.len() < 4 { return out; }
    let count = u32_le(&buf[0..4]);
    for i in 0..count as usize {
        let off = 4 + i * 56;
        if off + 56 > buf.len() { break; }
        let row = &buf[off..off + 56];
        let mut l = [0u8; 16];
        l.copy_from_slice(&row[0..16]);
        let mut r = [0u8; 16];
        r.copy_from_slice(&row[24..40]);
        out.push(pb::ConnectionInfo {
            protocol: "tcp6".into(),
            local_address: Ipv6Addr::from(l).to_string(),
            local_port: u16_be(&row[20..22]),
            remote_address: Ipv6Addr::from(r).to_string(),
            remote_port: u16_be(&row[44..46]),
            state: tcp_state(u32_le(&row[48..52])).into(),
            pid: u32_le(&row[52..56]),
            process_name: String::new(),
        });
    }
    out
}

fn parse_udp4(buf: &[u8]) -> Vec<pb::ConnectionInfo> {
    let mut out = Vec::new();
    if buf.len() < 4 { return out; }
    let count = u32_le(&buf[0..4]);
    for i in 0..count as usize {
        let off = 4 + i * 12;
        if off + 12 > buf.len() { break; }
        let row = &buf[off..off + 12];
        out.push(pb::ConnectionInfo {
            protocol: "udp".into(),
            local_address: Ipv4Addr::from([row[0], row[1], row[2], row[3]]).to_string(),
            local_port: u16_be(&row[4..6]),
            remote_address: "0.0.0.0".into(),
            remote_port: 0,
            state: "UDP".into(),
            pid: u32_le(&row[8..12]),
            process_name: String::new(),
        });
    }
    out
}

fn parse_udp6(buf: &[u8]) -> Vec<pb::ConnectionInfo> {
    let mut out = Vec::new();
    if buf.len() < 4 { return out; }
    let count = u32_le(&buf[0..4]);
    for i in 0..count as usize {
        let off = 4 + i * 28;
        if off + 28 > buf.len() { break; }
        let row = &buf[off..off + 28];
        let mut l = [0u8; 16];
        l.copy_from_slice(&row[0..16]);
        out.push(pb::ConnectionInfo {
            protocol: "udp6".into(),
            local_address: Ipv6Addr::from(l).to_string(),
            local_port: u16_be(&row[20..22]),
            remote_address: "::".into(),
            remote_port: 0,
            state: "UDP".into(),
            pid: u32_le(&row[24..28]),
            process_name: String::new(),
        });
    }
    out
}

pub fn netstat() -> pb::NetstatResult {
    let mut conns = Vec::new();
    let mut truncated = false;
    let mut add = |rows: Vec<pb::ConnectionInfo>| {
        for c in rows {
            if conns.len() >= 4096 { truncated = true; return; }
            conns.push(c);
        }
    };
    if let Some(buf) = ip_helper_table(true, AF_INET, TCP_TABLE_OWNER_PID_ALL) { add(parse_tcp4(&buf)); }
    if let Some(buf) = ip_helper_table(true, AF_INET6, TCP_TABLE_OWNER_PID_ALL) { add(parse_tcp6(&buf)); }
    if let Some(buf) = ip_helper_table(false, AF_INET, UDP_TABLE_OWNER_PID) { add(parse_udp4(&buf)); }
    if let Some(buf) = ip_helper_table(false, AF_INET6, UDP_TABLE_OWNER_PID) { add(parse_udp6(&buf)); }
    conns.sort_by(|a, b| {
        a.protocol.cmp(&b.protocol)
            .then(a.local_port.cmp(&b.local_port))
            .then(a.remote_address.cmp(&b.remote_address))
    });
    pb::NetstatResult { connections: conns, truncated }
}

pub fn users() -> pb::LocalUsersResult {
    let mut names: Vec<String> = Vec::new();
    unsafe {
        let mut buf: *mut u8 = std::ptr::null_mut();
        let mut read = 0u32;
        let mut total = 0u32;
        let mut resume = 0u32;
        let rc = NetUserEnum(std::ptr::null(), 0, 0, &mut buf, u32::MAX, &mut read, &mut total, &mut resume);
        if rc == NERR_Success && !buf.is_null() {
            let entry_size = std::mem::size_of::<USER_INFO_0>();
            let base = buf as *const u8;
            for i in 0..read as usize {
                let info = &*(base.add(i * entry_size) as *const USER_INFO_0);
                let name = wide_ptr_to_string(info.usri0_name as *const u16);
                if !name.is_empty() { names.push(name); }
            }
        }
        if !buf.is_null() { NetApiBufferFree(buf as *const core::ffi::c_void); }
    }
    names.sort_by_key(|s| s.to_lowercase());
    names.dedup();
    let mut out = Vec::new();
    for name in names {
        out.push(pb::LocalUser { username: name, uid: 0, gid: 0, home: String::new(), shell: String::new(), groups: Vec::new(), admin: false });
    }
    pb::LocalUsersResult { users: out }
}

pub fn groups() -> Vec<serde_json::Value> {
    Vec::new()
}

pub fn local_ipv4_addresses(target_host: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let mut push = |ip: String| {
        if !ip.is_empty() && seen.insert(ip.clone()) { out.push(ip); }
    };
    push("127.0.0.1".into());
    let target_ip: Option<IpAddr> = target_host.parse().ok().or_else(|| {
        use std::net::ToSocketAddrs;
        (target_host, 80).to_socket_addrs().ok().and_then(|mut it| it.next()).map(|a| a.ip())
    });
    if let Some(ip) = target_ip {
        let bind = if ip.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
        if let Ok(sock) = UdpSocket::bind(bind) {
            let addr = std::net::SocketAddr::new(ip, 80);
            if sock.connect(addr).is_ok() {
                if let Ok(local) = sock.local_addr() {
                    if let IpAddr::V4(v4) = local.ip() { push(v4.to_string()); }
                }
            }
        }
    }
    out
}
