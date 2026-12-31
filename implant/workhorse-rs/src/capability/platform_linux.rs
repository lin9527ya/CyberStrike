use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, UdpSocket};

use crate::pb;

pub fn os_build() -> String {
    read_trimmed("/proc/sys/kernel/osrelease").unwrap_or_else(|| "linux".into())
}

pub fn machine_id() -> String {
    read_trimmed("/etc/machine-id").or_else(|| read_trimmed("/var/lib/dbus/machine-id")).unwrap_or_default()
}

fn read_trimmed(path: &str) -> Option<String> {
    std::fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}

pub fn elevated() -> bool {
    unsafe { libc::geteuid() == 0 }
}

pub fn whoami() -> pb::WhoamiResult {
    unsafe {
        let uid = libc::getuid();
        let gid = libc::getgid();
        let mut username = uid.to_string();
        if let Ok(passwd) = std::fs::read_to_string("/etc/passwd") {
            for line in passwd.lines() {
                let f: Vec<&str> = line.split(':').collect();
                if f.len() >= 3 && f[2].parse::<u32>().ok() == Some(uid) {
                    username = f[0].to_string();
                    break;
                }
            }
        }
        let mut groups: Vec<u32> = Vec::new();
        let count = libc::getgroups(0, std::ptr::null_mut());
        if count > 0 {
            let mut buf = vec![0 as libc::gid_t; count as usize];
            let n = libc::getgroups(count, buf.as_mut_ptr());
            if n > 0 { groups = buf[..n as usize].iter().map(|g| *g as u32).collect(); }
        }
        pb::WhoamiResult { username, uid, gid, groups }
    }
}

pub fn process_list() -> pb::ProcessListResult {
    let mut procs = Vec::new();
    let Ok(entries) = std::fs::read_dir("/proc") else { return pb::ProcessListResult { processes: procs } };
    for entry in entries.flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else { continue };
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else { continue };
        let open = match stat.find('(') { Some(i) => i, None => continue };
        let close = match stat.rfind(')') { Some(i) => i, None => continue };
        if close <= open { continue; }
        let name = stat[open + 1..close].to_string();
        let rest: Vec<&str> = stat[close + 1..].split_whitespace().collect();
        if rest.len() < 2 { continue; }
        let ppid = rest[1].parse::<u32>().unwrap_or(0);
        let mut uid = 0u32;
        if let Ok(status) = std::fs::read_to_string(format!("/proc/{pid}/status")) {
            for line in status.lines() {
                if line.starts_with("Uid:") {
                    if let Some(v) = line.split_whitespace().nth(1).and_then(|s| s.parse::<u32>().ok()) { uid = v; }
                    break;
                }
            }
        }
        let mut cmdline = std::fs::read(format!("/proc/{pid}/cmdline")).map(|b| {
            String::from_utf8_lossy(&b).replace('\0', " ").trim().to_string()
        }).unwrap_or_default();
        if cmdline.len() > 512 {
            let mut end = 512;
            while end > 0 && !cmdline.is_char_boundary(end) { end -= 1; }
            cmdline.truncate(end);
        }
        procs.push(pb::ProcessInfo { pid, ppid, name, uid, cmdline });
        if procs.len() >= 4096 { break; }
    }
    procs.sort_by_key(|p| p.pid);
    pb::ProcessListResult { processes: procs }
}

pub fn sysinfo() -> pb::SysInfoResult {
    let hostname = read_trimmed("/proc/sys/kernel/hostname").unwrap_or_default();
    let os_version = read_trimmed("/etc/os-release").and_then(|s| {
        s.lines().find_map(|line| {
            let (k, v) = line.split_once('=')?;
            if k.trim() == "PRETTY_NAME" {
                Some(v.trim().trim_matches('"').to_string())
            } else { None }
        })
    }).unwrap_or_else(|| "Linux".into());
    let kernel = read_trimmed("/proc/sys/kernel/osrelease").unwrap_or_default();
    let mut domain = read_trimmed("/proc/sys/kernel/domainname").unwrap_or_default();
    if domain == "(none)" { domain.clear(); }
    let cpuinfo = std::fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let mut cpu_model = String::new();
    for line in cpuinfo.lines() {
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim();
            if k == "model name" || k == "Hardware" || k == "Processor" {
                let v = v.trim().to_string();
                if !v.is_empty() {
                    cpu_model = if v.len() > 200 { v[..200].to_string() } else { v };
                    break;
                }
            }
        }
    }
    let mut mem = 0u64;
    if let Ok(mi) = std::fs::read_to_string("/proc/meminfo") {
        for line in mi.lines() {
            if line.starts_with("MemTotal:") {
                if let Some(kb) = line.split_whitespace().nth(1).and_then(|s| s.parse::<u64>().ok()) { mem = kb * 1024; }
                break;
            }
        }
    }
    let mut uptime_sec = 0u64;
    if let Ok(up) = std::fs::read_to_string("/proc/uptime") {
        if let Some(secs) = up.split_whitespace().next().and_then(|s| s.parse::<f64>().ok()) {
            if secs > 0.0 { uptime_sec = secs as u64; }
        }
    }
    let boot_time = if uptime_sec > 0 {
        std::time::SystemTime::now().checked_sub(std::time::Duration::from_secs(uptime_sec)).map(crate::capability::timestamp_from_system)
    } else { None };
    pb::SysInfoResult {
        hostname,
        os_family: "linux".into(),
        os_version,
        kernel,
        arch: if cfg!(target_arch = "x86_64") { "amd64".into() } else { std::env::consts::ARCH.to_string() },
        domain,
        cpu_model,
        cpu_count: std::thread::available_parallelism().map(|n| n.get() as u32).unwrap_or(0),
        memory_total_bytes: mem,
        boot_time,
        uptime_sec,
    }
}

fn parse_proc_addr(raw: &str) -> Option<(String, u32)> {
    let (ip_hex, port_hex) = raw.split_once(':')?;
    let port = u32::from_str_radix(port_hex, 16).ok()?;
    let ip = if ip_hex.len() == 8 {
        let v = u32::from_str_radix(ip_hex, 16).ok()?;
        let bytes = v.to_le_bytes();
        std::net::Ipv4Addr::from(bytes).to_string()
    } else if ip_hex.len() == 32 {
        let mut words = [0u32; 4];
        for i in 0..4 {
            let w = u32::from_str_radix(&ip_hex[i * 8..(i + 1) * 8], 16).ok()?;
            words[i] = w;
        }
        let mut bytes = [0u8; 16];
        for i in 0..4 { bytes[i * 4..(i + 1) * 4].copy_from_slice(&words[i].to_le_bytes()); }
        std::net::Ipv6Addr::from(bytes).to_string()
    } else {
        return None;
    };
    Some((ip, port))
}

fn tcp_state_linux(code: &str) -> &'static str {
    match code {
        "01" => "ESTABLISHED", "02" => "SYN_SENT", "03" => "SYN_RECV", "04" => "FIN_WAIT1",
        "05" => "FIN_WAIT2", "06" => "TIME_WAIT", "07" => "CLOSE", "08" => "CLOSE_WAIT",
        "09" => "LAST_ACK", "0A" => "LISTEN", "0B" => "CLOSING", _ => "UNKNOWN",
    }
}

pub fn netstat() -> pb::NetstatResult {
    let mut conns = Vec::new();
    let mut truncated = false;
    for (path, proto) in [("/proc/net/tcp", "tcp"), ("/proc/net/tcp6", "tcp6"), ("/proc/net/udp", "udp"), ("/proc/net/udp6", "udp6")] {
        let Ok(content) = std::fs::read_to_string(path) else { continue };
        for line in content.lines().skip(1) {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 10 { continue; }
            let Some((la, lp)) = parse_proc_addr(fields[1]) else { continue };
            let Some((ra, rp)) = parse_proc_addr(fields[2]) else { continue };
            if conns.len() >= 4096 { truncated = true; break; }
            let is_tcp = proto.starts_with("tcp");
            conns.push(pb::ConnectionInfo {
                protocol: proto.into(),
                local_address: la, local_port: lp,
                remote_address: ra, remote_port: rp,
                state: if is_tcp { tcp_state_linux(fields[3]).into() } else { "UDP".into() },
                pid: 0, process_name: String::new(),
            });
        }
    }
    conns.sort_by(|a, b| a.protocol.cmp(&b.protocol).then(a.local_port.cmp(&b.local_port)).then(a.remote_address.cmp(&b.remote_address)));
    pb::NetstatResult { connections: conns, truncated }
}

pub fn users() -> pb::LocalUsersResult {
    let mut gid_names: BTreeMap<u32, String> = BTreeMap::new();
    let mut user_groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    if let Ok(group) = std::fs::read_to_string("/etc/group") {
        for line in group.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') { continue; }
            let f: Vec<&str> = line.split(':').collect();
            if f.len() < 4 { continue; }
            if let Ok(gid) = f[2].parse::<u32>() {
                gid_names.insert(gid, f[0].to_string());
            }
            for member in f[3].split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
                user_groups.entry(member.to_string()).or_default().push(f[0].to_string());
            }
        }
    }
    let mut users = Vec::new();
    if let Ok(passwd) = std::fs::read_to_string("/etc/passwd") {
        for line in passwd.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') { continue; }
            let f: Vec<&str> = line.split(':').collect();
            if f.len() < 7 { continue; }
            let Ok(uid) = f[2].parse::<u32>() else { continue };
            let Ok(gid) = f[3].parse::<u32>() else { continue };
            let mut u = pb::LocalUser {
                username: f[0].into(), uid, gid, home: f[5].into(), shell: f[6].into(),
                groups: Vec::new(), admin: uid == 0,
            };
            let mut seen = HashSet::new();
            let mut add = |name: &str, groups: &mut Vec<String>, admin: &mut bool| {
                if name.is_empty() || !seen.insert(name.to_string()) { return; }
                groups.push(name.to_string());
                if matches!(name.to_lowercase().as_str(), "sudo" | "wheel" | "admin" | "root") { *admin = true; }
            };
            if let Some(name) = gid_names.get(&gid) { add(name, &mut u.groups, &mut u.admin); }
            if let Some(extra) = user_groups.get(f[0]) {
                for name in extra.clone() { add(&name, &mut u.groups, &mut u.admin); }
            }
            users.push(u);
        }
    }
    users.sort_by(|a, b| a.uid.cmp(&b.uid).then(a.username.cmp(&b.username)));
    pb::LocalUsersResult { users }
}

pub fn groups() -> Vec<serde_json::Value> {
    let mut out = Vec::new();
    if let Ok(group) = std::fs::read_to_string("/etc/group") {
        for line in group.lines() {
            let f: Vec<&str> = line.split(':').collect();
            if f.len() < 4 { continue; }
            let gid = f[2].parse::<u32>().unwrap_or(0);
            let members: Vec<&str> = f[3].split(',').map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
            out.push(serde_json::json!({"name": f[0], "gid": gid, "members": members}));
        }
    }
    out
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
            if sock.connect(std::net::SocketAddr::new(ip, 80)).is_ok() {
                if let Ok(local) = sock.local_addr() {
                    if let IpAddr::V4(v4) = local.ip() { push(v4.to_string()); }
                }
            }
        }
    }
    out
}

pub fn reg_query(hive: &str, _path: &str, _name: &str) -> Result<serde_json::Value, String> {
    let _ = hive;
    Ok(serde_json::json!({
        "supported": false,
        "os": "linux",
        "error": "Windows registry is not available on this platform"
    }))
}
