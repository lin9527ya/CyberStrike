//! `linux.dns_enum`: read-only DNS resolver and hosts-file enumeration.
//! Linux parses `/etc/resolv.conf` + `/etc/hosts`; Windows reads TCP/IP
//! interface registry values + the system hosts file.

use serde_json::{json, Value};

use super::{struct_result, CapError, CapResult, Params};

const DEFAULT_MAX_ITEMS: i64 = 64;
const MAX_ITEMS: i64 = 512;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HostEntry {
    pub(crate) ip: String,
    pub(crate) hostnames: Vec<String>,
    pub(crate) source: String,
}

fn clip_chars(s: &str, max: usize) -> String {
    s.trim().chars().take(max).collect()
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_resolv_conf(text: &str) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut nameservers: Vec<String> = Vec::new();
    let mut search_domains: Vec<String> = Vec::new();
    let mut options: Vec<String> = Vec::new();
    for raw_line in text.split('\n') {
        let mut line = raw_line.trim();
        if let Some(idx) = line.find(['#', ';']) {
            line = line[..idx].trim();
        }
        if line.is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 2 {
            continue;
        }
        match fields[0].to_ascii_lowercase().as_str() {
            "nameserver" => {
                if let Ok(ip) = fields[1].parse::<std::net::IpAddr>() {
                    let s = ip.to_string();
                    if !nameservers.contains(&s) {
                        nameservers.push(s);
                    }
                }
            }
            "search" => {
                for d in &fields[1..] {
                    let d = d.to_ascii_lowercase();
                    if !d.is_empty() && !search_domains.contains(&d) {
                        search_domains.push(d);
                    }
                }
            }
            "domain" => {
                let d = fields[1].to_ascii_lowercase();
                if !d.is_empty() && !search_domains.contains(&d) {
                    search_domains.push(d);
                }
            }
            "options" => {
                for o in &fields[1..] {
                    let o = o.to_ascii_lowercase();
                    if !o.is_empty() && !options.contains(&o) {
                        options.push(o);
                    }
                }
            }
            _ => {}
        }
    }
    nameservers.sort();
    search_domains.sort();
    options.sort();
    (nameservers, search_domains, options)
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_hosts_file(text: &str) -> Vec<HostEntry> {
    let mut out = Vec::new();
    for raw_line in text.split('\n') {
        let mut line = raw_line.trim();
        if let Some(idx) = line.find('#') {
            line = line[..idx].trim();
        }
        if line.is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 2 {
            continue;
        }
        let Ok(ip) = fields[0].parse::<std::net::IpAddr>() else { continue };
        let mut hostnames: Vec<String> = Vec::new();
        for name in &fields[1..] {
            let name = clip_chars(&name.to_ascii_lowercase(), 253);
            if !name.is_empty() && !hostnames.contains(&name) {
                hostnames.push(name);
            }
            if hostnames.len() >= 32 {
                break;
            }
        }
        if hostnames.is_empty() {
            continue;
        }
        out.push(HostEntry {
            ip: ip.to_string(),
            hostnames,
            source: "hosts_file".into(),
        });
    }
    out
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_nameserver_list(raw: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for tok in raw.split(|c: char| c == ',' || c.is_whitespace()) {
        let tok = tok.trim();
        if let Ok(ip) = tok.parse::<std::net::IpAddr>() {
            let s = ip.to_string();
            if !out.contains(&s) {
                out.push(s);
            }
        }
    }
    out
}

pub(crate) fn finalize_dns(
    os_name: &str,
    sources: Vec<String>,
    nameservers: Vec<String>,
    search_domains: Vec<String>,
    options: Vec<String>,
    hosts: Vec<HostEntry>,
    max_items: usize,
) -> Value {
    let mut clean_sources: Vec<String> = Vec::new();
    for s in sources {
        let s = clip_chars(&s, 32);
        if !s.is_empty() && !clean_sources.contains(&s) {
            clean_sources.push(s);
        }
    }
    clean_sources.sort();
    let mut truncated = false;
    let clean_list = |mut items: Vec<String>, truncated: &mut bool| -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for it in items.drain(..) {
            let it = clip_chars(&it, 253);
            if !it.is_empty() && !out.contains(&it) {
                out.push(it);
            }
        }
        out.sort();
        if out.len() > max_items {
            out.truncate(max_items);
            *truncated = true;
        }
        out
    };
    let nameservers = clean_list(nameservers, &mut truncated);
    let search_domains = clean_list(search_domains, &mut truncated);
    let options = clean_list(options, &mut truncated);
    let mut cleaned_hosts: Vec<HostEntry> = hosts
        .into_iter()
        .filter_map(|h| {
            let mut names: Vec<String> = h
                .hostnames
                .into_iter()
                .map(|n| clip_chars(&n, 253))
                .filter(|n| !n.is_empty())
                .collect();
            names.sort();
            names.dedup();
            names.truncate(32);
            let h = HostEntry {
                ip: clip_chars(&h.ip, 64),
                hostnames: names,
                source: clip_chars(&h.source, 32),
            };
            if h.ip.is_empty() || h.hostnames.is_empty() { None } else { Some(h) }
        })
        .collect();
    cleaned_hosts.sort_by(|a, b| {
        (a.source.as_str(), a.ip.as_str(), a.hostnames.as_slice()).cmp(&(
            b.source.as_str(),
            b.ip.as_str(),
            b.hostnames.as_slice(),
        ))
    });
    cleaned_hosts.dedup();
    if cleaned_hosts.len() > max_items {
        cleaned_hosts.truncate(max_items);
        truncated = true;
    }
    let hosts_json: Vec<Value> = cleaned_hosts
        .iter()
        .map(|h| {
            json!({
                "ip": h.ip,
                "hostnames": h.hostnames,
                "source": h.source,
            })
        })
        .collect();
    json!({
        "supported": true,
        "os": os_name,
        "sources": clean_sources,
        "count": hosts_json.len(),
        "truncated": truncated,
        "nameservers": nameservers,
        "search_domains": search_domains,
        "options": options,
        "hosts": hosts_json,
    })
}

#[cfg(target_os = "linux")]
fn dns_enum_platform(max_items: usize) -> Result<CapResult, CapError> {
    let mut sources = Vec::new();
    let mut nameservers = Vec::new();
    let mut search_domains = Vec::new();
    let mut options = Vec::new();
    let mut hosts = Vec::new();
    if let Some(text) = super::software::read_text_limited("/etc/resolv.conf") {
        sources.push("resolv_conf".to_string());
        let (ns, sd, opt) = parse_resolv_conf(&text);
        nameservers.extend(ns);
        search_domains.extend(sd);
        options.extend(opt);
    }
    if let Some(text) = super::software::read_text_limited("/etc/hosts") {
        sources.push("hosts_file".to_string());
        hosts.extend(parse_hosts_file(&text));
    }
    Ok(struct_result(finalize_dns(
        "linux",
        sources,
        nameservers,
        search_domains,
        options,
        hosts,
        max_items,
    )))
}

#[cfg(windows)]
mod winplat {
    use super::*;
    use std::ffi::c_void;

    type Hkey = isize;
    const HKLM: Hkey = 0x8000_0002u32 as i32 as isize;
    const KEY_READ: u32 = 0x20019;
    const ERROR_NO_MORE_ITEMS: i32 = 259;

    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(
            hkey: Hkey,
            subkey: *const u16,
            options: u32,
            sam: u32,
            result: *mut Hkey,
        ) -> i32;
        fn RegEnumKeyExW(
            hkey: Hkey,
            index: u32,
            name: *mut u16,
            name_len: *mut u32,
            reserved: *mut u32,
            class: *mut u16,
            class_len: *mut u32,
            last_write: *mut c_void,
        ) -> i32;
        fn RegQueryValueExW(
            hkey: Hkey,
            name: *const u16,
            reserved: *mut u32,
            ty: *mut u32,
            data: *mut u8,
            len: *mut u32,
        ) -> i32;
        fn RegCloseKey(hkey: Hkey) -> i32;
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    struct KeyGuard(Hkey);
    impl Drop for KeyGuard {
        fn drop(&mut self) {
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }

    fn read_string(hkey: Hkey, name: &str) -> Option<String> {
        let nw = wide(name);
        let mut len: u32 = 0;
        let r = unsafe {
            RegQueryValueExW(
                hkey,
                nw.as_ptr(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut len,
            )
        };
        if r != 0 || len == 0 || len > 64 * 1024 {
            return None;
        }
        let mut buf = vec![0u8; len as usize];
        let mut ty: u32 = 0;
        let r = unsafe {
            RegQueryValueExW(
                hkey,
                nw.as_ptr(),
                std::ptr::null_mut(),
                &mut ty,
                buf.as_mut_ptr(),
                &mut len,
            )
        };
        if r != 0 || (ty != 1 && ty != 2) {
            return None;
        }
        let mut units: Vec<u16> = buf
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        while units.last() == Some(&0) {
            units.pop();
        }
        Some(String::from_utf16_lossy(&units))
    }

    fn push_tokens(raw: &str, out: &mut Vec<String>, as_ip: bool) {
        for tok in raw.split(|c: char| c == ',' || c.is_whitespace()) {
            let tok = tok.trim();
            if tok.is_empty() {
                continue;
            }
            if as_ip {
                if let Ok(ip) = tok.parse::<std::net::IpAddr>() {
                    let s = ip.to_string();
                    if !out.contains(&s) {
                        out.push(s);
                    }
                }
            } else {
                let d = tok.to_ascii_lowercase();
                if !out.contains(&d) {
                    out.push(d);
                }
            }
        }
    }

    pub(super) fn dns_enum_platform(max_items: usize) -> Result<CapResult, CapError> {
        let mut sources = Vec::new();
        let mut nameservers = Vec::new();
        let mut search_domains = Vec::new();
        let options: Vec<String> = Vec::new();
        let mut hosts = Vec::new();

        let sysroot = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
        let hosts_path = format!("{}\\System32\\drivers\\etc\\hosts", sysroot.trim_end_matches('\\'));
        if let Ok(meta) = std::fs::metadata(&hosts_path) {
            if meta.is_file() && meta.len() <= 4 * 1024 * 1024 {
                if let Ok(text) = std::fs::read_to_string(&hosts_path) {
                    sources.push("hosts_file".to_string());
                    hosts.extend(parse_hosts_file(&text));
                }
            }
        }

        let subkey = wide(r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces");
        let mut hk: Hkey = 0;
        if unsafe { RegOpenKeyExW(HKLM, subkey.as_ptr(), 0, KEY_READ, &mut hk) } == 0 {
            let _kg = KeyGuard(hk);
            sources.push("tcpip_registry".to_string());
            let mut index: u32 = 0;
            loop {
                let mut name_buf = [0u16; 512];
                let mut name_len = name_buf.len() as u32;
                let mut last_write = [0u8; 8];
                let r = unsafe {
                    RegEnumKeyExW(
                        hk,
                        index,
                        name_buf.as_mut_ptr(),
                        &mut name_len,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        last_write.as_mut_ptr() as *mut c_void,
                    )
                };
                if r == ERROR_NO_MORE_ITEMS {
                    break;
                }
                index += 1;
                if r != 0 {
                    if index > 100_000 {
                        break;
                    }
                    continue;
                }
                let guid = String::from_utf16_lossy(&name_buf[..name_len as usize]);
                let sw = wide(&guid);
                let mut sub_hk: Hkey = 0;
                if unsafe { RegOpenKeyExW(hk, sw.as_ptr(), 0, KEY_READ, &mut sub_hk) } != 0 {
                    continue;
                }
                let _sk = KeyGuard(sub_hk);
                for name in ["NameServer", "DhcpNameServer"] {
                    if let Some(v) = read_string(sub_hk, name) {
                        push_tokens(&v, &mut nameservers, true);
                    }
                }
                for name in ["Domain", "DhcpDomain", "SearchList"] {
                    if let Some(v) = read_string(sub_hk, name) {
                        push_tokens(&v, &mut search_domains, false);
                    }
                }
            }
        }

        Ok(struct_result(finalize_dns(
            "windows",
            sources,
            nameservers,
            search_domains,
            options,
            hosts,
            max_items,
        )))
    }
}

#[cfg(windows)]
use winplat::dns_enum_platform;

#[cfg(not(any(target_os = "linux", windows)))]
fn dns_enum_platform(_max_items: usize) -> Result<CapResult, CapError> {
    Ok(struct_result(json!({
        "supported": false,
        "os": std::env::consts::OS,
        "note": "DNS enumeration is only supported on Linux and Windows targets",
    })))
}

pub(crate) fn run(p: &Params) -> Result<CapResult, CapError> {
    p.reject_unknown(&["max_items"])?;
    let max_items = p.i64("max_items", DEFAULT_MAX_ITEMS)?;
    if !(1..=MAX_ITEMS).contains(&max_items) {
        return Err(CapError::invalid(format!(
            "max_items must be an integer in [1,{MAX_ITEMS}]"
        )));
    }
    dns_enum_platform(max_items as usize)
}
