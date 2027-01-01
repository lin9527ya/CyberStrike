//! `linux.arp_enum`: read-only IPv4 ARP/neighbor cache enumeration.
//! Linux parses `/proc/net/arp`; Windows queries `GetIpNetTable` (iphlpapi).

use serde_json::{json, Value};

use super::{struct_result, CapError, CapResult, Params};

const DEFAULT_MAX_ITEMS: i64 = 64;
const MAX_ITEMS: i64 = 512;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ArpEntry {
    pub(crate) ip: String,
    pub(crate) mac: String,
    pub(crate) interface: String,
    pub(crate) state: String,
    pub(crate) source: String,
}

fn clip_chars(s: &str, max: usize) -> String {
    s.trim().chars().take(max).collect()
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_proc_arp(text: &str) -> Vec<ArpEntry> {
    let mut out = Vec::new();
    for raw_line in text.split('\n') {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 6 {
            continue;
        }
        if fields[0] == "IP" || fields[0].eq_ignore_ascii_case("address") {
            continue;
        }
        let ip = fields[0].trim();
        if ip.is_empty() || ip.parse::<std::net::Ipv4Addr>().is_err() {
            continue;
        }
        let flag_raw = fields[2].trim_start_matches("0x").trim_start_matches("0X");
        let flags = u32::from_str_radix(flag_raw, 16).unwrap_or(0);
        let mac = fields[3].to_ascii_lowercase();
        let interface = fields[5];
        let state = if flags & 0x2 != 0 { "reachable" } else { "incomplete" };
        out.push(ArpEntry {
            ip: clip_chars(ip, 64),
            mac: clip_chars(&mac, 32),
            interface: clip_chars(interface, 128),
            state: state.into(),
            source: "proc_arp".into(),
        });
    }
    out
}

fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

pub(crate) fn parse_windows_arp_buffer(buf: &[u8]) -> Vec<ArpEntry> {
    if buf.len() < 4 {
        return Vec::new();
    }
    let count = le32(&buf[0..4]) as usize;
    let max_rows = count.min(buf.len().saturating_sub(4) / 24).min(8192);
    let mut out = Vec::with_capacity(max_rows);
    for i in 0..max_rows {
        let off = 4 + i * 24;
        let if_index = le32(&buf[off..off + 4]);
        let addr_len = (le32(&buf[off + 4..off + 8]) as usize).min(8);
        let mac = buf[off + 8..off + 8 + addr_len]
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect::<Vec<_>>()
            .join(":");
        let addr = le32(&buf[off + 16..off + 20]);
        let ip = format!(
            "{}.{}.{}.{}",
            addr & 0xff,
            (addr >> 8) & 0xff,
            (addr >> 16) & 0xff,
            (addr >> 24) & 0xff
        );
        let kind = le32(&buf[off + 20..off + 24]);
        let state = match kind {
            3 => "reachable",
            4 => "static",
            2 => "invalid",
            1 => "other",
            _ => "unknown",
        };
        out.push(ArpEntry {
            ip,
            mac,
            interface: format!("ifindex:{}", if_index),
            state: state.into(),
            source: "windows_arp".into(),
        });
    }
    out
}

pub(crate) fn finalize_arp(
    os_name: &str,
    sources: Vec<String>,
    entries: Vec<ArpEntry>,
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
    let mut cleaned: Vec<ArpEntry> = entries
        .into_iter()
        .filter_map(|e| {
            let e = ArpEntry {
                ip: clip_chars(&e.ip, 64),
                mac: clip_chars(&e.mac, 32),
                interface: clip_chars(&e.interface, 128),
                state: clip_chars(&e.state, 32),
                source: clip_chars(&e.source, 32),
            };
            if e.ip.is_empty() { None } else { Some(e) }
        })
        .collect();
    cleaned.sort_by(|a, b| {
        (
            a.source.as_str(),
            a.ip.as_str(),
            a.interface.as_str(),
            a.mac.as_str(),
            a.state.as_str(),
        )
            .cmp(&(
                b.source.as_str(),
                b.ip.as_str(),
                b.interface.as_str(),
                b.mac.as_str(),
                b.state.as_str(),
            ))
    });
    cleaned.dedup();
    let truncated = cleaned.len() > max_items;
    if truncated {
        cleaned.truncate(max_items);
    }
    let list: Vec<Value> = cleaned
        .iter()
        .map(|e| {
            json!({
                "ip": e.ip,
                "mac": e.mac,
                "interface": e.interface,
                "state": e.state,
                "source": e.source,
            })
        })
        .collect();
    json!({
        "supported": true,
        "os": os_name,
        "sources": clean_sources,
        "count": list.len(),
        "truncated": truncated,
        "entries": list,
    })
}

#[cfg(target_os = "linux")]
fn arp_enum_platform(max_items: usize) -> Result<CapResult, CapError> {
    let mut sources = Vec::new();
    let mut entries = Vec::new();
    if let Some(text) = super::software::read_text_limited("/proc/net/arp") {
        sources.push("proc_arp".to_string());
        entries.extend(parse_proc_arp(&text));
    }
    Ok(struct_result(finalize_arp(
        "linux", sources, entries, max_items,
    )))
}

#[cfg(windows)]
mod winplat {
    use super::*;

    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetIpNetTable(p_ip_net_table: *mut u8, pdw_size: *mut u32, b_order: i32) -> u32;
    }

    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    const ERROR_NO_DATA: u32 = 232;

    pub(super) fn arp_enum_platform(max_items: usize) -> Result<CapResult, CapError> {
        let mut sources = Vec::new();
        let mut entries = Vec::new();
        let mut size: u32 = 0;
        let mut status = unsafe { GetIpNetTable(std::ptr::null_mut(), &mut size, 0) };
        if status == ERROR_NO_DATA {
            sources.push("windows_arp".to_string());
        } else if (status == 0 || status == ERROR_INSUFFICIENT_BUFFER) && size > 0 {
            let mut buf = vec![0u8; size as usize];
            status = unsafe { GetIpNetTable(buf.as_mut_ptr(), &mut size, 0) };
            if status == ERROR_INSUFFICIENT_BUFFER && size as usize > buf.len() {
                buf.resize(size as usize, 0);
                status = unsafe { GetIpNetTable(buf.as_mut_ptr(), &mut size, 0) };
            }
            if status == 0 {
                sources.push("windows_arp".to_string());
                entries = parse_windows_arp_buffer(&buf[..buf.len()]);
            }
        }
        Ok(struct_result(finalize_arp(
            "windows", sources, entries, max_items,
        )))
    }
}

#[cfg(windows)]
use winplat::arp_enum_platform;

#[cfg(not(any(target_os = "linux", windows)))]
fn arp_enum_platform(_max_items: usize) -> Result<CapResult, CapError> {
    Ok(struct_result(json!({
        "supported": false,
        "os": std::env::consts::OS,
        "note": "ARP enumeration is only supported on Linux and Windows targets",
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
    arp_enum_platform(max_items as usize)
}
