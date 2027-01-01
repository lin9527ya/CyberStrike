//! `linux.route_enum`: read-only IPv4 routing table enumeration.
//! Linux parses `/proc/net/route`; Windows queries `GetIpForwardTable`.

use serde_json::{json, Value};

use super::{struct_result, CapError, CapResult, Params};

const DEFAULT_MAX_ITEMS: i64 = 64;
const MAX_ITEMS: i64 = 512;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RouteEntry {
    pub(crate) destination: String,
    pub(crate) gateway: String,
    pub(crate) mask: String,
    pub(crate) interface: String,
    pub(crate) metric: u64,
    pub(crate) kind: String,
    pub(crate) source: String,
}

fn clip_chars(s: &str, max: usize) -> String {
    s.trim().chars().take(max).collect()
}

fn ipv4_from_network_u32(v: u32) -> String {
    format!(
        "{}.{}.{}.{}",
        v & 0xff,
        (v >> 8) & 0xff,
        (v >> 16) & 0xff,
        (v >> 24) & 0xff
    )
}

fn route_kind(destination: &str, mask: &str, gateway: &str) -> &'static str {
    if destination == "0.0.0.0" && mask == "0.0.0.0" {
        "default"
    } else if gateway != "0.0.0.0" {
        "gateway"
    } else {
        "direct"
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_proc_route(text: &str) -> Vec<RouteEntry> {
    let mut out = Vec::new();
    for raw_line in text.split('\n') {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 8 {
            continue;
        }
        if fields[0] == "Iface" || fields[0].eq_ignore_ascii_case("interface") {
            continue;
        }
        let destination = match u32::from_str_radix(fields[1], 16) {
            Ok(v) => ipv4_from_network_u32(v),
            Err(_) => continue,
        };
        let gateway = match u32::from_str_radix(fields[2], 16) {
            Ok(v) => ipv4_from_network_u32(v),
            Err(_) => continue,
        };
        let mask = match u32::from_str_radix(fields[7], 16) {
            Ok(v) => ipv4_from_network_u32(v),
            Err(_) => continue,
        };
        let interface = fields[0];
        if interface.is_empty() {
            continue;
        }
        let metric = fields[6].parse::<u64>().unwrap_or(0);
        out.push(RouteEntry {
            destination: clip_chars(&destination, 64),
            gateway: clip_chars(&gateway, 64),
            mask: clip_chars(&mask, 64),
            interface: clip_chars(interface, 128),
            metric,
            kind: route_kind(&destination, &mask, &gateway).into(),
            source: "proc_route".into(),
        });
    }
    out
}

fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

/// Parses a synthetic or real `MIB_IPFORWARDTABLE` buffer (4-byte entry count
/// followed by 56-byte `MIB_IPFORWARDROW` rows).
pub(crate) fn parse_windows_route_buffer(buf: &[u8]) -> Vec<RouteEntry> {
    if buf.len() < 4 {
        return Vec::new();
    }
    let count = le32(&buf[0..4]) as usize;
    let max_rows = count.min(buf.len().saturating_sub(4) / 56).min(8192);
    let mut out = Vec::with_capacity(max_rows);
    for i in 0..max_rows {
        let off = 4 + i * 56;
        let dest_v = le32(&buf[off..off + 4]);
        let mask_v = le32(&buf[off + 4..off + 8]);
        let next_hop_v = le32(&buf[off + 12..off + 16]);
        let if_index = le32(&buf[off + 16..off + 20]);
        let metric1 = le32(&buf[off + 36..off + 40]);
        let destination = ipv4_from_network_u32(dest_v);
        let mask = ipv4_from_network_u32(mask_v);
        let gateway = ipv4_from_network_u32(next_hop_v);
        out.push(RouteEntry {
            kind: route_kind(&destination, &mask, &gateway).into(),
            destination,
            gateway,
            mask,
            interface: format!("ifindex:{}", if_index),
            metric: metric1 as u64,
            source: "windows_routes".into(),
        });
    }
    out
}

pub(crate) fn finalize_routes(
    os_name: &str,
    sources: Vec<String>,
    routes: Vec<RouteEntry>,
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
    let mut cleaned: Vec<RouteEntry> = routes
        .into_iter()
        .filter_map(|r| {
            let kind = {
                let k = clip_chars(&r.kind, 32);
                if k.is_empty() { "unknown".to_string() } else { k }
            };
            let r = RouteEntry {
                destination: clip_chars(&r.destination, 64),
                gateway: clip_chars(&r.gateway, 64),
                mask: clip_chars(&r.mask, 64),
                interface: clip_chars(&r.interface, 128),
                metric: r.metric,
                kind,
                source: clip_chars(&r.source, 32),
            };
            if r.destination.is_empty() && r.mask.is_empty() { None } else { Some(r) }
        })
        .collect();
    cleaned.sort_by(|a, b| {
        (
            a.source.as_str(),
            a.destination.as_str(),
            a.mask.as_str(),
            a.gateway.as_str(),
            a.interface.as_str(),
            a.metric,
            a.kind.as_str(),
        )
            .cmp(&(
                b.source.as_str(),
                b.destination.as_str(),
                b.mask.as_str(),
                b.gateway.as_str(),
                b.interface.as_str(),
                b.metric,
                b.kind.as_str(),
            ))
    });
    cleaned.dedup();
    let truncated = cleaned.len() > max_items;
    if truncated {
        cleaned.truncate(max_items);
    }
    let list: Vec<Value> = cleaned
        .iter()
        .map(|r| {
            json!({
                "destination": r.destination,
                "gateway": r.gateway,
                "mask": r.mask,
                "interface": r.interface,
                "metric": r.metric,
                "type": r.kind,
                "source": r.source,
            })
        })
        .collect();
    json!({
        "supported": true,
        "os": os_name,
        "sources": clean_sources,
        "count": list.len(),
        "truncated": truncated,
        "routes": list,
    })
}

#[cfg(target_os = "linux")]
fn route_enum_platform(max_items: usize) -> Result<CapResult, CapError> {
    let mut sources = Vec::new();
    let mut routes = Vec::new();
    if let Some(text) = super::software::read_text_limited("/proc/net/route") {
        sources.push("proc_route".to_string());
        routes.extend(parse_proc_route(&text));
    }
    Ok(struct_result(finalize_routes(
        "linux", sources, routes, max_items,
    )))
}

#[cfg(windows)]
mod winplat {
    use super::*;

    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetIpForwardTable(p_ip_forward_table: *mut u8, pdw_size: *mut u32, b_order: i32) -> u32;
    }

    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    const ERROR_NO_DATA: u32 = 232;

    pub(super) fn route_enum_platform(max_items: usize) -> Result<CapResult, CapError> {
        let mut sources = Vec::new();
        let mut routes = Vec::new();
        let mut size: u32 = 0;
        let mut status = unsafe { GetIpForwardTable(std::ptr::null_mut(), &mut size, 0) };
        if status == ERROR_NO_DATA {
            sources.push("windows_routes".to_string());
        } else if (status == 0 || status == ERROR_INSUFFICIENT_BUFFER) && size > 0 {
            let mut buf = vec![0u8; size as usize];
            status = unsafe { GetIpForwardTable(buf.as_mut_ptr(), &mut size, 0) };
            if status == ERROR_INSUFFICIENT_BUFFER && size as usize > buf.len() {
                buf.resize(size as usize, 0);
                status = unsafe { GetIpForwardTable(buf.as_mut_ptr(), &mut size, 0) };
            }
            if status == 0 {
                sources.push("windows_routes".to_string());
                routes = parse_windows_route_buffer(&buf);
            }
        }
        Ok(struct_result(finalize_routes(
            "windows", sources, routes, max_items,
        )))
    }
}

#[cfg(windows)]
use winplat::route_enum_platform;

#[cfg(not(any(target_os = "linux", windows)))]
fn route_enum_platform(_max_items: usize) -> Result<CapResult, CapError> {
    Ok(struct_result(json!({
        "supported": false,
        "os": std::env::consts::OS,
        "note": "route enumeration is only supported on Linux and Windows targets",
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
    route_enum_platform(max_items as usize)
}
