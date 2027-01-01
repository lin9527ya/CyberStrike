//! `linux.interface_enum`: read-only network interface/address enumeration.
//! Linux uses libc `getifaddrs` and reads MTU from `/sys/class/net/<if>/mtu`.

use serde_json::{json, Value};

use super::{struct_result, CapError, CapResult, Params};

const DEFAULT_MAX_ITEMS: i64 = 64;
const MAX_ITEMS: i64 = 512;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct InterfaceEntry {
    pub(crate) name: String,
    pub(crate) mac: String,
    pub(crate) mtu: u64,
    pub(crate) state: String,
    pub(crate) loopback: bool,
    pub(crate) addresses: Vec<String>,
}

fn clip_chars(s: &str, max: usize) -> String {
    s.trim().chars().take(max).collect()
}

pub(crate) fn finalize_interfaces(
    os_name: &str,
    sources: Vec<String>,
    interfaces: Vec<InterfaceEntry>,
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
    let mut cleaned: Vec<InterfaceEntry> = interfaces
        .into_iter()
        .filter_map(|i| {
            let mut addrs: Vec<String> = i
                .addresses
                .into_iter()
                .map(|a| clip_chars(&a, 96))
                .filter(|a| !a.is_empty())
                .collect();
            addrs.sort();
            addrs.dedup();
            let state = {
                let s = clip_chars(&i.state, 8);
                if s.is_empty() { "unknown".to_string() } else { s }
            };
            let entry = InterfaceEntry {
                name: clip_chars(&i.name, 64),
                mac: clip_chars(&i.mac, 32),
                mtu: i.mtu,
                state,
                loopback: i.loopback,
                addresses: addrs,
            };
            if entry.name.is_empty() { None } else { Some(entry) }
        })
        .collect();
    cleaned.sort_by(|a, b| {
        (
            a.name.as_str(),
            a.state.as_str(),
            a.loopback,
            a.mac.as_str(),
            a.mtu,
            a.addresses.as_slice(),
        )
            .cmp(&(
                b.name.as_str(),
                b.state.as_str(),
                b.loopback,
                b.mac.as_str(),
                b.mtu,
                b.addresses.as_slice(),
            ))
    });
    cleaned.dedup();
    let truncated = cleaned.len() > max_items;
    if truncated {
        cleaned.truncate(max_items);
    }
    let list: Vec<Value> = cleaned
        .iter()
        .map(|i| {
            json!({
                "name": i.name,
                "mac": i.mac,
                "mtu": i.mtu,
                "state": i.state,
                "loopback": i.loopback,
                "addresses": i.addresses,
            })
        })
        .collect();
    json!({
        "supported": true,
        "os": os_name,
        "sources": clean_sources,
        "count": list.len(),
        "truncated": truncated,
        "interfaces": list,
    })
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn prefix_len_v4_mask_bytes(bytes: [u8; 4]) -> u8 {
    u32::from_be_bytes(bytes).count_ones() as u8
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn prefix_len_v6_bytes(bytes: [u8; 16]) -> u8 {
    bytes.iter().map(|b| b.count_ones() as u8).sum()
}

#[cfg(target_os = "linux")]
fn interface_enum_platform(max_items: usize) -> Result<CapResult, CapError> {
    use std::collections::BTreeMap;
    use std::ffi::CStr;
    use std::net::{Ipv4Addr, Ipv6Addr};

    let mut map: BTreeMap<String, InterfaceEntry> = BTreeMap::new();
    let mut sources = Vec::new();
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) != 0 {
            return Err(CapError::internal(format!(
                "interface_enum: getifaddrs failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        sources.push("getifaddrs".to_string());
        let mut cur = ifap;
        while !cur.is_null() {
            let ifa = &*cur;
            cur = ifa.ifa_next;
            if ifa.ifa_name.is_null() {
                continue;
            }
            let name = CStr::from_ptr(ifa.ifa_name).to_string_lossy().into_owned();
            if name.is_empty() {
                continue;
            }
            let entry = map.entry(name.clone()).or_insert_with(|| InterfaceEntry {
                name: name.clone(),
                mac: String::new(),
                mtu: 0,
                state: String::new(),
                loopback: false,
                addresses: Vec::new(),
            });
            let flags = ifa.ifa_flags as u32;
            let up = flags & (libc::IFF_UP as u32) != 0;
            entry.state = if up { "up".into() } else { "down".into() };
            entry.loopback = flags & (libc::IFF_LOOPBACK as u32) != 0;
            if ifa.ifa_addr.is_null() {
                continue;
            }
            let family = (*ifa.ifa_addr).sa_family as i32;
            if family == libc::AF_INET {
                let sin = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                let ip = Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
                let prefix = if !ifa.ifa_netmask.is_null() {
                    let nm = &*(ifa.ifa_netmask as *const libc::sockaddr_in);
                    prefix_len_v4_mask_bytes(nm.sin_addr.s_addr.to_ne_bytes())
                } else {
                    32
                };
                entry.addresses.push(format!("{}/{}", ip, prefix));
            } else if family == libc::AF_INET6 {
                let sin6 = &*(ifa.ifa_addr as *const libc::sockaddr_in6);
                let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                let prefix = if !ifa.ifa_netmask.is_null() {
                    let nm = &*(ifa.ifa_netmask as *const libc::sockaddr_in6);
                    prefix_len_v6_bytes(nm.sin6_addr.s6_addr)
                } else {
                    128
                };
                entry.addresses.push(format!("{}/{}", ip, prefix));
            } else if family == libc::AF_PACKET {
                let sll = &*(ifa.ifa_addr as *const libc::sockaddr_ll);
                let len = (sll.sll_halen as usize).min(8);
                if len > 0 && entry.mac.is_empty() {
                    entry.mac = sll.sll_addr[..len]
                        .iter()
                        .map(|b| format!("{:02x}", b))
                        .collect::<Vec<_>>()
                        .join(":");
                }
            }
        }
        libc::freeifaddrs(ifap);
    }
    for entry in map.values_mut() {
        if let Ok(mtu) = std::fs::read_to_string(format!("/sys/class/net/{}/mtu", entry.name)) {
            entry.mtu = mtu.trim().parse::<u64>().unwrap_or(0);
        }
    }
    Ok(struct_result(finalize_interfaces(
        "linux",
        sources,
        map.into_values().collect(),
        max_items,
    )))
}

#[cfg(not(target_os = "linux"))]
fn interface_enum_platform(_max_items: usize) -> Result<CapResult, CapError> {
    Ok(struct_result(json!({
        "supported": false,
        "os": std::env::consts::OS,
        "note": "interface enumeration is only supported on Linux targets",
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
    interface_enum_platform(max_items as usize)
}
