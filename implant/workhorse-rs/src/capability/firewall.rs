//! `linux.firewall_enum`: read-only firewall rule enumeration.
//! Linux parses ufw/iptables rule files, nftables.conf and best-effort nft
//! rules; Windows enumerates the FirewallRules registry key and parses its
//! pipe-delimited rule strings.

use serde_json::{json, Value};

use super::{struct_result, CapError, CapResult, Params};

const DEFAULT_MAX_ITEMS: i64 = 64;
const MAX_ITEMS: i64 = 512;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FirewallRule {
    pub(crate) source: String,
    pub(crate) name: String,
    pub(crate) action: String,
    pub(crate) direction: String,
    pub(crate) protocol: String,
    pub(crate) port: String,
    pub(crate) remote: String,
    pub(crate) enabled: bool,
    pub(crate) raw: String,
}

fn clip_chars(s: &str, max: usize) -> String {
    s.trim().chars().take(max).collect()
}

fn normalize_action(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "accept" | "allow" => "allow".into(),
        "drop" | "block" | "deny" => "deny".into(),
        "reject" => "reject".into(),
        "" => "unknown".into(),
        other => other.to_string(),
    }
}

fn normalize_protocol(raw: &str) -> String {
    let s = raw.trim().to_ascii_lowercase();
    match s.as_str() {
        "" | "all" | "any" | "0" | "256" => "any".into(),
        "6" => "tcp".into(),
        "17" => "udp".into(),
        "1" => "icmp".into(),
        "58" => "icmpv6".into(),
        _ => s,
    }
}

fn normalize_port(raw: &str) -> String {
    let s = raw.trim();
    if s.is_empty() || s == "*" || s.eq_ignore_ascii_case("any") {
        "any".into()
    } else {
        s.to_string()
    }
}

fn normalize_remote(raw: &str) -> String {
    let s = raw.trim();
    if s.is_empty() || s == "*" || s.eq_ignore_ascii_case("any") {
        "any".into()
    } else {
        s.to_string()
    }
}

#[cfg(any(windows, test))]
fn normalize_direction(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "in" | "inbound" | "input" => "in".into(),
        "out" | "outbound" | "output" => "out".into(),
        _ => "any".into(),
    }
}

#[cfg(any(target_os = "linux", test))]
fn direction_from_chain(chain: &str) -> String {
    let l = chain.to_ascii_lowercase();
    if l.contains("output") {
        "out".into()
    } else if l.contains("input") {
        "in".into()
    } else {
        "any".into()
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_iptables_firewall(text: &str, source: &str) -> Vec<FirewallRule> {
    let mut rules = Vec::new();
    for raw_line in text.split('\n') {
        let line = raw_line.trim_end_matches('\r').trim();
        if !line.starts_with("-A ") {
            continue;
        }
        let toks: Vec<&str> = line.split_whitespace().collect();
        let mut chain = "";
        let mut proto = "";
        let mut remote = "";
        let mut port = "";
        let mut action = "";
        let mut i = 0usize;
        while i < toks.len() {
            match toks[i] {
                "-A" => {
                    if i + 1 < toks.len() {
                        chain = toks[i + 1];
                        i += 1;
                    }
                }
                "-p" => {
                    if i + 1 < toks.len() {
                        proto = toks[i + 1];
                        i += 1;
                    }
                }
                "-s" => {
                    if i + 1 < toks.len() {
                        remote = toks[i + 1];
                        i += 1;
                    }
                }
                "--dport" | "--dports" | "--destination-port" => {
                    if i + 1 < toks.len() {
                        port = toks[i + 1];
                        i += 1;
                    }
                }
                "-j" | "--jump" => {
                    if i + 1 < toks.len() {
                        action = toks[i + 1];
                        i += 1;
                    }
                }
                "-i" | "-o" | "-d" | "-m" | "--comment" | "--state" | "--ctstate" | "--sport"
                | "--sports" | "--icmp-type" | "--log-prefix" | "--reject-with" | "--limit"
                | "--limit-burst" => {
                    if i + 1 < toks.len() {
                        i += 1;
                    }
                }
                _ => {}
            }
            i += 1;
        }
        if chain.is_empty() {
            continue;
        }
        rules.push(FirewallRule {
            source: source.to_string(),
            name: chain.to_string(),
            action: normalize_action(action),
            direction: direction_from_chain(chain),
            protocol: normalize_protocol(proto),
            port: normalize_port(port),
            remote: normalize_remote(remote),
            enabled: true,
            raw: clip_chars(line, 512),
        });
    }
    rules
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_nftables_firewall(text: &str) -> Vec<FirewallRule> {
    let mut rules = Vec::new();
    for raw_line in text.split('\n') {
        let mut line = raw_line.trim_end_matches('\r');
        if let Some(idx) = line.find('#') {
            line = &line[..idx];
        }
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let toks: Vec<&str> = line.split_whitespace().collect();
        if toks.len() < 2 {
            continue;
        }
        let last = toks[toks.len() - 1].to_ascii_lowercase();
        if last != "accept" && last != "drop" && last != "reject" {
            continue;
        }
        let mut proto = "";
        let mut port = "";
        let mut remote = "";
        let mut i = 0usize;
        while i < toks.len() {
            match toks[i] {
                "tcp" | "udp" | "icmp" | "icmpv6" => {
                    if proto.is_empty() {
                        proto = toks[i];
                    }
                }
                "dport" | "dports" => {
                    if i + 1 < toks.len() {
                        port = toks[i + 1];
                        i += 1;
                    }
                }
                "saddr" => {
                    if i + 1 < toks.len() {
                        remote = toks[i + 1];
                        i += 1;
                    }
                }
                _ => {}
            }
            i += 1;
        }
        let direction = if line.contains("iif") {
            "in"
        } else if line.contains("oif") {
            "out"
        } else {
            "any"
        };
        rules.push(FirewallRule {
            source: "nftables".into(),
            name: "nftables".into(),
            action: normalize_action(&last),
            direction: direction.into(),
            protocol: normalize_protocol(proto),
            port: normalize_port(port),
            remote: normalize_remote(remote),
            enabled: true,
            raw: clip_chars(line, 512),
        });
    }
    rules
}

#[cfg(any(windows, test))]
pub(crate) fn parse_windows_firewall_rule(value_name: &str, raw: &str) -> Option<FirewallRule> {
    let mut fields: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    for part in raw.split('|') {
        let Some((key, val)) = part.split_once('=') else { continue };
        let key = key.trim().to_ascii_lowercase();
        if !key.is_empty() {
            fields.insert(key, val.trim().to_string());
        }
    }
    if fields.is_empty() {
        return None;
    }
    let name = fields
        .get("name")
        .filter(|v| !v.is_empty())
        .cloned()
        .unwrap_or_else(|| value_name.to_string());
    let enabled = fields
        .get("active")
        .map(|v| !v.eq_ignore_ascii_case("FALSE"))
        .unwrap_or(true);
    let get = |k: &str| fields.get(k).map(|s| s.as_str()).unwrap_or("");
    Some(FirewallRule {
        source: "windows_firewall".into(),
        name,
        action: normalize_action(get("action")),
        direction: normalize_direction(get("dir")),
        protocol: normalize_protocol(get("protocol")),
        port: normalize_port(get("lport")),
        remote: normalize_remote(get("remoteaddress")),
        enabled,
        raw: clip_chars(raw, 512),
    })
}

pub(crate) fn finalize_firewall_rules(
    os_name: &str,
    sources: Vec<String>,
    rules: Vec<FirewallRule>,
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
    let mut cleaned: Vec<FirewallRule> = rules
        .into_iter()
        .filter_map(|r| {
            let r = FirewallRule {
                source: clip_chars(&r.source, 32),
                name: clip_chars(&r.name, 256),
                action: clip_chars(&r.action, 32),
                direction: clip_chars(&r.direction, 8),
                protocol: clip_chars(&r.protocol, 32),
                port: clip_chars(&r.port, 128),
                remote: clip_chars(&r.remote, 256),
                enabled: r.enabled,
                raw: clip_chars(&r.raw, 512),
            };
            if r.raw.is_empty() && r.name.is_empty() {
                None
            } else {
                Some(r)
            }
        })
        .collect();
    cleaned.sort_by(|a, b| {
        (
            a.source.as_str(),
            a.name.as_str(),
            a.action.as_str(),
            a.direction.as_str(),
            a.protocol.as_str(),
            a.port.as_str(),
            a.remote.as_str(),
            !a.enabled,
            a.raw.as_str(),
        )
            .cmp(&(
                b.source.as_str(),
                b.name.as_str(),
                b.action.as_str(),
                b.direction.as_str(),
                b.protocol.as_str(),
                b.port.as_str(),
                b.remote.as_str(),
                !b.enabled,
                b.raw.as_str(),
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
                "source": r.source,
                "name": r.name,
                "action": r.action,
                "direction": r.direction,
                "protocol": r.protocol,
                "port": r.port,
                "remote": r.remote,
                "enabled": r.enabled,
                "raw": r.raw,
            })
        })
        .collect();
    json!({
        "supported": true,
        "os": os_name,
        "sources": clean_sources,
        "count": list.len(),
        "truncated": truncated,
        "rules": list,
    })
}

#[cfg(target_os = "linux")]
fn firewall_enum_platform(max_items: usize) -> Result<CapResult, CapError> {
    let files: [(&str, &str, &str); 7] = [
        ("/etc/iptables/rules.v4", "iptables", "iptables"),
        ("/etc/iptables/rules.v6", "iptables", "iptables"),
        ("/etc/sysconfig/iptables", "iptables", "iptables"),
        ("/etc/sysconfig/ip6tables", "iptables", "iptables"),
        ("/etc/ufw/user.rules", "ufw", "iptables"),
        ("/etc/ufw/user6.rules", "ufw", "iptables"),
        ("/etc/nftables.conf", "nftables", "nftables"),
    ];
    let mut sources = Vec::new();
    let mut rules = Vec::new();
    for (path, source, kind) in files {
        let Some(text) = super::software::read_text_limited(path) else {
            continue;
        };
        sources.push(source.to_string());
        if kind == "nftables" {
            rules.extend(parse_nftables_firewall(&text));
        } else {
            rules.extend(parse_iptables_firewall(&text, source));
        }
    }
    Ok(struct_result(finalize_firewall_rules(
        "linux", sources, rules, max_items,
    )))
}

#[cfg(windows)]
mod winplat {
    use super::*;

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
        fn RegEnumValueW(
            hkey: Hkey,
            index: u32,
            value_name: *mut u16,
            value_name_len: *mut u32,
            reserved: *mut u32,
            ty: *mut u32,
            data: *mut u8,
            data_len: *mut u32,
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

    fn utf16_bytes(bytes: &[u8]) -> String {
        let mut units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        while units.last() == Some(&0) {
            units.pop();
        }
        String::from_utf16_lossy(&units)
    }

    pub(super) fn firewall_enum_platform(max_items: usize) -> Result<CapResult, CapError> {
        let mut sources = Vec::new();
        let mut rules = Vec::new();
        let subkey = wide(
            r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules",
        );
        let mut hk: Hkey = 0;
        if unsafe { RegOpenKeyExW(HKLM, subkey.as_ptr(), 0, KEY_READ, &mut hk) } == 0 {
            let _kg = KeyGuard(hk);
            sources.push("windows_firewall".to_string());
            let mut index: u32 = 0;
            loop {
                let mut name_buf = [0u16; 512];
                let mut name_len: u32 = name_buf.len() as u32;
                let mut ty: u32 = 0;
                let mut data = vec![0u8; 65536];
                let mut data_len: u32 = data.len() as u32;
                let r = unsafe {
                    RegEnumValueW(
                        hk,
                        index,
                        name_buf.as_mut_ptr(),
                        &mut name_len,
                        std::ptr::null_mut(),
                        &mut ty,
                        data.as_mut_ptr(),
                        &mut data_len,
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
                if ty != 1 && ty != 2 {
                    continue;
                }
                let value_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
                let raw = utf16_bytes(&data[..data_len.min(data.len() as u32) as usize]);
                if raw.trim().is_empty() {
                    continue;
                }
                if let Some(rule) = parse_windows_firewall_rule(&value_name, &raw) {
                    rules.push(rule);
                }
                if rules.len() > 8192 {
                    break;
                }
            }
        }
        Ok(struct_result(finalize_firewall_rules(
            "windows", sources, rules, max_items,
        )))
    }
}

#[cfg(windows)]
use winplat::firewall_enum_platform;

#[cfg(not(any(target_os = "linux", windows)))]
fn firewall_enum_platform(_max_items: usize) -> Result<CapResult, CapError> {
    Ok(struct_result(json!({
        "supported": false,
        "os": std::env::consts::OS,
        "note": "firewall enumeration is only supported on Linux and Windows targets",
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
    firewall_enum_platform(max_items as usize)
}
