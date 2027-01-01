//! `linux.unix_socket_enum`: read-only named AF_UNIX socket enumeration from
//! Linux `/proc/net/unix`.

use serde_json::{json, Value};

use super::{struct_result, CapError, CapResult, Params};

const DEFAULT_MAX_ITEMS: i64 = 64;
const MAX_ITEMS: i64 = 512;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct UnixSocketEntry {
    pub(crate) path: String,
    pub(crate) kind: String,
    pub(crate) state: String,
    pub(crate) flags: String,
    pub(crate) refcount: u64,
    pub(crate) inode: u64,
    pub(crate) source: String,
}

fn clip_chars(s: &str, max: usize) -> String {
    s.trim().chars().take(max).collect()
}

fn socket_type_name(ty: u16) -> &'static str {
    match ty {
        1 => "stream",
        2 => "dgram",
        3 => "raw",
        4 => "rdm",
        5 => "seqpacket",
        10 => "packet",
        _ => "other",
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_proc_net_unix(text: &str) -> Vec<UnixSocketEntry> {
    let mut out = Vec::new();
    for raw_line in text.split('\n') {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with("Num") {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 8 {
            continue;
        }
        let path = tokens[7..].join(" ");
        if path.is_empty() {
            continue;
        }
        let refcount = u64::from_str_radix(tokens[1], 16).unwrap_or(0);
        let flags = u32::from_str_radix(tokens[3], 16).unwrap_or(0);
        let ty = u16::from_str_radix(tokens[4], 16).unwrap_or(0);
        let st = u8::from_str_radix(tokens[5], 16).unwrap_or(0);
        let inode = tokens[6].parse::<u64>().unwrap_or(0);
        out.push(UnixSocketEntry {
            path: clip_chars(&path, 512),
            kind: socket_type_name(ty).into(),
            state: format!("0x{:02x}", st),
            flags: format!("0x{:08x}", flags),
            refcount,
            inode,
            source: "proc_net_unix".into(),
        });
    }
    out
}

pub(crate) fn finalize_unix_sockets(
    os_name: &str,
    sources: Vec<String>,
    sockets: Vec<UnixSocketEntry>,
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
    let mut cleaned: Vec<UnixSocketEntry> = sockets
        .into_iter()
        .filter_map(|s| {
            let s = UnixSocketEntry {
                path: clip_chars(&s.path, 512),
                kind: clip_chars(&s.kind, 16),
                state: clip_chars(&s.state, 16),
                flags: clip_chars(&s.flags, 16),
                refcount: s.refcount,
                inode: s.inode,
                source: clip_chars(&s.source, 32),
            };
            if s.path.is_empty() { None } else { Some(s) }
        })
        .collect();
    cleaned.sort_by(|a, b| {
        (
            a.source.as_str(),
            a.path.as_str(),
            a.inode,
            a.kind.as_str(),
            a.state.as_str(),
            a.flags.as_str(),
            a.refcount,
        )
            .cmp(&(
                b.source.as_str(),
                b.path.as_str(),
                b.inode,
                b.kind.as_str(),
                b.state.as_str(),
                b.flags.as_str(),
                b.refcount,
            ))
    });
    cleaned.dedup();
    let truncated = cleaned.len() > max_items;
    if truncated {
        cleaned.truncate(max_items);
    }
    let list: Vec<Value> = cleaned
        .iter()
        .map(|s| {
            json!({
                "path": s.path,
                "type": s.kind,
                "state": s.state,
                "flags": s.flags,
                "refcount": s.refcount,
                "inode": s.inode,
                "source": s.source,
            })
        })
        .collect();
    json!({
        "supported": true,
        "os": os_name,
        "sources": clean_sources,
        "count": list.len(),
        "truncated": truncated,
        "sockets": list,
    })
}

#[cfg(target_os = "linux")]
fn unix_socket_enum_platform(max_items: usize) -> Result<CapResult, CapError> {
    let mut sources = Vec::new();
    let mut sockets = Vec::new();
    if let Some(text) = super::software::read_text_limited("/proc/net/unix") {
        sources.push("proc_net_unix".to_string());
        sockets.extend(parse_proc_net_unix(&text));
    }
    Ok(struct_result(finalize_unix_sockets(
        "linux", sources, sockets, max_items,
    )))
}

#[cfg(not(target_os = "linux"))]
fn unix_socket_enum_platform(_max_items: usize) -> Result<CapResult, CapError> {
    Ok(struct_result(json!({
        "supported": false,
        "os": std::env::consts::OS,
        "note": "unix socket enumeration is only supported on Linux targets",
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
    unix_socket_enum_platform(max_items as usize)
}
