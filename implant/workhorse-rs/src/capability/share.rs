//! `linux.share_enum`: read-only SMB/NFS network share enumeration.
//! Linux parses Samba smb.conf, /etc/exports and /etc/exports.d/*.exports;
//! Windows enumerates local SMB shares through NetShareEnum (level 1).

use serde_json::{json, Value};

use super::{struct_result, CapError, CapResult, Params};

const DEFAULT_MAX_ITEMS: i64 = 64;
const MAX_ITEMS: i64 = 512;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ShareEntry {
    pub(crate) source: String,
    pub(crate) name: String,
    pub(crate) path: String,
    pub(crate) comment: String,
    pub(crate) share_type: String,
    pub(crate) protocol: String,
    pub(crate) access: String,
    pub(crate) clients: String,
    pub(crate) options: String,
    pub(crate) enabled: bool,
}

fn clip_chars(s: &str, max: usize) -> String {
    s.trim().chars().take(max).collect()
}

fn parse_bool_value(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "yes" | "true" | "1" | "on" => Some(true),
        "no" | "false" | "0" | "off" => Some(false),
        _ => None,
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_samba_shares(text: &str) -> Vec<ShareEntry> {
    let mut out: Vec<ShareEntry> = Vec::new();
    let mut cur: Option<ShareEntry> = None;
    for raw_line in text.split('\n') {
        let line = raw_line.trim_end_matches('\r').trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            if let Some(s) = cur.take() {
                if !s.name.is_empty() {
                    out.push(s);
                }
            }
            let name = line[1..line.len() - 1].trim();
            if name.is_empty() || name.eq_ignore_ascii_case("global") {
                continue;
            }
            cur = Some(ShareEntry {
                source: "samba".into(),
                name: name.to_string(),
                path: String::new(),
                comment: String::new(),
                share_type: "disk".into(),
                protocol: "smb".into(),
                access: "ro".into(),
                clients: String::new(),
                options: String::new(),
                enabled: true,
            });
            continue;
        }
        let Some(s) = cur.as_mut() else { continue };
        let Some((key, val)) = line.split_once('=') else { continue };
        let key = key.trim().to_ascii_lowercase();
        let val = val.trim();
        match key.as_str() {
            "path" => s.path = val.to_string(),
            "comment" => s.comment = val.to_string(),
            "read only" => {
                if let Some(b) = parse_bool_value(val) {
                    s.access = if b { "ro".into() } else { "rw".into() };
                }
            }
            "writable" | "writeable" => {
                if let Some(b) = parse_bool_value(val) {
                    s.access = if b { "rw".into() } else { "ro".into() };
                }
            }
            "printable" | "printer" => {
                if parse_bool_value(val) == Some(true) {
                    s.share_type = "print".into();
                }
            }
            "available" => {
                if let Some(b) = parse_bool_value(val) {
                    s.enabled = b;
                }
            }
            _ => {}
        }
    }
    if let Some(s) = cur.take() {
        if !s.name.is_empty() {
            out.push(s);
        }
    }
    out
}

#[cfg(any(target_os = "linux", test))]
fn nfs_access(options: &str) -> &'static str {
    if options.split(',').any(|o| o.trim().eq_ignore_ascii_case("rw")) {
        "rw"
    } else {
        "ro"
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_nfs_exports(text: &str) -> Vec<ShareEntry> {
    let mut out: Vec<ShareEntry> = Vec::new();
    for raw_line in text.split('\n') {
        let mut line = raw_line.trim_end_matches('\r');
        if let Some(idx) = line.find('#') {
            line = &line[..idx];
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 2 {
            continue;
        }
        let path = fields[0].trim_matches(|c| c == '"' || c == '\'');
        if path.is_empty() || !path.starts_with('/') {
            continue;
        }
        for spec in &fields[1..] {
            let (client_raw, options) = match spec.find('(') {
                Some(idx) => (
                    &spec[..idx],
                    spec[idx + 1..].strip_suffix(')').unwrap_or(&spec[idx + 1..]),
                ),
                None => (*spec, ""),
            };
            let client = client_raw.trim_matches(|c| c == '"' || c == '\'');
            if client.is_empty() {
                continue;
            }
            out.push(ShareEntry {
                source: "nfs".into(),
                name: path.to_string(),
                path: path.to_string(),
                comment: String::new(),
                share_type: "export".into(),
                protocol: "nfs".into(),
                access: nfs_access(options).into(),
                clients: client.to_string(),
                options: options.to_string(),
                enabled: true,
            });
        }
    }
    out
}

pub(crate) fn finalize_shares(
    os_name: &str,
    sources: Vec<String>,
    shares: Vec<ShareEntry>,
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
    let mut cleaned: Vec<ShareEntry> = shares
        .into_iter()
        .filter_map(|s| {
            let share_type = {
                let t = clip_chars(&s.share_type, 16);
                if t.is_empty() { "disk".to_string() } else { t }
            };
            let protocol = {
                let p = clip_chars(&s.protocol, 16);
                if p.is_empty() { "smb".to_string() } else { p }
            };
            let access = {
                let a = clip_chars(&s.access, 16);
                if a.is_empty() { "unknown".to_string() } else { a }
            };
            let s = ShareEntry {
                source: clip_chars(&s.source, 32),
                name: clip_chars(&s.name, 256),
                path: clip_chars(&s.path, 512),
                comment: clip_chars(&s.comment, 256),
                share_type,
                protocol,
                access,
                clients: clip_chars(&s.clients, 256),
                options: clip_chars(&s.options, 256),
                enabled: s.enabled,
            };
            if s.name.is_empty() && s.path.is_empty() {
                None
            } else {
                Some(s)
            }
        })
        .collect();
    cleaned.sort_by(|a, b| {
        (
            a.source.as_str(),
            a.name.as_str(),
            a.path.as_str(),
            a.protocol.as_str(),
            a.share_type.as_str(),
            a.access.as_str(),
            a.clients.as_str(),
            a.options.as_str(),
            a.comment.as_str(),
            !a.enabled,
        )
            .cmp(&(
                b.source.as_str(),
                b.name.as_str(),
                b.path.as_str(),
                b.protocol.as_str(),
                b.share_type.as_str(),
                b.access.as_str(),
                b.clients.as_str(),
                b.options.as_str(),
                b.comment.as_str(),
                !b.enabled,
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
                "source": s.source,
                "name": s.name,
                "path": s.path,
                "comment": s.comment,
                "type": s.share_type,
                "protocol": s.protocol,
                "access": s.access,
                "clients": s.clients,
                "options": s.options,
                "enabled": s.enabled,
            })
        })
        .collect();
    json!({
        "supported": true,
        "os": os_name,
        "sources": clean_sources,
        "count": list.len(),
        "truncated": truncated,
        "shares": list,
    })
}

#[cfg(target_os = "linux")]
fn share_enum_platform(max_items: usize) -> Result<CapResult, CapError> {
    let mut sources = Vec::new();
    let mut shares = Vec::new();
    if let Some(text) = super::software::read_text_limited("/etc/samba/smb.conf") {
        sources.push("samba".to_string());
        shares.extend(parse_samba_shares(&text));
    }
    if let Some(text) = super::software::read_text_limited("/etc/exports") {
        sources.push("nfs".to_string());
        shares.extend(parse_nfs_exports(&text));
    }
    if let Ok(rd) = std::fs::read_dir("/etc/exports.d") {
        let mut files: Vec<std::path::PathBuf> = rd
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| {
                p.is_file()
                    && p.extension().and_then(|e| e.to_str()) == Some("exports")
            })
            .collect();
        files.sort();
        for path in files.into_iter().take(64) {
            if let Some(text) = path.to_str().and_then(super::software::read_text_limited) {
                sources.push("nfs".to_string());
                shares.extend(parse_nfs_exports(&text));
            }
        }
    }
    Ok(struct_result(finalize_shares(
        "linux", sources, shares, max_items,
    )))
}

#[cfg(windows)]
mod winplat {
    use super::*;
    use std::ffi::c_void;

    #[link(name = "netapi32")]
    extern "system" {
        fn NetShareEnum(
            servername: *const u16,
            level: u32,
            bufptr: *mut *mut c_void,
            prefmaxlen: u32,
            entriesread: *mut u32,
            totalentries: *mut u32,
            resume_handle: *mut u32,
        ) -> u32;
        fn NetApiBufferFree(buffer: *mut c_void) -> u32;
    }

    #[repr(C)]
    struct ShareInfo1 {
        netname: *mut u16,
        share_type: u32,
        _pad: u32,
        remark: *mut u16,
    }

    fn utf16_ptr_to_string(p: *const u16) -> String {
        if p.is_null() {
            return String::new();
        }
        let mut len = 0usize;
        unsafe {
            while *p.add(len) != 0 {
                len += 1;
                if len >= 65536 {
                    break;
                }
            }
            let slice = std::slice::from_raw_parts(p, len);
            String::from_utf16_lossy(slice)
        }
    }

    fn type_name(t: u32) -> &'static str {
        match t & 0xffff {
            0 => "disk",
            1 => "print",
            2 => "device",
            3 => "ipc",
            _ => "unknown",
        }
    }

    pub(super) fn share_enum_platform(max_items: usize) -> Result<CapResult, CapError> {
        let mut sources = Vec::new();
        let mut shares = Vec::new();
        let mut succeeded = false;
        let mut resume: u32 = 0;
        for page in 0..32 {
            let mut buf: *mut c_void = std::ptr::null_mut();
            let mut entries_read: u32 = 0;
            let mut total_entries: u32 = 0;
            let status = unsafe {
                NetShareEnum(
                    std::ptr::null(),
                    1,
                    &mut buf,
                    0xffff_ffff,
                    &mut entries_read,
                    &mut total_entries,
                    &mut resume,
                )
            };
            if status == 0 || status == 234 {
                succeeded = true;
            }
            if !buf.is_null() {
                if entries_read > 0 {
                    let infos =
                        unsafe { std::slice::from_raw_parts(buf as *const ShareInfo1, entries_read as usize) };
                    for info in infos {
                        let name = utf16_ptr_to_string(info.netname);
                        if name.is_empty() {
                            continue;
                        }
                        let remark = utf16_ptr_to_string(info.remark);
                        shares.push(ShareEntry {
                            source: "windows_smb".into(),
                            name,
                            path: String::new(),
                            comment: remark,
                            share_type: type_name(info.share_type).into(),
                            protocol: "smb".into(),
                            access: "unknown".into(),
                            clients: String::new(),
                            options: String::new(),
                            enabled: true,
                        });
                        if shares.len() > 8192 {
                            break;
                        }
                    }
                }
                unsafe {
                    NetApiBufferFree(buf);
                }
            }
            if status != 234 || page == 31 {
                break;
            }
        }
        if succeeded {
            sources.push("windows_smb".to_string());
        }
        Ok(struct_result(finalize_shares(
            "windows", sources, shares, max_items,
        )))
    }
}

#[cfg(windows)]
use winplat::share_enum_platform;

#[cfg(not(any(target_os = "linux", windows)))]
fn share_enum_platform(_max_items: usize) -> Result<CapResult, CapError> {
    Ok(struct_result(json!({
        "supported": false,
        "os": std::env::consts::OS,
        "note": "share enumeration is only supported on Linux and Windows targets",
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
    share_enum_platform(max_items as usize)
}
