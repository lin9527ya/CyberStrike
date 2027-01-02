//! `linux.file_cap_enum`: read-only file capability (security.capability xattr)
//! inventory for standard Linux executable directories.

use serde_json::{json, Value};

use super::{struct_result, CapError, CapResult, Params};

const DEFAULT_MAX_ITEMS: i64 = 64;
const MAX_ITEMS: i64 = 512;

const CAP_NAMES: [&str; 41] = [
    "cap_chown",
    "cap_dac_override",
    "cap_dac_read_search",
    "cap_fowner",
    "cap_fsetid",
    "cap_kill",
    "cap_setgid",
    "cap_setuid",
    "cap_setpcap",
    "cap_linux_immutable",
    "cap_net_bind_service",
    "cap_net_broadcast",
    "cap_net_admin",
    "cap_net_raw",
    "cap_ipc_lock",
    "cap_ipc_owner",
    "cap_sys_module",
    "cap_sys_rawio",
    "cap_sys_chroot",
    "cap_sys_ptrace",
    "cap_sys_pacct",
    "cap_sys_admin",
    "cap_sys_boot",
    "cap_sys_nice",
    "cap_sys_resource",
    "cap_sys_time",
    "cap_sys_tty_config",
    "cap_mknod",
    "cap_lease",
    "cap_audit_write",
    "cap_audit_control",
    "cap_setfcap",
    "cap_mac_override",
    "cap_mac_admin",
    "cap_syslog",
    "cap_wake_alarm",
    "cap_block_suspend",
    "cap_audit_read",
    "cap_perfmon",
    "cap_bpf",
    "cap_checkpoint_restore",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ParsedFileCap {
    pub(crate) permitted: u64,
    pub(crate) inheritable: u64,
    pub(crate) effective: bool,
    pub(crate) root_id: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FileCapEntry {
    pub(crate) path: String,
    pub(crate) source: String,
    pub(crate) capabilities: Vec<String>,
    pub(crate) inheritable: Vec<String>,
    pub(crate) effective: bool,
    pub(crate) root_id: u32,
    pub(crate) raw: String,
}

fn le32(raw: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]])
}

/// Parses the Linux `security.capability` xattr layout (vfs_cap_data revisions
/// 1/2/3). Returns None for short, unknown-revision or unknown-flag values.
pub(crate) fn parse_file_cap_xattr(raw: &[u8]) -> Option<ParsedFileCap> {
    if raw.len() < 12 {
        return None;
    }
    let magic = le32(raw, 0);
    // Low bits carry VFS_CAP_FLAGS_EFFECTIVE (0x1); reject unknown flag bits.
    if magic & 0x00ff_fffe != 0 {
        return None;
    }
    let effective = magic & 0x1 != 0;
    let revision = magic & 0xff00_0000;
    let mut permitted = le32(raw, 4) as u64;
    let mut inheritable = le32(raw, 8) as u64;
    let mut root_id = 0u32;
    match revision {
        0x0100_0000 => {}
        0x0200_0000 | 0x0300_0000 => {
            if raw.len() < 20 {
                return None;
            }
            permitted |= (le32(raw, 12) as u64) << 32;
            inheritable |= (le32(raw, 16) as u64) << 32;
            if revision == 0x0300_0000 {
                if raw.len() < 24 {
                    return None;
                }
                root_id = le32(raw, 20);
            }
        }
        _ => return None,
    }
    Some(ParsedFileCap {
        permitted,
        inheritable,
        effective,
        root_id,
    })
}

pub(crate) fn decode_cap_bits(bits: u64) -> Vec<String> {
    let mut out = Vec::new();
    for bit in 0..64u32 {
        if bits & (1u64 << bit) == 0 {
            continue;
        }
        if (bit as usize) < CAP_NAMES.len() {
            out.push(CAP_NAMES[bit as usize].to_string());
        } else {
            out.push(format!("cap_{bit}"));
        }
    }
    out
}

pub(crate) fn entry_from_xattr(path: &str, source: &str, raw: &[u8]) -> Option<FileCapEntry> {
    let parsed = parse_file_cap_xattr(raw)?;
    Some(FileCapEntry {
        path: path.to_string(),
        source: source.to_string(),
        capabilities: decode_cap_bits(parsed.permitted),
        inheritable: decode_cap_bits(parsed.inheritable),
        effective: parsed.effective,
        root_id: parsed.root_id,
        raw: hex::encode(raw),
    })
}

fn clip_chars(s: &str, max: usize) -> String {
    s.trim().chars().take(max).collect()
}

fn clean_names(items: &[String]) -> Vec<String> {
    let mut out: Vec<String> = items
        .iter()
        .map(|s| clip_chars(s, 64))
        .filter(|s| !s.is_empty())
        .collect();
    out.sort();
    out.dedup();
    out
}

pub(crate) fn finalize_file_cap_entries(
    os_name: &str,
    sources: Vec<String>,
    entries: Vec<FileCapEntry>,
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
    let mut cleaned: Vec<FileCapEntry> = entries
        .into_iter()
        .filter_map(|e| {
            let e = FileCapEntry {
                path: clip_chars(&e.path, 512),
                source: clip_chars(&e.source, 32),
                capabilities: clean_names(&e.capabilities),
                inheritable: clean_names(&e.inheritable),
                effective: e.effective,
                root_id: e.root_id,
                raw: clip_chars(&e.raw, 128).to_ascii_lowercase(),
            };
            if e.path.is_empty() {
                None
            } else {
                Some(e)
            }
        })
        .collect();
    cleaned.sort_by(|a, b| {
        (
            a.source.as_str(),
            a.path.as_str(),
            &a.capabilities,
            &a.inheritable,
            a.effective,
            a.root_id,
            a.raw.as_str(),
        )
            .cmp(&(
                b.source.as_str(),
                b.path.as_str(),
                &b.capabilities,
                &b.inheritable,
                b.effective,
                b.root_id,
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
        .map(|e| {
            json!({
                "path": e.path,
                "source": e.source,
                "capabilities": e.capabilities,
                "inheritable": e.inheritable,
                "effective": e.effective,
                "root_id": e.root_id,
                "raw": e.raw,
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
fn read_security_capability(path: &str) -> Option<Vec<u8>> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let cpath = CString::new(path.as_bytes()).ok()?;
    let name = b"security.capability\0";
    let mut buf = [0u8; 64];
    let n = unsafe {
        libc::getxattr(
            cpath.as_ptr(),
            name.as_ptr() as *const libc::c_char,
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len(),
        )
    };
    if n <= 0 {
        return None;
    }
    let len = n as usize;
    if len > buf.len() {
        return None;
    }
    Some(buf[..len].to_vec())
}

#[cfg(target_os = "linux")]
fn file_cap_enum_platform(max_items: usize) -> Result<CapResult, CapError> {
    use std::collections::HashSet;
    use std::path::PathBuf;

    let dirs: [(&str, &str); 6] = [
        ("usr_bin", "/usr/bin"),
        ("usr_sbin", "/usr/sbin"),
        ("bin", "/bin"),
        ("sbin", "/sbin"),
        ("usr_local_bin", "/usr/local/bin"),
        ("usr_local_sbin", "/usr/local/sbin"),
    ];
    let mut seen_dirs: HashSet<PathBuf> = HashSet::new();
    let mut seen_paths: HashSet<String> = HashSet::new();
    let mut sources: Vec<String> = Vec::new();
    let mut entries: Vec<FileCapEntry> = Vec::new();
    for (source, dir) in dirs {
        let Ok(canon) = std::fs::canonicalize(dir) else { continue };
        if !seen_dirs.insert(canon) {
            continue;
        }
        let Ok(read_dir) = std::fs::read_dir(dir) else { continue };
        let mut names: Vec<String> = read_dir
            .flatten()
            .map(|ent| ent.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        let mut dir_added = false;
        for name in names.into_iter().take(4096) {
            if name.starts_with('.') {
                continue;
            }
            let path = format!("{}/{}", dir.trim_end_matches('/'), name);
            let Ok(meta) = std::fs::symlink_metadata(&path) else { continue };
            if !meta.file_type().is_file() {
                continue;
            }
            if !seen_paths.insert(path.clone()) {
                continue;
            }
            let Some(raw) = read_security_capability(&path) else { continue };
            let Some(entry) = entry_from_xattr(&path, source, &raw) else { continue };
            if !dir_added {
                sources.push(source.to_string());
                dir_added = true;
            }
            entries.push(entry);
        }
    }
    Ok(struct_result(finalize_file_cap_entries(
        "linux", sources, entries, max_items,
    )))
}

#[cfg(not(target_os = "linux"))]
fn file_cap_enum_platform(_max_items: usize) -> Result<CapResult, CapError> {
    Ok(struct_result(json!({
        "supported": false,
        "os": std::env::consts::OS,
        "note": "file capability enumeration is only supported on Linux targets",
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
    file_cap_enum_platform(max_items as usize)
}
