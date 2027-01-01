//! `linux.suid_enum`: read-only setuid/setgid binary inventory.

use std::collections::HashMap;

use serde_json::{json, Value};

use super::{struct_result, CapError, CapResult, Params};

const DEFAULT_MAX_ITEMS: i64 = 64;
const MAX_ITEMS: i64 = 512;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SuidEntry {
    pub(crate) path: String,
    pub(crate) source: String,
    pub(crate) setuid: bool,
    pub(crate) setgid: bool,
    pub(crate) owner: String,
    pub(crate) group: String,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) mode: String,
    pub(crate) size_bytes: u64,
}

fn clip_chars(s: &str, max: usize) -> String {
    s.trim().chars().take(max).collect()
}

pub(crate) fn parse_id_names(text: &str) -> HashMap<u32, String> {
    let mut map = HashMap::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() < 3 {
            continue;
        }
        let name = parts[0].trim();
        if name.is_empty() {
            continue;
        }
        if let Ok(id) = parts[2].trim().parse::<u32>() {
            map.entry(id).or_insert_with(|| name.to_string());
        }
    }
    map
}

pub(crate) fn finalize_suid_entries(
    os_name: &str,
    sources: Vec<String>,
    entries: Vec<SuidEntry>,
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
    let mut cleaned: Vec<SuidEntry> = entries
        .into_iter()
        .filter_map(|e| {
            let e = SuidEntry {
                path: clip_chars(&e.path, 512),
                source: clip_chars(&e.source, 32),
                setuid: e.setuid,
                setgid: e.setgid,
                owner: clip_chars(&e.owner, 128),
                group: clip_chars(&e.group, 128),
                uid: e.uid,
                gid: e.gid,
                mode: clip_chars(&e.mode, 16),
                size_bytes: e.size_bytes,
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
            a.setuid,
            a.setgid,
            a.owner.as_str(),
            a.group.as_str(),
            a.uid,
            a.gid,
            a.mode.as_str(),
            a.size_bytes,
        )
            .cmp(&(
                b.source.as_str(),
                b.path.as_str(),
                b.setuid,
                b.setgid,
                b.owner.as_str(),
                b.group.as_str(),
                b.uid,
                b.gid,
                b.mode.as_str(),
                b.size_bytes,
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
                "setuid": e.setuid,
                "setgid": e.setgid,
                "owner": e.owner,
                "group": e.group,
                "uid": e.uid,
                "gid": e.gid,
                "mode": e.mode,
                "size_bytes": e.size_bytes,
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
fn suid_enum_platform(max_items: usize) -> Result<CapResult, CapError> {
    use std::collections::HashSet;
    use std::os::unix::fs::MetadataExt;
    use std::path::PathBuf;

    let dirs: [(&str, &str); 6] = [
        ("usr_bin", "/usr/bin"),
        ("usr_sbin", "/usr/sbin"),
        ("bin", "/bin"),
        ("sbin", "/sbin"),
        ("usr_local_bin", "/usr/local/bin"),
        ("usr_local_sbin", "/usr/local/sbin"),
    ];
    let owners = super::software::read_text_limited("/etc/passwd")
        .map(|t| parse_id_names(&t))
        .unwrap_or_default();
    let groups = super::software::read_text_limited("/etc/group")
        .map(|t| parse_id_names(&t))
        .unwrap_or_default();
    let mut seen_dirs: HashSet<PathBuf> = HashSet::new();
    let mut seen_paths: HashSet<String> = HashSet::new();
    let mut sources: Vec<String> = Vec::new();
    let mut entries: Vec<SuidEntry> = Vec::new();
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
            let raw_mode = meta.mode();
            let setuid = raw_mode & 0o4000 != 0;
            let setgid = raw_mode & 0o2000 != 0;
            if !setuid && !setgid {
                continue;
            }
            if !seen_paths.insert(path.clone()) {
                continue;
            }
            let uid = meta.uid();
            let gid = meta.gid();
            let owner = owners
                .get(&uid)
                .cloned()
                .unwrap_or_else(|| uid.to_string());
            let group = groups
                .get(&gid)
                .cloned()
                .unwrap_or_else(|| gid.to_string());
            if !dir_added {
                sources.push(source.to_string());
                dir_added = true;
            }
            entries.push(SuidEntry {
                path,
                source: source.into(),
                setuid,
                setgid,
                owner,
                group,
                uid,
                gid,
                mode: format!("{:04o}", raw_mode & 0o7777),
                size_bytes: meta.len(),
            });
        }
    }
    Ok(struct_result(finalize_suid_entries(
        "linux", sources, entries, max_items,
    )))
}

#[cfg(not(target_os = "linux"))]
fn suid_enum_platform(_max_items: usize) -> Result<CapResult, CapError> {
    Ok(struct_result(json!({
        "supported": false,
        "os": std::env::consts::OS,
        "note": "setuid/setgid enumeration is only supported on Linux targets",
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
    suid_enum_platform(max_items as usize)
}
