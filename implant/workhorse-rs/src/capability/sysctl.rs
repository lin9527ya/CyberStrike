//! `linux.sysctl_enum`: read-only kernel sysctl parameter inventory.

use serde_json::{json, Value};

use super::{struct_result, CapError, CapResult, Params};

#[cfg(any(target_os = "linux", test))]
use std::path::{Path, PathBuf};

const DEFAULT_MAX_ITEMS: i64 = 64;
const MAX_ITEMS: i64 = 512;
#[cfg(any(target_os = "linux", test))]
const MAX_SYSCTL_BYTES: u64 = 4096;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SysctlEntry {
    pub(crate) key: String,
    pub(crate) value: String,
    pub(crate) source: String,
}

fn clip_chars(s: &str, max: usize) -> String {
    s.trim().chars().take(max).collect()
}

#[cfg(any(target_os = "linux", test))]
fn normalize_sysctl_key(raw: &str) -> String {
    raw.trim()
        .trim_start_matches('-')
        .trim()
        .replace('/', ".")
        .to_ascii_lowercase()
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_sysctl_conf(text: &str, source: &str) -> Vec<SysctlEntry> {
    let mut out = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let Some((raw_key, raw_val)) = line.split_once('=') else { continue };
        let key = normalize_sysctl_key(raw_key);
        if key.is_empty() {
            continue;
        }
        let value = clip_chars(raw_val, 512);
        if value.is_empty() {
            continue;
        }
        out.push(SysctlEntry {
            key: clip_chars(&key, 256),
            value,
            source: source.into(),
        });
    }
    out
}

#[cfg(any(target_os = "linux", test))]
fn scan_proc_sys_dir(
    dir: &Path,
    rel: &str,
    depth: usize,
    out: &mut Vec<SysctlEntry>,
    budget: &mut usize,
) {
    if depth > 6 || *budget == 0 {
        return;
    }
    let Ok(read_dir) = std::fs::read_dir(dir) else { return };
    let mut names: Vec<String> = read_dir
        .flatten()
        .map(|ent| ent.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    for name in names.into_iter().take(4096) {
        if name.starts_with('.') {
            continue;
        }
        if *budget == 0 {
            return;
        }
        let path: PathBuf = dir.join(&name);
        let Ok(meta) = std::fs::symlink_metadata(&path) else { continue };
        let child_rel = if rel.is_empty() {
            name.clone()
        } else {
            format!("{rel}/{name}")
        };
        if meta.is_dir() {
            scan_proc_sys_dir(&path, &child_rel, depth + 1, out, budget);
            continue;
        }
        if !meta.is_file() || meta.len() > MAX_SYSCTL_BYTES {
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else { continue };
        let value = String::from_utf8_lossy(&bytes).trim().to_string();
        if value.is_empty() {
            continue;
        }
        *budget -= 1;
        out.push(SysctlEntry {
            key: clip_chars(&normalize_sysctl_key(&child_rel), 256),
            value: clip_chars(&value, 512),
            source: "proc_sys".into(),
        });
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn scan_proc_sys_root(root: &Path, budget: usize) -> Vec<SysctlEntry> {
    let mut out = Vec::new();
    let mut remaining = budget;
    scan_proc_sys_dir(root, "", 0, &mut out, &mut remaining);
    out
}

pub(crate) fn finalize_sysctl_entries(
    os_name: &str,
    sources: Vec<String>,
    entries: Vec<SysctlEntry>,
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
    let mut cleaned: Vec<SysctlEntry> = entries
        .into_iter()
        .filter_map(|e| {
            let e = SysctlEntry {
                key: clip_chars(&e.key, 256),
                value: clip_chars(&e.value, 512),
                source: clip_chars(&e.source, 32),
            };
            if e.key.is_empty() {
                None
            } else {
                Some(e)
            }
        })
        .collect();
    cleaned.sort_by(|a, b| {
        (a.source.as_str(), a.key.as_str(), a.value.as_str()).cmp(&(
            b.source.as_str(),
            b.key.as_str(),
            b.value.as_str(),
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
                "key": e.key,
                "value": e.value,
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
fn sysctl_enum_platform(max_items: usize) -> Result<CapResult, CapError> {
    let mut sources: Vec<String> = Vec::new();
    let mut entries: Vec<SysctlEntry> = Vec::new();

    let proc_entries = scan_proc_sys_root(Path::new("/proc/sys"), 8192);
    if !proc_entries.is_empty() {
        sources.push("proc_sys".to_string());
        entries.extend(proc_entries);
    }

    if let Some(text) = super::software::read_text_limited("/etc/sysctl.conf") {
        let parsed = parse_sysctl_conf(&text, "sysctl_conf");
        if !parsed.is_empty() {
            sources.push("sysctl_conf".to_string());
            entries.extend(parsed);
        }
    }

    if let Ok(read_dir) = std::fs::read_dir("/etc/sysctl.d") {
        let mut names: Vec<String> = read_dir
            .flatten()
            .map(|ent| ent.file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".conf"))
            .collect();
        names.sort();
        for name in names.into_iter().take(64) {
            let path = format!("/etc/sysctl.d/{name}");
            let Some(text) = super::software::read_text_limited(&path) else { continue };
            let parsed = parse_sysctl_conf(&text, "sysctl_d");
            if !parsed.is_empty() {
                if !sources.iter().any(|s| s == "sysctl_d") {
                    sources.push("sysctl_d".to_string());
                }
                entries.extend(parsed);
            }
        }
    }

    Ok(struct_result(finalize_sysctl_entries(
        "linux", sources, entries, max_items,
    )))
}

#[cfg(not(target_os = "linux"))]
fn sysctl_enum_platform(_max_items: usize) -> Result<CapResult, CapError> {
    Ok(struct_result(json!({
        "supported": false,
        "os": std::env::consts::OS,
        "note": "sysctl enumeration is only supported on Linux targets",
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
    sysctl_enum_platform(max_items as usize)
}
