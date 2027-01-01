//! `linux.systemd_unit_enum`: read-only systemd unit inventory.
//! Scans `/etc/systemd/system`, `/run/systemd/system`,
//! `/usr/lib/systemd/system` and `/lib/systemd/system` for unit files.

use serde_json::{json, Value};

use super::{struct_result, CapError, CapResult, Params};

const DEFAULT_MAX_ITEMS: i64 = 64;
const MAX_ITEMS: i64 = 512;
const MAX_UNIT_BYTES: u64 = 256 << 10;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SystemdUnit {
    pub(crate) name: String,
    pub(crate) source: String,
    pub(crate) kind: String,
    pub(crate) path: String,
    pub(crate) description: String,
    pub(crate) exec_start: String,
    pub(crate) user: String,
    pub(crate) wanted_by: String,
}

#[derive(Default, Debug, PartialEq, Eq)]
pub(crate) struct UnitFields {
    pub(crate) description: String,
    pub(crate) exec_start: String,
    pub(crate) user: String,
    pub(crate) wanted_by: String,
}

fn clip_chars(s: &str, max: usize) -> String {
    s.trim().chars().take(max).collect()
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_unit_text(text: &str) -> UnitFields {
    let raw_lines: Vec<&str> = text.split('\n').map(|l| l.trim_end_matches('\r')).collect();
    let mut fields = UnitFields::default();
    let mut section = String::new();
    let mut wanted_by: Vec<String> = Vec::new();
    let mut exec_parts: Vec<String> = Vec::new();
    let mut i = 0usize;
    while i < raw_lines.len() {
        let mut line = raw_lines[i].trim().to_string();
        while line.ends_with('\\') && i + 1 < raw_lines.len() {
            line.pop();
            i += 1;
            line.push(' ');
            line.push_str(raw_lines[i].trim());
        }
        i += 1;
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_ascii_lowercase();
            continue;
        }
        let Some((key, val)) = line.split_once('=') else { continue };
        let key = key.trim().to_ascii_lowercase();
        let val = val.trim();
        if val.is_empty() {
            continue;
        }
        match (section.as_str(), key.as_str()) {
            ("unit", "description") => fields.description = val.to_string(),
            ("service", "execstart") => exec_parts.push(val.to_string()),
            ("service", "user") => fields.user = val.to_string(),
            ("install", "wantedby") | ("install", "requiredby") => {
                for tok in val.split_whitespace() {
                    let t = tok.to_string();
                    if !wanted_by.contains(&t) {
                        wanted_by.push(t);
                    }
                }
            }
            _ => {}
        }
    }
    fields.exec_start = exec_parts.join(" ; ");
    fields.wanted_by = wanted_by.join(" ");
    fields
}

#[cfg(any(target_os = "linux", test))]
fn unit_kind_from_name(name: &str) -> Option<&'static str> {
    let ext = name.rsplit_once('.').map(|(_, e)| e)?;
    match ext {
        "service" => Some("service"),
        "timer" => Some("timer"),
        "socket" => Some("socket"),
        "mount" => Some("mount"),
        "path" => Some("path"),
        "automount" => Some("automount"),
        _ => None,
    }
}

pub(crate) fn finalize_systemd_units(
    os_name: &str,
    sources: Vec<String>,
    units: Vec<SystemdUnit>,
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
    let mut cleaned: Vec<SystemdUnit> = units
        .into_iter()
        .filter_map(|u| {
            let u = SystemdUnit {
                name: clip_chars(&u.name, 256),
                source: clip_chars(&u.source, 32),
                kind: clip_chars(&u.kind, 16),
                path: clip_chars(&u.path, 512),
                description: clip_chars(&u.description, 256),
                exec_start: clip_chars(&u.exec_start, 512),
                user: clip_chars(&u.user, 128),
                wanted_by: clip_chars(&u.wanted_by, 256),
            };
            if u.name.is_empty() { None } else { Some(u) }
        })
        .collect();
    cleaned.sort_by(|a, b| {
        (
            a.source.as_str(),
            a.name.as_str(),
            a.kind.as_str(),
            a.path.as_str(),
            a.description.as_str(),
            a.exec_start.as_str(),
            a.user.as_str(),
            a.wanted_by.as_str(),
        )
            .cmp(&(
                b.source.as_str(),
                b.name.as_str(),
                b.kind.as_str(),
                b.path.as_str(),
                b.description.as_str(),
                b.exec_start.as_str(),
                b.user.as_str(),
                b.wanted_by.as_str(),
            ))
    });
    cleaned.dedup();
    let truncated = cleaned.len() > max_items;
    if truncated {
        cleaned.truncate(max_items);
    }
    let list: Vec<Value> = cleaned
        .iter()
        .map(|u| {
            json!({
                "name": u.name,
                "source": u.source,
                "type": u.kind,
                "path": u.path,
                "description": u.description,
                "exec_start": u.exec_start,
                "user": u.user,
                "wanted_by": u.wanted_by,
            })
        })
        .collect();
    json!({
        "supported": true,
        "os": os_name,
        "sources": clean_sources,
        "count": list.len(),
        "truncated": truncated,
        "units": list,
    })
}

#[cfg(target_os = "linux")]
fn systemd_unit_enum_platform(max_items: usize) -> Result<CapResult, CapError> {
    use std::collections::HashSet;

    let dirs: [(&str, &str); 4] = [
        ("etc", "/etc/systemd/system"),
        ("run", "/run/systemd/system"),
        ("usr_lib", "/usr/lib/systemd/system"),
        ("lib", "/lib/systemd/system"),
    ];
    let mut seen: HashSet<String> = HashSet::new();
    let mut sources: Vec<String> = Vec::new();
    let mut units: Vec<SystemdUnit> = Vec::new();
    for (source, dir) in dirs {
        let Ok(entries) = std::fs::read_dir(dir) else { continue };
        let mut names: Vec<String> = Vec::new();
        for ent in entries.flatten() {
            names.push(ent.file_name().to_string_lossy().into_owned());
        }
        names.sort();
        let mut dir_added = false;
        for name in names.into_iter().take(4096) {
            if name.starts_with('.') {
                continue;
            }
            let Some(kind) = unit_kind_from_name(&name) else { continue };
            if seen.contains(&name) {
                continue;
            }
            let path = format!("{}/{}", dir.trim_end_matches('/'), name);
            let Ok(meta) = std::fs::metadata(&path) else { continue };
            if !meta.is_file() || meta.len() > MAX_UNIT_BYTES {
                continue;
            }
            let Ok(raw) = std::fs::read(&path) else { continue };
            let text = String::from_utf8_lossy(&raw).into_owned();
            let fields = parse_unit_text(&text);
            seen.insert(name.clone());
            if !dir_added {
                sources.push(source.to_string());
                dir_added = true;
            }
            units.push(SystemdUnit {
                name,
                source: source.into(),
                kind: kind.into(),
                path,
                description: fields.description,
                exec_start: fields.exec_start,
                user: fields.user,
                wanted_by: fields.wanted_by,
            });
        }
    }
    Ok(struct_result(finalize_systemd_units(
        "linux",
        sources,
        units,
        max_items,
    )))
}

#[cfg(not(target_os = "linux"))]
fn systemd_unit_enum_platform(_max_items: usize) -> Result<CapResult, CapError> {
    Ok(struct_result(json!({
        "supported": false,
        "os": std::env::consts::OS,
        "note": "systemd unit enumeration is only supported on Linux targets",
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
    systemd_unit_enum_platform(max_items as usize)
}
