//! `linux.kernel_config_enum`: read-only kernel build configuration inventory.

use serde_json::{json, Value};

use super::{struct_result, CapError, CapResult, Params};

const DEFAULT_MAX_ITEMS: i64 = 64;
const MAX_ITEMS: i64 = 512;
#[cfg(any(target_os = "linux", test))]
const MAX_DECOMPRESSED_BYTES: usize = 4 << 20;
#[cfg(target_os = "linux")]
const MAX_COMPRESSED_BYTES: u64 = 1 << 20;
#[cfg(target_os = "linux")]
const MAX_BOOT_CONFIG_BYTES: u64 = 4 << 20;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct KernelConfigEntry {
    pub(crate) key: String,
    pub(crate) value: String,
    pub(crate) source: String,
}

fn clip_chars(s: &str, max: usize) -> String {
    s.trim().chars().take(max).collect()
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_kernel_config(text: &str, source: &str) -> Vec<KernelConfigEntry> {
    let mut out = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let (key, value) = if let Some(rest) = line.strip_prefix("# ") {
            let rest = rest.trim();
            if let Some(key) = rest.strip_suffix(" is not set") {
                (key.trim(), "n")
            } else {
                continue;
            }
        } else if line.starts_with('#') {
            continue;
        } else {
            let Some((k, v)) = line.split_once('=') else { continue };
            (k.trim(), v.trim())
        };
        if !key.starts_with("CONFIG_") || key.len() <= "CONFIG_".len() {
            continue;
        }
        let value = clip_chars(value, 512);
        if value.is_empty() {
            continue;
        }
        out.push(KernelConfigEntry {
            key: clip_chars(key, 128),
            value,
            source: source.into(),
        });
    }
    out
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_gzip_config(bytes: &[u8], source: &str) -> Vec<KernelConfigEntry> {
    use std::io::Read;

    let decoder = flate2::read::GzDecoder::new(bytes);
    let mut limited = decoder.take((MAX_DECOMPRESSED_BYTES + 1) as u64);
    let mut buf = Vec::new();
    if limited.read_to_end(&mut buf).is_err() || buf.len() > MAX_DECOMPRESSED_BYTES {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&buf).into_owned();
    parse_kernel_config(&text, source)
}

pub(crate) fn finalize_kernel_config_entries(
    os_name: &str,
    sources: Vec<String>,
    entries: Vec<KernelConfigEntry>,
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
    let mut cleaned: Vec<KernelConfigEntry> = entries
        .into_iter()
        .filter_map(|e| {
            let e = KernelConfigEntry {
                key: clip_chars(&e.key, 128),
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
fn read_compressed_config(path: &str) -> Option<Vec<u8>> {
    use std::io::Read;

    let file = std::fs::File::open(path).ok()?;
    let mut limited = file.take(MAX_COMPRESSED_BYTES + 1);
    let mut buf = Vec::new();
    limited.read_to_end(&mut buf).ok()?;
    if buf.is_empty() || buf.len() as u64 > MAX_COMPRESSED_BYTES {
        return None;
    }
    Some(buf)
}

#[cfg(target_os = "linux")]
fn read_plain_boot_config(path: &str) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_BOOT_CONFIG_BYTES {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

#[cfg(target_os = "linux")]
fn boot_config_candidates() -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(release) = std::fs::read_to_string("/proc/sys/kernel/osrelease") {
        let release = release.trim();
        if !release.is_empty()
            && release
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')
        {
            out.push(format!("/boot/config-{release}"));
        }
    }
    if let Ok(read_dir) = std::fs::read_dir("/boot") {
        let mut names: Vec<String> = read_dir
            .flatten()
            .map(|ent| ent.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with("config"))
            .collect();
        names.sort();
        for name in names {
            let path = format!("/boot/{name}");
            if !out.contains(&path) {
                out.push(path);
            }
        }
    }
    out
}

#[cfg(target_os = "linux")]
fn kernel_config_enum_platform(max_items: usize) -> Result<CapResult, CapError> {
    let mut sources: Vec<String> = Vec::new();
    let mut entries: Vec<KernelConfigEntry> = Vec::new();

    if let Some(bytes) = read_compressed_config("/proc/config.gz") {
        let parsed = parse_gzip_config(&bytes, "proc_config_gz");
        if !parsed.is_empty() {
            sources.push("proc_config_gz".to_string());
            entries.extend(parsed);
        }
    }

    if entries.is_empty() {
        for path in boot_config_candidates() {
            let Some(text) = read_plain_boot_config(&path) else { continue };
            let parsed = parse_kernel_config(&text, "boot_config");
            if !parsed.is_empty() {
                sources.push("boot_config".to_string());
                entries.extend(parsed);
                break;
            }
        }
    }

    Ok(struct_result(finalize_kernel_config_entries(
        "linux", sources, entries, max_items,
    )))
}

#[cfg(not(target_os = "linux"))]
fn kernel_config_enum_platform(_max_items: usize) -> Result<CapResult, CapError> {
    Ok(struct_result(json!({
        "supported": false,
        "os": std::env::consts::OS,
        "note": "kernel configuration enumeration is only supported on Linux targets",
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
    kernel_config_enum_platform(max_items as usize)
}
