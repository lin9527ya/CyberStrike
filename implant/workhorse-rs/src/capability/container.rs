//! `linux.container_enum`: read-only containerization indicator inventory.

use serde_json::{json, Value};

use super::{struct_result, CapError, CapResult, Params};

const DEFAULT_MAX_ITEMS: i64 = 64;
const MAX_ITEMS: i64 = 512;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ContainerIndicator {
    pub(crate) source: String,
    pub(crate) path: String,
    pub(crate) detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RuntimeSocket {
    pub(crate) runtime: String,
    pub(crate) path: String,
    pub(crate) exists: bool,
}

#[cfg(any(target_os = "linux", test))]
const RUNTIME_TOKENS: [(&str, &str); 7] = [
    ("kubepods", "kubernetes"),
    ("kubernetes", "kubernetes"),
    ("docker", "docker"),
    ("containerd", "containerd"),
    ("libpod", "podman"),
    ("podman", "podman"),
    ("crio", "crio"),
];

fn clip_chars(s: &str, max: usize) -> String {
    s.trim().chars().take(max).collect()
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn detect_cgroup_runtimes(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim().to_ascii_lowercase();
        if line.is_empty() {
            continue;
        }
        for (needle, runtime) in RUNTIME_TOKENS {
            if line.contains(needle) && !out.iter().any(|r| r == runtime) {
                out.push(runtime.to_string());
            }
        }
    }
    out.sort();
    out
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn normalize_runtime_name(raw: &str) -> Option<String> {
    let value = raw.trim().to_ascii_lowercase();
    if value.is_empty() {
        return None;
    }
    for (needle, runtime) in RUNTIME_TOKENS {
        if value.contains(needle) {
            return Some(runtime.to_string());
        }
    }
    if value.contains("lxc") {
        return Some("lxc".to_string());
    }
    Some(clip_chars(&value, 64))
}

pub(crate) fn finalize_container_inventory(
    os_name: &str,
    sources: Vec<String>,
    indicators: Vec<ContainerIndicator>,
    sockets: Vec<RuntimeSocket>,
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
    let mut cleaned: Vec<ContainerIndicator> = indicators
        .into_iter()
        .filter_map(|i| {
            let i = ContainerIndicator {
                source: clip_chars(&i.source, 32),
                path: clip_chars(&i.path, 256),
                detail: clip_chars(&i.detail, 256),
            };
            if i.source.is_empty() || i.path.is_empty() {
                None
            } else {
                Some(i)
            }
        })
        .collect();
    cleaned.sort_by(|a, b| {
        (a.source.as_str(), a.path.as_str(), a.detail.as_str()).cmp(&(
            b.source.as_str(),
            b.path.as_str(),
            b.detail.as_str(),
        ))
    });
    cleaned.dedup();
    let containerized = !cleaned.is_empty();
    let truncated = cleaned.len() > max_items;
    if truncated {
        cleaned.truncate(max_items);
    }

    let mut clean_sockets: Vec<RuntimeSocket> = sockets
        .into_iter()
        .filter_map(|s| {
            let s = RuntimeSocket {
                runtime: clip_chars(&s.runtime, 64),
                path: clip_chars(&s.path, 256),
                exists: s.exists,
            };
            if s.runtime.is_empty() || s.path.is_empty() {
                None
            } else {
                Some(s)
            }
        })
        .collect();
    clean_sockets.sort_by(|a, b| {
        (a.runtime.as_str(), a.path.as_str(), a.exists).cmp(&(
            b.runtime.as_str(),
            b.path.as_str(),
            b.exists,
        ))
    });
    clean_sockets.dedup();

    let indicator_list: Vec<Value> = cleaned
        .iter()
        .map(|i| {
            json!({
                "source": i.source,
                "path": i.path,
                "detail": i.detail,
            })
        })
        .collect();
    let socket_list: Vec<Value> = clean_sockets
        .iter()
        .map(|s| {
            json!({
                "runtime": s.runtime,
                "path": s.path,
                "exists": s.exists,
            })
        })
        .collect();
    json!({
        "supported": true,
        "os": os_name,
        "containerized": containerized,
        "sources": clean_sources,
        "count": indicator_list.len(),
        "truncated": truncated,
        "indicators": indicator_list,
        "sockets": socket_list,
    })
}

#[cfg(target_os = "linux")]
fn container_enum_platform(max_items: usize) -> Result<CapResult, CapError> {
    use std::path::Path;

    let mut sources: Vec<String> = Vec::new();
    let mut indicators: Vec<ContainerIndicator> = Vec::new();

    if let Ok(text) = std::fs::read_to_string("/proc/self/cgroup") {
        let runtimes = detect_cgroup_runtimes(&text);
        if !runtimes.is_empty() {
            sources.push("proc_cgroup".to_string());
            for runtime in runtimes {
                indicators.push(ContainerIndicator {
                    source: "proc_cgroup".into(),
                    path: "/proc/self/cgroup".into(),
                    detail: runtime,
                });
            }
        }
    }

    for (source, path, runtime) in [
        ("dockerenv", "/.dockerenv", "docker"),
        ("containerenv", "/run/.containerenv", "podman"),
    ] {
        if Path::new(path).exists() {
            sources.push(source.to_string());
            indicators.push(ContainerIndicator {
                source: source.into(),
                path: path.into(),
                detail: runtime.into(),
            });
        }
    }

    if let Ok(text) = std::fs::read_to_string("/run/systemd/container") {
        let raw = text.trim();
        if !raw.is_empty() {
            let detail = normalize_runtime_name(raw).unwrap_or_else(|| clip_chars(raw, 64));
            sources.push("systemd_container".to_string());
            indicators.push(ContainerIndicator {
                source: "systemd_container".into(),
                path: "/run/systemd/container".into(),
                detail,
            });
        }
    }

    let mut sockets: Vec<RuntimeSocket> = Vec::new();
    for (runtime, path) in [
        ("containerd", "/run/containerd/containerd.sock"),
        ("crio", "/var/run/crio/crio.sock"),
        ("docker", "/var/run/docker.sock"),
        ("podman", "/run/podman/podman.sock"),
    ] {
        let exists = std::fs::symlink_metadata(path).is_ok();
        sockets.push(RuntimeSocket {
            runtime: runtime.into(),
            path: path.into(),
            exists,
        });
    }

    Ok(struct_result(finalize_container_inventory(
        "linux", sources, indicators, sockets, max_items,
    )))
}

#[cfg(not(target_os = "linux"))]
fn container_enum_platform(_max_items: usize) -> Result<CapResult, CapError> {
    Ok(struct_result(json!({
        "supported": false,
        "os": std::env::consts::OS,
        "note": "container indicator enumeration is only supported on Linux targets",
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
    container_enum_platform(max_items as usize)
}
