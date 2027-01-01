//! `linux.pam_enum`: read-only PAM configuration enumeration.

use serde_json::{json, Value};

use super::{struct_result, CapError, CapResult, Params};

const DEFAULT_MAX_ITEMS: i64 = 64;
const MAX_ITEMS: i64 = 512;
#[cfg(target_os = "linux")]
const MAX_PAM_FILE_BYTES: u64 = 256 << 10;
#[cfg(target_os = "linux")]
const MAX_PAM_FILES: usize = 128;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PamRule {
    pub(crate) service: String,
    pub(crate) rule_type: String,
    pub(crate) control: String,
    pub(crate) module: String,
    pub(crate) args: String,
    pub(crate) source: String,
}

fn clip_chars(s: &str, max: usize) -> String {
    s.trim().chars().take(max).collect()
}

fn normalize_rule_type(raw: &str) -> Option<String> {
    let ty = raw.trim_start_matches('-').trim().to_ascii_lowercase();
    match ty.as_str() {
        "auth" | "account" | "password" | "session" => Some(ty),
        _ => None,
    }
}

#[cfg(any(target_os = "linux", test))]
fn parse_rule_tokens(
    service: &str,
    tokens: &[&str],
    type_idx: usize,
    source: &str,
) -> Option<PamRule> {
    if tokens.len() <= type_idx + 2 {
        return None;
    }
    let rule_type = normalize_rule_type(tokens[type_idx])?;
    let mut idx = type_idx + 1;
    let control;
    if tokens[idx].starts_with('[') {
        let mut buf: Vec<&str> = Vec::new();
        let mut closed = false;
        while idx < tokens.len() {
            buf.push(tokens[idx]);
            if tokens[idx].ends_with(']') {
                idx += 1;
                closed = true;
                break;
            }
            idx += 1;
        }
        if !closed || buf.is_empty() {
            return None;
        }
        control = buf.join(" ");
    } else {
        control = tokens[idx].to_string();
        idx += 1;
    }
    if idx >= tokens.len() {
        return None;
    }
    let module = tokens[idx].trim().to_string();
    idx += 1;
    if module.is_empty() {
        return None;
    }
    let args = tokens[idx..].join(" ");
    Some(PamRule {
        service: clip_chars(service, 128),
        rule_type,
        control: clip_chars(&control, 128),
        module: clip_chars(&module, 512),
        args: clip_chars(&args, 512),
        source: source.into(),
    })
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_pam_service_file(service: &str, text: &str, source: &str) -> Vec<PamRule> {
    let mut out = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if let Some(rule) = parse_rule_tokens(service, &tokens, 0, source) {
            out.push(rule);
        }
    }
    out
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_pam_conf(text: &str, source: &str) -> Vec<PamRule> {
    let mut out = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.is_empty() {
            continue;
        }
        let service = tokens[0];
        if let Some(rule) = parse_rule_tokens(service, &tokens, 1, source) {
            out.push(rule);
        }
    }
    out
}

pub(crate) fn finalize_pam_rules(
    os_name: &str,
    sources: Vec<String>,
    rules: Vec<PamRule>,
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
    let mut cleaned: Vec<PamRule> = rules
        .into_iter()
        .filter_map(|r| {
            let r = PamRule {
                service: clip_chars(&r.service, 128),
                rule_type: clip_chars(&r.rule_type, 16),
                control: clip_chars(&r.control, 128),
                module: clip_chars(&r.module, 512),
                args: clip_chars(&r.args, 512),
                source: clip_chars(&r.source, 32),
            };
            if r.service.is_empty() || r.rule_type.is_empty() || r.module.is_empty() {
                None
            } else {
                Some(r)
            }
        })
        .collect();
    cleaned.sort_by(|a, b| {
        (
            a.source.as_str(),
            a.service.as_str(),
            a.rule_type.as_str(),
            a.control.as_str(),
            a.module.as_str(),
            a.args.as_str(),
        )
            .cmp(&(
                b.source.as_str(),
                b.service.as_str(),
                b.rule_type.as_str(),
                b.control.as_str(),
                b.module.as_str(),
                b.args.as_str(),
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
                "service": r.service,
                "type": r.rule_type,
                "control": r.control,
                "module": r.module,
                "args": r.args,
                "source": r.source,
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
fn read_pam_file(path: &str) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_PAM_FILE_BYTES {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

#[cfg(target_os = "linux")]
fn pam_enum_platform(max_items: usize) -> Result<CapResult, CapError> {
    let mut sources: Vec<String> = Vec::new();
    let mut rules: Vec<PamRule> = Vec::new();

    if let Ok(read_dir) = std::fs::read_dir("/etc/pam.d") {
        let mut names: Vec<String> = read_dir
            .flatten()
            .map(|ent| ent.file_name().to_string_lossy().into_owned())
            .filter(|name| !name.starts_with('.'))
            .collect();
        names.sort();
        for name in names.into_iter().take(MAX_PAM_FILES) {
            let path = format!("/etc/pam.d/{name}");
            let Some(text) = read_pam_file(&path) else { continue };
            let parsed = parse_pam_service_file(&name, &text, "pam_d");
            if !parsed.is_empty() {
                if !sources.iter().any(|s| s == "pam_d") {
                    sources.push("pam_d".to_string());
                }
                rules.extend(parsed);
            }
        }
    }

    if let Some(text) = read_pam_file("/etc/pam.conf") {
        let parsed = parse_pam_conf(&text, "pam_conf");
        if !parsed.is_empty() {
            sources.push("pam_conf".to_string());
            rules.extend(parsed);
        }
    }

    Ok(struct_result(finalize_pam_rules(
        "linux", sources, rules, max_items,
    )))
}

#[cfg(not(target_os = "linux"))]
fn pam_enum_platform(_max_items: usize) -> Result<CapResult, CapError> {
    Ok(struct_result(json!({
        "supported": false,
        "os": std::env::consts::OS,
        "note": "PAM configuration enumeration is only supported on Linux targets",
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
    pam_enum_platform(max_items as usize)
}
