//! `linux.sudoers_enum`: read-only sudoers configuration enumeration.

use serde_json::{json, Value};

use super::{struct_result, CapError, CapResult, Params};

const DEFAULT_MAX_ITEMS: i64 = 64;
const MAX_ITEMS: i64 = 512;
#[cfg(target_os = "linux")]
const MAX_SUDOERS_FILE_BYTES: u64 = 256 << 10;
#[cfg(target_os = "linux")]
const MAX_SUDOERS_FILES: usize = 64;
const MAX_CONTINUATIONS: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SudoersEntry {
    pub(crate) source: String,
    pub(crate) kind: String,
    pub(crate) subject: String,
    pub(crate) host: String,
    pub(crate) runas: String,
    pub(crate) options: String,
    pub(crate) command: String,
    pub(crate) raw: String,
}

fn clip_chars(s: &str, max: usize) -> String {
    s.trim().chars().take(max).collect()
}

fn split_first_token(s: &str) -> (&str, &str) {
    let trimmed = s.trim();
    match trimmed.find(char::is_whitespace) {
        Some(idx) => {
            let rest = trimmed[idx..].trim_start();
            (&trimmed[..idx], rest)
        }
        None => (trimmed, ""),
    }
}

fn is_include_directive(line: &str) -> Option<String> {
    for directive in ["#includedir", "#include", "@includedir", "@include"] {
        if let Some(rest) = line.strip_prefix(directive) {
            if rest.is_empty() || rest.starts_with(char::is_whitespace) {
                return Some(format!(
                    "{} {}",
                    directive.trim_start_matches(['#', '@']),
                    rest.trim()
                ));
            }
        }
    }
    None
}

/// Strips unquoted `#` comments. A leading `#<digits>` user spec is preserved.
pub(crate) fn strip_sudoers_comment(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut in_double = false;
    let mut in_single = false;
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'"' if !in_single => in_double = !in_double,
            b'\'' if !in_double => in_single = !in_single,
            b'#' if !in_double && !in_single && (i == 0 || bytes[i - 1].is_ascii_whitespace()) => {
                if i == 0 && bytes.get(1).is_some_and(|c| c.is_ascii_digit()) {
                    continue;
                }
                return line[..i].trim_end().to_string();
            }
            _ => {}
        }
    }
    line.trim_end().to_string()
}

fn join_logical_lines(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut continued = 0usize;
    for raw in text.lines() {
        let line = raw.trim_end_matches('\r');
        let stripped = line.trim_end();
        let has_cont = stripped.ends_with('\\');
        let piece = if has_cont {
            stripped.trim_end_matches('\\').trim_end()
        } else {
            stripped
        };
        if !current.is_empty() {
            current.push(' ');
        }
        current.push_str(piece.trim_start());
        if has_cont && continued < MAX_CONTINUATIONS {
            continued += 1;
            continue;
        }
        out.push(std::mem::take(&mut current));
        continued = 0;
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

fn is_tag_token(token: &str) -> bool {
    matches!(
        token.to_ascii_uppercase().as_str(),
        "NOPASSWD:"
            | "PASSWD:"
            | "NOEXEC:"
            | "EXEC:"
            | "SETENV:"
            | "NOSETENV:"
            | "LOG_INPUT:"
            | "NOLOG_INPUT:"
            | "LOG_OUTPUT:"
            | "NOLOG_OUTPUT:"
            | "MAIL:"
            | "NOMAIL:"
            | "FOLLOW:"
            | "NOFOLLOW:"
            | "INTERCEPT:"
            | "NOINTERCEPT:"
    )
}

fn parse_rule_line(line: &str, source: &str) -> Option<SudoersEntry> {
    let (first, rest) = split_first_token(line);
    if first.is_empty() {
        return None;
    }
    let raw = clip_chars(line, 512);
    if let Some(raw_after) = line.strip_prefix("Defaults") {
        if raw_after.is_empty()
            || raw_after.starts_with(char::is_whitespace)
            || raw_after.starts_with(':')
            || raw_after.starts_with('@')
            || raw_after.starts_with('!')
        {
            let after = raw_after.trim_start();
            let (subject, options) = if after.starts_with(':')
                || after.starts_with('@')
                || after.starts_with('!')
            {
                let (subj, opts) = split_first_token(after);
                (subj.to_string(), opts.to_string())
            } else {
                (String::new(), after.to_string())
            };
            return Some(SudoersEntry {
                source: source.into(),
                kind: "default".into(),
                subject: clip_chars(&subject, 256),
                host: String::new(),
                runas: String::new(),
                options: clip_chars(&options, 256),
                command: String::new(),
                raw,
            });
        }
    }
    for alias_kind in ["User_Alias", "Host_Alias", "Runas_Alias", "Cmnd_Alias"] {
        if let Some(after) = line.strip_prefix(alias_kind) {
            if after.starts_with(char::is_whitespace) {
                let (name, members) = split_first_token(after);
                let members = members.trim_start().strip_prefix('=').unwrap_or(members).trim();
                return Some(SudoersEntry {
                    source: source.into(),
                    kind: "alias".into(),
                    subject: clip_chars(name, 256),
                    host: String::new(),
                    runas: String::new(),
                    options: String::new(),
                    command: clip_chars(members, 512),
                    raw,
                });
            }
        }
    }
    let rest_owned = rest.to_string();
    let eq = rest_owned.find('=')?;
    let host = rest_owned[..eq].trim().to_string();
    let mut rhs = rest_owned[eq + 1..].trim().to_string();
    let mut runas = String::new();
    if let Some(stripped) = rhs.strip_prefix('(') {
        if let Some(close) = stripped.find(')') {
            runas = stripped[..close].trim().to_string();
            rhs = stripped[close + 1..].trim().to_string();
        }
    }
    let mut tags: Vec<String> = Vec::new();
    loop {
        let trimmed = rhs.trim();
        if trimmed.is_empty() {
            break;
        }
        let tok_end = trimmed.find(char::is_whitespace).unwrap_or(trimmed.len());
        let tok = trimmed[..tok_end].to_string();
        let tail = trimmed[tok_end..].trim().to_string();
        if is_tag_token(&tok) {
            tags.push(tok);
            rhs = tail;
            continue;
        }
        if let Some((prefix, remainder)) = split_adjacent_tags(&tok) {
            tags.extend(prefix);
            if remainder.is_empty() {
                rhs = tail;
                continue;
            }
            rhs = if tail.is_empty() {
                remainder.to_string()
            } else {
                format!("{remainder} {tail}")
            };
            break;
        }
        break;
    }
    Some(SudoersEntry {
        source: source.into(),
        kind: "rule".into(),
        subject: clip_chars(first, 256),
        host: clip_chars(&host, 256),
        runas: clip_chars(&runas, 256),
        options: clip_chars(&tags.join(" "), 256),
        command: clip_chars(&rhs, 512),
        raw,
    })
}

fn split_adjacent_tags(token: &str) -> Option<(Vec<String>, &str)> {
    let mut rest = token;
    let mut tags = Vec::new();
    loop {
        let Some(colon) = rest.find(':') else { break };
        let candidate = &rest[..=colon];
        if !is_tag_token(candidate) {
            break;
        }
        tags.push(candidate.to_string());
        rest = &rest[colon + 1..];
    }
    if tags.is_empty() {
        None
    } else {
        Some((tags, rest))
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_sudoers_text(text: &str, source: &str) -> Vec<SudoersEntry> {
    let mut out = Vec::new();
    for line in join_logical_lines(text) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(inc) = is_include_directive(trimmed) {
            let (_, target) = split_first_token(&inc);
            if !target.is_empty() {
                out.push(SudoersEntry {
                    source: source.into(),
                    kind: "include".into(),
                    subject: clip_chars(target, 256),
                    host: String::new(),
                    runas: String::new(),
                    options: String::new(),
                    command: String::new(),
                    raw: clip_chars(trimmed, 512),
                });
            }
            continue;
        }
        let stripped = strip_sudoers_comment(trimmed);
        let clean = stripped.trim();
        if clean.is_empty() {
            continue;
        }
        if let Some(entry) = parse_rule_line(clean, source) {
            out.push(entry);
        }
    }
    out
}

pub(crate) fn finalize_sudoers_entries(
    os_name: &str,
    sources: Vec<String>,
    entries: Vec<SudoersEntry>,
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
    let mut cleaned: Vec<SudoersEntry> = entries
        .into_iter()
        .filter_map(|e| {
            let e = SudoersEntry {
                source: clip_chars(&e.source, 32),
                kind: clip_chars(&e.kind, 16),
                subject: clip_chars(&e.subject, 256),
                host: clip_chars(&e.host, 256),
                runas: clip_chars(&e.runas, 256),
                options: clip_chars(&e.options, 256),
                command: clip_chars(&e.command, 512),
                raw: clip_chars(&e.raw, 512),
            };
            if e.source.is_empty() || e.kind.is_empty() || (e.subject.is_empty() && e.command.is_empty()) {
                None
            } else {
                Some(e)
            }
        })
        .collect();
    cleaned.sort_by(|a, b| {
        (
            a.source.as_str(),
            a.kind.as_str(),
            a.subject.as_str(),
            a.host.as_str(),
            a.runas.as_str(),
            a.options.as_str(),
            a.command.as_str(),
            a.raw.as_str(),
        )
            .cmp(&(
                b.source.as_str(),
                b.kind.as_str(),
                b.subject.as_str(),
                b.host.as_str(),
                b.runas.as_str(),
                b.options.as_str(),
                b.command.as_str(),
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
                "source": e.source,
                "kind": e.kind,
                "subject": e.subject,
                "host": e.host,
                "runas": e.runas,
                "options": e.options,
                "command": e.command,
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
fn read_sudoers_file(path: &str) -> Option<String> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() || meta.len() > MAX_SUDOERS_FILE_BYTES {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

#[cfg(target_os = "linux")]
fn sudoers_enum_platform(max_items: usize) -> Result<CapResult, CapError> {
    let mut sources: Vec<String> = Vec::new();
    let mut entries: Vec<SudoersEntry> = Vec::new();

    if let Some(text) = read_sudoers_file("/etc/sudoers") {
        let parsed = parse_sudoers_text(&text, "sudoers");
        if !parsed.is_empty() {
            sources.push("sudoers".to_string());
            entries.extend(parsed);
        }
    }

    if let Ok(read_dir) = std::fs::read_dir("/etc/sudoers.d") {
        let mut names: Vec<String> = read_dir
            .flatten()
            .map(|ent| ent.file_name().to_string_lossy().into_owned())
            .filter(|name| {
                !name.starts_with('.') && !name.contains('.') && !name.ends_with('~')
            })
            .collect();
        names.sort();
        for name in names.into_iter().take(MAX_SUDOERS_FILES) {
            let path = format!("/etc/sudoers.d/{name}");
            let Some(text) = read_sudoers_file(&path) else { continue };
            let parsed = parse_sudoers_text(&text, "sudoers_d");
            if !parsed.is_empty() {
                if !sources.iter().any(|s| s == "sudoers_d") {
                    sources.push("sudoers_d".to_string());
                }
                entries.extend(parsed);
            }
        }
    }

    Ok(struct_result(finalize_sudoers_entries(
        "linux", sources, entries, max_items,
    )))
}

#[cfg(not(target_os = "linux"))]
fn sudoers_enum_platform(_max_items: usize) -> Result<CapResult, CapError> {
    Ok(struct_result(json!({
        "supported": false,
        "os": std::env::consts::OS,
        "note": "sudoers configuration enumeration is only supported on Linux targets",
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
    sudoers_enum_platform(max_items as usize)
}
