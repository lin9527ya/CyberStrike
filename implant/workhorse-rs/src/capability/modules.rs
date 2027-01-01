//! `linux.module_enum`: read-only loaded shared-library/module enumeration.
//! Linux parses `/proc/<pid>/maps`; Windows uses a Toolhelp module snapshot.

use serde_json::{json, Value};

use super::{struct_result, CapError, CapResult, Params};

const DEFAULT_MAX_ITEMS: i64 = 64;
const MAX_ITEMS: i64 = 512;
const MAX_MAPS_BYTES: u64 = 16 << 20;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ModuleEntry {
    pub(crate) name: String,
    pub(crate) source: String,
    pub(crate) path: String,
    pub(crate) base_address: String,
    pub(crate) size_bytes: u64,
}

fn clip_chars(s: &str, max: usize) -> String {
    s.trim().chars().take(max).collect()
}

#[cfg(target_os = "linux")]
fn read_text_capped(path: &str, max: u64) -> std::io::Result<String> {
    use std::io::Read;
    let f = std::fs::File::open(path)?;
    let mut buf = Vec::new();
    f.take(max + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > max {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "maps file exceeds size cap",
        ));
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_proc_maps(text: &str) -> Vec<ModuleEntry> {
    use std::collections::BTreeMap;
    let mut ranges: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    for raw_line in text.split('\n') {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 6 {
            continue;
        }
        let path = tokens[5..].join(" ");
        if !path.starts_with('/') {
            continue;
        }
        let Some((start_s, end_s)) = tokens[0].split_once('-') else {
            continue;
        };
        let (Ok(start), Ok(end)) = (
            u64::from_str_radix(start_s, 16),
            u64::from_str_radix(end_s, 16),
        ) else {
            continue;
        };
        if end < start {
            continue;
        }
        let entry = ranges.entry(path).or_insert((start, end));
        entry.0 = entry.0.min(start);
        entry.1 = entry.1.max(end);
    }
    ranges
        .into_iter()
        .map(|(path, (start, end))| {
            let name = path.rsplit('/').next().unwrap_or(&path).to_string();
            ModuleEntry {
                name: clip_chars(&name, 256),
                source: "proc_maps".into(),
                path: clip_chars(&path, 512),
                base_address: format!("0x{:x}", start),
                size_bytes: end.saturating_sub(start),
            }
        })
        .collect()
}

pub(crate) fn finalize_modules(
    os_name: &str,
    pid: u32,
    sources: Vec<String>,
    modules: Vec<ModuleEntry>,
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
    let mut cleaned: Vec<ModuleEntry> = modules
        .into_iter()
        .filter_map(|m| {
            let m = ModuleEntry {
                name: clip_chars(&m.name, 256),
                source: clip_chars(&m.source, 32),
                path: clip_chars(&m.path, 512),
                base_address: clip_chars(&m.base_address, 32),
                size_bytes: m.size_bytes,
            };
            if m.name.is_empty() && m.path.is_empty() { None } else { Some(m) }
        })
        .collect();
    cleaned.sort_by(|a, b| {
        (
            a.source.as_str(),
            a.name.as_str(),
            a.path.as_str(),
            a.base_address.as_str(),
            a.size_bytes,
        )
            .cmp(&(
                b.source.as_str(),
                b.name.as_str(),
                b.path.as_str(),
                b.base_address.as_str(),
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
        .map(|m| {
            json!({
                "name": m.name,
                "source": m.source,
                "path": m.path,
                "base_address": m.base_address,
                "size_bytes": m.size_bytes,
            })
        })
        .collect();
    json!({
        "supported": true,
        "os": os_name,
        "pid": pid,
        "sources": clean_sources,
        "count": list.len(),
        "truncated": truncated,
        "modules": list,
    })
}

#[cfg(target_os = "linux")]
fn module_enum_platform(pid_param: u32, max_items: usize) -> Result<CapResult, CapError> {
    let pid = if pid_param == 0 { std::process::id() } else { pid_param };
    let path = format!("/proc/{pid}/maps");
    let mut sources = Vec::new();
    let mut modules = Vec::new();
    match read_text_capped(&path, MAX_MAPS_BYTES) {
        Ok(text) => {
            sources.push("proc_maps".to_string());
            modules.extend(parse_proc_maps(&text));
        }
        Err(e) if pid_param == 0 => {
            let _ = e;
        }
        Err(e) => return Err(CapError::from(e)),
    }
    Ok(struct_result(finalize_modules(
        "linux", pid, sources, modules, max_items,
    )))
}

#[cfg(windows)]
mod winplat {
    use super::*;
    use std::ffi::c_void;

    const TH32CS_SNAPMODULE: u32 = 0x0000_0008;
    const TH32CS_SNAPMODULE32: u32 = 0x0000_0010;

    #[repr(C)]
    struct ModuleEntry32W {
        dw_size: u32,
        th32_module_id: u32,
        th32_process_id: u32,
        glblcnt_usage: u32,
        proccnt_usage: u32,
        mod_base_addr: *mut c_void,
        mod_base_size: u32,
        h_module: *mut c_void,
        sz_module: [u16; 256],
        sz_exe_path: [u16; 260],
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> *mut c_void;
        fn Module32FirstW(h_snapshot: *mut c_void, lpme: *mut ModuleEntry32W) -> i32;
        fn Module32NextW(h_snapshot: *mut c_void, lpme: *mut ModuleEntry32W) -> i32;
        fn CloseHandle(h_object: *mut c_void) -> i32;
    }

    struct SnapGuard(*mut c_void);
    impl Drop for SnapGuard {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    fn utf16_arr_to_string(units: &[u16]) -> String {
        let end = units.iter().position(|&c| c == 0).unwrap_or(units.len());
        String::from_utf16_lossy(&units[..end])
    }

    pub(super) fn module_enum_platform(pid_param: u32, max_items: usize) -> Result<CapResult, CapError> {
        let pid = if pid_param == 0 { std::process::id() } else { pid_param };
        let snap = unsafe {
            CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid)
        };
        if snap == (-1isize as *mut c_void) || snap.is_null() {
            return Err(CapError::internal(format!(
                "module_enum: CreateToolhelp32Snapshot failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let _guard = SnapGuard(snap);
        let sources = vec!["windows_modules".to_string()];
        let mut modules = Vec::new();
        let mut entry: ModuleEntry32W = unsafe { std::mem::zeroed() };
        entry.dw_size = std::mem::size_of::<ModuleEntry32W>() as u32;
        let mut ok = unsafe { Module32FirstW(snap, &mut entry) };
        while ok != 0 {
            let name = utf16_arr_to_string(&entry.sz_module);
            let path = utf16_arr_to_string(&entry.sz_exe_path);
            if !name.is_empty() || !path.is_empty() {
                modules.push(ModuleEntry {
                    name: clip_chars(&name, 256),
                    source: "windows_modules".into(),
                    path: clip_chars(&path, 512),
                    base_address: format!("0x{:x}", entry.mod_base_addr as usize),
                    size_bytes: entry.mod_base_size as u64,
                });
            }
            if modules.len() >= 8192 {
                break;
            }
            ok = unsafe { Module32NextW(snap, &mut entry) };
        }
        Ok(struct_result(finalize_modules(
            "windows", pid, sources, modules, max_items,
        )))
    }
}

#[cfg(windows)]
use winplat::module_enum_platform;

#[cfg(not(any(target_os = "linux", windows)))]
fn module_enum_platform(_pid: u32, _max_items: usize) -> Result<CapResult, CapError> {
    Ok(struct_result(json!({
        "supported": false,
        "os": std::env::consts::OS,
        "note": "module enumeration is only supported on Linux and Windows targets",
    })))
}

pub(crate) fn run(p: &Params) -> Result<CapResult, CapError> {
    p.reject_unknown(&["pid", "max_items"])?;
    let pid = p.i64("pid", 0)?;
    if !(0..=u32::MAX as i64).contains(&pid) {
        return Err(CapError::invalid("pid must be an integer in [0,4294967295]"));
    }
    let max_items = p.i64("max_items", DEFAULT_MAX_ITEMS)?;
    if !(1..=MAX_ITEMS).contains(&max_items) {
        return Err(CapError::invalid(format!(
            "max_items must be an integer in [1,{MAX_ITEMS}]"
        )));
    }
    module_enum_platform(pid as u32, max_items as usize)
}
