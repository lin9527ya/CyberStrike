//! `linux.driver_enum`: read-only kernel module/driver enumeration.
//! Linux parses `/proc/modules`; Windows enumerates driver services under
//! `HKLM\SYSTEM\CurrentControlSet\Services` by their `Type` value.

use serde_json::{json, Value};

use super::{struct_result, CapError, CapResult, Params};

const DEFAULT_MAX_ITEMS: i64 = 64;
const MAX_ITEMS: i64 = 512;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DriverEntry {
    pub(crate) name: String,
    pub(crate) source: String,
    pub(crate) display_name: String,
    pub(crate) image_path: String,
    pub(crate) kind: String,
    pub(crate) size_bytes: u64,
    pub(crate) refcount: u64,
    pub(crate) deps: String,
    pub(crate) state: String,
}

fn clip_chars(s: &str, max: usize) -> String {
    s.trim().chars().take(max).collect()
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_proc_modules(text: &str) -> Vec<DriverEntry> {
    let mut out = Vec::new();
    for raw_line in text.split('\n') {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 {
            continue;
        }
        let name = fields[0].trim();
        if name.is_empty() {
            continue;
        }
        let size_bytes = fields[1].parse::<u64>().unwrap_or(0);
        let refcount = fields[2].parse::<u64>().unwrap_or(0);
        let deps = if fields[3] == "-" { "" } else { fields[3] };
        let state = fields.get(4).copied().unwrap_or("");
        out.push(DriverEntry {
            name: clip_chars(name, 256),
            source: "proc_modules".into(),
            display_name: String::new(),
            image_path: String::new(),
            kind: "module".into(),
            size_bytes,
            refcount,
            deps: clip_chars(deps, 512),
            state: clip_chars(state, 32),
        });
    }
    out
}

pub(crate) fn finalize_drivers(
    os_name: &str,
    sources: Vec<String>,
    drivers: Vec<DriverEntry>,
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
    let mut cleaned: Vec<DriverEntry> = drivers
        .into_iter()
        .filter_map(|d| {
            let kind = {
                let k = clip_chars(&d.kind, 32);
                if k.is_empty() { "unknown".to_string() } else { k }
            };
            let d = DriverEntry {
                name: clip_chars(&d.name, 256),
                source: clip_chars(&d.source, 32),
                display_name: clip_chars(&d.display_name, 256),
                image_path: clip_chars(&d.image_path, 512),
                kind,
                size_bytes: d.size_bytes,
                refcount: d.refcount,
                deps: clip_chars(&d.deps, 512),
                state: clip_chars(&d.state, 32),
            };
            if d.name.is_empty() { None } else { Some(d) }
        })
        .collect();
    cleaned.sort_by(|a, b| {
        (
            a.source.as_str(),
            a.name.as_str(),
            a.kind.as_str(),
            a.image_path.as_str(),
            a.display_name.as_str(),
            a.deps.as_str(),
            a.state.as_str(),
            a.size_bytes,
            a.refcount,
        )
            .cmp(&(
                b.source.as_str(),
                b.name.as_str(),
                b.kind.as_str(),
                b.image_path.as_str(),
                b.display_name.as_str(),
                b.deps.as_str(),
                b.state.as_str(),
                b.size_bytes,
                b.refcount,
            ))
    });
    cleaned.dedup();
    let truncated = cleaned.len() > max_items;
    if truncated {
        cleaned.truncate(max_items);
    }
    let list: Vec<Value> = cleaned
        .iter()
        .map(|d| {
            json!({
                "name": d.name,
                "source": d.source,
                "display_name": d.display_name,
                "image_path": d.image_path,
                "type": d.kind,
                "size_bytes": d.size_bytes,
                "refcount": d.refcount,
                "deps": d.deps,
                "state": d.state,
            })
        })
        .collect();
    json!({
        "supported": true,
        "os": os_name,
        "sources": clean_sources,
        "count": list.len(),
        "truncated": truncated,
        "drivers": list,
    })
}

#[cfg(target_os = "linux")]
fn driver_enum_platform(max_items: usize) -> Result<CapResult, CapError> {
    let mut sources = Vec::new();
    let mut drivers = Vec::new();
    if let Some(text) = super::software::read_text_limited("/proc/modules") {
        sources.push("proc_modules".to_string());
        drivers.extend(parse_proc_modules(&text));
    }
    Ok(struct_result(finalize_drivers(
        "linux", sources, drivers, max_items,
    )))
}

#[cfg(windows)]
mod winplat {
    use super::*;
    use std::ffi::c_void;

    type Hkey = isize;
    const HKLM: Hkey = 0x8000_0002u32 as i32 as isize;
    const KEY_READ: u32 = 0x20019;
    const ERROR_NO_MORE_ITEMS: i32 = 259;

    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(
            hkey: Hkey,
            subkey: *const u16,
            options: u32,
            sam: u32,
            result: *mut Hkey,
        ) -> i32;
        fn RegEnumKeyExW(
            hkey: Hkey,
            index: u32,
            name: *mut u16,
            name_len: *mut u32,
            reserved: *mut u32,
            class: *mut u16,
            class_len: *mut u32,
            last_write: *mut c_void,
        ) -> i32;
        fn RegQueryValueExW(
            hkey: Hkey,
            name: *const u16,
            reserved: *mut u32,
            ty: *mut u32,
            data: *mut u8,
            len: *mut u32,
        ) -> i32;
        fn RegCloseKey(hkey: Hkey) -> i32;
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    struct KeyGuard(Hkey);
    impl Drop for KeyGuard {
        fn drop(&mut self) {
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }

    fn read_string(hkey: Hkey, name: &str) -> Option<String> {
        let nw = wide(name);
        let mut len: u32 = 0;
        let r = unsafe {
            RegQueryValueExW(
                hkey,
                nw.as_ptr(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut len,
            )
        };
        if r != 0 || len == 0 || len > 64 * 1024 {
            return None;
        }
        let mut buf = vec![0u8; len as usize];
        let mut ty: u32 = 0;
        let r = unsafe {
            RegQueryValueExW(
                hkey,
                nw.as_ptr(),
                std::ptr::null_mut(),
                &mut ty,
                buf.as_mut_ptr(),
                &mut len,
            )
        };
        if r != 0 || (ty != 1 && ty != 2) {
            return None;
        }
        let mut units: Vec<u16> = buf
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        while units.last() == Some(&0) {
            units.pop();
        }
        Some(String::from_utf16_lossy(&units))
    }

    fn read_dword(hkey: Hkey, name: &str) -> Option<u32> {
        let nw = wide(name);
        let mut ty: u32 = 0;
        let mut data = [0u8; 4];
        let mut len: u32 = 4;
        let r = unsafe {
            RegQueryValueExW(
                hkey,
                nw.as_ptr(),
                std::ptr::null_mut(),
                &mut ty,
                data.as_mut_ptr(),
                &mut len,
            )
        };
        if r != 0 || ty != 4 || len < 4 {
            return None;
        }
        Some(u32::from_le_bytes(data))
    }

    fn driver_kind(ty: u32) -> &'static str {
        if ty & 0x8 != 0 {
            "recognizer"
        } else if ty & 0x2 != 0 {
            "filesystem"
        } else if ty & 0x1 != 0 {
            "kernel"
        } else {
            "driver"
        }
    }

    pub(super) fn driver_enum_platform(max_items: usize) -> Result<CapResult, CapError> {
        let mut sources = Vec::new();
        let mut drivers = Vec::new();
        let subkey = wide(r"SYSTEM\CurrentControlSet\Services");
        let mut hk: Hkey = 0;
        if unsafe { RegOpenKeyExW(HKLM, subkey.as_ptr(), 0, KEY_READ, &mut hk) } == 0 {
            let _kg = KeyGuard(hk);
            sources.push("windows_drivers".to_string());
            let mut index: u32 = 0;
            loop {
                let mut name_buf = [0u16; 512];
                let mut name_len = name_buf.len() as u32;
                let mut last_write = [0u8; 8];
                let r = unsafe {
                    RegEnumKeyExW(
                        hk,
                        index,
                        name_buf.as_mut_ptr(),
                        &mut name_len,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        last_write.as_mut_ptr() as *mut c_void,
                    )
                };
                if r == ERROR_NO_MORE_ITEMS {
                    break;
                }
                index += 1;
                if r != 0 {
                    if index > 100_000 {
                        break;
                    }
                    continue;
                }
                let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
                if name.is_empty() {
                    continue;
                }
                let sw = wide(&name);
                let mut sub_hk: Hkey = 0;
                if unsafe { RegOpenKeyExW(hk, sw.as_ptr(), 0, KEY_READ, &mut sub_hk) } != 0 {
                    continue;
                }
                let _sk = KeyGuard(sub_hk);
                let ty = match read_dword(sub_hk, "Type") {
                    Some(t) => t,
                    None => continue,
                };
                if ty & 0x0B == 0 {
                    continue;
                }
                let display = read_string(sub_hk, "DisplayName").unwrap_or_default();
                let image = read_string(sub_hk, "ImagePath").unwrap_or_default();
                drivers.push(DriverEntry {
                    name: clip_chars(&name, 256),
                    source: "windows_drivers".into(),
                    display_name: clip_chars(&display, 256),
                    image_path: clip_chars(&image, 512),
                    kind: driver_kind(ty).into(),
                    size_bytes: 0,
                    refcount: 0,
                    deps: String::new(),
                    state: String::new(),
                });
                if drivers.len() > 8192 {
                    break;
                }
            }
        }
        Ok(struct_result(finalize_drivers(
            "windows", sources, drivers, max_items,
        )))
    }
}

#[cfg(windows)]
use winplat::driver_enum_platform;

#[cfg(not(any(target_os = "linux", windows)))]
fn driver_enum_platform(_max_items: usize) -> Result<CapResult, CapError> {
    Ok(struct_result(json!({
        "supported": false,
        "os": std::env::consts::OS,
        "note": "driver enumeration is only supported on Linux and Windows targets",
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
    driver_enum_platform(max_items as usize)
}
