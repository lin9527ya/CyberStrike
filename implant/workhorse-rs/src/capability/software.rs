//! `linux.software_enum`: read-only installed software/package inventory.
//! Linux parses the dpkg and apk package databases (bounded file size); Windows
//! enumerates the Uninstall registry keys (HKLM 64/32-bit views + HKCU),
//! skipping system components and update child keys.

use serde_json::{json, Value};

use super::{struct_result, CapError, CapResult, Params};

const DEFAULT_MAX_ITEMS: i64 = 64;
const MAX_ITEMS: i64 = 512;
#[cfg(any(target_os = "linux", test))]
const MAX_DB_BYTES: u64 = 16 << 20;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SoftwarePackage {
    pub(crate) name: String,
    pub(crate) version: String,
    pub(crate) publisher: String,
    pub(crate) arch: String,
    pub(crate) source: String,
}

fn clip_chars(s: &str, max: usize) -> String {
    s.trim().chars().take(max).collect()
}

#[cfg(any(target_os = "linux", test))]
fn dpkg_status_installed(status: &str) -> bool {
    let fields: Vec<&str> = status.split_whitespace().collect();
    fields.len() >= 3 && fields[0] == "install" && fields[fields.len() - 1] == "installed"
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_dpkg_status(text: &str) -> Vec<SoftwarePackage> {
    let mut out = Vec::new();
    let mut name = String::new();
    let mut version = String::new();
    let mut arch = String::new();
    let mut maintainer = String::new();
    let mut status = String::new();
    let flush = |out: &mut Vec<SoftwarePackage>,
                 name: &mut String,
                 version: &mut String,
                 arch: &mut String,
                 maintainer: &mut String,
                 status: &mut String| {
        if !name.is_empty() && dpkg_status_installed(status) {
            out.push(SoftwarePackage {
                name: clip_chars(name, 256),
                version: clip_chars(version, 128),
                publisher: clip_chars(maintainer, 256),
                arch: clip_chars(arch, 64),
                source: "dpkg".into(),
            });
        }
        name.clear();
        version.clear();
        arch.clear();
        maintainer.clear();
        status.clear();
    };
    for raw in text.lines() {
        let line = raw.trim_end_matches('\r');
        if line.trim().is_empty() {
            flush(&mut out, &mut name, &mut version, &mut arch, &mut maintainer, &mut status);
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            continue;
        }
        let Some((key, val)) = line.split_once(':') else { continue };
        let val = val.trim();
        match key {
            "Package" => name = val.to_string(),
            "Version" => version = val.to_string(),
            "Architecture" => arch = val.to_string(),
            "Maintainer" => maintainer = val.to_string(),
            "Status" => status = val.to_string(),
            _ => {}
        }
    }
    flush(&mut out, &mut name, &mut version, &mut arch, &mut maintainer, &mut status);
    out
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_apk_installed(text: &str) -> Vec<SoftwarePackage> {
    let mut out = Vec::new();
    let mut name = String::new();
    let mut version = String::new();
    let mut arch = String::new();
    let mut maintainer = String::new();
    let flush = |out: &mut Vec<SoftwarePackage>,
                 name: &mut String,
                 version: &mut String,
                 arch: &mut String,
                 maintainer: &mut String| {
        if !name.is_empty() {
            out.push(SoftwarePackage {
                name: clip_chars(name, 256),
                version: clip_chars(version, 128),
                publisher: clip_chars(maintainer, 256),
                arch: clip_chars(arch, 64),
                source: "apk".into(),
            });
        }
        name.clear();
        version.clear();
        arch.clear();
        maintainer.clear();
    };
    for raw in text.lines() {
        let line = raw.trim_end_matches('\r');
        if line.trim().is_empty() {
            flush(&mut out, &mut name, &mut version, &mut arch, &mut maintainer);
            continue;
        }
        if let Some(v) = line.strip_prefix("P:") {
            name = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("V:") {
            version = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("A:") {
            arch = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("m:") {
            maintainer = v.trim().to_string();
        }
    }
    flush(&mut out, &mut name, &mut version, &mut arch, &mut maintainer);
    out
}

pub(crate) fn finalize_software_packages(
    os_name: &str,
    sources: Vec<String>,
    mut packages: Vec<SoftwarePackage>,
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
    packages = packages
        .into_iter()
        .filter_map(|p| {
            let p = SoftwarePackage {
                name: clip_chars(&p.name, 256),
                version: clip_chars(&p.version, 128),
                publisher: clip_chars(&p.publisher, 256),
                arch: clip_chars(&p.arch, 64),
                source: clip_chars(&p.source, 32),
            };
            if p.name.is_empty() { None } else { Some(p) }
        })
        .collect();
    packages.sort_by(|a, b| {
        (
            a.name.to_lowercase(),
            a.name.as_str(),
            a.version.as_str(),
            a.source.as_str(),
            a.arch.as_str(),
            a.publisher.as_str(),
        )
            .cmp(&(
                b.name.to_lowercase(),
                b.name.as_str(),
                b.version.as_str(),
                b.source.as_str(),
                b.arch.as_str(),
                b.publisher.as_str(),
            ))
    });
    packages.dedup();
    let truncated = packages.len() > max_items;
    if truncated {
        packages.truncate(max_items);
    }
    let list: Vec<Value> = packages
        .iter()
        .map(|p| {
            json!({
                "name": p.name,
                "version": p.version,
                "publisher": p.publisher,
                "arch": p.arch,
                "source": p.source,
            })
        })
        .collect();
    json!({
        "supported": true,
        "os": os_name,
        "sources": clean_sources,
        "count": list.len(),
        "truncated": truncated,
        "packages": list,
    })
}

#[cfg(target_os = "linux")]
pub(crate) fn read_text_limited(path: &str) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_DB_BYTES {
        return None;
    }
    let data = std::fs::read(path).ok()?;
    Some(String::from_utf8_lossy(&data).into_owned())
}

#[cfg(target_os = "linux")]
fn software_enum_platform(max_items: usize) -> Result<CapResult, CapError> {
    let mut sources = Vec::new();
    let mut packages = Vec::new();
    if let Some(text) = read_text_limited("/var/lib/dpkg/status") {
        sources.push("dpkg".to_string());
        packages.extend(parse_dpkg_status(&text));
    }
    if let Some(text) = read_text_limited("/var/lib/apk/db/installed") {
        sources.push("apk".to_string());
        packages.extend(parse_apk_installed(&text));
    }
    Ok(struct_result(finalize_software_packages(
        "linux",
        sources,
        packages,
        max_items,
    )))
}

#[cfg(windows)]
mod winplat {
    use super::*;
    use std::ffi::c_void;

    type Hkey = isize;
    const HKLM: Hkey = 0x8000_0002u32 as i32 as isize;
    const HKCU: Hkey = 0x8000_0001u32 as i32 as isize;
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

    fn enum_uninstall(root: Hkey, subkey: &str, arch: &str, out: &mut Vec<SoftwarePackage>) {
        let sw = wide(subkey);
        let mut hk: Hkey = 0;
        if unsafe { RegOpenKeyExW(root, sw.as_ptr(), 0, KEY_READ, &mut hk) } != 0 {
            return;
        }
        let _kg = KeyGuard(hk);
        let mut index: u32 = 0;
        loop {
            let mut name_buf = [0u16; 512];
            let mut name_len: u32 = name_buf.len() as u32;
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
            let sub = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            let sub_w = wide(&sub);
            let mut sk: Hkey = 0;
            if unsafe { RegOpenKeyExW(hk, sub_w.as_ptr(), 0, KEY_READ, &mut sk) } != 0 {
                continue;
            }
            let _sg = KeyGuard(sk);
            let Some(display) = read_string(sk, "DisplayName") else {
                continue;
            };
            if display.trim().is_empty() {
                continue;
            }
            if read_dword(sk, "SystemComponent") == Some(1) {
                continue;
            }
            if let Some(parent) = read_string(sk, "ParentKeyName") {
                if !parent.trim().is_empty() {
                    continue;
                }
            }
            let version = read_string(sk, "DisplayVersion").unwrap_or_default();
            let publisher = read_string(sk, "Publisher").unwrap_or_default();
            out.push(SoftwarePackage {
                name: display,
                version,
                publisher,
                arch: arch.to_string(),
                source: "registry".into(),
            });
            if out.len() > 4096 {
                break;
            }
        }
    }

    pub(super) fn software_enum_platform(max_items: usize) -> Result<CapResult, CapError> {
        let mut packages = Vec::new();
        enum_uninstall(
            HKLM,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            "amd64",
            &mut packages,
        );
        enum_uninstall(
            HKLM,
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
            "x86",
            &mut packages,
        );
        enum_uninstall(
            HKCU,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            "amd64",
            &mut packages,
        );
        Ok(struct_result(finalize_software_packages(
            "windows",
            vec!["registry".into()],
            packages,
            max_items,
        )))
    }
}

#[cfg(windows)]
use winplat::software_enum_platform;

#[cfg(not(any(target_os = "linux", windows)))]
fn software_enum_platform(_max_items: usize) -> Result<CapResult, CapError> {
    Ok(struct_result(json!({
        "supported": false,
        "os": std::env::consts::OS,
        "note": "software enumeration is only supported on Linux and Windows targets",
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
    software_enum_platform(max_items as usize)
}
