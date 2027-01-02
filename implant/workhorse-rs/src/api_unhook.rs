//! Optional Windows/amd64 ntdll user-mode API hook removal.
//!
//! Disabled by default (`api_unhook: false`). When enabled, startup reads a
//! clean copy of `System32\ntdll.dll`, verifies the PE TimeDateStamp matches
//! the loaded ntdll, and restores the first 32 bytes of every ntdll export
//! whose in-memory entry bytes differ from the clean file (typical inline
//! hooks). Forwarded exports and non-executable exports are skipped.

use std::collections::HashSet;
use std::ffi::c_void;

#[link(name = "kernel32")]
extern "system" {
    fn GetModuleHandleA(name: *const u8) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
    fn GetSystemDirectoryA(buf: *mut u8, size: u32) -> u32;
    fn VirtualProtect(addr: *mut c_void, size: usize, new_protect: u32, old: *mut u32) -> i32;
    fn FlushInstructionCache(process: *mut c_void, base: *const c_void, size: usize) -> i32;
}

const PAGE_EXECUTE_READWRITE: u32 = 0x40;
const RESTORE_BYTES: usize = 32;
const MAX_EXPORTS: usize = 65536;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Applied {
    pub exports_checked: u32,
    pub restored: u32,
}

unsafe fn rd16(p: *const u8) -> u16 {
    u16::from_le_bytes([*p, *p.add(1)])
}

unsafe fn rd32(p: *const u8) -> u32 {
    u32::from_le_bytes([*p, *p.add(1), *p.add(2), *p.add(3)])
}

struct Section {
    va: u32,
    raw_ptr: u32,
    raw_size: u32,
    exec: bool,
}

struct CleanPe {
    raw: Vec<u8>,
    timestamp: u32,
    sections: Vec<Section>,
}

fn parse_pe(raw: Vec<u8>) -> Option<CleanPe> {
    if raw.len() < 0x40 || raw[0] != b'M' || raw[1] != b'Z' {
        return None;
    }
    let pe = u32::from_le_bytes([raw[0x3c], raw[0x3d], raw[0x3e], raw[0x3f]]) as usize;
    if pe.checked_add(24)? > raw.len() || &raw[pe..pe + 4] != b"PE\0\0" {
        return None;
    }
    let machine = u16::from_le_bytes([raw[pe + 4], raw[pe + 5]]);
    let num_sections = u16::from_le_bytes([raw[pe + 6], raw[pe + 7]]) as usize;
    if machine != 0x8664 || num_sections == 0 || num_sections > 128 {
        return None;
    }
    let timestamp = u32::from_le_bytes([raw[pe + 8], raw[pe + 9], raw[pe + 10], raw[pe + 11]]);
    let opt_size = u16::from_le_bytes([raw[pe + 20], raw[pe + 21]]) as usize;
    let opt = pe + 24;
    if opt + opt_size > raw.len() || u16::from_le_bytes([raw[opt], raw[opt + 1]]) != 0x20b {
        return None;
    }
    let sec_table = opt + opt_size;
    if sec_table + num_sections * 40 > raw.len() {
        return None;
    }
    let mut sections = Vec::with_capacity(num_sections);
    for i in 0..num_sections {
        let off = sec_table + i * 40;
        let vsize = u32::from_le_bytes([raw[off + 8], raw[off + 9], raw[off + 10], raw[off + 11]]);
        let va = u32::from_le_bytes([raw[off + 12], raw[off + 13], raw[off + 14], raw[off + 15]]);
        let raw_size =
            u32::from_le_bytes([raw[off + 16], raw[off + 17], raw[off + 18], raw[off + 19]]);
        let raw_ptr = u32::from_le_bytes([raw[off + 20], raw[off + 21], raw[off + 22], raw[off + 23]]);
        let chars = u32::from_le_bytes([raw[off + 36], raw[off + 37], raw[off + 38], raw[off + 39]]);
        let _ = vsize;
        sections.push(Section {
            va,
            raw_ptr,
            raw_size,
            exec: chars & 0x2000_0000 != 0,
        });
    }
    Some(CleanPe { raw, timestamp, sections })
}

fn read_clean_ntdll() -> Option<Vec<u8>> {
    let mut buf = [0u8; 260];
    let len = unsafe { GetSystemDirectoryA(buf.as_mut_ptr(), buf.len() as u32) };
    if len == 0 || len as usize >= buf.len() - 13 {
        return None;
    }
    let mut path = String::from_utf8_lossy(&buf[..len as usize]).into_owned();
    path.push_str("\\ntdll.dll");
    std::fs::read(path).ok()
}

fn find_clean_bytes(clean: &CleanPe, rva: u32) -> Option<&[u8]> {
    let rva_end = rva.checked_add(RESTORE_BYTES as u32)?;
    for sec in &clean.sections {
        if !sec.exec || sec.raw_size == 0 {
            continue;
        }
        let sec_end = sec.va.checked_add(sec.raw_size)?;
        if rva >= sec.va && rva_end <= sec_end {
            let off = sec.raw_ptr as usize + (rva - sec.va) as usize;
            if off.checked_add(RESTORE_BYTES)? <= clean.raw.len() {
                return Some(&clean.raw[off..off + RESTORE_BYTES]);
            }
        }
    }
    None
}

fn patch_bytes(addr: *mut u8, clean: &[u8]) -> bool {
    unsafe {
        let mut old = 0u32;
        if VirtualProtect(addr as *mut c_void, clean.len(), PAGE_EXECUTE_READWRITE, &mut old) == 0 {
            return false;
        }
        std::ptr::copy_nonoverlapping(clean.as_ptr(), addr, clean.len());
        let mut restored = 0u32;
        let _ = VirtualProtect(addr as *mut c_void, clean.len(), old, &mut restored);
        FlushInstructionCache(usize::MAX as *mut c_void, addr as *const c_void, clean.len());
        true
    }
}

/// Restore modified ntdll export entry bytes from the on-disk clean copy.
/// Safe to call more than once; returns counts for observability/testing.
pub(crate) fn apply_ntdll() -> Applied {
    let mut applied = Applied::default();
    let Some(raw) = read_clean_ntdll() else {
        return applied;
    };
    let Some(clean) = parse_pe(raw) else {
        return applied;
    };
    unsafe {
        let module = GetModuleHandleA(b"ntdll.dll\0".as_ptr());
        if module.is_null() {
            return applied;
        }
        let base = module as *const u8;
        if rd16(base) != 0x5a4d {
            return applied;
        }
        let pe = match (rd32(base.add(0x3c)) as usize).checked_add(0) {
            Some(v) => v,
            None => return applied,
        };
        if pe + 24 > 0x80000 || &std::slice::from_raw_parts(base.add(pe), 4) != b"PE\0\0" {
            return applied;
        }
        let timestamp = rd32(base.add(pe + 8));
        if timestamp != clean.timestamp {
            return applied;
        }
        let num_sections = rd16(base.add(pe + 6)) as usize;
        let opt_size = rd16(base.add(pe + 20)) as usize;
        let opt = pe + 24;
        if num_sections == 0 || num_sections > 128 || opt + opt_size > 0x100000 {
            return applied;
        }
        if rd16(base.add(opt)) != 0x20b {
            return applied;
        }
        let image_size = rd32(base.add(opt + 56)) as usize;
        let num_dir = rd32(base.add(opt + 108)) as usize;
        if num_dir == 0 || image_size == 0 || opt + 112 + 8 > opt + opt_size {
            return applied;
        }
        let exp_rva = rd32(base.add(opt + 112)) as usize;
        let exp_size = rd32(base.add(opt + 116)) as usize;
        if exp_rva == 0 || exp_size < 40 || exp_rva.checked_add(exp_size).map_or(true, |e| e > image_size) {
            return applied;
        }
        let ed = base.add(exp_rva);
        let num_funcs = rd32(ed.add(20)) as usize;
        let num_names = rd32(ed.add(24)) as usize;
        let funcs_rva = rd32(ed.add(28)) as usize;
        let names_rva = rd32(ed.add(32)) as usize;
        let ords_rva = rd32(ed.add(36)) as usize;
        if num_names == 0 || num_names > MAX_EXPORTS || num_funcs > MAX_EXPORTS {
            return applied;
        }
        if funcs_rva.checked_add(num_funcs * 4).map_or(true, |e| e > image_size)
            || names_rva.checked_add(num_names * 4).map_or(true, |e| e > image_size)
            || ords_rva.checked_add(num_names * 2).map_or(true, |e| e > image_size)
        {
            return applied;
        }
        let mut seen: HashSet<u32> = HashSet::new();
        for i in 0..num_names {
            let ord = rd16(base.add(ords_rva + i * 2)) as usize;
            if ord >= num_funcs {
                continue;
            }
            let func_rva = rd32(base.add(funcs_rva + ord * 4));
            if func_rva == 0 {
                continue;
            }
            let fr = func_rva as usize;
            if fr >= exp_rva && fr < exp_rva + exp_size {
                continue; // forwarded export
            }
            if fr.checked_add(RESTORE_BYTES).map_or(true, |e| e > image_size) {
                continue;
            }
            if !seen.insert(func_rva) {
                continue;
            }
            let Some(clean_bytes) = find_clean_bytes(&clean, func_rva) else {
                continue;
            };
            applied.exports_checked += 1;
            let loaded = base.add(fr);
            let current = std::slice::from_raw_parts(loaded, RESTORE_BYTES);
            if current == clean_bytes {
                continue;
            }
            if patch_bytes(loaded as *mut u8, clean_bytes) {
                applied.restored += 1;
            }
        }
    }
    applied
}

/// Test helper: temporarily corrupt one rarely-used ntdll export entry, run
/// the unhook pass, and verify the original bytes are restored.
pub(crate) fn self_test() -> bool {
    unsafe {
        let module = GetModuleHandleA(b"ntdll.dll\0".as_ptr());
        if module.is_null() {
            return false;
        }
        let mut target: *mut c_void = std::ptr::null_mut();
        for name in [&b"NtTraceEvent\0"[..], &b"EtwEventWrite\0"[..], &b"RtlGetVersion\0"[..]] {
            let proc = GetProcAddress(module, name.as_ptr());
            if !proc.is_null() {
                target = proc;
                break;
            }
        }
        if target.is_null() {
            return false;
        }
        let addr = target as *mut u8;
        let mut original = [0u8; 8];
        std::ptr::copy_nonoverlapping(addr, original.as_mut_ptr(), 8);
        let marker = [0x90u8; 8];
        let mut old = 0u32;
        if VirtualProtect(target, 8, PAGE_EXECUTE_READWRITE, &mut old) == 0 {
            return false;
        }
        std::ptr::copy_nonoverlapping(marker.as_ptr(), addr, 8);
        let _ = VirtualProtect(target, 8, old, &mut old);
        FlushInstructionCache(usize::MAX as *mut c_void, addr as *const c_void, 8);

        let applied = apply_ntdll();

        let mut after = [0u8; 8];
        std::ptr::copy_nonoverlapping(addr, after.as_mut_ptr(), 8);
        if after != original {
            let mut old2 = 0u32;
            if VirtualProtect(target, 8, PAGE_EXECUTE_READWRITE, &mut old2) != 0 {
                std::ptr::copy_nonoverlapping(original.as_ptr(), addr, 8);
                let _ = VirtualProtect(target, 8, old2, &mut old2);
                FlushInstructionCache(usize::MAX as *mut c_void, addr as *const c_void, 8);
            }
        }
        applied.restored >= 1 && after == original
    }
}
