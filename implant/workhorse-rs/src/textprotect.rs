//! Linux Ghost shared-core deep-sleep .text self-encryption.
//!
//! When the Linux Ghost core is loaded as a shared object by the Go Stage-0
//! loader (`ghost_entry` library mode), the loader exports
//! `csGhostLoaderTextSleep`. During a deep idle sleep the core hands off to
//! that loader callback: it encrypts every executable PT_LOAD of this DSO in
//! place with XChaCha20-Poly1305, drops the pages to read-only ciphertext,
//! sleeps, then authenticates/decrypts and restores read+execute. Only main
//! executable segments of the core DSO are affected; the loader's own Go text
//! and libc/ld.so stay mapped. This mode is opt-in via `text_self_encrypt` and
//! only activates in Linux Ghost library mode when the callback is present.

use std::time::Duration;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod imp {
    use super::*;
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicBool, Ordering};

    static ENABLED: AtomicBool = AtomicBool::new(false);

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct TextRange {
        start: usize,
        len: usize,
    }

    type LoaderSleepFn = unsafe extern "C" fn(*const TextRange, i32, u64) -> i32;

    pub fn configure(on: bool) {
        ENABLED.store(on, Ordering::SeqCst);
    }

    fn resolve_callback() -> Option<LoaderSleepFn> {
        static NAME: &[u8] = b"csGhostLoaderTextSleep\0";
        let sym = unsafe {
            libc::dlsym(
                std::ptr::null_mut(),
                NAME.as_ptr() as *const libc::c_char,
            )
        };
        if sym.is_null() {
            return None;
        }
        Some(unsafe { std::mem::transmute::<*mut c_void, LoaderSleepFn>(sym) })
    }

    pub fn available() -> bool {
        ENABLED.load(Ordering::SeqCst) && crate::library_mode() && resolve_callback().is_some()
    }

    struct CollectCtx {
        marker: usize,
        ranges: [TextRange; 8],
        count: usize,
        found: bool,
    }

    unsafe extern "C" fn collect_cb(
        info: *mut libc::dl_phdr_info,
        _size: usize,
        data: *mut c_void,
    ) -> i32 {
        if info.is_null() || data.is_null() {
            return 0;
        }
        let info = &*info;
        let ctx = &mut *(data as *mut CollectCtx);
        if info.dlpi_phdr.is_null() || info.dlpi_phnum == 0 {
            return 0;
        }
        let phdrs = std::slice::from_raw_parts(info.dlpi_phdr, info.dlpi_phnum as usize);
        let base = info.dlpi_addr as usize;
        let mut contains = false;
        for p in phdrs {
            if p.p_type == libc::PT_LOAD && p.p_memsz > 0 {
                let start = base.wrapping_add(p.p_vaddr as usize);
                let end = start.wrapping_add(p.p_memsz as usize);
                if ctx.marker >= start && ctx.marker < end {
                    contains = true;
                    break;
                }
            }
        }
        if !contains {
            return 0;
        }
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        let page = if page > 0 { page as usize } else { 4096 };
        for p in phdrs {
            if p.p_type != libc::PT_LOAD || p.p_memsz == 0 || (p.p_flags & libc::PF_X as u32) == 0 {
                continue;
            }
            let start = base.wrapping_add(p.p_vaddr as usize);
            let end = start.saturating_add(p.p_memsz as usize);
            let page_start = start & !(page - 1);
            let page_end = match end.checked_add(page - 1) {
                Some(v) => v & !(page - 1),
                None => return 0,
            };
            if page_end <= page_start || ctx.count >= ctx.ranges.len() {
                return 0;
            }
            ctx.ranges[ctx.count] = TextRange {
                start: page_start,
                len: page_end - page_start,
            };
            ctx.count += 1;
        }
        ctx.found = ctx.count > 0;
        1
    }

    fn executable_ranges() -> Option<[TextRange; 8]> {
        let marker = collect_cb as *const () as usize;
        let mut ranges = [TextRange { start: 0, len: 0 }; 8];
        // Use a local context pointer; the field layout must stay identical.
        let mut ctx = CollectCtx {
            marker,
            ranges,
            count: 0,
            found: false,
        };
        unsafe {
            libc::dl_iterate_phdr(
                Some(collect_cb),
                &mut ctx as *mut CollectCtx as *mut c_void,
            );
        }
        if !ctx.found || ctx.count == 0 {
            return None;
        }
        ranges = ctx.ranges;
        Some(ranges)
    }

    pub fn protected_sleep(duration: Duration) -> Option<bool> {
        let cb = resolve_callback()?;
        let ranges = executable_ranges()?;
        // Recount: executable_ranges only returns Some when count is available;
        // derive count by skipping zero-length trailing slots.
        let mut count = 0usize;
        for r in ranges.iter() {
            if r.len > 0 {
                count += 1;
            }
        }
        if count == 0 {
            return None;
        }
        let ms = duration.as_millis().min(u64::MAX as u128) as u64;
        eprintln!(
            "text self-encrypt sleep_ms={} ranges={} bytes={}",
            ms,
            count,
            ranges[..count].iter().map(|r| r.len).sum::<usize>()
        );
        let rc = unsafe { cb(ranges.as_ptr(), count as i32, ms) };
        if rc == 0 {
            eprintln!("text self-encrypt restored");
            Some(true)
        } else {
            None
        }
    }
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
mod imp {
    use super::*;

    pub fn configure(_on: bool) {}
    pub fn available() -> bool {
        false
    }
    pub fn protected_sleep(_duration: Duration) -> Option<bool> {
        None
    }
}

pub(crate) use imp::{available, configure, protected_sleep};
