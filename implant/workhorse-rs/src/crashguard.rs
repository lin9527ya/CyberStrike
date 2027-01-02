//! In-process native crash containment for plugin execution.
//!
//! On Windows amd64 a vectored exception handler (VEH) catches fatal hardware
//! exceptions raised while a guarded closure is executing (for example a bad
//! COFF BOF or BOF-PE). The handler restores the context captured immediately
//! before entering the closure via `RtlCaptureContext`/`RtlRestoreContext`
//! (setjmp/longjmp semantics) so the Workhorse thread survives and the caller
//! can return `SEMANTIC_ERROR_CODE_PLUGIN_CRASHED` after cleaning up the
//! abandoned module allocation.
//!
//! On Linux amd64 the same contract is implemented with `sigaction`
//! handlers for SIGSEGV/SIGBUS/SIGILL/SIGFPE/SIGABRT and
//! `getcontext`/`setcontext`: the signal handler records the signal and
//! faulting RIP, then restores the context captured before entering the
//! closure. Other platforms keep using the subprocess helper isolation
//! fallback.

use std::fmt;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CrashReport {
    pub exception_code: u32,
    pub exception_address: usize,
}

impl fmt::Display for CrashReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        #[cfg(target_os = "linux")]
        {
            write!(f, "signal {} at 0x{:x}", self.exception_code, self.exception_address)
        }
        #[cfg(not(target_os = "linux"))]
        {
            write!(f, "exception 0x{:08x} at 0x{:x}", self.exception_code, self.exception_address)
        }
    }
}

#[cfg(any(all(windows, target_arch = "x86_64"), all(target_os = "linux", target_arch = "x86_64")))]
pub(crate) fn supported() -> bool {
    true
}

#[cfg(not(any(all(windows, target_arch = "x86_64"), all(target_os = "linux", target_arch = "x86_64"))))]
pub(crate) fn supported() -> bool {
    false
}

#[cfg(all(windows, target_arch = "x86_64"))]
mod imp {
    use super::CrashReport;
    use std::cell::UnsafeCell;
    use std::ptr;
    use std::sync::OnceLock;

    use windows_sys::Win32::System::Diagnostics::Debug::{
        AddVectoredExceptionHandler, RtlCaptureContext, RtlRestoreContext, CONTEXT,
        EXCEPTION_CONTINUE_SEARCH, EXCEPTION_POINTERS,
    };

    #[repr(C, align(16))]
    struct GuardSlot {
        ctx: CONTEXT,
        active: bool,
        recovered: bool,
        code: u32,
        addr: usize,
    }

    thread_local! {
        static SLOT: UnsafeCell<GuardSlot> = const {
            UnsafeCell::new(GuardSlot {
                ctx: unsafe { std::mem::zeroed() },
                active: false,
                recovered: false,
                code: 0,
                addr: 0,
            })
        };
    }

    static INSTALLED: OnceLock<bool> = OnceLock::new();

    fn is_fatal_exception(code: u32) -> bool {
        matches!(
            code,
            0xC0000005 // EXCEPTION_ACCESS_VIOLATION
                | 0xC0000006 // EXCEPTION_IN_PAGE_ERROR
                | 0xC000001D // EXCEPTION_ILLEGAL_INSTRUCTION
                | 0xC000008C // EXCEPTION_ARRAY_BOUNDS_EXCEEDED
                | 0xC000008E // EXCEPTION_FLT_DIVIDE_BY_ZERO
                | 0xC0000090 // EXCEPTION_FLT_INVALID_OPERATION
                | 0xC0000091 // EXCEPTION_FLT_OVERFLOW
                | 0xC0000092 // EXCEPTION_FLT_STACK_CHECK
                | 0xC0000093 // EXCEPTION_FLT_UNDERFLOW
                | 0xC0000094 // EXCEPTION_INT_DIVIDE_BY_ZERO
                | 0xC0000095 // EXCEPTION_INT_OVERFLOW
                | 0xC0000096 // EXCEPTION_PRIV_INSTRUCTION
                | 0x80000002 // EXCEPTION_DATATYPE_MISALIGNMENT
                | 0xC0000374 // STATUS_HEAP_CORRUPTION
        )
    }

    unsafe extern "system" fn veh_handler(info: *mut EXCEPTION_POINTERS) -> i32 {
        if info.is_null() {
            return EXCEPTION_CONTINUE_SEARCH;
        }
        let ep = &*info;
        if ep.ExceptionRecord.is_null() {
            return EXCEPTION_CONTINUE_SEARCH;
        }
        let rec = &*ep.ExceptionRecord;
        let code = rec.ExceptionCode as u32;
        if !is_fatal_exception(code) {
            return EXCEPTION_CONTINUE_SEARCH;
        }
        let addr = rec.ExceptionAddress as usize;
        let ctx_ptr = SLOT
            .try_with(|cell| {
                let g = &mut *cell.get();
                if !g.active || g.recovered {
                    return ptr::null_mut();
                }
                g.active = false;
                g.recovered = true;
                g.code = code;
                g.addr = addr;
                &mut g.ctx as *mut CONTEXT
            })
            .unwrap_or(ptr::null_mut());
        if !ctx_ptr.is_null() {
            // Never returns when the restore succeeds; execution resumes right
            // after the saved RtlCaptureContext call.
            RtlRestoreContext(ctx_ptr, ptr::null());
        }
        EXCEPTION_CONTINUE_SEARCH
    }

    fn ensure_installed() -> bool {
        *INSTALLED.get_or_init(|| unsafe {
            let handle = AddVectoredExceptionHandler(1, Some(veh_handler));
            !handle.is_null()
        })
    }

    #[inline(never)]
    pub(crate) fn run_guarded<F: FnOnce() -> R, R>(f: F) -> Result<R, CrashReport> {
        if !ensure_installed() {
            return Err(CrashReport { exception_code: 0xFFFFFFFF, exception_address: 0 });
        }
        let slot_ptr: *mut GuardSlot = SLOT.with(|cell| cell.get());
        let recovered = unsafe {
            let g = &mut *slot_ptr;
            g.active = true;
            g.recovered = false;
            g.code = 0;
            g.addr = 0;
            RtlCaptureContext(&mut g.ctx);
            std::ptr::read_volatile(&g.recovered)
        };
        if recovered {
            let report = unsafe {
                let g = &mut *slot_ptr;
                let r = CrashReport { exception_code: g.code, exception_address: g.addr };
                g.active = false;
                g.recovered = false;
                r
            };
            return Err(report);
        }
        let result = f();
        unsafe {
            (*slot_ptr).active = false;
        }
        Ok(result)
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) use imp::run_guarded;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod linux_imp {
    use super::CrashReport;
    use std::cell::UnsafeCell;
    use std::ffi::c_void;
    use std::ptr;
    use std::sync::OnceLock;

    const FATAL_SIGNALS: [libc::c_int; 5] = [
        libc::SIGSEGV,
        libc::SIGBUS,
        libc::SIGILL,
        libc::SIGFPE,
        libc::SIGABRT,
    ];

    #[repr(C, align(16))]
    struct GuardSlot {
        ctx: libc::ucontext_t,
        active: bool,
        recovered: bool,
        signal: libc::c_int,
        addr: usize,
    }

    thread_local! {
        static SLOT: UnsafeCell<GuardSlot> = const {
            UnsafeCell::new(GuardSlot {
                ctx: unsafe { std::mem::zeroed() },
                active: false,
                recovered: false,
                signal: 0,
                addr: 0,
            })
        };
    }

    static INSTALLED: OnceLock<bool> = OnceLock::new();

    unsafe fn fallback_default(sig: libc::c_int) -> ! {
        libc::signal(sig, libc::SIG_DFL);
        libc::raise(sig);
        libc::_exit(128 + sig)
    }

    extern "C" fn signal_handler(
        sig: libc::c_int,
        _info: *mut libc::siginfo_t,
        uctx: *mut c_void,
    ) {
        let mut addr = 0usize;
        if !uctx.is_null() {
            let uc = unsafe { &*(uctx as *const libc::ucontext_t) };
            let rip = uc.uc_mcontext.gregs[libc::REG_RIP as usize];
            if rip > 0 {
                addr = rip as usize;
            }
        }
        let ctx_ptr = SLOT
            .try_with(|cell| unsafe {
                let g = &mut *cell.get();
                if !g.active || g.recovered {
                    return ptr::null_mut();
                }
                g.active = false;
                g.recovered = true;
                g.signal = sig;
                g.addr = addr;
                &mut g.ctx as *mut libc::ucontext_t
            })
            .unwrap_or(ptr::null_mut());
        if !ctx_ptr.is_null() {
            // Restores the context saved before entering the guarded closure;
            // execution resumes right after the `getcontext` call.
            unsafe {
                libc::setcontext(ctx_ptr);
            }
        }
        unsafe { fallback_default(sig) }
    }

    fn ensure_installed() -> bool {
        *INSTALLED.get_or_init(|| unsafe {
            let mut act: libc::sigaction = std::mem::zeroed();
            act.sa_sigaction = signal_handler as *const () as usize;
            act.sa_flags = libc::SA_SIGINFO | libc::SA_NODEFER;
            libc::sigemptyset(&mut act.sa_mask);
            for sig in FATAL_SIGNALS {
                if libc::sigaction(sig, &act, ptr::null_mut()) != 0 {
                    return false;
                }
            }
            true
        })
    }

    #[inline(never)]
    pub(crate) fn run_guarded<F: FnOnce() -> R, R>(f: F) -> Result<R, CrashReport> {
        if !ensure_installed() {
            return Err(CrashReport { exception_code: u32::MAX, exception_address: 0 });
        }
        let slot_ptr: *mut GuardSlot = SLOT.with(|cell| cell.get());
        let recovered = unsafe {
            let g = &mut *slot_ptr;
            g.active = false;
            g.recovered = false;
            g.signal = 0;
            g.addr = 0;
            let rc = libc::getcontext(&mut g.ctx as *mut libc::ucontext_t);
            if ptr::read_volatile(&g.recovered) {
                true
            } else if rc != 0 {
                return Err(CrashReport { exception_code: u32::MAX - 1, exception_address: 0 });
            } else {
                g.active = true;
                false
            }
        };
        if recovered {
            let report = unsafe {
                let g = &mut *slot_ptr;
                let r = CrashReport {
                    exception_code: g.signal as u32,
                    exception_address: g.addr,
                };
                g.active = false;
                g.recovered = false;
                r
            };
            return Err(report);
        }
        let result = f();
        unsafe {
            (*slot_ptr).active = false;
        }
        Ok(result)
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) use linux_imp::run_guarded;

#[cfg(not(any(all(windows, target_arch = "x86_64"), all(target_os = "linux", target_arch = "x86_64"))))]
pub(crate) fn run_guarded<F: FnOnce() -> R, R>(f: F) -> Result<R, CrashReport> {
    Ok(f())
}
