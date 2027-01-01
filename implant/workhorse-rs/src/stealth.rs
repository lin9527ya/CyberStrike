//! Memory hygiene helpers mirrored from Go stealth_windows.go /
//! stealth_other.go: Volatile zeroization plus best-effort VirtualProtect +
//! VirtualLock pinning for ephemeral sleep-mask keys on Windows.

use std::sync::atomic::{compiler_fence, Ordering};

/// Overwrites `buf` with zeros without the compiler eliding the writes.
pub fn zeroize(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

pub struct ProtectedKey {
    key: Vec<u8>,
    #[cfg(windows)]
    old_protect: u32,
    #[cfg(windows)]
    locked: bool,
}

#[cfg(windows)]
mod win {
    use std::ffi::c_void;

    #[link(name = "kernel32")]
    extern "system" {
        fn VirtualProtect(addr: *mut c_void, size: usize, new_protect: u32, old: *mut u32) -> i32;
        fn VirtualLock(addr: *mut c_void, size: usize) -> i32;
        fn VirtualUnlock(addr: *mut c_void, size: usize) -> i32;
    }

    pub fn pin(buf: &mut [u8]) -> (u32, bool) {
        let mut old_protect: u32 = 0;
        let mut locked = false;
        if !buf.is_empty() {
            let addr = buf.as_mut_ptr() as *mut c_void;
            let len = buf.len();
            unsafe {
                VirtualProtect(addr, len, 0x04, &mut old_protect);
                if VirtualLock(addr, len) != 0 {
                    locked = true;
                }
            }
        }
        (old_protect, locked)
    }

    pub fn unpin(buf: &mut [u8], old_protect: u32, locked: bool) {
        if buf.is_empty() {
            return;
        }
        let addr = buf.as_mut_ptr() as *mut c_void;
        let len = buf.len();
        unsafe {
            if locked {
                VirtualUnlock(addr, len);
            }
            if old_protect != 0 {
                let mut prev: u32 = 0;
                VirtualProtect(addr, len, old_protect, &mut prev);
            }
        }
    }
}

/// Makes the key's pages explicitly writable and pins them in the working
/// set (best effort), mirroring Go's protectSensitiveBytes. The key is zeroed
/// and unpinned on drop.
pub fn protect_key(key: Vec<u8>) -> ProtectedKey {
    let mut pk = ProtectedKey {
        key,
        #[cfg(windows)]
        old_protect: 0,
        #[cfg(windows)]
        locked: false,
    };
    #[cfg(windows)]
    {
        let (old, locked) = win::pin(&mut pk.key);
        pk.old_protect = old;
        pk.locked = locked;
    }
    pk
}

impl ProtectedKey {
    pub fn bytes(&self) -> &[u8] {
        &self.key
    }
}

impl Drop for ProtectedKey {
    fn drop(&mut self) {
        #[cfg(windows)]
        {
            let old = self.old_protect;
            let locked = self.locked;
            self.old_protect = 0;
            self.locked = false;
            // Zero while still pinned/writable, then unlock and restore.
            zeroize(&mut self.key);
            win::unpin(&mut self.key, old, locked);
        }
        #[cfg(not(windows))]
        {
            zeroize(&mut self.key);
        }
    }
}
