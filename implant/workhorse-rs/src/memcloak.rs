//! Page-isolated secret heap pages and dormant code-region cloak engine.
//!
//! `SecretPage` allocates dedicated page-aligned, best-effort locked memory,
//! registers it in the memory ledger as Tier Secret / DeepEncrypt, and can
//! deny user-mode access (`PROT_NONE` / `PAGE_NOACCESS`) while the process is
//! in deep sleep. `CodeCloak` encrypts registered CodeModule / DeepEncrypt
//! regions in place with XChaCha20-Poly1305, restoring the declared page
//! protection, and decrypts them on wake.

use std::ffi::c_void;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use rand::RngCore;

use crate::memledger::{CloakPolicy, RegionProtect, RegionRecord, RegionTier};
use crate::stealth::{protect_key, zeroize, ProtectedKey};

const AAD_CODE: &[u8] = b"cyberstrike/workhorse/sleepmask/code/v1";

#[cfg(unix)]
mod os {
    use super::*;

    pub fn page_size() -> usize {
        let p = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if p <= 0 { 4096 } else { p as usize }
    }

    pub fn alloc(len: usize) -> Result<(*mut u8, usize, bool), String> {
        let page = page_size();
        let alloc_len = ((len.max(1) + page - 1) / page) * page;
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                alloc_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(format!("secret page mmap: {}", std::io::Error::last_os_error()));
        }
        let locked = unsafe { libc::mlock(ptr, alloc_len) } == 0;
        #[cfg(target_os = "linux")]
        unsafe {
            let _ = libc::madvise(ptr, alloc_len, libc::MADV_DONTDUMP);
        }
        Ok((ptr as *mut u8, alloc_len, locked))
    }

    pub fn protect_region(ptr: *mut u8, len: usize, protect: RegionProtect) -> Result<(), String> {
        let prot = match protect {
            RegionProtect::ReadOnly => libc::PROT_READ,
            RegionProtect::ReadWrite => libc::PROT_READ | libc::PROT_WRITE,
            RegionProtect::ExecuteRead => libc::PROT_READ | libc::PROT_EXEC,
            RegionProtect::ExecuteReadWrite => libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC,
            RegionProtect::Mixed => return Err("mixed-protection region cannot be cloaked".into()),
        };
        if unsafe { libc::mprotect(ptr as *mut c_void, len, prot) } != 0 {
            return Err(format!("secret page mprotect: {}", std::io::Error::last_os_error()));
        }
        Ok(())
    }

    pub fn protect_no_access(ptr: *mut u8, len: usize) -> Result<(), String> {
        if unsafe { libc::mprotect(ptr as *mut c_void, len, libc::PROT_NONE) } != 0 {
            return Err(format!("secret page mprotect none: {}", std::io::Error::last_os_error()));
        }
        Ok(())
    }

    pub fn protect_rw(ptr: *mut u8, len: usize) -> Result<(), String> {
        if unsafe { libc::mprotect(ptr as *mut c_void, len, libc::PROT_READ | libc::PROT_WRITE) } != 0 {
            return Err(format!("secret page mprotect rw: {}", std::io::Error::last_os_error()));
        }
        Ok(())
    }

    pub fn free(ptr: *mut u8, alloc_len: usize, locked: bool) {
        if locked {
            unsafe {
                libc::munlock(ptr as *const c_void, alloc_len);
            }
        }
        unsafe {
            libc::munmap(ptr as *mut c_void, alloc_len);
        }
    }
}

#[cfg(windows)]
mod os {
    use super::*;

    #[link(name = "kernel32")]
    extern "system" {
        fn VirtualAlloc(addr: *mut c_void, size: usize, alloc_type: u32, protect: u32) -> *mut c_void;
        fn VirtualFree(addr: *mut c_void, size: usize, free_type: u32) -> i32;
        fn VirtualProtect(addr: *mut c_void, size: usize, new_protect: u32, old: *mut u32) -> i32;
        fn VirtualLock(addr: *mut c_void, size: usize) -> i32;
        fn VirtualUnlock(addr: *mut c_void, size: usize) -> i32;
    }

    const PAGE_NOACCESS: u32 = 0x01;
    const PAGE_READONLY: u32 = 0x02;
    const PAGE_READWRITE: u32 = 0x04;
    const PAGE_EXECUTE_READ: u32 = 0x20;
    const PAGE_EXECUTE_READWRITE: u32 = 0x40;
    const MEM_COMMIT_RESERVE: u32 = 0x3000;
    const MEM_RELEASE: u32 = 0x8000;

    pub fn page_size() -> usize {
        4096
    }

    pub fn alloc(len: usize) -> Result<(*mut u8, usize, bool), String> {
        let page = page_size();
        let alloc_len = ((len.max(1) + page - 1) / page) * page;
        let ptr = unsafe {
            VirtualAlloc(std::ptr::null_mut(), alloc_len, MEM_COMMIT_RESERVE, PAGE_READWRITE)
        };
        if ptr.is_null() {
            return Err(format!("secret page VirtualAlloc: {}", std::io::Error::last_os_error()));
        }
        let locked = unsafe { VirtualLock(ptr, alloc_len) } != 0;
        Ok((ptr as *mut u8, alloc_len, locked))
    }

    fn windows_protect(protect: RegionProtect) -> Result<u32, String> {
        match protect {
            RegionProtect::ReadOnly => Ok(PAGE_READONLY),
            RegionProtect::ReadWrite => Ok(PAGE_READWRITE),
            RegionProtect::ExecuteRead => Ok(PAGE_EXECUTE_READ),
            RegionProtect::ExecuteReadWrite => Ok(PAGE_EXECUTE_READWRITE),
            RegionProtect::Mixed => Err("mixed-protection region cannot be cloaked".into()),
        }
    }

    pub fn protect_region(ptr: *mut u8, len: usize, protect: RegionProtect) -> Result<(), String> {
        let prot = windows_protect(protect)?;
        let mut old: u32 = 0;
        if unsafe { VirtualProtect(ptr as *mut c_void, len, prot, &mut old) } == 0 {
            return Err(format!("secret page VirtualProtect: {}", std::io::Error::last_os_error()));
        }
        Ok(())
    }

    pub fn protect_no_access(ptr: *mut u8, len: usize) -> Result<(), String> {
        let mut old: u32 = 0;
        if unsafe { VirtualProtect(ptr as *mut c_void, len, PAGE_NOACCESS, &mut old) } == 0 {
            return Err(format!("secret page VirtualProtect none: {}", std::io::Error::last_os_error()));
        }
        Ok(())
    }

    pub fn protect_rw(ptr: *mut u8, len: usize) -> Result<(), String> {
        let mut old: u32 = 0;
        if unsafe { VirtualProtect(ptr as *mut c_void, len, PAGE_READWRITE, &mut old) } == 0 {
            return Err(format!("secret page VirtualProtect rw: {}", std::io::Error::last_os_error()));
        }
        Ok(())
    }

    pub fn free(ptr: *mut u8, alloc_len: usize, locked: bool) {
        unsafe {
            if locked {
                VirtualUnlock(ptr as *mut c_void, alloc_len);
            }
            VirtualFree(ptr as *mut c_void, 0, MEM_RELEASE);
        }
    }
}

#[cfg(not(any(unix, windows)))]
mod os {
    use super::*;

    pub fn page_size() -> usize {
        4096
    }

    pub fn alloc(_len: usize) -> Result<(*mut u8, usize, bool), String> {
        Err("secret page unsupported on this platform".into())
    }

    pub fn protect_region(_ptr: *mut u8, _len: usize, _protect: RegionProtect) -> Result<(), String> {
        Err("secret page unsupported on this platform".into())
    }

    pub fn protect_no_access(_ptr: *mut u8, _len: usize) -> Result<(), String> {
        Err("secret page unsupported on this platform".into())
    }

    pub fn protect_rw(_ptr: *mut u8, _len: usize) -> Result<(), String> {
        Err("secret page unsupported on this platform".into())
    }

    pub fn free(_ptr: *mut u8, _alloc_len: usize, _locked: bool) {}
}

/// Page-isolated heap buffer for sensitive sleep-mask state.
pub struct SecretPage {
    ptr: *mut u8,
    alloc_len: usize,
    len: usize,
    locked: bool,
    cloaked: bool,
    region_id: u64,
}

// The page owns its allocation exclusively; it is moved between tasks, never
// shared.
unsafe impl Send for SecretPage {}

impl SecretPage {
    pub fn new_zeroed(len: usize, tag: &str) -> Result<Self, String> {
        let (ptr, alloc_len, locked) = os::alloc(len)?;
        let region_id = crate::memledger::register_region(
            ptr as u64,
            alloc_len as u64,
            RegionTier::Secret,
            CloakPolicy::DeepEncrypt,
            RegionProtect::ReadWrite,
            false,
            tag,
        );
        Ok(Self { ptr, alloc_len, len: 0, locked, cloaked: false, region_id })
    }

    pub fn from_slice(data: &[u8], tag: &str) -> Result<Self, String> {
        let mut page = Self::new_zeroed(data.len(), tag)?;
        page.write(data)?;
        Ok(page)
    }

    pub fn write(&mut self, data: &[u8]) -> Result<(), String> {
        if self.cloaked {
            return Err("secret page is cloaked".into());
        }
        if data.len() > self.alloc_len {
            return Err(format!(
                "secret page overflow: {} > {}",
                data.len(),
                self.alloc_len
            ));
        }
        if self.len > 0 {
            unsafe {
                zeroize(std::slice::from_raw_parts_mut(self.ptr, self.len));
            }
        }
        if !data.is_empty() {
            unsafe {
                std::ptr::copy_nonoverlapping(data.as_ptr(), self.ptr, data.len());
            }
        }
        self.len = data.len();
        Ok(())
    }

    pub fn as_slice(&self) -> Result<&[u8], String> {
        if self.cloaked {
            return Err("secret page is cloaked".into());
        }
        Ok(unsafe { std::slice::from_raw_parts(self.ptr, self.len) })
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn capacity(&self) -> usize {
        self.alloc_len
    }

    pub fn is_cloaked(&self) -> bool {
        self.cloaked
    }

    pub fn region_id(&self) -> u64 {
        self.region_id
    }

    pub fn base_addr(&self) -> u64 {
        self.ptr as u64
    }

    pub fn cloak_no_access(&mut self) -> Result<(), String> {
        if self.cloaked || self.alloc_len == 0 {
            return Ok(());
        }
        os::protect_no_access(self.ptr, self.alloc_len)?;
        self.cloaked = true;
        Ok(())
    }

    pub fn uncloak_rw(&mut self) -> Result<(), String> {
        if !self.cloaked {
            return Ok(());
        }
        os::protect_rw(self.ptr, self.alloc_len)?;
        self.cloaked = false;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn tamper_xor(&mut self, idx: usize) {
        if !self.cloaked && idx < self.len {
            unsafe {
                *self.ptr.add(idx) ^= 0xff;
            }
        }
    }
}

impl Drop for SecretPage {
    fn drop(&mut self) {
        if self.cloaked {
            let _ = self.uncloak_rw();
        }
        if !self.ptr.is_null() && self.alloc_len > 0 {
            unsafe {
                zeroize(std::slice::from_raw_parts_mut(self.ptr, self.alloc_len));
            }
            os::free(self.ptr, self.alloc_len, self.locked);
            self.ptr = std::ptr::null_mut();
        }
        if self.region_id != 0 {
            crate::memledger::unregister_region(self.region_id);
            self.region_id = 0;
        }
    }
}

struct CloakedRegion {
    record: RegionRecord,
    nonce: [u8; 24],
    tag: [u8; 16],
}

fn random_nonce() -> Result<[u8; 24], String> {
    let mut nonce = [0u8; 24];
    rand::rngs::OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|e| format!("code cloak: os random: {e}"))?;
    Ok(nonce)
}

fn cipher_for(key: &[u8]) -> Result<XChaCha20Poly1305, String> {
    if key.len() != 32 {
        return Err("code cloak: invalid key length".into());
    }
    Ok(XChaCha20Poly1305::new(Key::from_slice(key)))
}

fn restore_one(cipher: &XChaCha20Poly1305, region: &CloakedRegion) -> Result<(), String> {
    let size = region.record.size as usize;
    let ptr = region.record.base as *mut u8;
    os::protect_region(ptr, size, RegionProtect::ReadWrite)?;
    let mut combined = Vec::with_capacity(size + 16);
    let ct = unsafe { std::slice::from_raw_parts(ptr as *const u8, size) };
    combined.extend_from_slice(ct);
    combined.extend_from_slice(&region.tag);
    let mut plain = cipher
        .decrypt(
            XNonce::from_slice(&region.nonce),
            Payload { msg: &combined, aad: AAD_CODE },
        )
        .map_err(|_| "code cloak: decrypt failed".to_string())?;
    if plain.len() != size {
        zeroize(&mut plain);
        return Err("code cloak: plaintext length mismatch".into());
    }
    unsafe {
        std::ptr::copy_nonoverlapping(plain.as_ptr(), ptr, size);
    }
    zeroize(&mut plain);
    zeroize(&mut combined);
    os::protect_region(ptr, size, region.record.protect)?;
    Ok(())
}

fn restore_cloaked(cipher: &XChaCha20Poly1305, regions: &mut Vec<CloakedRegion>) {
    while let Some(region) = regions.pop() {
        let _ = restore_one(cipher, &region);
    }
}

/// Context holding the ephemeral key and tags for cloaked dormant code
/// regions. Dropping it attempts a best-effort decrypt + protection restore.
pub struct CodeCloak {
    key: Option<ProtectedKey>,
    regions: Vec<CloakedRegion>,
}

impl CodeCloak {
    /// Encrypts every registered CodeModule / DeepEncrypt / non-mixed region
    /// in place. If no such regions currently exist the cloak is empty.
    pub fn cloak_dormant() -> Result<Self, String> {
        let candidates: Vec<RegionRecord> = crate::memledger::snapshot()
            .into_iter()
            .filter(|r| {
                r.tier == RegionTier::CodeModule
                    && r.policy == CloakPolicy::DeepEncrypt
                    && r.parked
                    && r.size > 0
                    && r.protect != RegionProtect::Mixed
            })
            .collect();
        if candidates.is_empty() {
            return Ok(Self { key: None, regions: Vec::new() });
        }
        let mut key = [0u8; 32];
        rand::rngs::OsRng
            .try_fill_bytes(&mut key)
            .map_err(|e| format!("code cloak: os random: {e}"))?;
        let cipher = cipher_for(&key)?;
        let page = os::page_size();
        let mut regions: Vec<CloakedRegion> = Vec::new();
        for record in candidates {
            if record.base % page as u64 != 0 {
                restore_cloaked(&cipher, &mut regions);
                zeroize(&mut key);
                return Err(format!("code cloak: region 0x{:x} is not page aligned", record.base));
            }
            let size = record.size as usize;
            let record_base = record.base;
            let ptr = record_base as *mut u8;
            let nonce = match random_nonce() {
                Ok(n) => n,
                Err(e) => {
                    restore_cloaked(&cipher, &mut regions);
                    zeroize(&mut key);
                    return Err(e);
                }
            };
            let res = (|| -> Result<CloakedRegion, String> {
                os::protect_region(ptr, size, RegionProtect::ReadWrite)?;
                let mut plain = unsafe { std::slice::from_raw_parts(ptr as *const u8, size) }.to_vec();
                let ct_res = cipher.encrypt(
                    XNonce::from_slice(&nonce),
                    Payload { msg: &plain, aad: AAD_CODE },
                );
                let ct = match ct_res {
                    Ok(c) => c,
                    Err(_) => {
                        zeroize(&mut plain);
                        let _ = os::protect_region(ptr, size, record.protect);
                        return Err("code cloak: encrypt failed".into());
                    }
                };
                if ct.len() != size + 16 {
                    zeroize(&mut plain);
                    let _ = os::protect_region(ptr, size, record.protect);
                    return Err("code cloak: ciphertext length mismatch".into());
                }
                unsafe {
                    std::ptr::copy_nonoverlapping(ct.as_ptr(), ptr, size);
                }
                let mut tag = [0u8; 16];
                tag.copy_from_slice(&ct[size..]);
                if let Err(e) = os::protect_region(ptr, size, record.protect) {
                    // Restore plaintext before returning on protection failure.
                    unsafe {
                        std::ptr::copy_nonoverlapping(plain.as_ptr(), ptr, size);
                    }
                    zeroize(&mut plain);
                    let _ = os::protect_region(ptr, size, record.protect);
                    return Err(e);
                }
                zeroize(&mut plain);
                let mut ct = ct;
                zeroize(&mut ct);
                Ok(CloakedRegion { record, nonce, tag })
            })();
            match res {
                Ok(r) => regions.push(r),
                Err(e) => {
                    restore_cloaked(&cipher, &mut regions);
                    zeroize(&mut key);
                    return Err(format!("code cloak region 0x{:x}: {e}", record_base));
                }
            }
        }
        let pkey = protect_key(key.to_vec());
        zeroize(&mut key);
        Ok(Self { key: Some(pkey), regions })
    }

    pub fn region_count(&self) -> usize {
        self.regions.len()
    }

    pub fn is_cloaked(&self) -> bool {
        !self.regions.is_empty()
    }

    /// Decrypts and restores every cloaked region. Returns the first error
    /// after attempting all regions.
    pub fn restore_all(&mut self) -> Result<(), String> {
        let Some(pk) = self.key.as_ref() else {
            return Ok(());
        };
        let cipher = cipher_for(pk.bytes())?;
        let regions = std::mem::take(&mut self.regions);
        let mut first_err: Option<String> = None;
        for region in regions.into_iter().rev() {
            if let Err(e) = restore_one(&cipher, &region) {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => {
                self.key = None;
                Ok(())
            }
        }
    }
}

impl Drop for CodeCloak {
    fn drop(&mut self) {
        let _ = self.restore_all();
    }
}
