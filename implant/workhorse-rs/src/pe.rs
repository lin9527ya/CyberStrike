//! In-memory x86-64 Windows PE (BOF-PE) loader ported from internal/bofpe.
//! Rebases a PE32+ DLL, resolves its import table, applies per-page W^X
//! protections and invokes an exported entry point with the Windows x64
//! calling convention. Forwarded exports, RWX pages and non-DLL images are
//! rejected; TLS callbacks/DllMain are not invoked.

pub const MAX_IMAGE_BYTES: usize = 16 << 20;
pub const DEFAULT_ENTRY: &str = "go";

#[derive(Debug, Clone, Default)]
pub struct LoadStats {
    pub entry: String,
    pub return_value: u64,
    pub image_base: u64,
    pub image_size: u64,
    pub relocations: u32,
    pub imports: u32,
}

#[cfg(all(windows, target_arch = "x86_64"))]
mod win {
    use super::{LoadStats, DEFAULT_ENTRY, MAX_IMAGE_BYTES};
    use std::collections::HashMap;
    use std::ffi::c_void;
    use std::sync::{Mutex, OnceLock};

    type Handle = *mut c_void;

    #[link(name = "kernel32")]
    extern "system" {
        fn VirtualAlloc(addr: *mut c_void, size: usize, alloc_type: u32, protect: u32) -> *mut c_void;
        fn VirtualFree(addr: *mut c_void, size: usize, free_type: u32) -> i32;
        fn VirtualProtect(addr: *mut c_void, size: usize, new_protect: u32, old: *mut u32) -> i32;
        fn LoadLibraryA(name: *const u8) -> Handle;
        fn GetProcAddress(module: Handle, name: *const u8) -> *mut c_void;
        fn FlushInstructionCache(process: Handle, base: *const c_void, size: usize) -> i32;
        fn GetCurrentProcess() -> Handle;
    }

    const PE_MACHINE_AMD64: u16 = 0x8664;
    const PE32_PLUS_MAGIC: u16 = 0x20b;
    const PE_FILE_DLL: u16 = 0x2000;
    const DIR_EXPORT: usize = 0;
    const DIR_IMPORT: usize = 1;
    const DIR_BASE_RELOC: usize = 5;
    const SECTION_HEADER_SIZE: usize = 40;
    const IMPORT_DESC_SIZE: usize = 20;
    const RELOC_BLOCK_HEADER: u32 = 8;
    const RELOC_DIR64: u16 = 10;
    const SCN_MEM_EXECUTE: u32 = 0x2000_0000;
    const SCN_MEM_WRITE: u32 = 0x8000_0000;
    const PAGE_SIZE: usize = 0x1000;
    const MEM_COMMIT_RESERVE: u32 = 0x3000;
    const MEM_RELEASE: u32 = 0x8000;
    const PAGE_READONLY: u32 = 0x02;
    const PAGE_READWRITE: u32 = 0x04;
    const PAGE_EXECUTE_READ: u32 = 0x20;

    fn le16(b: &[u8]) -> u16 {
        u16::from_le_bytes([b[0], b[1]])
    }
    fn le32(b: &[u8]) -> u32 {
        u32::from_le_bytes([b[0], b[1], b[2], b[3]])
    }
    fn le64(b: &[u8]) -> u64 {
        u64::from_le_bytes(b[0..8].try_into().unwrap())
    }

    #[derive(Clone)]
    struct Section {
        name: String,
        virtual_size: u32,
        virtual_addr: u32,
        size_raw: u32,
        ptr_raw: u32,
        characteristics: u32,
    }

    fn read_cstring(mem: &[u8], rva: u32, max_len: usize) -> Result<String, String> {
        if rva == 0 || rva as usize >= mem.len() {
            return Err(format!("rva 0x{rva:x} out of bounds"));
        }
        let start = rva as usize;
        let limit = (start + max_len).min(mem.len());
        if let Some(pos) = mem[start..limit].iter().position(|b| *b == 0) {
            return Ok(String::from_utf8_lossy(&mem[start..start + pos]).to_string());
        }
        Err(format!("unterminated string at rva 0x{rva:x}"))
    }

    fn read_directory(mem: &[u8], opt_off: usize, num_rva_sizes: u32, index: usize) -> (u32, u32) {
        if index >= num_rva_sizes as usize {
            return (0, 0);
        }
        let off = opt_off + 112 + index * 8;
        if off + 8 > mem.len() {
            return (0, 0);
        }
        (le32(&mem[off..off + 4]), le32(&mem[off + 4..off + 8]))
    }

    struct Headers {
        sections: Vec<Section>,
        image_base: u64,
        size_of_image: u32,
        size_of_headers: u32,
        opt_off: usize,
        num_rva_sizes: u32,
    }

    fn validate_headers(image: &[u8]) -> Result<Headers, String> {
        if image.len() < 64 || image[0] != b'M' || image[1] != b'Z' {
            return Err("bofpe: not a PE image (missing MZ header)".into());
        }
        let pe_off = le32(&image[0x3c..0x40]) as usize;
        if pe_off < 0x40
            || pe_off + 24 > image.len()
            || &image[pe_off..pe_off + 4] != b"PE\x00\x00"
        {
            return Err("bofpe: invalid PE signature or truncated header".into());
        }
        let coff = pe_off + 4;
        let machine = le16(&image[coff..coff + 2]);
        if machine != PE_MACHINE_AMD64 {
            return Err(format!("bofpe: unsupported machine 0x{machine:x} (need amd64)"));
        }
        let num_sections = le16(&image[coff + 2..coff + 4]) as usize;
        if num_sections == 0 || num_sections > 96 {
            return Err(format!("bofpe: invalid section count {num_sections}"));
        }
        let opt_size = le16(&image[coff + 16..coff + 18]) as usize;
        let characteristics = le16(&image[coff + 18..coff + 20]);
        if characteristics & PE_FILE_DLL == 0 {
            return Err("bofpe: image is not a DLL (IMAGE_FILE_DLL not set)".into());
        }
        let opt_off = coff + 20;
        if opt_size < 112 || opt_off + opt_size > image.len() {
            return Err("bofpe: optional header truncated".into());
        }
        if le16(&image[opt_off..opt_off + 2]) != PE32_PLUS_MAGIC {
            return Err("bofpe: optional header is not PE32+".into());
        }
        let image_base = le64(&image[opt_off + 24..opt_off + 32]);
        let section_alignment = le32(&image[opt_off + 32..opt_off + 36]);
        if section_alignment < PAGE_SIZE as u32
            || section_alignment & (section_alignment - 1) != 0
        {
            return Err(format!(
                "bofpe: unsupported section alignment 0x{section_alignment:x}"
            ));
        }
        let size_of_image = le32(&image[opt_off + 56..opt_off + 60]);
        let size_of_headers = le32(&image[opt_off + 60..opt_off + 64]);
        if size_of_image == 0 || size_of_image as usize > MAX_IMAGE_BYTES {
            return Err(format!("bofpe: invalid size of image {size_of_image}"));
        }
        if size_of_headers == 0
            || size_of_headers > size_of_image
            || size_of_headers as usize > image.len()
        {
            return Err(format!("bofpe: invalid size of headers {size_of_headers}"));
        }
        let num_rva_sizes = le32(&image[opt_off + 108..opt_off + 112]);
        if num_rva_sizes > 64 {
            return Err(format!(
                "bofpe: implausible data directory count {num_rva_sizes}"
            ));
        }
        let sec_off = opt_off + opt_size;
        if sec_off + num_sections * SECTION_HEADER_SIZE > image.len() {
            return Err("bofpe: section table out of bounds".into());
        }
        let mut sections = Vec::with_capacity(num_sections);
        for i in 0..num_sections {
            let raw = &image[sec_off + i * SECTION_HEADER_SIZE..sec_off + (i + 1) * SECTION_HEADER_SIZE];
            let name_end = raw[0..8].iter().position(|b| *b == 0).unwrap_or(8);
            let sh = Section {
                name: String::from_utf8_lossy(&raw[..name_end]).to_string(),
                virtual_size: le32(&raw[8..12]),
                virtual_addr: le32(&raw[12..16]),
                size_raw: le32(&raw[16..20]),
                ptr_raw: le32(&raw[20..24]),
                characteristics: le32(&raw[36..40]),
            };
            if sh.size_raw > 0
                && sh.ptr_raw as u64 + sh.size_raw as u64 > image.len() as u64
            {
                return Err(format!("bofpe: section {:?} raw data out of bounds", sh.name));
            }
            let extent = if sh.virtual_size != 0 { sh.virtual_size } else { sh.size_raw };
            if sh.virtual_addr as u64 + extent as u64 > size_of_image as u64 {
                return Err(format!("bofpe: section {:?} exceeds image size", sh.name));
            }
            sections.push(sh);
        }
        Ok(Headers { sections, image_base, size_of_image, size_of_headers, opt_off, num_rva_sizes })
    }

    fn dll_cache() -> &'static Mutex<HashMap<String, usize>> {
        static CACHE: OnceLock<Mutex<HashMap<String, usize>>> = OnceLock::new();
        CACHE.get_or_init(|| Mutex::new(HashMap::new()))
    }

    fn load_dll_cached(name: &str) -> Result<Handle, String> {
        let mut cache = dll_cache().lock().unwrap();
        if let Some(h) = cache.get(name) {
            return Ok(*h as Handle);
        }
        let mut c = name.as_bytes().to_vec();
        c.push(0);
        let h = unsafe { LoadLibraryA(c.as_ptr()) };
        if h.is_null() {
            return Err(format!(
                "bofpe: load import DLL {name:?}: {}",
                std::io::Error::last_os_error()
            ));
        }
        cache.insert(name.to_string(), h as usize);
        Ok(h)
    }

    fn find_proc(dll: Handle, name: &str) -> Result<usize, String> {
        let mut c = name.as_bytes().to_vec();
        c.push(0);
        let p = unsafe { GetProcAddress(dll, c.as_ptr()) };
        if p.is_null() {
            return Err(format!(
                "bofpe: proc {name:?}: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(p as usize)
    }

    fn find_proc_ordinal(dll: Handle, ordinal: u16) -> Result<usize, String> {
        let p = unsafe { GetProcAddress(dll, ordinal as usize as *const u8) };
        if p.is_null() {
            return Err(format!(
                "bofpe: ordinal {ordinal}: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(p as usize)
    }

    fn resolve_imports(
        _base: usize,
        mem: &mut [u8],
        opt_off: usize,
        num_rva_sizes: u32,
        size_of_image: u32,
    ) -> Result<u32, String> {
        let (rva, dir_size) = read_directory(mem, opt_off, num_rva_sizes, DIR_IMPORT);
        if rva == 0 {
            return Ok(0);
        }
        let img = size_of_image as usize;
        if dir_size > 0 && rva as usize + dir_size as usize > img {
            return Err("bofpe: import directory out of bounds".into());
        }
        if rva as usize >= img {
            return Err("bofpe: import directory RVA out of bounds".into());
        }
        let mut count: u32 = 0;
        for i in 0..256usize {
            let off = rva as usize + i * IMPORT_DESC_SIZE;
            if off + IMPORT_DESC_SIZE > img {
                return Err("bofpe: unterminated import directory".into());
            }
            let oft = le32(&mem[off..off + 4]);
            let name_rva = le32(&mem[off + 12..off + 16]);
            let ft = le32(&mem[off + 16..off + 20]);
            if oft == 0 && name_rva == 0 && ft == 0 {
                return Ok(count);
            }
            if name_rva == 0 || ft == 0 {
                return Err("bofpe: malformed import descriptor".into());
            }
            let dll_name = read_cstring(mem, name_rva, 256)
                .map_err(|e| format!("bofpe: import DLL name: {e}"))?;
            if dll_name.is_empty() {
                return Err("bofpe: import DLL name: empty".into());
            }
            let dll = load_dll_cached(&dll_name)?;
            let thunk_rva = if oft != 0 { oft } else { ft };
            let mut terminated = false;
            for j in 0..8192usize {
                let thunk_off = thunk_rva as usize + j * 8;
                if thunk_off + 8 > img {
                    return Err("bofpe: import thunk out of bounds".into());
                }
                let entry = le64(&mem[thunk_off..thunk_off + 8]);
                if entry == 0 {
                    terminated = true;
                    break;
                }
                let addr: usize = if entry & (1 << 63) != 0 {
                    find_proc_ordinal(dll, (entry & 0xffff) as u16)
                        .map_err(|e| format!("bofpe: import {dll_name} {e}"))?
                } else {
                    let er = entry as u32;
                    if er as usize > img || er as usize + 2 >= img {
                        return Err("bofpe: import name out of bounds".into());
                    }
                    let name = read_cstring(mem, er + 2, 512)
                        .map_err(|e| format!("bofpe: import {dll_name} name: {e}"))?;
                    if name.is_empty() {
                        return Err(format!("bofpe: import {dll_name} name: empty"));
                    }
                    find_proc(dll, &name).map_err(|e| format!("bofpe: import {dll_name}!{name}: {e}"))?
                };
                let iat_off = ft as usize + j * 8;
                if iat_off + 8 > img {
                    return Err("bofpe: IAT entry out of bounds".into());
                }
                mem[iat_off..iat_off + 8].copy_from_slice(&(addr as u64).to_le_bytes());
                count += 1;
            }
            if !terminated {
                return Err("bofpe: import thunk table is not zero-terminated".into());
            }
        }
        Err("bofpe: import directory not terminated".into())
    }

    fn protect_sections(
        base: usize,
        sections: &[Section],
        size_of_headers: u32,
        total: usize,
    ) -> Result<(), String> {
        let pages = (total + PAGE_SIZE - 1) / PAGE_SIZE;
        if pages == 0 {
            return Err("bofpe: empty image".into());
        }
        let mut flags = vec![1u8; pages];
        let header_pages = (size_of_headers as usize + PAGE_SIZE - 1) / PAGE_SIZE;
        for p in 0..header_pages.min(pages) {
            flags[p] = 1;
        }
        for sh in sections {
            let extent = if sh.virtual_size != 0 { sh.virtual_size } else { sh.size_raw };
            if extent == 0 {
                continue;
            }
            let mut f = 1u8;
            if sh.characteristics & SCN_MEM_WRITE != 0 {
                f |= 2;
            }
            if sh.characteristics & SCN_MEM_EXECUTE != 0 {
                f |= 4;
            }
            let start = sh.virtual_addr as usize / PAGE_SIZE;
            let end = ((sh.virtual_addr as usize + extent as usize + PAGE_SIZE - 1) / PAGE_SIZE).min(pages);
            for p in start..end {
                flags[p] |= f;
            }
        }
        for (p, f) in flags.iter().enumerate() {
            if f & 2 != 0 && f & 4 != 0 {
                return Err(format!(
                    "bofpe: page {p} requires writable+executable protection (RWX rejected)"
                ));
            }
        }
        let page_protect = |f: u8| -> u32 {
            if f & 4 != 0 {
                PAGE_EXECUTE_READ
            } else if f & 2 != 0 {
                PAGE_READWRITE
            } else {
                PAGE_READONLY
            }
        };
        let mut p = 0usize;
        while p < pages {
            let prot = page_protect(flags[p]);
            let mut q = p + 1;
            while q < pages && page_protect(flags[q]) == prot {
                q += 1;
            }
            let span = (q - p) * PAGE_SIZE;
            let mut old: u32 = 0;
            if unsafe {
                VirtualProtect((base + p * PAGE_SIZE) as *mut c_void, span, prot, &mut old)
            } == 0
            {
                return Err(format!(
                    "bofpe: VirtualProtect pages {p}..{}: {}",
                    q - 1,
                    std::io::Error::last_os_error()
                ));
            }
            crate::drip::maybe_pause();
            p = q;
        }
        unsafe {
            FlushInstructionCache(GetCurrentProcess(), base as *const c_void, total);
        }
        Ok(())
    }

    pub struct Module {
        base: usize,
        size: usize,
        opt_off: usize,
        num_rva_sizes: u32,
        stats: LoadStats,
        region_id: u64,
        closed: bool,
    }

    pub fn load(image: &[u8]) -> Result<Module, String> {
        if image.is_empty() || image.len() > MAX_IMAGE_BYTES {
            return Err(format!(
                "bofpe: image size {} outside 1..{MAX_IMAGE_BYTES}",
                image.len()
            ));
        }
        let hdrs = validate_headers(image)?;
        let size = hdrs.size_of_image as usize;
        let base_ptr = unsafe {
            VirtualAlloc(std::ptr::null_mut(), size, MEM_COMMIT_RESERVE, PAGE_READWRITE)
        };
        if base_ptr.is_null() {
            return Err(format!("bofpe: VirtualAlloc: {}", std::io::Error::last_os_error()));
        }
        let base = base_ptr as usize;
        let region_id = crate::memledger::register_region(
            base as u64,
            size as u64,
            crate::memledger::RegionTier::CodeModule,
            crate::memledger::CloakPolicy::DeepEncrypt,
            crate::memledger::RegionProtect::Mixed,
            false,
            "bof_pe",
        );
        let cleanup = move |base: usize| {
            crate::memledger::unregister_region(region_id);
            unsafe {
                VirtualFree(base as *mut c_void, 0, MEM_RELEASE);
            }
        };
        let mem = unsafe { std::slice::from_raw_parts_mut(base as *mut u8, size) };
        let hdr_len = hdrs.size_of_headers as usize;
        if let Err(e) = crate::drip::copy_with_global_drip(&mut mem[..hdr_len], &image[..hdr_len]) {
            cleanup(base);
            return Err(format!("bofpe: copy headers: {e}"));
        }
        for sh in &hdrs.sections {
            let mut n = sh.size_raw;
            if sh.virtual_size != 0 && n > sh.virtual_size {
                n = sh.virtual_size;
            }
            if n == 0 {
                continue;
            }
            let start = sh.virtual_addr as usize;
            let n = n as usize;
            let src_off = sh.ptr_raw as usize;
            if let Err(e) = crate::drip::copy_with_global_drip(
                &mut mem[start..start + n],
                &image[src_off..src_off + n],
            ) {
                cleanup(base);
                return Err(format!("bofpe: copy section {:?}: {e}", sh.name));
            }
        }
        let mut reloc_count: u32 = 0;
        let delta = (base as i64).wrapping_sub(hdrs.image_base as i64);
        if delta != 0 {
            let (rva, dir_size) = read_directory(mem, hdrs.opt_off, hdrs.num_rva_sizes, DIR_BASE_RELOC);
            if rva == 0 || dir_size == 0 {
                cleanup(base);
                return Err("bofpe: image has no base relocations and cannot be rebased".into());
            }
            if rva as u64 + dir_size as u64 > size as u64 {
                cleanup(base);
                return Err("bofpe: relocation directory out of bounds".into());
            }
            let mut pos: u32 = 0;
            while pos + RELOC_BLOCK_HEADER <= dir_size {
                let block = rva as usize + pos as usize;
                let page_rva = le32(&mem[block..block + 4]);
                let block_size = le32(&mem[block + 4..block + 8]);
                if block_size < RELOC_BLOCK_HEADER
                    || block_size > dir_size - pos
                    || block_size % 2 != 0
                {
                    cleanup(base);
                    return Err(format!("bofpe: invalid relocation block size {block_size}"));
                }
                let entries = (block_size - RELOC_BLOCK_HEADER) / 2;
                for j in 0..entries {
                    let off = block + 8 + (j as usize) * 2;
                    let entry = le16(&mem[off..off + 2]);
                    let typ = entry >> 12;
                    if typ == 0 {
                        continue;
                    }
                    if typ != RELOC_DIR64 {
                        cleanup(base);
                        return Err(format!("bofpe: unsupported relocation type {typ}"));
                    }
                    let target = page_rva as usize + (entry & 0x0fff) as usize;
                    if target + 8 > size {
                        cleanup(base);
                        return Err("bofpe: relocation target out of bounds".into());
                    }
                    let old = le64(&mem[target..target + 8]);
                    let new = old.wrapping_add(delta as u64);
                    mem[target..target + 8].copy_from_slice(&new.to_le_bytes());
                    reloc_count += 1;
                }
                pos += block_size;
            }
        }
        let import_count = match resolve_imports(base, mem, hdrs.opt_off, hdrs.num_rva_sizes, hdrs.size_of_image) {
            Ok(c) => c,
            Err(e) => {
                cleanup(base);
                return Err(e);
            }
        };
        if let Err(e) = protect_sections(base, &hdrs.sections, hdrs.size_of_headers, size) {
            cleanup(base);
            return Err(e);
        }
        Ok(Module {
            base,
            size,
            opt_off: hdrs.opt_off,
            num_rva_sizes: hdrs.num_rva_sizes,
            stats: LoadStats {
                entry: String::new(),
                return_value: 0,
                image_base: base as u64,
                image_size: size as u64,
                relocations: reloc_count,
                imports: import_count,
            },
            region_id,
            closed: false,
        })
    }

    impl Module {
        pub fn entry(&self, name: &str) -> Result<usize, String> {
            if self.closed || self.base == 0 {
                return Err("bofpe: module is closed".into());
            }
            let name = if name.is_empty() { DEFAULT_ENTRY } else { name };
            let mem = unsafe { std::slice::from_raw_parts(self.base as *const u8, self.size) };
            let (rva, dir_size) = read_directory(mem, self.opt_off, self.num_rva_sizes, DIR_EXPORT);
            if rva == 0 || dir_size == 0 {
                return Err("bofpe: image has no export directory".into());
            }
            let base_dir = rva as usize;
            if base_dir + 40 > mem.len() || base_dir + dir_size as usize > mem.len() {
                return Err("bofpe: export directory out of bounds".into());
            }
            let num_funcs = le32(&mem[base_dir + 20..base_dir + 24]);
            let num_names = le32(&mem[base_dir + 24..base_dir + 28]);
            let addr_funcs = le32(&mem[base_dir + 28..base_dir + 32]);
            let addr_names = le32(&mem[base_dir + 32..base_dir + 36]);
            let addr_ords = le32(&mem[base_dir + 36..base_dir + 40]);
            if num_funcs > 65536 || num_names > 65536 {
                return Err("bofpe: implausible export table size".into());
            }
            for i in 0..num_names as usize {
                let name_entry = addr_names as usize + i * 4;
                if name_entry + 4 > mem.len() {
                    return Err("bofpe: export name table out of bounds".into());
                }
                let name_rva = le32(&mem[name_entry..name_entry + 4]);
                let export_name =
                    read_cstring(mem, name_rva, 512).map_err(|e| format!("bofpe: export name: {e}"))?;
                if export_name != name {
                    continue;
                }
                let ord_off = addr_ords as usize + i * 2;
                if ord_off + 2 > mem.len() {
                    return Err("bofpe: export ordinal table out of bounds".into());
                }
                let ord = le16(&mem[ord_off..ord_off + 2]) as usize;
                if ord >= num_funcs as usize {
                    return Err("bofpe: export ordinal out of range".into());
                }
                let func_off = addr_funcs as usize + ord * 4;
                if func_off + 4 > mem.len() {
                    return Err("bofpe: export function table out of bounds".into());
                }
                let func_rva = le32(&mem[func_off..func_off + 4]);
                if func_rva == 0 {
                    return Err(format!("bofpe: export {name:?} has no code address"));
                }
                if func_rva as usize >= base_dir && (func_rva as usize) < base_dir + dir_size as usize {
                    return Err(format!("bofpe: forwarded export {name:?} is not supported"));
                }
                if func_rva as usize >= mem.len() {
                    return Err(format!("bofpe: export {name:?} address out of bounds"));
                }
                return Ok(self.base + func_rva as usize);
            }
            Err(format!("bofpe: export {name:?} not found"))
        }

        pub fn call(&mut self, entry: &str, args: &[u8]) -> Result<LoadStats, String> {
            let entry_name = if entry.trim().is_empty() { DEFAULT_ENTRY } else { entry.trim() };
            let fn_addr = self.entry(entry_name)?;
            let mut arg_bytes = args.to_vec();
            arg_bytes.push(0);
            let f: extern "system" fn(u64, u64) -> u64 = unsafe { std::mem::transmute(fn_addr) };
            let ret = f(arg_bytes.as_ptr() as u64, args.len() as u64);
            let mut stats = self.stats.clone();
            stats.entry = entry_name.to_string();
            stats.return_value = ret;
            Ok(stats)
        }

        pub fn close(&mut self) {
            if self.closed {
                return;
            }
            self.closed = true;
            if self.base == 0 || self.size == 0 {
                return;
            }
            let mut old: u32 = 0;
            unsafe {
                VirtualProtect(self.base as *mut c_void, self.size, PAGE_READWRITE, &mut old);
                std::ptr::write_bytes(self.base as *mut u8, 0, self.size);
                FlushInstructionCache(GetCurrentProcess(), self.base as *const c_void, self.size);
                VirtualFree(self.base as *mut c_void, 0, MEM_RELEASE);
            }
            if self.region_id != 0 {
                crate::memledger::unregister_region(self.region_id);
                self.region_id = 0;
            }
            self.base = 0;
        }
    }

    impl Drop for Module {
        fn drop(&mut self) {
            self.close();
        }
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
#[allow(unused_imports)]
pub use win::{load, Module};

#[cfg(not(all(windows, target_arch = "x86_64")))]
pub struct Module;

#[cfg(not(all(windows, target_arch = "x86_64")))]
pub fn load(_image: &[u8]) -> Result<Module, String> {
    Err("bofpe: in-memory PE loading is only supported on windows/amd64".into())
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
impl Module {
    pub fn call(&mut self, _entry: &str, _args: &[u8]) -> Result<LoadStats, String> {
        Err("bofpe: in-memory PE loading is only supported on windows/amd64".into())
    }
    pub fn close(&mut self) {}
}
