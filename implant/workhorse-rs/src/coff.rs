//! Minimal x86-64 COFF (BOF) loader ported from internal/coffload. Windows
//! maps sections with VirtualAlloc and resolves external symbols via a
//! caller-supplied resolver plus `DLL$Proc` system imports; Linux maps
//! anonymous memory with no resolver (matching Go's linux loader).

const FILE_HEADER_SIZE: usize = 20;
const SECTION_HEADER_SIZE: usize = 40;
const SYMBOL_SIZE: usize = 18;
const RELOC_SIZE: usize = 10;
const MACHINE_AMD64: u16 = 0x8664;
const REL_ADDR64: u16 = 1;
const REL_ADDR32: u16 = 2;
const REL_ADDR32NB: u16 = 3;
const REL_REL32: u16 = 4;
const REL_REL325: u16 = 9;
const SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const SCN_MEM_WRITE: u32 = 0x8000_0000;

fn le16(b: &[u8]) -> u16 {
    u16::from_le_bytes([b[0], b[1]])
}
fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn parse_coff_name(raw: &[u8], strtab: Option<&[u8]>) -> String {
    if let Some(st) = strtab {
        if raw.len() >= 8 && le32(&raw[0..4]) == 0 {
            let off = le32(&raw[4..8]) as usize;
            if off >= 4 && off < st.len() {
                let mut end = off;
                while end < st.len() && st[end] != 0 {
                    end += 1;
                }
                return String::from_utf8_lossy(&st[off..end]).to_string();
            }
            return String::new();
        }
    }
    let end = raw.iter().position(|b| *b == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end]).to_string()
}

fn section_alignment(characteristics: u32) -> u32 {
    let bits = (characteristics >> 20) & 0xF;
    if (1..=14).contains(&bits) {
        1 << (bits - 1)
    } else {
        16
    }
}

struct Section {
    name: String,
    virtual_size: u32,
    size_raw: u32,
    ptr_raw: u32,
    ptr_reloc: u32,
    num_reloc: u16,
    characteristics: u32,
    offset: u32,
}

struct SymbolInfo {
    name: String,
    value: u32,
    section: i16,
}

fn parse_sections_and_symbols(
    data: &[u8],
    min_align: u32,
) -> Result<(Vec<Section>, Vec<SymbolInfo>, std::collections::HashMap<usize, usize>, usize), String> {
    if data.len() < FILE_HEADER_SIZE {
        return Err("coffload: file too short".into());
    }
    let machine = le16(&data[0..2]);
    if machine != MACHINE_AMD64 {
        return Err(format!("coffload: unsupported machine 0x{machine:x}"));
    }
    let num_sections = le16(&data[2..4]) as usize;
    let ptr_sym = le32(&data[8..12]) as usize;
    let num_sym = le32(&data[12..16]) as usize;
    let size_opt = le16(&data[16..18]) as usize;
    if num_sections == 0 {
        return Err("coffload: no sections".into());
    }
    let sec_table = FILE_HEADER_SIZE + size_opt;
    if sec_table + num_sections * SECTION_HEADER_SIZE > data.len() {
        return Err("coffload: section table out of bounds".into());
    }
    let mut sections: Vec<Section> = Vec::with_capacity(num_sections);
    for i in 0..num_sections {
        let raw = &data[sec_table + i * SECTION_HEADER_SIZE..sec_table + (i + 1) * SECTION_HEADER_SIZE];
        let sh = Section {
            name: parse_coff_name(&raw[0..8], None),
            virtual_size: le32(&raw[8..12]),
            size_raw: le32(&raw[16..20]),
            ptr_raw: le32(&raw[20..24]),
            ptr_reloc: le32(&raw[24..28]),
            num_reloc: le16(&raw[32..34]),
            characteristics: le32(&raw[36..40]),
            offset: 0,
        };
        if sh.size_raw > 0 && sh.ptr_raw as usize + sh.size_raw as usize > data.len() {
            return Err(format!("coffload: section {:?} raw data out of bounds", sh.name));
        }
        if sh.num_reloc > 0
            && sh.ptr_reloc as usize + sh.num_reloc as usize * RELOC_SIZE > data.len()
        {
            return Err(format!("coffload: section {:?} relocations out of bounds", sh.name));
        }
        sections.push(sh);
    }

    // Section layout: alignment is at least the loader page alignment on
    // Windows (and 16 bytes on Linux), matching Go's two loaders.
    let mut cursor: u32 = 0;
    for sh in sections.iter_mut() {
        let mut align = section_alignment(sh.characteristics);
        if min_align > 0 && align < min_align {
            align = min_align;
        }
        if align > 1 {
            let masked = cursor.wrapping_add(align - 1) & !(align - 1);
            if masked < cursor {
                return Err("coffload: section layout overflow".into());
            }
            cursor = masked;
        }
        sh.offset = cursor;
        let size = sh.size_raw.max(sh.virtual_size);
        cursor = cursor.wrapping_add(size);
    }
    if cursor == 0 {
        return Err("coffload: empty object".into());
    }

    if ptr_sym == 0
        || num_sym == 0
        || ptr_sym
            .checked_add(num_sym * SYMBOL_SIZE)
            .map(|v| v > data.len())
            .unwrap_or(true)
    {
        return Err("coffload: symbol table out of bounds".into());
    }
    let strtab_start = ptr_sym + num_sym * SYMBOL_SIZE;
    let strtab: Option<&[u8]> = if strtab_start + 4 <= data.len() {
        let size = le32(&data[strtab_start..strtab_start + 4]) as usize;
        if size >= 4 && strtab_start + size <= data.len() {
            Some(&data[strtab_start..strtab_start + size])
        } else {
            None
        }
    } else {
        None
    };
    let mut syms: Vec<SymbolInfo> = Vec::new();
    let mut by_index: std::collections::HashMap<usize, usize> = std::collections::HashMap::new();
    let mut i = 0usize;
    while i < num_sym {
        let raw = &data[ptr_sym + i * SYMBOL_SIZE..ptr_sym + (i + 1) * SYMBOL_SIZE];
        syms.push(SymbolInfo {
            name: parse_coff_name(&raw[0..8], strtab),
            value: le32(&raw[8..12]),
            section: le16(&raw[12..14]) as i16,
        });
        by_index.insert(i, syms.len() - 1);
        let aux = raw[17] as usize;
        if i + 1 + aux > num_sym {
            return Err("coffload: malformed auxiliary symbol count".into());
        }
        i += 1 + aux;
    }
    Ok((sections, syms, by_index, cursor as usize))
}

fn relocate(
    mem: &mut [u8],
    data: &[u8],
    base: usize,
    sections: &[Section],
    syms: &[SymbolInfo],
    by_index: &std::collections::HashMap<usize, usize>,
    linux_relocs: bool,
    mut symbol_addr: impl FnMut(&SymbolInfo) -> Result<usize, String>,
) -> Result<(), String> {
    for sh in sections {
        for r in 0..sh.num_reloc as usize {
            let ro = sh.ptr_reloc as usize + r * RELOC_SIZE;
            let va = le32(&data[ro..ro + 4]) as usize;
            let sym_index = le32(&data[ro + 4..ro + 8]) as usize;
            let rel_type = le16(&data[ro + 8..ro + 10]);
            let si = *by_index
                .get(&sym_index)
                .ok_or_else(|| format!("coffload: unknown symbol index {sym_index}"))?;
            let target = symbol_addr(&syms[si])?;
            let patch = sh.offset as usize + va;
            if patch + 8 > mem.len() {
                return Err(format!(
                    "coffload: relocation patch out of bounds in {:?}",
                    sh.name
                ));
            }
            match rel_type {
                REL_ADDR64 => {
                    let addend = u64::from_le_bytes(mem[patch..patch + 8].try_into().unwrap());
                    let v = (target as u64).wrapping_add(addend);
                    mem[patch..patch + 8].copy_from_slice(&v.to_le_bytes());
                }
                REL_ADDR32 => {
                    let addend = u32::from_le_bytes(mem[patch..patch + 4].try_into().unwrap()) as u64;
                    let v = (target as u64).wrapping_add(addend) as u32;
                    mem[patch..patch + 4].copy_from_slice(&v.to_le_bytes());
                }
                REL_ADDR32NB if linux_relocs => {
                    let addend = u32::from_le_bytes(mem[patch..patch + 4].try_into().unwrap()) as u64;
                    if target < base {
                        return Err("coffload: ADDR32NB target below module base".into());
                    }
                    let rva = (target - base) as u64 + addend;
                    mem[patch..patch + 4].copy_from_slice(&(rva as u32).to_le_bytes());
                }
                t if (REL_REL32..=REL_REL325).contains(&t) => {
                    let addend = i32::from_le_bytes(mem[patch..patch + 4].try_into().unwrap()) as i64;
                    let p = (base + patch) as i64;
                    let disp = (target as i64).wrapping_add(addend) - p - t as i64;
                    mem[patch..patch + 4].copy_from_slice(&(disp as i32).to_le_bytes());
                }
                other => {
                    return Err(format!(
                        "coffload: unsupported relocation type {other}"
                    ))
                }
            }
        }
    }
    Ok(())
}

fn symbol_offset(
    sym: &SymbolInfo,
    base: usize,
    sections: &[Section],
) -> Result<Option<usize>, String> {
    if sym.section > 0 && (sym.section as usize) <= sections.len() {
        return Ok(Some(
            base + sections[sym.section as usize - 1].offset as usize + sym.value as usize,
        ));
    }
    match sym.section {
        0 => Ok(None),
        -1 => Ok(Some(sym.value as usize)),
        other => Err(format!("coffload: unsupported symbol section {other}")),
    }
}

#[cfg(windows)]
mod win {
    use super::*;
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

    const MEM_COMMIT_RESERVE: u32 = 0x3000;
    const MEM_RELEASE: u32 = 0x8000;
    const PAGE_READONLY: u32 = 0x02;
    const PAGE_READWRITE: u32 = 0x04;
    const PAGE_EXECUTE_READ: u32 = 0x20;
    const PAGE_EXECUTE_READWRITE: u32 = 0x40;

    struct ImportCaches {
        dlls: HashMap<String, usize>,
        procs: HashMap<String, usize>,
    }

    fn caches() -> &'static Mutex<ImportCaches> {
        static CACHE: OnceLock<Mutex<ImportCaches>> = OnceLock::new();
        CACHE.get_or_init(|| {
            Mutex::new(ImportCaches { dlls: HashMap::new(), procs: HashMap::new() })
        })
    }

    fn cstring(s: &str) -> Vec<u8> {
        let mut v = s.as_bytes().to_vec();
        v.push(0);
        v
    }

    fn resolve_dll_proc(symbol: &str) -> Option<usize> {
        let idx = symbol.find('$')?;
        if idx == 0 || idx == symbol.len() - 1 {
            return None;
        }
        let dll_name = &symbol[..idx];
        let mut func_name = &symbol[idx + 1..];
        if let Some(at) = func_name.find('@') {
            func_name = &func_name[..at];
        }
        let key = format!("{}${}", dll_name.to_lowercase(), func_name);
        let mut cache = caches().lock().unwrap();
        if let Some(addr) = cache.procs.get(&key) {
            return Some(*addr);
        }
        let dll_key = dll_name.to_lowercase();
        let module = if let Some(m) = cache.dlls.get(&dll_key) {
            *m as Handle
        } else {
            let name_c = cstring(dll_name);
            let mut m = unsafe { LoadLibraryA(name_c.as_ptr()) };
            if m.is_null() && !dll_name.contains('.') {
                let alt = cstring(&format!("{dll_name}.dll"));
                m = unsafe { LoadLibraryA(alt.as_ptr()) };
            }
            if m.is_null() {
                return None;
            }
            cache.dlls.insert(dll_key, m as usize);
            m
        };
        let func_c = cstring(func_name);
        let proc = unsafe { GetProcAddress(module, func_c.as_ptr()) };
        if proc.is_null() {
            return None;
        }
        let addr = proc as usize;
        cache.procs.insert(key, addr);
        Some(addr)
    }

    pub struct Module {
        base: usize,
        size: usize,
        symbols: HashMap<String, usize>,
        region_id: u64,
        closed: bool,
    }

    // Import pointer slots live in an arena carved out of the same allocation
    // as the COFF image so their addresses stay within +/-2 GiB of the image
    // code and REL32 relocations to `__imp_*` slots never truncate.
    const SLOT_ARENA_BYTES: usize = 64 * 1024;

    pub fn load_with_resolver(
        data: &[u8],
        resolve: &dyn Fn(&str) -> Option<usize>,
    ) -> Result<Module, String> {
        let (sections, syms, by_index, total) = parse_sections_and_symbols(data, 0x1000)?;
        let image_pages = (total + 0xfff) & !0xfff;
        let alloc_size = image_pages
            .checked_add(SLOT_ARENA_BYTES)
            .ok_or_else(|| "coffload: allocation size overflow".to_string())?;
        let base_ptr = unsafe {
            VirtualAlloc(std::ptr::null_mut(), alloc_size, MEM_COMMIT_RESERVE, PAGE_READWRITE)
        };
        if base_ptr.is_null() {
            return Err(format!(
                "coffload: VirtualAlloc: {}",
                std::io::Error::last_os_error()
            ));
        }
        let base = base_ptr as usize;
        let region_id = crate::memledger::register_region(
            base as u64,
            alloc_size as u64,
            crate::memledger::RegionTier::CodeModule,
            crate::memledger::CloakPolicy::DeepEncrypt,
            crate::memledger::RegionProtect::Mixed,
            false,
            "coff_bof",
        );
        struct SlotState {
            external: HashMap<String, usize>,
            next: usize,
            end: usize,
        }
        let cleanup = move |base: usize| {
            crate::memledger::unregister_region(region_id);
            unsafe {
                VirtualFree(base as *mut c_void, 0, MEM_RELEASE);
            }
        };
        let mut state = SlotState {
            external: HashMap::new(),
            next: image_pages,
            end: alloc_size,
        };
        for sh in &sections {
            if sh.size_raw == 0 {
                continue;
            }
            let dst_off = sh.offset as usize;
            let src_off = sh.ptr_raw as usize;
            let n = sh.size_raw as usize;
            let dst = unsafe { std::slice::from_raw_parts_mut((base + dst_off) as *mut u8, n) };
            if let Err(e) =
                crate::drip::copy_with_global_drip(dst, &data[src_off..src_off + n])
            {
                cleanup(base);
                return Err(format!("coffload: copy section {:?}: {e}", sh.name));
            }
        }

        let resolve_symbol = |name: &str| -> Option<usize> {
            if let Some(addr) = resolve(name) {
                return Some(addr);
            }
            resolve_dll_proc(name)
        };
        let mut mem_slice = unsafe { std::slice::from_raw_parts_mut(base as *mut u8, total) };
        let reloc_result: Result<(), String> = {
            let mut symbol_addr = |sym: &SymbolInfo| -> Result<usize, String> {
                if let Some(addr) = symbol_offset(sym, base, &sections)? {
                    return Ok(addr);
                }
                if let Some(short) = sym.name.strip_prefix("__imp_") {
                    if let Some(slot) = state.external.get(short) {
                        return Ok(*slot);
                    }
                    let addr = resolve_symbol(short).ok_or_else(|| {
                        format!("coffload: undefined external symbol {:?}", sym.name)
                    })?;
                    if state.next + 8 > state.end {
                        return Err("coffload: import slot arena exhausted".to_string());
                    }
                    let slot = base + state.next;
                    state.next += 8;
                    unsafe {
                        std::ptr::write_unaligned(slot as *mut usize, addr);
                    }
                    state.external.insert(short.to_string(), slot);
                    return Ok(slot);
                }
                let addr = resolve_symbol(&sym.name)
                    .ok_or_else(|| format!("coffload: undefined external symbol {:?}", sym.name))?;
                Ok(addr)
            };
            relocate(
                &mut mem_slice,
                data,
                base,
                &sections,
                &syms,
                &by_index,
                false,
                &mut symbol_addr,
            )
        };
        if let Err(e) = reloc_result {
            cleanup(base);
            return Err(e);
        }

        // W^X: executable+writable sections remain RWX because BOF data may be
        // patched at runtime; executable-only is RX and data sections RW.
        for sh in &sections {
            let size = sh.size_raw.max(sh.virtual_size);
            if size == 0 {
                continue;
            }
            let exec = sh.characteristics & SCN_MEM_EXECUTE != 0;
            let write = sh.characteristics & SCN_MEM_WRITE != 0;
            let protect = match (exec, write) {
                (true, true) => PAGE_EXECUTE_READWRITE,
                (true, false) => PAGE_EXECUTE_READ,
                (false, true) => PAGE_READWRITE,
                (false, false) => PAGE_READONLY,
            };
            let mut old: u32 = 0;
            if unsafe {
                VirtualProtect((base + sh.offset as usize) as *mut c_void, size as usize, protect, &mut old)
            } == 0
            {
                cleanup(base);
                return Err(format!(
                    "coffload: VirtualProtect {:?}: {}",
                    sh.name,
                    std::io::Error::last_os_error()
                ));
            }
            crate::drip::maybe_pause();
        }
        let mut symbols: HashMap<String, usize> = HashMap::new();
        for s in &syms {
            if s.name.is_empty() || s.section <= 0 || s.section as usize > sections.len() {
                continue;
            }
            if symbols.contains_key(&s.name) {
                continue;
            }
            let addr =
                base + sections[s.section as usize - 1].offset as usize + s.value as usize;
            symbols.insert(s.name.clone(), addr);
        }
        Ok(Module { base, size: alloc_size, symbols, region_id, closed: false })
    }

    impl Module {
        pub fn call_bof(&self, entry: &str, args: &[u8]) -> Result<u64, String> {
            if self.closed {
                return Err("coffload: module is closed".into());
            }
            let fn_addr = *self
                .symbols
                .get(entry)
                .ok_or_else(|| format!("coffload: entry symbol {entry:?} not found"))?;
            let f: extern "system" fn(u64, u64) -> u64 = unsafe { std::mem::transmute(fn_addr) };
            let args_ptr = if args.is_empty() { 0u64 } else { args.as_ptr() as u64 };
            Ok(f(args_ptr, args.len() as u64))
        }

        pub fn close(&mut self) {
            if self.closed {
                return;
            }
            self.closed = true;
            if self.base != 0 && self.size > 0 {
                let mut old: u32 = 0;
                unsafe {
                    VirtualProtect(self.base as *mut c_void, self.size, PAGE_READWRITE, &mut old);
                    std::ptr::write_bytes(self.base as *mut u8, 0, self.size);
                    FlushInstructionCache(GetCurrentProcess(), self.base as *const c_void, self.size);
                    VirtualFree(self.base as *mut c_void, 0, MEM_RELEASE);
                }
                self.base = 0;
            }
            if self.region_id != 0 {
                crate::memledger::unregister_region(self.region_id);
                self.region_id = 0;
            }
        }
    }

    impl Drop for Module {
        fn drop(&mut self) {
            self.close();
        }
    }
}

#[cfg(all(unix, not(windows)))]
mod unix {
    use super::*;
    use std::collections::HashMap;

    pub struct Module {
        base: usize,
        size: usize,
        symbols: HashMap<String, usize>,
        region_id: u64,
        closed: bool,
    }

    pub fn load_with_resolver(
        data: &[u8],
        resolve: &dyn Fn(&str) -> Option<usize>,
    ) -> Result<Module, String> {
        let (sections, syms, by_index, total) = parse_sections_and_symbols(data, 16)?;
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                total,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(format!("coffload: mmap: {}", std::io::Error::last_os_error()));
        }
        let base = ptr as usize;
        let region_id = crate::memledger::register_region(
            base as u64,
            total as u64,
            crate::memledger::RegionTier::CodeModule,
            crate::memledger::CloakPolicy::DeepEncrypt,
            crate::memledger::RegionProtect::Mixed,
            false,
            "coff_bof",
        );
        let cleanup = move |ptr: *mut libc::c_void, len: usize| {
            crate::memledger::unregister_region(region_id);
            unsafe {
                libc::munmap(ptr, len);
            }
        };
        for sh in &sections {
            if sh.size_raw == 0 {
                continue;
            }
            let dst = unsafe {
                std::slice::from_raw_parts_mut((base + sh.offset as usize) as *mut u8, sh.size_raw as usize)
            };
            let src_off = sh.ptr_raw as usize;
            if let Err(e) = crate::drip::copy_with_global_drip(
                dst,
                &data[src_off..src_off + sh.size_raw as usize],
            ) {
                cleanup(ptr, total);
                return Err(format!("coffload: copy section {:?}: {e}", sh.name));
            }
        }
        let mut mem_slice = unsafe { std::slice::from_raw_parts_mut(base as *mut u8, total) };
        let reloc_result: Result<(), String> = {
            let mut symbol_addr = |sym: &SymbolInfo| -> Result<usize, String> {
                if let Some(addr) = symbol_offset(sym, base, &sections)? {
                    return Ok(addr);
                }
                if let Some(addr) = resolve(&sym.name) {
                    return Ok(addr);
                }
                if let Some(short) = sym.name.strip_prefix("__imp_") {
                    if let Some(addr) = resolve(short) {
                        return Ok(addr);
                    }
                }
                Err(format!("coffload: undefined external symbol {:?}", sym.name))
            };
            relocate(
                &mut mem_slice,
                data,
                base,
                &sections,
                &syms,
                &by_index,
                true,
                &mut symbol_addr,
            )
        };
        if let Err(e) = reloc_result {
            cleanup(ptr, total);
            return Err(e);
        }
        let has_writable = sections.iter().any(|s| s.characteristics & SCN_MEM_WRITE != 0);
        let prot = if has_writable {
            libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC
        } else {
            libc::PROT_READ | libc::PROT_EXEC
        };
        if unsafe { libc::mprotect(ptr, total, prot) } != 0 {
            let err = std::io::Error::last_os_error();
            cleanup(ptr, total);
            return Err(format!("coffload: mprotect: {err}"));
        }
        crate::drip::maybe_pause();
        let mut symbols: HashMap<String, usize> = HashMap::new();
        for s in &syms {
            if s.name.is_empty() || s.section <= 0 || s.section as usize > sections.len() {
                continue;
            }
            if symbols.contains_key(&s.name) {
                continue;
            }
            let addr =
                base + sections[s.section as usize - 1].offset as usize + s.value as usize;
            symbols.insert(s.name.clone(), addr);
        }
        Ok(Module { base, size: total, symbols, region_id, closed: false })
    }

    impl Module {
        pub fn call_bof(&self, entry: &str, args: &[u8]) -> Result<u64, String> {
            if self.closed {
                return Err("coffload: module is closed".into());
            }
            let fn_addr = *self
                .symbols
                .get(entry)
                .ok_or_else(|| format!("coffload: entry symbol {entry:?} not found"))?;
            let f: extern "win64" fn(u64, u64) -> u64 = unsafe { std::mem::transmute(fn_addr) };
            let args_ptr = if args.is_empty() { 0u64 } else { args.as_ptr() as u64 };
            Ok(f(args_ptr, args.len() as u64))
        }

        pub fn close(&mut self) {
            if self.closed {
                return;
            }
            self.closed = true;
            if self.base != 0 && self.size > 0 {
                unsafe {
                    std::ptr::write_bytes(self.base as *mut u8, 0, self.size);
                    libc::munmap(self.base as *mut libc::c_void, self.size);
                }
                self.base = 0;
            }
            if self.region_id != 0 {
                crate::memledger::unregister_region(self.region_id);
                self.region_id = 0;
            }
        }
    }

    impl Drop for Module {
        fn drop(&mut self) {
            self.close();
        }
    }
}

#[cfg(windows)]
#[allow(unused_imports)]
pub use win::{load_with_resolver, Module};
#[cfg(all(unix, not(windows)))]
#[allow(unused_imports)]
pub use unix::{load_with_resolver, Module};

#[cfg(not(any(windows, unix)))]
pub struct Module;

#[cfg(not(any(windows, unix)))]
pub fn load_with_resolver(
    _data: &[u8],
    _resolve: &dyn Fn(&str) -> Option<usize>,
) -> Result<Module, String> {
    Err("coffload: unsupported platform".into())
}

#[cfg(not(any(windows, unix)))]
impl Module {
    pub fn call_bof(&self, _entry: &str, _args: &[u8]) -> Result<u64, String> {
        Err("coffload: unsupported platform".into())
    }
    pub fn close(&mut self) {}
}
