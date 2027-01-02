//! Beacon API compatibility layer for COFF BOFs on Windows amd64, ported from
//! internal/beacon/windows.go. Callbacks are native function pointers backed
//! by a generated trampoline per API that jumps to a global x64 dispatcher.

pub type BeaconSink = Box<dyn FnMut(&[u8]) + Send>;

#[cfg(not(windows))]
pub struct BeaconContext;

#[cfg(not(windows))]
impl BeaconContext {
    pub fn new() -> Self {
        Self
    }
    pub fn new_with_sink(_sink: Option<BeaconSink>) -> Self {
        Self
    }
    pub fn resolve(&self, _name: &str) -> Option<usize> {
        None
    }
    pub fn output_string(&self) -> String {
        String::new()
    }
    pub fn close(&self) {}
}

#[cfg(windows)]
pub use imp::BeaconContext;

#[cfg(windows)]
mod imp {
    use std::collections::HashMap;
    use std::ffi::c_void;
    use std::sync::{Arc, Mutex, OnceLock};

    type Handle = isize;

    const MEM_COMMIT_RESERVE: u32 = 0x3000;
    const MEM_RELEASE: u32 = 0x8000;
    const PAGE_READWRITE: u32 = 0x04;
    const PAGE_EXECUTE_READ: u32 = 0x20;

    #[link(name = "kernel32")]
    extern "system" {
        fn VirtualAlloc(addr: *mut c_void, size: usize, alloc_type: u32, protect: u32) -> *mut c_void;
        fn VirtualFree(addr: *mut c_void, size: usize, free_type: u32) -> i32;
        fn VirtualProtect(addr: *mut c_void, size: usize, new_protect: u32, old: *mut u32) -> i32;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn SetThreadToken(thread: *mut c_void, token: Handle) -> i32;
        fn OpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> i32;
        fn GetTokenInformation(token: Handle, class: u32, info: *mut u8, len: u32, ret_len: *mut u32) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn CloseHandle(h: Handle) -> i32;
    }

    const ID_DATA_PARSE: u64 = 0;
    const ID_DATA_INT: u64 = 1;
    const ID_DATA_SHORT: u64 = 2;
    const ID_DATA_LENGTH: u64 = 3;
    const ID_DATA_EXTRACT: u64 = 4;
    const ID_DATA_PTR: u64 = 5;
    const ID_FORMAT_ALLOC: u64 = 6;
    const ID_FORMAT_RESET: u64 = 7;
    const ID_FORMAT_FREE: u64 = 8;
    const ID_FORMAT_APPEND: u64 = 9;
    const ID_FORMAT_PRINTF: u64 = 10;
    const ID_FORMAT_TO_STRING: u64 = 11;
    const ID_FORMAT_INT: u64 = 12;
    const ID_PRINTF: u64 = 13;
    const ID_OUTPUT: u64 = 14;
    const ID_IS_ADMIN: u64 = 15;
    const ID_USE_TOKEN: u64 = 16;
    const ID_REVERT_TOKEN: u64 = 17;
    const ID_ADD_VALUE: u64 = 18;
    const ID_GET_VALUE: u64 = 19;
    const ID_REMOVE_VALUE: u64 = 20;
    const ID_GET_SPAWN_TO: u64 = 21;
    const ID_STUB: u64 = 22; // SpawnTemporaryProcess / InjectProcess / InjectTemporaryProcess / CleanupProcess
    const ID_ZERO: u64 = 26; // GetCustomUserData
    const ID_TO_WIDE_CHAR: u64 = 27;

    static CALLBACK_NAMES: [(&str, u64); 28] = [
        ("BeaconDataParse", ID_DATA_PARSE),
        ("BeaconDataInt", ID_DATA_INT),
        ("BeaconDataShort", ID_DATA_SHORT),
        ("BeaconDataLength", ID_DATA_LENGTH),
        ("BeaconDataExtract", ID_DATA_EXTRACT),
        ("BeaconDataPtr", ID_DATA_PTR),
        ("BeaconFormatAlloc", ID_FORMAT_ALLOC),
        ("BeaconFormatReset", ID_FORMAT_RESET),
        ("BeaconFormatFree", ID_FORMAT_FREE),
        ("BeaconFormatAppend", ID_FORMAT_APPEND),
        ("BeaconFormatPrintf", ID_FORMAT_PRINTF),
        ("BeaconFormatToString", ID_FORMAT_TO_STRING),
        ("BeaconFormatInt", ID_FORMAT_INT),
        ("BeaconPrintf", ID_PRINTF),
        ("BeaconOutput", ID_OUTPUT),
        ("BeaconIsAdmin", ID_IS_ADMIN),
        ("BeaconUseToken", ID_USE_TOKEN),
        ("BeaconRevertToken", ID_REVERT_TOKEN),
        ("BeaconAddValue", ID_ADD_VALUE),
        ("BeaconGetValue", ID_GET_VALUE),
        ("BeaconRemoveValue", ID_REMOVE_VALUE),
        ("BeaconGetSpawnTo", ID_GET_SPAWN_TO),
        ("BeaconSpawnTemporaryProcess", ID_STUB),
        ("BeaconInjectProcess", ID_STUB),
        ("BeaconInjectTemporaryProcess", ID_STUB),
        ("BeaconCleanupProcess", ID_STUB),
        ("BeaconGetCustomUserData", ID_ZERO),
        ("toWideChar", ID_TO_WIDE_CHAR),
    ];

    struct BeaconInner {
        output: Vec<u8>,
        values: HashMap<String, usize>,
        sink: Option<crate::beacon::BeaconSink>,
    }

    static ACTIVE: OnceLock<Mutex<Option<Arc<Mutex<BeaconInner>>>>> = OnceLock::new();

    fn active_slot() -> &'static Mutex<Option<Arc<Mutex<BeaconInner>>>> {
        ACTIVE.get_or_init(|| Mutex::new(None))
    }

    core::arch::global_asm!(
        ".text",
        ".globl cs_bof_dispatch",
        "cs_bof_dispatch:",
        "mov r11, rsp",
        "sub rsp, 0x68",
        "mov [rsp+0x60], r10",
        "mov [rsp+0x20], r9",
        "mov r9, r8",
        "mov r8, rdx",
        "mov rdx, rcx",
        "mov rcx, [rsp+0x60]",
        "mov rax, [r11+0x28]",
        "mov [rsp+0x28], rax",
        "mov rax, [r11+0x30]",
        "mov [rsp+0x30], rax",
        "mov rax, [r11+0x38]",
        "mov [rsp+0x38], rax",
        "mov rax, [r11+0x40]",
        "mov [rsp+0x40], rax",
        "mov rax, [r11+0x48]",
        "mov [rsp+0x48], rax",
        "mov rax, [r11+0x50]",
        "mov [rsp+0x50], rax",
        "call cs_bof_dispatch_rust",
        "add rsp, 0x68",
        "ret",
    );

    extern "C" {
        fn cs_bof_dispatch();
    }

    fn callbacks() -> &'static HashMap<&'static str, usize> {
        static CB: OnceLock<HashMap<&'static str, usize>> = OnceLock::new();
        CB.get_or_init(|| {
            // 19-byte trampoline per callback: mov r11, imm64; mov r10d, imm32; jmp r11
            let total = 4096usize;
            let mem = unsafe { VirtualAlloc(std::ptr::null_mut(), total, MEM_COMMIT_RESERVE, PAGE_READWRITE) };
            if mem.is_null() {
                return HashMap::new();
            }
            let dispatcher_fn: unsafe extern "C" fn() = cs_bof_dispatch;
            let dispatcher = dispatcher_fn as usize as u64;
            let mut map = HashMap::new();
            for (i, (name, id)) in CALLBACK_NAMES.iter().enumerate() {
                let off = i * 19;
                let mut code = Vec::with_capacity(19);
                code.extend_from_slice(&[0x49, 0xBB]);
                code.extend_from_slice(&dispatcher.to_le_bytes());
                code.extend_from_slice(&[0x41, 0xBA]);
                code.extend_from_slice(&(*id as u32).to_le_bytes());
                code.extend_from_slice(&[0x41, 0xFF, 0xE3]);
                unsafe {
                    std::ptr::copy_nonoverlapping(code.as_ptr(), (mem as *mut u8).add(off), code.len());
                }
                map.insert(*name, mem as usize + off);
            }
            let mut old: u32 = 0;
            unsafe {
                VirtualProtect(mem, total, PAGE_EXECUTE_READ, &mut old);
            }
            map
        })
    }

    pub struct BeaconContext {
        inner: Arc<Mutex<BeaconInner>>,
    }

    impl BeaconContext {
        pub fn new() -> Self {
            Self::new_with_sink(None)
        }

        pub fn new_with_sink(sink: Option<crate::beacon::BeaconSink>) -> Self {
            let inner = Arc::new(Mutex::new(BeaconInner { output: Vec::new(), values: HashMap::new(), sink }));
            *active_slot().lock().unwrap() = Some(inner.clone());
            let _ = callbacks();
            Self { inner }
        }

        pub fn resolve(&self, name: &str) -> Option<usize> {
            let cbs = callbacks();
            if let Some(p) = cbs.get(name) {
                return Some(*p);
            }
            if let Some(short) = name.strip_prefix("__imp_") {
                return cbs.get(short).copied();
            }
            None
        }

        pub fn output_string(&self) -> String {
            let g = self.inner.lock().unwrap();
            String::from_utf8_lossy(&g.output).into_owned()
        }

        pub fn close(&self) {
            let mut slot = active_slot().lock().unwrap();
            *slot = None;
        }
    }

    unsafe fn read_u32(addr: usize) -> u32 {
        if addr == 0 {
            return 0;
        }
        std::ptr::read_unaligned(addr as *const u32)
    }

    unsafe fn read_u16(addr: usize) -> u16 {
        if addr == 0 {
            return 0;
        }
        std::ptr::read_unaligned(addr as *const u16)
    }

    unsafe fn read_ptr(addr: usize) -> usize {
        if addr == 0 {
            return 0;
        }
        std::ptr::read_unaligned(addr as *const usize)
    }

    unsafe fn write_u32(addr: usize, v: u32) {
        if addr != 0 {
            std::ptr::write_unaligned(addr as *mut u32, v);
        }
    }

    unsafe fn write_u64(addr: usize, v: u64) {
        if addr != 0 {
            std::ptr::write_unaligned(addr as *mut u64, v);
        }
    }

    unsafe fn write_byte(addr: usize, v: u8) {
        if addr != 0 {
            std::ptr::write_unaligned(addr as *mut u8, v);
        }
    }

    unsafe fn cstr(ptr: usize) -> String {
        if ptr == 0 {
            return "(null)".into();
        }
        let max_len = 1usize << 20;
        let mut buf: Vec<u8> = Vec::new();
        for i in 0..max_len {
            let b = std::ptr::read_unaligned((ptr + i) as *const u8);
            if b == 0 {
                break;
            }
            buf.push(b);
        }
        String::from_utf8_lossy(&buf).into_owned()
    }

    unsafe fn read_bytes(ptr: usize, n: usize) -> Vec<u8> {
        if ptr == 0 || n == 0 || n > 64 << 20 {
            return Vec::new();
        }
        let src = std::slice::from_raw_parts(ptr as *const u8, n);
        src.to_vec()
    }

    unsafe fn write_bytes(dst: usize, data: &[u8]) {
        if dst == 0 || data.is_empty() {
            return;
        }
        std::ptr::copy_nonoverlapping(data.as_ptr(), dst as *mut u8, data.len());
    }

    fn parse_spec(spec: &str) -> (String, Option<usize>, Option<usize>) {
        let mut flags = String::new();
        let mut rest = spec;
        for c in spec.chars() {
            if "-+ 0#".contains(c) {
                flags.push(c);
            } else {
                break;
            }
        }
        rest = &rest[flags.len()..];
        match rest.split_once('.') {
            Some((w, p)) => (flags, w.parse().ok(), p.parse().ok()),
            None => (flags, rest.parse().ok(), None),
        }
    }

    fn pad_str(mut s: String, flags: &str, width: Option<usize>) -> String {
        if let Some(w) = width {
            if s.chars().count() < w {
                let pad = w - s.chars().count();
                if flags.contains('-') {
                    s.push_str(&" ".repeat(pad));
                } else {
                    s = format!("{}{}", " ".repeat(pad), s);
                }
            }
        }
        s
    }

    fn pad_int(
        digits: &str,
        negative: bool,
        flags: &str,
        width: Option<usize>,
        prec: Option<usize>,
        prefix: &str,
    ) -> String {
        let mut digits = digits.to_string();
        if let Some(p) = prec {
            if digits.len() < p {
                digits = format!("{}{}", "0".repeat(p - digits.len()), digits);
            }
        }
        let mut sign = String::new();
        if negative {
            sign.push('-');
        } else if flags.contains('+') {
            sign.push('+');
        } else if flags.contains(' ') {
            sign.push(' ');
        }
        let mut head = format!("{sign}{prefix}");
        let total = head.chars().count() + digits.chars().count();
        if let Some(w) = width {
            if total < w {
                let pad = w - total;
                if flags.contains('-') {
                    return format!("{head}{digits}{}", " ".repeat(pad));
                } else if flags.contains('0') && prec.is_none() {
                    return format!("{head}{}{digits}", "0".repeat(pad));
                } else {
                    return format!("{}{head}{digits}", " ".repeat(pad));
                }
            }
        }
        head.push_str(&digits);
        head
    }

    fn format_int_value(
        value: usize,
        signed: bool,
        long64: bool,
        base: u32,
        upper: bool,
        flags: &str,
        width: Option<usize>,
        prec: Option<usize>,
    ) -> String {
        let (negative, mag): (bool, u64) = if signed {
            let v = if long64 { value as i64 } else { value as i32 as i64 };
            (v < 0, if v < 0 { v.wrapping_neg() as u64 } else { v as u64 })
        } else {
            (false, if long64 { value as u64 } else { value as u32 as u64 })
        };
        let digits = match base {
            16 => {
                if upper {
                    format!("{mag:X}")
                } else {
                    format!("{mag:x}")
                }
            }
            8 => format!("{mag:o}"),
            _ => format!("{mag}"),
        };
        let mut prefix = String::new();
        if flags.contains('#') {
            if base == 16 {
                prefix.push_str(if upper { "0X" } else { "0x" });
            } else if base == 8 && !digits.starts_with('0') {
                prefix.push('0');
            }
        }
        pad_int(&digits, negative, flags, width, prec, &prefix)
    }

    fn format_c(fmt: &str, args: &[usize]) -> String {
        let bytes = fmt.as_bytes();
        let mut out: Vec<u8> = Vec::new();
        let mut argi = 0usize;
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] != b'%' {
                out.push(bytes[i]);
                i += 1;
                continue;
            }
            i += 1;
            if i >= bytes.len() {
                out.push(b'%');
                break;
            }
            if bytes[i] == b'%' {
                out.push(b'%');
                i += 1;
                continue;
            }
            let start = i;
            while i < bytes.len() && b"-+ 0#".contains(&bytes[i]) {
                i += 1;
            }
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'.' {
                i += 1;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
            }
            let spec = String::from_utf8_lossy(&bytes[start..i]).into_owned();
            let mut long_bits = 32u32;
            while i < bytes.len() {
                match bytes[i] {
                    b'l' => {
                        if i + 1 < bytes.len() && bytes[i + 1] == b'l' {
                            long_bits = 64;
                            i += 2;
                        } else {
                            i += 1;
                        }
                    }
                    b'h' => i += 1,
                    b'z' | b't' => {
                        long_bits = 64;
                        i += 1;
                    }
                    b'I' => {
                        if i + 3 < bytes.len() && bytes[i + 1] == b'6' && bytes[i + 2] == b'4' {
                            long_bits = 64;
                            i += 3;
                        } else {
                            i += 1;
                        }
                    }
                    _ => break,
                }
            }
            if i >= bytes.len() {
                break;
            }
            let verb = bytes[i];
            i += 1;
            let arg = args.get(argi).copied().unwrap_or(0);
            argi += 1;
            let (flags, width, prec) = parse_spec(&spec);
            let long64 = long_bits == 64;
            let piece: Vec<u8> = match verb {
                b's' => {
                    let s = unsafe { cstr(arg) };
                    let s = match prec {
                        Some(p) => s.chars().take(p).collect::<String>(),
                        None => s,
                    };
                    pad_str(s, &flags, width).into_bytes()
                }
                b'c' => {
                    let ch = char::from_u32((arg & 0xff) as u32).unwrap_or('\u{FFFD}');
                    pad_str(ch.to_string(), &flags, width).into_bytes()
                }
                b'd' | b'i' => format_int_value(arg, true, long64, 10, false, &flags, width, prec).into_bytes(),
                b'u' => format_int_value(arg, false, long64, 10, false, &flags, width, prec).into_bytes(),
                b'x' => format_int_value(arg, false, long64, 16, false, &flags, width, prec).into_bytes(),
                b'X' => format_int_value(arg, false, long64, 16, true, &flags, width, prec).into_bytes(),
                b'o' => format_int_value(arg, false, long64, 8, false, &flags, width, prec).into_bytes(),
                b'p' => format!("0x{:x}", arg).into_bytes(),
                other => {
                    let mut v = b"%".to_vec();
                    v.extend_from_slice(spec.as_bytes());
                    v.push(other);
                    v
                }
            };
            out.extend_from_slice(&piece);
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    fn with_ctx<R>(f: impl FnOnce(&mut BeaconInner) -> R, fallback: R) -> R {
        let ctx = active_slot().lock().unwrap().clone();
        match ctx {
            Some(inner) => match inner.lock() {
                Ok(mut g) => f(&mut g),
                Err(_) => fallback,
            },
            None => fallback,
        }
    }

    fn token_is_elevated() -> bool {
        unsafe {
            let mut tok: Handle = 0;
            if OpenProcessToken(GetCurrentProcess() as Handle, 0x0008, &mut tok) == 0 {
                return false;
            }
            let mut info: u32 = 0;
            let mut len: u32 = 0;
            let ok = GetTokenInformation(tok, 20, &mut info as *mut u32 as *mut u8, 4, &mut len);
            CloseHandle(tok);
            ok != 0 && info != 0
        }
    }

    fn format_append_bytes(format: usize, data: &[u8]) -> u64 {
        if format == 0 || data.is_empty() {
            return 0;
        }
        unsafe {
            let length = read_u32(format + 16);
            let size = read_u32(format + 20);
            let mut data = data;
            if length as u64 + data.len() as u64 > size as u64 {
                if length >= size {
                    return 0;
                }
                data = &data[..(size - length) as usize];
            }
            let buf = read_ptr(format + 8);
            write_bytes(buf, data);
            write_u64(format + 8, (buf + data.len()) as u64);
            write_u32(format + 16, length + data.len() as u32);
            0
        }
    }

    #[no_mangle]
    pub extern "system" fn cs_bof_dispatch_rust(
        id: u64,
        c1: u64,
        c2: u64,
        c3: u64,
        c4: u64,
        c5: u64,
        c6: u64,
        c7: u64,
        c8: u64,
        c9: u64,
        c10: u64,
    ) -> u64 {
        let a: [usize; 10] = [
            c1 as usize, c2 as usize, c3 as usize, c4 as usize, c5 as usize, c6 as usize,
            c7 as usize, c8 as usize, c9 as usize, c10 as usize,
        ];
        unsafe {
            match id {
                ID_DATA_PARSE => {
                    let (parser, buffer, size) = (c1 as usize, c2 as usize, c3 as usize);
                    if parser == 0 || buffer == 0 || size < 4 {
                        return 0;
                    }
                    write_u64(parser, buffer as u64);
                    write_u64(parser + 8, (buffer + 4) as u64);
                    write_u32(parser + 16, (size - 4) as u32);
                    write_u32(parser + 20, (size - 4) as u32);
                    0
                }
                ID_DATA_INT => {
                    let parser = c1 as usize;
                    if parser == 0 {
                        return 0;
                    }
                    let length = read_u32(parser + 16);
                    if length < 4 {
                        return 0;
                    }
                    let buf = read_ptr(parser + 8);
                    let v = read_u32(buf) as i32 as i64;
                    write_u64(parser + 8, (buf + 4) as u64);
                    write_u32(parser + 16, length - 4);
                    v as usize as u64
                }
                ID_DATA_SHORT => {
                    let parser = c1 as usize;
                    if parser == 0 {
                        return 0;
                    }
                    let length = read_u32(parser + 16);
                    if length < 2 {
                        return 0;
                    }
                    let buf = read_ptr(parser + 8);
                    let v = read_u16(buf) as i16 as i64;
                    write_u64(parser + 8, (buf + 2) as u64);
                    write_u32(parser + 16, length - 2);
                    v as usize as u64
                }
                ID_DATA_LENGTH => {
                    let parser = c1 as usize;
                    if parser == 0 {
                        return 0;
                    }
                    read_u32(parser + 16) as u64
                }
                ID_DATA_EXTRACT => {
                    let (parser, size_ptr) = (c1 as usize, c2 as usize);
                    if parser == 0 {
                        return 0;
                    }
                    let remaining = read_u32(parser + 16);
                    if remaining < 4 {
                        return 0;
                    }
                    let buf = read_ptr(parser + 8);
                    let length = read_u32(buf);
                    if length > remaining - 4 {
                        return 0;
                    }
                    let data_ptr = buf + 4;
                    write_u64(parser + 8, (data_ptr + length as usize) as u64);
                    write_u32(parser + 16, remaining - 4 - length);
                    if size_ptr != 0 {
                        write_u32(size_ptr, length);
                    }
                    data_ptr as u64
                }
                ID_DATA_PTR => {
                    let (parser, size) = (c1 as usize, c2 as usize);
                    if parser == 0 {
                        return 0;
                    }
                    let remaining = read_u32(parser + 16);
                    if size > remaining as usize {
                        return 0;
                    }
                    let buf = read_ptr(parser + 8);
                    write_u64(parser + 8, (buf + size) as u64);
                    write_u32(parser + 16, remaining - size as u32);
                    buf as u64
                }
                ID_FORMAT_ALLOC => {
                    let (format, maxsz) = (c1 as usize, c2 as usize);
                    if format == 0 || maxsz == 0 || maxsz > (1 << 30) {
                        return 0;
                    }
                    let ptr = VirtualAlloc(std::ptr::null_mut(), maxsz, MEM_COMMIT_RESERVE, PAGE_READWRITE);
                    if ptr.is_null() {
                        return 0;
                    }
                    write_u64(format, ptr as u64);
                    write_u64(format + 8, ptr as u64);
                    write_u32(format + 16, 0);
                    write_u32(format + 20, maxsz as u32);
                    0
                }
                ID_FORMAT_RESET => {
                    let format = c1 as usize;
                    if format == 0 {
                        return 0;
                    }
                    let orig = read_ptr(format);
                    let size = read_u32(format + 20);
                    if orig != 0 && size > 0 {
                        std::ptr::write_bytes(orig as *mut u8, 0, size as usize);
                    }
                    write_u64(format + 8, orig as u64);
                    write_u32(format + 16, 0);
                    0
                }
                ID_FORMAT_FREE => {
                    let format = c1 as usize;
                    if format == 0 {
                        return 0;
                    }
                    let orig = read_ptr(format);
                    if orig != 0 {
                        VirtualFree(orig as *mut c_void, 0, MEM_RELEASE);
                    }
                    write_u64(format, 0);
                    write_u64(format + 8, 0);
                    write_u32(format + 16, 0);
                    write_u32(format + 20, 0);
                    0
                }
                ID_FORMAT_APPEND => {
                    let (format, text, length) = (c1 as usize, c2 as usize, c3 as usize);
                    if format == 0 || text == 0 || length == 0 || length > 64 << 20 {
                        return 0;
                    }
                    let data = std::slice::from_raw_parts(text as *const u8, length);
                    format_append_bytes(format, data)
                }
                ID_FORMAT_PRINTF => {
                    let format = c1 as usize;
                    let fmt_ptr = c2 as usize;
                    if format == 0 || fmt_ptr == 0 {
                        return 0;
                    }
                    let s = format_c(&cstr(fmt_ptr), &a[2..10]);
                    format_append_bytes(format, s.as_bytes())
                }
                ID_FORMAT_TO_STRING => {
                    let (format, size_ptr) = (c1 as usize, c2 as usize);
                    if format == 0 {
                        return 0;
                    }
                    let length = read_u32(format + 16);
                    if size_ptr != 0 {
                        write_u32(size_ptr, length);
                    }
                    let orig = read_ptr(format);
                    let size = read_u32(format + 20);
                    if orig != 0 && length < size {
                        write_byte(orig + length as usize, 0);
                    }
                    orig as u64
                }
                ID_FORMAT_INT => {
                    let (format, value) = (c1 as usize, c2 as usize);
                    let buf = (value as u32).to_be_bytes();
                    format_append_bytes(format, &buf)
                }
                ID_PRINTF => {
                    let fmt_ptr = c2 as usize;
                    if fmt_ptr == 0 {
                        return 0;
                    }
                    let s = format_c(&cstr(fmt_ptr), &a[2..10]);
                    with_ctx(
                        |ctx| {
                            ctx.output.extend_from_slice(s.as_bytes());
                            if let Some(sink) = ctx.sink.as_mut() {
                                sink(s.as_bytes());
                            }
                        },
                        (),
                    );
                    0
                }
                ID_OUTPUT => {
                    let (data, length) = (c2 as usize, c3 as usize);
                    let bytes = read_bytes(data, length);
                    with_ctx(
                        |ctx| {
                            ctx.output.extend_from_slice(&bytes);
                            if let Some(sink) = ctx.sink.as_mut() {
                                sink(&bytes);
                            }
                        },
                        (),
                    );
                    0
                }
                ID_IS_ADMIN => {
                    if token_is_elevated() {
                        1
                    } else {
                        0
                    }
                }
                ID_USE_TOKEN => {
                    let token = c1 as Handle;
                    if token == 0 {
                        return 0;
                    }
                    if SetThreadToken(std::ptr::null_mut(), token) == 0 {
                        0
                    } else {
                        1
                    }
                }
                ID_REVERT_TOKEN => {
                    SetThreadToken(std::ptr::null_mut(), 0);
                    0
                }
                ID_ADD_VALUE => {
                    let (key, value) = (c1 as usize, c2 as usize);
                    if key == 0 {
                        return 0;
                    }
                    let k = cstr(key);
                    with_ctx(
                        |ctx| {
                            ctx.values.insert(k, value);
                        },
                        (),
                    );
                    0
                }
                ID_GET_VALUE => {
                    let key = c1 as usize;
                    if key == 0 {
                        return 0;
                    }
                    let k = cstr(key);
                    with_ctx(|ctx| ctx.values.get(&k).copied().unwrap_or(0) as u64, 0)
                }
                ID_REMOVE_VALUE => {
                    let key = c1 as usize;
                    if key == 0 {
                        return 0;
                    }
                    let k = cstr(key);
                    with_ctx(
                        |ctx| {
                            ctx.values.remove(&k);
                        },
                        (),
                    );
                    0
                }
                ID_GET_SPAWN_TO => {
                    let (buffer, length) = (c2 as usize, c3 as usize);
                    if buffer == 0 || length == 0 {
                        return 0;
                    }
                    let path = b"C:\\Windows\\System32\\rundll32.exe";
                    let n = if path.len() + 1 > length { length - 1 } else { path.len() };
                    write_bytes(buffer, &path[..n]);
                    write_byte(buffer + n, 0);
                    0
                }
                ID_STUB | ID_ZERO => 0,
                ID_TO_WIDE_CHAR => {
                    let (src, dst, max) = (c1 as usize, c2 as usize, c3 as usize);
                    if src == 0 || dst == 0 || max == 0 {
                        return 0;
                    }
                    let text = cstr(src);
                    let mut utf16: Vec<u16> = text.encode_utf16().collect();
                    utf16.push(0);
                    let n = utf16.len().min(max as usize);
                    std::ptr::copy_nonoverlapping(utf16.as_ptr() as *const u8, dst as *mut u8, n * 2);
                    n as u64
                }
                _ => 0,
            }
        }
    }

}
