//! Platform PTY backends for the glass-cabinet terminal carried over the L3
//! pivot stream: Windows ConPTY (CreatePseudoConsole) and Linux
//! /dev/ptmx + slave with a setsid/TIOCSCTTY shell. Mirrors Go Workhorse
//! pty_windows.go / pty_linux.go / pty_other.go.

use crate::pb;

#[derive(Debug, Clone)]
pub struct PtyMeta {
    pub pid: u32,
    pub shell: String,
}

#[cfg(windows)]
mod imp {
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicIsize, AtomicUsize, Ordering};

    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile};
    use windows_sys::Win32::System::Console::{
        ClosePseudoConsole, CreatePseudoConsole, ResizePseudoConsole, COORD, HPCON,
    };
    use windows_sys::Win32::System::IO::CancelIoEx;
    use windows_sys::Win32::System::Pipes::CreatePipe;
    use windows_sys::Win32::System::Threading::{
        CreateProcessW, DeleteProcThreadAttributeList, InitializeProcThreadAttributeList,
        TerminateProcess, UpdateProcThreadAttribute, WaitForSingleObject,
        EXTENDED_STARTUPINFO_PRESENT, LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_INFORMATION,
        PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, STARTF_USESTDHANDLES, STARTUPINFOEXW,
    };

    use crate::pb;

    /// ConPTY master wrapped as a Send+Sync handle so pivot tasks can run
    /// blocking ReadFile/WriteFile via spawn_blocking. Handles are stored as
    /// atomics and swapped to zero on close so double-close is a no-op.
    pub struct PtyHandle {
        in_h: AtomicUsize,
        out_h: AtomicUsize,
        hpc: AtomicIsize,
        proc_h: AtomicUsize,
    }

    impl PtyHandle {
        pub fn read(&self, buf: &mut [u8]) -> std::io::Result<usize> {
            let h = self.out_h.load(Ordering::SeqCst);
            if h == 0 {
                return Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "pty closed"));
            }
            if buf.is_empty() {
                return Ok(0);
            }
            let mut n: u32 = 0;
            let len = buf.len().min(u32::MAX as usize) as u32;
            let ok = unsafe { ReadFile(h as HANDLE, buf.as_mut_ptr(), len, &mut n, std::ptr::null_mut()) };
            if ok == 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(n as usize)
        }

        pub fn write(&self, data: &[u8]) -> std::io::Result<()> {
            let h = self.in_h.load(Ordering::SeqCst);
            if h == 0 {
                return Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "pty closed"));
            }
            let mut off = 0usize;
            while off < data.len() {
                let mut n: u32 = 0;
                let len = (data.len() - off).min(u32::MAX as usize) as u32;
                let ok = unsafe {
                    WriteFile(h as HANDLE, data[off..].as_ptr(), len, &mut n, std::ptr::null_mut())
                };
                if ok == 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if n == 0 {
                    return Err(std::io::Error::new(std::io::ErrorKind::WriteZero, "pty write zero"));
                }
                off += n as usize;
            }
            Ok(())
        }

        pub fn resize(&self, cols: u32, rows: u32) -> Result<(), String> {
            if cols == 0 || rows == 0 || cols > 500 || rows > 200 {
                return Err("pty: invalid window size".into());
            }
            let hpc = self.hpc.load(Ordering::SeqCst);
            if hpc == 0 {
                return Err("pty: console is closed".into());
            }
            let hr = unsafe { ResizePseudoConsole(hpc, COORD { X: cols as i16, Y: rows as i16 }) };
            if hr < 0 {
                return Err(format!("pty: resize conpty: 0x{:08x}", hr as u32));
            }
            Ok(())
        }

        pub fn close(&self) {
            let hpc = self.hpc.swap(0, Ordering::SeqCst);
            if hpc != 0 {
                unsafe { ClosePseudoConsole(hpc) };
            }
            let proc_h = self.proc_h.swap(0, Ordering::SeqCst) as HANDLE;
            if !proc_h.is_null() {
                unsafe {
                    TerminateProcess(proc_h, 1);
                    WaitForSingleObject(proc_h, 500);
                    CloseHandle(proc_h);
                }
            }
            let in_h = self.in_h.swap(0, Ordering::SeqCst) as HANDLE;
            if !in_h.is_null() {
                unsafe {
                    CancelIoEx(in_h, std::ptr::null());
                    CloseHandle(in_h);
                }
            }
            let out_h = self.out_h.swap(0, Ordering::SeqCst) as HANDLE;
            if !out_h.is_null() {
                unsafe {
                    CancelIoEx(out_h, std::ptr::null());
                    CloseHandle(out_h);
                }
            }
        }
    }

    impl Drop for PtyHandle {
        fn drop(&mut self) {
            self.close();
        }
    }

    fn find_on_path(shell: &str) -> Option<PathBuf> {
        let p = Path::new(shell);
        if shell.contains('/') || shell.contains('\\') {
            if p.is_file() {
                return Some(p.to_path_buf());
            }
            return None;
        }
        let path_var = std::env::var_os("PATH")?;
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join(shell);
            if cand.is_file() {
                return Some(cand);
            }
            if Path::new(shell).extension().is_none() {
                let mut with_ext = cand.into_os_string();
                with_ext.push(".exe");
                let cand_exe = PathBuf::from(with_ext);
                if cand_exe.is_file() {
                    return Some(cand_exe);
                }
            }
        }
        None
    }

    fn resolve_shell(raw: &str) -> Result<String, String> {
        let mut shell = raw.trim().to_string();
        // Clients/UI that assume Linux send empty or /bin/sh; use cmd.exe.
        if shell.is_empty() || shell == "/bin/sh" || shell == "/bin/bash" {
            shell = std::env::var("ComSpec")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "cmd.exe".into());
        }
        if shell.len() > 256 || shell.contains('\0') || shell.contains('\r') || shell.contains('\n') {
            return Err("pty: invalid shell path".into());
        }
        let resolved = find_on_path(&shell).ok_or_else(|| format!("pty: shell {shell:?} not found"))?;
        let meta = std::fs::metadata(&resolved).map_err(|e| format!("pty: shell {shell:?}: {e}"))?;
        if meta.is_dir() {
            return Err(format!("pty: shell {shell:?} is a directory"));
        }
        let abs = std::path::absolute(&resolved).unwrap_or(resolved);
        Ok(abs.to_string_lossy().to_string())
    }

    pub fn open(open: &pb::PivotOpen) -> Result<(PtyHandle, crate::pty::PtyMeta), String> {
        let shell = resolve_shell(&open.shell)?;
        let mut cols = open.cols;
        let mut rows = open.rows;
        if cols == 0 {
            cols = 100;
        }
        if rows == 0 {
            rows = 30;
        }
        if cols > 500 {
            cols = 500;
        }
        if rows > 200 {
            rows = 200;
        }
        unsafe {
            let mut in_read: HANDLE = std::ptr::null_mut();
            let mut in_write: HANDLE = std::ptr::null_mut();
            if CreatePipe(&mut in_read, &mut in_write, std::ptr::null(), 0) == 0 {
                return Err(format!(
                    "pty: create input pipe: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let mut out_read: HANDLE = std::ptr::null_mut();
            let mut out_write: HANDLE = std::ptr::null_mut();
            if CreatePipe(&mut out_read, &mut out_write, std::ptr::null(), 0) == 0 {
                CloseHandle(in_read);
                CloseHandle(in_write);
                return Err(format!(
                    "pty: create output pipe: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let mut hpc: HPCON = 0;
            let hr = CreatePseudoConsole(
                COORD { X: cols as i16, Y: rows as i16 },
                in_read,
                out_write,
                0,
                &mut hpc,
            );
            if hr < 0 {
                CloseHandle(in_read);
                CloseHandle(in_write);
                CloseHandle(out_read);
                CloseHandle(out_write);
                return Err(format!("pty: create pseudo console: 0x{:08x}", hr as u32));
            }
            // Attribute list for PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE.
            let mut attr_size: usize = 0;
            InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &mut attr_size);
            if attr_size == 0 {
                ClosePseudoConsole(hpc);
                CloseHandle(in_read);
                CloseHandle(in_write);
                CloseHandle(out_read);
                CloseHandle(out_write);
                return Err("pty: attribute list size".into());
            }
            let mut attr_buf = vec![0u8; attr_size];
            let attr_list = attr_buf.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;
            if InitializeProcThreadAttributeList(attr_list, 1, 0, &mut attr_size) == 0 {
                let e = std::io::Error::last_os_error();
                ClosePseudoConsole(hpc);
                CloseHandle(in_read);
                CloseHandle(in_write);
                CloseHandle(out_read);
                CloseHandle(out_write);
                return Err(format!("pty: attribute list: {e}"));
            }
            // PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE takes the HPCON handle value
            // itself (not the address of the variable).
            let updated = UpdateProcThreadAttribute(
                attr_list,
                0,
                PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize,
                hpc as usize as *const core::ffi::c_void,
                std::mem::size_of::<HPCON>(),
                std::ptr::null_mut(),
                std::ptr::null(),
            );
            if updated == 0 {
                let e = std::io::Error::last_os_error();
                DeleteProcThreadAttributeList(attr_list);
                ClosePseudoConsole(hpc);
                CloseHandle(in_read);
                CloseHandle(in_write);
                CloseHandle(out_read);
                CloseHandle(out_write);
                return Err(format!("pty: set pseudo console attribute: {e}"));
            }
            let shell_wide: Vec<u16> = shell.encode_utf16().chain(std::iter::once(0)).collect();
            let cmdline_text = format!("\"{shell}\"");
            let mut cmdline: Vec<u16> = cmdline_text.encode_utf16().chain(std::iter::once(0)).collect();
            let mut si: STARTUPINFOEXW = std::mem::zeroed();
            si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
            si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
            // Explicitly clear inherited std handles: a Workhorse parent with
            // redirected stdio would otherwise leak those handles to the child.
            si.StartupInfo.hStdInput = std::ptr::null_mut();
            si.StartupInfo.hStdOutput = std::ptr::null_mut();
            si.StartupInfo.hStdError = std::ptr::null_mut();
            si.lpAttributeList = attr_list;
            let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
            let ok = CreateProcessW(
                shell_wide.as_ptr(),
                cmdline.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                EXTENDED_STARTUPINFO_PRESENT,
                std::ptr::null(),
                std::ptr::null(),
                &si.StartupInfo,
                &mut pi,
            );
            DeleteProcThreadAttributeList(attr_list);
            drop(attr_buf);
            if ok == 0 {
                let e = std::io::Error::last_os_error();
                ClosePseudoConsole(hpc);
                CloseHandle(in_read);
                CloseHandle(out_write);
                CloseHandle(in_write);
                CloseHandle(out_read);
                return Err(format!("pty: CreateProcessW {shell}: {e}"));
            }
            CloseHandle(pi.hThread);
            // The pseudoconsole owns duplicates of the input-read/output-write
            // ends once the child exists; close our copies.
            CloseHandle(in_read);
            CloseHandle(out_write);
            let handle = PtyHandle {
                in_h: AtomicUsize::new(in_write as usize),
                out_h: AtomicUsize::new(out_read as usize),
                hpc: AtomicIsize::new(hpc),
                proc_h: AtomicUsize::new(pi.hProcess as usize),
            };
            Ok((
                handle,
                crate::pty::PtyMeta { pid: pi.dwProcessId, shell },
            ))
        }
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use std::ffi::CString;
    use std::fs::File;
    use std::os::fd::{FromRawFd, RawFd};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};

    use crate::pb;

    pub struct PtyHandle {
        fd: AtomicI32,
        pid: u32,
        closed: AtomicBool,
    }

    impl PtyHandle {
        pub fn read(&self, buf: &mut [u8]) -> std::io::Result<usize> {
            let fd = self.fd.load(Ordering::SeqCst);
            if fd < 0 {
                return Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "pty closed"));
            }
            loop {
                let n = unsafe {
                    libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len())
                };
                if n >= 0 {
                    return Ok(n as usize);
                }
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
        }

        pub fn write(&self, data: &[u8]) -> std::io::Result<()> {
            let fd = self.fd.load(Ordering::SeqCst);
            if fd < 0 {
                return Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "pty closed"));
            }
            let mut off = 0usize;
            while off < data.len() {
                let n = unsafe {
                    libc::write(
                        fd,
                        data[off..].as_ptr() as *const libc::c_void,
                        data.len() - off,
                    )
                };
                if n < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err);
                }
                if n == 0 {
                    return Err(std::io::Error::new(std::io::ErrorKind::WriteZero, "pty write zero"));
                }
                off += n as usize;
            }
            Ok(())
        }

        pub fn resize(&self, cols: u32, rows: u32) -> Result<(), String> {
            if cols == 0 || rows == 0 || cols > 500 || rows > 200 {
                return Err("pty: invalid window size".into());
            }
            let fd = self.fd.load(Ordering::SeqCst);
            if fd < 0 {
                return Err("pty: console is closed".into());
            }
            let ws = libc::winsize {
                ws_row: rows as u16,
                ws_col: cols as u16,
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            if unsafe { libc::ioctl(fd, libc::TIOCSWINSZ, &ws) } != 0 {
                return Err(format!("pty: set winsize: {}", std::io::Error::last_os_error()));
            }
            Ok(())
        }

        pub fn close(&self) {
            if self.closed.swap(true, Ordering::SeqCst) {
                return;
            }
            if self.pid > 0 {
                let pgid = -(self.pid as i32);
                unsafe {
                    libc::kill(pgid, libc::SIGHUP);
                    libc::kill(pgid, libc::SIGTERM);
                }
            }
            let fd = self.fd.swap(-1, Ordering::SeqCst);
            if fd >= 0 {
                unsafe { libc::close(fd) };
            }
        }
    }

    impl Drop for PtyHandle {
        fn drop(&mut self) {
            self.close();
        }
    }

    fn resolve_shell(raw: &str) -> Result<String, String> {
        let mut shell = raw.trim().to_string();
        if shell.is_empty() {
            shell = "/bin/sh".into();
        }
        if shell.len() > 256 || shell.contains('\0') || shell.contains('\r') || shell.contains('\n') {
            return Err("pty: invalid shell path".into());
        }
        if !shell.contains('/') {
            let path_var = std::env::var_os("PATH").unwrap_or_default();
            let mut found = None;
            for dir in std::env::split_paths(&path_var) {
                let cand = dir.join(&shell);
                if cand.is_file() {
                    found = Some(cand);
                    break;
                }
            }
            shell = found
                .ok_or_else(|| format!("pty: shell {shell:?} not found"))?
                .to_string_lossy()
                .to_string();
        }
        let meta = std::fs::metadata(&shell).map_err(|e| format!("pty: shell {shell:?}: {e}"))?;
        if meta.is_dir() {
            return Err(format!("pty: shell {shell:?} is a directory"));
        }
        if meta.permissions().mode() & 0o111 == 0 {
            return Err(format!("pty: shell {shell:?} is not executable"));
        }
        Ok(std::path::absolute(&shell)
            .unwrap_or_else(|_| std::path::PathBuf::from(&shell))
            .to_string_lossy()
            .to_string())
    }

    pub fn open(open: &pb::PivotOpen) -> Result<(PtyHandle, crate::pty::PtyMeta), String> {
        let shell = resolve_shell(&open.shell)?;
        let mut term = open.term.trim().to_string();
        if term.is_empty() {
            term = "xterm-256color".into();
        }
        if term.len() > 64 || term.contains('\0') || term.contains('\r') || term.contains('\n') {
            return Err("pty: invalid TERM value".into());
        }
        let mut cols = open.cols;
        let mut rows = open.rows;
        if cols == 0 {
            cols = 100;
        }
        if rows == 0 {
            rows = 30;
        }
        if cols > 500 {
            cols = 500;
        }
        if rows > 200 {
            rows = 200;
        }
        unsafe {
            let ptmx = CString::new("/dev/ptmx").unwrap();
            let master = libc::open(ptmx.as_ptr(), libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC);
            if master < 0 {
                return Err(format!("pty: open /dev/ptmx: {}", std::io::Error::last_os_error()));
            }
            let fail = |master: RawFd, e: String| -> Result<(PtyHandle, crate::pty::PtyMeta), String> {
                libc::close(master);
                Err(e)
            };
            let mut unlock: libc::c_int = 0;
            if libc::ioctl(master, libc::TIOCSPTLCK, &mut unlock) != 0 {
                return fail(master, format!("pty: unlock ptmx: {}", std::io::Error::last_os_error()));
            }
            let mut pty_num: libc::c_int = 0;
            if libc::ioctl(master, libc::TIOCGPTN, &mut pty_num) != 0 {
                return fail(master, format!("pty: get pty number: {}", std::io::Error::last_os_error()));
            }
            let ws = libc::winsize {
                ws_row: rows as u16,
                ws_col: cols as u16,
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            if libc::ioctl(master, libc::TIOCSWINSZ, &ws) != 0 {
                return fail(master, format!("pty: set winsize: {}", std::io::Error::last_os_error()));
            }
            let slave_path = format!("/dev/pts/{pty_num}");
            let slave_c = CString::new(slave_path.clone()).unwrap();
            let slave = libc::open(slave_c.as_ptr(), libc::O_RDWR | libc::O_NOCTTY);
            if slave < 0 {
                return fail(
                    master,
                    format!("pty: open slave {slave_path}: {}", std::io::Error::last_os_error()),
                );
            }
            let dup_fd = |fd: RawFd| -> std::io::Result<File> {
                let n = libc::dup(fd);
                if n < 0 {
                    Err(std::io::Error::last_os_error())
                } else {
                    Ok(File::from_raw_fd(n))
                }
            };
            let (stdin_file, stdout_file, stderr_file) = match (dup_fd(slave), dup_fd(slave), dup_fd(slave)) {
                (Ok(a), Ok(b), Ok(c)) => (a, b, c),
                _ => {
                    libc::close(slave);
                    return fail(master, "pty: dup slave fds failed".into());
                }
            };
            let slave_file = File::from_raw_fd(slave);
            let mut cmd = Command::new(&shell);
            cmd.stdin(Stdio::from(stdin_file))
                .stdout(Stdio::from(stdout_file))
                .stderr(Stdio::from(stderr_file))
                .env("TERM", &term)
                .env("COLORTERM", "truecolor")
                .env("SHELL", &shell);
            cmd.pre_exec(|| {
                if libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::ioctl(0, libc::TIOCSCTTY, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
            let child = match cmd.spawn() {
                Ok(c) => c,
                Err(e) => {
                    drop(slave_file);
                    return fail(master, format!("pty: start {shell}: {e}"));
                }
            };
            drop(slave_file);
            let pid = child.id();
            std::thread::spawn(move || {
                let mut child = child;
                let _ = child.wait();
            });
            let handle = PtyHandle {
                fd: AtomicI32::new(master),
                pid,
                closed: AtomicBool::new(false),
            };
            Ok((handle, crate::pty::PtyMeta { pid, shell }))
        }
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
mod imp {
    use crate::pb;

    pub struct PtyHandle;

    impl PtyHandle {
        pub fn read(&self, _buf: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "pty unsupported"))
        }
        pub fn write(&self, _data: &[u8]) -> std::io::Result<()> {
            Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "pty unsupported"))
        }
        pub fn resize(&self, _cols: u32, _rows: u32) -> Result<(), String> {
            Err("pty: unsupported on this platform".into())
        }
        pub fn close(&self) {}
    }

    pub fn open(_open: &pb::PivotOpen) -> Result<(PtyHandle, crate::pty::PtyMeta), String> {
        Err("pty: unsupported on this platform".into())
    }
}

pub use imp::PtyHandle;

pub fn open(open: &pb::PivotOpen) -> Result<(PtyHandle, PtyMeta), String> {
    imp::open(open)
}
