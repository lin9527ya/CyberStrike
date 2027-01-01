//! Windows SMB named-pipe transport helpers (mirrors Go pipe_windows.go /
//! pipe_server_windows.go): a blocking HTTP/1.1 client used by child implants
//! whose carrier URL is `pipe://<name>` (or `\\.\pipe\<name>`), plus a named
//! pipe acceptor used by the L3 RELAY P2P listener.

pub fn normalize_pipe_path(name: &str) -> Result<String, String> {
    let name = name.trim();
    if name.is_empty() {
        return Err("empty pipe name".into());
    }
    if name.to_lowercase().starts_with(r"\\.\pipe\") {
        return Ok(name.to_string());
    }
    Ok(format!(r"\\.\pipe\{name}"))
}

#[cfg(not(windows))]
mod imp {
    pub fn pipe_http_exchange(
        _name: &str,
        _path: &str,
        _body: &[u8],
        _transport_id: Option<&str>,
    ) -> Result<(Vec<u8>, u16), String> {
        Err("smb named pipe transport is only available on Windows".into())
    }

    pub struct PipeAcceptor;

    impl PipeAcceptor {
        pub fn new(_name: &str) -> Result<(Self, String), String> {
            Err("smb named pipe transport is only available on Windows".into())
        }
        pub fn accept(&self) -> Result<PipeStream, String> {
            Err("smb named pipe transport is only available on Windows".into())
        }
        pub fn close(&self) {}
    }

    pub struct PipeStream;

    impl PipeStream {
        pub fn read(&self, _buf: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "named pipe unsupported"))
        }
        pub fn write(&self, _data: &[u8]) -> std::io::Result<()> {
            Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "named pipe unsupported"))
        }
        pub fn close(&self) {}
    }

}

#[cfg(windows)]
mod imp {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, ReadFile, WriteFile, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
    };
    use windows_sys::Win32::System::IO::CancelIoEx;
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
        PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn last_err() -> std::io::Error {
        std::io::Error::last_os_error()
    }

    fn write_all(h: HANDLE, data: &[u8]) -> std::io::Result<()> {
        let mut off = 0usize;
        while off < data.len() {
            let mut n: u32 = 0;
            let len = (data.len() - off).min(u32::MAX as usize) as u32;
            let ok = unsafe { WriteFile(h, data[off..].as_ptr(), len, &mut n, std::ptr::null_mut()) };
            if ok == 0 {
                return Err(last_err());
            }
            if n == 0 {
                return Err(std::io::Error::new(std::io::ErrorKind::WriteZero, "pipe write zero"));
            }
            off += n as usize;
        }
        Ok(())
    }

    /// Performs one blocking HTTP/1.1 POST over a freshly opened named pipe
    /// connection (Connection: close) and returns (body, status_code).
    pub fn pipe_http_exchange(
        name: &str,
        path: &str,
        body: &[u8],
        transport_id: Option<&str>,
    ) -> Result<(Vec<u8>, u16), String> {
        let path_full = super::normalize_pipe_path(name)?;
        let path_w = wide(&path_full);
        let deadline = Instant::now() + Duration::from_secs(10);
        let h = loop {
            let h = unsafe {
                CreateFileW(
                    path_w.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    0,
                    std::ptr::null_mut(),
                )
            };
            if h != INVALID_HANDLE_VALUE {
                break h;
            }
            if Instant::now() >= deadline {
                return Err(format!("pipe dial {path_full}: {}", last_err()));
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        struct HandleGuard(HANDLE);
        impl Drop for HandleGuard {
            fn drop(&mut self) {
                if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                    unsafe { CloseHandle(self.0) };
                }
            }
        }
        let guard = HandleGuard(h);
        let mut req = Vec::with_capacity(body.len() + 256);
        req.extend_from_slice(
            format!(
                "POST {path} HTTP/1.1\r\nHost: pipe.local\r\nContent-Type: application/x-protobuf\r\nContent-Length: {}\r\n",
                body.len()
            )
            .as_bytes(),
        );
        if let Some(tid) = transport_id {
            if !tid.is_empty() {
                req.extend_from_slice(format!("X-CS-Transport: {tid}\r\n").as_bytes());
            }
        }
        req.extend_from_slice(b"Connection: close\r\n\r\n");
        req.extend_from_slice(body);
        write_all(guard.0, &req).map_err(|e| format!("pipe write: {e}"))?;

        // Read the response. Connection: close makes the relay peer close the
        // pipe after the response, so EOF terminates the body.
        let mut raw: Vec<u8> = Vec::new();
        let mut header_end: Option<usize> = None;
        let mut content_length: Option<usize> = None;
        let mut tmp = [0u8; 16 * 1024];
        loop {
            let mut n: u32 = 0;
            let ok = unsafe { ReadFile(guard.0, tmp.as_mut_ptr(), tmp.len() as u32, &mut n, std::ptr::null_mut()) };
            if ok == 0 {
                let err = last_err();
                // ERROR_BROKEN_PIPE (109) after a complete response is normal.
                if header_end.is_none() && !raw.is_empty() {
                    break;
                }
                if header_end.is_some() {
                    break;
                }
                return Err(format!("pipe read: {err}"));
            }
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&tmp[..n as usize]);
            if raw.len() > 16 << 20 {
                return Err("pipe response too large".into());
            }
            if header_end.is_none() {
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    header_end = Some(pos + 4);
                    let head = String::from_utf8_lossy(&raw[..pos]).to_string();
                    for line in head.lines().skip(1) {
                        if let Some((k, v)) = line.split_once(':') {
                            if k.trim().eq_ignore_ascii_case("content-length") {
                                content_length = v.trim().parse::<usize>().ok();
                            }
                        }
                    }
                }
            }
            if let (Some(he), Some(cl)) = (header_end, content_length) {
                if raw.len() >= he + cl {
                    break;
                }
            }
        }
        let Some(he) = header_end else {
            return Err("pipe response: missing http headers".into());
        };
        let head = String::from_utf8_lossy(&raw[..he - 4]).to_string();
        let status = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| "pipe response: bad status line".to_string())?;
        let mut payload = raw[he..].to_vec();
        if let Some(cl) = content_length {
            payload.truncate(cl);
        }
        Ok((payload, status))
    }

    struct AcceptState {
        closed: bool,
        active: usize,
    }

    pub struct PipeAcceptor {
        path: String,
        state: Arc<Mutex<AcceptState>>,
    }

    impl PipeAcceptor {
        pub fn new(name: &str) -> Result<(Self, String), String> {
            let path = super::normalize_pipe_path(name)?;
            Ok((
                Self { path: path.clone(), state: Arc::new(Mutex::new(AcceptState { closed: false, active: 0 })) },
                path,
            ))
        }

        pub fn close(&self) {
            let h = {
                let mut st = self.state.lock().unwrap();
                st.closed = true;
                let h = st.active;
                st.active = 0;
                h
            };
            if h != 0 {
                let hh = h as HANDLE;
                unsafe {
                    CancelIoEx(hh, std::ptr::null());
                    CloseHandle(hh);
                }
            }
        }

        pub fn accept(&self) -> Result<PipeStream, String> {
            {
                let st = self.state.lock().unwrap();
                if st.closed {
                    return Err("pipe acceptor closed".into());
                }
            }
            let path_w = wide(&self.path);
            let h = unsafe {
                CreateNamedPipeW(
                    path_w.as_ptr(),
                    PIPE_ACCESS_DUPLEX,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    PIPE_UNLIMITED_INSTANCES,
                    64 * 1024,
                    64 * 1024,
                    0,
                    std::ptr::null(),
                )
            };
            if h == INVALID_HANDLE_VALUE {
                return Err(format!("CreateNamedPipeW: {}", last_err()));
            }
            {
                let mut st = self.state.lock().unwrap();
                if st.closed {
                    drop(st);
                    unsafe { CloseHandle(h) };
                    return Err("pipe acceptor closed".into());
                }
                st.active = h as usize;
            }
            let connected = unsafe { ConnectNamedPipe(h, std::ptr::null_mut()) };
            let mut close_here = true;
            if connected == 0 {
                let err = last_err();
                if err.raw_os_error().map(|c| c as u32) != Some(ERROR_PIPE_CONNECTED) {
                    let closed = {
                        let mut st = self.state.lock().unwrap();
                        if st.active == h as usize {
                            st.active = 0;
                            false
                        } else {
                            true
                        }
                    };
                    if closed {
                        // close() already cancelled and closed this handle.
                        close_here = false;
                    }
                    if close_here {
                        unsafe { CloseHandle(h) };
                    }
                    return Err(format!("ConnectNamedPipe: {err}"));
                }
            }
            let (closed, we_own_handle) = {
                let mut st = self.state.lock().unwrap();
                let own = st.active == h as usize;
                if own {
                    st.active = 0;
                }
                (st.closed, own)
            };
            if closed {
                if we_own_handle {
                    unsafe { CloseHandle(h) };
                }
                return Err("pipe acceptor closed".into());
            }
            Ok(PipeStream { h: h as usize, closed: AtomicBool::new(false) })
        }
    }

    pub struct PipeStream {
        h: usize,
        closed: AtomicBool,
    }

    // Named pipe HANDLEs are kernel handles usable from any thread.
    unsafe impl Send for PipeStream {}
    unsafe impl Sync for PipeStream {}

    impl PipeStream {
        pub fn read(&self, buf: &mut [u8]) -> std::io::Result<usize> {
            let h = self.h as HANDLE;
            if self.closed.load(Ordering::SeqCst) {
                return Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "pipe closed"));
            }
            let mut n: u32 = 0;
            let len = buf.len().min(u32::MAX as usize) as u32;
            let ok = unsafe { ReadFile(h, buf.as_mut_ptr(), len, &mut n, std::ptr::null_mut()) };
            if ok == 0 {
                return Err(last_err());
            }
            Ok(n as usize)
        }

        pub fn write(&self, data: &[u8]) -> std::io::Result<()> {
            if self.closed.load(Ordering::SeqCst) {
                return Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "pipe closed"));
            }
            write_all(self.h as HANDLE, data)
        }

        pub fn close(&self) {
            if self.closed.swap(true, Ordering::SeqCst) {
                return;
            }
            let h = self.h as HANDLE;
            unsafe {
                CancelIoEx(h, std::ptr::null());
                CloseHandle(h);
            }
        }
    }

    impl Drop for PipeStream {
        fn drop(&mut self) {
            self.close();
        }
    }
}

pub use imp::pipe_http_exchange;
#[cfg(not(feature = "ghost"))]
pub use imp::{PipeAcceptor, PipeStream};
