//! Minimal hand-written RFC6455 client used by the Rust WS carrier.
//!
//! Mirrors the Go Workhorse ws.go behavior: masked binary frames, ping/pong,
//! fragmented messages, close handling and the 1-byte gateway status prefix.

use std::time::Duration;

use base64::Engine;
use rand::RngCore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::proxy::{self, BoxStream, ProxyConfig};
use crate::tls::TlsFingerprintConfig;

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_FRAME_BYTES: usize = 8 << 20;

#[derive(Debug)]
pub struct WsError {
    pub status: u16,
    pub message: String,
}

impl std::fmt::Display for WsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.status > 0 {
            write!(f, "ws upgrade rejected: status {} ({})", self.status, self.message)
        } else {
            write!(f, "ws: {}", self.message)
        }
    }
}

pub struct WsClient {
    stream: BoxStream,
}

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x67452301;
    let mut h1: u32 = 0xEFCDAB89;
    let mut h2: u32 = 0x98BADCFE;
    let mut h3: u32 = 0x10325476;
    let mut h4: u32 = 0xC3D2E1F0;
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64) * 8;
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, v) in [h0, h1, h2, h3, h4].iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

pub fn ws_accept(key: &str) -> String {
    let digest = sha1(format!("{key}{WS_GUID}").as_bytes());
    base64::engine::general_purpose::STANDARD.encode(digest)
}

fn parse_ws_url(raw: &str) -> Result<(bool, String, u16, String, String), String> {
    let u = url::Url::parse(raw.trim()).map_err(|e| format!("ws dial parse: {e}"))?;
    let (tls, default_port) = match u.scheme().to_lowercase().as_str() {
        "ws" | "http" => (false, 80u16),
        "wss" | "https" => (true, 443u16),
        other => return Err(format!("ws dial unsupported scheme {other:?}")),
    };
    let host = u
        .host_str()
        .ok_or_else(|| "ws dial missing host".to_string())?
        .to_string();
    let port = u.port().unwrap_or(default_port);
    let mut path = u.path().to_string();
    if path.is_empty() {
        path = "/".into();
    }
    if let Some(q) = u.query() {
        path.push('?');
        path.push_str(q);
    }
    let orig_host = match u.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.clone(),
    };
    Ok((tls, host, port, path, orig_host))
}

impl WsClient {
    pub async fn connect(
        raw_url: &str,
        headers: &[(String, String)],
        fp: Option<&TlsFingerprintConfig>,
        proxy_cfg: Option<&ProxyConfig>,
    ) -> Result<Self, WsError> {
        let fail = |msg: String| WsError { status: 0, message: msg };
        let (tls, host, port, path, orig_host) = parse_ws_url(raw_url).map_err(fail)?;
        let addr = format!("{host}:{port}");
        let mut stream = proxy::dial_stream(&addr, tls, fp, proxy_cfg)
            .await
            .map_err(fail)?;
        let mut key_bytes = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut key_bytes);
        let ws_key = base64::engine::general_purpose::STANDARD.encode(key_bytes);
        let expected_accept = ws_accept(&ws_key);
        let mut request_host = orig_host.clone();
        for (k, v) in headers {
            if k.eq_ignore_ascii_case("host") && !v.trim().is_empty() {
                request_host = v.trim().to_string();
            }
        }
        let mut req = format!(
            "GET {path} HTTP/1.1\r\nHost: {request_host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n"
        );
        for (k, v) in headers {
            if k.eq_ignore_ascii_case("host") {
                continue;
            }
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| fail(format!("ws upgrade write: {e}")))?;
        stream.flush().await.map_err(|e| fail(format!("ws upgrade flush: {e}")))?;
        let mut head = Vec::with_capacity(256);
        let mut byte = [0u8; 1];
        loop {
            let n = tokio::time::timeout(Duration::from_secs(20), stream.read(&mut byte))
                .await
                .map_err(|_| fail("ws upgrade timeout".into()))?
                .map_err(|e| fail(format!("ws upgrade read: {e}")))?;
            if n == 0 {
                return Err(fail("ws upgrade closed before response".into()));
            }
            head.push(byte[0]);
            if head.len() >= 4 && &head[head.len() - 4..] == b"\r\n\r\n" {
                break;
            }
            if head.len() > 64 * 1024 {
                return Err(fail("ws upgrade headers too large".into()));
            }
        }
        let text = String::from_utf8_lossy(&head);
        let mut lines = text.split("\r\n");
        let status_line = lines.next().unwrap_or("");
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        if status != 101 {
            return Err(WsError {
                status,
                message: format!("unexpected status {status_line}"),
            });
        }
        let mut accept_header = String::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("sec-websocket-accept") {
                    accept_header = v.trim().to_string();
                }
            }
        }
        if !accept_header.eq_ignore_ascii_case(&expected_accept) {
            return Err(WsError {
                status,
                message: "websocket accept mismatch".into(),
            });
        }
        Ok(Self { stream })
    }

    pub async fn write_frame(&mut self, opcode: u8, payload: &[u8]) -> Result<(), String> {
        let mut hdr = Vec::with_capacity(14 + payload.len());
        hdr.push(0x80 | (opcode & 0x0f));
        let n = payload.len();
        if n < 126 {
            hdr.push(n as u8 | 0x80);
        } else if n <= 0xffff {
            hdr.push(126 | 0x80);
            hdr.extend_from_slice(&(n as u16).to_be_bytes());
        } else {
            hdr.push(127 | 0x80);
            hdr.extend_from_slice(&(n as u64).to_be_bytes());
        }
        let mut mask = [0u8; 4];
        rand::thread_rng().fill_bytes(&mut mask);
        hdr.extend_from_slice(&mask);
        let mut masked = vec![0u8; n];
        for (i, b) in payload.iter().enumerate() {
            masked[i] = b ^ mask[i % 4];
        }
        hdr.extend_from_slice(&masked);
        self.stream
            .write_all(&hdr)
            .await
            .map_err(|e| format!("ws write frame: {e}"))?;
        self.stream
            .flush()
            .await
            .map_err(|e| format!("ws flush frame: {e}"))?;
        Ok(())
    }

    async fn read_message(&mut self) -> Result<(u8, Vec<u8>), String> {
        let mut msg_opcode: Option<u8> = None;
        let mut assembled = Vec::new();
        loop {
            let mut hdr = [0u8; 2];
            self.stream
                .read_exact(&mut hdr)
                .await
                .map_err(|e| format!("ws read header: {e}"))?;
            let fin = hdr[0] & 0x80 != 0;
            let opcode = hdr[0] & 0x0f;
            let masked = hdr[1] & 0x80 != 0;
            let mut len = (hdr[1] & 0x7f) as u64;
            if len == 126 {
                let mut ext = [0u8; 2];
                self.stream.read_exact(&mut ext).await.map_err(|e| e.to_string())?;
                len = u16::from_be_bytes(ext) as u64;
            } else if len == 127 {
                let mut ext = [0u8; 8];
                self.stream.read_exact(&mut ext).await.map_err(|e| e.to_string())?;
                len = u64::from_be_bytes(ext);
            }
            if len > MAX_FRAME_BYTES as u64 {
                return Err("ws frame too large".into());
            }
            let mut mask = [0u8; 4];
            if masked {
                self.stream.read_exact(&mut mask).await.map_err(|e| e.to_string())?;
            }
            let mut data = vec![0u8; len as usize];
            if len > 0 {
                self.stream
                    .read_exact(&mut data)
                    .await
                    .map_err(|e| format!("ws read payload: {e}"))?;
            }
            if masked {
                for (i, b) in data.iter_mut().enumerate() {
                    *b ^= mask[i % 4];
                }
            }
            if opcode >= 0x8 {
                return Ok((opcode, data));
            }
            if msg_opcode.is_none() {
                msg_opcode = Some(opcode);
            }
            assembled.extend_from_slice(&data);
            if fin {
                return Ok((msg_opcode.unwrap_or(opcode), assembled));
            }
        }
    }

    /// Sends one binary frame and returns the next data message, answering
    /// ping frames transparently.
    pub async fn exchange_raw(&mut self, payload: &[u8]) -> Result<Vec<u8>, String> {
        self.write_frame(0x2, payload).await?;
        loop {
            let (opcode, data) = self.read_message().await?;
            match opcode {
                0x1 | 0x2 => return Ok(data),
                0x8 => return Err("ws closed".into()),
                0x9 => {
                    self.write_frame(0xa, &data).await?;
                }
                0xa => {}
                _ => {}
            }
        }
    }

    pub async fn close(mut self) {
        let _ = self.write_frame(0x8, &[]).await;
    }
}

/// Decodes the gateway WS action-frame reply prefix:
/// 0x00 + payload => 200, 0x01 + uint16BE status + message => error status.
pub fn decode_gateway_reply(data: &[u8]) -> (Vec<u8>, u16, String) {
    if data.is_empty() {
        return (Vec::new(), 200, String::new());
    }
    if data[0] == 0 {
        return (data[1..].to_vec(), 200, String::new());
    }
    if data[0] == 1 && data.len() >= 3 {
        let status = u16::from_be_bytes([data[1], data[2]]);
        return (Vec::new(), status, String::from_utf8_lossy(&data[3..]).to_string());
    }
    (Vec::new(), 500, "bad ws response prefix".into())
}

pub fn build_action_frame(body: &[u8], transport_id: Option<&str>) -> Vec<u8> {
    match transport_id {
        None => {
            let mut out = Vec::with_capacity(1 + body.len());
            out.push(1);
            out.extend_from_slice(body);
            out
        }
        Some(tid) => {
            let tid = tid.as_bytes();
            let mut out = Vec::with_capacity(3 + tid.len() + body.len());
            out.push(2);
            out.extend_from_slice(&(tid.len() as u16).to_be_bytes());
            out.extend_from_slice(tid);
            out.extend_from_slice(body);
            out
        }
    }
}
