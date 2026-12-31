//! Outbound single-hop HTTP CONNECT / SOCKS5 dialer for Rust carriers.
//!
//! Mirrors the Go Workhorse proxy chain for raw TCP/WS/DNS carriers. HTTP and
//! DoH requests use reqwest's built-in proxy support (including userinfo
//! authentication); this module handles the stream carriers that reqwest
//! cannot expose. Credentials are never logged.

use std::net::SocketAddr;
use std::time::Duration;

use base64::Engine;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::tls::TlsFingerprintConfig;

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}
pub type BoxStream = Box<dyn AsyncStream>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyScheme {
    Http,
    Https,
    Socks5,
}

#[derive(Debug, Clone)]
pub struct ProxyConfig {
    pub scheme: ProxyScheme,
    pub host: String,
    pub port: u16,
    pub user: Option<String>,
    pub pass: Option<String>,
}

pub fn split_host_port(addr: &str) -> Result<(String, u16), String> {
    let trimmed = addr.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let end = rest.find(']').ok_or_else(|| format!("invalid host:port {addr:?}"))?;
        let host = rest[..end].to_string();
        let after = &rest[end + 1..];
        let port = after
            .strip_prefix(':')
            .ok_or_else(|| format!("missing port in {addr:?}"))?
            .parse::<u16>()
            .map_err(|_| format!("invalid port in {addr:?}"))?;
        return Ok((host, port));
    }
    let idx = trimmed
        .rfind(':')
        .ok_or_else(|| format!("missing port in {addr:?}"))?;
    let host = trimmed[..idx].to_string();
    let port = trimmed[idx + 1..]
        .parse::<u16>()
        .map_err(|_| format!("invalid port in {addr:?}"))?;
    if host.is_empty() {
        return Err(format!("missing host in {addr:?}"));
    }
    Ok((host, port))
}

impl ProxyConfig {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let u = url::Url::parse(raw.trim()).map_err(|e| format!("config: parse proxy_url: {e}"))?;
        let scheme = match u.scheme().to_lowercase().as_str() {
            "http" => ProxyScheme::Http,
            "https" => ProxyScheme::Https,
            "socks5" | "socks5h" => ProxyScheme::Socks5,
            other => return Err(format!("config: unsupported proxy_url scheme {other:?}")),
        };
        let host = u
            .host_str()
            .ok_or_else(|| "config: proxy_url missing host".to_string())?
            .to_string();
        let port = u
            .port()
            .ok_or_else(|| "config: proxy_url host must include a port".to_string())?;
        let user = if u.username().is_empty() {
            None
        } else {
            Some(u.username().to_string())
        };
        let pass = u.password().map(|p| p.to_string());
        Ok(Self { scheme, host, port, user, pass })
    }

    pub async fn connect(&self, target_host: &str, target_port: u16) -> Result<BoxStream, String> {
        let proxy_stream = dial_tcp_direct(&self.host, self.port).await?;
        let mut stream: BoxStream = if self.scheme == ProxyScheme::Https {
            let cfg = crate::tls::build_client_config(None, &[])?;
            let connector = tokio_rustls::TlsConnector::from(cfg);
            let sni = crate::tls::server_name_for(&self.host, None)?;
            let tls_stream = tokio::time::timeout(Duration::from_secs(20), connector.connect(sni, proxy_stream))
                .await
                .map_err(|_| "proxy tls handshake timeout".to_string())?
                .map_err(|e| format!("proxy tls handshake: {e}"))?;
            Box::new(tls_stream)
        } else {
            Box::new(proxy_stream)
        };
        match self.scheme {
            ProxyScheme::Http | ProxyScheme::Https => {
                self.http_connect(&mut stream, target_host, target_port).await?;
            }
            ProxyScheme::Socks5 => {
                self.socks5_connect(&mut stream, target_host, target_port).await?;
            }
        }
        Ok(stream)
    }

    async fn http_connect(&self, stream: &mut BoxStream, host: &str, port: u16) -> Result<(), String> {
        let target = format!("{host}:{port}");
        let mut req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
        if let Some(user) = &self.user {
            let pass = self.pass.as_deref().unwrap_or("");
            let token = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
            req.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
        }
        req.push_str("\r\n");
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| format!("proxy connect write: {e}"))?;
        stream.flush().await.map_err(|e| format!("proxy connect flush: {e}"))?;
        let mut head = Vec::with_capacity(256);
        let mut byte = [0u8; 1];
        loop {
            let n = tokio::time::timeout(Duration::from_secs(20), stream.read(&mut byte))
                .await
                .map_err(|_| "proxy connect response timeout".to_string())?
                .map_err(|e| format!("proxy connect read: {e}"))?;
            if n == 0 {
                return Err("proxy closed before CONNECT response".into());
            }
            head.push(byte[0]);
            if head.len() >= 4 && &head[head.len() - 4..] == b"\r\n\r\n" {
                break;
            }
            if head.len() > 16 * 1024 {
                return Err("proxy CONNECT response header too large".into());
            }
        }
        let text = String::from_utf8_lossy(&head);
        let status_line = text.lines().next().unwrap_or("");
        let mut parts = status_line.split_whitespace();
        let _proto = parts.next();
        let code: u16 = parts
            .next()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| format!("invalid proxy CONNECT status line {status_line:?}"))?;
        if !(200..300).contains(&code) {
            return Err(format!("proxy connect rejected: status {code}"));
        }
        Ok(())
    }

    async fn socks5_connect(&self, stream: &mut BoxStream, host: &str, port: u16) -> Result<(), String> {
        let has_auth = self.user.is_some();
        if let Some(user) = &self.user {
            if user.len() > 255 || self.pass.as_deref().unwrap_or("").len() > 255 {
                return Err("socks5 credentials too long".into());
            }
        }
        let methods: &[u8] = if has_auth { &[5, 2, 0, 2] } else { &[5, 1, 0] };
        stream.write_all(methods).await.map_err(|e| format!("socks5 greeting: {e}"))?;
        let mut rep = [0u8; 2];
        stream.read_exact(&mut rep).await.map_err(|e| format!("socks5 method reply: {e}"))?;
        if rep[0] != 5 {
            return Err("invalid socks5 version".into());
        }
        match rep[1] {
            0 => {}
            2 => {
                let Some(user) = &self.user else {
                    return Err("socks5 proxy requires authentication".into());
                };
                let pass = self.pass.as_deref().unwrap_or("");
                let mut auth = vec![1u8, user.len() as u8];
                auth.extend_from_slice(user.as_bytes());
                auth.push(pass.len() as u8);
                auth.extend_from_slice(pass.as_bytes());
                stream.write_all(&auth).await.map_err(|e| format!("socks5 auth write: {e}"))?;
                let mut ar = [0u8; 2];
                stream.read_exact(&mut ar).await.map_err(|e| format!("socks5 auth reply: {e}"))?;
                if ar[1] != 0 {
                    return Err("socks5 authentication rejected".into());
                }
            }
            other => return Err(format!("socks5 no acceptable auth method ({other})")),
        }
        let mut req = vec![5u8, 1, 0];
        if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            match ip {
                std::net::IpAddr::V4(v4) => {
                    req.push(1);
                    req.extend_from_slice(&v4.octets());
                }
                std::net::IpAddr::V6(v6) => {
                    req.push(4);
                    req.extend_from_slice(&v6.octets());
                }
            }
        } else {
            if host.is_empty() || host.len() > 255 {
                return Err("socks5 target host invalid".into());
            }
            req.push(3);
            req.push(host.len() as u8);
            req.extend_from_slice(host.as_bytes());
        }
        req.extend_from_slice(&port.to_be_bytes());
        stream.write_all(&req).await.map_err(|e| format!("socks5 connect write: {e}"))?;
        let mut head = [0u8; 4];
        stream.read_exact(&mut head).await.map_err(|e| format!("socks5 connect reply: {e}"))?;
        if head[0] != 5 || head[1] != 0 {
            return Err(format!("socks5 connect failed: reply={}", head[1]));
        }
        let skip = match head[3] {
            1 => 4usize,
            3 => {
                let mut l = [0u8; 1];
                stream.read_exact(&mut l).await.map_err(|e| format!("socks5 reply addr len: {e}"))?;
                l[0] as usize
            }
            4 => 16usize,
            other => return Err(format!("socks5 reply address type {other}")),
        };
        let mut discard = vec![0u8; skip + 2];
        stream
            .read_exact(&mut discard)
            .await
            .map_err(|e| format!("socks5 reply address: {e}"))?;
        Ok(())
    }
}

pub async fn dial_tcp_direct(host: &str, port: u16) -> Result<TcpStream, String> {
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| format!("dns resolve {host}: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("no addresses for {host}:{port}"));
    }
    let mut last_err = String::new();
    for addr in addrs {
        match tokio::time::timeout(Duration::from_secs(15), TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Ok(Err(e)) => last_err = format!("tcp connect {addr}: {e}"),
            Err(_) => last_err = format!("tcp connect {addr}: timeout"),
        }
    }
    Err(last_err)
}

/// Dials a raw carrier stream, optionally through a single proxy and/or
/// wrapped in outer TLS with the configured fingerprint subset.
pub async fn dial_stream(
    addr: &str,
    tls: bool,
    fp: Option<&TlsFingerprintConfig>,
    proxy: Option<&ProxyConfig>,
) -> Result<BoxStream, String> {
    let (host, port) = split_host_port(addr)?;
    let inner: BoxStream = match proxy {
        Some(p) => {
            tokio::time::timeout(Duration::from_secs(20), p.connect(&host, port))
                .await
                .map_err(|_| "proxy connect timeout".to_string())??
        }
        None => Box::new(dial_tcp_direct(&host, port).await?),
    };
    if !tls {
        return Ok(inner);
    }
    let cfg = crate::tls::build_client_config(fp, &[])?;
    let connector = tokio_rustls::TlsConnector::from(cfg);
    let sni = crate::tls::server_name_for(&host, fp)?;
    let tls_stream = tokio::time::timeout(Duration::from_secs(20), connector.connect(sni, inner))
        .await
        .map_err(|_| "tls handshake timeout".to_string())?
        .map_err(|e| format!("tls handshake: {e}"))?;
    Ok(Box::new(tls_stream))
}
