use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use base64::Engine;
use serde::Deserialize;
use serde_json::Value;

const STANDARD: base64::engine::general_purpose::GeneralPurpose = base64::engine::general_purpose::STANDARD;

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ImplantConfig {
    #[serde(default)]
    pub listener_id: String,
    #[serde(default)]
    pub server_url: String,
    #[serde(default)]
    pub implant_uuid: String,
    #[serde(default)]
    pub key_id: String,
    #[serde(default)]
    pub private_key: String,
    #[serde(default)]
    pub server_public_key: String,
    #[serde(default)]
    pub server_key_epoch: u32,
    #[serde(default)]
    pub cold_root_public_key: String,
    #[serde(default)]
    pub sleep_sec: u32,
    #[serde(default)]
    pub jitter_pct: u32,
    #[serde(default)]
    pub kill_date_unix: i64,
    #[serde(default)]
    pub max_concurrent_tasks: u32,
    #[serde(default)]
    pub rekey_after_sec: u32,
    #[serde(default)]
    pub rekey_after_bytes: u64,
    #[serde(default)]
    pub tls_fingerprint: Option<Value>,
    #[serde(default)]
    pub proxy_url: Option<String>,
    #[serde(default)]
    pub endpoints: Vec<EndpointConfig>,
    #[serde(default)]
    pub edge: Option<Value>,
    #[serde(default)]
    pub beacon_shaping: Option<Value>,
    #[serde(skip)]
    pub config_path: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct EndpointConfig {
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub transport: String,
    #[serde(default)]
    pub priority: u32,
}

#[derive(Debug, Clone)]
pub struct Keys {
    pub static_private: [u8; 32],
    pub static_public: [u8; 32],
    pub peer_static: [u8; 32],
    pub cold_root: Option<[u8; 32]>,
}

fn decode_fixed<const N: usize>(value: &str, what: &str) -> Result<[u8; N], String> {
    let raw = STANDARD
        .decode(value.trim())
        .map_err(|e| format!("config: decode {what}: {e}"))?;
    if raw.len() != N {
        return Err(format!("config: {what} must be {N} bytes, got {}", raw.len()));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&raw);
    Ok(out)
}

impl ImplantConfig {
    pub fn load(path: Option<&str>) -> Result<Self, String> {
        if let Some(p) = path.filter(|p| !p.trim().is_empty()) {
            let raw = fs::read_to_string(p).map_err(|e| format!("config: read {p}: {e}"))?;
            let mut cfg: ImplantConfig = serde_json::from_str(&raw).map_err(|e| format!("config: parse {p}: {e}"))?;
            cfg.config_path = p.to_string();
            return cfg.validate();
        }
        let embedded = env!("WORKHORSE_EMBEDDED_CONFIG_B64");
        if !embedded.is_empty() {
            let raw = STANDARD
                .decode(embedded)
                .map_err(|e| format!("config: decode embedded config: {e}"))?;
            let mut cfg: ImplantConfig =
                serde_json::from_slice(&raw).map_err(|e| format!("config: parse embedded: {e}"))?;
            cfg.config_path = "implant.json".into();
            return cfg.validate();
        }
        let mut cfg: ImplantConfig = serde_json::from_str(
            &fs::read_to_string("implant.json").map_err(|e| format!("config: read implant.json: {e}"))?,
        )
        .map_err(|e| format!("config: parse implant.json: {e}"))?;
        cfg.config_path = "implant.json".into();
        cfg.validate()
    }

    fn validate(mut self) -> Result<Self, String> {
        if self.implant_uuid.trim().is_empty() {
            return Err("config: implant_uuid required".into());
        }
        if self.server_url.trim().is_empty() && self.endpoints.is_empty() {
            return Err("config: server_url or endpoints required".into());
        }
        if self.sleep_sec == 0 {
            self.sleep_sec = 1;
        }
        if self.jitter_pct == 0 {
            self.jitter_pct = 10;
        }
        if self.max_concurrent_tasks == 0 {
            self.max_concurrent_tasks = 4;
        }
        if self.max_concurrent_tasks > 32 {
            self.max_concurrent_tasks = 32;
        }
        let _ = decode_fixed::<32>(&self.private_key, "private_key")?;
        let _ = decode_fixed::<32>(&self.server_public_key, "server_public_key")?;
        if !self.cold_root_public_key.trim().is_empty() {
            let _ = decode_fixed::<32>(&self.cold_root_public_key, "cold_root_public_key")?;
        }
        Ok(self)
    }

    pub fn keys(&self) -> Result<Keys, String> {
        let static_private = decode_fixed::<32>(&self.private_key, "private_key")?;
        let static_public = x25519_dalek::x25519(static_private, x25519_dalek::X25519_BASEPOINT_BYTES);
        let peer_static = decode_fixed::<32>(&self.server_public_key, "server_public_key")?;
        let cold_root = if self.cold_root_public_key.trim().is_empty() {
            None
        } else {
            Some(decode_fixed::<32>(&self.cold_root_public_key, "cold_root_public_key")?)
        };
        Ok(Keys { static_private, static_public, peer_static, cold_root })
    }

    pub fn peer_static_epoch(&self) -> u32 {
        if self.server_key_epoch == 0 { 1 } else { self.server_key_epoch }
    }

    pub fn effective_rekey_after_sec(&self) -> u32 {
        if self.rekey_after_sec == 0 { 6 * 60 * 60 } else { self.rekey_after_sec }
    }

    pub fn effective_rekey_after_bytes(&self) -> u64 {
        if self.rekey_after_bytes == 0 { 64 << 20 } else { self.rekey_after_bytes }
    }

    pub fn kill_date_reached(&self, now_unix: i64) -> bool {
        self.kill_date_unix > 0 && now_unix > self.kill_date_unix
    }

    /// HTTP-family carrier base URLs in configured order (Phase 1: http/https only).
    pub fn http_endpoints(&self) -> Vec<String> {
        let mut list: Vec<(u32, String)> = self
            .endpoints
            .iter()
            .filter(|e| !e.url.trim().is_empty())
            .filter(|e| {
                let tr = e.transport.to_lowercase();
                let lower = e.url.to_lowercase();
                (tr.is_empty() || tr == "http") && (lower.starts_with("http://") || lower.starts_with("https://"))
            })
            .map(|e| (e.priority, e.url.trim_end_matches('/').to_string()))
            .collect();
        if list.is_empty() && !self.server_url.trim().is_empty() {
            let lower = self.server_url.to_lowercase();
            if lower.starts_with("http://") || lower.starts_with("https://") {
                list.push((0, self.server_url.trim_end_matches('/').to_string()));
            }
        }
        list.sort_by_key(|(p, _)| *p);
        list.into_iter().map(|(_, u)| u).collect()
    }

    pub fn target_host(&self) -> Option<String> {
        let first = self.http_endpoints().into_iter().next()?;
        url::Url::parse(&first).ok()?.host_str().map(|s| s.to_string())
    }
}

pub fn key_map(prefix: &str) -> BTreeMap<String, PathBuf> {
    let _ = prefix;
    BTreeMap::new()
}
