//! Structured L1 shaping profile/codec ported from internal/shaping: gate
//! token HMAC, reversible transform pipeline (gzip/xor/xchacha20), encoding,
//! JSON/form/template/raw placements, and request/response shaping.

use std::collections::BTreeMap;
use std::io::{Read, Write};

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

pub const GATE_TOKEN_VERSION: &str = "cyberstrike-edge-gate-v1";
pub const ENCODING_BASE64URL: &str = "base64url_nopad";
pub const ENCODING_BASE64STD: &str = "base64_std";
pub const ENCODING_HEX: &str = "hex";
pub const PLACEMENT_JSON: &str = "json";
pub const PLACEMENT_FORM: &str = "form";
pub const PLACEMENT_TEMPLATE: &str = "template";
pub const PLACEMENT_RAW: &str = "raw";
pub const PLACEMENT_HEADER: &str = "header";
pub const PLACEMENT_COOKIE: &str = "cookie";
pub const PLACEMENT_QUERY: &str = "query";
pub const TOKEN_IN_HEADER: &str = "header";
pub const TOKEN_IN_QUERY: &str = "query";
pub const ALPHABET_ALNUM: &str = "alnum_lower";
pub const ALPHABET_HEX: &str = "hex_lower";
pub const TRANSFORM_GZIP: &str = "gzip";
pub const TRANSFORM_XOR: &str = "xor";
pub const TRANSFORM_XCHACHA20: &str = "xchacha20";

const MAX_TRANSFORM_KEY_BYTES: usize = 64;
const MAX_DECODED_PAYLOAD_BYTES: usize = 8 << 20;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TransformSpec {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct GateSpec {
    pub token_in: String,
    pub token_header: String,
    pub token_param: String,
    pub token_prefix: String,
    pub window_sec: u32,
    pub skew_slices: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct UpstreamSpec {
    pub encoding: String,
    pub content_type: String,
    pub placement: String,
    pub template: String,
    pub transforms: Vec<TransformSpec>,
    pub payload_field: String,
    pub timestamp_field: String,
    pub chaff_field: String,
    pub extra_fields: BTreeMap<String, Value>,
    pub passthrough_headers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct DownstreamSpec {
    pub status_code: i32,
    pub content_type: String,
    pub encoding: String,
    pub placement: String,
    pub template: String,
    pub transforms: Vec<TransformSpec>,
    pub payload_field: String,
    pub timestamp_field: String,
    pub chaff_field: String,
    pub extra_fields: BTreeMap<String, Value>,
    pub headers: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ChaffSpec {
    pub min_bytes: i32,
    pub max_bytes: i32,
    pub alphabet: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Profile {
    pub hosts: Vec<String>,
    pub methods: Vec<String>,
    pub paths: Vec<String>,
    pub route_mode: String,
    pub gate: GateSpec,
    pub upstream: UpstreamSpec,
    pub downstream: DownstreamSpec,
    pub chaff: ChaffSpec,
}

#[derive(Debug, Clone)]
pub struct ShapedRequest {
    pub method: String,
    pub path: String,
    pub query: String,
    pub host: String,
    pub header: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

pub fn parse_profile(data: &[u8]) -> Result<Profile, String> {
    let mut p: Profile = serde_json::from_slice(data).map_err(|e| format!("shaping: parse profile: {e}"))?;
    p.normalize()?;
    Ok(p)
}

fn canonical_header_key(name: &str) -> String {
    name.split('-')
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                None => String::new(),
                Some(first) => {
                    let mut out = first.to_ascii_uppercase().to_string();
                    out.push_str(&chars.as_str().to_ascii_lowercase());
                    out
                }
            }
        })
        .collect::<Vec<_>>()
        .join("-")
}

fn normalize_encoding(where_: &str, encoding: &str) -> Result<(), String> {
    match encoding {
        ENCODING_BASE64URL | ENCODING_BASE64STD | ENCODING_HEX => Ok(()),
        _ => Err(format!("shaping: {where_} encoding {encoding:?} unsupported")),
    }
}

fn normalize_placement(where_: &str, placement: &str) -> Result<(), String> {
    match placement {
        PLACEMENT_JSON | PLACEMENT_FORM | PLACEMENT_TEMPLATE | PLACEMENT_RAW
        | PLACEMENT_HEADER | PLACEMENT_COOKIE | PLACEMENT_QUERY => {
            if where_ == "downstream" && placement == PLACEMENT_QUERY {
                return Err(format!("shaping: downstream placement {placement:?} unsupported"));
            }
            Ok(())
        }
        _ => Err(format!("shaping: {where_} placement {placement:?} unsupported")),
    }
}

fn is_body_placement(placement: &str) -> bool {
    matches!(placement, PLACEMENT_JSON | PLACEMENT_FORM | PLACEMENT_TEMPLATE | PLACEMENT_RAW)
}

fn is_token_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || b"!#$%&'*+-.^_`|~".contains(&b)
        })
}

fn valid_header_value(v: &str) -> bool {
    !v.contains(['\r', '\n', '\0'])
}

fn normalize_header_name(where_: &str, label: &str, raw: &str) -> Result<String, String> {
    let canonical = canonical_header_key(raw.trim());
    if canonical.is_empty() || !is_token_name(&canonical) {
        return Err(format!("shaping: {where_} {label} header name {raw:?} is invalid"));
    }
    Ok(canonical)
}

fn normalize_carrier_fields(
    where_: &str,
    placement: &str,
    payload: &mut String,
    chaff: &mut String,
    timestamp: &mut String,
    extra: &mut BTreeMap<String, Value>,
    reserved: &BTreeMap<String, String>,
) -> Result<(), String> {
    if is_body_placement(placement) {
        return validate_field_set(where_, payload, chaff, timestamp, extra);
    }
    let mut seen: BTreeMap<String, String> = BTreeMap::new();
    let mut check = |name: &mut String, label: &str| -> Result<(), String> {
        if name.is_empty() {
            return Ok(());
        }
        if placement == PLACEMENT_HEADER {
            *name = normalize_header_name(where_, label, name)?;
        } else if !is_token_name(name) {
            return Err(format!("shaping: {where_} {label} name {name:?} is invalid"));
        }
        let key = name.to_ascii_lowercase();
        if let Some(prev) = seen.get(&key) {
            return Err(format!("shaping: {where_} field {name:?} collides with {prev}"));
        }
        seen.insert(key.clone(), label.to_string());
        if let Some(r) = reserved.get(&key) {
            return Err(format!("shaping: {where_} field {name:?} collides with {r}"));
        }
        Ok(())
    };
    check(payload, "payload")?;
    check(chaff, "chaff")?;
    check(timestamp, "timestamp")?;
    let mut out = BTreeMap::new();
    let mut names: Vec<String> = extra.keys().cloned().collect();
    names.sort();
    for name in names {
        let value = extra.get(&name).cloned().unwrap_or(Value::Null);
        let mut canonical = if placement == PLACEMENT_HEADER {
            normalize_header_name(where_, "extra", &name)?
        } else {
            name.clone()
        };
        check(&mut canonical, "extra field")?;
        if placement == PLACEMENT_HEADER && !valid_header_value(&stringify_extra_value(&value)) {
            return Err(format!("shaping: {where_} extra header {canonical:?} value contains forbidden characters"));
        }
        out.insert(canonical, value);
    }
    *extra = out;
    Ok(())
}

fn validate_transforms(where_: &str, transforms: &mut [TransformSpec]) -> Result<(), String> {
    if transforms.len() > 8 {
        return Err(format!("shaping: {where_}.transforms must have at most 8 entries"));
    }
    for (i, tf) in transforms.iter_mut().enumerate() {
        tf.kind = tf.kind.trim().to_ascii_lowercase();
        match tf.kind.as_str() {
            TRANSFORM_GZIP => {
                if !tf.key.trim().is_empty() {
                    return Err(format!("shaping: {where_}.transforms[{i}] gzip does not accept a key"));
                }
            }
            TRANSFORM_XOR => {
                let key = hex::decode(tf.key.trim())
                    .map_err(|_| format!("shaping: {where_}.transforms[{i}] xor requires a hex key of 1..{MAX_TRANSFORM_KEY_BYTES} bytes"))?;
                if key.is_empty() || key.len() > MAX_TRANSFORM_KEY_BYTES {
                    return Err(format!("shaping: {where_}.transforms[{i}] xor requires a hex key of 1..{MAX_TRANSFORM_KEY_BYTES} bytes"));
                }
            }
            TRANSFORM_XCHACHA20 => {
                let key = hex::decode(tf.key.trim())
                    .map_err(|_| format!("shaping: {where_}.transforms[{i}] xchacha20 requires a 32-byte hex key"))?;
                if key.len() != 32 {
                    return Err(format!("shaping: {where_}.transforms[{i}] xchacha20 requires a 32-byte hex key"));
                }
            }
            _ => {
                return Err(format!("shaping: {where_}.transforms[{i}] unsupported transform {:?}", tf.kind));
            }
        }
    }
    Ok(())
}

fn parse_template(template: &str) -> Result<(Vec<String>, Vec<String>), String> {
    if template.is_empty() {
        return Err("template required".into());
    }
    if template.len() > 4096 {
        return Err("template too long".into());
    }
    if template.contains('\0') {
        return Err("template contains NUL".into());
    }
    let bytes = template.as_bytes();
    let mut segs = Vec::new();
    let mut vars = Vec::new();
    let mut last = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'{' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
            // find closing }}
            let mut j = i + 2;
            let mut valid = true;
            while j + 1 < bytes.len() && !(bytes[j] == b'}' && bytes[j + 1] == b'}') {
                let c = bytes[j] as char;
                if !(c.is_ascii_alphanumeric() || c == '_' || c == ':' || c == '.' || c == '-') {
                    valid = false;
                }
                j += 1;
            }
            if j + 1 >= bytes.len() || !valid {
                return Err("template has malformed placeholder".into());
            }
            let literal = &template[last..i];
            if literal.contains("{{") || literal.contains("}}") {
                return Err("template has malformed placeholder".into());
            }
            segs.push(literal.to_string());
            vars.push(template[i + 2..j].to_string());
            last = j + 2;
            i = j + 2;
        } else {
            i += 1;
        }
    }
    let tail = &template[last..];
    if tail.contains("{{") || tail.contains("}}") {
        return Err("template has malformed placeholder".into());
    }
    segs.push(tail.to_string());
    Ok((segs, vars))
}

fn validate_template(template: &str, extra: &BTreeMap<String, Value>) -> Result<(), String> {
    let (segs, vars) = parse_template(template)?;
    let mut payload_count = 0;
    for (i, v) in vars.iter().enumerate() {
        match v.as_str() {
            "payload" => payload_count += 1,
            "ts" | "chaff" => {}
            other if other.starts_with("extra:") => {
                let name = &other["extra:".len()..];
                if !extra.contains_key(name) {
                    return Err(format!("template references missing extra field {name:?}"));
                }
            }
            other => {
                return Err(format!(
                    "template placeholder {other:?} unsupported (want payload, ts, chaff or extra:NAME)"
                ));
            }
        }
        if i > 0 && segs[i].is_empty() {
            return Err("template placeholders must be separated by literal text".into());
        }
    }
    if payload_count != 1 {
        return Err(format!(
            "template must contain exactly one {{{{payload}}}} placeholder (found {payload_count})"
        ));
    }
    Ok(())
}

fn validate_field_set(
    where_: &str,
    payload: &str,
    chaff: &str,
    timestamp: &str,
    extra: &BTreeMap<String, Value>,
) -> Result<(), String> {
    let mut fields: BTreeMap<&str, &str> = BTreeMap::new();
    if payload.is_empty() {
        return Err(format!("shaping: {where_} payload_field required"));
    }
    fields.insert(payload, "payload");
    for (v, label) in [(chaff, "chaff"), (timestamp, "timestamp")] {
        if v.is_empty() {
            continue;
        }
        if let Some(prev) = fields.insert(v, label) {
            return Err(format!("shaping: {where_} field {v:?} collides with {prev}"));
        }
    }
    for name in extra.keys() {
        if name.is_empty() {
            return Err(format!("shaping: {where_} empty extra field"));
        }
        if let Some(prev) = fields.insert(name.as_str(), "extra field") {
            return Err(format!("shaping: {where_} field {name:?} collides with {prev}"));
        }
    }
    Ok(())
}

impl Profile {
    pub fn normalize(&mut self) -> Result<(), String> {
        if self.hosts.is_empty() {
            return Err("shaping: hosts required".into());
        }
        for h in self.hosts.iter_mut() {
            *h = h.trim().to_string();
            if h.is_empty() {
                return Err("shaping: empty host".into());
            }
        }
        if self.methods.is_empty() {
            self.methods = vec!["POST".into()];
        }
        for m in self.methods.iter_mut() {
            *m = m.trim().to_ascii_uppercase();
            if m.is_empty() {
                return Err("shaping: empty method".into());
            }
        }
        if self.paths.is_empty() {
            return Err("shaping: paths required".into());
        }
        for p in self.paths.iter_mut() {
            *p = p.trim().to_string();
            if !p.starts_with('/') {
                return Err(format!("shaping: path {p:?} must start with /"));
            }
        }
        self.route_mode = self.route_mode.trim().to_ascii_lowercase();
        match self.route_mode.as_str() {
            "" | "first" => self.route_mode.clear(),
            "random" => {}
            other => return Err(format!("shaping: route_mode {other:?} unsupported (want first or random)")),
        }
        // Gate defaults/validation.
        if self.gate.token_in.is_empty() {
            self.gate.token_in = TOKEN_IN_HEADER.into();
        }
        if self.gate.token_in != TOKEN_IN_HEADER && self.gate.token_in != TOKEN_IN_QUERY {
            return Err(format!("shaping: gate.token_in {:?} unsupported", self.gate.token_in));
        }
        if self.gate.token_in == TOKEN_IN_HEADER && self.gate.token_header.is_empty() {
            self.gate.token_header = "X-Request-Trace".into();
        }
        if self.gate.token_in == TOKEN_IN_HEADER {
            let canonical = canonical_header_key(self.gate.token_header.trim());
            if canonical.is_empty() || canonical.contains([' ', '\t', '\r', '\n', ':']) {
                return Err("shaping: invalid gate.token_header".into());
            }
            self.gate.token_header = canonical;
        }
        if self.gate.token_in == TOKEN_IN_QUERY && self.gate.token_param.is_empty() {
            self.gate.token_param = "trace".into();
        }
        if self.gate.token_in == TOKEN_IN_QUERY
            && (self.gate.token_param.is_empty() || self.gate.token_param.contains(['&', '=', '?', '#']))
        {
            return Err("shaping: invalid gate.token_param".into());
        }
        if self.gate.token_prefix.is_empty() {
            self.gate.token_prefix = "tr-".into();
        }
        if self.gate.window_sec == 0 {
            self.gate.window_sec = 120;
        }
        if self.gate.window_sec < 10 || self.gate.window_sec > 600 {
            return Err(format!("shaping: gate.window_sec {} outside [10,600]", self.gate.window_sec));
        }
        if self.gate.skew_slices == 0 {
            self.gate.skew_slices = 1;
        }
        if self.gate.skew_slices > 4 {
            return Err("shaping: gate.skew_slices must be <= 4".into());
        }

        // Upstream defaults/validation.
        if self.upstream.encoding.is_empty() {
            self.upstream.encoding = ENCODING_BASE64URL.into();
        }
        normalize_encoding("upstream", &self.upstream.encoding)?;
        if self.upstream.placement.is_empty() {
            self.upstream.placement = PLACEMENT_JSON.into();
        }
        normalize_placement("upstream", &self.upstream.placement)?;
        validate_transforms("upstream", &mut self.upstream.transforms)?;
        if self.upstream.placement == PLACEMENT_TEMPLATE {
            validate_template(&self.upstream.template, &self.upstream.extra_fields)
                .map_err(|e| format!("shaping: upstream.template: {e}"))?;
        } else if !self.upstream.template.is_empty() {
            return Err("shaping: upstream.template requires placement \"template\"".into());
        }
        if self.upstream.content_type.is_empty() && is_body_placement(&self.upstream.placement) {
            self.upstream.content_type = match self.upstream.placement.as_str() {
                PLACEMENT_FORM => "application/x-www-form-urlencoded".into(),
                PLACEMENT_TEMPLATE => "text/plain; charset=utf-8".into(),
                PLACEMENT_RAW => "application/octet-stream".into(),
                _ => "application/json".into(),
            };
        }
        if !valid_header_value(&self.upstream.content_type) {
            return Err("shaping: upstream content_type contains forbidden characters".into());
        }
        match self.upstream.placement.as_str() {
            PLACEMENT_HEADER => {
                if self.upstream.payload_field.is_empty() {
                    self.upstream.payload_field = "X-CS-Data".into();
                }
                if self.upstream.chaff_field.is_empty() {
                    self.upstream.chaff_field = "X-CS-Pad".into();
                }
                if self.upstream.timestamp_field.is_empty() {
                    self.upstream.timestamp_field = "X-CS-Ts".into();
                }
            }
            PLACEMENT_COOKIE => {
                if self.upstream.payload_field.is_empty() {
                    self.upstream.payload_field = "sid".into();
                }
                if self.upstream.chaff_field.is_empty() {
                    self.upstream.chaff_field = "pad".into();
                }
                if self.upstream.timestamp_field.is_empty() {
                    self.upstream.timestamp_field = "ts".into();
                }
            }
            PLACEMENT_QUERY => {
                if self.upstream.payload_field.is_empty() {
                    self.upstream.payload_field = "p".into();
                }
                if self.upstream.chaff_field.is_empty() {
                    self.upstream.chaff_field = "pad".into();
                }
                if self.upstream.timestamp_field.is_empty() {
                    self.upstream.timestamp_field = "ts".into();
                }
            }
            _ => {
                if self.upstream.payload_field.is_empty() {
                    self.upstream.payload_field = "meta".into();
                }
                if self.upstream.chaff_field.is_empty() {
                    self.upstream.chaff_field = "pad".into();
                }
                if self.upstream.timestamp_field.is_empty() {
                    self.upstream.timestamp_field = "ts".into();
                }
            }
        }
        if self.upstream.passthrough_headers.is_empty() {
            self.upstream.passthrough_headers = vec!["X-CS-Transport".into()];
        }
        let up_placement = self.upstream.placement.clone();
        let mut reserved: BTreeMap<String, String> = BTreeMap::new();
        if up_placement == PLACEMENT_HEADER {
            reserved.insert("content-type".into(), "content type".into());
            if self.gate.token_in == TOKEN_IN_HEADER {
                reserved.insert(self.gate.token_header.to_ascii_lowercase(), "gate token header".into());
            }
        } else if up_placement == PLACEMENT_QUERY && self.gate.token_in == TOKEN_IN_QUERY {
            reserved.insert(self.gate.token_param.to_ascii_lowercase(), "gate token parameter".into());
        }
        normalize_carrier_fields(
            "upstream",
            &up_placement,
            &mut self.upstream.payload_field,
            &mut self.upstream.chaff_field,
            &mut self.upstream.timestamp_field,
            &mut self.upstream.extra_fields,
            &reserved,
        )?;

        // Downstream defaults/validation.
        if self.downstream.status_code == 0 {
            self.downstream.status_code = 200;
        }
        if !(200..=299).contains(&self.downstream.status_code) {
            return Err(format!("shaping: downstream.status_code {} must be 2xx", self.downstream.status_code));
        }
        if self.downstream.encoding.is_empty() {
            self.downstream.encoding = ENCODING_BASE64URL.into();
        }
        normalize_encoding("downstream", &self.downstream.encoding)?;
        if self.downstream.placement.is_empty() {
            self.downstream.placement = PLACEMENT_JSON.into();
        }
        normalize_placement("downstream", &self.downstream.placement)?;
        if self.downstream.content_type.is_empty() && is_body_placement(&self.downstream.placement) {
            self.downstream.content_type = match self.downstream.placement.as_str() {
                PLACEMENT_FORM => "application/x-www-form-urlencoded".into(),
                PLACEMENT_TEMPLATE => "text/plain; charset=utf-8".into(),
                PLACEMENT_RAW => "application/octet-stream".into(),
                _ => "application/json; charset=utf-8".into(),
            };
        }
        if !valid_header_value(&self.downstream.content_type) {
            return Err("shaping: downstream content_type contains forbidden characters".into());
        }
        validate_transforms("downstream", &mut self.downstream.transforms)?;
        if self.downstream.placement == PLACEMENT_TEMPLATE {
            validate_template(&self.downstream.template, &self.downstream.extra_fields)
                .map_err(|e| format!("shaping: downstream.template: {e}"))?;
        } else if !self.downstream.template.is_empty() {
            return Err("shaping: downstream.template requires placement \"template\"".into());
        }
        match self.downstream.placement.as_str() {
            PLACEMENT_HEADER => {
                if self.downstream.payload_field.is_empty() {
                    self.downstream.payload_field = "X-CS-Reply".into();
                }
                if self.downstream.chaff_field.is_empty() {
                    self.downstream.chaff_field = "X-CS-Pad".into();
                }
                if self.downstream.timestamp_field.is_empty() {
                    self.downstream.timestamp_field = "X-CS-Ts".into();
                }
            }
            PLACEMENT_COOKIE => {
                if self.downstream.payload_field.is_empty() {
                    self.downstream.payload_field = "sid".into();
                }
                if self.downstream.chaff_field.is_empty() {
                    self.downstream.chaff_field = "pad".into();
                }
                if self.downstream.timestamp_field.is_empty() {
                    self.downstream.timestamp_field = "ts".into();
                }
            }
            _ => {
                if self.downstream.payload_field.is_empty() {
                    self.downstream.payload_field = "cursor".into();
                }
                if self.downstream.chaff_field.is_empty() {
                    self.downstream.chaff_field = "diag".into();
                }
            }
        }
        let mut static_headers: BTreeMap<String, String> = BTreeMap::new();
        for (name, value) in self.downstream.headers.iter() {
            if !is_token_name(name) || !valid_header_value(value) {
                return Err(format!("shaping: downstream header {name:?} is invalid"));
            }
            let canonical = canonical_header_key(name);
            let lower = canonical.to_ascii_lowercase();
            if static_headers.contains_key(&lower) {
                return Err(format!("shaping: duplicate downstream header {name:?}"));
            }
            static_headers.insert(lower, canonical);
        }
        let down_placement = self.downstream.placement.clone();
        let mut reserved: BTreeMap<String, String> = BTreeMap::new();
        if down_placement == PLACEMENT_HEADER {
            reserved.insert("content-type".into(), "content type".into());
            for (lower, canonical) in static_headers.iter() {
                reserved.insert(lower.clone(), format!("static header {canonical}"));
            }
        } else if down_placement == PLACEMENT_COOKIE {
            if let Some(canonical) = static_headers.get("set-cookie") {
                return Err(format!("shaping: downstream static header {canonical:?} conflicts with cookie placement"));
            }
        }
        normalize_carrier_fields(
            "downstream",
            &down_placement,
            &mut self.downstream.payload_field,
            &mut self.downstream.chaff_field,
            &mut self.downstream.timestamp_field,
            &mut self.downstream.extra_fields,
            &reserved,
        )?;

        // Chaff defaults/validation.
        if self.chaff.min_bytes == 0 {
            self.chaff.min_bytes = 16;
        }
        if self.chaff.max_bytes == 0 {
            self.chaff.max_bytes = 128;
        }
        if self.chaff.min_bytes < 0 || self.chaff.max_bytes < self.chaff.min_bytes || self.chaff.max_bytes > 4096 {
            return Err(format!(
                "shaping: invalid chaff bounds [{},{}]",
                self.chaff.min_bytes, self.chaff.max_bytes
            ));
        }
        if self.chaff.alphabet.is_empty() {
            self.chaff.alphabet = ALPHABET_ALNUM.into();
        }
        if self.chaff.alphabet != ALPHABET_ALNUM && self.chaff.alphabet != ALPHABET_HEX {
            return Err(format!("shaping: chaff alphabet {:?} unsupported", self.chaff.alphabet));
        }
        Ok(())
    }

    pub fn host_allowed(&self, hostport: &str) -> bool {
        let mut owned = hostport.trim().to_string();
        if let Ok(parsed) = url::Url::parse(&format!("http://{hostport}")) {
            if let Some(h) = parsed.host_str() {
                owned = h.to_string();
            }
        } else if owned.starts_with('[') && owned.ends_with(']') {
            owned = owned[1..owned.len() - 1].to_string();
        }
        let host = owned.trim_end_matches('.');
        self.hosts
            .iter()
            .any(|allowed| allowed.trim_end_matches('.').eq_ignore_ascii_case(host))
    }

    pub fn method_allowed(&self, method: &str) -> bool {
        self.methods.iter().any(|m| m.eq_ignore_ascii_case(method))
    }

    pub fn path_allowed(&self, path: &str) -> bool {
        self.paths.iter().any(|p| p == path)
    }

    pub fn default_request_host(&self) -> String {
        self.hosts.first().cloned().unwrap_or_default()
    }
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        let digest = Sha256::digest(key);
        block[..32].copy_from_slice(&digest);
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= block[i];
        opad[i] ^= block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let ih = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(ih);
    let out = outer.finalize();
    let mut r = [0u8; 32];
    r.copy_from_slice(&out);
    r
}

fn gate_tag(key: &[u8], listener_id: &str, version: u32, slice: u32, nonce: &[u8]) -> [u8; 16] {
    let mut msg = Vec::with_capacity(GATE_TOKEN_VERSION.len() + 1 + listener_id.len() + 1 + 4 + 4 + nonce.len());
    msg.extend_from_slice(GATE_TOKEN_VERSION.as_bytes());
    msg.push(0);
    msg.extend_from_slice(listener_id.as_bytes());
    msg.push(0);
    msg.extend_from_slice(&version.to_be_bytes());
    msg.extend_from_slice(&slice.to_be_bytes());
    msg.extend_from_slice(nonce);
    let sum = hmac_sha256(key, &msg);
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&sum[..16]);
    tag
}

/// generate_gate_token returns (token, slice) using the given wall-clock unix
/// seconds and the profile gate window.
pub fn generate_gate_token(
    p: &Profile,
    gate_key: &[u8],
    listener_id: &str,
    version: u32,
    now_unix_secs: i64,
) -> Result<(String, u32), String> {
    if gate_key.is_empty() {
        return Err("shaping: empty gate key".into());
    }
    let window = p.gate.window_sec as i64;
    if window <= 0 {
        return Err("shaping: invalid gate window".into());
    }
    let slice = (now_unix_secs / window) as u32;
    let mut nonce = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut nonce);
    let tag = gate_tag(gate_key, listener_id, version, slice, &nonce);
    let mut raw = Vec::with_capacity(24);
    raw.extend_from_slice(&nonce);
    raw.extend_from_slice(&tag);
    Ok((format!("{}{}", p.gate.token_prefix, hex::encode(raw)), slice))
}

pub fn verify_gate_token(
    p: &Profile,
    gate_key: &[u8],
    listener_id: &str,
    version: u32,
    token: &str,
    now_unix_secs: i64,
) -> Option<u32> {
    if gate_key.is_empty() || token.is_empty() || !token.starts_with(&p.gate.token_prefix) {
        return None;
    }
    let raw = hex::decode(&token[p.gate.token_prefix.len()..]).ok()?;
    if raw.len() != 24 {
        return None;
    }
    let nonce = &raw[..8];
    let got = &raw[8..];
    let window = p.gate.window_sec as i64;
    if window <= 0 {
        return None;
    }
    let current = now_unix_secs / window;
    let skew = p.gate.skew_slices as i64;
    for delta in -skew..=skew {
        let slice = current + delta;
        if slice < 0 {
            continue;
        }
        let want = gate_tag(gate_key, listener_id, version, slice as u32, nonce);
        let mut diff = 0u8;
        for (a, b) in got.iter().zip(want.iter()) {
            diff |= a ^ b;
        }
        if diff == 0 {
            return Some(slice as u32);
        }
    }
    None
}

fn apply_encode_transforms(transforms: &[TransformSpec], payload: &[u8]) -> Result<Vec<u8>, String> {
    let mut data = payload.to_vec();
    for (i, tf) in transforms.iter().enumerate() {
        match tf.kind.as_str() {
            TRANSFORM_GZIP => {
                let mut enc = GzEncoder::new(Vec::new(), Compression::default());
                enc.write_all(&data).map_err(|e| format!("shaping: gzip transform {i}: {e}"))?;
                data = enc.finish().map_err(|e| format!("shaping: gzip transform {i}: {e}"))?;
            }
            TRANSFORM_XOR => {
                let key = hex::decode(tf.key.trim()).map_err(|_| format!("shaping: xor transform {i}: invalid key"))?;
                if key.is_empty() {
                    return Err(format!("shaping: xor transform {i}: invalid key"));
                }
                for (j, b) in data.iter_mut().enumerate() {
                    *b ^= key[j % key.len()];
                }
            }
            TRANSFORM_XCHACHA20 => {
                let key = hex::decode(tf.key.trim()).map_err(|_| format!("shaping: xchacha20 transform {i}: invalid key"))?;
                if key.len() != 32 {
                    return Err(format!("shaping: xchacha20 transform {i}: invalid key"));
                }
                let cipher = XChaCha20Poly1305::new(Key::from_slice(&key));
                let mut nonce = [0u8; 24];
                rand::thread_rng().fill_bytes(&mut nonce);
                let ct = cipher
                    .encrypt(XNonce::from_slice(&nonce), data.as_ref())
                    .map_err(|_| format!("shaping: xchacha20 transform {i}: encrypt failed"))?;
                let mut out = Vec::with_capacity(24 + ct.len());
                out.extend_from_slice(&nonce);
                out.extend_from_slice(&ct);
                data = out;
            }
            other => return Err(format!("shaping: transform {i} unsupported {other:?}")),
        }
    }
    Ok(data)
}

fn apply_decode_transforms(transforms: &[TransformSpec], payload: &[u8]) -> Result<Vec<u8>, String> {
    let mut data = payload.to_vec();
    for (i, tf) in transforms.iter().enumerate().rev() {
        match tf.kind.as_str() {
            TRANSFORM_GZIP => {
                let mut decoder = GzDecoder::new(data.as_slice());
                let mut out = Vec::new();
                decoder
                    .by_ref()
                    .take((MAX_DECODED_PAYLOAD_BYTES + 1) as u64)
                    .read_to_end(&mut out)
                    .map_err(|e| format!("shaping: gzip decode {i}: {e}"))?;
                if out.len() > MAX_DECODED_PAYLOAD_BYTES {
                    return Err(format!("shaping: gzip decode {i}: decoded payload too large"));
                }
                data = out;
            }
            TRANSFORM_XOR => {
                let key = hex::decode(tf.key.trim()).map_err(|_| format!("shaping: xor decode {i}: invalid key"))?;
                if key.is_empty() {
                    return Err(format!("shaping: xor decode {i}: invalid key"));
                }
                for (j, b) in data.iter_mut().enumerate() {
                    *b ^= key[j % key.len()];
                }
            }
            TRANSFORM_XCHACHA20 => {
                let key = hex::decode(tf.key.trim()).map_err(|_| format!("shaping: xchacha20 decode {i}: invalid key"))?;
                if key.len() != 32 {
                    return Err(format!("shaping: xchacha20 decode {i}: invalid key"));
                }
                if data.len() < 24 + 16 {
                    return Err(format!("shaping: xchacha20 decode {i}: ciphertext too short"));
                }
                let cipher = XChaCha20Poly1305::new(Key::from_slice(&key));
                let plain = cipher
                    .decrypt(XNonce::from_slice(&data[..24]), &data[24..])
                    .map_err(|_| format!("shaping: xchacha20 decode {i}: decrypt failed"))?;
                data = plain;
            }
            other => return Err(format!("shaping: transform {i} unsupported {other:?}")),
        }
    }
    Ok(data)
}

fn encode_payload(encoding: &str, payload: &[u8]) -> Result<String, String> {
    use base64::Engine;
    match encoding {
        ENCODING_BASE64URL => Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload)),
        ENCODING_BASE64STD => Ok(base64::engine::general_purpose::STANDARD.encode(payload)),
        ENCODING_HEX => Ok(hex::encode(payload)),
        other => Err(format!("shaping: unsupported encoding {other:?}")),
    }
}

fn decode_payload(encoding: &str, encoded: &str) -> Result<Vec<u8>, String> {
    use base64::Engine;
    match encoding {
        ENCODING_BASE64URL => base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|e| format!("shaping: invalid base64url payload: {e}")),
        ENCODING_BASE64STD => base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .map_err(|e| format!("shaping: invalid base64 payload: {e}")),
        ENCODING_HEX => hex::decode(encoded.trim()).map_err(|e| format!("shaping: invalid hex payload: {e}")),
        other => Err(format!("shaping: unsupported encoding {other:?}")),
    }
}

fn encode_payload_with_pipeline(transforms: &[TransformSpec], encoding: &str, payload: &[u8]) -> Result<String, String> {
    let data = apply_encode_transforms(transforms, payload)?;
    encode_payload(encoding, &data)
}

fn decode_payload_with_pipeline(transforms: &[TransformSpec], encoding: &str, encoded: &str) -> Result<Vec<u8>, String> {
    let data = decode_payload(encoding, encoded)?;
    apply_decode_transforms(transforms, &data)
}

fn random_chaff(c: &ChaffSpec) -> String {
    let alphabet: &[u8] = if c.alphabet == ALPHABET_HEX {
        b"0123456789abcdef"
    } else {
        b"abcdefghijklmnopqrstuvwxyz0123456789"
    };
    let span = (c.max_bytes - c.min_bytes + 1).max(1) as u64;
    let n = c.min_bytes.max(0) as usize + (rand::random::<u64>() % span) as usize;
    let mut buf = vec![0u8; n];
    rand::thread_rng().fill_bytes(&mut buf);
    let out: Vec<u8> = buf.iter().map(|b| alphabet[(*b as usize) % alphabet.len()]).collect();
    String::from_utf8(out).unwrap_or_default()
}

fn stringify_extra_value(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

struct BodyLayout<'a> {
    placement: &'a str,
    template: &'a str,
    payload_field: &'a str,
    chaff_field: &'a str,
    timestamp_field: &'a str,
    extra: &'a BTreeMap<String, Value>,
}

fn encode_body(layout: &BodyLayout<'_>, encoded: &str, ts_value: i64, chaff: &str) -> Result<Vec<u8>, String> {
    match layout.placement {
        PLACEMENT_JSON => {
            let mut fields = Map::new();
            for (k, v) in layout.extra {
                fields.insert(k.clone(), v.clone());
            }
            if !layout.timestamp_field.is_empty() {
                fields.insert(layout.timestamp_field.to_string(), Value::from(ts_value));
            }
            fields.insert(layout.payload_field.to_string(), Value::String(encoded.to_string()));
            fields.insert(layout.chaff_field.to_string(), Value::String(chaff.to_string()));
            serde_json::to_vec(&Value::Object(fields)).map_err(|e| format!("shaping: encode json: {e}"))
        }
        PLACEMENT_FORM => {
            let mut values: BTreeMap<String, String> = BTreeMap::new();
            for (k, v) in layout.extra {
                values.insert(k.clone(), stringify_extra_value(v));
            }
            if !layout.timestamp_field.is_empty() {
                values.insert(layout.timestamp_field.to_string(), ts_value.to_string());
            }
            values.insert(layout.payload_field.to_string(), encoded.to_string());
            values.insert(layout.chaff_field.to_string(), chaff.to_string());
            let mut body = String::new();
            for (i, (k, v)) in values.iter().enumerate() {
                if i > 0 {
                    body.push('&');
                }
                body.push_str(&url::form_urlencoded::byte_serialize(k.as_bytes()).collect::<String>());
                body.push('=');
                body.push_str(&url::form_urlencoded::byte_serialize(v.as_bytes()).collect::<String>());
            }
            // form_urlencoded byte_serialize does not encode space as '+', but
            // percent-encoding is accepted by both parsers; keep it simple.
            Ok(body.into_bytes())
        }
        PLACEMENT_TEMPLATE => {
            let (segs, vars) = parse_template(layout.template).map_err(|e| format!("shaping: template: {e}"))?;
            let mut out = String::new();
            for (i, v) in vars.iter().enumerate() {
                out.push_str(&segs[i]);
                let val = match v.as_str() {
                    "payload" => encoded.to_string(),
                    "ts" => ts_value.to_string(),
                    "chaff" => chaff.to_string(),
                    other if other.starts_with("extra:") => {
                        let name = &other["extra:".len()..];
                        layout
                            .extra
                            .get(name)
                            .map(stringify_extra_value)
                            .ok_or_else(|| format!("shaping: template placeholder {other:?} has no value"))?
                    }
                    other => return Err(format!("shaping: template placeholder {other:?} has no value")),
                };
                out.push_str(&val);
            }
            out.push_str(&segs[vars.len()]);
            Ok(out.into_bytes())
        }
        PLACEMENT_RAW => Ok(encoded.as_bytes().to_vec()),
        other => Err(format!("shaping: unsupported placement {other:?}")),
    }
}

fn extract_string_field(body: &[u8], field: &str) -> Result<String, String> {
    let value: Value = serde_json::from_slice(body).map_err(|e| format!("shaping: invalid JSON: {e}"))?;
    let map = value.as_object().ok_or_else(|| "shaping: invalid JSON: not an object".to_string())?;
    let v = map.get(field).ok_or_else(|| format!("shaping: missing field {field:?}"))?;
    match v {
        Value::String(s) => Ok(s.clone()),
        _ => Err(format!("shaping: field {field:?} is not a string")),
    }
}

fn extract_template_payload(template: &str, body: &[u8]) -> Result<String, String> {
    let (segs, vars) = parse_template(template).map_err(|e| format!("shaping: template: {e}"))?;
    let mut pos = 0usize;
    let mut found = false;
    let mut result = String::new();
    for (i, v) in vars.iter().enumerate() {
        let lit = segs[i].as_bytes();
        if !lit.is_empty() {
            let idx = body[pos..]
                .windows(lit.len())
                .position(|w| w == lit)
                .ok_or_else(|| "shaping: template delimiter not found".to_string())?;
            pos += idx + lit.len();
        }
        let val = if i + 1 < vars.len() {
            let next_lit = segs[i + 1].as_bytes();
            if next_lit.is_empty() {
                return Err("shaping: template placeholders are ambiguous".into());
            }
            let idx = body[pos..]
                .windows(next_lit.len())
                .position(|w| w == next_lit)
                .ok_or_else(|| "shaping: template delimiter not found".to_string())?;
            let val = String::from_utf8_lossy(&body[pos..pos + idx]).to_string();
            pos += idx;
            val
        } else {
            let val = String::from_utf8_lossy(&body[pos..]).to_string();
            pos = body.len();
            val
        };
        if v == "payload" {
            result = val;
            found = true;
        }
    }
    if !found {
        return Err("shaping: template payload placeholder not found".into());
    }
    Ok(result)
}

fn decode_body_payload(layout: &BodyLayout<'_>, body: &[u8]) -> Result<String, String> {
    match layout.placement {
        PLACEMENT_JSON => extract_string_field(body, layout.payload_field),
        PLACEMENT_FORM => {
            let mut fields = BTreeMap::new();
            for (k, v) in url::form_urlencoded::parse(body) {
                fields.insert(k.to_string(), v.to_string());
            }
            fields
                .get(layout.payload_field)
                .cloned()
                .ok_or_else(|| format!("shaping: missing field {:?}", layout.payload_field))
        }
        PLACEMENT_TEMPLATE => extract_template_payload(layout.template, body),
        PLACEMENT_RAW => Ok(String::from_utf8_lossy(body).to_string()),
        other => Err(format!("shaping: unsupported placement {other:?}")),
    }
}

fn upstream_layout(u: &UpstreamSpec) -> BodyLayout<'_> {
    BodyLayout {
        placement: &u.placement,
        template: &u.template,
        payload_field: &u.payload_field,
        chaff_field: &u.chaff_field,
        timestamp_field: &u.timestamp_field,
        extra: &u.extra_fields,
    }
}

fn downstream_layout(d: &DownstreamSpec) -> BodyLayout<'_> {
    BodyLayout {
        placement: &d.placement,
        template: &d.template,
        payload_field: &d.payload_field,
        chaff_field: &d.chaff_field,
        timestamp_field: &d.timestamp_field,
        extra: &d.extra_fields,
    }
}

fn carrier_fields(layout: &BodyLayout<'_>, encoded: &str, ts_value: i64, chaff: &str) -> BTreeMap<String, String> {
    let mut fields = BTreeMap::new();
    for (k, v) in layout.extra {
        fields.insert(k.clone(), stringify_extra_value(v));
    }
    if !layout.timestamp_field.is_empty() {
        fields.insert(layout.timestamp_field.to_string(), ts_value.to_string());
    }
    fields.insert(layout.payload_field.to_string(), encoded.to_string());
    fields.insert(layout.chaff_field.to_string(), chaff.to_string());
    fields
}

fn encode_cookie_pairs(fields: &BTreeMap<String, String>) -> String {
    fields
        .iter()
        .map(|(k, v)| {
            format!(
                "{}={}",
                k,
                url::form_urlencoded::byte_serialize(v.as_bytes()).collect::<String>()
            )
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn header_value_ci<'a>(headers: &'a BTreeMap<String, String>, name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn decode_component(raw: &str) -> Option<String> {
    let pair = format!("v={raw}");
    url::form_urlencoded::parse(pair.as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
}

fn cookie_pair_value(line: &str, name: &str) -> Option<String> {
    for part in line.split(';') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let Some((key, raw)) = part.split_once('=') else {
            continue;
        };
        if key.trim() == name {
            return decode_component(raw.trim());
        }
    }
    None
}

fn query_value(raw_query: &str, name: &str) -> Option<String> {
    for (k, v) in url::form_urlencoded::parse(raw_query.as_bytes()) {
        if k == name {
            return Some(v.into_owned());
        }
    }
    None
}

fn pick_route(values: &[String], random: bool) -> String {
    if random && values.len() > 1 {
        values[(rand::random::<u64>() % values.len() as u64) as usize].clone()
    } else {
        values[0].clone()
    }
}

pub fn encode_request(
    p: &Profile,
    gate_key: &[u8],
    listener_id: &str,
    version: u32,
    payload: &[u8],
    now_unix_millis: i64,
) -> Result<ShapedRequest, String> {
    let now_secs = now_unix_millis.div_euclid(1000);
    let (token, _) = generate_gate_token(p, gate_key, listener_id, version, now_secs)?;
    let encoded = encode_payload_with_pipeline(&p.upstream.transforms, &p.upstream.encoding, payload)?;
    let chaff = random_chaff(&p.chaff);
    let random_route = p.route_mode == "random";
    let method = pick_route(&p.methods, random_route);
    let path = pick_route(&p.paths, random_route);
    let host = pick_route(&p.hosts, random_route);
    let mut header = BTreeMap::new();
    let mut body = Vec::new();
    let mut query = String::new();
    match p.upstream.placement.as_str() {
        PLACEMENT_JSON | PLACEMENT_FORM | PLACEMENT_TEMPLATE | PLACEMENT_RAW => {
            body = encode_body(&upstream_layout(&p.upstream), &encoded, now_unix_millis, &chaff)?;
            if !p.upstream.content_type.is_empty() {
                header.insert("Content-Type".to_string(), p.upstream.content_type.clone());
            }
        }
        PLACEMENT_HEADER => {
            let fields = carrier_fields(&upstream_layout(&p.upstream), &encoded, now_unix_millis, &chaff);
            for (name, value) in fields {
                let canonical = canonical_header_key(&name);
                if canonical.is_empty() || !is_token_name(&canonical) {
                    return Err(format!("shaping: invalid upstream header name {name:?}"));
                }
                header.insert(canonical, value);
            }
            if !p.upstream.content_type.is_empty() {
                header.insert("Content-Type".to_string(), p.upstream.content_type.clone());
            }
        }
        PLACEMENT_COOKIE => {
            let fields = carrier_fields(&upstream_layout(&p.upstream), &encoded, now_unix_millis, &chaff);
            header.insert("Cookie".to_string(), encode_cookie_pairs(&fields));
            if !p.upstream.content_type.is_empty() {
                header.insert("Content-Type".to_string(), p.upstream.content_type.clone());
            }
        }
        PLACEMENT_QUERY => {
            let fields = carrier_fields(&upstream_layout(&p.upstream), &encoded, now_unix_millis, &chaff);
            let mut ser = url::form_urlencoded::Serializer::new(String::new());
            for (name, value) in fields {
                ser.append_pair(&name, &value);
            }
            if p.gate.token_in == TOKEN_IN_QUERY {
                ser.append_pair(&p.gate.token_param, &token);
            }
            query = ser.finish();
            if !p.upstream.content_type.is_empty() {
                header.insert("Content-Type".to_string(), p.upstream.content_type.clone());
            }
        }
        other => return Err(format!("shaping: unsupported placement {other:?}")),
    }
    if p.gate.token_in == TOKEN_IN_QUERY {
        if p.upstream.placement != PLACEMENT_QUERY {
            let mut ser = url::form_urlencoded::Serializer::new(String::new());
            ser.append_pair(&p.gate.token_param, &token);
            query = ser.finish();
        }
    } else {
        header.insert(p.gate.token_header.clone(), token);
    }
    Ok(ShapedRequest {
        method,
        path,
        query,
        host,
        header,
        body,
    })
}

pub fn decode_request_payload(p: &Profile, body: &[u8]) -> Result<Vec<u8>, String> {
    if !is_body_placement(&p.upstream.placement) {
        return Err(format!(
            "shaping: upstream placement {:?} requires header/query-aware decode",
            p.upstream.placement
        ));
    }
    let encoded = decode_body_payload(&upstream_layout(&p.upstream), body)
        .map_err(|e| format!("shaping: upstream body: {e}"))?;
    decode_payload_with_pipeline(&p.upstream.transforms, &p.upstream.encoding, &encoded)
}

pub fn decode_request(
    p: &Profile,
    headers: &BTreeMap<String, String>,
    raw_query: &str,
    body: &[u8],
) -> Result<Vec<u8>, String> {
    let u = &p.upstream;
    let encoded = match u.placement.as_str() {
        PLACEMENT_JSON | PLACEMENT_FORM | PLACEMENT_TEMPLATE | PLACEMENT_RAW => {
            decode_body_payload(&upstream_layout(u), body)
                .map_err(|e| format!("shaping: upstream body: {e}"))?
        }
        PLACEMENT_HEADER => header_value_ci(headers, &u.payload_field)
            .ok_or_else(|| format!("shaping: upstream carrier: missing header {:?}", u.payload_field))?
            .to_string(),
        PLACEMENT_COOKIE => {
            let cookie = header_value_ci(headers, "Cookie")
                .ok_or_else(|| "shaping: upstream carrier: missing Cookie header".to_string())?;
            cookie_pair_value(cookie, &u.payload_field)
                .ok_or_else(|| format!("shaping: upstream carrier: missing cookie {:?}", u.payload_field))?
        }
        PLACEMENT_QUERY => query_value(raw_query, &u.payload_field).ok_or_else(|| {
            format!("shaping: upstream carrier: missing query parameter {:?}", u.payload_field)
        })?,
        other => return Err(format!("shaping: unsupported placement {other:?}")),
    };
    decode_payload_with_pipeline(&u.transforms, &u.encoding, &encoded)
}

pub fn encode_response(
    p: &Profile,
    payload: &[u8],
    now_unix_secs: i64,
) -> Result<(i32, BTreeMap<String, String>, Vec<u8>), String> {
    let encoded = encode_payload_with_pipeline(&p.downstream.transforms, &p.downstream.encoding, payload)?;
    let chaff = random_chaff(&p.chaff);
    let mut headers = BTreeMap::new();
    if !p.downstream.content_type.is_empty() {
        headers.insert("Content-Type".to_string(), p.downstream.content_type.clone());
    }
    for (k, v) in &p.downstream.headers {
        if k.eq_ignore_ascii_case("content-type") {
            continue;
        }
        headers.insert(k.clone(), v.clone());
    }
    let body = match p.downstream.placement.as_str() {
        PLACEMENT_JSON | PLACEMENT_FORM | PLACEMENT_TEMPLATE | PLACEMENT_RAW => {
            encode_body(&downstream_layout(&p.downstream), &encoded, now_unix_secs, &chaff)?
        }
        PLACEMENT_HEADER => {
            let fields = carrier_fields(&downstream_layout(&p.downstream), &encoded, now_unix_secs, &chaff);
            for (name, value) in fields {
                let canonical = canonical_header_key(&name);
                if canonical.is_empty() || !is_token_name(&canonical) {
                    return Err(format!("shaping: invalid downstream header name {name:?}"));
                }
                headers.insert(canonical, value);
            }
            Vec::new()
        }
        PLACEMENT_COOKIE => {
            let escaped: String =
                url::form_urlencoded::byte_serialize(encoded.as_bytes()).collect();
            headers.insert(
                "Set-Cookie".to_string(),
                format!("{}={escaped}; Path=/; HttpOnly", p.downstream.payload_field),
            );
            Vec::new()
        }
        other => return Err(format!("shaping: unsupported placement {other:?}")),
    };
    Ok((p.downstream.status_code, headers, body))
}

pub fn decode_response_payload(p: &Profile, body: &[u8]) -> Result<Vec<u8>, String> {
    if !is_body_placement(&p.downstream.placement) {
        return Err(format!(
            "shaping: downstream placement {:?} requires header-aware decode",
            p.downstream.placement
        ));
    }
    let encoded = decode_body_payload(&downstream_layout(&p.downstream), body)
        .map_err(|e| format!("shaping: downstream body: {e}"))?;
    decode_payload_with_pipeline(&p.downstream.transforms, &p.downstream.encoding, &encoded)
}

pub fn decode_response(
    p: &Profile,
    headers: &BTreeMap<String, String>,
    body: &[u8],
) -> Result<Vec<u8>, String> {
    let d = &p.downstream;
    let encoded = match d.placement.as_str() {
        PLACEMENT_JSON | PLACEMENT_FORM | PLACEMENT_TEMPLATE | PLACEMENT_RAW => {
            decode_body_payload(&downstream_layout(d), body)
                .map_err(|e| format!("shaping: downstream body: {e}"))?
        }
        PLACEMENT_HEADER => header_value_ci(headers, &d.payload_field)
            .ok_or_else(|| format!("shaping: downstream carrier: missing header {:?}", d.payload_field))?
            .to_string(),
        PLACEMENT_COOKIE => {
            let cookie = header_value_ci(headers, "Set-Cookie")
                .ok_or_else(|| "shaping: downstream carrier: missing Set-Cookie header".to_string())?;
            let first = cookie.split(';').next().unwrap_or(cookie);
            cookie_pair_value(first, &d.payload_field)
                .ok_or_else(|| format!("shaping: downstream carrier: missing cookie {:?}", d.payload_field))?
        }
        other => return Err(format!("shaping: unsupported placement {other:?}")),
    };
    decode_payload_with_pipeline(&d.transforms, &d.encoding, &encoded)
}
