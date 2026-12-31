//! DNS TXT tunnel codec compatible with internal/dnstunnel: request chunks
//! are base32 labels under the configured suffix; replies are TXT records
//! carrying a 10-byte binary header plus chunk bytes.

use rand::RngCore;

pub const MAX_CHUNK_BYTES: usize = 35;
pub const MAX_PAYLOAD_LABELS: usize = 3;
pub const MAX_QUERY_CHUNK_BYTES: usize = MAX_CHUNK_BYTES * MAX_PAYLOAD_LABELS;
pub const REPLY_HEADER_LEN: usize = 10;
pub const MAX_REPLY_CHUNK_BYTES: usize = 244;
pub const MAX_QNAME_LENGTH: usize = 253;
pub const VERSION: u8 = 1;
const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    pub id: u16,
    pub mid: u16,
    pub seq: u16,
    pub total: u16,
    pub fetch: bool,
    pub chunk: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub id: u16,
    pub mid: u16,
    pub seq: u16,
    pub total: u16,
    pub status: u8,
    pub chunk: Vec<u8>,
    pub truncated: bool,
    pub ack: bool,
}

pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::new();
    let mut buf: u32 = 0;
    let mut bits = 0u32;
    for &b in data {
        buf = (buf << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buf >> bits) & 0x1f) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buf << (5 - bits)) & 0x1f) as usize] as char);
    }
    out
}

pub fn base32_decode(text: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut buf: u32 = 0;
    let mut bits = 0u32;
    for ch in text.chars() {
        let c = ch.to_ascii_lowercase();
        if c == '=' {
            continue;
        }
        let v = ALPHABET
            .iter()
            .position(|&a| a as char == c)
            .ok_or_else(|| format!("dnstunnel: invalid base32 character {ch:?}"))? as u32;
        buf = (buf << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Ok(out)
}

pub fn normalize_suffix(suffix: &str) -> Result<String, String> {
    let s = suffix.trim().trim_matches('.').to_string();
    if s.is_empty() {
        return Ok("cs".into());
    }
    for label in s.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("dnstunnel: invalid suffix label length".into());
        }
        if !label
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        {
            return Err(format!("dnstunnel: invalid suffix label {label:?}"));
        }
    }
    if s.len() > 66 {
        return Err(format!("dnstunnel: suffix too long ({} > 66)", s.len()));
    }
    Ok(s.to_ascii_lowercase())
}

fn header_label(fetch: bool, mid: u16, seq: u16, total: u16, payload_labels: usize) -> String {
    format!(
        "cs{}{:04x}{:04x}{:04x}{:x}",
        if fetch { 'f' } else { 'd' },
        mid,
        seq,
        total,
        payload_labels
    )
}

fn parse_header_label(label: &str) -> Result<(bool, u16, u16, u16, usize), String> {
    let lower = label.to_ascii_lowercase();
    if lower.len() != 16 || !lower.starts_with("cs") {
        return Err("dnstunnel: not a tunnel query".into());
    }
    let fetch = match lower.as_bytes()[2] {
        b'd' => false,
        b'f' => true,
        _ => return Err("dnstunnel: not a tunnel query".into()),
    };
    let parse_hex = |s: &str| u16::from_str_radix(s, 16).map_err(|_| "dnstunnel: not a tunnel query".to_string());
    let mid = parse_hex(&lower[3..7])?;
    let seq = parse_hex(&lower[7..11])?;
    let total = parse_hex(&lower[11..15])?;
    let plen = lower[15..16]
        .chars()
        .next()
        .and_then(|c| c.to_digit(16))
        .ok_or_else(|| "dnstunnel: not a tunnel query".to_string())? as usize;
    if plen > MAX_PAYLOAD_LABELS {
        return Err("dnstunnel: malformed message".into());
    }
    if fetch && plen != 0 {
        return Err("dnstunnel: malformed message".into());
    }
    Ok((fetch, mid, seq, total, plen))
}

pub fn build_query(
    mid: u16,
    seq: u16,
    total: u16,
    fetch: bool,
    chunk: &[u8],
    suffix: &str,
) -> Result<Vec<u8>, String> {
    if chunk.len() > MAX_QUERY_CHUNK_BYTES {
        return Err("dnstunnel: message too large".into());
    }
    if total > 4096 {
        return Err(format!("dnstunnel: message too large: total chunks {total}"));
    }
    if !fetch && (total == 0 || seq >= total) {
        return Err(format!("dnstunnel: malformed message: bad seq/total {seq}/{total}"));
    }
    let total = if fetch { 0 } else { total };
    let suffix = normalize_suffix(suffix)?;
    let mut rb = [0u8; 2];
    rand::thread_rng().fill_bytes(&mut rb);
    let id = u16::from_be_bytes(rb).max(1);
    let mut payload_labels = Vec::new();
    if !fetch {
        for part in chunk.chunks(MAX_CHUNK_BYTES) {
            payload_labels.push(base32_encode(part));
        }
    }
    let mut labels = vec![header_label(fetch, mid, seq, total, payload_labels.len())];
    labels.extend(payload_labels);
    labels.extend(suffix.split('.').map(|s| s.to_string()));
    let qname = labels.join(".");
    if qname.len() > MAX_QNAME_LENGTH {
        return Err(format!(
            "dnstunnel: message too large: qname length {} exceeds {MAX_QNAME_LENGTH}",
            qname.len()
        ));
    }
    let mut out = Vec::with_capacity(12 + qname.len() + 2 + 4);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    for l in qname.split('.') {
        out.push(l.len() as u8);
        out.extend_from_slice(l.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&16u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    Ok(out)
}

fn read_name(msg: &[u8], mut off: usize) -> Result<(String, usize), String> {
    let mut labels = Vec::new();
    let mut total = 0usize;
    loop {
        if off >= msg.len() {
            return Err("dnstunnel: malformed message".into());
        }
        let l = msg[off] as usize;
        off += 1;
        if l == 0 {
            break;
        }
        if l & 0xc0 != 0 {
            return Err("dnstunnel: malformed message: compressed qname".into());
        }
        if off + l > msg.len() {
            return Err("dnstunnel: malformed message".into());
        }
        total += l + 1;
        if total > MAX_QNAME_LENGTH + 1 {
            return Err("dnstunnel: malformed message".into());
        }
        labels.push(String::from_utf8_lossy(&msg[off..off + l]).to_string());
        off += l;
    }
    Ok((labels.join("."), off))
}

fn skip_name(msg: &[u8], mut off: usize) -> Result<usize, String> {
    let mut next: Option<usize> = None;
    let mut jumps = 0;
    loop {
        if off >= msg.len() {
            return Err("dnstunnel: malformed message".into());
        }
        let l = msg[off] as usize;
        if l == 0 {
            off += 1;
            return Ok(next.unwrap_or(off));
        }
        if l & 0xc0 == 0xc0 {
            if off + 1 >= msg.len() {
                return Err("dnstunnel: malformed message".into());
            }
            let ptr = (u16::from_be_bytes([msg[off], msg[off + 1]]) & 0x3fff) as usize;
            if next.is_none() {
                next = Some(off + 2);
            }
            if ptr >= msg.len() {
                return Err("dnstunnel: malformed message".into());
            }
            jumps += 1;
            if jumps > 64 {
                return Err("dnstunnel: malformed message".into());
            }
            off = ptr;
            continue;
        }
        if l & 0xc0 != 0 {
            return Err("dnstunnel: malformed message".into());
        }
        if off + 1 + l > msg.len() {
            return Err("dnstunnel: malformed message".into());
        }
        off += 1 + l;
    }
}

pub fn decode_query(msg: &[u8]) -> Result<Query, String> {
    if msg.len() < 12 {
        return Err("dnstunnel: malformed message".into());
    }
    let id = u16::from_be_bytes([msg[0], msg[1]]);
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    if flags & 0x8000 != 0 {
        return Err("dnstunnel: malformed message".into());
    }
    let qd = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    if qd != 1 {
        return Err("dnstunnel: not a tunnel query".into());
    }
    let (name, mut off) = read_name(msg, 12)?;
    if off + 4 > msg.len() {
        return Err("dnstunnel: malformed message".into());
    }
    let qtype = u16::from_be_bytes([msg[off], msg[off + 1]]);
    let qclass = u16::from_be_bytes([msg[off + 2], msg[off + 3]]);
    off += 4;
    let _ = off;
    if qtype != 16 || qclass != 1 {
        return Err("dnstunnel: not a tunnel query".into());
    }
    let name = name.trim_end_matches('.').to_string();
    if name.is_empty() {
        return Err("dnstunnel: malformed message".into());
    }
    let labels: Vec<&str> = name.split('.').collect();
    for l in &labels {
        if l.is_empty() || l.len() > 63 {
            return Err("dnstunnel: malformed message: bad label length".into());
        }
    }
    if name.len() > MAX_QNAME_LENGTH {
        return Err("dnstunnel: malformed message: qname too long".into());
    }
    let (fetch, mid, seq, total, payload_count) = parse_header_label(labels[0])?;
    if fetch {
        return Ok(Query { id, mid, seq, total: 0, fetch, chunk: Vec::new() });
    }
    if total == 0 || seq >= total {
        return Err(format!("dnstunnel: malformed message: bad seq/total {seq}/{total}"));
    }
    if labels.len() < 1 + payload_count || payload_count == 0 {
        return Err("dnstunnel: malformed message".into());
    }
    let encoded: String = labels[1..1 + payload_count].concat().to_ascii_lowercase();
    let raw = base32_decode(&encoded)?;
    if raw.len() > MAX_QUERY_CHUNK_BYTES {
        return Err("dnstunnel: message too large".into());
    }
    Ok(Query { id, mid, seq, total, fetch, chunk: raw })
}

fn question_section(msg: &[u8]) -> Result<&[u8], String> {
    if msg.len() < 12 {
        return Err("dnstunnel: malformed message".into());
    }
    if u16::from_be_bytes([msg[4], msg[5]]) != 1 {
        return Err("dnstunnel: malformed message".into());
    }
    let (_, off) = read_name(msg, 12)?;
    if off + 4 > msg.len() {
        return Err("dnstunnel: malformed message".into());
    }
    Ok(&msg[12..off + 4])
}

pub fn encode_response(
    query_msg: &[u8],
    mid: u16,
    total: u16,
    seq: u16,
    status: u8,
    chunk: &[u8],
    ttl: u32,
) -> Result<Vec<u8>, String> {
    if chunk.len() > MAX_REPLY_CHUNK_BYTES {
        return Err("dnstunnel: message too large".into());
    }
    let qs = question_section(query_msg)?;
    let qid = u16::from_be_bytes([query_msg[0], query_msg[1]]);
    if total == 0 {
        let mut out = Vec::with_capacity(12 + qs.len());
        out.extend_from_slice(&qid.to_be_bytes());
        out.extend_from_slice(&0x8180u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(qs);
        return Ok(out);
    }
    if total > 4096 || seq >= total {
        return Err(format!("dnstunnel: malformed message: bad reply seq/total {seq}/{total}"));
    }
    let mut rdata = vec![0u8; 1 + REPLY_HEADER_LEN + chunk.len()];
    rdata[0] = (REPLY_HEADER_LEN + chunk.len()) as u8;
    rdata[1] = VERSION;
    rdata[2] = status;
    rdata[3..5].copy_from_slice(&total.to_be_bytes());
    rdata[5..7].copy_from_slice(&seq.to_be_bytes());
    rdata[7..9].copy_from_slice(&mid.to_be_bytes());
    rdata[9] = 0;
    rdata[10] = 0;
    rdata[1 + REPLY_HEADER_LEN..].copy_from_slice(chunk);
    let mut out = Vec::with_capacity(12 + qs.len() + 12 + 2 + 4 + 2 + rdata.len());
    out.extend_from_slice(&qid.to_be_bytes());
    out.extend_from_slice(&0x8180u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(qs);
    out.extend_from_slice(&0xC00Cu16.to_be_bytes());
    out.extend_from_slice(&16u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(&rdata);
    Ok(out)
}

pub fn decode_response(msg: &[u8]) -> Result<Reply, String> {
    if msg.len() < 12 {
        return Err("dnstunnel: malformed message".into());
    }
    let id = u16::from_be_bytes([msg[0], msg[1]]);
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    if flags & 0x8000 == 0 {
        return Err("dnstunnel: malformed message".into());
    }
    let truncated = flags & 0x0200 != 0;
    let qd = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let an = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    let mut off = 12usize;
    for _ in 0..qd {
        let next = skip_name(msg, off)?;
        if next + 4 > msg.len() {
            return Err("dnstunnel: malformed message".into());
        }
        off = next + 4;
    }
    if truncated {
        return Ok(Reply {
            id, mid: 0, seq: 0, total: 0, status: 0, chunk: Vec::new(), truncated, ack: false,
        });
    }
    let rcode = flags & 0x000f;
    if an == 0 && rcode == 0 {
        return Ok(Reply {
            id, mid: 0, seq: 0, total: 0, status: 0, chunk: Vec::new(), truncated: false, ack: true,
        });
    }
    if rcode != 0 {
        return Err(format!("dnstunnel: malformed message: dns rcode {rcode}"));
    }
    for _ in 0..an {
        let next = skip_name(msg, off)?;
        off = next;
        if off + 10 > msg.len() {
            return Err("dnstunnel: malformed message".into());
        }
        let rr_type = u16::from_be_bytes([msg[off], msg[off + 1]]);
        let rdlen = u16::from_be_bytes([msg[off + 8], msg[off + 9]]) as usize;
        off += 10;
        if off + rdlen > msg.len() {
            return Err("dnstunnel: malformed message".into());
        }
        let rdata = &msg[off..off + rdlen];
        off += rdlen;
        if rr_type != 16 {
            continue;
        }
        if rdata.is_empty() {
            continue;
        }
        let slen = rdata[0] as usize;
        if slen < REPLY_HEADER_LEN || 1 + slen > rdata.len() {
            return Err("dnstunnel: malformed message: bad TXT string".into());
        }
        let s = &rdata[1..1 + slen];
        if s[0] != VERSION {
            return Err(format!("dnstunnel: malformed message: unsupported version {}", s[0]));
        }
        return Ok(Reply {
            id,
            status: s[1],
            total: u16::from_be_bytes([s[2], s[3]]),
            seq: u16::from_be_bytes([s[4], s[5]]),
            mid: u16::from_be_bytes([s[6], s[7]]),
            chunk: s[REPLY_HEADER_LEN..].to_vec(),
            truncated: false,
            ack: false,
        });
    }
    Err("dnstunnel: malformed message: no TXT answer".into())
}

pub fn split_chunks(data: &[u8], size: usize) -> Vec<Vec<u8>> {
    let size = if size == 0 { MAX_CHUNK_BYTES } else { size };
    if data.is_empty() {
        return vec![Vec::new()];
    }
    data.chunks(size).map(|c| c.to_vec()).collect()
}

pub fn parse_suffix_from_url_path(path: &str) -> String {
    let s = path.trim().trim_matches('/');
    if s.is_empty() {
        String::new()
    } else {
        s.replace('/', ".")
    }
}
