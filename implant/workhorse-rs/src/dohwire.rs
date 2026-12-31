//! RFC 8484 application/dns-message wrapper: carries an opaque carrier frame
//! in a private EDNS0 option (code 65001) split across OPT records.

use rand::RngCore;

pub const MAX_PAYLOAD: usize = 2 << 20;
const MAX_CHUNK: usize = 60000;
const OPT_CODE: u16 = 65001;

fn append_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}
fn append_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn encode(id: u16, flags: u16, payload: &[u8]) -> Result<Vec<u8>, String> {
    if payload.len() > MAX_PAYLOAD {
        return Err("dohwire: payload too large".into());
    }
    let chunks = if payload.is_empty() {
        1
    } else {
        (payload.len() + MAX_CHUNK - 1) / MAX_CHUNK
    };
    let mut out = Vec::with_capacity(12 + 7 + 4 + chunks * 15 + payload.len());
    append_u16(&mut out, id);
    append_u16(&mut out, flags);
    append_u16(&mut out, 1); // QDCOUNT
    append_u16(&mut out, 0);
    append_u16(&mut out, 0);
    append_u16(&mut out, chunks as u16);
    out.extend_from_slice(&[2, b'c', b's', 3, b'd', b'o', b'h', 0]);
    append_u16(&mut out, 16); // TXT
    append_u16(&mut out, 1); // IN
    let mut remaining = payload;
    for _ in 0..chunks {
        let n = remaining.len().min(MAX_CHUNK);
        let (chunk, rest) = remaining.split_at(n);
        remaining = rest;
        out.push(0); // root name
        append_u16(&mut out, 41); // OPT
        append_u16(&mut out, 4096);
        append_u32(&mut out, 0);
        append_u16(&mut out, (4 + chunk.len()) as u16);
        append_u16(&mut out, OPT_CODE);
        append_u16(&mut out, chunk.len() as u16);
        out.extend_from_slice(chunk);
    }
    Ok(out)
}

fn random_id() -> u16 {
    let mut b = [0u8; 2];
    rand::thread_rng().fill_bytes(&mut b);
    u16::from_be_bytes(b)
}

pub fn encode_query(payload: &[u8]) -> Result<Vec<u8>, String> {
    encode(random_id(), 0x0100, payload)
}

pub fn encode_response(id: u16, payload: &[u8]) -> Result<Vec<u8>, String> {
    encode(id, 0x8180, payload)
}

fn skip_name(msg: &[u8], mut off: usize) -> Result<usize, String> {
    loop {
        if off >= msg.len() {
            return Err("dohwire: malformed message".into());
        }
        let l = msg[off] as usize;
        off += 1;
        if l == 0 {
            return Ok(off);
        }
        if l & 0xc0 != 0 {
            return Err("dohwire: malformed message".into());
        }
        if off + l > msg.len() {
            return Err("dohwire: malformed message".into());
        }
        off += l;
    }
}

fn decode(msg: &[u8]) -> Result<(u16, Vec<u8>), String> {
    if msg.len() < 12 {
        return Err("dohwire: message too short".into());
    }
    let id = u16::from_be_bytes([msg[0], msg[1]]);
    let qd = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let ar = u16::from_be_bytes([msg[10], msg[11]]) as usize;
    if qd != 1 {
        return Err(format!("dohwire: malformed message: qdcount {qd}"));
    }
    let mut off = 12;
    for _ in 0..qd {
        off = skip_name(msg, off)?;
        if off + 4 > msg.len() {
            return Err("dohwire: malformed message".into());
        }
        off += 4;
    }
    let mut payload = Vec::new();
    for _ in 0..ar {
        off = skip_name(msg, off)?;
        if off + 10 > msg.len() {
            return Err("dohwire: malformed message".into());
        }
        let rr_type = u16::from_be_bytes([msg[off], msg[off + 1]]);
        let rdlen = u16::from_be_bytes([msg[off + 8], msg[off + 9]]) as usize;
        off += 10;
        if off + rdlen > msg.len() {
            return Err("dohwire: malformed message".into());
        }
        let rdata = &msg[off..off + rdlen];
        off += rdlen;
        if rr_type != 41 {
            continue;
        }
        let mut pos = 0usize;
        while pos < rdata.len() {
            if pos + 4 > rdata.len() {
                return Err("dohwire: malformed message".into());
            }
            let code = u16::from_be_bytes([rdata[pos], rdata[pos + 1]]);
            let olen = u16::from_be_bytes([rdata[pos + 2], rdata[pos + 3]]) as usize;
            pos += 4;
            if pos + olen > rdata.len() {
                return Err("dohwire: malformed message".into());
            }
            if code == OPT_CODE {
                if payload.len() + olen > MAX_PAYLOAD {
                    return Err("dohwire: payload too large".into());
                }
                payload.extend_from_slice(&rdata[pos..pos + olen]);
            }
            pos += olen;
        }
    }
    Ok((id, payload))
}

pub fn decode_query(msg: &[u8]) -> Result<(u16, Vec<u8>), String> {
    decode(msg)
}

pub fn decode_response(msg: &[u8]) -> Result<Vec<u8>, String> {
    decode(msg).map(|(_, p)| p)
}
