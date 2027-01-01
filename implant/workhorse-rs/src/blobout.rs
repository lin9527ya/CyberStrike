//! Outbound chunked Blob/OOB data plane for large task results, ported from
//! Go Workhorse blobout.go. The poll loop owns this state (single writer):
//! BLOB_INIT / FRAME_TYPE_BLOB chunks / BLOB_FINALIZE, SACK bitmap resumes,
//! reconnect re-sync, OOB handoff sealing + Bearer PUT with 307 redirects and
//! the shared upload byte limiter driven by TrafficPolicy.blob_kbps.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use prost::Message;
use rand::RngCore;
use sha2::{Digest, Sha256};

use crate::pb;
use crate::wire;

/// Task result payloads larger than this stream through the blob protocol
/// instead of one inline TaskResult frame.
pub const BLOB_RESULT_THRESHOLD: usize = 256 << 10;
pub const BLOB_CHUNK_SIZE: usize = 64 << 10;
pub const BLOB_CHUNKS_PER_POLL: usize = 8;
pub const BLOB_TRANSFER_TIMEOUT: Duration = Duration::from_secs(10 * 60);
pub const BLOB_MAX_HELD_RESULTS: usize = 64;
pub const OOB_CHUNK_SIZE: usize = 64 << 10;
pub const OOB_KEY_SIZE: usize = 32;
pub const OOB_NONCE_SIZE: usize = 24;
const OOB_AAD_PREFIX: &str = "cyberstrike-oob-v1";
/// Maximum number of HTTP requests (initial + redirects) for one OOB chunk PUT,
/// matching Go's CheckRedirect (`len(via) >= 5` rejects).
const OOB_MAX_REQUESTS: usize = 5;

const fn make_crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

const CRC32_TABLE: [u32; 256] = make_crc32_table();

/// IEEE CRC-32 (same polynomial/table as Go's hash/crc32.ChecksumIEEE).
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for &b in data {
        c = CRC32_TABLE[((c ^ b as u32) & 0xFF) as usize] ^ (c >> 8);
    }
    c ^ 0xFFFF_FFFF
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn os_random<const N: usize>() -> Result<[u8; N], String> {
    let mut b = [0u8; N];
    rand::rngs::OsRng
        .try_fill_bytes(&mut b)
        .map_err(|e| format!("os random: {e}"))?;
    Ok(b)
}

fn new_transfer_id() -> String {
    match os_random::<16>() {
        Ok(b) => hex::encode(b),
        Err(_) => {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            format!("tx-{nanos}")
        }
    }
}

fn new_oob_transfer_key() -> Result<Vec<u8>, String> {
    Ok(os_random::<OOB_KEY_SIZE>()?.to_vec())
}

pub fn oob_chunk_aad(transfer_id: &str, index: u32) -> Vec<u8> {
    format!("{OOB_AAD_PREFIX}|{transfer_id}|{index}").into_bytes()
}

/// Seals one OOB chunk as `nonce || XChaCha20-Poly1305 ciphertext`; the
/// transfer id and chunk index are bound through the AEAD AAD so chunk swaps
/// and replays fail to decrypt.
pub fn seal_oob_chunk(key: &[u8], transfer_id: &str, index: u32, plaintext: &[u8]) -> Result<Vec<u8>, String> {
    if key.len() != OOB_KEY_SIZE {
        return Err("oob: key must be 32 bytes".into());
    }
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    let nonce_bytes = os_random::<OOB_NONCE_SIZE>()?;
    let aad = oob_chunk_aad(transfer_id, index);
    let ct = cipher
        .encrypt(XNonce::from_slice(&nonce_bytes), Payload { msg: plaintext, aad: &aad })
        .map_err(|_| "oob: seal failed".to_string())?;
    let mut out = Vec::with_capacity(OOB_NONCE_SIZE + ct.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Inverse of [`seal_oob_chunk`] (used by tests and kept for parity with
/// Go's oob.OpenChunk).
pub fn open_oob_chunk(key: &[u8], transfer_id: &str, index: u32, blob: &[u8]) -> Result<Vec<u8>, String> {
    if key.len() != OOB_KEY_SIZE || blob.len() < OOB_NONCE_SIZE + 16 {
        return Err("oob: invalid key or chunk".into());
    }
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    let aad = oob_chunk_aad(transfer_id, index);
    cipher
        .decrypt(
            XNonce::from_slice(&blob[..OOB_NONCE_SIZE]),
            Payload { msg: &blob[OOB_NONCE_SIZE..], aad: &aad },
        )
        .map_err(|_| "oob: decrypt failed".to_string())
}

/// Token bucket pacing chunked Blob/OOB uploads (bytes/sec). A missing limiter
/// means unlimited.
pub struct ByteLimiter {
    pub(crate) rate_per_sec: f64,
    pub(crate) burst: f64,
    pub(crate) tokens: f64,
    pub(crate) last: Instant,
}

impl ByteLimiter {
    fn new(kbps: u32, burst: usize) -> Option<Self> {
        if kbps == 0 {
            return None;
        }
        let burst = if burst == 0 { BLOB_CHUNK_SIZE } else { burst };
        Some(Self {
            rate_per_sec: kbps as f64 * 1024.0,
            burst: burst as f64,
            tokens: burst as f64,
            last: Instant::now(),
        })
    }

    /// Reports whether `n` bytes may be sent now, consuming tokens on success.
    pub fn allow(&mut self, n: i64) -> bool {
        if self.rate_per_sec <= 0.0 {
            return true;
        }
        let n = n.max(0) as f64;
        let now = Instant::now();
        let elapsed = now.duration_since(self.last).as_secs_f64();
        if elapsed > 0.0 {
            self.tokens = (self.tokens + elapsed * self.rate_per_sec).min(self.burst);
            self.last = now;
        }
        if n > self.tokens {
            return false;
        }
        self.tokens -= n;
        true
    }
}

pub struct OutboundBlob {
    pub(crate) id: String,
    pub(crate) task_id: String,
    pub(crate) payload: Vec<u8>,
    pub(crate) payload_type: String,
    pub(crate) detail: String,
    pub(crate) error_code: i32,
    pub(crate) sha256: String,
    pub(crate) chunk_size: usize,
    pub(crate) total_chunks: usize,

    pub(crate) ack_bitmap: Vec<u8>,
    pub(crate) init_ack: bool,
    pub(crate) dedup_hit: bool,
    pub(crate) finalized: bool,
    pub(crate) committed: bool,
    pub(crate) failed: bool,
    pub(crate) last_error: String,
    pub(crate) started_at: Instant,

    // OOB auto handoff: set from BlobInitAck when the server offers it. Any
    // upload failure disables OOB and falls back to in-band chunks under the
    // same transfer id.
    pub(crate) oob_endpoint: String,
    pub(crate) oob_token: String,
    pub(crate) oob_transfer_id: String,
    pub(crate) oob_chunk_size: usize,
    pub(crate) oob_chunk_count: usize,
    pub(crate) oob_key: Vec<u8>,
    pub(crate) oob_active: bool,
    pub(crate) oob_uploaded: bool,
    pub(crate) oob_disabled: bool,
    pub(crate) oob_next_chunk: usize,
}

impl OutboundBlob {
    /// Plaintext byte count for chunk index `index`.
    pub fn chunk_len(&self, index: usize) -> usize {
        let start = index.saturating_mul(self.chunk_size);
        if self.chunk_size == 0 || start >= self.payload.len() {
            return 0;
        }
        let end = (start + self.chunk_size).min(self.payload.len());
        end - start
    }

    fn timeout_exceeded(&self, now: Instant, timeout: Duration) -> bool {
        timeout > Duration::ZERO && now.saturating_duration_since(self.started_at) > timeout
    }

    pub(crate) fn is_acked(&self, index: usize) -> bool {
        let byte_idx = index / 8;
        if byte_idx >= self.ack_bitmap.len() {
            return false;
        }
        self.ack_bitmap[byte_idx] & (1u8 << (index % 8)) != 0
    }

    pub(crate) fn all_acked(&self) -> bool {
        (0..self.total_chunks).all(|i| self.is_acked(i))
    }

    fn set_bitmap(&mut self, raw: &[u8]) {
        let need = (self.total_chunks + 7) / 8;
        let mut next = vec![0u8; need];
        let n = raw.len().min(need);
        next[..n].copy_from_slice(&raw[..n]);
        self.ack_bitmap = next;
    }

    fn chunk_frame(&self, index: usize) -> Option<pb::Frame> {
        let start = index.checked_mul(self.chunk_size)?;
        if start >= self.payload.len() {
            return None;
        }
        let end = (start + self.chunk_size).min(self.payload.len());
        let data = self.payload[start..end].to_vec();
        let crc = crc32_ieee(&data);
        let chunk = pb::BlobChunk {
            artifact_id: String::new(),
            offset: start as u64,
            data,
            crc32: crc,
            last: index == self.total_chunks - 1,
            transfer_id: self.id.clone(),
            chunk_index: index as u32,
        };
        let payload = chunk.encode_to_vec();
        Some(wire::make_frame(
            pb::FrameType::Blob,
            pb::FramePriority::Blob,
            (index + 1) as u64,
            &self.task_id,
            payload,
        ))
    }
}

pub struct BlobOutbox {
    pub(crate) order: Vec<OutboundBlob>,
    pub(crate) chunk_size: usize,
    pub(crate) chunks_per_poll: usize,
    pub(crate) threshold: usize,
    pub(crate) max_held: usize,
    pub(crate) timeout: Duration,
    pub(crate) limiter: Option<ByteLimiter>,
}

impl Default for BlobOutbox {
    fn default() -> Self {
        Self::new()
    }
}

impl BlobOutbox {
    pub fn new() -> Self {
        Self {
            order: Vec::new(),
            chunk_size: BLOB_CHUNK_SIZE,
            chunks_per_poll: BLOB_CHUNKS_PER_POLL,
            threshold: BLOB_RESULT_THRESHOLD,
            max_held: BLOB_MAX_HELD_RESULTS,
            timeout: BLOB_TRANSFER_TIMEOUT,
            limiter: None,
        }
    }

    /// Applies a soft upload budget (KiB/s) shared by in-band blob chunks and
    /// OOB chunk PUTs. Zero removes the limit.
    pub fn set_blob_kbps(&mut self, kbps: u32) {
        if kbps == 0 {
            self.limiter = None;
            return;
        }
        let chunk = if self.chunk_size > 0 { self.chunk_size } else { BLOB_CHUNK_SIZE };
        // One second of budget, at least one chunk and capped at one poll's
        // worth of chunks so a high limit preserves the normal cadence.
        let mut burst = (kbps as f64 * 1024.0) as i64;
        if burst < chunk as i64 {
            burst = chunk as i64;
        }
        let mut max_burst = (chunk as i64) * (self.chunks_per_poll as i64);
        if self.chunks_per_poll == 0 {
            max_burst = 0;
        }
        if max_burst < chunk as i64 {
            max_burst = chunk as i64;
        }
        if burst > max_burst {
            burst = max_burst;
        }
        self.limiter = ByteLimiter::new(kbps, burst as usize);
    }

    /// Reports whether a result payload of `n` bytes should go through the
    /// blob transfer path instead of an inline TaskResult.
    pub fn should_stream(&self, n: usize) -> bool {
        self.threshold > 0 && n > self.threshold
    }

    /// Starts (or returns the existing) outbound transfer for a result. The
    /// result stays cached in the executed ring; only the payload is streamed.
    pub fn enqueue(&mut self, res: pb::TaskResult) {
        if res.task_id.is_empty() {
            return;
        }
        if self.order.iter().any(|b| b.task_id == res.task_id) {
            return;
        }
        let payload = res.payload;
        let sum = sha256_hex(&payload);
        let chunk = if self.chunk_size > 0 { self.chunk_size } else { BLOB_CHUNK_SIZE };
        let mut total_chunks = (payload.len() + chunk - 1) / chunk;
        if total_chunks < 1 {
            total_chunks = 1;
        }
        let b = OutboundBlob {
            id: new_transfer_id(),
            task_id: res.task_id,
            payload,
            payload_type: res.payload_type,
            detail: res.detail,
            error_code: res.error_code,
            sha256: sum,
            chunk_size: chunk,
            total_chunks,
            ack_bitmap: Vec::new(),
            init_ack: false,
            dedup_hit: false,
            finalized: false,
            committed: false,
            failed: false,
            last_error: String::new(),
            started_at: Instant::now(),
            oob_endpoint: String::new(),
            oob_token: String::new(),
            oob_transfer_id: String::new(),
            oob_chunk_size: 0,
            oob_chunk_count: 0,
            oob_key: Vec::new(),
            oob_active: false,
            oob_uploaded: false,
            oob_disabled: false,
            oob_next_chunk: 0,
        };
        self.order.push(b);
        self.prune();
    }

    /// Drops the oldest finished transfers once the held set grows past the
    /// bound, keeping memory flat across long-lived sessions.
    fn prune(&mut self) {
        while self.order.len() > self.max_held {
            let idx = self.order.iter().position(|b| b.committed || b.failed);
            match idx {
                Some(i) => {
                    self.order.remove(i);
                }
                None => return,
            }
        }
    }

    /// Reports whether any transfer still needs polling time.
    pub fn pending(&self) -> bool {
        self.order.iter().any(|b| !b.committed && !b.failed)
    }

    /// Asks every unfinished transfer to re-sync through BLOB_INIT after the
    /// next handshake; the server answers with its authoritative bitmap.
    pub fn on_transport_lost(&mut self) {
        for b in self.order.iter_mut() {
            if b.committed || b.failed {
                continue;
            }
            b.init_ack = false;
            b.finalized = false;
        }
    }

    /// Returns the control messages and blob frames to put into the next poll
    /// bundle. Controls must be placed before the returned frames.
    pub fn collect(&mut self) -> (Vec<pb::ControlMessage>, Vec<pb::Frame>) {
        let now = Instant::now();
        let mut controls = Vec::new();
        let mut frames = Vec::new();
        for b in self.order.iter_mut() {
            if b.committed || b.failed {
                continue;
            }
            if b.timeout_exceeded(now, self.timeout) {
                b.failed = true;
                b.last_error = "blob transfer timed out".into();
                b.payload.clear();
                continue;
            }
            if !b.init_ack {
                controls.push(pb::ControlMessage {
                    body: Some(pb::control_message::Body::BlobInit(pb::BlobInit {
                        transfer_id: b.id.clone(),
                        task_id: b.task_id.clone(),
                        kind: "task_result".into(),
                        total_bytes: b.payload.len() as i64,
                        chunk_size: b.chunk_size as u32,
                        payload_type: b.payload_type.clone(),
                        sha256: b.sha256.clone(),
                        detail: b.detail.clone(),
                        error_code: b.error_code,
                    })),
                });
                continue;
            }
            if b.oob_active {
                if !b.oob_uploaded {
                    // Wait for upload_oob to push the sealed chunks; never send
                    // in-band chunk frames for a transfer using the OOB path.
                    continue;
                }
                if !b.finalized {
                    b.finalized = true;
                    controls.push(pb::ControlMessage {
                        body: Some(pb::control_message::Body::BlobFinalize(pb::BlobFinalize {
                            transfer_id: b.id.clone(),
                            sha256: b.sha256.clone(),
                            oob_key: b.oob_key.clone(),
                        })),
                    });
                }
                continue;
            }
            if b.dedup_hit || b.all_acked() {
                if !b.finalized {
                    b.finalized = true;
                    controls.push(pb::ControlMessage {
                        body: Some(pb::control_message::Body::BlobFinalize(pb::BlobFinalize {
                            transfer_id: b.id.clone(),
                            sha256: b.sha256.clone(),
                            oob_key: Vec::new(),
                        })),
                    });
                }
                continue;
            }
            let mut sent = 0usize;
            for i in 0..b.total_chunks {
                if sent >= self.chunks_per_poll {
                    break;
                }
                if b.is_acked(i) {
                    continue;
                }
                if let Some(limiter) = self.limiter.as_mut() {
                    if !limiter.allow(b.chunk_len(i) as i64) {
                        // No upload budget right now: return what fits and keep
                        // the rest for a later poll (the poll loop stays live).
                        return (controls, frames);
                    }
                }
                if let Some(f) = b.chunk_frame(i) {
                    frames.push(f);
                    sent += 1;
                }
            }
        }
        (controls, frames)
    }

    /// Pushes sealed chunks for every active OOB-handoff transfer. A failed
    /// upload disables OOB so `collect` falls back to the in-band chunk path
    /// with the same transfer id.
    pub async fn upload_oob(&mut self, http: &reqwest::Client) {
        for i in 0..self.order.len() {
            {
                let b = &self.order[i];
                if b.committed || b.failed || !b.oob_active || b.oob_uploaded || b.oob_disabled {
                    continue;
                }
            }
            let res = upload_one_oob(&mut self.order[i], self.limiter.as_mut(), http).await;
            match res {
                Ok(true) => {
                    self.order[i].oob_uploaded = true;
                    eprintln!(
                        "blob oob upload complete transfer_id={} chunks={}",
                        self.order[i].id, self.order[i].oob_chunk_count
                    );
                }
                Ok(false) => {}
                Err(err) => {
                    eprintln!(
                        "blob oob upload failed; falling back to in-band chunks transfer_id={} err={}",
                        self.order[i].id, err
                    );
                    let b = &mut self.order[i];
                    b.last_error = err;
                    b.oob_disabled = true;
                    b.oob_active = false;
                    b.oob_uploaded = false;
                    b.oob_endpoint.clear();
                    b.oob_token.clear();
                    b.oob_transfer_id.clear();
                }
            }
        }
    }

    fn find_by_id(&mut self, transfer_id: &str) -> Option<&mut OutboundBlob> {
        if transfer_id.is_empty() {
            return None;
        }
        self.order.iter_mut().find(|b| b.id == transfer_id)
    }

    /// Consumes the server's blob-related control replies.
    pub fn handle_control(&mut self, cm: &pb::ControlMessage) {
        let Some(body) = cm.body.as_ref() else { return };
        match body {
            pb::control_message::Body::BlobInitAck(ack) => {
                let Some(b) = self.find_by_id(&ack.transfer_id) else { return };
                if !ack.error.is_empty() {
                    b.failed = true;
                    b.last_error = ack.error.clone();
                    b.payload.clear();
                    return;
                }
                if ack.state == "COMMITTED" {
                    b.committed = true;
                    b.init_ack = true;
                    b.finalized = false;
                    b.payload.clear();
                    return;
                }
                b.init_ack = true;
                b.dedup_hit = ack.dedup_hit;
                if ack.chunk_size > 0 {
                    b.chunk_size = ack.chunk_size as usize;
                }
                if ack.total_chunks > 0 {
                    b.total_chunks = ack.total_chunks as usize;
                }
                b.set_bitmap(&ack.sack_bitmap);
                if !ack.oob_endpoint.is_empty()
                    && !ack.oob_token.is_empty()
                    && !ack.oob_transfer_id.is_empty()
                    && ack.oob_chunk_count > 0
                    && !b.oob_disabled
                {
                    b.oob_endpoint = ack.oob_endpoint.clone();
                    b.oob_token = ack.oob_token.clone();
                    b.oob_transfer_id = ack.oob_transfer_id.clone();
                    b.oob_chunk_size = if ack.oob_chunk_size > 0 { ack.oob_chunk_size as usize } else { OOB_CHUNK_SIZE };
                    b.oob_chunk_count = ack.oob_chunk_count as usize;
                    b.oob_next_chunk = 0;
                    if b.oob_key.is_empty() {
                        match new_oob_transfer_key() {
                            Ok(key) => {
                                b.oob_key = key;
                                b.oob_active = true;
                                b.oob_uploaded = false;
                            }
                            Err(_) => {
                                b.oob_disabled = true;
                                b.oob_endpoint.clear();
                                b.oob_token.clear();
                                b.oob_transfer_id.clear();
                                b.oob_active = false;
                            }
                        }
                    } else {
                        b.oob_active = true;
                        b.oob_uploaded = false;
                    }
                } else {
                    b.oob_endpoint.clear();
                    b.oob_token.clear();
                    b.oob_transfer_id.clear();
                    b.oob_active = false;
                    b.oob_uploaded = false;
                }
            }
            pb::control_message::Body::BlobAck(ack) => {
                let Some(b) = self.find_by_id(&ack.transfer_id) else { return };
                if !ack.error.is_empty() {
                    b.last_error = ack.error.clone();
                    if ack.error.contains("unknown transfer") {
                        b.init_ack = false;
                        b.finalized = false;
                    }
                    return;
                }
                b.set_bitmap(&ack.sack_bitmap);
            }
            pb::control_message::Body::BlobFinalizeAck(ack) => {
                let Some(b) = self.find_by_id(&ack.transfer_id) else { return };
                if ack.committed {
                    b.committed = true;
                    b.finalized = false;
                    b.payload.clear();
                    return;
                }
                b.last_error = ack.error.clone();
                b.finalized = false;
                if ack.state == "ABORTED"
                    || ack.error == "task_not_active"
                    || ack.error.contains("mismatch")
                {
                    b.failed = true;
                    b.payload.clear();
                    return;
                }
                // Transient error (incomplete bitmap, commit failure, unknown
                // transfer): re-sync from BLOB_INIT on the next poll.
                b.init_ack = false;
            }
            _ => {}
        }
    }
}

async fn upload_one_oob(
    b: &mut OutboundBlob,
    mut limiter: Option<&mut ByteLimiter>,
    http: &reqwest::Client,
) -> Result<bool, String> {
    if b.oob_key.len() != OOB_KEY_SIZE {
        return Err("oob key missing".into());
    }
    let chunk_size = if b.oob_chunk_size > 0 { b.oob_chunk_size } else { OOB_CHUNK_SIZE };
    if b.oob_chunk_count == 0 {
        return Err("oob chunk count missing".into());
    }
    for i in b.oob_next_chunk..b.oob_chunk_count {
        let start = i.saturating_mul(chunk_size);
        if start >= b.payload.len() {
            return Err(format!("oob chunk {i} beyond payload"));
        }
        let end = (start + chunk_size).min(b.payload.len());
        if let Some(lim) = limiter.as_deref_mut() {
            if !lim.allow((end - start) as i64) {
                return Ok(false);
            }
        }
        let sealed = seal_oob_chunk(&b.oob_key, &b.oob_transfer_id, i as u32, &b.payload[start..end])
            .map_err(|e| format!("oob seal chunk {i}: {e}"))?;
        let url = format!("{}/{}", b.oob_endpoint.trim_end_matches('/'), i);
        put_with_redirects(http, &url, &b.oob_token, sealed).await?;
        b.oob_next_chunk = i + 1;
    }
    Ok(true)
}

/// Sends one bearer-authenticated OOB chunk PUT and follows up to four HTTP(S)
/// redirects manually (matching Go's http.Client CheckRedirect): the hub bearer
/// token and Cookie headers are never forwarded to a redirected request, and
/// non-http(s) redirect targets are rejected.
async fn put_with_redirects(http: &reqwest::Client, url: &str, token: &str, body: Vec<u8>) -> Result<(), String> {
    let mut current = reqwest::Url::parse(url).map_err(|e| format!("bad url: {e}"))?;
    let mut method = reqwest::Method::PUT;
    let mut payload = body;
    let mut with_auth = true;
    let mut requests = 0usize;
    loop {
        let scheme = current.scheme().to_string();
        if scheme != "http" && scheme != "https" {
            return Err(format!("unsupported redirect scheme {scheme:?}"));
        }
        requests += 1;
        let mut req = http
            .request(method.clone(), current.clone())
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream");
        if with_auth {
            req = req.header(reqwest::header::AUTHORIZATION, format!("Bearer {token}"));
        }
        if method != reqwest::Method::GET && method != reqwest::Method::HEAD {
            req = req.body(payload.clone());
        }
        let resp = req.send().await.map_err(|e| e.to_string())?;
        let status = resp.status().as_u16();
        let location = resp
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        if (200..300).contains(&status) {
            return Ok(());
        }
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if requests >= OOB_MAX_REQUESTS {
                return Err("too many redirects".into());
            }
            let Some(loc) = location else { return Err(format!("status {status}")) };
            let next = current.join(&loc).map_err(|e| format!("bad redirect location: {e}"))?;
            if next.scheme() != "http" && next.scheme() != "https" {
                return Err(format!("unsupported redirect scheme {:?}", next.scheme()));
            }
            // 301/302/303 turn non-GET/HEAD methods into a bodyless GET; 307/308
            // preserve the PUT method and sealed chunk body.
            if status == 303
                || ((status == 301 || status == 302)
                    && method != reqwest::Method::GET
                    && method != reqwest::Method::HEAD)
            {
                method = reqwest::Method::GET;
                payload.clear();
            }
            with_auth = false;
            current = next;
            continue;
        }
        return Err(format!("status {status}"));
    }
}
