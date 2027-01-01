use blake2::digest::Digest;
use blake2::Blake2s256;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rand::RngCore;

use crate::wire::WireError;

const PROLOGUE: &[u8] = b"cyberstrike/v1";
const PROTOCOL_NAME: &[u8] = b"Noise_IK_25519_ChaChaPoly_BLAKE2s";

fn blake2s(data: &[u8]) -> [u8; 32] {
    let mut h = Blake2s256::new();
    h.update(data);
    let out = h.finalize();
    let mut r = [0u8; 32];
    r.copy_from_slice(&out);
    r
}

fn hmac_blake2s(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        let kh = blake2s(key);
        block[..32].copy_from_slice(&kh);
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= block[i];
        opad[i] ^= block[i];
    }
    let mut inner = Vec::with_capacity(64 + data.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(data);
    let ih = blake2s(&inner);
    let mut outer = Vec::with_capacity(64 + 32);
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&ih);
    blake2s(&outer)
}

fn hkdf(ck: &[u8; 32], ikm: &[u8], outputs: usize) -> Vec<[u8; 32]> {
    let temp = hmac_blake2s(ck, ikm);
    let mut out = Vec::with_capacity(outputs);
    let mut prev: Vec<u8> = Vec::new();
    for i in 1..=outputs {
        let mut data = Vec::new();
        data.extend_from_slice(&prev);
        data.push(i as u8);
        let t = hmac_blake2s(&temp, &data);
        out.push(t);
        prev = t.to_vec();
    }
    out
}

fn random_bytes32() -> [u8; 32] {
    let mut b = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut b);
    b
}

#[derive(Clone, Debug)]
pub struct CipherState {
    key: [u8; 32],
}

impl CipherState {
    pub fn from_key(key: [u8; 32]) -> Self {
        Self { key }
    }

    pub(crate) fn key_bytes(&self) -> [u8; 32] {
        self.key
    }

    pub(crate) fn wipe_key(&mut self) {
        crate::stealth::zeroize(&mut self.key);
    }

    fn nonce_for(seq: u64) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[4..].copy_from_slice(&seq.to_le_bytes());
        n
    }

    pub fn seal(&self, sequence: u64, plaintext: &[u8]) -> Result<Vec<u8>, WireError> {
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&self.key));
        let nonce = Self::nonce_for(sequence);
        cipher
            .encrypt(Nonce::from_slice(&nonce), plaintext)
            .map_err(|_| WireError("noise: seal failed".into()))
    }

    pub fn open(&self, sequence: u64, ciphertext: &[u8]) -> Result<Vec<u8>, WireError> {
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&self.key));
        let nonce = Self::nonce_for(sequence);
        cipher
            .decrypt(Nonce::from_slice(&nonce), ciphertext)
            .map_err(|_| WireError("noise: open failed".into()))
    }
}

struct Symmetric {
    h: [u8; 32],
    ck: [u8; 32],
    key: Option<[u8; 32]>,
    nonce: u64,
}

impl Symmetric {
    fn new() -> Self {
        let h = blake2s(PROTOCOL_NAME);
        Self { h, ck: h, key: None, nonce: 0 }
    }

    fn mix_hash(&mut self, data: &[u8]) {
        let mut buf = Vec::with_capacity(32 + data.len());
        buf.extend_from_slice(&self.h);
        buf.extend_from_slice(data);
        self.h = blake2s(&buf);
    }

    fn mix_key(&mut self, ikm: &[u8]) {
        let out = hkdf(&self.ck, ikm, 2);
        self.ck = out[0];
        self.key = Some(out[1]);
        self.nonce = 0;
    }

    fn encrypt_with_ad(&mut self, plaintext: &[u8], ad: &[u8]) -> Result<Vec<u8>, WireError> {
        let key = self.key.ok_or_else(|| WireError("noise: key not initialized".into()))?;
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
        let mut n = [0u8; 12];
        n[4..].copy_from_slice(&self.nonce.to_le_bytes());
        let ct = cipher
            .encrypt(Nonce::from_slice(&n), Payload { msg: plaintext, aad: ad })
            .map_err(|_| WireError("noise: encrypt failed".into()))?;
        self.nonce += 1;
        Ok(ct)
    }

    fn decrypt_with_ad(&mut self, ciphertext: &[u8], ad: &[u8]) -> Result<Vec<u8>, WireError> {
        let key = self.key.ok_or_else(|| WireError("noise: key not initialized".into()))?;
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
        let mut n = [0u8; 12];
        n[4..].copy_from_slice(&self.nonce.to_le_bytes());
        let pt = cipher
            .decrypt(Nonce::from_slice(&n), Payload { msg: ciphertext, aad: ad })
            .map_err(|_| WireError("noise: decrypt failed".into()))?;
        self.nonce += 1;
        Ok(pt)
    }

    fn encrypt_and_hash(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, WireError> {
        if self.key.is_some() {
            let h = self.h;
            let ct = self.encrypt_with_ad(plaintext, &h)?;
            self.mix_hash(&ct);
            Ok(ct)
        } else {
            self.mix_hash(plaintext);
            Ok(plaintext.to_vec())
        }
    }

    fn decrypt_and_hash(&mut self, data: &[u8]) -> Result<Vec<u8>, WireError> {
        if self.key.is_some() {
            let h = self.h;
            let pt = self.decrypt_with_ad(data, &h)?;
            self.mix_hash(data);
            Ok(pt)
        } else {
            self.mix_hash(data);
            Ok(data.to_vec())
        }
    }

    fn split(&self) -> (CipherState, CipherState) {
        let out = hkdf(&self.ck, &[], 2);
        (CipherState::from_key(out[0]), CipherState::from_key(out[1]))
    }
}

pub struct Initiator {
    s_priv: [u8; 32],
    s_pub: [u8; 32],
    rs: [u8; 32],
    e_priv: [u8; 32],
    e_pub: [u8; 32],
    sym: Symmetric,
}

impl Initiator {
    pub fn new(static_private: [u8; 32], static_public: [u8; 32], peer_static: [u8; 32]) -> Self {
        let mut sym = Symmetric::new();
        sym.mix_hash(PROLOGUE);
        // IK responder pre-message: <- s
        sym.mix_hash(&peer_static);
        Self {
            s_priv: static_private,
            s_pub: static_public,
            rs: peer_static,
            e_priv: [0u8; 32],
            e_pub: [0u8; 32],
            sym,
        }
    }

    /// Noise IK message 1: -> e, es, s, ss + payload (CheckinReport).
    pub fn write_message1(&mut self, payload: &[u8]) -> Result<Vec<u8>, WireError> {
        self.e_priv = random_bytes32();
        self.e_pub = x25519_dalek::x25519(self.e_priv, x25519_dalek::X25519_BASEPOINT_BYTES);
        let mut out = Vec::new();
        out.extend_from_slice(&self.e_pub);
        self.sym.mix_hash(&self.e_pub);
        let es = x25519_dalek::x25519(self.e_priv, self.rs);
        self.sym.mix_key(&es);
        let s_ct = self.sym.encrypt_and_hash(&self.s_pub)?;
        out.extend_from_slice(&s_ct);
        let ss = x25519_dalek::x25519(self.s_priv, self.rs);
        self.sym.mix_key(&ss);
        let payload_ct = self.sym.encrypt_and_hash(payload)?;
        out.extend_from_slice(&payload_ct);
        Ok(out)
    }

    /// Noise IK message 2: <- e, ee, se + payload (CheckinAck). Returns
    /// (payload, initiator_send_state, initiator_recv_state).
    pub fn read_message2(mut self, message: &[u8]) -> Result<(Vec<u8>, CipherState, CipherState), WireError> {
        if message.len() < 32 + 16 {
            return Err(WireError("noise: message2 too short".into()));
        }
        let mut re = [0u8; 32];
        re.copy_from_slice(&message[..32]);
        self.sym.mix_hash(&re);
        let ee = x25519_dalek::x25519(self.e_priv, re);
        self.sym.mix_key(&ee);
        let se = x25519_dalek::x25519(self.s_priv, re);
        self.sym.mix_key(&se);
        let payload = self.sym.decrypt_and_hash(&message[32..])?;
        let (send, recv) = self.sym.split();
        Ok((payload, send, recv))
    }
}
