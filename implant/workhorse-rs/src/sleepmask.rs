//! Sleep memory mask ported from Go sleepmask.go: before an idle sleep the
//! client seals its transient key material (Noise transport keys, static/peer
//! keys, edge gate key, cold-root key, sequence counters) and cached result
//! payloads into an XChaCha20-Poly1305 blob under an ephemeral pinned key,
//! zeroes the originals, restores them on wake, and supports key rotation at
//! Ghost sleep slice boundaries while the state stays masked.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use rand::RngCore;
use sha2::{Digest, Sha256};

use crate::client::Client;
use crate::runtime::TaskRuntime;
use crate::stealth::{protect_key, zeroize, ProtectedKey};

const AAD_MASK: &[u8] = b"cyberstrike/workhorse/sleepmask/v1";
const AAD_RING: &[u8] = b"cyberstrike/workhorse/sleepmask/ring/v1";

fn aead(key: &[u8]) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new(Key::from_slice(key))
}

fn random_bytes<const N: usize>() -> Result<[u8; N], String> {
    let mut b = [0u8; N];
    rand::rngs::OsRng
        .try_fill_bytes(&mut b)
        .map_err(|e| format!("sleep mask: os random: {e}"))?;
    Ok(b)
}

/// Deterministic per-task nonce for cached result payloads.
pub fn ring_nonce(task_id: &str) -> [u8; 24] {
    let mut h = Sha256::new();
    h.update(b"cyberstrike/workhorse/sleepmask/ring|");
    h.update(task_id.as_bytes());
    let digest = h.finalize();
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&digest[..24]);
    nonce
}

pub struct SleepGuard {
    key: Option<ProtectedKey>,
    pub(crate) sealed: Vec<u8>,
    ring_ids: Vec<String>,
}

fn seal_state_blob(
    plain: &[u8],
    key: &[u8],
) -> Result<Vec<u8>, String> {
    let nonce = random_bytes::<24>()?;
    let cipher = aead(key);
    let ct = cipher
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: plain, aad: AAD_MASK })
        .map_err(|_| "sleep mask: seal failed".to_string())?;
    let mut sealed = Vec::with_capacity(24 + ct.len());
    sealed.extend_from_slice(&nonce);
    sealed.extend_from_slice(&ct);
    Ok(sealed)
}

fn open_state_blob(sealed: &[u8], key: &[u8], what: &str) -> Result<Vec<u8>, String> {
    if sealed.len() < 24 + 16 {
        return Err(format!("sleep mask: {what} state truncated"));
    }
    let cipher = aead(key);
    cipher
        .decrypt(
            XNonce::from_slice(&sealed[..24]),
            Payload { msg: &sealed[24..], aad: AAD_MASK },
        )
        .map_err(|_| format!("sleep mask: {what} decrypt failed"))
}

/// Encrypts the client's sensitive state and cached result payloads, then
/// zeroes/replaces the in-memory originals. On error before encryption
/// succeeds the client and ring are left untouched.
pub fn seal_sleep_state(client: &mut Client, rt: &mut TaskRuntime) -> Result<SleepGuard, String> {
    let mut plain = client.serialize_sleep_state();
    let mut key = random_bytes::<32>()?;
    let sealed_res = seal_state_blob(&plain, &key);
    zeroize(&mut plain);
    let sealed = match sealed_res {
        Ok(s) => s,
        Err(e) => {
            zeroize(&mut key);
            return Err(e);
        }
    };
    let ring_ids = rt.ring_ids_with_payload();
    let cipher = aead(&key);
    let ring_res = rt.map_ring_payloads_for(&ring_ids, |id, payload| {
        let n = ring_nonce(id);
        cipher
            .encrypt(XNonce::from_slice(&n), Payload { msg: payload, aad: AAD_RING })
            .map_err(|_| format!("sleep mask: ring payload {id} seal failed"))
    });
    if let Err(e) = ring_res {
        let mut s = sealed;
        zeroize(&mut s);
        zeroize(&mut key);
        return Err(e);
    }
    let pkey = protect_key(key.to_vec());
    zeroize(&mut key);
    client.wipe_sleep_state();
    Ok(SleepGuard { key: Some(pkey), sealed, ring_ids })
}

impl SleepGuard {
    /// Re-encrypts the sealed blob and cached ring payloads under a fresh
    /// ephemeral key while the client state stays masked. The previous key is
    /// released only after the new blob and ring payloads are fully written;
    /// on error the guard and ring are left unchanged.
    pub fn rotate(&mut self, rt: &mut TaskRuntime) -> Result<(), String> {
        let Some(old_key_pk) = self.key.as_ref() else {
            return Err("sleep mask: guard is not sealed".into());
        };
        let old_key = old_key_pk.bytes();
        let plain = open_state_blob(&self.sealed, old_key, "rotate")?;
        let mut new_key = random_bytes::<32>()?;
        let new_sealed_res = seal_state_blob(&plain, &new_key);
        let mut plain = plain;
        zeroize(&mut plain);
        let new_sealed = match new_sealed_res {
            Ok(s) => s,
            Err(e) => {
                zeroize(&mut new_key);
                return Err(e);
            }
        };
        let old_cipher = aead(old_key);
        let new_cipher = aead(&new_key);
        let ids = self.ring_ids.clone();
        let ring_res = rt.map_ring_payloads_for(&ids, |id, payload| {
            let n = ring_nonce(id);
            let mut pt = old_cipher
                .decrypt(XNonce::from_slice(&n), Payload { msg: payload, aad: AAD_RING })
                .map_err(|_| format!("sleep mask: rotate ring {id} decrypt failed"))?;
            let ct = new_cipher
                .encrypt(XNonce::from_slice(&n), Payload { msg: &pt, aad: AAD_RING })
                .map_err(|_| format!("sleep mask: rotate ring {id} seal failed"));
            zeroize(&mut pt);
            ct
        });
        if let Err(e) = ring_res {
            let mut s = new_sealed;
            zeroize(&mut s);
            zeroize(&mut new_key);
            return Err(e);
        }
        // Commit: dropping the old ProtectedKey zeroes and unpins it.
        self.key = None;
        zeroize(&mut self.sealed);
        self.sealed = new_sealed;
        self.key = Some(protect_key(new_key.to_vec()));
        zeroize(&mut new_key);
        Ok(())
    }

    /// Decrypts the sealed blob back into freshly allocated client fields and
    /// cached ring payloads. Destroy/drop the guard afterwards.
    pub fn restore(&self, client: &mut Client, rt: &mut TaskRuntime) -> Result<(), String> {
        let Some(pk) = self.key.as_ref() else {
            return Ok(());
        };
        let mut plain = open_state_blob(&self.sealed, pk.bytes(), "restore")?;
        let restore_res = client.restore_sleep_state(&plain);
        zeroize(&mut plain);
        restore_res?;
        if !self.ring_ids.is_empty() {
            let cipher = aead(pk.bytes());
            rt.map_ring_payloads_for(&self.ring_ids, |id, payload| {
                let n = ring_nonce(id);
                cipher
                    .decrypt(XNonce::from_slice(&n), Payload { msg: payload, aad: AAD_RING })
                    .map_err(|_| format!("sleep mask: ring payload {id} decrypt failed"))
            })?;
        }
        Ok(())
    }
}

impl Drop for SleepGuard {
    fn drop(&mut self) {
        zeroize(&mut self.sealed);
        self.sealed.clear();
    }
}
