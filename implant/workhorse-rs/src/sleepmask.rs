//! Sleep memory mask: before an idle sleep the client seals its transient key
//! material (Noise transport keys, static/peer keys, edge gate key, cold-root
//! key, sequence counters) and cached result payloads into an
//! XChaCha20-Poly1305 blob stored in a page-isolated secret heap page under an
//! ephemeral pinned key, zeroes the originals, restores them on wake, and
//! supports key rotation at Ghost sleep slice boundaries while the state stays
//! masked. In deep sleep (L3) the secret page is made inaccessible and
//! registered dormant code regions are cloaked in place until wake.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use rand::RngCore;
use sha2::{Digest, Sha256};

use crate::client::Client;
use crate::memcloak::{CodeCloak, SecretPage};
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
    sealed: SecretPage,
    ring_ids: Vec<String>,
    code_cloak: Option<CodeCloak>,
    deep_cloaked: bool,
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
    let mut sealed = match sealed_res {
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
        zeroize(&mut sealed);
        zeroize(&mut key);
        return Err(e);
    }
    let sealed_page = match SecretPage::from_slice(&sealed, "sleep_sealed") {
        Ok(p) => p,
        Err(e) => {
            zeroize(&mut sealed);
            zeroize(&mut key);
            return Err(e);
        }
    };
    zeroize(&mut sealed);
    let pkey = protect_key(key.to_vec());
    zeroize(&mut key);
    client.wipe_sleep_state();
    Ok(SleepGuard { key: Some(pkey), sealed: sealed_page, ring_ids, code_cloak: None, deep_cloaked: false })
}

impl SleepGuard {
    pub fn is_deep_cloaked(&self) -> bool {
        self.deep_cloaked
    }

    /// L3 deep sleep: protect the isolated secret page and cloak any dormant
    /// registered code regions. Only call after the safe-point gate granted
    /// Deep; on error no partial cloak is left behind.
    pub fn cloak_for_deep_sleep(&mut self) -> Result<(), String> {
        if self.deep_cloaked {
            return Ok(());
        }
        let mut code = CodeCloak::cloak_dormant()?;
        if let Err(e) = self.sealed.cloak_no_access() {
            let _ = code.restore_all();
            return Err(e);
        }
        self.code_cloak = Some(code);
        self.deep_cloaked = true;
        Ok(())
    }

    /// Restores secret page access and decrypts/deprotects cloaked code
    /// regions. Idempotent; safe to call before restore/drop.
    pub fn uncloak_deep(&mut self) -> Result<(), String> {
        if !self.deep_cloaked {
            return Ok(());
        }
        let mut first_err: Option<String> = None;
        if self.sealed.is_cloaked() {
            if let Err(e) = self.sealed.uncloak_rw() {
                first_err = Some(e);
            }
        }
        if let Some(mut code) = self.code_cloak.take() {
            if let Err(e) = code.restore_all() {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
        self.deep_cloaked = false;
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    #[cfg(test)]
    pub(crate) fn tamper_sealed(&mut self, idx: usize) {
        self.sealed.tamper_xor(idx);
    }

    #[cfg(test)]
    pub(crate) fn sealed_is_cloaked(&self) -> bool {
        self.sealed.is_cloaked()
    }

    /// Re-encrypts the sealed blob and cached ring payloads under a fresh
    /// ephemeral key while the client state stays masked. The previous key is
    /// released only after the new blob and ring payloads are fully written;
    /// on error the guard and ring are left unchanged. When deep-cloaked, the
    /// secret page is briefly uncovered for the rotation and re-protected.
    pub fn rotate(&mut self, rt: &mut TaskRuntime) -> Result<(), String> {
        let was_cloaked = self.sealed.is_cloaked();
        if was_cloaked {
            self.sealed.uncloak_rw()?;
        }
        let result = self.rotate_inner(rt);
        if was_cloaked {
            if let Err(e) = self.sealed.cloak_no_access() {
                if result.is_ok() {
                    return Err(e);
                }
            }
        }
        result
    }

    fn rotate_inner(&mut self, rt: &mut TaskRuntime) -> Result<(), String> {
        let Some(old_key_pk) = self.key.as_ref() else {
            return Err("sleep mask: guard is not sealed".into());
        };
        let old_key = old_key_pk.bytes();
        let plain = open_state_blob(self.sealed.as_slice()?, old_key, "rotate")?;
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
        if new_sealed.len() > self.sealed.capacity() {
            let mut s = new_sealed;
            zeroize(&mut s);
            zeroize(&mut new_key);
            return Err("sleep mask: rotated sealed state exceeds secret page".into());
        }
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
        // Commit: replacing the sealed secret page cannot fail after the
        // capacity check above, then drop the old protected key.
        self.sealed.write(&new_sealed)?;
        let mut s = new_sealed;
        zeroize(&mut s);
        self.key = None;
        self.key = Some(protect_key(new_key.to_vec()));
        zeroize(&mut new_key);
        Ok(())
    }

    /// Decrypts the sealed blob back into freshly allocated client fields and
    /// cached ring payloads. Restores any deep cloak first; destroy/drop the
    /// guard afterwards.
    pub fn restore(&mut self, client: &mut Client, rt: &mut TaskRuntime) -> Result<(), String> {
        self.uncloak_deep()?;
        let Some(pk) = self.key.as_ref() else {
            return Ok(());
        };
        let mut plain = open_state_blob(self.sealed.as_slice()?, pk.bytes(), "restore")?;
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
        let _ = self.uncloak_deep();
    }
}
