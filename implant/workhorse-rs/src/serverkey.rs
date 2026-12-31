use base64::Engine;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};

use crate::wire::WireError;

const DOMAIN: &str = "cyberstrike.server-key-rotation.v1";

pub fn rotation_message(epoch: u32, public_key: &[u8]) -> Vec<u8> {
    let b64 = base64::engine::general_purpose::STANDARD.encode(public_key);
    format!("{DOMAIN}\nepoch={epoch}\npublic_key={b64}\n").into_bytes()
}

pub fn verify_rotation(cold_root: &[u8; 32], epoch: u32, public_key: &[u8], signature: &[u8]) -> Result<bool, WireError> {
    if epoch == 0 || public_key.len() != 32 || signature.len() != 64 {
        return Ok(false);
    }
    let vk = VerifyingKey::from_bytes(cold_root).map_err(|_| WireError("serverkey: invalid cold root key".into()))?;
    let sig = Signature::from_slice(signature).map_err(|_| WireError("serverkey: invalid signature".into()))?;
    let msg = rotation_message(epoch, public_key);
    Ok(vk.verify(&msg, &sig).is_ok())
}
