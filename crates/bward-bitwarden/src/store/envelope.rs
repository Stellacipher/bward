//! Argon2id + AES-256-GCM envelope for at-rest encryption.
//!
//! Wire format: [16 B salt] [12 B nonce] [N B AES-GCM ciphertext+tag]
//!
//! Key derivation: Argon2id (t=3, m=64 MiB, p=1) over the user's master
//! password with the file's salt. Encryption: AES-256-GCM with the nonce.

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use rand::Rng;
use zeroize::Zeroizing;

use crate::crypto::CryptoError;

pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;

/// Argon2id parameters used everywhere in the envelope. Constant across
/// vault.enc and session.enc.
const ARGON_T: u32 = 3;
const ARGON_M_KIB: u32 = 64 * 1024;
const ARGON_P: u32 = 1;

/// An envelope key together with the salt it was derived from. Held while the
/// vault is unlocked so the cache can be rewritten after a sync without keeping
/// the master password around. Every seal uses a fresh random nonce.
pub struct SealingKey {
    salt: [u8; SALT_LEN],
    key: Zeroizing<[u8; KEY_LEN]>,
}

impl SealingKey {
    /// Derive a key from `password` and a fresh random salt (one Argon2id).
    pub fn derive(password: &str) -> Result<Self, CryptoError> {
        let mut salt = [0u8; SALT_LEN];
        rand::rng().fill_bytes(&mut salt);
        Self::with_salt(password, salt)
    }

    fn with_salt(password: &str, salt: [u8; SALT_LEN]) -> Result<Self, CryptoError> {
        let key = derive_key(password, &salt)?;
        Ok(Self { salt, key })
    }

    /// Encrypt `plaintext`, returning the full envelope bytes.
    pub fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let mut nonce = [0u8; NONCE_LEN];
        rand::rng().fill_bytes(&mut nonce);
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&*self.key));
        let ct = cipher
            .encrypt(Nonce::from_slice(&nonce), plaintext)
            .map_err(|_| CryptoError::Decrypt)?;

        let mut out = Vec::with_capacity(SALT_LEN + NONCE_LEN + ct.len());
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }
}

/// Encrypt `plaintext` with a fresh key derived from `password` + a random salt.
/// Returns the full envelope bytes.
pub fn seal(password: &str, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    SealingKey::derive(password)?.seal(plaintext)
}

/// Decrypt an envelope. Returns the plaintext bytes.
pub fn open(password: &str, envelope: &[u8]) -> Result<Vec<u8>, CryptoError> {
    open_with_key(password, envelope).map(|(pt, _)| pt)
}

/// Like [`open`], but also returns the derived key for later re-sealing.
pub fn open_with_key(
    password: &str,
    envelope: &[u8],
) -> Result<(Vec<u8>, SealingKey), CryptoError> {
    if envelope.len() < SALT_LEN + NONCE_LEN {
        return Err(CryptoError::InvalidEncStringFormat);
    }
    let (salt, rest) = envelope.split_at(SALT_LEN);
    let (nonce, ct) = rest.split_at(NONCE_LEN);

    let salt = salt
        .try_into()
        .map_err(|_| CryptoError::InvalidEncStringFormat)?;
    let key = SealingKey::with_salt(password, salt)?;
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&*key.key));
    let pt = cipher
        .decrypt(Nonce::from_slice(nonce), ct)
        .map_err(|_| CryptoError::Mac)?;
    Ok((pt, key))
}

fn derive_key(password: &str, salt: &[u8]) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    let params = Params::new(ARGON_M_KIB, ARGON_T, ARGON_P, Some(KEY_LEN))
        .map_err(|e| CryptoError::Kdf(format!("argon2 params: {e}")))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    argon
        .hash_password_into(password.as_bytes(), salt, &mut *out)
        .map_err(|e| CryptoError::Kdf(format!("argon2: {e}")))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_then_open_roundtrip() {
        let pw = "hunter2";
        let pt = b"the quick brown fox";
        let env = seal(pw, pt).unwrap();
        let back = open(pw, &env).unwrap();
        assert_eq!(back, pt);
    }

    #[test]
    fn reseal_with_opened_key_still_opens_with_password() {
        let first = seal("hunter2", b"old").unwrap();
        let (_, key) = open_with_key("hunter2", &first).unwrap();
        let second = key.seal(b"new").unwrap();
        let third = key.seal(b"new").unwrap();
        assert_eq!(open("hunter2", &second).unwrap(), b"new");
        assert_ne!(second, third, "each seal must use a fresh nonce");
    }

    #[test]
    fn open_with_wrong_password_returns_mac_error() {
        let env = seal("right", b"secret").unwrap();
        let err = open("wrong", &env).unwrap_err();
        assert!(matches!(err, CryptoError::Mac));
    }

    #[test]
    fn open_with_tampered_ciphertext_fails() {
        let mut env = seal("hunter2", b"secret").unwrap();
        let last = env.len() - 1;
        env[last] ^= 1;
        let err = open("hunter2", &env).unwrap_err();
        assert!(matches!(err, CryptoError::Mac));
    }

    #[test]
    fn open_with_truncated_envelope_fails() {
        let env = vec![0u8; 10];
        let err = open("anything", &env).unwrap_err();
        assert!(matches!(err, CryptoError::InvalidEncStringFormat));
    }

    #[test]
    fn each_seal_uses_fresh_salt_and_nonce() {
        let pw = "hunter2";
        let a = seal(pw, b"same plaintext").unwrap();
        let b = seal(pw, b"same plaintext").unwrap();
        assert_eq!(a.len(), b.len());
        assert_ne!(a, b);
    }
}
