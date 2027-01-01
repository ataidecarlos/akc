use std::fmt;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use rand::RngCore;
use rand::rngs::OsRng;
use sha2::Sha256;
use zeroize::Zeroizing;

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;
pub const SALT_LEN: usize = 16;
const TAG_LEN: usize = 16;

/// Argon2id parameters. The binary always uses `PRODUCTION`; unit tests may use `CHEAP`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl KdfParams {
    pub const PRODUCTION: Self = Self {
        m_cost: 64 * 1024,
        t_cost: 3,
        p_cost: 4,
    };

    #[cfg(test)]
    pub const CHEAP: Self = Self {
        m_cost: 8,
        t_cost: 1,
        p_cost: 1,
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CryptoError;

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("cryptographic operation failed")
    }
}

impl std::error::Error for CryptoError {}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    OsRng.fill_bytes(&mut out);
    out
}

pub fn random_key() -> Zeroizing<[u8; KEY_LEN]> {
    Zeroizing::new(random_bytes::<KEY_LEN>())
}

pub fn derive_unlock_key(
    password: &[u8],
    salt: &[u8; SALT_LEN],
    params: KdfParams,
) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    let argon_params = Params::new(params.m_cost, params.t_cost, params.p_cost, Some(KEY_LEN))
        .map_err(|_| CryptoError)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut argon_out = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(password, salt, argon_out.as_mut())
        .map_err(|_| CryptoError)?;

    let hkdf = Hkdf::<Sha256>::new(Some(salt), &argon_out[..]);
    let mut unlock_key = Zeroizing::new([0u8; KEY_LEN]);
    hkdf.expand(b"akc v1 unlock key", unlock_key.as_mut())
        .map_err(|_| CryptoError)?;
    Ok(unlock_key)
}

/// Encrypts with AES-256-GCM using a fresh random nonce. Returns nonce || ciphertext || tag.
pub fn encrypt(key: &[u8; KEY_LEN], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError)?;
    let nonce = random_bytes::<NONCE_LEN>();
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError)?;
    let mut out = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypts a blob produced by `encrypt`.
pub fn decrypt(
    key: &[u8; KEY_LEN],
    blob: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if blob.len() < NONCE_LEN + TAG_LEN {
        return Err(CryptoError);
    }
    let (nonce, ciphertext) = blob.split_at(NONCE_LEN);
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError)?;
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError)?;
    Ok(Zeroizing::new(plaintext))
}

pub fn decrypt_key(
    key: &[u8; KEY_LEN],
    blob: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    let plaintext = decrypt(key, blob, aad)?;
    if plaintext.len() != KEY_LEN {
        return Err(CryptoError);
    }
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    out.copy_from_slice(&plaintext);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn production_kdf_parameters_are_fixed() {
        let p = KdfParams::PRODUCTION;
        assert_eq!(p.m_cost, 64 * 1024);
        assert_eq!(p.t_cost, 3);
        assert_eq!(p.p_cost, 4);
    }

    #[test]
    fn unlock_key_is_deterministic_and_password_and_salt_bound() {
        let salt_a = [1u8; SALT_LEN];
        let salt_b = [2u8; SALT_LEN];
        let k1 = derive_unlock_key(b"correct horse", &salt_a, KdfParams::CHEAP).unwrap();
        let k2 = derive_unlock_key(b"correct horse", &salt_a, KdfParams::CHEAP).unwrap();
        let k3 = derive_unlock_key(b"wrong horse", &salt_a, KdfParams::CHEAP).unwrap();
        let k4 = derive_unlock_key(b"correct horse", &salt_b, KdfParams::CHEAP).unwrap();
        assert_eq!(&k1[..], &k2[..]);
        assert_ne!(&k1[..], &k3[..]);
        assert_ne!(&k1[..], &k4[..]);
    }

    #[test]
    fn aes_gcm_roundtrip_binds_associated_data_and_key() {
        let key = random_key();
        let other_key = random_key();
        let blob = encrypt(&key, b"fake secret", b"web/api_key").unwrap();
        assert_eq!(
            &*decrypt(&key, &blob, b"web/api_key").unwrap(),
            b"fake secret"
        );
        assert!(decrypt(&key, &blob, b"web/other").is_err());
        assert!(decrypt(&other_key, &blob, b"web/api_key").is_err());
        let mut tampered = blob.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(decrypt(&key, &tampered, b"web/api_key").is_err());
    }

    #[test]
    fn fresh_nonce_each_encryption() {
        let key = random_key();
        let a = encrypt(&key, b"same", b"ad").unwrap();
        let b = encrypt(&key, b"same", b"ad").unwrap();
        assert_ne!(a, b);
    }
}
