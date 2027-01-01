use std::fmt;

use hkdf::Hkdf;
use rand::RngCore;
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::crypto::{KEY_LEN, SALT_LEN};

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const CODE_BYTES: usize = 16;
const CHECKSUM_BYTES: usize = 4;
const TOTAL_BYTES: usize = CODE_BYTES + CHECKSUM_BYTES;
const CODE_CHARS: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryError {
    InvalidLength,
    InvalidCharacter,
    BadChecksum,
}

impl fmt::Display for RecoveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength => f.write_str("recovery code has the wrong number of characters"),
            Self::InvalidCharacter => {
                f.write_str("recovery code contains a character that is not allowed")
            }
            Self::BadChecksum => f.write_str("recovery code checksum does not match"),
        }
    }
}

impl std::error::Error for RecoveryError {}

pub struct RecoveryCode {
    bytes: Zeroizing<[u8; CODE_BYTES]>,
    checksum: [u8; CHECKSUM_BYTES],
}

fn checksum(bytes: &[u8; CODE_BYTES]) -> [u8; CHECKSUM_BYTES] {
    let mut hash = Sha256::new();
    hash.update(b"akc recovery code v1");
    hash.update(bytes);
    let digest = hash.finalize();
    let mut out = [0u8; CHECKSUM_BYTES];
    out.copy_from_slice(&digest[..CHECKSUM_BYTES]);
    out
}

fn encode_base32(bytes: &[u8; TOTAL_BYTES]) -> String {
    let mut out = String::with_capacity(CODE_CHARS);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for byte in bytes {
        acc = (acc << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((acc >> bits) & 31) as usize] as char);
        }
    }
    debug_assert_eq!(out.len(), CODE_CHARS);
    debug_assert_eq!(bits, 0);
    out
}

fn decode_char(c: char) -> Option<u8> {
    let upper = c.to_ascii_uppercase();
    let canonical = match upper {
        'I' | 'L' => '1',
        'O' => '0',
        other => other,
    };
    ALPHABET
        .iter()
        .position(|b| *b as char == canonical)
        .map(|i| i as u8)
}

fn decode_base32(input: &str) -> Result<[u8; TOTAL_BYTES], RecoveryError> {
    let mut values = Vec::with_capacity(CODE_CHARS);
    for c in input.chars() {
        if c == '-' || c.is_whitespace() {
            continue;
        }
        let Some(v) = decode_char(c) else {
            return Err(RecoveryError::InvalidCharacter);
        };
        values.push(v);
    }
    if values.len() != CODE_CHARS {
        return Err(RecoveryError::InvalidLength);
    }
    let mut out = [0u8; TOTAL_BYTES];
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut index = 0usize;
    for value in values {
        acc = (acc << 5) | u32::from(value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out[index] = ((acc >> bits) & 0xff) as u8;
            index += 1;
        }
    }
    if index != TOTAL_BYTES {
        return Err(RecoveryError::InvalidLength);
    }
    Ok(out)
}

impl RecoveryCode {
    pub fn generate() -> Self {
        let mut bytes = Zeroizing::new([0u8; CODE_BYTES]);
        OsRng.fill_bytes(bytes.as_mut());
        let checksum = checksum(&bytes);
        Self { bytes, checksum }
    }

    pub fn parse(input: &str) -> Result<Self, RecoveryError> {
        let decoded = decode_base32(input)?;
        let mut bytes = Zeroizing::new([0u8; CODE_BYTES]);
        bytes.copy_from_slice(&decoded[..CODE_BYTES]);
        let mut given = [0u8; CHECKSUM_BYTES];
        given.copy_from_slice(&decoded[CODE_BYTES..]);
        if given != checksum(&bytes) {
            return Err(RecoveryError::BadChecksum);
        }
        Ok(Self {
            bytes,
            checksum: given,
        })
    }

    pub fn formatted(&self) -> String {
        let mut raw = [0u8; TOTAL_BYTES];
        raw[..CODE_BYTES].copy_from_slice(&self.bytes[..]);
        raw[CODE_BYTES..].copy_from_slice(&self.checksum);
        let encoded = encode_base32(&raw);
        let mut out = String::with_capacity(CODE_CHARS + 7);
        for (i, c) in encoded.chars().enumerate() {
            if i > 0 && i % 4 == 0 {
                out.push('-');
            }
            out.push(c);
        }
        out
    }

    pub fn last_four(&self) -> String {
        let formatted = self.formatted();
        let compact: String = formatted.chars().filter(|c| *c != '-').collect();
        compact[compact.len() - 4..].to_owned()
    }

    pub fn key(&self, salt: &[u8; SALT_LEN]) -> Result<Zeroizing<[u8; KEY_LEN]>, RecoveryError> {
        let hkdf = Hkdf::<Sha256>::new(Some(salt), &self.bytes[..]);
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        hkdf.expand(b"akc recovery key v1", key.as_mut())
            .map_err(|_| RecoveryError::InvalidLength)?;
        Ok(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_code_is_32_crockford_chars_in_groups_of_four() {
        let code = RecoveryCode::generate();
        let text = code.formatted();
        let groups: Vec<&str> = text.split('-').collect();
        assert_eq!(groups.len(), 8);
        assert!(groups.iter().all(|g| g.len() == 4));
        for c in text.chars().filter(|c| *c != '-') {
            assert!(ALPHABET.contains(&(c as u8)), "bad char {c}");
        }
        assert_eq!(code.last_four().len(), 4);
    }

    #[test]
    fn parse_accepts_case_spaces_and_dashes() {
        let code = RecoveryCode::generate();
        let text = code.formatted();
        let lower = format!("  {}  ", text.to_lowercase().replace('-', " "));
        let parsed = RecoveryCode::parse(&lower).unwrap();
        assert_eq!(parsed.formatted(), text);
    }

    #[test]
    fn single_typo_is_caught_by_checksum() {
        let code = RecoveryCode::generate();
        let text = code.formatted();
        let mut chars: Vec<char> = text.chars().collect();
        let pos = chars.iter().position(|c| *c != '-').unwrap();
        chars[pos] = if chars[pos] == 'A' { 'B' } else { 'A' };
        let typo: String = chars.into_iter().collect();
        assert_eq!(
            RecoveryCode::parse(&typo).err(),
            Some(RecoveryError::BadChecksum)
        );
    }

    #[test]
    fn wrong_length_and_bad_characters_are_rejected() {
        assert_eq!(
            RecoveryCode::parse("ABCD").err(),
            Some(RecoveryError::InvalidLength)
        );
        assert_eq!(
            RecoveryCode::parse("UUUUUUUUUUUUUUUUUUUUUUUUUUUUUUUU").err(),
            Some(RecoveryError::InvalidCharacter)
        );
    }

    #[test]
    fn key_is_bound_to_code_and_salt() {
        let a = RecoveryCode::generate();
        let b = RecoveryCode::generate();
        let salt = [7u8; SALT_LEN];
        let other = [8u8; SALT_LEN];
        let ka = a.key(&salt).unwrap();
        assert_eq!(&ka[..], &a.key(&salt).unwrap()[..]);
        assert_ne!(&ka[..], &b.key(&salt).unwrap()[..]);
        assert_ne!(&ka[..], &a.key(&other).unwrap()[..]);
    }
}
