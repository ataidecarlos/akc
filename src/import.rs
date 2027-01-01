use std::fmt;
use std::path::Path;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::Zeroizing;

pub const MAX_IMPORT_VALUE: usize = 60 * 1024;
const KEY_LEN: usize = 32;
const SALT_LEN: usize = 32;
const LEGACY_NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const MAGIC: &[u8; 8] = b"AKCSTORE";
const HEADER_LEN: usize = 8 + 4 + 12 + 4 + 4 + 4 + 32;
const OFF_VERSION: usize = 8;
const OFF_NONCE: usize = 12;
const OFF_M_COST: usize = 24;
const OFF_T_COST: usize = 28;
const OFF_P_COST: usize = 32;
const OFF_SALT: usize = 36;
const MIN_M_COST: u32 = 8 * 1024;
const MAX_M_COST: u32 = 256 * 1024;
const MIN_T_COST: u32 = 1;
const MAX_T_COST: u32 = 16;
const MIN_P_COST: u32 = 1;
const MAX_P_COST: u32 = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LegacyParams {
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl LegacyParams {
    const DEFAULT: Self = Self {
        m_cost: 64 * 1024,
        t_cost: 3,
        p_cost: 4,
    };

    fn validate(self) -> Result<(), String> {
        if !(MIN_M_COST..=MAX_M_COST).contains(&self.m_cost) {
            return Err(format!(
                "keychain requests an unsupported memory cost ({} KiB); supported range is {MIN_M_COST}..={MAX_M_COST}",
                self.m_cost
            ));
        }
        if !(MIN_T_COST..=MAX_T_COST).contains(&self.t_cost) {
            return Err(format!(
                "keychain requests an unsupported time cost ({}); supported range is {MIN_T_COST}..={MAX_T_COST}",
                self.t_cost
            ));
        }
        if !(MIN_P_COST..=MAX_P_COST).contains(&self.p_cost) {
            return Err(format!(
                "keychain requests an unsupported parallelism ({}); supported range is {MIN_P_COST}..={MAX_P_COST}",
                self.p_cost
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvError {
    pub line: usize,
    pub message: String,
}

impl fmt::Display for EnvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {} is unclear ({})", self.line, self.message)
    }
}

impl std::error::Error for EnvError {}

type Entries = Vec<(String, Zeroizing<Vec<u8>>)>;

pub struct EnvParse {
    pub entries: Vec<(String, Zeroizing<Vec<u8>>)>,
    pub duplicate_names: Vec<String>,
    pub expansion_names: Vec<String>,
}

fn is_key_char(byte: u8) -> bool {
    !byte.is_ascii_control()
        && !matches!(
            byte,
            b' ' | b'\t' | b'\r' | b'\n' | b'=' | b'#' | b'"' | b'\''
        )
}

fn valid_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 256
        && !key.starts_with("--")
        && key.bytes().all(is_key_char)
        && key != "."
        && key != ".."
}

fn consume_newline(bytes: &[u8], pos: &mut usize, line: &mut usize) {
    if *pos < bytes.len() && bytes[*pos] == b'\r' {
        *pos += 1;
        if *pos < bytes.len() && bytes[*pos] == b'\n' {
            *pos += 1;
        }
    } else if *pos < bytes.len() && bytes[*pos] == b'\n' {
        *pos += 1;
    }
    *line += 1;
}

fn skip_to_end_of_line(bytes: &[u8], pos: &mut usize, line: &mut usize) {
    while *pos < bytes.len() && bytes[*pos] != b'\n' && bytes[*pos] != b'\r' {
        *pos += 1;
    }
    if *pos < bytes.len() {
        consume_newline(bytes, pos, line);
    }
}

fn skip_inline_comment(bytes: &[u8], pos: &mut usize, line: &mut usize) -> Result<(), EnvError> {
    let start = *pos;
    while *pos < bytes.len() && (bytes[*pos] == b' ' || bytes[*pos] == b'\t') {
        *pos += 1;
    }
    if *pos < bytes.len() && bytes[*pos] == b'#' {
        skip_to_end_of_line(bytes, pos, line);
        return Ok(());
    }
    if *pos >= bytes.len() || bytes[*pos] == b'\n' || bytes[*pos] == b'\r' {
        if *pos < bytes.len() {
            consume_newline(bytes, pos, line);
        }
        return Ok(());
    }
    let _ = start;
    Err(EnvError {
        line: *line,
        message: "unexpected text after value".into(),
    })
}

fn line_at(bytes: &[u8], offset: usize) -> usize {
    let mut line = 1usize;
    let mut index = 0usize;
    while index < offset && index < bytes.len() {
        match bytes[index] {
            b'\r' => {
                line += 1;
                if index + 1 < offset && bytes.get(index + 1) == Some(&b'\n') {
                    index += 1;
                }
            }
            b'\n' => line += 1,
            _ => {}
        }
        index += 1;
    }
    line
}

pub fn parse_env_bytes(input: &[u8]) -> Result<EnvParse, EnvError> {
    let input = input.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(input);
    if let Some(position) = input.iter().position(|byte| *byte == 0) {
        return Err(EnvError {
            line: line_at(input, position),
            message: "contains a NUL byte".into(),
        });
    }
    let text = std::str::from_utf8(input).map_err(|error| EnvError {
        line: line_at(input, error.valid_up_to()),
        message: "not valid UTF-8 text".into(),
    })?;
    let bytes = text.as_bytes();
    let mut pos = 0usize;
    let mut line = 1usize;
    let mut entries: Vec<(String, Zeroizing<Vec<u8>>)> = Vec::new();
    let mut duplicate_names: Vec<String> = Vec::new();
    let mut expansion_names: Vec<String> = Vec::new();
    while pos < bytes.len() {
        while pos < bytes.len() && (bytes[pos] == b' ' || bytes[pos] == b'\t') {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }
        if bytes[pos] == b'\n' || bytes[pos] == b'\r' {
            consume_newline(bytes, &mut pos, &mut line);
            continue;
        }
        if bytes[pos] == b'#' {
            skip_to_end_of_line(bytes, &mut pos, &mut line);
            continue;
        }
        let entry_line = line;
        if text[pos..].starts_with("export")
            && bytes
                .get(pos + 6)
                .is_some_and(|byte| *byte == b' ' || *byte == b'\t')
        {
            pos += 6;
            while pos < bytes.len() && (bytes[pos] == b' ' || bytes[pos] == b'\t') {
                pos += 1;
            }
        }
        let key_start = pos;
        while pos < bytes.len() && bytes[pos] != b'=' && bytes[pos] != b'\n' && bytes[pos] != b'\r'
        {
            pos += 1;
        }
        if pos >= bytes.len() || bytes[pos] != b'=' {
            return Err(EnvError {
                line: entry_line,
                message: "expected KEY=value".into(),
            });
        }
        let key = text[key_start..pos].trim();
        if !valid_key(key) {
            return Err(EnvError {
                line: entry_line,
                message: "invalid key".into(),
            });
        }
        pos += 1;
        while pos < bytes.len() && (bytes[pos] == b' ' || bytes[pos] == b'\t') {
            pos += 1;
        }
        let value: String = if pos < bytes.len() && bytes[pos] == b'"' {
            pos += 1;
            let mut value = String::new();
            let mut closed = false;
            while pos < bytes.len() {
                match bytes[pos] {
                    b'"' => {
                        pos += 1;
                        closed = true;
                        break;
                    }
                    b'\\' => {
                        pos += 1;
                        if pos >= bytes.len() {
                            return Err(EnvError {
                                line: entry_line,
                                message: "unterminated escape".into(),
                            });
                        }
                        match bytes[pos] {
                            b'n' => {
                                value.push('\n');
                                pos += 1;
                            }
                            b'r' => {
                                value.push('\r');
                                pos += 1;
                            }
                            b't' => {
                                value.push('\t');
                                pos += 1;
                            }
                            b'\\' => {
                                value.push('\\');
                                pos += 1;
                            }
                            b'"' => {
                                value.push('"');
                                pos += 1;
                            }
                            b'\n' | b'\r' => {
                                consume_newline(bytes, &mut pos, &mut line);
                            }
                            _ => {
                                let ch = text[pos..].chars().next().unwrap_or('\u{FFFD}');
                                value.push('\\');
                                value.push(ch);
                                pos += ch.len_utf8();
                            }
                        }
                    }
                    b'\n' | b'\r' => {
                        consume_newline(bytes, &mut pos, &mut line);
                        value.push('\n');
                    }
                    _ => {
                        let ch = text[pos..].chars().next().unwrap_or('\u{FFFD}');
                        value.push(ch);
                        pos += ch.len_utf8();
                    }
                }
            }
            if !closed {
                return Err(EnvError {
                    line: entry_line,
                    message: "unterminated double-quoted value".into(),
                });
            }
            skip_inline_comment(bytes, &mut pos, &mut line)?;
            value
        } else if pos < bytes.len() && bytes[pos] == b'\'' {
            pos += 1;
            let start = pos;
            while pos < bytes.len() && bytes[pos] != b'\'' {
                if bytes[pos] == b'\n' || bytes[pos] == b'\r' {
                    return Err(EnvError {
                        line: entry_line,
                        message: "unterminated single-quoted value".into(),
                    });
                }
                pos += 1;
            }
            if pos >= bytes.len() {
                return Err(EnvError {
                    line: entry_line,
                    message: "unterminated single-quoted value".into(),
                });
            }
            let value = text[start..pos].to_owned();
            pos += 1;
            skip_inline_comment(bytes, &mut pos, &mut line)?;
            value
        } else {
            let start = pos;
            while pos < bytes.len() && bytes[pos] != b'\n' && bytes[pos] != b'\r' {
                pos += 1;
            }
            let raw = &text[start..pos];
            let mut value_end = raw.len();
            let raw_bytes = raw.as_bytes();
            for index in 0..raw_bytes.len() {
                if raw_bytes[index] == b'#'
                    && (index == 0 || raw_bytes[index - 1] == b' ' || raw_bytes[index - 1] == b'\t')
                {
                    value_end = index;
                    break;
                }
            }
            if pos < bytes.len() {
                consume_newline(bytes, &mut pos, &mut line);
            }
            raw[..value_end].trim_end_matches([' ', '\t']).to_owned()
        };
        if has_variable_reference(value.as_bytes()) && !expansion_names.iter().any(|n| n == key) {
            expansion_names.push(key.to_owned());
        }
        let value_bytes = Zeroizing::new(value.into_bytes());
        if let Some(index) = entries.iter().position(|(name, _)| name == key) {
            entries[index].1 = value_bytes;
            if !duplicate_names.iter().any(|name| name == key) {
                duplicate_names.push(key.to_owned());
            }
        } else {
            entries.push((key.to_owned(), value_bytes));
        }
    }
    Ok(EnvParse {
        entries,
        duplicate_names,
        expansion_names,
    })
}

fn has_variable_reference(bytes: &[u8]) -> bool {
    let mut index = 0usize;
    while index + 1 < bytes.len() {
        if bytes[index] == b'$' {
            let next = bytes[index + 1];
            if next == b'{' || next == b'_' || next.is_ascii_alphabetic() {
                return true;
            }
        }
        index += 1;
    }
    false
}

pub fn key_file_text(path: &Path) -> Result<Zeroizing<String>, String> {
    let bytes = crate::input::read_regular_file(path, crate::input::IMPORT_FILE_LIMIT)
        .map_err(|error| format!("cannot read key file: {error}"))?;
    let mut text =
        String::from_utf8(bytes).map_err(|_| "key file is not valid UTF-8".to_owned())?;
    while text.ends_with('\r') || text.ends_with('\n') {
        text.pop();
    }
    if text.is_empty() {
        return Err("key file is empty".into());
    }
    Ok(Zeroizing::new(text))
}

fn read_u32_le(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap())
}

pub fn is_container(bytes: &[u8]) -> bool {
    bytes.len() >= MAGIC.len() && &bytes[..MAGIC.len()] == MAGIC
}

pub fn is_probably_text(bytes: &[u8]) -> bool {
    let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    !bytes.contains(&0) && std::str::from_utf8(bytes).is_ok()
}

pub fn legacy_params(bytes: &[u8]) -> Result<LegacyParams, String> {
    if !is_container(bytes) {
        if bytes.len() < SALT_LEN + LEGACY_NONCE_LEN + TAG_LEN {
            return Err("file is truncated or not a keychain file".into());
        }
        return Ok(LegacyParams::DEFAULT);
    }
    if bytes.len() < HEADER_LEN {
        return Err("file is truncated or not a keychain file".into());
    }
    let params = LegacyParams {
        m_cost: read_u32_le(bytes, OFF_M_COST),
        t_cost: read_u32_le(bytes, OFF_T_COST),
        p_cost: read_u32_le(bytes, OFF_P_COST),
    };
    params.validate()?;
    Ok(params)
}

fn derive_key(
    key: &str,
    salt: &[u8],
    params: LegacyParams,
) -> Result<Zeroizing<[u8; KEY_LEN]>, String> {
    params.validate()?;
    let argon_params = Params::new(params.m_cost, params.t_cost, params.p_cost, Some(KEY_LEN))
        .map_err(|_| "invalid Argon2 parameters".to_owned())?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    argon
        .hash_password_into(key.as_bytes(), salt, out.as_mut())
        .map_err(|_| "Argon2id key derivation failed".to_owned())?;
    Ok(out)
}

fn decrypt_aes(
    key: &[u8; KEY_LEN],
    nonce: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, String> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| "could not use key".to_owned())?;
    let plaintext = cipher
        .decrypt(Nonce::from_slice(nonce), ciphertext)
        .map_err(|_| "wrong key or damaged file".to_owned())?;
    Ok(Zeroizing::new(plaintext))
}

pub fn decrypt_export(bytes: &[u8], key: &str) -> Result<Entries, String> {
    let params = legacy_params(bytes)?;
    let (salt, nonce, ciphertext): (&[u8], &[u8], &[u8]) = if !is_container(bytes) {
        if bytes.len() < SALT_LEN + LEGACY_NONCE_LEN + TAG_LEN {
            return Err("file is truncated or not a keychain file".into());
        }
        (
            &bytes[..SALT_LEN],
            &bytes[SALT_LEN..SALT_LEN + LEGACY_NONCE_LEN],
            &bytes[SALT_LEN + LEGACY_NONCE_LEN..],
        )
    } else {
        if bytes.len() < HEADER_LEN + TAG_LEN {
            return Err("file is truncated or not a keychain file".into());
        }
        let version = read_u32_le(bytes, OFF_VERSION);
        if version != 2 {
            return Err(format!("unsupported keychain format version: {version}"));
        }
        (
            &bytes[OFF_SALT..OFF_SALT + SALT_LEN],
            &bytes[OFF_NONCE..OFF_NONCE + LEGACY_NONCE_LEN],
            &bytes[HEADER_LEN..],
        )
    };
    let derived = derive_key(key, salt, params)?;
    let plaintext = decrypt_aes(&derived, nonce, ciphertext)?;
    let text = std::str::from_utf8(&plaintext)
        .map_err(|_| "vault does not contain valid UTF-8 JSON".to_owned())?;
    parse_export_json(text)
}

fn parse_export_json(text: &str) -> Result<Entries, String> {
    let value: serde_json::Value = serde_json::from_str(text)
        .map_err(|_| "vault does not contain a valid akc store".to_owned())?;
    let serde_json::Value::Object(mut root) = value else {
        return Err("vault does not contain a valid akc store".into());
    };
    if root.get("version").and_then(serde_json::Value::as_u64) != Some(1) {
        return Err("unsupported vault format version".into());
    }
    let secrets = match root.remove("secrets") {
        Some(serde_json::Value::Object(secrets)) => secrets,
        _ => return Err("vault is missing its secrets object".into()),
    };
    let mut entries = Vec::with_capacity(secrets.len());
    for (name, value) in secrets {
        let serde_json::Value::String(value) = value else {
            return Err("vault contains a non-string secret value".into());
        };
        entries.push((name, Zeroizing::new(value.into_bytes())));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(text: &str) -> EnvParse {
        parse_env_bytes(text.as_bytes()).unwrap()
    }

    #[test]
    fn env_parses_comments_export_quotes_escapes_multiline_crlf_bom() {
        let text = "\u{FEFF}# comment\r\nexport A=one # inline\r\nB = \"two\\nlines\\tand \\\"quotes\\\"\"\r\nC='literal \\n $X'\r\nD=\"multi\r\nline\"\r\nE=keep $HOME text\r\nB=last wins\r\n";
        let parsed = env(text);
        let get = |name: &str| -> String {
            String::from_utf8(
                parsed
                    .entries
                    .iter()
                    .find(|(n, _)| n == name)
                    .unwrap()
                    .1
                    .to_vec(),
            )
            .unwrap()
        };
        assert_eq!(get("A"), "one");
        assert_eq!(get("B"), "last wins");
        assert_eq!(get("C"), "literal \\n $X");
        assert_eq!(get("D"), "multi\nline");
        assert_eq!(get("E"), "keep $HOME text");
        assert_eq!(parsed.duplicate_names, vec!["B"]);
        assert_eq!(parsed.expansion_names, vec!["C", "E"]);
    }

    #[test]
    fn env_unclear_lines_report_line_only() {
        let secret = "fake-secret-value-should-not-leak";
        for (text, line) in [
            (format!("OK=1\nthis is {secret}\n"), 2usize),
            (format!("OK=1\nBAD=\"{secret}\n"), 2),
            ("OK=1\n=untitled\n".to_string(), 2),
            ("OK=1\nBAD KEY=value\n".to_string(), 2),
        ] {
            let err = match parse_env_bytes(text.as_bytes()) {
                Err(error) => error,
                Ok(_) => panic!("expected an unclear line error"),
            };
            assert_eq!(err.line, line);
            assert!(!err.to_string().contains(secret), "{err}");
        }
    }

    #[test]
    fn decrypts_v1_headerless_export() {
        use aes_gcm::aead::{Aead, KeyInit};
        use aes_gcm::{Aes256Gcm, Nonce};
        use argon2::{Algorithm, Argon2, Params, Version};

        let key = "fake-recovery-key-for-v1";
        let salt = crate::crypto::random_bytes::<32>();
        let nonce = crate::crypto::random_bytes::<12>();
        let argon = Argon2::new(
            Algorithm::Argon2id,
            Version::V0x13,
            Params::new(65_536, 3, 4, Some(32)).unwrap(),
        );
        let mut derived = [0u8; 32];
        argon
            .hash_password_into(key.as_bytes(), &salt, &mut derived)
            .unwrap();
        let cipher = Aes256Gcm::new_from_slice(&derived).unwrap();
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                br#"{"version":1,"secrets":{"a":"b"}}"#.as_slice(),
            )
            .unwrap();
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&salt);
        bytes.extend_from_slice(&nonce);
        bytes.extend_from_slice(&ciphertext);
        let entries = decrypt_export(&bytes, key).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0, "a");
        assert_eq!(entries[0].1.as_slice(), b"b");
        assert!(decrypt_export(&bytes, "wrong-key").is_err());
    }

    #[test]
    fn ten_megabyte_export_decrypts_and_parses_in_a_few_seconds() {
        use aes_gcm::aead::{Aead, KeyInit};
        use aes_gcm::{Aes256Gcm, Nonce};
        use argon2::{Algorithm, Argon2, Params, Version};
        use std::fmt::Write as _;
        use std::time::Instant;

        let key = "fake-ten-megabyte-key";
        let value = "a".repeat(10 * 1024);
        let mut payload = String::with_capacity(10 * 1024 * 1024 + 64 * 1024);
        payload.push_str("{\"version\":1,\"secrets\":{");
        for index in 0..1024 {
            if index > 0 {
                payload.push(',');
            }
            let _ = write!(payload, "\"k{index}\":\"{value}\"");
        }
        payload.push_str("}}");
        assert!(payload.len() >= 10 * 1024 * 1024);
        let salt = crate::crypto::random_bytes::<32>();
        let nonce = crate::crypto::random_bytes::<12>();
        let argon = Argon2::new(
            Algorithm::Argon2id,
            Version::V0x13,
            Params::new(8192, 1, 1, Some(32)).unwrap(),
        );
        let mut derived = [0u8; 32];
        argon
            .hash_password_into(key.as_bytes(), &salt, &mut derived)
            .unwrap();
        let cipher = Aes256Gcm::new_from_slice(&derived).unwrap();
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce), payload.as_bytes())
            .unwrap();
        let mut container = Vec::with_capacity(HEADER_LEN + ciphertext.len());
        container.extend_from_slice(MAGIC);
        container.extend_from_slice(&2u32.to_le_bytes());
        container.extend_from_slice(&nonce);
        container.extend_from_slice(&8192u32.to_le_bytes());
        container.extend_from_slice(&1u32.to_le_bytes());
        container.extend_from_slice(&1u32.to_le_bytes());
        container.extend_from_slice(&salt);
        container.extend_from_slice(&ciphertext);
        let started = Instant::now();
        let entries = decrypt_export(&container, key).unwrap();
        let elapsed = started.elapsed();
        assert_eq!(entries.len(), 1024);
        assert_eq!(entries[0].1.len(), 10 * 1024);
        assert!(
            elapsed < std::time::Duration::from_secs(8),
            "10 MB export took {elapsed:?}"
        );
    }

    #[test]
    fn legacy_header_cost_bounds_are_checked_before_hashing() {
        let mut bytes = vec![0u8; HEADER_LEN];
        bytes[..8].copy_from_slice(MAGIC);
        bytes[OFF_VERSION..OFF_VERSION + 4].copy_from_slice(&2u32.to_le_bytes());
        bytes[OFF_M_COST..OFF_M_COST + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        bytes[OFF_T_COST..OFF_T_COST + 4].copy_from_slice(&3u32.to_le_bytes());
        bytes[OFF_P_COST..OFF_P_COST + 4].copy_from_slice(&4u32.to_le_bytes());
        let err = legacy_params(&bytes).unwrap_err();
        assert!(err.contains("memory cost"), "{err}");
    }
}
