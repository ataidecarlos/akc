use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::crypto::KEY_LEN;

pub const GRANTS_DIR: &str = "grants";
const MAX_FILE_BYTES: usize = 4096;
const MAX_TEXT_BYTES: usize = 256;
pub const MIN_EXPIRY_SECS: u64 = 60;
pub const MAX_EXPIRY_SECS: u64 = 3650 * 24 * 60 * 60;
pub const DEFAULT_EXPIRY_SECS: u64 = 30 * 24 * 60 * 60;
pub const MIN_APPROVAL_SECS: u64 = 60;
pub const MAX_APPROVAL_SECS: u64 = 8 * 60 * 60;

#[derive(Clone)]
pub struct GrantCredentials {
    pub id: [u8; 16],
    pub key: Zeroizing<[u8; KEY_LEN]>,
}

impl fmt::Debug for GrantCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GrantCredentials")
            .field("id", &self.id)
            .field("key", &"<redacted>")
            .finish()
    }
}

#[derive(Clone)]
pub struct GrantDetails {
    pub project_key: Zeroizing<[u8; KEY_LEN]>,
    pub project_name: String,
    pub grant_name: String,
    pub write: bool,
    pub created: u64,
    pub expires_at: Option<u64>,
}

impl fmt::Debug for GrantDetails {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GrantDetails")
            .field("project_key", &"<redacted>")
            .field("project_name", &self.project_name)
            .field("grant_name", &self.grant_name)
            .field("write", &self.write)
            .field("created", &self.created)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl PartialEq for GrantDetails {
    fn eq(&self, other: &Self) -> bool {
        *self.project_key == *other.project_key
            && self.project_name == other.project_name
            && self.grant_name == other.grant_name
            && self.write == other.write
            && self.created == other.created
            && self.expires_at == other.expires_at
    }
}

impl Eq for GrantDetails {}

pub fn valid_grant_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
}

pub fn parse_expires(input: &str) -> Result<Option<u64>, &'static str> {
    if input == "never" {
        return Ok(None);
    }
    let Some(suffix) = input.chars().last() else {
        return Err("use Nm, Nh, Nd or never");
    };
    let number = &input[..input.len() - suffix.len_utf8()];
    if number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) {
        return Err("use Nm, Nh, Nd or never");
    }
    let value: u64 = number.parse().map_err(|_| "expiry is out of range")?;
    let multiplier = match suffix {
        'm' => 60,
        'h' => 60 * 60,
        'd' => 24 * 60 * 60,
        _ => return Err("use Nm, Nh, Nd or never"),
    };
    let seconds = value
        .checked_mul(multiplier)
        .ok_or("expiry is out of range")?;
    if !(MIN_EXPIRY_SECS..=MAX_EXPIRY_SECS).contains(&seconds) {
        return Err("expiry must be between 1 minute and 3650 days");
    }
    Ok(Some(seconds))
}

pub fn parse_approval_for(input: &str) -> Result<u64, &'static str> {
    let Some(suffix) = input.chars().last() else {
        return Err("use a duration from 1m to 8h");
    };
    let number = &input[..input.len() - suffix.len_utf8()];
    if number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) {
        return Err("use a duration from 1m to 8h");
    }
    let value: u64 = number.parse().map_err(|_| "use a duration from 1m to 8h")?;
    let multiplier = match suffix {
        'm' => 60,
        'h' => 60 * 60,
        _ => return Err("use a duration from 1m to 8h"),
    };
    let seconds = value
        .checked_mul(multiplier)
        .ok_or("use a duration from 1m to 8h")?;
    if !(MIN_APPROVAL_SECS..=MAX_APPROVAL_SECS).contains(&seconds) {
        return Err("use a duration from 1m to 8h");
    }
    Ok(seconds)
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), &'static str> {
    if bytes.is_empty() || bytes.len() > MAX_TEXT_BYTES {
        return Err("invalid grant text");
    }
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

pub fn encode_details(details: &GrantDetails) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let project_name = details.project_name.as_bytes();
    let grant_name = details.grant_name.as_bytes();
    if project_name.is_empty()
        || project_name.len() > MAX_TEXT_BYTES
        || grant_name.is_empty()
        || grant_name.len() > MAX_TEXT_BYTES
    {
        return Err("invalid grant text");
    }
    let capacity = KEY_LEN + 4 + project_name.len() + 4 + grant_name.len() + 1 + 8 + 1 + 8;
    let mut out = Zeroizing::new(Vec::with_capacity(capacity));
    out.extend_from_slice(&details.project_key[..]);
    put_bytes(&mut out, project_name)?;
    put_bytes(&mut out, grant_name)?;
    out.push(u8::from(details.write));
    out.extend_from_slice(&details.created.to_be_bytes());
    match details.expires_at {
        Some(value) => {
            out.push(1);
            out.extend_from_slice(&value.to_be_bytes());
        }
        None => {
            out.push(0);
            out.extend_from_slice(&0u64.to_be_bytes());
        }
    }
    debug_assert_eq!(out.len(), capacity);
    Ok(out)
}

fn read_bytes<'a>(bytes: &mut &'a [u8], max: usize) -> Result<&'a [u8], &'static str> {
    if bytes.len() < 4 {
        return Err("truncated grant data");
    }
    let mut len = [0u8; 4];
    len.copy_from_slice(&bytes[..4]);
    let len = u32::from_be_bytes(len) as usize;
    *bytes = &bytes[4..];
    if len == 0 || len > max || bytes.len() < len {
        return Err("invalid grant text length");
    }
    let (head, tail) = bytes.split_at(len);
    *bytes = tail;
    Ok(head)
}

fn read_u64(bytes: &mut &[u8]) -> Result<u64, &'static str> {
    if bytes.len() < 8 {
        return Err("truncated grant data");
    }
    let mut arr = [0u8; 8];
    arr.copy_from_slice(&bytes[..8]);
    *bytes = &bytes[8..];
    Ok(u64::from_be_bytes(arr))
}

pub fn decode_details(input: &[u8]) -> Result<GrantDetails, &'static str> {
    if input.len() < KEY_LEN + 4 + 4 + 1 + 8 + 1 + 8 {
        return Err("truncated grant data");
    }
    let mut bytes = input;
    let mut project_key = Zeroizing::new([0u8; KEY_LEN]);
    project_key.copy_from_slice(&bytes[..KEY_LEN]);
    bytes = &bytes[KEY_LEN..];
    let project_name = String::from_utf8(read_bytes(&mut bytes, MAX_TEXT_BYTES)?.to_vec())
        .map_err(|_| "invalid grant project name")?;
    let grant_name = String::from_utf8(read_bytes(&mut bytes, MAX_TEXT_BYTES)?.to_vec())
        .map_err(|_| "invalid grant name")?;
    if !valid_grant_name(&grant_name) {
        return Err("invalid grant name");
    }
    if bytes.len() < 1 + 8 + 1 + 8 {
        return Err("truncated grant data");
    }
    let write = match bytes[0] {
        0 => false,
        1 => true,
        _ => return Err("invalid grant access"),
    };
    bytes = &bytes[1..];
    let created = read_u64(&mut bytes)?;
    let expiry_flag = bytes[0];
    bytes = &bytes[1..];
    let expiry_value = read_u64(&mut bytes)?;
    let expires_at = match expiry_flag {
        0 if expiry_value == 0 => None,
        1 => Some(expiry_value),
        _ => return Err("invalid grant expiry"),
    };
    if !bytes.is_empty() {
        return Err("trailing grant data");
    }
    Ok(GrantDetails {
        project_key,
        project_name,
        grant_name,
        write,
        created,
        expires_at,
    })
}

pub fn encode_owner_payload(
    grant_key: &[u8; KEY_LEN],
    details: &GrantDetails,
) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let details = encode_details(details)?;
    let capacity = KEY_LEN + details.len();
    let mut out = Zeroizing::new(Vec::with_capacity(capacity));
    out.extend_from_slice(grant_key);
    out.extend_from_slice(&details);
    debug_assert_eq!(out.len(), capacity);
    Ok(out)
}

pub fn decode_owner_payload(
    input: &[u8],
) -> Result<(Zeroizing<[u8; KEY_LEN]>, GrantDetails), &'static str> {
    if input.len() < KEY_LEN {
        return Err("truncated grant owner data");
    }
    let mut grant_key = Zeroizing::new([0u8; KEY_LEN]);
    grant_key.copy_from_slice(&input[..KEY_LEN]);
    let details = decode_details(&input[KEY_LEN..])?;
    Ok((grant_key, details))
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let high = (pair[0] as char).to_digit(16)?;
        let low = (pair[1] as char).to_digit(16)?;
        out.push(((high << 4) | low) as u8);
    }
    Some(out)
}

fn format_grant_file(credentials: &GrantCredentials) -> Zeroizing<String> {
    let id_hex = Zeroizing::new(hex_encode(&credentials.id));
    let key_hex = Zeroizing::new(hex_encode(&credentials.key[..]));
    Zeroizing::new(format!(
        "{}{}{}\n",
        crate::format::GRANT_FILE_PREFIX,
        id_hex.as_str(),
        key_hex.as_str()
    ))
}

fn parse_grant_file(text: &str) -> Result<GrantCredentials, &'static str> {
    let line = text.trim_end_matches(['\r', '\n']);
    if line.len() > MAX_FILE_BYTES || line.contains('\n') || line.contains('\r') {
        return Err("invalid grant file");
    }
    let Some(rest) = line.strip_prefix(crate::format::GRANT_FILE_PREFIX) else {
        return Err("invalid grant file prefix");
    };
    if rest.len() != 32 + 64 {
        return Err("invalid grant file length");
    }
    let id_bytes = hex_decode(&rest[..32]).ok_or("invalid grant id")?;
    let key_bytes = Zeroizing::new(hex_decode(&rest[32..]).ok_or("invalid grant key")?);
    let mut id = [0u8; 16];
    id.copy_from_slice(&id_bytes);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    key.copy_from_slice(&key_bytes);
    Ok(GrantCredentials { id, key })
}

#[derive(Debug)]
pub enum GrantFileError {
    NotFound,
    Io(io::Error),
    Damaged(&'static str),
}

impl fmt::Display for GrantFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => f.write_str("grant file does not exist"),
            Self::Io(e) => write!(f, "could not read or write the grant file: {e}"),
            Self::Damaged(reason) => write!(f, "grant file is damaged ({reason})"),
        }
    }
}

impl std::error::Error for GrantFileError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantFileRemoval {
    Removed,
    NotMatching,
    Missing,
}

pub fn grants_dir(state_dir: &Path) -> PathBuf {
    state_dir.join(GRANTS_DIR)
}

pub fn grant_file_path(state_dir: &Path, name: &str) -> PathBuf {
    grants_dir(state_dir).join(format!("{name}-grant"))
}

pub fn ensure_grants_dir(state_dir: &Path) -> io::Result<PathBuf> {
    let dir = grants_dir(state_dir);
    if !dir.exists() {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&dir)?;
    }
    let metadata = fs::metadata(&dir)?;
    if !metadata.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "grants path is not a directory",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid has no preconditions and does not touch memory.
        let euid = unsafe { libc::geteuid() };
        if metadata.uid() != euid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "grants directory is not owned by the current user",
            ));
        }
        if metadata.mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "grants directory must be accessible only by the current user (mode 0700)",
            ));
        }
    }
    Ok(dir)
}

pub fn read_grant_credentials(
    state_dir: &Path,
    name: &str,
) -> Result<GrantCredentials, GrantFileError> {
    if !valid_grant_name(name) {
        return Err(GrantFileError::Damaged("invalid grant name"));
    }
    let path = grant_file_path(state_dir, name);
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(GrantFileError::NotFound),
        Err(e) => return Err(GrantFileError::Io(e)),
    };
    if bytes.len() > MAX_FILE_BYTES {
        drop(Zeroizing::new(bytes));
        return Err(GrantFileError::Damaged("file too large"));
    }
    let text = match String::from_utf8(bytes) {
        Ok(text) => Zeroizing::new(text),
        Err(error) => {
            drop(Zeroizing::new(error.into_bytes()));
            return Err(GrantFileError::Damaged("invalid UTF-8"));
        }
    };
    parse_grant_file(&text).map_err(GrantFileError::Damaged)
}

/// Creates the file only if it does not exist, using a synced temporary file and an atomic
/// hard-link so an existing grant key is never overwritten.
pub fn create_new_grant_file(
    state_dir: &Path,
    name: &str,
    credentials: &GrantCredentials,
) -> io::Result<PathBuf> {
    if !valid_grant_name(name) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid grant name",
        ));
    }
    let dir = ensure_grants_dir(state_dir)?;
    let final_path = grant_file_path(state_dir, name);
    if final_path.exists() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "grant file already exists",
        ));
    }
    let bytes = format_grant_file(credentials);
    let suffix: [u8; 8] = crate::crypto::random_bytes::<8>();
    let tmp_name = format!(".{name}-grant.tmp.{}", hex_encode(&suffix));
    let tmp_path = dir.join(tmp_name);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp_path)?;
    if let Err(e) = file
        .write_all(bytes.as_bytes())
        .and_then(|()| file.sync_all())
    {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    drop(file);
    if let Err(e) = fs::hard_link(&tmp_path, &final_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    let _ = fs::remove_file(&tmp_path);
    #[cfg(unix)]
    {
        if let Ok(dir) = fs::File::open(&dir) {
            let _ = dir.sync_all();
        }
    }
    Ok(final_path)
}

/// Atomically replaces or creates a grant file. Used only after the daemon has established under
/// the write gate that the old file is leftover or unreadable.
pub fn replace_grant_file(
    state_dir: &Path,
    name: &str,
    credentials: &GrantCredentials,
) -> io::Result<PathBuf> {
    if !valid_grant_name(name) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid grant name",
        ));
    }
    let _dir = ensure_grants_dir(state_dir)?;
    let final_path = grant_file_path(state_dir, name);
    let bytes = format_grant_file(credentials);
    crate::atomic::write_atomic(&final_path, bytes.as_bytes())?;
    Ok(final_path)
}

pub fn damaged_grant_files(state_dir: &Path) -> Vec<String> {
    let dir = grants_dir(state_dir);
    let Ok(entries) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut names = Vec::new();
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(file_name) = file_name.to_str() else {
            continue;
        };
        let Some(name) = file_name.strip_suffix("-grant") else {
            continue;
        };
        if !valid_grant_name(name) {
            continue;
        }
        let Ok(metadata) = fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
            continue;
        }
        if matches!(
            read_grant_credentials(state_dir, name),
            Err(GrantFileError::Damaged(_))
        ) {
            names.push(name.to_owned());
        }
    }
    names.sort();
    names
}

pub fn remove_grant_files_for_ids(state_dir: &Path, ids: &[[u8; 16]]) -> Vec<String> {
    let mut warnings = Vec::new();
    if ids.is_empty() {
        return warnings;
    }
    let dir = grants_dir(state_dir);
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return warnings,
        Err(e) => {
            warnings.push(format!("could not list the grant files: {e}"));
            return warnings;
        }
    };
    for entry in entries {
        let Ok(entry) = entry else {
            continue;
        };
        let file_name = entry.file_name();
        let Some(file_name) = file_name.to_str() else {
            continue;
        };
        let Some(name) = file_name.strip_suffix("-grant") else {
            continue;
        };
        if !valid_grant_name(name) {
            continue;
        }
        let credentials = match read_grant_credentials(state_dir, name) {
            Ok(credentials) => credentials,
            Err(_) => continue,
        };
        if !ids.contains(&credentials.id) {
            continue;
        }
        if let Err(e) = fs::remove_file(entry.path()) {
            warnings.push(format!(
                "could not delete the grant file for '{}': {e}",
                crate::text::safe_text(name)
            ));
        }
    }
    warnings
}

pub fn remove_grant_file_if_id(
    state_dir: &Path,
    name: &str,
    id: &[u8; 16],
) -> Result<GrantFileRemoval, GrantFileError> {
    if !valid_grant_name(name) {
        return Err(GrantFileError::Damaged("invalid grant name"));
    }
    let path = grant_file_path(state_dir, name);
    match read_grant_credentials(state_dir, name) {
        Ok(credentials) => {
            if credentials.id != *id {
                return Ok(GrantFileRemoval::NotMatching);
            }
        }
        Err(GrantFileError::NotFound) => return Ok(GrantFileRemoval::Missing),
        Err(GrantFileError::Damaged(_)) | Err(GrantFileError::Io(_)) => {}
    }
    match fs::remove_file(&path) {
        Ok(()) => Ok(GrantFileRemoval::Removed),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(GrantFileRemoval::Missing),
        Err(e) => Err(GrantFileError::Io(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grant_names_are_checked() {
        for good in ["a", "agent-1", "a_b-c9", &"x".repeat(64)] {
            assert!(valid_grant_name(good), "{good}");
        }
        for bad in ["", "-a", "_a", "Agent", "a/b", "a b", &"x".repeat(65)] {
            assert!(!valid_grant_name(bad), "{bad}");
        }
    }

    #[test]
    fn expiry_parser_enforces_limits_and_units() {
        assert_eq!(parse_expires("1m"), Ok(Some(60)));
        assert_eq!(parse_expires("2h"), Ok(Some(7200)));
        assert_eq!(parse_expires("30d"), Ok(Some(30 * 86400)));
        assert_eq!(parse_expires("3650d"), Ok(Some(3650 * 86400)));
        assert_eq!(parse_expires("never"), Ok(None));
        for bad in ["", "0m", "3651d", "59m?", "1s", "30", "d", "1.5h", "-1d"] {
            assert!(parse_expires(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn approval_duration_parser_enforces_one_minute_to_eight_hours() {
        assert_eq!(parse_approval_for("1m"), Ok(60));
        assert_eq!(parse_approval_for("30m"), Ok(1800));
        assert_eq!(parse_approval_for("8h"), Ok(28800));
        assert_eq!(parse_approval_for("480m"), Ok(28800));
        for bad in ["", "0m", "9h", "481m", "1d", "never", "1s", "30", "-1m"] {
            assert!(parse_approval_for(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn details_and_owner_payload_roundtrip_and_reject_edits() {
        let details = GrantDetails {
            project_key: Zeroizing::new([7u8; KEY_LEN]),
            project_name: "work".into(),
            grant_name: "agent-1".into(),
            write: true,
            created: 100,
            expires_at: Some(200),
        };
        let encoded: Zeroizing<Vec<u8>> = encode_details(&details).unwrap();
        assert_eq!(
            encoded.len(),
            KEY_LEN + 4 + details.project_name.len() + 4 + details.grant_name.len() + 1 + 8 + 1 + 8
        );
        assert_eq!(decode_details(&encoded).unwrap(), details);
        for bad in [
            encoded[..encoded.len() - 1].to_vec(),
            [encoded.as_slice(), &[0u8]].concat(),
        ] {
            assert!(decode_details(&bad).is_err());
        }
        let mut bad_access = encoded.clone();
        let access_index = KEY_LEN + 4 + details.project_name.len() + 4 + details.grant_name.len();
        bad_access[access_index] = 2;
        assert!(decode_details(&bad_access).is_err());
        let key = [9u8; KEY_LEN];
        let payload: Zeroizing<Vec<u8>> = encode_owner_payload(&key, &details).unwrap();
        assert_eq!(payload.len(), KEY_LEN + encoded.len());
        let (decoded_key, decoded_details) = decode_owner_payload(&payload).unwrap();
        assert_eq!(&*decoded_key, &key);
        assert_eq!(decoded_details, details);
    }

    #[test]
    fn grant_file_roundtrip_never_overwrites_existing() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path();
        let credentials = GrantCredentials {
            id: [1u8; 16],
            key: Zeroizing::new([2u8; KEY_LEN]),
        };
        let path = create_new_grant_file(state, "agent-1", &credentials).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.starts_with(crate::format::GRANT_FILE_PREFIX));
        assert_eq!(text.lines().count(), 1);
        let read_back = read_grant_credentials(state, "agent-1").unwrap();
        assert_eq!(read_back.id, credentials.id);
        assert_eq!(&*read_back.key, &*credentials.key);
        let other = GrantCredentials {
            id: [3u8; 16],
            key: Zeroizing::new([4u8; KEY_LEN]),
        };
        assert!(create_new_grant_file(state, "agent-1", &other).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), text);
        assert_eq!(
            remove_grant_file_if_id(state, "agent-1", &other.id).unwrap(),
            GrantFileRemoval::NotMatching
        );
        assert!(path.exists());
        assert_eq!(
            remove_grant_file_if_id(state, "agent-1", &credentials.id).unwrap(),
            GrantFileRemoval::Removed
        );
        assert!(!path.exists());
        assert_eq!(
            remove_grant_file_if_id(state, "agent-1", &credentials.id).unwrap(),
            GrantFileRemoval::Missing
        );
    }
}
