use std::fmt;
use std::fs;
use std::io;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::crypto::{
    self, CryptoError, KEY_LEN, KdfParams, SALT_LEN, decrypt_key, derive_unlock_key, encrypt,
};
use crate::grants::{self as grant_codec, GrantCredentials, GrantDetails};
use crate::password;
use crate::recovery::{RecoveryCode, RecoveryError};

const MAX_VAULT_SIZE: usize = 16 * 1024 * 1024;
const MAX_ITEMS: usize = 4096;
const MAX_NAME: usize = 256;
const MAX_VALUE: usize = 1024 * 1024;
const MAX_GRANT_BLOB: usize = 16 * 1024;
pub const RETENTION_SECS: u64 = 30 * 24 * 60 * 60;
pub const MAX_VERSIONS: usize = 20;

#[derive(Debug)]
pub enum VaultError {
    Io(io::Error),
    Format(&'static str),
    Limit(&'static str),
    Crypto(CryptoError),
    Recovery(RecoveryError),
    WrongPassword,
    WrongRecoveryCode,
    UnknownProject,
    ProjectExists,
    SecretExists,
    SecretNotFound,
    SecretAlreadyDeleted,
    NothingToUndo,
    VersionNotFound(u32),
    InvalidVersion(u32),
    GrantUnknown,
    GrantDamaged,
    GrantNameExists,
    UnknownGrant,
    GrantUnknownDamaged,
    NoReadableProject(u32),
    NewerFormat,
    PrototypeFormat,
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "vault I/O error: {e}"),
            Self::Format(msg) => write!(f, "invalid vault format: {msg}"),
            Self::Limit(msg) => write!(f, "{msg}"),
            Self::Crypto(e) => write!(f, "{e}"),
            Self::Recovery(e) => write!(f, "{e}"),
            Self::WrongPassword => f.write_str("wrong password"),
            Self::WrongRecoveryCode => f.write_str("wrong recovery code"),
            Self::UnknownProject => f.write_str("unknown project"),
            Self::ProjectExists => f.write_str("project already exists"),
            Self::SecretExists => f.write_str("secret already exists"),
            Self::SecretNotFound => f.write_str("secret not found"),
            Self::SecretAlreadyDeleted => f.write_str("secret is already deleted"),
            Self::NothingToUndo => f.write_str("nothing to undo"),
            Self::VersionNotFound(number) => write!(f, "version {number} is not available"),
            Self::InvalidVersion(number) => {
                write!(f, "version {number} is not a valid version number")
            }
            Self::GrantUnknown => f.write_str("unknown grant"),
            Self::GrantDamaged => f.write_str("grant is damaged or does not match"),
            Self::GrantNameExists => f.write_str("grant name already exists"),
            Self::UnknownGrant => f.write_str("unknown grant name"),
            Self::GrantUnknownDamaged => {
                f.write_str("no healthy grant with that name, but damaged grants exist")
            }
            Self::NoReadableProject(count) => {
                write!(f, "no readable project ({count} damaged)")
            }
            Self::NewerFormat => f.write_str("This vault was made by a newer akc. Update akc."),
            Self::PrototypeFormat => {
                f.write_str("This vault is from the prototype and cannot be opened.")
            }
        }
    }
}

impl std::error::Error for VaultError {}

impl From<io::Error> for VaultError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<CryptoError> for VaultError {
    fn from(value: CryptoError) -> Self {
        Self::Crypto(value)
    }
}

impl From<RecoveryError> for VaultError {
    fn from(value: RecoveryError) -> Self {
        Self::Recovery(value)
    }
}

#[derive(Clone)]
pub struct SecretVersion {
    pub number: u32,
    pub replaced_at: u64,
    pub encrypted_value: Vec<u8>,
}

#[derive(Clone)]
pub struct SecretRecord {
    pub id: [u8; 16],
    pub encrypted_name: Vec<u8>,
    pub current_version: u32,
    pub encrypted_value: Vec<u8>,
    pub deleted_at: Option<u64>,
    pub versions: Vec<SecretVersion>,
}

pub enum SecretRead {
    Found(Zeroizing<Vec<u8>>),
    Missing,
    Deleted,
}

pub enum SetOutcome {
    Created,
    Replaced { old_version: u32, new_version: u32 },
    ReplacedDeleted { old_version: u32, new_version: u32 },
    Unchanged,
}

pub enum UndoOutcome {
    RestoredDeleted {
        version: u32,
    },
    RestoredVersion {
        restored_from: u32,
        new_version: u32,
        replaced_version: u32,
    },
}

pub struct SecretHistory {
    pub current_version: u32,
    pub deleted_at: Option<u64>,
    pub versions: Vec<(u32, u64)>,
}

pub struct TrashEntry {
    pub name: String,
    pub deleted_at: u64,
}

pub struct RemovedGrant {
    pub name: String,
    pub project: String,
}

pub struct StolenProject {
    pub project_id: [u8; 16],
    pub project_name: String,
    pub old_project_key: Zeroizing<[u8; KEY_LEN]>,
    pub new_project_key: Zeroizing<[u8; KEY_LEN]>,
    pub secret_names: Vec<String>,
}

pub struct StolenResult {
    pub vault_id: [u8; 16],
    pub removed_ids: Vec<[u8; 16]>,
    pub removed_grants: Vec<RemovedGrant>,
    pub damaged_grants: usize,
    pub projects: Vec<StolenProject>,
}

pub struct ProjectRecord {
    pub id: [u8; 16],
    pub encrypted_name: Vec<u8>,
    pub encrypted_key: Vec<u8>,
    pub secrets: Vec<SecretRecord>,
}

pub struct GrantRecord {
    pub id: [u8; 16],
    pub project_id: [u8; 16],
    pub grant_box: Vec<u8>,
    pub owner_copy: Vec<u8>,
}

pub struct Vault {
    pub vault_id: [u8; 16],
    pub salt: [u8; SALT_LEN],
    pub recovery_salt: [u8; SALT_LEN],
    pub encrypted_vault_key: Vec<u8>,
    pub encrypted_vault_key_recovery: Vec<u8>,
    pub projects: Vec<ProjectRecord>,
    pub grants: Vec<GrantRecord>,
}

pub struct OpenedProject {
    pub id: [u8; 16],
    pub key: Zeroizing<[u8; KEY_LEN]>,
}

pub enum ProjectLookup {
    Found(OpenedProject),
    Missing { damaged_projects: u32 },
}

pub struct OpenedGrant {
    pub id: [u8; 16],
    pub project_id: [u8; 16],
    pub details: GrantDetails,
}

pub struct ProjectKey {
    pub id: [u8; 16],
    pub key: Zeroizing<[u8; KEY_LEN]>,
}

#[derive(Clone)]
pub struct GrantOwner {
    pub id: [u8; 16],
    pub project_id: [u8; 16],
    pub grant_key: Zeroizing<[u8; KEY_LEN]>,
    pub details: GrantDetails,
}

pub struct NewGrant<'a> {
    pub name: &'a str,
    pub project: &'a str,
    pub write: bool,
    pub created: u64,
    pub expires_at: Option<u64>,
    pub credentials: &'a GrantCredentials,
}

pub struct GrantSummary {
    pub name: String,
    pub project: String,
    pub write: bool,
    pub expires_at: Option<u64>,
}

pub struct RevokedGrant {
    pub grant_id: [u8; 16],
    pub extra_removed_ids: Vec<[u8; 16]>,
    pub project_id: [u8; 16],
    pub project_name: String,
    pub old_project_key: Zeroizing<[u8; KEY_LEN]>,
    pub new_project_key: Zeroizing<[u8; KEY_LEN]>,
    pub vault_id: [u8; 16],
    pub secret_names: Vec<String>,
}

pub struct DamagedGrant {
    pub id: [u8; 16],
    pub project_id: [u8; 16],
}

pub struct GrantScan {
    pub healthy: Vec<GrantOwner>,
    pub damaged: Vec<DamagedGrant>,
}

pub struct GrantList {
    pub grants: Vec<GrantSummary>,
    pub damaged: usize,
}

pub struct RevokedDamagedProject {
    pub project_id: [u8; 16],
    pub project_name: String,
    pub old_project_key: Zeroizing<[u8; KEY_LEN]>,
    pub new_project_key: Zeroizing<[u8; KEY_LEN]>,
    pub secret_names: Vec<String>,
}

pub struct RevokedDamaged {
    pub vault_id: [u8; 16],
    pub removed_ids: Vec<[u8; 16]>,
    pub projects: Vec<RevokedDamagedProject>,
}

struct PreparedRekey {
    project_index: usize,
    project_id: [u8; 16],
    project_name: String,
    old_project_key: Zeroizing<[u8; KEY_LEN]>,
    new_project_key: Zeroizing<[u8; KEY_LEN]>,
    new_encrypted_name: Vec<u8>,
    new_encrypted_key: Vec<u8>,
    new_secrets: Vec<SecretRecord>,
    secret_names: Vec<String>,
    grant_updates: Vec<([u8; 16], Vec<u8>, Vec<u8>)>,
}

struct DecryptedSecret {
    id: [u8; 16],
    name: String,
    current_version: u32,
    deleted_at: Option<u64>,
    current_value: Zeroizing<Vec<u8>>,
    versions: Vec<(u32, u64, Zeroizing<Vec<u8>>)>,
}

struct DecryptedProject {
    name: String,
    secrets: Vec<DecryptedSecret>,
}

type EncryptedProjectContents = (Vec<u8>, Vec<u8>, Vec<SecretRecord>);

pub struct PasswordUnlock {
    unlock_key: Zeroizing<[u8; KEY_LEN]>,
}

pub struct CreatedVault {
    pub vault: Vault,
    pub default_project_id: [u8; 16],
    pub default_project_key: Zeroizing<[u8; KEY_LEN]>,
    pub vault_key: Zeroizing<[u8; KEY_LEN]>,
}

fn ad_with_prefix(
    prefix: &[u8],
    vault_id: &[u8; 16],
    project_id: Option<&[u8; 16]>,
    record_id: Option<&[u8; 16]>,
    field: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(prefix.len() + 48 + 4 + field.len());
    out.extend_from_slice(prefix);
    out.extend_from_slice(vault_id);
    out.extend_from_slice(project_id.unwrap_or(&[0u8; 16]));
    out.extend_from_slice(record_id.unwrap_or(&[0u8; 16]));
    out.extend_from_slice(&(field.len() as u32).to_be_bytes());
    out.extend_from_slice(field);
    out
}

fn ad(
    vault_id: &[u8; 16],
    project_id: Option<&[u8; 16]>,
    record_id: Option<&[u8; 16]>,
    field: &[u8],
) -> Vec<u8> {
    ad_with_prefix(
        crate::format::VAULT_AD_PREFIX,
        vault_id,
        project_id,
        record_id,
        field,
    )
}

fn grant_ad(
    vault_id: &[u8; 16],
    project_id: &[u8; 16],
    grant_id: &[u8; 16],
    field: &[u8],
) -> Vec<u8> {
    ad_with_prefix(
        crate::format::GRANT_AD_PREFIX,
        vault_id,
        Some(project_id),
        Some(grant_id),
        field,
    )
}

fn secret_current_ad(
    vault_id: &[u8; 16],
    project_id: &[u8; 16],
    secret_id: &[u8; 16],
    version: u32,
    deleted_at: Option<u64>,
) -> Vec<u8> {
    let mut out = ad_with_prefix(
        crate::format::VAULT_AD_PREFIX,
        vault_id,
        Some(project_id),
        Some(secret_id),
        crate::format::FIELD_SECRET_CURRENT,
    );
    out.extend_from_slice(&version.to_be_bytes());
    match deleted_at {
        Some(timestamp) => {
            out.push(1);
            out.extend_from_slice(&timestamp.to_be_bytes());
        }
        None => {
            out.push(0);
            out.extend_from_slice(&0u64.to_be_bytes());
        }
    }
    out
}

fn secret_version_ad(
    vault_id: &[u8; 16],
    project_id: &[u8; 16],
    secret_id: &[u8; 16],
    number: u32,
    replaced_at: u64,
) -> Vec<u8> {
    let mut out = ad_with_prefix(
        crate::format::VAULT_AD_PREFIX,
        vault_id,
        Some(project_id),
        Some(secret_id),
        crate::format::FIELD_SECRET_VERSION,
    );
    out.extend_from_slice(&number.to_be_bytes());
    out.extend_from_slice(&replaced_at.to_be_bytes());
    out
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn display_secret_name(name: &str, deleted_at: Option<u64>) -> String {
    if deleted_at.is_some() {
        format!("{name} (deleted)")
    } else {
        name.to_owned()
    }
}

fn derive_grant_box_key(grant_key: &[u8; KEY_LEN]) -> Result<Zeroizing<[u8; KEY_LEN]>, VaultError> {
    let hkdf = Hkdf::<Sha256>::new(None, grant_key);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    hkdf.expand(crate::format::GRANT_BOX_KEY_INFO, key.as_mut())
        .map_err(|_| VaultError::Format("could not derive grant key"))?;
    Ok(key)
}

fn validate_name(name: &str, what: &'static str) -> Result<(), VaultError> {
    if name.is_empty() || name.len() > MAX_NAME || name.chars().any(char::is_control) {
        return Err(VaultError::Format(what));
    }
    Ok(())
}

fn validate_secret_name(name: &str) -> Result<(), VaultError> {
    if name.is_empty() {
        return Err(VaultError::Format(
            "secret name is empty (limit is 256 bytes)",
        ));
    }
    if name.len() > MAX_NAME {
        return Err(VaultError::Format(
            "secret name is too long (limit is 256 bytes)",
        ));
    }
    if name.chars().any(char::is_control) {
        return Err(VaultError::Format(
            "secret name must not contain control characters",
        ));
    }
    Ok(())
}

fn decrypt_name(
    key: &[u8; KEY_LEN],
    blob: &[u8],
    aad: &[u8],
    what: &'static str,
) -> Result<String, VaultError> {
    let plaintext = crypto::decrypt(key, blob, aad)?;
    String::from_utf8(plaintext.to_vec()).map_err(|_| VaultError::Format(what))
}

pub mod check;
pub mod format;
pub mod grants;
pub mod keys;
pub mod secrets;

pub use check::{
    ApproveCheck, BACKUP_CHANGED, BACKUP_DAMAGED_FATAL, BackupCheck, BackupCheckError,
};

#[cfg(test)]
mod tests;
