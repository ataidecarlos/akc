//! Every magic number and label of the akc v1 on-disk format lives here.

// File magics and prefixes.
pub const VAULT_MAGIC: &[u8; 8] = b"AKCV1\0\0\0";
pub const VAULT_MAGIC_PREFIX: &[u8] = b"AKCV";
pub const PROTOTYPE_VAULT_PREFIX: &[u8] = b"AKCNV";
pub const FOLDERS_MAGIC: &[u8; 8] = b"AKCF1\0\0\0";
pub const GRANT_FILE_PREFIX: &str = "akc v1 grant ";
pub const BACKUP_SETTINGS_MAGIC: &str = "akc v1 backup settings";

// Key derivation labels.
pub const UNLOCK_KEY_INFO: &[u8] = b"akc v1 unlock key";
pub const RECOVERY_CODE_CHECKSUM: &[u8] = b"akc v1 recovery code";
pub const RECOVERY_KEY_INFO: &[u8] = b"akc v1 recovery key";
pub const GRANT_BOX_KEY_INFO: &[u8] = b"akc v1 grant box key";
pub const ACTIVITY_LOG_KEY_INFO: &[u8] = b"akc v1 activity log key";
pub const ACTIVITY_LOG_ID_INFO: &[u8] = b"akc v1 activity log id";

// Associated-data prefixes.
pub const VAULT_AD_PREFIX: &[u8] = b"akc v1 vault";
pub const GRANT_AD_PREFIX: &[u8] = b"akc v1 grant";
pub const FOLDER_AD_PREFIX: &[u8] = b"akc v1 folder";
pub const ACTIVITY_AD_PREFIX: &[u8] = b"akc v1 activity";

// Encrypted field labels.
pub const FIELD_VAULT_PASSWORD: &[u8] = b"vault-key-password";
pub const FIELD_VAULT_RECOVERY: &[u8] = b"vault-key-recovery";
pub const FIELD_PROJECT_KEY: &[u8] = b"project-key";
pub const FIELD_PROJECT_NAME: &[u8] = b"project-name";
pub const FIELD_SECRET_NAME: &[u8] = b"secret-name";
pub const FIELD_SECRET_CURRENT: &[u8] = b"secret-current";
pub const FIELD_SECRET_VERSION: &[u8] = b"secret-version";
pub const FIELD_GRANT_BOX: &[u8] = b"grant-box";
pub const FIELD_GRANT_OWNER: &[u8] = b"grant-owner";
pub const FIELD_FOLDER: &[u8] = b"folder-permission";

pub const ALL_LABELS: &[&[u8]] = &[
    VAULT_MAGIC,
    VAULT_MAGIC_PREFIX,
    PROTOTYPE_VAULT_PREFIX,
    FOLDERS_MAGIC,
    GRANT_FILE_PREFIX.as_bytes(),
    BACKUP_SETTINGS_MAGIC.as_bytes(),
    UNLOCK_KEY_INFO,
    RECOVERY_CODE_CHECKSUM,
    RECOVERY_KEY_INFO,
    GRANT_BOX_KEY_INFO,
    ACTIVITY_LOG_KEY_INFO,
    ACTIVITY_LOG_ID_INFO,
    VAULT_AD_PREFIX,
    GRANT_AD_PREFIX,
    FOLDER_AD_PREFIX,
    ACTIVITY_AD_PREFIX,
    FIELD_VAULT_PASSWORD,
    FIELD_VAULT_RECOVERY,
    FIELD_PROJECT_KEY,
    FIELD_PROJECT_NAME,
    FIELD_SECRET_NAME,
    FIELD_SECRET_CURRENT,
    FIELD_SECRET_VERSION,
    FIELD_GRANT_BOX,
    FIELD_GRANT_OWNER,
    FIELD_FOLDER,
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_label_is_used_for_one_purpose_only() {
        for (index, left) in ALL_LABELS.iter().enumerate() {
            assert!(!left.is_empty());
            for right in &ALL_LABELS[index + 1..] {
                assert_ne!(
                    left,
                    right,
                    "duplicate label {:?}",
                    String::from_utf8_lossy(left)
                );
            }
        }
    }
}
