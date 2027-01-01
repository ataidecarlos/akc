use super::*;

pub(super) fn cheap_vault() -> (Vault, [u8; 16], Zeroizing<[u8; KEY_LEN]>, RecoveryCode) {
    let code = RecoveryCode::generate();
    let created = Vault::create_default("test password", &code, KdfParams::CHEAP).unwrap();
    (
        created.vault,
        created.default_project_id,
        created.default_project_key,
        code,
    )
}

pub(super) fn test_credentials() -> GrantCredentials {
    GrantCredentials {
        id: crypto::random_bytes::<16>(),
        key: crypto::random_key(),
    }
}

pub(super) fn add_test_grant(
    vault: &mut Vault,
    vault_key: &[u8; KEY_LEN],
    name: &str,
    project: &str,
    write: bool,
    expires_at: Option<u64>,
) -> GrantCredentials {
    let credentials = test_credentials();
    vault
        .add_grant(
            vault_key,
            NewGrant {
                name,
                project,
                write,
                created: 10,
                expires_at,
                credentials: &credentials,
            },
        )
        .unwrap();
    credentials
}
mod format;
mod grants;
mod keys;
mod secrets;
