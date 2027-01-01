use super::*;

pub const PASSWORD: &str = "test horse battery staple 2026";

pub const WRONG_PASSWORD: &str = "wrong horse battery staple 2026";

pub const BIN: &str = env!("CARGO_BIN_EXE_akc");

pub const DEFAULT_API_KEY: &str = "fake-api-key-value-123456";

pub const DEFAULT_DB_PASSWORD: &str = "fake-db-password-123456-789";

pub const WEB_API_KEY: &str = "fake-web-api-key-12345678";

pub const TRAILING_NEWLINE_VALUE: &str = "fake-value-with-trailing-newline\n";

pub struct Template {
    pub bytes: Vec<u8>,
    pub recovery: String,
}

pub fn secret(project: &str, name: &str) -> &'static str {
    match (project, name) {
        ("default", "api_key") => DEFAULT_API_KEY,
        ("default", "db_password") => DEFAULT_DB_PASSWORD,
        ("default", "trailing_newline") => TRAILING_NEWLINE_VALUE,
        ("web", "api_key") => WEB_API_KEY,
        _ => panic!("unknown test secret {project}/{name}"),
    }
}

pub fn template_vault() -> &'static Template {
    static TEMPLATE: OnceLock<Template> = OnceLock::new();
    TEMPLATE.get_or_init(|| {
        let recovery_code = RecoveryCode::generate();
        let mut created =
            Vault::create_default(PASSWORD, &recovery_code, KdfParams::PRODUCTION).unwrap();
        created
            .vault
            .set_secret(
                &created.default_project_id,
                &created.default_project_key,
                "api_key",
                DEFAULT_API_KEY.as_bytes(),
                false,
            )
            .unwrap();
        created
            .vault
            .set_secret(
                &created.default_project_id,
                &created.default_project_key,
                "db_password",
                DEFAULT_DB_PASSWORD.as_bytes(),
                false,
            )
            .unwrap();
        created
            .vault
            .set_secret(
                &created.default_project_id,
                &created.default_project_key,
                "trailing_newline",
                TRAILING_NEWLINE_VALUE.as_bytes(),
                false,
            )
            .unwrap();
        let web = created
            .vault
            .add_project(&created.vault_key, "web")
            .unwrap();
        created
            .vault
            .set_secret(&web.id, &web.key, "api_key", WEB_API_KEY.as_bytes(), false)
            .unwrap();
        let bytes = created.vault.to_bytes().unwrap();
        assert!(!bytes.is_empty());
        Template {
            bytes,
            recovery: recovery_code.formatted(),
        }
    })
}

pub fn encrypt_akc_store(payload: &[u8], key: &str) -> Vec<u8> {
    use aes_gcm::aead::{Aead, KeyInit};
    use aes_gcm::{Aes256Gcm, Nonce};
    use argon2::{Algorithm, Argon2, Params, Version};

    let salt = akc::crypto::random_bytes::<32>();
    let nonce = akc::crypto::random_bytes::<12>();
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
    let ciphertext = cipher.encrypt(Nonce::from_slice(&nonce), payload).unwrap();
    let mut out = Vec::new();
    out.extend_from_slice(b"AKCSTORE");
    out.extend_from_slice(&2u32.to_le_bytes());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&65_536u32.to_le_bytes());
    out.extend_from_slice(&3u32.to_le_bytes());
    out.extend_from_slice(&4u32.to_le_bytes());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&ciphertext);
    out
}
