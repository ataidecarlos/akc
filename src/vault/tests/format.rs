use super::*;

#[test]
fn vault_file_reveals_no_project_or_secret_names_or_values() {
    let (mut vault, id, key, _) = cheap_vault();
    vault
        .set_secret(
            &id,
            &key,
            "GITHUB_TOKEN",
            b"fake-super-secret-value-123456",
            false,
        )
        .unwrap();
    let added = vault
        .add_project(
            &vault
                .unlock_vault_key("test password", KdfParams::CHEAP)
                .unwrap(),
            "web-app-name",
        )
        .unwrap();
    let bytes = vault.to_bytes().unwrap();
    for needle in [
        b"default".as_slice(),
        b"web-app-name".as_slice(),
        b"GITHUB_TOKEN".as_slice(),
        b"fake-super-secret-value-123456".as_slice(),
    ] {
        assert!(
            !bytes.windows(needle.len()).any(|window| window == needle),
            "vault revealed {:?}",
            String::from_utf8_lossy(needle)
        );
    }
    assert!(!added.key.iter().all(|b| *b == 0));
}

#[test]
fn corrupt_vault_is_rejected() {
    let (vault, _, _, _) = cheap_vault();
    let mut bytes = vault.to_bytes().unwrap();
    assert!(Vault::from_bytes(&bytes[..bytes.len() - 1]).is_err());
    bytes[0] ^= 1;
    assert!(Vault::from_bytes(&bytes).is_err());
}

#[test]
fn save_atomic_does_not_purge_with_the_wall_clock() {
    let (mut vault, id, key, _) = cheap_vault();
    vault
        .set_secret_at(&id, &key, "api_key", b"v1", false, 1000)
        .unwrap();
    vault
        .set_secret_at(&id, &key, "api_key", b"v2", true, 1000)
        .unwrap();
    vault.delete_secret_at(&id, &key, "api_key", 1000).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.bin");
    vault.save_atomic(&path).unwrap();
    let loaded = Vault::load(&path).unwrap();
    let history = loaded.history_secret(&id, &key, "api_key").unwrap();
    assert_eq!(history.current_version, 2);
    assert_eq!(history.deleted_at, Some(1000));
    assert_eq!(history.versions, vec![(1, 1000)]);
    assert!(matches!(
        loaded.read_secret(&id, &key, "api_key").unwrap(),
        SecretRead::Deleted
    ));
}

#[test]
fn fixed_vault_matches_stored_sample_file() {
    fn pattern(start: u8, len: usize) -> Vec<u8> {
        (0..len)
            .map(|index| start.wrapping_add(index as u8))
            .collect()
    }
    fn id(start: u8) -> [u8; 16] {
        pattern(start, 16).try_into().unwrap()
    }
    let project_id = id(0x01);
    let vault = Vault {
        vault_id: id(0x10),
        salt: pattern(0x20, 16).try_into().unwrap(),
        recovery_salt: pattern(0x30, 16).try_into().unwrap(),
        encrypted_vault_key: pattern(0x60, 60),
        encrypted_vault_key_recovery: pattern(0xa0, 60),
        projects: vec![ProjectRecord {
            id: project_id,
            encrypted_name: pattern(0x11, 35),
            encrypted_key: pattern(0x21, 60),
            secrets: vec![
                SecretRecord {
                    id: id(0x02),
                    encrypted_name: pattern(0x31, 35),
                    current_version: 1,
                    encrypted_value: pattern(0x51, 39),
                    deleted_at: None,
                    versions: Vec::new(),
                },
                SecretRecord {
                    id: id(0x03),
                    encrypted_name: pattern(0x38, 38),
                    current_version: 3,
                    encrypted_value: pattern(0x58, 39),
                    deleted_at: Some(1_700_000_000),
                    versions: vec![
                        SecretVersion {
                            number: 1,
                            replaced_at: 1_690_000_000,
                            encrypted_value: pattern(0x61, 39),
                        },
                        SecretVersion {
                            number: 2,
                            replaced_at: 1_695_000_000,
                            encrypted_value: pattern(0x69, 39),
                        },
                    ],
                },
            ],
        }],
        grants: vec![GrantRecord {
            id: id(0x71),
            project_id,
            grant_box: pattern(0x81, 75),
            owner_copy: pattern(0x91, 140),
        }],
    };
    let expected = include_bytes!("../../../tests/data/sample-vault.bin");
    let built = vault.to_bytes().unwrap();
    assert_eq!(built.as_slice(), expected.as_slice());
    let parsed = Vault::from_bytes(expected).unwrap();
    assert_eq!(parsed.vault_id, vault.vault_id);
    assert_eq!(parsed.projects.len(), 1);
    assert_eq!(parsed.projects[0].secrets.len(), 2);
    assert_eq!(parsed.projects[0].secrets[1].versions.len(), 2);
    assert_eq!(parsed.grants.len(), 1);
    assert_eq!(parsed.to_bytes().unwrap(), expected.to_vec());
}

#[test]
fn prototype_and_newer_vaults_are_reported_clearly() {
    let (vault, _, _, _) = cheap_vault();
    let valid = vault.to_bytes().unwrap();
    for magic in [b"AKCNV1\0\0", b"AKCNV2\0\0", b"AKCNV3\0\0"] {
        let mut bytes = valid.clone();
        bytes[..8].copy_from_slice(magic);
        assert!(matches!(
            Vault::from_bytes(&bytes),
            Err(VaultError::PrototypeFormat)
        ));
    }
    for magic in [b"AKCV2\0\0\0", b"AKCV9\0\0\0"] {
        let mut bytes = valid.clone();
        bytes[..8].copy_from_slice(magic);
        assert!(matches!(
            Vault::from_bytes(&bytes),
            Err(VaultError::NewerFormat)
        ));
    }
    let mut unknown = valid.clone();
    unknown[..8].copy_from_slice(b"VNDBAD!\0");
    assert!(matches!(
        Vault::from_bytes(&unknown),
        Err(VaultError::Format("bad magic"))
    ));
    assert_eq!(
        VaultError::NewerFormat.to_string(),
        "This vault was made by a newer akc. Update akc."
    );
    assert!(
        VaultError::PrototypeFormat
            .to_string()
            .contains("prototype")
    );
    assert!(Vault::from_bytes(&valid).is_ok());
}
