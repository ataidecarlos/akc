use super::*;

#[test]
fn unlock_set_get_list_and_roundtrip() {
    let (mut vault, default_id, default_key, _) = cheap_vault();
    let vault_key = vault
        .unlock_vault_key("test password", KdfParams::CHEAP)
        .unwrap();
    let opened = vault.open_project(&vault_key, "default").unwrap().unwrap();
    assert_eq!(opened.id, default_id);
    assert_eq!(&opened.key[..], &default_key[..]);
    assert!(vault.open_project(&vault_key, "missing").unwrap().is_none());

    assert!(
        vault
            .get_secret(&default_id, &default_key, "api_key")
            .unwrap()
            .is_none()
    );
    vault
        .set_secret(
            &default_id,
            &default_key,
            "api_key",
            b"fake-value-one",
            false,
        )
        .unwrap();
    assert_eq!(
        &*vault
            .get_secret(&default_id, &default_key, "api_key")
            .unwrap()
            .unwrap(),
        b"fake-value-one"
    );
    assert_eq!(
        vault.list_secret_names(&default_id, &default_key).unwrap(),
        vec!["api_key".to_owned()]
    );
    assert!(matches!(
        vault.set_secret(&default_id, &default_key, "api_key", b"other", false),
        Err(VaultError::SecretExists)
    ));
    vault
        .set_secret(
            &default_id,
            &default_key,
            "api_key",
            b"fake-value-two",
            true,
        )
        .unwrap();
    assert_eq!(
        &*vault
            .get_secret(&default_id, &default_key, "api_key")
            .unwrap()
            .unwrap(),
        b"fake-value-two"
    );

    let bytes = vault.to_bytes().unwrap();
    let loaded = Vault::from_bytes(&bytes).unwrap();
    let loaded_key = loaded
        .unlock_vault_key("test password", KdfParams::CHEAP)
        .unwrap();
    let loaded_project = loaded
        .open_project(&loaded_key, "default")
        .unwrap()
        .unwrap();
    assert_eq!(loaded_project.id, default_id);
    assert_eq!(
        &*loaded
            .get_secret(&loaded_project.id, &loaded_project.key, "api_key")
            .unwrap()
            .unwrap(),
        b"fake-value-two"
    );
}

#[test]
fn wrong_password_unknown_and_duplicate_project_are_distinct() {
    let (mut vault, _, _, _) = cheap_vault();
    assert!(matches!(
        vault.unlock_vault_key("wrong", KdfParams::CHEAP),
        Err(VaultError::WrongPassword)
    ));
    let key = vault
        .unlock_vault_key("test password", KdfParams::CHEAP)
        .unwrap();
    let added = vault.add_project(&key, "web").unwrap();
    assert!(matches!(
        vault.add_project(&key, "web"),
        Err(VaultError::ProjectExists)
    ));
    assert!(matches!(
        vault.list_secret_names(&[0u8; 16], &added.key),
        Err(VaultError::UnknownProject)
    ));
}

#[test]
fn associated_data_binds_vault_project_record_and_field() {
    let (mut vault, id, key, _) = cheap_vault();
    vault
        .set_secret(&id, &key, "first", b"fake-one-value", false)
        .unwrap();
    vault
        .set_secret(&id, &key, "second", b"fake-two-value", false)
        .unwrap();
    let secret = &vault.projects[0].secrets[0];
    let other = &vault.projects[0].secrets[1];
    assert!(
        crypto::decrypt(
            &key,
            &secret.encrypted_value,
            &secret_current_ad(
                &vault.vault_id,
                &id,
                &other.id,
                secret.current_version,
                secret.deleted_at,
            )
        )
        .is_err()
    );
    assert!(
        crypto::decrypt(
            &key,
            &secret.encrypted_value,
            &ad(
                &vault.vault_id,
                Some(&id),
                Some(&secret.id),
                crate::format::FIELD_SECRET_NAME
            )
        )
        .is_err()
    );
    let mut other_vault_id = vault.vault_id;
    other_vault_id[0] ^= 1;
    assert!(
        crypto::decrypt(
            &key,
            &secret.encrypted_value,
            &secret_current_ad(
                &other_vault_id,
                &id,
                &secret.id,
                secret.current_version,
                secret.deleted_at,
            )
        )
        .is_err()
    );
    // Swapping ciphertexts between two records must fail.
    let swapped = SecretRecord {
        id: secret.id,
        encrypted_name: secret.encrypted_name.clone(),
        current_version: secret.current_version,
        encrypted_value: other.encrypted_value.clone(),
        deleted_at: secret.deleted_at,
        versions: secret.versions.clone(),
    };
    assert!(vault.decrypt_secret_value(&key, &id, &swapped).is_err());
}

#[test]
fn versions_undo_delete_trash_and_twenty_version_limit() {
    let (mut vault, id, key, _) = cheap_vault();
    assert!(matches!(
        vault
            .set_secret_at(&id, &key, "api_key", b"v1", false, 100)
            .unwrap(),
        SetOutcome::Created
    ));
    assert!(matches!(
        vault.read_secret(&id, &key, "api_key").unwrap(),
        SecretRead::Found(value) if &*value == b"v1"
    ));
    assert!(matches!(
        vault
            .set_secret_at(&id, &key, "api_key", b"v2", true, 200)
            .unwrap(),
        SetOutcome::Replaced {
            old_version: 1,
            new_version: 2
        }
    ));
    let history = vault.history_secret(&id, &key, "api_key").unwrap();
    assert_eq!(history.current_version, 2);
    assert_eq!(history.versions, vec![(1, 200)]);

    assert!(matches!(
        vault
            .undo_secret_at(&id, &key, "api_key", None, 300)
            .unwrap(),
        UndoOutcome::RestoredVersion {
            restored_from: 1,
            new_version: 3,
            replaced_version: 2
        }
    ));
    assert!(matches!(
        vault.read_secret(&id, &key, "api_key").unwrap(),
        SecretRead::Found(value) if &*value == b"v1"
    ));
    assert!(matches!(
        vault
            .undo_secret_at(&id, &key, "api_key", None, 400)
            .unwrap(),
        UndoOutcome::RestoredVersion {
            restored_from: 2,
            new_version: 4,
            replaced_version: 3
        }
    ));
    assert!(matches!(
        vault.read_secret(&id, &key, "api_key").unwrap(),
        SecretRead::Found(value) if &*value == b"v2"
    ));
    assert!(matches!(
        vault
            .undo_secret_at(&id, &key, "api_key", Some(1), 500)
            .unwrap(),
        UndoOutcome::RestoredVersion {
            restored_from: 1,
            new_version: 5,
            replaced_version: 4
        }
    ));
    assert!(matches!(
        vault.read_secret(&id, &key, "api_key").unwrap(),
        SecretRead::Found(value) if &*value == b"v1"
    ));
    assert!(matches!(
        vault.undo_secret_at(&id, &key, "api_key", Some(99), 550),
        Err(VaultError::InvalidVersion(99))
    ));
    assert!(matches!(
        vault.undo_secret_at(&id, &key, "api_key", Some(0), 550),
        Err(VaultError::InvalidVersion(0))
    ));

    assert_eq!(
        vault.delete_secret_at(&id, &key, "api_key", 600).unwrap(),
        5
    );
    assert!(matches!(
        vault.read_secret(&id, &key, "api_key").unwrap(),
        SecretRead::Deleted
    ));
    assert!(vault.list_secret_names(&id, &key).unwrap().is_empty());
    assert!(vault.get_secret(&id, &key, "api_key").unwrap().is_none());
    let trash = vault.trash_secrets(&id, &key).unwrap();
    assert_eq!(trash.len(), 1);
    assert_eq!(trash[0].name, "api_key");
    assert_eq!(trash[0].deleted_at, 600);
    assert!(matches!(
        vault.delete_secret_at(&id, &key, "api_key", 610),
        Err(VaultError::SecretAlreadyDeleted)
    ));
    assert!(matches!(
        vault
            .undo_secret_at(&id, &key, "api_key", None, 700)
            .unwrap(),
        UndoOutcome::RestoredDeleted { version: 5 }
    ));
    assert!(matches!(
        vault.read_secret(&id, &key, "api_key").unwrap(),
        SecretRead::Found(value) if &*value == b"v1"
    ));
    assert!(vault.trash_secrets(&id, &key).unwrap().is_empty());

    vault.delete_secret_at(&id, &key, "api_key", 800).unwrap();
    assert!(matches!(
        vault
            .undo_secret_at(&id, &key, "api_key", Some(2), 900)
            .unwrap(),
        UndoOutcome::RestoredVersion {
            restored_from: 2,
            new_version: 6,
            replaced_version: 5
        }
    ));
    assert!(matches!(
        vault.read_secret(&id, &key, "api_key").unwrap(),
        SecretRead::Found(value) if &*value == b"v2"
    ));
    vault.delete_secret_at(&id, &key, "api_key", 1000).unwrap();
    vault.delete_secret_forever(&id, &key, "api_key").unwrap();
    assert!(matches!(
        vault.read_secret(&id, &key, "api_key").unwrap(),
        SecretRead::Missing
    ));
    assert!(matches!(
        vault.history_secret(&id, &key, "api_key"),
        Err(VaultError::SecretNotFound)
    ));

    vault
        .set_secret_at(&id, &key, "many", b"start", false, 1000)
        .unwrap();
    for index in 1..=21 {
        let value = format!("value-{index}");
        vault
            .set_secret_at(&id, &key, "many", value.as_bytes(), true, 1000 + index)
            .unwrap();
    }
    let history = vault.history_secret(&id, &key, "many").unwrap();
    assert_eq!(history.current_version, 22);
    assert_eq!(history.versions.len(), 20);
    assert_eq!(history.versions.first(), Some(&(2, 1002)));
    assert_eq!(history.versions.last(), Some(&(21, 1021)));
    assert!(matches!(
        vault.read_secret(&id, &key, "many").unwrap(),
        SecretRead::Found(value) if &*value == b"value-21"
    ));
}

#[test]
fn purging_expires_versions_and_deleted_secrets() {
    let (mut vault, id, key, _) = cheap_vault();
    vault
        .set_secret_at(&id, &key, "api_key", b"v1", false, 1000)
        .unwrap();
    vault
        .set_secret_at(&id, &key, "api_key", b"v2", true, 1000)
        .unwrap();
    vault
        .set_secret_at(&id, &key, "api_key", b"v3", true, 2000)
        .unwrap();
    assert!(!vault.purge_expired(1000 + RETENTION_SECS - 1));
    assert_eq!(
        vault.history_secret(&id, &key, "api_key").unwrap().versions,
        vec![(1, 1000), (2, 2000)]
    );
    assert!(vault.purge_expired(1000 + RETENTION_SECS));
    assert_eq!(
        vault.history_secret(&id, &key, "api_key").unwrap().versions,
        vec![(2, 2000)]
    );
    vault.delete_secret_at(&id, &key, "api_key", 5000).unwrap();
    assert!(vault.purge_expired(5000 + RETENTION_SECS - 1));
    let history = vault.history_secret(&id, &key, "api_key").unwrap();
    assert_eq!(history.current_version, 3);
    assert_eq!(history.deleted_at, Some(5000));
    assert!(history.versions.is_empty());
    assert!(!vault.purge_expired(5000 + RETENTION_SECS - 1));
    assert!(vault.purge_expired(5000 + RETENTION_SECS));
    assert!(matches!(
        vault.read_secret(&id, &key, "api_key").unwrap(),
        SecretRead::Missing
    ));
    assert!(matches!(
        vault.history_secret(&id, &key, "api_key"),
        Err(VaultError::SecretNotFound)
    ));
}

#[test]
fn moving_values_between_versions_records_and_times_is_rejected() {
    let (mut vault, id, key, _) = cheap_vault();
    let vault_key = vault
        .unlock_vault_key("test password", KdfParams::CHEAP)
        .unwrap();
    for (index, value) in ["v1", "v2", "v3"].iter().enumerate() {
        vault
            .set_secret_at(
                &id,
                &key,
                "api_key",
                value.as_bytes(),
                index > 0,
                100 * (index as u64 + 1),
            )
            .unwrap();
    }
    let project_index = vault
        .projects
        .iter()
        .position(|project| project.id == id)
        .unwrap();
    let secret = vault.projects[project_index].secrets[0].clone();
    assert_eq!(secret.versions.len(), 2);
    assert!(vault.decrypt_secret_value(&key, &id, &secret).is_ok());
    assert!(
        vault
            .decrypt_version_value(&key, &id, &secret.id, &secret.versions[0])
            .is_ok()
    );
    assert!(
        vault
            .decrypt_version_value(&key, &id, &secret.id, &secret.versions[1])
            .is_ok()
    );

    let mut altered = secret.clone();
    altered.encrypted_value = secret.versions[0].encrypted_value.clone();
    assert!(vault.decrypt_secret_value(&key, &id, &altered).is_err());

    let mut altered = secret.clone();
    altered.versions[0].encrypted_value = secret.encrypted_value.clone();
    assert!(
        vault
            .decrypt_version_value(&key, &id, &altered.id, &altered.versions[0])
            .is_err()
    );

    let mut altered = secret.clone();
    altered.versions[0].encrypted_value = secret.versions[1].encrypted_value.clone();
    assert!(
        vault
            .decrypt_version_value(&key, &id, &altered.id, &altered.versions[0])
            .is_err()
    );

    let mut altered = secret.clone();
    altered.versions[0].replaced_at += 1;
    assert!(
        vault
            .decrypt_version_value(&key, &id, &altered.id, &altered.versions[0])
            .is_err()
    );

    let mut altered = secret.clone();
    altered.versions[1].number = 99;
    assert!(
        vault
            .decrypt_version_value(&key, &id, &altered.id, &altered.versions[1])
            .is_err()
    );

    let mut altered = secret.clone();
    altered.current_version += 1;
    assert!(vault.decrypt_secret_value(&key, &id, &altered).is_err());

    let mut altered = secret.clone();
    altered.deleted_at = Some(1);
    assert!(vault.decrypt_secret_value(&key, &id, &altered).is_err());

    let mut altered = secret.clone();
    altered.id = crypto::random_bytes::<16>();
    assert!(vault.decrypt_secret_value(&key, &id, &altered).is_err());
    assert!(
        vault
            .decrypt_version_value(&key, &id, &altered.id, &altered.versions[0])
            .is_err()
    );

    let web = vault.add_project(&vault_key, "web").unwrap();
    let mut moved = secret.clone();
    moved.versions[0].encrypted_value = secret.versions[0].encrypted_value.clone();
    assert!(
        vault
            .decrypt_secret_value(&web.key, &web.id, &moved)
            .is_err()
    );
    assert!(
        vault
            .decrypt_version_value(&web.key, &web.id, &moved.id, &moved.versions[0])
            .is_err()
    );
}

#[test]
fn setting_the_same_value_keeps_versions_and_restores_deleted_secrets() {
    let (mut vault, id, key, _) = cheap_vault();
    vault
        .set_secret_at(&id, &key, "api_key", b"same", false, 1000)
        .unwrap();
    assert!(matches!(
        vault
            .set_secret_at(&id, &key, "api_key", b"same", true, 2000)
            .unwrap(),
        SetOutcome::Unchanged
    ));
    assert!(matches!(
        vault
            .set_secret_at(&id, &key, "api_key", b"same", false, 2000)
            .unwrap(),
        SetOutcome::Unchanged
    ));
    assert!(matches!(
        vault.set_secret_at(&id, &key, "api_key", b"different", false, 2000),
        Err(VaultError::SecretExists)
    ));
    let history = vault.history_secret(&id, &key, "api_key").unwrap();
    assert_eq!(history.current_version, 1);
    assert!(history.versions.is_empty());
    assert_eq!(history.deleted_at, None);

    vault.delete_secret_at(&id, &key, "api_key", 3000).unwrap();
    assert!(matches!(
        vault
            .set_secret_at(&id, &key, "api_key", b"same", false, 4000)
            .unwrap(),
        SetOutcome::ReplacedDeleted {
            old_version: 1,
            new_version: 2
        }
    ));
    assert!(matches!(
        vault.read_secret(&id, &key, "api_key").unwrap(),
        SecretRead::Found(value) if &*value == b"same"
    ));
}
