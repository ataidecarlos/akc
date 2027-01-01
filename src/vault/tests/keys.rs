use super::*;

#[test]
fn recover_makes_new_vault_key_and_old_credentials_fail() {
    let (mut vault, id, key, old_code) = cheap_vault();
    vault
        .set_secret(&id, &key, "api_key", b"fake-value-keep", false)
        .unwrap();
    let old_vault_key = vault
        .unlock_vault_key("test password", KdfParams::CHEAP)
        .unwrap();
    let new_code = RecoveryCode::generate();
    vault
        .recover(&old_code, "new password here", KdfParams::CHEAP, &new_code)
        .unwrap();
    assert!(matches!(
        vault.unlock_vault_key("test password", KdfParams::CHEAP),
        Err(VaultError::WrongPassword)
    ));
    assert!(matches!(
        vault.unlock_vault_key_recovery(&old_code),
        Err(VaultError::WrongRecoveryCode)
    ));
    let new_vault_key = vault
        .unlock_vault_key("new password here", KdfParams::CHEAP)
        .unwrap();
    assert_ne!(&old_vault_key[..], &new_vault_key[..]);
    assert!(vault.unlock_vault_key_recovery(&new_code).is_ok());
    let opened = vault
        .open_project(&new_vault_key, "default")
        .unwrap()
        .unwrap();
    assert_eq!(
        &*vault
            .get_secret(&opened.id, &opened.key, "api_key")
            .unwrap()
            .unwrap(),
        b"fake-value-keep"
    );
}

#[test]
fn routine_relock_keeps_recovery_key_vault_key_and_grants() {
    let (mut vault, id, key, recovery) = cheap_vault();
    let vault_key = vault
        .unlock_vault_key("test password", KdfParams::CHEAP)
        .unwrap();
    vault
        .set_secret_at(&id, &key, "api_key", b"fake-value", false, 100)
        .unwrap();
    add_test_grant(&mut vault, &vault_key, "agent", "default", false, None);
    let recovery_wrap = vault.encrypted_vault_key_recovery.clone();
    let recovery_salt = vault.recovery_salt;
    let (new_salt, prepared) =
        Vault::prepare_new_password("new routine password", KdfParams::CHEAP).unwrap();
    vault
        .relock_password(&vault_key, new_salt, &prepared)
        .unwrap();
    assert!(matches!(
        vault.unlock_vault_key("test password", KdfParams::CHEAP),
        Err(VaultError::WrongPassword)
    ));
    let new_key = vault
        .unlock_vault_key("new routine password", KdfParams::CHEAP)
        .unwrap();
    assert_eq!(*new_key, *vault_key);
    let recovered_key = vault.unlock_vault_key_recovery(&recovery).unwrap();
    assert_eq!(*recovered_key, *vault_key);
    assert_eq!(vault.encrypted_vault_key_recovery, recovery_wrap);
    assert_eq!(vault.recovery_salt, recovery_salt);
    assert_eq!(vault.list_grants(&vault_key).grants.len(), 1);
    assert_eq!(
        &*vault.get_secret(&id, &key, "api_key").unwrap().unwrap(),
        b"fake-value"
    );
}

#[test]
fn stolen_password_replaces_everything_and_old_copy_still_opens_old_password() {
    let (mut vault, id, key, old_recovery) = cheap_vault();
    let vault_key = vault
        .unlock_vault_key("test password", KdfParams::CHEAP)
        .unwrap();
    vault
        .set_secret_at(&id, &key, "live", b"v1", false, 100)
        .unwrap();
    vault
        .set_secret_at(&id, &key, "live", b"v2", true, 200)
        .unwrap();
    vault
        .set_secret_at(&id, &key, "gone", b"gone-v", false, 100)
        .unwrap();
    vault.delete_secret_at(&id, &key, "gone", 300).unwrap();
    let healthy = add_test_grant(&mut vault, &vault_key, "agent", "default", false, None);
    let damaged = add_test_grant(&mut vault, &vault_key, "damaged", "default", false, None);
    let index = vault
        .grants
        .iter()
        .position(|record| record.id == damaged.id)
        .unwrap();
    vault.grants[index].owner_copy[0] ^= 1;
    let old_bytes = vault.to_bytes().unwrap();
    let new_recovery = RecoveryCode::generate();
    let (new_salt, new_prepared) =
        Vault::prepare_new_password("new stolen password", KdfParams::CHEAP).unwrap();
    let stolen = vault
        .change_password_stolen(&vault_key, new_salt, &new_prepared, &new_recovery)
        .unwrap();
    assert_eq!(stolen.removed_ids.len(), 2);
    assert!(stolen.removed_ids.contains(&healthy.id));
    assert!(stolen.removed_ids.contains(&damaged.id));
    assert_eq!(stolen.removed_grants.len(), 1);
    assert_eq!(stolen.removed_grants[0].name, "agent");
    assert_eq!(stolen.removed_grants[0].project, "default");
    assert_eq!(stolen.damaged_grants, 1);
    assert_eq!(stolen.projects.len(), 1);
    assert_eq!(
        stolen.projects[0].secret_names,
        vec!["gone (deleted)".to_owned(), "live".to_owned()]
    );
    assert_ne!(
        *stolen.projects[0].old_project_key,
        *stolen.projects[0].new_project_key
    );
    assert!(vault.grants.is_empty());
    assert!(matches!(
        vault.unlock_vault_key("test password", KdfParams::CHEAP),
        Err(VaultError::WrongPassword)
    ));
    let new_vault_key = vault
        .unlock_vault_key("new stolen password", KdfParams::CHEAP)
        .unwrap();
    assert_ne!(*vault_key, *new_vault_key);
    assert!(matches!(
        vault.unlock_vault_key_recovery(&old_recovery),
        Err(VaultError::WrongRecoveryCode)
    ));
    assert_eq!(
        *vault.unlock_vault_key_recovery(&new_recovery).unwrap(),
        *new_vault_key
    );
    assert!(matches!(
        vault.open_grant_box(&healthy),
        Err(VaultError::GrantUnknown)
    ));
    let opened = vault
        .open_project(&new_vault_key, "default")
        .unwrap()
        .unwrap();
    assert_eq!(opened.id, id);
    assert_eq!(*opened.key, *stolen.projects[0].new_project_key);
    assert_eq!(
        &*vault.get_secret(&id, &opened.key, "live").unwrap().unwrap(),
        b"v2"
    );
    assert!(matches!(
        vault.read_secret(&id, &opened.key, "gone").unwrap(),
        SecretRead::Deleted
    ));
    let history = vault.history_secret(&id, &opened.key, "live").unwrap();
    assert_eq!(history.current_version, 2);
    assert_eq!(history.versions, vec![(1, 200)]);
    assert!(matches!(
        vault
            .undo_secret_at(&id, &opened.key, "live", Some(1), 400)
            .unwrap(),
        UndoOutcome::RestoredVersion {
            restored_from: 1,
            new_version: 3,
            replaced_version: 2
        }
    ));
    assert!(matches!(
        vault.read_secret(&id, &opened.key, "live").unwrap(),
        SecretRead::Found(value) if &*value == b"v1"
    ));
    let project = vault
        .projects
        .iter()
        .find(|project| project.id == id)
        .unwrap();
    let live = project
        .secrets
        .iter()
        .find(|secret| {
            vault
                .decrypt_secret_name(&opened.key, &id, secret)
                .ok()
                .as_deref()
                == Some("live")
        })
        .unwrap();
    assert!(vault.decrypt_secret_name(&key, &id, live).is_err());
    assert!(vault.decrypt_secret_value(&key, &id, live).is_err());
    assert!(vault.decrypt_project_name(&key, project).is_err());

    let old_copy = Vault::from_bytes(&old_bytes).unwrap();
    assert!(
        old_copy
            .unlock_vault_key("test password", KdfParams::CHEAP)
            .is_ok()
    );
    assert!(matches!(
        old_copy.unlock_vault_key("new stolen password", KdfParams::CHEAP),
        Err(VaultError::WrongPassword)
    ));
    let reloaded = Vault::from_bytes(&vault.to_bytes().unwrap()).unwrap();
    assert!(
        reloaded
            .unlock_vault_key("new stolen password", KdfParams::CHEAP)
            .is_ok()
    );
}
