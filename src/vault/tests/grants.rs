use super::*;

#[test]
fn grant_box_and_owner_copy_bind_ids_fields_and_detect_disagreement() {
    let (mut vault, default_id, default_key, _) = cheap_vault();
    let vault_key = vault
        .unlock_vault_key("test password", KdfParams::CHEAP)
        .unwrap();
    vault.add_project(&vault_key, "web").unwrap();
    let credentials = add_test_grant(
        &mut vault,
        &vault_key,
        "agent-1",
        "default",
        true,
        Some(999),
    );
    let record = &vault.grants[0];
    assert_eq!(record.id, credentials.id);
    assert_eq!(record.project_id, default_id);
    let box_key = derive_grant_box_key(&credentials.key).unwrap();
    let box_ad = grant_ad(
        &vault.vault_id,
        &default_id,
        &credentials.id,
        crate::format::FIELD_GRANT_BOX,
    );
    assert!(
        crypto::decrypt(&box_key, &record.grant_box, &box_ad).is_ok(),
        "grant box did not open with its ids"
    );
    let owner_ad = grant_ad(
        &vault.vault_id,
        &default_id,
        &credentials.id,
        crate::format::FIELD_GRANT_OWNER,
    );
    assert!(crypto::decrypt(&vault_key, &record.owner_copy, &owner_ad).is_ok());

    let mut other_vault = vault.vault_id;
    other_vault[0] ^= 1;
    let mut other_project = default_id;
    other_project[0] ^= 1;
    let mut other_grant = credentials.id;
    other_grant[0] ^= 1;
    let wrong_box_ads = [
        grant_ad(
            &other_vault,
            &default_id,
            &credentials.id,
            crate::format::FIELD_GRANT_BOX,
        ),
        grant_ad(
            &vault.vault_id,
            &other_project,
            &credentials.id,
            crate::format::FIELD_GRANT_BOX,
        ),
        grant_ad(
            &vault.vault_id,
            &default_id,
            &other_grant,
            crate::format::FIELD_GRANT_BOX,
        ),
        grant_ad(
            &vault.vault_id,
            &default_id,
            &credentials.id,
            crate::format::FIELD_GRANT_OWNER,
        ),
    ];
    for ad in &wrong_box_ads {
        assert!(crypto::decrypt(&box_key, &record.grant_box, ad).is_err());
    }
    let wrong_owner_ads = [
        grant_ad(
            &other_vault,
            &default_id,
            &credentials.id,
            crate::format::FIELD_GRANT_OWNER,
        ),
        grant_ad(
            &vault.vault_id,
            &other_project,
            &credentials.id,
            crate::format::FIELD_GRANT_OWNER,
        ),
        grant_ad(
            &vault.vault_id,
            &default_id,
            &other_grant,
            crate::format::FIELD_GRANT_OWNER,
        ),
        grant_ad(
            &vault.vault_id,
            &default_id,
            &credentials.id,
            crate::format::FIELD_GRANT_BOX,
        ),
    ];
    for ad in &wrong_owner_ads {
        assert!(crypto::decrypt(&vault_key, &record.owner_copy, ad).is_err());
    }
    // The grant box uses the v2 format prefix, not the v1 prefix.
    let v2_prefix_ad = [
        crate::format::VAULT_AD_PREFIX,
        &box_ad[crate::format::GRANT_AD_PREFIX.len()..],
    ]
    .concat();
    assert!(crypto::decrypt(&box_key, &record.grant_box, &v2_prefix_ad).is_err());

    let opened = vault.open_grant_box(&credentials).unwrap();
    assert_eq!(opened.project_id, default_id);
    assert_eq!(opened.details.project_name, "default");
    assert_eq!(opened.details.grant_name, "agent-1");
    assert!(opened.details.write);
    assert_eq!(opened.details.expires_at, Some(999));
    assert_eq!(&*opened.details.project_key, &*default_key);

    let good_box = vault.grants[0].grant_box.clone();
    for kind in 0..3 {
        let mut details = vault.open_grant_box(&credentials).unwrap().details;
        match kind {
            0 => details.expires_at = Some(1000),
            1 => details.write = !details.write,
            _ => details.grant_name = "other-name".into(),
        }
        let altered = encrypt(
            &box_key,
            &grant_codec::encode_details(&details).unwrap(),
            &box_ad,
        )
        .unwrap();
        vault.grants[0].grant_box = altered;
        let listing = vault.list_grants(&vault_key);
        assert!(listing.grants.is_empty());
        assert_eq!(listing.damaged, 1);
        vault.grants[0].grant_box = good_box.clone();
    }

    let good_owner = vault.grants[0].owner_copy.clone();
    vault.grants[0].owner_copy[0] ^= 1;
    let listing = vault.list_grants(&vault_key);
    assert!(listing.grants.is_empty());
    assert_eq!(listing.damaged, 1);
    vault.grants[0].owner_copy = good_owner;
    let mut tampered_box = vault.grants[0].grant_box.clone();
    tampered_box[0] ^= 1;
    vault.grants[0].grant_box = tampered_box;
    assert!(matches!(
        vault.open_grant_box(&credentials),
        Err(VaultError::GrantDamaged)
    ));
    let listing = vault.list_grants(&vault_key);
    assert!(listing.grants.is_empty());
    assert_eq!(listing.damaged, 1);
}

#[test]
fn revoke_rekeys_project_removes_target_and_leaves_other_grants_working() {
    let (mut vault, default_id, old_default_key, _) = cheap_vault();
    vault
        .set_secret(
            &default_id,
            &old_default_key,
            "api_key",
            b"fake-value",
            false,
        )
        .unwrap();
    let vault_key = vault
        .unlock_vault_key("test password", KdfParams::CHEAP)
        .unwrap();
    let web = vault.add_project(&vault_key, "web").unwrap();
    vault
        .set_secret(&web.id, &web.key, "web_secret", b"fake-web-value", false)
        .unwrap();
    let target = add_test_grant(
        &mut vault,
        &vault_key,
        "target",
        "default",
        false,
        Some(500),
    );
    let other = add_test_grant(&mut vault, &vault_key, "other", "default", false, None);
    let web_grant = add_test_grant(&mut vault, &vault_key, "web-grant", "web", false, None);
    let old_target_opened = vault.open_grant_box(&target).unwrap();
    assert_eq!(&*old_target_opened.details.project_key, &*old_default_key);
    let web_key_before = web.key.clone();

    let revoked = vault.revoke_grant(&vault_key, "target").unwrap();
    assert_eq!(revoked.secret_names, vec!["api_key".to_owned()]);
    assert_eq!(*revoked.old_project_key, *old_default_key);
    assert_ne!(*revoked.old_project_key, *revoked.new_project_key);
    let bytes = vault.to_bytes().unwrap();
    let new_vault = Vault::from_bytes(&bytes).unwrap();

    assert!(matches!(
        new_vault.open_grant_box(&target),
        Err(VaultError::GrantUnknown)
    ));
    let forged = GrantCredentials {
        id: other.id,
        key: Zeroizing::new(*target.key),
    };
    assert!(matches!(
        new_vault.open_grant_box(&forged),
        Err(VaultError::GrantDamaged)
    ));
    let default_project = new_vault
        .projects
        .iter()
        .find(|project| project.id == default_id)
        .unwrap();
    assert!(
        new_vault
            .decrypt_project_name(&old_default_key, default_project)
            .is_err()
    );
    assert!(
        new_vault
            .decrypt_secret_value(&old_default_key, &default_id, &default_project.secrets[0])
            .is_err()
    );
    let other_opened = new_vault.open_grant_box(&other).unwrap();
    assert_eq!(*other_opened.details.project_key, *revoked.new_project_key);
    assert_eq!(
        &*new_vault
            .get_secret(
                &other_opened.project_id,
                &other_opened.details.project_key,
                "api_key"
            )
            .unwrap()
            .unwrap(),
        b"fake-value"
    );
    let web_opened = new_vault.open_grant_box(&web_grant).unwrap();
    assert_eq!(web_opened.project_id, web.id);
    assert_eq!(&*web_opened.details.project_key, &*web_key_before);
    assert_eq!(
        &*new_vault
            .get_secret(&web.id, &web_opened.details.project_key, "web_secret")
            .unwrap()
            .unwrap(),
        b"fake-web-value"
    );
    let names: Vec<String> = new_vault
        .list_grants(&vault_key)
        .grants
        .into_iter()
        .map(|row| row.name)
        .collect();
    assert_eq!(names, vec!["other".to_owned(), "web-grant".to_owned()]);
}

#[test]
fn recover_reencrypts_owner_copies_and_keeps_grants_working() {
    let (mut vault, default_id, default_key, old_code) = cheap_vault();
    vault
        .set_secret(&default_id, &default_key, "api_key", b"fake-value", false)
        .unwrap();
    let old_vault_key = vault
        .unlock_vault_key("test password", KdfParams::CHEAP)
        .unwrap();
    let credentials = add_test_grant(&mut vault, &old_vault_key, "agent", "default", false, None);
    let old_box = vault.grants[0].grant_box.clone();
    let new_code = RecoveryCode::generate();
    vault
        .recover(&old_code, "new password here", KdfParams::CHEAP, &new_code)
        .unwrap();
    let new_vault_key = vault
        .unlock_vault_key("new password here", KdfParams::CHEAP)
        .unwrap();
    assert_ne!(&old_vault_key[..], &new_vault_key[..]);
    let old_scan = vault.scan_grants(&old_vault_key);
    assert!(old_scan.healthy.is_empty());
    assert_eq!(old_scan.damaged.len(), 1);
    let owners = vault.scan_grants(&new_vault_key).healthy;
    assert_eq!(owners.len(), 1);
    assert_eq!(&*owners[0].grant_key, &*credentials.key);
    let opened = vault.open_grant_box(&credentials).unwrap();
    assert_eq!(&*opened.details.project_key, &*default_key);
    assert_eq!(
        &*vault
            .get_secret(&default_id, &opened.details.project_key, "api_key")
            .unwrap()
            .unwrap(),
        b"fake-value"
    );
    assert_eq!(vault.grants[0].grant_box, old_box);
    let reloaded = Vault::from_bytes(&vault.to_bytes().unwrap()).unwrap();
    assert_eq!(
        reloaded
            .open_grant_box(&credentials)
            .unwrap()
            .details
            .project_key,
        opened.details.project_key
    );
}

#[test]
fn damaged_grants_do_not_block_listing_granting_or_healthy_revoke() {
    let (mut vault, default_id, default_key, _) = cheap_vault();
    vault
        .set_secret(&default_id, &default_key, "api_key", b"fake-value", false)
        .unwrap();
    let vault_key = vault
        .unlock_vault_key("test password", KdfParams::CHEAP)
        .unwrap();
    let web = vault.add_project(&vault_key, "web").unwrap();
    vault
        .set_secret(&web.id, &web.key, "web_secret", b"fake-web-value", false)
        .unwrap();
    let default_a = add_test_grant(&mut vault, &vault_key, "default-a", "default", false, None);
    let _default_b = add_test_grant(&mut vault, &vault_key, "default-b", "default", false, None);
    let web_a = add_test_grant(&mut vault, &vault_key, "web-a", "web", false, None);
    let damaged_default = add_test_grant(
        &mut vault,
        &vault_key,
        "damaged-default",
        "default",
        false,
        None,
    );
    let damaged_web = add_test_grant(&mut vault, &vault_key, "damaged-web", "web", false, None);
    let index = vault
        .grants
        .iter()
        .position(|record| record.id == damaged_default.id)
        .unwrap();
    vault.grants[index].owner_copy[0] ^= 1;
    let index = vault
        .grants
        .iter()
        .position(|record| record.id == damaged_web.id)
        .unwrap();
    vault.grants[index].grant_box[0] ^= 1;
    assert!(
        vault.open_grant_box(&damaged_default).is_ok(),
        "box should still open when only the owner copy is damaged"
    );

    let listing = vault.list_grants(&vault_key);
    assert_eq!(listing.damaged, 2);
    let names: Vec<&str> = listing.grants.iter().map(|row| row.name.as_str()).collect();
    assert_eq!(names, vec!["default-a", "default-b", "web-a"]);

    let web_new = add_test_grant(&mut vault, &vault_key, "web-new", "web", false, None);
    let listing = vault.list_grants(&vault_key);
    assert_eq!(listing.damaged, 2);
    assert!(listing.grants.iter().any(|row| row.name == "web-new"));

    let revoked = vault.revoke_grant(&vault_key, "default-a").unwrap();
    assert_eq!(*revoked.old_project_key, *default_key);
    assert_eq!(revoked.extra_removed_ids, vec![damaged_default.id]);
    assert!(!vault.grants.iter().any(|record| record.id == default_a.id));
    assert!(
        !vault
            .grants
            .iter()
            .any(|record| record.id == damaged_default.id)
    );
    assert!(
        vault
            .grants
            .iter()
            .any(|record| record.id == damaged_web.id)
    );
    let listing = vault.list_grants(&vault_key);
    assert_eq!(listing.damaged, 1);
    let opened = vault
        .scan_grants(&vault_key)
        .healthy
        .into_iter()
        .find(|owner| owner.details.grant_name == "default-b")
        .unwrap();
    assert_eq!(*opened.details.project_key, *revoked.new_project_key);
    assert_eq!(
        &*vault
            .get_secret(&default_id, &opened.details.project_key, "api_key")
            .unwrap()
            .unwrap(),
        b"fake-value"
    );
    assert!(matches!(
        vault.revoke_grant(&vault_key, "missing"),
        Err(VaultError::GrantUnknownDamaged)
    ));

    let web_old_key = web.key.clone();
    let damaged = vault.revoke_damaged(&vault_key).unwrap();
    assert_eq!(damaged.removed_ids, vec![damaged_web.id]);
    assert_eq!(damaged.projects.len(), 1);
    let web_rekey = &damaged.projects[0];
    assert_eq!(web_rekey.project_name, "web");
    assert_eq!(web_rekey.secret_names, vec!["web_secret".to_owned()]);
    assert_eq!(*web_rekey.old_project_key, *web_old_key);
    assert_ne!(*web_rekey.old_project_key, *web_rekey.new_project_key);
    for credentials in [&web_a, &web_new] {
        let opened = vault.open_grant_box(credentials).unwrap();
        assert_eq!(*opened.details.project_key, *web_rekey.new_project_key);
        assert_eq!(
            &*vault
                .get_secret(&web.id, &opened.details.project_key, "web_secret")
                .unwrap()
                .unwrap(),
            b"fake-web-value"
        );
    }
    let web_project = vault
        .projects
        .iter()
        .find(|project| project.id == web.id)
        .unwrap();
    assert!(
        vault
            .decrypt_secret_value(&web_old_key, &web.id, &web_project.secrets[0])
            .is_err()
    );
    assert_eq!(vault.list_grants(&vault_key).damaged, 0);
    assert!(matches!(
        vault.revoke_grant(&vault_key, "missing"),
        Err(VaultError::UnknownGrant)
    ));
    let again = vault.revoke_damaged(&vault_key).unwrap();
    assert!(again.removed_ids.is_empty());
    assert!(again.projects.is_empty());
    let reloaded = Vault::from_bytes(&vault.to_bytes().unwrap()).unwrap();
    assert_eq!(reloaded.list_grants(&vault_key).damaged, 0);
}

#[test]
fn recover_keeps_damaged_records_damaged_and_healthy_grants_working() {
    let (mut vault, default_id, default_key, old_code) = cheap_vault();
    vault
        .set_secret(&default_id, &default_key, "api_key", b"fake-value", false)
        .unwrap();
    let vault_key = vault
        .unlock_vault_key("test password", KdfParams::CHEAP)
        .unwrap();
    let healthy = add_test_grant(&mut vault, &vault_key, "healthy", "default", false, None);
    let damaged = add_test_grant(&mut vault, &vault_key, "damaged", "default", false, None);
    let index = vault
        .grants
        .iter()
        .position(|record| record.id == damaged.id)
        .unwrap();
    vault.grants[index].owner_copy[0] ^= 1;
    let damaged_owner = vault.grants[index].owner_copy.clone();
    let damaged_box = vault.grants[index].grant_box.clone();
    let new_code = RecoveryCode::generate();
    vault
        .recover(&old_code, "new password here", KdfParams::CHEAP, &new_code)
        .unwrap();
    let new_vault_key = vault
        .unlock_vault_key("new password here", KdfParams::CHEAP)
        .unwrap();
    let scan = vault.scan_grants(&new_vault_key);
    assert_eq!(scan.healthy.len(), 1);
    assert_eq!(scan.healthy[0].details.grant_name, "healthy");
    assert_eq!(scan.damaged.len(), 1);
    assert_eq!(scan.damaged[0].id, damaged.id);
    let index = vault
        .grants
        .iter()
        .position(|record| record.id == damaged.id)
        .unwrap();
    assert_eq!(vault.grants[index].owner_copy, damaged_owner);
    assert_eq!(vault.grants[index].grant_box, damaged_box);
    let opened = vault.open_grant_box(&healthy).unwrap();
    assert_eq!(*opened.details.project_key, *default_key);
    assert_eq!(
        &*vault
            .get_secret(&default_id, &opened.details.project_key, "api_key")
            .unwrap()
            .unwrap(),
        b"fake-value"
    );
}

#[test]
fn grant_pointing_to_missing_project_is_damaged_and_removed_by_revoke_damaged() {
    let (mut vault, _, _, _) = cheap_vault();
    let vault_key = vault
        .unlock_vault_key("test password", KdfParams::CHEAP)
        .unwrap();
    let temporary = vault.add_project(&vault_key, "temporary").unwrap();
    let credentials = add_test_grant(&mut vault, &vault_key, "orphan", "temporary", false, None);
    vault.projects.retain(|project| project.id != temporary.id);
    let listing = vault.list_grants(&vault_key);
    assert!(listing.grants.is_empty());
    assert_eq!(listing.damaged, 1);
    let damaged = vault.revoke_damaged(&vault_key).unwrap();
    assert_eq!(damaged.removed_ids, vec![credentials.id]);
    assert!(damaged.projects.is_empty());
    assert!(vault.grants.is_empty());
}

#[test]
fn revoke_reencrypts_old_versions_and_trash_and_marks_deleted_names() {
    let (mut vault, id, key, _) = cheap_vault();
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
    let vault_key = vault
        .unlock_vault_key("test password", KdfParams::CHEAP)
        .unwrap();
    add_test_grant(&mut vault, &vault_key, "target", "default", false, None);
    add_test_grant(&mut vault, &vault_key, "other", "default", false, None);
    let revoked = vault.revoke_grant(&vault_key, "target").unwrap();
    assert_eq!(
        revoked.secret_names,
        vec!["gone (deleted)".to_owned(), "live".to_owned()]
    );
    let other = vault
        .scan_grants(&vault_key)
        .healthy
        .into_iter()
        .next()
        .unwrap();
    assert!(matches!(
        vault
            .read_secret(&id, &other.details.project_key, "gone")
            .unwrap(),
        SecretRead::Deleted
    ));
    assert_eq!(
        &*vault
            .get_secret(&id, &other.details.project_key, "live")
            .unwrap()
            .unwrap(),
        b"v2"
    );
    assert!(matches!(
        vault
            .undo_secret_at(&id, &other.details.project_key, "live", Some(1), 400)
            .unwrap(),
        UndoOutcome::RestoredVersion {
            restored_from: 1,
            new_version: 3,
            replaced_version: 2
        }
    ));
    assert!(matches!(
        vault
            .read_secret(&id, &other.details.project_key, "live")
            .unwrap(),
        SecretRead::Found(value) if &*value == b"v1"
    ));
    assert!(matches!(
        vault
            .undo_secret_at(&id, &other.details.project_key, "gone", None, 500)
            .unwrap(),
        UndoOutcome::RestoredDeleted { version: 1 }
    ));
    assert!(matches!(
        vault
            .read_secret(&id, &other.details.project_key, "gone")
            .unwrap(),
        SecretRead::Found(value) if &*value == b"gone-v"
    ));
}
