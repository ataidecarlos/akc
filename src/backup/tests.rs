use super::*;
use crate::recovery::RecoveryCode;

fn vault_bytes() -> (Vec<u8>, [u8; 16]) {
    let code = RecoveryCode::generate();
    let created =
        Vault::create_default("test password here", &code, crypto::KdfParams::CHEAP).unwrap();
    let id = created.vault.vault_id;
    (created.vault.to_bytes().unwrap(), id)
}

fn fake_header(id: &[u8; 16]) -> Vec<u8> {
    let mut bytes = Vec::from(&crate::format::VAULT_MAGIC[..]);
    bytes.extend_from_slice(id);
    bytes.extend_from_slice(&[0u8; 64]);
    bytes
}

#[test]
fn date_strings_are_utc_and_stable() {
    assert_eq!(date_string(0), "1970-01-01");
    assert_eq!(datetime_string(86_400 + 3_661), "1970-01-02-010101");
    assert_eq!(date_string(1_767_225_600), "2026-01-01");
}

#[test]
fn prune_local_by_name_keeps_newest_seven_and_three() {
    let dir = tempfile::tempdir().unwrap();
    let backups = dir.path().join(BACKUP_DIR);
    fs::create_dir_all(&backups).unwrap();
    let id = [7u8; 16];
    let bytes = fake_header(&id);
    for day in 1..=10 {
        let name = format!("vault-2026-01-{day:02}{EXT}");
        fs::write(backups.join(name), &bytes).unwrap();
    }
    for hour in 0..6 {
        let name = format!("before-restore-2026-01-01-0{hour}0000{EXT}");
        fs::write(backups.join(name), &bytes).unwrap();
    }
    fs::write(backups.join("foreign.akcbak"), &bytes).unwrap();
    fs::write(
        backups.join("vault-2026-01-11.akcbak"),
        fake_header(&[9u8; 16]),
    )
    .unwrap();
    prune_local(dir.path());
    let names: Vec<String> = fs::read_dir(&backups)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    for day in 5..=11 {
        assert!(
            names.contains(&format!("vault-2026-01-{day:02}{EXT}")),
            "{names:?}"
        );
    }
    for day in 1..=4 {
        assert!(
            !names.contains(&format!("vault-2026-01-{day:02}{EXT}")),
            "{names:?}"
        );
    }
    assert!(names.contains(&format!("before-restore-2026-01-01-030000{EXT}")));
    assert!(!names.contains(&format!("before-restore-2026-01-01-020000{EXT}")));
    assert!(names.iter().any(|name| name == "foreign.akcbak"));
}

#[test]
fn prune_chosen_keeps_newest_thirty_and_leaves_foreign_files() {
    let dir = tempfile::tempdir().unwrap();
    let id = [5u8; 16];
    let id8 = hex(&id[..4]);
    let bytes = fake_header(&id);
    for day in 1..=35 {
        let name = format!("akc-{id8}-2026-01-{day:02}{EXT}");
        fs::write(dir.path().join(name), &bytes).unwrap();
    }
    let other = format!("akc-{id8}-2025-12-31{EXT}");
    fs::write(dir.path().join(&other), fake_header(&[6u8; 16])).unwrap();
    fs::write(dir.path().join(format!("akc-{id8}-note.txt")), &bytes).unwrap();
    prune_chosen(dir.path(), &id8, &id);
    let names: Vec<String> = fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        names
            .iter()
            .filter(|n| n.starts_with(&format!("akc-{id8}-2026-")))
            .count(),
        30
    );
    assert!(names.contains(&other));
    assert!(names.contains(&format!("akc-{id8}-note.txt")));
    assert!(!names.contains(&format!("akc-{id8}-2026-01-01{EXT}")));
    assert!(names.contains(&format!("akc-{id8}-2026-01-35{EXT}")));
}

#[test]
fn sensitive_cleanup_replaces_local_names_and_keeps_other_before_restore() {
    let dir = tempfile::tempdir().unwrap();
    let (bytes, _id) = vault_bytes();
    let vault_path = dir.path().join("vault.bin");
    fs::write(&vault_path, &bytes).unwrap();
    let backups = backups_dir(dir.path());
    fs::create_dir_all(&backups).unwrap();
    let old = backups.join(format!("vault-2025-12-30{EXT}"));
    fs::write(&old, &bytes).unwrap();
    let old_other = backups.join(format!("vault-2025-12-29{EXT}"));
    fs::write(&old_other, fake_header(&[3u8; 16])).unwrap();
    let before_ours = backups.join(format!("before-restore-2025-12-30-010101{EXT}"));
    fs::write(&before_ours, &bytes).unwrap();
    let before_other = backups.join(format!("before-restore-2025-12-29-010101{EXT}"));
    fs::write(&before_other, fake_header(&[3u8; 16])).unwrap();
    let now = 1_767_225_600;
    let path = run_sensitive_cleanup(dir.path(), &vault_path, now).unwrap();
    assert_eq!(
        path,
        backups.join(format!("vault-{}{EXT}", date_string(now)))
    );
    assert!(!old.exists());
    assert!(!old_other.exists());
    assert!(!before_ours.exists());
    assert!(before_other.exists());
    assert_eq!(fs::read(&path).unwrap(), bytes);
}

#[test]
fn unreadable_settings_treat_mark_as_set() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join(SETTINGS_FILE), b"garbage\n").unwrap();
    let loaded = load_settings_checked(dir.path());
    assert!(loaded.unreadable);
    assert!(loaded.settings.cleanup_pending);
}

#[test]
fn daily_before_save_replaces_other_vault_and_is_fast_for_same_header() {
    let dir = tempfile::tempdir().unwrap();
    let (bytes, id) = vault_bytes();
    let other = vault_bytes();
    let vault_path = dir.path().join("vault.bin");
    fs::write(&vault_path, &bytes).unwrap();
    let backups = backups_dir(dir.path());
    fs::create_dir_all(&backups).unwrap();
    let now = 1_767_225_600;
    let today = backups.join(format!("vault-{}{EXT}", date_string(now)));
    fs::write(&today, &other.0).unwrap();
    assert!(daily_before_save(dir.path(), &vault_path, now).unwrap());
    assert_eq!(vault_id_from_file(&today), Some(id));
    fs::write(&today, &bytes).unwrap();
    assert!(!daily_before_save(dir.path(), &vault_path, now).unwrap());
}

#[test]
fn daily_before_save_keeps_other_vault_copy_when_source_is_damaged() {
    let dir = tempfile::tempdir().unwrap();
    let (bytes, id) = vault_bytes();
    let other = vault_bytes();
    let vault_path = dir.path().join("vault.bin");
    fs::write(&vault_path, &bytes[..24]).unwrap();
    let dir2 = tempfile::tempdir().unwrap();
    let backups = backups_dir(dir2.path());
    fs::create_dir_all(&backups).unwrap();
    let now = 1_767_225_600;
    let today = backups.join(format!("vault-{}{EXT}", date_string(now)));
    fs::write(&today, &other.0).unwrap();
    let err = daily_before_save(dir2.path(), &vault_path, now).unwrap_err();
    assert!(err.contains("older backup was kept"), "{err}");
    assert_eq!(fs::read(&today).unwrap(), other.0);
    let _ = id;
}

#[test]
fn daily_fast_path_reads_only_a_24_byte_header() {
    let dir = tempfile::tempdir().unwrap();
    let (bytes, id) = vault_bytes();
    let vault_path = dir.path().join("vault.bin");
    fs::write(&vault_path, &bytes).unwrap();
    let backups = backups_dir(dir.path());
    fs::create_dir_all(&backups).unwrap();
    let now = 1_767_225_600;
    let today = backups.join(format!("vault-{}{EXT}", date_string(now)));
    let mut header_only = Vec::from(&crate::format::VAULT_MAGIC[..]);
    header_only.extend_from_slice(&id);
    fs::write(&today, &header_only).unwrap();
    assert!(!daily_before_save(dir.path(), &vault_path, now).unwrap());
    assert_eq!(fs::read(&today).unwrap(), header_only);
    assert!(Vault::from_bytes(&fs::read(&today).unwrap()).is_err());
}

#[test]
fn chosen_write_and_scan_use_24_byte_headers() {
    let dir = tempfile::tempdir().unwrap();
    let (bytes, id) = vault_bytes();
    let folder = dir.path();
    let now = 1_767_225_600;
    let _ = id;
    let path = chosen_write_bytes(folder, &bytes, &id, now, true, false)
        .unwrap()
        .unwrap();
    assert_eq!(vault_id_from_file(&path), Some(id));
    let newest = scan_chosen(folder, &id).unwrap().unwrap();
    assert_eq!(newest.path, path);
    fs::write(folder.join("keep.me"), b"foreign").unwrap();
    assert!(
        chosen_write_bytes(folder, &bytes, &id, now, false, false)
            .unwrap()
            .is_none()
    );
    assert!(folder.join("keep.me").exists());
}
