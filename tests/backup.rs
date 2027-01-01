mod common;
use common::*;
use sha2::Digest;

#[test]
fn restore_works_on_an_empty_machine() {
    let env = TestEnv::empty();
    let source = tempfile::tempdir().unwrap();
    let backup = source.path().join("backup.akcbak");
    fs::write(&backup, &template_vault().bytes).unwrap();
    let mut session = PtySession::spawn(&env, &["restore", backup.to_str().unwrap()], None);
    assert!(session.wait_for("Vault password:", Duration::from_secs(10)));
    session.write_line(PASSWORD);
    assert!(
        session.wait_for("Type RESTORE to continue:", Duration::from_secs(30)),
        "{}",
        plain_output(&session.output_string())
    );
    let shown = plain_output(&session.output_string());
    assert!(shown.contains("No vault is present now"), "{shown}");
    session.write_line("RESTORE");
    let status = session.wait_exit(Duration::from_secs(30));
    assert!(status.is_some_and(|status| status.success()));
    let output = session.finish_output();
    assert!(output.contains("Restored the backup."), "{output}");
    assert_eq!(
        fs::read(env.path().join("vault.bin")).unwrap(),
        template_vault().bytes
    );
    assert!(!env.path().join("backups").exists());
    let status_out = env.run(&["status"]);
    assert!(status_out.status.success());
    assert!(
        String::from_utf8_lossy(&status_out.stdout).contains("No approved projects"),
        "{}",
        String::from_utf8_lossy(&status_out.stdout)
    );
}

#[test]
fn backup_local_chosen_delete_forever_and_restore_work() {
    let env = TestEnv::new();
    env.approve_in_terminal("default", PASSWORD);
    let chosen = tempfile::tempdir().unwrap();
    let set = env.run_with_input(&["set", "temp_secret"], Some(b"fake-temp-value-123"));
    assert!(set.status.success(), "{:?}", set.stderr);
    let backups = env.path().join("backups");
    let local_after_set: Vec<PathBuf> = fs::read_dir(&backups)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("vault-") && name.ends_with(".akcbak"))
        })
        .collect();
    assert_eq!(local_after_set.len(), 1, "{local_after_set:?}");
    assert_eq!(
        fs::read(&local_after_set[0]).unwrap(),
        template_vault().bytes
    );

    let chosen_arg = chosen.path().to_str().unwrap();
    // akc prints the resolved path; the temporary folder can be a link (macOS) or a short name
    // (Windows), so compare its unique last part.
    let folder_name = chosen.path().file_name().unwrap().to_str().unwrap();
    let to = env.run(&["backup", "--to", chosen_arg]);
    assert!(to.status.success(), "{:?}", to.stderr);
    let chosen_files: Vec<PathBuf> = fs::read_dir(chosen.path())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(chosen_files.len(), 1, "{chosen_files:?}");
    let chosen_file = chosen_files[0].clone();
    let chosen_name = chosen_file
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    assert!(chosen_name.starts_with("akc-") && chosen_name.ends_with(".akcbak"));
    let vault_with_secret = fs::read(env.path().join("vault.bin")).unwrap();
    assert_eq!(fs::read(&chosen_file).unwrap(), vault_with_secret);
    assert_ne!(vault_with_secret, template_vault().bytes);

    let info = env.run(&["backup"]);
    assert!(info.status.success(), "{:?}", info.stderr);
    let info_out = String::from_utf8_lossy(&info.stdout);
    assert!(info_out.contains("Local backups:"), "{info_out}");
    assert!(info_out.contains("Chosen folder:"), "{info_out}");
    assert!(info_out.contains("Newest chosen copy:"), "{info_out}");

    let (status, deleted) = run_password_pty(
        &env,
        &["delete", "temp_secret", "--forever"],
        None,
        PASSWORD,
    );
    assert!(status.success(), "{deleted}");
    assert!(deleted.contains("from the working vault"), "{deleted}");
    assert!(
        deleted.contains(folder_name) && deleted.contains("still hold the deleted secret"),
        "{deleted}"
    );
    let vault_after_delete = fs::read(env.path().join("vault.bin")).unwrap();
    assert_ne!(vault_after_delete, vault_with_secret);
    let local_files: Vec<PathBuf> = fs::read_dir(&backups)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("vault-"))
        })
        .collect();
    assert_eq!(local_files.len(), 1, "{local_files:?}");
    assert_eq!(fs::read(&local_files[0]).unwrap(), vault_after_delete);
    assert_eq!(fs::read(&chosen_file).unwrap(), vault_with_secret);

    let before_restore = env.run(&["restore", chosen_file.to_str().unwrap()]);
    assert!(!before_restore.status.success());
    assert!(
        String::from_utf8_lossy(&before_restore.stderr).contains("interactive terminal"),
        "{}",
        String::from_utf8_lossy(&before_restore.stderr)
    );
    assert_eq!(
        fs::read(env.path().join("vault.bin")).unwrap(),
        vault_after_delete
    );

    let mut session = PtySession::spawn(&env, &["restore", chosen_file.to_str().unwrap()], None);
    assert!(session.wait_for("Vault password:", Duration::from_secs(10)));
    session.write_line(PASSWORD);
    assert!(
        session.wait_for("Type RESTORE to continue:", Duration::from_secs(30)),
        "{}",
        plain_output(&session.output_string())
    );
    let before_confirm = plain_output(&session.output_string());
    assert!(before_confirm.contains("Projects: 2"), "{before_confirm}");
    assert!(
        before_confirm.contains("backups/before-restore-"),
        "{before_confirm}"
    );
    session.write_line("RESTORE");
    let status = session.wait_exit(Duration::from_secs(30));
    assert!(status.is_some_and(|status| status.success()));
    let output = session.finish_output();
    assert!(output.contains("Restored the backup."), "{output}");
    assert!(
        output.contains(
            "Grants revoked and passwords changed after this backup are back as they were then."
        ),
        "{output}"
    );
    assert_eq!(
        fs::read(env.path().join("vault.bin")).unwrap(),
        vault_with_secret
    );
    let before_restore_files: Vec<PathBuf> = fs::read_dir(&backups)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("before-restore-"))
        })
        .collect();
    assert_eq!(before_restore_files.len(), 1, "{before_restore_files:?}");
    assert_eq!(
        fs::read(&before_restore_files[0]).unwrap(),
        vault_after_delete
    );
    let status_out = env.run(&["status"]);
    assert!(status_out.status.success());
    assert!(
        String::from_utf8_lossy(&status_out.stdout).contains("No approved projects"),
        "{}",
        String::from_utf8_lossy(&status_out.stdout)
    );
}

#[test]
fn restore_rechecks_credentials_against_the_written_bytes() {
    let env = TestEnv::new();
    env.approve_in_terminal("default", PASSWORD);
    let source = tempfile::tempdir().unwrap();
    let backup = source.path().join("backup.akcbak");
    fs::write(&backup, &template_vault().bytes).unwrap();
    let before = fs::read(env.path().join("vault.bin")).unwrap();

    let mut session = PtySession::spawn(&env, &["restore", backup.to_str().unwrap()], None);
    assert!(session.wait_for("Vault password:", Duration::from_secs(10)));
    session.write_line(WRONG_PASSWORD);
    assert!(
        session.wait_for("wrong password", Duration::from_secs(30)),
        "{}",
        plain_output(&session.output_string())
    );
    let status = session.wait_exit(Duration::from_secs(20));
    assert!(status.is_some_and(|status| !status.success()));
    assert_eq!(fs::read(env.path().join("vault.bin")).unwrap(), before);
    assert!(
        !fs::read_dir(env.path().join("backups"))
            .map(|entries| entries.flatten().any(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with("before-restore-")
            }))
            .unwrap_or(false)
    );

    let other_password = "another horse battery staple 2026";
    let code = RecoveryCode::generate();
    let other = Vault::create_default(other_password, &code, KdfParams::PRODUCTION)
        .unwrap()
        .vault
        .to_bytes()
        .unwrap();
    let mut session = PtySession::spawn(&env, &["restore", backup.to_str().unwrap()], None);
    assert!(session.wait_for("Vault password:", Duration::from_secs(10)));
    session.write_line(PASSWORD);
    assert!(
        session.wait_for("Type RESTORE to continue:", Duration::from_secs(30)),
        "{}",
        plain_output(&session.output_string())
    );
    fs::write(&backup, &other).unwrap();
    session.write_line("RESTORE");
    let status = session.wait_exit(Duration::from_secs(30));
    let output = session.finish_output();
    assert!(status.is_some_and(|status| !status.success()), "{output}");
    assert!(
        output.contains("The backup file changed while you were deciding. Nothing was changed."),
        "{output}"
    );
    assert_eq!(fs::read(env.path().join("vault.bin")).unwrap(), before);
    assert!(
        !fs::read_dir(env.path().join("backups"))
            .map(|entries| entries.flatten().any(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with("before-restore-")
            }))
            .unwrap_or(false)
    );
}

#[test]
fn backup_success_does_not_reset_wrong_password_delay() {
    let env = TestEnv::new();
    assert!(env.run(&["status"]).status.success());
    let source = tempfile::tempdir().unwrap();
    let backup = source.path().join("backup.akcbak");
    fs::write(&backup, &template_vault().bytes).unwrap();
    let wrong = Request::CheckPassword {
        password: Zeroizing::new(WRONG_PASSWORD.as_bytes().to_vec()),
    };
    assert!(matches!(
        raw_exchange(&env, &wrong, Duration::from_secs(30)),
        Response::WrongPassword
    ));
    let check_backup = Request::CheckBackupPassword {
        source: backup.to_str().unwrap().to_owned(),
        password: Zeroizing::new(password::normalize(PASSWORD).as_bytes().to_vec()),
    };
    assert!(matches!(
        raw_exchange(&env, &check_backup, Duration::from_secs(30)),
        Response::BackupChecked { .. }
    ));
    assert!(matches!(
        raw_exchange(&env, &wrong, Duration::from_secs(30)),
        Response::WrongPassword
    ));
    let started = Instant::now();
    assert!(matches!(
        raw_exchange(&env, &wrong, Duration::from_secs(30)),
        Response::WrongPassword
    ));
    assert!(
        started.elapsed() >= Duration::from_millis(1500),
        "backup success reset the delay: {:?}",
        started.elapsed()
    );
}

#[test]
fn restore_missing_grant_key_files_are_named() {
    let env = TestEnv::new();
    env.approve_in_terminal("default", PASSWORD);
    create_grant_cli(&env, &["agent", "--project", "default"]);
    let source = tempfile::tempdir().unwrap();
    let backup = source.path().join("with-grant.akcbak");
    fs::write(&backup, fs::read(env.path().join("vault.bin")).unwrap()).unwrap();
    let (status, revoked) = run_password_pty(&env, &["revoke", "agent"], None, PASSWORD);
    assert!(status.success(), "{revoked}");
    assert!(!grant_file_path(&env, "agent").exists());
    let (status, restored) = restore_pty(&env, &backup, PASSWORD);
    assert!(status.success(), "{restored}");
    assert!(
        restored.contains(
            "A grant whose key file was deleted since then stays unusable. Revoke it and create it again."
        ),
        "{restored}"
    );
    assert!(restored.contains("agent"), "{restored}");

    let kept = TestEnv::new();
    kept.approve_in_terminal("default", PASSWORD);
    create_grant_cli(&kept, &["keeper", "--project", "default"]);
    let backup2 = source.path().join("with-key.akcbak");
    fs::write(&backup2, fs::read(kept.path().join("vault.bin")).unwrap()).unwrap();
    let (status, restored) = restore_pty(&kept, &backup2, PASSWORD);
    assert!(status.success(), "{restored}");
    assert!(
        !restored.contains("A grant whose key file was deleted"),
        "{restored}"
    );
}

#[test]
fn local_backup_names_are_replaced_and_pruned_after_restoring_another_vault() {
    let env = TestEnv::new();
    env.approve_in_terminal("default", PASSWORD);
    let backups = env.path().join("backups");
    fs::create_dir_all(&backups).unwrap();
    let today = akc::backup::date_string(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    );
    for day in 1..=8 {
        fs::write(
            backups.join(format!("vault-2026-01-{day:02}.akcbak")),
            &template_vault().bytes,
        )
        .unwrap();
    }
    let today_file = backups.join(format!("vault-{today}.akcbak"));
    fs::write(&today_file, &template_vault().bytes).unwrap();
    let other = make_other_vault(PASSWORD);
    let source = tempfile::tempdir().unwrap();
    let backup = source.path().join("other.akcbak");
    fs::write(&backup, &other).unwrap();
    let (status, output) = restore_pty(&env, &backup, PASSWORD);
    assert!(status.success(), "{output}");
    assert_eq!(fs::read(&today_file).unwrap(), other);
    let dailies: Vec<String> = fs::read_dir(&backups)
        .unwrap()
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with("vault-") && name.ends_with(".akcbak"))
        .collect();
    assert_eq!(dailies.len(), 7, "{dailies:?}");
    assert!(!dailies.iter().any(|name| name == "vault-2026-01-01.akcbak"));
    assert!(
        fs::read_dir(&backups)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .any(|entry| entry
                .file_name()
                .to_string_lossy()
                .starts_with("before-restore-"))
    );
}

#[test]
fn sensitive_cleanup_keeps_other_vault_before_restore_but_limits_to_three() {
    let env = TestEnv::new();
    env.approve_in_terminal("default", PASSWORD);
    assert!(
        env.run_with_input(&["set", "temp_secret"], Some(b"fake-temp-value"))
            .status
            .success()
    );
    let backups = env.path().join("backups");
    fs::create_dir_all(&backups).unwrap();
    let other = make_other_vault("another horse battery staple 2026");
    for hour in 1..=5 {
        fs::write(
            backups.join(format!("before-restore-2025-01-01-0{hour}0000.akcbak")),
            &other,
        )
        .unwrap();
    }
    let current_before = backups.join("before-restore-2025-02-02-010101.akcbak");
    fs::write(&current_before, &template_vault().bytes).unwrap();
    let old_daily = backups.join("vault-2020-01-01.akcbak");
    fs::write(&old_daily, &template_vault().bytes).unwrap();
    let (status, deleted) = run_password_pty(
        &env,
        &["delete", "temp_secret", "--forever"],
        None,
        PASSWORD,
    );
    assert!(status.success(), "{deleted}");
    assert!(!old_daily.exists());
    assert!(!current_before.exists());
    let remaining: Vec<String> = fs::read_dir(&backups)
        .unwrap()
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with("before-restore-"))
        .collect();
    assert_eq!(remaining.len(), 3, "{remaining:?}");
    assert!(
        remaining
            .iter()
            .any(|name| name.contains("2025-01-01-030000"))
    );
    assert!(
        remaining
            .iter()
            .any(|name| name.contains("2025-01-01-050000"))
    );
    assert!(
        !remaining
            .iter()
            .any(|name| name.contains("2025-01-01-010000"))
    );
}

#[test]
fn backup_folder_missing_full_and_read_only_are_reported() {
    let env = TestEnv::new();
    env.approve_in_terminal("default", PASSWORD);
    let chosen = tempfile::tempdir().unwrap();
    let chosen_path = chosen.path().to_path_buf();
    let to = env.run(&["backup", "--to", chosen_path.to_str().unwrap()]);
    assert!(to.status.success(), "{:?}", to.stderr);
    fs::remove_dir_all(&chosen_path).unwrap();
    let now = env.run(&["backup", "now"]);
    assert_eq!(now.status.code(), Some(1), "{:?}", now.stderr);
    assert!(
        String::from_utf8_lossy(&now.stderr).contains("Error: chosen folder backup failed"),
        "{}",
        String::from_utf8_lossy(&now.stderr)
    );
    let info = env.run(&["backup"]);
    assert!(info.status.success());
    let info_out = String::from_utf8_lossy(&info.stdout);
    assert!(
        info_out.contains("Chosen folder is missing since"),
        "{info_out}"
    );
    let status = env.run(&["status"]);
    assert!(status.status.success());
    let status_out = String::from_utf8_lossy(&status.stdout);
    assert!(
        status_out.contains("Backup folder") && status_out.contains("missing since"),
        "{status_out}"
    );
    fs::create_dir_all(&chosen_path).unwrap();

    let today = akc::backup::date_string(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    );
    let local_today = env
        .path()
        .join("backups")
        .join(format!("vault-{today}.akcbak"));
    if local_today.is_file() {
        fs::remove_file(&local_today).unwrap();
    }
    fs::create_dir_all(&local_today).unwrap();
    let set = env.run_with_input(&["set", "still_saves"], Some(b"fake-still-saves"));
    assert!(set.status.success(), "{:?}", set.stderr);
    let info = env.run(&["backup"]);
    assert!(info.status.success());
    let info_out = String::from_utf8_lossy(&info.stdout);
    assert!(info_out.contains("Last backup failed"), "{info_out}");
    assert!(info_out.contains("not a regular file"), "{info_out}");
    let status = env.run(&["status"]);
    assert!(String::from_utf8_lossy(&status.stdout).contains("Last backup failed"));
    fs::remove_dir(&local_today).unwrap();
    let made = env.run(&["backup", "now"]);
    assert!(made.status.success(), "{:?}", made.stderr);

    let chosen_today = fs::read_dir(&chosen_path)
        .unwrap()
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .find(|path| path.is_file())
        .expect("chosen backup");
    fs::remove_file(&chosen_today).unwrap();
    fs::create_dir_all(&chosen_today).unwrap();
    let now = env.run(&["backup", "now"]);
    assert_eq!(now.status.code(), Some(1), "{:?}", now.stderr);
    assert!(
        String::from_utf8_lossy(&now.stderr).contains("Error: chosen folder backup failed"),
        "{}",
        String::from_utf8_lossy(&now.stderr)
    );
    let info = env.run(&["backup"]);
    let info_out = String::from_utf8_lossy(&info.stdout);
    assert!(info_out.contains("Last backup failed"), "{info_out}");
    fs::remove_dir(&chosen_today).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if unsafe { libc::geteuid() } != 0 {
            fs::set_permissions(&chosen_path, fs::Permissions::from_mode(0o500)).unwrap();
            let now = env.run(&["backup", "now"]);
            assert_eq!(now.status.code(), Some(1), "{:?}", now.stderr);
            assert!(
                String::from_utf8_lossy(&now.stderr).contains("Error: chosen folder backup failed"),
                "{}",
                String::from_utf8_lossy(&now.stderr)
            );
            fs::set_permissions(&chosen_path, fs::Permissions::from_mode(0o700)).unwrap();
            let info = env.run(&["backup"]);
            assert!(String::from_utf8_lossy(&info.stdout).contains("Last backup failed"));
        }
    }
}

#[test]
fn restore_over_another_vault_ignores_stale_grants_folders_and_activity() {
    let env = TestEnv::new();
    env.approve_in_terminal("default", PASSWORD);
    let folder = tempfile::tempdir().unwrap();
    write_project_file(
        folder.path(),
        "project = \"default\"\n[env]\nAPI_KEY = \"api_key\"\n",
    );
    let _ = env.approve_in_dir_output("default", PASSWORD, Some(folder.path()));
    assert!(env.run(&["get", "api_key"]).status.success());
    create_grant_cli(&env, &["old", "--project", "default"]);
    let source = tempfile::tempdir().unwrap();
    let backup = source.path().join("other.akcbak");
    fs::write(&backup, make_other_vault(PASSWORD)).unwrap();
    let (status, restored) = restore_pty(&env, &backup, PASSWORD);
    assert!(status.success(), "{restored}");
    let restored_output = restored;
    assert!(restored_output.contains("Restored the backup."));
    let status_out = env.run(&["status"]);
    assert!(status_out.status.success(), "{:?}", status_out.stderr);
    assert!(String::from_utf8_lossy(&status_out.stdout).contains("No approved projects"));
    let denied = env.run(&["--grant", "old", "get", "api_key"]);
    assert_eq!(denied.status.code(), Some(3));
    let folders = env.run(&["folders"]);
    assert!(folders.status.success(), "{:?}", folders.stderr);
    env.approve_in_terminal("default", PASSWORD);
    let list = env.run(&["list"]);
    assert!(list.status.success(), "{:?}", list.stderr);
    let activity = env.run(&["activity"]);
    assert!(activity.status.success(), "{:?}", activity.stderr);
    let (status, grants_out) = run_password_pty(&env, &["grants"], None, PASSWORD);
    assert!(status.success(), "{grants_out}");
}

#[test]
fn restore_during_fifty_parallel_reads_keeps_readers_safe() {
    let env = TestEnv::new();
    env.approve_in_terminal("default", PASSWORD);
    let source = tempfile::tempdir().unwrap();
    let backup = source.path().join("backup.akcbak");
    fs::write(&backup, &template_vault().bytes).unwrap();
    let barrier = Arc::new(Barrier::new(51));
    let mut handles = Vec::new();
    for _ in 0..50 {
        let barrier = Arc::clone(&barrier);
        let state = env.path().to_path_buf();
        handles.push(thread::spawn(move || {
            barrier.wait();
            let mut command = Command::new(BIN);
            command
                .args(["get", "api_key"])
                .env("AKC_STATE_DIR", &state)
                .env("AKC_CONFIG_DIR", state.join("config"))
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let output = command.output().unwrap();
            (
                output.status.code(),
                String::from_utf8_lossy(&output.stdout).into_owned(),
                String::from_utf8_lossy(&output.stderr).into_owned(),
            )
        }));
    }
    barrier.wait();
    let mut hasher = Sha256::new();
    hasher.update(&template_vault().bytes);
    let restore = Request::Restore {
        source: backup.to_str().unwrap().to_owned(),
        auth: akc::protocol::RestoreAuth::Password(Zeroizing::new(
            password::normalize(PASSWORD).as_bytes().to_vec(),
        )),
        expected_sha256: hasher.finalize().into(),
    };
    match raw_exchange(&env, &restore, Duration::from_secs(30)) {
        Response::Restored { missing_grants } => assert!(missing_grants.is_empty()),
        other => panic!("unexpected restore response: {other:?}"),
    }
    let mut value_count = 0usize;
    for handle in handles {
        let (code, stdout, stderr) = handle.join().unwrap();
        match code {
            Some(0) => {
                assert_eq!(stdout.trim(), secret("default", "api_key"));
                value_count += 1;
            }
            Some(3) => {
                assert!(stdout.trim().is_empty(), "refusal wrote stdout: {stdout:?}");
                assert!(
                    !stderr.to_lowercase().contains("corrupt")
                        && !stderr.to_lowercase().contains("unreadable"),
                    "{stderr:?}"
                );
            }
            other => panic!("unexpected exit {other:?}: stdout={stdout:?} stderr={stderr:?}"),
        }
    }
    assert!(value_count <= 50);
    assert_eq!(
        fs::read(env.path().join("vault.bin")).unwrap(),
        template_vault().bytes
    );
    assert!(String::from_utf8_lossy(&env.run(&["status"]).stdout).contains("No approved projects"));
}

#[derive(Clone, Copy, Debug)]
enum Damage {
    ProjectKey,
    ProjectName,
    SecretName,
    CurrentValue,
    OldVersion,
    GrantBox,
    GrantOwner,
}

const ALL_DAMAGE: [Damage; 7] = [
    Damage::ProjectKey,
    Damage::ProjectName,
    Damage::SecretName,
    Damage::CurrentValue,
    Damage::OldVersion,
    Damage::GrantBox,
    Damage::GrantOwner,
];

fn fatal(damage: Damage) -> bool {
    matches!(
        damage,
        Damage::ProjectKey | Damage::ProjectName | Damage::SecretName
    )
}

fn damage_vault_bytes(original: &[u8], damage: Damage) -> Vec<u8> {
    let mut vault = Vault::from_bytes(original).unwrap();
    match damage {
        Damage::ProjectKey => vault.projects[0].encrypted_key[0] ^= 0x40,
        Damage::ProjectName => vault.projects[0].encrypted_name[0] ^= 0x40,
        Damage::SecretName => vault.projects[0].secrets[0].encrypted_name[0] ^= 0x40,
        Damage::CurrentValue => vault.projects[0].secrets[0].encrypted_value[0] ^= 0x40,
        Damage::OldVersion => {
            let secret = &mut vault.projects[0].secrets[0];
            assert!(!secret.versions.is_empty());
            secret.versions[0].encrypted_value[0] ^= 0x40;
        }
        Damage::GrantBox => vault.grants[0].grant_box[0] ^= 0x40,
        Damage::GrantOwner => vault.grants[0].owner_copy[0] ^= 0x40,
    }
    vault.to_bytes().unwrap()
}

fn backup_env_with_all_fields() -> (TestEnv, Vec<u8>) {
    let env = TestEnv::new();
    env.approve_in_terminal("default", PASSWORD);
    create_grant_cli(&env, &["agent", "--project", "default"]);
    let replaced = env.run_with_input(&["set", "api_key", "--replace"], Some(b"fake-new-api-key"));
    assert!(replaced.status.success(), "{:?}", replaced.stderr);
    let bytes = fs::read(env.path().join("vault.bin")).unwrap();
    (env, bytes)
}

#[test]
fn revoke_damaged_leaves_todays_chosen_copy_unchanged() {
    let env = TestEnv::new();
    let chosen = tempfile::tempdir().unwrap();
    let to = env.run(&["backup", "--to", chosen.path().to_str().unwrap()]);
    assert!(to.status.success(), "{:?}", to.stderr);
    let chosen_file = fs::read_dir(chosen.path())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.is_file())
        .expect("chosen copy");
    let before = fs::read(&chosen_file).unwrap();
    let damaged = add_library_grant(&env, PASSWORD, "bad", "default", false, None);
    corrupt_vault_grant(&env, &damaged.id, true);
    env.kill_daemon();
    let (status, output) = run_password_pty(&env, &["revoke", "--damaged"], None, PASSWORD);
    assert!(status.success(), "{output}");
    assert_eq!(
        fs::read(&chosen_file).unwrap(),
        before,
        "revoke --damaged changed today's chosen copy"
    );
}

#[test]
fn restore_checks_every_field_before_and_after_confirmation() {
    let (env, good) = backup_env_with_all_fields();
    let source = tempfile::tempdir().unwrap();
    let backup = source.path().join("backup.akcbak");
    let vault_path = env.path().join("vault.bin");
    let fatal_message =
        "This backup is damaged and cannot be restored. Nothing was changed. Try another backup.";
    for damage in ALL_DAMAGE {
        let damaged = damage_vault_bytes(&good, damage);
        fs::write(&backup, &damaged).unwrap();
        fs::write(&vault_path, &good).unwrap();
        let before = fs::read(&vault_path).unwrap();
        let mut session = PtySession::spawn(&env, &["restore", backup.to_str().unwrap()], None);
        assert!(session.wait_for("Vault password:", Duration::from_secs(10)));
        session.write_line(PASSWORD);
        if fatal(damage) {
            let exited = session.wait_until(
                |output| output.contains("Nothing was changed."),
                Duration::from_secs(30),
            );
            assert!(exited, "{damage:?}: {}", session.output_string());
            let status = session.wait_exit(Duration::from_secs(20)).unwrap();
            let output = session.finish_output();
            assert!(!status.success(), "{damage:?}: {output}");
            assert!(output.contains(fatal_message), "{damage:?}: {output}");
            assert_eq!(fs::read(&vault_path).unwrap(), before, "{damage:?}");
        } else {
            assert!(
                session.wait_for("Type RESTORE to continue:", Duration::from_secs(30)),
                "{damage:?}: {}",
                plain_output(&session.output_string())
            );
            let shown = plain_output(&session.output_string());
            assert!(shown.contains("File date:"), "{damage:?}: {shown}");
            assert!(
                shown.contains("Warning: 1 value in this backup is damaged and will be lost."),
                "{damage:?}: {shown}"
            );
            session.write_line("RESTORE");
            let status = session.wait_exit(Duration::from_secs(30)).unwrap();
            let output = session.finish_output();
            assert!(status.success(), "{damage:?}: {output}");
            assert_eq!(fs::read(&vault_path).unwrap(), damaged, "{damage:?}");
        }
    }
}

#[test]
fn restore_refuses_when_backup_changes_after_check() {
    let (env, good) = backup_env_with_all_fields();
    let source = tempfile::tempdir().unwrap();
    let backup = source.path().join("backup.akcbak");
    let vault_path = env.path().join("vault.bin");
    for damage in ALL_DAMAGE {
        fs::write(&backup, &good).unwrap();
        fs::write(&vault_path, &good).unwrap();
        let before = fs::read(&vault_path).unwrap();
        let mut session = PtySession::spawn(&env, &["restore", backup.to_str().unwrap()], None);
        assert!(session.wait_for("Vault password:", Duration::from_secs(10)));
        session.write_line(PASSWORD);
        assert!(
            session.wait_for("Type RESTORE to continue:", Duration::from_secs(30)),
            "{damage:?}: {}",
            plain_output(&session.output_string())
        );
        fs::write(&backup, damage_vault_bytes(&good, damage)).unwrap();
        session.write_line("RESTORE");
        let status = session.wait_exit(Duration::from_secs(30)).unwrap();
        let output = session.finish_output();
        assert!(!status.success(), "{damage:?}: {output}");
        assert!(
            output
                .contains("The backup file changed while you were deciding. Nothing was changed."),
            "{damage:?}: {output}"
        );
        assert_eq!(fs::read(&vault_path).unwrap(), before, "{damage:?}");
        let before_restore_exists = fs::read_dir(env.path().join("backups"))
            .map(|entries| {
                entries.flatten().any(|entry| {
                    entry
                        .file_name()
                        .to_string_lossy()
                        .starts_with("before-restore-")
                })
            })
            .unwrap_or(false);
        assert!(!before_restore_exists, "{damage:?}");
    }
}

#[test]
fn damaged_vault_does_not_replace_todays_local_backup() {
    let env = TestEnv::new();
    let good = fs::read(env.path().join("vault.bin")).unwrap();
    let made = env.run(&["backup", "now"]);
    assert!(made.status.success(), "{:?}", made.stderr);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let today = env
        .path()
        .join("backups")
        .join(format!("vault-{}.akcbak", akc::backup::date_string(now)));
    assert_eq!(fs::read(&today).unwrap(), good);
    let mut damaged = good.clone();
    damaged.pop();
    fs::write(env.path().join("vault.bin"), &damaged).unwrap();
    let refused = env.run(&["backup", "now"]);
    assert!(!refused.status.success(), "{:?}", refused.stderr);
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(stderr.contains("local backup failed"), "{stderr}");
    assert_eq!(fs::read(&today).unwrap(), good);
    let info = env.run(&["backup"]);
    assert!(info.status.success());
    let info_out = String::from_utf8_lossy(&info.stdout);
    assert!(info_out.contains("Last backup failed"), "{info_out}");
    assert!(info_out.contains("older backup was kept"), "{info_out}");
}

#[test]
fn backup_now_right_after_start_without_approval_replaces_todays_copy() {
    let env = TestEnv::new();
    let first = env.run(&["backup", "now"]);
    assert!(first.status.success(), "{:?}", first.stderr);
    env.kill_daemon();
    let other = make_other_vault(PASSWORD);
    fs::write(env.path().join("vault.bin"), &other).unwrap();
    let second = env.run(&["backup", "now"]);
    assert!(second.status.success(), "{:?}", second.stderr);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let today = env
        .path()
        .join("backups")
        .join(format!("vault-{}.akcbak", akc::backup::date_string(now)));
    assert_eq!(fs::read(&today).unwrap(), other);
}
