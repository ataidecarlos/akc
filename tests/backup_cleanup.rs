mod common;
use common::*;

#[test]
fn sensitive_cleanup_removes_old_credentials_from_state_files() {
    let old_recovery = template_vault().recovery.clone();
    let new_password = "changed horse battery staple 2026";

    let routine = TestEnv::new();
    routine.approve_in_terminal("default", PASSWORD);
    let backups = routine.path().join("backups");
    fs::create_dir_all(&backups).unwrap();
    let old_daily = backups.join("vault-2020-01-01.akcbak");
    fs::write(&old_daily, &template_vault().bytes).unwrap();
    let before_restore = backups.join("before-restore-2020-01-01-010101.akcbak");
    fs::write(&before_restore, &template_vault().bytes).unwrap();
    let (status, output, _) = drive_password_routine(&routine, PASSWORD, Some(new_password));
    assert!(status.success(), "{output}");
    assert!(output.contains("older copy of the vault"), "{output}");
    assert!(!old_daily.exists());
    assert!(!before_restore.exists());
    assert_vault_files_reject_old_credentials(&routine, PASSWORD, None, new_password, None);

    let revoke = TestEnv::new();
    revoke.approve_in_terminal("default", PASSWORD);
    create_grant_cli(&revoke, &["saved", "--project", "default"]);
    let saved_grant = fs::read_to_string(grant_file_path(&revoke, "saved")).unwrap();
    let backups = revoke.path().join("backups");
    fs::create_dir_all(&backups).unwrap();
    let old_daily = backups.join("vault-2020-01-01.akcbak");
    fs::write(&old_daily, &template_vault().bytes).unwrap();
    let before_restore = backups.join("before-restore-2020-01-01-010101.akcbak");
    fs::write(&before_restore, &template_vault().bytes).unwrap();
    let (status, revoked) = run_password_pty(&revoke, &["revoke", "saved"], None, PASSWORD);
    assert!(status.success(), "{revoked}");
    assert!(!old_daily.exists());
    assert!(!before_restore.exists());
    fs::write(grant_file_path(&revoke, "saved"), &saved_grant).unwrap();
    let denied = revoke.run(&["--grant", "saved", "get", "api_key"]);
    assert_eq!(denied.status.code(), Some(3));
    assert!(!String::from_utf8_lossy(&denied.stdout).contains(DEFAULT_API_KEY));
    assert!(!String::from_utf8_lossy(&denied.stderr).contains(DEFAULT_API_KEY));

    let stolen = TestEnv::new();
    stolen.approve_in_terminal("default", PASSWORD);
    create_grant_cli(&stolen, &["saved", "--project", "default"]);
    let saved_grant = fs::read_to_string(grant_file_path(&stolen, "saved")).unwrap();
    let backups = stolen.path().join("backups");
    fs::create_dir_all(&backups).unwrap();
    let old_daily = backups.join("vault-2020-01-01.akcbak");
    fs::write(&old_daily, &template_vault().bytes).unwrap();
    let before_restore = backups.join("before-restore-2020-01-01-010101.akcbak");
    fs::write(&before_restore, &template_vault().bytes).unwrap();
    let (status, output, new_recovery) = drive_password_stolen(&stolen, PASSWORD, new_password);
    assert!(status.success(), "{output}");
    assert!(!old_daily.exists());
    assert!(!before_restore.exists());
    fs::write(grant_file_path(&stolen, "saved"), &saved_grant).unwrap();
    let denied = stolen.run(&["--grant", "saved", "get", "api_key"]);
    assert_eq!(denied.status.code(), Some(3));
    assert!(!String::from_utf8_lossy(&denied.stdout).contains(DEFAULT_API_KEY));
    assert_vault_files_reject_old_credentials(
        &stolen,
        PASSWORD,
        Some(&old_recovery),
        new_password,
        Some(&new_recovery),
    );
}

#[test]
fn kill_during_backup_leftover_is_cleaned_after_daemon_restart() {
    let env = TestEnv::new();
    env.approve_in_terminal("default", PASSWORD);
    let backups = env.path().join("backups");
    let today = akc::backup::date_string(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    );
    let temp = backups.join(format!(".vault-{today}.akcbak.tmp.0123456789abcdef"));
    fs::write(&temp, &template_vault().bytes).unwrap();
    env.kill_daemon();
    assert!(env.run(&["status"]).status.success());
    assert!(!temp.exists(), "temp backup leftover survived restart");
}

#[test]
fn kill_between_sensitive_save_and_cleanup_is_finished_after_daemon_restart() {
    let env = TestEnv::new();
    env.approve_in_terminal("default", PASSWORD);
    let backups = env.path().join("backups");
    let today = akc::backup::date_string(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    );
    let new_password = "changed horse battery staple 2026";
    let (status, output, _) = drive_password_routine(&env, PASSWORD, Some(new_password));
    assert!(status.success(), "{output}");
    env.kill_daemon();
    let old_daily = backups.join("vault-2020-01-01.akcbak");
    fs::write(&old_daily, &template_vault().bytes).unwrap();
    let before_restore = backups.join("before-restore-2020-01-01-010101.akcbak");
    fs::write(&before_restore, &template_vault().bytes).unwrap();
    assert!(akc::backup::mark_cleanup_pending(env.path()));
    let status_out = env.run(&["status"]);
    assert!(status_out.status.success());
    assert!(
        !old_daily.exists(),
        "old local copy survived pending cleanup"
    );
    assert!(
        !before_restore.exists(),
        "old before-restore copy survived pending cleanup"
    );
    let today_file = backups.join(format!("vault-{today}.akcbak"));
    let bytes = fs::read(&today_file).unwrap();
    assert_eq!(bytes, fs::read(env.path().join("vault.bin")).unwrap());
    let vault = Vault::from_bytes(&bytes).unwrap();
    assert!(
        vault
            .unlock_vault_key(PASSWORD, KdfParams::PRODUCTION)
            .is_err()
    );
    assert!(
        vault
            .unlock_vault_key(new_password, KdfParams::PRODUCTION)
            .is_ok()
    );
}

#[test]
fn foreign_files_links_and_hostile_names_survive_both_backup_folders() {
    let env = TestEnv::new();
    env.approve_in_terminal("default", PASSWORD);
    assert!(
        env.run_with_input(&["set", "temp_secret"], Some(b"fake-temp-value"))
            .status
            .success()
    );
    let chosen = tempfile::tempdir().unwrap();
    let to = env.run(&["backup", "--to", chosen.path().to_str().unwrap()]);
    assert!(to.status.success(), "{:?}", to.stderr);
    let vault = Vault::from_bytes(&fs::read(env.path().join("vault.bin")).unwrap()).unwrap();
    let id8: String = vault
        .vault_id
        .iter()
        .take(4)
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let backups = env.path().join("backups");
    fs::create_dir_all(&backups).unwrap();
    let old_ours = backups.join("vault-2020-01-01.akcbak");
    fs::write(&old_ours, &template_vault().bytes).unwrap();
    let foreign_local = backups.join("foreign notes.akcbak");
    fs::write(&foreign_local, b"keep").unwrap();
    let hostile_local = backups.join("vault-2020-1-1.akcbak");
    fs::write(&hostile_local, b"keep2").unwrap();
    let foreign_chosen = chosen.path().join("keep.txt");
    fs::write(&foreign_chosen, b"keep3").unwrap();
    let hostile_chosen = chosen.path().join(format!("akc-{id8}-2020-1-1.akcbak"));
    fs::write(&hostile_chosen, b"keep4").unwrap();
    let mismatch_chosen = chosen.path().join(format!("akc-{id8}-2020-01-01.akcbak"));
    let other = make_other_vault("another horse battery staple 2026");
    fs::write(&mismatch_chosen, &other).unwrap();
    let outside = tempfile::tempdir().unwrap();
    let target = outside.path().join("target");
    fs::write(&target, b"outside-data").unwrap();
    #[cfg(unix)]
    let mut unix_names: Vec<PathBuf> = Vec::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let link_local = backups.join("vault-2020-01-02.akcbak");
        symlink(&target, &link_local).unwrap();
        unix_names.push(link_local);
        let link_chosen = chosen.path().join(format!("akc-{id8}-2020-01-02.akcbak"));
        symlink(&target, &link_chosen).unwrap();
        unix_names.push(link_chosen);
        #[cfg(not(target_os = "macos"))]
        {
            // macOS refuses to create file names that are not valid UTF-8 (EILSEQ).
            use std::os::unix::ffi::OsStringExt;
            let hostile_bytes = std::ffi::OsString::from_vec(b"hostile-\xff.akcbak".to_vec());
            let hostile = backups.join(hostile_bytes);
            fs::write(&hostile, b"keep5").unwrap();
            unix_names.push(hostile);
        }
    }
    let (status, deleted) = run_password_pty(
        &env,
        &["delete", "temp_secret", "--forever"],
        None,
        PASSWORD,
    );
    assert!(status.success(), "{deleted}");
    assert!(!old_ours.exists());
    assert!(foreign_local.exists());
    assert!(hostile_local.exists());
    let now = env.run(&["backup", "now"]);
    assert!(now.status.success(), "{:?}", now.stderr);
    assert!(foreign_chosen.exists());
    assert!(hostile_chosen.exists());
    assert!(mismatch_chosen.exists());
    assert_eq!(fs::read(&target).unwrap(), b"outside-data");
    #[cfg(unix)]
    for path in unix_names {
        assert!(
            fs::symlink_metadata(&path).is_ok(),
            "hostile/symlink entry vanished: {path:?}"
        );
    }
}

#[test]
fn unreadable_settings_trigger_cleanup_and_are_reported() {
    let env = TestEnv::new();
    env.approve_in_terminal("default", PASSWORD);
    let backups = env.path().join("backups");
    fs::create_dir_all(&backups).unwrap();
    let old_daily = backups.join("vault-2020-01-01.akcbak");
    fs::write(&old_daily, &template_vault().bytes).unwrap();
    env.kill_daemon();
    fs::write(env.path().join("backup-settings"), b"garbage settings\n").unwrap();
    let info = env.run(&["backup"]);
    assert!(info.status.success(), "{:?}", info.stderr);
    let out = String::from_utf8_lossy(&info.stdout);
    assert!(out.contains("settings were unreadable"), "{out}");
    assert!(!old_daily.exists());
    let today = akc::backup::date_string(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    );
    assert!(backups.join(format!("vault-{today}.akcbak")).exists());
}

#[test]
fn cleanup_runs_even_when_the_settings_mark_cannot_be_saved() {
    let env = TestEnv::new();
    env.approve_in_terminal("default", PASSWORD);
    assert!(
        env.run_with_input(&["set", "temp_secret"], Some(b"fake-temp-value"))
            .status
            .success()
    );
    let backups = env.path().join("backups");
    fs::create_dir_all(&backups).unwrap();
    let old_daily = backups.join("vault-2020-01-01.akcbak");
    fs::write(&old_daily, &template_vault().bytes).unwrap();
    let settings = env.path().join("backup-settings");
    if settings.is_dir() {
        fs::remove_dir_all(&settings).unwrap();
    } else if settings.exists() {
        fs::remove_file(&settings).unwrap();
    }
    fs::create_dir_all(&settings).unwrap();
    let (status, deleted) = run_password_pty(
        &env,
        &["delete", "temp_secret", "--forever"],
        None,
        PASSWORD,
    );
    assert!(status.success(), "{deleted}");
    assert!(!old_daily.exists(), "old local copy was not deleted");
    let today = akc::backup::date_string(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    );
    let today_file = backups.join(format!("vault-{today}.akcbak"));
    assert_eq!(
        fs::read(&today_file).unwrap(),
        fs::read(env.path().join("vault.bin")).unwrap()
    );
    let info = env.run(&["backup"]);
    assert!(String::from_utf8_lossy(&info.stdout).contains("settings were unreadable"));
    fs::remove_dir_all(&settings).unwrap();
}

#[test]
fn backup_now_racing_stolen_password_never_writes_old_local_copy() {
    let env = TestEnv::new();
    env.approve_in_terminal("default", PASSWORD);
    assert!(
        env.run_with_input(&["set", "temp_secret"], Some(b"fake-temp-value"))
            .status
            .success()
    );
    let state = env.path().to_path_buf();
    let stop = Arc::new(Mutex::new(false));
    let stop_thread = Arc::clone(&stop);
    let handle = thread::spawn(move || {
        loop {
            if *stop_thread.lock().unwrap() {
                break;
            }
            let output = Command::new(BIN)
                .args(["backup", "now"])
                .env("AKC_STATE_DIR", &state)
                .env("AKC_CONFIG_DIR", state.join("config"))
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "backup now failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    });
    let new_password = "changed horse battery staple 2026";
    let (status, output, _) = drive_password_stolen(&env, PASSWORD, new_password);
    *stop.lock().unwrap() = true;
    handle.join().unwrap();
    assert!(status.success(), "{output}");
    let mut checked = 0usize;
    for entry in fs::read_dir(env.path().join("backups")).unwrap().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with("vault-") || !name.ends_with(".akcbak") {
            continue;
        }
        let bytes = fs::read(entry.path()).unwrap();
        let vault = Vault::from_bytes(&bytes).unwrap();
        assert!(
            vault
                .unlock_vault_key(PASSWORD, KdfParams::PRODUCTION)
                .is_err(),
            "old password opens {name}"
        );
        assert!(
            vault
                .unlock_vault_key(new_password, KdfParams::PRODUCTION)
                .is_ok(),
            "new password does not open {name}"
        );
        checked += 1;
    }
    assert!(checked >= 1);
    assert!(env.run(&["status"]).status.success());
    let info = env.run(&["backup"]);
    assert!(info.status.success(), "{:?}", info.stderr);
    assert!(
        !String::from_utf8_lossy(&info.stdout).contains("settings were unreadable"),
        "{}",
        String::from_utf8_lossy(&info.stdout)
    );
}

#[test]
fn failed_local_cleanup_warns_command_and_retries_after_restart() {
    let env = TestEnv::new();
    env.approve_in_terminal("default", PASSWORD);
    assert!(
        env.run_with_input(&["set", "temp_secret"], Some(b"fake-temp-value"))
            .status
            .success()
    );
    let backups = env.path().join("backups");
    fs::create_dir_all(&backups).unwrap();
    let old_locked = backups.join("vault-2020-01-01.akcbak");
    fs::write(&old_locked, &template_vault().bytes).unwrap();
    let other_old = backups.join("vault-2019-01-01.akcbak");
    fs::write(&other_old, &template_vault().bytes).unwrap();
    #[cfg(windows)]
    let held = hold_windows_file_no_delete(&old_locked);
    #[cfg(unix)]
    let unix_root = unsafe { libc::geteuid() } == 0;
    #[cfg(unix)]
    if !unix_root {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&backups, fs::Permissions::from_mode(0o500)).unwrap();
    }
    #[cfg(unix)]
    if unix_root {
        return;
    }
    let (status, deleted) = run_password_pty(
        &env,
        &["delete", "temp_secret", "--forever"],
        None,
        PASSWORD,
    );
    assert!(status.success(), "{deleted}");
    let backups_display = backups.to_string_lossy().into_owned();
    assert!(
        deleted.contains("backup clean-up failed"),
        "command did not warn about cleanup failure: {deleted}"
    );
    assert!(
        deleted.contains(&backups_display),
        "warning did not name the backup folder: {deleted}"
    );
    assert!(
        deleted.contains("still hold the deleted secret"),
        "warning did not state the older-copy risk: {deleted}"
    );
    assert!(old_locked.exists(), "locked old copy disappeared");
    #[cfg(windows)]
    assert!(!other_old.exists(), "unlocked old copy was not deleted");
    #[cfg(windows)]
    drop(held);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&backups, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let info = env.run(&["backup"]);
    assert!(info.status.success(), "{:?}", info.stderr);
    assert!(
        String::from_utf8_lossy(&info.stdout).contains("Last backup failed"),
        "{}",
        String::from_utf8_lossy(&info.stdout)
    );
    let status_out = env.run(&["status"]);
    assert!(status_out.status.success());
    assert!(String::from_utf8_lossy(&status_out.stdout).contains("Last backup failed"));
    env.kill_daemon();
    let restarted = env.run(&["status"]);
    assert!(restarted.status.success(), "{:?}", restarted.stderr);
    assert!(
        !old_locked.exists(),
        "old copy survived retry at next start"
    );
    assert!(!other_old.exists());
    let vault_bytes = fs::read(env.path().join("vault.bin")).unwrap();
    let today = akc::backup::date_string(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    );
    let today_file = backups.join(format!("vault-{today}.akcbak"));
    assert_eq!(fs::read(&today_file).unwrap(), vault_bytes);
    let after = env.run(&["backup"]);
    assert!(after.status.success());
    assert!(
        !String::from_utf8_lossy(&after.stdout).contains("Last backup failed"),
        "{}",
        String::from_utf8_lossy(&after.stdout)
    );
}

#[test]
fn password_and_revoke_commands_warn_immediately_when_cleanup_fails() {
    #[cfg(unix)]
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let env = TestEnv::new();
    env.approve_in_terminal("default", PASSWORD);
    let backups = env.path().join("backups");
    fs::create_dir_all(&backups).unwrap();
    let old_a = backups.join("vault-2020-01-01.akcbak");
    fs::write(&old_a, &template_vault().bytes).unwrap();
    let old_b = backups.join("vault-2019-01-01.akcbak");
    fs::write(&old_b, &template_vault().bytes).unwrap();
    let held = make_cleanup_fail(&backups, &old_a);
    let new_password = "changed horse battery staple 2026";
    let (status, output, _) = drive_password_routine(&env, PASSWORD, Some(new_password));
    assert!(status.success(), "{output}");
    let backups_display = backups.to_string_lossy().into_owned();
    assert!(
        output.contains("backup clean-up failed") && output.contains(&backups_display),
        "{output}"
    );
    assert!(
        output.contains("still open with the old password"),
        "{output}"
    );
    restore_cleanup_ability(&backups, &old_a, held);
    env.kill_daemon();
    assert!(env.run(&["status"]).status.success());
    let revoke_env = TestEnv::new();
    revoke_env.approve_in_terminal("default", PASSWORD);
    create_grant_cli(&revoke_env, &["saved", "--project", "default"]);
    let backups2 = revoke_env.path().join("backups");
    fs::create_dir_all(&backups2).unwrap();
    let old_c = backups2.join("vault-2020-01-01.akcbak");
    fs::write(&old_c, &template_vault().bytes).unwrap();
    let held = make_cleanup_fail(&backups2, &old_c);
    let (status, revoked) = run_password_pty(&revoke_env, &["revoke", "saved"], None, PASSWORD);
    assert!(status.success(), "{revoked}");
    let backups2_display = backups2.to_string_lossy().into_owned();
    assert!(
        revoked.contains("backup clean-up failed") && revoked.contains(&backups2_display),
        "{revoked}"
    );
    assert!(
        revoked.contains("still work with the revoked grant"),
        "{revoked}"
    );
    restore_cleanup_ability(&backups2, &old_c, held);
}
