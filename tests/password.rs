mod common;
use common::*;

#[test]
fn password_routine_keeps_recovery_grants_approvals_and_folders() {
    let env = TestEnv::new();
    let old_code = template_vault().recovery.clone();
    let folder = tempfile::tempdir().unwrap();
    write_project_file(
        folder.path(),
        "project = \"default\"\n[env]\nAPI_KEY = \"api_key\"\n",
    );
    let (status, approved) = run_password_pty(
        &env,
        &["approve", "--for", "5m"],
        Some(folder.path()),
        PASSWORD,
    );
    assert!(status.success(), "{approved}");
    create_grant_cli(&env, &["agent", "--project", "default"]);
    let old_bytes = fs::read(env.path().join("vault.bin")).unwrap();
    let (status, output, new_password) = drive_password_routine(&env, PASSWORD, None);
    assert!(status.success(), "{output}");
    assert!(output.contains("Password changed."), "{output}");
    assert!(
        output.contains("recovery code, approvals, grants and folder permissions still work"),
        "{output}"
    );
    assert!(
        output.contains("If someone else may know your old password, run: akc password --stolen"),
        "{output}"
    );
    assert!(
        !output.to_lowercase().contains("no longer work"),
        "{output}"
    );
    for project in ["default", "web"] {
        let events = current_events(&env, &new_password, project);
        assert!(
            events
                .iter()
                .any(|entry| entry.action == "password changed"),
            "{project}: {events:?}"
        );
    }

    let (status, listed) = run_password_pty(&env, &["grants"], None, &new_password);
    assert!(status.success(), "{listed}");
    assert!(listed.contains("agent"), "{listed}");
    let got = env.run(&["get", "api_key"]);
    assert!(
        got.status.success(),
        "approval did not survive password change"
    );
    let grant_got = env.run(&["--grant", "agent", "get", "api_key"]);
    assert!(
        grant_got.status.success(),
        "grant did not survive password change"
    );
    let ran = run_shell(&env, folder.path(), &shell_byte_len("API_KEY"));
    assert!(
        ran.status.success(),
        "folder permission did not survive password change"
    );
    let vault = Vault::from_bytes(&fs::read(env.path().join("vault.bin")).unwrap()).unwrap();
    let code = RecoveryCode::parse(&old_code).unwrap();
    assert!(vault.unlock_vault_key_recovery(&code).is_ok());

    let old_copy = Vault::from_bytes(&old_bytes).unwrap();
    assert!(
        old_copy
            .unlock_vault_key(PASSWORD, KdfParams::PRODUCTION)
            .is_ok(),
        "saved old vault copy should still open with the old password"
    );
    assert!(
        old_copy
            .unlock_vault_key(&new_password, KdfParams::PRODUCTION)
            .is_err()
    );

    let lock = env.run(&["lock"]);
    assert!(lock.status.success());
    let (status, reapproved) = run_password_pty(
        &env,
        &["approve", "default"],
        Some(folder.path()),
        &new_password,
    );
    assert!(status.success(), "{reapproved}");
    assert!(!reapproved.contains("for the first time"), "{reapproved}");
    assert!(
        reapproved.contains("Approved 'default' for 8 hours."),
        "{reapproved}"
    );
    let ran = run_shell(&env, folder.path(), &shell_byte_len("API_KEY"));
    assert!(ran.status.success());

    let (status, wrong) = run_password_pty(&env, &["grants"], None, PASSWORD);
    assert!(!status.success(), "{wrong}");
    assert!(wrong.contains("wrong password"), "{wrong}");
}

#[test]
fn password_stolen_replaces_everything_and_lists_replacements() {
    let env = TestEnv::new();
    let old_code = template_vault().recovery.clone();
    let folder = tempfile::tempdir().unwrap();
    write_project_file(
        folder.path(),
        "project = \"default\"\n[env]\nAPI_KEY = \"api_key\"\n",
    );
    let (status, approved) = run_password_pty(
        &env,
        &["approve", "--for", "5m"],
        Some(folder.path()),
        PASSWORD,
    );
    assert!(status.success(), "{approved}");
    let replaced = env.run_with_input(
        &["set", "db_password", "--replace"],
        Some(b"fake-stolen-db-456"),
    );
    assert!(replaced.status.success());
    let gone = env.run_with_input(&["set", "gone_secret"], Some(b"fake-gone-789"));
    assert!(gone.status.success());
    assert!(env.run(&["delete", "gone_secret"]).status.success());
    add_library_grant(&env, PASSWORD, "agent2", "web", false, None);
    add_library_grant(&env, PASSWORD, "agent1", "default", false, None);
    let old_grant = grants::read_grant_credentials(env.path(), "agent1").unwrap();
    let old_bytes = fs::read(env.path().join("vault.bin")).unwrap();
    let old_vault = Vault::from_bytes(&old_bytes).unwrap();
    let old_vault_key = old_vault
        .unlock_vault_key(PASSWORD, KdfParams::PRODUCTION)
        .unwrap();
    let old_default = old_vault
        .open_project(&old_vault_key, "default")
        .unwrap()
        .unwrap();
    let old_web = old_vault
        .open_project(&old_vault_key, "web")
        .unwrap()
        .unwrap();

    let new_password = "new stolen strong password 2026";
    let (status, output, new_code) = drive_password_stolen(&env, PASSWORD, new_password);
    assert!(status.success(), "{output}");
    assert!(output.contains("This will make a new password"), "{output}");
    assert!(output.contains("All approvals end"), "{output}");
    assert!(
        output
            .matches("older copy of the vault and the old password")
            .count()
            >= 2,
        "the first explanation and final message must say why secrets must be replaced: {output}"
    );
    assert!(
        output.contains("changing the password cannot undo that"),
        "{output}"
    );
    assert!(output.contains("Removed grants:"), "{output}");
    assert!(output.contains("agent1 (default)"), "{output}");
    assert!(output.contains("agent2 (web)"), "{output}");
    assert!(
        output.contains("Replace these secrets at your source:"),
        "{output}"
    );
    assert!(output.contains("Project 'default':"), "{output}");
    assert!(output.contains("Project 'web':"), "{output}");
    assert!(output.contains("db_password"), "{output}");
    assert!(output.contains("gone_secret (deleted)"), "{output}");
    assert!(!output.contains("fake-stolen-db-456"));
    assert!(!output.contains("fake-gone-789"));
    assert!(!output.contains(&old_code));
    assert!(!grant_file_path(&env, "agent1").exists());
    assert!(!grant_file_path(&env, "agent2").exists());

    let status = env.run(&["status"]);
    assert!(String::from_utf8_lossy(&status.stdout).contains("No approved projects."));
    let denied = env.run(&["get", "api_key"]);
    assert_eq!(denied.status.code(), Some(3));
    let (status, listed) = run_password_pty(&env, &["grants"], None, new_password);
    assert!(status.success(), "{listed}");
    assert!(listed.contains("No grants."), "{listed}");

    let new_bytes = fs::read(env.path().join("vault.bin")).unwrap();
    let new_vault = Vault::from_bytes(&new_bytes).unwrap();
    assert!(
        new_vault
            .unlock_vault_key(PASSWORD, KdfParams::PRODUCTION)
            .is_err()
    );
    let new_vault_key = new_vault
        .unlock_vault_key(new_password, KdfParams::PRODUCTION)
        .unwrap();
    let old_code_parsed = RecoveryCode::parse(&old_code).unwrap();
    assert!(
        new_vault
            .unlock_vault_key_recovery(&old_code_parsed)
            .is_err()
    );
    let new_code_parsed = RecoveryCode::parse(&new_code).unwrap();
    assert!(
        new_vault
            .unlock_vault_key_recovery(&new_code_parsed)
            .is_ok()
    );
    let new_default = new_vault
        .open_project(&new_vault_key, "default")
        .unwrap()
        .unwrap();
    let new_web = new_vault
        .open_project(&new_vault_key, "web")
        .unwrap()
        .unwrap();
    assert_ne!(*new_default.key, *old_default.key);
    assert_ne!(*new_web.key, *old_web.key);
    assert!(
        new_vault
            .read_secret(&old_default.id, &old_default.key, "api_key")
            .is_err()
    );
    assert!(matches!(
        new_vault.open_grant_box(&old_grant),
        Err(akc::vault::VaultError::GrantUnknown)
    ));
    let old_copy = Vault::from_bytes(&old_bytes).unwrap();
    assert!(
        old_copy
            .unlock_vault_key(PASSWORD, KdfParams::PRODUCTION)
            .is_ok()
    );
    assert!(
        old_copy
            .unlock_vault_key(new_password, KdfParams::PRODUCTION)
            .is_err()
    );

    let (status, reapproved) = run_password_pty(
        &env,
        &["approve", "default"],
        Some(folder.path()),
        new_password,
    );
    assert!(status.success(), "{reapproved}");
    assert!(!reapproved.contains("for the first time"), "{reapproved}");
    assert!(
        reapproved.contains("Approved 'default' for 8 hours."),
        "{reapproved}"
    );
    let ran = run_shell(&env, folder.path(), &shell_byte_len("API_KEY"));
    assert!(ran.status.success());

    let (status, wrong) = run_password_pty(&env, &["grants"], None, PASSWORD);
    assert!(!status.success(), "{wrong}");
    assert!(wrong.contains("wrong password"), "{wrong}");
}

#[test]
fn password_cancel_before_confirmation_changes_nothing() {
    let env = TestEnv::new();
    let before = fs::read(env.path().join("vault.bin")).unwrap();
    grant_piped_no_terminal(&env, &["password"], 0x0000_0008);
    grant_piped_no_terminal(&env, &["delete", "api_key", "--forever"], 0x0000_0008);
    assert_eq!(fs::read(env.path().join("vault.bin")).unwrap(), before);
    let mut routine = PtySession::spawn(&env, &["password"], None);
    assert!(routine.wait_for("Old password:", Duration::from_secs(10)));
    routine.write_raw(&[3]);
    let status = routine.wait_exit(Duration::from_secs(10)).unwrap();
    assert!(!status.success());
    assert_eq!(fs::read(env.path().join("vault.bin")).unwrap(), before);

    let new_password = "cancelled stolen password 2026";
    let mut stolen = PtySession::spawn(&env, &["password", "--stolen"], None);
    assert!(stolen.wait_for("Old password:", Duration::from_secs(10)));
    stolen.write_line(PASSWORD);
    assert!(stolen.wait_for("[Enter] use this", Duration::from_secs(10)));
    stolen.write_line("t");
    assert!(stolen.wait_for("Type your password:", Duration::from_secs(10)));
    stolen.write_line(new_password);
    assert!(stolen.wait_for("Type it once more to confirm:", Duration::from_secs(10)));
    stolen.write_line(new_password);
    assert!(stolen.wait_for("Type the last 4 characters", Duration::from_secs(10)));
    stolen.write_raw(&[3]);
    let status = stolen.wait_exit(Duration::from_secs(10)).unwrap();
    assert!(!status.success());
    assert_eq!(fs::read(env.path().join("vault.bin")).unwrap(), before);
    let vault = Vault::from_bytes(&before).unwrap();
    assert!(
        vault
            .unlock_vault_key(PASSWORD, KdfParams::PRODUCTION)
            .is_ok()
    );
    assert!(
        vault
            .unlock_vault_key(new_password, KdfParams::PRODUCTION)
            .is_err()
    );
}

#[test]
fn password_same_as_old_is_refused_and_wrong_old_has_delay() {
    let env = TestEnv::new();
    let before = fs::read(env.path().join("vault.bin")).unwrap();
    let (status, output, _) = drive_password_routine(&env, PASSWORD, Some(PASSWORD));
    assert!(!status.success(), "{output}");
    assert!(
        output.contains("the new password is the same as the old one"),
        "{output}"
    );
    assert_eq!(fs::read(env.path().join("vault.bin")).unwrap(), before);

    let wrong = Request::ChangePassword {
        old_password: Zeroizing::new(WRONG_PASSWORD.as_bytes().to_vec()),
        new_password: Zeroizing::new(b"another strong password 2026".to_vec()),
        new_recovery_code: None,
    };
    let started = Instant::now();
    assert!(matches!(
        raw_exchange(&env, &wrong, Duration::from_secs(30)),
        Response::WrongPassword
    ));
    let first = started.elapsed();
    let started = Instant::now();
    assert!(matches!(
        raw_exchange(&env, &wrong, Duration::from_secs(30)),
        Response::WrongPassword
    ));
    let second = started.elapsed();
    assert!(
        second >= Duration::from_millis(800),
        "first {first:?}, second {second:?}"
    );
    assert_eq!(fs::read(env.path().join("vault.bin")).unwrap(), before);
    assert_eq!(env.run(&["get", "api_key"]).status.code(), Some(3));
}

#[test]
fn changing_commands_with_lost_answers_never_claim_nothing_changed() {
    let env = TestEnv::new();
    add_library_grant(&env, PASSWORD, "agent", "default", true, None);
    let vault_before = fs::read(env.path().join("vault.bin")).unwrap();
    let handle = start_fake_server(&env, fake_preflight_ok);

    let set = env.run_with_input(&["set", "api_key", "--replace"], Some(b"fake-lost-value"));
    assert_unknown_stderr(
        &set,
        &["may or may not have been saved"],
        "akc set api_key --project default --replace",
    );

    let grant_set = env.run_with_input(
        &["--grant", "agent", "set", "api_key", "--replace"],
        Some(b"fake-lost-value"),
    );
    assert_unknown_stderr(
        &grant_set,
        &["may or may not have been saved"],
        "akc --grant agent set api_key --replace",
    );

    let delete = env.run(&["delete", "api_key"]);
    assert_unknown_stderr(
        &delete,
        &["may or may not have been deleted"],
        "akc history api_key --project default",
    );
    let grant_delete = env.run(&["--grant", "agent", "delete", "api_key"]);
    assert_unknown_stderr(
        &grant_delete,
        &["may or may not have been deleted"],
        "akc --grant agent history api_key",
    );

    let undo = env.run(&["undo", "api_key"]);
    assert_unknown_stderr(
        &undo,
        &["may or may not have been changed"],
        "akc history api_key --project default",
    );
    let grant_undo = env.run(&["--grant", "agent", "undo", "api_key"]);
    assert_unknown_stderr(
        &grant_undo,
        &["may or may not have been changed"],
        "akc --grant agent history api_key",
    );

    let (status, approve) = run_password_pty(&env, &["approve", "default"], None, PASSWORD);
    assert!(!status.success(), "{approve}");
    assert_unknown_pty(&approve, &["The approval may or may not"], "akc status");

    let (status, grant) = run_password_pty(
        &env,
        &["grant", "agent2", "--project", "default"],
        None,
        PASSWORD,
    );
    assert!(!status.success(), "{grant}");
    assert_unknown_pty(
        &grant,
        &["The grant may or may not have been created."],
        "akc grants",
    );

    let (status, revoke) = run_password_pty(&env, &["revoke", "agent"], None, PASSWORD);
    assert!(!status.success(), "{revoke}");
    assert!(
        revoke.contains(
            "Error: akc stopped before it answered. The grant may or may not be revoked."
        ),
        "{revoke}"
    );
    assert!(revoke.contains("Run: akc grants"), "{revoke}");
    let (status, damaged) = run_password_pty(&env, &["revoke", "--damaged"], None, PASSWORD);
    assert!(!status.success(), "{damaged}");
    assert_unknown_pty(
        &damaged,
        &["damaged grants may or may not be revoked"],
        "akc grants",
    );

    let (status, routine, _) = drive_password_routine(&env, PASSWORD, None);
    assert!(!status.success(), "{routine}");
    assert_unknown_pty(
        &routine,
        &[
            "The password may or may not have changed.",
            "Try the new password first, then the old password.",
        ],
        "",
    );
    assert!(!routine.contains("Nothing was changed."), "{routine}");

    let (status, stolen, _) =
        drive_password_stolen(&env, PASSWORD, "new stolen strong password 2026");
    assert!(!status.success(), "{stolen}");
    assert_unknown_pty(
        &stolen,
        &[
            "The password may or may not have changed.",
            "Try the new password first, then the old password.",
            "Keep both recovery codes until you know which works.",
        ],
        "",
    );
    assert!(!stolen.contains("Nothing was changed."), "{stolen}");

    let (status, recover) = drive_recover_typed(
        &env,
        &template_vault().recovery,
        "new recovery strong password 2026",
    );
    assert!(!status.success(), "{recover}");
    assert_unknown_pty(
        &recover,
        &[
            "The password and recovery code may or may not have changed.",
            "Try the new password first, then the old password.",
            "Keep both recovery codes until you know which works.",
        ],
        "",
    );
    assert!(!recover.contains("Nothing was changed."), "{recover}");

    let (status, project) = run_password_pty(&env, &["project", "add", "new-proj"], None, PASSWORD);
    assert!(!status.success(), "{project}");
    assert_unknown_pty(
        &project,
        &["The project may or may not have been created."],
        "akc status",
    );

    let folder = tempfile::tempdir().unwrap();
    let folder_path = folder.path().to_string_lossy().into_owned();
    let removed = env.run(&["folders", "remove", &folder_path]);
    assert_unknown_stderr(
        &removed,
        &["The folder permission may or may not have been removed."],
        "akc folders",
    );

    stop_fake_server(&env, handle);
    assert_eq!(
        fs::read(env.path().join("vault.bin")).unwrap(),
        vault_before,
        "a fake server wrote the vault"
    );
}

#[test]
fn wrong_old_credentials_stop_before_new_password_and_checks_use_delays() {
    let env = TestEnv::new();
    let before = fs::read(env.path().join("vault.bin")).unwrap();

    for args in [&["password"][..], &["password", "--stolen"][..]] {
        let mut session = PtySession::spawn(&env, args, None);
        assert!(
            session.wait_for("Old password:", Duration::from_secs(10)),
            "{}",
            plain_output(&session.output_string())
        );
        session.write_line(WRONG_PASSWORD);
        assert!(
            session.wait_for("wrong password", Duration::from_secs(30)),
            "{}",
            plain_output(&session.output_string())
        );
        let status = session.wait_exit(Duration::from_secs(30)).unwrap();
        let output = session.finish_output();
        assert!(!status.success(), "{output}");
        assert!(!output.contains("[Enter] use this"), "{output}");
        assert!(!output.contains("Type your password:"), "{output}");
        assert!(
            !output.contains("Write down your new recovery code"),
            "{output}"
        );
        assert!(output.contains("Nothing was changed."), "{output}");
    }

    let wrong_code = RecoveryCode::generate().formatted();
    assert_ne!(wrong_code, template_vault().recovery);
    let mut session = PtySession::spawn(&env, &["recover"], None);
    assert!(session.wait_for("Recovery code:", Duration::from_secs(10)));
    session.write_line(&wrong_code);
    assert!(
        session.wait_for("did not unlock", Duration::from_secs(30)),
        "{}",
        plain_output(&session.output_string())
    );
    let status = session.wait_exit(Duration::from_secs(30)).unwrap();
    let output = session.finish_output();
    assert!(!status.success(), "{output}");
    assert!(!output.contains("[Enter] use this"), "{output}");
    assert!(!output.contains("Type your password:"), "{output}");
    assert!(
        !output.contains("Write down your new recovery code"),
        "{output}"
    );
    assert!(output.contains("Nothing was changed."), "{output}");
    assert_eq!(fs::read(env.path().join("vault.bin")).unwrap(), before);

    let status_output = env.run(&["status"]);
    assert!(
        String::from_utf8_lossy(&status_output.stdout).contains("No approved projects."),
        "{}",
        String::from_utf8_lossy(&status_output.stdout)
    );

    let check_env = TestEnv::new();
    assert!(check_env.run(&["status"]).status.success());
    let wrong_password = Request::CheckPassword {
        password: Zeroizing::new(WRONG_PASSWORD.as_bytes().to_vec()),
    };
    for attempt in 0..2 {
        let started = Instant::now();
        assert!(matches!(
            raw_exchange(&check_env, &wrong_password, Duration::from_secs(30)),
            Response::WrongPassword
        ));
        if attempt == 1 {
            assert!(
                started.elapsed() >= Duration::from_millis(800),
                "second CheckPassword was not delayed: {:?}",
                started.elapsed()
            );
        }
    }
    let right_password = Request::CheckPassword {
        password: Zeroizing::new(PASSWORD.as_bytes().to_vec()),
    };
    assert!(matches!(
        raw_exchange(&check_env, &right_password, Duration::from_secs(30)),
        Response::Ok
    ));
    let wrong_recovery = RecoveryCode::generate();
    let wrong_recovery_request = Request::CheckRecoveryCode {
        code: Zeroizing::new(wrong_recovery.formatted()),
    };
    for attempt in 0..2 {
        let started = Instant::now();
        assert!(matches!(
            raw_exchange(&check_env, &wrong_recovery_request, Duration::from_secs(30)),
            Response::WrongRecoveryCode
        ));
        if attempt == 1 {
            assert!(
                started.elapsed() >= Duration::from_millis(800),
                "second CheckRecoveryCode was not delayed: {:?}",
                started.elapsed()
            );
        }
    }
    let status_output = check_env.run(&["status"]);
    assert!(
        String::from_utf8_lossy(&status_output.stdout).contains("No approved projects."),
        "credential checks created an approval: {}",
        String::from_utf8_lossy(&status_output.stdout)
    );
    assert_eq!(
        fs::read(check_env.path().join("vault.bin")).unwrap(),
        template_vault().bytes
    );
}

#[test]
fn failed_change_after_new_recovery_code_says_it_is_not_valid() {
    let env = TestEnv::new();
    let handle = start_fake_server(&env, |request| match request {
        Request::CheckPassword { .. } | Request::CheckRecoveryCode { .. } => Some(Response::Ok),
        Request::ChangePassword { .. } | Request::Recover { .. } => {
            Some(Response::Error("simulated failure".into()))
        }
        _ => None,
    });

    let (status, stolen, _) =
        drive_password_stolen(&env, PASSWORD, "new stolen strong password 2026");
    assert!(!status.success(), "{stolen}");
    assert!(
        stolen.contains("The recovery code you just wrote down is not valid. Keep your old one."),
        "{stolen}"
    );

    let (status, recover) = drive_recover_typed(
        &env,
        &template_vault().recovery,
        "new recovery strong password 2026",
    );
    assert!(!status.success(), "{recover}");
    assert!(
        recover.contains("The recovery code you just wrote down is not valid. Keep your old one."),
        "{recover}"
    );

    stop_fake_server(&env, handle);
}
