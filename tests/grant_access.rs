mod common;
use common::*;

#[test]
fn damaged_grants_do_not_block_vault_and_revoke_damaged_rekeys_projects() {
    let env = TestEnv::new();
    let old_code = template_vault().recovery.clone();
    add_library_grant(&env, PASSWORD, "healthy-default", "default", false, None);
    add_library_grant(&env, PASSWORD, "healthy-web", "web", false, None);
    let damaged_default =
        add_library_grant(&env, PASSWORD, "damaged-default", "default", false, None);
    let damaged_web = add_library_grant(&env, PASSWORD, "damaged-web", "web", false, None);
    corrupt_vault_grant(&env, &damaged_default.id, true);
    corrupt_vault_grant(&env, &damaged_web.id, false);

    let (status, listed) = run_password_pty(&env, &["grants"], None, PASSWORD);
    assert!(status.success(), "{listed}");
    assert!(listed.contains("healthy-default"), "{listed}");
    assert!(listed.contains("healthy-web"), "{listed}");
    assert!(
        listed.contains(
            "2 damaged grants. They may still work for whoever holds them. To remove them, run: akc revoke --damaged"
        ),
        "{listed}"
    );
    assert!(!listed.contains("damaged-default"), "{listed}");
    assert!(!listed.contains("damaged-web"), "{listed}");

    let new_password = "recovered with damaged grants 2026";
    let mut session = PtySession::spawn(&env, &["recover"], None);
    assert!(session.wait_for("Recovery code:", Duration::from_secs(10)));
    session.write_line(&old_code);
    assert!(session.wait_for("[Enter] use this", Duration::from_secs(10)));
    session.write_line("t");
    assert!(session.wait_for("Type your password:", Duration::from_secs(10)));
    session.write_line(new_password);
    assert!(session.wait_for("Type it once more to confirm:", Duration::from_secs(10)));
    session.write_line(new_password);
    assert!(session.wait_for("Write down your new recovery code", Duration::from_secs(10)));
    assert!(session.wait_for("Type the last 4 characters", Duration::from_secs(10)));
    let new_code = extract_recovery(&session.output_string()).expect("no new recovery code");
    let last_four = RecoveryCode::parse(&new_code).unwrap().last_four();
    session.write_line(&last_four);
    assert!(
        session.wait_for("Recovery complete", Duration::from_secs(30)),
        "recover blocked by damaged grants: {}",
        session.output_string()
    );
    let status = session.wait_exit(Duration::from_secs(30)).unwrap();
    assert!(status.success(), "{}", session.output_string());

    let got = env.run(&["--grant", "healthy-default", "get", "api_key"]);
    assert!(
        got.status.success(),
        "healthy grant failed after recover: {}",
        String::from_utf8_lossy(&got.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&got.stdout).trim(),
        secret("default", "api_key")
    );
    let got_web = env.run(&["--grant", "healthy-web", "get", "api_key"]);
    assert!(got_web.status.success());
    assert_eq!(
        String::from_utf8_lossy(&got_web.stdout).trim(),
        secret("web", "api_key")
    );
    let (status, listed) = run_password_pty(&env, &["grants"], None, new_password);
    assert!(status.success(), "{listed}");
    assert!(listed.contains("healthy-default"), "{listed}");
    assert!(listed.contains("2 damaged grants."), "{listed}");

    let (status, created) = run_password_pty(
        &env,
        &["grant", "new-default", "--project", "default"],
        None,
        new_password,
    );
    assert!(
        status.success(),
        "grant blocked by damaged records: {created}"
    );
    assert!(created.contains("Created grant 'new-default'"), "{created}");

    let (status, deny_name) =
        run_password_pty(&env, &["revoke", "damaged-default"], None, new_password);
    assert!(!status.success(), "{deny_name}");
    assert!(deny_name.contains("revoke --damaged"), "{deny_name}");

    let box_damaged = env.run(&["--grant", "damaged-web", "get", "api_key"]);
    assert_eq!(box_damaged.status.code(), Some(3));
    let box_damaged_err = String::from_utf8_lossy(&box_damaged.stderr);
    assert!(
        box_damaged_err.contains("revoke --damaged"),
        "{box_damaged_err}"
    );

    let (status, damaged_out) =
        run_password_pty(&env, &["revoke", "--damaged"], None, new_password);
    assert!(status.success(), "{damaged_out}");
    assert!(
        damaged_out.contains("Revoked 2 damaged grants."),
        "{damaged_out}"
    );
    assert!(damaged_out.contains("Project 'default':"), "{damaged_out}");
    assert!(damaged_out.contains("Project 'web':"), "{damaged_out}");
    assert!(damaged_out.contains("api_key"), "{damaged_out}");
    assert!(!grant_file_path(&env, "damaged-default").exists());
    assert!(!grant_file_path(&env, "damaged-web").exists());

    for (name, expected) in [
        ("healthy-default", secret("default", "api_key")),
        ("healthy-web", secret("web", "api_key")),
        ("new-default", secret("default", "api_key")),
    ] {
        let got = env.run(&["--grant", name, "get", "api_key"]);
        assert!(
            got.status.success(),
            "grant {name} broke after revoke --damaged: {}",
            String::from_utf8_lossy(&got.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&got.stdout).trim(), expected);
    }
    let (status, listed) = run_password_pty(&env, &["grants"], None, new_password);
    assert!(status.success(), "{listed}");
    assert!(!listed.contains("damaged grant"), "{listed}");

    let (status, none) = run_password_pty(&env, &["revoke", "--damaged"], None, new_password);
    assert!(status.success(), "{none}");
    assert!(none.contains("No damaged grants."), "{none}");
}

#[test]
fn revoke_damaged_names_damaged_grant_key_files() {
    let env = TestEnv::new();
    env.approve_in_terminal("default", PASSWORD);
    create_grant_cli(&env, &["d1", "--project", "default"]);
    fs::write(grant_file_path(&env, "d1"), b"garbage\n").unwrap();
    let (status, output) = run_password_pty(&env, &["revoke", "--damaged"], None, PASSWORD);
    assert!(status.success(), "{output}");
    assert!(output.contains("No damaged grants."), "{output}");
    assert!(
        output.contains("The key file of grant 'd1' is damaged. To remove it, run: akc revoke d1"),
        "{output}"
    );
    let (status, revoked) = run_password_pty(&env, &["revoke", "d1"], None, PASSWORD);
    assert!(status.success(), "{revoked}");
    assert!(!grant_file_path(&env, "d1").exists());
}

#[test]
fn healthy_revoke_removes_only_damaged_record_of_same_project() {
    let env = TestEnv::new();
    let healthy = add_library_grant(&env, PASSWORD, "healthy", "default", false, None);
    let damaged_default = add_library_grant(&env, PASSWORD, "bad-default", "default", false, None);
    let damaged_web = add_library_grant(&env, PASSWORD, "bad-web", "web", false, None);
    corrupt_vault_grant(&env, &damaged_default.id, true);
    corrupt_vault_grant(&env, &damaged_web.id, false);
    let (status, revoked) = run_password_pty(&env, &["revoke", "healthy"], None, PASSWORD);
    assert!(status.success(), "healthy revoke failed: {revoked}");
    assert!(revoked.contains("Revoked grant 'healthy' for project 'default'."));
    assert!(!grant_file_path(&env, "healthy").exists());
    assert!(!grant_file_path(&env, "bad-default").exists());
    assert!(grant_file_path(&env, "bad-web").exists());
    let (status, listed) = run_password_pty(&env, &["grants"], None, PASSWORD);
    assert!(status.success(), "{listed}");
    assert!(
        listed.contains(
            "1 damaged grant. It may still work for whoever holds it. To remove it, run: akc revoke --damaged"
        ),
        "{listed}"
    );
    assert!(!listed.contains("healthy"), "{listed}");
    let lock = env.run(&["lock"]);
    assert!(lock.status.success());
    assert!(
        String::from_utf8_lossy(&lock.stdout)
            .contains("1 grant still works without you. To see it, run: akc grants"),
        "{}",
        String::from_utf8_lossy(&lock.stdout)
    );
    let _ = healthy;
}

#[test]
fn empty_or_non_unicode_grant_env_refuses_usage() {
    let env = TestEnv::new();
    env.approve_in_terminal("default", PASSWORD);
    create_grant_cli(&env, &["agent", "--project", "default"]);
    let folder = tempfile::tempdir().unwrap();
    write_project_file(folder.path(), "project = \"default\"\n");
    let started = shell_started();
    let run_cmd = started.iter().map(String::as_str).collect::<Vec<_>>();
    let mut run_args = vec!["run", "--"];
    run_args.extend(run_cmd.iter());

    let empty = OsStr::new("");
    for args in [
        &["get", "api_key"][..],
        &["list"][..],
        &["set", "new_secret"][..],
        &run_args[..],
    ] {
        let output = run_with_grant_env_os(&env, Some(folder.path()), args, empty);
        assert_eq!(
            output.status.code(),
            Some(2),
            "{args:?}: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("AKC_GRANT"), "{args:?}: {stderr}");
        assert!(stderr.contains("empty"), "{args:?}: {stderr}");
        assert!(output.stdout.is_empty(), "{args:?}");
    }
    let invalid = invalid_unicode_os_string();
    for args in [
        &["get", "api_key"][..],
        &["list"][..],
        &["set", "new_secret"][..],
        &run_args[..],
    ] {
        let output = run_with_grant_env_os(&env, Some(folder.path()), args, &invalid);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("AKC_GRANT"), "{args:?}: {stderr}");
        assert!(stderr.contains("Unicode"), "{args:?}: {stderr}");
        assert!(output.stdout.is_empty(), "{args:?}");
    }
    for bad in [empty, invalid.as_os_str()] {
        let option_wins =
            run_with_grant_env_os(&env, None, &["--grant", "agent", "get", "api_key"], bad);
        assert!(
            option_wins.status.success(),
            "{:?}",
            String::from_utf8_lossy(&option_wins.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&option_wins.stdout).trim(),
            secret("default", "api_key")
        );
    }
    let ignored = run_with_grant_env_os(&env, None, &["status"], empty);
    assert!(ignored.status.success());
    let approved = env.run(&["get", "api_key"]);
    assert!(
        approved.status.success(),
        "{:?}",
        String::from_utf8_lossy(&approved.stderr)
    );
}

#[test]
fn leftover_and_unreadable_grant_files_are_replaced_but_live_ids_refused() {
    let old = grants::GrantCredentials {
        id: crypto::random_bytes::<16>(),
        key: crypto::random_key(),
    };
    let env = TestEnv::new();
    grants::create_new_grant_file(env.path(), "leftover", &old).unwrap();
    let (status, created) = run_password_pty(
        &env,
        &["grant", "leftover", "--project", "default"],
        None,
        PASSWORD,
    );
    assert!(status.success(), "{created}");
    let replaced = grants::read_grant_credentials(env.path(), "leftover").unwrap();
    assert_ne!(replaced.id, old.id);
    let got = env.run(&["--grant", "leftover", "get", "api_key"]);
    assert!(got.status.success());

    let env = TestEnv::new();
    grants::create_new_grant_file(env.path(), "broken", &old).unwrap();
    fs::write(grant_file_path(&env, "broken"), b"not a grant file\n").unwrap();
    let (status, created) = run_password_pty(
        &env,
        &["grant", "broken", "--project", "default"],
        None,
        PASSWORD,
    );
    assert!(status.success(), "{created}");
    let replaced = grants::read_grant_credentials(env.path(), "broken").unwrap();
    assert_ne!(replaced.id, old.id);
    assert!(
        env.run(&["--grant", "broken", "get", "api_key"])
            .status
            .success()
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let env = TestEnv::new();
        grants::create_new_grant_file(env.path(), "unreadable", &old).unwrap();
        let path = grant_file_path(&env, "unreadable");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
        let (status, created) = run_password_pty(
            &env,
            &["grant", "unreadable", "--project", "default"],
            None,
            PASSWORD,
        );
        assert!(status.success(), "{created}");
        let replaced = grants::read_grant_credentials(env.path(), "unreadable").unwrap();
        assert_ne!(replaced.id, old.id);
        assert!(
            env.run(&["--grant", "unreadable", "get", "api_key"])
                .status
                .success()
        );
    }

    let env = TestEnv::new();
    let live = add_library_grant(&env, PASSWORD, "live", "default", false, None);
    let live_text = fs::read_to_string(grant_file_path(&env, "live")).unwrap();
    fs::write(grant_file_path(&env, "busy"), &live_text).unwrap();
    let before = fs::read(env.path().join("vault.bin")).unwrap();
    let (status, refused) = run_password_pty(
        &env,
        &["grant", "busy", "--project", "default"],
        None,
        PASSWORD,
    );
    assert!(!status.success(), "{refused}");
    assert!(
        refused.contains("already exists") || refused.contains("grant file"),
        "{refused}"
    );
    assert_eq!(fs::read(env.path().join("vault.bin")).unwrap(), before);
    assert_eq!(
        fs::read_to_string(grant_file_path(&env, "busy")).unwrap(),
        live_text
    );
    let _ = live;

    let env = TestEnv::new();
    let damaged = add_library_grant(&env, PASSWORD, "damaged", "default", false, None);
    corrupt_vault_grant(&env, &damaged.id, true);
    let before = fs::read(env.path().join("vault.bin")).unwrap();
    let (status, refused) = run_password_pty(
        &env,
        &["grant", "damaged", "--project", "default"],
        None,
        PASSWORD,
    );
    assert!(!status.success(), "{refused}");
    assert!(
        refused.contains("already exists") || refused.contains("grant file"),
        "{refused}"
    );
    assert_eq!(fs::read(env.path().join("vault.bin")).unwrap(), before);
}

#[test]
fn large_revoke_and_grants_lists_fit_or_truncate_with_total() {
    let env = TestEnv::empty();
    let mut vault = Vault::from_bytes(&template_vault().bytes).unwrap();
    let vault_key = vault
        .unlock_vault_key(PASSWORD, KdfParams::PRODUCTION)
        .unwrap();
    let default = vault.open_project(&vault_key, "default").unwrap().unwrap();
    for index in 0..600 {
        let secret_id = crypto::random_bytes::<16>();
        let name = format!("secret_{index:04}");
        let value = format!("fake-big-value-{index}");
        let encrypted_name = crypto::encrypt(
            &default.key,
            name.as_bytes(),
            &test_secret_ad(&vault.vault_id, &default.id, &secret_id, b"secret-name"),
        )
        .unwrap();
        let mut value_ad = test_ad(
            akc::format::VAULT_AD_PREFIX,
            &vault.vault_id,
            &default.id,
            &secret_id,
            akc::format::FIELD_SECRET_CURRENT,
        );
        value_ad.extend_from_slice(&1u32.to_be_bytes());
        value_ad.push(0);
        value_ad.extend_from_slice(&0u64.to_be_bytes());
        let encrypted_value = crypto::encrypt(&default.key, value.as_bytes(), &value_ad).unwrap();
        vault
            .projects
            .iter_mut()
            .find(|project| project.id == default.id)
            .unwrap()
            .secrets
            .push(SecretRecord {
                id: secret_id,
                encrypted_name,
                current_version: 1,
                encrypted_value,
                deleted_at: None,
                versions: Vec::new(),
            });
    }
    let credentials = grants::GrantCredentials {
        id: crypto::random_bytes::<16>(),
        key: crypto::random_key(),
    };
    vault
        .add_grant(
            &vault_key,
            akc::vault::NewGrant {
                name: "big",
                project: "default",
                write: false,
                created: 1,
                expires_at: None,
                credentials: &credentials,
            },
        )
        .unwrap();
    fs::write(env.path().join("vault.bin"), vault.to_bytes().unwrap()).unwrap();
    grants::create_new_grant_file(env.path(), "big", &credentials).unwrap();

    let (status, revoked) = run_password_pty(&env, &["revoke", "big"], None, PASSWORD);
    assert!(status.success(), "large revoke reply failed: {revoked}");
    assert!(revoked.contains("Revoked grant 'big'"), "{revoked}");
    assert!(revoked.contains("... and 103 more"), "{revoked}");
    assert!(revoked.contains("secret_0497"), "{revoked}");
    assert!(!revoked.contains("secret_0498"), "{revoked}");
    assert!(!revoked.contains("secret_0599"), "{revoked}");

    let damaged = add_library_grant(&env, PASSWORD, "big-damaged", "default", false, None);
    corrupt_vault_grant(&env, &damaged.id, false);
    let (status, revoked) = run_password_pty(&env, &["revoke", "--damaged"], None, PASSWORD);
    assert!(status.success(), "large damaged revoke failed: {revoked}");
    assert!(revoked.contains("Revoked 1 damaged grant."), "{revoked}");
    assert!(revoked.contains("Project 'default':"), "{revoked}");
    assert!(revoked.contains("... and 103 more"), "{revoked}");

    let env = TestEnv::empty();
    let mut vault = Vault::from_bytes(&template_vault().bytes).unwrap();
    let vault_key = vault
        .unlock_vault_key(PASSWORD, KdfParams::PRODUCTION)
        .unwrap();
    let long_project = "p".repeat(250);
    let project = vault.add_project(&vault_key, &long_project).unwrap();
    vault
        .set_secret(
            &project.id,
            &project.key,
            "api_key",
            b"fake-long-value",
            false,
        )
        .unwrap();
    for index in 0..250 {
        let name = format!("g{index:03}");
        let credentials = grants::GrantCredentials {
            id: crypto::random_bytes::<16>(),
            key: crypto::random_key(),
        };
        let details = grants::GrantDetails {
            project_key: Zeroizing::new(*project.key),
            project_name: long_project.clone(),
            grant_name: name,
            write: false,
            created: 1,
            expires_at: None,
        };
        let hkdf = Hkdf::<Sha256>::new(None, &credentials.key[..]);
        let mut box_key = Zeroizing::new([0u8; crypto::KEY_LEN]);
        hkdf.expand(akc::format::GRANT_BOX_KEY_INFO, box_key.as_mut())
            .unwrap();
        let grant_box = crypto::encrypt(
            &box_key,
            &grants::encode_details(&details).unwrap(),
            &test_grant_ad(&vault.vault_id, &project.id, &credentials.id, b"grant-box"),
        )
        .unwrap();
        let owner_copy = crypto::encrypt(
            &vault_key,
            &grants::encode_owner_payload(&credentials.key, &details).unwrap(),
            &test_grant_ad(
                &vault.vault_id,
                &project.id,
                &credentials.id,
                b"grant-owner",
            ),
        )
        .unwrap();
        vault.grants.push(GrantRecord {
            id: credentials.id,
            project_id: project.id,
            grant_box,
            owner_copy,
        });
    }
    fs::write(env.path().join("vault.bin"), vault.to_bytes().unwrap()).unwrap();
    let (status, listed) = run_password_pty(&env, &["grants"], None, PASSWORD);
    assert!(status.success(), "large grants list failed: {listed}");
    assert!(listed.contains("NAME"), "{listed}");
    assert!(listed.contains("g000"), "{listed}");
    assert!(listed.contains("g249"), "{listed}");
    assert!(
        listed.len() > 64 * 1024,
        "test list was not large: {}",
        listed.len()
    );
    let rows = listed.lines().filter(|line| line.starts_with('g')).count();
    assert_eq!(rows, 250, "{listed}");
}

#[test]
fn grant_history_trash_delete_undo_and_new_grants_rules() {
    let env = TestEnv::new();
    create_grant_cli(&env, &["reader", "--project", "default"]);
    create_grant_cli(&env, &["writer", "--project", "default", "--write"]);
    let saved = env.run_with_input(
        &["--grant", "writer", "set", "g_secret"],
        Some(b"fake-grant-value-321"),
    );
    assert!(saved.status.success());
    let history = env.run(&["--grant", "reader", "history", "g_secret"]);
    assert!(history.status.success());
    let history_out = String::from_utf8_lossy(&history.stdout);
    assert!(history_out.contains("current"), "{history_out}");
    assert!(!history_out.contains("fake-grant-value-321"));
    let trash = env.run(&["--grant", "reader", "trash"]);
    assert!(trash.status.success());
    assert!(String::from_utf8_lossy(&trash.stdout).contains("is empty"));
    let read_only_delete = env.run(&["--grant", "reader", "delete", "g_secret"]);
    assert_eq!(read_only_delete.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&read_only_delete.stderr).contains("read-only"));
    let read_only_undo = env.run(&["--grant", "reader", "undo", "g_secret"]);
    assert_eq!(read_only_undo.status.code(), Some(3));
    let deleted = env.run(&["--grant", "writer", "delete", "g_secret"]);
    assert!(
        deleted.status.success(),
        "{:?}",
        String::from_utf8_lossy(&deleted.stderr)
    );
    assert!(String::from_utf8_lossy(&deleted.stdout).contains("Deleted secret 'g_secret'"));
    let deleted_get = env.run(&["--grant", "reader", "get", "g_secret"]);
    assert_eq!(deleted_get.status.code(), Some(1));
    let deleted_get_err = String::from_utf8_lossy(&deleted_get.stderr);
    assert!(deleted_get_err.contains("was deleted"), "{deleted_get_err}");
    assert!(
        deleted_get_err.contains("undo g_secret"),
        "{deleted_get_err}"
    );
    let deleted_history = env.run(&["--grant", "reader", "history", "g_secret"]);
    assert!(deleted_history.status.success());
    assert!(String::from_utf8_lossy(&deleted_history.stdout).contains("deleted"));
    let deleted_trash = env.run(&["--grant", "reader", "trash"]);
    assert!(deleted_trash.status.success());
    assert!(String::from_utf8_lossy(&deleted_trash.stdout).contains("g_secret"));
    let undone = env.run(&["--grant", "writer", "undo", "g_secret"]);
    assert!(
        undone.status.success(),
        "{:?}",
        String::from_utf8_lossy(&undone.stderr)
    );
    let got = env.run(&["--grant", "reader", "get", "g_secret"]);
    assert_eq!(
        String::from_utf8_lossy(&got.stdout).trim(),
        "fake-grant-value-321"
    );
    let mismatch = env.run(&[
        "--grant",
        "reader",
        "history",
        "g_secret",
        "--project",
        "web",
    ]);
    assert_eq!(mismatch.status.code(), Some(3));
    let mismatch_err = String::from_utf8_lossy(&mismatch.stderr);
    assert!(
        mismatch_err.contains("'default'") && mismatch_err.contains("'web'"),
        "{mismatch_err}"
    );
    let trash_mismatch = env.run(&["--grant", "reader", "trash", "--project", "web"]);
    assert_eq!(trash_mismatch.status.code(), Some(3));
    let forever_grant = env.run(&["--grant", "writer", "delete", "g_secret", "--forever"]);
    assert_eq!(forever_grant.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&forever_grant.stderr).contains("cannot use a grant"));
    assert!(
        env.run(&["--grant", "reader", "get", "g_secret"])
            .status
            .success()
    );
    let forever_env = run_with_grant_env(&env, &["delete", "g_secret", "--forever"], "writer");
    assert_eq!(forever_env.status.code(), Some(3));
    let password_grant = env.run(&["--grant", "reader", "password"]);
    assert_eq!(password_grant.status.code(), Some(2));
}

#[test]
fn revoke_reencrypts_history_and_trash_and_lists_deleted_names() {
    let env = TestEnv::new();
    env.approve_in_terminal("default", PASSWORD);
    let first = env.run_with_input(&["set", "live_secret"], Some(b"fake-live-one"));
    assert!(first.status.success());
    let second = env.run_with_input(&["set", "live_secret", "--replace"], Some(b"fake-live-two"));
    assert!(second.status.success());
    let gone = env.run_with_input(&["set", "gone_secret"], Some(b"fake-gone-value"));
    assert!(gone.status.success());
    let deleted = env.run(&["delete", "gone_secret"]);
    assert!(deleted.status.success());
    create_grant_cli(&env, &["agent", "--project", "default"]);
    let (status, revoked) = run_password_pty(&env, &["revoke", "agent"], None, PASSWORD);
    assert!(status.success(), "{revoked}");
    assert!(revoked.contains("gone_secret (deleted)"), "{revoked}");
    assert!(revoked.contains("live_secret"), "{revoked}");
    let undo_live = env.run(&["undo", "live_secret"]);
    assert!(
        undo_live.status.success(),
        "{:?}",
        String::from_utf8_lossy(&undo_live.stderr)
    );
    let got_live = env.run(&["get", "live_secret"]);
    assert_eq!(
        String::from_utf8_lossy(&got_live.stdout).trim(),
        "fake-live-one"
    );
    let get_gone = env.run(&["get", "gone_secret"]);
    assert_eq!(get_gone.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&get_gone.stderr).contains("was deleted"));
    let undo_gone = env.run(&["undo", "gone_secret"]);
    assert!(
        undo_gone.status.success(),
        "{:?}",
        String::from_utf8_lossy(&undo_gone.stderr)
    );
    let got_gone = env.run(&["get", "gone_secret"]);
    assert_eq!(
        String::from_utf8_lossy(&got_gone.stdout).trim(),
        "fake-gone-value"
    );
    let history = env.run(&["history", "live_secret"]);
    assert!(history.status.success());
    let history_out = String::from_utf8_lossy(&history.stdout);
    assert!(history_out.contains("current"), "{history_out}");
    assert!(!history_out.contains("fake-live-one"));
    assert!(!history_out.contains("fake-live-two"));
}

#[test]
fn revoke_damaged_drops_whole_projects_from_report_instead_of_refusing() {
    let env = TestEnv::empty();
    let mut vault = Vault::from_bytes(&template_vault().bytes).unwrap();
    let vault_key = vault
        .unlock_vault_key(PASSWORD, KdfParams::PRODUCTION)
        .unwrap();
    let mut project_ids = Vec::new();
    for index in 0..220 {
        let name = format!("{index:0>250}");
        let project = vault.add_project(&vault_key, &name).unwrap();
        project_ids.push(project.id);
    }
    for project_id in project_ids {
        let id = crypto::random_bytes::<16>();
        vault.grants.push(GrantRecord {
            id,
            project_id,
            grant_box: vec![1],
            owner_copy: vec![1],
        });
    }
    fs::write(env.path().join("vault.bin"), vault.to_bytes().unwrap()).unwrap();
    let (status, output) = run_password_pty(&env, &["revoke", "--damaged"], None, PASSWORD);
    assert!(status.success(), "{output}");
    assert!(output.contains("Revoked 220 damaged grants."), "{output}");
    let shown_projects = output
        .lines()
        .filter(|line| line.trim_start().starts_with("Project '"))
        .count();
    assert!(
        shown_projects > 0 && shown_projects < 220,
        "{shown_projects}"
    );
    assert!(
        output.contains("... and ") && output.contains(" more"),
        "{output}"
    );
    assert!(!output.contains("too much to report"), "{output}");
    let reloaded = Vault::from_bytes(&fs::read(env.path().join("vault.bin")).unwrap()).unwrap();
    assert_eq!(reloaded.scan_grants(&vault_key).damaged.len(), 0);
    let (status, listed) = run_password_pty(&env, &["grants"], None, PASSWORD);
    assert!(status.success(), "{listed}");
    assert!(listed.contains("No grants."), "{listed}");
}

#[test]
fn copied_grant_file_under_another_name_is_unknown() {
    let env = TestEnv::new();
    add_library_grant(&env, PASSWORD, "real", "default", false, None);
    fs::copy(
        grant_file_path(&env, "real"),
        grant_file_path(&env, "alias"),
    )
    .unwrap();

    let alias = env.run(&["--grant", "alias", "get", "api_key"]);
    assert_eq!(alias.status.code(), Some(3), "{alias:?}");
    assert!(alias.stdout.is_empty(), "{alias:?}");
    let alias_err = String::from_utf8_lossy(&alias.stderr);
    assert!(alias_err.contains("alias"), "{alias_err}");
    assert!(alias_err.contains("unknown or was revoked"), "{alias_err}");

    let real = env.run(&["--grant", "real", "get", "api_key"]);
    assert!(
        real.status.success(),
        "{}",
        String::from_utf8_lossy(&real.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&real.stdout).trim(),
        secret("default", "api_key")
    );
}

#[test]
fn healthy_revoke_keeps_a_damaged_file_holding_another_grant() {
    let env = TestEnv::new();
    create_grant_cli(&env, &["agent", "--project", "default"]);
    create_grant_cli(&env, &["other", "--project", "web"]);
    fs::copy(
        grant_file_path(&env, "other"),
        grant_file_path(&env, "agent"),
    )
    .unwrap();
    let before = fs::read(grant_file_path(&env, "agent")).unwrap();
    let (status, output) = run_password_pty(&env, &["revoke", "agent"], None, PASSWORD);
    assert!(status.success(), "{output}");
    assert!(
        output.contains("Revoked grant 'agent' for project 'default'."),
        "{output}"
    );
    assert_eq!(
        fs::read(grant_file_path(&env, "agent")).unwrap(),
        before,
        "revoke deleted a file holding another valid grant"
    );
}

#[test]
fn repeated_and_misplaced_grant_option_says_given_twice() {
    let env = TestEnv::new();
    let cases: Vec<Vec<&str>> = vec![
        vec!["--grant", "a", "--grant", "b", "get", "api_key"],
        vec!["--grant=a", "--grant=b", "list"],
        vec!["--grant", "a", "get", "api_key", "--grant", "b"],
        vec!["--grant=a", "list", "--grant=b"],
    ];
    for args in cases {
        let output = env.run(&args);
        assert_eq!(output.status.code(), Some(2), "{args:?}: {output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("--grant was given twice"),
            "{args:?}: {stderr}"
        );
    }
}
