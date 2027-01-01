mod common;
use common::*;

#[test]
fn grant_commands_create_list_revoke_and_show_prompts() {
    let env = TestEnv::new();
    let mut session = PtySession::spawn(&env, &["grant", "agent-1"], None);
    assert!(
        session.wait_for("Vault password:", Duration::from_secs(10)),
        "no grant prompt: {}",
        plain_output(&session.output_string())
    );
    let prompt = plain_output(&session.output_string());
    assert!(
        prompt.contains("Grant 'agent-1' for project 'default':"),
        "{prompt}"
    );
    assert!(
        prompt.contains("agent-1 can read every secret in project 'default'."),
        "{prompt}"
    );
    assert!(
        prompt.contains("It works in any folder and without you."),
        "{prompt}"
    );
    assert!(prompt.contains("It expires in 30 days."), "{prompt}");
    assert!(prompt.contains("Ctrl-C"), "{prompt}");
    assert!(!prompt.contains(akc::format::GRANT_FILE_PREFIX), "{prompt}");
    session.write_line(PASSWORD);
    let status = session.wait_exit(Duration::from_secs(30)).unwrap();
    assert!(
        status.success(),
        "grant failed: {}",
        session.output_string()
    );
    let _ = session.wait_for(
        "Try: akc --grant agent-1 get SECRET_NAME",
        Duration::from_secs(5),
    );
    let created = plain_output(&session.output_string());
    assert!(
        created.contains("Created grant 'agent-1' for project 'default'."),
        "{created}"
    );
    assert!(
        created.contains("Try: akc --grant agent-1 get SECRET_NAME"),
        "{created}"
    );
    let file_path = grant_file_path(&env, "agent-1");
    let file_text = fs::read_to_string(&file_path).unwrap();
    assert!(file_text.starts_with(akc::format::GRANT_FILE_PREFIX));
    assert_eq!(file_text.lines().count(), 1);
    let key_hex = grant_key_hex(&env, "agent-1");
    assert_eq!(key_hex.len(), 64);
    assert!(!created.contains(&key_hex));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = fs::metadata(env.path().join("grants"))
            .unwrap()
            .permissions()
            .mode();
        let file_mode = fs::metadata(&file_path).unwrap().permissions().mode();
        assert_eq!(dir_mode & 0o077, 0, "grants dir mode {dir_mode:o}");
        assert_eq!(file_mode & 0o077, 0, "grant file mode {file_mode:o}");
    }

    let (status, listed) = run_password_pty(&env, &["grants"], None, PASSWORD);
    assert!(status.success(), "{listed}");
    assert!(listed.contains("NAME"), "{listed}");
    assert!(listed.contains("PROJECT"), "{listed}");
    assert!(listed.contains("ACCESS"), "{listed}");
    assert!(listed.contains("EXPIRES"), "{listed}");
    assert!(listed.contains("agent-1"), "{listed}");
    assert!(listed.contains("default"), "{listed}");
    assert!(listed.contains("read-only"), "{listed}");
    assert!(
        listed.contains("in 29 days") || listed.contains("in 30 days"),
        "{listed}"
    );
    assert!(!listed.contains(&key_hex));
    assert!(!listed.contains(DEFAULT_API_KEY));

    let mut session = PtySession::spawn(
        &env,
        &[
            "grant",
            "web-agent",
            "--project",
            "web",
            "--write",
            "--expires",
            "never",
        ],
        None,
    );
    assert!(session.wait_for("Vault password:", Duration::from_secs(10)));
    let prompt = plain_output(&session.output_string());
    assert!(
        prompt.contains("web-agent can read and change every secret in project 'web'."),
        "{prompt}"
    );
    assert!(prompt.contains("It never expires."), "{prompt}");
    session.write_line(PASSWORD);
    let status = session.wait_exit(Duration::from_secs(30)).unwrap();
    assert!(status.success(), "{}", session.output_string());
    let created_web = plain_output(&session.output_string());
    assert!(created_web.contains("Created grant 'web-agent' for project 'web'."));

    let (status, listed) = run_password_pty(&env, &["grants"], None, PASSWORD);
    assert!(status.success(), "{listed}");
    assert!(listed.contains("web-agent"), "{listed}");
    assert!(listed.contains("web"), "{listed}");
    assert!(listed.contains("read/write"), "{listed}");
    assert!(listed.contains("never"), "{listed}");

    let web_file_before = fs::read_to_string(grant_file_path(&env, "web-agent")).unwrap();
    let (status, duplicate) = run_password_pty(
        &env,
        &["grant", "web-agent", "--project", "default"],
        None,
        PASSWORD,
    );
    assert!(!status.success(), "{duplicate}");
    assert!(duplicate.contains("already exists"), "{duplicate}");
    assert_eq!(
        fs::read_to_string(grant_file_path(&env, "web-agent")).unwrap(),
        web_file_before
    );

    let (status, revoked) = run_password_pty(&env, &["revoke", "agent-1"], None, PASSWORD);
    assert!(status.success(), "{revoked}");
    assert!(
        revoked.contains("Revoked grant 'agent-1' for project 'default'."),
        "{revoked}"
    );
    assert!(
        revoked.contains("Replace these secrets at their source:"),
        "{revoked}"
    );
    for secret_name in ["api_key", "db_password", "trailing_newline"] {
        assert!(revoked.contains(secret_name), "{revoked}");
    }
    assert!(!revoked.contains(DEFAULT_API_KEY));
    assert!(!revoked.contains(&key_hex));
    assert!(!file_path.exists());

    let (status, listed) = run_password_pty(&env, &["grants"], None, PASSWORD);
    assert!(status.success(), "{listed}");
    assert!(listed.contains("web-agent"), "{listed}");
    assert!(!listed.contains("agent-1"), "{listed}");

    let (status, unknown) = run_password_pty(&env, &["revoke", "nope"], None, PASSWORD);
    assert!(!status.success(), "{unknown}");
    assert!(unknown.contains("no grant named 'nope'"), "{unknown}");
}

#[test]
fn grant_option_environment_usage_and_operations() {
    let env = TestEnv::new();
    create_grant_cli(&env, &["reader", "--project", "default"]);
    create_grant_cli(&env, &["writer", "--project", "default", "--write"]);
    create_grant_cli(&env, &["web-grant", "--project", "web", "--write"]);

    let got = env.run(&["--grant", "reader", "get", "api_key"]);
    assert!(
        got.status.success(),
        "{:?}",
        String::from_utf8_lossy(&got.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&got.stdout).trim(),
        secret("default", "api_key")
    );

    let env_got = run_with_grant_env(&env, &["get", "db_password"], "reader");
    assert!(env_got.status.success());
    assert_eq!(
        String::from_utf8_lossy(&env_got.stdout).trim(),
        secret("default", "db_password")
    );

    let env_web = run_with_grant_env(&env, &["get", "api_key"], "web-grant");
    assert!(env_web.status.success());
    assert_eq!(
        String::from_utf8_lossy(&env_web.stdout).trim(),
        secret("web", "api_key")
    );

    let option_wins = run_with_grant_env(&env, &["--grant", "reader", "get", "api_key"], "ghost");
    assert!(option_wins.status.success());
    assert_eq!(
        String::from_utf8_lossy(&option_wins.stdout).trim(),
        secret("default", "api_key")
    );

    let env_ignored = run_with_grant_env(&env, &["status"], "ghost");
    assert!(env_ignored.status.success());
    let refused_flag = env.run(&["--grant", "reader", "status"]);
    assert_eq!(refused_flag.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&refused_flag.stderr).contains("--grant can only be used"));
    let refused_grants = env.run(&["--grant", "reader", "grants"]);
    assert_eq!(refused_grants.status.code(), Some(2));

    let listed = env.run(&["--grant", "reader", "list"]);
    assert!(listed.status.success());
    let names = String::from_utf8_lossy(&listed.stdout);
    for name in ["api_key", "db_password", "trailing_newline"] {
        assert!(names.contains(name), "{names}");
    }

    let saved = env.run_with_input(
        &["--grant", "writer", "set", "new_secret"],
        Some(b"fake-new-secret-value"),
    );
    assert!(
        saved.status.success(),
        "{}",
        String::from_utf8_lossy(&saved.stderr)
    );
    assert!(
        String::from_utf8_lossy(&saved.stdout).contains("Saved 'new_secret' in project 'default'.")
    );
    let got_new = env.run(&["--grant", "reader", "get", "new_secret"]);
    assert!(got_new.status.success());
    assert_eq!(
        String::from_utf8_lossy(&got_new.stdout).trim(),
        "fake-new-secret-value"
    );
    let exists = env.run_with_input(
        &["--grant", "writer", "set", "new_secret"],
        Some(b"fake-second-value"),
    );
    assert!(!exists.status.success());
    let exists_err = String::from_utf8_lossy(&exists.stderr);
    assert!(
        exists_err.contains("already exists in project 'default'"),
        "{exists_err}"
    );
    assert!(
        exists_err.contains("--grant writer set new_secret --replace"),
        "{exists_err}"
    );
    let replaced = env.run_with_input(
        &["--grant", "writer", "set", "new_secret", "--replace"],
        Some(b"fake-replaced-value"),
    );
    assert!(replaced.status.success());
    let got_replaced = env.run(&["--grant", "reader", "get", "new_secret"]);
    assert_eq!(
        String::from_utf8_lossy(&got_replaced.stdout).trim(),
        "fake-replaced-value"
    );

    let vault_before = fs::read(env.path().join("vault.bin")).unwrap();
    let read_only = env.run_with_input(
        &["--grant", "reader", "set", "blocked"],
        Some(b"fake-blocked-write-value"),
    );
    assert_eq!(read_only.status.code(), Some(3));
    let read_only_err = String::from_utf8_lossy(&read_only.stderr);
    assert!(read_only_err.contains("read-only"), "{read_only_err}");
    assert!(read_only_err.contains("revoke reader"), "{read_only_err}");
    assert!(
        read_only_err.contains("grant reader --write"),
        "{read_only_err}"
    );
    assert!(read_only.stdout.is_empty());
    assert!(!read_only_err.contains("fake-blocked-write-value"));
    assert_eq!(
        fs::read(env.path().join("vault.bin")).unwrap(),
        vault_before
    );

    let folder = tempfile::tempdir().unwrap();
    write_project_file(
        folder.path(),
        "project = \"default\"\n[env]\nAPI_KEY = \"api_key\"\n",
    );
    let cmd = shell_byte_len("API_KEY");
    let mut args: Vec<&str> = vec!["--grant", "reader", "run", "--"];
    args.extend(cmd.iter().map(String::as_str));
    let ran = env.run_in(folder.path(), &args);
    assert!(
        ran.status.success(),
        "grant run failed: {}",
        String::from_utf8_lossy(&ran.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&ran.stdout).trim(),
        DEFAULT_API_KEY.len().to_string()
    );
    let folders = env.run(&["folders"]);
    assert!(folders.status.success());
    assert!(String::from_utf8_lossy(&folders.stdout).contains("No folders are allowed."));

    write_project_file(
        folder.path(),
        "project = \"default\"\n[env]\nMISSING = \"no_such_secret\"\n",
    );
    let missing = env.run_in(folder.path(), &args);
    assert_eq!(missing.status.code(), Some(1));
    let missing_err = String::from_utf8_lossy(&missing.stderr);
    assert!(
        missing_err.contains("Missing secrets in project 'default': no_such_secret"),
        "{missing_err}"
    );

    let mismatch = env.run(&["--grant", "reader", "get", "api_key", "--project", "web"]);
    assert_eq!(mismatch.status.code(), Some(3));
    let mismatch_err = String::from_utf8_lossy(&mismatch.stderr);
    assert!(mismatch_err.contains("'default'"), "{mismatch_err}");
    assert!(mismatch_err.contains("'web'"), "{mismatch_err}");
    assert!(mismatch.stdout.is_empty());

    write_project_file(
        folder.path(),
        "project = \"web\"\n[env]\nAPI_KEY = \"api_key\"\n",
    );
    let mut run_args: Vec<&str> = vec!["--grant", "reader", "run", "--"];
    let started = shell_started();
    run_args.extend(started.iter().map(String::as_str));
    let run_mismatch = env.run_in(folder.path(), &run_args);
    assert_eq!(run_mismatch.status.code(), Some(3));
    let run_mismatch_err = String::from_utf8_lossy(&run_mismatch.stderr);
    assert!(run_mismatch_err.contains("'default'"), "{run_mismatch_err}");
    assert!(run_mismatch_err.contains("'web'"), "{run_mismatch_err}");
    assert!(!String::from_utf8_lossy(&run_mismatch.stdout).contains("started"));

    let unknown = env.run(&["--grant", "ghost", "get", "api_key"]);
    assert_eq!(unknown.status.code(), Some(3));
    let unknown_err = String::from_utf8_lossy(&unknown.stderr);
    assert!(
        unknown_err.contains("unknown or was revoked"),
        "{unknown_err}"
    );
    assert!(unknown_err.contains("akc grants"), "{unknown_err}");
    assert!(unknown.stdout.is_empty());

    let invalid_env = run_with_grant_env(&env, &["get", "api_key"], "Bad!");
    assert_eq!(invalid_env.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&invalid_env.stderr).contains("grant name"));
}

#[test]
fn grant_expired_damaged_and_no_fallback_while_approved() {
    let expired_env = TestEnv::from_vault_bytes(&template_vault().bytes);
    add_library_grant(&expired_env, PASSWORD, "old", "default", false, Some(1));
    let expired = expired_env.run(&["--grant", "old", "get", "api_key"]);
    assert_eq!(expired.status.code(), Some(3));
    let expired_err = String::from_utf8_lossy(&expired.stderr);
    assert!(expired_err.contains("expired"), "{expired_err}");
    assert!(expired_err.contains("revoke old"), "{expired_err}");
    assert!(expired_err.contains("grant old"), "{expired_err}");
    assert!(expired.stdout.is_empty());
    let (status, listed) = run_password_pty(&expired_env, &["grants"], None, PASSWORD);
    assert!(status.success(), "{listed}");
    assert!(listed.contains("old"), "{listed}");
    assert!(listed.contains("expired"), "{listed}");
    expired_env.approve_in_terminal("default", PASSWORD);
    let still_refused = expired_env.run(&["--grant", "old", "get", "api_key"]);
    assert_eq!(still_refused.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&still_refused.stderr).contains("expired"));
    assert!(still_refused.stdout.is_empty());

    let damaged_file_env = TestEnv::new();
    create_grant_cli(&damaged_file_env, &["broken", "--project", "default"]);
    fs::write(grant_file_path(&damaged_file_env, "broken"), "garbage\n").unwrap();
    let damaged = damaged_file_env.run(&["--grant", "broken", "get", "api_key"]);
    assert_eq!(damaged.status.code(), Some(3));
    let damaged_err = String::from_utf8_lossy(&damaged.stderr);
    assert!(damaged_err.contains("damaged"), "{damaged_err}");
    assert!(damaged_err.contains("revoke broken"), "{damaged_err}");
    assert!(damaged.stdout.is_empty());

    let box_env = TestEnv::new();
    add_library_grant(&box_env, PASSWORD, "boxed", "default", false, None);
    let mut vault =
        Vault::from_bytes(&fs::read(box_env.path().join("vault.bin")).unwrap()).unwrap();
    vault.grants[0].grant_box[0] ^= 1;
    fs::write(box_env.path().join("vault.bin"), vault.to_bytes().unwrap()).unwrap();
    let (status, listed) = run_password_pty(&box_env, &["grants"], None, PASSWORD);
    assert!(status.success(), "{listed}");
    assert!(
        listed.contains(
            "1 damaged grant. It may still work for whoever holds it. To remove it, run: akc revoke --damaged"
        ),
        "{listed}"
    );
    assert!(!listed.contains("NAME  PROJECT"), "{listed}");
    let (status, revoke) = run_password_pty(&box_env, &["revoke", "boxed"], None, PASSWORD);
    assert!(!status.success(), "{revoke}");
    assert!(revoke.contains("revoke --damaged"), "{revoke}");
    let denied = box_env.run(&["--grant", "boxed", "get", "api_key"]);
    assert_eq!(denied.status.code(), Some(3));
    let denied_err = String::from_utf8_lossy(&denied.stderr);
    assert!(denied_err.contains("damaged"), "{denied_err}");
    assert!(denied_err.contains("revoke --damaged"), "{denied_err}");
    assert!(denied.stdout.is_empty());
}

#[test]
fn grant_works_after_lock_and_background_restart() {
    let env = TestEnv::new();
    add_library_grant(&env, PASSWORD, "one", "default", false, None);
    add_library_grant(&env, PASSWORD, "two", "web", false, None);
    let lock = env.run(&["lock"]);
    assert!(lock.status.success());
    let lock_out = String::from_utf8_lossy(&lock.stdout);
    assert!(
        lock_out.contains("2 grants still work without you. To see them, run: akc grants"),
        "{lock_out}"
    );
    let first = env.run(&["--grant", "one", "get", "api_key"]);
    assert!(
        first.status.success(),
        "{:?}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&first.stdout).trim(),
        secret("default", "api_key")
    );
    let second = env.run(&["--grant", "two", "get", "api_key"]);
    assert!(second.status.success());
    assert_eq!(
        String::from_utf8_lossy(&second.stdout).trim(),
        secret("web", "api_key")
    );
    env.kill_daemon();
    let restarted = env.run(&["--grant", "one", "get", "db_password"]);
    assert!(
        restarted.status.success(),
        "grant failed after daemon restart: {}",
        String::from_utf8_lossy(&restarted.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&restarted.stdout).trim(),
        secret("default", "db_password")
    );
    let (status, listed) = run_password_pty(&env, &["grants"], None, PASSWORD);
    assert!(status.success(), "{listed}");
    assert!(listed.contains("one") && listed.contains("two"));
}

#[test]
fn revoke_keeps_approval_deadline_folder_and_other_grants_working() {
    let env = TestEnv::new();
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
    assert!(
        approved.contains(
            "Allowed this folder to use 'default', and approved 'default' for 5 minutes."
        ),
        "{approved}"
    );
    let before_status = env.run(&["status"]);
    let before =
        parse_remaining_seconds(&String::from_utf8_lossy(&before_status.stdout), "default");

    create_grant_cli(&env, &["agent", "--project", "default"]);
    create_grant_cli(&env, &["other", "--project", "default"]);
    let read_only = env.run_with_input(
        &["--grant", "agent", "set", "blocked"],
        Some(b"fake-blocked-write"),
    );
    assert_eq!(read_only.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&read_only.stderr).contains("read-only"));
    assert!(read_only.stdout.is_empty());
    let not_written = env.run(&["get", "blocked"]);
    assert_eq!(not_written.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&not_written.stderr).contains("not found"));
    let (status, revoked) = run_password_pty(&env, &["revoke", "agent"], None, PASSWORD);
    assert!(status.success(), "{revoked}");
    assert!(
        revoked.contains("Revoked grant 'agent' for project 'default'."),
        "{revoked}"
    );

    let after_status = env.run(&["status"]);
    let after = parse_remaining_seconds(&String::from_utf8_lossy(&after_status.stdout), "default");
    assert!(
        after <= before,
        "approval deadline extended: before {before}, after {after}"
    );
    assert!(after > 0, "approval should still be active: after {after}");

    let got = env.run(&["get", "api_key"]);
    assert!(
        got.status.success(),
        "approval did not carry on: {}",
        String::from_utf8_lossy(&got.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&got.stdout).trim(),
        secret("default", "api_key")
    );
    let ran = run_shell(&env, folder.path(), &shell_byte_len("API_KEY"));
    assert!(
        ran.status.success(),
        "allowed folder did not carry on: {}",
        String::from_utf8_lossy(&ran.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&ran.stdout).trim(),
        DEFAULT_API_KEY.len().to_string()
    );
    let other = env.run(&["--grant", "other", "get", "api_key"]);
    assert!(other.status.success());
    assert_eq!(
        String::from_utf8_lossy(&other.stdout).trim(),
        secret("default", "api_key")
    );
    let revoked_grant = env.run(&["--grant", "agent", "get", "api_key"]);
    assert_eq!(revoked_grant.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&revoked_grant.stderr).contains("revoked"));
    assert!(revoked_grant.stdout.is_empty());

    let lock = env.run(&["lock"]);
    assert!(lock.status.success());
    assert!(
        String::from_utf8_lossy(&lock.stdout)
            .contains("1 grant still works without you. To see it, run: akc grants")
    );
    let (status, approved_again) =
        run_password_pty(&env, &["approve", "default"], Some(folder.path()), PASSWORD);
    assert!(status.success(), "{approved_again}");
    assert!(
        !approved_again.contains("for the first time"),
        "{approved_again}"
    );
    assert!(
        approved_again.contains("Approved 'default' for 8 hours."),
        "{approved_again}"
    );
    let ran_again = run_shell(&env, folder.path(), &shell_byte_len("API_KEY"));
    assert!(ran_again.status.success());
    assert_eq!(
        String::from_utf8_lossy(&ran_again.stdout).trim(),
        DEFAULT_API_KEY.len().to_string()
    );
}

#[test]
fn revoke_reports_later_step_failures_and_still_revokes() {
    let env = TestEnv::new();
    create_grant_cli(&env, &["agent", "--project", "default"]);
    fs::write(grant_file_path(&env, "agent"), "not a grant file\n").unwrap();
    let (status, output) = run_password_pty(&env, &["revoke", "agent"], None, PASSWORD);
    assert!(status.success(), "{output}");
    assert!(
        output.contains("Revoked grant 'agent' for project 'default'."),
        "{output}"
    );
    assert!(!output.contains("Warning:"), "{output}");
    assert!(!grant_file_path(&env, "agent").exists(), "{output}");
    assert!(output.contains("api_key"), "{output}");
    let (status, listed) = run_password_pty(&env, &["grants"], None, PASSWORD);
    assert!(status.success(), "{listed}");
    assert!(listed.contains("No grants."), "{listed}");

    let folder_env = TestEnv::new();
    create_grant_cli(&folder_env, &["agent", "--project", "default"]);
    fs::create_dir(folder_env.path().join("folders")).unwrap();
    let (status, output) = run_password_pty(&folder_env, &["revoke", "agent"], None, PASSWORD);
    assert!(!status.success(), "{output}");
    assert!(
        output.contains("Revoked grant 'agent' for project 'default'."),
        "{output}"
    );
    assert!(
        output.contains("could not load the folder permissions"),
        "{output}"
    );
    assert!(!grant_file_path(&folder_env, "agent").exists());
    let (status, listed) = run_password_pty(&folder_env, &["grants"], None, PASSWORD);
    assert!(status.success(), "{listed}");
    assert!(listed.contains("No grants."), "{listed}");
}

#[test]
fn fifty_parallel_reads_with_a_revoke_give_only_value_or_revoked() {
    let env = TestEnv::new();
    add_library_grant(&env, PASSWORD, "agent", "default", false, None);
    assert!(env.run(&["status"]).status.success());
    let barrier = Arc::new(Barrier::new(51));
    let mut handles = Vec::new();
    for _ in 0..50 {
        let barrier = Arc::clone(&barrier);
        let state = env.path().to_path_buf();
        handles.push(thread::spawn(move || {
            barrier.wait();
            let mut command = Command::new(BIN);
            command
                .args(["--grant", "agent", "get", "api_key"])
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
    let normalized = password::normalize(PASSWORD);
    let revoke = Request::RevokeGrant {
        name: "agent".into(),
        password: Zeroizing::new(normalized.as_bytes().to_vec()),
    };
    match raw_exchange(&env, &revoke, Duration::from_secs(30)) {
        Response::GrantRevoked {
            project, warnings, ..
        } => {
            assert_eq!(project, "default");
            assert!(warnings.is_empty(), "{warnings:?}");
        }
        other => panic!("unexpected revoke response: {other:?}"),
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
                assert!(stderr.contains("revoked"), "unexpected refusal: {stderr:?}");
                assert!(!stderr.to_lowercase().contains("corrupt"), "{stderr:?}");
            }
            other => panic!("unexpected exit {other:?}: stdout={stdout:?} stderr={stderr:?}"),
        }
    }
    assert!(value_count <= 50);
    assert!(!grant_file_path(&env, "agent").exists());
}

#[test]
fn grant_password_wrong_cancel_no_terminal_and_hostile_prompt() {
    let env = TestEnv::new();
    let before = fs::read(env.path().join("vault.bin")).unwrap();
    grant_piped_no_terminal(&env, &["grant", "agent"], 0x0000_0008);
    grant_piped_no_terminal(&env, &["grants"], 0x0000_0008);
    grant_piped_no_terminal(&env, &["revoke", "agent"], 0x0000_0008);
    #[cfg(windows)]
    grant_piped_no_terminal(&env, &["grant", "agent"], 0x0800_0000);
    assert_eq!(fs::read(env.path().join("vault.bin")).unwrap(), before);
    assert!(!grant_file_path(&env, "agent").exists());

    let mut session = PtySession::spawn(&env, &["grant", "agent"], None);
    assert!(session.wait_for("Vault password:", Duration::from_secs(10)));
    let prompt = plain_output(&session.output_string());
    assert!(prompt.contains("agent can read every secret in project 'default'."));
    session.write_raw(&[3]);
    let status = session.wait_exit(Duration::from_secs(10)).unwrap();
    assert!(!status.success());
    assert_eq!(fs::read(env.path().join("vault.bin")).unwrap(), before);
    assert!(!grant_file_path(&env, "agent").exists());

    let (status, wrong) = run_password_pty(&env, &["grant", "agent"], None, WRONG_PASSWORD);
    assert!(!status.success(), "{wrong}");
    assert!(wrong.contains("wrong password"), "{wrong}");
    let (status, wrong_list) = run_password_pty(&env, &["grants"], None, WRONG_PASSWORD);
    assert!(!status.success(), "{wrong_list}");
    assert!(wrong_list.contains("wrong password"), "{wrong_list}");
    let (status, wrong_revoke) = run_password_pty(&env, &["revoke", "agent"], None, WRONG_PASSWORD);
    assert!(!status.success(), "{wrong_revoke}");
    assert!(wrong_revoke.contains("wrong password"), "{wrong_revoke}");
    assert_eq!(fs::read(env.path().join("vault.bin")).unwrap(), before);
    assert!(!grant_file_path(&env, "agent").exists());

    let hostile_env = TestEnv::new();
    let mut vault =
        Vault::from_bytes(&fs::read(hostile_env.path().join("vault.bin")).unwrap()).unwrap();
    let vault_key = vault
        .unlock_vault_key(PASSWORD, KdfParams::PRODUCTION)
        .unwrap();
    vault.add_project(&vault_key, "bad\u{202e}project").unwrap();
    fs::write(
        hostile_env.path().join("vault.bin"),
        vault.to_bytes().unwrap(),
    )
    .unwrap();
    let mut session = PtySession::spawn(
        &hostile_env,
        &["grant", "agent", "--project", "bad\u{202e}project"],
        None,
    );
    assert!(session.wait_for("Vault password:", Duration::from_secs(10)));
    let shown = plain_output(&session.output_string());
    assert!(
        shown.contains("\\u{202e}"),
        "hostile project not escaped: {shown:?}"
    );
    assert!(!shown.contains('\u{202e}'), "raw direction char: {shown:?}");
    session.write_raw(&[3]);
    let status = session.wait_exit(Duration::from_secs(10)).unwrap();
    assert!(!status.success());
    add_library_grant(
        &hostile_env,
        PASSWORD,
        "agent",
        "bad\u{202e}project",
        false,
        None,
    );
    let (status, listed) = run_password_pty(&hostile_env, &["grants"], None, PASSWORD);
    assert!(status.success(), "{listed}");
    assert!(
        listed.contains("\\u{202e}"),
        "grants did not escape project: {listed:?}"
    );
    assert!(
        !listed.contains('\u{202e}'),
        "raw direction char: {listed:?}"
    );
}

#[test]
fn grant_picks_project_from_file_like_approve() {
    let env = TestEnv::new();
    let folder = tempfile::tempdir().unwrap();
    write_project_file(
        folder.path(),
        "project = \"web\"\n[env]\nAPI_KEY = \"api_key\"\n",
    );
    let (status, created) = run_password_pty(
        &env,
        &["grant", "file-agent", "--write", "--expires", "1h"],
        Some(folder.path()),
        PASSWORD,
    );
    assert!(status.success(), "{created}");
    assert!(
        created.contains("Grant 'file-agent' for project 'web':"),
        "{created}"
    );
    assert!(
        created.contains("file-agent can read and change every secret in project 'web'."),
        "{created}"
    );
    assert!(created.contains("It expires in 1 hour."), "{created}");
    assert!(
        created.contains("Created grant 'file-agent' for project 'web'."),
        "{created}"
    );
    let (status, listed) = run_password_pty(&env, &["grants"], None, PASSWORD);
    assert!(status.success(), "{listed}");
    assert!(listed.contains("file-agent") && listed.contains("web"));
    let got = env.run(&[
        "--grant",
        "file-agent",
        "get",
        "api_key",
        "--project",
        "web",
    ]);
    assert!(got.status.success());
    assert_eq!(
        String::from_utf8_lossy(&got.stdout).trim(),
        secret("web", "api_key")
    );
    let folders = env.run(&["folders"]);
    assert!(String::from_utf8_lossy(&folders.stdout).contains("No folders are allowed."));

    let (status, override_out) = run_password_pty(
        &env,
        &["grant", "override", "--project", "default"],
        Some(folder.path()),
        PASSWORD,
    );
    assert!(status.success(), "{override_out}");
    assert!(override_out.contains("Grant 'override' for project 'default':"));
}

#[test]
fn recover_reencrypts_owner_copies_and_mentions_remaining_grants() {
    let env = TestEnv::new();
    let old_code = template_vault().recovery.clone();
    create_grant_cli(&env, &["agent", "--project", "default"]);
    let new_password = "new strong passphrase 2026";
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
        "recover failed: {}",
        session.output_string()
    );
    let status = session.wait_exit(Duration::from_secs(30)).unwrap();
    assert!(status.success(), "{}", session.output_string());
    let output = plain_output(&session.output_string());
    assert!(
        output.contains("1 grant still works without you. To see it, run: akc grants"),
        "{output}"
    );
    let got = env.run(&["--grant", "agent", "get", "api_key"]);
    assert!(
        got.status.success(),
        "grant failed after recover: {}",
        String::from_utf8_lossy(&got.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&got.stdout).trim(),
        secret("default", "api_key")
    );
    let (status, listed) = run_password_pty(&env, &["grants"], None, new_password);
    assert!(status.success(), "{listed}");
    assert!(listed.contains("agent"), "{listed}");
    for project in ["default", "web"] {
        let events = current_events(&env, new_password, project);
        assert!(
            events
                .iter()
                .any(|entry| entry.action == "password changed"),
            "{project}: {events:?}"
        );
    }
}

#[test]
fn grant_key_and_fake_values_never_leak() {
    let env = TestEnv::new();
    let created = create_grant_cli(&env, &["agent", "--project", "default"]);
    let key_hex = grant_key_hex(&env, "agent");
    assert!(!created.contains(&key_hex));
    let mut output_texts: Vec<(String, String)> = vec![("grant create".into(), created)];
    let mut no_value_texts: Vec<(String, String)> = Vec::new();

    let (status, listed) = run_password_pty(&env, &["grants"], None, PASSWORD);
    assert!(status.success(), "{listed}");
    output_texts.push(("grants".into(), listed.clone()));
    no_value_texts.push(("grants".into(), listed));
    let status = env.run(&["status"]);
    let status_text = format!(
        "{}{}",
        String::from_utf8_lossy(&status.stdout),
        String::from_utf8_lossy(&status.stderr)
    );
    output_texts.push(("status".into(), status_text.clone()));
    no_value_texts.push(("status".into(), status_text));
    let lock = env.run(&["lock"]);
    let lock_text = format!(
        "{}{}",
        String::from_utf8_lossy(&lock.stdout),
        String::from_utf8_lossy(&lock.stderr)
    );
    output_texts.push(("lock".into(), lock_text.clone()));
    no_value_texts.push(("lock".into(), lock_text));
    let got = env.run(&["--grant", "agent", "get", "api_key"]);
    assert!(got.status.success());
    output_texts.push((
        "get stdout".into(),
        String::from_utf8_lossy(&got.stdout).into_owned(),
    ));
    no_value_texts.push((
        "get stderr".into(),
        String::from_utf8_lossy(&got.stderr).into_owned(),
    ));
    let names = env.run(&["--grant", "agent", "list"]);
    let names_text = format!(
        "{}{}",
        String::from_utf8_lossy(&names.stdout),
        String::from_utf8_lossy(&names.stderr)
    );
    output_texts.push(("list".into(), names_text.clone()));
    no_value_texts.push(("list".into(), names_text));
    let mismatch = env.run(&["--grant", "agent", "get", "api_key", "--project", "web"]);
    assert_eq!(mismatch.status.code(), Some(3));
    let mismatch_text = format!(
        "{}{}",
        String::from_utf8_lossy(&mismatch.stdout),
        String::from_utf8_lossy(&mismatch.stderr)
    );
    output_texts.push(("mismatch".into(), mismatch_text.clone()));
    no_value_texts.push(("mismatch".into(), mismatch_text));
    let read_only = env.run_with_input(
        &["--grant", "agent", "set", "blocked"],
        Some(b"fake-attempt-value-98765"),
    );
    assert_eq!(read_only.status.code(), Some(3));
    let read_only_text = format!(
        "{}{}",
        String::from_utf8_lossy(&read_only.stdout),
        String::from_utf8_lossy(&read_only.stderr)
    );
    assert!(!read_only_text.contains("fake-attempt-value-98765"));
    output_texts.push(("read-only".into(), read_only_text.clone()));
    no_value_texts.push(("read-only".into(), read_only_text));
    let (status, revoked) = run_password_pty(&env, &["revoke", "agent"], None, PASSWORD);
    assert!(status.success(), "{revoked}");
    output_texts.push(("revoke".into(), revoked.clone()));
    no_value_texts.push(("revoke".into(), revoked));
    let unknown = env.run(&["--grant", "agent", "get", "api_key"]);
    assert_eq!(unknown.status.code(), Some(3));
    let unknown_text = format!(
        "{}{}",
        String::from_utf8_lossy(&unknown.stdout),
        String::from_utf8_lossy(&unknown.stderr)
    );
    output_texts.push(("unknown".into(), unknown_text.clone()));
    no_value_texts.push(("unknown".into(), unknown_text));

    for (label, text) in &output_texts {
        assert!(!text.contains(&key_hex), "{label} leaked the grant key");
    }
    for (label, text) in &no_value_texts {
        for value in [
            "fake-attempt-value-98765",
            secret("default", "api_key"),
            secret("default", "db_password"),
            secret("web", "api_key"),
        ] {
            assert!(!text.contains(value), "{label} leaked a fake secret value");
        }
    }
    let vault_bytes = fs::read(env.path().join("vault.bin")).unwrap();
    assert!(
        !vault_bytes
            .windows(key_hex.len())
            .any(|window| window == key_hex.as_bytes())
    );
}
