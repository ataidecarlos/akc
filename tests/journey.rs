mod common;
use common::*;

#[test]
fn no_args_shows_init_when_no_vault_and_status_examples_when_vault_exists() {
    let empty = TestEnv::empty();
    let output = empty.run(&[]);
    assert!(output.status.success());
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("No vault yet"));
    assert!(text.contains("akc init"));

    let env = TestEnv::new();
    let output = env.run(&[]);
    assert!(output.status.success());
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("No approved projects"));
    assert!(text.contains("akc set GITHUB_TOKEN"));
    assert!(text.contains("akc run --"));
    assert!(text.contains("akc approve"));
}

#[test]
fn journey_init_to_run_with_secret() {
    let env = TestEnv::empty();
    let (recovery, password) = drive_init_accept(&env, false, false);
    assert!(RecoveryCode::parse(&recovery).is_ok());

    let project_dir = tempfile::tempdir().unwrap();
    let project_file_text = "project = \"default\"\n[env]\nGITHUB_TOKEN = \"GITHUB_TOKEN\"\n";
    write_project_file(project_dir.path(), project_file_text);
    let value = "fake-journey-secret-value-123456";
    let output = env.run_with_input(
        &["set", "GITHUB_TOKEN"],
        Some(format!("{value}\n").as_bytes()),
    );
    assert!(
        output.status.success(),
        "set failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let vault_bytes = fs::read(env.path().join("vault.bin")).unwrap();
    for needle in [
        b"GITHUB_TOKEN".as_slice(),
        value.as_bytes(),
        b"default".as_slice(),
    ] {
        assert!(
            !vault_bytes.windows(needle.len()).any(|w| w == needle),
            "vault revealed {:?}",
            String::from_utf8_lossy(needle)
        );
    }

    let output = run_shell(&env, project_dir.path(), &shell_print_env("GITHUB_TOKEN"));
    assert_eq!(output.status.code(), Some(3));
    assert!(output.stdout.is_empty(), "nothing should leak on refusal");
    let refusal = String::from_utf8_lossy(&output.stderr);
    assert!(
        refusal.contains("not allowed to use project 'default'"),
        "{refusal}"
    );
    assert!(refusal.contains("Nothing was started."), "{refusal}");
    assert!(
        refusal.contains(
            "Only a person with the vault password can allow this. If you trust the code in that folder, run there:"
        ),
        "{refusal}"
    );
    assert!(refusal.contains("    akc approve\n"), "{refusal}");
    assert!(
        !refusal.contains("type your password after running"),
        "{refusal}"
    );
    assert!(!refusal.contains(value));

    let approve_output = env.approve_in_dir("default", &password, project_dir.path());
    assert!(
        approve_output
            .contains("This folder wants to use the project 'default' for the first time:"),
        "{approve_output}"
    );
    assert!(
        approve_output.contains("Tip: 'default' is shared by everything you have not sorted."),
        "{approve_output}"
    );
    assert!(
        approve_output.contains("Put project = \"NAME\" in .akc.toml."),
        "{approve_output}"
    );
    let tip_position = approve_output.find("Tip: 'default'").unwrap();
    let allow_prompt_position = approve_output
        .find("Type your vault password to allow it")
        .unwrap();
    assert!(
        tip_position < allow_prompt_position,
        "default tip must come before the allow prompt: {approve_output}"
    );
    assert!(
        approve_output
            .contains("Allowed this folder to use 'default', and approved 'default' for 8 hours."),
        "{approve_output}"
    );

    let output = run_shell(&env, project_dir.path(), &shell_print_env("GITHUB_TOKEN"));
    assert!(
        output.status.success(),
        "run failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("[GITHUB_TOKEN hidden]"),
        "stdout was {stdout:?}"
    );
    assert!(!stdout.contains(value));
    assert!(!String::from_utf8_lossy(&output.stderr).contains(value));

    // A subfolder without its own .akc.toml uses the parent's permission.
    let sub = project_dir.path().join("sub");
    fs::create_dir(&sub).unwrap();
    let output = run_shell(&env, &sub, &shell_print_env("GITHUB_TOKEN"));
    assert!(
        output.status.success(),
        "subfolder run failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("[GITHUB_TOKEN hidden]"));

    // A nested .akc.toml is a different folder and needs its own permission.
    let nested = project_dir.path().join("nested");
    fs::create_dir(&nested).unwrap();
    write_project_file(&nested, project_file_text);
    let output = run_shell(&env, &nested, &shell_print_env("GITHUB_TOKEN"));
    assert_eq!(output.status.code(), Some(3));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("not allowed"));

    // A symlink on Unix, and a differently-cased Windows path, resolve to the same folder.
    #[cfg(unix)]
    {
        let alias_dir = tempfile::tempdir().unwrap();
        let alias = alias_dir.path().join("link");
        std::os::unix::fs::symlink(project_dir.path(), &alias).unwrap();
        let output = run_shell(&env, &alias, &shell_print_env("GITHUB_TOKEN"));
        assert!(
            output.status.success(),
            "symlink run failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("[GITHUB_TOKEN hidden]"));
    }
    #[cfg(windows)]
    {
        let canonical = folders::canonical_folder(project_dir.path()).unwrap();
        let toggled: String = canonical
            .chars()
            .map(|c| {
                if c.is_ascii_lowercase() {
                    c.to_ascii_uppercase()
                } else if c.is_ascii_uppercase() {
                    c.to_ascii_lowercase()
                } else {
                    c
                }
            })
            .collect();
        let toggled_path = PathBuf::from(toggled);
        let output = run_shell(&env, &toggled_path, &shell_print_env("GITHUB_TOKEN"));
        assert!(
            output.status.success(),
            "different-case Windows path failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("[GITHUB_TOKEN hidden]"));
    }
}

#[test]
fn init_accept_another_and_own_password_paths() {
    let accept_env = TestEnv::empty();
    let _ = drive_init_accept(&accept_env, false, true);
    assert!(accept_env.path().join("vault.bin").exists());
    let status = accept_env.run(&["status"]);
    assert!(status.status.success());
    assert!(String::from_utf8_lossy(&status.stdout).contains("default"));

    let another_env = TestEnv::empty();
    let (recovery, _) = drive_init_accept(&another_env, true, false);
    assert!(RecoveryCode::parse(&recovery).is_ok());
    assert!(another_env.path().join("vault.bin").exists());

    let own_env = TestEnv::empty();
    let recovery = drive_init_own(&own_env, PASSWORD, Some("short"), true);
    assert!(RecoveryCode::parse(&recovery).is_ok());
    assert!(own_env.path().join("vault.bin").exists());
}

#[test]
fn weak_passwords_are_refused_on_init_and_recover() {
    let env = TestEnv::empty();
    let mut session = PtySession::spawn(&env, &["init"], None);
    assert!(session.wait_for("[Enter] use this", Duration::from_secs(10)));
    session.write_line("t");
    assert!(session.wait_for("Type your password:", Duration::from_secs(10)));
    for weak in ["aaaaaaaaaaaaaaaa", "abcdefghijklmnop", "password123456789"] {
        let current = session
            .output_string()
            .matches("Type your password:")
            .count();
        session.write_line(weak);
        assert!(
            session.wait_for_count("Type your password:", current + 1, Duration::from_secs(10)),
            "weak password {weak} was not refused: {}",
            session.output_string()
        );
        assert!(session.output_string().contains("not accepted"));
    }
    assert!(!env.path().join("vault.bin").exists());
    drop(session);
}

#[test]
fn recover_works_and_old_password_and_old_code_fail() {
    let env = TestEnv::new();
    let old_code = template_vault().recovery.clone();
    let before = fs::read(env.path().join("vault.bin")).unwrap();

    // Stopping at any prompt must leave the vault untouched, so old credentials still work.
    {
        let session = PtySession::spawn(&env, &["recover"], None);
        assert!(session.wait_for("Recovery code:", Duration::from_secs(10)));
    }
    assert_eq!(fs::read(env.path().join("vault.bin")).unwrap(), before);

    {
        let mut session = PtySession::spawn(&env, &["recover"], None);
        assert!(session.wait_for("Recovery code:", Duration::from_secs(10)));
        session.write_line(&old_code);
        assert!(
            session.wait_for("[Enter] use this", Duration::from_secs(10)),
            "no suggested words in recover: {}",
            session.output_string()
        );
    }
    assert_eq!(fs::read(env.path().join("vault.bin")).unwrap(), before);

    {
        let mut session = PtySession::spawn(&env, &["recover"], None);
        assert!(session.wait_for("Recovery code:", Duration::from_secs(10)));
        session.write_line(&old_code);
        assert!(session.wait_for("[Enter] use this", Duration::from_secs(10)));
        session.write_line("t");
        assert!(session.wait_for("Type your password:", Duration::from_secs(10)));
    }
    assert_eq!(fs::read(env.path().join("vault.bin")).unwrap(), before);

    {
        let mut session = PtySession::spawn(&env, &["recover"], None);
        assert!(session.wait_for("Recovery code:", Duration::from_secs(10)));
        session.write_line(&old_code);
        assert!(session.wait_for("[Enter] use this", Duration::from_secs(10)));
        session.write_line("t");
        assert!(session.wait_for("Type your password:", Duration::from_secs(10)));
        session.write_line(PASSWORD);
        assert!(session.wait_for("Type it once more to confirm:", Duration::from_secs(10)));
    }
    assert_eq!(fs::read(env.path().join("vault.bin")).unwrap(), before);

    {
        let mut session = PtySession::spawn(&env, &["recover"], None);
        assert!(session.wait_for("Recovery code:", Duration::from_secs(10)));
        session.write_line(&old_code);
        assert!(session.wait_for("[Enter] use this", Duration::from_secs(10)));
        session.write_line("t");
        assert!(session.wait_for("Type your password:", Duration::from_secs(10)));
        session.write_line(PASSWORD);
        assert!(session.wait_for("Type it once more to confirm:", Duration::from_secs(10)));
        session.write_line(PASSWORD);
        assert!(session.wait_for("Type the last 4 characters", Duration::from_secs(10)));
    }
    assert_eq!(
        fs::read(env.path().join("vault.bin")).unwrap(),
        before,
        "stopping before the last 4 characters changed the vault"
    );

    // Old password still works after all those stopped attempts, and its folder is allowed.
    let folder_dir = tempfile::tempdir().unwrap();
    write_project_file(
        folder_dir.path(),
        "project = \"default\"\n[env]\nAPI_KEY = \"api_key\"\n",
    );
    let old_approve_output =
        env.approve_in_dir_output("default", PASSWORD, Some(folder_dir.path()));
    assert!(
        old_approve_output
            .contains("This folder wants to use the project 'default' for the first time:"),
        "{old_approve_output}"
    );
    assert!(
        old_approve_output
            .contains("Allowed this folder to use 'default', and approved 'default' for 8 hours."),
        "{old_approve_output}"
    );
    assert!(env.run(&["get", "api_key"]).status.success());
    let folder_run = run_shell(&env, folder_dir.path(), &shell_print_env("API_KEY"));
    assert!(folder_run.status.success());

    let new_password = "new strong passphrase 2026";
    let mut session = PtySession::spawn(&env, &["recover"], None);
    assert!(session.wait_for("Recovery code:", Duration::from_secs(10)));
    session.write_line(&old_code);
    assert!(session.wait_for("[Enter] use this", Duration::from_secs(10)));
    session.write_line("t");
    assert!(session.wait_for("Type your password:", Duration::from_secs(10)));
    session.write_line("short");
    assert!(session.wait_for_count("Type your password:", 2, Duration::from_secs(10)));
    assert!(session.output_string().contains("not accepted"));
    assert!(
        session.output_string().contains("Nothing was changed."),
        "{}",
        session.output_string()
    );
    assert!(
        !session.output_string().contains("Nothing was created"),
        "{}",
        session.output_string()
    );
    session.write_line(new_password);
    assert!(session.wait_for("Type it once more to confirm:", Duration::from_secs(10)));
    session.write_line(new_password);
    assert!(session.wait_for("Write down your new recovery code", Duration::from_secs(10)));
    assert!(session.wait_for("Type the last 4 characters", Duration::from_secs(10)));
    let new_code = extract_recovery(&session.output_string()).expect("no new recovery code");
    assert_ne!(new_code, old_code);
    let last_four = RecoveryCode::parse(&new_code).unwrap().last_four();
    session.write_line(&last_four);
    assert!(
        session.wait_for("Recovery complete", Duration::from_secs(30)),
        "recover failed: {}",
        session.output_string()
    );
    let status = session.wait_exit(Duration::from_secs(30)).unwrap();
    assert!(
        status.success(),
        "recover failed: {}",
        session.output_string()
    );
    assert_alt_screen_balanced(&session.output_string(), "Recovery complete");
    assert_ne!(
        fs::read(env.path().join("vault.bin")).unwrap(),
        before,
        "recover did not change the vault"
    );

    let denied = env.run(&["get", "api_key"]);
    assert_eq!(denied.status.code(), Some(3));

    let mut old_approve = PtySession::spawn(&env, &["approve", "default"], None);
    assert!(old_approve.wait_for("Vault password:", Duration::from_secs(10)));
    old_approve.write_line(PASSWORD);
    assert!(
        old_approve.wait_for("wrong password", Duration::from_secs(30)),
        "old password still worked: {}",
        old_approve.output_string()
    );
    let status = old_approve.wait_exit(Duration::from_secs(30)).unwrap();
    assert!(
        !status.success(),
        "old password still worked: {}",
        old_approve.output_string()
    );

    let new_approve_output =
        env.approve_in_dir_output("default", new_password, Some(folder_dir.path()));
    assert!(
        !new_approve_output.contains("for the first time"),
        "folder permission did not survive recover: {new_approve_output}"
    );
    assert!(
        new_approve_output.contains("Approved 'default' for 8 hours."),
        "{new_approve_output}"
    );
    let got = env.run(&["get", "api_key"]);
    assert!(got.status.success());
    assert_eq!(
        String::from_utf8_lossy(&got.stdout).trim(),
        secret("default", "api_key")
    );
    let folder_run = run_shell(&env, folder_dir.path(), &shell_print_env("API_KEY"));
    assert!(folder_run.status.success());
    assert!(String::from_utf8_lossy(&folder_run.stdout).contains("[api_key hidden]"));

    let mut old_code_session = PtySession::spawn(&env, &["recover"], None);
    assert!(old_code_session.wait_for("Recovery code:", Duration::from_secs(10)));
    old_code_session.write_line(&old_code);
    assert!(
        old_code_session.wait_for("did not unlock", Duration::from_secs(30)),
        "old recovery code was not checked immediately: {}",
        old_code_session.output_string()
    );
    let status = old_code_session.wait_exit(Duration::from_secs(30)).unwrap();
    let old_code_output = old_code_session.output_string();
    assert!(!status.success(), "{old_code_output}");
    assert!(
        !plain_output(&old_code_output).contains("[Enter] use this"),
        "{old_code_output}"
    );
    assert!(
        !plain_output(&old_code_output).contains("Type your password:"),
        "{old_code_output}"
    );
}

#[test]
fn mistyped_recovery_code_is_caught_by_checksum() {
    let env = TestEnv::new();
    let before = fs::read(env.path().join("vault.bin")).unwrap();
    let old_code = template_vault().recovery.clone();
    let mut chars: Vec<char> = old_code.chars().collect();
    let pos = chars.iter().position(|c| *c != '-').unwrap();
    chars[pos] = if chars[pos] == 'A' { 'B' } else { 'A' };
    let mistyped: String = chars.into_iter().collect();
    let mut session = PtySession::spawn(&env, &["recover"], None);
    assert!(session.wait_for("Recovery code:", Duration::from_secs(10)));
    session.write_line(&mistyped);
    assert!(
        session.wait_for("checksum", Duration::from_secs(20)),
        "output was: {}",
        session.output_string()
    );
    let status = session.wait_exit(Duration::from_secs(20)).unwrap();
    assert!(!status.success());
    let output = session.output_string();
    assert!(!output.contains("Type your password:"));
    assert!(!output.contains("Type the last 4 characters"));
    let after = fs::read(env.path().join("vault.bin")).unwrap();
    assert_eq!(before, after);
}

#[test]
fn project_add_creates_and_approves_a_project() {
    let env = TestEnv::new();
    let mut session = PtySession::spawn(&env, &["project", "add", "new-proj"], None);
    assert!(session.wait_for("Vault password:", Duration::from_secs(10)));
    session.write_line(PASSWORD);
    let status = session.wait_exit(Duration::from_secs(30)).unwrap();
    assert!(
        status.success(),
        "project add failed: {}",
        session.output_string()
    );

    let output = env.run_with_input(
        &["set", "TOKEN", "--project", "new-proj"],
        Some(b"fake-new-project-value-123\n"),
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let got = env.run(&["get", "TOKEN", "--project", "new-proj"]);
    assert!(got.status.success());
    assert_eq!(
        String::from_utf8_lossy(&got.stdout).trim(),
        "fake-new-project-value-123"
    );

    let multi = "-----BEGIN FAKE KEY-----\nfake-line-one\n-----END FAKE KEY-----\n";
    let output = env.run_with_input(
        &["set", "MULTI_KEY", "--project", "new-proj"],
        Some(multi.as_bytes()),
    );
    assert!(
        output.status.success(),
        "multi-line set failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let got = env.run(&["get", "MULTI_KEY", "--project", "new-proj"]);
    assert!(got.status.success());
    assert_eq!(got.stdout, multi.as_bytes());

    let denied_default = env.run(&["get", "api_key"]);
    assert_eq!(denied_default.status.code(), Some(3));
}

#[test]
fn commands_without_vault_say_no_vault_and_show_init() {
    let env = TestEnv::empty();
    let mut cases: Vec<Vec<String>> = vec![
        vec!["get".into(), "api_key".into()],
        vec!["list".into()],
        vec!["set".into(), "api_key".into()],
        vec!["approve".into(), "default".into()],
        vec!["project".into(), "add".into(), "new-proj".into()],
    ];
    let mut run = vec!["run".into(), "--".into()];
    run.extend(shell_started());
    cases.push(run);
    for args in cases {
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let output = env.run(&refs);
        assert_eq!(output.status.code(), Some(1), "args {args:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("no vault"), "args {args:?}: {stderr}");
        assert!(stderr.contains("akc init"), "args {args:?}: {stderr}");
        assert!(
            !stderr.contains("Run: akc approve"),
            "args {args:?}: {stderr}"
        );
        assert!(
            !stderr.contains("Vault password:"),
            "args {args:?}: {stderr}"
        );
        assert!(output.stdout.is_empty(), "args {args:?}");
        assert!(!env.pid_file().exists(), "started daemon for {args:?}");
        assert!(!env.path().join("vault.bin").exists());
    }
}

#[test]
fn background_process_applies_password_rules_to_init() {
    let env = TestEnv::empty();
    let mut daemon = env
        .command(&["daemon"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    env.wait_for_pid();
    let code = RecoveryCode::generate().formatted();
    let request = Request::Init {
        password: Zeroizing::new(b"short".to_vec()),
        recovery_code: Zeroizing::new(code),
    };
    match raw_exchange(&env, &request, Duration::from_secs(10)) {
        Response::Error(message) => {
            assert!(message.contains("password"), "message was {message}");
            assert!(message.contains("15"), "message was {message}");
        }
        other => panic!("expected weak init refusal, got {other:?}"),
    }
    assert!(!env.path().join("vault.bin").exists());
    env.kill_daemon();
    let _ = daemon.wait();
}

#[test]
fn init_ctrl_c_leaves_alternate_screen() {
    let env = TestEnv::empty();
    {
        let mut session = PtySession::spawn(&env, &["init"], None);
        assert!(session.wait_for("[Enter] use this", Duration::from_secs(10)));
        assert!(
            session.output_string().contains("\x1b[?1049h"),
            "did not enter alternate screen: {:?}",
            session.output_string()
        );
        session.write_raw(&[3]);
        assert!(
            session.wait_for("\x1b[?1049l", Duration::from_secs(10)),
            "did not leave alternate screen on Ctrl-C: {:?}",
            session.output_string()
        );
        let status = session.wait_exit(Duration::from_secs(10));
        assert!(status.is_some(), "init did not stop on Ctrl-C");
        assert!(!status.unwrap().success());
    }
    assert!(!env.path().join("vault.bin").exists());

    let mut session = PtySession::spawn(&env, &["init"], None);
    assert!(session.wait_for("[Enter] use this", Duration::from_secs(10)));
    let suggestion = extract_suggestions(&session.output_string())
        .last()
        .cloned()
        .unwrap();
    session.write_line("");
    assert!(session.wait_for("Type it once more to confirm:", Duration::from_secs(10)));
    session.write_line(&suggestion);
    assert!(session.wait_for("Type the last 4 characters", Duration::from_secs(10)));
    assert!(session.output_string().matches("\x1b[?1049l").count() >= 1);
    session.write_raw(&[3]);
    assert!(
        session.wait_for_count("\x1b[?1049l", 2, Duration::from_secs(10)),
        "did not leave alternate screen on Ctrl-C at recovery code: {:?}",
        session.output_string()
    );
    let status = session.wait_exit(Duration::from_secs(10));
    assert!(status.is_some(), "init did not stop on Ctrl-C at code step");
    assert!(!status.unwrap().success());
    assert!(!env.path().join("vault.bin").exists());
}
