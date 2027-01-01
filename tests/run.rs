mod common;
use common::*;

#[test]
fn run_unapproved_missing_secrets_and_exit_code() {
    let env = TestEnv::new();
    let project_dir = tempfile::tempdir().unwrap();
    write_project_file(project_dir.path(), "[env]\nOK = \"api_key\"\n");
    let output = run_shell(&env, project_dir.path(), &shell_started());
    assert_eq!(output.status.code(), Some(3));
    assert!(!String::from_utf8_lossy(&output.stdout).contains("started"));
    assert!(String::from_utf8_lossy(&output.stderr).contains("akc approve default"));

    let approve = env.approve_in_dir("default", PASSWORD, project_dir.path());
    assert!(approve.contains("Allowed this folder"), "{approve}");
    write_project_file(
        project_dir.path(),
        "[env]\nOK = \"api_key\"\nMISSING_ONE = \"nope_one\"\nMISSING_TWO = \"nope_two\"\n",
    );
    let output = run_shell(&env, project_dir.path(), &shell_started());
    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stdout.contains("started"));
    assert!(stderr.contains("nope_one"));
    assert!(stderr.contains("nope_two"));
    assert!(stderr.contains("Missing secrets"));

    write_project_file(project_dir.path(), "[env]\nOK = \"api_key\"\n");
    let output = run_shell(&env, project_dir.path(), &shell_exit(7));
    assert_eq!(output.status.code(), Some(7));
}

#[test]
fn run_without_project_file_explains_and_unknown_key_names_file_and_line() {
    let env = TestEnv::new();
    let empty_dir = tempfile::tempdir().unwrap();
    let output = run_shell(&env, empty_dir.path(), &shell_started());
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(".akc.toml"));
    assert!(stderr.contains("GITHUB_TOKEN"));
    assert!(!String::from_utf8_lossy(&output.stdout).contains("started"));

    let bad_dir = tempfile::tempdir().unwrap();
    write_project_file(
        bad_dir.path(),
        "project = \"default\"\n\n# comment\nEXTRA = \"x\"\n[env]\nOK = \"api_key\"\n",
    );
    let output = run_shell(&env, bad_dir.path(), &shell_started());
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(".akc.toml"));
    assert!(stderr.contains("line 4"));
    assert!(stderr.contains("unknown key 'EXTRA'"));
    assert!(!String::from_utf8_lossy(&output.stdout).contains("started"));

    let get = env.run_in(bad_dir.path(), &["get", "api_key"]);
    assert_eq!(get.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&get.stderr).contains("line 4"));
}

#[test]
fn run_hides_secrets_including_split_writes_and_passes_through_on_terminal() {
    let env = TestEnv::new();
    let project_dir = tempfile::tempdir().unwrap();
    write_project_file(
        project_dir.path(),
        "project = \"default\"\n[env]\nAPI_KEY = \"api_key\"\n",
    );
    let approve = env.approve_in_dir("default", PASSWORD, project_dir.path());
    assert!(approve.contains("Allowed this folder"), "{approve}");
    let first = &DEFAULT_API_KEY[..8];
    let second = &DEFAULT_API_KEY[8..];
    let command = split_print_command(first, second);
    let output = run_shell(&env, project_dir.path(), &command);
    assert!(
        output.status.success(),
        "run failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stdout.contains("[api_key hidden]"), "stdout was {stdout:?}");
    assert!(stderr.contains("[api_key hidden]"), "stderr was {stderr:?}");
    assert!(!stdout.contains(DEFAULT_API_KEY));
    assert!(!stderr.contains(DEFAULT_API_KEY));

    let slow_command = slow_line_command();
    let mut process = Command::new(BIN);
    process.arg("run").arg("--");
    process.args(&slow_command);
    process
        .env("AKC_STATE_DIR", env.path())
        .env("AKC_CONFIG_DIR", env.path().join("config"))
        .current_dir(project_dir.path())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = process.spawn().unwrap();
    let child_stdout = child.stdout.take().unwrap();
    let (line_tx, line_rx) = std::sync::mpsc::channel();
    let reader = thread::spawn(move || {
        let mut reader = BufReader::new(child_stdout);
        let mut line = String::new();
        let _ = reader.read_line(&mut line);
        let _ = line_tx.send(line);
    });
    let line = line_rx
        .recv_timeout(Duration::from_millis(1800))
        .expect("run held back a visible line until the command finished, or did not flush it");
    assert!(line.contains("ready on :3000"), "line was {line:?}");
    assert!(
        child.try_wait().unwrap().is_none(),
        "the command finished before the streaming assertion; test timing is too tight"
    );
    let status = child.wait().unwrap();
    assert!(status.success());
    let _ = reader.join();

    let command = shell_print_env("API_KEY");
    let mut args: Vec<&str> = vec!["run", "--"];
    args.extend(command.iter().map(String::as_str));
    let mut session = PtySession::spawn(&env, &args, Some(project_dir.path()));
    let status = session.wait_exit(Duration::from_secs(20)).unwrap();
    assert!(
        status.success(),
        "pty run failed: {}",
        session.output_string()
    );
    assert!(
        session.output_string().contains(DEFAULT_API_KEY),
        "terminal output was masked: {}",
        session.output_string()
    );

    let multi = "-----BEGIN FAKE KEY-----\nfake-line-one\n-----END FAKE KEY-----\n";
    let multi_value = env.run_with_input(&["set", "MULTI_KEY"], Some(multi.as_bytes()));
    assert!(
        multi_value.status.success(),
        "multi-line set failed: {}",
        String::from_utf8_lossy(&multi_value.stderr)
    );
    write_project_file(
        project_dir.path(),
        "project = \"default\"\n[env]\nAPI_KEY = \"api_key\"\nMULTI = \"MULTI_KEY\"\n",
    );
    let length_command = shell_byte_len("MULTI");
    let output = run_shell(&env, project_dir.path(), &length_command);
    assert!(
        output.status.success(),
        "run length failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        multi.len().to_string(),
        "piped multi-line value lost its trailing newline"
    );
    let got = env.run(&["get", "MULTI_KEY"]);
    assert!(got.status.success());
    assert_eq!(got.stdout, multi.as_bytes());

    #[cfg(windows)]
    {
        let bin_dir = tempfile::tempdir().unwrap();
        let batch_path = bin_dir.path().join("akc-test-tool.cmd");
        fs::write(
            &batch_path,
            "@echo off\r\nsetlocal EnableDelayedExpansion\r\nset \"A1=%~1\"\r\nset \"A2=%~2\"\r\necho ARG1=[!A1!]\r\necho ARG2=[!A2!]\r\n",
        )
        .unwrap();
        let old_path = std::env::var_os("PATH").unwrap_or_default();
        let mut paths = vec![bin_dir.path().to_path_buf()];
        paths.extend(std::env::split_paths(&old_path));
        let path = std::env::join_paths(paths).unwrap();

        let mut cmd = Command::new(BIN);
        cmd.args(["run", "--", "akc-test-tool", "arg with spaces", "a&b%PATH%"]);
        cmd.env("AKC_STATE_DIR", env.path())
            .env("AKC_CONFIG_DIR", env.path().join("config"))
            .env("PATH", &path)
            .current_dir(project_dir.path())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let out = run_child_with_timeout(cmd, Duration::from_secs(20))
            .expect("cmd file on PATH timed out");
        assert!(
            out.status.success(),
            "cmd file on PATH failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            text.contains("ARG1=[arg with spaces]"),
            "stdout was {text:?}"
        );
        assert!(text.contains("ARG2=[a&b%PATH%]"), "stdout was {text:?}");

        let mut refused = Command::new(BIN);
        refused.args(["run", "--", "akc-test-tool", "bad\nargument"]);
        refused
            .env("AKC_STATE_DIR", env.path())
            .env("AKC_CONFIG_DIR", env.path().join("config"))
            .env("PATH", &path)
            .current_dir(project_dir.path())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let out = run_child_with_timeout(refused, Duration::from_secs(20))
            .expect("refused batch argument timed out");
        assert_eq!(out.status.code(), Some(1));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("batch file") && stderr.contains("Nothing was started"),
            "unclear batch argument error: {stderr}"
        );

        fs::write(
            project_dir.path().join("local-only.cmd"),
            "@echo off\r\necho should-not-run\r\n",
        )
        .unwrap();
        let mut local = Command::new(BIN);
        local.args(["run", "--", "local-only"]);
        local
            .env("AKC_STATE_DIR", env.path())
            .env("AKC_CONFIG_DIR", env.path().join("config"))
            .env("PATH", &path)
            .current_dir(project_dir.path())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let out =
            run_child_with_timeout(local, Duration::from_secs(20)).expect("local lookup timed out");
        assert_eq!(out.status.code(), Some(1));
        assert!(!String::from_utf8_lossy(&out.stdout).contains("should-not-run"));
        assert!(String::from_utf8_lossy(&out.stderr).contains("could not find"));
    }
}

#[test]
fn grant_run_missing_secrets_suggests_project_and_escapes_it() {
    let env = TestEnv::new();
    create_grant_cli(&env, &["web-reader", "--project", "web"]);
    let folder = tempfile::tempdir().unwrap();
    write_project_file(folder.path(), "[env]\nMISSING = \"missing_secret\"\n");
    let started = shell_started();
    let mut args: Vec<&str> = vec!["--grant", "web-reader", "run", "--"];
    args.extend(started.iter().map(String::as_str));
    let output = env.run_in(folder.path(), &args);
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Missing secrets in project 'web': missing_secret"),
        "{stderr}"
    );
    assert!(
        stderr.contains("akc set missing_secret --project web"),
        "{stderr}"
    );

    let hostile_env = TestEnv::empty();
    let mut vault = Vault::from_bytes(&template_vault().bytes).unwrap();
    let vault_key = vault
        .unlock_vault_key(PASSWORD, KdfParams::PRODUCTION)
        .unwrap();
    let hostile_project = "bad\u{202e}project";
    let project = vault.add_project(&vault_key, hostile_project).unwrap();
    vault
        .set_secret(&project.id, &project.key, "api_key", b"fake-hostile", false)
        .unwrap();
    let credentials = grants::GrantCredentials {
        id: crypto::random_bytes::<16>(),
        key: crypto::random_key(),
    };
    vault
        .add_grant(
            &vault_key,
            akc::vault::NewGrant {
                name: "hostile",
                project: hostile_project,
                write: false,
                created: 1,
                expires_at: None,
                credentials: &credentials,
            },
        )
        .unwrap();
    fs::write(
        hostile_env.path().join("vault.bin"),
        vault.to_bytes().unwrap(),
    )
    .unwrap();
    grants::create_new_grant_file(hostile_env.path(), "hostile", &credentials).unwrap();
    let (status, listed) = run_password_pty(&hostile_env, &["grants"], None, PASSWORD);
    assert!(status.success(), "{listed}");
    let args: Vec<&str> = vec!["--grant", "hostile", "run", "--", "true"];
    let output = hostile_env.run_in(folder.path(), &args);
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("akc set missing_secret --project bad\\u{202e}project"),
        "{stderr}"
    );
    assert!(
        !stderr.contains('\u{202e}'),
        "raw direction char: {stderr:?}"
    );
}
