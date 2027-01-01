mod common;
use common::*;

#[test]
fn import_env_and_legacy_follow_rules_and_never_print_values() {
    let env = TestEnv::new();
    env.approve_in_terminal("default", PASSWORD);
    let before_import = fs::read(env.path().join("vault.bin")).unwrap();
    let source = tempfile::tempdir().unwrap();
    let env_file = source.path().join("secrets.env");
    let big = "x".repeat(61 * 1024);
    let env_text = format!(
        "\u{FEFF}# comment\r\nexport NEW_ONE=fake-new-one-value-aa\r\napi_key={}\r\ndb_password=fake-different-db-value-bb\r\nDUP=fake-first-dup\r\nDUP=fake-second-dup\r\nEXP=$HOME/fake-path-value\r\nQUOTED=\"fake-line-one\nfake-line-two\"\r\nSINGLE='fake literal text and $HOME'\r\nBIG={big}\r\n",
        secret("default", "api_key")
    );
    fs::write(&env_file, env_text.as_bytes()).unwrap();
    let file_arg = env_file.to_str().unwrap();

    let dry = env.run(&["import", file_arg, "--dry-run"]);
    assert!(dry.status.success(), "{:?}", dry.stderr);
    let dry_out = String::from_utf8_lossy(&dry.stdout);
    let dry_err = String::from_utf8_lossy(&dry.stderr);
    assert!(dry_out.contains("Would save (new)"), "{dry_out}");
    assert!(dry_out.contains("NEW_ONE"), "{dry_out}");
    assert!(dry_out.contains("Unchanged"), "{dry_out}");
    assert!(dry_out.contains("api_key"), "{dry_out}");
    assert!(dry_out.contains("Skipped (different value"), "{dry_out}");
    assert!(dry_out.contains("db_password"), "{dry_out}");
    assert!(dry_out.contains("Skipped (value too long"), "{dry_out}");
    assert!(dry_out.contains("BIG"), "{dry_out}");
    assert!(dry_out.contains("Dry run: nothing was saved."), "{dry_out}");
    assert!(
        dry_out.contains(&format!(
            "Your secrets are still readable in {file_arg}. Delete it when you have checked them."
        )),
        "{dry_out}"
    );
    assert!(dry_out.contains("For .akc.toml"), "{dry_out}");
    assert!(dry_out.contains("NEW_ONE = \"NEW_ONE\""), "{dry_out}");
    assert!(
        dry_err.contains("DUP") && dry_err.contains("last value wins"),
        "{dry_err}"
    );
    assert!(
        dry_err.contains("EXP") && dry_err.contains("$VARIABLES"),
        "{dry_err}"
    );
    for value in [
        "fake-new-one-value-aa",
        "fake-different-db-value-bb",
        "fake-second-dup",
        "fake-path-value",
        "fake-line-one",
        "fake literal",
    ] {
        assert!(
            !dry_out.contains(value) && !dry_err.contains(value),
            "{value}"
        );
        assert!(!dry_err.contains(value), "{value}");
    }
    assert_eq!(
        fs::read(env.path().join("vault.bin")).unwrap(),
        before_import
    );

    let imported = env.run(&["import", file_arg, "--replace"]);
    assert!(imported.status.success(), "{:?}", imported.stderr);
    let import_out = String::from_utf8_lossy(&imported.stdout);
    let import_err = String::from_utf8_lossy(&imported.stderr);
    assert!(import_out.contains("Saved (new)"), "{import_out}");
    assert!(import_out.contains("Saved (replaced)"), "{import_out}");
    assert!(import_out.contains("Unchanged"), "{import_out}");
    for value in [
        "fake-new-one-value-aa",
        "fake-different-db-value-bb",
        "fake-second-dup",
        "fake-path-value",
        "fake-line-one",
        "fake literal",
    ] {
        assert!(
            !import_out.contains(value) && !import_err.contains(value),
            "{value}"
        );
    }
    for (name, expected) in [
        ("NEW_ONE", "fake-new-one-value-aa"),
        ("db_password", "fake-different-db-value-bb"),
        ("DUP", "fake-second-dup"),
        ("EXP", "$HOME/fake-path-value"),
        ("QUOTED", "fake-line-one\nfake-line-two"),
        ("SINGLE", "fake literal text and $HOME"),
    ] {
        let got = env.run(&["get", name]);
        assert!(got.status.success(), "{name}: {:?}", got.stderr);
        let got_text = String::from_utf8_lossy(&got.stdout);
        assert_eq!(
            got_text.strip_suffix('\n').unwrap_or(&got_text),
            expected,
            "{name}"
        );
    }
    let after_first = fs::read(env.path().join("vault.bin")).unwrap();
    let again = env.run(&["import", file_arg, "--replace"]);
    assert!(again.status.success(), "{:?}", again.stderr);
    let again_out = String::from_utf8_lossy(&again.stdout);
    assert!(!again_out.contains("Saved (new)"), "{again_out}");
    assert!(!again_out.contains("Saved (replaced)"), "{again_out}");
    assert!(again_out.contains("Unchanged"), "{again_out}");
    assert_eq!(fs::read(env.path().join("vault.bin")).unwrap(), after_first);

    let legacy_key = "fake-recovery-key-for-tests";
    let payload = format!(
        "{{\"version\":1,\"secrets\":{{\"legacy_one\":\"fake-legacy-value-cc\",\"api_key\":\"{}\"}}}}",
        secret("default", "api_key")
    );
    let legacy = encrypt_akc_store(payload.as_bytes(), legacy_key);
    let legacy_path = source.path().join("old.akc");
    fs::write(&legacy_path, &legacy).unwrap();
    let key_path = source.path().join("recovery.key");
    fs::write(&key_path, format!("{legacy_key}\n")).unwrap();
    let legacy_import = env.run(&[
        "import",
        legacy_path.to_str().unwrap(),
        "--key-file",
        key_path.to_str().unwrap(),
    ]);
    assert!(legacy_import.status.success(), "{:?}", legacy_import.stderr);
    let legacy_out = String::from_utf8_lossy(&legacy_import.stdout);
    assert!(legacy_out.contains("legacy_one"), "{legacy_out}");
    assert!(!legacy_out.contains("fake-legacy-value-cc"), "{legacy_out}");
    let legacy_got = env.run(&["get", "legacy_one"]);
    assert!(legacy_got.status.success());
    let legacy_got_text = String::from_utf8_lossy(&legacy_got.stdout);
    assert_eq!(
        legacy_got_text
            .strip_suffix('\n')
            .unwrap_or(&legacy_got_text),
        "fake-legacy-value-cc"
    );

    let mut hostile = legacy;
    hostile[24..28].copy_from_slice(&u32::MAX.to_le_bytes());
    let hostile_path = source.path().join("hostile.akc");
    fs::write(&hostile_path, &hostile).unwrap();
    let hostile_run = env.run(&[
        "import",
        hostile_path.to_str().unwrap(),
        "--key-file",
        key_path.to_str().unwrap(),
    ]);
    assert!(!hostile_run.status.success());
    let hostile_err = String::from_utf8_lossy(&hostile_run.stderr);
    assert!(hostile_err.contains("memory cost"), "{hostile_err}");
    assert!(
        hostile_err.contains("Nothing was imported"),
        "{hostile_err}"
    );
}

#[test]
fn import_requires_key_file_without_terminal_and_user_files_have_limits() {
    let env = TestEnv::new();
    env.approve_in_terminal("default", PASSWORD);
    let source = tempfile::tempdir().unwrap();
    let legacy = source.path().join("old.akc");
    let payload = "{\"version\":1,\"secrets\":{\"legacy_one\":\"fake-legacy-value\"}}";
    fs::write(&legacy, encrypt_akc_store(payload.as_bytes(), "fake-key")).unwrap();
    let no_key = env.run(&["import", legacy.to_str().unwrap()]);
    assert!(!no_key.status.success());
    let stderr = String::from_utf8_lossy(&no_key.stderr);
    assert!(stderr.contains("--key-file"), "{stderr}");
    assert!(stderr.contains("Nothing was imported"), "{stderr}");

    let before = fs::read(env.path().join("vault.bin")).unwrap();
    let too_big_restore = source.path().join("too-big.bak");
    let file = fs::File::create(&too_big_restore).unwrap();
    file.set_len(16 * 1024 * 1024 + 1).unwrap();
    drop(file);
    let restore = env.run(&["restore", too_big_restore.to_str().unwrap()]);
    assert!(!restore.status.success());
    let stderr = String::from_utf8_lossy(&restore.stderr);
    assert!(
        stderr.contains("too large") || stderr.contains("16 MiB"),
        "{stderr}"
    );
    assert_eq!(fs::read(env.path().join("vault.bin")).unwrap(), before);
    let directory_restore = env.run(&["restore", source.path().to_str().unwrap()]);
    assert!(!directory_restore.status.success());
    assert!(
        String::from_utf8_lossy(&directory_restore.stderr).contains("regular file"),
        "{}",
        String::from_utf8_lossy(&directory_restore.stderr)
    );

    let too_big_import = source.path().join("too-big.env");
    let file = fs::File::create(&too_big_import).unwrap();
    file.set_len(64 * 1024 * 1024 + 1).unwrap();
    drop(file);
    let import = env.run(&["import", too_big_import.to_str().unwrap()]);
    assert!(!import.status.success());
    let stderr = String::from_utf8_lossy(&import.stderr);
    assert!(
        stderr.contains("too large") || stderr.contains("64 MiB"),
        "{stderr}"
    );
    assert_eq!(fs::read(env.path().join("vault.bin")).unwrap(), before);

    #[cfg(unix)]
    {
        let zero_restore = env
            .run_with_timeout(&["restore", "/dev/zero"], Duration::from_secs(10))
            .expect("restore /dev/zero hung");
        assert!(!zero_restore.status.success());
        let zero_import = env
            .run_with_timeout(&["import", "/dev/zero"], Duration::from_secs(10))
            .expect("import /dev/zero hung");
        assert!(!zero_import.status.success());
        let fifo = source.path().join("fifo");
        let made = Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .is_ok_and(|s| s.success());
        if made {
            let fifo_restore = env
                .run_with_timeout(
                    &["restore", fifo.to_str().unwrap()],
                    Duration::from_secs(10),
                )
                .expect("restore fifo hung");
            assert!(!fifo_restore.status.success());
            let fifo_import = env
                .run_with_timeout(&["import", fifo.to_str().unwrap()], Duration::from_secs(10))
                .expect("import fifo hung");
            assert!(!fifo_import.status.success());
        }
    }
}

#[test]
fn env_named_files_with_bad_bytes_report_the_line_and_other_files_name_both() {
    let env = TestEnv::new();
    env.approve_in_terminal("default", PASSWORD);
    let source = tempfile::tempdir().unwrap();
    for (name, bytes, line) in [
        (".env", b"A=1\nB=x\0y\n".as_slice(), 2usize),
        ("local.env", b"A=1\nOK=2\nBAD=\xff\n".as_slice(), 3),
        (".env.local", b"BAD=\xff\n".as_slice(), 1),
    ] {
        let file = source.path().join(name);
        fs::write(&file, bytes).unwrap();
        let out = env.run(&["import", file.to_str().unwrap()]);
        assert!(!out.status.success(), "{name}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(&format!("line {line} is unclear")),
            "{name}: {stderr}"
        );
        assert!(stderr.contains("Nothing was imported"), "{name}: {stderr}");
        assert!(!stderr.contains("Recovery key"), "{name}: {stderr}");
    }
    let other = source.path().join("notes.txt");
    fs::write(&other, b"A=1\nB=\xff\n").unwrap();
    let out = env.run(&["import", other.to_str().unwrap()]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--key-file"), "{stderr}");
    assert!(stderr.contains("akc 6 export"), "{stderr}");
    assert!(stderr.contains(".env"), "{stderr}");
    assert!(stderr.contains("Nothing was imported"), "{stderr}");

    let mut session = PtySession::spawn(&env, &["import", other.to_str().unwrap()], None);
    assert!(
        session.wait_for("Recovery key:", Duration::from_secs(10)),
        "{}",
        plain_output(&session.output_string())
    );
    let shown = plain_output(&session.output_string());
    assert!(shown.contains("akc 6 export"), "{shown}");
    assert!(shown.contains(".env"), "{shown}");
    session.write_line("fake-recovery-key");
    let status = session.wait_exit(Duration::from_secs(20)).unwrap();
    assert!(!status.success());
}

#[test]
fn import_missing_project_names_project_add() {
    let env = TestEnv::new();
    env.approve_in_terminal("default", PASSWORD);
    let source = tempfile::tempdir().unwrap();
    let file = source.path().join("secrets.env");
    fs::write(&file, "NEW_ONE=fake-value-1\n").unwrap();
    for extra in [&[][..], &["--dry-run"][..]] {
        let mut args = vec!["import", file.to_str().unwrap(), "--project", "missing"];
        args.extend_from_slice(extra);
        let out = env.run(&args);
        assert!(!out.status.success(), "{args:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("no such project 'missing'"), "{stderr}");
        assert!(stderr.contains("akc project add missing"), "{stderr}");
        assert!(!stderr.contains("no longer approved"), "{stderr}");
    }
}

#[test]
fn import_stopped_halfway_reports_saved_count_and_can_run_again() {
    let env = TestEnv::new();
    env.approve_in_terminal("default", PASSWORD);
    let source = tempfile::tempdir().unwrap();
    let file = source.path().join("many.env");
    let mut text = String::new();
    let total = 400usize;
    for index in 0..total {
        text.push_str(&format!("K{index:04}=fake-import-value-{index:04}\n"));
    }
    fs::write(&file, text).unwrap();
    let before = fs::read(env.path().join("vault.bin")).unwrap();
    let mut child = Command::new(BIN)
        .args(["import", file.to_str().unwrap()])
        .env("AKC_STATE_DIR", env.path())
        .env("AKC_CONFIG_DIR", env.path().join("config"))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let now_bytes = fs::read(env.path().join("vault.bin")).unwrap_or_default();
        if now_bytes != before {
            env.kill_daemon();
            break;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            panic!("import never changed the vault");
        }
        thread::sleep(Duration::from_millis(2));
    }
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(
        stderr.contains("Running the import again is safe."),
        "stderr={stderr}"
    );
    let marker = "Saved ";
    let start = stderr.find(marker).expect("no saved count") + marker.len();
    let end = stderr[start..].find(' ').unwrap() + start;
    let saved: usize = stderr[start..end].parse().unwrap();
    assert!(saved >= 1 && saved < total, "saved={saved} stderr={stderr}");

    env.approve_in_terminal("default", PASSWORD);
    let again = env.run(&["import", file.to_str().unwrap()]);
    assert!(again.status.success(), "{:?}", again.stderr);
    let stdout = String::from_utf8_lossy(&again.stdout);
    assert!(stdout.contains("Saved (new)"), "{stdout}");
    assert!(stdout.contains("Unchanged"), "{stdout}");
    let listed = env.run(&["list"]);
    assert!(listed.status.success(), "{:?}", listed.stderr);
    let listed = String::from_utf8_lossy(&listed.stdout);
    assert!(
        listed.contains("K0000") && listed.contains("K0399"),
        "{listed}"
    );
    for (name, index) in [("K0000", 0), ("K0399", 399)] {
        let got = env.run(&["get", name]);
        assert!(got.status.success(), "{name}: {:?}", got.stderr);
        let value = String::from_utf8_lossy(&got.stdout);
        let expected = format!("fake-import-value-{index:04}");
        assert_eq!(value.strip_suffix('\n').unwrap_or(&value), expected);
    }
}
