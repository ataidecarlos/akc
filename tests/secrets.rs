mod common;
use common::*;

#[test]
fn set_with_value_argument_is_refused_without_echoing_it() {
    let env = TestEnv::new();
    let before = fs::read(env.path().join("vault.bin")).unwrap();
    let secret_value = "fake-secret-on-command-line-987654";
    let output = env.run(&["set", "api_key", secret_value]);
    assert_eq!(output.status.code(), Some(2));
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!combined.contains(secret_value));
    assert!(combined.contains("argument"));
    assert!(combined.contains("hidden prompt") || combined.contains("standard input"));
    assert!(combined.contains("akc set api_key"));
    let after = fs::read(env.path().join("vault.bin")).unwrap();
    assert_eq!(before, after);
}

#[test]
fn twenty_parallel_set_calls_all_survive() {
    let env = TestEnv::new();
    env.approve_in_terminal("default", PASSWORD);
    let barrier = Arc::new(Barrier::new(20));
    let mut handles = Vec::new();
    for i in 0..20 {
        let barrier = Arc::clone(&barrier);
        let path = env.path().to_path_buf();
        handles.push(thread::spawn(move || {
            let name = format!("PARALLEL_{i:02}");
            let value = format!("fake-parallel-value-{i:02}-abcdef");
            let mut command = Command::new(BIN);
            command
                .args(["set", &name])
                .env("AKC_STATE_DIR", &path)
                .env("AKC_CONFIG_DIR", path.join("config"))
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            barrier.wait();
            let mut child = command.spawn().unwrap();
            child
                .stdin
                .take()
                .unwrap()
                .write_all(format!("{value}\n").as_bytes())
                .unwrap();
            let deadline = Instant::now() + Duration::from_secs(30);
            loop {
                if child.try_wait().unwrap().is_some() {
                    let output = child.wait_with_output().unwrap();
                    assert!(
                        output.status.success(),
                        "parallel set {i} failed: {}",
                        String::from_utf8_lossy(&output.stderr)
                    );
                    return;
                }
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("parallel set {i} timed out");
                }
                thread::sleep(Duration::from_millis(10));
            }
        }));
    }
    for handle in handles {
        handle.join().unwrap();
    }
    let list = env.run(&["list"]);
    assert!(list.status.success());
    let names = String::from_utf8_lossy(&list.stdout);
    for i in 0..20 {
        assert!(
            names.contains(&format!("PARALLEL_{i:02}")),
            "missing {i}: {names}"
        );
    }
    for i in [0usize, 19] {
        let got = env.run(&["get", &format!("PARALLEL_{i:02}")]);
        assert!(got.status.success());
        assert_eq!(
            String::from_utf8_lossy(&got.stdout).trim(),
            format!("fake-parallel-value-{i:02}-abcdef")
        );
    }
}

#[test]
fn delete_undo_history_trash_and_replace_versions_work() {
    let env = TestEnv::new();
    env.approve_in_terminal("default", PASSWORD);
    let folder = tempfile::tempdir().unwrap();
    write_project_file(
        folder.path(),
        "project = \"default\"\n[env]\nAPI_KEY = \"api_key\"\n",
    );
    let approved_folder = env.approve_in_dir("default", PASSWORD, folder.path());
    assert!(
        approved_folder.contains("Allowed this folder"),
        "{approved_folder}"
    );

    let replaced_value = "fake-replaced-key-999";
    let replaced = env.run_with_input(
        &["set", "api_key", "--replace"],
        Some(replaced_value.as_bytes()),
    );
    assert!(
        replaced.status.success(),
        "{:?}",
        String::from_utf8_lossy(&replaced.stderr)
    );
    let replaced_out = String::from_utf8_lossy(&replaced.stdout).into_owned();
    assert!(
        replaced_out.contains("The old value is kept for 30 days."),
        "{replaced_out}"
    );
    assert!(replaced_out.contains("akc undo api_key"), "{replaced_out}");

    let history = env.run(&["history", "api_key"]);
    assert!(history.status.success());
    let history_out = String::from_utf8_lossy(&history.stdout).into_owned();
    assert!(history_out.contains("VERSION  WHEN"), "{history_out}");
    assert!(history_out.contains("current"), "{history_out}");
    assert!(history_out.contains("1"), "{history_out}");
    assert!(!history_out.contains(secret("default", "api_key")));
    assert!(!history_out.contains(replaced_value));

    let undo = env.run(&["undo", "api_key"]);
    assert!(
        undo.status.success(),
        "{:?}",
        String::from_utf8_lossy(&undo.stderr)
    );
    let undo_out = String::from_utf8_lossy(&undo.stdout).into_owned();
    assert!(undo_out.contains("Put version 1 back"), "{undo_out}");
    assert!(undo_out.contains("now version 3"), "{undo_out}");
    assert!(undo_out.contains("kept as version 2"), "{undo_out}");
    assert!(!undo_out.contains(secret("default", "api_key")));
    assert!(!undo_out.contains(replaced_value));
    let got = env.run(&["get", "api_key"]);
    assert_eq!(
        String::from_utf8_lossy(&got.stdout).trim(),
        secret("default", "api_key")
    );
    let undo_again = env.run(&["undo", "api_key"]);
    assert!(undo_again.status.success());
    let got = env.run(&["get", "api_key"]);
    assert_eq!(String::from_utf8_lossy(&got.stdout).trim(), replaced_value);
    let undo_to = env.run(&["undo", "api_key", "--to", "1"]);
    assert!(
        undo_to.status.success(),
        "{:?}",
        String::from_utf8_lossy(&undo_to.stderr)
    );
    let got = env.run(&["get", "api_key"]);
    assert_eq!(
        String::from_utf8_lossy(&got.stdout).trim(),
        secret("default", "api_key")
    );
    let missing_version = env.run(&["undo", "api_key", "--to", "99"]);
    assert_eq!(missing_version.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&missing_version.stderr).contains("Nothing to undo"));

    let fresh = env.run_with_input(&["set", "fresh"], Some(b"fake-fresh-value"));
    assert!(fresh.status.success());
    let nothing = env.run(&["undo", "fresh"]);
    assert_eq!(nothing.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&nothing.stderr).contains("Nothing to undo"));

    let deleted = env.run(&["delete", "api_key"]);
    assert!(
        deleted.status.success(),
        "{:?}",
        String::from_utf8_lossy(&deleted.stderr)
    );
    let deleted_out = String::from_utf8_lossy(&deleted.stdout).into_owned();
    assert!(
        deleted_out.contains("Deleted secret 'api_key' in project 'default'."),
        "{deleted_out}"
    );
    assert!(deleted_out.contains("trash for 30 days"), "{deleted_out}");
    assert!(
        deleted_out.contains("akc undo api_key --project default"),
        "{deleted_out}"
    );
    let got_deleted = env.run(&["get", "api_key"]);
    assert_eq!(got_deleted.status.code(), Some(1));
    let got_deleted_err = String::from_utf8_lossy(&got_deleted.stderr);
    assert!(got_deleted_err.contains("was deleted"), "{got_deleted_err}");
    assert!(
        got_deleted_err.contains("akc undo api_key --project default"),
        "{got_deleted_err}"
    );
    let listed = env.run(&["list"]);
    let listed_out = String::from_utf8_lossy(&listed.stdout);
    assert!(!listed_out.contains("api_key"), "{listed_out}");
    assert!(listed_out.contains("db_password"), "{listed_out}");
    let run_deleted = run_shell(&env, folder.path(), &shell_started());
    assert_eq!(run_deleted.status.code(), Some(1));
    let run_deleted_err = String::from_utf8_lossy(&run_deleted.stderr);
    assert!(run_deleted_err.contains("was deleted"), "{run_deleted_err}");
    assert!(
        run_deleted_err.contains("undo api_key --project default"),
        "{run_deleted_err}"
    );
    let history_deleted = env.run(&["history", "api_key"]);
    assert!(history_deleted.status.success());
    let history_deleted_out = String::from_utf8_lossy(&history_deleted.stdout).into_owned();
    assert!(
        history_deleted_out.contains("deleted 20"),
        "{history_deleted_out}"
    );
    assert!(history_deleted_out.contains("UTC"), "{history_deleted_out}");
    let history_header = history_deleted_out
        .lines()
        .find(|line| line.starts_with("VERSION"))
        .unwrap();
    let when_col = history_header.find("WHEN").unwrap();
    let deleted_line = history_deleted_out
        .lines()
        .find(|line| line.contains("deleted"))
        .unwrap();
    assert_eq!(
        deleted_line.find("deleted"),
        Some(when_col),
        "history columns not aligned: {history_deleted_out}"
    );
    let trash = env.run(&["trash"]);
    assert!(trash.status.success());
    let trash_out = String::from_utf8_lossy(&trash.stdout).into_owned();
    assert!(trash_out.contains("api_key"), "{trash_out}");
    assert!(trash_out.contains("NAME"), "{trash_out}");
    assert!(trash_out.contains("DELETED"), "{trash_out}");
    assert!(trash_out.contains("DAYS LEFT"), "{trash_out}");
    let trash_header = trash_out
        .lines()
        .find(|line| line.starts_with("NAME"))
        .unwrap();
    let trash_row = trash_out
        .lines()
        .find(|line| line.starts_with("api_key"))
        .unwrap();
    let deleted_col = trash_header.find("DELETED").unwrap();
    let days_col = trash_header.find("DAYS LEFT").unwrap();
    assert!(
        trash_row.get(deleted_col..).unwrap().starts_with("20"),
        "trash deleted column not aligned: {trash_out}"
    );
    assert!(
        trash_row
            .get(days_col..)
            .unwrap()
            .trim()
            .parse::<u32>()
            .is_ok(),
        "trash days column not aligned: {trash_out}"
    );
    for line in trash_out.lines().skip(2) {
        assert!(!line.contains("days left"), "{trash_out}");
    }
    assert!(!trash_out.contains(secret("default", "api_key")));
    assert!(!trash_out.contains(replaced_value));

    let restored = env.run(&["undo", "api_key"]);
    assert!(
        restored.status.success(),
        "{:?}",
        String::from_utf8_lossy(&restored.stderr)
    );
    let restored_out = String::from_utf8_lossy(&restored.stdout).into_owned();
    assert!(
        restored_out.contains("Restored deleted secret 'api_key'"),
        "{restored_out}"
    );
    let got = env.run(&["get", "api_key"]);
    assert_eq!(
        String::from_utf8_lossy(&got.stdout).trim(),
        secret("default", "api_key")
    );

    let deleted = env.run(&["delete", "api_key"]);
    assert!(deleted.status.success());
    let over_deleted_value = "fake-over-deleted-111";
    let over_deleted = env.run_with_input(&["set", "api_key"], Some(over_deleted_value.as_bytes()));
    assert!(
        over_deleted.status.success(),
        "set on deleted name failed: {}",
        String::from_utf8_lossy(&over_deleted.stderr)
    );
    let over_out = String::from_utf8_lossy(&over_deleted.stdout).into_owned();
    assert!(over_out.contains("kept for 30 days"), "{over_out}");
    let got = env.run(&["get", "api_key"]);
    assert_eq!(
        String::from_utf8_lossy(&got.stdout).trim(),
        over_deleted_value
    );
    let undo_deleted = env.run(&["undo", "api_key"]);
    assert!(undo_deleted.status.success());
    let got = env.run(&["get", "api_key"]);
    assert_eq!(
        String::from_utf8_lossy(&got.stdout).trim(),
        secret("default", "api_key")
    );

    let deleted = env.run(&["delete", "api_key"]);
    assert!(deleted.status.success());
    let (status, forever) =
        run_password_pty(&env, &["delete", "api_key", "--forever"], None, PASSWORD);
    assert!(status.success(), "{forever}");
    assert!(
        forever.contains("Permanently deleted secret 'api_key'"),
        "{forever}"
    );
    assert!(!forever.contains(secret("default", "api_key")));
    assert!(!forever.contains(replaced_value));
    assert!(!forever.contains(over_deleted_value));
    let gone = env.run(&["get", "api_key"]);
    assert_eq!(gone.status.code(), Some(1));
    assert!(!String::from_utf8_lossy(&gone.stderr).contains("was deleted"));
    let gone_history = env.run(&["history", "api_key"]);
    assert_eq!(gone_history.status.code(), Some(1));
    let trash_after = env.run(&["trash"]);
    assert!(String::from_utf8_lossy(&trash_after.stdout).contains("is empty"));
    let delete_missing = env.run(&["delete", "api_key"]);
    assert_eq!(delete_missing.status.code(), Some(1));

    let perm_one = env.run_with_input(&["set", "perm"], Some(b"fake-perm-one"));
    assert!(perm_one.status.success());
    let perm_two = env.run_with_input(&["set", "perm", "--replace"], Some(b"fake-perm-two"));
    assert!(perm_two.status.success());
    let (status, forever) =
        run_password_pty(&env, &["delete", "perm", "--forever"], None, PASSWORD);
    assert!(status.success(), "{forever}");
    let gone = env.run(&["get", "perm"]);
    assert_eq!(gone.status.code(), Some(1));
    assert_eq!(env.run(&["history", "perm"]).status.code(), Some(1));
}

#[test]
fn new_commands_follow_approval_and_folder_permissions() {
    let env = TestEnv::new();
    let no_approval_delete = env.run(&["delete", "api_key"]);
    assert_eq!(no_approval_delete.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&no_approval_delete.stderr).contains("approve"));
    let no_approval_history = env.run(&["history", "api_key"]);
    assert_eq!(no_approval_history.status.code(), Some(3));
    let no_approval_trash = env.run(&["trash"]);
    assert_eq!(no_approval_trash.status.code(), Some(3));
    env.approve_in_terminal("default", PASSWORD);
    let folder = tempfile::tempdir().unwrap();
    write_project_file(
        folder.path(),
        "project = \"default\"\n[env]\nAPI_KEY = \"api_key\"\n",
    );
    for args in [
        &["delete", "db_password"][..],
        &["undo", "api_key"][..],
        &["history", "api_key"][..],
        &["trash"][..],
    ] {
        let output = env.run_in(folder.path(), args);
        assert_eq!(output.status.code(), Some(3), "{args:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("not allowed to use project 'default'"),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let explicit = env.run_in(
        folder.path(),
        &["history", "api_key", "--project", "default"],
    );
    assert!(
        explicit.status.success(),
        "explicit --project should skip the folder check: {}",
        String::from_utf8_lossy(&explicit.stderr)
    );
    assert!(env.run(&["get", "db_password"]).status.success());
    let approved = env.approve_in_dir("default", PASSWORD, folder.path());
    assert!(approved.contains("Allowed this folder"), "{approved}");
    let deleted = env.run_in(folder.path(), &["delete", "db_password"]);
    assert!(
        deleted.status.success(),
        "{:?}",
        String::from_utf8_lossy(&deleted.stderr)
    );
    let restored = env.run_in(folder.path(), &["undo", "db_password"]);
    assert!(
        restored.status.success(),
        "{:?}",
        String::from_utf8_lossy(&restored.stderr)
    );
    let got = env.run_in(folder.path(), &["get", "db_password"]);
    assert_eq!(
        String::from_utf8_lossy(&got.stdout).trim(),
        secret("default", "db_password")
    );
    let forever_wrong = {
        let (status, output) = run_password_pty(
            &env,
            &["delete", "api_key", "--forever"],
            None,
            WRONG_PASSWORD,
        );
        assert!(!status.success(), "{output}");
        assert!(output.contains("wrong password"), "{output}");
        1
    };
    assert_eq!(forever_wrong, 1);
    assert!(env.run(&["get", "api_key"]).status.success());
    let (status, output) =
        run_password_pty(&env, &["delete", "api_key", "--forever"], None, PASSWORD);
    assert!(status.success(), "{output}");
    assert!(
        output.contains("Permanently deleted secret 'api_key'"),
        "{output}"
    );
    let gone = env.run(&["get", "api_key"]);
    assert_eq!(gone.status.code(), Some(1));
}

#[test]
fn full_vault_is_refused_with_file_unchanged() {
    let env = TestEnv::empty();
    let max_size = 16usize * 1024 * 1024;
    let mut vault = Vault::from_bytes(&template_vault().bytes).unwrap();
    let vault_key = vault
        .unlock_vault_key(PASSWORD, KdfParams::PRODUCTION)
        .unwrap();
    let project = vault.open_project(&vault_key, "default").unwrap().unwrap();
    let mut index = 0usize;
    while vault.to_bytes().unwrap().len() < max_size - 1_120_000 {
        let name = format!("big{index:03}");
        let value = vec![b'x'; 1_048_576];
        vault
            .set_secret_at(
                &project.id,
                &project.key,
                &name,
                &value,
                false,
                100 + index as u64,
            )
            .unwrap();
        index += 1;
    }
    let current_len = vault.to_bytes().unwrap().len();
    let target = max_size - 40 * 1024;
    let filler_len = target.saturating_sub(current_len + 120);
    assert!(
        filler_len > 0 && filler_len <= 1_048_576,
        "filler {filler_len}"
    );
    let filler = vec![b'y'; filler_len];
    vault
        .set_secret_at(&project.id, &project.key, "filler", &filler, false, 2000)
        .unwrap();
    let bytes = vault.to_bytes().unwrap();
    assert!(bytes.len() < max_size);
    assert!(
        max_size - bytes.len() < 60 * 1024,
        "headroom {}",
        max_size - bytes.len()
    );
    fs::write(env.path().join("vault.bin"), &bytes).unwrap();
    env.approve_in_terminal("default", PASSWORD);
    let before = fs::read(env.path().join("vault.bin")).unwrap();
    let value = vec![b'z'; 60 * 1024];
    let output = env.run_with_input(&["set", "overflow"], Some(&value));
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("too large") || stderr.contains("limit"),
        "{stderr}"
    );
    assert!(
        stderr.contains("for secrets no longer needed") && stderr.contains("delete NAME --forever"),
        "{stderr}"
    );
    assert_eq!(fs::read(env.path().join("vault.bin")).unwrap(), before);
}

#[test]
fn parallel_set_undo_and_revoke_do_not_corrupt_the_vault() {
    let env = TestEnv::new();
    env.approve_in_terminal("default", PASSWORD);
    let seed = env.run_with_input(&["set", "api_key", "--replace"], Some(b"fake-seed-value"));
    assert!(seed.status.success());
    add_library_grant(&env, PASSWORD, "agent", "default", true, None);
    let barrier = Arc::new(Barrier::new(19));
    let mut handles = Vec::new();
    let state = env.path().to_path_buf();
    for index in 0..9 {
        let barrier = Arc::clone(&barrier);
        let state = state.clone();
        handles.push(thread::spawn(move || {
            let request = Request::Set {
                project: "default".into(),
                name: "api_key".into(),
                value: Zeroizing::new(format!("fake-parallel-value-{index}").into_bytes()),
                replace: true,
                folder: None,
                dry_run: false,
            };
            barrier.wait();
            let response = raw_at(&state, &request);
            match response {
                Response::SetSaved { .. } | Response::Error(_) => response,
                other => panic!("unexpected set response: {other:?}"),
            }
        }));
    }
    for _ in 0..9 {
        let barrier = Arc::clone(&barrier);
        let state = state.clone();
        handles.push(thread::spawn(move || {
            let request = Request::UndoSecret {
                project: "default".into(),
                name: "api_key".into(),
                to: None,
                folder: None,
            };
            barrier.wait();
            let response = raw_at(&state, &request);
            match response {
                Response::UndoneVersion { .. } | Response::Error(_) => response,
                other => panic!("unexpected undo response: {other:?}"),
            }
        }));
    }
    {
        let barrier = Arc::clone(&barrier);
        let state = state.clone();
        handles.push(thread::spawn(move || {
            let normalized = password::normalize(PASSWORD);
            let request = Request::RevokeGrant {
                name: "agent".into(),
                password: Zeroizing::new(normalized.as_bytes().to_vec()),
            };
            barrier.wait();
            raw_at(&state, &request)
        }));
    }
    for handle in handles {
        match handle.join().unwrap() {
            Response::Error(message) => {
                assert!(!message.to_lowercase().contains("corrupt"), "{message}");
            }
            Response::SetSaved { .. }
            | Response::UndoneVersion { .. }
            | Response::GrantRevoked { .. } => {}
            other => panic!("unexpected parallel response: {other:?}"),
        }
    }
    let got = env.run(&["get", "api_key"]);
    assert!(
        got.status.success(),
        "{}",
        String::from_utf8_lossy(&got.stderr)
    );
    let vault = Vault::from_bytes(&fs::read(env.path().join("vault.bin")).unwrap()).unwrap();
    assert!(
        vault
            .unlock_vault_key(PASSWORD, KdfParams::PRODUCTION)
            .is_ok()
    );
    assert!(env.run(&["list"]).status.success());
}

#[test]
fn same_value_replace_and_grant_replace_change_nothing() {
    let env = TestEnv::new();
    env.approve_in_terminal("default", PASSWORD);
    let value = b"fake-same-value-123";
    let first = env.run_with_input(&["set", "same"], Some(value));
    assert!(first.status.success(), "{:?}", first.stderr);
    let before = fs::read(env.path().join("vault.bin")).unwrap();
    let repeated = env.run_with_input(&["set", "same", "--replace"], Some(value));
    assert_eq!(repeated.status.code(), Some(0), "{repeated:?}");
    let stdout = String::from_utf8_lossy(&repeated.stdout);
    assert!(
        stdout.contains("'same' already has this value. Nothing was changed."),
        "{stdout}"
    );
    assert!(!stdout.contains("The old value is kept"), "{stdout}");
    assert!(repeated.stderr.is_empty(), "{:?}", repeated.stderr);
    assert_eq!(
        fs::read(env.path().join("vault.bin")).unwrap(),
        before,
        "same value replace saved a version"
    );
    let history = env.run(&["history", "same"]);
    let history_out = String::from_utf8_lossy(&history.stdout);
    let version_rows: Vec<Vec<&str>> = history_out
        .lines()
        .skip(2)
        .map(|line| line.split_whitespace().collect())
        .collect();
    assert_eq!(version_rows, vec![vec!["1", "current"]], "{history_out}");

    create_grant_cli(&env, &["writer", "--project", "default", "--write"]);
    let grant_first = env.run_with_input(
        &["--grant", "writer", "set", "g_same"],
        Some(b"fake-grant-same-value"),
    );
    assert!(
        grant_first.status.success(),
        "{}",
        String::from_utf8_lossy(&grant_first.stderr)
    );
    let grant_before = fs::read(env.path().join("vault.bin")).unwrap();
    let grant_repeat = env.run_with_input(
        &["--grant", "writer", "set", "g_same", "--replace"],
        Some(b"fake-grant-same-value"),
    );
    assert_eq!(grant_repeat.status.code(), Some(0), "{grant_repeat:?}");
    let grant_stdout = String::from_utf8_lossy(&grant_repeat.stdout);
    assert!(
        grant_stdout.contains("'g_same' already has this value. Nothing was changed."),
        "{grant_stdout}"
    );
    assert_eq!(
        fs::read(env.path().join("vault.bin")).unwrap(),
        grant_before,
        "same value grant replace saved a version"
    );

    let restore = env.run_with_input(&["set", "restore"], Some(b"fake-restore-value"));
    assert!(restore.status.success());
    assert!(env.run(&["delete", "restore"]).status.success());
    let restored = env.run_with_input(&["set", "restore"], Some(b"fake-restore-value"));
    assert!(
        restored.status.success(),
        "{}",
        String::from_utf8_lossy(&restored.stderr)
    );
    let got = env.run(&["get", "restore"]);
    assert_eq!(
        String::from_utf8_lossy(&got.stdout).trim(),
        "fake-restore-value"
    );
}

#[test]
fn fifty_parallel_gets_timing() {
    let env = TestEnv::new();
    env.approve_in_terminal("default", PASSWORD);
    let state = env.path().to_path_buf();
    let mut samples = Vec::new();
    for _ in 0..3 {
        let barrier = Arc::new(Barrier::new(51));
        let mut handles = Vec::new();
        for _ in 0..50 {
            let barrier = Arc::clone(&barrier);
            let state = state.clone();
            handles.push(thread::spawn(move || {
                barrier.wait();
                let output = Command::new(BIN)
                    .args(["get", "api_key"])
                    .env("AKC_STATE_DIR", &state)
                    .env("AKC_CONFIG_DIR", state.join("config"))
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .output()
                    .unwrap();
                assert!(
                    output.status.success(),
                    "parallel get failed: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
                assert_eq!(
                    String::from_utf8_lossy(&output.stdout).trim(),
                    secret("default", "api_key")
                );
            }));
        }
        let started = Instant::now();
        barrier.wait();
        for handle in handles {
            handle.join().unwrap();
        }
        samples.push(started.elapsed());
    }
    eprintln!(
        "fifty parallel gets samples: {:?}",
        samples
            .iter()
            .map(|d| d.as_secs_f64() * 1000.0)
            .collect::<Vec<_>>()
    );
}

#[test]
fn set_same_value_without_replace_dry_run_and_secret_requests_are_logged() {
    let env = TestEnv::new();
    env.approve_in_terminal("default", PASSWORD);
    let folder = tempfile::tempdir().unwrap();
    write_project_file(
        folder.path(),
        "project = \"default\"\n[env]\nAPI_KEY = \"api_key\"\n",
    );
    let _ = env.approve_in_dir_output("default", PASSWORD, Some(folder.path()));
    let before_vault = fs::read(env.path().join("vault.bin")).unwrap();
    let before_events = current_events(&env, PASSWORD, "default").len();
    let same = env.run_with_input(&["set", "api_key"], Some(DEFAULT_API_KEY.as_bytes()));
    assert!(same.status.success(), "{:?}", same.stderr);
    assert!(
        String::from_utf8_lossy(&same.stdout).contains("already has this value"),
        "{}",
        String::from_utf8_lossy(&same.stdout)
    );
    assert_eq!(
        fs::read(env.path().join("vault.bin")).unwrap(),
        before_vault
    );
    assert_eq!(
        current_events(&env, PASSWORD, "default").len(),
        before_events
    );
    let different = env.run_with_input(&["set", "api_key"], Some(b"fake-different-value"));
    assert!(!different.status.success());
    assert!(
        String::from_utf8_lossy(&different.stderr).contains("already exists"),
        "{}",
        String::from_utf8_lossy(&different.stderr)
    );
    assert_eq!(
        fs::read(env.path().join("vault.bin")).unwrap(),
        before_vault
    );

    let got = env.run(&["get", "api_key"]);
    assert!(got.status.success(), "{:?}", got.stderr);
    assert_eq!(
        current_events(&env, PASSWORD, "default").len(),
        before_events + 1
    );
    let ran = run_shell(&env, folder.path(), &shell_started());
    assert!(ran.status.success(), "{:?}", ran.stderr);
    let events = current_events(&env, PASSWORD, "default");
    assert_eq!(events.len(), before_events + 2);
    assert!(events.iter().any(|entry| entry.action.starts_with("run ")));

    create_grant_cli(&env, &["reader", "--project", "default"]);
    let before_grant = current_events(&env, PASSWORD, "default").len();
    let grant_get = env.run(&["--grant", "reader", "get", "api_key"]);
    assert!(grant_get.status.success(), "{:?}", grant_get.stderr);
    let events = current_events(&env, PASSWORD, "default");
    assert_eq!(events.len(), before_grant + 1);
    assert!(events.iter().any(|entry| {
        matches!(&entry.actor, akc::activity::Actor::Grant { name, .. } if name == "reader")
            && entry.action == "get"
    }));
    let mut grant_run_args = vec!["--grant", "reader", "run", "--"];
    let shell = shell_started();
    let shell_refs: Vec<&str> = shell.iter().map(String::as_str).collect();
    grant_run_args.extend(shell_refs);
    let grant_run = env.run_in(folder.path(), &grant_run_args);
    assert!(grant_run.status.success(), "{:?}", grant_run.stderr);
    let events = current_events(&env, PASSWORD, "default");
    assert_eq!(events.len(), before_grant + 2);
    assert!(events.iter().any(|entry| {
        matches!(&entry.actor, akc::activity::Actor::Grant { name, .. } if name == "reader")
            && entry.action.starts_with("run ")
    }));

    let source = tempfile::tempdir().unwrap();
    let file = source.path().join("dry.env");
    fs::write(
        &file,
        b"DRY_KEY=fake-dry-run-value\napi_key=fake-different-dry\n",
    )
    .unwrap();
    let before_dry = fs::read(env.path().join("vault.bin")).unwrap();
    let before_dry_events = current_events(&env, PASSWORD, "default").len();
    let dry = env.run(&["import", file.to_str().unwrap(), "--dry-run", "--replace"]);
    assert!(dry.status.success(), "{:?}", dry.stderr);
    let dry_out = String::from_utf8_lossy(&dry.stdout);
    assert!(dry_out.contains("Would save (new)"), "{dry_out}");
    assert!(dry_out.contains("Would replace"), "{dry_out}");
    assert_eq!(fs::read(env.path().join("vault.bin")).unwrap(), before_dry);
    assert_eq!(
        current_events(&env, PASSWORD, "default").len(),
        before_dry_events,
        "dry run recorded activity"
    );
}
