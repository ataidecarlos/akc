mod common;
use common::*;

#[test]
fn folder_permissions_rules_refusals_and_tampering() {
    let env = TestEnv::new();
    let folder_a = tempfile::tempdir().unwrap();
    let file_a_default = "project = \"default\"\n[env]\nOK = \"api_key\"\n";
    write_project_file(folder_a.path(), file_a_default);
    let out_a = env.approve_in_dir_output("default", PASSWORD, Some(folder_a.path()));
    assert!(out_a.contains("This folder wants to use the project 'default'"));
    assert!(out_a.contains("Allowed this folder to use 'default'"));

    let folder_b = tempfile::tempdir().unwrap();
    write_project_file(
        folder_b.path(),
        "project = \"web\"\n[env]\nOK = \"api_key\"\n",
    );
    let out_b = env.approve_in_dir_output("web", PASSWORD, Some(folder_b.path()));
    assert!(out_b.contains("This folder wants to use the project 'web'"));
    assert!(
        out_b.contains("Allowed this folder to use 'web', and approved 'web' for 8 hours."),
        "{out_b}"
    );

    let folder_c = tempfile::tempdir().unwrap();
    write_project_file(folder_c.path(), file_a_default);
    let canonical_a = folders::canonical_folder(folder_a.path()).unwrap();
    let canonical_b = folders::canonical_folder(folder_b.path()).unwrap();
    let canonical_c = folders::canonical_folder(folder_c.path()).unwrap();
    for shown in [&canonical_a, &canonical_b, &canonical_c] {
        assert!(!shown.contains(r"\\?\"), "prefix leaked in {shown}");
    }

    // Changing the file to another already-approved project is refused.
    write_project_file(
        folder_a.path(),
        "project = \"web\"\n[env]\nOK = \"api_key\"\n",
    );
    let out = run_shell(&env, folder_a.path(), &shell_started());
    assert_eq!(out.status.code(), Some(3));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("not allowed to use project 'web'"),
        "{stderr}"
    );
    assert!(
        stderr.contains(
            "Only a person with the vault password can allow this. If you trust the code in that folder, run there:"
        ),
        "{stderr}"
    );
    assert!(stderr.contains("    akc approve\n"), "{stderr}");

    // run --project other is still refused when the folder is allowed only for the first project.
    write_project_file(folder_a.path(), file_a_default);
    let out = run_shell_with_project(&env, folder_a.path(), "web", &shell_print_env("OK"));
    assert_eq!(out.status.code(), Some(3));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("not allowed to use project 'web'"),
        "{stderr}"
    );
    assert!(stderr.contains("    akc approve web\n"), "{stderr}");

    // Adding secret names to the file does not take away the folder permission.
    write_project_file(
        folder_a.path(),
        "project = \"default\"\n[env]\nOK = \"api_key\"\nEXTRA = \"missing_one\"\n",
    );
    let out = run_shell(&env, folder_a.path(), &shell_started());
    assert_eq!(out.status.code(), Some(1));
    assert!(!String::from_utf8_lossy(&out.stdout).contains("started"));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("missing_one"), "{stderr}");
    assert!(!stderr.contains("not allowed"), "{stderr}");
    write_project_file(folder_a.path(), file_a_default);

    // get/list/set check the folder when the file chose the project, and refuse before the value.
    let out = env.run_in(folder_c.path(), &["get", "api_key"]);
    assert_eq!(out.status.code(), Some(3));
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("not allowed to use project 'default'"));
    let out = env.run_in(folder_c.path(), &["list"]);
    assert_eq!(out.status.code(), Some(3));
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("not allowed to use project 'default'"));
    let out = env.run_in_with_input(
        folder_c.path(),
        &["set", "BLOCKED"],
        Some(b"should-not-be-saved\n"),
    );
    assert_eq!(out.status.code(), Some(3));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("not allowed to use project 'default'"));
    assert!(stderr.contains("Nothing was changed."), "{stderr}");
    assert!(!stderr.contains("Value for"), "{stderr}");

    // Explicit --project behaves as before and ignores the folder check.
    let out = env.run_in(folder_c.path(), &["get", "api_key", "--project", "default"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        secret("default", "api_key")
    );
    let out = env.run_in(folder_c.path(), &["list", "--project", "default"]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("api_key"));
    let out = env.run_in_with_input(
        folder_c.path(),
        &["set", "EXPLICIT_NEW", "--project", "default"],
        Some(b"explicit-value-123\n"),
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = env.run_in(
        folder_c.path(),
        &["get", "EXPLICIT_NEW", "--project", "default"],
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "explicit-value-123"
    );

    // Requests straight to the daemon with a bad folder get FolderNotAllowed, before any secret check.
    let requests = [
        Request::Get {
            project: "default".into(),
            name: "no_such_secret".into(),
            folder: Some(canonical_c.clone()),
        },
        Request::List {
            project: "default".into(),
            folder: Some(canonical_c.clone()),
        },
        Request::Set {
            project: "default".into(),
            name: "DIRECT".into(),
            value: Zeroizing::new(b"x".to_vec()),
            replace: false,
            folder: Some(canonical_c.clone()),
            dry_run: false,
        },
        Request::GetMany {
            project: "default".into(),
            names: vec!["api_key".into()],
            folder: canonical_c.clone(),
            program: "sh".into(),
        },
        Request::CheckAccess {
            project: "default".into(),
            folder: Some(canonical_c.clone()),
        },
    ];
    for request in &requests {
        assert!(
            matches!(
                raw_exchange(&env, request, Duration::from_secs(10)),
                Response::FolderNotAllowed
            ),
            "request was not refused: {request:?}"
        );
    }

    // Tampering with the folders file cannot create permission for another path.
    let folders_path = env.path().join("folders");
    let original = fs::read(&folders_path).unwrap();
    let store = folders::FolderStore::from_bytes(&original).unwrap();
    let entry_a = store
        .entries
        .iter()
        .find(|entry| entry.project == "default" && entry.path == canonical_a)
        .unwrap()
        .clone();

    let copied_path = folders::FolderStore {
        entries: vec![folders::FolderEntry {
            path: canonical_c.clone(),
            project: "default".into(),
            tag: entry_a.tag.clone(),
        }],
    };
    fs::write(&folders_path, copied_path.to_bytes().unwrap()).unwrap();
    let out = run_shell(&env, folder_c.path(), &shell_started());
    assert_eq!(out.status.code(), Some(3));
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("not allowed to use project 'default'"));
    fs::write(&folders_path, &original).unwrap();

    // Copying an entry to another project cannot create permission either.
    write_project_file(
        folder_a.path(),
        "project = \"web\"\n[env]\nOK = \"api_key\"\n",
    );
    let copied_project = folders::FolderStore {
        entries: vec![folders::FolderEntry {
            path: canonical_a.clone(),
            project: "web".into(),
            tag: entry_a.tag.clone(),
        }],
    };
    fs::write(&folders_path, copied_project.to_bytes().unwrap()).unwrap();
    let out = run_shell(&env, folder_a.path(), &shell_started());
    assert_eq!(out.status.code(), Some(3));
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("not allowed to use project 'web'"));
    fs::write(&folders_path, &original).unwrap();
    write_project_file(folder_a.path(), file_a_default);

    // An entry from another vault never allows access.
    let env_other = TestEnv::empty();
    let new_vault =
        Vault::create_default(PASSWORD, &RecoveryCode::generate(), KdfParams::PRODUCTION)
            .unwrap()
            .vault;
    fs::write(
        env_other.path().join("vault.bin"),
        new_vault.to_bytes().unwrap(),
    )
    .unwrap();
    env_other.approve_in_terminal("default", PASSWORD);
    fs::write(env_other.path().join("folders"), &original).unwrap();
    let out = run_shell(&env_other, folder_a.path(), &shell_started());
    assert_eq!(out.status.code(), Some(3));
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("not allowed to use project 'default'"));

    // A damaged folders file is a clear error and grants nothing.
    fs::write(&folders_path, b"damaged folders file").unwrap();
    let out = run_shell(&env, folder_a.path(), &shell_started());
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("damaged"), "{stderr}");
    assert!(!String::from_utf8_lossy(&out.stdout).contains("started"));
    let list = env.run(&["folders"]);
    assert_eq!(list.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&list.stderr).contains("damaged"));
    fs::write(&folders_path, &original).unwrap();
}

#[test]
fn folder_permission_survives_lock_and_daemon_restart() {
    let env = TestEnv::new();
    let folder_dir = tempfile::tempdir().unwrap();
    write_project_file(
        folder_dir.path(),
        "project = \"default\"\n[env]\nOK = \"api_key\"\n",
    );

    // Ctrl-C during a new-folder approval leaves no permission.
    {
        let mut session = PtySession::spawn(&env, &["approve", "default"], Some(folder_dir.path()));
        assert!(session.wait_for("Vault password:", Duration::from_secs(10)));
        assert!(plain_output(&session.output_string()).contains("This folder wants"));
        thread::sleep(Duration::from_millis(200));
        session.write_raw(&[3]);
        let status = session.wait_exit(Duration::from_secs(10)).unwrap();
        assert!(!status.success());
    }
    let folders = env.run(&["folders"]);
    assert!(folders.status.success());
    assert!(
        String::from_utf8_lossy(&folders.stdout).contains("No folders are allowed."),
        "{}",
        String::from_utf8_lossy(&folders.stdout)
    );

    let first = env.approve_in_dir_output("default", PASSWORD, Some(folder_dir.path()));
    assert!(first.contains("Allowed this folder to use 'default'"));
    let lock = env.run(&["lock"]);
    assert!(lock.status.success());
    let folders_locked = env.run(&["folders"]);
    assert!(folders_locked.status.success());
    let listed = String::from_utf8_lossy(&folders_locked.stdout);
    assert!(listed.contains("default"), "{listed}");
    assert!(listed.contains(&folders::canonical_folder(folder_dir.path()).unwrap()));

    env.kill_daemon();
    // A new daemon starts on demand and the permission is still there.
    let folders_restarted = env.run(&["folders"]);
    assert!(folders_restarted.status.success());
    assert!(String::from_utf8_lossy(&folders_restarted.stdout).contains("default"));

    // The project still needs approval again after lock/restart, but the folder does not.
    let run_after_lock = run_shell(&env, folder_dir.path(), &shell_print_env("OK"));
    assert_eq!(run_after_lock.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&run_after_lock.stderr).contains("approve default"));
    let second = env.approve_in_dir_output("default", PASSWORD, Some(folder_dir.path()));
    assert!(!second.contains("for the first time"), "{second}");
    assert!(
        second.contains("Approved 'default' for 8 hours."),
        "{second}"
    );
    let run = run_shell(&env, folder_dir.path(), &shell_print_env("OK"));
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(String::from_utf8_lossy(&run.stdout).contains("[api_key hidden]"));
}

#[test]
fn folders_list_and_remove_work_locked_and_for_deleted_folder() {
    let env = TestEnv::new();
    let folder_a = tempfile::tempdir().unwrap();
    write_project_file(
        folder_a.path(),
        "project = \"default\"\n[env]\nOK = \"api_key\"\n",
    );
    let out = env.approve_in_dir_output("default", PASSWORD, Some(folder_a.path()));
    assert!(out.contains("Allowed this folder"));
    write_project_file(
        folder_a.path(),
        "project = \"web\"\n[env]\nOK = \"api_key\"\n",
    );
    let out = env.approve_in_dir_output("web", PASSWORD, Some(folder_a.path()));
    assert!(out.contains("Allowed this folder"));

    let lock = env.run(&["lock"]);
    assert!(lock.status.success());
    let listed = env.run(&["folders"]);
    assert!(listed.status.success());
    let text = String::from_utf8_lossy(&listed.stdout);
    let canonical_a = folders::canonical_folder(folder_a.path()).unwrap();
    assert!(text.contains("default"), "{text}");
    assert!(text.contains("web"), "{text}");
    assert!(text.contains(&canonical_a), "{text}");
    assert!(!text.contains(r"\\?\"), "{text}");

    // Default target is the folder of the nearest .akc.toml, and removes every project there.
    let removed = env.run_in(folder_a.path(), &["folders", "remove"]);
    assert!(
        removed.status.success(),
        "{}",
        String::from_utf8_lossy(&removed.stderr)
    );
    let stdout = String::from_utf8_lossy(&removed.stdout);
    assert!(
        stdout.contains("Removed permission for project 'default'"),
        "{stdout}"
    );
    assert!(
        stdout.contains("Removed permission for project 'web'"),
        "{stdout}"
    );
    let listed = env.run(&["folders"]);
    assert!(String::from_utf8_lossy(&listed.stdout).contains("No folders are allowed."));

    // Explicit PATH works for a folder that was deleted after it was allowed.
    let folder_b = tempfile::tempdir().unwrap();
    write_project_file(
        folder_b.path(),
        "project = \"default\"\n[env]\nOK = \"api_key\"\n",
    );
    let out = env.approve_in_dir_output("default", PASSWORD, Some(folder_b.path()));
    assert!(out.contains("Allowed this folder"));
    let canonical_b = folders::canonical_folder(folder_b.path()).unwrap();
    fs::remove_dir_all(folder_b.path()).unwrap();
    let removed = env.run(&["folders", "remove", &canonical_b]);
    assert!(
        removed.status.success(),
        "{}",
        String::from_utf8_lossy(&removed.stderr)
    );
    let stdout = String::from_utf8_lossy(&removed.stdout);
    assert!(
        stdout.contains("Removed permission for project 'default'"),
        "{stdout}"
    );
    assert!(!stdout.contains("Nothing was removed"));
    let again = env.run(&["folders", "remove", &canonical_b]);
    assert_eq!(again.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&again.stderr).contains("Nothing was removed"));
}

#[test]
fn ten_parallel_approvals_of_different_folders_all_survive() {
    let env = TestEnv::new();
    assert!(env.run(&["status"]).status.success());
    let mut dirs = Vec::new();
    let mut canonical = Vec::new();
    for _ in 0..10 {
        let dir = tempfile::tempdir().unwrap();
        write_project_file(dir.path(), "project = \"default\"\n");
        canonical.push(folders::canonical_folder(dir.path()).unwrap());
        dirs.push(dir);
    }
    let barrier = Arc::new(Barrier::new(10));
    let mut handles = Vec::new();
    for folder in &canonical {
        let barrier = Arc::clone(&barrier);
        let path = env.path().to_path_buf();
        let folder = folder.clone();
        handles.push(thread::spawn(move || {
            barrier.wait();
            loop {
                let request = Request::Approve {
                    project: "default".into(),
                    password: Zeroizing::new(PASSWORD.as_bytes().to_vec()),
                    folder: Some(folder.clone()),
                    folder_text_shown: true,
                    duration_secs: 8 * 60 * 60,
                };
                let deadline = Instant::now() + Duration::from_secs(10);
                let mut stream = loop {
                    match akc::ipc::connect(&path) {
                        Ok(stream) => break stream,
                        Err(error) if Instant::now() < deadline => {
                            let _ = error;
                            thread::sleep(Duration::from_millis(10));
                        }
                        Err(error) => panic!("connect failed: {error:?}"),
                    }
                };
                let body = akc::protocol::encode_request(&request).unwrap();
                akc::ipc::write_frame(&mut stream, &body).unwrap();
                let frame = akc::ipc::read_frame(&mut stream, Duration::from_secs(30)).unwrap();
                match akc::protocol::decode_response(&frame).unwrap() {
                    Response::Approved { .. } => {
                        return Response::Approved {
                            damaged_values: 0,
                            damaged_projects: 0,
                        };
                    }
                    Response::Error(message) if message.contains("busy") => {
                        thread::sleep(Duration::from_millis(50));
                    }
                    other => panic!("approval failed: {other:?}"),
                }
            }
        }));
    }
    for handle in handles {
        assert!(matches!(
            handle.join().unwrap(),
            Response::Approved {
                damaged_values: 0,
                damaged_projects: 0
            }
        ));
    }
    let listed = env.run(&["folders"]);
    assert!(
        listed.status.success(),
        "folders failed: stdout={} stderr={}",
        String::from_utf8_lossy(&listed.stdout),
        String::from_utf8_lossy(&listed.stderr)
    );
    let text = String::from_utf8_lossy(&listed.stdout);
    for folder in &canonical {
        assert!(text.contains(folder), "missing folder {folder} in:\n{text}");
    }
    assert_eq!(text.matches("default  ").count(), 10, "{text}");
}

#[test]
fn hostile_names_and_paths_are_escaped() {
    let env = TestEnv::new();
    let hostile_dir = tempfile::tempdir().unwrap();
    let hostile_dir_path = hostile_dir.path().join("evil\u{202e}dir");
    fs::create_dir(&hostile_dir_path).unwrap();
    let hostile_project = "bad\u{202e}project";
    write_project_file(
        &hostile_dir_path,
        &format!("project = \"{hostile_project}\"\n[env]\nOK = \"api_key\"\n"),
    );
    let mut session = PtySession::spawn(&env, &["approve"], Some(&hostile_dir_path));
    assert!(session.wait_for("Vault password:", Duration::from_secs(10)));
    let shown = plain_output(&session.output_string());
    assert!(
        shown.contains("\\u{202e}"),
        "project/path not escaped: {shown:?}"
    );
    assert!(!shown.contains('\u{202e}'), "raw direction char: {shown:?}");
    thread::sleep(Duration::from_millis(200));
    session.write_raw(&[3]);
    let status = session.wait_exit(Duration::from_secs(10)).unwrap();
    assert!(!status.success());

    let out = run_shell(&env, &hostile_dir_path, &shell_started());
    assert_eq!(out.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("\\u{202e}"), "{stderr}");
    assert!(!stderr.contains('\u{202e}'), "{stderr}");

    // Parse errors also escape hostile names and paths.
    write_project_file(
        &hostile_dir_path,
        "project = \"default\"\nbad\u{202e}key = \"x\"\n",
    );
    let out = env.run_in(&hostile_dir_path, &["get", "api_key"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("unknown key"), "{stderr}");
    assert!(stderr.contains("\\u{202e}"), "{stderr}");
    assert!(!stderr.contains('\u{202e}'), "{stderr}");

    // Listing approved folders also escapes the path.
    write_project_file(
        &hostile_dir_path,
        "project = \"default\"\n[env]\nOK = \"api_key\"\n",
    );
    let _ = env.approve_in_dir_output("default", PASSWORD, Some(&hostile_dir_path));
    let listed = env.run(&["folders"]);
    let text = String::from_utf8_lossy(&listed.stdout);
    assert!(text.contains("\\u{202e}"), "{text}");
    assert!(!text.contains('\u{202e}'), "{text}");
}

#[cfg(all(unix, not(target_os = "macos")))]
#[test]
// macOS refuses to create folder names that are not valid UTF-8 (EILSEQ).
fn non_unicode_folder_path_is_refused_clearly() {
    use std::os::unix::ffi::OsStringExt;
    let env = TestEnv::new();
    let base = tempfile::tempdir().unwrap();
    let name = std::ffi::OsString::from_vec(vec![b'b', b'a', b'd', 0xff]);
    let dir = base.path().join(name);
    fs::create_dir(&dir).unwrap();
    write_project_file(&dir, "project = \"default\"\n");
    let out = run_shell(&env, &dir, &shell_started());
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("not valid Unicode"), "{stderr}");
}

#[test]
fn init_resets_folder_permissions_and_approve_shows_first_time_text() {
    let env = TestEnv::empty();
    let _ = drive_init_own(&env, PASSWORD, None, false);
    let folder = tempfile::tempdir().unwrap();
    write_project_file(
        folder.path(),
        "project = \"default\"\n[env]\nOK = \"api_key\"\n",
    );
    let first = env.approve_in_dir_output("default", PASSWORD, Some(folder.path()));
    assert!(first.contains("This folder wants to use the project 'default' for the first time:"));
    assert!(first.contains("Allowed this folder to use 'default'"));

    fs::remove_file(env.path().join("vault.bin")).unwrap();
    let _ = drive_init_own(&env, PASSWORD, None, false);
    let folders = env.run(&["folders"]);
    assert!(folders.status.success());
    assert!(
        String::from_utf8_lossy(&folders.stdout).contains("No folders are allowed."),
        "init did not start with an empty folders file: {}",
        String::from_utf8_lossy(&folders.stdout)
    );
    let again = env.approve_in_dir_output("default", PASSWORD, Some(folder.path()));
    assert!(
        again.contains("This folder wants to use the project 'default' for the first time:"),
        "approve after re-init did not show the first-time text: {again}"
    );
    assert!(
        again.contains("Allowed this folder to use 'default', and approved 'default' for 8 hours."),
        "{again}"
    );
}

#[test]
fn tampered_folder_tag_is_not_renewed_without_prompt() {
    let env = TestEnv::new();
    let folder = tempfile::tempdir().unwrap();
    write_project_file(
        folder.path(),
        "project = \"default\"\n[env]\nOK = \"api_key\"\n",
    );
    let first = env.approve_in_dir_output("default", PASSWORD, Some(folder.path()));
    assert!(first.contains("Allowed this folder to use 'default'"));
    let canonical = folders::canonical_folder(folder.path()).unwrap();
    let folders_path = env.path().join("folders");
    let mut store = folders::FolderStore::from_bytes(&fs::read(&folders_path).unwrap()).unwrap();
    let entry = store
        .entries
        .iter_mut()
        .find(|entry| entry.path == canonical && entry.project == "default")
        .unwrap();
    let last = entry.tag.len() - 1;
    entry.tag[last] ^= 1;
    fs::write(&folders_path, store.to_bytes().unwrap()).unwrap();

    let out = run_shell(&env, folder.path(), &shell_started());
    assert_eq!(out.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&out.stderr).contains("not allowed"));

    let mut session = PtySession::spawn(&env, &["approve", "default"], Some(folder.path()));
    assert!(session.wait_for("Vault password:", Duration::from_secs(10)));
    assert!(
        !plain_output(&session.output_string()).contains("This folder wants to use"),
        "text was shown for a raw entry that did not verify: {}",
        plain_output(&session.output_string())
    );
    session.write_line(PASSWORD);
    // The console can deliver the last lines after the program has ended.
    session.wait_for("Run: akc approve", Duration::from_secs(30));
    let status = session.wait_exit(Duration::from_secs(30)).unwrap();
    assert!(!status.success());
    let output = plain_output(&session.output_string());
    assert!(output.contains("not allowed to use it yet"), "{output}");
    assert!(output.contains("Run: akc approve"), "{output}");
    let after = folders::FolderStore::from_bytes(&fs::read(&folders_path).unwrap()).unwrap();
    assert!(
        !after
            .entries
            .iter()
            .any(|entry| entry.path == canonical && entry.project == "default"),
        "invalid entry was not dropped"
    );

    let second = env.approve_in_dir_output("default", PASSWORD, Some(folder.path()));
    assert!(
        second.contains("This folder wants to use the project 'default' for the first time:"),
        "second approve did not show first-time text: {second}"
    );
    assert!(second.contains("Allowed this folder to use 'default'"));
    let run = run_shell(&env, folder.path(), &shell_print_env("OK"));
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(String::from_utf8_lossy(&run.stdout).contains("[api_key hidden]"));
}

#[test]
fn two_thousand_folders_paginate_and_allow_operations() {
    let env = TestEnv::new();
    let real_folder = tempfile::tempdir().unwrap();
    write_project_file(
        real_folder.path(),
        "project = \"default\"\n[env]\nOK = \"api_key\"\n",
    );
    let real_canonical = folders::canonical_folder(real_folder.path()).unwrap();
    let mut entries = Vec::with_capacity(1999);
    for i in 0..1999 {
        let path = format!("/fake/folder-{i:04}/{}", "x".repeat(80));
        entries.push(folders::FolderEntry {
            path,
            project: "default".into(),
            tag: vec![0u8; 28],
        });
    }
    let store = folders::FolderStore { entries };
    store.save(env.path()).unwrap();
    assert!(fs::metadata(env.path().join("folders")).unwrap().len() > 64 * 1024);

    let approved = env.approve_in_dir_output("default", PASSWORD, Some(real_folder.path()));
    assert!(approved.contains("This folder wants to use the project 'default'"));
    assert!(approved.contains("Allowed this folder to use 'default'"));
    let run = run_shell(&env, real_folder.path(), &shell_print_env("OK"));
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(String::from_utf8_lossy(&run.stdout).contains("[api_key hidden]"));

    let listed = env.run(&["folders"]);
    assert!(
        listed.status.success(),
        "folders list failed: {}",
        String::from_utf8_lossy(&listed.stderr)
    );
    let text = String::from_utf8_lossy(&listed.stdout);
    assert_eq!(text.lines().count(), 2000, "did not list all folders");
    assert!(text.contains(&real_canonical));
    assert!(text.contains("/fake/folder-0000/"));
    assert!(text.contains("/fake/folder-1998/"));

    let removed = env.run(&["folders", "remove", &real_canonical]);
    assert!(
        removed.status.success(),
        "remove failed: {}",
        String::from_utf8_lossy(&removed.stderr)
    );
    assert!(
        String::from_utf8_lossy(&removed.stdout)
            .contains("Removed permission for project 'default'")
    );
    let after =
        folders::FolderStore::from_bytes(&fs::read(env.path().join("folders")).unwrap()).unwrap();
    assert_eq!(after.entries.len(), 1999);
    assert!(
        !after
            .entries
            .iter()
            .any(|entry| entry.path == real_canonical)
    );
    let listed_after = env.run(&["folders"]);
    assert!(listed_after.status.success());
    assert_eq!(
        String::from_utf8_lossy(&listed_after.stdout)
            .lines()
            .count(),
        1999
    );
}

#[cfg(windows)]
#[test]
fn windows_folder_access_compares_exact_paths() {
    let env = TestEnv::new();
    let folder = tempfile::tempdir().unwrap();
    write_project_file(
        folder.path(),
        "project = \"default\"\n[env]\nOK = \"api_key\"\n",
    );
    let approved = env.approve_in_dir_output("default", PASSWORD, Some(folder.path()));
    assert!(approved.contains("Allowed this folder"));
    let canonical = folders::canonical_folder(folder.path()).unwrap();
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
    let wrong_case = Request::Get {
        project: "default".into(),
        name: "api_key".into(),
        folder: Some(toggled),
    };
    assert!(matches!(
        raw_exchange(&env, &wrong_case, Duration::from_secs(10)),
        Response::FolderNotAllowed
    ));
    let exact = Request::Get {
        project: "default".into(),
        name: "api_key".into(),
        folder: Some(canonical),
    };
    assert!(matches!(
        raw_exchange(&env, &exact, Duration::from_secs(10)),
        Response::Secret { .. }
    ));
}
