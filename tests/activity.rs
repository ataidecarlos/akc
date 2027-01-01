mod common;
use common::*;

#[test]
fn activity_records_events_and_refusals_and_omits_non_events() {
    let env = TestEnv::new();
    let folder = tempfile::tempdir().unwrap();
    write_project_file(
        folder.path(),
        "project = \"default\"\n[env]\nAPI_KEY = \"api_key\"\n",
    );
    let approved = env.approve_in_dir_output("default", PASSWORD, Some(folder.path()));
    assert!(approved.contains("Allowed this folder"), "{approved}");

    let events = current_events(&env, PASSWORD, "default");
    assert!(
        events.iter().any(|entry| entry.action == "approve"),
        "{events:?}"
    );
    assert!(
        events.iter().any(|entry| entry.action == "folder allowed"
            && entry.folder == Some(folders::canonical_folder(folder.path()).unwrap())),
        "{events:?}"
    );

    let got = env.run_in(folder.path(), &["get", "api_key"]);
    assert!(got.status.success(), "{:?}", got.stderr);
    let set = env.run_in_with_input(
        folder.path(),
        &["set", "new_secret"],
        Some(b"fake-activity-value-one"),
    );
    assert!(set.status.success(), "{:?}", set.stderr);
    let count_before_unchanged = current_events(&env, PASSWORD, "default").len();
    let unchanged = env.run_in_with_input(
        folder.path(),
        &["set", "new_secret", "--replace"],
        Some(b"fake-activity-value-one"),
    );
    assert!(unchanged.status.success());
    assert_eq!(
        current_events(&env, PASSWORD, "default").len(),
        count_before_unchanged,
        "set that changed nothing was recorded"
    );
    let replaced = env.run_in_with_input(
        folder.path(),
        &["set", "new_secret", "--replace"],
        Some(b"fake-activity-value-two"),
    );
    assert!(replaced.status.success(), "{:?}", replaced.stderr);
    assert!(
        env.run_in(folder.path(), &["delete", "new_secret"])
            .status
            .success()
    );
    assert!(
        env.run_in(folder.path(), &["undo", "new_secret"])
            .status
            .success()
    );
    let (status, output) = run_password_pty(
        &env,
        &["delete", "new_secret", "--forever"],
        Some(folder.path()),
        PASSWORD,
    );
    assert!(status.success(), "{output}");
    let ran = run_shell(&env, folder.path(), &shell_started());
    assert!(ran.status.success(), "{:?}", ran.stderr);

    let events = current_events(&env, PASSWORD, "default");
    let count_before_views = events.len();
    for args in [vec!["list"], vec!["history", "api_key"], vec!["trash"]] {
        let out = env.run_in(folder.path(), &args);
        assert!(out.status.success(), "{args:?}: {:?}", out.stderr);
    }
    assert!(env.run(&["status"]).status.success());
    assert!(env.run(&["activity"]).status.success());
    assert_eq!(
        current_events(&env, PASSWORD, "default").len(),
        count_before_views,
        "list/history/trash/status/activity were recorded"
    );

    let events = current_events(&env, PASSWORD, "default");
    let has = |action: &str, actor: &akc::activity::Actor| {
        events
            .iter()
            .any(|entry| entry.action == action && &entry.actor == actor)
    };
    let you = akc::activity::Actor::You;
    assert!(has("get", &you));
    assert!(has("set (new)", &you));
    assert!(has("set (replaced)", &you));
    assert_eq!(
        events
            .iter()
            .filter(|entry| entry.action == "set (new)" || entry.action == "set (replaced)")
            .count(),
        2,
        "{events:?}"
    );
    assert!(has("delete", &you));
    assert!(has("undo", &you));
    assert!(has("delete --forever", &you));
    assert!(
        events
            .iter()
            .any(|entry| entry.action.starts_with("run ") && entry.secrets == vec!["api_key"])
    );

    create_grant_cli(&env, &["reader", "--project", "default"]);
    let read_only = env.run_with_input(
        &["--grant", "reader", "set", "denied"],
        Some(b"fake-denied-value"),
    );
    assert_eq!(read_only.status.code(), Some(3));
    let mismatch = env.run(&["--grant", "reader", "get", "api_key", "--project", "web"]);
    assert_eq!(mismatch.status.code(), Some(3));
    let expired_grant = add_library_grant(&env, PASSWORD, "expired", "default", false, Some(1));
    let expired = env.run(&["--grant", "expired", "get", "api_key"]);
    assert_eq!(expired.status.code(), Some(3));
    let disallowed = tempfile::tempdir().unwrap();
    write_project_file(
        disallowed.path(),
        "project = \"default\"\n[env]\nAPI_KEY = \"api_key\"\n",
    );
    let disallowed_path = folders::canonical_folder(disallowed.path()).unwrap();
    let folder_refused = env.run_in(disallowed.path(), &["get", "api_key"]);
    assert_eq!(folder_refused.status.code(), Some(3));

    let events = current_events(&env, PASSWORD, "default");
    let reader_id = grants::read_grant_credentials(env.path(), "reader")
        .unwrap()
        .id;
    let reader = akc::activity::Actor::Grant {
        name: "reader".into(),
        id: reader_id,
    };
    assert!(
        events
            .iter()
            .any(|entry| entry.action == "grant created reader")
    );
    assert!(
        events
            .iter()
            .any(|entry| entry.action == "refused: read-only grant"
                && entry.actor == reader
                && entry.secrets == vec!["denied"])
    );
    assert!(events.iter().any(|entry| {
        entry
            .action
            .starts_with("refused: grant used for another project")
            && entry.actor == reader
    }));
    assert!(
        events
            .iter()
            .any(|entry| entry.action == "refused: grant expired"
                && entry.actor
                    == akc::activity::Actor::Grant {
                        name: "expired".into(),
                        id: expired_grant.id,
                    })
    );
    assert!(
        events
            .iter()
            .any(|entry| entry.action == "refused: folder not allowed"
                && entry.actor == you
                && entry.folder == Some(disallowed_path.clone())
                && entry.secrets == vec!["api_key"])
    );
}

#[test]
fn activity_run_keeps_program_name_but_never_arguments_or_values() {
    let env = TestEnv::new();
    let folder = tempfile::tempdir().unwrap();
    write_project_file(
        folder.path(),
        "project = \"default\"\n[env]\nAPI_KEY = \"api_key\"\n",
    );
    let approved = env.approve_in_dir_output("default", PASSWORD, Some(folder.path()));
    assert!(approved.contains("Allowed this folder"), "{approved}");
    let fake_argument = "fake-program-argument-secret-98765";
    #[cfg(unix)]
    let command = vec![
        "sh".to_owned(),
        "-c".to_owned(),
        "printf started".to_owned(),
        fake_argument.to_owned(),
    ];
    #[cfg(windows)]
    let command = vec![
        "cmd".to_owned(),
        "/C".to_owned(),
        "echo started".to_owned(),
        fake_argument.to_owned(),
    ];
    let ran = run_shell(&env, folder.path(), &command);
    assert!(ran.status.success(), "{:?}", ran.stderr);
    let output = env.run(&["activity", "--project", "default", "--limit", "5"]);
    assert!(output.status.success(), "{:?}", output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("WHEN") && stdout.contains("WHO") && stdout.contains("FOLDER"),
        "{stdout}"
    );
    assert!(
        stdout.contains("run sh") || stdout.contains("run cmd"),
        "{stdout}"
    );
    assert!(stdout.contains("api_key"), "{stdout}");
    assert!(!stdout.contains(fake_argument), "{stdout}");
    assert!(!stdout.contains(DEFAULT_API_KEY), "{stdout}");
    for file in activity_log_files(&env) {
        let bytes = fs::read(&file).unwrap();
        assert!(
            !bytes
                .windows(fake_argument.len())
                .any(|window| window == fake_argument.as_bytes())
        );
        assert!(
            !bytes
                .windows(DEFAULT_API_KEY.len())
                .any(|window| window == DEFAULT_API_KEY.as_bytes())
        );
        assert!(
            !bytes
                .windows(PASSWORD.len())
                .any(|window| window == PASSWORD.as_bytes())
        );
    }
}

#[test]
fn activity_limit_by_access_and_last_used_work() {
    let env = TestEnv::new();
    assert_eq!(env.run(&["activity"]).status.code(), Some(3));
    env.approve_in_terminal("default", PASSWORD);
    create_grant_cli(&env, &["reader", "--project", "default"]);
    create_grant_cli(&env, &["writer", "--project", "default", "--write"]);

    let (status, listed) = run_password_pty(&env, &["grants"], None, PASSWORD);
    assert!(status.success(), "{listed}");
    assert!(listed.contains("LAST USED"), "{listed}");
    assert!(listed.contains("never"), "{listed}");
    assert!(listed.contains("EXPIRES"), "{listed}");

    let got = env.run(&["get", "api_key"]);
    assert!(got.status.success());
    let grant_got = env.run(&["--grant", "reader", "get", "api_key"]);
    assert!(grant_got.status.success());
    let grant_set = env.run_with_input(
        &["--grant", "writer", "set", "grant_secret"],
        Some(b"fake-grant-secret"),
    );
    assert!(grant_set.status.success());

    let (status, listed) = run_password_pty(&env, &["grants"], None, PASSWORD);
    assert!(status.success(), "{listed}");
    let reader_line = listed
        .lines()
        .find(|line| line.starts_with("reader"))
        .unwrap();
    let writer_line = listed
        .lines()
        .find(|line| line.starts_with("writer"))
        .unwrap();
    assert!(!reader_line.contains("never"), "{listed}");
    assert!(!writer_line.contains("never"), "{listed}");
    assert!(reader_line.contains(" UTC"), "{listed}");

    let user_rows = env.run(&["activity", "--by", "you"]);
    assert!(user_rows.status.success(), "{:?}", user_rows.stderr);
    let user_out = String::from_utf8_lossy(&user_rows.stdout);
    assert!(!user_out.contains("grant reader"), "{user_out}");
    assert!(user_out.contains(" you "), "{user_out}");

    let by_reader = env.run(&["activity", "--by", "reader"]);
    assert!(by_reader.status.success(), "{:?}", by_reader.stderr);
    let reader_out = String::from_utf8_lossy(&by_reader.stdout);
    assert!(reader_out.contains("grant reader"), "{reader_out}");
    assert!(!reader_out.contains("grant writer"), "{reader_out}");

    for _ in 0..4 {
        assert!(env.run(&["get", "api_key"]).status.success());
    }
    let limited = env.run(&["activity", "--limit", "2"]);
    assert!(limited.status.success(), "{:?}", limited.stderr);
    let limited_out = String::from_utf8_lossy(&limited.stdout);
    assert_eq!(
        limited_out
            .lines()
            .filter(|line| line.contains("get "))
            .count(),
        2,
        "{limited_out}"
    );
    for bad in [
        ["activity", "--limit", "0"],
        ["activity", "--limit", "1001"],
        ["activity", "--limit", "x"],
    ] {
        let out = env.run(&bad);
        assert_eq!(out.status.code(), Some(2), "{bad:?}: {out:?}");
    }

    let grant_activity = env.run(&["--grant", "reader", "activity"]);
    assert_eq!(grant_activity.status.code(), Some(2));
    let env_ignored = run_with_grant_env(&env, &["activity"], "reader");
    assert!(env_ignored.status.success(), "{:?}", env_ignored.stderr);

    let folder = tempfile::tempdir().unwrap();
    write_project_file(
        folder.path(),
        "project = \"default\"\n[env]\nOK = \"api_key\"\n",
    );
    assert_eq!(
        env.run_in(folder.path(), &["activity"]).status.code(),
        Some(3)
    );
    let approved = env.approve_in_dir_output("default", PASSWORD, Some(folder.path()));
    assert!(approved.contains("Allowed this folder"), "{approved}");
    assert!(env.run_in(folder.path(), &["activity"]).status.success());
}

#[test]
fn activity_after_revoke_and_stolen_keeps_entries_under_new_log_id() {
    let env = TestEnv::new();
    env.approve_in_terminal("default", PASSWORD);
    assert!(env.run(&["get", "api_key"]).status.success());
    create_grant_cli(&env, &["agent", "--project", "default"]);
    let agent_grant = grants::read_grant_credentials(env.path(), "agent").unwrap();
    assert!(
        env.run(&["--grant", "agent", "get", "api_key"])
            .status
            .success()
    );
    let before_names = activity_file_names(&env);
    let before_events = current_events(&env, PASSWORD, "default");
    let (status, revoked) = run_password_pty(&env, &["revoke", "agent"], None, PASSWORD);
    assert!(status.success(), "{revoked}");
    let after_names = activity_file_names(&env);
    assert_ne!(before_names, after_names, "revoke kept the old log id");
    assert_eq!(
        after_names.len(),
        1,
        "before={before_names:?} after={after_names:?} revoked={revoked}"
    );
    let after_events = current_events(&env, PASSWORD, "default");
    assert!(after_events.len() > before_events.len());
    assert!(after_events.iter().any(|entry| {
        entry.action == "get"
            && entry.actor
                == akc::activity::Actor::Grant {
                    name: "agent".into(),
                    id: agent_grant.id,
                }
    }));
    assert!(
        after_events
            .iter()
            .any(|entry| entry.action == "grant revoked agent")
    );
    let filtered = env.run(&["activity", "--by", "agent"]);
    assert!(filtered.status.success(), "{:?}", filtered.stderr);
    let filtered_out = String::from_utf8_lossy(&filtered.stdout);
    assert!(filtered_out.contains("grant agent"), "{filtered_out}");

    let stolen_env = TestEnv::new();
    stolen_env.approve_in_terminal("default", PASSWORD);
    assert!(stolen_env.run(&["get", "api_key"]).status.success());
    let stolen_before_names = activity_file_names(&stolen_env);
    let new_password = "new activity strong password 2026";
    let (status, output, _) = drive_password_stolen(&stolen_env, PASSWORD, new_password);
    assert!(status.success(), "{output}");
    let stolen_after_names = activity_file_names(&stolen_env);
    assert_ne!(stolen_before_names, stolen_after_names);
    assert_eq!(stolen_after_names.len(), 2, "{stolen_after_names:?}");
    for old in &stolen_before_names {
        assert!(
            !stolen_after_names.contains(old),
            "old log id stayed: {old}"
        );
    }
    let stolen_events = current_events(&stolen_env, new_password, "default");
    assert!(stolen_events.iter().any(|entry| entry.action == "get"));
    assert!(
        stolen_events
            .iter()
            .any(|entry| entry.action == "password changed")
    );
    let stolen_web = current_events(&stolen_env, new_password, "web");
    assert!(
        stolen_web
            .iter()
            .any(|entry| entry.action == "password changed")
    );
}

#[test]
fn activity_log_folder_unavailable_keeps_command_results_and_reports_missing() {
    let env = TestEnv::new();
    fs::write(env.path().join("activity"), b"not a directory").unwrap();
    let approved = env.approve_in_dir_output("default", PASSWORD, None);
    assert!(approved.contains("Approved 'default'"), "{approved}");
    let set = env.run_with_input(&["set", "api_key", "--replace"], Some(b"fake-value-no-log"));
    assert!(
        set.status.success(),
        "set failed with unusable activity folder: {}",
        String::from_utf8_lossy(&set.stderr)
    );
    let got = env.run(&["get", "api_key"]);
    assert!(got.status.success());
    assert_eq!(
        String::from_utf8_lossy(&got.stdout).trim(),
        "fake-value-no-log"
    );
    let deleted = env.run(&["delete", "api_key"]);
    assert!(deleted.status.success());
    let undone = env.run(&["undo", "api_key"]);
    assert!(undone.status.success());
    let listed = env.run(&["list"]);
    assert!(listed.status.success());
    let (status, routine, _) = drive_password_routine(&env, PASSWORD, None);
    assert!(status.success(), "{routine}");
    let status_out = env.run(&["status"]);
    assert!(status_out.status.success());
    let status_text = String::from_utf8_lossy(&status_out.stdout);
    assert!(
        status_text.contains("Activity: some events are missing"),
        "{status_text}"
    );
    let activity = env.run(&["activity", "--project", "default"]);
    assert!(
        activity.status.success(),
        "activity failed with unusable folder: {}",
        String::from_utf8_lossy(&activity.stderr)
    );
    let activity_err = String::from_utf8_lossy(&activity.stderr);
    assert!(
        activity_err.contains("missing") || activity_err.contains("damaged"),
        "{activity_err}"
    );
}

#[cfg(unix)]
#[test]
fn activity_read_only_directory_still_allows_commands_and_reports_missing() {
    use std::os::unix::fs::PermissionsExt;

    let env = TestEnv::new();
    env.approve_in_terminal("default", PASSWORD);
    let dir = env.path().join("activity");
    let dir_mode = fs::metadata(&dir).unwrap().permissions().mode();
    assert_eq!(dir_mode & 0o077, 0, "activity dir mode {dir_mode:o}");
    for entry in fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "activity file {path:?} mode {mode:o}");
    }
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();
    let got = env.run(&["get", "api_key"]);
    assert!(got.status.success(), "{:?}", got.stderr);
    assert_eq!(
        String::from_utf8_lossy(&got.stdout).trim(),
        secret("default", "api_key")
    );
    let activity = env.run(&["activity", "--project", "default"]);
    assert!(activity.status.success(), "{:?}", activity.stderr);
    let stderr = String::from_utf8_lossy(&activity.stderr);
    assert!(stderr.contains("missing"), "{stderr}");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn activity_damaged_log_shows_readable_entries_and_warns() {
    let env = TestEnv::new();
    env.approve_in_terminal("default", PASSWORD);
    for name in ["api_key", "db_password", "api_key"] {
        assert!(env.run(&["get", name]).status.success());
    }
    let (_, _, key) = project_key_parts(&env, PASSWORD, "default");
    let log = akc::activity::log_path(env.path(), &key);
    let mut bytes = fs::read(&log).unwrap();
    bytes[12] ^= 0x80;
    fs::write(&log, &bytes).unwrap();
    let output = env.run(&["activity", "--project", "default"]);
    assert!(output.status.success(), "{:?}", output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("damaged"), "{stderr}");
    assert!(stdout.contains("api_key"), "{stdout}");
    assert!(stdout.contains("db_password"), "{stdout}");
}

#[test]
fn activity_cut_log_warns_without_append_and_next_append_adds_marker() {
    let env = TestEnv::new();
    env.approve_in_terminal("default", PASSWORD);
    for name in ["api_key", "db_password", "api_key"] {
        assert!(env.run(&["get", name]).status.success());
    }
    let (_, _, key) = project_key_parts(&env, PASSWORD, "default");
    let log = akc::activity::log_path(env.path(), &key);
    let bytes = fs::read(&log).unwrap();
    fs::write(&log, &bytes[..bytes.len() / 2]).unwrap();
    let output = env.run(&["activity", "--project", "default"]);
    assert!(output.status.success(), "{:?}", output.stderr);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("changed from outside") || stderr.contains("damaged"),
        "{stderr}"
    );
    assert!(env.run(&["get", "api_key"]).status.success());
    let output = env.run(&["activity", "--project", "default"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("log changed from outside, entries may be missing"),
        "{stdout}"
    );
    assert!(env.run(&["get", "api_key"]).status.success());
    let output = env.run(&["activity", "--project", "default"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        stdout
            .matches("log changed from outside, entries may be missing")
            .count(),
        1,
        "{stdout}"
    );
}
