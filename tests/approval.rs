mod common;
use common::*;

#[test]
fn get_before_approval_exits_3_and_reveals_nothing() {
    let env = TestEnv::new();
    let output = env.run(&["get", "api_key"]);
    assert_eq!(output.status.code(), Some(3));
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stdout.contains(secret("default", "api_key")));
    assert!(!stderr.contains(secret("default", "api_key")));
    assert!(stderr.contains("approve"));
    let status = env.run(&["status"]);
    assert!(status.status.success());
    assert!(String::from_utf8_lossy(&status.stdout).contains("No approved projects"));
}

#[test]
fn wrong_password_does_not_approve_and_right_one_does() {
    let env = TestEnv::new();
    let folder_dir = tempfile::tempdir().unwrap();
    write_project_file(
        folder_dir.path(),
        "project = \"default\"\n[env]\nOK = \"api_key\"\n",
    );
    let mut session = PtySession::spawn(&env, &["approve", "default"], Some(folder_dir.path()));
    assert!(session.wait_for("Vault password:", Duration::from_secs(10)));
    assert!(
        plain_output(&session.output_string())
            .contains("This folder wants to use the project 'default' for the first time:")
    );
    session.write_line(WRONG_PASSWORD);
    let status = session.wait_exit(Duration::from_secs(30)).unwrap();
    assert!(!status.success());
    assert!(session.output_string().contains("wrong password"));

    let folders_after_wrong = env.run(&["folders"]);
    assert!(folders_after_wrong.status.success());
    assert!(
        String::from_utf8_lossy(&folders_after_wrong.stdout).contains("No folders are allowed."),
        "wrong password stored a folder permission: {}",
        String::from_utf8_lossy(&folders_after_wrong.stdout)
    );
    let denied = env.run(&["get", "api_key"]);
    assert_eq!(denied.status.code(), Some(3));
    assert!(!String::from_utf8_lossy(&denied.stdout).contains(secret("default", "api_key")));

    let approve_output = env.approve_in_dir("default", PASSWORD, folder_dir.path());
    assert!(
        approve_output
            .contains("Allowed this folder to use 'default', and approved 'default' for 8 hours."),
        "{approve_output}"
    );
    let allowed = env.run(&["get", "api_key"]);
    assert!(allowed.status.success());
    assert_eq!(
        String::from_utf8_lossy(&allowed.stdout).trim(),
        secret("default", "api_key")
    );
}

#[test]
fn approving_default_does_not_expose_web() {
    let env = TestEnv::new();
    env.approve_in_terminal("default", PASSWORD);

    let default = env.run(&["get", "api_key"]);
    assert!(default.status.success());
    assert_eq!(
        String::from_utf8_lossy(&default.stdout).trim(),
        secret("default", "api_key")
    );

    let web = env.run(&["get", "api_key", "--project", "web"]);
    assert_eq!(web.status.code(), Some(3));
    assert!(!String::from_utf8_lossy(&web.stdout).contains(secret("web", "api_key")));

    let status = env.run(&["status"]);
    let text = String::from_utf8_lossy(&status.stdout);
    assert!(text.contains("default"));
    assert!(!text.contains("web"));
    assert!(text.contains("remaining"));
}

#[test]
fn second_separate_process_can_read_after_approval() {
    let env = TestEnv::new();
    env.approve_in_terminal("default", PASSWORD);
    let first = env.run(&["get", "db_password"]);
    assert!(first.status.success());
    assert_eq!(
        String::from_utf8_lossy(&first.stdout).trim(),
        secret("default", "db_password")
    );
    let second = env.run(&["get", "api_key"]);
    assert!(second.status.success());
    assert_eq!(
        String::from_utf8_lossy(&second.stdout).trim(),
        secret("default", "api_key")
    );
    let trailing = env.run(&["get", "trailing_newline"]);
    assert!(trailing.status.success());
    assert_eq!(trailing.stdout, TRAILING_NEWLINE_VALUE.as_bytes());
}

#[test]
fn lock_stops_access_at_once() {
    let env = TestEnv::new();
    env.approve_in_terminal("default", PASSWORD);
    assert!(env.run(&["get", "api_key"]).status.success());
    let lock = env.run(&["lock"]);
    assert!(
        lock.status.success(),
        "{}",
        String::from_utf8_lossy(&lock.stderr)
    );
    let denied = env.run(&["get", "api_key"]);
    assert_eq!(denied.status.code(), Some(3));
    assert!(!String::from_utf8_lossy(&denied.stdout).contains(secret("default", "api_key")));
    let status = env.run(&["status"]);
    assert!(String::from_utf8_lossy(&status.stdout).contains("No approved projects"));
}

#[test]
fn lock_wins_over_an_approval_already_waiting() {
    let env = TestEnv::new();
    assert!(env.run(&["status"]).status.success());
    let wrong = approve_request(WRONG_PASSWORD);
    assert!(matches!(
        raw_exchange(&env, &wrong, Duration::from_secs(30)),
        Response::WrongPassword
    ));
    let waiting_folder = tempfile::tempdir().unwrap();
    let waiting_folder = folders::canonical_folder(waiting_folder.path()).unwrap();
    let waiting_request = Request::Approve {
        project: "default".into(),
        password: Zeroizing::new(PASSWORD.as_bytes().to_vec()),
        folder: Some(waiting_folder),
        folder_text_shown: true,
        duration_secs: 8 * 60 * 60,
    };
    let mut waiting = raw_send(&env, &waiting_request);
    thread::sleep(Duration::from_millis(100));
    let lock = env.run(&["lock"]);
    assert!(
        lock.status.success(),
        "{}",
        String::from_utf8_lossy(&lock.stderr)
    );
    let response = raw_response(&mut waiting, Duration::from_secs(30));
    match response {
        Response::Error(message) => assert!(
            message.to_lowercase().contains("lock"),
            "unexpected error: {message}"
        ),
        other => panic!("expected lock refusal, got {other:?}"),
    }
    let folders_after_lock = env.run(&["folders"]);
    assert!(folders_after_lock.status.success());
    assert!(
        String::from_utf8_lossy(&folders_after_lock.stdout).contains("No folders are allowed."),
        "lock did not prevent storing the folder permission: {}",
        String::from_utf8_lossy(&folders_after_lock.stdout)
    );
    let denied = env.run(&["get", "api_key"]);
    assert_eq!(denied.status.code(), Some(3));
}

#[test]
fn abandoned_approval_before_attempt_start_is_skipped() {
    let env = TestEnv::new();
    assert!(env.run(&["status"]).status.success());
    let wrong = approve_request(WRONG_PASSWORD);
    assert!(matches!(
        raw_exchange(&env, &wrong, Duration::from_secs(30)),
        Response::WrongPassword
    ));
    let waiting_request = approve_request(PASSWORD);
    let waiting = raw_send(&env, &waiting_request);
    thread::sleep(Duration::from_millis(100));
    drop(waiting);
    thread::sleep(Duration::from_millis(2000));
    let denied = env.run(&["get", "api_key"]);
    assert_eq!(denied.status.code(), Some(3));
}

#[test]
fn more_than_five_in_flight_approvals_get_busy_immediately() {
    let env = TestEnv::new();
    assert!(env.run(&["status"]).status.success());
    let wrong = approve_request(WRONG_PASSWORD);
    assert!(matches!(
        raw_exchange(&env, &wrong, Duration::from_secs(30)),
        Response::WrongPassword
    ));
    let body = akc::protocol::encode_request(&wrong).unwrap();
    let mut held = Vec::new();
    for _ in 0..5 {
        let mut stream = akc::ipc::connect(env.path()).unwrap();
        akc::ipc::write_frame(&mut stream, &body).unwrap();
        held.push(stream);
    }
    thread::sleep(Duration::from_millis(150));
    let mut extra = akc::ipc::connect(env.path()).unwrap();
    akc::ipc::write_frame(&mut extra, &body).unwrap();
    match raw_response(&mut extra, Duration::from_secs(5)) {
        Response::Error(message) => assert!(
            message.to_lowercase().contains("busy"),
            "unexpected error: {message}"
        ),
        other => panic!("expected busy error, got {other:?}"),
    }
    drop(extra);
    drop(held);
    let status = env.run(&["status"]);
    assert!(status.status.success());
}

#[test]
fn daemon_survives_closing_the_terminal_that_started_it() {
    let env = TestEnv::new();
    let mut session = PtySession::spawn(&env, &["approve", "default"], None);
    assert!(session.wait_for("Vault password:", Duration::from_secs(10)));
    session.write_line(PASSWORD);
    let status = session.wait_exit(Duration::from_secs(30)).unwrap();
    assert!(status.success(), "{}", session.output_string());
    let pid = env.wait_for_pid();
    drop(session);
    thread::sleep(Duration::from_millis(300));
    let got = env.run(&["get", "api_key"]);
    assert!(
        got.status.success(),
        "get failed after terminal closed: {}",
        String::from_utf8_lossy(&got.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&got.stdout).trim(),
        secret("default", "api_key")
    );
    let pid_after = fs::read_to_string(env.pid_file()).unwrap();
    assert_eq!(pid_after.trim().parse::<u32>().unwrap(), pid);
}

#[test]
fn ten_clients_starting_together_end_with_exactly_one_daemon() {
    let env = TestEnv::new();
    let barrier = Arc::new(Barrier::new(10));
    let mut handles = Vec::new();
    for _ in 0..10 {
        let barrier = Arc::clone(&barrier);
        let path = env.path().to_path_buf();
        handles.push(thread::spawn(move || {
            barrier.wait();
            let mut command = Command::new(BIN);
            command
                .args(["status"])
                .env("AKC_STATE_DIR", &path)
                .env("AKC_CONFIG_DIR", path.join("config"))
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            run_child_with_timeout(command, Duration::from_secs(20))
                .expect("status client timed out")
        }));
    }
    for handle in handles {
        let output = handle.join().unwrap();
        assert!(
            output.status.success(),
            "client failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let pid = env.wait_for_pid();
    assert!(pid > 0);
    let pid_before = fs::read_to_string(env.pid_file()).unwrap();
    let mut second = env.command(&["daemon"]);
    second.stdout(Stdio::piped()).stderr(Stdio::piped());
    let second_output = run_child_with_timeout(second, Duration::from_secs(5))
        .expect("duplicate daemon hung instead of refusing to start");
    #[cfg(windows)]
    assert!(!second_output.status.success());
    #[cfg(unix)]
    let _ = second_output;
    assert_eq!(fs::read_to_string(env.pid_file()).unwrap(), pid_before);
}

#[test]
fn approve_with_one_damaged_value_works_and_warns() {
    let env = TestEnv::new();
    let mut vault = Vault::from_bytes(&template_vault().bytes).unwrap();
    vault.projects[0].secrets[0].encrypted_value[0] ^= 0x40;
    fs::write(env.path().join("vault.bin"), vault.to_bytes().unwrap()).unwrap();
    let (status, output) = run_password_pty(&env, &["approve", "default"], None, PASSWORD);
    assert!(status.success(), "{output}");
    assert!(
        output.contains("Approved 'default' for 8 hours."),
        "{output}"
    );
    assert!(
        output.contains(
            "Warning: 1 value in your vault is damaged. An older backup may still have it: akc backup"
        ),
        "{output}"
    );
}

#[test]
fn approve_with_damaged_secret_name_in_another_project_works_and_warns() {
    let env = TestEnv::new();
    let made = env.run(&["backup", "now"]);
    assert!(made.status.success(), "{:?}", made.stderr);
    let mut vault = Vault::from_bytes(&template_vault().bytes).unwrap();
    vault.projects[1].secrets[0].encrypted_name[0] ^= 0x40;
    fs::write(env.path().join("vault.bin"), vault.to_bytes().unwrap()).unwrap();
    let (status, output) = run_password_pty(&env, &["approve", "default"], None, PASSWORD);
    assert!(status.success(), "{output}");
    assert!(
        output.contains("Approved 'default' for 8 hours."),
        "{output}"
    );
    assert!(
        output.contains(
            "Warning: 1 other project in your vault is damaged. An older backup may still have it: akc backup"
        ),
        "{output}"
    );
}

#[test]
fn one_damaged_project_does_not_lock_the_others_in_either_order() {
    #[derive(Clone, Copy, Debug)]
    enum Damage {
        Key,
        Name,
        SecretName,
    }
    for b_first in [false, true] {
        for damage in [Damage::Key, Damage::Name, Damage::SecretName] {
            let mut vault = Vault::from_bytes(&template_vault().bytes).unwrap();
            if b_first {
                vault.projects.swap(0, 1);
            }
            let a = if b_first { 1 } else { 0 };
            match damage {
                Damage::Key => vault.projects[a].encrypted_key[0] ^= 0x40,
                Damage::Name => vault.projects[a].encrypted_name[0] ^= 0x40,
                Damage::SecretName => vault.projects[a].secrets[0].encrypted_name[0] ^= 0x40,
            }
            let env = TestEnv::from_vault_bytes(&vault.to_bytes().unwrap());
            let (status, approved) = run_password_pty(&env, &["approve", "web"], None, PASSWORD);
            assert!(
                status.success(),
                "order b_first={b_first} {damage:?}: {approved}"
            );
            assert!(
                approved.contains("Approved 'web' for 8 hours."),
                "{approved}"
            );
            assert!(
                approved.contains(
                    "Warning: 1 other project in your vault is damaged. An older backup may still have it: akc backup"
                ),
                "order b_first={b_first} {damage:?}: {approved}"
            );
            let got = env.run(&["get", "api_key", "--project", "web"]);
            assert!(got.status.success(), "{:?}", got.stderr);
            assert_eq!(
                String::from_utf8_lossy(&got.stdout).trim(),
                secret("web", "api_key")
            );
            create_grant_cli(&env, &["gb", "--project", "web"]);
            let grant_got = env.run(&["--grant", "gb", "get", "api_key"]);
            assert!(
                grant_got.status.success(),
                "{:?}",
                String::from_utf8_lossy(&grant_got.stderr)
            );
            assert_eq!(
                String::from_utf8_lossy(&grant_got.stdout).trim(),
                secret("web", "api_key")
            );
            let (status, refused) = run_password_pty(&env, &["approve", "default"], None, PASSWORD);
            assert!(
                !status.success(),
                "order b_first={b_first} {damage:?}: {refused}"
            );
            assert!(
                refused.contains(
                    "There is no readable project 'default', but 1 project in this vault is damaged. To go back to a backup, run: akc restore"
                ),
                "order b_first={b_first} {damage:?}: {refused}"
            );
            let (status, add_refused) =
                run_password_pty(&env, &["project", "add", "default"], None, PASSWORD);
            assert!(
                !status.success(),
                "order b_first={b_first} {damage:?}: {add_refused}"
            );
            assert!(
                add_refused.contains("There is no readable project 'default', but 1 project in this vault is damaged."),
                "order b_first={b_first} {damage:?}: {add_refused}"
            );
        }
    }
}

#[test]
fn approve_with_piped_stdin_and_no_terminal_fails_even_with_correct_password() {
    let env = TestEnv::new();
    approve_piped_no_terminal(&env, 0x0000_0008);
    #[cfg(windows)]
    approve_piped_no_terminal(&env, 0x0800_0000);
    let denied = env.run(&["get", "api_key"]);
    assert_eq!(denied.status.code(), Some(3));
}

#[test]
fn oversized_and_malformed_messages_do_not_crash_daemon() {
    let env = TestEnv::new();
    assert!(env.run(&["status"]).status.success());
    let pid = env.wait_for_pid();
    let pid_before = fs::read_to_string(env.pid_file()).unwrap();

    let mut stream = akc::ipc::connect(env.path()).unwrap();
    let oversized = u32::try_from(akc::protocol::MAX_MESSAGE + 1)
        .unwrap()
        .to_be_bytes();
    stream.write_all(&oversized).unwrap();
    stream.flush().unwrap();
    drop(stream);

    let mut stream = akc::ipc::connect(env.path()).unwrap();
    stream.write_all(&(1u32).to_be_bytes()).unwrap();
    stream.write_all(&[0xff]).unwrap();
    stream.flush().unwrap();
    drop(stream);

    let mut stream = akc::ipc::connect(env.path()).unwrap();
    stream.write_all(&(16u32).to_be_bytes()).unwrap();
    stream.write_all(&[6, 0, 0, 0, 1, b'w']).unwrap();
    drop(stream);

    let mut stream = akc::ipc::connect(env.path()).unwrap();
    stream.write_all(&u32::MAX.to_be_bytes()).unwrap();
    drop(stream);

    let status = env.run(&["status"]);
    assert!(status.status.success());
    assert_eq!(fs::read_to_string(env.pid_file()).unwrap(), pid_before);
    assert_eq!(env.wait_for_pid(), pid);

    let mut idle = akc::ipc::connect(env.path()).unwrap();
    let status = env.run(&["status"]);
    assert!(status.status.success());
    let started = Instant::now();
    let read_result = akc::ipc::read_frame(&mut idle, Duration::from_secs(6));
    assert!(read_result.is_err());
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[test]
fn approve_for_one_minute_shows_at_most_sixty_seconds_and_then_ends() {
    let env = TestEnv::new();
    let (status, approved) =
        run_password_pty(&env, &["approve", "default", "--for", "1m"], None, PASSWORD);
    assert!(status.success(), "{approved}");
    assert!(
        approved.contains("Approved 'default' for 1 minute."),
        "{approved}"
    );
    let status_output = env.run(&["status"]);
    assert!(status_output.status.success());
    let text = String::from_utf8_lossy(&status_output.stdout);
    let remaining = parse_remaining_seconds(&text, "default");
    assert!(
        remaining <= 60 && remaining > 0,
        "remaining {remaining} in {text}"
    );
    thread::sleep(Duration::from_secs(61));
    let after = env.run(&["status"]);
    assert!(
        String::from_utf8_lossy(&after.stdout).contains("No approved projects."),
        "approval survived one minute: {}",
        String::from_utf8_lossy(&after.stdout)
    );
    let denied = env.run(&["get", "api_key"]);
    assert_eq!(denied.status.code(), Some(3));
    assert!(denied.stdout.is_empty());
}

#[test]
fn approve_duration_and_grant_arguments_are_validated() {
    let env = TestEnv::new();
    let before = fs::read(env.path().join("vault.bin")).unwrap();
    for bad in [
        &["approve", "--for", "0m"][..],
        &["approve", "--for", "9h"][..],
        &["approve", "--for", "481m"][..],
        &["approve", "--for", "30s"][..],
        &["approve", "--for", "1d"][..],
        &["approve", "--for", "never"][..],
    ] {
        let output = env.run(bad);
        assert_eq!(output.status.code(), Some(2), "{bad:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("--for"),
            "{bad:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    for bad in [
        &["grant", "agent", "--expires", "0m"][..],
        &["grant", "agent", "--expires", "3651d"][..],
        &["grant", "agent", "--expires", "1s"][..],
        &["grant", "agent", "--expires", "never?"][..],
        &["grant", "Bad!"][..],
        &["grant", "-agent"][..],
        &["grant"][..],
        &["revoke", "Bad!"][..],
        &["--grant", "Bad!", "get", "api_key"][..],
        &["--grant"][..],
        &["--grant", "agent"][..],
    ] {
        let output = env.run(bad);
        assert_eq!(output.status.code(), Some(2), "{bad:?}");
        assert!(!output.stderr.is_empty(), "{bad:?}");
    }
    assert_eq!(fs::read(env.path().join("vault.bin")).unwrap(), before);
    assert!(!env.path().join("grants").exists());
}

#[cfg(target_os = "linux")]
#[test]
fn systemd_user_manager_places_daemon_in_user_scope() {
    let mut probe = Command::new("/usr/bin/systemd-run");
    probe
        .args(["--user", "--scope", "--quiet", "--collect", "/bin/true"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let available = run_child_with_timeout(probe, Duration::from_secs(5))
        .is_some_and(|output| output.status.success());
    if !available {
        eprintln!("skipping /proc cgroup check: no systemd user manager on this machine");
        return;
    }
    let env = TestEnv::new();
    assert!(env.run(&["status"]).status.success());
    let pid = env.wait_for_pid();
    let cgroup = fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap();
    assert!(
        cgroup.contains("user@"),
        "daemon cgroup did not contain user@: {cgroup}"
    );
}

#[cfg(unix)]
#[test]
fn daemon_pid_and_socket_are_owner_only() {
    use std::os::unix::fs::PermissionsExt;

    let env = TestEnv::new();
    assert!(env.run(&["status"]).status.success());
    env.wait_for_pid();
    for name in ["daemon.pid", "daemon.sock"] {
        let mode = fs::metadata(env.path().join(name))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "{name} mode {mode:o}");
    }
}
