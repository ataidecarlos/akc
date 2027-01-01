mod common;
use common::*;

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn check_marker_hidden(env: &TestEnv, args: &[String], marker: &str) {
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    for add_json in [false, true] {
        let mut run_refs = refs.clone();
        if add_json {
            run_refs.push("--json");
        }
        let output = env.run(&run_refs);
        assert_eq!(
            output.status.code(),
            Some(2),
            "{run_refs:?}: {}",
            text(&output)
        );
        let combined = text(&output);
        assert!(
            !combined.contains(marker),
            "{run_refs:?} repeated the marker: {combined}"
        );
        assert!(combined.lines().count() <= 4, "{run_refs:?}: {combined}");
    }
}

#[test]
fn usage_errors_never_repeat_typed_text() {
    let env = TestEnv::empty();
    let marker = "fake-r15b-marker-0123456789";
    let commands: Vec<Vec<&str>> = vec![
        vec!["init"],
        vec!["approve", "default"],
        vec!["lock"],
        vec!["status"],
        vec!["set", "api_key"],
        vec!["get", "api_key"],
        vec!["list"],
        vec!["run"],
        vec!["delete", "api_key"],
        vec!["undo", "api_key"],
        vec!["history", "api_key"],
        vec!["trash"],
        vec!["import", "file.env"],
        vec!["grant", "agent-1"],
        vec!["grants"],
        vec!["revoke", "agent-1"],
        vec!["folders"],
        vec!["folders", "remove", "path"],
        vec!["activity"],
        vec!["project", "add", "web"],
        vec!["backup"],
        vec!["backup", "now"],
        vec!["restore", "file.akcbak"],
        vec!["password"],
        vec!["recover"],
    ];
    for base in &commands {
        let mut args: Vec<String> = base.iter().map(|s| (*s).to_owned()).collect();
        args.push(marker.to_owned());
        check_marker_hidden(&env, &args, marker);

        for form in [
            vec!["--unknown".to_owned(), marker.to_owned()],
            vec![format!("--unknown={marker}")],
            vec![format!("--unknown{marker}")],
            vec![format!("-p{marker}")],
        ] {
            let mut args: Vec<String> = base.iter().map(|s| (*s).to_owned()).collect();
            args.extend(form);
            check_marker_hidden(&env, &args, marker);
        }
    }

    let flag_cases: Vec<(Vec<&str>, &str)> = vec![
        (vec!["status"], "--json"),
        (vec!["set", "api_key"], "--replace"),
        (vec!["set", "api_key"], "--json"),
        (vec!["get", "api_key"], "--json"),
        (vec!["list"], "--json"),
        (vec!["delete", "api_key"], "--forever"),
        (vec!["delete", "api_key"], "--json"),
        (vec!["undo", "api_key"], "--json"),
        (vec!["history", "api_key"], "--json"),
        (vec!["trash"], "--json"),
        (vec!["import", "file.env"], "--replace"),
        (vec!["import", "file.env"], "--dry-run"),
        (vec!["import", "file.env"], "--json"),
        (vec!["grant", "agent-1"], "--write"),
        (vec!["grant", "agent-1"], "--json"),
        (vec!["grants"], "--json"),
        (vec!["revoke", "agent-1"], "--damaged"),
        (vec!["folders"], "--json"),
        (vec!["folders", "remove", "path"], "--json"),
        (vec!["activity"], "--json"),
        (vec!["project", "add", "web"], "--json"),
        (vec!["backup"], "--json"),
        (vec!["backup", "now"], "--json"),
        (vec!["restore", "file.akcbak"], "--recovery-code"),
        (vec!["password"], "--stolen"),
    ];
    for (base, flag) in flag_cases {
        let mut args: Vec<String> = base.iter().map(|s| (*s).to_owned()).collect();
        args.push(format!("{flag}={marker}"));
        check_marker_hidden(&env, &args, marker);
    }

    let specific = [
        (
            vec!["get", "x", "--jsn"],
            "Error: unknown option. Did you mean '--json'?",
        ),
        (
            vec!["get", "x", "--project"],
            "Error: --project needs a value.",
        ),
        (
            vec!["restore", "F", "--recovery-code=CODE"],
            "Error: --recovery-code takes no value; akc asks for the code.",
        ),
        (
            vec!["get", "x", marker],
            "Error: get does not take that argument.",
        ),
        (
            vec!["recover", marker],
            "akc asks for passwords and codes itself; never type them on the command line.",
        ),
    ];
    for (args, expected) in specific {
        let output = env.run(&args);
        assert_eq!(output.status.code(), Some(2), "{args:?}: {}", text(&output));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(expected), "{args:?}: {stderr}");
        assert!(!text(&output).contains(marker), "{args:?}: {stderr}");
    }
    let long = "z".repeat(48);
    let hidden = env.run(&["help", &long]);
    assert_eq!(hidden.status.code(), Some(2));
    assert!(!text(&hidden).contains(&long));
}

#[test]
fn help_and_usage_texts_are_right() {
    let env = TestEnv::empty();
    for command in ["init", "lock", "recover"] {
        let out = env.run(&[command, "MARKER"]);
        assert_eq!(out.status.code(), Some(2));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(&format!("Usage: akc {command}")),
            "{command}: {stderr}"
        );
    }
    for (command, arg) in [
        ("get", "<NAME>"),
        ("set", "<NAME>"),
        ("delete", "<NAME>"),
        ("undo", "<NAME>"),
        ("history", "<NAME>"),
        ("import", "<FILE>"),
        ("restore", "<FILE>"),
        ("grant", "<NAME>"),
    ] {
        let out = env.run(&[command, "--help"]);
        assert!(out.status.success());
        let help = String::from_utf8_lossy(&out.stdout);
        assert!(help.contains(arg), "{command}: {help}");
        assert!(
            !help.contains(&format!("[{}]", &arg[1..arg.len() - 1])),
            "{command}: {help}"
        );
    }
    let project = env.run(&["project"]);
    assert_eq!(project.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&project.stderr);
    assert!(!stderr.contains("Create a project"), "{stderr}");
    assert!(stderr.contains("project needs"), "{stderr}");
    for args in [vec!["backup", "X"], vec!["folders", "X"]] {
        let out = env.run(&args);
        assert_eq!(out.status.code(), Some(2));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!stderr.contains("unrecognized subcommand"), "{stderr}");
        assert!(!stderr.contains('X'), "{stderr}");
        assert!(stderr.contains("unknown subcommand"), "{stderr}");
    }
    for args in [vec!["status"], vec!["lock"]] {
        let out = env.run(&args);
        assert!(out.status.success(), "{args:?}: {}", text(&out));
        assert!(!env.pid_file().exists(), "{args:?} started a process");
    }
    let backup = env.run(&["backup", "now", "--to", "somewhere"]);
    assert_eq!(backup.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&backup.stderr);
    assert!(!stderr.contains("no vault"), "{stderr}");
}

#[test]
fn no_args_uses_status_rows() {
    let env = TestEnv::new();
    env.approve_in_terminal("default", PASSWORD);
    let out = env.run(&[]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("PROJECT"), "{stdout}");
    assert!(stdout.contains("TIME LEFT"), "{stdout}");
    assert!(stdout.contains("remaining"), "{stdout}");
}

#[test]
fn suggested_commands_keep_the_same_project() {
    let env = TestEnv::new();
    env.approve_in_terminal("web", PASSWORD);
    let out = env.run_with_input(&["set", "api_key", "--project", "web"], Some(b"new-value"));
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("akc set api_key --replace --project web"),
        "{stderr}"
    );

    create_grant_cli(&env, &["writergrant", "--project", "web", "--write"]);
    let out = env.run_with_input(
        &[
            "--grant",
            "writergrant",
            "set",
            "api_key",
            "--project",
            "web",
        ],
        Some(b"new-value"),
    );
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("akc --grant writergrant set api_key --replace --project web"),
        "{stderr}"
    );

    let folder = tempfile::tempdir().unwrap();
    write_project_file(
        folder.path(),
        "project = \"web\"\n[env]\nMISSING = \"missing_secret\"\n",
    );
    let _ = env.approve_in_dir_output("web", PASSWORD, Some(folder.path()));
    let out = env.run_in(folder.path(), &["run", "--", "echo", "ok"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("akc set missing_secret --project web"),
        "{stderr}"
    );
}

#[test]
fn import_partial_not_approved_and_unexpected_answer_are_clean() {
    let source = tempfile::tempdir().unwrap();
    let file = source.path().join("two.env");
    fs::write(&file, "FIRST=one\nSECOND=two\n").unwrap();

    let env = TestEnv::new();
    let calls = Arc::new(Mutex::new(0usize));
    let handler_calls = Arc::clone(&calls);
    let handle = start_fake_server(&env, move |request| match request {
        Request::Set { .. } => {
            let mut count = handler_calls.lock().unwrap();
            *count += 1;
            if *count == 1 {
                Some(Response::SetSaved { replaced: false })
            } else {
                Some(Response::NotApproved)
            }
        }
        _ => None,
    });
    let out = env.run(&["import", file.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(3), "{}", text(&out));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("Saved 1 secrets"), "{stderr}");
    assert!(!stderr.contains("Nothing was imported"), "{stderr}");
    stop_fake_server(&env, handle);

    let env2 = TestEnv::new();
    let calls = Arc::new(Mutex::new(0usize));
    let handler_calls = Arc::clone(&calls);
    let handle = start_fake_server(&env2, move |request| match request {
        Request::Set { .. } => {
            let mut count = handler_calls.lock().unwrap();
            *count += 1;
            if *count == 1 {
                Some(Response::SetSaved { replaced: false })
            } else {
                Some(Response::Status {
                    items: Vec::new(),
                    activity_missing: false,
                })
            }
        }
        _ => None,
    });
    let out = env2.run(&["import", file.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("older version.."), "{stderr}");
    assert!(stderr.contains("Saved 1 secrets"), "{stderr}");
    stop_fake_server(&env2, handle);
}

#[test]
fn json_project_from_daemon_and_exists_code() {
    let env = TestEnv::new();
    add_library_grant(&env, PASSWORD, "webgrant", "web", true, None);
    let got = env.run(&["--grant", "webgrant", "get", "api_key", "--json"]);
    let doc: serde_json::Value = serde_json::from_slice(&got.stdout).unwrap();
    assert_eq!(doc["project"], "web", "{doc}");
    assert_eq!(doc["value"], secret("web", "api_key"), "{doc}");

    let unchanged = env.run_with_input(
        &["--grant", "webgrant", "set", "api_key", "--json"],
        Some(secret("web", "api_key").as_bytes()),
    );
    let doc: serde_json::Value = serde_json::from_slice(&unchanged.stdout).unwrap();
    assert_eq!(doc["project"], "web", "{doc}");
    assert_eq!(doc["result"], "unchanged", "{doc}");

    env.approve_in_terminal("default", PASSWORD);
    let exists = env.run_with_input(&["set", "api_key", "--json"], Some(b"different"));
    assert_eq!(exists.status.code(), Some(1));
    let doc: serde_json::Value = serde_json::from_slice(&exists.stderr).unwrap();
    assert_eq!(doc["error"]["code"], "exists", "{doc}");

    let (status, output) =
        run_password_pty(&env, &["project", "add", "web", "--json"], None, PASSWORD);
    assert!(!status.success());
    assert!(output.contains("\"code\":\"exists\""), "{output}");

    create_grant_cli(&env, &["dupgrant", "--project", "web"]);
    let (status, output) = run_password_pty(
        &env,
        &["grant", "dupgrant", "--project", "web", "--json"],
        None,
        PASSWORD,
    );
    assert!(!status.success());
    assert!(output.contains("\"code\":\"exists\""), "{output}");
}

#[test]
fn old_process_response_has_message_json_code_and_fix() {
    let env = TestEnv::new();
    let handle = start_fake_server(&env, |_request| {
        Some(Response::OtherVersion {
            version: "7.0.0".into(),
        })
    });
    let out = env.run(&["list"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(&format!(
            "Error: akc was updated to {}, but the background process still runs 7.0.0. Nothing was changed.",
            env!("CARGO_PKG_VERSION")
        )),
        "{stderr}"
    );
    assert!(stderr.contains("Run: akc lock"), "{stderr}");
    assert!(
        stderr.contains("This ends open approvals. Then run your command again."),
        "{stderr}"
    );
    let json = env.run(&["list", "--json"]);
    assert_eq!(json.status.code(), Some(1));
    assert!(json.stdout.is_empty());
    let doc: serde_json::Value = serde_json::from_slice(&json.stderr).unwrap();
    assert_eq!(doc["error"]["code"], "old_process", "{doc}");
    assert_eq!(doc["error"]["fix"], "akc lock", "{doc}");
    stop_fake_server(&env, handle);
}

#[test]
fn lock_stops_the_process_and_does_not_start_one() {
    let env = TestEnv::new();
    let out = env.run(&["lock"]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(!env.pid_file().exists(), "lock started a daemon");

    env.approve_in_terminal("default", PASSWORD);
    assert!(env.run(&["get", "api_key"]).status.success());
    let pid = env.wait_for_pid();
    let lock = env.run(&["lock"]);
    assert!(lock.status.success(), "{}", text(&lock));
    assert!(
        String::from_utf8_lossy(&lock.stdout).contains("Locked. All approvals cleared."),
        "{}",
        text(&lock)
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let alive = {
            #[cfg(unix)]
            unsafe {
                libc::kill(pid as i32, 0) == 0
            }
            #[cfg(windows)]
            {
                let output = Command::new("tasklist")
                    .args(["/FI", &format!("PID eq {pid}"), "/NH"])
                    .output()
                    .unwrap();
                String::from_utf8_lossy(&output.stdout).contains(&pid.to_string())
            }
        };
        if !alive {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "daemon {pid} still runs after lock"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

fn wait_seconds_from_lock(output: &Output) -> u64 {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let rest = stdout
        .split("Wait ")
        .nth(1)
        .unwrap_or_else(|| panic!("no wait message: {stdout}"));
    rest.split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap_or_else(|_| panic!("bad wait seconds: {stdout}"))
}

fn wait_for_pid_gone(pid: u32) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let alive = {
            #[cfg(unix)]
            unsafe {
                libc::kill(pid as i32, 0) == 0
            }
            #[cfg(windows)]
            {
                let output = Command::new("tasklist")
                    .args(["/FI", &format!("PID eq {pid}"), "/NH"])
                    .output()
                    .unwrap();
                String::from_utf8_lossy(&output.stdout).contains(&pid.to_string())
            }
        };
        if !alive {
            break;
        }
        assert!(Instant::now() < deadline, "daemon {pid} still runs");
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn lock_with_failed_password_stays_then_ends_after_wait() {
    let env = TestEnv::new();
    assert!(env.run(&["status"]).status.success());
    let pid = env.wait_for_pid();
    let wrong = approve_request(WRONG_PASSWORD);
    assert!(matches!(
        raw_exchange(&env, &wrong, Duration::from_secs(30)),
        Response::WrongPassword
    ));
    let lock = env.run(&["lock"]);
    assert!(lock.status.success(), "{}", text(&lock));
    let stdout = String::from_utf8_lossy(&lock.stdout);
    assert!(stdout.contains("Wait "), "{stdout}");
    assert!(stdout.contains("seconds"), "{stdout}");
    let wait = wait_seconds_from_lock(&lock);
    assert!(wait > 0, "{stdout}");
    assert!(env.wait_for_pid() == pid, "process ended during the wait");
    thread::sleep(Duration::from_secs(wait) + Duration::from_millis(100));
    let lock = env.run(&["lock"]);
    assert!(lock.status.success(), "{}", text(&lock));
    let stdout = String::from_utf8_lossy(&lock.stdout);
    assert!(
        stdout.contains("Locked. All approvals cleared."),
        "{stdout}"
    );
    assert!(!stdout.contains("Wait "), "{stdout}");
    wait_for_pid_gone(pid);
    let next = env.run(&["status"]);
    assert!(next.status.success(), "{}", text(&next));
}

#[test]
fn lock_wait_then_ends_with_fake_process() {
    let env = TestEnv::new();
    let listener = fake_bind(&env);
    let handle = thread::spawn(move || {
        use interprocess::local_socket::traits::Listener as _;
        for attempt in 0..2 {
            let mut stream = listener.accept().unwrap();
            let frame = akc::ipc::read_frame(&mut stream, Duration::from_secs(5)).unwrap();
            assert_eq!(frame.as_slice(), [4]);
            let response = if attempt == 0 {
                Response::LockedWait {
                    grants_left: 0,
                    wait_secs: 1,
                }
            } else {
                Response::Locked(0)
            };
            let body = akc::protocol::encode_response(&response).unwrap();
            akc::ipc::write_frame(&mut stream, &body).unwrap();
        }
    });
    let first = env.run(&["lock"]);
    assert!(first.status.success(), "{}", text(&first));
    let stdout = String::from_utf8_lossy(&first.stdout);
    assert!(stdout.contains("Wait 1 seconds"), "{stdout}");
    assert!(!stdout.contains("version"), "{stdout}");
    assert_eq!(wait_seconds_from_lock(&first), 1);
    thread::sleep(Duration::from_secs(1));
    let second = env.run(&["lock"]);
    assert!(second.status.success(), "{}", text(&second));
    let stdout = String::from_utf8_lossy(&second.stdout);
    assert!(
        stdout.contains("Locked. All approvals cleared."),
        "{stdout}"
    );
    assert!(!stdout.contains("Wait "), "{stdout}");
    handle.join().unwrap();
}

#[test]
fn five_parallel_locks_all_exit_zero() {
    let env = TestEnv::new();
    env.approve_in_terminal("default", PASSWORD);
    assert!(env.run(&["status"]).status.success());
    let path = env.path().to_path_buf();
    let barrier = Arc::new(Barrier::new(5));
    let mut handles = Vec::new();
    for _ in 0..5 {
        let barrier = Arc::clone(&barrier);
        let path = path.clone();
        handles.push(thread::spawn(move || {
            barrier.wait();
            let mut command = Command::new(BIN);
            command
                .args(["lock"])
                .env("AKC_STATE_DIR", &path)
                .env("AKC_CONFIG_DIR", path.join("config"))
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            run_child_with_timeout(command, Duration::from_secs(30)).expect("lock timed out")
        }));
    }
    for handle in handles {
        let output = handle.join().unwrap();
        let combined = text(&output);
        assert!(output.status.success(), "lock failed: {combined}");
        assert!(
            combined.contains("Locked. All approvals cleared."),
            "{combined}"
        );
        assert!(!combined.contains("may or may not be locked"), "{combined}");
    }
}

#[test]
fn read_requests_retry_after_no_answer_and_are_capped() {
    let env = TestEnv::new();
    let calls = Arc::new(Mutex::new(0usize));
    let handler_calls = Arc::clone(&calls);
    let handle = start_fake_server(&env, move |request| match request {
        Request::List { .. } => {
            let mut count = handler_calls.lock().unwrap();
            *count += 1;
            if *count <= 3 {
                None
            } else {
                Some(Response::Names(Vec::new()))
            }
        }
        _ => None,
    });
    let out = env.run(&["list"]);
    assert!(out.status.success(), "{}", text(&out));
    assert_eq!(*calls.lock().unwrap(), 4);
    stop_fake_server(&env, handle);

    let env2 = TestEnv::new();
    let calls = Arc::new(Mutex::new(0usize));
    let handler_calls = Arc::clone(&calls);
    let handle = start_fake_server(&env2, move |_request| {
        *handler_calls.lock().unwrap() += 1;
        None
    });
    let out = env2.run(&["list"]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(
        text(&out).contains("stopped before it answered"),
        "{}",
        text(&out)
    );
    assert_eq!(*calls.lock().unwrap(), 4);
    stop_fake_server(&env2, handle);
}

#[test]
fn changing_requests_are_not_resent_after_no_answer_but_stopping_is_safe() {
    let env = TestEnv::new();
    let calls = Arc::new(Mutex::new(0usize));
    let handler_calls = Arc::clone(&calls);
    let handle = start_fake_server(&env, move |request| match request {
        Request::DeleteSecret { .. } => {
            *handler_calls.lock().unwrap() += 1;
            None
        }
        _ => None,
    });
    let out = env.run(&["delete", "api_key"]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(
        text(&out).contains("may or may not have been deleted"),
        "{}",
        text(&out)
    );
    assert_eq!(*calls.lock().unwrap(), 1);
    stop_fake_server(&env, handle);

    let env2 = TestEnv::new();
    let calls = Arc::new(Mutex::new(0usize));
    let handler_calls = Arc::clone(&calls);
    let handle = start_fake_server(&env2, move |request| match request {
        Request::DeleteSecret { .. } => {
            let mut count = handler_calls.lock().unwrap();
            *count += 1;
            if *count == 1 {
                Some(Response::Stopping)
            } else {
                Some(Response::Deleted {
                    project: "default".into(),
                    name: "api_key".into(),
                })
            }
        }
        _ => None,
    });
    let out = env2.run(&["delete", "api_key"]);
    assert!(out.status.success(), "{}", text(&out));
    assert_eq!(*calls.lock().unwrap(), 2);
    stop_fake_server(&env2, handle);
}

#[test]
fn lock_and_parallel_grant_commands_work_together() {
    let env = TestEnv::new();
    add_library_grant(&env, PASSWORD, "parallel", "default", false, None);
    let path = env.path().to_path_buf();
    for _ in 0..20 {
        let barrier = Arc::new(Barrier::new(6));
        let mut handles = Vec::new();
        for _ in 0..5 {
            let barrier = Arc::clone(&barrier);
            let path = path.clone();
            handles.push(thread::spawn(move || {
                barrier.wait();
                let mut command = Command::new(BIN);
                command
                    .args(["--grant", "parallel", "list"])
                    .env("AKC_STATE_DIR", &path)
                    .env("AKC_CONFIG_DIR", path.join("config"))
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
                run_child_with_timeout(command, Duration::from_secs(30))
                    .expect("grant list timed out")
            }));
        }
        let barrier = Arc::clone(&barrier);
        let lock_path = path.clone();
        let lock_handle = thread::spawn(move || {
            barrier.wait();
            let mut command = Command::new(BIN);
            command
                .args(["lock"])
                .env("AKC_STATE_DIR", &lock_path)
                .env("AKC_CONFIG_DIR", lock_path.join("config"))
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            run_child_with_timeout(command, Duration::from_secs(30)).expect("lock timed out")
        });
        for handle in handles {
            let output = handle.join().unwrap();
            let combined = format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(output.status.success(), "grant list failed: {combined}");
            assert!(!combined.contains("did not start"), "{combined}");
            assert!(!combined.contains("no answer"), "{combined}");
        }
        let lock = lock_handle.join().unwrap();
        assert!(
            lock.status.success(),
            "lock failed: {}",
            String::from_utf8_lossy(&lock.stderr)
        );
    }
}

#[test]
fn set_during_lock_is_saved_or_refused() {
    let env = TestEnv::new();
    let path = env.path().to_path_buf();
    for index in 0..4 {
        env.approve_in_terminal("default", PASSWORD);
        let name = format!("RACE_{index}");
        let value = format!("fake-race-value-{index}");
        let barrier = Arc::new(Barrier::new(2));
        let set_barrier = Arc::clone(&barrier);
        let set_path = path.clone();
        let set_name = name.clone();
        let set_value = value.clone();
        let set_handle = thread::spawn(move || {
            set_barrier.wait();
            let mut command = Command::new(BIN);
            command
                .args(["set", &set_name])
                .env("AKC_STATE_DIR", &set_path)
                .env("AKC_CONFIG_DIR", set_path.join("config"))
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let mut child = command.spawn().unwrap();
            child
                .stdin
                .take()
                .unwrap()
                .write_all(set_value.as_bytes())
                .unwrap();
            child.wait_with_output().unwrap()
        });
        let lock_barrier = Arc::clone(&barrier);
        let lock_path = path.clone();
        let lock_handle = thread::spawn(move || {
            lock_barrier.wait();
            let mut command = Command::new(BIN);
            command
                .args(["lock"])
                .env("AKC_STATE_DIR", &lock_path)
                .env("AKC_CONFIG_DIR", lock_path.join("config"))
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            run_child_with_timeout(command, Duration::from_secs(30)).unwrap()
        });
        let set = set_handle.join().unwrap();
        let lock = lock_handle.join().unwrap();
        assert!(lock.status.success());
        let set_text = text(&set);
        let saved = set.status.success() && set_text.contains("Saved");
        assert!(
            saved || !set_text.contains("Saved"),
            "set said Saved but failed: {set_text}"
        );
        if saved {
            let bytes = fs::read(env.path().join("vault.bin")).unwrap();
            let vault = Vault::from_bytes(&bytes).unwrap();
            let vault_key = vault
                .unlock_vault_key(PASSWORD, KdfParams::PRODUCTION)
                .unwrap();
            let project = vault.open_project(&vault_key, "default").unwrap().unwrap();
            let read = vault.read_secret(&project.id, &project.key, &name).unwrap();
            match read {
                akc::vault::SecretRead::Found(found) => {
                    assert_eq!(&found[..], value.as_bytes(), "{set_text}")
                }
                _ => panic!("set said Saved but the value is missing: {set_text}"),
            }
        }
    }
}

#[test]
fn output_into_a_closed_pipe_ends_quietly() {
    let env = TestEnv::empty();
    let mut command = env.command(&["--help"]);
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command.spawn().unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    while let Ok(1) = stdout.read(&mut byte) {
        if byte[0] == b'\n' {
            break;
        }
        line.push(byte[0]);
    }
    drop(stdout);
    let output = child.wait_with_output().unwrap();
    let code = output.status.code();
    assert!(matches!(code, Some(0) | Some(141)), "code={code:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("panicked"), "{stderr}");
    assert!(!stderr.contains("failed printing"), "{stderr}");
}
