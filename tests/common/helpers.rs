use super::*;

pub fn raw_send(env: &TestEnv, request: &Request) -> interprocess::local_socket::Stream {
    let mut stream = akc::ipc::connect(env.path()).unwrap();
    let body = akc::protocol::encode_request(request).unwrap();
    akc::ipc::write_frame(&mut stream, &body).unwrap();
    stream
}

pub fn raw_response(
    stream: &mut interprocess::local_socket::Stream,
    timeout: Duration,
) -> Response {
    let frame = akc::ipc::read_frame(stream, timeout).unwrap();
    akc::protocol::decode_response(&frame).unwrap()
}

pub fn raw_exchange(env: &TestEnv, request: &Request, timeout: Duration) -> Response {
    let mut stream = raw_send(env, request);
    raw_response(&mut stream, timeout)
}

pub fn approve_request(password: &str) -> Request {
    Request::Approve {
        project: "default".into(),
        password: Zeroizing::new(password.as_bytes().to_vec()),
        folder: None,
        folder_text_shown: false,
        duration_secs: 8 * 60 * 60,
    }
}

pub fn fake_bind(env: &TestEnv) -> interprocess::local_socket::Listener {
    #[cfg(unix)]
    {
        use interprocess::local_socket::{GenericFilePath, ListenerOptions, ToFsName};
        let path = env.path().join("daemon.sock");
        let name = path.to_fs_name::<GenericFilePath>().unwrap().into_owned();
        ListenerOptions::new()
            .name(name)
            .reclaim_name(false)
            .create_sync()
            .unwrap()
    }
    #[cfg(windows)]
    {
        use interprocess::local_socket::{GenericNamespaced, ListenerOptions, ToNsName};
        let name = akc::ipc::endpoint_name(env.path())
            .to_ns_name::<GenericNamespaced>()
            .unwrap()
            .into_owned();
        ListenerOptions::new()
            .name(name)
            .reclaim_name(false)
            .create_sync()
            .unwrap()
    }
}

pub fn start_fake_server<F>(env: &TestEnv, handler: F) -> thread::JoinHandle<()>
where
    F: Fn(&Request) -> Option<Response> + Send + 'static,
{
    use interprocess::local_socket::traits::ListenerExt;

    let listener = fake_bind(env);
    thread::spawn(move || {
        for connection in listener.incoming() {
            let Ok(mut stream) = connection else { break };
            let Ok(frame) = akc::ipc::read_frame(&mut stream, Duration::from_secs(10)) else {
                continue;
            };
            let Ok(request) = akc::protocol::decode_request(&frame) else {
                continue;
            };
            if matches!(&request, Request::Lock) {
                break;
            }
            if let Some(response) = handler(&request) {
                let body = akc::protocol::encode_response(&response).unwrap();
                let _ = akc::ipc::write_frame(&mut stream, &body);
            }
        }
    })
}

pub fn stop_fake_server(env: &TestEnv, handle: thread::JoinHandle<()>) {
    let mut stream = akc::ipc::connect(env.path()).unwrap();
    let body = akc::protocol::encode_request(&Request::Lock).unwrap();
    akc::ipc::write_frame(&mut stream, &body).unwrap();
    handle.join().unwrap();
}

pub fn fake_preflight_ok(request: &Request) -> Option<Response> {
    match request {
        Request::CheckAccess { .. }
        | Request::CheckPassword { .. }
        | Request::CheckRecoveryCode { .. } => Some(Response::Ok),
        _ => None,
    }
}

pub fn write_project_file(dir: &Path, content: &str) {
    fs::write(dir.join(".akc.toml"), content).unwrap();
}

pub fn run_password_pty(
    env: &TestEnv,
    args: &[&str],
    cwd: Option<&Path>,
    password: &str,
) -> (portable_pty::ExitStatus, String) {
    let mut session = PtySession::spawn(env, args, cwd);
    assert!(
        session.wait_for("Vault password:", Duration::from_secs(10)),
        "no password prompt for {args:?}: {}",
        plain_output(&session.output_string())
    );
    session.write_line(password);
    let status = session
        .wait_exit(Duration::from_secs(30))
        .unwrap_or_else(|| {
            panic!(
                "timed out for {args:?}: {}",
                plain_output(&session.output_string())
            )
        });
    (status, session.finish_output())
}

pub fn drain_output(session: &mut PtySession) -> String {
    session.finish_output()
}

pub fn drive_password_routine(
    env: &TestEnv,
    old_password: &str,
    new_password: Option<&str>,
) -> (portable_pty::ExitStatus, String, String) {
    let mut session = PtySession::spawn(env, &["password"], None);
    assert!(
        session.wait_for("Old password:", Duration::from_secs(10)),
        "{}",
        plain_output(&session.output_string())
    );
    session.write_line(old_password);
    assert!(
        session.wait_for("[Enter] use this", Duration::from_secs(10)),
        "{}",
        plain_output(&session.output_string())
    );
    let used = if let Some(password) = new_password {
        session.write_line("t");
        assert!(session.wait_for("Type your password:", Duration::from_secs(10)));
        session.write_line(password);
        assert!(session.wait_for("Type it once more to confirm:", Duration::from_secs(10)));
        session.write_line(password);
        password.to_owned()
    } else {
        let suggestion = extract_suggestions(&session.output_string())
            .last()
            .cloned()
            .expect("no password suggestion");
        session.write_line("");
        assert!(session.wait_for("Type it once more to confirm:", Duration::from_secs(10)));
        session.write_line(&suggestion);
        suggestion
    };
    let status = session
        .wait_exit(Duration::from_secs(40))
        .expect("password routine timed out");
    let output = drain_output(&mut session);
    (status, output, used)
}

pub fn drive_password_stolen(
    env: &TestEnv,
    old_password: &str,
    new_password: &str,
) -> (portable_pty::ExitStatus, String, String) {
    let mut session = PtySession::spawn(env, &["password", "--stolen"], None);
    assert!(
        session.wait_for("Old password:", Duration::from_secs(10)),
        "{}",
        plain_output(&session.output_string())
    );
    session.write_line(old_password);
    assert!(
        session.wait_for("[Enter] use this", Duration::from_secs(10)),
        "{}",
        plain_output(&session.output_string())
    );
    session.write_line("t");
    assert!(session.wait_for("Type your password:", Duration::from_secs(10)));
    session.write_line(new_password);
    assert!(session.wait_for("Type it once more to confirm:", Duration::from_secs(10)));
    session.write_line(new_password);
    assert!(
        session.wait_for("Type the last 4 characters", Duration::from_secs(20)),
        "{}",
        plain_output(&session.output_string())
    );
    let recovery = extract_recovery(&session.output_string()).expect("no new recovery code");
    let last_four = RecoveryCode::parse(&recovery).unwrap().last_four();
    session.write_line(&last_four);
    let status = session
        .wait_exit(Duration::from_secs(40))
        .expect("password stolen timed out");
    let output = drain_output(&mut session);
    (status, output, recovery)
}

pub fn create_grant_cli(env: &TestEnv, args: &[&str]) -> String {
    let mut full = vec!["grant"];
    full.extend_from_slice(args);
    let (status, output) = run_password_pty(env, &full, None, PASSWORD);
    assert!(status.success(), "grant failed: {output}");
    output
}

pub fn grant_file_path(env: &TestEnv, name: &str) -> PathBuf {
    env.path().join("grants").join(format!("{name}-grant"))
}

pub fn grant_key_hex(env: &TestEnv, name: &str) -> String {
    let text = fs::read_to_string(grant_file_path(env, name)).unwrap();
    let line = text.trim();
    let rest = line.strip_prefix(akc::format::GRANT_FILE_PREFIX).unwrap();
    assert_eq!(rest.len(), 96);
    rest[32..].to_owned()
}

pub fn add_library_grant(
    env: &TestEnv,
    password: &str,
    name: &str,
    project: &str,
    write: bool,
    expires_at: Option<u64>,
) -> grants::GrantCredentials {
    let mut vault = Vault::from_bytes(&fs::read(env.path().join("vault.bin")).unwrap()).unwrap();
    let vault_key = vault
        .unlock_vault_key(password, KdfParams::PRODUCTION)
        .unwrap();
    let credentials = grants::GrantCredentials {
        id: crypto::random_bytes::<16>(),
        key: crypto::random_key(),
    };
    vault
        .add_grant(
            &vault_key,
            akc::vault::NewGrant {
                name,
                project,
                write,
                created: 1,
                expires_at,
                credentials: &credentials,
            },
        )
        .unwrap();
    fs::write(env.path().join("vault.bin"), vault.to_bytes().unwrap()).unwrap();
    grants::create_new_grant_file(env.path(), name, &credentials).unwrap();
    credentials
}

pub fn parse_remaining_seconds(status_output: &str, project: &str) -> u64 {
    for line in status_output.lines() {
        let Some(rest) = line.trim().strip_prefix(project) else {
            continue;
        };
        if !rest.starts_with(char::is_whitespace) && !rest.starts_with(':') {
            continue;
        }
        let rest = rest.trim_start_matches([':', ' ', '\t']);
        let Some(rest) = rest.trim().strip_suffix(" remaining") else {
            continue;
        };
        let mut total = 0u64;
        for part in rest.split_whitespace() {
            if let Some(value) = part.strip_suffix('h') {
                total += value.parse::<u64>().unwrap() * 3600;
            } else if let Some(value) = part.strip_suffix('m') {
                total += value.parse::<u64>().unwrap() * 60;
            } else if let Some(value) = part.strip_suffix('s') {
                total += value.parse::<u64>().unwrap();
            }
        }
        return total;
    }
    panic!("no remaining time for {project} in: {status_output}");
}

pub fn run_with_grant_env(env: &TestEnv, args: &[&str], grant: &str) -> Output {
    run_with_grant_env_os(env, None, args, OsStr::new(grant))
}

pub fn run_with_grant_env_os(
    env: &TestEnv,
    cwd: Option<&Path>,
    args: &[&str],
    grant: &OsStr,
) -> Output {
    let mut command = env.command(args);
    if let Some(cwd) = cwd {
        command.current_dir(cwd);
    }
    command
        .env("AKC_GRANT", grant)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    run_child_with_timeout(command, Duration::from_secs(30))
        .unwrap_or_else(|| panic!("timed out running {args:?}"))
}

pub fn invalid_unicode_os_string() -> OsString {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        OsString::from_vec(vec![0xff, 0xfe])
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStringExt;
        OsString::from_wide(&[0xD800])
    }
}

pub fn test_grant_ad(
    vault_id: &[u8; 16],
    project_id: &[u8; 16],
    grant_id: &[u8; 16],
    field: &[u8],
) -> Vec<u8> {
    test_ad(
        akc::format::GRANT_AD_PREFIX,
        vault_id,
        project_id,
        grant_id,
        field,
    )
}

pub fn test_secret_ad(
    vault_id: &[u8; 16],
    project_id: &[u8; 16],
    secret_id: &[u8; 16],
    field: &[u8],
) -> Vec<u8> {
    test_ad(
        akc::format::VAULT_AD_PREFIX,
        vault_id,
        project_id,
        secret_id,
        field,
    )
}

pub fn test_ad(
    prefix: &[u8],
    vault_id: &[u8; 16],
    project_id: &[u8; 16],
    record_id: &[u8; 16],
    field: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(prefix);
    out.extend_from_slice(vault_id);
    out.extend_from_slice(project_id);
    out.extend_from_slice(record_id);
    out.extend_from_slice(&(field.len() as u32).to_be_bytes());
    out.extend_from_slice(field);
    out
}

pub fn corrupt_vault_grant(env: &TestEnv, id: &[u8; 16], owner_copy: bool) {
    let mut vault = Vault::from_bytes(&fs::read(env.path().join("vault.bin")).unwrap()).unwrap();
    let record = vault
        .grants
        .iter_mut()
        .find(|record| record.id == *id)
        .unwrap();
    if owner_copy {
        record.owner_copy[0] ^= 1;
    } else {
        record.grant_box[0] ^= 1;
    }
    fs::write(env.path().join("vault.bin"), vault.to_bytes().unwrap()).unwrap();
}

pub fn grant_piped_no_terminal(env: &TestEnv, args: &[&str], windows_flags: u32) -> Output {
    let mut command = env.command(args);
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(windows_flags);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let _ = windows_flags;
        // SAFETY: setsid is async-signal-safe and runs between fork and exec.
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    let mut child = command.spawn().unwrap();
    let _ = child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{PASSWORD}\n").as_bytes());
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            panic!("{args:?} without a terminal did not fail promptly");
        }
        thread::sleep(Duration::from_millis(20));
    }
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr).to_lowercase();
    assert!(stderr.contains("terminal"), "stderr was: {stderr}");
    output
}

pub fn shell_started() -> Vec<String> {
    #[cfg(unix)]
    {
        vec!["sh".into(), "-c".into(), "echo started".into()]
    }
    #[cfg(windows)]
    {
        vec!["cmd".into(), "/C".into(), "echo started".into()]
    }
}

pub fn shell_exit(code: i32) -> Vec<String> {
    #[cfg(unix)]
    {
        vec!["sh".into(), "-c".into(), format!("exit {code}")]
    }
    #[cfg(windows)]
    {
        vec!["cmd".into(), "/C".into(), format!("exit {code}")]
    }
}

pub fn shell_byte_len(var: &str) -> Vec<String> {
    #[cfg(unix)]
    {
        vec![
            "sh".into(),
            "-c".into(),
            format!("printf %s \"${var}\" | wc -c"),
        ]
    }
    #[cfg(windows)]
    {
        vec![
            "powershell".into(),
            "-NoProfile".into(),
            "-Command".into(),
            format!("[Console]::Out.Write($env:{var}.Length)"),
        ]
    }
}

pub fn shell_print_env(var: &str) -> Vec<String> {
    #[cfg(unix)]
    {
        vec!["sh".into(), "-c".into(), format!("printf %s \"${var}\"")]
    }
    #[cfg(windows)]
    {
        vec!["cmd".into(), "/C".into(), format!("echo %{var}%")]
    }
}

pub fn slow_line_command() -> Vec<String> {
    #[cfg(unix)]
    {
        vec![
            "sh".into(),
            "-c".into(),
            "echo ready on :3000; sleep 3".into(),
        ]
    }
    #[cfg(windows)]
    {
        vec![
            "cmd".into(),
            "/C".into(),
            "echo ready on :3000 & ping -n 4 127.0.0.1 >nul".into(),
        ]
    }
}

pub fn split_print_command(first: &str, second: &str) -> Vec<String> {
    #[cfg(unix)]
    {
        vec![
            "sh".into(),
            "-c".into(),
            format!(
                "printf %s \"{first}\"; sleep 0.3; printf %s \"{second}\"; printf %s \"{first}\" >&2; sleep 0.3; printf %s \"{second}\" >&2"
            ),
        ]
    }
    #[cfg(windows)]
    {
        vec![
            "powershell".into(),
            "-NoProfile".into(),
            "-Command".into(),
            format!(
                "[Console]::Out.Write('{first}'); Start-Sleep -Milliseconds 300; [Console]::Out.Write('{second}'); [Console]::Error.Write('{first}'); Start-Sleep -Milliseconds 300; [Console]::Error.Write('{second}')"
            ),
        ]
    }
}

pub fn run_shell(env: &TestEnv, cwd: &Path, command: &[String]) -> Output {
    let mut args: Vec<&str> = vec!["run", "--"];
    args.extend(command.iter().map(String::as_str));
    env.run_in(cwd, &args)
}

pub fn approve_piped_no_terminal(env: &TestEnv, windows_flags: u32) -> Output {
    let mut command = env.command(&["approve", "default"]);
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(windows_flags);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let _ = windows_flags;
        // SAFETY: setsid is async-signal-safe and runs between fork and exec.
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    let mut child = command.spawn().unwrap();
    let _ = child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{PASSWORD}\n").as_bytes());
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            panic!("approve without a terminal did not fail promptly");
        }
        thread::sleep(Duration::from_millis(20));
    }
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr).to_lowercase();
    assert!(stderr.contains("terminal"), "stderr was: {stderr}");
    output
}

pub fn run_shell_with_project(
    env: &TestEnv,
    cwd: &Path,
    project: &str,
    command: &[String],
) -> Output {
    let mut args: Vec<String> = vec![
        "run".into(),
        "--project".into(),
        project.into(),
        "--".into(),
    ];
    args.extend(command.iter().cloned());
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    env.run_in(cwd, &refs)
}

pub fn raw_at(state_dir: &Path, request: &Request) -> Response {
    let mut stream = akc::ipc::connect(state_dir).unwrap();
    let body = akc::protocol::encode_request(request).unwrap();
    akc::ipc::write_frame(&mut stream, &body).unwrap();
    raw_response(&mut stream, Duration::from_secs(30))
}

pub fn assert_unknown_stderr(output: &Output, must_mention: &[&str], check: &str) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("Error: akc stopped before it answered."),
        "{stderr}"
    );
    for mention in must_mention {
        assert!(stderr.contains(mention), "missing {mention:?}: {stderr}");
    }
    assert!(stderr.contains("Run: "), "{stderr}");
    assert!(stderr.contains(check), "missing check {check:?}: {stderr}");
    assert!(!stderr.contains("Nothing was"), "{stderr}");
    assert!(!stderr.contains("os error"), "{stderr}");
}

pub fn assert_unknown_pty(output: &str, must_mention: &[&str], check: &str) {
    assert!(
        output.contains("Error: akc stopped before it answered."),
        "{output}"
    );
    for mention in must_mention {
        assert!(output.contains(mention), "missing {mention:?}: {output}");
    }
    assert!(output.contains(check), "missing check {check:?}: {output}");
    assert!(!output.contains("Nothing was"), "{output}");
}

pub fn drive_recover_typed(
    env: &TestEnv,
    old_code: &str,
    new_password: &str,
) -> (portable_pty::ExitStatus, String) {
    let mut session = PtySession::spawn(env, &["recover"], None);
    assert!(session.wait_for("Recovery code:", Duration::from_secs(10)));
    session.write_line(old_code);
    assert!(
        session.wait_for("[Enter] use this", Duration::from_secs(20)),
        "{}",
        plain_output(&session.output_string())
    );
    session.write_line("t");
    assert!(session.wait_for("Type your password:", Duration::from_secs(10)));
    session.write_line(new_password);
    assert!(session.wait_for("Type it once more to confirm:", Duration::from_secs(10)));
    session.write_line(new_password);
    assert!(session.wait_for("Type the last 4 characters", Duration::from_secs(10)));
    let new_code = extract_recovery(&session.output_string()).expect("no new recovery code");
    let last_four = RecoveryCode::parse(&new_code).unwrap().last_four();
    session.write_line(&last_four);
    let status = session.wait_exit(Duration::from_secs(30)).unwrap();
    let output = session.finish_output();
    (status, output)
}

pub fn project_key_parts(
    env: &TestEnv,
    password: &str,
    project: &str,
) -> ([u8; 16], [u8; 16], [u8; crypto::KEY_LEN]) {
    let vault = Vault::from_bytes(&fs::read(env.path().join("vault.bin")).unwrap()).unwrap();
    let vault_key = vault
        .unlock_vault_key(password, KdfParams::PRODUCTION)
        .unwrap();
    let opened = vault.open_project(&vault_key, project).unwrap().unwrap();
    (vault.vault_id, opened.id, *opened.key)
}

pub fn current_events(
    env: &TestEnv,
    password: &str,
    project: &str,
) -> Vec<akc::activity::ActivityEntry> {
    let (vault_id, project_id, key) = project_key_parts(env, password, project);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    akc::activity::load_for_display(env.path(), &vault_id, &project_id, &key, now)
        .unwrap()
        .entries
        .into_iter()
        .map(|numbered| numbered.entry)
        .collect()
}

pub fn activity_file_names(env: &TestEnv) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(env.path().join("activity"))
        .map(|entries| {
            entries
                .filter_map(|entry| entry.ok())
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

pub fn activity_log_files(env: &TestEnv) -> Vec<PathBuf> {
    fs::read_dir(env.path().join("activity"))
        .map(|entries| {
            entries
                .filter_map(|entry| entry.ok())
                .map(|entry| entry.path())
                .filter(|path| path.is_file())
                .collect()
        })
        .unwrap_or_default()
}

pub fn restore_pty(
    env: &TestEnv,
    file: &Path,
    password: &str,
) -> (portable_pty::ExitStatus, String) {
    let mut session = PtySession::spawn(env, &["restore", file.to_str().unwrap()], None);
    assert!(
        session.wait_for("Vault password:", Duration::from_secs(10)),
        "{}",
        plain_output(&session.output_string())
    );
    session.write_line(password);
    assert!(
        session.wait_for("Type RESTORE to continue:", Duration::from_secs(30)),
        "{}",
        plain_output(&session.output_string())
    );
    session.write_line("RESTORE");
    let status = session
        .wait_exit(Duration::from_secs(40))
        .unwrap_or_else(|| {
            panic!(
                "restore timed out: {}",
                plain_output(&session.output_string())
            )
        });
    let output = session.finish_output();
    (status, output)
}

pub fn all_files_recursive(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            out.extend(all_files_recursive(&path));
        } else {
            out.push(path);
        }
    }
    out
}

pub fn make_other_vault(password: &str) -> Vec<u8> {
    let code = RecoveryCode::generate();
    Vault::create_default(password, &code, KdfParams::PRODUCTION)
        .unwrap()
        .vault
        .to_bytes()
        .unwrap()
}

pub fn assert_vault_files_reject_old_credentials(
    env: &TestEnv,
    old_password: &str,
    old_recovery: Option<&str>,
    new_password: &str,
    new_recovery: Option<&str>,
) {
    let old_code = old_recovery.map(|code| RecoveryCode::parse(code).unwrap());
    let mut checked = 0usize;
    for path in all_files_recursive(env.path()) {
        if path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name == "backup-settings")
        {
            continue;
        }
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        let Ok(vault) = Vault::from_bytes(&bytes) else {
            continue;
        };
        checked += 1;
        assert!(
            vault
                .unlock_vault_key(old_password, KdfParams::PRODUCTION)
                .is_err(),
            "old password still opens {path:?}"
        );
        if let Some(code) = &old_code {
            assert!(
                vault.unlock_vault_key_recovery(code).is_err(),
                "old recovery code still opens {path:?}"
            );
        }
        assert!(
            vault
                .unlock_vault_key(new_password, KdfParams::PRODUCTION)
                .is_ok(),
            "new password does not open {path:?}"
        );
        if let Some(code) = new_recovery {
            let parsed = RecoveryCode::parse(code).unwrap();
            assert!(
                vault.unlock_vault_key_recovery(&parsed).is_ok(),
                "new recovery code does not open {path:?}"
            );
        }
    }
    assert!(
        checked >= 2,
        "expected vault files to inspect, got {checked}"
    );
}

#[cfg(windows)]
pub fn hold_windows_file_no_delete(path: &Path) -> fs::File {
    use std::os::windows::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(path)
        .unwrap()
}

pub fn make_cleanup_fail(backups: &Path, locked: &Path) -> Option<fs::File> {
    #[cfg(windows)]
    {
        let _ = backups;
        Some(hold_windows_file_no_delete(locked))
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = locked;
        fs::set_permissions(backups, fs::Permissions::from_mode(0o500)).unwrap();
        None
    }
}

pub fn restore_cleanup_ability(backups: &Path, _locked: &Path, _held: Option<fs::File>) {
    #[cfg(windows)]
    {
        let _ = backups;
        drop(_held);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(backups, fs::Permissions::from_mode(0o700));
    }
}
