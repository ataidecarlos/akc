mod common;
use common::*;

use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicBool, Ordering};

struct Reply {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    declared_length: Option<u64>,
}

impl Reply {
    fn ok(body: Vec<u8>) -> Self {
        Self {
            status: 200,
            headers: Vec::new(),
            body,
            declared_length: None,
        }
    }

    fn status(status: u16) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: Vec::new(),
            declared_length: None,
        }
    }

    fn redirect(location: &str) -> Self {
        Self {
            status: 302,
            headers: vec![("Location".into(), location.into())],
            body: Vec::new(),
            declared_length: None,
        }
    }

    fn too_large() -> Self {
        Self {
            status: 200,
            headers: Vec::new(),
            body: Vec::new(),
            declared_length: Some(64 * 1024 * 1024 + 1),
        }
    }
}

struct TestServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl TestServer {
    fn start<F>(handler: F) -> Self
    where
        F: Fn(&str) -> Reply + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            while !stop_thread.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        stream.set_nonblocking(false).unwrap();
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        let mut buf = [0u8; 4096];
                        let mut request = Vec::new();
                        loop {
                            match stream.read(&mut buf) {
                                Ok(0) => break,
                                Ok(n) => {
                                    request.extend_from_slice(&buf[..n]);
                                    if request.windows(4).any(|w| w == b"\r\n\r\n") {
                                        break;
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                        let text = String::from_utf8_lossy(&request);
                        let path = text
                            .lines()
                            .next()
                            .and_then(|line| line.split_whitespace().nth(1))
                            .unwrap_or("/")
                            .to_string();
                        let reply = handler(&path);
                        let mut head =
                            format!("HTTP/1.1 {} X\r\nConnection: close\r\n", reply.status);
                        let declared = reply.declared_length.unwrap_or(reply.body.len() as u64);
                        head.push_str(&format!("Content-Length: {declared}\r\n"));
                        for (name, value) in &reply.headers {
                            head.push_str(&format!("{name}: {value}\r\n"));
                        }
                        head.push_str("\r\n");
                        let _ = stream.write_all(head.as_bytes());
                        if reply.declared_length.is_none() {
                            let _ = stream.write_all(&reply.body);
                        }
                        let _ = stream.flush();
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            stop,
            handle: Some(handle),
        }
    }

    fn port(&self) -> u16 {
        self.addr.port()
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn fixture_bytes(name: &str) -> Vec<u8> {
    fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/data/update")
            .join(name),
    )
    .unwrap()
}

fn public_key(name: &str) -> String {
    String::from_utf8(fixture_bytes(name))
        .unwrap()
        .lines()
        .nth(1)
        .unwrap()
        .trim()
        .to_owned()
}

struct Fixture {
    _server: TestServer,
    settings: akc::update::UpdateSettings,
    program: PathBuf,
    dir: TempDir,
}

fn setup<F>(handler: F) -> Fixture
where
    F: Fn(&str) -> Reply + Send + 'static,
{
    let server = TestServer::start(handler);
    let dir = tempfile::tempdir().unwrap();
    let program = dir
        .path()
        .join(if cfg!(windows) { "akc.exe" } else { "akc" });
    fs::write(&program, b"original program bytes").unwrap();
    let settings = akc::update::UpdateSettings {
        public_keys: vec![public_key("test-only.pub")],
        api_base: format!("http://127.0.0.1:{}/api", server.port()),
        download_base: format!("http://127.0.0.1:{}/dl", server.port()),
        allow_http: true,
        allowed_redirect_hosts: vec!["127.0.0.1".into()],
        asset_name: Some("akc-linux-x86_64".into()),
        exe_path: Some(program.clone()),
        state_dir: Some(dir.path().join("state")),
        current_version: Some("7.0.0-preview.1".into()),
    };
    Fixture {
        _server: server,
        settings,
        program,
        dir,
    }
}

fn good_handler() -> impl Fn(&str) -> Reply + Send + 'static {
    |path| match path {
        "/api/releases/latest" | "/api/releases/tags/v9.9.9" => {
            Reply::ok(br#"{"tag_name":"v9.9.9"}"#.to_vec())
        }
        "/dl/v9.9.9/checksums.txt" => Reply::ok(fixture_bytes("checksums.txt")),
        "/dl/v9.9.9/checksums.txt.minisig" => Reply::ok(fixture_bytes("checksums.txt.minisig")),
        "/dl/v9.9.9/akc-linux-x86_64" => Reply::ok(fixture_bytes("akc-linux-x86_64")),
        _ => Reply::status(404),
    }
}

fn options() -> akc::update::InstallOptions {
    akc::update::InstallOptions {
        to: None,
        force: false,
        yes: true,
        legacy: false,
    }
}

fn assert_untouched(fixture: &Fixture, original_folder_entries: &[String]) {
    assert_eq!(
        fs::read(&fixture.program).unwrap(),
        b"original program bytes"
    );
    let mut entries: Vec<String> = fs::read_dir(fixture.dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name != "state")
        .collect();
    entries.sort();
    let mut expected = original_folder_entries.to_vec();
    expected.sort();
    assert_eq!(entries, expected);
}

fn folder_entries(fixture: &Fixture) -> Vec<String> {
    let mut entries: Vec<String> = fs::read_dir(fixture.dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name != "state")
        .collect();
    entries.sort();
    entries
}

fn assert_refused(fixture: &Fixture, message_part: &str) {
    let before = folder_entries(fixture);
    let error = akc::update::install(&fixture.settings, &options())
        .expect_err("update should have been refused");
    assert!(error.contains(message_part), "{error}");
    assert!(
        error.contains("Do not install this file by hand"),
        "{error}"
    );
    assert_untouched(fixture, &before);
}

#[test]
fn good_release_is_verified_and_installed() {
    let fixture = setup(good_handler());
    if cfg!(windows) {
        fs::write(fixture.dir.path().join("akc.old.exe"), b"old leftover").unwrap();
    }
    let outcome = akc::update::install(&fixture.settings, &options()).unwrap();
    match outcome {
        akc::update::InstallOutcome::Installed {
            version,
            daemon_running,
        } => {
            assert_eq!(version.to_string(), "9.9.9");
            assert!(!daemon_running);
        }
        other => panic!("unexpected outcome: {other:?}"),
    }
    assert_eq!(
        fs::read(&fixture.program).unwrap(),
        fixture_bytes("akc-linux-x86_64")
    );
    assert_eq!(
        folder_entries(&fixture),
        vec![
            fixture
                .program
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned()
        ]
    );
}

#[test]
fn asked_version_must_match_the_github_answer() {
    let fixture = setup(|path| match path {
        "/api/releases/tags/v7.1.0" => Reply::ok(br#"{"tag_name":"v9.9.9"}"#.to_vec()),
        _ => Reply::status(404),
    });
    let mut opts = options();
    opts.to = Some("7.1.0".into());
    let before = folder_entries(&fixture);
    let error = akc::update::install(&fixture.settings, &opts).unwrap_err();
    assert!(error.contains("7.1.0"), "{error}");
    assert!(error.contains("9.9.9"), "{error}");
    assert_untouched(&fixture, &before);
}

#[test]
fn stale_new_file_is_replaced() {
    let fixture = setup(good_handler());
    let new_name = if cfg!(windows) {
        "akc.new.exe"
    } else {
        "akc.new"
    };
    fs::write(fixture.dir.path().join(new_name), b"stale leftover").unwrap();
    let outcome = akc::update::install(&fixture.settings, &options()).unwrap();
    assert!(matches!(
        outcome,
        akc::update::InstallOutcome::Installed { .. }
    ));
    assert_eq!(
        fs::read(&fixture.program).unwrap(),
        fixture_bytes("akc-linux-x86_64")
    );
    assert!(!fixture.dir.path().join(new_name).exists());
}

#[cfg(unix)]
#[test]
fn stale_new_symlink_is_not_followed() {
    use std::os::unix::fs::symlink;

    let fixture = setup(good_handler());
    let victim = fixture.dir.path().join("victim");
    fs::write(&victim, b"keep me").unwrap();
    symlink(&victim, fixture.dir.path().join("akc.new")).unwrap();
    let before = folder_entries(&fixture);
    let error = akc::update::install(&fixture.settings, &options()).unwrap_err();
    assert!(error.contains("failed to create"), "{error}");
    assert_eq!(fs::read(&victim).unwrap(), b"keep me");
    assert!(
        fs::symlink_metadata(fixture.dir.path().join("akc.new"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_untouched(&fixture, &before);
}

#[test]
fn missing_signature_is_refused() {
    let fixture = setup(|path| match path {
        "/api/releases/latest" => Reply::ok(br#"{"tag_name":"v9.9.9"}"#.to_vec()),
        "/dl/v9.9.9/checksums.txt" => Reply::ok(fixture_bytes("checksums.txt")),
        _ => Reply::status(404),
    });
    assert_refused(&fixture, "missing");
}

#[test]
fn signature_from_another_key_is_refused() {
    let fixture = setup(|path| match path {
        "/api/releases/latest" => Reply::ok(br#"{"tag_name":"v9.9.9"}"#.to_vec()),
        "/dl/v9.9.9/checksums.txt" => Reply::ok(fixture_bytes("checksums.txt")),
        "/dl/v9.9.9/checksums.txt.minisig" => Reply::ok(fixture_bytes("other-key.minisig")),
        "/dl/v9.9.9/akc-linux-x86_64" => Reply::ok(fixture_bytes("akc-linux-x86_64")),
        _ => Reply::status(404),
    });
    assert_refused(&fixture, "another key");
}

#[test]
fn signature_for_another_file_is_refused() {
    let fixture = setup(|path| match path {
        "/api/releases/latest" => Reply::ok(br#"{"tag_name":"v9.9.9"}"#.to_vec()),
        "/dl/v9.9.9/checksums.txt" => Reply::ok(fixture_bytes("checksums.txt")),
        "/dl/v9.9.9/checksums.txt.minisig" => Reply::ok(fixture_bytes("another-file.minisig")),
        "/dl/v9.9.9/akc-linux-x86_64" => Reply::ok(fixture_bytes("akc-linux-x86_64")),
        _ => Reply::status(404),
    });
    assert_refused(&fixture, "does not match");
}

#[test]
fn legacy_signature_form_is_refused() {
    let fixture = setup(|path| match path {
        "/api/releases/latest" => Reply::ok(br#"{"tag_name":"v9.9.9"}"#.to_vec()),
        "/dl/v9.9.9/checksums.txt" => Reply::ok(fixture_bytes("checksums.txt")),
        "/dl/v9.9.9/checksums.txt.minisig" => Reply::ok(fixture_bytes("legacy.minisig")),
        "/dl/v9.9.9/akc-linux-x86_64" => Reply::ok(fixture_bytes("akc-linux-x86_64")),
        _ => Reply::status(404),
    });
    assert_refused(&fixture, "legacy");
}

#[test]
fn trusted_comment_for_another_version_is_refused() {
    let fixture = setup(|path| match path {
        "/api/releases/latest" => Reply::ok(br#"{"tag_name":"v9.9.9"}"#.to_vec()),
        "/dl/v9.9.9/checksums.txt" => Reply::ok(fixture_bytes("checksums.txt")),
        "/dl/v9.9.9/checksums.txt.minisig" => Reply::ok(fixture_bytes("wrong-comment.minisig")),
        "/dl/v9.9.9/akc-linux-x86_64" => Reply::ok(fixture_bytes("akc-linux-x86_64")),
        _ => Reply::status(404),
    });
    assert_refused(&fixture, "akc v9.9.9");
}

#[test]
fn wrong_checksum_is_refused() {
    let fixture = setup(|path| match path {
        "/api/releases/latest" => Reply::ok(br#"{"tag_name":"v9.9.9"}"#.to_vec()),
        "/dl/v9.9.9/checksums.txt" => Reply::ok(fixture_bytes("checksums.txt")),
        "/dl/v9.9.9/checksums.txt.minisig" => Reply::ok(fixture_bytes("checksums.txt.minisig")),
        "/dl/v9.9.9/akc-linux-x86_64" => Reply::ok(b"tampered binary".to_vec()),
        _ => Reply::status(404),
    });
    assert_refused(&fixture, "checksum");
}

#[test]
fn missing_name_in_checksums_is_refused() {
    let fixture = setup(|path| match path {
        "/api/releases/latest" => Reply::ok(br#"{"tag_name":"v9.9.9"}"#.to_vec()),
        "/dl/v9.9.9/checksums.txt" => Reply::ok(fixture_bytes("checksums-other-name.txt")),
        "/dl/v9.9.9/checksums.txt.minisig" => Reply::ok(fixture_bytes("other-name.minisig")),
        "/dl/v9.9.9/akc-linux-x86_64" => Reply::ok(fixture_bytes("akc-linux-x86_64")),
        _ => Reply::status(404),
    });
    assert_refused(&fixture, "not listed in checksums.txt");
}

#[test]
fn oversized_download_is_refused() {
    let fixture = setup(|path| match path {
        "/api/releases/latest" => Reply::ok(br#"{"tag_name":"v9.9.9"}"#.to_vec()),
        "/dl/v9.9.9/checksums.txt" => Reply::ok(fixture_bytes("checksums.txt")),
        "/dl/v9.9.9/checksums.txt.minisig" => Reply::ok(fixture_bytes("checksums.txt.minisig")),
        "/dl/v9.9.9/akc-linux-x86_64" => Reply::too_large(),
        _ => Reply::status(404),
    });
    let before = folder_entries(&fixture);
    let error = akc::update::install(&fixture.settings, &options()).unwrap_err();
    assert!(error.contains("larger than"), "{error}");
    assert_untouched(&fixture, &before);
}

#[test]
fn redirect_to_another_host_is_refused() {
    let fixture = setup(|path| match path {
        "/api/releases/latest" => Reply::ok(br#"{"tag_name":"v9.9.9"}"#.to_vec()),
        "/dl/v9.9.9/checksums.txt" => Reply::redirect("http://localhost:1/evil"),
        _ => Reply::status(404),
    });
    let before = folder_entries(&fixture);
    let error = akc::update::install(&fixture.settings, &options()).unwrap_err();
    assert!(error.contains("another host"), "{error}");
    assert_untouched(&fixture, &before);
}

#[test]
fn older_latest_is_never_installed_without_to() {
    for force in [false, true] {
        let fixture = setup(|path| match path {
            "/api/releases/latest" => Reply::ok(br#"{"tag_name":"v9.9.9"}"#.to_vec()),
            _ => Reply::status(404),
        });
        let mut fixture = fixture;
        fixture.settings.current_version = Some("10.0.0".into());
        let mut opts = options();
        opts.force = force;
        let outcome = akc::update::install(&fixture.settings, &opts).unwrap();
        assert!(
            matches!(outcome, akc::update::InstallOutcome::UpToDate { .. }),
            "{outcome:?}"
        );
        assert_untouched(
            &fixture,
            &[fixture
                .program
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned()],
        );
    }
}

#[test]
fn older_version_with_to_is_installed() {
    let mut fixture = setup(good_handler());
    fixture.settings.current_version = Some("10.0.0".into());
    let mut opts = options();
    opts.to = Some("9.9.9".into());
    let outcome = akc::update::install(&fixture.settings, &opts).unwrap();
    match outcome {
        akc::update::InstallOutcome::Installed { version, .. } => {
            assert_eq!(version.to_string(), "9.9.9")
        }
        other => panic!("unexpected outcome: {other:?}"),
    }
    assert_eq!(
        fs::read(&fixture.program).unwrap(),
        fixture_bytes("akc-linux-x86_64")
    );
}

#[test]
fn same_version_is_not_installed_again_by_default() {
    let mut fixture = setup(|path| match path {
        "/api/releases/latest" => Reply::ok(br#"{"tag_name":"v9.9.9"}"#.to_vec()),
        _ => Reply::status(404),
    });
    fixture.settings.current_version = Some("9.9.9".into());
    let outcome = akc::update::install(&fixture.settings, &options()).unwrap();
    assert!(matches!(
        outcome,
        akc::update::InstallOutcome::UpToDate { .. }
    ));
    assert_untouched(
        &fixture,
        &[fixture
            .program
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned()],
    );
}

#[test]
fn empty_key_list_refuses_without_installing() {
    let dir = tempfile::tempdir().unwrap();
    let program = dir.path().join("akc");
    fs::write(&program, b"original program bytes").unwrap();
    let settings = akc::update::UpdateSettings {
        public_keys: Vec::new(),
        api_base: "http://127.0.0.1:1/api".into(),
        download_base: "http://127.0.0.1:1/dl".into(),
        allow_http: true,
        allowed_redirect_hosts: vec!["127.0.0.1".into()],
        asset_name: Some("akc-linux-x86_64".into()),
        exe_path: Some(program.clone()),
        state_dir: Some(dir.path().join("state")),
        current_version: Some("7.0.0-preview.1".into()),
    };
    let error = akc::update::install(&settings, &options()).unwrap_err();
    assert!(error.contains("cannot check signatures"), "{error}");
    assert!(
        error.contains("github.com/ataidecarlos/akc/releases"),
        "{error}"
    );
    assert_eq!(fs::read(&program).unwrap(), b"original program bytes");
    assert_eq!(
        fs::read_dir(dir.path()).unwrap().count(),
        1,
        "nothing may be left beside the program"
    );
}

#[test]
fn folder_not_writable_is_reported_before_downloading() {
    let dir = tempfile::tempdir().unwrap();
    let blocked = dir.path().join("blocked");
    fs::write(&blocked, b"not a folder").unwrap();
    let settings = akc::update::UpdateSettings {
        public_keys: vec![public_key("test-only.pub")],
        api_base: "http://127.0.0.1:1/api".into(),
        download_base: "http://127.0.0.1:1/dl".into(),
        allow_http: true,
        allowed_redirect_hosts: vec!["127.0.0.1".into()],
        asset_name: Some("akc-linux-x86_64".into()),
        exe_path: Some(blocked.join("akc")),
        state_dir: Some(dir.path().join("state")),
        current_version: Some("7.0.0-preview.1".into()),
    };
    let error = akc::update::install(&settings, &options()).unwrap_err();
    assert!(error.contains("not writable"), "{error}");
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn check_reports_newer_and_same_versions() {
    let fixture = setup(good_handler());
    let checked = akc::update::check(&fixture.settings, None).unwrap();
    assert_eq!(checked.current.to_string(), "7.0.0-preview.1");
    assert_eq!(checked.latest.to_string(), "9.9.9");
    assert!(checked.update_available);

    let mut same = setup(good_handler());
    same.settings.current_version = Some("9.9.9".into());
    let checked = akc::update::check(&same.settings, None).unwrap();
    assert!(!checked.update_available);
}

#[test]
fn update_command_with_empty_keys_refuses_and_json_needs_check() {
    let env = TestEnv::empty();
    let out = env.run(&["update"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("Error: update needs a yes. Nothing was changed."),
        "{stderr}"
    );
    assert!(stderr.contains("Run: akc update --yes"), "{stderr}");
    assert!(!stderr.contains("cannot check signatures"), "{stderr}");
    assert!(
        out.stdout.is_empty(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );

    let out = env.run(&["update", "--yes"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("cannot check signatures"), "{stderr}");
    assert!(
        stderr.contains("https://github.com/ataidecarlos/akc/releases"),
        "{stderr}"
    );
    assert!(
        out.stdout.is_empty(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );

    let out = env.run(&["update", "--json"]);
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    let document: serde_json::Value = serde_json::from_str(stderr.trim()).unwrap();
    assert_eq!(document["error"]["code"], "usage");
    assert!(
        document["error"]["message"]
            .as_str()
            .unwrap()
            .contains("--json needs --check")
    );
    assert_eq!(document["error"]["fix"], "akc update --help");

    let out = env.run(&["update", "--to", "not-a-version"]);
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--to needs a version number"), "{stderr}");
    assert_eq!(stderr.lines().count(), 3, "{stderr}");
    assert!(stderr.contains("Usage: akc update"), "{stderr}");

    let help = env.run(&["update", "--help"]);
    assert!(help.status.success());
    let text = String::from_utf8_lossy(&help.stdout);
    assert!(text.contains("--check"), "{text}");
    assert!(text.contains("--to"), "{text}");
    assert!(text.contains("--yes"), "{text}");
    assert!(!env.pid_file().exists());
}

#[test]
fn old_update_command_uses_the_same_signature_check() {
    let env = TestEnv::empty();
    let out = env.run(&["--update", "--yes", "--to", "7.0.0"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("cannot check signatures"), "{stderr}");
    assert!(
        stderr.contains("https://github.com/ataidecarlos/akc/releases"),
        "{stderr}"
    );
    assert!(out.stdout.is_empty());
}

#[cfg(windows)]
#[test]
#[ignore]
fn hold_exe_for_update_test() {
    let Some(started) = std::env::var_os("AKC_UPDATE_HOLD_STARTED") else {
        return;
    };
    let Some(stop) = std::env::var_os("AKC_UPDATE_HOLD_STOP") else {
        return;
    };
    fs::write(&started, b"started").unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    while !Path::new(&stop).exists() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(windows)]
#[test]
fn second_update_while_old_program_runs_uses_a_free_old_name() {
    struct ChildGuard {
        child: Option<std::process::Child>,
        stop: PathBuf,
    }
    impl ChildGuard {
        fn finish(mut self) {
            self.stop_child();
        }
        fn stop_child(&mut self) {
            let _ = fs::write(&self.stop, b"stop");
            if let Some(mut child) = self.child.take() {
                let _ = child.wait();
            }
        }
    }
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            self.stop_child();
        }
    }

    let fixture = setup(good_handler());
    fs::copy(std::env::current_exe().unwrap(), &fixture.program).unwrap();
    let started = fixture.dir.path().join("child-started");
    let stop = fixture.dir.path().join("child-stop");
    let child = Command::new(&fixture.program)
        .args([
            "--exact",
            "hold_exe_for_update_test",
            "--ignored",
            "--nocapture",
        ])
        .env("AKC_UPDATE_HOLD_STARTED", &started)
        .env("AKC_UPDATE_HOLD_STOP", &stop)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let guard = ChildGuard {
        child: Some(child),
        stop: stop.clone(),
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    while !started.exists() {
        assert!(Instant::now() < deadline, "running child did not start");
        thread::sleep(Duration::from_millis(20));
    }

    let first = akc::update::install(&fixture.settings, &options()).unwrap();
    assert!(matches!(
        first,
        akc::update::InstallOutcome::Installed { .. }
    ));
    let second = akc::update::install(&fixture.settings, &options()).unwrap();
    assert!(matches!(
        second,
        akc::update::InstallOutcome::Installed { .. }
    ));
    assert_eq!(
        fs::read(&fixture.program).unwrap(),
        fixture_bytes("akc-linux-x86_64")
    );
    guard.finish();
    assert!(fixture.dir.path().join("akc.old.exe").exists());
    assert!(!fixture.dir.path().join("akc.old-1.exe").exists());
}

#[test]
fn install_reports_a_running_background_process() {
    use interprocess::local_socket::traits::ListenerExt;

    let env = TestEnv::empty();
    let listener = fake_bind(&env);
    let handle = thread::spawn(move || {
        if let Some(connection) = listener.incoming().next() {
            let _ = connection;
            thread::sleep(Duration::from_millis(100));
        }
    });
    let mut fx = setup(good_handler());
    fx.settings.state_dir = Some(env.path().to_path_buf());
    let outcome = akc::update::install(&fx.settings, &options()).unwrap();
    match outcome {
        akc::update::InstallOutcome::Installed { daemon_running, .. } => assert!(
            daemon_running,
            "a running background process must be reported"
        ),
        other => panic!("unexpected outcome: {other:?}"),
    }
    handle.join().unwrap();
}
