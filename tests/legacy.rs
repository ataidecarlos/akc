mod common;
use common::*;

fn combined(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

#[test]
fn old_name_without_old_server_suggests_new_get() {
    let env = TestEnv::empty();
    let out = env.run(&["SOME_SECRET"]);
    assert!(!out.status.success());
    let text = combined(&out);
    assert!(text.contains("no akc 6 server is set up"), "{text}");
    assert!(text.contains("akc get SOME_SECRET"), "{text}");
}

struct Server(std::process::Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn double_dash_reaches_old_secret_named_like_a_new_command() {
    let env = TestEnv::empty();
    let config_dir = env.path().join("config");
    fs::create_dir_all(&config_dir).unwrap();
    let port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let token = "legacy-test-token-0123456789";
    let config = config_dir.join("config");
    fs::write(
        &config,
        format!("server_url = http://127.0.0.1:{port}\ntoken = {token}\n"),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let db = env.path().join("legacy.db");
    let key = env.path().join("master.key");
    fs::write(&key, "legacy-master-key-1234567890\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let init = env.run(&[
        "--init-db",
        "--db",
        db.to_str().unwrap(),
        "--key-file",
        key.to_str().unwrap(),
    ]);
    assert!(init.status.success(), "{}", combined(&init));
    let child = Command::new(BIN)
        .args([
            "--serve",
            "--db",
            db.to_str().unwrap(),
            "--key-file",
            key.to_str().unwrap(),
            "--token",
            token,
            "--listen",
            &format!("127.0.0.1:{port}"),
        ])
        .env("AKC_STATE_DIR", env.path())
        .env("AKC_CONFIG_DIR", env.path().join("config"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _server = Server(child);
    let mut ready = false;
    for _ in 0..50 {
        let status = env.run(&["--status"]);
        if status.status.success() {
            ready = true;
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    assert!(ready, "legacy server did not start");
    let set = env.run_with_input(&["--set", "delete"], Some(b"legacy-delete-value"));
    assert!(set.status.success(), "{}", combined(&set));
    let get = env.run(&["--", "delete"]);
    assert!(get.status.success(), "{}", combined(&get));
    assert_eq!(
        String::from_utf8_lossy(&get.stdout).trim(),
        "legacy-delete-value"
    );
}
