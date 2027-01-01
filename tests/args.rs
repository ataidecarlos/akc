mod common;
use common::*;

#[cfg(unix)]
fn invalid_arg() -> OsString {
    use std::os::unix::ffi::OsStringExt;
    OsString::from_vec(vec![b'b', 0xff, b'a', b'd'])
}

#[cfg(unix)]
fn invalid_bytes() -> &'static [u8] {
    b"b\xffad"
}

#[cfg(windows)]
fn invalid_arg() -> OsString {
    use std::os::windows::ffi::OsStringExt;
    OsString::from_wide(&[0x62, 0xD800, 0x61, 0x64])
}

fn run_os(env: &TestEnv, args: &[OsString]) -> Output {
    let mut command = env.command_os(args);
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    run_child_with_timeout(command, Duration::from_secs(30)).expect("timed out")
}

#[test]
fn non_unicode_arguments_are_refused_with_exit_2() {
    for prefix in [vec!["set"], vec!["list"]] {
        let mut args: Vec<OsString> = prefix.into_iter().map(OsString::from).collect();
        args.push(invalid_arg());
        let out = run_os(&env_for_refusal(), &args);
        assert_eq!(out.status.code(), Some(2), "{out:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("not valid Unicode"), "{stderr}");
        assert!(!stderr.contains("panicked"), "{stderr}");
        assert!(out.stdout.is_empty());
    }
}

fn env_for_refusal() -> TestEnv {
    TestEnv::new()
}

#[cfg(unix)]
#[test]
fn run_passes_non_unicode_arguments_unchanged() {
    let env = TestEnv::new();
    let folder = tempfile::tempdir().unwrap();
    write_project_file(
        folder.path(),
        "project = \"default\"\n[env]\nAPI_KEY = \"api_key\"\n",
    );
    let approved = env.approve_in_dir_output("default", PASSWORD, Some(folder.path()));
    assert!(approved.contains("Allowed this folder"), "{approved}");
    let args: Vec<OsString> = vec![
        OsString::from("run"),
        OsString::from("--"),
        OsString::from("sh"),
        OsString::from("-c"),
        OsString::from("printf %s \"$1\" > out"),
        OsString::from("sh"),
        invalid_arg(),
    ];
    let mut command = env.command_os(&args);
    command
        .current_dir(folder.path())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let out = run_child_with_timeout(command, Duration::from_secs(30)).expect("timed out");
    assert!(
        out.status.success(),
        "{:?}",
        String::from_utf8_lossy(&out.stderr)
    );
    let written = fs::read(folder.path().join("out")).unwrap();
    assert_eq!(written, invalid_bytes());
}

#[cfg(windows)]
#[test]
fn run_passes_non_unicode_arguments_unchanged() {
    let env = TestEnv::new();
    let folder = tempfile::tempdir().unwrap();
    write_project_file(
        folder.path(),
        "project = \"default\"\n[env]\nAPI_KEY = \"api_key\"\n",
    );
    let approved = env.approve_in_dir_output("default", PASSWORD, Some(folder.path()));
    assert!(approved.contains("Allowed this folder"), "{approved}");
    let args: Vec<OsString> = vec![
        OsString::from("run"),
        OsString::from("--"),
        OsString::from("cmd"),
        OsString::from("/C"),
        OsString::from("exit 0"),
        invalid_arg(),
    ];
    let mut command = env.command_os(&args);
    command
        .current_dir(folder.path())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let out = run_child_with_timeout(command, Duration::from_secs(30)).expect("timed out");
    assert!(
        out.status.success(),
        "{:?}",
        String::from_utf8_lossy(&out.stderr)
    );
}
