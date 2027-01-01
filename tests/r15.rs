mod common;
use common::*;

const DOCUMENTED_COMMANDS: &[&str] = &[
    "init", "approve", "lock", "status", "set", "get", "list", "run", "delete", "undo", "history",
    "trash", "import", "grant", "grants", "revoke", "folders", "activity", "project", "backup",
    "restore", "password", "recover", "update",
];

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[test]
fn help_works_without_a_vault_and_lists_documented_commands() {
    assert_eq!(akc::cli::command_words(), DOCUMENTED_COMMANDS);
    let env = TestEnv::empty();
    let top = env.run(&["--help"]);
    assert!(top.status.success(), "{}", text(&top));
    assert!(top.stderr.is_empty(), "{}", text(&top));
    let help = String::from_utf8_lossy(&top.stdout);
    assert!(help.contains("akc keeps your secrets behind one password"));
    assert!(help.contains("Start"));
    assert!(help.contains("Exit codes"));
    assert!(!help.contains("daemon"), "{help}");
    assert!(help.lines().count() <= 40, "{} lines", help.lines().count());
    for line in help.lines() {
        assert!(line.len() <= 80, "line too wide: {line:?}");
    }
    let short = env.run(&["-h"]);
    assert!(short.status.success());
    assert_eq!(short.stdout, top.stdout);
    let word = env.run(&["help"]);
    assert!(word.status.success());
    assert_eq!(word.stdout, top.stdout);
    let exit_codes = env.run(&["help", "exit-codes"]);
    assert!(exit_codes.status.success());
    let exit_text = String::from_utf8_lossy(&exit_codes.stdout);
    for code in ["0", "1", "2", "3", "130"] {
        assert!(exit_text.contains(code), "{exit_text}");
    }
    let old = env.run(&["help", "akc6"]);
    assert!(old.status.success(), "{}", text(&old));
    assert!(old.stderr.is_empty(), "{}", text(&old));
    let old_text = String::from_utf8_lossy(&old.stdout);
    assert!(
        old_text.contains("akc is a tiny secret store"),
        "{old_text}"
    );
    assert!(old_text.contains("EXAMPLES:"), "{old_text}");
    assert!(
        !env.pid_file().exists(),
        "help started the background process"
    );
    assert!(!env.path().join("vault.bin").exists());

    for command in DOCUMENTED_COMMANDS {
        let with_flag = env.run(&[command, "--help"]);
        assert!(
            with_flag.status.success(),
            "{command}: {}",
            text(&with_flag)
        );
        assert!(
            with_flag.stderr.is_empty(),
            "{command}: {}",
            text(&with_flag)
        );
        assert!(!with_flag.stdout.is_empty(), "{command}");
        let with_help = env.run(&["help", command]);
        assert!(
            with_help.status.success(),
            "{command}: {}",
            text(&with_help)
        );
        assert!(
            with_help.stderr.is_empty(),
            "{command}: {}",
            text(&with_help)
        );
        assert_eq!(with_help.stdout, with_flag.stdout, "{command}");
        let short = env.run(&[command, "-h"]);
        assert!(short.status.success(), "{command}: {}", text(&short));
        assert!(short.stderr.is_empty(), "{command}: {}", text(&short));
        assert!(!short.stdout.is_empty(), "{command}");
        assert!(
            String::from_utf8_lossy(&with_flag.stdout).contains(command),
            "{command}: {}",
            String::from_utf8_lossy(&with_flag.stdout)
        );
        assert!(
            !env.pid_file().exists(),
            "{command} help started the process"
        );
    }
    let docs =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/JSON.md")).unwrap();
    for code in akc::cli::error_codes() {
        assert!(docs.contains(&format!("`{code}`")), "docs missing {code}");
    }
    assert!(docs.contains("`value_base64`"));
    assert!(docs.contains("130"));
}

#[test]
fn typo_suggests_a_command_and_hides_long_words() {
    let env = TestEnv::empty();
    let typo = env.run(&["gte", "FOO"]);
    assert_eq!(typo.status.code(), Some(2));
    assert!(typo.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&typo.stderr);
    assert!(
        stderr.contains("Error: unknown command 'gte'. Did you mean 'get'?"),
        "{stderr}"
    );
    assert!(!stderr.contains("akc 6 server"), "{stderr}");

    let other = env.run(&["SOME_SECRET"]);
    assert_eq!(other.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&other.stderr);
    assert!(stderr.contains("akc --help"), "{stderr}");
    assert!(stderr.contains("no akc 6 server is set up"), "{stderr}");
    assert!(stderr.contains("akc get SOME_SECRET"), "{stderr}");

    let long = "s".repeat(40);
    let hidden = env.run(&[long.as_str()]);
    assert_eq!(hidden.status.code(), Some(2));
    let combined = text(&hidden);
    assert!(!combined.contains(&long), "{combined}");

    let config_dir = env.path().join("config");
    fs::create_dir_all(&config_dir).unwrap();
    let config = config_dir.join("config");
    fs::write(&config, "server_url = ftp://example\ntoken = abc\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let old = env.run(&["gte", "FOO"]);
    assert!(!old.status.success());
    let old_text = String::from_utf8_lossy(&old.stderr);
    assert!(!old_text.contains("unknown command"), "{old_text}");
}

#[test]
fn usage_errors_are_three_short_lines_and_checked_before_the_vault() {
    let env = TestEnv::empty();
    let cases: Vec<Vec<&str>> = vec![
        vec!["get"],
        vec!["get", "a", "b"],
        vec!["backup", "--nope"],
        vec!["approve", "--for", "9h"],
        vec!["grant"],
        vec!["folders", "remove", ""],
        vec!["set"],
        vec!["restore"],
    ];
    for args in cases {
        let output = env.run(&args);
        assert_eq!(output.status.code(), Some(2), "{args:?}: {}", text(&output));
        assert!(output.stdout.is_empty(), "{args:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.lines().count() <= 4, "{args:?}: {stderr}");
        assert!(stderr.contains("Error: "), "{args:?}: {stderr}");
        assert!(stderr.contains("Usage: "), "{args:?}: {stderr}");
        assert!(stderr.contains("Help:  akc "), "{args:?}: {stderr}");
    }
    let backup = env.run(&["backup", "--nope"]);
    assert!(
        !text(&backup).contains("no vault found"),
        "{}",
        text(&backup)
    );
    assert!(!env.pid_file().exists());
}

#[test]
fn set_usage_and_value_arguments_never_repeat_the_secret() {
    let env = TestEnv::empty();
    let marker = "fake-marker-secret-9876543210";
    let cases: Vec<Vec<String>> = vec![
        vec!["set".into(), "api_key".into(), marker.into()],
        vec!["set".into(), "--value".into(), marker.into()],
        vec!["set".into(), format!("--value={marker}")],
        vec!["set".into(), format!("api_key={marker}")],
        vec![
            "set".into(),
            "api_key".into(),
            "--value".into(),
            marker.into(),
        ],
        vec![
            "set".into(),
            "api_key".into(),
            "--password".into(),
            marker.into(),
        ],
    ];
    for args in cases {
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let output = env.run(&refs);
        assert_eq!(output.status.code(), Some(2), "{args:?}: {}", text(&output));
        let combined = text(&output);
        assert!(!combined.contains(marker), "{args:?}: {combined}");
        if args.iter().any(|arg| arg == "--password") {
            assert!(!combined.contains("--password"), "{args:?}: {combined}");
        } else {
            assert!(
                combined.contains("secret values must not be given"),
                "{args:?}: {combined}"
            );
        }
        assert!(combined.lines().count() <= 4, "{args:?}: {combined}");
    }
    let output = env.run(&["set", "api_key", marker]);
    assert!(
        text(&output).contains("akc set api_key"),
        "{}",
        text(&output)
    );
}

#[test]
fn import_key_file_hex_is_not_repeated() {
    let env = TestEnv::new();
    env.approve_in_terminal("default", PASSWORD);
    let dir = tempfile::tempdir().unwrap();
    let legacy = dir.path().join("old.akc");
    fs::write(
        &legacy,
        encrypt_akc_store(b"{\"version\":1,\"secrets\":{}}", "key"),
    )
    .unwrap();
    let key = "0123456789abcdef".repeat(4);
    let output = env.run(&["import", legacy.to_str().unwrap(), "--key-file", &key]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("file was not found"), "{stderr}");
    assert!(!stderr.contains(&key), "{stderr}");
    assert!(output.stdout.is_empty());
}

fn parse_stdout(output: &Output, args: &[&str]) -> serde_json::Value {
    assert!(output.status.success(), "{args:?}: {}", text(output));
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "{args:?}: invalid JSON {error}: {:?}",
            String::from_utf8_lossy(&output.stdout)
        )
    });
    assert!(value.is_object(), "{args:?}: {value}");
    value
}

fn run_grants_json(env: &TestEnv, dir: &Path) -> (i32, Vec<u8>, Vec<u8>) {
    let out_path = dir.join("grants.json");
    let err_path = dir.join("grants.err");
    let out = out_path.to_str().unwrap();
    let err = err_path.to_str().unwrap();
    let mut session;
    #[cfg(windows)]
    {
        let script = format!("{} grants --json > {} 2> {}", BIN, out, err);
        session = PtySession::spawn_program(env, "cmd", &["/C", script.as_str()], None);
    }
    #[cfg(unix)]
    {
        let script = format!("exec '{}' grants --json > '{}' 2> '{}'", BIN, out, err);
        session = PtySession::spawn_program(env, "sh", &["-c", script.as_str()], None);
    }
    assert!(
        session.wait_for("Vault password:", Duration::from_secs(10)),
        "no prompt: {}",
        session.output_string()
    );
    session.write_line(PASSWORD);
    let status = session.wait_exit(Duration::from_secs(30)).unwrap();
    let _ = session.finish_output();
    (
        status.exit_code() as i32,
        fs::read(out_path).unwrap_or_default(),
        fs::read(err_path).unwrap_or_default(),
    )
}

#[test]
fn json_errors_are_one_document_and_messages_have_no_os_error_suffix() {
    fn parse_error(output: &Output) -> serde_json::Value {
        assert!(output.stdout.is_empty(), "{:?}", output);
        let value: serde_json::Value =
            serde_json::from_slice(&output.stderr).unwrap_or_else(|error| {
                panic!(
                    "invalid JSON error {error}: {:?}",
                    String::from_utf8_lossy(&output.stderr)
                )
            });
        assert!(value["error"]["code"].is_string(), "{value}");
        assert!(value["error"]["message"].is_string(), "{value}");
        assert!(value["error"].get("fix").is_some(), "{value}");
        value
    }

    let empty = TestEnv::empty();
    let no_vault = empty.run(&["get", "api_key", "--json"]);
    assert_eq!(no_vault.status.code(), Some(1));
    let doc = parse_error(&no_vault);
    assert_eq!(doc["error"]["code"], "no_vault");
    assert_eq!(doc["error"]["fix"], "akc init");

    let usage = empty.run(&["backup", "--nope", "--json"]);
    assert_eq!(usage.status.code(), Some(2));
    assert_eq!(parse_error(&usage)["error"]["code"], "usage");

    let marker = "fake-json-marker-12345";
    let set_usage = empty.run(&["set", "api_key", marker, "--json"]);
    assert_eq!(set_usage.status.code(), Some(2));
    assert!(!String::from_utf8_lossy(&set_usage.stderr).contains(marker));
    assert_eq!(parse_error(&set_usage)["error"]["code"], "usage");

    let env = TestEnv::new();
    let not_approved = env.run(&["get", "api_key", "--json"]);
    assert_eq!(not_approved.status.code(), Some(3));
    let doc = parse_error(&not_approved);
    assert_eq!(doc["error"]["code"], "not_approved");
    assert_eq!(doc["error"]["fix"], "akc approve default");

    env.approve_in_terminal("default", PASSWORD);
    let missing = env.run(&["get", "missing_secret", "--json"]);
    assert_eq!(missing.status.code(), Some(1));
    assert_eq!(parse_error(&missing)["error"]["code"], "not_found");

    let unknown_grant = env.run(&["--grant", "nope", "get", "api_key", "--json"]);
    assert_eq!(unknown_grant.status.code(), Some(3));
    assert_eq!(
        parse_error(&unknown_grant)["error"]["code"],
        "grant_refused"
    );

    let folder = tempfile::tempdir().unwrap();
    write_project_file(
        folder.path(),
        "project = \"default\"\n[env]\nOK = \"api_key\"\n",
    );
    let folder_refused = env.run_in(folder.path(), &["get", "api_key", "--json"]);
    assert_eq!(folder_refused.status.code(), Some(3));
    assert_eq!(
        parse_error(&folder_refused)["error"]["code"],
        "folder_not_allowed"
    );

    let missing_file = folder.path().join("does-not-exist");
    let missing_file = missing_file.to_str().unwrap();
    for args in [vec!["import", missing_file], vec!["restore", missing_file]] {
        let output = env.run(&args);
        assert!(!output.status.success(), "{args:?}");
        let shown = text(&output);
        assert!(!shown.contains("os error"), "{args:?}: {shown}");
        assert!(shown.contains("Nothing was"), "{args:?}: {shown}");
    }
}

#[test]
fn status_and_lock_text_is_clear_with_and_without_a_vault() {
    let empty = TestEnv::empty();
    for args in [vec!["status"], vec!["lock"]] {
        let output = empty.run(&args);
        assert!(output.status.success(), "{args:?}: {}", text(&output));
        assert!(
            String::from_utf8_lossy(&output.stdout)
                .contains("No vault yet. Create one with: akc init"),
            "{args:?}: {}",
            text(&output)
        );
        assert!(output.stderr.is_empty(), "{args:?}: {}", text(&output));
    }
    let env = TestEnv::new();
    env.approve_in_terminal("default", PASSWORD);
    let status = env.run(&["status"]);
    assert!(status.status.success());
    let shown = String::from_utf8_lossy(&status.stdout);
    assert!(shown.contains("Vault:"), "{shown}");
    assert!(shown.contains("PROJECT"), "{shown}");
    assert!(shown.contains("TIME LEFT"), "{shown}");
    assert!(shown.contains("default"), "{shown}");
    assert!(shown.contains("remaining"), "{shown}");
}

#[test]
fn json_commands_emit_one_parsed_document_on_stdout() {
    let env = TestEnv::new();
    env.approve_in_terminal("default", PASSWORD);

    let set = env.run_with_input(&["set", "JSON_TEST", "--json"], Some(b"json-value"));
    let doc = parse_stdout(&set, &["set"]);
    assert_eq!(doc["result"], "saved");
    assert_eq!(doc["name"], "JSON_TEST");

    let binary = env.run_with_input(&["set", "BIN_SECRET"], Some(&[0xff, 0xfe]));
    assert!(binary.status.success(), "{}", text(&binary));
    let get_binary = env.run(&["get", "BIN_SECRET", "--json"]);
    let doc = parse_stdout(&get_binary, &["get", "BIN_SECRET"]);
    assert_eq!(doc["value_base64"], "//4=");
    assert!(doc.get("value").is_none());

    let get = env.run(&["get", "api_key", "--json"]);
    let doc = parse_stdout(&get, &["get"]);
    assert_eq!(doc["name"], "api_key");
    assert_eq!(doc["project"], "default");
    assert_eq!(doc["value"], secret("default", "api_key"));

    let list = env.run(&["list", "--json"]);
    let doc = parse_stdout(&list, &["list"]);
    assert_eq!(doc["project"], "default");
    assert!(
        doc["names"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n == "api_key")
    );

    let history = env.run(&["history", "api_key", "--json"]);
    let doc = parse_stdout(&history, &["history"]);
    assert!(doc["current_version"].is_u64());
    assert!(doc["versions"].is_array());
    assert!(doc["deleted_at"].is_null());

    let trash = env.run(&["trash", "--json"]);
    let doc = parse_stdout(&trash, &["trash"]);
    assert!(doc["entries"].is_array());

    let deleted = env.run(&["delete", "JSON_TEST", "--json"]);
    let doc = parse_stdout(&deleted, &["delete"]);
    assert_eq!(doc["name"], "JSON_TEST");
    assert_eq!(doc["permanent"], false);

    let undone = env.run(&["undo", "JSON_TEST", "--json"]);
    let doc = parse_stdout(&undone, &["undo"]);
    assert!(doc["new_version"].is_u64());
    assert!(doc["restored_from"].is_null());

    let status = env.run(&["status", "--json"]);
    let doc = parse_stdout(&status, &["status"]);
    assert!(doc["projects"].is_array());
    assert!(doc["grants"].is_u64());
    assert!(doc["backup"].is_object());

    let folders = env.run(&["folders", "--json"]);
    let doc = parse_stdout(&folders, &["folders"]);
    assert!(doc["folders"].is_array());

    let activity = env.run(&["activity", "--json"]);
    let doc = parse_stdout(&activity, &["activity"]);
    assert!(doc["entries"].is_array());
    assert!(doc.get("damaged").is_some());

    let backup = env.run(&["backup", "--json"]);
    let doc = parse_stdout(&backup, &["backup"]);
    assert!(doc["local_dir"].is_string());
    assert!(doc["vault"].is_string());

    let backup_now = env.run(&["backup", "now", "--json"]);
    let doc = parse_stdout(&backup_now, &["backup", "now"]);
    assert!(doc.get("local").is_some());
    assert!(doc.get("chosen").is_some());

    let source = tempfile::tempdir().unwrap();
    let env_file = source.path().join("secrets.env");
    fs::write(&env_file, "NEW_JSON=value-one\n").unwrap();
    let imported = env.run(&["import", env_file.to_str().unwrap(), "--json"]);
    let doc = parse_stdout(&imported, &["import"]);
    assert_eq!(doc["project"], "default");
    assert_eq!(doc["dry_run"], false);
    assert!(
        doc["new"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n == "NEW_JSON")
    );

    create_grant_cli(&env, &["r15grant", "--project", "default"]);
    let (code, grants_stdout, grants_stderr) = run_grants_json(&env, source.path());
    assert_eq!(
        code,
        0,
        "grants --json failed: {}",
        String::from_utf8_lossy(&grants_stderr)
    );
    let doc: serde_json::Value = serde_json::from_slice(&grants_stdout).unwrap();
    assert!(
        doc["grants"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["name"] == "r15grant")
    );
    assert_eq!(doc["damaged"], 0);
}
