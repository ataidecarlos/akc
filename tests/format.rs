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
fn newer_vault_reports_update_and_changes_nothing() {
    let mut bytes = template_vault().bytes.clone();
    bytes[..8].copy_from_slice(b"AKCV2\0\0\0");
    let env = TestEnv::from_vault_bytes(&bytes);
    let (status, output) = run_password_pty(&env, &["grants"], None, PASSWORD);
    assert!(!status.success(), "{output}");
    assert!(
        output.contains("This vault was made by a newer akc. Update akc."),
        "{output}"
    );
    assert_eq!(fs::read(env.path().join("vault.bin")).unwrap(), bytes);
}

#[test]
fn prototype_vault_is_refused_with_prototype_message() {
    let mut bytes = template_vault().bytes.clone();
    bytes[..8].copy_from_slice(b"AKCNV3\0\0");
    let env = TestEnv::from_vault_bytes(&bytes);
    let (status, output) = run_password_pty(&env, &["grants"], None, PASSWORD);
    assert!(!status.success(), "{output}");
    assert!(output.contains("prototype"), "{output}");
    assert!(output.contains("cannot be opened"), "{output}");
    assert_eq!(fs::read(env.path().join("vault.bin")).unwrap(), bytes);
}

#[test]
fn restore_refuses_newer_backup_and_changes_nothing() {
    let env = TestEnv::new();
    let mut bytes = template_vault().bytes.clone();
    bytes[..8].copy_from_slice(b"AKCV2\0\0\0");
    let file = env.path().join("newer.akcbak");
    fs::write(&file, &bytes).unwrap();
    let before = fs::read(env.path().join("vault.bin")).unwrap();
    let out = env.run(&["restore", file.to_str().unwrap()]);
    assert!(!out.status.success(), "{:?}", combined(&out));
    assert!(
        combined(&out).contains("This vault was made by a newer akc. Update akc."),
        "{}",
        combined(&out)
    );
    assert_eq!(fs::read(env.path().join("vault.bin")).unwrap(), before);
}
