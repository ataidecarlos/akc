mod common;
use common::*;

fn all_test_files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if path.is_dir() {
            out.extend(all_test_files(&path));
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
    out
}

#[test]
fn every_spawned_process_sets_both_akc_directories() {
    let tests_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    for path in all_test_files(&tests_dir) {
        if path.file_name().and_then(|n| n.to_str()) == Some("safety.rs") {
            continue;
        }
        let text = fs::read_to_string(&path).unwrap();
        for needle in ["Command::new(BIN)", "CommandBuilder::new(BIN)"] {
            let mut rest = text.as_str();
            let mut offset = 0usize;
            while let Some(pos) = rest.find(needle) {
                let at = offset + pos;
                let window = &text[at..(at + 700).min(text.len())];
                let line = text[..at].lines().count();
                assert!(
                    window.contains("AKC_STATE_DIR") && window.contains("AKC_CONFIG_DIR"),
                    "{}:{} spawns without both AKC_STATE_DIR and AKC_CONFIG_DIR",
                    path.display(),
                    line
                );
                offset = at + needle.len();
                rest = &text[offset..];
            }
        }
    }
}

#[test]
fn test_env_sets_both_directories_inside_its_temp_folder() {
    let env = TestEnv::empty();
    let command = env.command(&[]);
    let values: Vec<(OsString, Option<OsString>)> = command
        .get_envs()
        .map(|(key, value)| (key.to_owned(), value.map(|v| v.to_owned())))
        .collect();
    let state = values
        .iter()
        .find(|(key, _)| key == "AKC_STATE_DIR")
        .unwrap();
    let config = values
        .iter()
        .find(|(key, _)| key == "AKC_CONFIG_DIR")
        .unwrap();
    assert!(state.1.as_ref().unwrap().as_os_str() == env.path());
    assert_eq!(
        config.1.as_ref().unwrap().as_os_str(),
        env.path().join("config")
    );
}
