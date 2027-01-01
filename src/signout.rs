use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DirIdentity {
    dev: u64,
    ino: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WatchCheck {
    KeepWatching,
    SignedOut,
}

fn start_identity(path: &Path, uid: u32) -> Option<DirIdentity> {
    let metadata = fs::metadata(path).ok()?;
    if !metadata.is_dir() || metadata.uid() != uid {
        return None;
    }
    Some(DirIdentity {
        dev: metadata.dev(),
        ino: metadata.ino(),
    })
}

fn check_identity(path: &Path, expected: DirIdentity) -> WatchCheck {
    match fs::metadata(path) {
        Ok(metadata) => {
            if metadata.dev() == expected.dev && metadata.ino() == expected.ino {
                WatchCheck::KeepWatching
            } else {
                WatchCheck::SignedOut
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => WatchCheck::SignedOut,
        Err(_) => WatchCheck::KeepWatching,
    }
}

/// Watches `/run/user/<real uid>` and calls `on_signout` when systemd removes or replaces it.
/// Does nothing when the folder is absent or not owned by this user at startup.
pub fn spawn_watcher<F>(on_signout: F)
where
    F: FnOnce() + Send + 'static,
{
    // SAFETY: getuid has no preconditions and does not touch memory.
    let uid = unsafe { libc::getuid() };
    let path = PathBuf::from(format!("/run/user/{uid}"));
    let Some(identity) = start_identity(&path, uid) else {
        return;
    };
    thread::spawn(move || {
        loop {
            thread::sleep(Duration::from_secs(5));
            if check_identity(&path, identity) == WatchCheck::SignedOut {
                on_signout();
                return;
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn current_uid(path: &Path) -> u32 {
        fs::metadata(path).unwrap().uid()
    }

    #[test]
    fn present_folder_is_remembered_and_kept() {
        let dir = tempfile::tempdir().unwrap();
        let uid = current_uid(dir.path());
        let identity = start_identity(dir.path(), uid).expect("owned folder should be watched");
        assert_eq!(
            check_identity(dir.path(), identity),
            WatchCheck::KeepWatching
        );
        assert!(
            start_identity(dir.path(), uid.wrapping_add(1)).is_none(),
            "folder not owned by that uid must not be watched"
        );
    }

    #[test]
    fn removed_folder_ends_approvals() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_path_buf();
        let uid = current_uid(&path);
        let identity = start_identity(&path, uid).unwrap();
        fs::remove_dir(&path).unwrap();
        assert_eq!(check_identity(&path, identity), WatchCheck::SignedOut);
    }

    #[test]
    fn replaced_folder_ends_approvals() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_path_buf();
        let uid = current_uid(&path);
        let identity = start_identity(&path, uid).unwrap();
        let moved = dir.path().parent().unwrap().join(format!(
            "{}-moved-{}",
            dir.path().file_name().unwrap().to_string_lossy(),
            std::process::id()
        ));
        fs::rename(&path, &moved).unwrap();
        fs::create_dir(&path).unwrap();
        assert_eq!(check_identity(&path, identity), WatchCheck::SignedOut);
        fs::remove_dir(&path).unwrap();
        fs::rename(&moved, &path).unwrap();
    }

    #[test]
    fn missing_folder_at_start_is_not_watched() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("does-not-exist");
        let uid = current_uid(dir.path());
        assert!(start_identity(&missing, uid).is_none());
    }

    #[test]
    fn other_errors_change_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("not-a-directory");
        fs::write(&file, b"x").unwrap();
        let child = file.join("child");
        let expected = DirIdentity { dev: 1, ino: 1 };
        assert_eq!(check_identity(&child, expected), WatchCheck::KeepWatching);
    }
}
