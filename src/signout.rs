#[cfg(target_os = "linux")]
use std::fs;
use std::io;
#[cfg(target_os = "linux")]
use std::os::unix::fs::MetadataExt;
#[cfg(target_os = "linux")]
use std::path::Path;
#[cfg(target_os = "linux")]
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

#[cfg(target_os = "linux")]
#[derive(Clone, Debug, PartialEq, Eq)]
struct Identity {
    path: PathBuf,
    dev: u64,
    ino: u64,
}

#[cfg(target_os = "macos")]
#[derive(Clone, Debug, PartialEq, Eq)]
struct ProcessIdentity {
    pid: libc::pid_t,
    start_sec: u64,
    start_usec: u64,
    uid: u32,
    name: String,
}

#[cfg(target_os = "macos")]
type Identity = ProcessIdentity;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WatchCheck {
    KeepWatching,
    SignedOut,
}

#[cfg(target_os = "linux")]
fn start_identity(path: &Path, uid: u32) -> Option<Identity> {
    let metadata = fs::metadata(path).ok()?;
    if !metadata.is_dir() || metadata.uid() != uid {
        return None;
    }
    Some(Identity {
        path: path.to_path_buf(),
        dev: metadata.dev(),
        ino: metadata.ino(),
    })
}

#[cfg(target_os = "linux")]
fn check_identity(expected: &Identity) -> WatchCheck {
    match fs::metadata(&expected.path) {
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

#[cfg(target_os = "macos")]
fn process_name(chars: &[libc::c_char]) -> String {
    let bytes: Vec<u8> = chars
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| c as u8)
        .collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

#[cfg(target_os = "macos")]
fn list_all_pids() -> io::Result<Vec<libc::pid_t>> {
    const PROC_ALL_PIDS: u32 = 1;
    let pid_size = std::mem::size_of::<libc::pid_t>();
    // SAFETY: a null buffer with size 0 asks libproc for the needed byte count only.
    let needed = unsafe { libc::proc_listpids(PROC_ALL_PIDS, 0, std::ptr::null_mut(), 0) };
    if needed < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut capacity = (needed as usize / pid_size).saturating_add(64).max(64);
    for _ in 0..8 {
        let bytes = capacity
            .checked_mul(pid_size)
            .and_then(|bytes| i32::try_from(bytes).ok())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "process list is too large to read",
                )
            })? as usize;
        let mut pids = vec![0 as libc::pid_t; capacity];
        // SAFETY: pids holds `capacity` pid_t values, and bytes is its exact size in bytes.
        let returned = unsafe {
            libc::proc_listpids(
                PROC_ALL_PIDS,
                0,
                pids.as_mut_ptr().cast(),
                i32::try_from(bytes).unwrap_or(i32::MAX),
            )
        };
        if returned < 0 {
            return Err(io::Error::last_os_error());
        }
        if returned == 0 {
            return Ok(Vec::new());
        }
        let used = returned as usize;
        if used >= bytes {
            // The process list grew between the size query and the read.
            capacity = capacity.checked_mul(2).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "process list kept growing")
            })?;
            continue;
        }
        if used % pid_size != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected process list size",
            ));
        }
        pids.truncate(used / pid_size);
        return Ok(pids);
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "process list kept growing",
    ))
}

#[cfg(target_os = "macos")]
fn read_process(pid: libc::pid_t) -> io::Result<Option<ProcessIdentity>> {
    let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::zeroed();
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as i32;
    // SAFETY: info is a writable proc_bsdinfo buffer of exactly `size` bytes.
    let returned = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr().cast(),
            size,
        )
    };
    if returned == size {
        // SAFETY: proc_pidinfo reported that it filled the whole structure.
        let info = unsafe { info.assume_init() };
        return Ok(Some(ProcessIdentity {
            pid,
            start_sec: info.pbi_start_tvsec,
            start_usec: info.pbi_start_tvusec,
            uid: info.pbi_uid as u32,
            name: process_name(&info.pbi_comm),
        }));
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::ESRCH) {
        return Ok(None);
    }
    if returned < 0 || returned == 0 {
        return Err(error);
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "unexpected process info size",
    ))
}

#[cfg(target_os = "macos")]
fn check_identity(expected: &ProcessIdentity) -> WatchCheck {
    match read_process(expected.pid) {
        Ok(Some(actual)) if actual == *expected => WatchCheck::KeepWatching,
        Ok(Some(_)) | Ok(None) => WatchCheck::SignedOut,
        Err(_) => WatchCheck::KeepWatching,
    }
}

#[cfg(target_os = "macos")]
fn find_process(uid: u32, name: &str) -> Option<ProcessIdentity> {
    let pids = list_all_pids().ok()?;
    for pid in pids {
        if pid <= 0 {
            continue;
        }
        if let Ok(Some(identity)) = read_process(pid)
            && identity.uid == uid
            && identity.name == name
        {
            return Some(identity);
        }
    }
    None
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn watch<F>(identity: Identity, on_signout: F)
where
    F: FnOnce() + Send + 'static,
{
    thread::spawn(move || {
        loop {
            thread::sleep(Duration::from_secs(5));
            if check_identity(&identity) == WatchCheck::SignedOut {
                on_signout();
                return;
            }
        }
    });
}

/// Watches for sign-out and calls `on_signout` when it happens.
/// On Linux it watches `/run/user/<real uid>`. On macOS it watches the user's `loginwindow`
/// process. Does nothing when there is nothing to watch at startup.
pub fn spawn_watcher<F>(on_signout: F)
where
    F: FnOnce() + Send + 'static,
{
    #[cfg(target_os = "linux")]
    {
        // SAFETY: getuid has no preconditions and does not touch memory.
        let uid = unsafe { libc::getuid() };
        let path = PathBuf::from(format!("/run/user/{uid}"));
        let Some(identity) = start_identity(&path, uid) else {
            return;
        };
        watch(identity, on_signout);
    }
    #[cfg(target_os = "macos")]
    {
        // SAFETY: getuid has no preconditions and does not touch memory.
        let uid = unsafe { libc::getuid() };
        let Some(identity) = find_process(uid, "loginwindow") else {
            return;
        };
        watch(identity, on_signout);
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = on_signout;
    }
}

#[cfg(all(test, target_os = "linux"))]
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
        assert_eq!(check_identity(&identity), WatchCheck::KeepWatching);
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
        assert_eq!(check_identity(&identity), WatchCheck::SignedOut);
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
        assert_eq!(check_identity(&identity), WatchCheck::SignedOut);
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
        let expected = Identity {
            path: child,
            dev: 1,
            ino: 1,
        };
        assert_eq!(check_identity(&expected), WatchCheck::KeepWatching);
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use std::process::{Child, Command, Stdio};

    use super::*;

    struct ChildGuard(Child);

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn spawn_sleep() -> ChildGuard {
        ChildGuard(
            Command::new("sleep")
                .arg("60")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        )
    }

    #[test]
    fn running_process_identity_is_kept_and_ended_after_kill() {
        let mut child = spawn_sleep();
        let identity = read_process(child.0.id() as libc::pid_t)
            .unwrap()
            .expect("sleep should have an identity");
        assert_eq!(check_identity(&identity), WatchCheck::KeepWatching);
        child.0.kill().unwrap();
        child.0.wait().unwrap();
        assert_eq!(check_identity(&identity), WatchCheck::SignedOut);
    }

    #[test]
    fn changed_start_time_is_signed_out() {
        let child = spawn_sleep();
        let identity = read_process(child.0.id() as libc::pid_t)
            .unwrap()
            .expect("sleep should have an identity");
        let mut changed = identity.clone();
        changed.start_sec = changed.start_sec.wrapping_add(1);
        if changed.start_sec == identity.start_sec {
            changed.start_usec = changed.start_usec.wrapping_add(1);
        }
        assert_eq!(check_identity(&changed), WatchCheck::SignedOut);
    }

    #[test]
    fn the_signed_in_desktop_user_is_found() {
        // SAFETY: getuid has no preconditions and does not touch memory.
        let uid = unsafe { libc::getuid() };
        let output = Command::new("/bin/ps")
            .args(["-axo", "uid=,comm="])
            .output()
            .unwrap();
        let listed = String::from_utf8_lossy(&output.stdout).lines().any(|line| {
            let mut parts = line.trim().splitn(2, ' ');
            parts.next() == Some(uid.to_string().as_str())
                && parts
                    .next()
                    .is_some_and(|name| name.trim().ends_with("/loginwindow"))
        });
        eprintln!("desktop session present: {listed}");
        assert_eq!(find_process(uid, "loginwindow").is_some(), listed);
    }

    #[test]
    fn missing_process_name_has_no_identity() {
        // SAFETY: getuid has no preconditions and does not touch memory.
        let uid = unsafe { libc::getuid() };
        assert!(find_process(uid, "akc-no-such-process-name").is_none());
    }
}
