use std::fmt;
use std::io;
use std::path::Path;
use std::time::{Duration, Instant};

use crate::ipc;
use crate::protocol::{self, ProtocolError, Request, Response};
use crate::state;

pub const RESPONSE_TIMEOUT: Duration = Duration::from_secs(60);
const START_TIMEOUT: Duration = Duration::from_secs(10);
const RETRY_WINDOW: Duration = Duration::from_secs(45);
const NO_ANSWER_RETRIES: u32 = 3;

#[derive(Debug)]
pub enum ClientError {
    Io(io::Error),
    Protocol(ProtocolError),
    NoAnswer,
    OtherVersion { version: String },
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "{e}"),
            Self::Protocol(e) => write!(f, "{e}"),
            Self::NoAnswer => f.write_str("akc stopped before it answered"),
            Self::OtherVersion { version } => {
                write!(f, "the background process runs another version ({version})")
            }
        }
    }
}

impl std::error::Error for ClientError {}

impl From<io::Error> for ClientError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<ProtocolError> for ClientError {
    fn from(value: ProtocolError) -> Self {
        Self::Protocol(value)
    }
}

fn retry_safe(request: &Request) -> bool {
    matches!(
        request,
        Request::Get { .. }
            | Request::GetMany { .. }
            | Request::List { .. }
            | Request::Status
            | Request::Folders { .. }
            | Request::FolderStatus { .. }
            | Request::Activity { .. }
            | Request::HistorySecret { .. }
            | Request::Trash { .. }
            | Request::GrantGet { .. }
            | Request::GrantGetMany { .. }
            | Request::GrantList { .. }
            | Request::GrantHistory { .. }
            | Request::GrantTrash { .. }
            | Request::BackupStatus
            | Request::InspectBackup { .. }
    )
}

pub fn send_request(
    state_dir: &Path,
    request: Request,
    auto_start: bool,
) -> Result<Response, ClientError> {
    state::ensure_state_dir(state_dir)?;
    let safe_to_retry = retry_safe(&request);
    let body = protocol::encode_versioned_request(&request)?;
    drop(request);
    let retry_deadline = Instant::now() + RETRY_WINDOW;
    let mut no_answer_retries = 0u32;
    loop {
        let mut stream = if auto_start {
            connect_with_autostart(state_dir)?
        } else {
            let stream = ipc::connect(state_dir)?;
            ipc::verify_peer(&stream)?;
            stream
        };
        if let Err(error) = ipc::write_frame(&mut stream, &body) {
            let can_resend = if error.maybe_sent() {
                safe_to_retry && no_answer_retries < NO_ANSWER_RETRIES
            } else {
                true
            };
            if auto_start && can_resend && Instant::now() < retry_deadline {
                if error.maybe_sent() {
                    no_answer_retries += 1;
                }
                std::thread::sleep(Duration::from_millis(20));
                continue;
            }
            return Err(ClientError::NoAnswer);
        }
        let frame = match ipc::read_frame(&mut stream, RESPONSE_TIMEOUT) {
            Ok(frame) => frame,
            Err(_) => {
                if auto_start
                    && safe_to_retry
                    && no_answer_retries < NO_ANSWER_RETRIES
                    && Instant::now() < retry_deadline
                {
                    no_answer_retries += 1;
                    drop(stream);
                    std::thread::sleep(Duration::from_millis(20));
                    continue;
                }
                return Err(ClientError::NoAnswer);
            }
        };
        match protocol::decode_response(&frame) {
            Ok(Response::Stopping) if auto_start && Instant::now() < retry_deadline => {
                drop(stream);
                std::thread::sleep(Duration::from_millis(20));
                continue;
            }
            Ok(Response::OtherVersion { version }) => {
                return Err(ClientError::OtherVersion { version });
            }
            Ok(response) => return Ok(response),
            Err(_) => {
                if auto_start
                    && safe_to_retry
                    && no_answer_retries < NO_ANSWER_RETRIES
                    && Instant::now() < retry_deadline
                {
                    no_answer_retries += 1;
                    drop(stream);
                    std::thread::sleep(Duration::from_millis(20));
                    continue;
                }
                return Err(ClientError::NoAnswer);
            }
        }
    }
}

pub fn daemon_running(state_dir: &Path) -> bool {
    match ipc::connect(state_dir) {
        Ok(stream) => ipc::verify_peer(&stream).is_ok(),
        Err(_) => false,
    }
}

pub struct LockOutcome {
    pub grants_left: Option<u32>,
    pub wait_secs: Option<u64>,
    pub finishing: bool,
}

pub enum LockResult {
    NotRunning,
    Locked(LockOutcome),
}

fn exchange(
    stream: &mut interprocess::local_socket::Stream,
    body: &[u8],
) -> Result<Response, ClientError> {
    if ipc::write_frame(stream, body).is_err() {
        return Err(ClientError::NoAnswer);
    }
    let Ok(frame) = ipc::read_frame(stream, RESPONSE_TIMEOUT) else {
        return Err(ClientError::NoAnswer);
    };
    protocol::decode_response(&frame).map_err(ClientError::from)
}

fn connect_existing(state_dir: &Path) -> Result<interprocess::local_socket::Stream, ClientError> {
    let stream = ipc::connect(state_dir)?;
    ipc::verify_peer(&stream)?;
    Ok(stream)
}

fn daemon_lock_held(state_dir: &Path) -> io::Result<bool> {
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(state::lock_path(state_dir))
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    match file.try_lock() {
        Ok(()) => Ok(false),
        Err(std::fs::TryLockError::WouldBlock) => Ok(true),
        Err(std::fs::TryLockError::Error(error)) => Err(error),
    }
}

fn wait_daemon_lock_released(state_dir: &Path, timeout: Duration) -> io::Result<bool> {
    let deadline = Instant::now() + timeout;
    loop {
        if !daemon_lock_held(state_dir)? {
            return Ok(true);
        }
        if Instant::now() >= deadline {
            return Ok(false);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Sends the frozen Lock request to a running process without starting one, and waits until the
/// process has ended (or reported that it stays because failed password attempts are counted).
pub fn lock(state_dir: &Path) -> Result<LockResult, ClientError> {
    state::ensure_state_dir(state_dir)?;
    ipc::check_socket_path(state_dir)?;
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Ok(stream) = connect_existing(state_dir) {
            match send_lock(state_dir, stream) {
                Ok(result) => return Ok(result),
                Err(error) => {
                    if !daemon_lock_held(state_dir)? {
                        return Ok(LockResult::NotRunning);
                    }
                    if Instant::now() >= deadline {
                        return Err(error);
                    }
                    std::thread::sleep(Duration::from_millis(10));
                    continue;
                }
            }
        }
        if !daemon_lock_held(state_dir)? {
            return Ok(LockResult::NotRunning);
        }
        if Instant::now() >= deadline {
            return Err(ClientError::NoAnswer);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn send_lock(
    state_dir: &Path,
    mut stream: interprocess::local_socket::Stream,
) -> Result<LockResult, ClientError> {
    let request = protocol::encode_request(&Request::Lock)?;
    let (grants_left, wait_secs) = match exchange(&mut stream, &request)? {
        Response::Locked(count) => (Some(count), None),
        Response::Stopping => (None, None),
        Response::LockedWait {
            grants_left,
            wait_secs,
        } => (Some(grants_left), Some(wait_secs)),
        _ => return Err(ClientError::NoAnswer),
    };
    if wait_secs.is_some() {
        return Ok(LockResult::Locked(LockOutcome {
            grants_left,
            wait_secs,
            finishing: false,
        }));
    }
    let mut finishing = false;
    if grants_left.is_some() {
        match ipc::read_frame(&mut stream, Duration::from_secs(15)) {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::TimedOut => finishing = true,
            Err(_) => {}
        }
    }
    if !finishing {
        let timeout = if grants_left.is_some() {
            Duration::from_secs(2)
        } else {
            Duration::from_secs(15)
        };
        match wait_daemon_lock_released(state_dir, timeout) {
            Ok(true) => {}
            Ok(false) | Err(_) => finishing = true,
        }
    }
    Ok(LockResult::Locked(LockOutcome {
        grants_left,
        wait_secs: None,
        finishing,
    }))
}

#[cfg(target_os = "linux")]
fn connect_with_autostart(
    state_dir: &Path,
) -> Result<interprocess::local_socket::Stream, ClientError> {
    ipc::check_socket_path(state_dir)?;
    if let Ok(stream) = ipc::connect(state_dir) {
        ipc::verify_peer(&stream)?;
        return Ok(stream);
    }
    let exe = std::env::current_exe()?;
    let stream = start_daemon_with_runner(
        Path::new("/usr/bin/systemd-run"),
        &exe,
        state_dir,
        |state_dir| match ipc::connect(state_dir) {
            Ok(stream) => {
                ipc::verify_peer(&stream)?;
                Ok(Some(stream))
            }
            Err(_) => Ok(None),
        },
    )?;
    Ok(stream)
}

#[cfg(not(target_os = "linux"))]
fn connect_with_autostart(
    state_dir: &Path,
) -> Result<interprocess::local_socket::Stream, ClientError> {
    ipc::check_socket_path(state_dir)?;
    let deadline = Instant::now() + START_TIMEOUT;
    let mut next_spawn = Instant::now();
    loop {
        if let Ok(stream) = ipc::connect(state_dir) {
            ipc::verify_peer(&stream)?;
            return Ok(stream);
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(ClientError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "the background process did not start",
            )));
        }
        if now >= next_spawn {
            let _ = spawn_daemon(state_dir);
            next_spawn = now + Duration::from_millis(100);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(windows)]
pub fn spawn_daemon(state_dir: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;

    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ACCESS_DENIED};
    use windows_sys::Win32::System::Threading::{
        CREATE_BREAKAWAY_FROM_JOB, CREATE_NEW_PROCESS_GROUP, CreateProcessW, DETACHED_PROCESS,
        PROCESS_INFORMATION, STARTUPINFOW,
    };

    let exe = std::env::current_exe()?;
    let exe_wide: Vec<u16> = exe.as_os_str().encode_wide().chain(Some(0)).collect();
    let cwd_wide: Vec<u16> = state_dir.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut command_line: Vec<u16> = Vec::new();
    command_line.push(b'"' as u16);
    command_line.extend(exe.as_os_str().encode_wide());
    command_line.push(b'"' as u16);
    command_line.extend(" daemon".encode_utf16());
    command_line.push(0);

    let mut create = |flags: u32| -> io::Result<()> {
        let startup = STARTUPINFOW {
            cb: u32::try_from(std::mem::size_of::<STARTUPINFOW>()).unwrap_or(u32::MAX),
            ..Default::default()
        };
        let mut process = PROCESS_INFORMATION::default();
        // SAFETY: All pointers are valid for the duration of the call; bInheritHandles is FALSE
        // so no handles (including the caller's stdout/stderr pipes) leak into the daemon.
        let created = unsafe {
            CreateProcessW(
                exe_wide.as_ptr(),
                command_line.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                flags,
                std::ptr::null(),
                cwd_wide.as_ptr(),
                &startup,
                &mut process,
            )
        };
        if created == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: CreateProcessW succeeded and returned owned handles.
        unsafe {
            CloseHandle(process.hThread);
            CloseHandle(process.hProcess);
        }
        Ok(())
    };

    let base_flags = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP;
    match create(base_flags | CREATE_BREAKAWAY_FROM_JOB) {
        Ok(()) => Ok(()),
        Err(error) if error.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) => {
            create(base_flags)
        }
        Err(error) => Err(error),
    }
}

#[cfg(unix)]
fn configure_detached(command: &mut std::process::Command, state_dir: &Path) {
    use std::process::Stdio;

    command
        .current_dir(state_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    {
        use std::os::unix::process::CommandExt;
        let inherited: Vec<libc::c_int> = std::fs::read_dir("/dev/fd")
            .map(|entries| {
                entries
                    .filter_map(|entry| entry.ok())
                    .filter_map(|entry| entry.file_name().to_str()?.parse::<libc::c_int>().ok())
                    .filter(|&fd| fd >= 3)
                    .collect()
            })
            .unwrap_or_default();
        // SAFETY: setsid and fcntl are async-signal-safe and run between fork and exec.
        unsafe {
            command.pre_exec(move || {
                if libc::setsid() == -1 {
                    return Err(io::Error::last_os_error());
                }
                // Set close-on-exec rather than closing: the standard library uses its own pipe
                // there.
                for fd in &inherited {
                    // SAFETY: fcntl only reads and sets fd flags; stale numbers fail and are ignored.
                    let flags = libc::fcntl(*fd, libc::F_GETFD);
                    if flags >= 0 {
                        libc::fcntl(*fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
                    }
                }
                Ok(())
            });
        }
    }
}

#[cfg(unix)]
fn spawn_direct_daemon(exe: &Path, state_dir: &Path) -> io::Result<std::process::Child> {
    let mut command = std::process::Command::new(exe);
    command.arg("daemon");
    configure_detached(&mut command, state_dir);
    command.spawn()
}

#[cfg(unix)]
pub fn spawn_daemon(state_dir: &Path) -> io::Result<()> {
    let exe = std::env::current_exe()?;
    let _child = spawn_direct_daemon(&exe, state_dir)?;
    Ok(())
}

#[cfg(target_os = "linux")]
enum RunnerState {
    Running,
    Success,
    Failed,
}

#[cfg(target_os = "linux")]
fn runner_state(child: &mut std::process::Child) -> io::Result<RunnerState> {
    match child.try_wait()? {
        None => Ok(RunnerState::Running),
        Some(status) if status.success() => Ok(RunnerState::Success),
        Some(_) => Ok(RunnerState::Failed),
    }
}

#[cfg(target_os = "linux")]
fn start_daemon_with_runner<T, F>(
    runner: &Path,
    exe: &Path,
    state_dir: &Path,
    mut try_answer: F,
) -> io::Result<T>
where
    F: FnMut(&Path) -> io::Result<Option<T>>,
{
    let deadline = Instant::now() + START_TIMEOUT;
    let mut use_runner = true;
    let mut runner_child: Option<std::process::Child> = None;
    let mut next_spawn = Instant::now();
    loop {
        if let Some(answer) = try_answer(state_dir)? {
            if let Some(mut child) = runner_child.take() {
                let _ = std::thread::spawn(move || {
                    let _ = child.wait();
                });
            }
            return Ok(answer);
        }
        let now = Instant::now();
        if now >= deadline {
            if let Some(mut child) = runner_child.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the background process did not start",
            ));
        }
        if let Some(child) = runner_child.as_mut() {
            match runner_state(child)? {
                RunnerState::Running => {}
                RunnerState::Success => {
                    // The runner can exit successfully even when its daemon exited at once
                    // because an older process still held the lock or the pipe.
                    if let Some(mut child) = runner_child.take() {
                        let _ = child.wait();
                    }
                    next_spawn = Instant::now() + Duration::from_millis(500);
                }
                RunnerState::Failed => {
                    if let Some(mut child) = runner_child.take() {
                        let _ = child.wait();
                    }
                    use_runner = false;
                    next_spawn = Instant::now();
                }
            }
        }
        if Instant::now() >= next_spawn && runner_child.is_none() {
            if use_runner {
                let mut command = std::process::Command::new(runner);
                command
                    .arg("--user")
                    .arg("--scope")
                    .arg("--quiet")
                    .arg("--collect")
                    .arg(exe)
                    .arg("daemon");
                configure_detached(&mut command, state_dir);
                match command.spawn() {
                    Ok(child) => {
                        runner_child = Some(child);
                        next_spawn = Instant::now() + Duration::from_millis(500);
                    }
                    Err(_) => {
                        use_runner = false;
                        next_spawn = Instant::now();
                    }
                }
            }
            if !use_runner && runner_child.is_none() {
                let _ = spawn_direct_daemon(exe, state_dir)?;
                next_spawn = Instant::now() + Duration::from_millis(100);
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn write_script(path: &Path, body: &str) {
        fs::write(path, format!("#!/bin/sh\n{body}\n")).unwrap();
        let mut permissions = fs::metadata(path).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(path, permissions).unwrap();
    }

    fn setup() -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        fs::create_dir(&state).unwrap();
        let marker = dir.path().join("started");
        let daemon = dir.path().join("fake-daemon");
        write_script(
            &daemon,
            &format!("printf started > \"{}\"", marker.display()),
        );
        (dir, state, daemon)
    }

    fn wait_marker(marker: &std::path::Path) -> io::Result<Option<()>> {
        if marker.exists() {
            Ok(Some(()))
        } else {
            Ok(None)
        }
    }

    #[test]
    fn missing_systemd_run_falls_back_to_direct_daemon() {
        let (dir, state, daemon) = setup();
        let marker = dir.path().join("started");
        let missing = dir.path().join("no-such-systemd-run");
        let result: io::Result<()> =
            start_daemon_with_runner(&missing, &daemon, &state, |_| wait_marker(&marker));
        assert!(result.is_ok(), "{:?}", result.err());
        assert!(marker.exists(), "direct fallback daemon did not start");
    }

    #[test]
    fn failing_systemd_run_falls_back_to_direct_daemon() {
        let (dir, state, daemon) = setup();
        let marker = dir.path().join("started");
        let failing = dir.path().join("failing-systemd-run");
        write_script(&failing, "exit 7");
        let result: io::Result<()> =
            start_daemon_with_runner(&failing, &daemon, &state, |_| wait_marker(&marker));
        assert!(result.is_ok(), "{:?}", result.err());
        assert!(marker.exists(), "direct fallback daemon did not start");
    }

    #[test]
    fn successful_runner_exit_does_not_fall_back() {
        let (dir, state, daemon) = setup();
        let marker = dir.path().join("started");
        let successful = dir.path().join("successful-systemd-run");
        write_script(&successful, "exit 0");
        let mut calls = 0;
        let result: io::Result<()> = start_daemon_with_runner(&successful, &daemon, &state, |_| {
            calls += 1;
            if calls >= 5 { Ok(Some(())) } else { Ok(None) }
        });
        assert!(result.is_ok(), "{:?}", result.err());
        assert!(
            !marker.exists(),
            "a normal runner exit triggered the direct fallback"
        );
    }
}
