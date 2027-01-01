use std::io::{self, Read, Write};
use std::path::Path;
use std::time::{Duration, Instant};

#[cfg(windows)]
use interprocess::local_socket::traits::Stream as _;
#[cfg(unix)]
use interprocess::local_socket::traits::{Stream as _, StreamCommon};
#[cfg(unix)]
use interprocess::local_socket::{ConnectOptions, Listener, ListenerOptions, Stream};
#[cfg(windows)]
use interprocess::local_socket::{Listener, ListenerOptions, Stream};
#[cfg(windows)]
use interprocess::os::windows::security_descriptor::SecurityDescriptor;
use sha2::{Digest, Sha256};
#[cfg(windows)]
use widestring::U16CString;
use zeroize::Zeroizing;

use crate::protocol::{MAX_MESSAGE, ProtocolError};

pub const SOCKET_FILE: &str = "daemon.sock";
const WRITE_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug)]
pub struct WriteError {
    maybe_sent: bool,
}

impl WriteError {
    pub fn maybe_sent(&self) -> bool {
        self.maybe_sent
    }

    fn not_sent() -> Self {
        Self { maybe_sent: false }
    }

    fn after_send() -> Self {
        Self { maybe_sent: true }
    }
}

pub fn endpoint_name(state_dir: &Path) -> String {
    let digest = Sha256::digest(state_dir.as_os_str().as_encoded_bytes());
    let mut out = String::from("akc-");
    for byte in &digest[..16] {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(windows)]
fn listener_security_descriptor() -> io::Result<SecurityDescriptor> {
    let sid = current_user_sid_string()?;
    // Set the owner explicitly so an elevated ("run as administrator") daemon still creates a pipe
    // owned by the user's SID rather than by the Administrators group.
    let sddl = format!("O:{sid}D:P(A;;GA;;;{sid})");
    let wide = U16CString::from_str(&sddl)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid SID string"))?;
    SecurityDescriptor::deserialize(&wide)
}

#[cfg(windows)]
struct HandleGuard(::windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the handle is owned by this guard and was opened successfully.
            unsafe {
                ::windows_sys::Win32::Foundation::CloseHandle(self.0);
            }
        }
    }
}

#[cfg(windows)]
struct LocalGuard(*mut std::ffi::c_void);

#[cfg(windows)]
impl Drop for LocalGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the pointer came from a LocalAlloc-allocating Windows API.
            unsafe {
                ::windows_sys::Win32::Foundation::LocalFree(self.0);
            }
        }
    }
}

#[cfg(windows)]
fn sid_ptr_to_string(sid: ::windows_sys::Win32::Security::PSID) -> io::Result<String> {
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;

    let mut sid_string: *mut u16 = std::ptr::null_mut();
    // SAFETY: sid is a valid SID pointer supplied by a Windows API and output pointer is valid.
    if unsafe { ConvertSidToStringSidW(sid, &mut sid_string) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let guard = LocalGuard(sid_string.cast());
    let ptr = guard.0.cast::<u16>();
    let mut len = 0usize;
    // SAFETY: the returned string is NUL-terminated by ConvertSidToStringSidW.
    while unsafe { *ptr.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: ptr .. ptr+len is the NUL-terminated UTF-16 string just measured.
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    String::from_utf16(slice)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid SID string"))
}

#[cfg(windows)]
fn current_user_sid_string() -> io::Result<String> {
    use std::ffi::c_void;

    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = HandleGuard(token);

        let mut needed = 0u32;
        GetTokenInformation(token.0, TokenUser, std::ptr::null_mut(), 0, &mut needed);
        if needed == 0 {
            return Err(io::Error::last_os_error());
        }
        let words = (needed as usize).div_ceil(std::mem::size_of::<u64>());
        let mut buffer = vec![0u64; words];
        if GetTokenInformation(
            token.0,
            TokenUser,
            buffer.as_mut_ptr().cast::<c_void>(),
            needed,
            &mut needed,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let token_user = &*buffer.as_ptr().cast::<TOKEN_USER>();
        sid_ptr_to_string(token_user.User.Sid)
    }
}

#[cfg(windows)]
pub(crate) fn sid_allowed(current_sid: &str, server_sid: &str) -> bool {
    !current_sid.is_empty() && current_sid.eq_ignore_ascii_case(server_sid)
}

#[cfg(unix)]
pub(crate) fn uid_allowed(current_uid: u32, peer_uid: Option<u32>) -> bool {
    peer_uid == Some(current_uid)
}

#[cfg(unix)]
fn current_uid() -> u32 {
    // SAFETY: geteuid has no preconditions and does not touch memory.
    unsafe { libc::geteuid() }
}

#[cfg(windows)]
pub fn check_socket_path(_state_dir: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(windows)]
pub fn bind(state_dir: &Path) -> io::Result<Listener> {
    use interprocess::local_socket::{GenericNamespaced, ToNsName};
    use interprocess::os::windows::local_socket::ListenerOptionsExt;

    let name = endpoint_name(state_dir)
        .to_ns_name::<GenericNamespaced>()?
        .into_owned();
    let sd = listener_security_descriptor()?;
    ListenerOptions::new()
        .name(name)
        .reclaim_name(false)
        .security_descriptor(sd)
        .create_sync()
}

#[cfg(unix)]
pub fn check_socket_path(state_dir: &Path) -> io::Result<()> {
    // sun_path is 104 bytes on macOS and 108 on Linux, including the terminating NUL.
    const LIMIT: usize = if cfg!(target_os = "macos") { 104 } else { 108 };
    let path = state_dir.join(SOCKET_FILE);
    if path.as_os_str().as_encoded_bytes().len() >= LIMIT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "the state folder path is too long for the background process socket (limit is {LIMIT} bytes); use a shorter path or set AKC_STATE_DIR"
            ),
        ));
    }
    Ok(())
}

#[cfg(unix)]
pub fn bind(state_dir: &Path) -> io::Result<Listener> {
    use interprocess::local_socket::{GenericFilePath, ToFsName};

    check_socket_path(state_dir)?;

    struct UmaskGuard(libc::mode_t);
    impl Drop for UmaskGuard {
        fn drop(&mut self) {
            // SAFETY: umask only changes process metadata; restoring the previous value is safe.
            unsafe {
                libc::umask(self.0);
            }
        }
    }

    let path = state_dir.join(SOCKET_FILE);
    let name = path.to_fs_name::<GenericFilePath>()?.into_owned();
    // SAFETY: umask only changes process metadata; the daemon calls bind before starting threads.
    let previous = unsafe { libc::umask(0o177) };
    let _guard = UmaskGuard(previous);
    ListenerOptions::new()
        .name(name)
        .reclaim_name(false)
        .create_sync()
}

#[cfg(windows)]
pub fn connect(state_dir: &Path) -> io::Result<Stream> {
    use std::os::windows::io::{FromRawHandle, OwnedHandle};

    use interprocess::os::windows::named_pipe::local_socket::Stream as NamedPipeStream;
    use windows_sys::Win32::Foundation::{
        ERROR_PIPE_BUSY, GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_OVERLAPPED, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
        SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
    };

    let path = format!(r"\\.\pipe\{}", endpoint_name(state_dir));
    let path: Vec<u16> = path.as_str().encode_utf16().chain(Some(0)).collect();
    let deadline = Instant::now() + Duration::from_millis(250);
    loop {
        // SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION makes the server impersonate at most at
        // identification level while opening the pipe.
        let handle = unsafe {
            CreateFileW(
                path.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                std::ptr::null_mut(),
            )
        };
        if handle != INVALID_HANDLE_VALUE && !handle.is_null() {
            // SAFETY: CreateFileW succeeded and returned an owned handle.
            let owned = unsafe { OwnedHandle::from_raw_handle(handle) };
            let pipe = NamedPipeStream::try_from(owned)
                .map_err(|_| io::Error::other("invalid named pipe handle"))?;
            return Ok(Stream::from(pipe));
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) {
            if Instant::now() >= deadline {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "named pipe busy"));
            }
            std::thread::sleep(Duration::from_millis(10));
            continue;
        }
        return Err(error);
    }
}

#[cfg(unix)]
pub fn connect(state_dir: &Path) -> io::Result<Stream> {
    use interprocess::local_socket::{GenericFilePath, ToFsName};

    check_socket_path(state_dir)?;
    let path = state_dir.join(SOCKET_FILE);
    let name = path.to_fs_name::<GenericFilePath>()?.into_owned();
    ConnectOptions::new().name(name).connect_sync()
}

/// Returns the SID string of the process that owns the named pipe object behind `stream`.
#[cfg(windows)]
fn pipe_owner_sid(stream: &Stream) -> io::Result<String> {
    use std::os::windows::io::AsRawHandle;

    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID};

    let handle = match stream {
        Stream::NamedPipe(pipe) => pipe.inner().as_raw_handle(),
    };
    let mut owner_sid: PSID = std::ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: handle is a live pipe handle; outputs are valid pointers, and the returned
    // descriptor is freed by the guard below.
    let status = unsafe {
        GetSecurityInfo(
            handle.cast(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner_sid,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    let _descriptor = LocalGuard(descriptor);
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    if owner_sid.is_null() {
        return Err(io::Error::other("named pipe has no owner SID"));
    }
    sid_ptr_to_string(owner_sid)
}

/// Verifies the daemon's identity before the client sends a request.
///
/// Linux checks the socket peer's effective uid. Windows checks the named pipe object's owner SID:
/// the owner is fixed by the kernel when the pipe is created, so unlike a server PID lookup it is
/// not threatened by PID reuse or the server process exiting.
pub fn verify_peer(stream: &Stream) -> io::Result<()> {
    #[cfg(unix)]
    {
        let creds = stream.peer_creds()?;
        if uid_allowed(current_uid(), creds.euid()) {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "background process socket owner does not match the current user",
            ))
        }
    }
    #[cfg(windows)]
    {
        let current = current_user_sid_string()?;
        let server = pipe_owner_sid(stream)?;
        if sid_allowed(&current, &server) {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "background process pipe is not owned by the current user",
            ))
        }
    }
}

pub fn peer_allowed(stream: &Stream) -> bool {
    #[cfg(unix)]
    {
        verify_peer(stream).is_ok()
    }
    #[cfg(windows)]
    {
        // The server-side pipe DACL restricts access to the current user's SID.
        let _ = stream;
        true
    }
}

#[cfg(unix)]
pub fn peer_alive(stream: &Stream) -> bool {
    use std::os::fd::{AsFd, AsRawFd};

    let fd = match stream {
        Stream::UdSocket(socket) => socket.as_fd().as_raw_fd(),
    };
    let mut byte = 0u8;
    // SAFETY: fd is a live socket and byte is a valid one-byte output buffer.
    let result = unsafe {
        libc::recv(
            fd,
            (&mut byte as *mut u8).cast(),
            1,
            libc::MSG_PEEK | libc::MSG_DONTWAIT,
        )
    };
    if result == 0 {
        false
    } else if result < 0 {
        let error = io::Error::last_os_error();
        error.kind() == io::ErrorKind::WouldBlock || error.kind() == io::ErrorKind::Interrupted
    } else {
        true
    }
}

#[cfg(windows)]
pub fn peer_alive(stream: &Stream) -> bool {
    peek_available(stream).is_ok()
}

pub fn write_frame(stream: &mut Stream, payload: &[u8]) -> Result<(), WriteError> {
    if payload.len() > MAX_MESSAGE {
        return Err(WriteError::not_sent());
    }
    let mut frame = Zeroizing::new(Vec::with_capacity(4 + payload.len()));
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(payload);

    #[cfg(windows)]
    if let Err(error) = stream.set_nonblocking(true) {
        let _ = error;
        return Err(WriteError::not_sent());
    }
    if write_all_until(stream, &frame, Instant::now() + WRITE_TIMEOUT).is_err() {
        #[cfg(windows)]
        let _ = stream.set_nonblocking(false);
        return Err(WriteError::not_sent());
    }
    #[cfg(windows)]
    if let Err(error) = stream.set_nonblocking(false) {
        let _ = error;
        return Err(WriteError::after_send());
    }
    if let Err(error) = stream.flush() {
        let _ = error;
        return Err(WriteError::after_send());
    }
    Ok(())
}

fn write_all_until(stream: &mut Stream, frame: &[u8], deadline: Instant) -> io::Result<()> {
    let mut written = 0usize;
    while written < frame.len() {
        let now = Instant::now();
        if now >= deadline {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "write timed out"));
        }
        #[cfg(unix)]
        {
            let remaining = (deadline - now).max(Duration::from_millis(1));
            let timeout = stream.set_send_timeout(Some(remaining));
            #[cfg(target_os = "macos")]
            // macOS returns EINVAL from setsockopt once the peer has closed.
            let timeout = match timeout {
                Err(e) if e.raw_os_error() == Some(libc::EINVAL) => {
                    Err(io::Error::from(io::ErrorKind::BrokenPipe))
                }
                other => other,
            };
            timeout?;
        }
        #[cfg(windows)]
        let end = (written + 512).min(frame.len());
        #[cfg(not(windows))]
        let end = frame.len();
        match stream.write(&frame[written..end]) {
            Ok(0) => {
                #[cfg(windows)]
                {
                    if Instant::now() >= deadline {
                        return Err(io::Error::new(io::ErrorKind::TimedOut, "write timed out"));
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
                #[cfg(not(windows))]
                {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write returned zero",
                    ));
                }
            }
            Ok(n) => written += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                #[cfg(windows)]
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

pub fn read_frame(stream: &mut Stream, timeout: Duration) -> io::Result<Zeroizing<Vec<u8>>> {
    let deadline = Instant::now() + timeout;
    let mut len_bytes = [0u8; 4];
    read_exact_until(stream, &mut len_bytes, deadline)?;
    let len = u32::from_be_bytes(len_bytes) as usize;
    if len == 0 || len > MAX_MESSAGE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            ProtocolError::TooLarge,
        ));
    }
    let mut body = Zeroizing::new(vec![0u8; len]);
    read_exact_until(stream, &mut body[..], deadline)?;
    Ok(body)
}

fn read_exact_until(stream: &mut Stream, mut buf: &mut [u8], deadline: Instant) -> io::Result<()> {
    if buf.is_empty() {
        return Ok(());
    }
    #[cfg(windows)]
    {
        while !buf.is_empty() {
            if Instant::now() >= deadline {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "idle connection"));
            }
            let available = peek_available(stream)?;
            if available == 0 {
                std::thread::sleep(Duration::from_millis(1));
                continue;
            }
            let want = available.min(buf.len() as u32) as usize;
            let read = stream.read(&mut buf[..want])?;
            if read == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "connection closed",
                ));
            }
            buf = &mut buf[read..];
        }
        Ok(())
    }
    #[cfg(unix)]
    {
        while !buf.is_empty() {
            let now = Instant::now();
            if now >= deadline {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "idle connection"));
            }
            let remaining = (deadline - now).max(Duration::from_millis(1));
            let timeout = stream.set_recv_timeout(Some(remaining));
            #[cfg(target_os = "macos")]
            // macOS returns EINVAL from setsockopt once the peer has closed, even when its
            // answer is still waiting. The read then returns those bytes or end of file and
            // cannot block.
            let timeout = match timeout {
                Err(e) if e.raw_os_error() == Some(libc::EINVAL) => Ok(()),
                other => other,
            };
            timeout?;
            match stream.read(buf) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "connection closed",
                    ));
                }
                Ok(n) => buf = &mut buf[n..],
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut =>
                {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "idle connection"));
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

#[cfg(windows)]
fn peek_available(stream: &Stream) -> io::Result<u32> {
    use std::os::windows::io::AsRawHandle;

    use windows_sys::Win32::System::Pipes::PeekNamedPipe;

    let handle = match stream {
        Stream::NamedPipe(pipe) => pipe.inner().as_raw_handle(),
    };
    let mut available = 0u32;
    // SAFETY: handle is a live named pipe handle; output pointers are valid for the call.
    let ok = unsafe {
        PeekNamedPipe(
            handle.cast(),
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            &mut available,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(available)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_names_are_stable_and_directory_specific() {
        let a = endpoint_name(Path::new("/tmp/akc-a"));
        let b = endpoint_name(Path::new("/tmp/akc-b"));
        assert_eq!(a, endpoint_name(Path::new("/tmp/akc-a")));
        assert_ne!(a, b);
        assert!(a.starts_with("akc-"));
        assert!(a.len() <= 80);
    }

    #[cfg(unix)]
    #[test]
    fn peer_uid_decision_rejects_other_and_missing_uid() {
        assert!(uid_allowed(1000, Some(1000)));
        assert!(!uid_allowed(1000, Some(1001)));
        assert!(!uid_allowed(0, Some(1000)));
        assert!(!uid_allowed(1000, None));
    }

    #[cfg(unix)]
    #[test]
    fn too_long_state_folder_path_is_named() {
        let long = Path::new("/tmp").join("x".repeat(200));
        let error = check_socket_path(&long).unwrap_err();
        assert!(
            error.to_string().contains("state folder path is too long"),
            "{error}"
        );
        assert!(check_socket_path(Path::new("/tmp/akc")).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn frame_waiting_after_peer_closed_is_still_read() {
        use interprocess::local_socket::traits::Listener as _;
        use interprocess::local_socket::{GenericFilePath, ToFsName};

        let dir = tempfile::tempdir().unwrap();
        let name = dir.path().join(SOCKET_FILE);
        let name = name.to_fs_name::<GenericFilePath>().unwrap().into_owned();
        let listener = ListenerOptions::new()
            .name(name)
            .reclaim_name(false)
            .create_sync()
            .unwrap();
        let server = std::thread::spawn(move || {
            let mut stream = listener.accept().unwrap();
            write_frame(&mut stream, b"answer").unwrap();
            drop(stream);
        });
        let mut client = connect(dir.path()).unwrap();
        server.join().unwrap();
        std::thread::sleep(Duration::from_millis(100));
        let frame = read_frame(&mut client, Duration::from_secs(5)).unwrap();
        assert_eq!(&frame[..], b"answer");
        let started = Instant::now();
        let error = read_frame(&mut client, Duration::from_secs(5)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[cfg(windows)]
    #[test]
    fn peer_sid_decision_rejects_other_and_missing_sid() {
        let current = "S-1-5-21-111-222-333-1000";
        assert!(sid_allowed(current, current));
        assert!(!sid_allowed(current, "S-1-5-21-111-222-333-1001"));
        assert!(!sid_allowed(current, ""));
        assert!(!sid_allowed("", ""));
    }

    #[cfg(windows)]
    #[test]
    fn listener_pipe_owner_is_current_user_and_verify_peer_accepts() {
        use interprocess::local_socket::traits::Listener as _;

        let dir = tempfile::tempdir().unwrap();
        let listener = bind(dir.path()).unwrap();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let acceptor = std::thread::spawn(move || {
            let stream = listener.accept().expect("accept pipe connection");
            ready_tx.send(stream).unwrap();
            let _ = done_rx.recv();
        });
        let client = connect(dir.path()).unwrap();
        let server = ready_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("server did not accept");

        assert_eq!(
            pipe_owner_sid(&client).unwrap(),
            current_user_sid_string().unwrap()
        );
        verify_peer(&client).unwrap();

        drop(client);
        drop(server);
        let _ = done_tx.send(());
        acceptor.join().unwrap();
    }
}
