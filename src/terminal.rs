use std::fmt;
use std::io;

use zeroize::Zeroizing;

#[derive(Debug)]
pub enum TerminalError {
    NoTerminal,
    Interrupted,
    Io(io::Error),
}

impl fmt::Display for TerminalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoTerminal => f.write_str(
                "no terminal available for password input; run this command in an interactive terminal",
            ),
            Self::Interrupted => f.write_str("interrupted"),
            Self::Io(e) => write!(f, "terminal error: {e}"),
        }
    }
}

impl std::error::Error for TerminalError {}

impl From<io::Error> for TerminalError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

#[cfg(windows)]
fn read_console(prompt: &str, hidden: bool) -> Result<Zeroizing<String>, TerminalError> {
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicBool, Ordering};

    use windows_sys::Win32::Foundation::{
        CloseHandle, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Console::{
        ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT, ENABLE_PROCESSED_INPUT, GetConsoleMode,
        GetConsoleWindow, ReadConsoleW, SetConsoleMode, WriteConsoleW,
    };
    use zeroize::Zeroize as _;

    static SKIP_LF: AtomicBool = AtomicBool::new(false);

    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: handle came from CreateFileW and is closed once here.
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    struct ModeGuard {
        handle: HANDLE,
        original: u32,
    }
    impl Drop for ModeGuard {
        fn drop(&mut self) {
            // SAFETY: handle is open and original is the value returned by GetConsoleMode.
            unsafe {
                SetConsoleMode(self.handle, self.original);
            }
        }
    }

    fn utf16(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    fn write_console(handle: HANDLE, text: &str) -> io::Result<()> {
        let wide = utf16(text);
        let mut written = 0u32;
        // SAFETY: wide is valid for the call and written is a valid output pointer.
        let ok = unsafe {
            WriteConsoleW(
                handle,
                wide.as_ptr(),
                wide.len() as u32,
                &mut written,
                std::ptr::null(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    // A hidden console (for example CREATE_NO_WINDOW) has CONIN$ but no user can type into it.
    // SAFETY: GetConsoleWindow has no preconditions.
    if unsafe { GetConsoleWindow() }.is_null() {
        return Err(TerminalError::NoTerminal);
    }

    let conin_name = utf16("CONIN$\0");
    let conout_name = utf16("CONOUT$\0");
    // SAFETY: name pointers are NUL-terminated and all other arguments are valid.
    let input = unsafe {
        CreateFileW(
            conin_name.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    if input == INVALID_HANDLE_VALUE || input.is_null() {
        return Err(TerminalError::NoTerminal);
    }
    let input = HandleGuard(input);
    // SAFETY: name pointer is NUL-terminated and all other arguments are valid.
    let output = unsafe {
        CreateFileW(
            conout_name.as_ptr(),
            GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    if output == INVALID_HANDLE_VALUE || output.is_null() {
        return Err(TerminalError::NoTerminal);
    }
    let output = HandleGuard(output);

    let mut original_mode = 0u32;
    // SAFETY: input.0 is an open console handle and original_mode is a valid output pointer.
    if unsafe { GetConsoleMode(input.0, &mut original_mode) } == 0 {
        return Err(TerminalError::Io(io::Error::last_os_error()));
    }
    let _mode_guard = ModeGuard {
        handle: input.0,
        original: original_mode,
    };
    // Read character by character so Ctrl-C always arrives as a character even in a ConPTY,
    // and echo edits ourselves when the console does not do line editing.
    let wanted_mode =
        original_mode & !(ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT);
    // SAFETY: input.0 is an open console handle.
    if unsafe { SetConsoleMode(input.0, wanted_mode) } == 0 {
        return Err(TerminalError::Io(io::Error::last_os_error()));
    }

    write_console(output.0, prompt)?;
    let mut password_units: Vec<u16> = Vec::new();
    let mut buffer = [0u16; 512];
    'read: loop {
        let mut read = 0u32;
        // SAFETY: buffer is writable and read is a valid output pointer.
        let ok = unsafe {
            ReadConsoleW(
                input.0,
                buffer.as_mut_ptr().cast::<c_void>(),
                buffer.len() as u32,
                &mut read,
                std::ptr::null(),
            )
        };
        if ok == 0 {
            let err = io::Error::last_os_error();
            buffer.zeroize();
            password_units.zeroize();
            return Err(TerminalError::Io(err));
        }
        for &unit in &buffer[..read as usize] {
            if unit == 3 {
                buffer.zeroize();
                password_units.zeroize();
                return Err(TerminalError::Interrupted);
            }
            if SKIP_LF.swap(false, Ordering::SeqCst) && unit == b'\n' as u16 {
                continue;
            }
            if unit == b'\r' as u16 || unit == b'\n' as u16 {
                if unit == b'\r' as u16 {
                    SKIP_LF.store(true, Ordering::SeqCst);
                }
                let _ = write_console(output.0, "\r\n");
                break 'read;
            }
            if unit == 8 {
                if password_units.pop().is_some() && !hidden {
                    let _ = write_console(output.0, "\x08 \x08");
                }
                continue;
            }
            password_units.push(unit);
            if !hidden && let Some(ch) = char::from_u32(u32::from(unit)) {
                let mut echo = String::new();
                echo.push(ch);
                let _ = write_console(output.0, &echo);
            }
            if password_units.len() > 16 * 1024 {
                buffer.zeroize();
                password_units.zeroize();
                return Err(TerminalError::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "input too long",
                )));
            }
        }
        buffer.zeroize();
    }
    buffer.zeroize();
    let password = String::from_utf16(&password_units).map_err(|_| {
        TerminalError::Io(io::Error::new(io::ErrorKind::InvalidData, "invalid input"))
    });
    password_units.zeroize();
    Ok(Zeroizing::new(password?))
}

#[cfg(windows)]
pub fn read_password(prompt: &str) -> Result<Zeroizing<String>, TerminalError> {
    read_console(prompt, true)
}

#[cfg(windows)]
pub fn read_line(prompt: &str) -> Result<Zeroizing<String>, TerminalError> {
    read_console(prompt, false)
}

#[cfg(unix)]
fn read_tty(prompt: &str, hidden: bool) -> Result<Zeroizing<String>, TerminalError> {
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;

    use zeroize::Zeroize as _;

    struct TermiosGuard {
        fd: i32,
        original: libc::termios,
    }
    impl Drop for TermiosGuard {
        fn drop(&mut self) {
            // SAFETY: fd is open for the lifetime of the guard and original is valid.
            unsafe {
                libc::tcsetattr(self.fd, libc::TCSANOW, &self.original);
            }
        }
    }

    let mut tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|_| TerminalError::NoTerminal)?;
    let fd = tty.as_raw_fd();
    let mut original = std::mem::MaybeUninit::<libc::termios>::uninit();
    // SAFETY: fd is open and original is a valid output pointer for tcgetattr.
    if unsafe { libc::tcgetattr(fd, original.as_mut_ptr()) } != 0 {
        return Err(TerminalError::Io(io::Error::last_os_error()));
    }
    // SAFETY: tcgetattr returned 0, so original is initialized.
    let original = unsafe { original.assume_init() };
    let guard = TermiosGuard { fd, original };
    if hidden {
        let mut hidden_mode = original;
        hidden_mode.c_lflag &= !(libc::ECHO | libc::ECHONL);
        // SAFETY: fd is open and hidden_mode is valid.
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &hidden_mode) } != 0 {
            return Err(TerminalError::Io(io::Error::last_os_error()));
        }
    }

    tty.write_all(prompt.as_bytes())?;
    tty.flush()?;
    let mut raw = Zeroizing::new(Vec::new());
    let mut chunk = [0u8; 256];
    loop {
        match tty.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if chunk[..n].contains(&3) {
                    chunk.zeroize();
                    return Err(TerminalError::Interrupted);
                }
                if let Some(pos) = chunk[..n].iter().position(|&b| b == b'\n') {
                    raw.extend_from_slice(&chunk[..pos]);
                    break;
                }
                raw.extend_from_slice(&chunk[..n]);
                if raw.len() > 16 * 1024 {
                    let _ = tty.write_all(b"\n");
                    return Err(TerminalError::Io(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "input too long",
                    )));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(TerminalError::Io(e)),
        }
    }
    if hidden {
        let _ = tty.write_all(b"\n");
    }
    drop(guard);

    if raw.last() == Some(&b'\r') {
        raw.pop();
    }
    let password = std::str::from_utf8(&raw).map(str::to_owned).map_err(|_| {
        TerminalError::Io(io::Error::new(io::ErrorKind::InvalidData, "invalid input"))
    });
    chunk.zeroize();
    Ok(Zeroizing::new(password?))
}

#[cfg(unix)]
pub fn read_password(prompt: &str) -> Result<Zeroizing<String>, TerminalError> {
    read_tty(prompt, true)
}

#[cfg(unix)]
pub fn read_line(prompt: &str) -> Result<Zeroizing<String>, TerminalError> {
    read_tty(prompt, false)
}
