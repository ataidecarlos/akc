use std::io::{self, IsTerminal, Write};
use std::sync::atomic::{AtomicBool, Ordering};

const ENTER_ALT: &[u8] = b"\x1b[?1049h";
const LEAVE_ALT: &[u8] = b"\x1b[?1049l";

static ALT_ACTIVE: AtomicBool = AtomicBool::new(false);
static FALLBACK_NOTED: AtomicBool = AtomicBool::new(false);

pub struct AltScreen {
    active: bool,
    fallback_terminal: bool,
    #[cfg(unix)]
    previous_sigint: Option<libc::sighandler_t>,
    #[cfg(windows)]
    vt: Option<VtGuard>,
}

impl AltScreen {
    pub fn enter() -> Self {
        if !io::stdout().is_terminal() {
            return Self::fallback(false);
        }
        #[cfg(windows)]
        let vt = match VtGuard::enable() {
            Ok(vt) => vt,
            Err(_) => return Self::fallback(true),
        };
        #[cfg(unix)]
        let previous_sigint = {
            // SAFETY: the handler only calls async-signal-safe functions.
            let previous = unsafe {
                libc::signal(
                    libc::SIGINT,
                    handle_sigint as *const () as libc::sighandler_t,
                )
            };
            Some(previous)
        };
        #[cfg(windows)]
        {
            // SAFETY: the handler stays valid for the lifetime of this guard.
            unsafe {
                windows_sys::Win32::System::Console::SetConsoleCtrlHandler(
                    Some(win_ctrl_handler),
                    1,
                );
            }
        }
        ALT_ACTIVE.store(true, Ordering::SeqCst);
        if write_bytes(ENTER_ALT).is_err() {
            ALT_ACTIVE.store(false, Ordering::SeqCst);
            #[cfg(unix)]
            if let Some(previous) = previous_sigint {
                // SAFETY: restores the previous SIGINT handler.
                unsafe {
                    libc::signal(libc::SIGINT, previous);
                }
            }
            #[cfg(windows)]
            {
                // SAFETY: unregisters the handler registered above.
                unsafe {
                    windows_sys::Win32::System::Console::SetConsoleCtrlHandler(
                        Some(win_ctrl_handler),
                        0,
                    );
                }
            }
            return Self::fallback(true);
        }
        Self {
            active: true,
            fallback_terminal: true,
            #[cfg(unix)]
            previous_sigint,
            #[cfg(windows)]
            vt: Some(vt),
        }
    }

    fn fallback(terminal: bool) -> Self {
        if !FALLBACK_NOTED.swap(true, Ordering::SeqCst) {
            eprintln!(
                "Note: alternate screen is unavailable; suggested words and recovery codes may stay visible on this screen."
            );
        }
        Self {
            active: false,
            fallback_terminal: terminal,
            #[cfg(unix)]
            previous_sigint: None,
            #[cfg(windows)]
            vt: None,
        }
    }
}

impl Drop for AltScreen {
    fn drop(&mut self) {
        if self.active {
            ALT_ACTIVE.store(false, Ordering::SeqCst);
            let _ = write_bytes(LEAVE_ALT);
            #[cfg(unix)]
            if let Some(previous) = self.previous_sigint.take() {
                // SAFETY: restores the previous SIGINT handler.
                unsafe {
                    libc::signal(libc::SIGINT, previous);
                }
            }
            #[cfg(windows)]
            {
                // SAFETY: unregisters the handler installed on enter.
                unsafe {
                    windows_sys::Win32::System::Console::SetConsoleCtrlHandler(
                        Some(win_ctrl_handler),
                        0,
                    );
                }
                if let Some(mut vt) = self.vt.take() {
                    vt.restore();
                }
            }
        } else if self.fallback_terminal {
            // Best effort when the alternate screen could not be used: clear the screen if the
            // terminal understands it.
            let _ = write_bytes(b"\x1b[2J\x1b[H");
        }
    }
}

fn write_bytes(bytes: &[u8]) -> io::Result<()> {
    let mut stdout = io::stdout();
    stdout.write_all(bytes)?;
    stdout.flush()
}

#[cfg(unix)]
unsafe extern "C" fn handle_sigint(_: libc::c_int) {
    if ALT_ACTIVE.swap(false, Ordering::SeqCst) {
        // SAFETY: write is async-signal-safe.
        unsafe {
            libc::write(
                libc::STDOUT_FILENO,
                LEAVE_ALT.as_ptr().cast(),
                LEAVE_ALT.len(),
            );
        }
    }
    // SAFETY: _exit is async-signal-safe.
    unsafe {
        libc::_exit(130);
    }
}

#[cfg(windows)]
unsafe extern "system" fn win_ctrl_handler(ctrl_type: u32) -> i32 {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::WriteFile;
    use windows_sys::Win32::System::Console::{
        CTRL_BREAK_EVENT, CTRL_C_EVENT, GetStdHandle, STD_OUTPUT_HANDLE,
    };

    if ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT {
        if ALT_ACTIVE.swap(false, Ordering::SeqCst) {
            // SAFETY: GetStdHandle and WriteFile are safe to call here; the buffer is static.
            unsafe {
                let handle = GetStdHandle(STD_OUTPUT_HANDLE);
                if !handle.is_null() && handle != INVALID_HANDLE_VALUE {
                    let mut written = 0u32;
                    let _ = WriteFile(
                        handle,
                        LEAVE_ALT.as_ptr(),
                        LEAVE_ALT.len() as u32,
                        &mut written,
                        std::ptr::null_mut(),
                    );
                }
            }
        }
        return 0;
    }
    0
}

#[cfg(windows)]
struct VtGuard {
    handle: windows_sys::Win32::Foundation::HANDLE,
    original_mode: u32,
}

#[cfg(windows)]
impl VtGuard {
    fn enable() -> io::Result<Self> {
        use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
        use windows_sys::Win32::System::Console::{
            ENABLE_VIRTUAL_TERMINAL_PROCESSING, GetConsoleMode, GetStdHandle, STD_OUTPUT_HANDLE,
            SetConsoleMode,
        };

        // SAFETY: GetStdHandle has no pointer preconditions.
        let handle = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "no console output handle",
            ));
        }
        let mut mode = 0u32;
        // SAFETY: handle is a console handle and mode is a valid output pointer.
        if unsafe { GetConsoleMode(handle, &mut mode) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let wanted = mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING;
        // SAFETY: handle is a console handle.
        if unsafe { SetConsoleMode(handle, wanted) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            handle,
            original_mode: mode,
        })
    }

    fn restore(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: handle is the console handle opened by enable.
            unsafe {
                windows_sys::Win32::System::Console::SetConsoleMode(
                    self.handle,
                    self.original_mode,
                );
            }
        }
    }
}
