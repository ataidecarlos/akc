use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

pub const VAULT_FILE: &str = "vault.bin";
pub const PID_FILE: &str = "daemon.pid";
pub const LOCK_FILE: &str = "daemon.lock";

pub fn state_dir() -> io::Result<PathBuf> {
    if let Some(dir) = env::var_os("AKC_STATE_DIR")
        && !dir.is_empty()
    {
        return Ok(PathBuf::from(dir));
    }
    #[cfg(windows)]
    {
        if let Some(dir) = env::var_os("LOCALAPPDATA")
            && !dir.is_empty()
        {
            return Ok(PathBuf::from(dir).join("akc"));
        }
        if let Some(home) = env::var_os("USERPROFILE")
            && !home.is_empty()
        {
            return Ok(PathBuf::from(home)
                .join("AppData")
                .join("Local")
                .join("akc"));
        }
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "cannot determine per-user state directory; set AKC_STATE_DIR",
        ))
    }
    #[cfg(unix)]
    {
        if let Some(dir) = env::var_os("XDG_STATE_HOME")
            && !dir.is_empty()
        {
            return Ok(PathBuf::from(dir).join("akc"));
        }
        if let Some(home) = env::var_os("HOME")
            && !home.is_empty()
        {
            return Ok(PathBuf::from(home).join(".local").join("state").join("akc"));
        }
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "cannot determine per-user state directory; set AKC_STATE_DIR",
        ))
    }
}

pub fn ensure_state_dir(dir: &Path) -> io::Result<()> {
    if !dir.exists() {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(dir)?;
    }
    verify_state_dir(dir)
}

/// Checks an existing state directory without creating it.
pub fn verify_state_dir(dir: &Path) -> io::Result<()> {
    let meta = fs::metadata(dir)?;
    if !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "state path is not a directory",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;

        // SAFETY: geteuid has no preconditions and does not touch memory.
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "state directory is not owned by the current user",
            ));
        }
        if meta.mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "state directory must be accessible only by the current user (mode 0700)",
            ));
        }
    }
    Ok(())
}

pub fn vault_path(dir: &Path) -> PathBuf {
    dir.join(VAULT_FILE)
}

pub fn folders_path(dir: &Path) -> PathBuf {
    dir.join(crate::folders::FOLDERS_FILE)
}

pub fn pid_path(dir: &Path) -> PathBuf {
    dir.join(PID_FILE)
}

pub fn lock_path(dir: &Path) -> PathBuf {
    dir.join(LOCK_FILE)
}
