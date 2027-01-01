use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::Path;

use crate::text::clean_os_error;

pub const VAULT_FILE_LIMIT: u64 = 16 * 1024 * 1024;
pub const IMPORT_FILE_LIMIT: u64 = 64 * 1024 * 1024;

fn limit_text(limit: u64) -> String {
    if limit.is_multiple_of(1024 * 1024) {
        format!("{} MiB", limit / (1024 * 1024))
    } else {
        format!("{limit} bytes")
    }
}

/// Checks a user-supplied regular file without reading its contents.
pub fn check_regular_file(path: &Path, limit: u64) -> Result<(), String> {
    let metadata = fs::metadata(path).map_err(|error| clean_os_error(&error.to_string()))?;
    if !metadata.is_file() {
        return Err("not a regular file".into());
    }
    if metadata.len() > limit {
        return Err(format!(
            "file is too large (limit is {})",
            limit_text(limit)
        ));
    }
    Ok(())
}

/// Read a user-supplied regular file while enforcing a hard size limit.
/// Rejects devices, pipes, directories and symlinks that do not point at a regular file.
pub fn read_regular_file(path: &Path, limit: u64) -> Result<Vec<u8>, String> {
    check_regular_file(path, limit)?;
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // A path swapped for a FIFO between metadata and open must not block.
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options
        .open(path)
        .map_err(|error| clean_os_error(&error.to_string()))?;
    read_limited(file, limit)
}

fn read_limited(file: File, limit: u64) -> Result<Vec<u8>, String> {
    let metadata = file
        .metadata()
        .map_err(|error| clean_os_error(&error.to_string()))?;
    if !metadata.is_file() {
        return Err("not a regular file".into());
    }
    if metadata.len() > limit {
        return Err(format!(
            "file is too large (limit is {})",
            limit_text(limit)
        ));
    }
    let mut bytes = Vec::new();
    let mut limited = file.take(limit.saturating_add(1));
    limited
        .read_to_end(&mut bytes)
        .map_err(|error| clean_os_error(&error.to_string()))?;
    if bytes.len() as u64 > limit {
        return Err(format!(
            "file is too large (limit is {})",
            limit_text(limit)
        ));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn regular_file_limit_and_kind_are_enforced() {
        let dir = tempfile::tempdir().unwrap();
        let small = dir.path().join("small");
        fs::write(&small, b"hello").unwrap();
        assert_eq!(read_regular_file(&small, 5).unwrap(), b"hello");
        assert!(
            read_regular_file(&small, 4)
                .unwrap_err()
                .contains("too large")
        );
        assert!(read_regular_file(dir.path(), 1024).is_err());
        let mut file = fs::File::create(dir.path().join("grow")).unwrap();
        file.write_all(b"1234567890").unwrap();
        drop(file);
        let grow = dir.path().join("grow");
        assert!(
            read_regular_file(&grow, 9)
                .unwrap_err()
                .contains("too large")
        );
        assert_eq!(read_regular_file(&grow, 10).unwrap().len(), 10);
        assert!(read_regular_file(&dir.path().join("missing"), 10).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn pipe_and_device_are_rejected_without_opening() {
        assert!(read_regular_file(Path::new("/dev/zero"), VAULT_FILE_LIMIT).is_err());
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        if status.success() {
            assert!(read_regular_file(&fifo, 1024).is_err());
        }
    }
}
