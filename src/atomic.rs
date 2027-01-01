use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

pub fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let mut last_error = None;
    for _ in 0..8 {
        let suffix: [u8; 8] = crate::crypto::random_bytes::<8>();
        let mut hex = String::with_capacity(16);
        for byte in suffix {
            use std::fmt::Write as _;
            let _ = write!(hex, "{byte:02x}");
        }
        let tmp_path = parent.join(format!(".{file_name}.tmp.{hex}"));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = match options.open(&tmp_path) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                last_error = Some(e);
                continue;
            }
            Err(e) => return Err(e),
        };
        if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }
        drop(file);
        if let Err(e) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }
        #[cfg(unix)]
        {
            if let Ok(dir) = fs::File::open(parent) {
                let _ = dir.sync_all();
            }
        }
        return Ok(());
    }
    Err(last_error.unwrap_or_else(|| io::Error::other("could not create temporary file")))
}
