use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::UNIX_EPOCH;

use crate::crypto;
use crate::vault::Vault;

pub const BACKUP_DIR: &str = "backups";
pub const SETTINGS_FILE: &str = "backup-settings";
pub const EXT: &str = ".akcbak";
pub const LOCAL_KEEP: usize = 7;
pub const CHOSEN_KEEP: usize = 30;
pub const BEFORE_RESTORE_KEEP: usize = 3;
pub const ADVICE_AGE_SECS: u64 = 7 * 86_400;
static SETTINGS_LOCK: Mutex<()> = Mutex::new(());

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failure {
    pub target: String,
    pub when: u64,
    pub message: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Settings {
    pub chosen: Option<String>,
    pub last_chosen: Option<String>,
    pub missing_since: Option<u64>,
    pub failure: Option<Failure>,
    pub cleanup_pending: bool,
    pub chosen_newest_name: Option<String>,
    pub chosen_newest_modified: u64,
    pub chosen_newest_size: u64,
}

#[derive(Clone, Debug)]
pub struct LoadedSettings {
    pub settings: Settings,
    pub unreadable: bool,
}

#[derive(Clone, Debug)]
pub struct BackupFile {
    pub name: String,
    pub path: PathBuf,
    pub modified: u64,
    pub size: u64,
}

#[derive(Clone, Debug)]
pub struct BackupInfo {
    pub local_dir: PathBuf,
    pub local_newest: Option<BackupFile>,
    pub chosen: Option<String>,
    pub chosen_newest: Option<BackupFile>,
    pub missing_since: Option<u64>,
    pub failure: Option<Failure>,
    pub settings_unreadable: bool,
}

#[derive(Clone, Debug)]
pub struct BackupStatusData {
    pub local_dir: String,
    pub local_newest: Option<BackupFile>,
    pub chosen: Option<String>,
    pub chosen_newest: Option<BackupFile>,
    pub missing_since: Option<u64>,
    pub failure: Option<Failure>,
    pub settings_unreadable: bool,
    pub any_chosen_folder: Option<String>,
    pub advice: bool,
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let pair = std::str::from_utf8(&bytes[i..i + 2]).ok()?;
        out.push(u8::from_str_radix(pair, 16).ok()?);
        i += 2;
    }
    Some(out)
}

fn hex_text(text: &str) -> String {
    hex(text.as_bytes())
}

fn unhex_text(value: &str) -> Option<String> {
    let bytes = unhex(value)?;
    String::from_utf8(bytes)
        .ok()
        .filter(|text| !text.is_empty())
}

pub fn date_string(now: u64) -> String {
    let days = (now / 86_400) as i64;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}")
}

pub fn datetime_string(now: u64) -> String {
    let days = (now / 86_400) as i64;
    let rem = now % 86_400;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}-{:02}{:02}{:02}",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (
        if month <= 2 { year + 1 } else { year },
        month as u32,
        day as u32,
    )
}

fn is_date(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() != 10 {
        return false;
    }
    bytes.iter().enumerate().all(|(index, byte)| {
        if index == 4 || index == 7 {
            *byte == b'-'
        } else {
            byte.is_ascii_digit()
        }
    })
}

fn is_datetime_stem(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() < 17 {
        return false;
    }
    for (index, byte) in bytes[..17].iter().enumerate() {
        if index == 4 || index == 7 || index == 10 {
            if *byte != b'-' {
                return false;
            }
        } else if !byte.is_ascii_digit() {
            return false;
        }
    }
    if bytes.len() == 17 {
        return true;
    }
    let rest = &bytes[17..];
    rest.len() >= 2
        && rest.len() <= 9
        && rest[0] == b'-'
        && rest[1..].iter().all(|byte| byte.is_ascii_digit())
}

fn local_daily_date(name: &str) -> Option<&str> {
    let stem = name.strip_prefix("vault-")?.strip_suffix(EXT)?;
    is_date(stem).then_some(stem)
}

fn before_restore_stem(name: &str) -> Option<&str> {
    let stem = name.strip_prefix("before-restore-")?.strip_suffix(EXT)?;
    is_datetime_stem(stem).then_some(stem)
}

fn chosen_date<'a>(name: &'a str, id8: &str) -> Option<&'a str> {
    let prefix = format!("akc-{id8}-");
    let stem = name.strip_prefix(&prefix)?.strip_suffix(EXT)?;
    is_date(stem).then_some(stem)
}

fn valid_local_base(base: &str) -> bool {
    local_daily_date(base).is_some() || before_restore_stem(base).is_some()
}

pub fn vault_id_from_file(path: &Path) -> Option<[u8; 16]> {
    let mut file = fs::File::open(path).ok()?;
    let mut header = [0u8; 24];
    file.read_exact(&mut header).ok()?;
    vault_id_from_bytes(&header)
}

fn vault_id_from_bytes(bytes: &[u8]) -> Option<[u8; 16]> {
    if bytes.len() < 24 {
        return None;
    }
    if &bytes[..8] != crate::format::VAULT_MAGIC {
        return None;
    }
    let mut id = [0u8; 16];
    id.copy_from_slice(&bytes[8..24]);
    Some(id)
}

fn header_matches_file(path: &Path, vault_id: &[u8; 16]) -> bool {
    vault_id_from_file(path).is_some_and(|id| id == *vault_id)
}

fn modified_secs(metadata: &fs::Metadata) -> u64 {
    metadata
        .modified()
        .ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

pub fn backups_dir(state_dir: &Path) -> PathBuf {
    state_dir.join(BACKUP_DIR)
}

fn settings_path(state_dir: &Path) -> PathBuf {
    state_dir.join(SETTINGS_FILE)
}

pub fn load_settings_checked(state_dir: &Path) -> LoadedSettings {
    let _guard = SETTINGS_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    load_settings_inner(state_dir)
}

fn load_settings_inner(state_dir: &Path) -> LoadedSettings {
    let path = settings_path(state_dir);
    let text = match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return LoadedSettings {
                settings: Settings::default(),
                unreadable: false,
            };
        }
        Err(_) => {
            let settings = Settings {
                cleanup_pending: true,
                ..Settings::default()
            };
            return LoadedSettings {
                settings,
                unreadable: true,
            };
        }
        Ok(_) => match crate::input::read_regular_file(&path, 64 * 1024)
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok())
        {
            Some(text) => text,
            None => {
                let settings = Settings {
                    cleanup_pending: true,
                    ..Settings::default()
                };
                return LoadedSettings {
                    settings,
                    unreadable: true,
                };
            }
        },
    };
    let mut settings = Settings::default();
    let mut lines = text.lines();
    if lines.next() != Some(crate::format::BACKUP_SETTINGS_MAGIC) {
        settings.cleanup_pending = true;
        return LoadedSettings {
            settings,
            unreadable: true,
        };
    }
    let parsed = (|| -> Option<()> {
        for line in lines {
            if line.is_empty() {
                continue;
            }
            let (key, value) = line.split_once('=')?;
            match key {
                "chosen" => {
                    if !value.is_empty() {
                        settings.chosen = Some(unhex_text(value)?);
                    }
                }
                "last_chosen" => {
                    if !value.is_empty() {
                        settings.last_chosen = Some(unhex_text(value)?);
                    }
                }
                "missing_since" => {
                    let value = value.parse::<u64>().ok()?;
                    settings.missing_since = (value > 0).then_some(value);
                }
                "failure_target" => {
                    if !value.is_empty() {
                        let target = unhex_text(value)?;
                        settings.failure = Some(Failure {
                            target,
                            when: 0,
                            message: String::new(),
                        });
                    }
                }
                "failure_when" => {
                    let when = value.parse::<u64>().ok()?;
                    if let Some(failure) = settings.failure.as_mut() {
                        failure.when = when;
                    } else if when != 0 {
                        return None;
                    }
                }
                "failure_msg" => {
                    let message = if value.is_empty() {
                        String::new()
                    } else {
                        unhex_text(value)?
                    };
                    if let Some(failure) = settings.failure.as_mut() {
                        failure.message = message;
                    } else if !message.is_empty() {
                        return None;
                    }
                }
                "cleanup_pending" => match value {
                    "0" => settings.cleanup_pending = false,
                    "1" => settings.cleanup_pending = true,
                    _ => return None,
                },
                "chosen_newest_name" => {
                    if !value.is_empty() {
                        settings.chosen_newest_name = Some(unhex_text(value)?);
                    }
                }
                "chosen_newest_modified" => {
                    settings.chosen_newest_modified = value.parse::<u64>().ok()?;
                }
                "chosen_newest_size" => {
                    settings.chosen_newest_size = value.parse::<u64>().ok()?;
                }
                _ => return None,
            }
        }
        Some(())
    })();
    if parsed.is_none() {
        let settings = Settings {
            cleanup_pending: true,
            ..Settings::default()
        };
        return LoadedSettings {
            settings,
            unreadable: true,
        };
    }
    LoadedSettings {
        settings,
        unreadable: false,
    }
}

pub fn load_settings(state_dir: &Path) -> Settings {
    load_settings_checked(state_dir).settings
}

pub fn save_settings(state_dir: &Path, settings: &Settings) -> io::Result<()> {
    let _guard = SETTINGS_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    save_settings_inner(state_dir, settings)
}

fn save_settings_inner(state_dir: &Path, settings: &Settings) -> io::Result<()> {
    let mut out = String::new();
    out.push_str(crate::format::BACKUP_SETTINGS_MAGIC);
    out.push('\n');
    out.push_str(&format!(
        "chosen={}\n",
        settings.chosen.as_deref().map(hex_text).unwrap_or_default()
    ));
    out.push_str(&format!(
        "last_chosen={}\n",
        settings
            .last_chosen
            .as_deref()
            .map(hex_text)
            .unwrap_or_default()
    ));
    out.push_str(&format!(
        "missing_since={}\n",
        settings.missing_since.unwrap_or(0)
    ));
    out.push_str(&format!(
        "failure_target={}\n",
        settings
            .failure
            .as_ref()
            .map(|failure| hex_text(&failure.target))
            .unwrap_or_default()
    ));
    out.push_str(&format!(
        "failure_when={}\n",
        settings.failure.as_ref().map_or(0, |failure| failure.when)
    ));
    out.push_str(&format!(
        "failure_msg={}\n",
        settings
            .failure
            .as_ref()
            .map(|failure| hex_text(&failure.message))
            .unwrap_or_default()
    ));
    out.push_str(&format!(
        "cleanup_pending={}\n",
        u8::from(settings.cleanup_pending)
    ));
    out.push_str(&format!(
        "chosen_newest_name={}\n",
        settings
            .chosen_newest_name
            .as_deref()
            .map(hex_text)
            .unwrap_or_default()
    ));
    out.push_str(&format!(
        "chosen_newest_modified={}\n",
        settings.chosen_newest_modified
    ));
    out.push_str(&format!(
        "chosen_newest_size={}\n",
        settings.chosen_newest_size
    ));
    crate::atomic::write_atomic(&settings_path(state_dir), out.as_bytes())
}

fn ensure_backups_dir(state_dir: &Path) -> Result<PathBuf, String> {
    let dir = backups_dir(state_dir);
    match fs::symlink_metadata(&dir) {
        Ok(metadata) => {
            if !metadata.is_dir() || metadata.file_type().is_symlink() {
                return Err("backups path is not a directory".into());
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(&dir).map_err(|error| error.to_string())?;
        }
        Err(error) => return Err(error.to_string()),
    }
    Ok(dir)
}

fn check_existing_target(
    final_path: &Path,
    vault_id: &[u8; 16],
    allow_any_vault: bool,
) -> Result<(), String> {
    match fs::symlink_metadata(final_path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
                return Err("existing backup path is not a regular file".into());
            }
            if allow_any_vault || header_matches_file(final_path, vault_id) {
                Ok(())
            } else {
                Err("existing file is not a backup of this vault".into())
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.to_string()),
    }
}

fn write_backup_file(
    dir: &Path,
    final_path: &Path,
    bytes: &[u8],
    vault_id: &[u8; 16],
    allow_any_vault: bool,
) -> Result<(), String> {
    if !fs::metadata(dir).is_ok_and(|metadata| metadata.is_dir()) {
        return Err("backup folder is missing".into());
    }
    check_existing_target(final_path, vault_id, allow_any_vault)?;
    let name = final_path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| "backup name is not valid Unicode".to_owned())?;
    let suffix = crypto::random_bytes::<8>();
    let temp_path = dir.join(format!(".{name}.tmp.{}", hex(&suffix)));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&temp_path)
        .map_err(|error| error.to_string())?;
    if let Err(error) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(&temp_path);
        return Err(error.to_string());
    }
    drop(file);
    if let Err(error) = fs::rename(&temp_path, final_path) {
        let _ = fs::remove_file(&temp_path);
        return Err(error.to_string());
    }
    #[cfg(unix)]
    {
        if let Ok(dir_file) = fs::File::open(dir) {
            let _ = dir_file.sync_all();
        }
    }
    let read_back = crate::input::read_regular_file(final_path, crate::input::VAULT_FILE_LIMIT)
        .map_err(|error| error.to_string())?;
    if read_back != bytes {
        let _ = fs::remove_file(final_path);
        return Err("backup read-back did not match".into());
    }
    if Vault::from_bytes(&read_back).is_err() {
        let _ = fs::remove_file(final_path);
        return Err("backup did not parse as a vault".into());
    }
    Ok(())
}

fn remove_if_name_ours(
    path: &Path,
    vault_id: &[u8; 16],
    allow_any_vault: bool,
) -> Result<(), String> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.to_string()),
    };
    if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
        return Ok(());
    }
    if allow_any_vault || header_matches_file(path, vault_id) {
        fs::remove_file(path).map_err(|error| {
            format!(
                "could not delete {}: {error}",
                crate::text::safe_text(&path.file_name().unwrap_or_default().to_string_lossy())
            )
        })?;
    }
    Ok(())
}

fn remove_temp_leftovers(
    dir: &Path,
    vault_id: &[u8; 16],
    valid_base: impl Fn(&str) -> bool,
    allow_any_vault: bool,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(rest) = name.strip_prefix('.') else {
            continue;
        };
        let Some((base, suffix)) = rest.split_once(".tmp.") else {
            continue;
        };
        if suffix.len() != 16 || !suffix.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            continue;
        }
        if !valid_base(base) {
            continue;
        }
        let path = entry.path();
        let Ok(metadata) = fs::symlink_metadata(&path) else {
            continue;
        };
        if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
            continue;
        }
        if allow_any_vault || header_matches_file(&path, vault_id) {
            let _ = fs::remove_file(path);
        }
    }
}

pub fn prune_local(state_dir: &Path) {
    let dir = backups_dir(state_dir);
    remove_temp_leftovers(&dir, &[0u8; 16], valid_local_base, true);
    let Ok(entries) = fs::read_dir(&dir) else {
        return;
    };
    let mut daily = Vec::new();
    let mut before = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let path = entry.path();
        let Ok(metadata) = fs::symlink_metadata(&path) else {
            continue;
        };
        if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
            continue;
        }
        if let Some(date) = local_daily_date(&name) {
            daily.push((date.to_owned(), path));
        } else if let Some(stem) = before_restore_stem(&name) {
            before.push((stem.to_owned(), path));
        }
    }
    daily.sort_by(|a, b| b.0.cmp(&a.0));
    for (_, path) in daily.into_iter().skip(LOCAL_KEEP) {
        let _ = fs::remove_file(path);
    }
    before.sort_by(|a, b| b.0.cmp(&a.0));
    for (_, path) in before.into_iter().skip(BEFORE_RESTORE_KEEP) {
        let _ = fs::remove_file(path);
    }
}

fn prune_chosen(folder: &Path, id8: &str, vault_id: &[u8; 16]) {
    remove_temp_leftovers(
        folder,
        vault_id,
        |base| chosen_date(base, id8).is_some(),
        false,
    );
    let Ok(entries) = fs::read_dir(folder) else {
        return;
    };
    let mut files = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(date) = chosen_date(&name, id8) else {
            continue;
        };
        let path = entry.path();
        let Ok(metadata) = fs::symlink_metadata(&path) else {
            continue;
        };
        if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
            continue;
        }
        if header_matches_file(&path, vault_id) {
            files.push((date.to_owned(), path));
        }
    }
    files.sort_by(|a, b| b.0.cmp(&a.0));
    for (_, path) in files.into_iter().skip(CHOSEN_KEEP) {
        let _ = fs::remove_file(path);
    }
}

fn local_name(now: u64) -> String {
    format!("vault-{}{EXT}", date_string(now))
}

fn read_vault_bytes(path: &Path) -> Result<Vec<u8>, String> {
    crate::input::read_regular_file(path, crate::input::VAULT_FILE_LIMIT)
        .map_err(|error| format!("cannot read vault: {error}"))
}

fn write_local_file(
    dir: &Path,
    path: &Path,
    bytes: &[u8],
    vault_id: &[u8; 16],
) -> Result<(), String> {
    write_backup_file(dir, path, bytes, vault_id, true)
}

fn check_local_vault(bytes: &[u8]) -> Result<(), String> {
    Vault::from_bytes(bytes)
        .map(|_| ())
        .map_err(|_| "vault is damaged; the older backup was kept".to_owned())
}

/// Before the first save of a day, copy the vault as it was. If today's copy
/// exists for this vault, only 24-byte headers are read and nothing else happens.
pub fn daily_before_save(state_dir: &Path, vault_path: &Path, now: u64) -> Result<bool, String> {
    let vault_id =
        vault_id_from_file(vault_path).ok_or_else(|| "vault header is unreadable".to_owned())?;
    let dir = ensure_backups_dir(state_dir)?;
    let path = dir.join(local_name(now));
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_file() && !metadata.file_type().is_symlink() => {
            if vault_id_from_file(&path) == Some(vault_id) {
                return Ok(false);
            }
        }
        Ok(_) => return Err("today's local backup path is not a regular file".into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.to_string()),
    }
    let bytes = read_vault_bytes(vault_path)?;
    check_local_vault(&bytes)?;
    write_local_file(&dir, &path, &bytes, &vault_id)?;
    prune_local(state_dir);
    Ok(true)
}

pub fn backup_local_now(
    state_dir: &Path,
    vault_path: &Path,
    _vault_id: &[u8; 16],
    now: u64,
) -> Result<PathBuf, String> {
    let bytes = read_vault_bytes(vault_path)?;
    check_local_vault(&bytes)?;
    let vault_id =
        vault_id_from_bytes(&bytes).ok_or_else(|| "vault header is unreadable".to_owned())?;
    let dir = ensure_backups_dir(state_dir)?;
    let path = dir.join(local_name(now));
    if fs::symlink_metadata(&path).is_ok() {
        let same = crate::input::read_regular_file(&path, crate::input::VAULT_FILE_LIMIT)
            .ok()
            .is_some_and(|existing| existing == bytes);
        if same {
            prune_local(state_dir);
            return Ok(path);
        }
    }
    write_local_file(&dir, &path, &bytes, &vault_id)?;
    prune_local(state_dir);
    Ok(path)
}

fn delete_sensitive_local_copies(state_dir: &Path, vault_id: &[u8; 16]) -> Result<(), String> {
    let dir = backups_dir(state_dir);
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.to_string()),
    };
    let mut failures = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let result = if local_daily_date(&name).is_some() {
            remove_if_name_ours(&entry.path(), vault_id, true)
        } else if before_restore_stem(&name).is_some() {
            remove_if_name_ours(&entry.path(), vault_id, false)
        } else {
            Ok(())
        };
        if let Err(error) = result {
            failures.push(error);
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("; "))
    }
}

/// Delete old local copies and make one new local copy. Runs even when the
/// pending marker could not be saved or the settings were unreadable.
pub fn run_sensitive_cleanup(
    state_dir: &Path,
    vault_path: &Path,
    now: u64,
) -> Result<PathBuf, String> {
    let bytes = read_vault_bytes(vault_path)?;
    let vault_id =
        vault_id_from_bytes(&bytes).ok_or_else(|| "vault header is unreadable".to_owned())?;
    let delete_error = delete_sensitive_local_copies(state_dir, &vault_id).err();
    let write_result = (|| -> Result<PathBuf, String> {
        let dir = ensure_backups_dir(state_dir)?;
        let path = dir.join(local_name(now));
        write_local_file(&dir, &path, &bytes, &vault_id)?;
        prune_local(state_dir);
        Ok(path)
    })();
    match (write_result, delete_error) {
        (Ok(path), None) => Ok(path),
        (Ok(_), Some(error)) => Err(error),
        (Err(error), None) => Err(error),
        (Err(error), Some(delete_error)) => Err(format!("{error}; {delete_error}")),
    }
}

pub fn chosen_write_bytes(
    folder: &Path,
    bytes: &[u8],
    vault_id: &[u8; 16],
    now: u64,
    force: bool,
    only_if_missing: bool,
) -> Result<Option<PathBuf>, String> {
    if !fs::metadata(folder).is_ok_and(|metadata| metadata.is_dir()) {
        return Err("backup folder is missing".into());
    }
    let id8 = hex(&vault_id[..4]);
    let path = folder.join(format!("akc-{id8}-{}{EXT}", date_string(now)));
    if only_if_missing
        && fs::symlink_metadata(&path).is_ok_and(|metadata| {
            metadata.file_type().is_file() && !metadata.file_type().is_symlink()
        })
    {
        prune_chosen(folder, &id8, vault_id);
        return Ok(None);
    }
    if !force {
        let same = fs::symlink_metadata(&path).is_ok_and(|metadata| {
            metadata.file_type().is_file()
                && !metadata.file_type().is_symlink()
                && crate::input::read_regular_file(&path, crate::input::VAULT_FILE_LIMIT)
                    .ok()
                    .as_deref()
                    == Some(bytes)
        });
        if same {
            prune_chosen(folder, &id8, vault_id);
            return Ok(None);
        }
    }
    write_backup_file(folder, &path, bytes, vault_id, false)?;
    prune_chosen(folder, &id8, vault_id);
    Ok(Some(path))
}

pub fn scan_chosen(folder: &Path, vault_id: &[u8; 16]) -> Result<Option<BackupFile>, String> {
    let id8 = hex(&vault_id[..4]);
    let entries = fs::read_dir(folder).map_err(|error| error.to_string())?;
    let mut best: Option<BackupFile> = None;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if chosen_date(&name, &id8).is_none() {
            continue;
        }
        let path = entry.path();
        let Ok(metadata) = fs::symlink_metadata(&path) else {
            continue;
        };
        if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
            continue;
        }
        if !header_matches_file(&path, vault_id) {
            continue;
        }
        let file = BackupFile {
            name,
            path,
            modified: modified_secs(&metadata),
            size: metadata.len(),
        };
        if best
            .as_ref()
            .is_none_or(|current| file.modified > current.modified)
        {
            best = Some(file);
        }
    }
    Ok(best)
}

pub fn local_newest(state_dir: &Path) -> Option<BackupFile> {
    let entries = fs::read_dir(backups_dir(state_dir)).ok()?;
    let mut best: Option<BackupFile> = None;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if local_daily_date(&name).is_none() && before_restore_stem(&name).is_none() {
            continue;
        }
        let path = entry.path();
        let Ok(metadata) = fs::symlink_metadata(&path) else {
            continue;
        };
        if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
            continue;
        }
        let file = BackupFile {
            name,
            path,
            modified: modified_secs(&metadata),
            size: metadata.len(),
        };
        if best
            .as_ref()
            .is_none_or(|current| file.modified > current.modified)
        {
            best = Some(file);
        }
    }
    best
}

pub fn newest_before_restore(state_dir: &Path) -> Option<PathBuf> {
    let dir = backups_dir(state_dir);
    let entries = fs::read_dir(&dir).ok()?;
    let mut best: Option<(u64, PathBuf)> = None;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if before_restore_stem(&name).is_none() {
            continue;
        }
        let path = entry.path();
        let Ok(metadata) = fs::symlink_metadata(&path) else {
            continue;
        };
        if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
            continue;
        }
        let modified = modified_secs(&metadata);
        if best.as_ref().is_none_or(|(current, _)| modified > *current) {
            best = Some((modified, path));
        }
    }
    best.map(|(_, path)| path)
}

pub fn cleanup_local_temp_leftovers(state_dir: &Path) {
    let dir = backups_dir(state_dir);
    remove_temp_leftovers(&dir, &[0u8; 16], valid_local_base, true);
}

pub fn cleanup_chosen_temp_leftovers(folder: &Path, vault_id: &[u8; 16]) {
    let id8 = hex(&vault_id[..4]);
    remove_temp_leftovers(
        folder,
        vault_id,
        |base| chosen_date(base, &id8).is_some(),
        false,
    );
}

mod chosen;
pub use chosen::*;

#[cfg(test)]
mod tests;
