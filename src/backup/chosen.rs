use super::*;

pub fn save_before_restore(
    state_dir: &Path,
    bytes: &[u8],
    vault_id: &[u8; 16],
    now: u64,
) -> Result<PathBuf, String> {
    let dir = ensure_backups_dir(state_dir)?;
    let stem = datetime_string(now);
    let mut index = 1u32;
    let mut path = dir.join(format!("before-restore-{stem}{EXT}"));
    while fs::symlink_metadata(&path).is_ok() {
        index += 1;
        path = dir.join(format!("before-restore-{stem}-{index}{EXT}"));
    }
    write_backup_file(&dir, &path, bytes, vault_id, false)?;
    prune_local(state_dir);
    Ok(path)
}

pub fn restore_vault_bytes(
    state_dir: &Path,
    vault_path: &Path,
    bytes: &[u8],
    now: u64,
) -> Result<(), String> {
    Vault::from_bytes(bytes).map_err(|_| "backup is damaged or not a vault".to_owned())?;
    if vault_path.exists() {
        let present = read_vault_bytes(vault_path)?;
        let present_id = vault_id_from_bytes(&present)
            .ok_or_else(|| "present vault header is unreadable".to_owned())?;
        save_before_restore(state_dir, &present, &present_id, now)?;
    }
    crate::atomic::write_atomic(vault_path, bytes).map_err(|error| error.to_string())
}

pub fn any_chosen_folder(state_dir: &Path) -> Option<String> {
    let settings = load_settings(state_dir);
    settings.chosen.or(settings.last_chosen)
}

pub fn set_failure(state_dir: &Path, target: &str, when: u64, message: &str) {
    let _guard = SETTINGS_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut loaded = load_settings_inner(state_dir);
    loaded.settings.failure = Some(Failure {
        target: target.to_owned(),
        when,
        message: crate::text::safe_text(message),
    });
    let _ = save_settings_inner(state_dir, &loaded.settings);
}

pub fn clear_failure(state_dir: &Path, target: &str) {
    let _guard = SETTINGS_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut loaded = load_settings_inner(state_dir);
    if loaded
        .settings
        .failure
        .as_ref()
        .is_some_and(|failure| failure.target == target)
    {
        loaded.settings.failure = None;
        let _ = save_settings_inner(state_dir, &loaded.settings);
    }
}

pub fn note_missing_since(state_dir: &Path, now: u64) {
    let _guard = SETTINGS_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut loaded = load_settings_inner(state_dir);
    if loaded.settings.missing_since.is_none() {
        loaded.settings.missing_since = Some(now);
        let _ = save_settings_inner(state_dir, &loaded.settings);
    }
}

/// Compatibility helper used by older callers/tests. The daemon writes settings itself.
pub fn set_chosen_folder(
    state_dir: &Path,
    folder: Option<&str>,
    expires_lint: u64,
) -> Result<(), String> {
    let _ = expires_lint;
    let mut settings = load_settings(state_dir);
    match folder {
        Some(folder) => {
            let path = if Path::new(folder).is_absolute() {
                PathBuf::from(folder)
            } else {
                std::env::current_dir()
                    .map_err(|error| error.to_string())?
                    .join(folder)
            };
            let metadata = fs::metadata(&path)
                .map_err(|_| format!("backup folder '{folder}' is not available"))?;
            if !metadata.is_dir() {
                return Err(format!("backup folder '{folder}' is not a directory"));
            }
            let canonical = fs::canonicalize(&path).map_err(|error| error.to_string())?;
            let text = crate::text::strip_windows_prefix(&canonical.to_string_lossy()).to_owned();
            settings.last_chosen = Some(text.clone());
            settings.chosen = Some(text);
            settings.missing_since = None;
            if settings
                .failure
                .as_ref()
                .is_some_and(|failure| failure.target == "chosen")
            {
                settings.failure = None;
            }
        }
        None => {
            settings.chosen = None;
            settings.missing_since = None;
            if settings
                .failure
                .as_ref()
                .is_some_and(|failure| failure.target == "chosen")
            {
                settings.failure = None;
            }
        }
    }
    save_settings(state_dir, &settings).map_err(|error| error.to_string())
}

pub fn chosen_folder(state_dir: &Path) -> Option<String> {
    load_settings(state_dir).chosen
}

pub fn backup_chosen_now(
    state_dir: &Path,
    vault_path: &Path,
    _vault_id: &[u8; 16],
    now: u64,
    explicit: bool,
) -> Result<Option<PathBuf>, String> {
    let settings = load_settings(state_dir);
    let Some(folder_text) = settings.chosen else {
        return Ok(None);
    };
    let folder = PathBuf::from(&folder_text);
    if !fs::metadata(&folder).is_ok_and(|metadata| metadata.is_dir()) {
        note_missing_since(state_dir, now);
        return Err(format!("backup folder '{folder_text}' is missing"));
    }
    let bytes = read_vault_bytes(vault_path)?;
    let vault_id =
        vault_id_from_bytes(&bytes).ok_or_else(|| "vault header is unreadable".to_owned())?;
    match chosen_write_bytes(&folder, &bytes, &vault_id, now, explicit, false) {
        Ok(path) => {
            let newest = scan_chosen(&folder, &vault_id).ok().flatten();
            let mut loaded = load_settings(state_dir);
            loaded.missing_since = None;
            if loaded
                .failure
                .as_ref()
                .is_some_and(|failure| failure.target == "chosen")
            {
                loaded.failure = None;
            }
            match newest {
                Some(file) => {
                    loaded.chosen_newest_name = Some(file.name);
                    loaded.chosen_newest_modified = file.modified;
                    loaded.chosen_newest_size = file.size;
                }
                None => {
                    loaded.chosen_newest_name = None;
                    loaded.chosen_newest_modified = 0;
                    loaded.chosen_newest_size = 0;
                }
            }
            let _ = save_settings(state_dir, &loaded);
            Ok(path)
        }
        Err(error) => {
            set_failure(state_dir, "chosen", now, &error);
            Err(error)
        }
    }
}

pub fn backup_chosen_if_changed(
    state_dir: &Path,
    vault_path: &Path,
    vault_id: &[u8; 16],
    now: u64,
) -> Result<Option<PathBuf>, String> {
    backup_chosen_now(state_dir, vault_path, vault_id, now, false)
}

pub fn backup_local_with_failure(
    state_dir: &Path,
    vault_path: &Path,
    vault_id: &[u8; 16],
    now: u64,
) -> Result<PathBuf, String> {
    match backup_local_now(state_dir, vault_path, vault_id, now) {
        Ok(path) => {
            clear_failure(state_dir, "local");
            Ok(path)
        }
        Err(error) => {
            set_failure(state_dir, "local", now, &error);
            Err(error)
        }
    }
}

pub fn daily_with_failure(state_dir: &Path, vault_path: &Path, now: u64) {
    if vault_path.exists() {
        match daily_before_save(state_dir, vault_path, now) {
            Ok(_) => clear_failure(state_dir, "local"),
            Err(error) => set_failure(state_dir, "local", now, &error),
        }
    }
}

pub fn mark_cleanup_pending(state_dir: &Path) -> bool {
    let _guard = SETTINGS_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut loaded = load_settings_inner(state_dir);
    if loaded.settings.cleanup_pending {
        false
    } else {
        loaded.settings.cleanup_pending = true;
        let _ = save_settings_inner(state_dir, &loaded.settings);
        true
    }
}

pub fn clear_cleanup_pending(state_dir: &Path) {
    let _guard = SETTINGS_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut loaded = load_settings_inner(state_dir);
    if loaded.settings.cleanup_pending {
        loaded.settings.cleanup_pending = false;
        let _ = save_settings_inner(state_dir, &loaded.settings);
    }
}

pub fn finish_pending_cleanup(
    state_dir: &Path,
    vault_path: &Path,
    now: u64,
) -> Result<bool, String> {
    let loaded = load_settings_checked(state_dir);
    if !loaded.settings.cleanup_pending {
        return Ok(false);
    }
    let result = (|| -> Result<(), String> {
        if vault_path.exists() {
            run_sensitive_cleanup(state_dir, vault_path, now)?;
        }
        Ok(())
    })();
    let mut settings = load_settings(state_dir);
    match result {
        Ok(()) => {
            settings.cleanup_pending = false;
            if settings
                .failure
                .as_ref()
                .is_some_and(|failure| failure.target == "local")
            {
                settings.failure = None;
            }
            let _ = save_settings(state_dir, &settings);
            Ok(true)
        }
        Err(error) => {
            settings.failure = Some(Failure {
                target: "local".into(),
                when: now,
                message: crate::text::safe_text(&error),
            });
            let _ = save_settings(state_dir, &settings);
            Err(error)
        }
    }
}

pub fn backup_info(state_dir: &Path, _vault_path: &Path, now: u64) -> BackupInfo {
    let loaded = load_settings_checked(state_dir);
    let local_dir = backups_dir(state_dir);
    let local_newest = local_newest(state_dir);
    let chosen = loaded.settings.chosen.clone();
    let chosen_newest = loaded
        .settings
        .chosen_newest_name
        .as_ref()
        .map(|name| BackupFile {
            name: name.clone(),
            path: chosen
                .as_ref()
                .map(|folder| Path::new(folder).join(name))
                .unwrap_or_else(|| PathBuf::from(name)),
            modified: loaded.settings.chosen_newest_modified,
            size: loaded.settings.chosen_newest_size,
        });
    let missing_since = if chosen
        .as_deref()
        .is_some_and(|folder| !fs::metadata(folder).is_ok_and(|m| m.is_dir()))
    {
        loaded.settings.missing_since.or(Some(now))
    } else {
        None
    };
    BackupInfo {
        local_dir,
        local_newest,
        chosen,
        chosen_newest,
        missing_since,
        failure: loaded.settings.failure,
        settings_unreadable: loaded.unreadable,
    }
}

pub fn status_data(
    state_dir: &Path,
    settings: &Settings,
    settings_unreadable: bool,
    now: u64,
) -> BackupStatusData {
    let local_dir = backups_dir(state_dir);
    let local_newest = local_newest(state_dir);
    let chosen = settings.chosen.clone();
    let chosen_newest = settings.chosen_newest_name.as_ref().map(|name| BackupFile {
        name: name.clone(),
        path: chosen
            .as_ref()
            .map(|folder| Path::new(folder).join(name))
            .unwrap_or_else(|| PathBuf::from(name)),
        modified: settings.chosen_newest_modified,
        size: settings.chosen_newest_size,
    });
    let missing_since = settings.missing_since;
    let advice = chosen_newest
        .as_ref()
        .is_none_or(|file| now.saturating_sub(file.modified) > ADVICE_AGE_SECS);
    BackupStatusData {
        local_dir: local_dir.to_string_lossy().into_owned(),
        local_newest,
        chosen: settings.chosen.clone(),
        chosen_newest,
        missing_since,
        failure: settings.failure.clone(),
        settings_unreadable,
        any_chosen_folder: settings.chosen.clone().or(settings.last_chosen.clone()),
        advice,
    }
}
