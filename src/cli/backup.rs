use super::*;

pub(super) fn format_age(seconds: u64) -> String {
    format!("{} ago", format_span_words(seconds))
}

pub(super) fn query_backup_status(
    state_dir: &Path,
) -> Result<Option<BackupStatusInfo>, client::ClientError> {
    match client::send_request(state_dir, Request::BackupStatus, true) {
        Ok(Response::BackupStatus(info)) => Ok(Some(*info)),
        Ok(_) => Ok(None),
        Err(error) => Err(error),
    }
}

fn backup_file_json(file: &Option<crate::protocol::BackupFileInfo>) -> serde_json::Value {
    match file {
        Some(file) => serde_json::json!({
            "name": file.name,
            "modified": format_timestamp_json(file.modified),
            "size": file.size
        }),
        None => serde_json::Value::Null,
    }
}

pub(super) fn backup_status_json(info: &BackupStatusInfo, _now: u64) -> serde_json::Value {
    let last_failure = match &info.failure_target {
        Some(target) => serde_json::json!({
            "target": target,
            "when": format_timestamp_json(info.failure_when),
            "message": info.failure_message
        }),
        None => serde_json::Value::Null,
    };
    serde_json::json!({
        "local_dir": info.local_dir,
        "local_newest": backup_file_json(&info.local_newest),
        "chosen": info.chosen,
        "chosen_newest": backup_file_json(&info.chosen_newest),
        "missing_since": info.missing_since.map(format_timestamp_json),
        "last_failure": last_failure,
        "settings_unreadable": info.settings_unreadable,
        "advice": info.advice
    })
}

pub(super) fn print_backup_details(
    state_dir: &Path,
    vault_path: &Path,
    now: u64,
    as_json: bool,
) -> i32 {
    let info = match query_backup_status(state_dir) {
        Ok(Some(info)) => info,
        Ok(None) => return emit_error(json::FAILED, 1, "could not read the backup status.", None),
        Err(error) => return client_failure(&error, "Nothing was backed up."),
    };
    if as_json {
        if info.settings_unreadable {
            eprintln!("Warning: backup settings were unreadable.");
        }
        let mut document = backup_status_json(&info, now);
        if let Some(object) = document.as_object_mut() {
            object.insert(
                "vault".into(),
                serde_json::Value::String(safe_path(&vault_path.to_string_lossy())),
            );
        }
        json::print_document(&document);
        return 0;
    }
    if info.settings_unreadable {
        println!("Warning: backup settings were unreadable.");
    }
    println!("Vault: {}", safe_path(&vault_path.to_string_lossy()));
    println!("Local backups: {}", safe_path(&info.local_dir));
    match &info.local_newest {
        Some(file) => println!(
            "Newest local copy: {} ({})",
            safe_text(&file.name),
            format_age(now.saturating_sub(file.modified))
        ),
        None => println!("Newest local copy: never"),
    }
    match &info.chosen {
        Some(folder) => {
            println!("Chosen folder: {}", safe_path(folder));
            if let Some(since) = info.missing_since {
                println!(
                    "Chosen folder is missing since {}.",
                    format_timestamp(since)
                );
            }
            match &info.chosen_newest {
                Some(file) => println!(
                    "Newest chosen copy: {} ({})",
                    safe_text(&file.name),
                    format_age(now.saturating_sub(file.modified))
                ),
                None => println!("Newest chosen copy: never"),
            }
        }
        None => println!("Chosen folder: not set"),
    }
    if let Some(target) = &info.failure_target {
        let _ = target;
        println!(
            "Last backup failed ({}): {}",
            format_timestamp(info.failure_when),
            safe_text(&info.failure_message)
        );
    }
    0
}

pub(super) fn print_status_backup_notices(state_dir: &Path, _now: u64) {
    if !state::vault_path(state_dir).exists() {
        return;
    }
    let Ok(Some(info)) = query_backup_status(state_dir) else {
        return;
    };
    if let (Some(folder), Some(since)) = (&info.chosen, info.missing_since) {
        println!(
            "Backup folder '{}' is missing since {}.",
            safe_path(folder),
            format_timestamp(since)
        );
    }
    if info.failure_target.is_some() {
        println!(
            "Last backup failed ({}): {}",
            format_timestamp(info.failure_when),
            safe_text(&info.failure_message)
        );
    }
    if info.advice {
        println!(
            "Advice: no backup outside the state folder is newer than 7 days; run: akc backup --to FOLDER (for example a USB stick or synced folder)."
        );
    }
}

pub(super) fn print_sensitive_notices_from_info(info: Option<&BackupStatusInfo>, kind: &str) {
    if let Some(info) = info {
        if let Some(folder) = &info.any_chosen_folder {
            match kind {
                "password" => eprintln!(
                    "Warning: older copies in {} still open with the old password.",
                    safe_path(folder)
                ),
                "revoke" => eprintln!(
                    "Warning: older copies in {} still hold secrets the revoked grant could read; they still work with the revoked grant.",
                    safe_path(folder)
                ),
                _ => eprintln!(
                    "Warning: older copies in {} still hold the deleted secret.",
                    safe_path(folder)
                ),
            }
        }
        if info.failure_target.as_deref() == Some("local") {
            let folder = safe_path(&info.local_dir);
            eprintln!(
                "Warning: backup clean-up failed in {}: {}.",
                folder,
                safe_text(&info.failure_message)
            );
            match kind {
                "password" => eprintln!(
                    "Older copies in {} still open with the old password.",
                    folder
                ),
                "revoke" => eprintln!(
                    "Older copies in {} still work with the revoked grant.",
                    folder
                ),
                _ => eprintln!("Older copies in {} still hold the deleted secret.", folder),
            }
        }
    }
}

pub(super) fn print_sensitive_backup_notices(state_dir: &Path, kind: &str) {
    let info = query_backup_status(state_dir).ok().flatten();
    print_sensitive_notices_from_info(info.as_ref(), kind);
}

fn print_backup_done_json(
    local: Option<String>,
    local_error: Option<String>,
    chosen: Option<String>,
    chosen_error: Option<String>,
    chosen_not_finished: Option<String>,
    chosen_folder: Option<Option<String>>,
) -> i32 {
    let mut document = serde_json::json!({
        "local": local,
        "local_error": local_error,
        "chosen": chosen,
        "chosen_error": chosen_error,
        "chosen_not_finished": chosen_not_finished
    });
    if let Some(folder) = chosen_folder
        && let Some(object) = document.as_object_mut()
    {
        object.insert(
            "chosen_folder".into(),
            match folder {
                Some(folder) => serde_json::Value::String(folder),
                None => serde_json::Value::Null,
            },
        );
    }
    json::print_document(&document);
    if document["local_error"].is_null() && document["chosen_error"].is_null() {
        0
    } else {
        1
    }
}

pub(super) fn print_backup_done(
    local: Option<String>,
    local_error: Option<String>,
    chosen: Option<String>,
    chosen_error: Option<String>,
    chosen_not_finished: Option<String>,
) -> i32 {
    let mut failed = false;
    if let Some(error) = local_error {
        eprintln!(
            "Error: local backup failed: {}",
            safe_text(&clean_os_error(&error))
        );
        failed = true;
    } else if let Some(path) = local {
        println!("Local backup: {}", safe_path(&path));
    }
    if let Some(path) = chosen {
        println!("Chosen folder backup: {}", safe_path(&path));
    }
    if let Some(error) = chosen_error {
        eprintln!(
            "Error: chosen folder backup failed: {}",
            safe_text(&clean_os_error(&error))
        );
        failed = true;
    }
    if let Some(folder) = chosen_not_finished {
        eprintln!(
            "Warning: the copy in {} is not finished yet; run: {BIN_NAME} backup to see when it is done.",
            safe_path(&folder)
        );
    }
    if failed { 1 } else { 0 }
}

pub(super) fn cmd_backup(args: BackupArgs) -> i32 {
    let (action_now, json_now) = match &args.action {
        Some(BackupAction::Now { json }) => (true, *json),
        None => (false, false),
    };
    if action_now && args.to.is_some() {
        return usage_error_for(
            Some("backup"),
            "backup takes only 'now' or '--to <FOLDER>', not both",
        );
    }
    if args.to.as_deref() == Some("") {
        return usage_error_for(Some("backup"), "--to needs a folder path or none");
    }
    let state_dir = match state_dir_or_error() {
        Ok(dir) => dir,
        Err(code) => return code,
    };
    let vault_path = state::vault_path(&state_dir);
    if !vault_path.exists() {
        return emit_error(
            json::NO_VAULT,
            1,
            "no vault found. Nothing was backed up.",
            Some("akc init"),
        );
    }
    let now = unix_now_secs();
    let as_json = args.json || json_now;
    if action_now {
        return match send(&state_dir, Request::BackupNow, "Nothing was backed up.") {
            Ok(Response::BackupDone {
                local,
                local_error,
                chosen,
                chosen_error,
                chosen_not_finished,
            }) => {
                if as_json {
                    print_backup_done_json(
                        local,
                        local_error,
                        chosen,
                        chosen_error,
                        chosen_not_finished,
                        None,
                    )
                } else {
                    print_backup_done(
                        local,
                        local_error,
                        chosen,
                        chosen_error,
                        chosen_not_finished,
                    )
                }
            }
            Ok(other) => unexpected_changing(&other),
            Err(code) => code,
        };
    }
    if let Some(folder) = args.to {
        if folder == "none" {
            return match send_prefixed(
                &state_dir,
                Request::BackupSetFolder { folder: None },
                "could not save the backup setting",
            ) {
                Ok(Response::Ok) => {
                    if as_json {
                        json::print_document(&serde_json::json!({ "chosen_folder": null }));
                        0
                    } else {
                        println!(
                            "Chosen backup folder cleared. Existing copies were left in place."
                        );
                        0
                    }
                }
                Ok(other) => unexpected_changing(&other),
                Err(code) => code,
            };
        }
        let path = PathBuf::from(&folder);
        if !fs::metadata(&path).is_ok_and(|metadata| metadata.is_dir()) {
            return emit_error(
                json::FAILED,
                1,
                &format!(
                    "backup folder '{}' is not available. Nothing was changed.",
                    safe_text(&folder)
                ),
                None,
            );
        }
        let canonical = match fs::canonicalize(&path) {
            Ok(path) => path,
            Err(error) => {
                return emit_error(
                    json::FAILED,
                    1,
                    &format!(
                        "backup folder '{}' is not available: {}. Nothing was changed.",
                        safe_text(&folder),
                        safe_text(&clean_os_error(&error.to_string()))
                    ),
                    None,
                );
            }
        };
        let chosen_folder = strip_windows_prefix(&canonical.to_string_lossy()).to_owned();
        return match send_prefixed(
            &state_dir,
            Request::BackupSetFolder {
                folder: Some(chosen_folder.clone()),
            },
            "could not save the backup setting",
        ) {
            Ok(Response::BackupDone {
                local,
                local_error,
                chosen: chosen_path,
                chosen_error,
                chosen_not_finished,
            }) => {
                if as_json {
                    print_backup_done_json(
                        local,
                        local_error,
                        chosen_path,
                        chosen_error,
                        chosen_not_finished,
                        Some(Some(chosen_folder)),
                    )
                } else {
                    println!("Chosen backup folder: {}", safe_path(&chosen_folder));
                    print_backup_done(
                        local,
                        local_error,
                        chosen_path,
                        chosen_error,
                        chosen_not_finished,
                    )
                }
            }
            Ok(other) => unexpected_changing(&other),
            Err(code) => code,
        };
    }
    print_backup_details(&state_dir, &vault_path, now, as_json)
}

fn print_restore_error(message: &str) -> i32 {
    let message = clean_os_error(message);
    if message.contains("Nothing was changed.") {
        eprintln!("Error: {}", safe_text(&message));
    } else if message.ends_with('.') {
        eprintln!("Error: {} Nothing was changed.", safe_text(&message));
    } else {
        eprintln!("Error: {}. Nothing was changed.", safe_text(&message));
    }
    1
}

pub(super) fn cmd_restore(args: RestoreArgs) -> i32 {
    let file = args.file;
    let recovery_code = args.recovery_code;
    let state_dir = match state_dir_or_error() {
        Ok(dir) => dir,
        Err(code) => return code,
    };
    if let Err(error) = input::check_regular_file(Path::new(&file), input::VAULT_FILE_LIMIT) {
        eprintln!(
            "Error: could not read backup file '{}': {}. Nothing was changed.",
            safe_path(&file),
            safe_text(&error)
        );
        if let Some(backup) = backup_store::local_newest(&state_dir) {
            eprintln!(
                "Try: akc restore {}",
                safe_path(&backup.path.to_string_lossy())
            );
        }
        return 1;
    }
    let source = match fs::canonicalize(&file) {
        Ok(path) => strip_windows_prefix(&path.to_string_lossy()).to_owned(),
        Err(_) => file.clone(),
    };
    if !io::stdin().is_terminal() {
        match client::send_request(
            &state_dir,
            Request::InspectBackup {
                source: source.clone(),
            },
            true,
        ) {
            Ok(Response::Ok) => {}
            Ok(Response::Error(message)) => return print_restore_error(&message),
            Ok(Response::NotFound(message)) => return print_restore_error(&message),
            Ok(other) => return unexpected(&other),
            Err(error) => return client_failure(&error, "Nothing was changed."),
        }
        eprintln!("Error: restore needs an interactive terminal. Nothing was changed.");
        return 1;
    }
    let auth = if recovery_code {
        let input = match read_password_or_error("Recovery code: ") {
            Ok(value) => value,
            Err(code) => return code,
        };
        RestoreAuth::RecoveryCode(zeroize::Zeroizing::new(input.as_str().to_owned()))
    } else {
        let password = match read_password_or_error("Vault password: ") {
            Ok(value) => value,
            Err(code) => return code,
        };
        let normalized = password_rules::normalize(&password);
        RestoreAuth::Password(zeroize::Zeroizing::new(normalized.as_bytes().to_vec()))
    };
    let check_request = match &auth {
        RestoreAuth::RecoveryCode(code) => Request::CheckBackupRecovery {
            source: source.clone(),
            code: code.clone(),
        },
        RestoreAuth::Password(password) => Request::CheckBackupPassword {
            source: source.clone(),
            password: password.clone(),
        },
    };
    let (projects, damaged_values, sha256, file_date) =
        match client::send_request(&state_dir, check_request, true) {
            Ok(Response::BackupChecked {
                projects,
                damaged_values,
                sha256,
                file_date,
            }) => (projects, damaged_values, sha256, file_date),
            Ok(Response::WrongPassword) => return wrong_password("Nothing was changed."),
            Ok(Response::WrongRecoveryCode) => return wrong_recovery("Nothing was changed."),
            Ok(Response::Error(message)) => return print_restore_error(&message),
            Ok(Response::NotFound(message)) => return print_restore_error(&message),
            Ok(other) => return unexpected(&other),
            Err(error) => return client_failure(&error, "Nothing was changed."),
        };
    println!("Backup: {}", safe_path(&file));
    println!("File date: {}", format_timestamp(file_date));
    println!("Projects: {projects}");
    if damaged_values > 0 {
        let (noun, verb) = if damaged_values == 1 {
            ("value", "is")
        } else {
            ("values", "are")
        };
        eprintln!(
            "Warning: {damaged_values} {noun} in this backup {verb} damaged and will be lost."
        );
    }
    let vault_path = state::vault_path(&state_dir);
    let had_vault = vault_path.exists();
    let predicted = backup_store::datetime_string(unix_now_secs());
    if had_vault {
        println!("The present vault will be kept as backups/before-restore-{predicted}.akcbak");
    } else {
        println!("No vault is present now; this backup will become the vault.");
    }
    let confirmation = match terminal::read_line("Type RESTORE to continue: ") {
        Ok(value) => value,
        Err(terminal::TerminalError::Interrupted) => return 130,
        Err(error) => {
            eprintln!("Error: {}", clean_os_error(&error.to_string()));
            return 1;
        }
    };
    if confirmation.trim() != "RESTORE" {
        eprintln!("Error: restore cancelled. Nothing was changed.");
        return 130;
    }
    let request = Request::Restore {
        source,
        auth,
        expected_sha256: sha256,
    };
    match client::send_request(&state_dir, request, true) {
        Ok(Response::Restored { missing_grants }) => {
            if had_vault
                && let Some(path) = backup_store::newest_before_restore(&state_dir)
                && let Some(name) = path.file_name().and_then(|name| name.to_str())
            {
                println!("The present vault was kept as backups/{}.", safe_text(name));
            }
            println!("Restored the backup.");
            println!(
                "All approvals have ended. Grants revoked and passwords changed after this backup are back as they were then."
            );
            if !missing_grants.is_empty() {
                println!(
                    "A grant whose key file was deleted since then stays unusable. Revoke it and create it again."
                );
                println!("Missing grant key files:");
                for name in &missing_grants {
                    println!("  {}", safe_text(name));
                }
            }
            0
        }
        Ok(Response::WrongPassword) => wrong_password("Nothing was changed."),
        Ok(Response::WrongRecoveryCode) => wrong_recovery("Nothing was changed."),
        Ok(Response::Error(message)) => print_restore_error(&message),
        Ok(Response::NotFound(message)) => print_restore_error(&message),
        Ok(other) => unexpected_changing(&other),
        Err(client::ClientError::NoAnswer) => {
            print_unknown("The restore may or may not have happened.", "akc status")
        }
        Err(client::ClientError::OtherVersion { version }) => print_other_version(&version),
        Err(error) => fail(&error.to_string(), "Nothing was changed."),
    }
}
