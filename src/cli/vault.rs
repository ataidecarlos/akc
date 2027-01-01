use super::*;

fn count_grant_files(state_dir: &Path) -> u32 {
    let dir = grant_codec::grants_dir(state_dir);
    let Ok(entries) = fs::read_dir(&dir) else {
        return 0;
    };
    let mut count = 0u32;
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(file_name) = file_name.to_str() else {
            continue;
        };
        let Some(name) = file_name.strip_suffix("-grant") else {
            continue;
        };
        if grant_codec::valid_grant_name(name)
            && grant_codec::read_grant_credentials(state_dir, name).is_ok()
        {
            count += 1;
        }
    }
    count
}

pub(super) fn cmd_init() -> i32 {
    let state_dir = match state_dir_or_error() {
        Ok(dir) => dir,
        Err(code) => return code,
    };
    if let Err(code) = ensure_state_dir_or_error(&state_dir) {
        return code;
    }
    if state::vault_path(&state_dir).exists() {
        eprintln!(
            "Error: a vault already exists in {}. Nothing was changed.",
            safe_path(&state_dir.to_string_lossy())
        );
        eprintln!("Run: {BIN_NAME} status");
        return 1;
    }

    let chosen = match choose_new_password(
        "Welcome to akc. You'll need to remember one password. Here is a strong one:",
        "Nothing was created.",
    ) {
        Ok(chosen) => chosen,
        Err(code) => return code,
    };
    let recovery = RecoveryCode::generate();
    if let Err(code) = show_recovery_and_confirm(
        &recovery,
        "Write down your recovery code. It is the only way back in if you forget your password.",
        "That does not match the last 4 characters. Nothing was created. Try again.",
    ) {
        return code;
    }

    let request = Request::Init {
        password: zeroize::Zeroizing::new(chosen.as_bytes().to_vec()),
        recovery_code: zeroize::Zeroizing::new(recovery.formatted()),
    };
    drop(chosen);
    match send_unknown(
        &state_dir,
        request,
        "",
        "The vault may or may not have been created.",
        "akc status",
    ) {
        Ok(Response::Ok) => {
            println!();
            println!("Your vault is ready. Project 'default' is approved for 8 hours.");
            println!("Try: {BIN_NAME} set GITHUB_TOKEN");
            0
        }
        Ok(other) => unexpected_changing(&other),
        Err(code) => code,
    }
}

pub(super) fn cmd_approve(args: ApproveArgs) -> i32 {
    let for_secs = match grant_codec::parse_approval_for(&args.for_duration) {
        Ok(seconds) => seconds,
        Err(_) => {
            return usage_error_for(Some("approve"), "--for must be a duration from 1m to 8h");
        }
    };
    let duration_words = format_span_words(for_secs);
    let state_dir = match state_dir_or_error() {
        Ok(dir) => dir,
        Err(code) => return code,
    };
    if let Err(code) = require_vault_exists(&state_dir, "approved") {
        return code;
    }
    let file = match load_project_file_for_command() {
        Ok(file) => file,
        Err(message) => {
            return emit_error(
                json::FAILED,
                1,
                &format!("{}. Nothing was approved.", safe_text(&message)),
                None,
            );
        }
    };
    let explicit = args.project_arg.or(args.project);
    let project_from_cli = explicit.is_some();
    let project = explicit
        .clone()
        .or_else(|| file.as_ref().and_then(|f| f.project.clone()))
        .unwrap_or_else(|| "default".to_owned());
    let folder = match &file {
        Some(file) => match folder_of_project_file(file) {
            Ok(folder) => Some(folder),
            Err(message) => {
                return emit_error(
                    json::FAILED,
                    1,
                    &format!("{}. Nothing was approved.", safe_text(&message)),
                    None,
                );
            }
        },
        None => None,
    };
    let mut new_folder = false;
    if let Some(folder) = &folder {
        let status_request = Request::FolderStatus {
            folder: folder.clone(),
            project: project.clone(),
        };
        match send(&state_dir, status_request, "Nothing was approved.") {
            Ok(Response::FolderStatus(exists)) => new_folder = !exists,
            Ok(other) => return unexpected(&other),
            Err(code) => return code,
        }
    }
    if new_folder && let Some(folder) = &folder {
        eprintln!(
            "This folder wants to use the project '{}' for the first time:",
            safe_text(&project)
        );
        eprintln!();
        eprintln!("    {}", safe_path(folder));
        eprintln!();
        eprintln!(
            "Allow it only if you trust the code in it. It will be able to use every secret in '{}'.",
            safe_text(&project)
        );
        if project == "default" {
            eprintln!(
                "Tip: 'default' is shared by everything you have not sorted. To give this folder its own project, press Ctrl-C and run: {BIN_NAME} project add NAME"
            );
            eprintln!("Put project = \"NAME\" in .akc.toml.");
        }
        eprintln!("Type your vault password to allow it, or press Ctrl-C to refuse:");
    }
    let password = match read_password_or_error("Vault password: ") {
        Ok(password) => password,
        Err(code) => return code,
    };
    let normalized = password_rules::normalize(&password);
    let request = Request::Approve {
        project: project.clone(),
        password: zeroize::Zeroizing::new(normalized.as_bytes().to_vec()),
        folder,
        folder_text_shown: new_folder,
        duration_secs: for_secs,
    };
    drop(password);
    drop(normalized);
    match send_unknown(
        &state_dir,
        request,
        "Nothing was approved.",
        "The approval may or may not have happened.",
        "akc status",
    ) {
        Ok(Response::Approved {
            damaged_values,
            damaged_projects,
        }) => {
            if new_folder {
                println!(
                    "Allowed this folder to use '{}', and approved '{}' for {}.",
                    safe_text(&project),
                    safe_text(&project),
                    duration_words
                );
            } else {
                println!("Approved '{}' for {}.", safe_text(&project), duration_words);
            }
            if damaged_values > 0 {
                let (noun, verb, pronoun) = if damaged_values == 1 {
                    ("value", "is", "it")
                } else {
                    ("values", "are", "them")
                };
                eprintln!(
                    "Warning: {damaged_values} {noun} in your vault {verb} damaged. An older backup may still have {pronoun}: {BIN_NAME} backup"
                );
            }
            if damaged_projects > 0 {
                let (noun, verb, pronoun) = if damaged_projects == 1 {
                    ("project", "is", "it")
                } else {
                    ("projects", "are", "them")
                };
                eprintln!(
                    "Warning: {damaged_projects} other {noun} in your vault {verb} damaged. An older backup may still have {pronoun}: {BIN_NAME} backup"
                );
            }
            0
        }
        Ok(Response::WrongPassword) => wrong_password("Nothing was approved."),
        Ok(Response::FolderNotStored(reason)) => {
            eprintln!(
                "Error: project '{}' is approved for {}, but this folder is not allowed to use it: {}",
                safe_text(&project),
                duration_words,
                safe_text(&reason)
            );
            3
        }
        Ok(Response::FolderNotAllowedYet) => {
            let again = if project_from_cli {
                format!("{BIN_NAME} approve {}", safe_text(&project))
            } else {
                format!("{BIN_NAME} approve")
            };
            eprintln!(
                "Error: project '{}' is approved for {}, but this folder is not allowed to use it yet.",
                safe_text(&project),
                duration_words
            );
            eprintln!("Run: {again}");
            3
        }
        Ok(other) => unexpected_changing(&other),
        Err(code) => code,
    }
}

pub(super) fn print_approval_rows(items: &[(String, u64)]) {
    if items.is_empty() {
        println!("No approved projects.");
        return;
    }
    let rows: Vec<(String, String)> = items
        .iter()
        .map(|(project, secs)| {
            (
                safe_text(project),
                format_duration(Duration::from_secs(*secs)),
            )
        })
        .collect();
    let width = rows
        .iter()
        .map(|(project, _)| project.chars().count())
        .max()
        .unwrap_or(0)
        .max("PROJECT".len());
    println!("{:<width$}  TIME LEFT", "PROJECT");
    for (project, time_left) in rows {
        println!("{:<width$}  {time_left}", project);
    }
}

pub(super) fn cmd_status(args: StatusArgs) -> i32 {
    let state_dir = match state_dir_or_error() {
        Ok(dir) => dir,
        Err(code) => return code,
    };
    if !state::vault_path(&state_dir).exists() {
        if args.json {
            json::print_document(&serde_json::json!({
                "vault": null,
                "projects": [],
                "activity_missing": false,
                "grants": 0,
                "backup": null
            }));
        } else {
            println!("No vault yet. Create one with: {BIN_NAME} init");
        }
        return 0;
    }
    match send(&state_dir, Request::Status, "") {
        Ok(Response::Status {
            items,
            activity_missing,
        }) => {
            let now = unix_now_secs();
            let grants = count_grant_files(&state_dir);
            if args.json {
                let projects: Vec<serde_json::Value> = items
                    .iter()
                    .map(|(project, secs)| {
                        serde_json::json!({
                            "project": project,
                            "seconds_left": secs
                        })
                    })
                    .collect();
                let backup = query_backup_status(&state_dir)
                    .ok()
                    .flatten()
                    .map(|info| backup_status_json(&info, now))
                    .unwrap_or(serde_json::Value::Null);
                json::print_document(&serde_json::json!({
                    "vault": safe_path(&state_dir.to_string_lossy()),
                    "projects": projects,
                    "activity_missing": activity_missing,
                    "grants": grants,
                    "backup": backup
                }));
                return 0;
            }
            println!("Vault: {}", safe_path(&state_dir.to_string_lossy()));
            print_approval_rows(&items);
            if activity_missing {
                println!("Activity: some events are missing because they could not be recorded.");
            }
            print_grants_remaining(grants);
            print_status_backup_notices(&state_dir, now);
            0
        }
        Ok(other) => unexpected(&other),
        Err(code) => code,
    }
}

pub(super) fn cmd_lock() -> i32 {
    let state_dir = match state_dir_or_error() {
        Ok(dir) => dir,
        Err(code) => return code,
    };
    if !state::vault_path(&state_dir).exists() {
        println!("No vault yet. Create one with: {BIN_NAME} init");
        return 0;
    }
    match client::lock(&state_dir) {
        Ok(client::LockResult::NotRunning) => {
            println!("Locked. All approvals cleared.");
            print_grants_remaining(count_grant_files(&state_dir));
            0
        }
        Ok(client::LockResult::Locked(outcome)) => {
            println!("Locked. All approvals cleared.");
            let grants = outcome
                .grants_left
                .unwrap_or_else(|| count_grant_files(&state_dir));
            print_grants_remaining(grants);
            if let Some(seconds) = outcome.wait_secs {
                println!(
                    "The background process stays because wrong passwords are being counted. Wait {seconds} seconds, then try again."
                );
            }
            if outcome.finishing {
                println!("The background process is still finishing its work.");
            }
            0
        }
        Err(client::ClientError::NoAnswer) => {
            print_unknown("The vault may or may not be locked.", "akc status")
        }
        Err(error) => client_failure(&error, "The vault may or may not be locked."),
    }
}
