use super::*;

pub(super) fn valid_toml_env_key(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

pub(super) fn print_import_names(label: &str, names: &[String]) {
    if names.is_empty() {
        return;
    }
    println!("{label}: {}", names.len());
    for name in names {
        println!("  {}", safe_text(name));
    }
}

fn is_hex_64(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

pub(super) fn import_partial_failure(
    saved_new: &[String],
    saved_replaced: &[String],
    message: &str,
    code: &str,
    exit: i32,
) -> i32 {
    let total = saved_new.len() + saved_replaced.len();
    let message = finish_sentence(&safe_text(message));
    if json::mode() {
        let message = format!(
            "{message} Saved {total} secrets before stopping. Running the import again is safe."
        );
        return emit_error(code, exit, &message, None);
    }
    eprintln!(
        "Error: {message} Saved {total} secrets before stopping. Running the import again is safe."
    );
    print_import_names("Saved (new)", saved_new);
    print_import_names("Saved (replaced)", saved_replaced);
    exit
}

fn env_file_name(file: &str) -> bool {
    let name = Path::new(file)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("");
    name.starts_with(".env") || name.ends_with(".env")
}

fn print_import_not_approved(project: &str) -> i32 {
    let message = format!(
        "project '{}' is not approved, or there is no such project '{}'. Nothing was imported.",
        safe_text(project),
        safe_text(project)
    );
    if json::mode() {
        json::print_error(
            json::NOT_APPROVED,
            &message,
            Some(&format!("akc project add {}", safe_text(project))),
        );
        return 3;
    }
    eprintln!("Error: {message}");
    eprintln!("Run: {BIN_NAME} project add {}", safe_text(project));
    eprintln!("Try: {BIN_NAME} approve {}", safe_text(project));
    3
}

pub(super) fn cmd_import(args: ImportArgs) -> i32 {
    let file = args.file;
    let state_dir = match state_dir_or_error() {
        Ok(dir) => dir,
        Err(code) => return code,
    };
    if let Err(code) = require_vault_exists(&state_dir, "imported") {
        return code;
    }
    let bytes = match input::read_regular_file(Path::new(&file), input::IMPORT_FILE_LIMIT) {
        Ok(bytes) => zeroize::Zeroizing::new(bytes),
        Err(error) => {
            let code = if fs::metadata(Path::new(&file))
                .is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
            {
                json::NOT_FOUND
            } else {
                json::FAILED
            };
            return emit_error(
                code,
                1,
                &format!(
                    "could not read {}: {}. Nothing was imported.",
                    safe_path(&file),
                    safe_text(&error)
                ),
                None,
            );
        }
    };
    let is_env = !import_format::is_container(&bytes)
        && (import_format::is_probably_text(&bytes)
            || (args.key_file.is_none() && env_file_name(&file)));
    let (entries, duplicate_names, expansion_names, is_env_kind) = if is_env {
        match import_format::parse_env_bytes(&bytes) {
            Ok(parsed) => (
                parsed.entries,
                parsed.duplicate_names,
                parsed.expansion_names,
                true,
            ),
            Err(error) => {
                return emit_error(
                    json::FAILED,
                    1,
                    &format!("{} {}. Nothing was imported.", safe_path(&file), error),
                    None,
                );
            }
        }
    } else {
        let key = match &args.key_file {
            Some(path) => {
                let key_path = Path::new(path);
                match import_format::key_file_text(key_path) {
                    Ok(key) => key,
                    Err(error) => {
                        let not_found = matches!(
                            fs::metadata(key_path),
                            Err(ref error) if error.kind() == io::ErrorKind::NotFound
                        );
                        let message = if not_found {
                            if is_hex_64(path) {
                                "key file was not found. Nothing was imported.".to_owned()
                            } else {
                                format!(
                                    "key file '{}' was not found. Nothing was imported.",
                                    safe_text(path)
                                )
                            }
                        } else if is_hex_64(path) {
                            format!(
                                "could not read key file: {}. Nothing was imported.",
                                safe_text(&error)
                            )
                        } else {
                            format!(
                                "could not read key file '{}': {}. Nothing was imported.",
                                safe_text(path),
                                safe_text(&error)
                            )
                        };
                        let code = if not_found {
                            json::NOT_FOUND
                        } else {
                            json::FAILED
                        };
                        return emit_error(code, 1, &message, None);
                    }
                }
            }
            None => {
                if !io::stdin().is_terminal() {
                    return emit_error(
                        json::FAILED,
                        1,
                        "import needs --key-file KEYFILE for an akc 6 export without a terminal, or the file may be a .env file with a bad byte whose name does not start or end with .env. Nothing was imported.",
                        None,
                    );
                }
                eprintln!(
                    "This file could be an akc 6 export (enter its recovery key), or a .env file with a bad byte (rename it to start or end with .env and import it again)."
                );
                match read_password_or_error("Recovery key: ") {
                    Ok(key) => key,
                    Err(code) => return code,
                }
            }
        };
        match import_format::decrypt_export(&bytes, &key) {
            Ok(entries) => (entries, Vec::new(), Vec::new(), false),
            Err(error) => {
                return emit_error(
                    json::FAILED,
                    1,
                    &format!(
                        "could not read {}: {}. Nothing was imported.",
                        safe_path(&file),
                        safe_text(&error)
                    ),
                    None,
                );
            }
        }
    };
    if !duplicate_names.is_empty() {
        let shown: Vec<String> = duplicate_names.iter().map(|name| safe_text(name)).collect();
        eprintln!(
            "Warning: these keys appeared more than once; the last value wins: {}",
            shown.join(", ")
        );
    }
    if !expansion_names.is_empty() {
        let shown: Vec<String> = expansion_names.iter().map(|name| safe_text(name)).collect();
        eprintln!(
            "Warning: values for these names contain $VARIABLES and were kept as written (akc does not expand variables): {}",
            shown.join(", ")
        );
    }
    let mut too_long = Vec::new();
    for (name, value) in &entries {
        if let Err(message) = validate_secret_name(name) {
            return emit_error(
                json::FAILED,
                1,
                &format!("{}. Nothing was imported.", safe_text(&message)),
                None,
            );
        }
        if value.len() > import_format::MAX_IMPORT_VALUE {
            too_long.push(name.clone());
        }
    }
    let (project, folder) = match resolve_project_and_folder(args.project.as_deref()) {
        Ok(resolved) => resolved,
        Err(message) => {
            return emit_error(
                json::FAILED,
                1,
                &format!("{}. Nothing was imported.", safe_text(&message)),
                None,
            );
        }
    };
    let mut new_names = Vec::new();
    let mut replaced_names = Vec::new();
    let mut unchanged_names = Vec::new();
    let mut skipped_names = Vec::new();
    for (name, value) in &entries {
        if value.len() > import_format::MAX_IMPORT_VALUE {
            continue;
        }
        let request = Request::Set {
            project: project.clone(),
            name: name.clone(),
            value: zeroize::Zeroizing::new(value.to_vec()),
            replace: args.replace,
            folder: folder.clone(),
            dry_run: args.dry_run,
        };
        match client::send_request(&state_dir, request, true) {
            Ok(Response::SetSaved { replaced }) => {
                if replaced {
                    replaced_names.push(name.clone());
                } else {
                    new_names.push(name.clone());
                }
            }
            Ok(Response::SetUnchanged { .. }) => unchanged_names.push(name.clone()),
            Ok(Response::Exists) => skipped_names.push(name.clone()),
            Ok(Response::NotApproved) => {
                if args.dry_run || (new_names.is_empty() && replaced_names.is_empty()) {
                    return print_import_not_approved(&project);
                }
                return import_partial_failure(
                    &new_names,
                    &replaced_names,
                    "the project approval ended before the import finished",
                    json::NOT_APPROVED,
                    3,
                );
            }
            Ok(Response::FolderNotAllowed) => {
                if args.dry_run {
                    return print_folder_not_allowed(
                        &project,
                        folder.as_deref().unwrap_or(""),
                        "Nothing was imported.",
                        args.project.is_some(),
                    );
                }
                return import_partial_failure(
                    &new_names,
                    &replaced_names,
                    "the folder is no longer allowed to use this project",
                    json::FOLDER_NOT_ALLOWED,
                    3,
                );
            }
            Ok(Response::Error(message)) => {
                if args.dry_run {
                    return emit_error(
                        json::FAILED,
                        1,
                        &format!("{}. Nothing was imported.", safe_text(&message)),
                        None,
                    );
                }
                return import_partial_failure(
                    &new_names,
                    &replaced_names,
                    &message,
                    json::FAILED,
                    1,
                );
            }
            Ok(Response::NotFound(message)) => {
                if args.dry_run {
                    return emit_error(
                        json::NOT_FOUND,
                        1,
                        &format!("{}. Nothing was imported.", safe_text(&message)),
                        None,
                    );
                }
                return import_partial_failure(
                    &new_names,
                    &replaced_names,
                    &message,
                    json::NOT_FOUND,
                    1,
                );
            }
            Ok(other) => {
                let message = "akc got an answer it does not understand. The background process may be an older version. Nothing was changed.".to_owned();
                let _ = other;
                if args.dry_run {
                    return emit_error(
                        json::FAILED,
                        1,
                        &format!("{message} Nothing was imported."),
                        Some("akc lock"),
                    );
                }
                return import_partial_failure(
                    &new_names,
                    &replaced_names,
                    &message,
                    json::FAILED,
                    1,
                );
            }
            Err(error) => {
                if let client::ClientError::OtherVersion { version } = &error {
                    return print_other_version(version);
                }
                if args.dry_run {
                    return emit_error(
                        json::FAILED,
                        1,
                        &format!(
                            "{}. Nothing was imported.",
                            clean_os_error(&error.to_string())
                        ),
                        None,
                    );
                }
                let message = clean_os_error(&error.to_string());
                return import_partial_failure(
                    &new_names,
                    &replaced_names,
                    &message,
                    json::FAILED,
                    1,
                );
            }
        }
    }
    if args.json {
        if is_env_kind {
            eprintln!(
                "Warning: your secrets are still readable in {}. Delete it when you have checked them.",
                safe_path(&file)
            );
        }
        json::print_document(&serde_json::json!({
            "project": project,
            "dry_run": args.dry_run,
            "new": new_names,
            "replaced": replaced_names,
            "unchanged": unchanged_names,
            "skipped_different": skipped_names,
            "skipped_too_long": too_long
        }));
        return 0;
    }
    if args.dry_run {
        print_import_names("Would save (new)", &new_names);
        print_import_names("Would replace", &replaced_names);
    } else {
        print_import_names("Saved (new)", &new_names);
        print_import_names("Saved (replaced)", &replaced_names);
    }
    print_import_names("Unchanged", &unchanged_names);
    print_import_names("Skipped (different value; use --replace)", &skipped_names);
    print_import_names("Skipped (value too long; limit is 60 KiB)", &too_long);
    if args.dry_run {
        println!("Dry run: nothing was saved.");
    }
    if is_env_kind {
        println!(
            "Your secrets are still readable in {}. Delete it when you have checked them.",
            safe_path(&file)
        );
    }
    let usable: Vec<&str> = entries
        .iter()
        .filter(|(_, value)| value.len() <= import_format::MAX_IMPORT_VALUE)
        .map(|(name, _)| name.as_str())
        .collect();
    if !usable.is_empty() {
        println!();
        println!("For .akc.toml (so run provides them):");
        println!("project = \"{}\"", safe_text(&project));
        println!("[env]");
        for name in usable {
            if valid_toml_env_key(name) {
                println!("{} = \"{}\"", name, safe_text(name));
            }
        }
    }
    0
}
