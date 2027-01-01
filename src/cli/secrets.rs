use super::*;

pub(super) fn print_not_approved(project: &str, action: &str) -> i32 {
    let message = format!("Project '{}' is not approved. {action}", safe_text(project));
    if json::mode() {
        json::print_error(
            json::NOT_APPROVED,
            &message,
            Some(&format!("akc approve {}", safe_text(project))),
        );
        return 3;
    }
    eprintln!("Error: {message}");
    eprintln!("Run: {BIN_NAME} approve {}", safe_text(project));
    3
}

pub(super) fn print_deleted_secrets(project: &str, names: &[String], action: &str) -> i32 {
    if json::mode() {
        let shown: Vec<String> = names.iter().map(|name| safe_text(name)).collect();
        let message = format!(
            "Secret '{}' in project '{}' was deleted. {action}",
            shown.join("', '"),
            safe_text(project)
        );
        let fix = names.first().map(|name| {
            format!(
                "akc undo {} --project {}",
                safe_text(name),
                safe_text(project)
            )
        });
        json::print_error(json::NOT_FOUND, &message, fix.as_deref());
        return 1;
    }
    for name in names {
        eprintln!(
            "Error: Secret '{}' in project '{}' was deleted. {action} Restore it with: {BIN_NAME} undo {} --project {}",
            safe_text(name),
            safe_text(project),
            safe_text(name),
            safe_text(project)
        );
    }
    1
}

fn print_secret(name: &str, project: &str, value: &[u8], as_json: bool) -> i32 {
    if as_json {
        let mut document = serde_json::Map::new();
        document.insert("name".into(), serde_json::Value::String(name.to_owned()));
        document.insert(
            "project".into(),
            serde_json::Value::String(project.to_owned()),
        );
        match std::str::from_utf8(value) {
            Ok(text) => {
                document.insert("value".into(), serde_json::Value::String(text.to_owned()));
            }
            Err(_) => {
                document.insert(
                    "value_base64".into(),
                    serde_json::Value::String(json::base64(value)),
                );
            }
        }
        json::print_document(&serde_json::Value::Object(document));
        0
    } else {
        write_secret(value)
    }
}

pub(super) fn cmd_get(args: GetArgs, grant: Option<&str>) -> i32 {
    let name = args.name.as_str();
    if let Err(message) = validate_secret_name(name) {
        return usage_error_for(Some("get"), &message);
    }
    let state_dir = match state_dir_or_error() {
        Ok(dir) => dir,
        Err(code) => return code,
    };
    if let Err(code) = require_vault_exists(&state_dir, "read") {
        return code;
    }
    if let Some(grant_name) = grant {
        let file = match load_project_file_for_command() {
            Ok(file) => file,
            Err(message) => {
                return emit_error(
                    json::FAILED,
                    1,
                    &format!("{}. Nothing was output.", safe_text(&message)),
                    None,
                );
            }
        };
        let requested_project = args
            .project
            .clone()
            .or_else(|| file.and_then(|file| file.project));
        let credentials = match load_grant_credentials_or_refusal(&state_dir, grant_name) {
            Ok(credentials) => credentials,
            Err(code) => return code,
        };
        let request = Request::GrantGet {
            grant: credentials,
            grant_name: grant_name.to_owned(),
            project: requested_project.clone(),
            name: name.to_owned(),
        };
        let response =
            match send_grant(&state_dir, request, grant_name, "Nothing was output.", None) {
                Ok(response) => response,
                Err(code) => return code,
            };
        return match response {
            Response::Secret { project, value } => print_secret(name, &project, &value, args.json),
            Response::SecretsDeleted { project, names } => {
                print_deleted_secrets(&project, &names, "Nothing was output.")
            }
            other => unexpected(&other),
        };
    }
    let (project, folder) = match resolve_project_and_folder(args.project.as_deref()) {
        Ok(resolved) => resolved,
        Err(message) => {
            return emit_error(
                json::FAILED,
                1,
                &format!("{}. Nothing was output.", safe_text(&message)),
                None,
            );
        }
    };
    let request = Request::Get {
        project: project.clone(),
        name: name.to_owned(),
        folder: folder.clone(),
    };
    match send(&state_dir, request, "Nothing was output.") {
        Ok(Response::Secret { project, value }) => print_secret(name, &project, &value, args.json),
        Ok(Response::SecretsDeleted { project, names }) => {
            print_deleted_secrets(&project, &names, "Nothing was output.")
        }
        Ok(Response::NotApproved) => print_not_approved(&project, "Nothing was read."),
        Ok(Response::FolderNotAllowed) => print_folder_not_allowed(
            &project,
            folder.as_deref().unwrap_or(""),
            "Nothing was read.",
            false,
        ),
        Ok(other) => unexpected(&other),
        Err(code) => code,
    }
}

pub(super) fn write_secret(value: &[u8]) -> i32 {
    let mut stdout = io::stdout().lock();
    let result = stdout.write_all(value).and_then(|()| {
        if value.ends_with(b"\n") {
            Ok(())
        } else {
            stdout.write_all(b"\n")
        }
    });
    if let Err(e) = result.and_then(|()| stdout.flush()) {
        if e.kind() == io::ErrorKind::BrokenPipe
            || matches!(e.raw_os_error(), Some(32) | Some(109) | Some(232))
        {
            return if cfg!(unix) { 141 } else { 0 };
        }
        eprintln!("Error: {}", clean_os_error(&e.to_string()));
        return 1;
    }
    0
}

fn print_names(project: &str, names: &[String], as_json: bool) -> i32 {
    if as_json {
        json::print_document(&serde_json::json!({
            "project": project,
            "names": names
        }));
        return 0;
    }
    if names.is_empty() {
        println!("No secrets in project '{}'.", safe_text(project));
    } else {
        for name in names {
            println!("{}", safe_text(name));
        }
    }
    0
}

pub(super) fn cmd_list(args: ListArgs, grant: Option<&str>) -> i32 {
    let state_dir = match state_dir_or_error() {
        Ok(dir) => dir,
        Err(code) => return code,
    };
    if let Err(code) = require_vault_exists(&state_dir, "listed") {
        return code;
    }
    if let Some(grant_name) = grant {
        let file = match load_project_file_for_command() {
            Ok(file) => file,
            Err(message) => {
                return emit_error(
                    json::FAILED,
                    1,
                    &format!("{}. Nothing was listed.", safe_text(&message)),
                    None,
                );
            }
        };
        let requested_project = args
            .project
            .clone()
            .or_else(|| file.and_then(|file| file.project));
        let credentials = match load_grant_credentials_or_refusal(&state_dir, grant_name) {
            Ok(credentials) => credentials,
            Err(code) => return code,
        };
        let request = Request::GrantList {
            grant: credentials,
            grant_name: grant_name.to_owned(),
            project: requested_project,
        };
        let response =
            match send_grant(&state_dir, request, grant_name, "Nothing was listed.", None) {
                Ok(response) => response,
                Err(code) => return code,
            };
        return match response {
            Response::GrantNames { project, names } => print_names(&project, &names, args.json),
            other => unexpected(&other),
        };
    }
    let (project, folder) = match resolve_project_and_folder(args.project.as_deref()) {
        Ok(resolved) => resolved,
        Err(message) => {
            return emit_error(
                json::FAILED,
                1,
                &format!("{}. Nothing was listed.", safe_text(&message)),
                None,
            );
        }
    };
    let request = Request::List {
        project: project.clone(),
        folder: folder.clone(),
    };
    match send(&state_dir, request, "Nothing was listed.") {
        Ok(Response::Names(names)) => print_names(&project, &names, args.json),
        Ok(Response::NotApproved) => print_not_approved(&project, "Nothing was listed."),
        Ok(Response::FolderNotAllowed) => print_folder_not_allowed(
            &project,
            folder.as_deref().unwrap_or(""),
            "Nothing was listed.",
            false,
        ),
        Ok(other) => unexpected(&other),
        Err(code) => code,
    }
}

fn print_set_result(name: &str, project: &str, result: &str, as_json: bool) -> i32 {
    if as_json {
        json::print_document(&serde_json::json!({
            "name": name,
            "project": project,
            "result": result
        }));
        return 0;
    }
    match result {
        "unchanged" => {
            println!(
                "'{}' already has this value. Nothing was changed.",
                safe_text(name)
            );
        }
        "replaced" => print_set_saved(name, project, true),
        _ => print_set_saved(name, project, false),
    }
    0
}

pub(super) fn cmd_set(args: SetArgs, grant: Option<&str>) -> i32 {
    if let Some((display_name, _)) = args.name.split_once('=') {
        return secret_value_argument_message((!display_name.is_empty()).then_some(display_name));
    }
    let name = args.name.as_str();
    if let Err(message) = validate_secret_name(name) {
        return usage_error_for(Some("set"), &message);
    }
    let state_dir = match state_dir_or_error() {
        Ok(dir) => dir,
        Err(code) => return code,
    };
    if let Err(code) = require_vault_exists(&state_dir, "changed") {
        return code;
    }
    if let Some(grant_name) = grant {
        let file = match load_project_file_for_command() {
            Ok(file) => file,
            Err(message) => {
                return emit_error(
                    json::FAILED,
                    1,
                    &format!("{}. Nothing was changed.", safe_text(&message)),
                    None,
                );
            }
        };
        let requested_project = args
            .project
            .clone()
            .or_else(|| file.and_then(|file| file.project));
        let credentials = match load_grant_credentials_or_refusal(&state_dir, grant_name) {
            Ok(credentials) => credentials,
            Err(code) => return code,
        };
        let value = match read_value_for_set(name) {
            Ok(value) => value,
            Err(code) => return code,
        };
        let check = format!(
            "{BIN_NAME} --grant {} set {} --replace{}",
            safe_text(grant_name),
            safe_text(name),
            requested_project
                .as_deref()
                .map(|project| format!(" --project {}", safe_text(project)))
                .unwrap_or_default()
        );
        let request = Request::GrantSet {
            grant: credentials,
            grant_name: grant_name.to_owned(),
            project: requested_project,
            name: name.to_owned(),
            value,
            replace: args.replace,
        };
        let response = match send_grant(
            &state_dir,
            request,
            grant_name,
            "Nothing was changed.",
            Some(("The secret may or may not have been saved.", &check)),
        ) {
            Ok(response) => response,
            Err(code) => return code,
        };
        return match response {
            Response::GrantSaved { project, replaced } => print_set_result(
                name,
                &project,
                if replaced { "replaced" } else { "saved" },
                args.json,
            ),
            Response::SetUnchanged { project } => {
                print_set_result(name, &project, "unchanged", args.json)
            }
            Response::GrantExists { project } => {
                let message = format!(
                    "secret '{}' already exists in project '{}'. Nothing was changed.",
                    safe_text(name),
                    safe_text(&project)
                );
                let fix = format!(
                    "akc --grant {} set {} --replace --project {}",
                    safe_text(grant_name),
                    safe_text(name),
                    safe_text(&project)
                );
                if json::mode() {
                    json::print_error(json::EXISTS, &message, Some(&fix));
                    1
                } else {
                    eprintln!("Error: {message}");
                    eprintln!("Run: {fix}");
                    1
                }
            }
            other => unexpected_changing(&other),
        };
    }
    let (project, folder) = match resolve_project_and_folder(args.project.as_deref()) {
        Ok(resolved) => resolved,
        Err(message) => {
            return emit_error(
                json::FAILED,
                1,
                &format!("{}. Nothing was changed.", safe_text(&message)),
                None,
            );
        }
    };
    let preflight = Request::CheckAccess {
        project: project.clone(),
        folder: folder.clone(),
    };
    match send(&state_dir, preflight, "Nothing was changed.") {
        Ok(Response::Ok) => {}
        Ok(Response::NotApproved) => {
            return print_not_approved(&project, "Nothing was changed.");
        }
        Ok(Response::FolderNotAllowed) => {
            return print_folder_not_allowed(
                &project,
                folder.as_deref().unwrap_or(""),
                "Nothing was changed.",
                false,
            );
        }
        Ok(other) => return unexpected(&other),
        Err(code) => return code,
    }

    let value = match read_value_for_set(name) {
        Ok(value) => value,
        Err(code) => return code,
    };

    let request = Request::Set {
        project: project.clone(),
        name: name.to_owned(),
        value,
        replace: args.replace,
        folder: folder.clone(),
        dry_run: false,
    };
    let check = format!(
        "{BIN_NAME} set {} --project {} --replace",
        safe_text(name),
        safe_text(&project)
    );
    match send_unknown(
        &state_dir,
        request,
        "Nothing was changed.",
        "The secret may or may not have been saved.",
        &check,
    ) {
        Ok(Response::SetSaved { replaced }) => print_set_result(
            name,
            &project,
            if replaced { "replaced" } else { "saved" },
            args.json,
        ),
        Ok(Response::SetUnchanged { project }) => {
            print_set_result(name, &project, "unchanged", args.json)
        }
        Ok(Response::Ok) => print_set_result(name, &project, "saved", args.json),
        Ok(Response::Exists) => {
            let message = format!(
                "secret '{}' already exists in project '{}'. Nothing was changed.",
                safe_text(name),
                safe_text(&project)
            );
            let fix = format!(
                "akc set {} --replace --project {}",
                safe_text(name),
                safe_text(&project)
            );
            if json::mode() {
                json::print_error(json::EXISTS, &message, Some(&fix));
                1
            } else {
                eprintln!("Error: {message}");
                eprintln!("Run: {fix}");
                1
            }
        }
        Ok(Response::NotApproved) => print_not_approved(&project, "Nothing was changed."),
        Ok(Response::FolderNotAllowed) => print_folder_not_allowed(
            &project,
            folder.as_deref().unwrap_or(""),
            "Nothing was changed.",
            false,
        ),
        Ok(other) => unexpected_changing(&other),
        Err(code) => code,
    }
}

pub(super) fn print_set_saved(name: &str, project: &str, replaced: bool) {
    println!(
        "Saved '{}' in project '{}'.",
        safe_text(name),
        safe_text(project)
    );
    if replaced {
        println!(
            "The old value is kept for 30 days. To put it back, run: {BIN_NAME} undo {} --project {}",
            safe_text(name),
            safe_text(project)
        );
    }
}
