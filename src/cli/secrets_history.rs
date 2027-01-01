use super::*;

pub(super) fn parse_version_number(value: &str) -> Result<u32, String> {
    value
        .parse::<u32>()
        .ok()
        .filter(|number| *number > 0)
        .ok_or_else(|| "--to needs a version number, for example 2".to_owned())
}

pub(super) fn print_deleted_secret(project: &str, name: &str, as_json: bool) -> i32 {
    if as_json {
        json::print_document(&serde_json::json!({
            "project": project,
            "name": name,
            "permanent": false
        }));
        return 0;
    }
    println!(
        "Deleted secret '{}' in project '{}'. It stays in the trash for 30 days. Restore it with: {BIN_NAME} undo {} --project {}",
        safe_text(name),
        safe_text(project),
        safe_text(name),
        safe_text(project)
    );
    0
}

pub(super) fn print_undo_result(
    project: &str,
    name: &str,
    restored_from: Option<u32>,
    new_version: u32,
    replaced_version: Option<u32>,
) {
    match (restored_from, replaced_version) {
        (None, None) => println!(
            "Restored deleted secret '{}' in project '{}' as current version {}.",
            safe_text(name),
            safe_text(project),
            new_version
        ),
        (Some(from), Some(replaced)) => println!(
            "Put version {from} back as the current value of '{}' in project '{}' (now version {new_version}). The value it replaced is kept as version {replaced}.",
            safe_text(name),
            safe_text(project)
        ),
        _ => {}
    }
}

fn print_undo_json(
    project: &str,
    name: &str,
    restored_from: Option<u32>,
    new_version: u32,
    replaced_version: Option<u32>,
) -> i32 {
    let optional = |value: Option<u32>| match value {
        Some(number) => serde_json::Value::from(number),
        None => serde_json::Value::Null,
    };
    json::print_document(&serde_json::json!({
        "project": project,
        "name": name,
        "restored_from": optional(restored_from),
        "new_version": new_version,
        "replaced_version": optional(replaced_version)
    }));
    0
}

pub(super) fn civil_from_days(days: i64) -> (i64, u32, u32) {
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

pub(super) fn format_timestamp(seconds: u64) -> String {
    let days = (seconds / 86_400) as i64;
    let rem = seconds % 86_400;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

pub(super) fn format_timestamp_json(seconds: u64) -> String {
    let days = (seconds / 86_400) as i64;
    let rem = seconds % 86_400;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

fn optional_timestamp_json(seconds: Option<u64>) -> serde_json::Value {
    match seconds {
        Some(seconds) => serde_json::Value::String(format_timestamp_json(seconds)),
        None => serde_json::Value::Null,
    }
}

fn print_history_json(
    project: &str,
    name: &str,
    current_version: u32,
    deleted_at: Option<u64>,
    mut versions: Vec<(u32, u64)>,
) -> i32 {
    versions.sort_by_key(|version| std::cmp::Reverse(version.0));
    let versions: Vec<serde_json::Value> = versions
        .into_iter()
        .map(|(number, replaced_at)| {
            serde_json::json!({
                "version": number,
                "replaced_at": format_timestamp_json(replaced_at)
            })
        })
        .collect();
    json::print_document(&serde_json::json!({
        "project": project,
        "name": name,
        "current_version": current_version,
        "deleted_at": optional_timestamp_json(deleted_at),
        "versions": versions
    }));
    0
}

fn print_trash_json(project: &str, entries: &[crate::protocol::TrashItem]) -> i32 {
    let entries: Vec<serde_json::Value> = entries
        .iter()
        .map(|entry| {
            serde_json::json!({
                "name": entry.name,
                "deleted_at": format_timestamp_json(entry.deleted_at),
                "days_left": entry.days_left
            })
        })
        .collect();
    json::print_document(&serde_json::json!({
        "project": project,
        "entries": entries
    }));
    0
}

pub(super) fn print_history(
    project: &str,
    name: &str,
    current_version: u32,
    deleted_at: Option<u64>,
    mut versions: Vec<(u32, u64)>,
) {
    println!(
        "History for '{}' in project '{}':",
        safe_text(name),
        safe_text(project)
    );
    let current_when = match deleted_at {
        Some(timestamp) => format!("deleted {}", format_timestamp(timestamp)),
        None => "current".to_owned(),
    };
    let mut rows = vec![(current_version.to_string(), current_when)];
    versions.sort_by_key(|version| std::cmp::Reverse(version.0));
    for (number, replaced_at) in versions {
        rows.push((number.to_string(), format_timestamp(replaced_at)));
    }
    let width = rows
        .iter()
        .map(|(version, _)| version.len())
        .max()
        .unwrap_or(0)
        .max("VERSION".len());
    println!("{:<width$}  WHEN", "VERSION");
    for (version, when) in rows {
        println!("{:<width$}  {when}", version);
    }
}

pub(super) fn print_trash(project: &str, entries: &[crate::protocol::TrashItem]) {
    if entries.is_empty() {
        println!("Trash for project '{}' is empty.", safe_text(project));
        return;
    }
    println!("Deleted secrets in project '{}':", safe_text(project));
    let rows: Vec<[String; 3]> = entries
        .iter()
        .map(|entry| {
            [
                safe_text(&entry.name),
                format_timestamp(entry.deleted_at),
                entry.days_left.to_string(),
            ]
        })
        .collect();
    let name_width = rows
        .iter()
        .map(|row| row[0].chars().count())
        .max()
        .unwrap_or(0)
        .max("NAME".len());
    let deleted_width = rows
        .iter()
        .map(|row| row[1].chars().count())
        .max()
        .unwrap_or(0)
        .max("DELETED".len());
    println!(
        "{:<name_width$}  {:<deleted_width$}  DAYS LEFT",
        "NAME", "DELETED"
    );
    for row in rows {
        println!(
            "{:<name_width$}  {:<deleted_width$}  {}",
            row[0], row[1], row[2]
        );
    }
}

pub(super) fn cmd_delete(args: DeleteArgs, grant: Option<&str>) -> i32 {
    let name = args.name;
    if let Err(message) = validate_secret_name(&name) {
        return usage_error_for(Some("delete"), &message);
    }
    let state_dir = match state_dir_or_error() {
        Ok(dir) => dir,
        Err(code) => return code,
    };
    if let Err(code) = require_vault_exists(&state_dir, "deleted") {
        return code;
    }
    if args.forever {
        if grant.is_some() {
            return emit_error(
                json::GRANT_REFUSED,
                3,
                "delete --forever needs the vault password and cannot use a grant. Nothing was deleted.",
                None,
            );
        }
        let (project, folder) = match resolve_project_and_folder(args.project.as_deref()) {
            Ok(resolved) => resolved,
            Err(message) => {
                return emit_error(
                    json::FAILED,
                    1,
                    &format!("{}. Nothing was deleted.", safe_text(&message)),
                    None,
                );
            }
        };
        let password = match read_password_or_error("Vault password: ") {
            Ok(password) => password,
            Err(code) => return code,
        };
        let normalized = password_rules::normalize(&password);
        let request = Request::DeleteSecretForever {
            project: project.clone(),
            name: name.clone(),
            folder: folder.clone(),
            password: zeroize::Zeroizing::new(normalized.as_bytes().to_vec()),
        };
        drop(password);
        drop(normalized);
        let check = format!(
            "{BIN_NAME} history {} --project {}",
            safe_text(&name),
            safe_text(&project)
        );
        return match send_unknown(
            &state_dir,
            request,
            "Nothing was deleted.",
            "The secret may or may not have been deleted.",
            &check,
        ) {
            Ok(Response::ForeverDeleted { project, name }) => {
                let info = query_backup_status(&state_dir).ok().flatten();
                if args.json {
                    json::print_document(&serde_json::json!({
                        "project": project,
                        "name": name,
                        "permanent": true
                    }));
                    print_sensitive_notices_from_info(info.as_ref(), "delete");
                    return 0;
                }
                if info
                    .as_ref()
                    .and_then(|info| info.any_chosen_folder.as_ref())
                    .is_some()
                {
                    println!(
                        "Deleted secret '{}' and its old values from the working vault in project '{}'.",
                        safe_text(&name),
                        safe_text(&project)
                    );
                } else {
                    println!(
                        "Permanently deleted secret '{}' and all its old values from project '{}'.",
                        safe_text(&name),
                        safe_text(&project)
                    );
                }
                print_sensitive_notices_from_info(info.as_ref(), "delete");
                0
            }
            Ok(Response::WrongPassword) => wrong_password("Nothing was deleted."),
            Ok(Response::FolderNotAllowed) => print_folder_not_allowed(
                &project,
                folder.as_deref().unwrap_or(""),
                "Nothing was deleted.",
                args.project.is_some(),
            ),
            Ok(other) => unexpected_changing(&other),
            Err(code) => code,
        };
    }
    if let Some(grant_name) = grant {
        let file = match load_project_file_for_command() {
            Ok(file) => file,
            Err(message) => {
                return emit_error(
                    json::FAILED,
                    1,
                    &format!("{}. Nothing was deleted.", safe_text(&message)),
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
        let check = format!(
            "{BIN_NAME} --grant {} history {}{}",
            safe_text(grant_name),
            safe_text(&name),
            requested_project
                .as_deref()
                .map(|project| format!(" --project {}", safe_text(project)))
                .unwrap_or_default()
        );
        let request = Request::GrantDelete {
            grant: credentials,
            grant_name: grant_name.to_owned(),
            project: requested_project,
            name: name.clone(),
        };
        let response = match send_grant(
            &state_dir,
            request,
            grant_name,
            "Nothing was deleted.",
            Some(("The secret may or may not have been deleted.", &check)),
        ) {
            Ok(response) => response,
            Err(code) => return code,
        };
        return match response {
            Response::Deleted { project, name } => print_deleted_secret(&project, &name, args.json),
            other => unexpected_changing(&other),
        };
    }
    let (project, folder) = match resolve_project_and_folder(args.project.as_deref()) {
        Ok(resolved) => resolved,
        Err(message) => {
            return emit_error(
                json::FAILED,
                1,
                &format!("{}. Nothing was deleted.", safe_text(&message)),
                None,
            );
        }
    };
    let request = Request::DeleteSecret {
        project: project.clone(),
        name: name.clone(),
        folder: folder.clone(),
    };
    let check = format!(
        "{BIN_NAME} history {} --project {}",
        safe_text(&name),
        safe_text(&project)
    );
    match send_unknown(
        &state_dir,
        request,
        "Nothing was deleted.",
        "The secret may or may not have been deleted.",
        &check,
    ) {
        Ok(Response::Deleted { project, name }) => print_deleted_secret(&project, &name, args.json),
        Ok(Response::NotApproved) => print_not_approved(&project, "Nothing was deleted."),
        Ok(Response::FolderNotAllowed) => print_folder_not_allowed(
            &project,
            folder.as_deref().unwrap_or(""),
            "Nothing was deleted.",
            false,
        ),
        Ok(other) => unexpected_changing(&other),
        Err(code) => code,
    }
}

pub(super) fn cmd_undo(args: UndoArgs, grant: Option<&str>) -> i32 {
    let name = args.name;
    if let Err(message) = validate_secret_name(&name) {
        return usage_error_for(Some("undo"), &message);
    }
    let to = match &args.to {
        Some(value) => match parse_version_number(value) {
            Ok(number) => Some(number),
            Err(message) => return usage_error_for(Some("undo"), &message),
        },
        None => None,
    };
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
        let check = format!(
            "{BIN_NAME} --grant {} history {}{}",
            safe_text(grant_name),
            safe_text(&name),
            requested_project
                .as_deref()
                .map(|project| format!(" --project {}", safe_text(project)))
                .unwrap_or_default()
        );
        let request = Request::GrantUndo {
            grant: credentials,
            grant_name: grant_name.to_owned(),
            project: requested_project,
            name: name.clone(),
            to,
        };
        let response = match send_grant(
            &state_dir,
            request,
            grant_name,
            "Nothing was changed.",
            Some(("The secret may or may not have been changed.", &check)),
        ) {
            Ok(response) => response,
            Err(code) => return code,
        };
        return match response {
            Response::UndoneDeleted {
                project,
                name,
                version,
            } => {
                if args.json {
                    print_undo_json(&project, &name, None, version, None)
                } else {
                    print_undo_result(&project, &name, None, version, None);
                    0
                }
            }
            Response::UndoneVersion {
                project,
                name,
                restored_from,
                new_version,
                replaced_version,
            } => {
                if args.json {
                    print_undo_json(
                        &project,
                        &name,
                        Some(restored_from),
                        new_version,
                        Some(replaced_version),
                    )
                } else {
                    print_undo_result(
                        &project,
                        &name,
                        Some(restored_from),
                        new_version,
                        Some(replaced_version),
                    );
                    0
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
    let request = Request::UndoSecret {
        project: project.clone(),
        name: name.clone(),
        to,
        folder: folder.clone(),
    };
    let check = format!(
        "{BIN_NAME} history {} --project {}",
        safe_text(&name),
        safe_text(&project)
    );
    match send_unknown(
        &state_dir,
        request,
        "Nothing was changed.",
        "The secret may or may not have been changed.",
        &check,
    ) {
        Ok(Response::UndoneDeleted {
            project,
            name,
            version,
        }) => {
            if args.json {
                print_undo_json(&project, &name, None, version, None)
            } else {
                print_undo_result(&project, &name, None, version, None);
                0
            }
        }
        Ok(Response::UndoneVersion {
            project,
            name,
            restored_from,
            new_version,
            replaced_version,
        }) => {
            if args.json {
                print_undo_json(
                    &project,
                    &name,
                    Some(restored_from),
                    new_version,
                    Some(replaced_version),
                )
            } else {
                print_undo_result(
                    &project,
                    &name,
                    Some(restored_from),
                    new_version,
                    Some(replaced_version),
                );
                0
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

pub(super) fn cmd_history(args: HistoryArgs, grant: Option<&str>) -> i32 {
    let name = args.name;
    if let Err(message) = validate_secret_name(&name) {
        return usage_error_for(Some("history"), &message);
    }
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
        let request = Request::GrantHistory {
            grant: credentials,
            grant_name: grant_name.to_owned(),
            project: requested_project,
            name: name.clone(),
        };
        let response =
            match send_grant(&state_dir, request, grant_name, "Nothing was listed.", None) {
                Ok(response) => response,
                Err(code) => return code,
            };
        return match response {
            Response::History {
                project,
                name,
                current_version,
                deleted_at,
                versions,
            } => {
                if args.json {
                    print_history_json(&project, &name, current_version, deleted_at, versions)
                } else {
                    print_history(&project, &name, current_version, deleted_at, versions);
                    0
                }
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
                &format!("{}. Nothing was listed.", safe_text(&message)),
                None,
            );
        }
    };
    let request = Request::HistorySecret {
        project: project.clone(),
        name: name.clone(),
        folder: folder.clone(),
    };
    match send(&state_dir, request, "Nothing was listed.") {
        Ok(Response::History {
            project,
            name,
            current_version,
            deleted_at,
            versions,
        }) => {
            if args.json {
                print_history_json(&project, &name, current_version, deleted_at, versions)
            } else {
                print_history(&project, &name, current_version, deleted_at, versions);
                0
            }
        }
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

pub(super) fn cmd_trash(args: TrashArgs, grant: Option<&str>) -> i32 {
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
        let request = Request::GrantTrash {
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
            Response::Trash { project, entries } => {
                if args.json {
                    print_trash_json(&project, &entries)
                } else {
                    print_trash(&project, &entries);
                    0
                }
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
                &format!("{}. Nothing was listed.", safe_text(&message)),
                None,
            );
        }
    };
    let request = Request::Trash {
        project: project.clone(),
        folder: folder.clone(),
    };
    match send(&state_dir, request, "Nothing was listed.") {
        Ok(Response::Trash { project, entries }) => {
            if args.json {
                print_trash_json(&project, &entries)
            } else {
                print_trash(&project, &entries);
                0
            }
        }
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
