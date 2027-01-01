use super::*;

pub(super) fn cmd_grant(args: GrantArgs) -> i32 {
    let as_json = args.json;
    let name = args.name;
    if !grant_codec::valid_grant_name(&name) {
        return usage_error_for(
            Some("grant"),
            "grant name must be 1-64 characters of a-z, 0-9, - and _, starting with a letter or digit",
        );
    }
    let expires = match grant_codec::parse_expires(&args.expires) {
        Ok(expires) => expires,
        Err(reason) => {
            return usage_error_for(Some("grant"), &format!("--expires {reason}"));
        }
    };
    let write = args.write;
    let state_dir = match state_dir_or_error() {
        Ok(dir) => dir,
        Err(code) => return code,
    };
    if let Err(code) = require_vault_exists(&state_dir, "created") {
        return code;
    }
    let file = match load_project_file_for_command() {
        Ok(file) => file,
        Err(message) => {
            return emit_error(
                json::FAILED,
                1,
                &format!("{}. Nothing was created.", safe_text(&message)),
                None,
            );
        }
    };
    let project = args
        .project
        .or_else(|| file.and_then(|file| file.project))
        .unwrap_or_else(|| "default".to_owned());
    let expiry_sentence = match expires {
        Some(seconds) => format!("It expires in {}.", format_span_words(seconds)),
        None => "It never expires.".to_owned(),
    };
    let access_sentence = if write {
        format!(
            "{} can read and change every secret in project '{}'.",
            safe_text(&name),
            safe_text(&project)
        )
    } else {
        format!(
            "{} can read every secret in project '{}'.",
            safe_text(&name),
            safe_text(&project)
        )
    };
    if as_json {
        eprintln!(
            "Grant '{}' for project '{}':",
            safe_text(&name),
            safe_text(&project)
        );
        eprintln!("    {access_sentence}");
        eprintln!("    It works in any folder and without you.");
        eprintln!("    {expiry_sentence}");
        eprintln!("Type your vault password to create it, or press Ctrl-C to cancel:");
    } else {
        println!(
            "Grant '{}' for project '{}':",
            safe_text(&name),
            safe_text(&project)
        );
        println!();
        println!("    {access_sentence}");
        println!("    It works in any folder and without you.");
        println!("    {expiry_sentence}");
        println!();
        println!("Type your vault password to create it, or press Ctrl-C to cancel:");
    }
    let password = match read_password_or_error("Vault password: ") {
        Ok(password) => password,
        Err(code) => return code,
    };
    let normalized = password_rules::normalize(&password);
    let request = Request::CreateGrant {
        name: name.clone(),
        project: project.clone(),
        write,
        expires_secs: expires,
        password: zeroize::Zeroizing::new(normalized.as_bytes().to_vec()),
    };
    drop(password);
    drop(normalized);
    match send_unknown(
        &state_dir,
        request,
        "Nothing was created.",
        "The grant may or may not have been created.",
        "akc grants",
    ) {
        Ok(Response::Ok) => {
            if as_json {
                let expires_at = match expires {
                    Some(seconds) => serde_json::Value::String(format_timestamp_json(
                        unix_now_secs().saturating_add(seconds),
                    )),
                    None => serde_json::Value::Null,
                };
                json::print_document(&serde_json::json!({
                    "name": name,
                    "project": project,
                    "write": write,
                    "expires_at": expires_at
                }));
            } else {
                println!(
                    "Created grant '{}' for project '{}'.",
                    safe_text(&name),
                    safe_text(&project)
                );
                println!(
                    "Try: {BIN_NAME} --grant {} get SECRET_NAME",
                    safe_text(&name)
                );
            }
            0
        }
        Ok(Response::WrongPassword) => wrong_password("Nothing was created."),
        Ok(Response::Exists) => emit_error(
            json::EXISTS,
            1,
            &format!(
                "grant '{}' already exists. Nothing was created.",
                safe_text(&name)
            ),
            None,
        ),
        Ok(other) => unexpected_changing(&other),
        Err(code) => code,
    }
}

pub(super) fn print_damaged_grants(count: u32) {
    if count == 1 {
        println!(
            "1 damaged grant. It may still work for whoever holds it. To remove it, run: {BIN_NAME} revoke --damaged"
        );
    } else {
        println!(
            "{count} damaged grants. They may still work for whoever holds them. To remove them, run: {BIN_NAME} revoke --damaged"
        );
    }
}

pub(super) fn cmd_grants(args: GrantsArgs) -> i32 {
    let state_dir = match state_dir_or_error() {
        Ok(dir) => dir,
        Err(code) => return code,
    };
    if let Err(code) = require_vault_exists(&state_dir, "listed") {
        return code;
    }
    let password = match read_password_or_error("Vault password: ") {
        Ok(password) => password,
        Err(code) => return code,
    };
    let normalized = password_rules::normalize(&password);
    drop(password);
    let mut offset = 0u32;
    let mut rows = Vec::new();
    let damaged = loop {
        let request = Request::ListGrants {
            password: zeroize::Zeroizing::new(normalized.as_bytes().to_vec()),
            offset,
            limit: 100,
        };
        match send(&state_dir, request, "Nothing was listed.") {
            Ok(Response::Grants {
                rows: page,
                next,
                damaged: page_damaged,
            }) => {
                rows.extend(page);
                match next {
                    Some(next) if next > offset => offset = next,
                    _ => break page_damaged,
                }
            }
            Ok(Response::WrongPassword) => return wrong_password("Nothing was listed."),
            Ok(other) => return unexpected(&other),
            Err(code) => return code,
        }
    };
    drop(normalized);
    if args.json {
        let grants: Vec<serde_json::Value> = rows
            .iter()
            .map(|row| {
                serde_json::json!({
                    "name": row.name,
                    "project": row.project,
                    "write": row.write,
                    "expires_at": row.expires_at.map(format_timestamp_json),
                    "last_used": row.last_used.map(format_timestamp_json)
                })
            })
            .collect();
        if damaged > 0 {
            eprintln!(
                "Warning: {damaged} damaged grant(s) could not be listed. Run: akc revoke --damaged"
            );
        }
        json::print_document(&serde_json::json!({
            "grants": grants,
            "damaged": damaged
        }));
        return 0;
    }
    if rows.is_empty() && damaged == 0 {
        println!("No grants.");
        return 0;
    }
    if !rows.is_empty() {
        let now = unix_now_secs();
        let table: Vec<[String; 5]> = rows
            .into_iter()
            .map(|row| {
                [
                    safe_text(&row.name),
                    safe_text(&row.project),
                    if row.write { "read/write" } else { "read-only" }.to_owned(),
                    row.last_used
                        .map(format_timestamp)
                        .unwrap_or_else(|| "never".to_owned()),
                    format_grant_expiry(row.expires_at, now),
                ]
            })
            .collect();
        let mut widths = [4usize, 7, 6, 9, 7];
        for row in &table {
            for (index, cell) in row.iter().enumerate() {
                widths[index] = widths[index].max(cell.chars().count());
            }
        }
        let headers = ["NAME", "PROJECT", "ACCESS", "LAST USED", "EXPIRES"];
        println!(
            "{:<w0$}  {:<w1$}  {:<w2$}  {:<w3$}  {}",
            headers[0],
            headers[1],
            headers[2],
            headers[3],
            headers[4],
            w0 = widths[0],
            w1 = widths[1],
            w2 = widths[2],
            w3 = widths[3]
        );
        for row in &table {
            println!(
                "{:<w0$}  {:<w1$}  {:<w2$}  {:<w3$}  {}",
                row[0],
                row[1],
                row[2],
                row[3],
                row[4],
                w0 = widths[0],
                w1 = widths[1],
                w2 = widths[2],
                w3 = widths[3]
            );
        }
    }
    if damaged > 0 {
        print_damaged_grants(damaged);
    }
    0
}

pub(super) fn print_replacement_names(indent: &str, header: &str, names: &[String], total: u32) {
    if total == 0 {
        println!("{indent}This project has no secrets to replace.");
        return;
    }
    println!("{indent}{header}");
    for name in names {
        println!("{indent}  {}", safe_text(name));
    }
    let remaining = (total as usize).saturating_sub(names.len());
    if remaining > 0 {
        println!("{indent}  ... and {remaining} more");
    }
}

fn print_damaged_grant_key_files(state_dir: &Path) {
    for name in grant_codec::damaged_grant_files(state_dir) {
        println!(
            "The key file of grant '{}' is damaged. To remove it, run: {BIN_NAME} revoke {}",
            safe_text(&name),
            safe_text(&name)
        );
    }
}

pub(super) fn cmd_revoke(args: RevokeArgs) -> i32 {
    let name = if args.damaged && args.name.is_none() {
        None
    } else {
        if args.damaged || args.name.is_none() {
            return usage_error_for(Some("revoke"), "revoke needs one grant name or --damaged");
        }
        let name = args.name.unwrap();
        if !grant_codec::valid_grant_name(&name) {
            return usage_error_for(
                Some("revoke"),
                "grant name must be 1-64 characters of a-z, 0-9, - and _, starting with a letter or digit",
            );
        }
        Some(name)
    };
    let state_dir = match state_dir_or_error() {
        Ok(dir) => dir,
        Err(code) => return code,
    };
    if let Err(code) = require_vault_exists(&state_dir, "changed") {
        return code;
    }
    let password = match read_password_or_error("Vault password: ") {
        Ok(password) => password,
        Err(code) => return code,
    };
    let normalized = password_rules::normalize(&password);
    let password = zeroize::Zeroizing::new(normalized.as_bytes().to_vec());
    drop(normalized);
    let request = match &name {
        Some(name) => Request::RevokeGrant {
            name: name.clone(),
            password,
        },
        None => Request::RevokeDamaged { password },
    };
    let unknown = if name.is_some() {
        ("The grant may or may not be revoked.", "akc grants")
    } else {
        (
            "The damaged grants may or may not be revoked.",
            "akc grants",
        )
    };
    match send_unknown(
        &state_dir,
        request,
        "Nothing was changed.",
        unknown.0,
        unknown.1,
    ) {
        Ok(Response::GrantRevoked {
            project,
            secret_names,
            secret_total,
            warnings,
        }) => {
            print_warnings(&warnings);
            let name = name.as_deref().unwrap_or("");
            println!(
                "Revoked grant '{}' for project '{}'.",
                safe_text(name),
                safe_text(&project)
            );
            println!();
            print_replacement_names(
                "",
                "Replace these secrets at their source:",
                &secret_names,
                secret_total,
            );
            print_sensitive_backup_notices(&state_dir, "revoke");
            if warnings_have_failures(&warnings) {
                1
            } else {
                0
            }
        }
        Ok(Response::GrantDamagedRevoked {
            removed,
            projects,
            projects_total,
            warnings,
        }) => {
            print_warnings(&warnings);
            if removed == 0 {
                println!("No damaged grants.");
                print_damaged_grant_key_files(&state_dir);
                return if warnings_have_failures(&warnings) {
                    1
                } else {
                    0
                };
            }
            let noun = if removed == 1 { "grant" } else { "grants" };
            println!("Revoked {removed} damaged {noun}.");
            let shown = projects.len() as u32;
            for project in &projects {
                println!();
                println!("Project '{}':", safe_text(&project.project));
                print_replacement_names(
                    "  ",
                    "Replace these secrets at their source:",
                    &project.secret_names,
                    project.secret_total,
                );
            }
            if projects_total > shown {
                println!("  ... and {} more", projects_total - shown);
            }
            print_damaged_grant_key_files(&state_dir);
            print_sensitive_backup_notices(&state_dir, "revoke");
            if warnings_have_failures(&warnings) {
                1
            } else {
                0
            }
        }
        Ok(Response::WrongPassword) => wrong_password("Nothing was changed."),
        Ok(other) => unexpected_changing(&other),
        Err(code) => code,
    }
}
