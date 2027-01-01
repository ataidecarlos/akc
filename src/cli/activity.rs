use super::*;

pub(super) fn matches_activity_limit(value: &str) -> Result<u32, String> {
    let limit: u32 = value
        .parse()
        .map_err(|_| "--limit must be a number from 1 to 1000".to_owned())?;
    if !(1..=1000).contains(&limit) {
        return Err("--limit must be a number from 1 to 1000".into());
    }
    Ok(limit)
}

pub(super) fn cmd_activity(args: ActivityArgs) -> i32 {
    let limit = match matches_activity_limit(&args.limit) {
        Ok(limit) => limit,
        Err(message) => return usage_error_for(Some("activity"), &message),
    };
    if let Some(by) = &args.by
        && by != "you"
        && !grant_codec::valid_grant_name(by)
    {
        return usage_error_for(Some("activity"), "--by must be a grant name or you");
    }
    let state_dir = match state_dir_or_error() {
        Ok(dir) => dir,
        Err(code) => return code,
    };
    if let Err(code) = require_vault_exists(&state_dir, "listed") {
        return code;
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
    let request = Request::Activity {
        project: project.clone(),
        folder: folder.clone(),
        by: args.by,
        limit,
    };
    match send(&state_dir, request, "Nothing was listed.") {
        Ok(Response::Activity {
            project,
            entries,
            damaged,
            missing,
            changed,
        }) => {
            if damaged {
                eprintln!(
                    "Warning: part of the activity log is damaged. Showing what can be read."
                );
            }
            if missing {
                eprintln!("Warning: some activity is missing because it could not be recorded.");
            }
            if changed {
                eprintln!(
                    "Warning: the activity log changed from outside; entries may be missing."
                );
            }
            if args.json {
                let rows: Vec<serde_json::Value> = entries
                    .iter()
                    .map(|entry| {
                        serde_json::json!({
                            "when": format_timestamp_json(entry.when),
                            "who": entry.who,
                            "what": entry.what,
                            "secrets": entry.secrets,
                            "secrets_omitted": entry.secrets_omitted,
                            "folder": entry.folder
                        })
                    })
                    .collect();
                json::print_document(&serde_json::json!({
                    "project": project,
                    "entries": rows,
                    "damaged": damaged,
                    "missing": missing,
                    "changed": changed
                }));
                return 0;
            }
            if entries.is_empty() {
                println!("No activity in project '{}'.", safe_text(&project));
                return 0;
            }
            let rows: Vec<[String; 5]> = entries
                .iter()
                .map(|entry| {
                    let mut secrets = entry
                        .secrets
                        .iter()
                        .map(|name| safe_text(name))
                        .collect::<Vec<_>>()
                        .join(", ");
                    if entry.secrets_omitted > 0 {
                        if !secrets.is_empty() {
                            secrets.push_str(", ");
                        }
                        secrets.push_str(&format!("... and {} more", entry.secrets_omitted));
                    }
                    if secrets.is_empty() {
                        secrets.push('-');
                    }
                    [
                        format_timestamp(entry.when),
                        safe_text(&entry.who),
                        safe_text(&entry.what),
                        secrets,
                        match &entry.folder {
                            Some(folder) => safe_text(folder),
                            None => "-".to_owned(),
                        },
                    ]
                })
                .collect();
            let headers = ["WHEN", "WHO", "WHAT", "SECRETS", "FOLDER"];
            let mut widths = [4usize, 3, 4, 7, 6];
            for row in &rows {
                for (index, cell) in row.iter().enumerate() {
                    widths[index] = widths[index].max(cell.chars().count());
                }
            }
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
            for row in &rows {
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
            0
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
