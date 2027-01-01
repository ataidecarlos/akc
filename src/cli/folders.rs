use super::*;

pub(super) fn normalize_shown_path(raw: &str) -> String {
    let stripped = strip_windows_prefix(raw);
    let mut trimmed = stripped.trim_end_matches(['/', '\\']).to_owned();
    if trimmed.is_empty() {
        trimmed = stripped;
    } else if cfg!(windows) && trimmed.len() == 2 && trimmed.ends_with(':') {
        trimmed.push('\\');
    }
    trimmed
}

pub(super) fn cmd_folders(args: FoldersArgs) -> i32 {
    match args.command {
        None => cmd_folders_list(args.json),
        Some(FoldersCommand::Remove(remove)) => {
            cmd_folders_remove(remove.path.as_deref(), args.json || remove.json)
        }
    }
}

pub(super) fn cmd_folders_list(as_json: bool) -> i32 {
    let state_dir = match state_dir_or_error() {
        Ok(dir) => dir,
        Err(code) => return code,
    };
    let mut offset = 0u32;
    let mut all = Vec::new();
    loop {
        let request = Request::Folders { offset, limit: 100 };
        match send(&state_dir, request, "") {
            Ok(Response::Folders { entries, next }) => {
                all.extend(entries);
                match next {
                    Some(next) if next > offset => offset = next,
                    _ => break,
                }
            }
            Ok(other) => return unexpected(&other),
            Err(code) => return code,
        }
    }
    if as_json {
        let folders: Vec<serde_json::Value> = all
            .iter()
            .map(|(path, project)| {
                serde_json::json!({
                    "project": project,
                    "path": path
                })
            })
            .collect();
        json::print_document(&serde_json::json!({ "folders": folders }));
        return 0;
    }
    if all.is_empty() {
        println!("No folders are allowed.");
    } else {
        for (path, project) in &all {
            println!("{}  {}", safe_text(project), safe_path(path));
        }
    }
    0
}

pub(super) fn cmd_folders_remove(path: Option<&str>, as_json: bool) -> i32 {
    let state_dir = match state_dir_or_error() {
        Ok(dir) => dir,
        Err(code) => return code,
    };
    let mut candidates: Vec<String> = Vec::new();
    if let Some(raw) = path {
        if raw.is_empty() {
            return usage_error_for(
                Some("folders remove"),
                "folders remove needs a non-empty path",
            );
        }
        if let Ok(canonical) = folders_store::canonical_folder(Path::new(raw))
            && !candidates.contains(&canonical)
        {
            candidates.push(canonical);
        }
        let shown = normalize_shown_path(raw);
        if !shown.is_empty() && !candidates.contains(&shown) {
            candidates.push(shown);
        }
    } else {
        let file = match load_project_file_for_command() {
            Ok(Some(file)) => file,
            Ok(None) => {
                return emit_error(
                    json::FAILED,
                    1,
                    "no .akc.toml found in this folder or its parents; pass a folder path to remove. Nothing was removed.",
                    None,
                );
            }
            Err(message) => {
                return emit_error(
                    json::FAILED,
                    1,
                    &format!("{}. Nothing was removed.", safe_text(&message)),
                    None,
                );
            }
        };
        match folder_of_project_file(&file) {
            Ok(folder) => candidates.push(folder),
            Err(message) => {
                return emit_error(
                    json::FAILED,
                    1,
                    &format!("{}. Nothing was removed.", safe_text(&message)),
                    None,
                );
            }
        }
    }
    let target = candidates.first().cloned().unwrap_or_default();
    match send_unknown(
        &state_dir,
        Request::FolderRemove { paths: candidates },
        "Nothing was removed.",
        "The folder permission may or may not have been removed.",
        "akc folders",
    ) {
        Ok(Response::FolderRemoved(removed)) => {
            if removed.is_empty() {
                return emit_error(
                    json::NOT_FOUND,
                    1,
                    &format!(
                        "no folder permission found for {}. Nothing was removed.",
                        safe_path(&target)
                    ),
                    None,
                );
            }
            if as_json {
                let removed: Vec<serde_json::Value> = removed
                    .iter()
                    .map(|(path, project)| {
                        serde_json::json!({
                            "project": project,
                            "path": path
                        })
                    })
                    .collect();
                json::print_document(&serde_json::json!({ "removed": removed }));
                return 0;
            }
            for (path, project) in removed {
                println!(
                    "Removed permission for project '{}' in {}.",
                    safe_text(&project),
                    safe_path(&path)
                );
            }
            0
        }
        Ok(other) => unexpected_changing(&other),
        Err(code) => code,
    }
}
