use super::*;

pub(super) fn cmd_project(args: ProjectArgs) -> i32 {
    let ProjectCommand::Add { name, json } = args.command;
    if name.is_empty() || name.len() > 256 || name.starts_with("--") {
        return usage_error_for(Some("project add"), "project add needs one project name");
    }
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
    let request = Request::AddProject {
        project: name.clone(),
        password: zeroize::Zeroizing::new(normalized.as_bytes().to_vec()),
    };
    drop(password);
    drop(normalized);
    match send_unknown(
        &state_dir,
        request,
        "Nothing was changed.",
        "The project may or may not have been created.",
        "akc status",
    ) {
        Ok(Response::Ok) => {
            if json {
                json::print_document(&serde_json::json!({
                    "project": name,
                    "approved_for_seconds": 8 * 60 * 60
                }));
            } else {
                println!(
                    "Created project '{}' and approved it for 8 hours.",
                    safe_text(&name)
                );
            }
            0
        }
        Ok(Response::Exists) => {
            let message = format!(
                "project '{}' already exists. Nothing was changed.",
                safe_text(&name)
            );
            emit_error(
                json::EXISTS,
                1,
                &message,
                Some(&format!("akc approve {}", safe_text(&name))),
            )
        }
        Ok(Response::WrongPassword) => wrong_password("Nothing was changed."),
        Ok(other) => unexpected_changing(&other),
        Err(code) => code,
    }
}
