use super::*;

pub(super) fn cmd_password(args: PasswordArgs) -> i32 {
    let stolen = args.stolen;
    let state_dir = match state_dir_or_error() {
        Ok(dir) => dir,
        Err(code) => return code,
    };
    if let Err(code) = require_vault_exists(&state_dir, "changed") {
        return code;
    }
    if stolen {
        println!(
            "This will make a new password, a new recovery code and new keys for the vault and every project."
        );
        println!("Everything is re-encrypted, including old versions and trash.");
        println!("All approvals end, all grants are removed, and their grant files are deleted.");
        println!(
            "Your old password, old recovery code, old project keys and old grants will not open this changed vault."
        );
        println!(
            "Anyone who has an older copy of the vault and the old password can still read its secrets; changing the password cannot undo that."
        );
        println!();
    }
    let old_password = match read_password_or_error("Old password: ") {
        Ok(password) => password,
        Err(code) => return code,
    };
    let old_normalized = password_rules::normalize(&old_password);
    drop(old_password);
    if let Err(code) = check_old_password_with_daemon(&state_dir, &old_normalized) {
        return code;
    }
    let new_password = match choose_new_password(
        "Choose a new password. You'll need to remember it. Here is a strong one:",
        "Nothing was changed.",
    ) {
        Ok(password) => password,
        Err(code) => return code,
    };
    let recovery = if stolen {
        let code = RecoveryCode::generate();
        if let Err(exit) = show_recovery_and_confirm(
            &code,
            "Write down your new recovery code. It is the only way back in if you forget it.",
            "That does not match the last 4 characters. Nothing was changed. Try again.",
        ) {
            return exit;
        }
        Some(code)
    } else {
        None
    };
    let request = Request::ChangePassword {
        old_password: zeroize::Zeroizing::new(old_normalized.as_bytes().to_vec()),
        new_password: zeroize::Zeroizing::new(new_password.as_bytes().to_vec()),
        new_recovery_code: recovery
            .as_ref()
            .map(|code| zeroize::Zeroizing::new(code.formatted())),
    };
    drop(old_normalized);
    drop(new_password);
    drop(recovery);
    match client::send_request(&state_dir, request, true) {
        Ok(Response::PasswordChanged { warnings }) => {
            print_warnings(&warnings);
            print_password_changed();
            print_sensitive_backup_notices(&state_dir, "password");
            0
        }
        Ok(Response::PasswordStolen {
            removed_grants,
            removed_grants_total,
            projects,
            projects_total,
            warnings,
        }) => {
            print_warnings(&warnings);
            println!("Password and recovery code changed. This vault has new keys for everything.");
            println!("All approvals have ended and all old grants were removed.");
            println!(
                "Anyone who has an older copy of the vault and the old password can still read these secrets; changing the password cannot undo that."
            );
            println!();
            if removed_grants_total == 0 {
                println!("No grants were removed.");
            } else {
                println!("Removed grants:");
                for grant in &removed_grants {
                    println!("  {}", safe_text(grant));
                }
                let remaining =
                    (removed_grants_total as usize).saturating_sub(removed_grants.len());
                if remaining > 0 {
                    println!("  ... and {remaining} more");
                }
            }
            println!();
            println!("Replace these secrets at your source:");
            let shown_projects = projects.len() as u32;
            for project in &projects {
                println!("  Project '{}':", safe_text(&project.project));
                if project.secret_total == 0 {
                    println!("    This project has no secrets to replace.");
                } else {
                    for name in &project.secret_names {
                        println!("    {}", safe_text(name));
                    }
                    let remaining =
                        (project.secret_total as usize).saturating_sub(project.secret_names.len());
                    if remaining > 0 {
                        println!("    ... and {remaining} more");
                    }
                }
            }
            if projects_total > shown_projects {
                println!("  ... and {} more", projects_total - shown_projects);
            }
            print_sensitive_backup_notices(&state_dir, "password");
            if warnings_have_failures(&warnings) {
                1
            } else {
                0
            }
        }
        Ok(Response::WrongPassword) => {
            let code = wrong_password("Nothing was changed.");
            if stolen {
                print_new_recovery_code_not_valid();
            }
            code
        }
        Ok(Response::Error(message)) => {
            let code = fail(&message, "Nothing was changed.");
            if stolen {
                print_new_recovery_code_not_valid();
            }
            code
        }
        Ok(other) => unexpected_changing(&other),
        Err(client::ClientError::NoAnswer) => {
            print_unknown_password("The password may or may not have changed.", stolen)
        }
        Err(client::ClientError::OtherVersion { version }) => print_other_version(&version),
        Err(e) => {
            let code = fail(&e.to_string(), "Nothing was changed.");
            if stolen {
                print_new_recovery_code_not_valid();
            }
            code
        }
    }
}

pub(super) fn cmd_recover() -> i32 {
    let state_dir = match state_dir_or_error() {
        Ok(dir) => dir,
        Err(code) => return code,
    };
    if let Err(code) = require_vault_exists(&state_dir, "changed") {
        return code;
    }
    let code_input = match read_password_or_error("Recovery code: ") {
        Ok(value) => value,
        Err(code) => return code,
    };
    let old_code = match RecoveryCode::parse(&code_input) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("Error: {error}. Nothing was changed.");
            eprintln!("Try: {BIN_NAME} recover");
            return 1;
        }
    };
    if let Err(code) = check_old_recovery_with_daemon(&state_dir, &old_code) {
        return code;
    }
    let new_password = match choose_new_password(
        "Choose a new password. You'll need to remember it. Here is a strong one:",
        "Nothing was changed.",
    ) {
        Ok(password) => password,
        Err(code) => return code,
    };
    let new_recovery = RecoveryCode::generate();
    if let Err(code) = show_recovery_and_confirm(
        &new_recovery,
        "Write down your new recovery code. It is the only way back in if you forget your new password.",
        "That does not match the last 4 characters. Nothing was changed. Try again.",
    ) {
        return code;
    }
    let request = Request::Recover {
        code: zeroize::Zeroizing::new(old_code.formatted()),
        new_password: zeroize::Zeroizing::new(new_password.as_bytes().to_vec()),
        new_recovery_code: zeroize::Zeroizing::new(new_recovery.formatted()),
    };
    drop(new_password);
    match client::send_request(&state_dir, request, true) {
        Ok(Response::Recovered {
            grants_left,
            warnings,
        }) => {
            print_warnings(&warnings);
            print_recovery_complete(grants_left);
            print_sensitive_backup_notices(&state_dir, "password");
            0
        }
        Ok(Response::WrongRecoveryCode) => {
            let code = wrong_recovery("Nothing was changed.");
            print_new_recovery_code_not_valid();
            code
        }
        Ok(Response::Error(message)) => {
            let code = fail(&message, "");
            print_new_recovery_code_not_valid();
            code
        }
        Ok(other) => unexpected_changing(&other),
        Err(client::ClientError::NoAnswer) => print_unknown_password(
            "The password and recovery code may or may not have changed.",
            true,
        ),
        Err(client::ClientError::OtherVersion { version }) => print_other_version(&version),
        Err(e) => {
            let code = fail(&e.to_string(), "");
            print_new_recovery_code_not_valid();
            code
        }
    }
}
