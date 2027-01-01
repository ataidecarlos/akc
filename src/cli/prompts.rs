use super::*;

pub(super) fn choose_new_password(
    heading: &str,
    nothing: &str,
) -> Result<zeroize::Zeroizing<String>, i32> {
    let _alt = AltScreen::enter();
    println!("{heading}");
    println!();
    let mut suggestion = password_rules::suggest();
    loop {
        let menu = format!(
            "    {}\n\n[Enter] use this   [r] another   [t] type my own\n",
            suggestion.as_str()
        );
        let choice = read_line_or_error(&menu)?;
        let choice = choice.trim().to_ascii_lowercase();
        if choice == "r" {
            suggestion = password_rules::suggest();
            continue;
        }
        if choice == "t" {
            loop {
                let typed = read_password_or_error("Type your password: ")?;
                if let Err(reason) = password_rules::validate(&typed) {
                    println!("Password not accepted: {reason}. {nothing} Try again.");
                    continue;
                }
                let candidate = password_rules::normalize(&typed);
                let confirm = read_password_or_error("Type it once more to confirm: ")?;
                if password_rules::normalize(&confirm) == candidate {
                    return Ok(candidate);
                }
                println!("Those passwords did not match. {nothing} Try again.");
            }
        }
        if choice.is_empty() {
            let candidate = password_rules::normalize(&suggestion);
            let confirm = read_password_or_error("Type it once more to confirm: ")?;
            if password_rules::normalize(&confirm) == candidate {
                return Ok(candidate);
            }
            println!("Those passwords did not match. {nothing} Let's start again.");
            continue;
        }
        println!("Please press Enter, or type r or t.");
    }
}

pub(super) fn show_recovery_and_confirm(
    code: &RecoveryCode,
    heading: &str,
    mismatch_message: &str,
) -> Result<(), i32> {
    let _alt = AltScreen::enter();
    println!("{heading}");
    println!();
    println!("    {}", code.formatted());
    println!();
    println!("Keep it on paper or on a USB stick, not on this computer or in a synced folder.");
    loop {
        let typed = read_line_or_error("Type the last 4 characters to continue: ")?;
        let cleaned: String = typed
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .collect();
        if cleaned.to_ascii_uppercase() == code.last_four() {
            return Ok(());
        }
        println!("{mismatch_message}");
    }
}

pub(super) fn normalize_piped_value(mut value: Vec<u8>) -> Vec<u8> {
    if value.ends_with(b"\n") {
        let mut end = value.len() - 1;
        if end > 0 && value[end - 1] == b'\r' {
            end -= 1;
        }
        if !value[..end].contains(&b'\n') && !value[..end].contains(&b'\r') {
            value.truncate(end);
        }
    }
    value
}

pub(super) fn read_password_or_error(prompt: &str) -> Result<zeroize::Zeroizing<String>, i32> {
    match terminal::read_password(prompt) {
        Ok(value) => Ok(value),
        Err(terminal::TerminalError::Interrupted) => {
            if json::mode() {
                json::print_error(json::CANCELLED, "cancelled. Nothing was changed.", None);
            }
            Err(130)
        }
        Err(e) => Err(emit_error(json::FAILED, 1, &e.to_string(), None)),
    }
}

pub(super) fn read_line_or_error(prompt: &str) -> Result<zeroize::Zeroizing<String>, i32> {
    match terminal::read_line(prompt) {
        Ok(value) => Ok(value),
        Err(terminal::TerminalError::Interrupted) => {
            if json::mode() {
                json::print_error(json::CANCELLED, "cancelled. Nothing was changed.", None);
            }
            Err(130)
        }
        Err(e) => Err(emit_error(json::FAILED, 1, &e.to_string(), None)),
    }
}

pub(super) fn print_unknown(message: &str, check: &str) -> i32 {
    if json::mode() {
        json::print_error(
            json::FAILED,
            &format!("akc stopped before it answered. {message}"),
            Some(check),
        );
        return 1;
    }
    eprintln!("Error: akc stopped before it answered. {message}");
    eprintln!("Run: {check}");
    1
}

pub(super) fn print_unknown_password(what: &str, recovery_code_shown: bool) -> i32 {
    if json::mode() {
        let message = if recovery_code_shown {
            format!(
                "akc stopped before it answered. {what} Try the new password first, then the old password. Keep both recovery codes until you know which works."
            )
        } else {
            format!(
                "akc stopped before it answered. {what} Try the new password first, then the old password."
            )
        };
        json::print_error(json::FAILED, &message, None);
        return 1;
    }
    if recovery_code_shown {
        eprintln!(
            "Error: akc stopped before it answered. {what} Try the new password first, then the old password. Keep both recovery codes until you know which works."
        );
    } else {
        eprintln!(
            "Error: akc stopped before it answered. {what} Try the new password first, then the old password."
        );
    }
    1
}

pub(super) fn print_new_recovery_code_not_valid() {
    eprintln!("The recovery code you just wrote down is not valid. Keep your old one.");
}

pub(super) fn print_warnings(warnings: &[String]) {
    for warning in warnings {
        eprintln!("Warning: {}", safe_text(warning));
    }
}

pub(super) fn warnings_have_failures(warnings: &[String]) -> bool {
    warnings.iter().any(|warning| {
        !warning.starts_with(activity_log::WARNING_PREFIX)
            && !warning.starts_with("backup: ")
            && !warning.starts_with("activity log: ")
    })
}

pub(super) fn print_password_changed() {
    println!("Password changed. This vault now uses your new password.");
    println!(
        "Anyone who has an older copy of the vault and the old password can still read its secrets; changing the password cannot undo that."
    );
    println!("Your recovery code, approvals, grants and folder permissions still work.");
    println!("If someone else may know your old password, run: {BIN_NAME} password --stolen");
}

pub(super) fn print_recovery_complete(grants_left: u32) {
    println!();
    println!(
        "Recovery complete. This vault now has a new password and recovery code, and all approvals have ended."
    );
    println!(
        "Use the new recovery code you just wrote down. Your old password and old recovery code do not open this changed vault."
    );
    print_grants_remaining(grants_left);
    println!("Run: {BIN_NAME} approve default");
}

pub(super) fn check_old_password_with_daemon(
    state_dir: &Path,
    old_normalized: &str,
) -> Result<(), i32> {
    let request = Request::CheckPassword {
        password: zeroize::Zeroizing::new(old_normalized.as_bytes().to_vec()),
    };
    match send(state_dir, request, "Nothing was changed.")? {
        Response::Ok => Ok(()),
        Response::WrongPassword => Err(wrong_password("Nothing was changed.")),
        other => Err(unexpected(&other)),
    }
}

pub(super) fn check_old_recovery_with_daemon(
    state_dir: &Path,
    old_code: &RecoveryCode,
) -> Result<(), i32> {
    let request = Request::CheckRecoveryCode {
        code: zeroize::Zeroizing::new(old_code.formatted()),
    };
    match send(state_dir, request, "Nothing was changed.")? {
        Response::Ok => Ok(()),
        Response::WrongRecoveryCode => Err(wrong_recovery("Nothing was changed.")),
        other => Err(unexpected(&other)),
    }
}
