use super::*;

pub(super) fn cmd_update(args: UpdateArgs) -> i32 {
    if args.json && !args.check {
        return usage_error_for(Some("update"), "--json needs --check");
    }
    if let Some(version) = &args.to {
        let version = version.strip_prefix('v').unwrap_or(version);
        if semver::Version::parse(version).is_err() {
            return usage_error_for(
                Some("update"),
                "--to needs a version number, for example 7.0.0",
            );
        }
    }
    if !args.check && !args.yes && !io::stdin().is_terminal() {
        return emit_error(
            json::FAILED,
            1,
            "update needs a yes. Nothing was changed.",
            Some("akc update --yes"),
        );
    }
    let settings = crate::update::UpdateSettings::production();
    if args.check {
        match crate::update::check(&settings, args.to.as_deref()) {
            Ok(outcome) => {
                if args.json {
                    json::print_document(&check_document(&outcome));
                } else if outcome.update_available {
                    println!(
                        "akc {} is available (you have {}). Run: akc update",
                        outcome.latest, outcome.current
                    );
                } else {
                    println!("akc {} is the latest version.", outcome.current);
                }
                0
            }
            Err(message) => emit_error(json::FAILED, 1, &message, None),
        }
    } else {
        let options = crate::update::InstallOptions {
            to: args.to,
            force: false,
            yes: args.yes,
            legacy: false,
        };
        match crate::update::install(&settings, &options) {
            Ok(outcome) => {
                crate::update::print_outcome(&outcome, false);
                install_exit_code(&outcome)
            }
            Err(message) => emit_error(json::FAILED, 1, &message, None),
        }
    }
}

fn install_exit_code(outcome: &crate::update::InstallOutcome) -> i32 {
    match outcome {
        crate::update::InstallOutcome::Cancelled => 130,
        _ => 0,
    }
}

fn check_document(outcome: &crate::update::CheckOutcome) -> serde_json::Value {
    serde_json::json!({
        "current": outcome.current.to_string(),
        "latest": outcome.latest.to_string(),
        "update_available": outcome.update_available,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancelled_install_exits_130() {
        assert_eq!(
            install_exit_code(&crate::update::InstallOutcome::Cancelled),
            130
        );
    }

    #[test]
    fn check_json_has_the_documented_fields() {
        let outcome = crate::update::CheckOutcome {
            current: semver::Version::parse("7.0.0-preview.1").unwrap(),
            latest: semver::Version::parse("7.0.0").unwrap(),
            update_available: true,
        };
        let document = check_document(&outcome);
        assert_eq!(document["current"], "7.0.0-preview.1");
        assert_eq!(document["latest"], "7.0.0");
        assert_eq!(document["update_available"], true);
        assert_eq!(document.as_object().unwrap().len(), 3);
    }
}
