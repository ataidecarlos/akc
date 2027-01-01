use super::*;

fn combine(message: &str, nothing: &str) -> String {
    let message = safe_text(message);
    if nothing.is_empty() {
        message
    } else if message.ends_with('.') {
        format!("{message} {nothing}")
    } else {
        format!("{message}. {nothing}")
    }
}

fn fail_with_code(code: &str, message: &str, nothing: &str) -> i32 {
    let message = combine(message, nothing);
    let message = clean_os_error(&message);
    if json::mode() {
        json::print_error(code, &message, None);
        return 1;
    }
    eprintln!("Error: {message}");
    1
}

pub(super) fn fail(message: &str, nothing: &str) -> i32 {
    fail_with_code(json::FAILED, message, nothing)
}

pub(super) fn fail_not_found(message: &str, nothing: &str) -> i32 {
    fail_with_code(json::NOT_FOUND, message, nothing)
}

pub(super) fn print_other_version(version: &str) -> i32 {
    let message = format!(
        "akc was updated to {}, but the background process still runs {}. Nothing was changed.",
        env!("CARGO_PKG_VERSION"),
        safe_text(version)
    );
    if json::mode() {
        json::print_error(json::OLD_PROCESS, &message, Some("akc lock"));
    } else {
        eprintln!("Error: {message}");
        eprintln!("Run: akc lock");
        eprintln!("This ends open approvals. Then run your command again.");
    }
    1
}

pub(super) fn client_failure(error: &client::ClientError, nothing: &str) -> i32 {
    match error {
        client::ClientError::OtherVersion { version } => print_other_version(version),
        _ => fail(&error.to_string(), nothing),
    }
}

fn fail_prefixed_code(code: &str, prefix: &str, message: &str) -> i32 {
    let message = format!("{prefix}: {}", clean_os_error(&safe_text(message)));
    if json::mode() {
        json::print_error(code, &message, None);
        return 1;
    }
    eprintln!("Error: {message}");
    1
}

pub(super) fn fail_prefixed(prefix: &str, message: &str) -> i32 {
    fail_prefixed_code(json::FAILED, prefix, message)
}

pub(super) fn unexpected(response: &Response) -> i32 {
    unexpected_reply(response, false)
}

pub(super) fn unexpected_changing(response: &Response) -> i32 {
    unexpected_reply(response, true)
}

fn unexpected_reply(response: &Response, changing: bool) -> i32 {
    let message = if changing {
        "akc got an answer it does not understand. The background process may be an older version. Something may have changed."
    } else {
        "akc got an answer it does not understand. The background process may be an older version. Nothing was changed."
    };
    let fix = "akc lock";
    if json::mode() {
        json::print_error(json::FAILED, message, Some(fix));
    } else {
        eprintln!("Error: {message}");
        eprintln!("Run: {fix}");
        eprintln!("Then run your command again.");
        let _ = response;
    }
    1
}

pub(super) fn wrong_password(nothing: &str) -> i32 {
    let message = combine("wrong password", nothing);
    if json::mode() {
        json::print_error(json::WRONG_PASSWORD, &message, None);
        return 1;
    }
    eprintln!("Error: {message}");
    1
}

pub(super) fn wrong_recovery(nothing: &str) -> i32 {
    let message = combine("the recovery code did not unlock this vault", nothing);
    if json::mode() {
        json::print_error(json::FAILED, &message, None);
        return 1;
    }
    eprintln!("Error: {message}");
    1
}

pub(super) fn send(state_dir: &Path, request: Request, nothing: &str) -> Result<Response, i32> {
    match client::send_request(state_dir, request, true) {
        Ok(Response::Error(message)) => Err(fail(&message, nothing)),
        Ok(Response::NotFound(message)) => Err(fail_not_found(&message, nothing)),
        Ok(response) => Ok(response),
        Err(error) => Err(client_failure(&error, nothing)),
    }
}

pub(super) fn send_unknown(
    state_dir: &Path,
    request: Request,
    nothing: &str,
    may_have: &str,
    check: &str,
) -> Result<Response, i32> {
    match client::send_request(state_dir, request, true) {
        Ok(Response::Error(message)) => Err(fail(&message, nothing)),
        Ok(Response::NotFound(message)) => Err(fail_not_found(&message, nothing)),
        Ok(response) => Ok(response),
        Err(client::ClientError::NoAnswer) => Err(print_unknown(may_have, check)),
        Err(error) => Err(client_failure(&error, nothing)),
    }
}

pub(super) fn send_prefixed(
    state_dir: &Path,
    request: Request,
    prefix: &str,
) -> Result<Response, i32> {
    match client::send_request(state_dir, request, true) {
        Ok(Response::Error(message)) => Err(fail_prefixed(prefix, &message)),
        Ok(Response::NotFound(message)) => {
            Err(fail_prefixed_code(json::NOT_FOUND, prefix, &message))
        }
        Ok(response) => Ok(response),
        Err(client::ClientError::OtherVersion { version }) => Err(print_other_version(&version)),
        Err(error) => Err(fail_prefixed(prefix, &error.to_string())),
    }
}

pub(super) fn send_grant(
    state_dir: &Path,
    request: Request,
    grant_name: &str,
    nothing: &str,
    unknown: Option<(&str, &str)>,
) -> Result<Response, i32> {
    let response = match unknown {
        Some((may_have, check)) => send_unknown(state_dir, request, nothing, may_have, check)?,
        None => send(state_dir, request, nothing)?,
    };
    let response = grant_denied(grant_name, response)?;
    match response {
        Response::Error(message) => Err(fail(&message, nothing)),
        Response::NotFound(message) => Err(fail_not_found(&message, nothing)),
        other => Ok(other),
    }
}
