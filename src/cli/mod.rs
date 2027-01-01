use std::collections::HashMap;
use std::env;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::activity as activity_log;
use crate::backup as backup_store;
use crate::client;
use crate::folders as folders_store;
use crate::grants as grant_codec;
use crate::import as import_format;
use crate::input;
use crate::legacy;
use crate::password as password_rules;
use crate::project_file::{self, ProjectFile};
use crate::protocol::{BackupStatusInfo, Request, Response, RestoreAuth};
use crate::recovery::RecoveryCode;
use crate::run::Masker;
use crate::screen::AltScreen;
use crate::state;
use crate::terminal;
use crate::text::{clean_os_error, safe_path, safe_text, strip_windows_prefix};

mod activity;
mod args;
mod backup;
mod folders;
mod grants;
mod import;
mod json;
mod password;
mod project;
mod prompts;
mod request;
mod run;
mod secrets;
mod secrets_history;
mod update;
mod vault;

use activity::*;
use args::*;
use backup::*;
use folders::*;
use grants::*;
use import::*;
use password::*;
use project::*;
use prompts::*;
use request::*;
use run::*;
use secrets::*;
use secrets_history::*;
use update::*;
use vault::*;

const BIN_NAME: &str = "akc";

const SECRET_NAME_LIMIT: usize = 256;

pub fn error_codes() -> &'static [&'static str] {
    json::ERROR_CODES
}

pub fn command_words() -> Vec<String> {
    visible_command_names()
}

/// True when the first argument belongs to the new command line, or when a bare word should be
/// answered with the new unknown-command message because no akc 6 server is set up.
pub fn is_new_command(args: &[OsString]) -> bool {
    let Some(first) = args.first() else {
        return !cfg!(target_os = "macos");
    };
    let Some(first) = first.to_str() else {
        return false;
    };
    if matches!(first, "--help" | "-h" | "help") {
        return !cfg!(target_os = "macos");
    }
    if first == "--grant" || first.starts_with("--grant=") {
        return true;
    }
    if command_names().iter().any(|name| name == first) {
        return true;
    }
    if first.starts_with('-') {
        return false;
    }
    !legacy_server_configured(args)
}

fn legacy_server_configured(args: &[OsString]) -> bool {
    if env::var_os("AKC_SERVER_URL").is_some_and(|value| !value.is_empty()) {
        return true;
    }
    if args.iter().any(|arg| {
        arg.to_str()
            .is_some_and(|arg| arg == "--server" || arg.starts_with("--server="))
    }) {
        return true;
    }
    match legacy::config::Config::load(true) {
        Ok(config) => config.server_url.is_some(),
        Err(_) => true,
    }
}

fn validate_secret_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err(format!(
            "secret name is empty (limit is {SECRET_NAME_LIMIT} bytes)"
        ));
    }
    if name.len() > SECRET_NAME_LIMIT {
        return Err(format!(
            "secret name is too long (limit is {SECRET_NAME_LIMIT} bytes)"
        ));
    }
    if name.chars().any(char::is_control) {
        return Err("secret name must not contain control characters".into());
    }
    Ok(())
}

pub fn run() -> i32 {
    let raw: Vec<OsString> = env::args_os().skip(1).collect();
    let (head_raw, command_tail) = match raw.iter().position(|arg| arg == "--") {
        Some(index) => (raw[..index].to_vec(), Some(raw[index + 1..].to_vec())),
        None => (raw, None),
    };
    let mut args = Vec::with_capacity(head_raw.len());
    for arg in head_raw {
        let Some(text) = arg.to_str() else {
            return usage_error_for(None, "an argument is not valid Unicode");
        };
        args.push(text.to_owned());
    }
    let wants_json = args.iter().any(|arg| arg == "--json");
    json::set_mode(wants_json);
    run_with_args(args, command_tail)
}

fn command_token(args: &[String]) -> Option<&str> {
    let mut index = 0usize;
    while index < args.len() {
        let arg = &args[index];
        if arg == "--grant" {
            index += 2;
            continue;
        }
        if arg.starts_with("--grant=") {
            index += 1;
            continue;
        }
        if arg.starts_with('-') {
            return None;
        }
        return Some(arg.as_str());
    }
    None
}

fn run_with_args(args: Vec<String>, command_tail: Option<Vec<OsString>>) -> i32 {
    if args.is_empty() {
        return cmd_no_args();
    }
    if args == ["--help".to_owned()] || args == ["-h".to_owned()] {
        print!("{}", top_help());
        return 0;
    }
    if args[0] == "help" {
        return handle_help(&args[1..]);
    }
    let grant_tokens = args
        .iter()
        .filter(|arg| arg.as_str() == "--grant" || arg.starts_with("--grant="))
        .count();
    let command = command_token(&args).map(str::to_owned);
    if grant_tokens > 1 {
        return usage_error_for(command.as_deref(), "--grant was given twice");
    }
    if let Some(token) = command.as_deref()
        && !command_names().iter().any(|name| name == token)
    {
        return unknown_command(token);
    }
    let mut remaining = args.clone();
    let mut leading_grant = None;
    if remaining.first().map(String::as_str) == Some("--grant") {
        if remaining.get(1).is_none_or(String::is_empty) {
            return usage_error_for(None, "--grant needs a grant name");
        }
        leading_grant = Some(remaining.remove(1));
        remaining.remove(0);
    } else if let Some(value) = remaining
        .first()
        .and_then(|arg| arg.strip_prefix("--grant="))
        .map(str::to_owned)
    {
        if value.is_empty() {
            return usage_error_for(None, "--grant needs a grant name");
        }
        leading_grant = Some(value);
        remaining.remove(0);
    }
    let is_run = command.as_deref() == Some("run");
    let mut parse_args = vec!["akc".to_owned()];
    parse_args.extend(remaining.iter().cloned());
    if !is_run && let Some(tail) = &command_tail {
        parse_args.push("--".to_owned());
        for arg in tail {
            let Some(text) = arg.to_str() else {
                return usage_error_for(command.as_deref(), "an argument is not valid Unicode");
            };
            parse_args.push(text.to_owned());
        }
    }
    let cli = match parse_cli(&parse_args) {
        Ok(cli) => cli,
        Err(err) => {
            if matches!(
                err.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) {
                let _ = err.print();
                return 0;
            }
            return handle_clap_error(err, &remaining, command.as_deref());
        }
    };
    let parsed_grant = match &cli.command {
        Some(CliCommand::Get(args)) => args.grant.grant.clone(),
        Some(CliCommand::List(args)) => args.grant.grant.clone(),
        Some(CliCommand::Set(args)) => args.grant.grant.clone(),
        Some(CliCommand::Run(args)) => args.grant.grant.clone(),
        Some(CliCommand::Delete(args)) => args.grant.grant.clone(),
        Some(CliCommand::Undo(args)) => args.grant.grant.clone(),
        Some(CliCommand::History(args)) => args.grant.grant.clone(),
        Some(CliCommand::Trash(args)) => args.grant.grant.clone(),
        _ => None,
    };
    let selected_grant = leading_grant.or(parsed_grant);
    if cli.command.is_none() {
        if selected_grant.is_some() {
            return usage_error_for(
                None,
                "--grant needs a command (get, list, set, run, delete, undo, history or trash)",
            );
        }
        return cmd_no_args();
    }
    let grantable = matches!(
        cli.command,
        Some(CliCommand::Get(_))
            | Some(CliCommand::List(_))
            | Some(CliCommand::Set(_))
            | Some(CliCommand::Run(_))
            | Some(CliCommand::Delete(_))
            | Some(CliCommand::Undo(_))
            | Some(CliCommand::History(_))
            | Some(CliCommand::Trash(_))
    );
    if !grantable && selected_grant.is_some() {
        return usage_error_for(
            command.as_deref(),
            "--grant can only be used with get, list, set, run, delete, undo, history or trash",
        );
    }
    let grant = if grantable {
        let selected = match selected_grant {
            Some(name) => Some(name),
            None => match env::var("AKC_GRANT") {
                Ok(value) => {
                    if value.is_empty() {
                        return usage_error_for(
                            command.as_deref(),
                            "AKC_GRANT is set but empty; set it to a grant name or unset it",
                        );
                    }
                    Some(value)
                }
                Err(env::VarError::NotPresent) => None,
                Err(env::VarError::NotUnicode(_)) => {
                    return usage_error_for(
                        command.as_deref(),
                        "AKC_GRANT is not valid Unicode; set it to a grant name or unset it",
                    );
                }
            },
        };
        match selected {
            Some(name) => {
                if !grant_codec::valid_grant_name(&name) {
                    return usage_error_for(
                        command.as_deref(),
                        "grant name must be 1-64 characters of a-z, 0-9, - and _, starting with a letter or digit",
                    );
                }
                Some(name)
            }
            None => None,
        }
    } else {
        None
    };
    match cli.command {
        None => cmd_no_args(),
        Some(CliCommand::Init) => cmd_init(),
        Some(CliCommand::Approve(args)) => cmd_approve(args),
        Some(CliCommand::Lock) => cmd_lock(),
        Some(CliCommand::Status(args)) => cmd_status(args),
        Some(CliCommand::Set(args)) => cmd_set(args, grant.as_deref()),
        Some(CliCommand::Get(args)) => cmd_get(args, grant.as_deref()),
        Some(CliCommand::List(args)) => cmd_list(args, grant.as_deref()),
        Some(CliCommand::Run(args)) => {
            let Some(command_args) = command_tail else {
                return usage_error_for(Some("run"), "run needs -- before the command");
            };
            cmd_run(args, &command_args, grant.as_deref())
        }
        Some(CliCommand::Delete(args)) => cmd_delete(args, grant.as_deref()),
        Some(CliCommand::Undo(args)) => cmd_undo(args, grant.as_deref()),
        Some(CliCommand::History(args)) => cmd_history(args, grant.as_deref()),
        Some(CliCommand::Trash(args)) => cmd_trash(args, grant.as_deref()),
        Some(CliCommand::Import(args)) => cmd_import(args),
        Some(CliCommand::Grant(args)) => cmd_grant(args),
        Some(CliCommand::Grants(args)) => cmd_grants(args),
        Some(CliCommand::Revoke(args)) => cmd_revoke(args),
        Some(CliCommand::Folders(args)) => cmd_folders(args),
        Some(CliCommand::Activity(args)) => cmd_activity(args),
        Some(CliCommand::Project(args)) => cmd_project(args),
        Some(CliCommand::Backup(args)) => cmd_backup(args),
        Some(CliCommand::Restore(args)) => cmd_restore(args),
        Some(CliCommand::Password(args)) => cmd_password(args),
        Some(CliCommand::Recover) => cmd_recover(),
        Some(CliCommand::Update(args)) => cmd_update(args),
        Some(CliCommand::Daemon) => match crate::daemon::run() {
            Ok(()) => 0,
            Err(e) => emit_error(json::FAILED, 1, &e.to_string(), None),
        },
    }
}

fn handle_help(topics: &[String]) -> i32 {
    if topics.is_empty() {
        print!("{}", top_help());
        return 0;
    }
    if topics.len() == 1 {
        match topics[0].as_str() {
            "akc6" => return legacy::cli::print_help(),
            "exit-codes" => {
                print!("{}", exit_codes_text());
                return 0;
            }
            topic => {
                if visible_command_names().iter().any(|name| name == topic)
                    || command_names().iter().any(|name| name == topic)
                {
                    return print_command_help(&[topic.to_owned()]);
                }
                return usage_error_for(None, "unknown help topic");
            }
        }
    }
    if topics.len() == 2
        && command_names().iter().any(|name| name == &topics[0])
        && (topics[0] == "folders" || topics[0] == "project" || topics[0] == "backup")
    {
        return print_command_help(topics);
    }
    usage_error_for(None, "unknown help topic")
}

fn print_command_help(parts: &[String]) -> i32 {
    let mut parse_args = vec!["akc".to_owned()];
    parse_args.extend(parts.iter().cloned());
    parse_args.push("--help".to_owned());
    match parse_cli(&parse_args) {
        Ok(_) => 0,
        Err(err) => {
            if matches!(
                err.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) {
                let _ = err.print();
                0
            } else {
                handle_clap_error(err, &parse_args[1..], parts.first().map(String::as_str))
            }
        }
    }
}

fn context_string(err: &clap::Error, kind: clap::error::ContextKind) -> Option<String> {
    match err.get(kind) {
        Some(clap::error::ContextValue::String(value)) => Some(value.clone()),
        Some(clap::error::ContextValue::Strings(values)) => values.first().cloned(),
        _ => None,
    }
}

fn command_path(command: Option<&str>, raw: &[String]) -> Option<String> {
    let command = command?;
    let second = raw.get(1).map(String::as_str);
    let path = match (command, second) {
        ("folders", Some("remove")) => "folders remove",
        ("project", Some("add")) => "project add",
        ("backup", Some("now")) => "backup now",
        _ => command,
    };
    Some(path.to_owned())
}

fn known_option_name(raw: &str) -> Option<String> {
    let token = raw.split_whitespace().next()?;
    token.starts_with('-').then(|| token.to_owned())
}

fn required_argument_message(command: &str) -> String {
    match command {
        "get" | "set" | "delete" | "undo" | "history" => {
            format!("{command} needs one secret name")
        }
        "import" => "import needs a file".to_owned(),
        "grant" => "grant needs a name".to_owned(),
        "restore" => "restore needs a backup file".to_owned(),
        "project add" => "project add needs one project name".to_owned(),
        other => format!("{other} needs an argument"),
    }
}

fn asks_for_secrets_itself(command: &str) -> bool {
    matches!(
        command,
        "recover" | "password" | "init" | "approve" | "restore" | "grants" | "grant" | "revoke"
    )
}

fn first_set_positional(raw: &[String]) -> Option<String> {
    let mut skip_next = false;
    let mut seen_set = false;
    for arg in raw {
        if !seen_set {
            if arg == "set" {
                seen_set = true;
            }
            continue;
        }
        if skip_next {
            skip_next = false;
            continue;
        }
        if arg == "--project" || arg == "--grant" {
            skip_next = true;
            continue;
        }
        if arg.starts_with("--project=") || arg.starts_with("--grant=") {
            continue;
        }
        if arg.starts_with('-') {
            continue;
        }
        return Some(arg.clone());
    }
    None
}

fn handle_clap_error(err: clap::Error, raw: &[String], command: Option<&str>) -> i32 {
    use clap::error::{ContextKind, ErrorKind};
    let kind = err.kind();
    let path = command_path(command, raw);
    let path_text = path.as_deref();
    if command == Some("set") {
        if raw
            .iter()
            .any(|arg| arg == "--value" || arg.starts_with("--value="))
        {
            return secret_value_argument_message(None);
        }
        if kind == ErrorKind::MissingRequiredArgument {
            return usage_error_for(Some("set"), "set needs one secret name");
        }
        if kind == ErrorKind::UnknownArgument {
            let invalid = context_string(&err, ContextKind::InvalidArg).unwrap_or_default();
            if invalid.starts_with('-') {
                // fall through to the shared unknown-option handling
            } else {
                return secret_value_argument_message(first_set_positional(raw).as_deref());
            }
        }
    }
    match kind {
        ErrorKind::UnknownArgument => {
            if let Some(suggested) = context_string(&err, ContextKind::SuggestedArg) {
                return usage_error_for(
                    path_text,
                    &format!("unknown option. Did you mean '{}'?", safe_text(&suggested)),
                );
            }
            let invalid = context_string(&err, ContextKind::InvalidArg).unwrap_or_default();
            if invalid.starts_with('-') {
                return usage_error_for(path_text, "unknown option");
            }
            let command_name = path_text.unwrap_or("akc");
            let mut message = format!("{command_name} does not take that argument");
            if asks_for_secrets_itself(command_name) {
                message.push_str(
                    ". akc asks for passwords and codes itself; never type them on the command line",
                );
            }
            usage_error_for(path_text, &message)
        }
        ErrorKind::TooManyValues => {
            let arg = context_string(&err, ContextKind::InvalidArg)
                .as_deref()
                .and_then(known_option_name);
            let message = match arg.as_deref() {
                Some("--recovery-code") => {
                    "--recovery-code takes no value; akc asks for the code".to_owned()
                }
                Some(option) => format!("{option} takes no value"),
                None => "that option takes no value".to_owned(),
            };
            usage_error_for(path_text, &message)
        }
        ErrorKind::InvalidValue => {
            let option = context_string(&err, ContextKind::InvalidArg)
                .as_deref()
                .and_then(known_option_name);
            let value = context_string(&err, ContextKind::InvalidValue).unwrap_or_default();
            let message = if value.is_empty() {
                match option {
                    Some(option) => format!("{option} needs a value"),
                    None => "an option needs a value".to_owned(),
                }
            } else {
                match option {
                    Some(option) => format!("{option} has an invalid value"),
                    None => "an option has an invalid value".to_owned(),
                }
            };
            usage_error_for(path_text, &message)
        }
        ErrorKind::MissingRequiredArgument => usage_error_for(
            path_text,
            &required_argument_message(path_text.unwrap_or("akc")),
        ),
        ErrorKind::InvalidSubcommand => {
            let suggestion = match err.get(ContextKind::SuggestedSubcommand) {
                Some(clap::error::ContextValue::Strings(values)) => values.first().cloned(),
                _ => None,
            };
            let message = match suggestion {
                Some(suggested) => format!(
                    "unknown subcommand. Did you mean '{}'?",
                    safe_text(&suggested)
                ),
                None => "unknown subcommand".to_owned(),
            };
            usage_error_for(path_text, &message)
        }
        ErrorKind::MissingSubcommand | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand => {
            if command == Some("project") {
                usage_error_for(Some("project"), "project needs a subcommand: add")
            } else {
                usage_error_for(
                    path_text,
                    &format!("{} needs a subcommand", path_text.unwrap_or("akc")),
                )
            }
        }
        ErrorKind::ArgumentConflict => {
            usage_error_for(path_text, "these options cannot be used together")
        }
        _ => usage_error_for(path_text, "wrong use of the command line"),
    }
}

fn closest_command(word: &str) -> Option<String> {
    let mut best: Option<(usize, String)> = None;
    for name in visible_command_names() {
        let distance = edit_distance(word, &name);
        if distance <= 2
            && best
                .as_ref()
                .is_none_or(|(best_distance, _)| distance < *best_distance)
        {
            best = Some((distance, name));
        }
    }
    best.map(|(_, name)| name)
}

fn edit_distance(left: &str, right: &str) -> usize {
    let left: Vec<char> = left.chars().collect();
    let right: Vec<char> = right.chars().collect();
    let mut previous: Vec<usize> = (0..=right.len()).collect();
    for (i, a) in left.iter().enumerate() {
        let mut current = vec![i + 1; right.len() + 1];
        for (j, b) in right.iter().enumerate() {
            let cost = usize::from(a != b);
            current[j + 1] = (previous[j] + cost)
                .min(current[j] + 1)
                .min(previous[j + 1] + 1);
        }
        previous = current;
    }
    previous[right.len()]
}

fn unknown_command(word: &str) -> i32 {
    let shown = (word.chars().count() <= 32).then_some(word);
    let suggestion = shown.and_then(closest_command);
    if let Some(suggestion) = suggestion {
        let message = format!(
            "unknown command '{}'. Did you mean '{}'?",
            safe_text(shown.unwrap_or(word)),
            suggestion
        );
        return usage_error_for(None, &message);
    }
    let message = match shown {
        Some(word) => format!("unknown command '{}'. Nothing was changed", safe_text(word)),
        None => "unknown command. Nothing was changed".to_owned(),
    };
    let message = finish_sentence(&message);
    if json::mode() {
        json::print_error(json::USAGE, &message, Some("akc --help"));
        return 2;
    }
    eprintln!("Error: {message}");
    eprintln!("{}", usage_line(None));
    eprintln!("Help:  akc --help");
    let hint = match shown {
        Some(word) => format!(
            "For an akc 6 server secret: no akc 6 server is set up; for the new vault, run: akc get {}",
            safe_text(word)
        ),
        None => "For an akc 6 server secret: no akc 6 server is set up; for the new vault, run: akc get NAME".to_owned(),
    };
    eprintln!("{hint}");
    2
}

pub(super) fn finish_sentence(message: &str) -> String {
    let trimmed = message.trim();
    if trimmed.ends_with(['.', '!', '?']) {
        trimmed.to_owned()
    } else {
        format!("{trimmed}.")
    }
}

pub(super) fn usage_error_for(command: Option<&str>, message: &str) -> i32 {
    let message = finish_sentence(message);
    let fix = match command {
        Some(command) => format!("akc {command} --help"),
        None => "akc --help".to_owned(),
    };
    if json::mode() {
        json::print_error(json::USAGE, &message, Some(&fix));
        return 2;
    }
    eprintln!("Error: {message}");
    eprintln!("{}", usage_line(command));
    eprintln!("Help:  {fix}");
    2
}

pub(super) fn secret_value_argument_message(name: Option<&str>) -> i32 {
    let message = "secret values must not be given as an argument, because they can be kept in shell history. Nothing was changed.";
    if json::mode() {
        let fix = name
            .filter(|name| !name.is_empty())
            .map(|name| format!("akc set {}", safe_text(name)));
        json::print_error(json::USAGE, message, fix.as_deref());
        return 2;
    }
    eprintln!("Error: {message}");
    eprintln!("Type the value at the hidden prompt or pipe it on standard input:");
    match name.filter(|name| !name.is_empty()) {
        Some(name) => eprintln!("  {BIN_NAME} set {}", safe_text(name)),
        None => eprintln!("  {BIN_NAME} set NAME"),
    }
    2
}

/// Prints a short error line in the common form, with the optional command as a new line.
pub(super) fn emit_error(code: &str, exit: i32, message: &str, fix: Option<&str>) -> i32 {
    let message = clean_os_error(message);
    if json::mode() {
        json::print_error(code, &message, fix);
    } else {
        eprintln!("Error: {message}");
        if let Some(fix) = fix {
            if fix.starts_with("Run:")
                || fix.starts_with("Try:")
                || fix.starts_with("To check, run:")
            {
                eprintln!("{fix}");
            } else {
                eprintln!("Run: {fix}");
            }
        }
    }
    exit
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn format_span_words(seconds: u64) -> String {
    let days = seconds / 86400;
    let hours = (seconds % 86400) / 3600;
    let minutes = (seconds % 3600) / 60;
    let secs = seconds % 60;
    let mut parts = Vec::new();
    let mut push = |value: u64, singular: &str, plural: &str| {
        if value > 0 {
            parts.push(format!(
                "{value} {}",
                if value == 1 { singular } else { plural }
            ));
        }
    };
    push(days, "day", "days");
    push(hours, "hour", "hours");
    push(minutes, "minute", "minutes");
    push(secs, "second", "seconds");
    if parts.is_empty() {
        parts.push("0 seconds".into());
    }
    parts.join(" ")
}

fn format_grant_expiry(expires_at: Option<u64>, now: u64) -> String {
    match expires_at {
        None => "never".into(),
        Some(value) if value <= now => "expired".into(),
        Some(value) => {
            let remaining = value - now;
            let days = remaining / 86400;
            if days >= 1 {
                return format!("in {days} {}", if days == 1 { "day" } else { "days" });
            }
            let hours = remaining / 3600;
            if hours >= 1 {
                return format!("in {hours} {}", if hours == 1 { "hour" } else { "hours" });
            }
            let minutes = remaining.div_ceil(60).max(1);
            format!(
                "in {minutes} {}",
                if minutes == 1 { "minute" } else { "minutes" }
            )
        }
    }
}

fn print_grants_remaining(count: u32) {
    if count == 0 {
        return;
    }
    let (noun, verb, them) = if count == 1 {
        ("grant", "works", "it")
    } else {
        ("grants", "work", "them")
    };
    println!("{count} {noun} still {verb} without you. To see {them}, run: {BIN_NAME} grants");
}

fn load_grant_credentials_or_refusal(
    state_dir: &Path,
    name: &str,
) -> Result<grant_codec::GrantCredentials, i32> {
    match grant_codec::read_grant_credentials(state_dir, name) {
        Ok(credentials) => Ok(credentials),
        Err(grant_codec::GrantFileError::NotFound) => {
            let message = format!("Grant '{}' is unknown or was revoked.", safe_text(name));
            if json::mode() {
                json::print_error(json::GRANT_REFUSED, &message, Some("akc grants"));
                Err(3)
            } else {
                eprintln!("Error: {message} Ask the person to run: {BIN_NAME} grants");
                Err(3)
            }
        }
        Err(grant_codec::GrantFileError::Damaged(reason)) => {
            let message = format!(
                "Grant '{}' is damaged ({}).",
                safe_text(name),
                safe_text(reason)
            );
            if json::mode() {
                json::print_error(
                    json::GRANT_REFUSED,
                    &message,
                    Some(&format!("akc revoke {}", safe_text(name))),
                );
                Err(3)
            } else {
                eprintln!(
                    "Error: {message} Ask the person to run: {BIN_NAME} revoke {}",
                    safe_text(name)
                );
                Err(3)
            }
        }
        Err(grant_codec::GrantFileError::Io(error)) => {
            let message = format!(
                "could not read the grant file for '{}': {}",
                safe_text(name),
                clean_os_error(&error.to_string())
            );
            Err(emit_error(json::FAILED, 1, &message, None))
        }
    }
}

fn grant_denied(grant_name: &str, response: Response) -> Result<Response, i32> {
    match response {
        Response::GrantUnknown => {
            let message = format!(
                "Grant '{}' is unknown or was revoked.",
                safe_text(grant_name)
            );
            if json::mode() {
                json::print_error(json::GRANT_REFUSED, &message, Some("akc grants"));
            } else {
                eprintln!("Error: {message} Ask the person to run: {BIN_NAME} grants");
            }
            Err(3)
        }
        Response::GrantDamaged => {
            let message = format!(
                "Grant '{}' is damaged or does not match the vault.",
                safe_text(grant_name)
            );
            if json::mode() {
                json::print_error(json::GRANT_REFUSED, &message, Some("akc revoke --damaged"));
            } else {
                eprintln!("Error: {message} Ask the person to run: {BIN_NAME} revoke --damaged");
            }
            Err(3)
        }
        Response::GrantExpired => {
            let message = format!("Grant '{}' has expired.", safe_text(grant_name));
            if json::mode() {
                json::print_error(json::GRANT_REFUSED, &message, None);
            } else {
                eprintln!(
                    "Error: {message} Ask the person to run: {BIN_NAME} revoke {}, then: {BIN_NAME} grant {}",
                    safe_text(grant_name),
                    safe_text(grant_name)
                );
            }
            Err(3)
        }
        Response::GrantReadOnly => {
            let message = format!("Grant '{}' is read-only.", safe_text(grant_name));
            if json::mode() {
                json::print_error(json::GRANT_REFUSED, &message, None);
            } else {
                eprintln!(
                    "Error: {message} Ask the person to run: {BIN_NAME} revoke {}, then: {BIN_NAME} grant {} --write",
                    safe_text(grant_name),
                    safe_text(grant_name)
                );
            }
            Err(3)
        }
        Response::GrantProjectMismatch {
            grant_project,
            requested,
        } => {
            let message = format!(
                "Grant '{}' is for project '{}', not project '{}'.",
                safe_text(grant_name),
                safe_text(&grant_project),
                safe_text(&requested)
            );
            if json::mode() {
                json::print_error(json::GRANT_REFUSED, &message, None);
            } else {
                eprintln!(
                    "Error: {message} Use project '{}' or ask the person to run: {BIN_NAME} revoke {}",
                    safe_text(&grant_project),
                    safe_text(grant_name)
                );
            }
            Err(3)
        }
        other => Ok(other),
    }
}

fn read_value_for_set(name: &str) -> Result<zeroize::Zeroizing<Vec<u8>>, i32> {
    let value = if io::stdin().is_terminal() {
        let value = read_password_or_error(&format!("Value for {}: ", safe_text(name)))?;
        zeroize::Zeroizing::new(value.as_bytes().to_vec())
    } else {
        let mut raw = zeroize::Zeroizing::new(Vec::new());
        if let Err(e) = io::stdin().take(1024 * 1024).read_to_end(&mut raw) {
            return Err(emit_error(
                json::FAILED,
                1,
                &format!(
                    "could not read the value: {}. Nothing was changed.",
                    clean_os_error(&e.to_string())
                ),
                None,
            ));
        }
        let raw = std::mem::take(&mut *raw);
        zeroize::Zeroizing::new(normalize_piped_value(raw))
    };
    if value.is_empty() {
        return Err(emit_error(
            json::FAILED,
            1,
            "no value was provided. Nothing was changed.",
            None,
        ));
    }
    if value.len() > 60 * 1024 {
        return Err(emit_error(
            json::FAILED,
            1,
            "the value is too long (limit is 60 KiB). Nothing was changed.",
            None,
        ));
    }
    Ok(value)
}

fn current_dir() -> PathBuf {
    env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

fn load_project_file_for_command() -> Result<Option<ProjectFile>, String> {
    project_file::find_nearest(&current_dir()).map_err(|e| format!("{e}"))
}

fn folder_of_project_file(file: &ProjectFile) -> Result<String, String> {
    let parent = file
        .path
        .parent()
        .ok_or_else(|| "the project file path has no parent folder".to_owned())?;
    folders_store::canonical_folder(parent)
}

/// Returns the project and, when the project came from a `.akc.toml`, its canonical folder.
fn resolve_project_and_folder(
    cli_project: Option<&str>,
) -> Result<(String, Option<String>), String> {
    let file = load_project_file_for_command()?;
    match (cli_project, file) {
        (Some(project), _) => Ok((project.to_owned(), None)),
        (None, Some(file)) => {
            let project = file.project.clone().unwrap_or_else(|| "default".to_owned());
            let folder = folder_of_project_file(&file)?;
            Ok((project, Some(folder)))
        }
        (None, None) => Ok(("default".to_owned(), None)),
    }
}

fn print_folder_not_allowed(
    project: &str,
    folder: &str,
    action: &str,
    project_from_cli: bool,
) -> i32 {
    let allow = if project_from_cli {
        format!("{BIN_NAME} approve {}", safe_text(project))
    } else {
        format!("{BIN_NAME} approve")
    };
    let message = format!(
        "This folder is not allowed to use project '{}'. {action}",
        safe_text(project)
    );
    if json::mode() {
        let fix = if project_from_cli {
            format!("akc approve {}", safe_text(project))
        } else {
            "akc approve".to_owned()
        };
        json::print_error(json::FOLDER_NOT_ALLOWED, &message, Some(&fix));
        return 3;
    }
    eprintln!("Error: {message}");
    eprintln!();
    eprintln!("    {}", safe_path(folder));
    eprintln!();
    eprintln!(
        "Only a person with the vault password can allow this. If you trust the code in that folder, run there:"
    );
    eprintln!();
    eprintln!("    {allow}");
    3
}

fn state_dir_or_error() -> Result<PathBuf, i32> {
    match state::state_dir() {
        Ok(dir) => Ok(dir),
        Err(e) => Err(emit_error(
            json::FAILED,
            1,
            &clean_os_error(&e.to_string()),
            None,
        )),
    }
}

fn ensure_state_dir_or_error(dir: &std::path::Path) -> Result<(), i32> {
    match state::ensure_state_dir(dir) {
        Ok(()) => Ok(()),
        Err(e) => Err(emit_error(
            json::FAILED,
            1,
            &clean_os_error(&e.to_string()),
            None,
        )),
    }
}

fn require_vault_exists(state_dir: &Path, action: &str) -> Result<(), i32> {
    if state::vault_path(state_dir).exists() {
        Ok(())
    } else {
        let message = format!("no vault found. Nothing was {action}.");
        Err(emit_error(json::NO_VAULT, 1, &message, Some("akc init")))
    }
}

fn cmd_no_args() -> i32 {
    let state_dir = match state_dir_or_error() {
        Ok(dir) => dir,
        Err(code) => return code,
    };
    if !state::vault_path(&state_dir).exists() {
        println!("No vault yet.");
        println!();
        println!("Create one with:");
        println!("  {BIN_NAME} init");
        return 0;
    }
    match send(&state_dir, Request::Status, "") {
        Ok(Response::Status {
            items,
            activity_missing,
        }) => {
            println!("Vault: {}", safe_path(&state_dir.to_string_lossy()));
            print_approval_rows(&items);
            if activity_missing {
                println!("Activity: some events are missing because they could not be recorded.");
            }
            print_status_backup_notices(&state_dir, unix_now_secs());
            println!();
            println!("Try:");
            println!("  {BIN_NAME} set GITHUB_TOKEN");
            println!("  {BIN_NAME} run -- npm start");
            println!("  {BIN_NAME} approve default");
            0
        }
        Ok(other) => unexpected(&other),
        Err(code) => code,
    }
}
