use std::fmt;
use std::io::{IsTerminal, Read, Write};
use std::path::PathBuf;

use anyhow::{Context, Result, ensure};
use clap::{ArgGroup, Parser};
use serde_json::json;

use crate::legacy::{client, config, db, server};
use config::Config;

#[derive(Debug)]
struct UsageError(String);

impl fmt::Display for UsageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for UsageError {}

fn usage<T>(message: impl Into<String>) -> Result<T> {
    Err(anyhow::Error::new(UsageError(message.into())))
}

#[derive(Parser)]
#[command(
    name = "akc",
    bin_name = "akc",
    version,
    about = "Minimal encrypted secret store for AI agents",
    long_about = "akc is a tiny secret store for agents and humans.\n\nIt talks to an akc server over HTTPS. Once the config is written, agents only need `akc NAME`, `akc NAME --set` with stdin, `akc --list`, and `akc NAME --delete --yes`.",
    after_help = "EXAMPLES:\n  akc OPENAI_API_KEY                       print one secret\n  akc --json OPENAI_API_KEY                print {\"NAME\":\"value\"} (exact bytes)\n  akc --raw OPENAI_API_KEY                 print one secret with no trailing newline\n  printf '%s' \"$VALUE\" | akc NAME --set    store a value from stdin (agent path)\n  akc --init-db --db akc.db --key-file master.key   first-run vault init\n  akc --list --json                        list secret names as JSON\n  akc OLD_KEY --delete --yes               delete without prompting\n  akc --status                             show server status\n\nCONFIG (~/.config/akc/config, or %APPDATA%\\akc\\config on Windows;\n        AKC_CONFIG_DIR relocates the directory):\n  server_url = https://akc.example:8787\n  token = <service token>\n  ca_cert = /path/to/ca.pem",
    group(ArgGroup::new("command").args([
        "serve", "init_db", "update", "status", "set", "delete", "list", "import_vault", "export_vault", "rekey"
    ]))
)]
struct Cli {
    /// Secret name(s). With no command flag their values are printed.
    #[arg(value_name = "NAME")]
    names: Vec<String>,

    // --- Client options first so `akc --help` leads with the common surface. ---
    /// Server URL (client side; plain http is only allowed on loopback)
    #[arg(
        long,
        global = true,
        env = "AKC_SERVER_URL",
        value_name = "URL",
        help_heading = "Client"
    )]
    server: Option<String>,

    /// Bearer token (client side; prefer the config file — argv is visible in ps)
    #[arg(
        long,
        global = true,
        env = "AKC_TOKEN",
        hide_env_values = true,
        value_name = "TOKEN",
        help_heading = "Client"
    )]
    token: Option<String>,

    /// CA certificate for a private TLS certificate (client side)
    #[arg(
        long,
        global = true,
        env = "AKC_CA_CERT",
        value_name = "PATH",
        help_heading = "Client"
    )]
    ca_cert: Option<PathBuf>,

    /// Store NAME, overwriting it if present; reads the value from stdin
    /// (hidden prompt on a terminal). Stdin must be closed when piped.
    /// Silent on success in text mode; use --json for confirmation.
    #[arg(long, help_heading = "Client")]
    set: bool,

    /// Remove NAME; requires --yes when stdin is not a terminal
    #[arg(
        long,
        alias = "drop",
        alias = "remove",
        alias = "rm",
        help_heading = "Client"
    )]
    delete: bool,

    /// List secret names (optionally filtered to the names given)
    #[arg(long, help_heading = "Client")]
    list: bool,

    /// Print one secret with no trailing newline (requires exactly one NAME)
    #[arg(long, help_heading = "Client")]
    raw: bool,

    /// Show server status (and client version)
    #[arg(long, help_heading = "Client")]
    status: bool,

    /// Print JSON output (also JSON errors on stderr); works for reads and writes
    #[arg(long, help_heading = "Client")]
    json: bool,

    /// Skip the confirmation prompt (--update, TTY --delete); required for non-TTY --delete
    #[arg(long, short = 'y', help_heading = "Client")]
    yes: bool,

    // --- Server / database options ---
    /// Run the akc server (usually inside the container)
    #[arg(long, help_heading = "Server / database")]
    serve: bool,

    /// Create a new empty database (fails if the path exists), then exit
    #[arg(long, help_heading = "Server / database")]
    init_db: bool,

    /// SQLite database path for server/admin commands
    #[arg(long, value_name = "PATH", help_heading = "Server / database")]
    db: Option<PathBuf>,

    /// Address for --serve to listen on (non-loopback requires TLS)
    #[arg(
        long,
        value_name = "ADDR",
        default_value = "127.0.0.1:8787",
        help_heading = "Server / database"
    )]
    listen: String,

    /// TLS certificate path for --serve
    #[arg(long, value_name = "PATH", help_heading = "Server / database")]
    tls_cert: Option<PathBuf>,

    /// TLS private key path for --serve
    #[arg(long, value_name = "PATH", help_heading = "Server / database")]
    tls_key: Option<PathBuf>,

    /// File containing bearer token(s), one per line (reloaded on SIGHUP)
    #[arg(long, value_name = "PATH", help_heading = "Server / database")]
    token_file: Option<PathBuf>,

    /// Import a legacy akc vault into a fresh SQLite database, then exit
    #[arg(long, value_name = "PATH", help_heading = "Server / database")]
    import_vault: Option<PathBuf>,

    /// Export the database to a portable encrypted vault, then exit
    #[arg(long, value_name = "PATH", help_heading = "Server / database")]
    export_vault: Option<PathBuf>,

    /// Key file for the old vault (--import-vault) or recovery key (--export-vault)
    #[arg(long, value_name = "PATH", help_heading = "Server / database")]
    vault_key_file: Option<PathBuf>,

    /// Replacement master key file for --rekey
    #[arg(long, value_name = "PATH", help_heading = "Server / database")]
    new_key_file: Option<PathBuf>,

    /// Re-wrap the database data key under --new-key-file, then exit
    #[arg(long, help_heading = "Server / database")]
    rekey: bool,

    /// Path of the master key file (server side)
    #[arg(
        long,
        global = true,
        env = "AKC_KEY_FILE",
        value_name = "PATH",
        help_heading = "Server / database"
    )]
    key_file: Option<PathBuf>,

    // --- Maintenance ---
    /// Check for and install updates
    #[arg(long, help_heading = "Maintenance")]
    update: bool,

    /// With --update: reinstall even if already current
    #[arg(long, help_heading = "Maintenance")]
    force: bool,

    /// With --update: install a specific version
    #[arg(long, value_name = "VERSION", help_heading = "Maintenance")]
    to: Option<String>,
}

/// Prints the old akc 6 long help, for `akc help akc6`.
pub fn print_help() -> i32 {
    use clap::CommandFactory;
    let mut command = Cli::command();
    command = command.color(clap::ColorChoice::Never);
    match command.print_long_help() {
        Ok(()) => 0,
        Err(_) => 1,
    }
}

pub fn run_cli() -> i32 {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) => {
            let code = err.exit_code();
            let wants_json = std::env::args_os().any(|arg| arg == "--json");
            if code != 0 && wants_json {
                let text = err.to_string();
                let first = text.lines().next().unwrap_or("").trim();
                let message = first.strip_prefix("error: ").unwrap_or(first);
                eprintln!("{}", json!({ "error": message }));
            } else {
                let _ = err.print();
            }
            return code;
        }
    };
    let json = cli.json;
    config::set_quiet_warnings(json);
    if let Err(err) = run(cli) {
        print_error(&err, json);
        let code = if err.downcast_ref::<UsageError>().is_some() {
            2
        } else {
            1
        };
        return code;
    }
    0
}

fn print_error(err: &anyhow::Error, json: bool) {
    let message = format!("{err:#}");
    if json {
        eprintln!("{}", json!({ "error": message }));
        return;
    }
    let color = std::io::stderr().is_terminal() && std::env::var_os("NO_COLOR").is_none();
    if color {
        eprintln!("\x1b[31merror:\x1b[0m {message}");
    } else {
        eprintln!("error: {message}");
    }
}

fn run(cli: Cli) -> Result<()> {
    if cli.raw {
        if cli.json {
            return usage("--raw cannot be combined with --json");
        }
        if cli.serve
            || cli.init_db
            || cli.update
            || cli.status
            || cli.list
            || cli.set
            || cli.delete
            || cli.import_vault.is_some()
            || cli.export_vault.is_some()
            || cli.rekey
        {
            return usage("--raw only works when reading one secret");
        }
    }
    if cli.init_db {
        if !cli.names.is_empty() {
            return usage("--init-db does not take secret names");
        }
        let db = cli.db.clone().context("--init-db requires --db PATH")?;
        let key_file = cli
            .key_file
            .clone()
            .context("--init-db requires --key-file PATH (the database master key)")?;
        server::init_db(&db, &key_file)?;
        if cli.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "status": "ok",
                    "database": db.display().to_string()
                }))?
            );
        } else {
            println!("Initialized empty vault at {}", db.display());
        }
        return Ok(());
    }

    if let Some(vault) = cli.import_vault.as_deref() {
        if !cli.names.is_empty() {
            return usage("--import-vault does not take secret names");
        }
        let db = cli
            .db
            .clone()
            .context("--import-vault requires --db PATH")?;
        let new_key_file = cli
            .key_file
            .clone()
            .context("--import-vault requires --key-file PATH (the new database master key)")?;
        let vault_key_file = cli.vault_key_file.as_deref().unwrap_or(&new_key_file);
        let count = server::import_vault(&db, &new_key_file, vault_key_file, vault)?;
        if cli.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "imported": count,
                    "database": db.display().to_string()
                }))?
            );
        } else {
            println!("Imported {count} secret(s) into {}", db.display());
        }
        return Ok(());
    }

    if let Some(export) = cli.export_vault.as_deref() {
        if !cli.names.is_empty() {
            return usage("--export-vault does not take secret names");
        }
        let db = cli
            .db
            .clone()
            .context("--export-vault requires --db PATH")?;
        let key_file = cli
            .key_file
            .clone()
            .context("--export-vault requires --key-file PATH (the database master key)")?;
        let recovery_key_file = cli.vault_key_file.as_deref().context(
            "--export-vault requires --vault-key-file PATH (a separate recovery key, e.g. `openssl rand -hex 32 > recovery.key`)",
        )?;
        let count = server::export_vault(&db, &key_file, recovery_key_file, export)?;
        if cli.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "exported": count,
                    "path": export.display().to_string()
                }))?
            );
        } else {
            println!(
                "Exported {count} secret(s) to {} (encrypted under {})",
                export.display(),
                recovery_key_file.display()
            );
        }
        return Ok(());
    }

    if cli.rekey {
        if !cli.names.is_empty() {
            return usage("--rekey does not take secret names");
        }
        let db = cli.db.clone().context("--rekey requires --db PATH")?;
        let old_key_file = cli
            .key_file
            .clone()
            .context("--rekey requires --key-file PATH (the current database master key)")?;
        let new_key_file = cli
            .new_key_file
            .clone()
            .context("--rekey requires --new-key-file PATH")?;
        server::rekey(&db, &old_key_file, &new_key_file)?;
        if cli.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "status": "ok",
                    "database": db.display().to_string()
                }))?
            );
        } else {
            println!(
                "Re-keyed {}. Replace {} with {} (mode 600, readable by the server user) and restart the server.",
                db.display(),
                old_key_file.display(),
                new_key_file.display()
            );
        }
        return Ok(());
    }

    if cli.serve {
        if !cli.names.is_empty() {
            return usage("--serve does not take secret names");
        }
        let (tokens, token_file) = resolve_server_tokens(&cli)?;
        let args = server::ServerArgs {
            db: cli.db.clone().context("--serve requires --db PATH")?,
            listen: cli.listen.clone(),
            key_file: cli
                .key_file
                .clone()
                .context("--serve requires --key-file PATH")?,
            tokens,
            token_file,
            tls_cert: cli.tls_cert.clone(),
            tls_key: cli.tls_key.clone(),
        };
        server::serve(args)?;
        return Ok(());
    }

    if cli.update {
        if !cli.names.is_empty() {
            return usage("--update does not take secret names");
        }
        if cli.json {
            return usage("--update does not support --json");
        }
        return crate::update::run_legacy(cli.force, cli.yes, cli.to.as_deref());
    }

    let config = Config::load(cli.json)?;
    let endpoint = match config.endpoint(
        cli.server.as_deref(),
        cli.token.as_deref(),
        cli.ca_cert.as_deref(),
    ) {
        Ok(endpoint) => endpoint,
        Err(err) if config.server_url.is_none() && cli.server.is_none() => {
            if let Some(name) = cli.names.first() {
                return Err(anyhow::anyhow!(
                    "no akc 6 server is set up; for the new local vault run: akc get {name}"
                ));
            }
            return Err(err);
        }
        Err(err) => return Err(err),
    };

    if cli.status {
        if !cli.names.is_empty() {
            return usage("--status does not take secret names");
        }
        return client::status(&endpoint, cli.json);
    }
    if cli.list {
        return client::list(&endpoint, &cli.names, cli.json);
    }
    if cli.set {
        let [name] = cli.names.as_slice() else {
            return usage(
                "--set takes exactly one NAME (use `printf '%s' \"$VALUE\" | akc NAME --set`)",
            );
        };
        db::validate_name(name).map_err(|err| anyhow::Error::new(UsageError(err.to_string())))?;
        let raw = read_value()?;
        if raw.is_empty() {
            return usage("value must not be empty");
        }
        return client::set(&endpoint, name, &raw, cli.json);
    }
    if cli.delete {
        if cli.names.is_empty() {
            return usage("no secret name given");
        }
        if !cli.yes && !confirm_delete(&cli.names)? {
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "status": "cancelled",
                        "names": cli.names
                    }))?
                );
            } else {
                println!("cancelled; nothing was deleted");
            }
            return Ok(());
        }
        for name in &cli.names {
            db::validate_name(name)
                .map_err(|err| anyhow::Error::new(UsageError(err.to_string())))?;
        }
        return client::delete_many(&endpoint, &cli.names, cli.json);
    }

    if cli.names.is_empty() {
        return usage("no secret name given (run `akc --help` for examples)");
    }
    if cli.raw && cli.names.len() != 1 {
        return usage("--raw requires exactly one NAME");
    }
    for name in &cli.names {
        db::validate_name(name).map_err(|err| anyhow::Error::new(UsageError(err.to_string())))?;
    }
    client::get(&endpoint, &cli.names, cli.json, cli.raw)
}

fn resolve_server_tokens(cli: &Cli) -> Result<(Vec<String>, Option<PathBuf>)> {
    if let Some(path) = cli.token_file.as_deref() {
        #[cfg(unix)]
        config::warn_if_others_can_read(path, "token file");
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read token file {}", path.display()))?;
        let tokens = server::parse_token_lines(&raw);
        ensure!(!tokens.is_empty(), "token file {} is empty", path.display());
        for token in &tokens {
            config::warn_short_token(token, &format!("token file {}", path.display()));
        }
        return Ok((tokens, Some(path.to_path_buf())));
    }
    let token = cli
        .token
        .as_deref()
        .context("--serve requires --token-file PATH, --token TOKEN, or AKC_TOKEN")?;
    ensure!(!token.is_empty(), "token must not be empty");
    if !config::warnings_quiet() {
        eprintln!("warning: --token is visible in process arguments; prefer --token-file");
    }
    config::warn_short_token(token, "--token");
    Ok((vec![token.to_string()], None))
}

fn read_value() -> Result<String> {
    if std::io::stdin().is_terminal() {
        return rpassword::prompt_password("Value: ").context("failed to read the value");
    }
    let mut raw = String::new();
    std::io::stdin()
        .read_to_string(&mut raw)
        .context("failed to read the value from stdin")?;
    Ok(raw)
}

/// Returns Ok(true) to proceed with deletion, Ok(false) to cancel cleanly.
fn confirm_delete(names: &[String]) -> Result<bool> {
    if !std::io::stdin().is_terminal() {
        return usage("non-interactive --delete requires --yes (e.g. akc NAME --delete --yes)");
    }
    eprint!("Delete {}? [y/N] ", names.join(", "));
    std::io::stderr().flush()?;
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    Ok(answer.trim().eq_ignore_ascii_case("y"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn set_takes_no_inline_value() {
        assert!(Cli::try_parse_from(["akc", "NAME", "--set"]).is_ok());
        assert!(Cli::try_parse_from(["akc", "NAME", "--set=VALUE"]).is_err());
        assert!(Cli::try_parse_from(["akc", "--set=VALUE", "NAME"]).is_err());
        let parsed = Cli::try_parse_from(["akc", "--set", "NAME", "VALUE"]).unwrap();
        assert_eq!(parsed.names.len(), 2);
        assert!(parsed.set);
    }
}
