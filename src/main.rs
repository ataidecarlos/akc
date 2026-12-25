use std::io::{IsTerminal, Read, Write};
use std::path::PathBuf;

use anyhow::{Context, Result, bail, ensure};
use clap::{ArgGroup, Parser};
use serde_json::json;

mod client;
mod config;
mod crypto;
mod db;
mod server;
mod upgrade;

use config::Config;

#[derive(Parser)]
#[command(
    name = "akc",
    bin_name = "akc",
    version,
    about = "Minimal encrypted secret store for AI agents",
    long_about = "akc is a tiny secret store for agents and humans.\n\nIt talks to an akc server over HTTPS. Once the config is written, agents only need `akc NAME`, `akc NAME --set` with stdin, `akc --list`, and `akc NAME --delete --yes`.",
    after_help = "EXAMPLES:\n  akc OPENAI_API_KEY                    print one secret\n  printf '%s' \"$VALUE\" | akc NAME --set store a value from stdin (recommended for agents)\n  akc NAME --set=VALUE                  store a literal value\n  akc --list                            list secret names\n  akc OLD_KEY --delete --yes            delete without prompting\n  akc --status                          show server status\n\nCONFIG (~/.config/akc/config, or %APPDATA%\\akc\\config on Windows):\n  server_url = https://akc.example:8787\n  token = <service token>\n  ca_cert = /path/to/ca.pem",
    group(ArgGroup::new("command").args([
        "serve", "update", "status", "set", "delete", "list", "import_vault", "rekey"
    ]))
)]
struct Cli {
    /// Secret name(s). With no command flag their values are printed.
    #[arg(value_name = "NAME")]
    names: Vec<String>,

    /// Run the akc server (usually inside the container)
    #[arg(long, help_heading = "Server / database")]
    serve: bool,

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

    /// File containing the server bearer token
    #[arg(long, value_name = "PATH", help_heading = "Server / database")]
    token_file: Option<PathBuf>,

    /// Import a legacy akc vault into a fresh SQLite database, then exit
    #[arg(long, value_name = "PATH", help_heading = "Server / database")]
    import_vault: Option<PathBuf>,

    /// Key file for the old vault during --import-vault (defaults to --key-file)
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

    /// Store NAME, overwriting it if present; reads VALUE from stdin unless
    /// given as --set=VALUE (no space before =)
    #[arg(
        long,
        value_name = "VALUE",
        num_args = 0..=1,
        require_equals = true,
        help_heading = "Client"
    )]
    set: Option<Option<String>>,

    /// Remove NAME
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

    /// Show server status
    #[arg(long, help_heading = "Client")]
    status: bool,

    /// Print JSON output (also JSON errors on stderr); works for reads and writes
    #[arg(long, help_heading = "Client")]
    json: bool,

    /// Skip the confirmation prompt (--update, --delete)
    #[arg(long, short = 'y', help_heading = "Client")]
    yes: bool,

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

fn main() {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) => {
            let code = err.exit_code();
            let _ = err.print();
            std::process::exit(code);
        }
    };
    let json = cli.json;
    if let Err(err) = run(cli) {
        print_error(&err, json);
        std::process::exit(1);
    }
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
    if let Some(vault) = cli.import_vault.as_deref() {
        ensure!(
            cli.names.is_empty(),
            "--import-vault does not take secret names"
        );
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
                json!({ "imported": count, "database": db.display().to_string() })
            );
        } else {
            println!("Imported {count} secret(s) into {}", db.display());
        }
        return Ok(());
    }

    if cli.rekey {
        ensure!(cli.names.is_empty(), "--rekey does not take secret names");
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
                json!({ "status": "ok", "database": db.display().to_string() })
            );
        } else {
            println!(
                "Re-keyed {}. Replace {} with {} and restart the server.",
                db.display(),
                old_key_file.display(),
                new_key_file.display()
            );
        }
        return Ok(());
    }

    if cli.serve {
        ensure!(cli.names.is_empty(), "--serve does not take secret names");
        let token = resolve_server_token(&cli)?;
        let args = server::ServerArgs {
            db: cli.db.clone().context("--serve requires --db PATH")?,
            listen: cli.listen.clone(),
            key_file: cli
                .key_file
                .clone()
                .context("--serve requires --key-file PATH")?,
            token,
            tls_cert: cli.tls_cert.clone(),
            tls_key: cli.tls_key.clone(),
        };
        server::serve(args)?;
        return Ok(());
    }

    if cli.update {
        ensure!(cli.names.is_empty(), "--update does not take secret names");
        return upgrade::run(cli.force, cli.yes, cli.to.as_deref());
    }

    let config = Config::load()?;
    let endpoint = config.endpoint(
        cli.server.as_deref(),
        cli.token.as_deref(),
        cli.ca_cert.as_deref(),
    )?;

    if cli.status {
        ensure!(cli.names.is_empty(), "--status does not take secret names");
        return client::status(&endpoint, cli.json);
    }
    if cli.list {
        return client::list(&endpoint, &cli.names, cli.json);
    }
    if let Some(value) = cli.set.as_ref() {
        let [name] = cli.names.as_slice() else {
            bail!("--set takes exactly one NAME (use `akc NAME --set` or `akc NAME --set=VALUE`)");
        };
        db::validate_name(name)?;
        let raw = match value {
            Some(value) => value.clone(),
            None => read_value()?,
        };
        let value = normalize_value(&raw)?;
        return client::set(&endpoint, name, &value, cli.json);
    }
    if cli.delete {
        ensure!(!cli.names.is_empty(), "no secret name given");
        for name in &cli.names {
            db::validate_name(name)?;
        }
        if !cli.yes {
            confirm_delete(&cli.names)?;
        }
        return client::delete_many(&endpoint, &cli.names, cli.json);
    }

    ensure!(
        !cli.names.is_empty(),
        "no secret name given (run `akc --help` for examples)"
    );
    for name in &cli.names {
        db::validate_name(name)?;
    }
    client::get(&endpoint, &cli.names, cli.json)
}

fn resolve_server_token(cli: &Cli) -> Result<String> {
    if let Some(path) = cli.token_file.as_deref() {
        #[cfg(unix)]
        config::warn_if_others_can_read(path, "token file");
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read token file {}", path.display()))?;
        let token = raw.trim();
        ensure!(!token.is_empty(), "token file {} is empty", path.display());
        return Ok(token.to_string());
    }
    let token = cli
        .token
        .as_deref()
        .context("--serve requires --token-file PATH, --token TOKEN, or AKC_TOKEN")?;
    ensure!(!token.is_empty(), "token must not be empty");
    Ok(token.to_string())
}

fn normalize_value(raw: &str) -> Result<String> {
    let value = raw.trim();
    ensure!(
        !value.is_empty(),
        "value must not be empty: surrounding whitespace is removed, so a blank value is not allowed"
    );
    Ok(value.to_string())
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

fn confirm_delete(names: &[String]) -> Result<()> {
    if !std::io::stdin().is_terminal() {
        return Ok(());
    }
    print!("Delete {}? [y/N] ", names.join(", "));
    std::io::stdout().flush()?;
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    ensure!(
        answer.trim().eq_ignore_ascii_case("y"),
        "cancelled; nothing was deleted"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn normalize_value_strips_padding() {
        assert_eq!(normalize_value("v").unwrap(), "v");
        assert_eq!(normalize_value("  v  ").unwrap(), "v");
        assert_eq!(normalize_value("\t v \n").unwrap(), "v");
        assert_eq!(normalize_value("  spaced out  ").unwrap(), "spaced out");
        assert!(normalize_value("   ").is_err());
        assert!(normalize_value("").is_err());
    }

    #[test]
    fn empty_value_error_explains_the_rule() {
        let err = normalize_value("   ").unwrap_err().to_string();
        assert!(err.contains("must not be empty"), "{err}");
        assert!(err.contains("whitespace is removed"), "{err}");
    }

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn flag_first_set_does_not_silently_store_wrong_name() {
        // --set with a space-separated value must not exit successfully with a
        // shifted name/value pair; only stdin or --set=VALUE is accepted.
        let parsed = Cli::try_parse_from(["akc", "--set", "NAME", "VALUE"]);
        // clap may parse two positional names; run() rejects that as not
        // exactly one NAME. What matters is that it is not accepted silently.
        if let Ok(cli) = parsed {
            assert_eq!(cli.names.len(), 2);
            assert!(cli.set.as_ref().is_some_and(|v| v.is_none()));
        }
        let parsed = Cli::try_parse_from(["akc", "NAME", "--set=VALUE"]).unwrap();
        assert_eq!(parsed.names, vec!["NAME"]);
        assert_eq!(
            parsed
                .set
                .as_ref()
                .and_then(|v| v.as_deref())
                .map(str::to_string),
            Some("VALUE".to_string())
        );
        let parsed = Cli::try_parse_from(["akc", "NAME", "--set=-secret"]).unwrap();
        assert_eq!(
            parsed
                .set
                .as_ref()
                .and_then(|v| v.as_deref())
                .map(str::to_string),
            Some("-secret".to_string())
        );
    }
}
