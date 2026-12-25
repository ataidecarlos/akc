use std::io::{IsTerminal, Read, Write};
use std::path::PathBuf;

use anyhow::{Context, Result, bail, ensure};
use clap::{ArgGroup, Parser};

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
    version,
    about = "Minimal encrypted secret store for AI agents",
    long_about = "akc is a tiny secret store for agents and humans.\n\nIt talks to an akc server over HTTPS. Once the config is written, agents only need `akc NAME`, `akc NAME --set VALUE`, `akc --list`, and `akc --delete NAME`.",
    after_help = "EXAMPLES:\n  akc OPENAI_API_KEY              print one secret\n  akc OPENAI_API_KEY --set        store a value from stdin (hidden prompt on a terminal)\n  akc OPENAI_API_KEY --set sk-... store a literal value\n  akc --list                      list secret names\n  akc OLD_KEY --delete --yes      delete without prompting\n\nCONFIG:\n  ~/.config/akc/config (Linux/macOS), %APPDATA%\\akc\\config (Windows)\n  server_url = https://192.168.0.250:8787\n  token = <service token>\n  ca_cert = ~/.config/akc/ca.pem   # optional, for a private CA",
    group(ArgGroup::new("command").args([
        "serve", "update", "status", "set", "delete", "list"
    ]))
)]
struct Cli {
    /// Secret name(s). With no command flag their values are printed.
    #[arg(value_name = "NAME")]
    names: Vec<String>,

    /// Run the akc server (usually inside the container)
    #[arg(long)]
    serve: bool,

    /// SQLite database path for --serve
    #[arg(long, value_name = "PATH")]
    db: Option<PathBuf>,

    /// Address for --serve to listen on
    #[arg(long, value_name = "ADDR", default_value = "127.0.0.1:8787")]
    listen: String,

    /// TLS certificate path for --serve
    #[arg(long, value_name = "PATH")]
    tls_cert: Option<PathBuf>,

    /// TLS private key path for --serve
    #[arg(long, value_name = "PATH")]
    tls_key: Option<PathBuf>,

    /// File containing the server/client bearer token
    #[arg(long, value_name = "PATH")]
    token_file: Option<PathBuf>,

    /// Import a legacy akc vault into the SQLite database, then exit
    #[arg(long, value_name = "PATH")]
    import_vault: Option<PathBuf>,

    /// Path of the master key file (server side)
    #[arg(long, global = true, env = "AKC_KEY_FILE", value_name = "PATH")]
    key_file: Option<PathBuf>,

    /// Server URL (client side)
    #[arg(long, global = true, env = "AKC_SERVER_URL", value_name = "URL")]
    server: Option<String>,

    /// Bearer token (client side, or server side when --token-file is absent)
    #[arg(
        long,
        global = true,
        env = "AKC_TOKEN",
        hide_env_values = true,
        value_name = "TOKEN"
    )]
    token: Option<String>,

    /// CA certificate for a private TLS certificate (client side)
    #[arg(long, global = true, env = "AKC_CA_CERT", value_name = "PATH")]
    ca_cert: Option<PathBuf>,

    /// Store NAME, overwriting it if present; reads the value from stdin when
    /// no VALUE is given
    #[arg(long, value_name = "VALUE", num_args = 0..=1)]
    set: Option<Option<String>>,

    /// Remove NAME
    #[arg(long, alias = "drop", alias = "remove", alias = "rm")]
    delete: bool,

    /// List secret names
    #[arg(long)]
    list: bool,

    /// Show server status
    #[arg(long)]
    status: bool,

    /// Print output as JSON
    #[arg(long)]
    json: bool,

    /// Check for and install updates
    #[arg(long)]
    update: bool,

    /// With --update: reinstall even if already current
    #[arg(long)]
    force: bool,

    /// Skip the confirmation prompt (--update, --delete)
    #[arg(long, short = 'y')]
    yes: bool,

    /// With --update: install a specific version
    #[arg(long, value_name = "VERSION")]
    to: Option<String>,
}

fn main() {
    if let Err(err) = run() {
        print_error(&err);
        std::process::exit(1);
    }
}

fn print_error(err: &anyhow::Error) {
    let color = std::io::stderr().is_terminal() && std::env::var_os("NO_COLOR").is_none();
    if color {
        eprintln!("\x1b[31merror:\x1b[0m {err:#}");
    } else {
        eprintln!("error: {err:#}");
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();

    if let Some(vault) = cli.import_vault.as_deref() {
        let db = cli
            .db
            .clone()
            .context("--import-vault requires --db PATH")?;
        let key_file = cli
            .key_file
            .clone()
            .context("--import-vault requires --key-file PATH")?;
        let count = server::import_vault(&db, &key_file, vault)?;
        println!("Imported {count} secret(s) into {}", db.display());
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
        return client::status(&endpoint, cli.json);
    }
    if cli.list {
        return client::list(&endpoint, &cli.names, cli.json);
    }
    if let Some(value) = cli.set.as_ref() {
        let [name] = cli.names.as_slice() else {
            bail!("--set takes exactly one NAME");
        };
        let raw = match value {
            Some(value) => value.clone(),
            None => read_value()?,
        };
        let value = normalize_value(&raw)?;
        return client::set(&endpoint, name, &value);
    }
    if cli.delete {
        ensure!(!cli.names.is_empty(), "no secret name given");
        if !cli.yes {
            confirm_delete(&cli.names)?;
        }
        return client::delete_many(&endpoint, &cli.names);
    }

    ensure!(!cli.names.is_empty(), "no secret name given");
    client::get(&endpoint, &cli.names, cli.json)
}

fn resolve_server_token(cli: &Cli) -> Result<String> {
    if let Some(path) = cli.token_file.as_deref() {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read token file {}", path.display()))?;
        let token = raw.trim();
        ensure!(!token.is_empty(), "token file {} is empty", path.display());
        return Ok(token.to_string());
    }
    let token = cli
        .token
        .as_deref()
        .context("--serve requires --token-file PATH or AKC_TOKEN")?;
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
}
