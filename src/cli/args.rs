use clap::{Args, ColorChoice, CommandFactory, FromArgMatches, Parser, Subcommand};

#[derive(Parser, Debug)]
#[command(
    name = "akc",
    bin_name = "akc",
    about = "akc keeps your secrets behind one password, for you and your AI agents.",
    disable_help_subcommand = true,
    color = ColorChoice::Never
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<CliCommand>,
}

#[derive(Args, Debug, Default)]
pub struct GrantOption {
    /// Use a grant instead of a person's approval
    #[arg(long, value_name = "GRANT")]
    pub grant: Option<String>,
}

#[derive(Subcommand, Debug)]
pub enum CliCommand {
    /// Create your vault
    #[command(override_usage = "akc init")]
    Init,
    /// Open a project for up to 8 hours
    #[command(
        override_usage = "akc approve [PROJECT] [--project <P>] [--for <DURATION>]",
        after_help = "Examples:\n  akc approve web\n  akc approve web --for 30m"
    )]
    Approve(ApproveArgs),
    /// End all approvals now
    #[command(override_usage = "akc lock")]
    Lock,
    /// Show what is open
    #[command(override_usage = "akc status [--json]")]
    Status(StatusArgs),
    /// Save a secret
    #[command(override_usage = "akc set <NAME> [--project <P>] [--replace] [--json]")]
    Set(SetArgs),
    /// Print a secret
    #[command(override_usage = "akc get <NAME> [--project <P>] [--json]")]
    Get(GetArgs),
    /// List secret names
    #[command(override_usage = "akc list [--project <P>] [--json]")]
    List(ListArgs),
    /// Start a program with its secrets
    #[command(
        override_usage = "akc run [--project <P>] -- <COMMAND> [ARGS]...",
        after_help = "Examples:\n  akc run -- npm start\n  akc run --project web -- python app.py"
    )]
    Run(RunArgs),
    /// Move a secret to the trash
    #[command(override_usage = "akc delete <NAME> [--project <P>] [--forever] [--json]")]
    Delete(DeleteArgs),
    /// Go back to an older value, or bring back a deleted secret
    #[command(
        override_usage = "akc undo <NAME> [--to <VERSION>] [--project <P>] [--json]",
        after_help = "Examples:\n  akc undo api_key --to 2\n  akc undo api_key"
    )]
    Undo(UndoArgs),
    /// List older versions of a secret
    #[command(override_usage = "akc history <NAME> [--project <P>] [--json]")]
    History(HistoryArgs),
    /// List deleted secrets
    #[command(override_usage = "akc trash [--project <P>] [--json]")]
    Trash(TrashArgs),
    /// Import a .env file or an akc 6 export
    #[command(
        override_usage = "akc import <FILE> [--project <P>] [--replace] [--dry-run] [--key-file <KEYFILE>] [--json]",
        after_help = "Examples:\n  akc import .env\n  akc import old.akc --key-file recovery.key --project old"
    )]
    Import(ImportArgs),
    /// Let an agent use one project without you
    #[command(
        override_usage = "akc grant <NAME> [--project <P>] [--write] [--expires <DURATION>] [--json]",
        after_help = "Examples:\n  akc grant agent-1 --project web\n  akc grant agent-1 --project web --write --expires 7d"
    )]
    Grant(GrantArgs),
    /// List grants
    #[command(override_usage = "akc grants [--json]")]
    Grants(GrantsArgs),
    /// End a grant
    #[command(override_usage = "akc revoke <NAME> | akc revoke --damaged")]
    Revoke(RevokeArgs),
    /// List or remove folders allowed to use a project
    #[command(override_usage = "akc folders [--json] | akc folders remove [PATH] [--json]")]
    Folders(FoldersArgs),
    /// Show who used which secret, and when
    #[command(override_usage = "akc activity [--project <P>] [--by <WHO>] [--limit <N>] [--json]")]
    Activity(ActivityArgs),
    /// Create a project
    #[command(override_usage = "akc project add <NAME> [--json]")]
    Project(ProjectArgs),
    /// Make backups and choose where they go
    #[command(
        override_usage = "akc backup [--json] | akc backup now [--json] | akc backup --to <FOLDER>|none [--json]",
        after_help = "Examples:\n  akc backup\n  akc backup now\n  akc backup --to /media/usb/akc"
    )]
    Backup(BackupArgs),
    /// Go back to a backup
    #[command(
        override_usage = "akc restore <FILE> [--recovery-code]",
        after_help = "Example:\n  akc restore backups/vault-2027-01-01.akcbak"
    )]
    Restore(RestoreArgs),
    /// Change your password
    #[command(override_usage = "akc password [--stolen]")]
    Password(PasswordArgs),
    /// Use your recovery code when you forgot your password
    #[command(override_usage = "akc recover")]
    Recover,
    /// Install a newer akc, after checking its signature
    #[command(override_usage = "akc update [--check] [--to <VERSION>] [--yes]")]
    Update(UpdateArgs),
    /// Internal background process
    #[command(hide = true, override_usage = "akc daemon")]
    Daemon,
}

#[derive(Args, Debug)]
pub struct ApproveArgs {
    /// Project to open [default: from .akc.toml, or "default"]
    #[arg(long, value_name = "P")]
    pub project: Option<String>,
    /// How long the approval lasts, from 1m to 8h
    #[arg(long = "for", value_name = "DURATION", default_value = "8h")]
    pub for_duration: String,
    /// Project to open [default: from .akc.toml, or "default"]
    #[arg(value_name = "PROJECT")]
    pub project_arg: Option<String>,
}

#[derive(Args, Debug)]
pub struct StatusArgs {
    /// Print one JSON document on stdout
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct SetArgs {
    /// Secret name
    #[arg(value_name = "NAME")]
    pub name: String,
    /// Project that holds the secret [default: from .akc.toml, or "default"]
    #[arg(long, value_name = "P")]
    pub project: Option<String>,
    /// Replace an existing secret and keep the old value for 30 days
    #[arg(long)]
    pub replace: bool,
    /// Print one JSON document on stdout
    #[arg(long)]
    pub json: bool,
    #[command(flatten)]
    pub grant: GrantOption,
}

#[derive(Args, Debug)]
pub struct GetArgs {
    /// Secret name
    #[arg(value_name = "NAME")]
    pub name: String,
    /// Project that holds the secret [default: from .akc.toml, or "default"]
    #[arg(long, value_name = "P")]
    pub project: Option<String>,
    /// Print one JSON document on stdout
    #[arg(long)]
    pub json: bool,
    #[command(flatten)]
    pub grant: GrantOption,
}

#[derive(Args, Debug)]
pub struct ListArgs {
    /// Project to list [default: from .akc.toml, or "default"]
    #[arg(long, value_name = "P")]
    pub project: Option<String>,
    /// Print one JSON document on stdout
    #[arg(long)]
    pub json: bool,
    #[command(flatten)]
    pub grant: GrantOption,
}

#[derive(Args, Debug)]
pub struct RunArgs {
    /// Project to use [default: from .akc.toml, or "default"]
    #[arg(long, value_name = "P")]
    pub project: Option<String>,
    #[command(flatten)]
    pub grant: GrantOption,
}

#[derive(Args, Debug)]
pub struct DeleteArgs {
    /// Secret name
    #[arg(value_name = "NAME")]
    pub name: String,
    /// Project that holds the secret [default: from .akc.toml, or "default"]
    #[arg(long, value_name = "P")]
    pub project: Option<String>,
    /// Delete it permanently instead of moving it to the trash
    #[arg(long)]
    pub forever: bool,
    /// Print one JSON document on stdout
    #[arg(long)]
    pub json: bool,
    #[command(flatten)]
    pub grant: GrantOption,
}

#[derive(Args, Debug)]
pub struct UndoArgs {
    /// Secret name
    #[arg(value_name = "NAME")]
    pub name: String,
    /// Project that holds the secret [default: from .akc.toml, or "default"]
    #[arg(long, value_name = "P")]
    pub project: Option<String>,
    /// Version number to put back [default: the previous version]
    #[arg(long, value_name = "VERSION")]
    pub to: Option<String>,
    /// Print one JSON document on stdout
    #[arg(long)]
    pub json: bool,
    #[command(flatten)]
    pub grant: GrantOption,
}

#[derive(Args, Debug)]
pub struct HistoryArgs {
    /// Secret name
    #[arg(value_name = "NAME")]
    pub name: String,
    /// Project that holds the secret [default: from .akc.toml, or "default"]
    #[arg(long, value_name = "P")]
    pub project: Option<String>,
    /// Print one JSON document on stdout
    #[arg(long)]
    pub json: bool,
    #[command(flatten)]
    pub grant: GrantOption,
}

#[derive(Args, Debug)]
pub struct TrashArgs {
    /// Project to list [default: from .akc.toml, or "default"]
    #[arg(long, value_name = "P")]
    pub project: Option<String>,
    /// Print one JSON document on stdout
    #[arg(long)]
    pub json: bool,
    #[command(flatten)]
    pub grant: GrantOption,
}

#[derive(Args, Debug)]
pub struct ImportArgs {
    /// File to import: a .env file or an akc 6 export
    #[arg(value_name = "FILE")]
    pub file: String,
    /// Project to import into [default: from .akc.toml, or "default"]
    #[arg(long, value_name = "P")]
    pub project: Option<String>,
    /// Replace existing secrets with different values
    #[arg(long)]
    pub replace: bool,
    /// Show what would change without saving
    #[arg(long)]
    pub dry_run: bool,
    /// File containing the recovery key [default: ask on the terminal]
    #[arg(long, value_name = "KEYFILE")]
    pub key_file: Option<String>,
    /// Print one JSON document on stdout
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct GrantArgs {
    /// Grant name: 1-64 characters of a-z, 0-9, - and _
    #[arg(value_name = "NAME")]
    pub name: String,
    /// Project to grant [default: from .akc.toml, or "default"]
    #[arg(long, value_name = "P")]
    pub project: Option<String>,
    /// Allow the grant to change secrets too
    #[arg(long)]
    pub write: bool,
    /// When the grant ends: Nm, Nh, Nd, or never
    #[arg(long, value_name = "DURATION", default_value = "30d")]
    pub expires: String,
    /// Print one JSON document on stdout
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct GrantsArgs {
    /// Print one JSON document on stdout
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct RevokeArgs {
    /// Grant name to revoke
    #[arg(value_name = "NAME")]
    pub name: Option<String>,
    /// Revoke every damaged grant
    #[arg(long)]
    pub damaged: bool,
}

#[derive(Args, Debug)]
pub struct FoldersArgs {
    /// Print one JSON document on stdout
    #[arg(long)]
    pub json: bool,
    #[command(subcommand)]
    pub command: Option<FoldersCommand>,
}

#[derive(Subcommand, Debug)]
pub enum FoldersCommand {
    /// Remove permission for a folder
    #[command(override_usage = "akc folders remove [PATH] [--json]")]
    Remove(FoldersRemoveArgs),
}

#[derive(Args, Debug)]
pub struct FoldersRemoveArgs {
    /// Folder path [default: folder containing the nearest .akc.toml]
    #[arg(value_name = "PATH")]
    pub path: Option<String>,
    /// Print one JSON document on stdout
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct ActivityArgs {
    /// Project to show [default: from .akc.toml, or "default"]
    #[arg(long, value_name = "P")]
    pub project: Option<String>,
    /// Only entries by this grant name, or "you"
    #[arg(long, value_name = "WHO")]
    pub by: Option<String>,
    /// How many entries to show, from 1 to 1000
    #[arg(long, value_name = "N", default_value = "20")]
    pub limit: String,
    /// Print one JSON document on stdout
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct ProjectArgs {
    #[command(subcommand)]
    pub command: ProjectCommand,
}

#[derive(Subcommand, Debug)]
pub enum ProjectCommand {
    /// Create a project and approve it for 8 hours
    #[command(override_usage = "akc project add <NAME> [--json]")]
    Add {
        /// Project name
        #[arg(value_name = "NAME")]
        name: String,
        /// Print one JSON document on stdout
        #[arg(long)]
        json: bool,
    },
}

#[derive(Args, Debug)]
pub struct BackupArgs {
    /// Print one JSON document on stdout
    #[arg(long)]
    pub json: bool,
    /// Folder for backups, or none to clear the chosen folder
    #[arg(long, value_name = "FOLDER")]
    pub to: Option<String>,
    #[command(subcommand)]
    pub action: Option<BackupAction>,
}

#[derive(Subcommand, Debug)]
pub enum BackupAction {
    /// Make a backup now
    #[command(override_usage = "akc backup now [--json]")]
    Now {
        /// Print one JSON document on stdout
        #[arg(long)]
        json: bool,
    },
}

#[derive(Args, Debug)]
pub struct RestoreArgs {
    /// Backup file to restore
    #[arg(value_name = "FILE")]
    pub file: String,
    /// Unlock the backup with the recovery code instead of the password
    #[arg(long)]
    pub recovery_code: bool,
}

#[derive(Args, Debug)]
pub struct UpdateArgs {
    /// Show whether a newer version is available, without installing it
    #[arg(long)]
    pub check: bool,
    /// Install a specific version
    #[arg(long, value_name = "VERSION")]
    pub to: Option<String>,
    /// Skip the confirmation question
    #[arg(long)]
    pub yes: bool,
    /// With --check: print one JSON document on stdout
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct PasswordArgs {
    /// Replace all keys after a password may have leaked
    #[arg(long)]
    pub stolen: bool,
}

pub fn parse_cli(args: &[String]) -> Result<Cli, clap::Error> {
    let matches = styled_command().try_get_matches_from(args)?;
    Cli::from_arg_matches(&matches)
}

pub fn command_names() -> Vec<String> {
    Cli::command()
        .get_subcommands()
        .map(|sub| sub.get_name().to_owned())
        .collect()
}

pub fn visible_command_names() -> Vec<String> {
    Cli::command()
        .get_subcommands()
        .filter(|sub| !sub.is_hide_set())
        .map(|sub| sub.get_name().to_owned())
        .collect()
}

pub fn top_help() -> String {
    const GROUPS: [(&str, &[&str]); 4] = [
        ("Start", &["init", "approve", "lock", "status"]),
        (
            "Secrets",
            &[
                "set", "get", "list", "run", "delete", "undo", "history", "trash", "import",
            ],
        ),
        (
            "Agents and folders",
            &[
                "grant", "grants", "revoke", "folders", "activity", "project",
            ],
        ),
        (
            "Safety",
            &["backup", "restore", "password", "recover", "update"],
        ),
    ];
    let command = Cli::command();
    let mut out = String::from(
        "akc keeps your secrets behind one password, for you and your AI agents.\n\nUsage: akc <COMMAND>\n\n",
    );
    for (heading, names) in GROUPS {
        out.push_str(heading);
        out.push('\n');
        for name in names {
            let about = command
                .find_subcommand(name)
                .and_then(|sub| sub.get_about())
                .map(|about| about.to_string())
                .unwrap_or_default();
            out.push_str(&format!("  {name:<10} {about}\n"));
        }
        out.push('\n');
    }
    out.push_str(
        "Run 'akc <COMMAND> --help' for details.\nUsing an akc 6 server? See 'akc help akc6'.\nExit codes: 0 done, 1 failed, 2 wrong use, 3 needs the person, 130 cancelled.\nRun 'akc help exit-codes' for details.\n",
    );
    out
}

pub fn exit_codes_text() -> &'static str {
    "Exit codes:\n  0    done\n  1    failed\n  2    wrong use\n  3    needs the person (not approved, folder not allowed, grant refused)\n  130  cancelled\n\nrun passes on the program's own exit code.\n"
}

/// Builds the command tree with colours disabled on every level.
pub fn styled_command() -> clap::Command {
    disable_colors(Cli::command())
}

fn disable_colors(command: clap::Command) -> clap::Command {
    let names: Vec<String> = command
        .get_subcommands()
        .map(|sub| sub.get_name().to_owned())
        .collect();
    let mut command = command.color(ColorChoice::Never);
    for name in names {
        command = command.mut_subcommand(name, disable_colors);
    }
    command
}

pub fn usage_line(command: Option<&str>) -> String {
    let mut root = styled_command();
    let target = match command {
        None => Some(&mut root),
        Some(name) => {
            let mut parts = name.split(' ');
            let first = parts.next().unwrap_or(name);
            let mut current = root.find_subcommand_mut(first);
            for part in parts {
                current = current.and_then(|sub| sub.find_subcommand_mut(part));
            }
            current
        }
    };
    match target {
        Some(command) => command.render_usage().to_string(),
        None => "Usage: akc <COMMAND>".to_owned(),
    }
}
