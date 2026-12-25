//! Where the client finds the server, token, and optional CA certificate.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use zeroize::Zeroizing;

#[derive(Debug, Default, PartialEq, Eq, Clone)]
pub struct Config {
    pub server_url: Option<String>,
    pub token: Option<String>,
    pub ca_cert: Option<PathBuf>,
}

/// Resolved client connection settings.
#[derive(Debug, Clone)]
pub struct Endpoint {
    pub server_url: String,
    pub token: String,
    pub ca_cert: Option<PathBuf>,
}

impl Config {
    pub fn load() -> Result<Self> {
        match config_path() {
            Some(path) => Self::load_from(&path),
            None => Ok(Config::default()),
        }
    }

    pub fn load_from(path: &Path) -> Result<Self> {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Config::default());
            }
            Err(err) => {
                return Err(err).with_context(|| format!("cannot read {}", path.display()));
            }
        };

        let mut config = Config::default();
        for (index, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let at = || format!("{}:{}", path.display(), index + 1);
            let (key, value) = line
                .split_once('=')
                .with_context(|| format!("{}: expected `key = value`", at()))?;
            let value = value.trim().trim_matches('"');
            match key.trim() {
                "server_url" => config.server_url = Some(value.to_string()),
                "token" => config.token = Some(value.to_string()),
                "ca_cert" => config.ca_cert = Some(expand(value)),
                "keychain" | "key_file" | "sync_url" => bail!(
                    "{}: `{}` is from the old local akc; use `server_url`, `token` and optionally `ca_cert` instead",
                    at(),
                    key.trim()
                ),
                other => bail!("{}: unknown setting `{other}`", at()),
            }
        }
        Ok(config)
    }

    /// Apply CLI/env overrides and require the settings needed to talk to a server.
    pub fn endpoint(
        &self,
        server: Option<&str>,
        token: Option<&str>,
        ca_cert: Option<&Path>,
    ) -> Result<Endpoint> {
        let server_url = server
            .map(str::to_string)
            .or_else(|| self.server_url.clone())
            .context(
                "no server configured: set `server_url` and `token` in ~/.config/akc/config, or pass --server and --token (see `akc --help`)",
            )?;
        let token = token
            .map(str::to_string)
            .or_else(|| self.token.clone())
            .context("no token configured: set `token` in ~/.config/akc/config, or pass --token")?;
        ensure!(
            !server_url.trim().is_empty(),
            "server_url must not be empty"
        );
        ensure!(!token.is_empty(), "token must not be empty");
        let server_url = server_url.trim_end_matches('/').to_string();
        let ca_cert = ca_cert
            .map(Path::to_path_buf)
            .or_else(|| self.ca_cert.clone());
        Ok(Endpoint {
            server_url,
            token,
            ca_cert,
        })
    }
}

/// `~/.config/akc`, or the platform equivalent.
///
/// `AKC_CONFIG_DIR` overrides everything, which is what keeps the tests off the
/// developer's real config.
pub fn config_dir() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("AKC_CONFIG_DIR") {
        return Some(PathBuf::from(dir));
    }
    if let Some(dir) = std::env::var_os("XDG_CONFIG_HOME") {
        return Some(PathBuf::from(dir).join("akc"));
    }
    if cfg!(windows)
        && let Some(dir) = std::env::var_os("APPDATA")
    {
        return Some(PathBuf::from(dir).join("akc"));
    }
    home_dir().map(|home| home.join(".config").join("akc"))
}

pub fn config_path() -> Option<PathBuf> {
    config_dir().map(|dir| dir.join("config"))
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

/// Expand a leading `~`, so a config file can be written without absolute paths.
fn expand(value: &str) -> PathBuf {
    let rest = value
        .strip_prefix("~/")
        .or_else(|| value.strip_prefix("~\\"));
    match (rest, home_dir()) {
        (Some(rest), Some(home)) => home.join(rest),
        _ => PathBuf::from(value),
    }
}

/// Read the master key from a file.
///
/// Only the trailing newline is stripped. Spaces are legitimate key material
/// and must survive, so a key written by `printf` behaves identically to one
/// written by `echo`.
pub fn read_key_file(path: &Path) -> Result<Zeroizing<String>> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("cannot read key file {}", path.display()))?;
    #[cfg(unix)]
    warn_if_others_can_read(path);
    let key = raw.strip_suffix('\n').unwrap_or(&raw);
    let key = key.strip_suffix('\r').unwrap_or(key);
    ensure!(!key.is_empty(), "key file {} is empty", path.display());
    Ok(Zeroizing::new(key.to_string()))
}

/// The master key is the whole security boundary, so a mode that lets other
/// local users read it is worth saying out loud.
#[cfg(unix)]
fn warn_if_others_can_read(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(metadata) = std::fs::metadata(path) {
        let mode = metadata.permissions().mode();
        if mode & 0o077 != 0 {
            eprintln!(
                "warning: key file {} is readable by other users (mode {:03o}); run `chmod 600 {}`",
                path.display(),
                mode & 0o777,
                path.display()
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique_dir(prefix: &str) -> PathBuf {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        std::env::temp_dir().join(format!(
            "akc-{prefix}-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ))
    }

    fn write_config(contents: &str) -> PathBuf {
        let dir = unique_dir("config");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config");
        std::fs::write(&path, contents).unwrap();
        path
    }

    #[test]
    fn reads_server_settings() {
        let path = write_config(
            "server_url = https://192.168.0.250:8787\ntoken = abc123\nca_cert = /certs/ca.pem\n",
        );
        let config = Config::load_from(&path).unwrap();
        assert_eq!(
            config.server_url.as_deref(),
            Some("https://192.168.0.250:8787")
        );
        assert_eq!(config.token.as_deref(), Some("abc123"));
        assert_eq!(config.ca_cert, Some(PathBuf::from("/certs/ca.pem")));
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn ignores_comments_blanks_and_quotes() {
        let path = write_config(
            "# a comment\n\n  server_url = \"https://host:8787\"  \n\n# another\ntoken = \"abc\"\n",
        );
        let config = Config::load_from(&path).unwrap();
        assert_eq!(config.server_url.as_deref(), Some("https://host:8787"));
        assert_eq!(config.token.as_deref(), Some("abc"));
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn old_local_settings_explain_the_migration() {
        for key in ["keychain = /v", "key_file = /k", "sync_url = https://old"] {
            let path = write_config(&format!("{key}\n"));
            let err = Config::load_from(&path).unwrap_err().to_string();
            assert!(err.contains("server_url"), "{err}");
            assert!(err.contains("old local akc"), "{err}");
            std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
        }
    }

    #[test]
    fn a_missing_file_is_not_an_error() {
        let config = Config::load_from(Path::new("/nonexistent/akc/config")).unwrap();
        assert_eq!(config, Config::default());
    }

    #[test]
    fn unknown_settings_are_rejected_with_a_location() {
        let path = write_config("server_url = https://host:8787\nservr_url = typo\n");
        let err = Config::load_from(&path).unwrap_err().to_string();
        assert!(err.contains("unknown setting"), "{err}");
        assert!(err.contains("servr_url"), "{err}");
        assert!(err.contains(":2"), "should name the line: {err}");
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn a_line_without_an_equals_is_rejected() {
        let path = write_config("server_url https://host\n");
        let err = Config::load_from(&path).unwrap_err().to_string();
        assert!(err.contains("key = value"), "{err}");
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn expands_a_leading_tilde_for_the_ca_cert() {
        let Some(home) = home_dir() else {
            return;
        };
        let path = write_config("ca_cert = ~/ca.pem\n");
        let config = Config::load_from(&path).unwrap();
        assert_eq!(config.ca_cert, Some(home.join("ca.pem")));
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn endpoint_requires_server_and_token() {
        let config = Config::default();
        assert!(config.endpoint(None, None, None).is_err());
        let ep = config
            .endpoint(Some("https://host:8787/"), Some("t"), None)
            .unwrap();
        assert_eq!(ep.server_url, "https://host:8787");
    }

    #[test]
    fn key_file_strips_only_the_trailing_newline() {
        let dir = unique_dir("key");
        std::fs::create_dir_all(&dir).unwrap();

        for (name, contents, expected) in [
            ("echo", "secret\n", "secret"),
            ("printf", "secret", "secret"),
            ("crlf", "secret\r\n", "secret"),
            ("spaces", "  secret  \n", "  secret  "),
        ] {
            let path = dir.join(name);
            std::fs::write(&path, contents).unwrap();
            assert_eq!(read_key_file(&path).unwrap().as_str(), expected, "{name}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_empty_key_file_is_rejected() {
        let dir = unique_dir("key-empty");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("key");
        std::fs::write(&path, "\n").unwrap();
        assert!(read_key_file(&path).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
