//! Where the client finds the server, token, and optional CA certificate.

use std::collections::HashSet;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, Result, bail, ensure};
use zeroize::Zeroizing;

static QUIET_WARNINGS: AtomicBool = AtomicBool::new(false);

/// Suppress human-readable warnings on stderr so `--json` stderr stays clean.
pub fn set_quiet_warnings(quiet: bool) {
    QUIET_WARNINGS.store(quiet, Ordering::Relaxed);
}

pub(crate) fn warnings_quiet() -> bool {
    QUIET_WARNINGS.load(Ordering::Relaxed)
}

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
    /// Load the client config. When `quiet` is true (for `--json`), suppress
    /// human-readable permission warnings so stderr stays valid JSON.
    pub fn load(quiet: bool) -> Result<Self> {
        match config_path() {
            Some(path) => Self::load_from_inner(&path, quiet),
            None => Ok(Config::default()),
        }
    }

    #[cfg(test)]
    pub fn load_from(path: &Path) -> Result<Self> {
        Self::load_from_inner(path, false)
    }

    fn load_from_inner(path: &Path, quiet: bool) -> Result<Self> {
        let _ = quiet;
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Config::default());
            }
            Err(err) => {
                return Err(err).with_context(|| format!("cannot read {}", path.display()));
            }
        };
        #[cfg(unix)]
        if !quiet {
            warn_if_others_can_read(path, "config");
        }

        let mut config = Config::default();
        let mut seen = HashSet::new();
        for (index, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let at = || format!("{}:{}", path.display(), index + 1);
            let (key, value) = line
                .split_once('=')
                .with_context(|| format!("{}: expected `key = value`", at()))?;
            if value.contains(" #") || value.contains("\t#") {
                bail!(
                    "{}: inline comments are not supported; put comments on their own line",
                    at()
                );
            }
            let value = value.trim().trim_matches('"');
            let key = key.trim();
            if matches!(key, "server_url" | "token" | "ca_cert") && !seen.insert(key) {
                bail!("{}: duplicate setting `{key}`", at());
            }
            match key {
                "server_url" => config.server_url = Some(value.to_string()),
                "token" => config.token = Some(value.to_string()),
                "ca_cert" => config.ca_cert = Some(expand(value)),
                "keychain" | "key_file" | "sync_url" => bail!(
                    "{}: `{key}` is from the old local akc; use `server_url`, `token` and optionally `ca_cert` instead",
                    at()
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
        let hint = config_path_hint();
        let server_url = server
            .map(str::to_string)
            .or_else(|| self.server_url.clone())
            .with_context(|| {
                format!(
                    "no server configured: set `server_url` and `token` in {hint} (or AKC_CONFIG_DIR), or pass --server and --token"
                )
            })?;
        let token = token
            .map(str::to_string)
            .or_else(|| self.token.clone())
            .with_context(|| {
                format!(
                    "no token configured: set `token` in {hint} (or AKC_CONFIG_DIR), or pass --token"
                )
            })?;
        let server_url = validate_server_url(&server_url)?;
        ensure!(!token.is_empty(), "token must not be empty");
        let ca_cert = ca_cert
            .map(Path::to_path_buf)
            .or_else(|| self.ca_cert.clone());
        if let Some(path) = ca_cert.as_deref() {
            ensure!(
                path.is_file(),
                "CA certificate not found: {}",
                path.display()
            );
        }
        Ok(Endpoint {
            server_url,
            token,
            ca_cert,
        })
    }
}

pub fn validate_server_url(raw: &str) -> Result<String> {
    let raw = raw.trim();
    ensure!(!raw.is_empty(), "server_url must not be empty");
    let parsed = reqwest::Url::parse(raw)
        .with_context(|| format!("invalid server_url `{raw}`: expected https://host:port"))?;
    match parsed.scheme() {
        "https" => {}
        "http" => {
            let host = parsed
                .host_str()
                .context("invalid server_url: missing host")?;
            let bare_host = host.trim_matches(['[', ']']);
            let is_loopback = bare_host.eq_ignore_ascii_case("localhost")
                || IpAddr::from_str(bare_host)
                    .map(|ip| ip.is_loopback())
                    .unwrap_or(false);
            ensure!(
                is_loopback,
                "refusing plaintext HTTP to non-loopback server `{raw}`; use https://"
            );
        }
        scheme => bail!("invalid server_url `{raw}`: unsupported scheme `{scheme}` (use https://)"),
    }
    Ok(raw.trim_end_matches('/').to_string())
}

fn config_path_hint() -> String {
    if std::env::var_os("AKC_CONFIG_DIR").is_some() {
        return config_dir()
            .map(|dir| dir.join("config").display().to_string())
            .unwrap_or_else(|| "config".to_string());
    }
    if cfg!(windows) {
        "%APPDATA%\\akc\\config".to_string()
    } else {
        "~/.config/akc/config".to_string()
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

/// Read a key file. Only its trailing newline is stripped; spaces are legitimate
/// key material and must survive.
pub fn read_key_file(path: &Path) -> Result<Zeroizing<String>> {
    let raw = match std::fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(err) if err.kind() == std::io::ErrorKind::InvalidData => bail!(
            "key file {} is not UTF-8 text; use a text key such as `openssl rand -hex 32 > {}` (64 hex characters)",
            path.display(),
            path.display()
        ),
        Err(err) => {
            return Err(err).with_context(|| format!("cannot read key file {}", path.display()));
        }
    };
    #[cfg(unix)]
    warn_if_others_can_read(path, "key file");
    let key = raw.strip_suffix('\n').unwrap_or(&raw);
    let key = key.strip_suffix('\r').unwrap_or(key);
    ensure!(!key.is_empty(), "key file {} is empty", path.display());
    if !warnings_quiet() && key.len() < 16 {
        eprintln!(
            "warning: key file {} is short ({} characters); use a text key of at least 32 random bytes (e.g. `openssl rand -hex 32`)",
            path.display(),
            key.len()
        );
    }
    Ok(Zeroizing::new(key.to_string()))
}

pub fn warn_short_token(token: &str, source: &str) {
    if !warnings_quiet() && token.len() < 32 {
        eprintln!(
            "warning: bearer token from {source} is short ({} characters); use at least 32 random bytes (e.g. `openssl rand -hex 32`)",
            token.len()
        );
    }
}

/// Warn when a credential/config file is readable by other local users.
#[cfg(unix)]
pub(crate) fn warn_if_others_can_read(path: &Path, label: &str) {
    use std::os::unix::fs::PermissionsExt;
    if warnings_quiet() {
        return;
    }
    if let Ok(metadata) = std::fs::metadata(path) {
        let mode = metadata.permissions().mode();
        if mode & 0o077 != 0 {
            eprintln!(
                "warning: {label} {} is readable by other users (mode {:03o}); run `chmod 600 {}`",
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
    fn inline_comments_are_rejected_with_a_clear_message() {
        let path = write_config("server_url = http://127.0.0.1:8787 # inline\n");
        let err = Config::load_from(&path).unwrap_err().to_string();
        assert!(err.contains("inline comments are not supported"), "{err}");
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn duplicate_settings_are_rejected_with_a_line_number() {
        let path = write_config("token = one\ntoken = two\n");
        let err = Config::load_from(&path).unwrap_err().to_string();
        assert!(err.contains("duplicate setting `token`"), "{err}");
        assert!(err.contains(":2"), "{err}");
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
    fn plain_http_is_only_allowed_on_loopback() {
        assert_eq!(
            validate_server_url("http://127.0.0.1:8787").unwrap(),
            "http://127.0.0.1:8787"
        );
        assert_eq!(
            validate_server_url("http://localhost:8787/").unwrap(),
            "http://localhost:8787"
        );
        assert_eq!(
            validate_server_url("http://[::1]:8787").unwrap(),
            "http://[::1]:8787"
        );
        let err = validate_server_url("http://192.168.0.250:8787")
            .unwrap_err()
            .to_string();
        assert!(err.contains("refusing plaintext HTTP"), "{err}");
        let err = validate_server_url("not-a-url").unwrap_err().to_string();
        assert!(err.contains("invalid server_url"), "{err}");
        let err = validate_server_url("ftp://host").unwrap_err().to_string();
        assert!(err.contains("unsupported scheme"), "{err}");
    }

    #[test]
    fn endpoint_rejects_missing_ca_file() {
        let config = Config::default();
        let err = config
            .endpoint(
                Some("https://host:8787"),
                Some("t"),
                Some(Path::new("/nonexistent/ca.pem")),
            )
            .unwrap_err()
            .to_string();
        assert!(err.contains("CA certificate not found"), "{err}");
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

    #[test]
    fn a_binary_key_file_explains_the_expected_text_format() {
        let dir = unique_dir("key-binary");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("key");
        std::fs::write(&path, [0xffu8, 0xfe, 0x80]).unwrap();
        let err = read_key_file(&path).unwrap_err().to_string();
        assert!(err.contains("not UTF-8 text"), "{err}");
        assert!(err.contains("openssl rand -hex 32"), "{err}");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
