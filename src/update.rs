use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use minisign_verify::{PublicKey, Signature};
use reqwest::blocking::Client;
use reqwest::redirect::Policy;
use semver::Version;
use sha2::{Digest, Sha256};

use crate::release_keys;

const GITHUB_OWNER: &str = "ataidecarlos";
const GITHUB_REPO: &str = "akc";
const RELEASES_PAGE: &str = "https://github.com/ataidecarlos/akc/releases";

/// A stalled or hostile server must not hang the process or exhaust memory.
const HTTP_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_DOWNLOAD: u64 = 64 * 1024 * 1024;
const MAX_REDIRECTS: usize = 10;

/// Settings for one update run. Production uses fixed GitHub addresses and the
/// built-in keys; tests pass a local server, a test key and a temporary file.
#[derive(Clone, Debug)]
pub struct UpdateSettings {
    pub public_keys: Vec<String>,
    pub api_base: String,
    pub download_base: String,
    pub allow_http: bool,
    pub allowed_redirect_hosts: Vec<String>,
    pub asset_name: Option<String>,
    pub exe_path: Option<PathBuf>,
    pub state_dir: Option<PathBuf>,
    pub current_version: Option<String>,
}

impl UpdateSettings {
    pub fn production() -> Self {
        Self {
            public_keys: release_keys::PUBLIC_KEYS
                .iter()
                .map(|key| (*key).to_owned())
                .collect(),
            api_base: format!("https://api.github.com/repos/{GITHUB_OWNER}/{GITHUB_REPO}"),
            download_base: format!(
                "https://github.com/{GITHUB_OWNER}/{GITHUB_REPO}/releases/download"
            ),
            allow_http: false,
            allowed_redirect_hosts: vec!["github.com".into(), "*.githubusercontent.com".into()],
            asset_name: None,
            exe_path: None,
            state_dir: None,
            current_version: None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct InstallOptions {
    pub to: Option<String>,
    pub force: bool,
    pub yes: bool,
    pub legacy: bool,
}

#[derive(Clone, Debug)]
pub struct CheckOutcome {
    pub current: Version,
    pub latest: Version,
    pub update_available: bool,
}

#[derive(Clone, Debug)]
pub enum InstallOutcome {
    UpToDate {
        current: Version,
        latest: Version,
    },
    Cancelled,
    Installed {
        version: Version,
        daemon_running: bool,
    },
}

#[derive(Clone, Debug)]
struct ReleaseInfo {
    version: Version,
    asset_name: String,
    download_url: String,
    checksums_url: String,
    signature_url: String,
}

#[derive(Debug)]
struct FetchError {
    message: String,
    not_found: bool,
}

impl std::fmt::Display for FetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for FetchError {}

impl From<FetchError> for String {
    fn from(error: FetchError) -> String {
        error.message
    }
}

pub fn check(settings: &UpdateSettings, to: Option<&str>) -> Result<CheckOutcome, String> {
    let current = current_version(settings)?;
    let client = make_client().map_err(|e| format!("{e:#}"))?;
    let asset_name = resolved_asset_name(settings)?;
    let release = resolve_release(settings, &client, to, &asset_name)?;
    let update_available = release.version > current;
    Ok(CheckOutcome {
        current,
        latest: release.version,
        update_available,
    })
}

pub fn install(
    settings: &UpdateSettings,
    options: &InstallOptions,
) -> Result<InstallOutcome, String> {
    if settings.public_keys.is_empty() {
        return Err(format!(
            "This build cannot check signatures, so it will not install an update. Download a release from {RELEASES_PAGE}."
        ));
    }
    let current = current_version(settings)?;
    println!("Current version: {}", current);
    let asset_name = resolved_asset_name(settings)?;

    let client = make_client().map_err(|e| format!("{e:#}"))?;
    let exe_path = resolved_exe_path(settings)?;
    check_folder_writable(&exe_path)?;

    let release = resolve_release(settings, &client, options.to.as_deref(), &asset_name)?;
    match options.to.as_deref() {
        Some(_) => println!("Target version: {}", release.version),
        None => println!("Latest version: {}", release.version),
    }

    if options.to.is_none()
        && (release.version < current || (!options.force && release.version == current))
    {
        println!("Already up to date.");
        return Ok(InstallOutcome::UpToDate {
            current,
            latest: release.version,
        });
    }

    if !options.yes {
        let action = if current < release.version {
            "Upgrade"
        } else {
            "Downgrade"
        };
        print!(
            "\n{} from {} to {}? [y/N] ",
            action, current, release.version
        );
        std::io::stdout().flush().map_err(|e| e.to_string())?;
        let mut input = String::new();
        std::io::stdin()
            .read_line(&mut input)
            .map_err(|e| e.to_string())?;
        if !input.trim().eq_ignore_ascii_case("y") {
            println!("Cancelled.");
            return Ok(InstallOutcome::Cancelled);
        }
    }

    println!("Downloading {}...", release.asset_name);
    let checksums = fetch_bytes(settings, &client, &release.checksums_url)
        .map_err(|error| format!("failed to download checksums.txt: {error}"))?;
    let signature = fetch_bytes(settings, &client, &release.signature_url).map_err(|error| {
        if error.not_found {
            verification_error("the signature file checksums.txt.minisig is missing")
        } else {
            format!("failed to download checksums.txt.minisig: {error}")
        }
    })?;
    let binary = fetch_bytes(settings, &client, &release.download_url)
        .map_err(|error| format!("failed to download {}: {error}", release.asset_name))?;

    println!("Verifying checksum...");
    verify_signature(settings, &checksums, &signature, &release.version)?;
    verify_checksum(&binary, &checksums, &release.asset_name)?;

    println!("Installing...");
    install_bytes(settings, &exe_path, &binary)?;

    let daemon_running = settings
        .state_dir
        .clone()
        .or_else(|| crate::state::state_dir().ok())
        .is_some_and(|dir| crate::client::daemon_running(&dir));
    Ok(InstallOutcome::Installed {
        version: release.version,
        daemon_running,
    })
}

/// The old `akc --update` entry point: same checks, old wording.
pub fn run_legacy(force: bool, yes: bool, version: Option<&str>) -> Result<()> {
    let settings = UpdateSettings::production();
    let options = InstallOptions {
        to: version.map(str::to_owned),
        force,
        yes,
        legacy: true,
    };
    match install(&settings, &options) {
        Ok(outcome) => {
            print_outcome(&outcome, true);
            Ok(())
        }
        Err(message) => bail!(message),
    }
}

pub fn print_outcome(outcome: &InstallOutcome, legacy: bool) {
    match outcome {
        InstallOutcome::Installed {
            version,
            daemon_running,
        } => {
            if legacy {
                println!("Successfully upgraded to {}", version);
            } else {
                println!("akc {} is installed.", version);
            }
            if *daemon_running {
                println!(
                    "akc was updated to {}, but the background process still runs the old version.",
                    version
                );
                println!("Run: akc lock");
                println!("This ends open approvals. Then run your command again.");
            }
        }
        InstallOutcome::UpToDate { .. } | InstallOutcome::Cancelled => {}
    }
}

fn current_version(settings: &UpdateSettings) -> Result<Version, String> {
    let text = settings
        .current_version
        .as_deref()
        .unwrap_or(env!("CARGO_PKG_VERSION"));
    Version::parse(text).map_err(|e| format!("invalid current version: {e}"))
}

fn resolved_asset_name(settings: &UpdateSettings) -> Result<String, String> {
    match &settings.asset_name {
        Some(name) => Ok(name.clone()),
        None => get_platform_binary_name().map_err(|e| format!("{e:#}")),
    }
}

fn resolved_exe_path(settings: &UpdateSettings) -> Result<PathBuf, String> {
    match &settings.exe_path {
        Some(path) => Ok(path.clone()),
        None => std::env::current_exe().map_err(|e| format!("cannot find the akc program: {e}")),
    }
}

fn check_folder_writable(exe_path: &Path) -> Result<(), String> {
    let folder = exe_path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let probe = folder.join(format!(".akc-write-test-{}-{nanos}", std::process::id()));
    match OpenOptions::new().write(true).create_new(true).open(&probe) {
        Ok(file) => {
            drop(file);
            let _ = fs::remove_file(&probe);
            Ok(())
        }
        Err(error) => Err(format!(
            "the folder {} is not writable: {}",
            folder.display(),
            crate::text::clean_os_error(&error.to_string())
        )),
    }
}

fn make_client() -> Result<Client> {
    Client::builder()
        .user_agent(format!("akc/{}", env!("CARGO_PKG_VERSION")))
        .timeout(HTTP_TIMEOUT)
        .redirect(Policy::none())
        .build()
        .context("failed to build HTTP client")
}

fn resolve_release(
    settings: &UpdateSettings,
    client: &Client,
    requested: Option<&str>,
    asset_name: &str,
) -> Result<ReleaseInfo, String> {
    let api_base = settings.api_base.trim_end_matches('/');
    let url = match requested {
        Some(version) => {
            let version = version.strip_prefix('v').unwrap_or(version);
            let parsed = Version::parse(version).map_err(|e| format!("invalid version: {e}"))?;
            format!("{api_base}/releases/tags/v{parsed}")
        }
        None => format!("{api_base}/releases/latest"),
    };
    let bytes = fetch_bytes(settings, client, &url).map_err(|error| {
        if error.not_found {
            match requested {
                Some(version) => format!(
                    "release v{} not found",
                    version.strip_prefix('v').unwrap_or(version)
                ),
                None => "no releases found".to_owned(),
            }
        } else {
            format!("failed to connect to GitHub: {error}")
        }
    })?;
    let response: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|e| format!("failed to parse GitHub response: {e}"))?;
    let release = parse_release(&response, asset_name, &settings.download_base)?;
    if let Some(requested) = requested {
        let requested = requested.strip_prefix('v').unwrap_or(requested);
        let wanted = Version::parse(requested).map_err(|e| format!("invalid version: {e}"))?;
        if release.version != wanted {
            return Err(format!(
                "GitHub answered with version {} instead of the requested {}",
                release.version, wanted
            ));
        }
    }
    Ok(release)
}

fn parse_release(
    response: &serde_json::Value,
    asset_name: &str,
    download_base: &str,
) -> Result<ReleaseInfo, String> {
    let tag_name = response["tag_name"]
        .as_str()
        .ok_or_else(|| "missing tag_name in release".to_owned())?;
    let version_str = tag_name.strip_prefix('v').unwrap_or(tag_name);
    let version = Version::parse(version_str)
        .map_err(|e| format!("invalid version in tag {tag_name}: {e}"))?;
    let base = format!("{}/{tag_name}", download_base.trim_end_matches('/'));
    Ok(ReleaseInfo {
        version,
        asset_name: asset_name.to_owned(),
        download_url: format!("{base}/{asset_name}"),
        checksums_url: format!("{base}/checksums.txt"),
        signature_url: format!("{base}/checksums.txt.minisig"),
    })
}

/// Release asset name for the running platform.
fn get_platform_binary_name() -> Result<String> {
    asset_name_for(std::env::consts::OS, std::env::consts::ARCH)
}

/// Asset names are architecture-explicit. A single generic `akc.exe` cannot
/// serve both Windows architectures.
fn asset_name_for(os: &str, arch: &str) -> Result<String> {
    let asset = match (os, arch) {
        ("windows", "x86_64") => "akc-windows-x86_64.exe",
        ("windows", "aarch64") => "akc-windows-aarch64.exe",
        ("linux", "x86_64") => "akc-linux-x86_64",
        ("linux", "aarch64") => "akc-linux-aarch64",
        ("macos", "aarch64") => "akc-macos-aarch64",
        (os, arch) => {
            bail!("akc does not publish a binary for this platform (OS: {os}, arch: {arch})")
        }
    };
    Ok(asset.to_string())
}

fn valid_initial_url(settings: &UpdateSettings, url: &str) -> Result<reqwest::Url, String> {
    let parsed = reqwest::Url::parse(url).map_err(|e| format!("invalid address {url}: {e}"))?;
    match parsed.scheme() {
        "https" => {}
        "http" if settings.allow_http => {}
        _ => {
            return Err(format!(
                "refusing to download over a non-https address: {}",
                parsed
            ));
        }
    }
    Ok(parsed)
}

fn host_matches(host: &str, pattern: &str) -> bool {
    if let Some(suffix) = pattern.strip_prefix("*.") {
        host.ends_with(&format!(".{suffix}"))
    } else {
        host == pattern
    }
}

fn valid_redirect(settings: &UpdateSettings, url: &reqwest::Url) -> Result<(), String> {
    match url.scheme() {
        "https" => {}
        "http" if settings.allow_http => {}
        _ => return Err(format!("refusing a redirect to a non-https address: {url}")),
    }
    let host = url
        .host_str()
        .ok_or_else(|| "redirect has no host".to_owned())?;
    if settings
        .allowed_redirect_hosts
        .iter()
        .any(|pattern| host_matches(host, pattern))
    {
        Ok(())
    } else {
        Err(format!("refusing a redirect to another host: {host}"))
    }
}

fn fetch_bytes(
    settings: &UpdateSettings,
    client: &Client,
    url: &str,
) -> Result<Vec<u8>, FetchError> {
    let mut current = valid_initial_url(settings, url).map_err(|message| FetchError {
        message,
        not_found: false,
    })?;
    let mut redirects = 0usize;
    loop {
        let response = client
            .get(current.clone())
            .send()
            .map_err(|error| FetchError {
                message: format!("failed to connect: {error}"),
                not_found: false,
            })?;
        let status = response.status();
        if status.is_redirection() {
            if redirects >= MAX_REDIRECTS {
                return Err(FetchError {
                    message: "too many redirects".into(),
                    not_found: false,
                });
            }
            let location = response
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|value| value.to_str().ok())
                .ok_or_else(|| FetchError {
                    message: "redirect without a Location header".into(),
                    not_found: false,
                })?;
            let next = current.join(location).map_err(|e| FetchError {
                message: format!("invalid redirect: {e}"),
                not_found: false,
            })?;
            valid_redirect(settings, &next).map_err(|message| FetchError {
                message,
                not_found: false,
            })?;
            current = next;
            redirects += 1;
            continue;
        }
        if status == reqwest::StatusCode::NOT_FOUND {
            return Err(FetchError {
                message: "not found".into(),
                not_found: true,
            });
        }
        if !status.is_success() {
            return Err(FetchError {
                message: format!("server answered {status}"),
                not_found: false,
            });
        }
        if let Some(length) = response.content_length()
            && length > MAX_DOWNLOAD
        {
            return Err(FetchError {
                message: format!(
                    "download is larger than the {} MiB limit",
                    MAX_DOWNLOAD / 1024 / 1024
                ),
                not_found: false,
            });
        }
        let bytes = read_capped(response, MAX_DOWNLOAD).map_err(|message| FetchError {
            message,
            not_found: false,
        })?;
        return Ok(bytes);
    }
}

/// Read at most `cap` bytes, failing instead of truncating an oversize body.
fn read_capped(reader: impl Read, cap: u64) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    reader
        .take(cap + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("download failed: {e}"))?;
    if bytes.len() as u64 > cap {
        return Err(format!(
            "download is larger than the {} MiB limit",
            cap / 1024 / 1024
        ));
    }
    Ok(bytes)
}

fn verification_error(reason: &str) -> String {
    format!("verification failed: {reason}. Do not install this file by hand.")
}

fn verify_signature(
    settings: &UpdateSettings,
    checksums: &[u8],
    signature_bytes: &[u8],
    version: &Version,
) -> Result<(), String> {
    let signature_text = std::str::from_utf8(signature_bytes)
        .map_err(|_| verification_error("the signature file is not valid UTF-8"))?;
    let signature = Signature::decode(signature_text)
        .map_err(|_| verification_error("the signature file is not a valid minisign signature"))?;

    let mut verified = false;
    let mut last_error: Option<minisign_verify::Error> = None;
    for key in &settings.public_keys {
        let public_key = match PublicKey::from_base64(key.trim()) {
            Ok(key) => key,
            Err(_) => continue,
        };
        match public_key.verify(checksums, &signature, false) {
            Ok(()) => {
                verified = true;
                break;
            }
            Err(error) => last_error = Some(error),
        }
    }
    if !verified {
        let reason = match last_error {
            Some(minisign_verify::Error::UnexpectedKeyId) => {
                "the signature was made by another key"
            }
            Some(minisign_verify::Error::UnexpectedAlgorithm) => {
                "the signature uses the legacy form or another algorithm"
            }
            Some(minisign_verify::Error::InvalidSignature) => {
                "the signature does not match checksums.txt"
            }
            _ => "the signature is missing or not valid",
        };
        return Err(verification_error(reason));
    }

    let expected = format!("akc v{version}");
    if signature.trusted_comment() != expected {
        return Err(verification_error(&format!(
            "the signed comment is not \"{expected}\""
        )));
    }
    Ok(())
}

fn verify_checksum(
    binary_data: &[u8],
    checksum_data: &[u8],
    binary_name: &str,
) -> Result<(), String> {
    let checksums_str = String::from_utf8_lossy(checksum_data);
    let mut expected_hash = None;
    for line in checksums_str.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() == 2 && parts[1] == binary_name {
            expected_hash = Some(parts[0]);
            break;
        }
    }
    let expected_hash = expected_hash.ok_or_else(|| {
        verification_error(&format!("{binary_name} is not listed in checksums.txt"))
    })?;
    let mut hasher = Sha256::new();
    hasher.update(binary_data);
    let actual_hash = hex::encode(hasher.finalize());
    if !actual_hash.eq_ignore_ascii_case(expected_hash) {
        return Err(verification_error(&format!(
            "the checksum of {binary_name} does not match checksums.txt"
        )));
    }
    Ok(())
}

/// A path next to `exe`: `akc.exe` with `.new.exe` gives `akc.new.exe`.
fn sibling(exe: &Path, suffix: &str) -> Result<PathBuf> {
    let mut name = exe
        .file_stem()
        .context("cannot determine the executable name")?
        .to_os_string();
    name.push(suffix);
    Ok(exe.with_file_name(name))
}

fn remove_stale_regular_file(path: &Path) {
    if let Ok(metadata) = fs::symlink_metadata(path)
        && metadata.file_type().is_file()
    {
        let _ = fs::remove_file(path);
    }
}

#[cfg(windows)]
fn clean_windows_old_files(exe_path: &Path) {
    let Some(folder) = exe_path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
    else {
        return;
    };
    let Some(stem) = exe_path.file_stem().map(|stem| stem.to_string_lossy()) else {
        return;
    };
    let prefix = format!("{stem}.old");
    let Ok(entries) = fs::read_dir(folder) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let Some(rest) = name.strip_prefix(&prefix) else {
            continue;
        };
        let Some(middle) = rest.strip_suffix(".exe") else {
            continue;
        };
        let matches = middle.is_empty()
            || middle
                .strip_prefix('-')
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
        if !matches {
            continue;
        }
        let path = entry.path();
        if let Ok(metadata) = fs::symlink_metadata(&path)
            && metadata.file_type().is_file()
        {
            let _ = fs::remove_file(&path);
        }
    }
}

#[cfg(windows)]
fn free_windows_old_path(exe_path: &Path) -> Result<PathBuf, String> {
    let first = sibling(exe_path, ".old.exe").map_err(|e| format!("{e:#}"))?;
    if fs::symlink_metadata(&first).is_err() {
        return Ok(first);
    }
    for index in 1.. {
        let candidate =
            sibling(exe_path, &format!(".old-{index}.exe")).map_err(|e| format!("{e:#}"))?;
        if fs::symlink_metadata(&candidate).is_err() {
            return Ok(candidate);
        }
    }
    unreachable!()
}

fn write_new_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .map_err(|e| format!("failed to create {}: {}", path.display(), e))?;
    if let Err(error) = file
        .write_all(bytes)
        .and_then(|()| file.flush())
        .and_then(|()| file.sync_all())
    {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(format!("failed to write {}: {error}", path.display()));
    }
    drop(file);
    Ok(())
}

fn install_bytes(
    settings: &UpdateSettings,
    exe_path: &Path,
    binary_data: &[u8],
) -> Result<(), String> {
    #[cfg(windows)]
    {
        let _ = settings;
        // A running image cannot be overwritten or deleted, so the current
        // binary is renamed aside first. If installing the replacement then
        // fails, the old binary is put back.
        let new_path = sibling(exe_path, ".new.exe").map_err(|e| format!("{e:#}"))?;
        remove_stale_regular_file(&new_path);
        clean_windows_old_files(exe_path);
        let old_path = free_windows_old_path(exe_path)?;
        write_new_file(&new_path, binary_data)?;

        if let Err(err) = fs::rename(exe_path, &old_path) {
            let _ = fs::remove_file(&new_path);
            return Err(format!("failed to move the running binary aside: {err}"));
        }
        if let Err(err) = fs::rename(&new_path, exe_path) {
            let rollback = fs::rename(&old_path, exe_path);
            let _ = fs::remove_file(&new_path);
            return match rollback {
                Ok(()) => Err(format!("failed to install the new binary: {err}")),
                Err(rb) => Err(format!(
                    "failed to install the new binary: {err}\n  the previous binary is at {} (restore it by renaming it back): {rb}",
                    old_path.display()
                )),
            };
        }

        // Expected to fail: this process still holds the old image open.
        if let Err(err) = fs::remove_file(&old_path) {
            println!(
                "note: could not remove {} ({err}); delete it at any time",
                old_path.display()
            );
        }
        Ok(())
    }

    #[cfg(unix)]
    {
        let _ = settings;
        let new_path = sibling(exe_path, ".new").map_err(|e| format!("{e:#}"))?;
        remove_stale_regular_file(&new_path);
        write_new_file(&new_path, binary_data)?;
        let perms = fs::metadata(exe_path)
            .map_err(|e| {
                format!(
                    "failed to read the permissions of {}: {e}",
                    exe_path.display()
                )
            })?
            .permissions();
        if let Err(error) = fs::set_permissions(&new_path, perms) {
            let _ = fs::remove_file(&new_path);
            return Err(format!(
                "failed to copy permissions to the new binary: {error}"
            ));
        }
        if let Err(error) = fs::rename(&new_path, exe_path) {
            let _ = fs::remove_file(&new_path);
            return Err(format!(
                "failed to install the new binary at {}: {error}",
                exe_path.display()
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_asset_name_is_architecture_explicit() {
        for (os, arch, expected) in [
            ("windows", "x86_64", "akc-windows-x86_64.exe"),
            ("windows", "aarch64", "akc-windows-aarch64.exe"),
            ("linux", "x86_64", "akc-linux-x86_64"),
            ("linux", "aarch64", "akc-linux-aarch64"),
            ("macos", "aarch64", "akc-macos-aarch64"),
        ] {
            let name = asset_name_for(os, arch).unwrap();
            assert_eq!(name, expected);
            assert!(name.contains(os), "{name} must name its OS");
            assert!(name.contains(arch), "{name} must name its architecture");
        }
    }

    #[test]
    fn unsupported_platforms_are_rejected() {
        for (os, arch) in [("macos", "x86_64"), ("freebsd", "x86_64")] {
            let err = asset_name_for(os, arch).unwrap_err().to_string();
            assert!(err.contains("does not publish"), "{err}");
            assert!(err.contains(os), "{err}");
            assert!(err.contains(arch), "{err}");
        }
    }

    #[test]
    fn the_host_platform_resolves_or_is_reported_unsupported() {
        match get_platform_binary_name() {
            Ok(name) => assert!(
                name.contains(std::env::consts::ARCH),
                "{name} must name the host architecture"
            ),
            Err(err) => assert!(err.to_string().contains("does not publish"), "{err}"),
        }
    }

    #[test]
    fn checksums_verify_against_matching_name() {
        let data = b"binary contents";
        let hash = hex::encode(Sha256::digest(data));
        let checksums = format!("{hash}  akc-windows-aarch64.exe\n");
        assert!(verify_checksum(data, checksums.as_bytes(), "akc-windows-aarch64.exe").is_ok());
    }

    #[test]
    fn checksum_mismatch_is_rejected() {
        let checksums = format!("{}  akc.exe\n", "0".repeat(64));
        let err = verify_checksum(b"data", checksums.as_bytes(), "akc.exe").unwrap_err();
        assert!(err.contains("checksum"), "{err}");
        assert!(err.contains("Do not install this file by hand"), "{err}");
    }

    #[test]
    fn missing_asset_in_checksums_is_rejected() {
        let hash = hex::encode(Sha256::digest(b"data"));
        let checksums = format!("{hash}  akc-linux-x86_64\n");
        let err = verify_checksum(b"data", checksums.as_bytes(), "akc.exe").unwrap_err();
        assert!(err.contains("not listed in checksums.txt"), "{err}");
        assert!(err.contains("Do not install this file by hand"), "{err}");
    }

    #[test]
    fn downloads_over_the_cap_are_rejected() {
        let body = vec![0u8; 9];
        let err = read_capped(body.as_slice(), 8).unwrap_err();
        assert!(err.contains("larger than"), "{err}");
        assert_eq!(read_capped(body.as_slice(), 9).unwrap().len(), 9);
    }

    #[test]
    fn sibling_paths_stay_next_to_the_executable() {
        let exe = Path::new("/usr/local/bin/akc");
        assert_eq!(
            sibling(exe, ".new").unwrap(),
            PathBuf::from("/usr/local/bin/akc.new")
        );
        let exe = Path::new(r"C:\tools\akc.exe");
        assert_eq!(
            sibling(exe, ".new.exe").unwrap(),
            PathBuf::from(r"C:\tools\akc.new.exe")
        );
    }

    #[test]
    fn redirect_hosts_match_only_allowed_names() {
        assert!(host_matches("github.com", "github.com"));
        assert!(host_matches(
            "release-assets.githubusercontent.com",
            "*.githubusercontent.com"
        ));
        assert!(!host_matches(
            "githubusercontent.com",
            "*.githubusercontent.com"
        ));
        assert!(!host_matches("evil-github.com", "github.com"));
    }
}
