//! HTTP server for the SQLite-backed secret store.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use anyhow::{Context, Result, bail, ensure};
use axum::extract::rejection::JsonRejection;
use axum::extract::{DefaultBodyLimit, FromRequest, Path as AxumPath, Request, State};
use axum::http::{HeaderMap, StatusCode, header::AUTHORIZATION};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use axum_server::tls_rustls::RustlsConfig;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::legacy::config::read_key_file;
use crate::legacy::crypto::{self, KdfParams};
use crate::legacy::db::{Db, KeyNotFound};

pub struct ServerArgs {
    pub db: PathBuf,
    pub listen: String,
    pub key_file: PathBuf,
    pub tokens: Vec<String>,
    pub token_file: Option<PathBuf>,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
}

#[derive(Clone)]
struct AppState {
    db: Arc<Mutex<Db>>,
    token_hashes: Arc<RwLock<Vec<[u8; 32]>>>,
}

#[derive(Deserialize)]
struct SetRequest {
    value: String,
}

#[derive(Deserialize)]
struct DeleteRequest {
    names: Vec<String>,
}

/// JSON extractor that maps deserialization/body errors to the same JSON error
/// contract as every other API error.
struct ApiJson<T>(T);

impl<S, T> FromRequest<S> for ApiJson<T>
where
    S: Send + Sync,
    T: serde::de::DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let Json(value) =
            Json::<T>::from_request(req, state)
                .await
                .map_err(|rejection: JsonRejection| {
                    let status = rejection.status();
                    let message = if status == StatusCode::PAYLOAD_TOO_LARGE {
                        "request body exceeds 1 MiB limit".to_string()
                    } else {
                        rejection.body_text()
                    };
                    ApiError::new(status, message)
                })?;
        Ok(ApiJson(value))
    }
}

struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn new(status: StatusCode, message: impl Into<String>) -> Self {
        ApiError {
            status,
            message: message.into(),
        }
    }

    fn internal(err: anyhow::Error) -> Self {
        eprintln!("error: {err:#}");
        ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal server error")
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({ "error": self.message }))).into_response()
    }
}

pub fn serve(args: ServerArgs) -> Result<()> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed to start async runtime")?;
    runtime.block_on(serve_async(args))
}

async fn serve_async(args: ServerArgs) -> Result<()> {
    match (&args.tls_cert, &args.tls_key) {
        (Some(_), Some(_)) | (None, None) => {}
        _ => bail!("--tls-cert and --tls-key must be passed together"),
    }

    let addr: SocketAddr = args
        .listen
        .parse()
        .with_context(|| format!("invalid listen address: {}", args.listen))?;
    let tls = match (&args.tls_cert, &args.tls_key) {
        (Some(cert), Some(key)) => {
            #[cfg(unix)]
            crate::legacy::config::warn_if_others_can_read(key, "TLS private key");
            Some(
                RustlsConfig::from_pem_file(cert, key)
                    .await
                    .with_context(|| {
                        format!(
                            "cannot load TLS certificate {} and key {}",
                            cert.display(),
                            key.display()
                        )
                    })?,
            )
        }
        _ => None,
    };
    if tls.is_none() {
        ensure_safe_listen(addr, false)?;
        eprintln!(
            "warning: serving plaintext HTTP on {addr}; pass --tls-cert and --tls-key for network use"
        );
    }

    let master = read_key_file(&args.key_file)?;
    let _db_lock = acquire_db_lock(&args.db)?;
    let db = Db::open(&args.db, &master)
        .with_context(|| format!("cannot open database {}", args.db.display()))?;
    let token_hashes = Arc::new(RwLock::new(
        args.tokens.iter().map(|token| hash_token(token)).collect(),
    ));
    let state = AppState {
        db: Arc::new(Mutex::new(db)),
        token_hashes,
    };
    spawn_token_reload(state.clone(), args.token_file.clone());

    let protected = Router::new()
        .route("/v1/status", get(status))
        .route("/v1/secrets", get(list_secrets))
        .route("/v1/delete", post(delete_secrets))
        .route("/v1/secrets/{name}", get(get_secret).put(set_secret))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ));
    let app = Router::new()
        .route("/v1/healthz", get(healthz))
        .merge(protected)
        .fallback(not_found)
        .method_not_allowed_fallback(method_not_allowed)
        .layer(DefaultBodyLimit::max(1024 * 1024))
        .with_state(state);

    if let Some(tls) = tls {
        eprintln!(
            "akc {} (TLS) listening on {addr}",
            env!("CARGO_PKG_VERSION")
        );
        axum_server::bind_rustls(addr, tls)
            .serve(app.into_make_service())
            .await?;
    } else {
        eprintln!("akc {} listening on {addr}", env!("CARGO_PKG_VERSION"));
        axum_server::bind(addr)
            .serve(app.into_make_service())
            .await?;
    }
    Ok(())
}

/// Parse one bearer token per line; blank lines and `#` comments are ignored.
pub fn parse_token_lines(raw: &str) -> Vec<String> {
    raw.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_string)
        .collect()
}

fn spawn_token_reload(state: AppState, token_file: Option<PathBuf>) {
    #[cfg(unix)]
    if let Some(path) = token_file {
        tokio::spawn(async move {
            let mut signal =
                match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()) {
                    Ok(signal) => signal,
                    Err(err) => {
                        eprintln!("warning: cannot install token reload signal handler: {err}");
                        return;
                    }
                };
            while signal.recv().await.is_some() {
                match std::fs::read_to_string(&path) {
                    Ok(raw) => {
                        crate::legacy::config::warn_if_others_can_read(&path, "token file");
                        let tokens = parse_token_lines(&raw);
                        for token in &tokens {
                            crate::legacy::config::warn_short_token(
                                token,
                                &format!("token file {}", path.display()),
                            );
                        }
                        let hashes: Vec<[u8; 32]> =
                            tokens.iter().map(|token| hash_token(token)).collect();
                        let count = hashes.len();
                        if let Ok(mut guard) = state.token_hashes.write() {
                            *guard = hashes;
                            if count == 0 {
                                eprintln!(
                                    "reloaded 0 bearer tokens from {}: all clients revoked",
                                    path.display()
                                );
                            } else {
                                eprintln!(
                                    "reloaded {count} bearer token(s) from {}",
                                    path.display()
                                );
                            }
                        }
                    }
                    Err(err) => {
                        eprintln!("warning: token reload failed, keeping previous tokens: {err}")
                    }
                }
            }
        });
    }
    #[cfg(not(unix))]
    let _ = (state, token_file);
}

/// Create a new empty encrypted SQLite database and exit.
pub fn init_db(db_path: &Path, key_file: &Path) -> Result<()> {
    let master = read_key_file(key_file)?;
    Db::create(db_path, &master)
        .with_context(|| format!("cannot create database {}", db_path.display()))?;
    Ok(())
}

/// Import a legacy vault into a fresh SQLite database and exit. The new
/// database master key and the old vault key can be different files.
pub fn import_vault(
    db_path: &Path,
    new_key_file: &Path,
    vault_key_file: &Path,
    vault_path: &Path,
) -> Result<usize> {
    let new_master = read_key_file(new_key_file)?;
    let entries = crate::legacy::db::read_legacy_vault(vault_path, vault_key_file)?;
    for (name, _) in &entries {
        crate::legacy::db::validate_name(name)?;
    }
    let mut db = Db::create(db_path, &new_master)
        .with_context(|| format!("cannot create database {}", db_path.display()))?;
    db.import_secrets(&entries)
}

/// Re-wrap the database data key from the old master key to the new one.
pub fn rekey(db_path: &Path, old_key_file: &Path, new_key_file: &Path) -> Result<()> {
    let old_master = read_key_file(old_key_file)?;
    let new_master = read_key_file(new_key_file)?;
    ensure!(
        old_master.as_str() != new_master.as_str(),
        "new master key must differ from the current master key"
    );
    let _db_lock = acquire_db_lock(db_path)?;
    let mut db = Db::open(db_path, &old_master)
        .with_context(|| format!("cannot open database {}", db_path.display()))?;
    db.rekey(&new_master)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(new_key_file)?.permissions();
        if perms.mode() & 0o777 != 0o600 {
            perms.set_mode(0o600);
            std::fs::set_permissions(new_key_file, perms)?;
        }
    }
    Ok(())
}

/// Export every secret to a portable legacy-format encrypted vault under a
/// recovery key. The output can be restored with `--import-vault`.
pub fn export_vault(
    db_path: &Path,
    key_file: &Path,
    recovery_key_file: &Path,
    export_path: &Path,
) -> Result<usize> {
    let master = read_key_file(key_file)?;
    let recovery_key = read_key_file(recovery_key_file)?;
    ensure!(
        recovery_key.as_str() != master.as_str(),
        "recovery key must differ from the database master key"
    );
    if let Some(parent) = export_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }

    let mut sidecars = Vec::with_capacity(4);
    for suffix in ["-wal", "-shm", "-lock", "-journal"] {
        let mut p = db_path.as_os_str().to_os_string();
        p.push(suffix);
        sidecars.push(PathBuf::from(p));
    }
    let out_norm = normalize_path(export_path)?;
    let protected = [
        ("database", db_path),
        ("database WAL", sidecars[0].as_path()),
        ("database SHM", sidecars[1].as_path()),
        ("database lock", sidecars[2].as_path()),
        ("database journal", sidecars[3].as_path()),
        ("master key", key_file),
        ("recovery key", recovery_key_file),
    ];
    for (label, path) in protected {
        ensure!(
            out_norm != normalize_path(path)?,
            "refusing to write export over the {label} ({}); choose a different output path",
            path.display()
        );
    }

    let db = Db::open(db_path, &master)
        .with_context(|| format!("cannot open database {}", db_path.display()))?;
    let entries = db.export_entries()?;
    let mut secrets = serde_json::Map::new();
    for (name, value) in &entries {
        secrets.insert(name.clone(), Value::String(value.clone()));
    }
    let payload = serde_json::to_vec(&json!({ "version": 1, "secrets": secrets }))?;
    let encrypted =
        crypto::encrypt_payload_with_params(&payload, &recovery_key, KdfParams::DEFAULT)?;

    let file_name = export_path
        .file_name()
        .and_then(|n| n.to_str())
        .context("export path has no file name")?;
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_path =
        export_path.with_file_name(format!(".{file_name}.tmp-{}-{nonce}", std::process::id()));
    let write_result = (|| -> Result<()> {
        let mut options = std::fs::OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&tmp_path)
            .with_context(|| format!("cannot write export {}", export_path.display()))?;
        use std::io::Write;
        file.write_all(&encrypted)?;
        file.sync_all()?;
        drop(file);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&tmp_path)?.permissions();
            perms.set_mode(0o600);
            std::fs::set_permissions(&tmp_path, perms)?;
        }
        #[cfg(windows)]
        if export_path.exists() {
            std::fs::remove_file(export_path)?;
        }
        std::fs::rename(&tmp_path, export_path)?;
        Ok(())
    })();
    if write_result.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_result?;
    Ok(entries.len())
}

fn normalize_path(path: &Path) -> Result<PathBuf> {
    if let Ok(canonical) = std::fs::canonicalize(path) {
        return Ok(canonical);
    }
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let parent = absolute.parent().unwrap_or_else(|| Path::new("."));
    let file_name = absolute.file_name().context("path has no file name")?;
    let canonical_parent = std::fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
    Ok(canonical_parent.join(file_name))
}

fn lock_path(db_path: &Path) -> PathBuf {
    let mut p = db_path.as_os_str().to_os_string();
    p.push(".lock");
    PathBuf::from(p)
}

/// Hold an exclusive advisory lock for the lifetime of `--serve`; `--rekey`
/// tries the same lock so it cannot run against a live server.
fn acquire_db_lock(db_path: &Path) -> Result<std::fs::File> {
    let path = lock_path(db_path);
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&path)
        .with_context(|| format!("cannot open database lock {}", path.display()))?;
    crate::legacy::db::align_owner_with_db(db_path, &path);
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => bail!(
            "database {} is locked by another running server or admin command; stop --serve before --rekey",
            db_path.display()
        ),
        Err(std::fs::TryLockError::Error(err)) => {
            Err(err).with_context(|| format!("cannot lock database {}", db_path.display()))
        }
    }
}

fn hash_token(token: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn token_matches(expected: &[u8; 32], supplied: &str) -> bool {
    let got = hash_token(supplied);
    let mut diff = 0u8;
    for (a, b) in expected.iter().zip(got.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

fn require_auth(state: &AppState, headers: &HeaderMap) -> Result<(), ApiError> {
    let header = headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .ok_or_else(|| ApiError::new(StatusCode::UNAUTHORIZED, "missing bearer token"))?;
    let supplied = header.trim();
    let hashes = state
        .token_hashes
        .read()
        .map_err(|_| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "token lock failed"))?;
    if !hashes
        .iter()
        .any(|expected| token_matches(expected, supplied))
    {
        return Err(ApiError::new(StatusCode::UNAUTHORIZED, "invalid token"));
    }
    Ok(())
}

async fn auth_middleware(State(state): State<AppState>, request: Request, next: Next) -> Response {
    if let Err(err) = require_auth(&state, request.headers()) {
        return err.into_response();
    }
    next.run(request).await
}

async fn not_found() -> ApiError {
    ApiError::new(StatusCode::NOT_FOUND, "not found")
}

async fn method_not_allowed() -> ApiError {
    ApiError::new(StatusCode::METHOD_NOT_ALLOWED, "method not allowed")
}

async fn healthz(State(state): State<AppState>) -> Response {
    let healthy = {
        match state.db.lock() {
            Ok(db) => db.ping(),
            Err(_) => Err(anyhow::anyhow!("database lock failed")),
        }
    };
    match healthy {
        Ok(()) => Json(json!({
            "status": "ok",
            "version": env!("CARGO_PKG_VERSION"),
        }))
        .into_response(),
        Err(err) => {
            eprintln!("error: health check failed: {err:#}");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "status": "error", "error": "database unavailable" })),
            )
                .into_response()
        }
    }
}

async fn status(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    let count = {
        let db = state.db.lock().map_err(|_| {
            ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "database lock failed")
        })?;
        db.count().map_err(ApiError::internal)?
    };
    Ok(Json(json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "secrets": count,
        "database": "ok",
    })))
}

async fn list_secrets(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    let names = {
        let db = state.db.lock().map_err(|_| {
            ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "database lock failed")
        })?;
        db.list_names().map_err(ApiError::internal)?
    };
    Ok(Json(json!({ "names": names })))
}

async fn get_secret(
    State(state): State<AppState>,
    AxumPath(name): AxumPath<String>,
) -> Result<Json<Value>, ApiError> {
    crate::legacy::db::validate_name(&name)
        .map_err(|err| ApiError::new(StatusCode::BAD_REQUEST, err.to_string()))?;
    let value = {
        let db = state.db.lock().map_err(|_| {
            ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "database lock failed")
        })?;
        db.get(&name).map_err(ApiError::internal)?
    };
    match value {
        Some(value) => Ok(Json(json!({ "name": name, "value": value }))),
        None => Err(ApiError::new(
            StatusCode::NOT_FOUND,
            format!("secret not found: {name}"),
        )),
    }
}

async fn set_secret(
    State(state): State<AppState>,
    AxumPath(name): AxumPath<String>,
    ApiJson(body): ApiJson<SetRequest>,
) -> Result<StatusCode, ApiError> {
    crate::legacy::db::validate_name(&name)
        .map_err(|err| ApiError::new(StatusCode::BAD_REQUEST, err.to_string()))?;
    if body.value.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "value must not be empty",
        ));
    }
    let mut db = state
        .db
        .lock()
        .map_err(|_| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "database lock failed"))?;
    db.set(&name, &body.value).map_err(ApiError::internal)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn delete_secrets(
    State(state): State<AppState>,
    ApiJson(body): ApiJson<DeleteRequest>,
) -> Result<StatusCode, ApiError> {
    if body.names.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "no secret name given",
        ));
    }
    let result = {
        let mut db = state.db.lock().map_err(|_| {
            ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "database lock failed")
        })?;
        db.delete_many(&body.names)
    };
    match result {
        Ok(()) => Ok(StatusCode::NO_CONTENT),
        Err(err) => match err.downcast_ref::<KeyNotFound>() {
            Some(not_found) => Err(ApiError::new(StatusCode::NOT_FOUND, not_found.to_string())),
            None => Err(ApiError::internal(err)),
        },
    }
}

fn ensure_safe_listen(addr: SocketAddr, tls: bool) -> Result<()> {
    if !tls && !addr.ip().is_loopback() {
        bail!(
            "refusing to serve plaintext HTTP on non-loopback address {addr}; pass --tls-cert and --tls-key"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_loopback_plaintext_is_rejected() {
        let addr: SocketAddr = "0.0.0.0:8787".parse().unwrap();
        let err = ensure_safe_listen(addr, false).unwrap_err().to_string();
        assert!(err.contains("refusing to serve plaintext HTTP"), "{err}");
        assert!(ensure_safe_listen(addr, true).is_ok());

        let loopback: SocketAddr = "127.0.0.1:8787".parse().unwrap();
        assert!(ensure_safe_listen(loopback, false).is_ok());
    }

    #[test]
    fn token_file_accepts_multiple_lines_and_comments() {
        let tokens = parse_token_lines("# devices\n\nalpha\n beta \n# old\n");
        assert_eq!(tokens, vec!["alpha", "beta"]);
        assert!(parse_token_lines("# only comments\n\n").is_empty());
    }

    #[test]
    fn token_hashing_compares_constant_time() {
        let hash = hash_token("synthetic-token");
        assert!(token_matches(&hash, "synthetic-token"));
        assert!(!token_matches(&hash, "wrong-token"));
    }
}

#[cfg(test)]
mod export_tests {
    use super::*;

    #[test]
    fn export_vault_roundtrips_with_separate_recovery_key() {
        let dir = std::env::temp_dir().join(format!(
            "akc-export-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("akc.db");
        let key = dir.join("master.key");
        let recovery = dir.join("recovery.key");
        std::fs::write(&key, "master-pass-1234567890\n").unwrap();
        std::fs::write(&recovery, "recovery-pass-1234567890\n").unwrap();
        let master = read_key_file(&key).unwrap();
        let mut db = Db::create(&db_path, &master).unwrap();
        db.set("a", "1").unwrap();
        db.set("b", "2").unwrap();
        drop(db);
        let export = dir.join("backup.akc");
        let count = export_vault(&db_path, &key, &recovery, &export).unwrap();
        assert_eq!(count, 2);
        let entries = crate::legacy::db::read_legacy_vault(&export, &recovery).unwrap();
        assert_eq!(
            entries,
            vec![
                ("a".to_string(), "1".to_string()),
                ("b".to_string(), "2".to_string())
            ]
        );
        let same_key_err = export_vault(&db_path, &key, &key, &export)
            .unwrap_err()
            .to_string();
        assert!(same_key_err.contains("must differ"), "{same_key_err}");
        assert!(export_vault(&db_path, &key, &recovery, &export).is_ok());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
