//! HTTP server for the SQLite-backed secret store.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, bail};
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

use crate::config::read_key_file;
use crate::db::{Db, KeyNotFound};

pub struct ServerArgs {
    pub db: PathBuf,
    pub listen: String,
    pub key_file: PathBuf,
    pub token: String,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
}

#[derive(Clone)]
struct AppState {
    db: Arc<Mutex<Db>>,
    token_hash: Arc<[u8; 32]>,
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
                    ApiError::new(rejection.status(), rejection.body_text())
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
            crate::config::warn_if_others_can_read(key, "TLS private key");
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
    let db = Db::open(&args.db, &master)
        .with_context(|| format!("cannot open database {}", args.db.display()))?;
    let token_hash = Arc::new(hash_token(&args.token));
    let state = AppState {
        db: Arc::new(Mutex::new(db)),
        token_hash,
    };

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

/// Import a legacy vault into a fresh SQLite database and exit. The new
/// database master key and the old vault key can be different files.
pub fn import_vault(
    db_path: &Path,
    new_key_file: &Path,
    vault_key_file: &Path,
    vault_path: &Path,
) -> Result<usize> {
    let new_master = read_key_file(new_key_file)?;
    let entries = crate::db::read_legacy_vault(vault_path, vault_key_file)?;
    let mut db = Db::open(db_path, &new_master)
        .with_context(|| format!("cannot open database {}", db_path.display()))?;
    db.import_secrets(&entries)
}

/// Re-wrap the database data key from the old master key to the new one.
pub fn rekey(db_path: &Path, old_key_file: &Path, new_key_file: &Path) -> Result<()> {
    let old_master = read_key_file(old_key_file)?;
    let new_master = read_key_file(new_key_file)?;
    let mut db = Db::open(db_path, &old_master)
        .with_context(|| format!("cannot open database {}", db_path.display()))?;
    db.rekey(&new_master)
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
    if !token_matches(&state.token_hash, header.trim()) {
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
    crate::db::validate_name(&name)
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
            format!("key not found: {name}"),
        )),
    }
}

async fn set_secret(
    State(state): State<AppState>,
    AxumPath(name): AxumPath<String>,
    ApiJson(body): ApiJson<SetRequest>,
) -> Result<StatusCode, ApiError> {
    crate::db::validate_name(&name)
        .map_err(|err| ApiError::new(StatusCode::BAD_REQUEST, err.to_string()))?;
    let value = body.value.trim();
    if value.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "value must not be empty: surrounding whitespace is removed, so a blank value is not allowed",
        ));
    }
    let mut db = state
        .db
        .lock()
        .map_err(|_| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "database lock failed"))?;
    db.set(&name, value).map_err(ApiError::internal)?;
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
    fn token_hashing_compares_constant_time() {
        let hash = hash_token("synthetic-token");
        assert!(token_matches(&hash, "synthetic-token"));
        assert!(!token_matches(&hash, "wrong-token"));
    }
}
