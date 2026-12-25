//! HTTP server for the SQLite-backed secret store.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, bail};
use axum::extract::{DefaultBodyLimit, Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode, header::AUTHORIZATION};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use axum_server::tls_rustls::RustlsConfig;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::config::read_key_file;
use crate::db::Db;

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

    let master = read_key_file(&args.key_file)?;
    let db = Db::open(&args.db, &master)
        .with_context(|| format!("cannot open database {}", args.db.display()))?;
    let token_hash = Arc::new(hash_token(&args.token));
    let state = AppState {
        db: Arc::new(Mutex::new(db)),
        token_hash,
    };

    let app = Router::new()
        .route("/v1/healthz", get(healthz))
        .route("/v1/status", get(status))
        .route("/v1/secrets", get(list_secrets))
        .route("/v1/secrets/delete", post(delete_secrets))
        .route("/v1/secrets/{name}", get(get_secret).put(set_secret))
        .layer(DefaultBodyLimit::max(1024 * 1024))
        .with_state(state);

    let addr: SocketAddr = args
        .listen
        .parse()
        .with_context(|| format!("invalid listen address: {}", args.listen))?;
    let tls = match (&args.tls_cert, &args.tls_key) {
        (Some(cert), Some(key)) => Some(
            RustlsConfig::from_pem_file(cert, key)
                .await
                .with_context(|| {
                    format!(
                        "cannot load TLS certificate {} and key {}",
                        cert.display(),
                        key.display()
                    )
                })?,
        ),
        _ => None,
    };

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

/// Import a legacy vault into a fresh or existing SQLite database.
pub fn import_vault(db_path: &Path, key_file: &Path, vault_path: &Path) -> Result<usize> {
    let master = read_key_file(key_file)?;
    let mut db = Db::open(db_path, &master)
        .with_context(|| format!("cannot open database {}", db_path.display()))?;
    crate::db::import_vault(&mut db, vault_path, key_file)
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

async fn healthz() -> Json<Value> {
    Json(json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

async fn status(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    require_auth(&state, &headers)?;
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

async fn list_secrets(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    require_auth(&state, &headers)?;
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
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
) -> Result<Json<Value>, ApiError> {
    require_auth(&state, &headers)?;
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
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
    Json(body): Json<SetRequest>,
) -> Result<StatusCode, ApiError> {
    require_auth(&state, &headers)?;
    let value = body.value.trim();
    if value.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "value must not be empty: surrounding whitespace is removed, so a blank value is not allowed",
        ));
    }
    if name.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "secret name must not be empty",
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
    headers: HeaderMap,
    Json(body): Json<DeleteRequest>,
) -> Result<StatusCode, ApiError> {
    require_auth(&state, &headers)?;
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
        Err(err) => {
            let message = format!("{err:#}");
            if message.starts_with("key not found:") {
                Err(ApiError::new(StatusCode::NOT_FOUND, message))
            } else {
                Err(ApiError::internal(err))
            }
        }
    }
}
