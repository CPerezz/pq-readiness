//! `pqready serve`: the dataset `<root>/current` points at, over HTTP. `POST /v1/check` answers what the SDK
//! answers on the device; the static files are what the SDK downloads. Stateless, so replicas and a CDN can go in
//! front unchanged. Logs no address and keeps no request.

use crate::compose::check;
use crate::dataset::Dataset;
use crate::model::*;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tower_http::cors::{Any, CorsLayer};

const RELOAD_EVERY: Duration = Duration::from_secs(30);

pub struct AppState {
    root: PathBuf,
    pubkey: Option<String>,
    current: RwLock<Arc<Dataset>>,
    /// The last reload that failed, while the previous dataset keeps serving.
    error: RwLock<Option<String>>,
    loaded_at: RwLock<String>,
}

impl AppState {
    fn ds(&self) -> Arc<Dataset> {
        self.current.read().unwrap().clone()
    }
}

/// `<root>/current`, else the newest dataset directory that loads (and verifies, with a key).
fn initial(root: &std::path::Path, pubkey: Option<&str>) -> Result<Dataset, String> {
    match Dataset::load(&root.join("current"), pubkey) {
        Ok(d) => Ok(d),
        Err(e) => {
            eprintln!("current dataset unusable ({e}); trying older ones");
            let mut dirs: Vec<_> = std::fs::read_dir(root)
                .map_err(|e| e.to_string())?
                .filter_map(Result::ok)
                .filter(|d| d.path().join("manifest.json").exists() && !d.file_name().to_string_lossy().starts_with('.'))
                .collect();
            dirs.sort_by_key(|d| std::cmp::Reverse(d.metadata().and_then(|m| m.modified()).ok()));
            dirs.iter().find_map(|d| Dataset::load(&d.path(), pubkey).ok()).ok_or_else(|| format!("no usable dataset under {}", root.display()))
        }
    }
}

/// Swaps in the dataset `current` points at when it changed; a dataset that fails to load or verify is reported
/// on `/v1/health` and the old one keeps serving.
fn reload(st: &AppState) {
    let target = std::fs::read_link(st.root.join("current")).ok().map(|p| p.to_string_lossy().to_string());
    if target.as_deref() == Some(st.ds().manifest.version.as_str()) {
        return;
    }
    match Dataset::load(&st.root.join("current"), st.pubkey.as_deref()) {
        Ok(d) => {
            eprintln!("dataset {} loaded (serial {})", d.manifest.version, d.manifest.serial);
            *st.current.write().unwrap() = Arc::new(d);
            *st.error.write().unwrap() = None;
            *st.loaded_at.write().unwrap() = crate::rfc3339(crate::now_secs());
        }
        Err(e) => {
            eprintln!("dataset reload failed, keeping {}: {e}", st.ds().manifest.version);
            *st.error.write().unwrap() = Some(e);
        }
    }
}

fn err(code: StatusCode, msg: impl Into<String>) -> Response {
    (code, Json(serde_json::json!({ "error": msg.into() }))).into_response()
}

async fn health(State(st): State<Arc<AppState>>) -> Response {
    let ds = st.ds();
    let m = &ds.manifest;
    let expired = crate::rfc3339(crate::now_secs()) > m.expires_at;
    Json(serde_json::json!({
        "status": if expired { "expired" } else { "ok" },
        "version": m.version, "serial": m.serial, "registry_commit": m.registry_commit,
        "built_at": m.built_at, "expires_at": m.expires_at, "loaded_at": *st.loaded_at.read().unwrap(),
        "signed": ds.signature.is_some(), "counts": m.counts, "changes": m.changes,
        "reload_error": *st.error.read().unwrap(),
    }))
    .into_response()
}

async fn check_one(State(st): State<Arc<AppState>>, body: Result<Json<CheckRequest>, JsonRejection>) -> Response {
    let req = match body {
        Ok(Json(r)) => r,
        Err(e) => return err(StatusCode::BAD_REQUEST, e.body_text()),
    };
    let ds = st.ds();
    if crate::rfc3339(crate::now_secs()) > ds.manifest.expires_at {
        return err(StatusCode::SERVICE_UNAVAILABLE, "the dataset has expired");
    }
    match check(&ds.snapshot, &ds.manifest.version, &req) {
        Ok(r) => ([(header::CACHE_CONTROL, "no-store")], Json(r)).into_response(),
        Err(e) => err(StatusCode::BAD_REQUEST, e),
    }
}

/// `manifest.json` exactly as signed, so that its signature verifies.
async fn manifest(State(st): State<Arc<AppState>>) -> Response {
    let ds = st.ds();
    ([(header::CONTENT_TYPE, "application/json"), (header::CACHE_CONTROL, "public, max-age=300")], ds.manifest_bytes.clone()).into_response()
}

async fn signature(State(st): State<Arc<AppState>>) -> Response {
    match st.ds().signature.clone() {
        Some(s) => ([(header::CONTENT_TYPE, "text/plain"), (header::CACHE_CONTROL, "public, max-age=300")], s).into_response(),
        None => err(StatusCode::NOT_FOUND, "this dataset is not signed"),
    }
}

/// The snapshot the manifest names, cached forever (its name carries its hash).
async fn data(State(st): State<Arc<AppState>>, Path(path): Path<String>) -> Response {
    let ds = st.ds();
    if path != ds.manifest.snapshot.path {
        return err(StatusCode::NOT_FOUND, "not a file of the current dataset");
    }
    match tokio::fs::read(ds.dir.join(&path)).await {
        Ok(b) => ([(header::CONTENT_TYPE, "application/json"), (header::CACHE_CONTROL, "public, max-age=31536000, immutable")], b).into_response(),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

pub fn router(st: Arc<AppState>) -> Router {
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods([Method::GET, Method::POST])
        .allow_headers([header::CONTENT_TYPE])
        .max_age(Duration::from_secs(86400));
    Router::new()
        .route("/v1/health", get(health))
        .route("/v1/check", post(check_one))
        .route("/v1/manifest.json", get(manifest))
        .route("/v1/manifest.json.sig", get(signature))
        .route("/v1/data/{path}", get(data))
        .layer(tower_http::timeout::TimeoutLayer::with_status_code(StatusCode::REQUEST_TIMEOUT, Duration::from_secs(5)))
        .layer(tower_http::limit::RequestBodyLimitLayer::new(64 * 1024))
        .layer(tower_http::compression::CompressionLayer::new())
        .layer(cors)
        .layer(axum::middleware::map_response(|mut r: Response| async move {
            r.headers_mut().insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
            r
        }))
        .with_state(st)
}

pub fn state(root: PathBuf, pubkey: Option<String>) -> Result<Arc<AppState>, String> {
    let ds = initial(&root, pubkey.as_deref())?;
    Ok(Arc::new(AppState {
        root,
        pubkey,
        current: RwLock::new(Arc::new(ds)),
        error: RwLock::new(None),
        loaded_at: RwLock::new(crate::rfc3339(crate::now_secs())),
    }))
}

pub async fn serve(root: PathBuf, addr: String, pubkey: Option<String>) -> Result<(), String> {
    let st = state(root, pubkey)?;
    eprintln!("serving dataset {} on http://{addr}", st.ds().manifest.version);
    let bg = st.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(RELOAD_EVERY).await;
            let s = bg.clone();
            let _ = tokio::task::spawn_blocking(move || reload(&s)).await;
        }
    });
    let listener = tokio::net::TcpListener::bind(&addr).await.map_err(|e| format!("bind {addr}: {e}"))?;
    axum::serve(listener, router(st))
        .with_graceful_shutdown(async {
            let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("SIGTERM handler");
            tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = term.recv() => {} }
        })
        .await
        .map_err(|e| e.to_string())
}
