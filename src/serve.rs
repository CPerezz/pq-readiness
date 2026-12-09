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
    /// The release before the current one: a client that read its manifest just before a publish still gets its
    /// snapshot.
    previous: RwLock<Option<Arc<Dataset>>>,
    /// The last reload that failed, while the previous dataset keeps serving.
    error: RwLock<Option<String>>,
    loaded_at: RwLock<String>,
}

impl AppState {
    fn ds(&self) -> Arc<Dataset> {
        self.current.read().unwrap().clone()
    }
}

/// `<root>/current`, else the release with the highest serial that loads (and verifies, with a key), with the
/// reason it fell back.
fn initial(root: &std::path::Path, pubkey: Option<&str>) -> Result<(Dataset, Option<String>), String> {
    match Dataset::load(&root.join("current"), pubkey) {
        Ok(d) => Ok((d, None)),
        Err(e) => {
            eprintln!("current dataset unusable ({e}); trying older ones");
            let mut found: Vec<Dataset> = std::fs::read_dir(root)
                .map_err(|e| e.to_string())?
                .filter_map(Result::ok)
                .filter(|d| !d.file_name().to_string_lossy().starts_with('.') && d.file_name() != "current")
                .filter_map(|d| Dataset::load(&d.path(), pubkey).ok())
                .collect();
            found.sort_by_key(|d| d.manifest.serial);
            let d = found.pop().ok_or_else(|| format!("no usable dataset under {}", root.display()))?;
            let why = format!("current unusable ({e}); serving {}", d.dir.display());
            Ok((d, Some(why)))
        }
    }
}

/// Swaps in the dataset `current` points at when it changed (another directory, or another manifest); a dataset
/// that fails to load or verify is reported on `/v1/health` and the old one keeps serving.
fn reload(st: &AppState) {
    let cur = st.root.join("current");
    let ds = st.ds();
    if cur.canonicalize().ok().as_ref() == Some(&ds.dir) && std::fs::read(cur.join("manifest.json")).ok().as_ref() == Some(&ds.manifest_bytes) {
        return;
    }
    match Dataset::load(&cur, st.pubkey.as_deref()).and_then(|d| {
        // What a pinning client would refuse, the server does not swap in either.
        if d.manifest.serial < ds.manifest.serial {
            Err(format!("serial {} is lower than the served {}", d.manifest.serial, ds.manifest.serial))
        } else if d.manifest.expires_at <= crate::rfc3339(crate::real_now_secs()) {
            Err(format!("it expired at {}", d.manifest.expires_at))
        } else {
            Ok(d)
        }
    }) {
        Ok(d) => {
            eprintln!("dataset {} loaded (serial {})", d.manifest.version, d.manifest.serial);
            *st.previous.write().unwrap() = Some(st.ds());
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
    let now = crate::real_now_secs();
    let expired = crate::rfc3339(now) > m.expires_at;
    let days_left = (0..=60).take_while(|d| crate::rfc3339(now + d * 86400) <= m.expires_at).count() as i64 - 1;
    Json(serde_json::json!({
        "status": if expired { "expired" } else { "ok" },
        "release": ds.dir.file_name().map(|n| n.to_string_lossy().to_string()),
        "version": m.version, "serial": m.serial, "registry_commit": m.registry_commit,
        "built_at": m.built_at, "expires_at": m.expires_at, "loaded_at": *st.loaded_at.read().unwrap(),
        "signed": !ds.sigs.is_empty(), "days_to_expiry": days_left, "counts": m.counts, "changes": m.changes,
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
    if crate::rfc3339(crate::real_now_secs()) > ds.manifest.expires_at {
        return err(StatusCode::SERVICE_UNAVAILABLE, "the dataset has expired");
    }
    match check(&ds.snapshot, &ds.manifest.version, &req) {
        Ok(r) => ([(header::CACHE_CONTROL, "no-store")], Json(r)).into_response(),
        Err(e) => err(StatusCode::BAD_REQUEST, e),
    }
}

/// The manifest's exact text and its signature in one file, so a client never pairs a manifest with the signature
/// of another.
async fn signed(State(st): State<Arc<AppState>>) -> Response {
    let ds = st.ds();
    ([(header::CONTENT_TYPE, "application/json"), (header::CACHE_CONTROL, "public, max-age=300")], ds.envelope.clone()).into_response()
}

/// `manifest.json` exactly as signed, so that its signature verifies.
async fn manifest(State(st): State<Arc<AppState>>) -> Response {
    let ds = st.ds();
    ([(header::CONTENT_TYPE, "application/json"), (header::CACHE_CONTROL, "public, max-age=300")], ds.manifest_bytes.clone()).into_response()
}


/// The snapshot the current (or the previous) manifest names, from memory, gzipped once; cached forever (its name
/// carries its hash).
async fn data(State(st): State<Arc<AppState>>, Path(path): Path<String>, headers: axum::http::HeaderMap) -> Response {
    let ds = [Some(st.ds()), st.previous.read().unwrap().clone()].into_iter().flatten().find(|d| d.manifest.snapshot.path == path);
    let Some(ds) = ds else { return err(StatusCode::NOT_FOUND, "not a file of the current dataset") };
    let cache = (header::CACHE_CONTROL, HeaderValue::from_static("public, max-age=31536000, immutable"));
    let json = (header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    let gzip = headers.get(header::ACCEPT_ENCODING).and_then(|v| v.to_str().ok()).is_some_and(|v| v.contains("gzip"));
    if !gzip {
        return ([json, cache], ds.snapshot_bytes.clone()).into_response();
    }
    let ds2 = ds.clone();
    let gz = tokio::task::spawn_blocking(move || {
        ds2.snapshot_gz
            .get_or_init(|| {
                use std::io::Write;
                let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
                let _ = e.write_all(&ds2.snapshot_bytes);
                e.finish().unwrap_or_default()
            })
            .clone()
    })
    .await
    .unwrap_or_default();
    ([json, cache, (header::CONTENT_ENCODING, HeaderValue::from_static("gzip")), (header::VARY, HeaderValue::from_static("accept-encoding"))], gz).into_response()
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
        .route("/v1/manifest.signed.json", get(signed))
        .route("/v1/manifest.json", get(manifest))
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
    let (ds, fallback) = initial(&root, pubkey.as_deref())?;
    Ok(Arc::new(AppState {
        root,
        pubkey,
        current: RwLock::new(Arc::new(ds)),
        previous: RwLock::new(None),
        error: RwLock::new(fallback),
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
