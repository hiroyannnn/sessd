use std::convert::Infallible;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path as AxumPath, Query, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::IntoResponse;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::routing::{get, post};
use axum::{Json, Router};
use flate2::read::GzDecoder;
use futures_core::Stream;
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::{broadcast, watch};
use tokio_stream::StreamExt;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::wrappers::errors::BroadcastStreamRecvError;

use crate::config::{AppConfig, is_valid_hex_token, set_file_mode_0600};
use crate::model::{LiveEvent, NormalizedEvent, SessionQuery, SessionStatus, SourceKind};
use crate::otlp::{ParseReport, parse_otlp_logs, parse_otlp_metrics, parse_otlp_traces};
use crate::security::{AuthReject, verify_otlp_request};
use crate::store::{Store, StoreError};

/// Hard decompressed payload limit (8 MiB) to protect against gzip bombs.
const MAX_DECOMPRESSED_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone)]
pub struct AppState {
    pub store: Store,
    pub otlp_token: Arc<RwLock<String>>,
    pub token_path: Option<PathBuf>,
    pub otlp_port: u16,
    pub max_body_bytes: usize,
    pub tx: broadcast::Sender<LiveEvent>,
    pub seq: Arc<AtomicU64>,
    pub shutdown_rx: watch::Receiver<bool>,
}

impl AppState {
    pub fn new(store: Store, otlp_token: String, otlp_port: u16, max_body_bytes: usize) -> Self {
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        Self::with_shutdown(
            store,
            otlp_token,
            None,
            otlp_port,
            max_body_bytes,
            shutdown_rx,
        )
    }

    pub fn with_shutdown(
        store: Store,
        otlp_token: String,
        token_path: Option<PathBuf>,
        otlp_port: u16,
        max_body_bytes: usize,
        shutdown_rx: watch::Receiver<bool>,
    ) -> Self {
        let (tx, _rx) = broadcast::channel(512);
        Self {
            store,
            otlp_token: Arc::new(RwLock::new(otlp_token)),
            token_path,
            otlp_port,
            max_body_bytes,
            tx,
            seq: Arc::new(AtomicU64::new(1)),
            shutdown_rx,
        }
    }

    pub fn current_token(&self) -> String {
        self.otlp_token
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn ingest_events_blocking(
        &self,
        events: Vec<NormalizedEvent>,
    ) -> Result<usize, StoreError> {
        let recorded = self.store.record_events(&events)?;
        let count = recorded.len();
        for (session, ev) in recorded {
            let seq = self.seq.fetch_add(1, Ordering::Relaxed);
            let live = LiveEvent {
                seq,
                session_id: session.session_id,
                source: session.source,
                event_kind: ev.event_kind,
                status: session.status,
                project: session.project,
                branch: session.branch,
                title: session.title,
                model: session.model,
                occurred_at: ev.occurred_at,
            };
            let _ = self.tx.send(live);
        }
        Ok(count)
    }
}

/// Router exposed on `127.0.0.1:<port>` strictly for authenticated OTLP/HTTP ingest.
/// Authentication middleware runs BEFORE body extraction (`Bytes`) to avoid unauthenticated buffering.
/// Health checks live exclusively on the owner-only Unix Domain Socket.
pub fn otlp_router(state: AppState) -> Router {
    let limit = state.max_body_bytes;
    Router::new()
        .route("/v1/logs", post(ingest_logs))
        .route("/v1/traces", post(ingest_traces))
        .route("/v1/metrics", post(ingest_metrics))
        .layer(DefaultBodyLimit::max(limit))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            otlp_auth_middleware,
        ))
        .with_state(state)
}

async fn otlp_auth_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> impl IntoResponse {
    let expected = state.current_token();
    if let Err(reject) = verify_otlp_request(req.headers(), state.otlp_port, &expected) {
        let code = match reject {
            AuthReject::BrowserOriginForbidden | AuthReject::InvalidHost => StatusCode::FORBIDDEN,
            AuthReject::MissingOrInvalidBearer => StatusCode::UNAUTHORIZED,
        };
        return (code, Json(json!({"error": format!("{reject:?}")}))).into_response();
    }
    next.run(req).await
}

/// Router exposed strictly on the owner-only Unix Domain Socket (`chmod 0600`) for queries,
/// hook emission, live token reload, and SSE live feed. Never reachable from web browsers.
pub fn control_router(state: AppState) -> Router {
    let limit = state.max_body_bytes;
    Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/emit", post(ingest_emit))
        .route("/v1/token/reload", post(reload_token))
        .route("/v1/sessions", get(list_sessions))
        .route("/v1/sessions/{id}", get(get_session))
        .route("/v1/usage", get(get_usage))
        .route("/v1/digest", get(get_digest))
        .route("/v1/events/stream", get(stream_sse))
        .layer(DefaultBodyLimit::max(limit))
        .with_state(state)
}

pub async fn run_daemon(
    cfg: AppConfig,
    store: Store,
    otlp_token: String,
    t3_sync_enabled: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    cfg.ensure_dirs()?;
    let addr = AppConfig::validate_bind_addr(cfg.otlp_addr)?;

    // Check if another daemon is already alive on the Unix socket before binding anything.
    #[cfg(unix)]
    prepare_unix_socket_safe(&cfg.socket_path)?;

    let listener = TcpListener::bind(addr).await?;
    let bound_port = listener.local_addr()?.port();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let state = AppState::with_shutdown(
        store.clone(),
        otlp_token,
        Some(cfg.token_path.clone()),
        bound_port,
        cfg.max_body_bytes,
        shutdown_rx.clone(),
    );

    // Spawn shared shutdown listener so both servers and all SSE streams exit promptly.
    let sig_tx = shutdown_tx.clone();
    tokio::spawn(async move {
        shutdown_signal().await;
        let _ = sig_tx.send(true);
    });

    // Periodic TTL retention purge (runs inside spawn_blocking).
    let bg_store = store.clone();
    let retention_days = cfg.retention_days;
    let mut purge_shutdown = shutdown_rx.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(3600));
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    let st = bg_store.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        if let Err(e) = st.purge_older_than(retention_days) {
                            tracing::warn!("retention purge failed: {e}");
                        }
                    }).await;
                }
                _ = purge_shutdown.changed() => break,
            }
        }
    });

    // Optional T3 Code read-only SQLite sync (logs first error at WARN).
    if t3_sync_enabled && let Some(t3_path) = cfg.t3_db_path.clone() {
        let sync_state = state.clone();
        let interval_secs = cfg.t3_sync_interval_secs.max(2);
        let mut t3_shutdown = shutdown_rx.clone();
        let warned = Arc::new(AtomicBool::new(false));
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(interval_secs));
            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        let path = t3_path.clone();
                        let st = sync_state.clone();
                        let w = warned.clone();
                        let res = tokio::task::spawn_blocking(move || {
                            crate::t3_sync::sync_t3_db(&path, &st.store, &st.tx, &st.seq, retention_days)
                        }).await;
                        match res {
                            Ok(Ok(_)) => { w.store(false, Ordering::Relaxed); }
                            Ok(Err(e)) => {
                                if !w.swap(true, Ordering::Relaxed) {
                                    tracing::warn!("t3_sync error (will retry quietly): {e}");
                                }
                            }
                            Err(e) => tracing::warn!("t3_sync join error: {e}"),
                        }
                    }
                    _ = t3_shutdown.changed() => break,
                }
            }
        });
    }

    let otlp_app = otlp_router(state.clone());
    let otlp_stop = shutdown_rx.clone();
    let otlp_fut = async move {
        axum::serve(listener, otlp_app)
            .with_graceful_shutdown(wait_shutdown(otlp_stop))
            .await
    };

    #[cfg(unix)]
    {
        let sock_path = cfg.socket_path.clone();
        let unix_listener = tokio::net::UnixListener::bind(&sock_path)?;
        set_file_mode_0600(&sock_path)?;
        let ctrl_app = control_router(state);

        tracing::info!(
            "sessd listening: otlp=http://{} control=unix://{}",
            addr,
            sock_path.display()
        );

        let ctrl_stop = shutdown_rx.clone();
        let ctrl_fut = async move {
            axum::serve(unix_listener, ctrl_app)
                .with_graceful_shutdown(wait_shutdown(ctrl_stop))
                .await
        };

        let _ = tokio::join!(otlp_fut, ctrl_fut);
        // Clean up socket only if it is still a socket file.
        if let Ok(meta) = std::fs::symlink_metadata(&sock_path) {
            use std::os::unix::fs::FileTypeExt;
            if meta.file_type().is_socket() {
                let _ = std::fs::remove_file(&sock_path);
            }
        }
    }

    #[cfg(not(unix))]
    {
        tracing::info!("sessd listening: otlp=http://{}", addr);
        otlp_fut.await?;
    }

    Ok(())
}

/// Ensures no live daemon already owns `path`, verifies it is a stale socket (never unlinks regular files
/// or symlinks), and removes only verified stale sockets.
#[cfg(unix)]
fn prepare_unix_socket_safe(path: &Path) -> Result<(), std::io::Error> {
    use std::os::unix::fs::FileTypeExt;
    if let Some(parent) = path.parent() {
        crate::config::create_private_dir(parent)?;
    }
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_socket() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    format!("refusing to remove non-socket path: {}", path.display()),
                ));
            }
            // Probe whether a live daemon is actively listening on this socket.
            if std::os::unix::net::UnixStream::connect(path).is_ok() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AddrInUse,
                    format!(
                        "another sessd daemon is already running at {}",
                        path.display()
                    ),
                ));
            }
            std::fs::remove_file(path)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    Ok(())
}

async fn wait_shutdown(mut rx: watch::Receiver<bool>) {
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            break;
        }
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

async fn healthz() -> impl IntoResponse {
    Json(json!({"status": "ok"}))
}

async fn reload_token(State(state): State<AppState>) -> impl IntoResponse {
    let Some(path) = state.token_path.clone() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "token_path not configured"})),
        )
            .into_response();
    };
    let read_res = tokio::task::spawn_blocking(move || std::fs::read_to_string(&path)).await;
    let raw = match read_res {
        Ok(Ok(s)) => s.trim().to_string(),
        Ok(Err(e)) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": format!("failed to read token file: {e}")})),
            )
                .into_response();
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": format!("task error: {e}")})),
            )
                .into_response();
        }
    };
    if !is_valid_hex_token(&raw) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "token file does not contain a valid 64-char hex token"})),
        )
            .into_response();
    }
    match state.otlp_token.write() {
        Ok(mut guard) => {
            *guard = raw;
            (StatusCode::OK, Json(json!({"reloaded": true}))).into_response()
        }
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "token lock poisoned"})),
        )
            .into_response(),
    }
}

async fn ingest_logs(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    handle_otlp(state, headers, body, parse_otlp_logs).await
}

async fn ingest_traces(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    handle_otlp(state, headers, body, parse_otlp_traces).await
}

async fn ingest_metrics(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    handle_otlp(state, headers, body, parse_otlp_metrics).await
}

async fn handle_otlp<F>(
    state: AppState,
    headers: HeaderMap,
    body: Bytes,
    parser: F,
) -> impl IntoResponse
where
    F: Fn(&Value) -> ParseReport + Send + 'static,
{
    let content_type = headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/json")
        .to_ascii_lowercase();
    if !content_type.contains("json") {
        return (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Json(json!({"error": "only application/json OTLP/HTTP is supported; set protocol=http/json"})),
        )
            .into_response();
    }

    let encoding = headers
        .get("content-encoding")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();

    // Offload gzip decompression, JSON parsing, and SQLite write to blocking pool so async workers never stall.
    let res = tokio::task::spawn_blocking(
        move || -> Result<(usize, usize, bool), (StatusCode, String)> {
            let raw = decode_body(&encoding, &body)?;
            let value: Value = serde_json::from_slice(&raw)
                .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid json: {e}")))?;
            let report = parser(&value);
            let accepted = state.ingest_events_blocking(report.events).map_err(|e| {
                let code = if e.is_busy() {
                    StatusCode::SERVICE_UNAVAILABLE
                } else {
                    StatusCode::INTERNAL_SERVER_ERROR
                };
                (code, e.to_string())
            })?;
            Ok((accepted, report.dropped_noise, report.truncated))
        },
    )
    .await;

    match res {
        Ok(Ok((accepted, dropped, truncated))) => (
            StatusCode::OK,
            Json(json!({
                "partialSuccess": {},
                "sessd": {
                    "accepted": accepted,
                    "droppedNoise": dropped,
                    "truncated": truncated
                }
            })),
        )
            .into_response(),
        Ok(Err((code, msg))) => (code, Json(json!({"error": msg}))).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": format!("worker error: {e}")})),
        )
            .into_response(),
    }
}

fn decode_body(enc: &str, body: &Bytes) -> Result<Vec<u8>, (StatusCode, String)> {
    if enc == "gzip" {
        let mut decoder = GzDecoder::new(body.as_ref()).take((MAX_DECOMPRESSED_BYTES + 1) as u64);
        let mut out = Vec::new();
        decoder
            .read_to_end(&mut out)
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("gzip decode failed: {e}")))?;
        if out.len() > MAX_DECOMPRESSED_BYTES {
            return Err((
                StatusCode::PAYLOAD_TOO_LARGE,
                "decompressed payload exceeds safety limit".into(),
            ));
        }
        Ok(out)
    } else if enc.is_empty() || enc == "identity" {
        Ok(body.to_vec())
    } else {
        Err((
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            format!("unsupported content-encoding: {enc}"),
        ))
    }
}

async fn ingest_emit(
    State(state): State<AppState>,
    Json(event): Json<NormalizedEvent>,
) -> impl IntoResponse {
    let res = tokio::task::spawn_blocking(move || state.ingest_events_blocking(vec![event])).await;
    match res {
        Ok(Ok(accepted)) => (StatusCode::OK, Json(json!({"accepted": accepted}))).into_response(),
        Ok(Err(e)) => {
            let code = if e.is_busy() {
                StatusCode::SERVICE_UNAVAILABLE
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            };
            (code, Json(json!({"error": e.to_string()}))).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct ListParams {
    source: Option<String>,
    status: Option<String>,
    project: Option<String>,
    hours: Option<i64>,
    limit: Option<usize>,
}

async fn list_sessions(
    State(state): State<AppState>,
    Query(p): Query<ListParams>,
) -> impl IntoResponse {
    let q = SessionQuery {
        source: p.source.as_deref().map(SourceKind::from_str_lossy),
        status: p.status.as_deref().map(SessionStatus::from_str_lossy),
        project: p.project,
        since: p.hours.map(|h| {
            Timestamp::now()
                .checked_sub(SignedDuration::from_hours(h.max(1)))
                .unwrap_or_else(|_| Timestamp::now())
        }),
        limit: p.limit.unwrap_or(50),
    };
    let store = state.store.clone();
    match tokio::task::spawn_blocking(move || store.list_sessions(&q)).await {
        Ok(Ok(sessions)) => (StatusCode::OK, Json(json!({"sessions": sessions}))).into_response(),
        Ok(Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

async fn get_session(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
) -> impl IntoResponse {
    let store = state.store.clone();
    match tokio::task::spawn_blocking(move || store.get_session(&id, 100)).await {
        Ok(Ok(Some((session, events)))) => (
            StatusCode::OK,
            Json(json!({"session": session, "events": events})),
        )
            .into_response(),
        Ok(Ok(None)) => {
            (StatusCode::NOT_FOUND, Json(json!({"error": "not found"}))).into_response()
        }
        Ok(Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct UsageParams {
    days: Option<i64>,
}

async fn get_usage(
    State(state): State<AppState>,
    Query(p): Query<UsageParams>,
) -> impl IntoResponse {
    let store = state.store.clone();
    let days = p.days.unwrap_or(7);
    match tokio::task::spawn_blocking(move || store.usage_rollups(days)).await {
        Ok(Ok(rollups)) => (StatusCode::OK, Json(json!({"usage": rollups}))).into_response(),
        Ok(Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct DigestParams {
    hours: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct DigestSummary {
    pub since: String,
    pub total_sessions: usize,
    pub total_turns: i64,
    pub total_errors: i64,
    pub total_input_tokens: i64,
    pub total_output_tokens: i64,
    pub sessions: Vec<crate::model::Session>,
}

async fn get_digest(
    State(state): State<AppState>,
    Query(p): Query<DigestParams>,
) -> impl IntoResponse {
    let hours = p.hours.unwrap_or(24).clamp(1, 720);
    let since = Timestamp::now()
        .checked_sub(SignedDuration::from_hours(hours))
        .unwrap_or_else(|_| Timestamp::now());
    let q = SessionQuery {
        since: Some(since),
        limit: 200,
        ..Default::default()
    };
    let store = state.store.clone();
    match tokio::task::spawn_blocking(move || store.list_sessions(&q)).await {
        Ok(Ok(sessions)) => {
            let summary = DigestSummary {
                since: since.to_string(),
                total_sessions: sessions.len(),
                total_turns: sessions.iter().map(|s| s.turn_count).sum(),
                total_errors: sessions.iter().map(|s| s.error_count).sum(),
                total_input_tokens: sessions.iter().map(|s| s.input_tokens).sum(),
                total_output_tokens: sessions.iter().map(|s| s.output_tokens).sum(),
                sessions,
            };
            (StatusCode::OK, Json(summary)).into_response()
        }
        Ok(Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

async fn stream_sse(
    State(state): State<AppState>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let rx = state.tx.subscribe();
    let mut shutdown = state.shutdown_rx.clone();

    let (out_tx, out_rx) = tokio::sync::mpsc::channel::<Result<Event, Infallible>>(64);
    tokio::spawn(async move {
        let mut bstream = BroadcastStream::new(rx);
        if *shutdown.borrow() {
            return;
        }
        loop {
            tokio::select! {
                res = shutdown.changed() => {
                    if res.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                item = bstream.next() => {
                    match item {
                        Some(Ok(ev)) => {
                            let data = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".into());
                            if out_tx.send(Ok(Event::default().event("session").data(data))).await.is_err() {
                                break;
                            }
                        }
                        Some(Err(BroadcastStreamRecvError::Lagged(skipped))) => {
                            let data = json!({"skipped": skipped}).to_string();
                            if out_tx.send(Ok(Event::default().event("lagged").data(data))).await.is_err() {
                                break;
                            }
                        }
                        None => break,
                    }
                }
            }
        }
    });

    let stream = tokio_stream::wrappers::ReceiverStream::new(out_rx);
    Sse::new(stream).keep_alive(KeepAlive::default())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    #[tokio::test]
    async fn enforces_zero_trust_headers_before_body_and_no_tcp_healthz() {
        let store = Store::open_in_memory().unwrap();
        let app = otlp_router(AppState::new(
            store,
            "tok_secret_123456".into(),
            4318,
            1024 * 1024,
        ));

        // 0. TCP /healthz must NOT exist unauthenticated
        let req = Request::builder()
            .method("GET")
            .uri("/healthz")
            .header("host", "127.0.0.1:4318")
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // 1. Missing token -> 401
        let req = Request::builder()
            .method("POST")
            .uri("/v1/logs")
            .header("host", "127.0.0.1:4318")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"resourceLogs":[]}"#))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // 2. Browser Origin header -> 403 even with valid token
        let req = Request::builder()
            .method("POST")
            .uri("/v1/logs")
            .header("host", "127.0.0.1:4318")
            .header("origin", "https://attacker.example")
            .header("authorization", "Bearer tok_secret_123456")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"resourceLogs":[]}"#))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // 3. DNS rebinding Host header -> 403
        let req = Request::builder()
            .method("POST")
            .uri("/v1/logs")
            .header("host", "evil.example:4318")
            .header("authorization", "Bearer tok_secret_123456")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"resourceLogs":[]}"#))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // 4. Valid loopback Host + Bearer token -> 200
        let req = Request::builder()
            .method("POST")
            .uri("/v1/logs")
            .header("host", "127.0.0.1:4318")
            .header("authorization", "Bearer tok_secret_123456")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"resourceLogs":[]}"#))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn live_token_reload_revokes_previous_token() {
        let tmp = tempfile::tempdir().unwrap();
        let tok_path = tmp.path().join("otlp.token");
        let t1 = "a".repeat(64);
        let t2 = "b".repeat(64);
        std::fs::write(&tok_path, format!("{t1}\n")).unwrap();

        let store = Store::open_in_memory().unwrap();
        let (_stx, srx) = watch::channel(false);
        let state = AppState::with_shutdown(
            store,
            t1.clone(),
            Some(tok_path.clone()),
            4318,
            1024 * 1024,
            srx,
        );
        let otlp = otlp_router(state.clone());
        let ctrl = control_router(state);

        // Rotate on disk and trigger reload via control router
        std::fs::write(&tok_path, format!("{t2}\n")).unwrap();
        let reload_req = Request::builder()
            .method("POST")
            .uri("/v1/token/reload")
            .body(Body::empty())
            .unwrap();
        let r = ctrl.oneshot(reload_req).await.unwrap();
        assert_eq!(r.status(), StatusCode::OK);

        // Old token rejected, new token accepted
        let old_req = Request::builder()
            .method("POST")
            .uri("/v1/logs")
            .header("host", "127.0.0.1:4318")
            .header("authorization", format!("Bearer {t1}"))
            .header("content-type", "application/json")
            .body(Body::from(r#"{"resourceLogs":[]}"#))
            .unwrap();
        assert_eq!(
            otlp.clone().oneshot(old_req).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );

        let new_req = Request::builder()
            .method("POST")
            .uri("/v1/logs")
            .header("host", "127.0.0.1:4318")
            .header("authorization", format!("Bearer {t2}"))
            .header("content-type", "application/json")
            .body(Body::from(r#"{"resourceLogs":[]}"#))
            .unwrap();
        assert_eq!(
            otlp.oneshot(new_req).await.unwrap().status(),
            StatusCode::OK
        );
    }
}
