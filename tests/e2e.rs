#![forbid(unsafe_code)]

use std::io::Write;
use std::sync::atomic::AtomicU64;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use flate2::Compression;
use flate2::write::GzEncoder;
use jiff::Timestamp;
use serde_json::{Value, json};
use sessd::mcp::handle_mcp_request;
use sessd::model::{NormalizedEvent, SessionQuery, SessionStatus, SourceKind};
use sessd::server::{AppState, control_router, otlp_router};
use sessd::store::Store;
use sessd::t3_sync::sync_t3_db;
use tokio::sync::broadcast;
use tower::ServiceExt;

#[tokio::test]
async fn e2e_gzip_otlp_ingest_dedups_correlates_v2_t3_and_projects_metadata_only_mcp() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("sessd.sqlite");
    let store = Store::open(&db_path).unwrap();
    let token = "a".repeat(64);
    let state = AppState::new(store.clone(), token.clone(), 4318, 2 * 1024 * 1024);
    let mut rx = state.tx.subscribe();

    // 1. Send gzip-compressed real Codex OTLP JSON payload with PII + token counts
    let codex_payload = json!({
        "resourceLogs": [{
            "resource": {
                "attributes": [
                    {"key": "service.name", "value": {"stringValue": "codex_exec"}}
                ]
            },
            "scopeLogs": [{
                "scope": {"name": "codex_otel.log_only"},
                "logRecords": [{
                    "timeUnixNano": "0",
                    "observedTimeUnixNano": "1798261321105458000",
                    "attributes": [
                        {"key": "event.name", "value": {"stringValue": "codex.sse_event"}},
                        {"key": "event.kind", "value": {"stringValue": "response.completed"}},
                        {"key": "conversation.id", "value": {"stringValue": "codex-conv-42"}},
                        {"key": "model", "value": {"stringValue": "gpt-6.3-astra"}},
                        {"key": "auth_mode", "value": {"stringValue": "Chatgpt"}},
                        {"key": "user.email", "value": {"stringValue": "private@example.com"}},
                        {"key": "input_token_count", "value": {"stringValue": "12000"}},
                        {"key": "output_token_count", "value": {"stringValue": "450"}},
                        {"key": "cached_token_count", "value": {"intValue": "8000"}}
                    ]
                }]
            }]
        }]
    });
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(codex_payload.to_string().as_bytes()).unwrap();
    let gz_bytes = enc.finish().unwrap();

    let otlp_app = otlp_router(state.clone());
    for _ in 0..2 {
        // Send twice to prove idempotent deduplication (no token double-counting!)
        let req = Request::builder()
            .method("POST")
            .uri("/v1/logs")
            .header("host", "127.0.0.1:4318")
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .header("content-encoding", "gzip")
            .body(Body::from(gz_bytes.clone()))
            .unwrap();
        let resp = otlp_app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    // Live feed received exactly ONE event
    let live = rx.try_recv().expect("expected live feed event");
    assert_eq!(live.session_id, "codex-conv-42");
    assert_eq!(live.source, SourceKind::Codex);
    assert!(rx.try_recv().is_err());

    // 2. Correlate with realistic v2-only T3 Code read-only SQLite fixture
    let t3_path = tmp.path().join("statev2.sqlite");
    let now_s = Timestamp::now().to_string();
    let conn = rusqlite::Connection::open(&t3_path).unwrap();
    conn.execute_batch(&format!(
        r#"
        CREATE TABLE projection_projects (project_id TEXT PRIMARY KEY, title TEXT, workspace_root TEXT);
        CREATE TABLE orchestration_v2_projection_threads (
            thread_id TEXT PRIMARY KEY, project_id TEXT, title TEXT, default_provider TEXT,
            provider_instance_id TEXT, created_at TEXT, updated_at TEXT, archived_at TEXT,
            deleted_at TEXT, payload_json TEXT
        );
        CREATE TABLE orchestration_v2_projection_provider_sessions (
            provider_session_id TEXT PRIMARY KEY, thread_id TEXT, provider TEXT,
            status TEXT, model TEXT, updated_at TEXT
        );
        CREATE TABLE orchestration_v2_projection_provider_threads (
            provider_thread_id TEXT PRIMARY KEY, thread_id TEXT, updated_at TEXT, payload_json TEXT
        );
        INSERT INTO projection_projects VALUES ('p1', 'sessd', '/Users/secret-home/sessd');
        INSERT INTO orchestration_v2_projection_threads VALUES (
            't3-thread-9', 'p1', 'Implement zero-trust OTLP', 'codex', 'ChatGPT - Home',
            '{now_s}', '{now_s}', NULL, NULL,
            '{{"branch":"feat/otlp","lineage":{{"parentThreadId":"t3-parent-1"}},"modelSelection":{{"model":"gpt-6.3-astra"}},"linkedPullRequest":{{"url":"https://github.com/hiroyannnn/sessd/pull/1"}}}}'
        );
        INSERT INTO orchestration_v2_projection_provider_sessions VALUES (
            'ps-9', 't3-thread-9', 'codex', 'idle', 'gpt-6.3-astra', '{now_s}'
        );
        INSERT INTO orchestration_v2_projection_provider_threads VALUES (
            'pt-9', 't3-thread-9', '{now_s}',
            '{{"nativeThreadRef":{{"nativeId":"codex-conv-42"}}}}'
        );
        "#
    ))
    .unwrap();
    drop(conn);

    let (tx2, _rx2) = broadcast::channel(16);
    let seq2 = AtomicU64::new(1);
    sync_t3_db(&t3_path, &store, &tx2, &seq2, 30).unwrap();

    // Verify OTLP token counts (not doubled!) AND T3 v2 metadata merged onto the single session row
    let sessions = store.list_sessions(&SessionQuery::default()).unwrap();
    assert_eq!(sessions.len(), 1);
    let s = &sessions[0];
    assert_eq!(s.session_id, "codex-conv-42");
    assert_eq!(s.input_tokens, 12_000);
    assert_eq!(s.output_tokens, 450);
    assert_eq!(s.cached_tokens, 8_000);
    assert_eq!(s.project.as_deref(), Some("sessd"));
    assert_eq!(s.branch.as_deref(), Some("feat/otlp"));
    assert_eq!(s.provider_instance.as_deref(), Some("ChatGPT - Home"));
    assert_eq!(s.parent_session_id.as_deref(), Some("t3-parent-1"));
    assert_eq!(s.t3_thread_id.as_deref(), Some("t3-thread-9"));

    // 3. Control router `/v1/emit` works for Hook events (e.g., Antigravity)
    let ctrl_app = control_router(state.clone());
    let hook_ev = NormalizedEvent {
        event_id: Some("hook:unique-7".into()),
        session_id: "agy-sess-7".into(),
        source: SourceKind::Antigravity,
        event_kind: "hook.stop".into(),
        provider: Some("google".into()),
        provider_instance: Some("antigravity".into()),
        model: Some("gemini-4-neon".into()),
        title: Some("Design review".into()),
        project: Some("sessd".into()),
        repo_path: Some("/Users/secret-home/sessd".into()),
        branch: Some("main".into()),
        worktree_path: None,
        status: Some(SessionStatus::Done),
        parent_session_id: None,
        t3_thread_id: None,
        linked_pr_url: None,
        tool_name: None,
        event_status: Some("ok".into()),
        duration_ms: Some(420),
        input_tokens: 0,
        output_tokens: 0,
        cached_tokens: 0,
        reasoning_tokens: 0,
        is_turn_complete: true,
        is_error: false,
        summary: Some("internal secret summary".into()),
        occurred_at: Timestamp::now(),
    };
    let emit_req = Request::builder()
        .method("POST")
        .uri("/v1/emit")
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&hook_ev).unwrap()))
        .unwrap();
    let emit_resp = ctrl_app.oneshot(emit_req).await.unwrap();
    assert_eq!(emit_resp.status(), StatusCode::OK);

    // 4. Read-only MCP connection returns projected metadata ONLY (no PII, no local paths, no free-form summary!)
    let ro_store = Store::open_read_only(&db_path).unwrap();
    let mcp_req = json!({
        "jsonrpc": "2.0",
        "id": 99,
        "method": "tools/call",
        "params": {
            "name": "get_session",
            "arguments": { "session_id": "t3-thread-9" }
        }
    });
    let mcp_resp = handle_mcp_request(&ro_store, &mcp_req).unwrap();
    let text = mcp_resp
        .pointer("/result/content/0/text")
        .and_then(Value::as_str)
        .unwrap();
    assert!(text.contains("codex-conv-42"));
    assert!(text.contains("feat/otlp"));
    assert!(!text.contains("private@example.com"));
    assert!(!text.contains("/Users/secret-home"));
    assert!(!text.contains("internal secret summary"));
}

#[test]
fn doctor_cli_stays_healthy_when_claude_otlp_is_unconfigured() {
    let home = tempfile::tempdir().unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_sessd"))
        .args(["doctor", "--json"])
        .env_clear()
        .env("HOME", home.path())
        .output()
        .unwrap();
    assert!(out.status.success());
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["healthy"], true);
    let check = report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "claude_otlp")
        .expect("claude_otlp check");
    assert_eq!(check["status"], "warn");
}
