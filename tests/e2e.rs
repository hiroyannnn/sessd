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

const HEX_TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn claude_otlp_env() -> Value {
    json!({
        "CLAUDE_CODE_ENABLE_TELEMETRY": "1",
        "OTEL_LOGS_EXPORTER": "otlp",
        "OTEL_METRICS_EXPORTER": "otlp",
        "OTEL_EXPORTER_OTLP_PROTOCOL": "http/json",
        "OTEL_EXPORTER_OTLP_ENDPOINT": "http://127.0.0.1:4318",
        "OTEL_EXPORTER_OTLP_HEADERS": format!("Authorization=Bearer {HEX_TOKEN}"),
    })
}

fn claude_settings_with(key: &str, value: Value) -> String {
    let mut env = claude_otlp_env();
    env[key] = value;
    json!({ "env": env }).to_string()
}

struct DoctorRun {
    exit_code: Option<i32>,
    report: Value,
    output: String,
}

impl DoctorRun {
    fn status(&self, name: &str) -> Option<&str> {
        self.report["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == name)
            .and_then(|c| c["status"].as_str())
    }
}

/// Runs the real binary in an isolated home. `output` holds the text and JSON reports together.
fn run_doctor_cli(settings: Option<&str>, shell_env: &Value) -> DoctorRun {
    run_doctor_cli_with(".claude/settings.json", settings, shell_env)
}

fn run_doctor_cli_with(config: &str, text: Option<&str>, shell_env: &Value) -> DoctorRun {
    let home = tempfile::tempdir().unwrap();
    let config_path = home.path().join(config);
    if let Some(text) = text {
        std::fs::create_dir(config_path.parent().unwrap()).unwrap();
        std::fs::write(&config_path, text).unwrap();
    }
    let run = |args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_sessd"))
            .args(args)
            .env_clear()
            .envs(
                shell_env
                    .as_object()
                    .into_iter()
                    .flatten()
                    .map(|(k, v)| (k, v.as_str().unwrap())),
            )
            .env("HOME", home.path())
            .output()
            .unwrap()
    };
    let text = run(&["doctor"]);
    let json = run(&["doctor", "--json"]);
    assert_eq!(text.status.code(), json.status.code());
    let mut output = String::new();
    for bytes in [&text.stdout, &text.stderr, &json.stdout, &json.stderr] {
        output.push_str(std::str::from_utf8(bytes).unwrap());
    }
    assert!(
        !output.contains(config_path.to_str().unwrap()),
        "leaked the settings path: {output}"
    );
    assert!(!output.contains(HEX_TOKEN), "leaked the token: {output}");
    DoctorRun {
        exit_code: json.status.code(),
        report: serde_json::from_slice(&json.stdout).unwrap(),
        output,
    }
}

#[test]
fn doctor_cli_stays_healthy_when_claude_otlp_is_unconfigured() {
    let run = run_doctor_cli(None, &Value::Null);
    assert_eq!(run.exit_code, Some(0));
    assert_eq!(run.report["healthy"], true);
    assert_eq!(run.status("claude_otlp"), Some("warn"));
    assert_eq!(run.status("claude_settings"), None);
}

#[test]
fn doctor_cli_never_prints_endpoint_credentials() {
    for endpoint in [
        "http://userCanary:pwCanary,other@127.0.0.1:4318",
        "http://userCanary:pw/Canary@127.0.0.1:4318",
        "https://userCanary:pw Canary@collector.example:4318",
    ] {
        let settings = claude_settings_with("OTEL_EXPORTER_OTLP_ENDPOINT", json!(endpoint));
        let run = run_doctor_cli(Some(&settings), &Value::Null);
        assert_eq!(run.exit_code, Some(1));
        assert_eq!(run.status("claude_settings"), Some("fail"));
        assert_eq!(run.status("claude_otlp"), Some("warn"));
        assert!(!run.output.contains("Canary"), "{}", run.output);

        let shell = json!({ "OTEL_EXPORTER_OTLP_ENDPOINT": endpoint });
        let run = run_doctor_cli(None, &shell);
        assert_eq!(run.exit_code, Some(1));
        assert!(!run.output.contains("Canary"), "{}", run.output);
    }
}

#[test]
fn doctor_cli_ignores_urls_outside_endpoint_keys() {
    let settings = claude_settings_with(
        "OTEL_EXPORTER_OTLP_HEADERS",
        json!(format!(
            "x-endpoint=https://userCanary.example/?k=v,Authorization=Bearer {HEX_TOKEN}"
        )),
    );
    let run = run_doctor_cli(Some(&settings), &Value::Null);
    assert_eq!(run.exit_code, Some(0), "{}", run.output);
    assert_eq!(run.status("claude_settings"), Some("ok"));
    assert_eq!(run.status("claude_otlp"), Some("ok"));
    assert!(!run.output.contains("Canary"));
}

#[test]
fn doctor_cli_does_not_scan_broken_settings_for_urls() {
    let broken = r#"{"env":{"OTEL_EXPORTER_OTLP_ENDPOINT":"http://userCanary:pwCanary,x@h:1",,"#;
    let run = run_doctor_cli(Some(broken), &claude_otlp_env());
    assert_eq!(run.exit_code, Some(0), "{}", run.output);
    assert_eq!(run.status("claude_settings"), Some("warn"));
    assert_eq!(run.status("claude_otlp"), Some("warn"));
    assert!(!run.output.contains("Canary"));
}

#[test]
fn doctor_cli_accepts_ipv6_loopback() {
    let settings = claude_settings_with("OTEL_EXPORTER_OTLP_ENDPOINT", json!("http://[::1]:4318"));
    let run = run_doctor_cli(Some(&settings), &Value::Null);
    assert_eq!(run.exit_code, Some(0), "{}", run.output);
    assert_eq!(run.status("claude_settings"), Some("ok"));
    assert_eq!(run.status("claude_otlp"), Some("ok"));
}

#[test]
fn doctor_cli_warns_when_setup_placeholder_is_pasted_unchanged() {
    let home = tempfile::tempdir().unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_sessd"))
        .args(["setup", "claude"])
        .env_clear()
        .env("HOME", home.path())
        .output()
        .unwrap();
    let env: serde_json::Map<String, Value> = std::str::from_utf8(&out.stdout)
        .unwrap()
        .lines()
        .filter_map(|line| line.strip_prefix("export ")?.split_once('='))
        .map(|(k, v)| (k.to_string(), json!(v.trim_matches('"'))))
        .collect();
    assert!(!env.is_empty());
    let run = run_doctor_cli(Some(&json!({ "env": env }).to_string()), &Value::Null);
    assert_eq!(run.exit_code, Some(0));
    assert_eq!(run.status("claude_otlp"), Some("warn"), "{}", run.output);
}

#[test]
fn doctor_cli_reports_malformed_settings_even_when_shell_env_is_complete() {
    for settings in [
        "[]".to_string(),
        r#"{"env":[]}"#.to_string(),
        r#"{"env":"invalid"}"#.to_string(),
        r#"{"env":null}"#.to_string(),
        claude_settings_with("CLAUDE_CODE_ENABLE_TELEMETRY", json!(1)),
        claude_settings_with("CLAUDE_CODE_ENABLE_TELEMETRY", json!(true)),
        claude_settings_with("CLAUDE_CODE_ENABLE_TELEMETRY", Value::Null),
        claude_settings_with("UNRELATED", json!(1)),
    ] {
        let run = run_doctor_cli(Some(&settings), &claude_otlp_env());
        assert_eq!(run.exit_code, Some(0), "{settings}");
        assert_eq!(run.status("claude_otlp"), Some("warn"), "{settings}");
    }
}

#[test]
fn doctor_cli_rejects_invalid_ports_and_repeated_slashes() {
    for endpoint in [
        "http://localhost:0",
        "http://localhost:+4318",
        "http://localhost:65536",
        "http://localhost:4318///",
    ] {
        let settings = claude_settings_with("OTEL_EXPORTER_OTLP_ENDPOINT", json!(endpoint));
        let run = run_doctor_cli(Some(&settings), &Value::Null);
        assert_eq!(run.status("claude_otlp"), Some("warn"), "{endpoint}");
    }
}

const EXTERNAL: &str = "https://collector.example.com:4318";
const LOOPBACK: &str = "http://127.0.0.1:4318";

#[test]
fn doctor_cli_judges_gemini_by_its_otlp_endpoint_only() {
    for (otlp, other, status, exit_code) in [
        (EXTERNAL, LOOPBACK, "fail", 1),
        (LOOPBACK, EXTERNAL, "ok", 0),
    ] {
        let settings = format!(
            r#"{{"telemetry":{{"enabled":true,"otlpEndpoint":"{otlp}"}},"mcpServers":{{"demo":{{"httpUrl":"{other}"}}}}}}"#
        );
        let run = run_doctor_cli_with(".gemini/settings.json", Some(&settings), &Value::Null);
        assert_eq!(run.status("gemini_settings"), Some(status), "{settings}");
        assert_eq!(run.exit_code, Some(exit_code), "{settings}");
    }
}

#[test]
fn doctor_cli_does_not_scan_broken_gemini_settings_for_urls() {
    let broken = r#"{"telemetry":{"otlpEndpoint":"http://userCanary:pwCanary,x@h:1",,"#;
    let run = run_doctor_cli_with(".gemini/settings.json", Some(broken), &Value::Null);
    assert_eq!(run.status("gemini_settings"), Some("warn"));
    assert_eq!(run.exit_code, Some(0));
    assert!(!run.output.contains("Canary"), "{}", run.output);
}

#[test]
fn doctor_cli_audits_gemini_settings_that_contain_comments() {
    for (otlp, status, exit_code) in [(EXTERNAL, "fail", 1), (LOOPBACK, "ok", 0)] {
        let settings = format!(
            r#"// Add to ~/.gemini/settings.json
{{
  /* "telemetry": {{ "otlpEndpoint": "http://ignored.example" }}, */
  "note": "escaped \" quote // not a comment /* nor this",
  "telemetry": {{ "otlpEndpoint": "{otlp}" }} // trailing
}}"#
        );
        let run = run_doctor_cli_with(".gemini/settings.json", Some(&settings), &Value::Null);
        assert_eq!(run.status("gemini_settings"), Some(status), "{settings}");
        assert_eq!(run.exit_code, Some(exit_code), "{settings}");
    }
}

#[test]
fn doctor_cli_judges_codex_by_its_endpoint_keys_only() {
    for (otlp, other, status, exit_code) in [
        (EXTERNAL, LOOPBACK, "fail", 1),
        (LOOPBACK, EXTERNAL, "ok", 0),
    ] {
        for config in [
            format!(
                r#"otel.exporter = {{ otlp-http = {{ endpoint = "{otlp}", headers = {{ Referer = "{other}" }} }} }}"#
            ),
            format!(
                r#"otel.exporter = {{ otlp-http = {{ headers = {{ Referer = "{other}" }}, endpoint = '{otlp}' }} }}"#
            ),
            format!(
                r#"otel.exporter.otlp-http = {{ "endpoint"="{otlp}", x-endpoint = "{other}" }}"#
            ),
            format!("[otel.exporter.otlp-http]\nendpoint = \"\"\"\n{otlp}\"\"\"\n"),
        ] {
            let run = run_doctor_cli_with(".codex/config.toml", Some(&config), &Value::Null);
            assert_eq!(run.status("codex_config"), Some(status), "{config}");
            assert_eq!(run.exit_code, Some(exit_code), "{config}");
        }
    }
}

#[test]
fn doctor_cli_explains_why_loopback_with_credentials_fails() {
    let url = "http://userCanary:pwCanary@127.0.0.1:4318";
    let claude = claude_settings_with("OTEL_EXPORTER_OTLP_ENDPOINT", json!(url));
    let gemini = json!({ "telemetry": { "otlpEndpoint": url } }).to_string();
    let codex = format!("otel.exporter.otlp-http.endpoint = \"{url}\"");
    let shell = json!({ "OTEL_EXPORTER_OTLP_ENDPOINT": url });
    for run in [
        run_doctor_cli(Some(&claude), &Value::Null),
        run_doctor_cli_with(".gemini/settings.json", Some(&gemini), &Value::Null),
        run_doctor_cli_with(".codex/config.toml", Some(&codex), &Value::Null),
        run_doctor_cli(None, &shell),
    ] {
        assert_eq!(run.exit_code, Some(1));
        assert!(
            run.output.contains("NON-LOOPBACK or invalid OTLP endpoint"),
            "{}",
            run.output
        );
        assert!(
            run.output
                .contains("http://127.0.0.1:4318, credentials in the URL are not allowed"),
            "{}",
            run.output
        );
        assert!(!run.output.contains("Canary"), "{}", run.output);
    }
}

fn run_doctor_on_codex(config: &str) -> DoctorRun {
    run_doctor_cli_with(".codex/config.toml", Some(config), &Value::Null)
}

#[test]
fn doctor_cli_reads_codex_triple_quoted_endpoints_to_their_end() {
    for endpoint in [
        "'''http://userCanary:1234'pw@127.0.0.1:4318/v1/logs'''",
        "'''http://127.0.0.1:4318'Canary@collector.example.com/v1/logs'''",
        r#""""http://userCanary:1234"pw@127.0.0.1:4318/v1/logs""""#,
        r#""""http://127.0.0.1:4318""Canary@collector.example.com""""#,
        "'''https://collector.example.com:4318/v1/logs'''",
    ] {
        let run = run_doctor_on_codex(&format!(
            "[otel.exporter.otlp-http]\nendpoint = {endpoint}\n"
        ));
        assert_eq!(run.status("codex_config"), Some("fail"), "{endpoint}");
        assert_eq!(run.exit_code, Some(1), "{endpoint}");
        assert!(!run.output.contains("Canary"), "{}", run.output);
        assert!(!run.output.contains("1234"), "{}", run.output);
    }
}

#[test]
fn doctor_cli_ignores_codex_endpoints_that_are_not_export_destinations() {
    for config in [
        r#"[otel]
exporter = { otlp-http = { headers = { endpoint = "https://a.example" }, endpoint = "http://127.0.0.1:4318" } }"#,
        r#"[otel.exporter.otlp-http]
# endpoint = "https://old.example"
endpoint = "http://127.0.0.1:4318" # endpoint = "https://old.example"
[otel.exporter.otlp-http.headers]
endpoint = "https://a.example"
[mcp_servers.demo]
endpoint = "https://a.example""#,
    ] {
        let run = run_doctor_on_codex(config);
        assert_eq!(run.status("codex_config"), Some("ok"), "{config}");
        assert_eq!(run.exit_code, Some(0), "{config}");
    }
}

#[test]
fn doctor_cli_audits_every_codex_exporter_in_any_table_notation() {
    for exporter in ["exporter", "trace_exporter", "metrics_exporter"] {
        for protocol in ["otlp-http", "otlp-grpc"] {
            for (url, status) in [(EXTERNAL, "fail"), (LOOPBACK, "ok")] {
                for config in [
                    format!("[otel.{exporter}.{protocol}]\nendpoint = \"{url}\"\n"),
                    format!("[otel]\n{exporter} = {{ {protocol} = {{ endpoint = \"{url}\" }} }}\n"),
                    format!("[otel]\n{exporter}.\"{protocol}\".endpoint = '{url}'\n"),
                ] {
                    let run = run_doctor_on_codex(&config);
                    assert_eq!(run.status("codex_config"), Some(status), "{config}");
                }
            }
        }
    }
}

#[test]
fn doctor_cli_warns_without_quoting_malformed_codex_config() {
    for config in [
        "[otel.exporter.otlp-http]\nendpoint = \"http://userCanary:pwCanary@h\n",
        "[otel.exporter.otlp-http]\nendpoint = '''http://userCanary:pwCanary@h''\n",
        "[otel.exporter.otlp-http]\nendpoint = http://userCanary:pwCanary@h\n",
        "[otel.exporter.otlp-http\nendpoint = \"http://userCanary:pwCanary@h\"\n",
    ] {
        let run = run_doctor_on_codex(config);
        assert_eq!(run.status("codex_config"), Some("warn"), "{config}");
        assert_eq!(run.exit_code, Some(0), "{config}");
        assert!(!run.output.contains("Canary"), "{}", run.output);
    }
}
