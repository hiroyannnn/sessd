use std::collections::HashMap;

use chrono::{DateTime, Utc};
use serde_json::Value;

use crate::model::{NormalizedEvent, SessionStatus, SourceKind};
use crate::security::{fingerprint_128, sanitize_short_text};

/// Hard cap on normalized events accepted from a single HTTP payload to bound CPU/DB cost.
pub const MAX_EVENTS_PER_REQUEST: usize = 500;

/// Result of parsing an OTLP JSON payload: allowlisted normalized events plus dropped noise count.
#[derive(Debug, Default)]
pub struct ParseReport {
    pub events: Vec<NormalizedEvent>,
    pub dropped_noise: usize,
    pub truncated: bool,
}

/// Parse OTLP/HTTP JSON `/v1/logs` with strict allowlist filtering.
/// Logs are the single source of truth for token accounting (metrics/traces never add tokens).
pub fn parse_otlp_logs(payload: &Value) -> ParseReport {
    let mut report = ParseReport::default();
    let Some(resource_logs) = payload.get("resourceLogs").and_then(Value::as_array) else {
        return report;
    };

    for rl in resource_logs {
        let res_attrs = extract_attrs(rl.pointer("/resource/attributes"));
        let service_name = res_attrs
            .get("service.name")
            .and_then(attr_as_str)
            .unwrap_or("unknown");
        let source = detect_source(service_name);

        let Some(scope_logs) = rl.get("scopeLogs").and_then(Value::as_array) else {
            continue;
        };
        for sl in scope_logs {
            let scope_name = sl
                .pointer("/scope/name")
                .and_then(Value::as_str)
                .unwrap_or("");
            let Some(records) = sl.get("logRecords").and_then(Value::as_array) else {
                continue;
            };

            for rec in records {
                if report.events.len() >= MAX_EVENTS_PER_REQUEST {
                    report.truncated = true;
                    return report;
                }
                let attrs = extract_attrs(rec.get("attributes"));
                let body_str = rec.get("body").and_then(attr_as_str).unwrap_or("");
                let event_name = attrs
                    .get("event.name")
                    .and_then(attr_as_str)
                    .unwrap_or(body_str);

                if !is_allowlisted_log(source, scope_name, event_name, &attrs) {
                    report.dropped_noise += 1;
                    continue;
                }

                let Some(session_id) = extract_session_id(&attrs, &res_attrs) else {
                    report.dropped_noise += 1;
                    continue;
                };

                let raw_ts_key = raw_timestamp_key(
                    rec.get("timeUnixNano"),
                    rec.get("observedTimeUnixNano"),
                    attrs.get("event.timestamp"),
                );
                let occurred_at = extract_timestamp(
                    rec.get("timeUnixNano"),
                    rec.get("observedTimeUnixNano"),
                    attrs.get("event.timestamp"),
                );

                let ev = normalize_log_record(
                    source,
                    service_name,
                    event_name,
                    session_id,
                    &attrs,
                    &res_attrs,
                    &raw_ts_key,
                    occurred_at,
                );
                report.events.push(ev);
            }
        }
    }
    report
}

/// Parse OTLP/HTTP JSON `/v1/traces` with strict allowlist: only GenAI / turn / tool spans are kept.
/// Token counts are intentionally 0 here so tokens are never double-counted with `/v1/logs`.
pub fn parse_otlp_traces(payload: &Value) -> ParseReport {
    let mut report = ParseReport::default();
    let Some(resource_spans) = payload.get("resourceSpans").and_then(Value::as_array) else {
        return report;
    };

    for rs in resource_spans {
        let res_attrs = extract_attrs(rs.pointer("/resource/attributes"));
        let service_name = res_attrs
            .get("service.name")
            .and_then(attr_as_str)
            .unwrap_or("unknown");
        let source = detect_source(service_name);

        let Some(scope_spans) = rs.get("scopeSpans").and_then(Value::as_array) else {
            continue;
        };
        for ss in scope_spans {
            let Some(spans) = ss.get("spans").and_then(Value::as_array) else {
                continue;
            };
            for span in spans {
                if report.events.len() >= MAX_EVENTS_PER_REQUEST {
                    report.truncated = true;
                    return report;
                }
                let name = span.get("name").and_then(Value::as_str).unwrap_or("");
                let attrs = extract_attrs(span.get("attributes"));

                let is_genai = attrs.contains_key("gen_ai.operation.name")
                    || attrs.contains_key("gen_ai.conversation.id")
                    || name.starts_with("gen_ai.")
                    || name == "claude_code.llm_request"
                    || name == "claude_code.tool";
                if !is_genai {
                    report.dropped_noise += 1;
                    continue;
                }

                let Some(session_id) = extract_session_id(&attrs, &res_attrs) else {
                    report.dropped_noise += 1;
                    continue;
                };

                let start_ns = parse_i64_value(span.get("startTimeUnixNano")).unwrap_or(0);
                let end_ns = parse_i64_value(span.get("endTimeUnixNano")).unwrap_or(0);
                let duration_ms = attrs.get("duration_ms").and_then(attr_as_i64).or_else(|| {
                    (end_ns > start_ns && start_ns > 0).then_some((end_ns - start_ns) / 1_000_000)
                });
                let occurred_at = nanos_to_utc(if end_ns > 0 { end_ns } else { start_ns });

                let model = attrs
                    .get("gen_ai.request.model")
                    .or_else(|| attrs.get("gen_ai.response.model"))
                    .or_else(|| attrs.get("model"))
                    .and_then(attr_as_str)
                    .map(ToOwned::to_owned);

                let success = attrs.get("success").and_then(attr_as_bool);
                let span_status_err = span
                    .pointer("/status/code")
                    .and_then(Value::as_i64)
                    .is_some_and(|c| c == 2);
                let is_error = success == Some(false) || span_status_err;

                let span_id = span.get("spanId").and_then(Value::as_str).unwrap_or("");
                let trace_id = span.get("traceId").and_then(Value::as_str).unwrap_or("");
                let start_s = start_ns.to_string();
                let event_id =
                    fingerprint_128(&["trace", &session_id, name, trace_id, span_id, &start_s]);

                let summary = if is_error {
                    attrs
                        .get("error_class")
                        .and_then(attr_as_str)
                        .map(|e| sanitize_short_text(e, 120))
                } else {
                    None
                };

                report.events.push(NormalizedEvent {
                    event_id: Some(event_id),
                    session_id,
                    source,
                    event_kind: format!("trace.{name}"),
                    provider: detect_provider(source, &attrs),
                    provider_instance: res_attrs
                        .get("sessd.provider_instance")
                        .and_then(attr_as_str)
                        .map(ToOwned::to_owned),
                    model,
                    title: None,
                    project: res_attrs
                        .get("sessd.project")
                        .and_then(attr_as_str)
                        .map(ToOwned::to_owned),
                    repo_path: res_attrs
                        .get("sessd.repo_path")
                        .and_then(attr_as_str)
                        .map(ToOwned::to_owned),
                    branch: res_attrs
                        .get("sessd.branch")
                        .and_then(attr_as_str)
                        .map(ToOwned::to_owned),
                    worktree_path: None,
                    status: None,
                    parent_session_id: None,
                    t3_thread_id: None,
                    linked_pr_url: None,
                    tool_name: attrs
                        .get("gen_ai.tool.name")
                        .or_else(|| attrs.get("tool_name"))
                        .or_else(|| attrs.get("function_name"))
                        .and_then(attr_as_str)
                        .map(ToOwned::to_owned),
                    event_status: Some(if is_error { "error" } else { "ok" }.into()),
                    duration_ms,
                    input_tokens: 0,
                    output_tokens: 0,
                    cached_tokens: 0,
                    reasoning_tokens: 0,
                    is_turn_complete: false,
                    is_error,
                    summary,
                    occurred_at,
                });
            }
        }
    }
    report
}

/// Parse OTLP/HTTP JSON `/v1/metrics` — tracks session start presence only.
/// Token counters are intentionally NOT accumulated from metrics to avoid double-counting
/// with `/v1/logs` and cumulative-temporality re-addition on periodic flushes.
pub fn parse_otlp_metrics(payload: &Value) -> ParseReport {
    let mut report = ParseReport::default();
    let Some(resource_metrics) = payload.get("resourceMetrics").and_then(Value::as_array) else {
        return report;
    };

    for rm in resource_metrics {
        let res_attrs = extract_attrs(rm.pointer("/resource/attributes"));
        let service_name = res_attrs
            .get("service.name")
            .and_then(attr_as_str)
            .unwrap_or("unknown");
        let source = detect_source(service_name);

        let Some(scope_metrics) = rm.get("scopeMetrics").and_then(Value::as_array) else {
            continue;
        };
        for sm in scope_metrics {
            let Some(metrics) = sm.get("metrics").and_then(Value::as_array) else {
                continue;
            };
            for metric in metrics {
                if report.events.len() >= MAX_EVENTS_PER_REQUEST {
                    report.truncated = true;
                    return report;
                }
                let mname = metric.get("name").and_then(Value::as_str).unwrap_or("");
                let allowed = matches!(
                    mname,
                    "claude_code.session.count" | "gemini_cli.session.count"
                );
                if !allowed {
                    report.dropped_noise += 1;
                    continue;
                }

                let points = metric
                    .pointer("/sum/dataPoints")
                    .or_else(|| metric.pointer("/gauge/dataPoints"))
                    .and_then(Value::as_array);
                let Some(points) = points else {
                    continue;
                };

                for dp in points {
                    if report.events.len() >= MAX_EVENTS_PER_REQUEST {
                        report.truncated = true;
                        return report;
                    }
                    let attrs = extract_attrs(dp.get("attributes"));
                    let Some(session_id) = extract_session_id(&attrs, &res_attrs) else {
                        report.dropped_noise += 1;
                        continue;
                    };
                    let occurred_at = extract_timestamp(dp.get("timeUnixNano"), None, None);
                    // One session_start metric per session_id to stay idempotent across cumulative flushes.
                    let event_id = fingerprint_128(&["metric", &session_id, mname]);

                    report.events.push(NormalizedEvent {
                        event_id: Some(event_id),
                        session_id,
                        source,
                        event_kind: format!("metric.{mname}"),
                        provider: detect_provider(source, &attrs),
                        provider_instance: res_attrs
                            .get("sessd.provider_instance")
                            .and_then(attr_as_str)
                            .map(ToOwned::to_owned),
                        model: attrs
                            .get("model")
                            .or_else(|| attrs.get("gen_ai.request.model"))
                            .and_then(attr_as_str)
                            .map(ToOwned::to_owned),
                        title: None,
                        project: res_attrs
                            .get("sessd.project")
                            .and_then(attr_as_str)
                            .map(ToOwned::to_owned),
                        repo_path: res_attrs
                            .get("sessd.repo_path")
                            .and_then(attr_as_str)
                            .map(ToOwned::to_owned),
                        branch: res_attrs
                            .get("sessd.branch")
                            .and_then(attr_as_str)
                            .map(ToOwned::to_owned),
                        worktree_path: None,
                        status: None,
                        parent_session_id: None,
                        t3_thread_id: None,
                        linked_pr_url: None,
                        tool_name: None,
                        event_status: Some("ok".into()),
                        duration_ms: None,
                        input_tokens: 0,
                        output_tokens: 0,
                        cached_tokens: 0,
                        reasoning_tokens: 0,
                        is_turn_complete: false,
                        is_error: false,
                        summary: None,
                        occurred_at,
                    });
                }
            }
        }
    }
    report
}

fn is_allowlisted_log(
    source: SourceKind,
    scope_name: &str,
    event_name: &str,
    attrs: &HashMap<String, Value>,
) -> bool {
    match source {
        SourceKind::Codex => {
            if scope_name != "codex_otel.log_only" && !event_name.starts_with("codex.") {
                return false;
            }
            match event_name {
                "codex.conversation_starts"
                | "codex.user_prompt"
                | "codex.tool_decision"
                | "codex.tool_result"
                | "codex.turn_ttft" => true,
                "codex.sse_event" => {
                    attrs.get("event.kind").and_then(attr_as_str) == Some("response.completed")
                }
                "codex.api_request" => attrs.get("success").and_then(attr_as_bool) == Some(false),
                _ => false,
            }
        }
        SourceKind::ClaudeCode => matches!(
            event_name,
            "user_prompt"
                | "claude_code.user_prompt"
                | "tool_result"
                | "claude_code.tool_result"
                | "tool_decision"
                | "claude_code.tool_decision"
                | "api_request"
                | "claude_code.api_request"
                | "api_error"
                | "claude_code.api_error"
        ),
        SourceKind::GeminiCli => matches!(
            event_name,
            "gemini_cli.user_prompt"
                | "gemini_cli.tool_call"
                | "gemini_cli.api_response"
                | "gemini_cli.api_error"
        ),
        _ => {
            event_name.starts_with("session.")
                || event_name.starts_with("agent.")
                || event_name.starts_with("gen_ai.")
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn normalize_log_record(
    source: SourceKind,
    service_name: &str,
    event_name: &str,
    session_id: String,
    attrs: &HashMap<String, Value>,
    res_attrs: &HashMap<String, Value>,
    raw_ts_key: &str,
    occurred_at: DateTime<Utc>,
) -> NormalizedEvent {
    let model = attrs
        .get("model")
        .or_else(|| attrs.get("slug"))
        .or_else(|| attrs.get("gen_ai.request.model"))
        .and_then(attr_as_str)
        .map(ToOwned::to_owned);

    let input_tokens = attrs
        .get("input_token_count")
        .or_else(|| attrs.get("input_tokens"))
        .and_then(attr_as_i64)
        .unwrap_or(0);
    let output_tokens = attrs
        .get("output_token_count")
        .or_else(|| attrs.get("output_tokens"))
        .and_then(attr_as_i64)
        .unwrap_or(0);
    let cache_read = attrs
        .get("cached_token_count")
        .or_else(|| attrs.get("cached_content_token_count"))
        .or_else(|| attrs.get("cache_read_tokens"))
        .and_then(attr_as_i64)
        .unwrap_or(0);
    let cache_create = attrs
        .get("cache_write_token_count")
        .or_else(|| attrs.get("cache_creation_tokens"))
        .or_else(|| attrs.get("cache_creation_input_tokens"))
        .and_then(attr_as_i64)
        .unwrap_or(0);
    let cached_tokens = cache_read.saturating_add(cache_create);
    let reasoning_tokens = attrs
        .get("reasoning_token_count")
        .or_else(|| attrs.get("thoughts_token_count"))
        .and_then(attr_as_i64)
        .unwrap_or(0);

    let duration_ms = attrs
        .get("duration_ms")
        .or_else(|| attrs.get("ttft_ms"))
        .and_then(attr_as_i64);

    let tool_name = attrs
        .get("tool_name")
        .or_else(|| attrs.get("tool.name"))
        .or_else(|| attrs.get("function_name"))
        .and_then(attr_as_str)
        .map(ToOwned::to_owned);

    let event_kind_attr = attrs.get("event.kind").and_then(attr_as_str);
    // Count turns on user_prompt (or Codex final response.completed) rather than every internal tool-loop API call.
    let is_turn_complete = event_kind_attr == Some("response.completed")
        || matches!(
            event_name,
            "user_prompt" | "claude_code.user_prompt" | "gemini_cli.user_prompt"
        );
    let is_tool_event = event_name.contains("tool");
    let is_error =
        event_name.contains("error") || attrs.get("success").and_then(attr_as_bool) == Some(false);

    // Tool failures increment error_count without marking the whole session as Error.
    // Claude's background `generate_session_title` request should not override session status.
    let query_source = attrs.get("query_source").and_then(attr_as_str);
    let status = if query_source == Some("generate_session_title") {
        None
    } else if is_error && !is_tool_event {
        Some(SessionStatus::Error)
    } else if event_kind_attr == Some("response.completed")
        || matches!(
            event_name,
            "api_request" | "claude_code.api_request" | "gemini_cli.api_response"
        )
    {
        Some(SessionStatus::Idle)
    } else {
        Some(SessionStatus::Running)
    };

    let event_kind = if let Some(k) = event_kind_attr {
        format!("{event_name}.{k}")
    } else {
        event_name.to_string()
    };

    let seq_s = attrs
        .get("event.sequence")
        .and_then(attr_as_i64)
        .map(|n| n.to_string())
        .unwrap_or_default();
    let tok_s = format!("{input_tokens}:{output_tokens}:{cached_tokens}");
    let event_id = fingerprint_128(&[
        "log",
        &session_id,
        &event_kind,
        raw_ts_key,
        &seq_s,
        model.as_deref().unwrap_or(""),
        &tok_s,
    ]);

    let summary = if is_error {
        attrs
            .get("error_class")
            .or_else(|| attrs.get("status_code"))
            .and_then(attr_as_str)
            .map(|e| sanitize_short_text(e, 120))
    } else {
        None
    };

    NormalizedEvent {
        event_id: Some(event_id),
        session_id,
        source,
        event_kind,
        provider: detect_provider(source, attrs).or_else(|| Some(service_name.to_string())),
        // Keep provider_instance strictly for explicit resource tags or T3 sync (avoid auth_mode clashes).
        provider_instance: res_attrs
            .get("sessd.provider_instance")
            .and_then(attr_as_str)
            .map(ToOwned::to_owned),
        model,
        title: None,
        project: res_attrs
            .get("sessd.project")
            .and_then(attr_as_str)
            .map(ToOwned::to_owned),
        repo_path: res_attrs
            .get("sessd.repo_path")
            .and_then(attr_as_str)
            .map(ToOwned::to_owned),
        branch: res_attrs
            .get("sessd.branch")
            .and_then(attr_as_str)
            .map(ToOwned::to_owned),
        worktree_path: None,
        status,
        parent_session_id: None,
        t3_thread_id: None,
        linked_pr_url: None,
        tool_name,
        event_status: Some(if is_error { "error" } else { "ok" }.into()),
        duration_ms,
        input_tokens,
        output_tokens,
        cached_tokens,
        reasoning_tokens,
        is_turn_complete,
        is_error,
        summary,
        occurred_at,
    }
}

fn detect_source(service_name: &str) -> SourceKind {
    let lower = service_name.to_ascii_lowercase();
    if lower.contains("claude") {
        SourceKind::ClaudeCode
    } else if lower.contains("codex") {
        SourceKind::Codex
    } else if lower.contains("gemini") {
        SourceKind::GeminiCli
    } else if lower.contains("antigravity") {
        SourceKind::Antigravity
    } else if lower.contains("cursor") {
        SourceKind::Cursor
    } else {
        SourceKind::Unknown
    }
}

fn detect_provider(source: SourceKind, attrs: &HashMap<String, Value>) -> Option<String> {
    if let Some(p) = attrs.get("gen_ai.system").and_then(attr_as_str) {
        return Some(p.to_string());
    }
    match source {
        SourceKind::ClaudeCode => Some("anthropic".into()),
        SourceKind::Codex => Some("openai".into()),
        SourceKind::GeminiCli | SourceKind::Antigravity => Some("google".into()),
        SourceKind::Cursor => Some("cursor".into()),
        _ => None,
    }
}

fn extract_session_id(
    attrs: &HashMap<String, Value>,
    res_attrs: &HashMap<String, Value>,
) -> Option<String> {
    for key in ["session.id", "conversation.id", "gen_ai.conversation.id"] {
        if let Some(v) = attrs
            .get(key)
            .or_else(|| res_attrs.get(key))
            .and_then(attr_as_str)
            && !v.trim().is_empty()
        {
            return Some(v.trim().to_string());
        }
    }
    None
}

fn extract_attrs(arr: Option<&Value>) -> HashMap<String, Value> {
    let mut map = HashMap::new();
    let Some(items) = arr.and_then(Value::as_array) else {
        return map;
    };
    for item in items {
        let Some(key) = item.get("key").and_then(Value::as_str) else {
            continue;
        };
        // Drop PII and raw prompt/content attributes at ingest time.
        if matches!(
            key,
            "user.email"
                | "user.id"
                | "user.account_id"
                | "user.account_uuid"
                | "organization.id"
                | "prompt"
                | "prompt_text"
                | "user_prompt"
                | "gen_ai.prompt"
                | "gen_ai.completion"
                | "tool_parameters"
                | "tool_output"
        ) {
            continue;
        }
        if let Some(val) = item.get("value") {
            map.insert(key.to_string(), val.clone());
        }
    }
    map
}

fn attr_as_str(val: &Value) -> Option<&str> {
    val.get("stringValue")
        .and_then(Value::as_str)
        .or_else(|| val.as_str())
}

fn attr_as_i64(val: &Value) -> Option<i64> {
    if let Some(v) = val.get("intValue") {
        return parse_i64_value(Some(v));
    }
    if let Some(s) = val.get("stringValue").and_then(Value::as_str) {
        return s.parse::<i64>().ok();
    }
    if let Some(f) = val.get("doubleValue").and_then(Value::as_f64) {
        return Some(f as i64);
    }
    parse_i64_value(Some(val))
}

fn attr_as_bool(val: &Value) -> Option<bool> {
    val.get("boolValue")
        .and_then(Value::as_bool)
        .or_else(|| val.as_bool())
        .or_else(|| match attr_as_str(val) {
            Some("true") => Some(true),
            Some("false") => Some(false),
            _ => None,
        })
}

fn parse_i64_value(val: Option<&Value>) -> Option<i64> {
    let v = val?;
    v.as_i64()
        .or_else(|| v.as_str().and_then(|s| s.parse::<i64>().ok()))
}

fn raw_timestamp_key(
    time_ns: Option<&Value>,
    observed_ns: Option<&Value>,
    iso_attr: Option<&Value>,
) -> String {
    if let Some(ns) = parse_i64_value(time_ns)
        && ns > 0
    {
        return ns.to_string();
    }
    if let Some(ns) = parse_i64_value(observed_ns)
        && ns > 0
    {
        return ns.to_string();
    }
    iso_attr.and_then(attr_as_str).unwrap_or("0").to_string()
}

fn extract_timestamp(
    time_ns: Option<&Value>,
    observed_ns: Option<&Value>,
    iso_attr: Option<&Value>,
) -> DateTime<Utc> {
    if let Some(ns) = parse_i64_value(time_ns)
        && ns > 0
    {
        return nanos_to_utc(ns);
    }
    if let Some(ns) = parse_i64_value(observed_ns)
        && ns > 0
    {
        return nanos_to_utc(ns);
    }
    if let Some(s) = iso_attr.and_then(attr_as_str)
        && let Ok(dt) = DateTime::parse_from_rfc3339(s)
    {
        return dt.with_timezone(&Utc);
    }
    Utc::now()
}

fn nanos_to_utc(ns: i64) -> DateTime<Utc> {
    if ns <= 0 {
        return Utc::now();
    }
    let secs = ns / 1_000_000_000;
    let rem = (ns % 1_000_000_000) as u32;
    DateTime::from_timestamp(secs, rem).unwrap_or_else(Utc::now)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_real_codex_response_completed_and_drops_auth_noise() {
        let payload = json!({
            "resourceLogs": [{
                "resource": {
                    "attributes": [
                        {"key": "service.name", "value": {"stringValue": "codex_exec"}}
                    ]
                },
                "scopeLogs": [
                    {
                        "scope": {"name": "codex_otel::auth_storage"},
                        "logRecords": [{
                            "timeUnixNano": "0",
                            "observedTimeUnixNano": "1798261317376811000",
                            "body": {"stringValue": "credential storage file fallback completed"},
                            "attributes": []
                        }]
                    },
                    {
                        "scope": {"name": "codex_otel.log_only"},
                        "logRecords": [{
                            "timeUnixNano": "0",
                            "observedTimeUnixNano": "1798261321105458000",
                            "attributes": [
                                {"key": "event.name", "value": {"stringValue": "codex.sse_event"}},
                                {"key": "event.kind", "value": {"stringValue": "response.completed"}},
                                {"key": "conversation.id", "value": {"stringValue": "01a2b0ba-1455-7d42-b36d-99c126a54410"}},
                                {"key": "model", "value": {"stringValue": "gpt-6.3-astra"}},
                                {"key": "auth_mode", "value": {"stringValue": "Chatgpt"}},
                                {"key": "user.email", "value": {"stringValue": "secret@example.com"}},
                                {"key": "input_token_count", "value": {"stringValue": "33886"}},
                                {"key": "output_token_count", "value": {"stringValue": "5"}},
                                {"key": "cached_token_count", "value": {"intValue": "0"}}
                            ]
                        }]
                    }
                ]
            }]
        });

        let report = parse_otlp_logs(&payload);
        assert_eq!(report.dropped_noise, 1);
        assert_eq!(report.events.len(), 1);
        let ev = &report.events[0];
        assert_eq!(ev.source, SourceKind::Codex);
        assert_eq!(ev.session_id, "01a2b0ba-1455-7d42-b36d-99c126a54410");
        assert_eq!(ev.input_tokens, 33_886);
        assert_eq!(ev.output_tokens, 5);
        assert!(ev.provider_instance.is_none()); // auth_mode must not clobber provider_instance
        assert!(ev.event_id.is_some());
        assert!(ev.is_turn_complete);
    }

    #[test]
    fn metrics_and_traces_do_not_double_count_tokens() {
        let trace_payload = json!({
            "resourceSpans": [{
                "resource": {
                    "attributes": [{"key": "service.name", "value": {"stringValue": "claude-code"}}]
                },
                "scopeSpans": [{
                    "scope": {"name": "com.anthropic.claude_code.tracing"},
                    "spans": [
                        {
                            "name": "fs.read_file",
                            "startTimeUnixNano": "1798261314632050000",
                            "endTimeUnixNano": "1798261314632072000",
                            "attributes": []
                        },
                        {
                            "name": "claude_code.llm_request",
                            "traceId": "aaaa",
                            "spanId": "bbbb",
                            "startTimeUnixNano": "1798261286000000000",
                            "endTimeUnixNano": "1798261287000000000",
                            "attributes": [
                                {"key": "gen_ai.operation.name", "value": {"stringValue": "chat"}},
                                {"key": "gen_ai.conversation.id", "value": {"stringValue": "2a47ef61-415b-4239-a104-424e2167552b"}},
                                {"key": "gen_ai.request.model", "value": {"stringValue": "claude-haiku-5-5"}},
                                {"key": "gen_ai.usage.input_tokens", "value": {"intValue": 500}},
                                {"key": "duration_ms", "value": {"intValue": 120}}
                            ]
                        }
                    ]
                }]
            }]
        });

        let report = parse_otlp_traces(&trace_payload);
        assert_eq!(report.dropped_noise, 1);
        assert_eq!(report.events.len(), 1);
        assert_eq!(report.events[0].input_tokens, 0);
        assert_eq!(report.events[0].duration_ms, Some(120));
    }

    #[test]
    fn parses_gemini_token_and_tool_aliases() {
        let payload = json!({
            "resourceLogs": [{
                "resource": {
                    "attributes": [{"key": "service.name", "value": {"stringValue": "gemini-cli"}}]
                },
                "scopeLogs": [{
                    "scope": {"name": "gemini_cli"},
                    "logRecords": [{
                        "timeUnixNano": "1798261321105458000",
                        "attributes": [
                            {"key": "event.name", "value": {"stringValue": "gemini_cli.api_response"}},
                            {"key": "session.id", "value": {"stringValue": "gem-1"}},
                            {"key": "model", "value": {"stringValue": "gemini-4-neon"}},
                            {"key": "input_token_count", "value": {"intValue": 200}},
                            {"key": "output_token_count", "value": {"intValue": 40}},
                            {"key": "cached_content_token_count", "value": {"intValue": 150}},
                            {"key": "thoughts_token_count", "value": {"intValue": 80}},
                            {"key": "function_name", "value": {"stringValue": "read_file"}}
                        ]
                    }]
                }]
            }]
        });
        let r = parse_otlp_logs(&payload);
        assert_eq!(r.events.len(), 1);
        let ev = &r.events[0];
        assert_eq!(ev.cached_tokens, 150);
        assert_eq!(ev.reasoning_tokens, 80);
        assert_eq!(ev.tool_name.as_deref(), Some("read_file"));
    }

    #[test]
    fn parses_real_claude_code_2_1_logs_and_drops_prompt_text() {
        let payload = json!({
            "resourceLogs": [{
                "resource": {
                    "attributes": [{"key": "service.name", "value": {"stringValue": "claude-code"}}]
                },
                "scopeLogs": [{
                    "scope": {"name": "com.anthropic.claude_code.events"},
                    "logRecords": [
                        {
                            "timeUnixNano": "1798271871937000000",
                            "body": {"stringValue": "claude_code.user_prompt"},
                            "attributes": [
                                {"key": "session.id", "value": {"stringValue": "cc-sess-1"}},
                                {"key": "event.name", "value": {"stringValue": "user_prompt"}},
                                {"key": "event.sequence", "value": {"intValue": 94}},
                                {"key": "prompt_text", "value": {"stringValue": "secret user prompt"}}
                            ]
                        },
                        {
                            "timeUnixNano": "1798271877219000000",
                            "body": {"stringValue": "claude_code.api_request"},
                            "attributes": [
                                {"key": "session.id", "value": {"stringValue": "cc-sess-1"}},
                                {"key": "event.name", "value": {"stringValue": "api_request"}},
                                {"key": "event.sequence", "value": {"intValue": 98}},
                                {"key": "model", "value": {"stringValue": "claude-haiku-5-5"}},
                                {"key": "query_source", "value": {"stringValue": "sdk"}},
                                {"key": "input_tokens", "value": {"intValue": 2}},
                                {"key": "output_tokens", "value": {"intValue": 919}},
                                {"key": "cache_read_tokens", "value": {"intValue": 0}},
                                {"key": "cache_creation_tokens", "value": {"intValue": 58327}},
                                {"key": "duration_ms", "value": {"intValue": 5191}}
                            ]
                        }
                    ]
                }]
            }]
        });

        let report = parse_otlp_logs(&payload);
        assert_eq!(report.events.len(), 2);
        assert_eq!(report.events[0].status, Some(SessionStatus::Running));
        assert!(report.events[0].is_turn_complete);
        assert_eq!(report.events[1].status, Some(SessionStatus::Idle));
        assert_eq!(report.events[1].input_tokens, 2);
        assert_eq!(report.events[1].output_tokens, 919);
        assert_eq!(report.events[1].cached_tokens, 58_327);
    }
}
