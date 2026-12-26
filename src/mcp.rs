use std::io::{self, BufRead, Write};

use jiff::{SignedDuration, Timestamp};
use serde::Serialize;
use serde_json::{Value, json};

use crate::model::{Session, SessionEvent, SessionQuery, SessionStatus, SourceKind};
use crate::store::Store;

/// Strict metadata-only MCP projection: intentionally omits local filesystem paths
/// (`repo_path`, `worktree_path`) and free-form error summaries to minimize prompt-injection
/// and workspace-disclosure surface.
#[derive(Debug, Serialize)]
struct McpSession {
    session_id: String,
    source: SourceKind,
    provider: Option<String>,
    provider_instance: Option<String>,
    model: Option<String>,
    title: Option<String>,
    project: Option<String>,
    branch: Option<String>,
    status: SessionStatus,
    parent_session_id: Option<String>,
    t3_thread_id: Option<String>,
    linked_pr_url: Option<String>,
    input_tokens: i64,
    output_tokens: i64,
    cached_tokens: i64,
    reasoning_tokens: i64,
    turn_count: i64,
    error_count: i64,
    started_at: String,
    updated_at: String,
    ended_at: Option<String>,
}

impl From<Session> for McpSession {
    fn from(s: Session) -> Self {
        Self {
            session_id: s.session_id,
            source: s.source,
            provider: s.provider,
            provider_instance: s.provider_instance,
            model: s.model,
            title: s.title,
            project: s.project,
            branch: s.branch,
            status: s.status,
            parent_session_id: s.parent_session_id,
            t3_thread_id: s.t3_thread_id,
            linked_pr_url: s.linked_pr_url,
            input_tokens: s.input_tokens,
            output_tokens: s.output_tokens,
            cached_tokens: s.cached_tokens,
            reasoning_tokens: s.reasoning_tokens,
            turn_count: s.turn_count,
            error_count: s.error_count,
            started_at: s.started_at.to_string(),
            updated_at: s.updated_at.to_string(),
            ended_at: s.ended_at.map(|t| t.to_string()),
        }
    }
}

#[derive(Debug, Serialize)]
struct McpEvent {
    id: i64,
    source: SourceKind,
    event_kind: String,
    model: Option<String>,
    tool_name: Option<String>,
    status: Option<String>,
    duration_ms: Option<i64>,
    input_tokens: i64,
    output_tokens: i64,
    cached_tokens: i64,
    reasoning_tokens: i64,
    occurred_at: String,
}

impl From<SessionEvent> for McpEvent {
    fn from(e: SessionEvent) -> Self {
        Self {
            id: e.id,
            source: e.source,
            event_kind: e.event_kind,
            model: e.model,
            tool_name: e.tool_name,
            status: e.status,
            duration_ms: e.duration_ms,
            input_tokens: e.input_tokens,
            output_tokens: e.output_tokens,
            cached_tokens: e.cached_tokens,
            reasoning_tokens: e.reasoning_tokens,
            occurred_at: e.occurred_at.to_string(),
        }
    }
}

/// Runs a read-only, metadata-only MCP (Model Context Protocol) server over stdio (JSON-RPC 2.0).
/// By design, sessd NEVER returns raw prompt/tool bodies or filesystem paths to agents.
pub fn run_mcp_stdio(store: &Store) -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());

    for line in stdin.lock().lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(req) = serde_json::from_str::<Value>(trimmed) else {
            let err = json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32700, "message": "Parse error" }
            });
            writeln!(out, "{err}")?;
            out.flush()?;
            continue;
        };

        if let Some(resp) = handle_mcp_request(store, &req) {
            writeln!(out, "{resp}")?;
            out.flush()?;
        }
    }
    Ok(())
}

pub fn handle_mcp_request(store: &Store, req: &Value) -> Option<Value> {
    let method = req.get("method").and_then(Value::as_str)?;
    let id = req.get("id").cloned();

    // JSON-RPC notifications have no id and expect no response.
    if method.starts_with("notifications/") || id.is_none() {
        return None;
    }
    let id = id.unwrap();

    let result = match method {
        "initialize" => Ok(json!({
            "protocolVersion": "2024-11-05",
            "capabilities": { "tools": {} },
            "serverInfo": {
                "name": "sessd",
                "version": env!("CARGO_PKG_VERSION")
            }
        })),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({
            "tools": [
                {
                    "name": "list_sessions",
                    "description": "List recent AI coding agent sessions (metadata only; no raw prompt/tool bodies or local paths).",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "source": { "type": "string", "description": "Filter by source: claude_code, codex, gemini_cli, antigravity, cursor, t3_code" },
                            "status": { "type": "string", "description": "Filter by status: running, idle, done, error" },
                            "project": { "type": "string", "description": "Substring match on project name" },
                            "hours": { "type": "integer", "minimum": 1, "maximum": 720 },
                            "limit": { "type": "integer", "minimum": 1, "maximum": 100 }
                        }
                    }
                },
                {
                    "name": "get_session",
                    "description": "Get normalized metadata and recent event kinds for a single session_id or t3_thread_id.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "session_id": { "type": "string" },
                            "event_limit": { "type": "integer", "minimum": 1, "maximum": 100 }
                        },
                        "required": ["session_id"]
                    }
                },
                {
                    "name": "usage_summary",
                    "description": "Aggregate token and turn counts grouped by UTC day, source, provider, and model.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "days": { "type": "integer", "minimum": 1, "maximum": 90 }
                        }
                    }
                },
                {
                    "name": "daily_digest",
                    "description": "Return a concise metadata digest of sessions active in the last N hours (default 24) for daily reporting.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "hours": { "type": "integer", "minimum": 1, "maximum": 168 }
                        }
                    }
                }
            ]
        })),
        "tools/call" => handle_tool_call(store, req.get("params")),
        _ => Err((-32601, format!("Method not found: {method}"))),
    };

    Some(match result {
        Ok(res) => json!({ "jsonrpc": "2.0", "id": id, "result": res }),
        Err((code, msg)) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": code, "message": msg }
        }),
    })
}

fn handle_tool_call(store: &Store, params: Option<&Value>) -> Result<Value, (i64, String)> {
    let params = params.ok_or((-32602, "Missing params".to_string()))?;
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .ok_or((-32602, "Missing tool name".to_string()))?;
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));

    let payload = match name {
        "list_sessions" => {
            let q = SessionQuery {
                source: args
                    .get("source")
                    .and_then(Value::as_str)
                    .map(SourceKind::from_str_lossy),
                status: args
                    .get("status")
                    .and_then(Value::as_str)
                    .map(SessionStatus::from_str_lossy),
                project: args
                    .get("project")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                since: args.get("hours").and_then(Value::as_i64).map(|h| {
                    Timestamp::now()
                        .checked_sub(SignedDuration::from_hours(h.clamp(1, 720)))
                        .unwrap_or_else(|_| Timestamp::now())
                }),
                limit: args
                    .get("limit")
                    .and_then(Value::as_u64)
                    .map(|n| (n as usize).clamp(1, 100))
                    .unwrap_or(25),
            };
            let sessions: Vec<McpSession> = store
                .list_sessions(&q)
                .map_err(|e| (-32000, e.to_string()))?
                .into_iter()
                .map(McpSession::from)
                .collect();
            json!({ "sessions": sessions })
        }
        "get_session" => {
            let sid = args
                .get("session_id")
                .and_then(Value::as_str)
                .ok_or((-32602, "session_id is required".to_string()))?;
            let lim = args
                .get("event_limit")
                .and_then(Value::as_u64)
                .map(|n| (n as usize).clamp(1, 100))
                .unwrap_or(30);
            match store
                .get_session(sid, lim)
                .map_err(|e| (-32000, e.to_string()))?
            {
                Some((session, events)) => {
                    let proj_s = McpSession::from(session);
                    let proj_e: Vec<McpEvent> = events.into_iter().map(McpEvent::from).collect();
                    json!({ "session": proj_s, "events": proj_e })
                }
                None => json!({ "error": "session not found" }),
            }
        }
        "usage_summary" => {
            let days = args
                .get("days")
                .and_then(Value::as_i64)
                .unwrap_or(7)
                .clamp(1, 90);
            let usage = store
                .usage_rollups(days)
                .map_err(|e| (-32000, e.to_string()))?;
            json!({ "days": days, "timezone": "UTC", "usage": usage })
        }
        "daily_digest" => {
            let hours = args
                .get("hours")
                .and_then(Value::as_i64)
                .unwrap_or(24)
                .clamp(1, 168);
            let since = Timestamp::now()
                .checked_sub(SignedDuration::from_hours(hours))
                .unwrap_or_else(|_| Timestamp::now());
            let sessions = store
                .list_sessions(&SessionQuery {
                    since: Some(since),
                    limit: 100,
                    ..Default::default()
                })
                .map_err(|e| (-32000, e.to_string()))?;
            let total_turns: i64 = sessions.iter().map(|s| s.turn_count).sum();
            let total_errors: i64 = sessions.iter().map(|s| s.error_count).sum();
            let total_input_tokens: i64 = sessions.iter().map(|s| s.input_tokens).sum();
            let total_output_tokens: i64 = sessions.iter().map(|s| s.output_tokens).sum();
            let projected: Vec<McpSession> = sessions.into_iter().map(McpSession::from).collect();
            json!({
                "since": since.to_string(),
                "total_sessions": projected.len(),
                "total_turns": total_turns,
                "total_errors": total_errors,
                "total_input_tokens": total_input_tokens,
                "total_output_tokens": total_output_tokens,
                "sessions": projected
            })
        }
        _ => return Err((-32601, format!("Unknown tool: {name}"))),
    };

    Ok(json!({
        "content": [
            {
                "type": "text",
                "text": serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".into())
            }
        ]
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_lists_tools_and_queries_empty_store() {
        let store = Store::open_in_memory().unwrap();
        let list_req = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"});
        let resp = handle_mcp_request(&store, &list_req).unwrap();
        let tools = resp.pointer("/result/tools").unwrap().as_array().unwrap();
        assert_eq!(tools.len(), 4);

        let call_req = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "list_sessions", "arguments": { "limit": 5 } }
        });
        let call_resp = handle_mcp_request(&store, &call_req).unwrap();
        assert!(call_resp.pointer("/result/content/0/text").is_some());
    }
}
