use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Origin of a session or event record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    ClaudeCode,
    Codex,
    GeminiCli,
    Antigravity,
    Cursor,
    T3Code,
    Hook,
    Unknown,
}

impl SourceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ClaudeCode => "claude_code",
            Self::Codex => "codex",
            Self::GeminiCli => "gemini_cli",
            Self::Antigravity => "antigravity",
            Self::Cursor => "cursor",
            Self::T3Code => "t3_code",
            Self::Hook => "hook",
            Self::Unknown => "unknown",
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "claude_code" | "claude-code" | "claude" => Self::ClaudeCode,
            "codex" | "codex_cli" | "codex_exec" | "codex-cli" => Self::Codex,
            "gemini_cli" | "gemini-cli" | "gemini" => Self::GeminiCli,
            "antigravity" | "agy" => Self::Antigravity,
            "cursor" => Self::Cursor,
            "t3_code" | "t3-code" | "t3code" => Self::T3Code,
            "hook" => Self::Hook,
            _ => Self::Unknown,
        }
    }
}

/// Lifecycle state of a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionStatus {
    Running,
    Idle,
    Done,
    Error,
}

impl SessionStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Idle => "idle",
            Self::Done => "done",
            Self::Error => "error",
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "running" | "working" | "active" | "in_progress" | "started" => Self::Running,
            "idle" | "waiting" | "paused" | "ready" | "stopped" => Self::Idle,
            "done" | "completed" | "finished" | "settled" | "archived" => Self::Done,
            "error" | "failed" | "crashed" => Self::Error,
            _ => Self::Idle,
        }
    }
}

/// Normalized session record stored in SQLite (metadata-only by default).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    pub session_id: String,
    pub source: SourceKind,
    pub provider: Option<String>,
    pub provider_instance: Option<String>,
    pub model: Option<String>,
    pub title: Option<String>,
    pub project: Option<String>,
    pub repo_path: Option<String>,
    pub branch: Option<String>,
    pub worktree_path: Option<String>,
    pub status: SessionStatus,
    pub parent_session_id: Option<String>,
    pub t3_thread_id: Option<String>,
    pub linked_pr_url: Option<String>,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cached_tokens: i64,
    pub reasoning_tokens: i64,
    pub turn_count: i64,
    pub error_count: i64,
    pub started_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub ended_at: Option<DateTime<Utc>>,
}

/// Normalized session event (allowlisted; noisy internal spans are dropped).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionEvent {
    pub id: i64,
    pub session_id: String,
    pub source: SourceKind,
    pub event_kind: String,
    pub model: Option<String>,
    pub tool_name: Option<String>,
    pub status: Option<String>,
    pub duration_ms: Option<i64>,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cached_tokens: i64,
    pub reasoning_tokens: i64,
    pub summary: Option<String>,
    pub occurred_at: DateTime<Utc>,
}

/// Incoming normalized update produced by OTLP parser or Hook emitter.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NormalizedEvent {
    /// Optional deterministic or random event ID for idempotent ingestion (`ON CONFLICT DO NOTHING`).
    #[serde(default)]
    pub event_id: Option<String>,
    pub session_id: String,
    pub source: SourceKind,
    pub event_kind: String,
    pub provider: Option<String>,
    pub provider_instance: Option<String>,
    pub model: Option<String>,
    pub title: Option<String>,
    pub project: Option<String>,
    pub repo_path: Option<String>,
    pub branch: Option<String>,
    pub worktree_path: Option<String>,
    pub status: Option<SessionStatus>,
    pub parent_session_id: Option<String>,
    pub t3_thread_id: Option<String>,
    pub linked_pr_url: Option<String>,
    pub tool_name: Option<String>,
    pub event_status: Option<String>,
    pub duration_ms: Option<i64>,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cached_tokens: i64,
    pub reasoning_tokens: i64,
    pub is_turn_complete: bool,
    pub is_error: bool,
    pub summary: Option<String>,
    pub occurred_at: DateTime<Utc>,
}

/// Aggregated token & session usage grouped by UTC day / source / provider / model.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsageRollup {
    pub day: String,
    pub source: String,
    pub provider: String,
    pub model: String,
    pub session_count: i64,
    pub turn_count: i64,
    pub error_count: i64,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cached_tokens: i64,
    pub reasoning_tokens: i64,
}

/// Live feed broadcast payload delivered over Unix socket SSE.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveEvent {
    pub seq: u64,
    pub session_id: String,
    pub source: SourceKind,
    pub event_kind: String,
    pub status: SessionStatus,
    pub project: Option<String>,
    pub branch: Option<String>,
    pub title: Option<String>,
    pub model: Option<String>,
    pub occurred_at: DateTime<Utc>,
}

/// Query filter for listing sessions.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SessionQuery {
    pub source: Option<SourceKind>,
    pub status: Option<SessionStatus>,
    pub project: Option<String>,
    pub since: Option<DateTime<Utc>>,
    pub limit: usize,
}
