use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use jiff::{SignedDuration, Timestamp};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use thiserror::Error;

use crate::config::{create_private_dir, ensure_private_file_exists, set_file_mode_0600};
use crate::model::{
    NormalizedEvent, Session, SessionEvent, SessionQuery, SessionStatus, SourceKind, UsageRollup,
};
use crate::security::sanitize_short_text;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("store lock poisoned")]
    LockPoisoned,
}

impl StoreError {
    pub fn is_busy(&self) -> bool {
        matches!(
            self,
            Self::Sqlite(rusqlite::Error::SqliteFailure(e, _))
                if matches!(
                    e.code,
                    rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
                )
        )
    }
}

#[derive(Clone)]
pub struct Store {
    conn: Arc<Mutex<Connection>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct T3Usage {
    pub turns: i64,
    pub input: i64,
    pub output: i64,
    pub cached: i64,
    pub reasoning: i64,
}

type DailyUsage = BTreeMap<(String, String), T3Usage>;

/// A batch metadata record read from T3 Code's read-only database.
#[derive(Debug, Clone)]
pub struct T3SessionRecord {
    pub provider_session_id: Option<String>,
    pub usage: Option<DailyUsage>,
    pub session_id: String,
    pub source: SourceKind,
    pub provider: Option<String>,
    pub provider_instance: Option<String>,
    pub model: Option<String>,
    pub title: Option<String>,
    pub project: Option<String>,
    pub branch: Option<String>,
    pub status: SessionStatus,
    pub parent_session_id: Option<String>,
    pub t3_thread_id: String,
    pub linked_pr_url: Option<String>,
    pub started_at: Timestamp,
    pub updated_at: Timestamp,
}

const SCHEMA_SQL: &str = r#"
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 1500;

CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT PRIMARY KEY,
    source TEXT NOT NULL,
    provider TEXT,
    provider_instance TEXT,
    model TEXT,
    title TEXT,
    project TEXT,
    repo_path TEXT,
    branch TEXT,
    worktree_path TEXT,
    status TEXT NOT NULL,
    parent_session_id TEXT,
    t3_thread_id TEXT,
    linked_pr_url TEXT,
    input_tokens INTEGER NOT NULL DEFAULT 0,
    output_tokens INTEGER NOT NULL DEFAULT 0,
    cached_tokens INTEGER NOT NULL DEFAULT 0,
    reasoning_tokens INTEGER NOT NULL DEFAULT 0,
    turn_count INTEGER NOT NULL DEFAULT 0,
    error_count INTEGER NOT NULL DEFAULT 0,
    started_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    ended_at TEXT,
    t3_updated_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_sessions_updated_at ON sessions(updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_sessions_status ON sessions(status, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_sessions_t3_thread_id ON sessions(t3_thread_id);
CREATE INDEX IF NOT EXISTS idx_sessions_project ON sessions(project, updated_at DESC);

CREATE TABLE IF NOT EXISTS session_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT UNIQUE,
    session_id TEXT NOT NULL,
    source TEXT NOT NULL,
    event_kind TEXT NOT NULL,
    model TEXT,
    tool_name TEXT,
    status TEXT,
    duration_ms INTEGER,
    input_tokens INTEGER NOT NULL DEFAULT 0,
    output_tokens INTEGER NOT NULL DEFAULT 0,
    cached_tokens INTEGER NOT NULL DEFAULT 0,
    reasoning_tokens INTEGER NOT NULL DEFAULT 0,
    summary TEXT,
    occurred_at TEXT NOT NULL,
    FOREIGN KEY(session_id) REFERENCES sessions(session_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_events_session_time ON session_events(session_id, occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_events_occurred_at ON session_events(occurred_at DESC);

CREATE TABLE IF NOT EXISTS t3_usage (
    session_id TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
    day TEXT NOT NULL,
    model TEXT NOT NULL,
    turns INTEGER NOT NULL,
    input INTEGER NOT NULL,
    output INTEGER NOT NULL,
    cached INTEGER NOT NULL,
    reasoning INTEGER NOT NULL,
    PRIMARY KEY(session_id, day, model)
);

CREATE TABLE IF NOT EXISTS pending_claude_turns (
    session_id TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
    day TEXT NOT NULL,
    turns INTEGER NOT NULL,
    PRIMARY KEY(session_id, day)
);

CREATE TABLE IF NOT EXISTS usage_rollups (
    day TEXT NOT NULL,
    source TEXT NOT NULL,
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    turn_count INTEGER NOT NULL DEFAULT 0,
    error_count INTEGER NOT NULL DEFAULT 0,
    input_tokens INTEGER NOT NULL DEFAULT 0,
    output_tokens INTEGER NOT NULL DEFAULT 0,
    cached_tokens INTEGER NOT NULL DEFAULT 0,
    reasoning_tokens INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(day, source, provider, model)
);

CREATE TABLE IF NOT EXISTS usage_sessions (
    day TEXT NOT NULL,
    source TEXT NOT NULL,
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    session_id TEXT NOT NULL,
    PRIMARY KEY(day, source, provider, model, session_id)
);
"#;

impl Store {
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        if let Some(parent) = path.parent() {
            create_private_dir(parent)?;
        }
        // Pre-create with 0600 before SQLite opens it so DB and WAL siblings start tight.
        ensure_private_file_exists(path)?;
        let mut conn = Connection::open(path)?;
        conn.execute_batch(SCHEMA_SQL)?;
        migrate_additive_columns(&conn)?;
        backfill_claude_turns(&mut conn)?;
        set_file_mode_0600(path)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Strictly read-only SQLite connection (`query_only = ON`) for `sessd mcp`.
    /// Never creates the database file or executes schema migrations.
    pub fn open_read_only(path: &Path) -> Result<Self, StoreError> {
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.execute_batch("PRAGMA query_only = ON; PRAGMA busy_timeout = 1000;")?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn open_in_memory() -> Result<Self, StoreError> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(SCHEMA_SQL)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Records a single normalized event transactionally.
    pub fn record_event(&self, ev: &NormalizedEvent) -> Result<Option<Session>, StoreError> {
        let mut results = self.record_events(std::slice::from_ref(ev))?;
        Ok(results.pop().map(|(s, _)| s))
    }

    /// Atomically records a batch of normalized events in a single SQLite transaction.
    /// Duplicate `event_id` records are ignored idempotently without double-counting tokens or turns.
    /// Returns only the newly recorded `(Session, NormalizedEvent)` pairs for post-commit broadcast.
    pub fn record_events(
        &self,
        events: &[NormalizedEvent],
    ) -> Result<Vec<(Session, NormalizedEvent)>, StoreError> {
        if events.is_empty() {
            return Ok(Vec::new());
        }
        let mut conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let tx = conn.transaction()?;
        let mut recorded = Vec::with_capacity(events.len());

        for ev in events {
            let ts = ev.occurred_at.to_string();
            let explicit_status = ev.status.or_else(|| {
                if is_session_end_event(&ev.event_kind) {
                    Some(SessionStatus::Done)
                } else if ev.is_turn_complete {
                    Some(SessionStatus::Idle)
                } else {
                    None
                }
            });
            let initial_status = explicit_status.unwrap_or(SessionStatus::Running);
            let ended_at_insert = (initial_status == SessionStatus::Done).then(|| ts.clone());

            let title = ev.title.as_deref().map(|s| sanitize_short_text(s, 160));
            let summary = ev.summary.as_deref().map(|s| sanitize_short_text(s, 200));
            let event_kind = sanitize_short_text(&ev.event_kind, 80);
            let tool_name = ev.tool_name.as_deref().map(|s| sanitize_short_text(s, 80));
            let model = ev.model.as_deref().map(|s| sanitize_short_text(s, 80));
            let project = ev.project.as_deref().map(|s| sanitize_short_text(s, 120));
            let branch = ev.branch.as_deref().map(|s| sanitize_short_text(s, 120));
            let Some(session_id) = crate::security::safe_identifier(&ev.session_id) else {
                continue;
            };
            let provider = ev.provider.as_deref().map(|s| sanitize_short_text(s, 128));
            let provider_instance = ev
                .provider_instance
                .as_deref()
                .map(|s| sanitize_short_text(s, 128));
            let parent = ev
                .parent_session_id
                .as_deref()
                .and_then(crate::security::safe_identifier);
            let thread = ev
                .t3_thread_id
                .as_deref()
                .and_then(crate::security::safe_identifier);
            let pr = ev
                .linked_pr_url
                .as_deref()
                .and_then(crate::security::safe_pr_url);
            let event_status = ev
                .event_status
                .as_deref()
                .map(|s| sanitize_short_text(s, 80));
            let event_id = ev.event_id.as_deref().map(|id| {
                crate::security::safe_identifier(id)
                    .unwrap_or_else(|| crate::security::fingerprint_128(&[id]))
            });

            // Ensure parent session row exists first (without mutating counters yet).
            tx.execute(
                r#"
                INSERT OR IGNORE INTO sessions (
                    session_id, source, provider, provider_instance, model, title,
                    project, repo_path, branch, worktree_path, status,
                    parent_session_id, t3_thread_id, linked_pr_url,
                    started_at, updated_at, ended_at
                ) VALUES (
                    ?1, ?2, ?3, ?4, ?5, ?6,
                    ?7, ?8, ?9, ?10, ?11,
                    ?12, ?13, ?14,
                    ?15, ?15, ?16
                )
                "#,
                params![
                    session_id,
                    ev.source.as_str(),
                    provider,
                    provider_instance,
                    model,
                    title,
                    project,
                    rusqlite::types::Null,
                    branch,
                    rusqlite::types::Null,
                    initial_status.as_str(),
                    parent,
                    thread,
                    pr,
                    ts,
                    ended_at_insert,
                ],
            )?;

            // Insert event with idempotent dedup on `event_id`.
            let inserted = tx.execute(
                r#"
                INSERT OR IGNORE INTO session_events (
                    event_id, session_id, source, event_kind, model, tool_name, status,
                    duration_ms, input_tokens, output_tokens, cached_tokens,
                    reasoning_tokens, summary, occurred_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
                "#,
                params![
                    event_id,
                    session_id,
                    ev.source.as_str(),
                    event_kind,
                    model,
                    tool_name,
                    event_status,
                    ev.duration_ms,
                    ev.input_tokens.max(0),
                    ev.output_tokens.max(0),
                    ev.cached_tokens.max(0),
                    ev.reasoning_tokens.max(0),
                    summary,
                    ts,
                ],
            )?;

            if inserted == 0 {
                // Duplicate event_id: skip counter updates and live broadcast.
                continue;
            }

            let turn_inc = i64::from(ev.is_turn_complete);
            let has_tokens = ev.input_tokens > 0
                || ev.output_tokens > 0
                || ev.cached_tokens > 0
                || ev.reasoning_tokens > 0;
            if has_tokens || ev.is_turn_complete {
                reconcile_usage(&tx, &session_id, None, has_tokens, ev.is_turn_complete)?;
            }
            let err_inc = i64::from(ev.is_error);
            let status_update = explicit_status.map(SessionStatus::as_str);

            // Update session row respecting timestamp ordering (never rewind status or resurrect ended_at on resume).
            tx.execute(
                r#"
                UPDATE sessions SET
                    source = CASE WHEN source = 'unknown' THEN ?2 ELSE source END,
                    provider = CASE WHEN source IN ('unknown', ?2) THEN COALESCE(?3, provider) ELSE provider END,
                    provider_instance = CASE WHEN source IN ('unknown', ?2) THEN COALESCE(?4, provider_instance) ELSE provider_instance END,
                    model = COALESCE(?5, model),
                    title = COALESCE(?6, title),
                    project = COALESCE(?7, project),
                    repo_path = ?8,
                    branch = COALESCE(?9, branch),
                    worktree_path = ?10,
                    status = CASE
                        WHEN ?11 IS NOT NULL AND ?20 >= updated_at THEN ?11
                        ELSE status
                    END,
                    parent_session_id = COALESCE(?12, parent_session_id),
                    t3_thread_id = COALESCE(?13, t3_thread_id),
                    linked_pr_url = COALESCE(?14, linked_pr_url),
                    input_tokens = input_tokens + ?15,
                    output_tokens = output_tokens + ?16,
                    cached_tokens = cached_tokens + ?17,
                    reasoning_tokens = reasoning_tokens + ?18,
                    turn_count = turn_count + ?19,
                    error_count = error_count + ?21,
                    started_at = CASE WHEN ?20 < started_at THEN ?20 ELSE started_at END,
                    ended_at = CASE
                        WHEN ?11 IS NOT NULL AND ?20 >= updated_at THEN
                            CASE WHEN ?11 = 'done' THEN ?20 ELSE NULL END
                        ELSE ended_at
                    END,
                    updated_at = CASE WHEN ?20 > updated_at THEN ?20 ELSE updated_at END
                WHERE session_id = ?1
                "#,
                params![
                    session_id,
                    ev.source.as_str(),
                    provider,
                    provider_instance,
                    model,
                    title,
                    project,
                    rusqlite::types::Null,
                    branch,
                    rusqlite::types::Null,
                    status_update,
                    parent,
                    thread,
                    pr,
                    ev.input_tokens.max(0),
                    ev.output_tokens.max(0),
                    ev.cached_tokens.max(0),
                    ev.reasoning_tokens.max(0),
                    turn_inc,
                    ts,
                    err_inc,
                ],
            )?;

            let session = fetch_session_tx(&tx, &session_id)?
                .expect("session must exist immediately after update");

            let resolved_model = model.as_deref().or(session.model.as_deref());

            let day = ev.occurred_at.strftime("%Y-%m-%d").to_string();
            let mut rollup_turns = turn_inc;
            if ev.source == SourceKind::ClaudeCode {
                if ev.is_turn_complete
                    && model.is_none()
                    && matches!(
                        event_kind.as_str(),
                        "user_prompt" | "claude_code.user_prompt"
                    )
                {
                    tx.execute(
                        "INSERT INTO pending_claude_turns VALUES (?1, ?2, 1)
                         ON CONFLICT(session_id, day) DO UPDATE SET turns = turns + 1",
                        params![session_id, day],
                    )?;
                    rollup_turns = 0;
                } else if model.is_some()
                    && has_tokens
                    && matches!(
                        event_kind.as_str(),
                        "api_request" | "claude_code.api_request"
                    )
                {
                    let pending = tx
                        .query_row(
                            "DELETE FROM pending_claude_turns
                         WHERE session_id=?1 AND day=?2 RETURNING turns",
                            params![session_id, day],
                            |r| r.get::<_, i64>(0),
                        )
                        .optional()?;
                    rollup_turns += pending.unwrap_or_default();
                }
            }
            if has_tokens || ev.is_error || (rollup_turns > 0 && resolved_model.is_some()) {
                let provider = provider_instance
                    .as_deref()
                    .or(session.provider_instance.as_deref())
                    .or(provider.as_deref())
                    .or(session.provider.as_deref())
                    .unwrap_or("unknown");
                let model_key = resolved_model.unwrap_or("unknown");
                tx.execute(
                    r#"
                    INSERT INTO usage_rollups (
                        day, source, provider, model, turn_count, error_count,
                        input_tokens, output_tokens, cached_tokens, reasoning_tokens
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                    ON CONFLICT(day, source, provider, model) DO UPDATE SET
                        turn_count = usage_rollups.turn_count + excluded.turn_count,
                        error_count = usage_rollups.error_count + excluded.error_count,
                        input_tokens = usage_rollups.input_tokens + excluded.input_tokens,
                        output_tokens = usage_rollups.output_tokens + excluded.output_tokens,
                        cached_tokens = usage_rollups.cached_tokens + excluded.cached_tokens,
                        reasoning_tokens = usage_rollups.reasoning_tokens + excluded.reasoning_tokens
                    "#,
                    params![
                        day,
                        ev.source.as_str(),
                        provider,
                        model_key,
                        rollup_turns,
                        err_inc,
                        ev.input_tokens.max(0),
                        ev.output_tokens.max(0),
                        ev.cached_tokens.max(0),
                        ev.reasoning_tokens.max(0),
                    ],
                )?;
                tx.execute(
                    r#"
                    INSERT OR IGNORE INTO usage_sessions (day, source, provider, model, session_id)
                    VALUES (?1, ?2, ?3, ?4, ?5)
                    "#,
                    params![day, ev.source.as_str(), provider, model_key, session_id],
                )?;
            }

            recorded.push((session, ev.clone()));
        }

        tx.commit()?;
        Ok(recorded)
    }

    /// Batch-upserts metadata read from T3 Code in a single transaction, coalescing any placeholder
    /// `t3:<thread_id>` row into the native CLI session ID when discovered.
    /// Returns only the sessions whose T3 metadata actually changed (prevents 5-second live spam).
    pub fn apply_t3_batch(&self, records: &[T3SessionRecord]) -> Result<Vec<Session>, StoreError> {
        if records.is_empty() {
            return Ok(Vec::new());
        }
        let mut conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let tx = conn.transaction()?;
        let mut changed_sessions = Vec::new();

        for rec in records {
            let started_s = rec.started_at.to_string();
            let updated_s = rec.updated_at.to_string();
            let ended_s = (rec.status == SessionStatus::Done).then(|| updated_s.clone());
            let clean_title = rec.title.as_deref().map(|t| sanitize_short_text(t, 160));
            let clean_project = rec.project.as_deref().map(|p| sanitize_short_text(p, 120));
            let clean_branch = rec.branch.as_deref().map(|b| sanitize_short_text(b, 120));

            // Only retire proven metadata-only aliases. A shared provider session
            // (e.g. a Codex pool) cannot identify a native conversation by itself.
            let placeholder = format!("t3:{}", rec.t3_thread_id);
            if rec.session_id != placeholder {
                tx.execute(
                    "DELETE FROM sessions WHERE t3_thread_id=?1 AND session_id IN (?2, ?3)
                     AND session_id<>?4 AND t3_updated_at IS NOT NULL
                     AND input_tokens=0 AND output_tokens=0 AND cached_tokens=0
                     AND reasoning_tokens=0 AND turn_count=0 AND error_count=0
                     AND NOT EXISTS (SELECT 1 FROM session_events e WHERE e.session_id=sessions.session_id)",
                    params![rec.t3_thread_id,placeholder,rec.provider_session_id,rec.session_id],
                )?;
            }
            let unchanged: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM sessions WHERE session_id=?1 AND t3_updated_at=?2
                    AND source=?3 AND provider IS COALESCE(?4,provider)
                    AND provider_instance IS COALESCE(?5,provider_instance)
                    AND (updated_at > ?2 OR status=?6)
                    AND repo_path IS NULL AND worktree_path IS NULL)",
                params![
                    rec.session_id,
                    updated_s,
                    rec.source.as_str(),
                    rec.provider,
                    rec.provider_instance,
                    rec.status.as_str()
                ],
                |r| r.get(0),
            )?;
            if unchanged {
                if let Some(usage) = &rec.usage
                    && reconcile_usage(&tx, &rec.session_id, Some(usage), false, false)?
                    && let Some(session) = fetch_session_tx(&tx, &rec.session_id)?
                {
                    changed_sessions.push(session);
                }
                continue;
            }

            tx.execute(
                r#"
                INSERT INTO sessions (
                    session_id, source, provider, provider_instance, model, title,
                    project, repo_path, branch, worktree_path, status,
                    parent_session_id, t3_thread_id, linked_pr_url,
                    started_at, updated_at, ended_at, t3_updated_at
                ) VALUES (
                    ?1, ?2, ?3, ?4, ?5, ?6,
                    ?7, ?8, ?9, ?10, ?11,
                    ?12, ?13, ?14,
                    ?15, ?16, ?17, ?16
                )
                ON CONFLICT(session_id) DO UPDATE SET
                    source = excluded.source,
                    provider = COALESCE(excluded.provider, sessions.provider),
                    provider_instance = COALESCE(excluded.provider_instance, sessions.provider_instance),
                    model = COALESCE(excluded.model, sessions.model),
                    title = COALESCE(excluded.title, sessions.title),
                    project = COALESCE(excluded.project, sessions.project),
                    repo_path = NULL,
                    branch = COALESCE(excluded.branch, sessions.branch),
                    worktree_path = NULL,
                    status = CASE
                        WHEN excluded.updated_at >= sessions.updated_at THEN excluded.status
                        ELSE sessions.status
                    END,
                    parent_session_id = COALESCE(excluded.parent_session_id, sessions.parent_session_id),
                    t3_thread_id = COALESCE(excluded.t3_thread_id, sessions.t3_thread_id),
                    linked_pr_url = COALESCE(excluded.linked_pr_url, sessions.linked_pr_url),
                    started_at = CASE
                        WHEN excluded.started_at < sessions.started_at THEN excluded.started_at
                        ELSE sessions.started_at
                    END,
                    ended_at = CASE
                        WHEN excluded.updated_at >= sessions.updated_at THEN
                            CASE WHEN excluded.status = 'done' THEN excluded.updated_at ELSE NULL END
                        ELSE sessions.ended_at
                    END,
                    updated_at = CASE
                        WHEN excluded.updated_at > sessions.updated_at THEN excluded.updated_at
                        ELSE sessions.updated_at
                    END,
                    t3_updated_at = excluded.t3_updated_at
                "#,
                params![
                    rec.session_id,
                    rec.source.as_str(),
                    rec.provider,
                    rec.provider_instance,
                    rec.model,
                    clean_title,
                    clean_project,
                    rusqlite::types::Null,
                    clean_branch,
                    rusqlite::types::Null,
                    rec.status.as_str(),
                    rec.parent_session_id,
                    rec.t3_thread_id,
                    rec.linked_pr_url,
                    started_s,
                    updated_s,
                    ended_s,
                ],
            )?;

            if let Some(usage) = &rec.usage {
                reconcile_usage(&tx, &rec.session_id, Some(usage), false, false)?;
            }
            if let Some(session) = fetch_session_tx(&tx, &rec.session_id)? {
                changed_sessions.push(session);
            }
        }

        tx.commit()?;
        Ok(changed_sessions)
    }

    pub fn list_sessions(&self, q: &SessionQuery) -> Result<Vec<Session>, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let limit = if q.limit == 0 { 50 } else { q.limit.min(500) } as i64;
        let source_s = q.source.map(SourceKind::as_str);
        let status_s = q.status.map(SessionStatus::as_str);
        let since_s = q.since.map(|d| d.to_string());

        let mut stmt = conn.prepare(
            r#"
            SELECT session_id, source, provider, provider_instance, model, title,
                   project, repo_path, branch, worktree_path, status,
                   parent_session_id, t3_thread_id, linked_pr_url,
                   input_tokens, output_tokens, cached_tokens, reasoning_tokens,
                   turn_count, error_count, started_at, updated_at, ended_at
            FROM sessions
            WHERE (?1 IS NULL OR source = ?1)
              AND (?2 IS NULL OR status = ?2)
              AND (?3 IS NULL OR lower(COALESCE(project, '')) LIKE '%' || lower(?3) || '%')
              AND (?4 IS NULL OR updated_at >= ?4)
            ORDER BY updated_at DESC
            LIMIT ?5
            "#,
        )?;

        let rows = stmt.query_map(
            params![source_s, status_s, q.project, since_s, limit],
            row_to_session,
        )?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn get_session(
        &self,
        session_id: &str,
        event_limit: usize,
    ) -> Result<Option<(Session, Vec<SessionEvent>)>, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let session = conn
            .query_row(
                r#"
                SELECT session_id, source, provider, provider_instance, model, title,
                       project, repo_path, branch, worktree_path, status,
                       parent_session_id, t3_thread_id, linked_pr_url,
                       input_tokens, output_tokens, cached_tokens, reasoning_tokens,
                       turn_count, error_count, started_at, updated_at, ended_at
                FROM sessions
                WHERE session_id = ?1 OR t3_thread_id = ?1
                ORDER BY CASE WHEN session_id = ?1 THEN 0 ELSE 1 END, updated_at DESC, status = 'done'
                LIMIT 1
                "#,
                params![session_id],
                row_to_session,
            )
            .optional()?;

        let Some(session) = session else {
            return Ok(None);
        };

        let mut stmt = conn.prepare(
            r#"
            SELECT id, session_id, source, event_kind, model, tool_name, status,
                   duration_ms, input_tokens, output_tokens, cached_tokens,
                   reasoning_tokens, summary, occurred_at
            FROM session_events
            WHERE session_id = ?1
            ORDER BY occurred_at DESC, id DESC
            LIMIT ?2
            "#,
        )?;

        let lim = event_limit.clamp(1, 500) as i64;
        let rows = stmt.query_map(params![session.session_id, lim], |r| {
            let occurred_s: String = r.get(13)?;
            Ok(SessionEvent {
                id: r.get(0)?,
                session_id: r.get(1)?,
                source: SourceKind::from_str_lossy(&r.get::<_, String>(2)?),
                event_kind: r.get(3)?,
                model: r.get(4)?,
                tool_name: r.get(5)?,
                status: r.get(6)?,
                duration_ms: r.get(7)?,
                input_tokens: r.get(8)?,
                output_tokens: r.get(9)?,
                cached_tokens: r.get(10)?,
                reasoning_tokens: r.get(11)?,
                summary: r.get(12)?,
                occurred_at: parse_ts(&occurred_s),
            })
        })?;

        let mut events = Vec::new();
        for row in rows {
            events.push(row?);
        }
        Ok(Some((session, events)))
    }

    pub fn usage_rollups(&self, days: i64) -> Result<Vec<UsageRollup>, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let since_day = Timestamp::now()
            .checked_sub(SignedDuration::from_hours((days.max(1) - 1) * 24))
            .unwrap_or_else(|_| Timestamp::now())
            .strftime("%Y-%m-%d")
            .to_string();

        // Read-only clients may open a ledger created by an older daemon.
        let has_t3: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='t3_usage')",
            [],
            |r| r.get(0),
        )?;
        let extra = if has_t3 {
            "UNION ALL SELECT u.day, s.source, COALESCE(s.provider_instance,s.provider,'unknown'),
                u.model, u.turns, 0, u.input, u.output, u.cached, u.reasoning, u.session_id
             FROM t3_usage u JOIN sessions s USING(session_id) WHERE u.day >= ?1
             UNION ALL SELECT p.day, s.source, COALESCE(s.provider_instance,s.provider,'unknown'),
                'unknown',p.turns,0,0,0,0,0,p.session_id
             FROM pending_claude_turns p JOIN sessions s USING(session_id) WHERE p.day >= ?1"
        } else {
            ""
        };
        // Normalize before grouping both counters and distinct session IDs.
        let provider_key = "CASE WHEN source='claude_code' AND provider='claudeAgent'
                            THEN 'anthropic' ELSE provider END";
        let mut stmt = conn.prepare(&format!(
            r#"WITH raw AS (
                SELECT day,source,provider,model,turn_count,error_count,input_tokens,output_tokens,
                    cached_tokens,reasoning_tokens,NULL AS session_id FROM usage_rollups WHERE day>=?1
                {extra}
            ), totals AS (
                SELECT day,source,{provider_key} AS provider,model,turn_count,error_count,
                    input_tokens,output_tokens,cached_tokens,reasoning_tokens,session_id FROM raw
            ), ids AS (
                SELECT day,source,{provider_key} AS provider,model,session_id FROM usage_sessions WHERE day>=?1
                UNION SELECT day,source,provider,model,session_id FROM totals WHERE session_id IS NOT NULL
            ), counts AS (
                SELECT day,source,provider,model,COUNT(*) AS n FROM ids GROUP BY 1,2,3,4
            )
            SELECT day,source,provider,model,COALESCE(n,0),SUM(turn_count),SUM(error_count),
                SUM(input_tokens),SUM(output_tokens),SUM(cached_tokens),SUM(reasoning_tokens)
            FROM totals LEFT JOIN counts USING(day,source,provider,model)
            GROUP BY 1,2,3,4 ORDER BY day DESC, SUM(input_tokens)+SUM(output_tokens) DESC"#
        ))?;
        let rows = stmt.query_map(params![since_day], |r| {
            Ok(UsageRollup {
                day: r.get(0)?,
                source: r.get(1)?,
                provider: r.get(2)?,
                model: r.get(3)?,
                session_count: r.get(4)?,
                turn_count: r.get(5)?,
                error_count: r.get(6)?,
                input_tokens: r.get(7)?,
                output_tokens: r.get(8)?,
                cached_tokens: r.get(9)?,
                reasoning_tokens: r.get(10)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Removes sessions, stale events of long-lived sessions, and rollups older than `retention_days`.
    pub fn purge_older_than(&self, retention_days: i64) -> Result<usize, StoreError> {
        let mut conn = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let tx = conn.transaction()?;
        let cutoff_ts = Timestamp::now()
            .checked_sub(SignedDuration::from_hours(retention_days.max(1) * 24))
            .unwrap_or_else(|_| Timestamp::now());
        let cutoff = cutoff_ts.to_string();
        let cutoff_day = cutoff_ts.strftime("%Y-%m-%d").to_string();
        tx.execute(
            "DELETE FROM session_events WHERE occurred_at < ?1",
            params![cutoff],
        )?;
        tx.execute(
            "DELETE FROM pending_claude_turns WHERE day < ?1",
            [&cutoff_day],
        )?;
        tx.execute(
            "UPDATE sessions AS s SET
                turn_count=turn_count-old.turns, input_tokens=input_tokens-old.input,
                output_tokens=output_tokens-old.output, cached_tokens=cached_tokens-old.cached,
                reasoning_tokens=reasoning_tokens-old.reasoning
             FROM (SELECT session_id,SUM(turns) turns,SUM(input) input,SUM(output) output,
                          SUM(cached) cached,SUM(reasoning) reasoning
                   FROM t3_usage WHERE day < ?1 GROUP BY session_id) old
             WHERE s.session_id=old.session_id",
            [&cutoff_day],
        )?;
        tx.execute("DELETE FROM t3_usage WHERE day < ?1", [&cutoff_day])?;
        let deleted = tx.execute(
            "DELETE FROM sessions WHERE updated_at < ?1",
            params![cutoff],
        )?;
        tx.execute(
            "DELETE FROM usage_rollups WHERE day < ?1",
            params![cutoff_day],
        )?;
        tx.execute(
            "DELETE FROM usage_sessions WHERE day < ?1",
            params![cutoff_day],
        )?;
        tx.commit()?;
        Ok(deleted)
    }
}

// Session counters include the current T3 fallback. Remove its previous contribution
// before deciding which dimensions have independent OTLP/hook measurements.
fn reconcile_usage(
    tx: &rusqlite::Transaction<'_>,
    id: &str,
    snapshot: Option<&DailyUsage>,
    incoming_tokens: bool,
    incoming_turn: bool,
) -> rusqlite::Result<bool> {
    let mut stmt = tx.prepare_cached(
        "SELECT day,model,turns,input,output,cached,reasoning FROM t3_usage WHERE session_id=?1",
    )?;
    let previous = stmt
        .query_map([id], |r| {
            Ok((
                (r.get(0)?, r.get(1)?),
                T3Usage {
                    turns: r.get(2)?,
                    input: r.get(3)?,
                    output: r.get(4)?,
                    cached: r.get(5)?,
                    reasoning: r.get(6)?,
                },
            ))
        })?
        .collect::<rusqlite::Result<DailyUsage>>()?;
    if snapshot == Some(&previous) || (previous.is_empty() && snapshot.is_none()) {
        return Ok(false);
    }
    let mut base = tx.query_row(
        "SELECT turn_count,input_tokens,output_tokens,cached_tokens,reasoning_tokens
         FROM sessions WHERE session_id=?1",
        [id],
        |r| {
            Ok(T3Usage {
                turns: r.get(0)?,
                input: r.get(1)?,
                output: r.get(2)?,
                cached: r.get(3)?,
                reasoning: r.get(4)?,
            })
        },
    )?;
    for u in previous.values() {
        base.turns -= u.turns;
        base.input -= u.input;
        base.output -= u.output;
        base.cached -= u.cached;
        base.reasoning -= u.reasoning;
    }
    let tokens = incoming_tokens
        || base.input > 0
        || base.output > 0
        || base.cached > 0
        || base.reasoning > 0;
    let turns = incoming_turn || base.turns > 0;
    let mut next = snapshot.unwrap_or(&previous).clone();
    next.retain(|_, u| {
        if tokens {
            *u = T3Usage {
                turns: u.turns,
                ..Default::default()
            };
        }
        if turns {
            u.turns = 0;
        }
        *u != T3Usage::default()
    });
    if next == previous {
        return Ok(false);
    }
    tx.execute("DELETE FROM t3_usage WHERE session_id=?1", [id])?;
    for ((day, model), u) in next {
        tx.execute(
            "INSERT INTO t3_usage VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            params![
                id,
                day,
                model,
                u.turns,
                u.input,
                u.output,
                u.cached,
                u.reasoning
            ],
        )?;
        base.turns += u.turns;
        base.input = base.input.saturating_add(u.input);
        base.output = base.output.saturating_add(u.output);
        base.cached = base.cached.saturating_add(u.cached);
        base.reasoning = base.reasoning.saturating_add(u.reasoning);
    }
    tx.execute(
        "UPDATE sessions SET turn_count=?2,input_tokens=?3,output_tokens=?4,
                cached_tokens=?5,reasoning_tokens=?6 WHERE session_id=?1",
        params![
            id,
            base.turns,
            base.input,
            base.output,
            base.cached,
            base.reasoning
        ],
    )?;
    Ok(true)
}

fn backfill_claude_turns(conn: &mut Connection) -> rusqlite::Result<()> {
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    if tx.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))? == 0 {
        // Legacy ingest credited a prompt to the last known model in insertion order.
        // Only prompts before the first model can be missing. Retention may have
        // removed evidence, so reject days that would exceed the surviving prompts.
        tx.execute_batch(
            r#"WITH prompts AS (
                SELECT e.id, e.session_id, date(e.occurred_at) AS day, e.model
                FROM session_events e JOIN sessions s USING(session_id)
                WHERE e.source='claude_code' AND s.source='claude_code'
                  AND s.provider='anthropic' AND s.provider_instance IS NULL
                  AND e.event_kind IN ('user_prompt','claude_code.user_prompt')
            ), candidates AS (
                SELECT p.day, (
                    SELECT a.model FROM session_events a
                    WHERE a.session_id=p.session_id AND a.source='claude_code'
                      AND a.event_kind IN ('api_request','claude_code.api_request')
                      AND a.id>p.id AND date(a.occurred_at)=p.day AND a.model<>''
                    ORDER BY a.id LIMIT 1
                ) AS model
                FROM prompts p
                WHERE p.model IS NULL AND NOT EXISTS (
                    SELECT 1 FROM session_events prev
                    WHERE prev.session_id=p.session_id AND prev.id<p.id AND prev.model IS NOT NULL
                ) AND NOT EXISTS (
                    SELECT 1 FROM pending_claude_turns w
                    WHERE w.session_id=p.session_id AND w.day=p.day
                )
            ), deficits AS (
                SELECT day, count(*) - (
                    SELECT COALESCE(sum(turn_count),0) FROM usage_rollups r
                    WHERE r.day=p.day AND r.source='claude_code' AND r.provider='anthropic'
                ) - (
                    SELECT COALESCE(sum(w.turns),0) FROM pending_claude_turns w
                    JOIN sessions s USING(session_id)
                    WHERE w.day=p.day AND s.provider='anthropic' AND s.provider_instance IS NULL
                ) AS missing FROM prompts p GROUP BY day
            ), repairs AS (
                SELECT day, model, count(*) AS turns FROM candidates
                WHERE model IS NOT NULL GROUP BY day, model
            )
            UPDATE usage_rollups AS r SET turn_count=r.turn_count+f.turns
            FROM repairs f JOIN deficits d USING(day)
            WHERE r.source='claude_code' AND r.provider='anthropic'
              AND r.day=f.day AND r.model=f.model
              AND d.missing >= (SELECT sum(turns) FROM repairs WHERE day=f.day);
            PRAGMA user_version=1;"#,
        )?;
    }
    tx.commit()
}

fn migrate_additive_columns(conn: &Connection) -> Result<(), rusqlite::Error> {
    let has_t3_updated: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('sessions') WHERE name = 't3_updated_at')",
        [],
        |r| r.get(0),
    )?;
    if !has_t3_updated {
        conn.execute("ALTER TABLE sessions ADD COLUMN t3_updated_at TEXT", [])?;
    }
    let has_event_id: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('session_events') WHERE name = 'event_id')",
        [],
        |r| r.get(0),
    )?;
    if !has_event_id {
        conn.execute("ALTER TABLE session_events ADD COLUMN event_id TEXT", [])?;
        conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_events_event_id ON session_events(event_id)",
            [],
        )?;
    }
    Ok(())
}

fn is_session_end_event(event_kind: &str) -> bool {
    matches!(
        event_kind,
        "session.end" | "session_end" | "hook.stop" | "stop" | "session.stop"
    )
}

fn fetch_session_tx(
    tx: &rusqlite::Transaction<'_>,
    session_id: &str,
) -> Result<Option<Session>, rusqlite::Error> {
    tx.query_row(
        r#"
        SELECT session_id, source, provider, provider_instance, model, title,
               project, repo_path, branch, worktree_path, status,
               parent_session_id, t3_thread_id, linked_pr_url,
               input_tokens, output_tokens, cached_tokens, reasoning_tokens,
               turn_count, error_count, started_at, updated_at, ended_at
        FROM sessions WHERE session_id = ?1
        "#,
        params![session_id],
        row_to_session,
    )
    .optional()
}

fn row_to_session(r: &rusqlite::Row<'_>) -> Result<Session, rusqlite::Error> {
    let started_s: String = r.get(20)?;
    let updated_s: String = r.get(21)?;
    let ended_s: Option<String> = r.get(22)?;
    Ok(Session {
        session_id: r.get(0)?,
        source: SourceKind::from_str_lossy(&r.get::<_, String>(1)?),
        provider: r.get(2)?,
        provider_instance: r.get(3)?,
        model: r.get(4)?,
        title: r.get(5)?,
        project: r.get(6)?,
        repo_path: r.get(7)?,
        branch: r.get(8)?,
        worktree_path: r.get(9)?,
        status: SessionStatus::from_str_lossy(&r.get::<_, String>(10)?),
        parent_session_id: r.get(11)?,
        t3_thread_id: r.get(12)?,
        linked_pr_url: r.get(13)?,
        input_tokens: r.get(14)?,
        output_tokens: r.get(15)?,
        cached_tokens: r.get(16)?,
        reasoning_tokens: r.get(17)?,
        turn_count: r.get(18)?,
        error_count: r.get(19)?,
        started_at: parse_ts(&started_s),
        updated_at: parse_ts(&updated_s),
        ended_at: ended_s.as_deref().map(parse_ts),
    })
}

fn parse_ts(s: &str) -> Timestamp {
    s.parse::<Timestamp>().unwrap_or_else(|_| Timestamp::now())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_event(id: &str, ts: Timestamp, status: Option<SessionStatus>) -> NormalizedEvent {
        NormalizedEvent {
            event_id: Some(id.into()),
            session_id: "sess-1".into(),
            source: SourceKind::Codex,
            event_kind: "codex.sse_event.response.completed".into(),
            provider: Some("openai".into()),
            provider_instance: Some("codex".into()),
            model: Some("gpt-6.3-astra".into()),
            title: Some("Check ghp_1234567890abcdefghij123456".into()),
            project: Some("sessd".into()),
            repo_path: Some("/tmp/sessd".into()),
            branch: Some("main".into()),
            worktree_path: None,
            status,
            parent_session_id: None,
            t3_thread_id: None,
            linked_pr_url: None,
            tool_name: None,
            event_status: Some("ok".into()),
            duration_ms: Some(1200),
            input_tokens: 1000,
            output_tokens: 50,
            cached_tokens: 0,
            reasoning_tokens: 0,
            is_turn_complete: true,
            is_error: false,
            summary: Some("done".into()),
            occurred_at: ts,
        }
    }

    #[test]
    fn dedups_duplicate_event_ids_and_respects_status_timestamp_ordering() {
        let store = Store::open_in_memory().unwrap();
        let t1 = Timestamp::now();
        let t2 = t1.checked_add(SignedDuration::from_secs(10)).unwrap();
        let t0 = t1.checked_sub(SignedDuration::from_secs(30)).unwrap();

        // First record
        let ev1 = sample_event("ev-1", t1, Some(SessionStatus::Done));
        let s1 = store.record_event(&ev1).unwrap().unwrap();
        assert_eq!(s1.input_tokens, 1000);
        assert_eq!(s1.status, SessionStatus::Done);
        assert!(s1.ended_at.is_some());
        assert!(!s1.title.unwrap().contains("ghp_"));

        // Duplicate event_id must NOT double-count
        assert!(store.record_event(&ev1).unwrap().is_none());
        let (after_dup, _) = store.get_session("sess-1", 10).unwrap().unwrap();
        assert_eq!(after_dup.input_tokens, 1000);
        assert_eq!(after_dup.turn_count, 1);

        // Out-of-order older Running event must NOT rewind Done status
        let ev_old = sample_event("ev-old", t0, Some(SessionStatus::Running));
        let s_old = store.record_event(&ev_old).unwrap().unwrap();
        assert_eq!(s_old.status, SessionStatus::Done);
        assert!(s_old.ended_at.is_some());

        // Newer Running event resumes session and clears ended_at
        let ev_resume = sample_event("ev-resume", t2, Some(SessionStatus::Running));
        let s_resumed = store.record_event(&ev_resume).unwrap().unwrap();
        assert_eq!(s_resumed.status, SessionStatus::Running);
        assert!(s_resumed.ended_at.is_none());

        let rollups = store.usage_rollups(7).unwrap();
        assert_eq!(rollups.len(), 1);
        assert_eq!(rollups[0].session_count, 1);
    }

    #[test]
    fn first_claude_prompt_is_attributed_once_to_the_request_model() {
        let store = Store::open_in_memory().unwrap();
        let mut prompt = sample_event("prompt", Timestamp::now(), None);
        prompt.source = SourceKind::ClaudeCode;
        prompt.event_kind = "user_prompt".into();
        prompt.provider = Some("anthropic".into());
        prompt.provider_instance = None;
        prompt.input_tokens = 0;
        prompt.output_tokens = 0;
        prompt.model = None;
        let mut request = prompt.clone();
        request.event_id = Some("api".into());
        request.event_kind = "api_request".into();
        request.model = Some("opus".into());
        request.output_tokens = 10;
        request.is_turn_complete = false;
        let mut tool_loop = request.clone();
        tool_loop.event_id = Some("api2".into());
        let mut title = request.clone();
        title.event_kind = "api_request.title".into();
        title.event_id = Some("title".into());
        title.model = Some("small".into());
        store
            .record_events(&[prompt.clone(), prompt, title])
            .unwrap();
        let pending = store.usage_rollups(1).unwrap();
        assert!(
            pending
                .iter()
                .any(|u| u.model == "unknown" && u.turn_count == 1)
        );
        store.record_events(&[request, tool_loop]).unwrap();
        let usage = store.usage_rollups(1).unwrap();
        assert_eq!(usage.len(), 2);
        let opus = usage.iter().find(|u| u.model == "opus").unwrap();
        assert_eq!((opus.turn_count, opus.output_tokens), (1, 20));
        assert_eq!(usage.iter().map(|u| u.turn_count).sum::<i64>(), 1);
        let s = store.get_session("sess-1", 10).unwrap().unwrap().0;
        assert!(s.repo_path.is_none());
        assert_eq!(s.turn_count, 1);
    }

    fn t3_sample(now: Timestamp) -> T3SessionRecord {
        let day = now.strftime("%Y-%m-%d").to_string();
        T3SessionRecord {
            session_id: "sess-1".into(),
            source: SourceKind::Codex,
            provider: Some("codex".into()),
            provider_instance: Some("codex".into()),
            provider_session_id: Some("provider-session:test".into()),
            model: Some("gpt-6.3-astra".into()),
            title: None,
            project: None,
            branch: None,
            status: SessionStatus::Idle,
            parent_session_id: None,
            t3_thread_id: "thread".into(),
            linked_pr_url: None,
            started_at: now,
            updated_at: now,
            usage: Some(BTreeMap::from([(
                (day, "gpt-6.3-astra".into()),
                T3Usage {
                    turns: 2,
                    input: 400,
                    output: 80,
                    cached: 60,
                    reasoning: 10,
                },
            )])),
        }
    }

    #[test]
    fn otlp_and_t3_never_sum_overlapping_usage_in_either_order() {
        for t3_first in [false, true] {
            let now = Timestamp::now();
            let store = Store::open_in_memory().unwrap();
            let records = [t3_sample(now)];
            if t3_first {
                store.apply_t3_batch(&records).unwrap();
            }
            let mut ev = sample_event("api", now, None);
            ev.is_turn_complete = false;
            store.record_event(&ev).unwrap();
            store.apply_t3_batch(&records).unwrap();
            let s = store.get_session("sess-1", 10).unwrap().unwrap().0;
            assert_eq!(
                (s.turn_count, s.input_tokens, s.cached_tokens),
                (2, 1000, 0)
            );
            let rows = store.usage_rollups(1).unwrap();
            assert_eq!(rows.len(), 1);
            assert_eq!(
                (
                    rows[0].session_count,
                    rows[0].turn_count,
                    rows[0].input_tokens
                ),
                (1, 2, 1000)
            );

            let mut turn = sample_event("turn", now, None);
            turn.input_tokens = 0;
            turn.output_tokens = 0;
            store.record_event(&turn).unwrap();
            store.apply_t3_batch(&records).unwrap();
            assert!(store.apply_t3_batch(&records).unwrap().is_empty());
            let s = store.get_session("sess-1", 10).unwrap().unwrap().0;
            assert_eq!((s.turn_count, s.input_tokens), (1, 1000));
            let rows = store.usage_rollups(1).unwrap();
            assert_eq!(
                (
                    rows[0].session_count,
                    rows[0].turn_count,
                    rows[0].input_tokens
                ),
                (1, 1, 1000)
            );
        }
    }

    #[test]
    fn retention_removes_only_expired_fallback_and_preserves_event_backed_aliases() {
        let now = Timestamp::now();
        let store = Store::open_in_memory().unwrap();
        let mut alias = t3_sample(now);
        alias.session_id = "provider-session:test".into();
        alias.usage = None;
        store.apply_t3_batch(&[alias]).unwrap();
        let mut ev = sample_event("event", now, None);
        ev.session_id = "provider-session:test".into();
        store.record_event(&ev).unwrap();
        let mut native = t3_sample(now);
        native.usage.as_mut().unwrap().insert(
            ("2000-01-01".into(), "older".into()),
            T3Usage {
                turns: 3,
                input: 500,
                ..Default::default()
            },
        );
        store.apply_t3_batch(&[native]).unwrap();
        store.purge_older_than(7).unwrap();
        let (alias, events) = store
            .get_session("provider-session:test", 10)
            .unwrap()
            .unwrap();
        assert_eq!((events.len(), alias.input_tokens), (1, 1000));
        let s = store.get_session("sess-1", 1).unwrap().unwrap().0;
        assert_eq!((s.turn_count, s.input_tokens), (2, 400));
        assert!(store.apply_t3_batch(&[t3_sample(now)]).unwrap().is_empty());
    }

    #[test]
    fn legacy_claude_turns_are_repaired_once_without_recounting_prior_models() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("legacy.sqlite");
        let db = Connection::open(&path).unwrap();
        db.execute_batch(SCHEMA_SQL).unwrap();
        db.execute_batch(
            r#"
            INSERT INTO sessions(session_id,source,provider,status,started_at,updated_at,turn_count)
                VALUES ('cli','claude_code','anthropic','idle','2027-01-01','2027-01-02',3),
                       ('other','claude_code','anthropic','idle','2027-01-01','2027-01-02',1);
            INSERT INTO session_events(session_id,source,event_kind,model,occurred_at) VALUES
                ('cli','claude_code','user_prompt',NULL,'2027-01-01T01:00:00Z'),
                ('cli','claude_code','claude_code.user_prompt',NULL,'2027-01-01T01:00:01Z'),
                ('other','claude_code','api_request','small','2027-01-01T01:00:02Z'),
                ('cli','claude_code','claude_code.api_request','opus','2027-01-01T01:00:03Z'),
                ('cli','claude_code','api_request','small','2027-01-01T01:00:04Z'),
                ('cli','claude_code','user_prompt',NULL,'2027-01-01T01:00:05Z'),
                ('cli','claude_code','api_request','opus','2027-01-01T01:00:06Z'),
                ('other','claude_code','user_prompt',NULL,'2027-01-01T23:59:59Z'),
                ('other','claude_code','api_request','opus','2027-01-02T00:00:01Z');
            INSERT INTO usage_rollups(day,source,provider,model,turn_count,input_tokens) VALUES
                ('2027-01-01','claude_code','anthropic','opus',0,100),
                ('2027-01-01','claude_code','anthropic','small',2,20),
                ('2027-01-02','claude_code','anthropic','opus',0,12);
        "#,
        )
        .unwrap();
        drop(db);
        for _ in 0..2 {
            let store = Store::open(&path).unwrap();
            let conn = store.conn.lock().unwrap();
            let rows = conn
                .prepare("SELECT turn_count,input_tokens FROM usage_rollups ORDER BY day,model")
                .unwrap()
                .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            assert_eq!(rows, [(2, 100), (2, 20), (0, 12)]);
            assert_eq!(
                conn.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
                    .unwrap(),
                1
            );
        }
    }

    #[test]
    fn claude_daily_provider_combines_instances_and_deduplicates_session_ids() {
        let store = Store::open_in_memory().unwrap();
        let now = Timestamp::now();
        let mut t3 = t3_sample(now);
        t3.source = SourceKind::ClaudeCode;
        t3.provider = Some("claudeAgent".into());
        t3.provider_instance = t3.provider.clone();
        store.apply_t3_batch(&[t3]).unwrap();
        let mut cli = sample_event("direct", now, None);
        cli.session_id = "separate".into();
        cli.source = SourceKind::ClaudeCode;
        cli.provider = Some("anthropic".into());
        cli.provider_instance = None;
        store.record_event(&cli).unwrap();
        let snapshot = store.usage_rollups(1).unwrap();
        assert_eq!(snapshot.len(), 1);
        assert_eq!(snapshot[0].provider, "anthropic");
        assert_eq!((snapshot[0].session_count, snapshot[0].turn_count), (2, 3));
        cli.session_id = "sess-1".into();
        cli.event_id = Some("same".into());
        cli.is_turn_complete = false;
        store.record_event(&cli).unwrap();
        let snapshot = store.usage_rollups(1).unwrap();
        assert_eq!(snapshot.len(), 1);
        assert_eq!(
            (snapshot[0].session_count, snapshot[0].input_tokens),
            (2, 2000)
        );
        let s = store.get_session("sess-1", 1).unwrap().unwrap().0;
        assert_eq!(s.provider_instance.as_deref(), Some("claudeAgent"));
    }

    #[test]
    fn shared_codex_alias_is_retired_only_for_its_own_native_thread() {
        let store = Store::open_in_memory().unwrap();
        let now = Timestamp::now();
        let shared = "provider-session:provider-instance:codex:shared";
        let mut rec = t3_sample(now);
        rec.provider_session_id = Some(shared.into());
        let mut alias = rec.clone();
        alias.session_id = shared.into();
        alias.usage = None;
        store.apply_t3_batch(&[alias]).unwrap();
        let mut other = rec.clone();
        other.session_id = "different".into();
        other.t3_thread_id = "thread-b".into();
        store.apply_t3_batch(&[other]).unwrap();
        assert!(store.get_session(shared, 1).unwrap().is_some());
        store.apply_t3_batch(&[rec]).unwrap();
        assert!(store.get_session(shared, 1).unwrap().is_none());
        assert_eq!(
            store.list_sessions(&SessionQuery::default()).unwrap().len(),
            2
        );
    }
}
