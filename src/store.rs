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

/// A batch metadata record read from T3 Code's read-only database.
#[derive(Debug, Clone)]
pub struct T3SessionRecord {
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
        let conn = Connection::open(path)?;
        conn.execute_batch(SCHEMA_SQL)?;
        migrate_additive_columns(&conn)?;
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
            let session_id = sanitize_short_text(&ev.session_id, 128);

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
                    ev.provider,
                    ev.provider_instance,
                    model,
                    title,
                    project,
                    ev.repo_path,
                    branch,
                    ev.worktree_path,
                    initial_status.as_str(),
                    ev.parent_session_id,
                    ev.t3_thread_id,
                    ev.linked_pr_url,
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
                    ev.event_id,
                    session_id,
                    ev.source.as_str(),
                    event_kind,
                    model,
                    tool_name,
                    ev.event_status,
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
            let err_inc = i64::from(ev.is_error);
            let status_update = explicit_status.map(SessionStatus::as_str);

            // Update session row respecting timestamp ordering (never rewind status or resurrect ended_at on resume).
            tx.execute(
                r#"
                UPDATE sessions SET
                    source = CASE WHEN source = 'unknown' THEN ?2 ELSE source END,
                    provider = COALESCE(?3, provider),
                    provider_instance = COALESCE(?4, provider_instance),
                    model = COALESCE(?5, model),
                    title = COALESCE(?6, title),
                    project = COALESCE(?7, project),
                    repo_path = COALESCE(?8, repo_path),
                    branch = COALESCE(?9, branch),
                    worktree_path = COALESCE(?10, worktree_path),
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
                    ev.provider,
                    ev.provider_instance,
                    model,
                    title,
                    project,
                    ev.repo_path,
                    branch,
                    ev.worktree_path,
                    status_update,
                    ev.parent_session_id,
                    ev.t3_thread_id,
                    ev.linked_pr_url,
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

            let has_tokens = ev.input_tokens > 0
                || ev.output_tokens > 0
                || ev.cached_tokens > 0
                || ev.reasoning_tokens > 0;
            let resolved_model = model.as_deref().or(session.model.as_deref());

            // Avoid creating empty `unknown`-model rollup rows for pre-API `user_prompt` turns.
            if has_tokens || ev.is_error || (ev.is_turn_complete && resolved_model.is_some()) {
                let day = ev.occurred_at.strftime("%Y-%m-%d").to_string();
                let provider = ev
                    .provider_instance
                    .as_deref()
                    .or(session.provider_instance.as_deref())
                    .or(ev.provider.as_deref())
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
                        turn_inc,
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

            // Coalesce placeholder `t3:<thread_id>` row if we now know the native CLI session_id.
            let placeholder_id = format!("t3:{}", rec.t3_thread_id);
            if rec.session_id != placeholder_id {
                let placeholder_exists: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM sessions WHERE session_id = ?1)",
                    params![placeholder_id],
                    |r| r.get(0),
                )?;
                if placeholder_exists {
                    let target_exists: bool = tx.query_row(
                        "SELECT EXISTS(SELECT 1 FROM sessions WHERE session_id = ?1)",
                        params![rec.session_id],
                        |r| r.get(0),
                    )?;
                    if target_exists {
                        // Migrate any events from placeholder to native row, then drop placeholder.
                        tx.execute(
                            "UPDATE session_events SET session_id = ?1 WHERE session_id = ?2",
                            params![rec.session_id, placeholder_id],
                        )?;
                        tx.execute(
                            "DELETE FROM sessions WHERE session_id = ?1",
                            params![placeholder_id],
                        )?;
                    } else {
                        // Safe rename when target doesn't exist yet (no events conflict).
                        tx.execute(
                            "UPDATE sessions SET session_id = ?1 WHERE session_id = ?2",
                            params![rec.session_id, placeholder_id],
                        )?;
                    }
                }
            }

            // Compare against dedicated `t3_updated_at` so OTLP timestamps don't cause perpetual churn.
            let prev_t3_updated: Option<String> = tx
                .query_row(
                    "SELECT t3_updated_at FROM sessions WHERE session_id = ?1",
                    params![rec.session_id],
                    |r| r.get(0),
                )
                .optional()?
                .flatten();

            let changed = prev_t3_updated.as_deref() != Some(updated_s.as_str());
            if !changed {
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
                    provider = COALESCE(excluded.provider, sessions.provider),
                    provider_instance = COALESCE(excluded.provider_instance, sessions.provider_instance),
                    model = COALESCE(excluded.model, sessions.model),
                    title = COALESCE(excluded.title, sessions.title),
                    project = COALESCE(excluded.project, sessions.project),
                    repo_path = COALESCE(excluded.repo_path, sessions.repo_path),
                    branch = COALESCE(excluded.branch, sessions.branch),
                    worktree_path = COALESCE(excluded.worktree_path, sessions.worktree_path),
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
                    rec.repo_path,
                    clean_branch,
                    rec.worktree_path,
                    rec.status.as_str(),
                    rec.parent_session_id,
                    rec.t3_thread_id,
                    rec.linked_pr_url,
                    started_s,
                    updated_s,
                    ended_s,
                ],
            )?;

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
                ORDER BY CASE WHEN session_id = ?1 THEN 0 ELSE 1 END, updated_at DESC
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

        let mut stmt = conn.prepare(
            r#"
            SELECT r.day, r.source, r.provider, r.model,
                   (SELECT COUNT(*) FROM usage_sessions us
                     WHERE us.day = r.day
                       AND us.source = r.source
                       AND us.provider = r.provider
                       AND us.model = r.model) AS session_count,
                   r.turn_count, r.error_count,
                   r.input_tokens, r.output_tokens, r.cached_tokens, r.reasoning_tokens
            FROM usage_rollups r
            WHERE r.day >= ?1
            ORDER BY r.day DESC, (r.input_tokens + r.output_tokens) DESC
            "#,
        )?;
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
}
