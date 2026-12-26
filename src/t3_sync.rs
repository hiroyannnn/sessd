use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use jiff::{SignedDuration, Timestamp};
use rusqlite::{Connection, OpenFlags, params};
use thiserror::Error;
use tokio::sync::broadcast;

use crate::model::{LiveEvent, SessionStatus, SourceKind};
use crate::security::sanitize_short_text;
use crate::store::{Store, StoreError, T3SessionRecord};

#[derive(Debug, Error)]
pub enum T3SyncError {
    #[error("t3 sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("store error: {0}")]
    Store(#[from] StoreError),
}

/// Performs a strictly read-only metadata sync from T3 Code's `statev2.sqlite` into `sessd`.
/// Reads into memory and closes the T3 connection BEFORE writing to `sessd` so T3 WAL checkpoints
/// are never held open. Never reads message body tables.
pub fn sync_t3_db(
    t3_db_path: &Path,
    store: &Store,
    tx: &broadcast::Sender<LiveEvent>,
    seq: &AtomicU64,
    retention_days: i64,
) -> Result<usize, T3SyncError> {
    if !t3_db_path.exists() {
        return Ok(0);
    }

    let cutoff = Timestamp::now()
        .checked_sub(SignedDuration::from_hours(retention_days.max(1) * 24))
        .unwrap_or_else(|_| Timestamp::now())
        .to_string();
    let records = read_t3_records(t3_db_path, &cutoff)?;
    // T3 SQLite connection is already closed here.

    let changed_sessions = store.apply_t3_batch(&records)?;
    for session in &changed_sessions {
        let n = seq.fetch_add(1, Ordering::Relaxed);
        // `session` already has sanitized title/project/branch from `apply_t3_batch`.
        let _ = tx.send(LiveEvent {
            seq: n,
            session_id: session.session_id.clone(),
            source: session.source,
            event_kind: "t3.thread_sync".into(),
            status: session.status,
            project: session.project.clone(),
            branch: session.branch.clone(),
            title: session.title.clone(),
            model: session.model.clone(),
            occurred_at: session.updated_at,
        });
    }

    Ok(changed_sessions.len())
}

fn read_t3_records(
    t3_db_path: &Path,
    cutoff_iso: &str,
) -> Result<Vec<T3SessionRecord>, rusqlite::Error> {
    let conn = Connection::open_with_flags(
        t3_db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(std::time::Duration::from_millis(500))?;

    let has_v2 = table_exists(&conn, "orchestration_v2_projection_threads")?;
    let has_v2_sessions = table_exists(&conn, "orchestration_v2_projection_provider_sessions")?;
    let has_v2_pthreads = table_exists(&conn, "orchestration_v2_projection_provider_threads")?;
    let has_projects = table_exists(&conn, "projection_projects")?;
    let has_prs = table_exists(&conn, "projection_thread_pull_requests")?;

    if has_v2 {
        read_v2_records(
            &conn,
            cutoff_iso,
            has_v2_sessions,
            has_v2_pthreads,
            has_projects,
            has_prs,
        )
    } else if table_exists(&conn, "projection_threads")? {
        read_v1_records(&conn, cutoff_iso, has_projects, has_prs)
    } else {
        Ok(Vec::new())
    }
}

fn table_exists(conn: &Connection, name: &str) -> Result<bool, rusqlite::Error> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
        params![name],
        |r| r.get(0),
    )
}

fn read_v2_records(
    conn: &Connection,
    cutoff_iso: &str,
    has_v2_sessions: bool,
    has_v2_pthreads: bool,
    has_projects: bool,
    has_prs: bool,
) -> Result<Vec<T3SessionRecord>, rusqlite::Error> {
    let project_select = if has_projects {
        "p.title, p.workspace_root"
    } else {
        "NULL, NULL"
    };
    let project_join = if has_projects {
        "LEFT JOIN projection_projects p ON p.project_id = t.project_id"
    } else {
        ""
    };

    let session_sub_id = if has_v2_sessions {
        "(SELECT s.provider_session_id FROM orchestration_v2_projection_provider_sessions s WHERE s.thread_id = t.thread_id ORDER BY s.updated_at DESC LIMIT 1)"
    } else {
        "NULL"
    };
    let session_sub_status = if has_v2_sessions {
        "(SELECT s.status FROM orchestration_v2_projection_provider_sessions s WHERE s.thread_id = t.thread_id ORDER BY s.updated_at DESC LIMIT 1)"
    } else {
        "NULL"
    };
    let session_sub_model = if has_v2_sessions {
        "(SELECT s.model FROM orchestration_v2_projection_provider_sessions s WHERE s.thread_id = t.thread_id ORDER BY s.updated_at DESC LIMIT 1)"
    } else {
        "NULL"
    };

    let native_sub_id = if has_v2_pthreads {
        "(SELECT json_extract(pt.payload_json, '$.nativeThreadRef.nativeId') FROM orchestration_v2_projection_provider_threads pt WHERE pt.thread_id = t.thread_id AND json_valid(pt.payload_json) ORDER BY pt.updated_at DESC LIMIT 1)"
    } else {
        "NULL"
    };

    let pr_fallback = if has_prs {
        "(SELECT pr.url FROM projection_thread_pull_requests pr WHERE pr.thread_id = t.thread_id ORDER BY pr.linked_at DESC LIMIT 1)"
    } else {
        "NULL"
    };

    let sql = format!(
        r#"
        SELECT
            t.thread_id,
            t.title,
            CASE WHEN json_valid(t.payload_json) THEN json_extract(t.payload_json, '$.branch') END,
            CASE WHEN json_valid(t.payload_json) THEN json_extract(t.payload_json, '$.worktreePath') END,
            t.created_at,
            t.updated_at,
            CASE WHEN json_valid(t.payload_json) THEN json_extract(t.payload_json, '$.settledAt') END,
            t.archived_at,
            {project_select},
            {session_sub_id},
            t.default_provider,
            t.provider_instance_id,
            COALESCE({session_sub_status}, 'idle'),
            COALESCE(
                {session_sub_model},
                CASE WHEN json_valid(t.payload_json) THEN json_extract(t.payload_json, '$.modelSelection.model') END
            ),
            {native_sub_id},
            CASE WHEN json_valid(t.payload_json) THEN json_extract(t.payload_json, '$.lineage.parentThreadId') END,
            COALESCE(
                CASE WHEN json_valid(t.payload_json) THEN json_extract(t.payload_json, '$.linkedPullRequest.url') END,
                CASE WHEN json_valid(t.payload_json) THEN json_extract(t.payload_json, '$.pullRequests[0].url') END,
                {pr_fallback}
            )
        FROM orchestration_v2_projection_threads t
        {project_join}
        WHERE t.deleted_at IS NULL
          AND t.updated_at >= ?1
        ORDER BY t.updated_at DESC
        LIMIT 200
        "#
    );

    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params![cutoff_iso], map_t3_row)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

fn read_v1_records(
    conn: &Connection,
    cutoff_iso: &str,
    has_projects: bool,
    has_prs: bool,
) -> Result<Vec<T3SessionRecord>, rusqlite::Error> {
    let has_pts = table_exists(conn, "projection_thread_sessions")?;
    let project_select = if has_projects {
        "p.title, p.workspace_root"
    } else {
        "NULL, NULL"
    };
    let project_join = if has_projects {
        "LEFT JOIN projection_projects p ON p.project_id = t.project_id"
    } else {
        ""
    };
    let pts_select = if has_pts {
        "pts.provider_session_id, pts.provider_name, pts.provider_instance_id, COALESCE(pts.status, 'idle')"
    } else {
        "NULL, NULL, NULL, 'idle'"
    };
    let pts_join = if has_pts {
        "LEFT JOIN projection_thread_sessions pts ON pts.thread_id = t.thread_id"
    } else {
        ""
    };
    let pr_select = if has_prs {
        "(SELECT pr.url FROM projection_thread_pull_requests pr WHERE pr.thread_id = t.thread_id ORDER BY pr.linked_at DESC LIMIT 1)"
    } else {
        "NULL"
    };

    let sql = format!(
        r#"
        SELECT
            t.thread_id,
            t.title,
            t.branch,
            t.worktree_path,
            t.created_at,
            t.updated_at,
            t.settled_at,
            t.archived_at,
            {project_select},
            {pts_select},
            NULL,
            NULL,
            NULL,
            {pr_select}
        FROM projection_threads t
        {project_join}
        {pts_join}
        WHERE t.deleted_at IS NULL
          AND t.updated_at >= ?1
        ORDER BY t.updated_at DESC
        LIMIT 200
        "#
    );

    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params![cutoff_iso], map_t3_row)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

fn map_t3_row(r: &rusqlite::Row<'_>) -> Result<T3SessionRecord, rusqlite::Error> {
    let thread_id: String = r.get(0)?;
    let title: Option<String> = r.get(1)?;
    let branch: Option<String> = r.get(2)?;
    let worktree_path: Option<String> = r.get(3)?;
    let created_at: String = r.get(4)?;
    let updated_at: String = r.get(5)?;
    let settled_at: Option<String> = r.get(6)?;
    let archived_at: Option<String> = r.get(7)?;
    let project_title: Option<String> = r.get(8)?;
    let workspace_root: Option<String> = r.get(9)?;
    let provider_session_id: Option<String> = r.get(10)?;
    let provider_name: Option<String> = r.get(11)?;
    let provider_instance_id: Option<String> = r.get(12)?;
    let session_status: Option<String> = r.get(13)?;
    let session_model: Option<String> = r.get(14)?;
    let native_session_id: Option<String> = r.get(15)?;
    let parent_thread_id: Option<String> = r.get(16)?;
    let linked_pr_url: Option<String> = r.get(17)?;

    let session_id = native_session_id
        .filter(|s| !s.trim().is_empty())
        .or_else(|| provider_session_id.filter(|s| !s.trim().is_empty()))
        .unwrap_or_else(|| format!("t3:{thread_id}"));

    let source = provider_name
        .as_deref()
        .map(map_t3_provider_to_source)
        .unwrap_or(SourceKind::T3Code);

    // Only settled/archived threads are Done; provider `stopped` maps to Idle so resuming works cleanly.
    let status = if settled_at.is_some() || archived_at.is_some() {
        SessionStatus::Done
    } else {
        session_status
            .as_deref()
            .map(SessionStatus::from_str_lossy)
            .unwrap_or(SessionStatus::Idle)
    };

    Ok(T3SessionRecord {
        session_id,
        source,
        provider: provider_name,
        provider_instance: provider_instance_id,
        model: session_model,
        title: title.map(|t| sanitize_short_text(&t, 160)),
        project: project_title.map(|p| sanitize_short_text(&p, 120)),
        repo_path: workspace_root,
        branch: branch.map(|b| sanitize_short_text(&b, 120)),
        worktree_path,
        status,
        parent_session_id: parent_thread_id,
        t3_thread_id: thread_id,
        linked_pr_url,
        started_at: parse_ts(&created_at),
        updated_at: parse_ts(&updated_at),
    })
}

fn map_t3_provider_to_source(provider: &str) -> SourceKind {
    let lower = provider.to_ascii_lowercase();
    if lower.contains("claude") {
        SourceKind::ClaudeCode
    } else if lower.contains("codex") || lower.contains("openai") {
        SourceKind::Codex
    } else if lower.contains("antigravity") || lower.contains("gemini") {
        SourceKind::Antigravity
    } else if lower.contains("cursor") {
        SourceKind::Cursor
    } else {
        SourceKind::T3Code
    }
}

fn parse_ts(s: &str) -> Timestamp {
    s.parse::<Timestamp>().unwrap_or_else(|_| {
        if let Ok(ms) = s.parse::<i64>() {
            Timestamp::from_millisecond(ms).unwrap_or_else(|_| Timestamp::now())
        } else {
            Timestamp::now()
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::SessionQuery;

    #[test]
    fn syncs_v2_only_threads_sanitizes_live_feed_and_extracts_lineage_parent() {
        let tmp = tempfile::tempdir().unwrap();
        let t3_path = tmp.path().join("statev2.sqlite");
        let now_s = Timestamp::now().to_string();
        let conn = Connection::open(&t3_path).unwrap();
        conn.execute_batch(
            &format!(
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
                INSERT INTO projection_projects VALUES ('p1', 'sessd', '/Users/test/sessd');
                INSERT INTO orchestration_v2_projection_threads VALUES (
                    'th-v2-only', 'p1', 'Fix ghp_1234567890abcdefghij123456 leak', 'antigravity', 'antigravity',
                    '{now_s}', '{now_s}', NULL, NULL,
                    '{{"branch":"main","lineage":{{"parentThreadId":"th-parent"}},"modelSelection":{{"model":"gemini-4-neon"}},"linkedPullRequest":{{"url":"https://github.com/hiroyannnn/sessd/pull/2"}}}}'
                );
                INSERT INTO orchestration_v2_projection_provider_sessions VALUES (
                    'ps-1', 'th-v2-only', 'antigravity', 'working', 'gemini-4-neon', '{now_s}'
                );
                INSERT INTO orchestration_v2_projection_provider_threads VALUES (
                    'pt-1', 'th-v2-only', '{now_s}', '{{"nativeThreadRef":{{"nativeId":"native-v2-1"}}}}'
                );
                "#
            ),
        )
        .unwrap();
        drop(conn);

        let store = Store::open_in_memory().unwrap();
        let (tx, mut rx) = broadcast::channel(16);
        let seq = AtomicU64::new(1);

        let count = sync_t3_db(&t3_path, &store, &tx, &seq, 30).unwrap();
        assert_eq!(count, 1);

        // LiveEvent title must be redacted!
        let live = rx.try_recv().unwrap();
        assert!(!live.title.as_deref().unwrap().contains("ghp_"));

        // Second sync with unchanged timestamp must emit 0 events (no 5s spam)
        let count2 = sync_t3_db(&t3_path, &store, &tx, &seq, 30).unwrap();
        assert_eq!(count2, 0);

        let sessions = store.list_sessions(&SessionQuery::default()).unwrap();
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].session_id, "native-v2-1");
        assert_eq!(sessions[0].parent_session_id.as_deref(), Some("th-parent"));
        assert_eq!(
            sessions[0].linked_pr_url.as_deref(),
            Some("https://github.com/hiroyannnn/sessd/pull/2")
        );
    }
}
