use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use jiff::{SignedDuration, Timestamp};
use rusqlite::{Connection, OpenFlags, params};
use thiserror::Error;
use tokio::sync::broadcast;

use crate::model::{LiveEvent, SessionStatus, SourceKind};
use crate::security::{safe_identifier, sanitize_short_text};
use crate::store::{Store, StoreError, T3SessionRecord, T3Usage};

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
    let mut conn = Connection::open_with_flags(
        t3_db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(std::time::Duration::from_millis(500))?;

    // Pin provider bindings and their turns to the same read-only snapshot.
    let conn = conn.transaction()?;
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
        "p.title, NULL"
    } else {
        "NULL, NULL"
    };
    let project_join = if has_projects {
        "LEFT JOIN projection_projects p ON p.project_id = t.project_id"
    } else {
        ""
    };

    // The thread default can change before the next provider actually starts.
    let (pt_join, native, driver, instance, binding) = if has_v2_pthreads {
        (
            "LEFT JOIN orchestration_v2_projection_provider_threads pt
             ON pt.thread_id = t.thread_id AND json_valid(pt.payload_json)",
            "json_extract(pt.payload_json, '$.nativeThreadRef.nativeId')",
            "json_extract(pt.payload_json, '$.driver')",
            "json_extract(pt.payload_json, '$.providerInstanceId')",
            "json_extract(pt.payload_json, '$.providerSessionId')",
        )
    } else {
        ("", "NULL", "NULL", "NULL", "NULL")
    };
    let (session_join, session_id, status, model, provider) = if has_v2_sessions {
        (
            format!(
                "LEFT JOIN orchestration_v2_projection_provider_sessions s
            ON s.thread_id = t.thread_id AND s.provider_session_id = COALESCE({binding},
                (SELECT x.provider_session_id FROM orchestration_v2_projection_provider_sessions x
                 WHERE x.thread_id = t.thread_id ORDER BY x.updated_at DESC LIMIT 1))"
            ),
            "s.provider_session_id",
            "s.status",
            "s.model",
            "s.provider",
        )
    } else {
        (String::new(), "NULL", "NULL", "NULL", "NULL")
    };
    let active = if has_v2_pthreads {
        "CASE WHEN json_valid(t.payload_json) THEN
          COALESCE(pt.provider_thread_id = json_extract(t.payload_json,'$.activeProviderThreadId'), 1)
         ELSE 1 END"
    } else {
        "1"
    };
    let pt_time = if has_v2_pthreads {
        "pt.updated_at"
    } else {
        "NULL"
    };
    let order = if has_v2_pthreads {
        ", pt.updated_at DESC"
    } else {
        ""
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
            NULL,
            t.created_at,
            CASE WHEN {active} THEN t.updated_at ELSE {pt_time} END,
            CASE WHEN json_valid(t.payload_json) THEN json_extract(t.payload_json, '$.settledAt') END,
            t.archived_at,
            {project_select},
            COALESCE({binding}, {session_id}),
            COALESCE({driver}, {provider}, t.default_provider),
            COALESCE({instance}, t.provider_instance_id),
            COALESCE({status}, 'idle'),
            COALESCE(
                {model},
                CASE WHEN ({active}) AND json_valid(t.payload_json) THEN json_extract(t.payload_json, '$.modelSelection.model') END
            ),
            {native},
            CASE WHEN json_valid(t.payload_json) THEN json_extract(t.payload_json, '$.lineage.parentThreadId') END,
            COALESCE(
                CASE WHEN json_valid(t.payload_json) THEN json_extract(t.payload_json, '$.linkedPullRequest.url') END,
                CASE WHEN json_valid(t.payload_json) THEN json_extract(t.payload_json, '$.pullRequests[0].url') END,
                {pr_fallback}
            ),
            {active} AS is_active
        FROM orchestration_v2_projection_threads t
        {project_join}
        {pt_join}
        {session_join}
        WHERE t.deleted_at IS NULL AND t.updated_at >= ?1
        ORDER BY t.updated_at DESC, is_active DESC {order}
        LIMIT 1000
        "#
    );

    let mut stmt = conn.prepare(&sql)?;
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let mut rows = stmt.query([cutoff_iso])?;
    while let Some(row) = rows.next()? {
        let mut rec = map_t3_row(row)?;
        if !row.get::<_, bool>(18)? {
            rec.status = SessionStatus::Done;
            if rec.updated_at.to_string().as_str() < cutoff_iso {
                continue;
            }
        }
        if seen.insert(rec.session_id.clone()) {
            out.push(rec);
        }
    }
    if has_v2_pthreads
        && conn.query_row(
            "SELECT COUNT(*)=5 FROM pragma_table_info('orchestration_v2_projection_provider_turns')
         WHERE name IN ('provider_thread_id','thread_id','status','completed_at','payload_json')",
            [],
            |r| r.get::<_, bool>(0),
        )?
    {
        read_turn_usage(conn, &mut out, cutoff_iso)?;
    }
    Ok(out)
}

fn read_turn_usage(
    conn: &Connection,
    records: &mut [T3SessionRecord],
    cutoff: &str,
) -> rusqlite::Result<()> {
    // tokenUsage and contextUsage are snapshots. Only turnTokenUsage is additive.
    let mut stmt = conn.prepare(
        r#"SELECT date(u.completed_at), json_extract(u.payload_json,'$.model'), u.status,
            json_extract(u.payload_json,'$.turnTokenUsage.usageStatus'),
            json_extract(u.payload_json,'$.turnTokenUsage.inputTokens'),
            json_extract(u.payload_json,'$.turnTokenUsage.outputTokens'),
            json_extract(u.payload_json,'$.turnTokenUsage.cachedInputTokens'),
            json_extract(u.payload_json,'$.turnTokenUsage.cacheCreationTokens'),
            json_extract(u.payload_json,'$.turnTokenUsage.reasoningTokens')
           FROM orchestration_v2_projection_provider_turns u
           JOIN orchestration_v2_projection_provider_threads pt
             ON pt.provider_thread_id = u.provider_thread_id AND pt.thread_id = u.thread_id
           WHERE u.thread_id = ?1 AND u.completed_at >= ?3
             AND u.status IN ('completed','failed','interrupted')
             AND json_valid(pt.payload_json) AND json_valid(u.payload_json)
             AND json_extract(pt.payload_json,'$.nativeThreadRef.nativeId') = ?2
             AND COALESCE(json_extract(u.payload_json,'$.turnTokenUsage.usageScope'),'main_agent') = 'main_agent'"#,
    )?;
    for rec in records {
        if rec.provider_session_id.as_deref() == Some(&rec.session_id)
            || rec.session_id == format!("t3:{}", rec.t3_thread_id)
        {
            continue;
        }
        let mut usage = BTreeMap::new();
        let mut rows = stmt.query(params![rec.t3_thread_id, rec.session_id, cutoff])?;
        while let Some(r) = rows.next()? {
            let Some(day) = r.get::<_, Option<String>>(0)? else {
                continue;
            };
            let model = r
                .get::<_, String>(1)
                .ok()
                .and_then(|s| safe_label(&s))
                .or_else(|| rec.model.clone())
                .unwrap_or_else(|| "unknown".into());
            let completed = r.get::<_, String>(2)? == "completed";
            let available = matches!(r.get::<_, String>(3).as_deref(), Ok("complete" | "partial"));
            if !completed && !available {
                continue;
            }
            let totals = usage.entry((day, model)).or_insert_with(T3Usage::default);
            totals.turns += i64::from(completed);
            if available {
                let count = |i: usize| r.get::<_, i64>(i).unwrap_or(0).max(0);
                totals.input = totals.input.saturating_add(count(4));
                totals.output = totals.output.saturating_add(count(5));
                totals.cached = totals
                    .cached
                    .saturating_add(count(6))
                    .saturating_add(count(7));
                totals.reasoning = totals.reasoning.saturating_add(count(8));
            }
        }
        rec.usage = Some(usage);
    }
    Ok(())
}

fn safe_label(value: &str) -> Option<String> {
    (!value.trim().is_empty() && !value.contains(['/', '\\']))
        .then(|| sanitize_short_text(value, 128))
}

fn read_v1_records(
    conn: &Connection,
    cutoff_iso: &str,
    has_projects: bool,
    has_prs: bool,
) -> Result<Vec<T3SessionRecord>, rusqlite::Error> {
    let has_pts = table_exists(conn, "projection_thread_sessions")?;
    let project_select = if has_projects {
        "p.title, NULL"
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
            NULL,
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
    let raw_thread: String = r.get(0)?;
    let thread_id = safe_identifier(&raw_thread)
        .unwrap_or_else(|| crate::security::fingerprint_128(&[&raw_thread]));
    let title: Option<String> = r.get(1)?;
    let branch: Option<String> = r.get(2)?;
    let created_at: String = r.get(4)?;
    let updated_at: String = r.get(5)?;
    let settled_at: Option<String> = r.get(6)?;
    let archived_at: Option<String> = r.get(7)?;
    let project_title: Option<String> = r.get(8)?;
    let provider_session_id: Option<String> = r.get(10)?;
    let provider_name: Option<String> = r.get(11)?;
    let provider_instance_id: Option<String> = r.get(12)?;
    let session_status: Option<String> = r.get(13)?;
    let session_model: Option<String> = r.get(14)?;
    let native_session_id: Option<String> = r.get(15)?;
    let parent_thread_id: Option<String> = r.get(16)?;
    let linked_pr_url: Option<String> = r.get(17)?;

    let provider_session_id = provider_session_id.as_deref().and_then(safe_identifier);
    let session_id = native_session_id
        .as_deref()
        .and_then(safe_identifier)
        .or_else(|| {
            provider_session_id
                .as_ref()
                .filter(|id| {
                    !(id.starts_with("provider-session:provider-instance:")
                        && id.ends_with(":shared"))
                })
                .cloned()
        })
        .unwrap_or_else(|| format!("t3:{thread_id}"));

    let source = provider_name
        .as_deref()
        .map(map_t3_provider_to_source)
        .unwrap_or(SourceKind::T3Code);

    // A stopped provider may resume on a later turn.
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
        provider_session_id,
        usage: None,
        provider: provider_name.as_deref().and_then(safe_label),
        provider_instance: provider_instance_id.as_deref().and_then(safe_label),
        model: session_model.as_deref().and_then(safe_label),
        title: title.map(|t| sanitize_short_text(&t, 160)),
        project: project_title.map(|p| sanitize_short_text(&p, 120)),
        branch: branch.map(|b| sanitize_short_text(&b, 120)),
        status,
        parent_session_id: parent_thread_id.as_deref().and_then(safe_identifier),
        t3_thread_id: thread_id,
        linked_pr_url: linked_pr_url
            .as_deref()
            .and_then(crate::security::safe_pr_url),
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
        assert!(sessions[0].repo_path.is_none());
        assert_eq!(sessions[0].session_id, "native-v2-1");
        assert_eq!(sessions[0].parent_session_id.as_deref(), Some("th-parent"));
        assert_eq!(
            sessions[0].linked_pr_url.as_deref(),
            Some("https://github.com/hiroyannnn/sessd/pull/2")
        );
    }

    #[test]
    fn reconciles_cursor_alias_and_refreshes_turns_without_thread_timestamp_changes() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("t3.sqlite");
        let db = Connection::open(&path).unwrap();
        let alias = format!("provider-session:cursor:{}", "x".repeat(190));
        let now = Timestamp::now().to_string();
        db.execute_batch(&format!(r#"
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
            CREATE TABLE orchestration_v2_projection_provider_turns (
                provider_thread_id TEXT, thread_id TEXT, status TEXT, completed_at TEXT, payload_json TEXT
            );
            INSERT INTO orchestration_v2_projection_threads VALUES (
                'th', 'p', 'Title', 'cursor', 'cursor', '{now}', '{now}', NULL, NULL,
                '{{"activeProviderThreadId":"pt","worktreePath":"/private/test","modelSelection":{{"model":"grok"}}}}'
            );
        "#)).unwrap();
        let store = Store::open_in_memory().unwrap();
        let (tx, _) = broadcast::channel(16);
        let seq = AtomicU64::new(1);
        let sync = || sync_t3_db(&path, &store, &tx, &seq, 30).unwrap();
        assert_eq!(sync(), 1);
        assert!(store.get_session("t3:th", 1).unwrap().is_some());
        db.execute("INSERT INTO orchestration_v2_projection_provider_sessions VALUES (?1,'th','cursor','idle','grok',?2)",params![alias,now]).unwrap();
        assert_eq!(sync(), 1);
        assert!(store.get_session("t3:th", 1).unwrap().is_none());
        assert!(store.get_session(&alias, 1).unwrap().is_some());
        db.execute_batch(&format!(r#"
            UPDATE orchestration_v2_projection_threads SET default_provider='antigravity',
                provider_instance_id='antigravity', archived_at='{now}';
            INSERT INTO orchestration_v2_projection_provider_threads VALUES
                ('pt','th','{now}','{{"driver":"cursor","providerInstanceId":"cursor","providerSessionId":"{alias}","nativeThreadRef":{{"nativeId":"agent-1"}}}}');
            INSERT INTO orchestration_v2_projection_provider_turns VALUES
                ('pt','th','completed','{now}','{{"tokenUsage":{{"inputTokens":9999}},"turnTokenUsage":{{"usageScope":"main_agent","usageStatus":"complete","inputTokens":100,"outputTokens":11,"cachedInputTokens":70,"cacheCreationTokens":5,"reasoningTokens":4}}}}'),
                ('pt','th','completed','{now}','{{"turnTokenUsage":{{"usageStatus":"unavailable","inputTokens":999}}}}'),
                ('pt','th','running',NULL,'{{"turnTokenUsage":{{"inputTokens":999}}}}'),
                ('other','th','completed','{now}','{{"turnTokenUsage":{{"inputTokens":999}}}}');
        "#)).unwrap();
        sync();
        let all = store.list_sessions(&SessionQuery::default()).unwrap();
        assert_eq!(all.len(), 1);
        let s = &all[0];
        assert_eq!(s.session_id, "agent-1");
        assert_eq!(s.status, SessionStatus::Done);
        assert_eq!(s.source, SourceKind::Cursor);
        assert_eq!(s.provider.as_deref(), Some("cursor"));
        assert!(s.worktree_path.is_none());
        assert_eq!(
            (
                s.turn_count,
                s.input_tokens,
                s.output_tokens,
                s.cached_tokens,
                s.reasoning_tokens
            ),
            (2, 100, 11, 75, 4)
        );
        assert_eq!(sync(), 0);
        db.execute("UPDATE orchestration_v2_projection_provider_turns SET payload_json = json_set(payload_json, '$.turnTokenUsage.outputTokens', 13) WHERE rowid=1", []).unwrap();
        assert_eq!(sync(), 1);
        assert_eq!(sync(), 0);
        let usage = store.usage_rollups(1).unwrap();
        assert_eq!(usage.len(), 1);
        assert_eq!(
            (
                usage[0].turn_count,
                usage[0].output_tokens,
                usage[0].session_count
            ),
            (2, 13, 1)
        );

        db.execute_batch(&format!(r#"
            UPDATE orchestration_v2_projection_threads
              SET archived_at=NULL, payload_json='{{"activeProviderThreadId":"pt2"}}';
            INSERT INTO orchestration_v2_projection_provider_threads VALUES
                ('pt2','th','{now}','{{"driver":"antigravity","providerInstanceId":"antigravity","providerSessionId":"provider-session:agy:th","nativeThreadRef":{{"nativeId":"agy-2"}}}}');
            INSERT INTO orchestration_v2_projection_provider_turns VALUES
                ('pt2','th','completed','{now}','{{"model":"gemini","turnTokenUsage":{{"usageStatus":"partial","inputTokens":25,"outputTokens":-3,"tool_output":"PRIVATE_BODY"}}}}'),
                ('pt2','th','failed','{now}','{{"model":"gemini","turnTokenUsage":{{"usageStatus":"partial","inputTokens":5}}}}'),
                ('pt2','th','completed','{now}','broken');
        "#)).unwrap();
        sync();
        assert_eq!(sync(), 0);
        let all = store.list_sessions(&SessionQuery::default()).unwrap();
        assert_eq!(all.len(), 2);
        let active = store.get_session("th", 1).unwrap().unwrap().0;
        assert_eq!(active.source, SourceKind::Antigravity);
        assert_eq!(
            (active.turn_count, active.input_tokens, active.output_tokens),
            (1, 30, 0)
        );
        let old = store.get_session("agent-1", 1).unwrap().unwrap().0;
        assert_eq!(old.source, SourceKind::Cursor);
        assert_eq!(old.input_tokens, 100);
        assert!(
            !serde_json::to_string(&all)
                .unwrap()
                .contains("PRIVATE_BODY")
        );
    }

    #[test]
    fn shared_codex_binding_cannot_collapse_threads_before_native_ids_arrive() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(r#"
            CREATE TABLE orchestration_v2_projection_threads (
                thread_id TEXT PRIMARY KEY, title TEXT, default_provider TEXT, provider_instance_id TEXT,
                created_at TEXT, updated_at TEXT, archived_at TEXT, deleted_at TEXT, payload_json TEXT
            );
            CREATE TABLE orchestration_v2_projection_provider_threads (
                provider_thread_id TEXT PRIMARY KEY, thread_id TEXT, updated_at TEXT, payload_json TEXT
            );
            INSERT INTO orchestration_v2_projection_threads VALUES
                ('a',NULL,'codex','codex','2027-01-01T00:00:00Z','2027-01-01T00:00:00Z',NULL,NULL,'{}'),
                ('b',NULL,'codex','codex','2027-01-01T00:00:00Z','2027-01-01T00:00:00Z',NULL,NULL,'{}');
            INSERT INTO orchestration_v2_projection_provider_threads
                SELECT thread_id,thread_id,updated_at,'{"providerSessionId":"provider-session:provider-instance:codex:shared"}'
                FROM orchestration_v2_projection_threads;
        "#).unwrap();
        let read = || read_v2_records(&db, "2027-01-01", false, true, false, false).unwrap();
        let store = Store::open_in_memory().unwrap();
        assert_eq!(store.apply_t3_batch(&read()).unwrap().len(), 2);
        db.execute(
            "UPDATE orchestration_v2_projection_provider_threads
             SET payload_json=json_set(payload_json,'$.nativeThreadRef.nativeId','native-a')
             WHERE thread_id='a'",
            [],
        )
        .unwrap();
        store.apply_t3_batch(&read()).unwrap();
        assert!(store.get_session("native-a", 1).unwrap().is_some());
        assert!(store.get_session("t3:a", 1).unwrap().is_none());
        assert!(store.get_session("t3:b", 1).unwrap().is_some());
    }
}
