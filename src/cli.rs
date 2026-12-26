use std::net::SocketAddr;
use std::path::PathBuf;

use clap::{Parser, Subcommand};
use jiff::{SignedDuration, Timestamp};

use crate::config::{AppConfig, generate_hex_token};
use crate::doctor::run_doctor;
use crate::emit::{reload_daemon_token, send_emit_over_unix, watch_live_stream};
use crate::mcp::run_mcp_stdio;
use crate::model::{LiveEvent, NormalizedEvent, SessionQuery, SessionStatus, SourceKind};
use crate::server::run_daemon;
use crate::setup::render_setup;
use crate::store::Store;

#[derive(Debug, Parser)]
#[command(
    name = "sessd",
    version,
    about = "Zero-trust local session ledger and live feed for AI coding agents via OpenTelemetry"
)]
pub struct Cli {
    /// Override data directory (default: ~/.local/share/sessd)
    #[arg(long, global = true)]
    pub data_dir: Option<PathBuf>,

    /// Override config directory (default: ~/.config/sessd)
    #[arg(long, global = true)]
    pub config_dir: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Run the zero-trust local OTLP receiver (127.0.0.1:4318) and Unix-socket Live Feed daemon
    Serve {
        /// Loopback address to bind OTLP/HTTP receiver (must be 127.0.0.1 or ::1)
        #[arg(long, default_value = "127.0.0.1:4318")]
        bind: SocketAddr,

        /// Disable periodic read-only sync from T3 Code statev2.sqlite
        #[arg(long)]
        no_t3_sync: bool,

        /// Retention period in days for automatic TTL purge
        #[arg(long, default_value_t = 30)]
        retention_days: i64,
    },

    /// List recent sessions from the local SQLite ledger
    Ls {
        #[arg(long)]
        source: Option<String>,
        #[arg(long)]
        status: Option<String>,
        #[arg(long)]
        project: Option<String>,
        #[arg(long)]
        hours: Option<i64>,
        #[arg(long, default_value_t = 25)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },

    /// Show metadata and recent normalized events for a session_id or t3_thread_id
    Show {
        session_id: String,
        #[arg(long, default_value_t = 30)]
        events: usize,
        #[arg(long)]
        json: bool,
    },

    /// Stream live session events from the running daemon over its Unix domain socket
    Watch {
        /// Output raw NDJSON instead of formatted lines
        #[arg(long)]
        json: bool,
    },

    /// Show token & turn usage grouped by UTC day, source, provider, and model
    Usage {
        #[arg(long, default_value_t = 7)]
        days: i64,
        #[arg(long)]
        json: bool,
    },

    /// Print a concise Markdown or JSON digest of recent sessions (for daily reports / checkpoints)
    Digest {
        #[arg(long, default_value_t = 24)]
        hours: i64,
        #[arg(long)]
        json: bool,
    },

    /// Emit a single normalized hook event (for Antigravity, Cursor, or custom shell hooks)
    Emit(Box<EmitArgs>),

    /// Run a strictly read-only, metadata-only MCP server over stdio
    Mcp,

    /// Print safe configuration snippets for agent runtimes (claude, codex, gemini, hook, launchd, mcp)
    Setup {
        target: String,
        /// Embed the actual local OTLP bearer token instead of a placeholder
        #[arg(long)]
        with_token: bool,
    },

    /// Audit local OTel configs for non-loopback hijacks, file permissions, and daemon health
    Doctor {
        #[arg(long)]
        json: bool,
    },

    /// Initialize or rotate the 0600 OTLP bearer token (does not print unless --print is passed)
    Token {
        /// Generate a brand new token and atomically reload the running daemon
        #[arg(long)]
        rotate: bool,
        /// Print the token value to stdout
        #[arg(long)]
        print: bool,
    },

    /// Purge sessions, events, and rollups older than N days
    Purge {
        #[arg(long, default_value_t = 30)]
        days: i64,
    },
}

#[derive(Debug, clap::Args)]
pub struct EmitArgs {
    #[arg(long)]
    pub source: String,
    #[arg(long)]
    pub session_id: String,
    #[arg(long, default_value = "hook.event")]
    pub event_kind: String,
    #[arg(long)]
    pub status: Option<String>,
    #[arg(long)]
    pub provider: Option<String>,
    #[arg(long)]
    pub model: Option<String>,
    #[arg(long)]
    pub project: Option<String>,
    #[arg(long)]
    pub repo_path: Option<String>,
    #[arg(long)]
    pub branch: Option<String>,
    #[arg(long)]
    pub tool_name: Option<String>,
    #[arg(long)]
    pub title: Option<String>,
    #[arg(long)]
    pub duration_ms: Option<i64>,
    #[arg(long, default_value_t = 0)]
    pub input_tokens: i64,
    #[arg(long, default_value_t = 0)]
    pub output_tokens: i64,
    #[arg(long)]
    pub turn_complete: bool,
    #[arg(long)]
    pub error: bool,
}

pub async fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    let mut cfg = AppConfig::load_default()?;
    if let Some(d) = cli.data_dir {
        cfg.db_path = d.join("sessd.sqlite");
        cfg.socket_path = d.join("sessd.sock");
        cfg.lock_path = d.join("sessd.lock");
        cfg.data_dir = d;
    }
    if let Some(c) = cli.config_dir {
        cfg.token_path = c.join("otlp.token");
        cfg.config_dir = c;
    }

    match cli.command {
        Commands::Serve {
            bind,
            no_t3_sync,
            retention_days,
        } => {
            cfg.otlp_addr = AppConfig::validate_bind_addr(bind)?;
            cfg.retention_days = retention_days.max(1);
            let token = cfg.load_or_create_token()?;
            let store = Store::open(&cfg.db_path)?;
            run_daemon(cfg, store, token, !no_t3_sync).await?;
        }
        Commands::Ls {
            source,
            status,
            project,
            hours,
            limit,
            json,
        } => {
            let store = Store::open(&cfg.db_path)?;
            let q = SessionQuery {
                source: source.as_deref().map(SourceKind::from_str_lossy),
                status: status.as_deref().map(SessionStatus::from_str_lossy),
                project,
                since: hours.map(|h| {
                    Timestamp::now()
                        .checked_sub(SignedDuration::from_hours(h.max(1)))
                        .unwrap_or_else(|_| Timestamp::now())
                }),
                limit,
            };
            let sessions = store.list_sessions(&q)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&sessions)?);
            } else if sessions.is_empty() {
                println!("No sessions recorded yet.");
            } else {
                println!(
                    "{:<12} {:<8} {:<16} {:<18} {:<8} {:<10} TITLE / ID",
                    "SOURCE", "STATUS", "PROJECT", "MODEL", "TURNS", "TOKENS"
                );
                for s in sessions {
                    let tokens = s.input_tokens + s.output_tokens;
                    let label = s
                        .title
                        .as_deref()
                        .filter(|t| !t.is_empty())
                        .unwrap_or(&s.session_id);
                    println!(
                        "{:<12} {:<8} {:<16} {:<18} {:<8} {:<10} {}",
                        s.source.as_str(),
                        s.status.as_str(),
                        truncate_col(s.project.as_deref().unwrap_or("-"), 16),
                        truncate_col(s.model.as_deref().unwrap_or("-"), 18),
                        s.turn_count,
                        tokens,
                        truncate_col(label, 48)
                    );
                }
            }
        }
        Commands::Show {
            session_id,
            events,
            json,
        } => {
            let store = Store::open(&cfg.db_path)?;
            let Some((s, evs)) = store.get_session(&session_id, events)? else {
                eprintln!("Session not found: {session_id}");
                std::process::exit(1);
            };
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "session": s,
                        "events": evs
                    }))?
                );
            } else {
                println!("Session:  {}", s.session_id);
                println!("Source:   {} ({})", s.source.as_str(), s.status.as_str());
                if let Some(p) = &s.project {
                    println!("Project:  {p}");
                }
                if let Some(b) = &s.branch {
                    println!("Branch:   {b}");
                }
                if let Some(m) = &s.model {
                    println!("Model:    {m}");
                }
                if let Some(t) = &s.title {
                    println!("Title:    {t}");
                }
                if let Some(pr) = &s.linked_pr_url {
                    println!("PR:       {pr}");
                }
                println!(
                    "Tokens:   in={} out={} cached={} reasoning={} (turns={}, errors={})",
                    s.input_tokens,
                    s.output_tokens,
                    s.cached_tokens,
                    s.reasoning_tokens,
                    s.turn_count,
                    s.error_count
                );
                if !evs.is_empty() {
                    println!("\nRecent events:");
                    for e in evs {
                        println!(
                            "  {}  {:<28} tool={} dur={}ms in={} out={}",
                            e.occurred_at.strftime("%H:%M:%S"),
                            e.event_kind,
                            e.tool_name.as_deref().unwrap_or("-"),
                            e.duration_ms
                                .map(|d| d.to_string())
                                .unwrap_or_else(|| "-".into()),
                            e.input_tokens,
                            e.output_tokens
                        );
                    }
                }
            }
        }
        Commands::Watch { json } => {
            watch_live_stream(&cfg.socket_path, |ev_name, payload| {
                if ev_name == "lagged" {
                    eprintln!("[sessd watch] lagged: {payload}");
                    return;
                }
                if json {
                    println!("{payload}");
                } else if let Ok(ev) = serde_json::from_str::<LiveEvent>(payload) {
                    println!(
                        "[{}] #{:<4} {:<11} {:<7} {:<14} {} ({})",
                        ev.occurred_at.strftime("%H:%M:%S"),
                        ev.seq,
                        ev.source.as_str(),
                        ev.status.as_str(),
                        ev.project.as_deref().unwrap_or("-"),
                        ev.event_kind,
                        ev.title.as_deref().unwrap_or(&ev.session_id)
                    );
                }
            })
            .await
            .map_err(std::io::Error::other)?;
        }
        Commands::Usage { days, json } => {
            let store = Store::open(&cfg.db_path)?;
            let rollups = store.usage_rollups(days)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rollups)?);
            } else if rollups.is_empty() {
                println!("No usage rollups in the last {days} day(s) (UTC).");
            } else {
                println!(
                    "{:<10} {:<12} {:<14} {:<20} {:<6} {:<6} {:<10} {:<10} {:<10}",
                    "DAY(UTC)",
                    "SOURCE",
                    "PROVIDER",
                    "MODEL",
                    "SESS",
                    "TURNS",
                    "IN",
                    "OUT",
                    "CACHED"
                );
                for r in rollups {
                    println!(
                        "{:<10} {:<12} {:<14} {:<20} {:<6} {:<6} {:<10} {:<10} {:<10}",
                        r.day,
                        r.source,
                        truncate_col(&r.provider, 14),
                        truncate_col(&r.model, 20),
                        r.session_count,
                        r.turn_count,
                        r.input_tokens,
                        r.output_tokens,
                        r.cached_tokens
                    );
                }
            }
        }
        Commands::Digest { hours, json } => {
            let store = Store::open(&cfg.db_path)?;
            let since = Timestamp::now()
                .checked_sub(SignedDuration::from_hours(hours.max(1)))
                .unwrap_or_else(|_| Timestamp::now());
            let sessions = store.list_sessions(&SessionQuery {
                since: Some(since),
                limit: 200,
                ..Default::default()
            })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&sessions)?);
            } else {
                println!("# Session Digest (last {hours}h)");
                println!();
                if sessions.is_empty() {
                    println!("- No sessions recorded.");
                } else {
                    for s in sessions {
                        let proj = s.project.as_deref().unwrap_or("general");
                        let branch = s.branch.as_deref().unwrap_or("-");
                        let title = s.title.as_deref().unwrap_or(&s.session_id);
                        let pr = s
                            .linked_pr_url
                            .as_deref()
                            .map(|u| format!(" | PR: {u}"))
                            .unwrap_or_default();
                        println!(
                            "- **[{proj}]** `{}` ({}, {}, branch `{branch}`, turns={}, tokens={}){pr}",
                            title,
                            s.source.as_str(),
                            s.status.as_str(),
                            s.turn_count,
                            s.input_tokens + s.output_tokens
                        );
                    }
                }
            }
        }
        Commands::Emit(args) => {
            let EmitArgs {
                source,
                session_id,
                event_kind,
                status,
                provider,
                model,
                project,
                repo_path,
                branch,
                tool_name,
                title,
                duration_ms,
                input_tokens,
                output_tokens,
                turn_complete,
                error,
            } = *args;
            // Unique event_id ensures timeout fallback to SQLite never double-counts.
            let event_id = generate_hex_token(16).ok().map(|h| format!("hook:{h}"));
            let ev = NormalizedEvent {
                event_id,
                session_id,
                source: SourceKind::from_str_lossy(&source),
                event_kind,
                provider,
                provider_instance: None,
                model,
                title,
                project,
                repo_path,
                branch,
                worktree_path: None,
                status: status.as_deref().map(SessionStatus::from_str_lossy),
                parent_session_id: None,
                t3_thread_id: None,
                linked_pr_url: None,
                tool_name,
                event_status: Some(if error { "error" } else { "ok" }.into()),
                duration_ms,
                input_tokens,
                output_tokens,
                cached_tokens: 0,
                reasoning_tokens: 0,
                is_turn_complete: turn_complete,
                is_error: error,
                summary: None,
                occurred_at: Timestamp::now(),
            };
            if send_emit_over_unix(&cfg.socket_path, &ev).await.is_err() {
                let store = Store::open(&cfg.db_path)?;
                store.record_event(&ev)?;
            }
        }
        Commands::Mcp => {
            if !cfg.db_path.exists() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!(
                        "sessd database does not exist at {}; start `sessd serve` first",
                        cfg.db_path.display()
                    ),
                )
                .into());
            }
            let store = Store::open_read_only(&cfg.db_path)?;
            run_mcp_stdio(&store)?;
        }
        Commands::Setup { target, with_token } => {
            let token_str = if with_token {
                cfg.load_or_create_token()?
            } else {
                "<YOUR_SESSD_TOKEN_FROM_~/.config/sessd/otlp.token>".to_string()
            };
            let snippet = render_setup(&target, &cfg, &token_str).map_err(std::io::Error::other)?;
            print!("{snippet}");
        }
        Commands::Doctor { json } => {
            let report = run_doctor(&cfg).await;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                for c in &report.checks {
                    println!(
                        "[{:^4}] {:<20} {}",
                        c.status.to_uppercase(),
                        c.name,
                        c.detail
                    );
                }
            }
            if !report.healthy {
                std::process::exit(1);
            }
        }
        Commands::Token { rotate, print } => {
            let token = if rotate {
                let t = cfg.rotate_token()?;
                match reload_daemon_token(&cfg.socket_path).await {
                    Ok(()) => {
                        eprintln!("Rotated token and reloaded running sessd daemon.");
                    }
                    Err(_) => {
                        eprintln!(
                            "Rotated token on disk (no running daemon reloaded; restart `sessd serve` if active)."
                        );
                    }
                }
                t
            } else {
                cfg.load_or_create_token()?
            };
            if print {
                println!("{token}");
            } else {
                println!(
                    "Token ready at {} (mode 0600). Pass --print to display.",
                    cfg.token_path.display()
                );
            }
        }
        Commands::Purge { days } => {
            let store = Store::open(&cfg.db_path)?;
            let deleted = store.purge_older_than(days)?;
            println!("Purged {deleted} session(s) older than {days} day(s).");
        }
    }

    Ok(())
}

fn truncate_col(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else if max_chars <= 3 {
        s.chars().take(max_chars).collect()
    } else {
        let head: String = s.chars().take(max_chars - 1).collect();
        format!("{head}…")
    }
}
