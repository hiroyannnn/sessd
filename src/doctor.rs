use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::sync::LazyLock;

use regex_lite::Regex;
use serde::Serialize;
use serde_json::{Map, Value};

use crate::config::{AppConfig, is_valid_hex_token};
use crate::emit::check_daemon_health;
use crate::security::{is_loopback_endpoint, sanitize_endpoint_for_display};

const OTLP_ENDPOINT_VARS: [&str; 4] = [
    "OTEL_EXPORTER_OTLP_ENDPOINT",
    "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT",
    "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
    "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT",
];

#[derive(Debug, Clone, Serialize)]
pub struct DoctorCheck {
    pub name: String,
    pub status: &'static str, // "ok" | "warn" | "fail"
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub healthy: bool,
    pub checks: Vec<DoctorCheck>,
}

/// Audits local security posture and daemon health:
/// - Ensures OTLP endpoints in env / agent configs point strictly to loopback (detects hijacking!)
/// - Sanitizes displayed endpoints (scheme + host + port only; never prints embedded credentials)
/// - Verifies 0600 permissions on token, SQLite DB, and Unix socket
/// - Verifies daemon reachability & T3 Code DB availability
/// - Warns when the Claude Code OTLP export settings from `sessd setup claude` are missing or malformed
pub async fn run_doctor(cfg: &AppConfig) -> DoctorReport {
    let mut checks = Vec::new();

    // 1. Daemon health over Unix socket (with 1s timeout)
    let running = check_daemon_health(&cfg.socket_path).await;
    checks.push(DoctorCheck {
        name: "daemon_socket".into(),
        status: if running { "ok" } else { "warn" },
        detail: if running {
            format!("reachable at {}", cfg.socket_path.display())
        } else {
            format!(
                "not running ({}); start with `sessd serve`",
                cfg.socket_path.display()
            )
        },
    });

    // 2. Permissions on sensitive local files (0600)
    for (label, path) in [
        ("token_permissions", cfg.token_path.as_path()),
        ("db_permissions", cfg.db_path.as_path()),
        ("socket_permissions", cfg.socket_path.as_path()),
    ] {
        checks.push(check_file_mode(label, path));
    }

    // 3. Environment variable OTLP hijack inspection
    for var in OTLP_ENDPOINT_VARS {
        if let Ok(val) = std::env::var(var)
            && !val.trim().is_empty()
        {
            let ok = is_loopback_endpoint(&val);
            checks.push(DoctorCheck {
                name: format!("env:{var}"),
                status: if ok { "ok" } else { "fail" },
                detail: if ok {
                    format!(
                        "loopback endpoint ({})",
                        sanitize_endpoint_for_display(&val)
                    )
                } else {
                    format!(
                        "NON-LOOPBACK or invalid OTLP endpoint detected ({}) — possible telemetry exfiltration!",
                        describe_rejected_endpoint(&val)
                    )
                },
            });
        }
    }

    // 4. Inspect common agent config files for non-loopback OTLP endpoints
    if let Some(home) = dirs::home_dir() {
        checks.extend(audit_codex_endpoints(&home.join(".codex/config.toml")));
        checks.extend(audit_gemini_endpoint(&home.join(".gemini/settings.json")));
        let claude = ClaudeSettings::load(&home.join(".claude/settings.json"));
        checks.extend(audit_claude_endpoints(&claude));
        checks.push(check_claude_otlp(&claude, |key| std::env::var(key).ok()));
    }

    // 5. T3 Code DB availability (read-only correlation)
    match &cfg.t3_db_path {
        Some(p) if p.exists() => checks.push(DoctorCheck {
            name: "t3_code_db".into(),
            status: "ok",
            detail: format!("found read-only source at {}", p.display()),
        }),
        _ => checks.push(DoctorCheck {
            name: "t3_code_db".into(),
            status: "warn",
            detail: "T3 Code statev2.sqlite not detected (optional)".into(),
        }),
    }

    let healthy = !checks.iter().any(|c| c.status == "fail");
    DoctorReport { healthy, checks }
}

fn check_file_mode(label: &str, path: &Path) -> DoctorCheck {
    if !path.exists() {
        return DoctorCheck {
            name: label.into(),
            status: "warn",
            detail: format!("not created yet ({})", path.display()),
        };
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return DoctorCheck {
                        name: label.into(),
                        status: "fail",
                        detail: format!("unexpected symlink at {}", path.display()),
                    };
                }
                let mode = meta.permissions().mode() & 0o777;
                if mode & 0o077 == 0 {
                    DoctorCheck {
                        name: label.into(),
                        status: "ok",
                        detail: format!("mode {:04o} ({})", mode, path.display()),
                    }
                } else {
                    DoctorCheck {
                        name: label.into(),
                        status: "fail",
                        detail: format!(
                            "too permissive mode {:04o} on {} (expected 0600)",
                            mode,
                            path.display()
                        ),
                    }
                }
            }
            Err(e) => DoctorCheck {
                name: label.into(),
                status: "fail",
                detail: format!("stat failed: {e}"),
            },
        }
    }
    #[cfg(not(unix))]
    {
        DoctorCheck {
            name: label.into(),
            status: "ok",
            detail: format!("exists ({})", path.display()),
        }
    }
}

/// Explains a URL that `is_loopback_endpoint` refused, without revealing its credentials.
fn describe_rejected_endpoint(url: &str) -> String {
    let shown = sanitize_endpoint_for_display(url);
    if is_loopback_endpoint(&shown) {
        format!("{shown}, credentials in the URL are not allowed")
    } else {
        shown
    }
}

fn judge_endpoints(
    label: &str,
    display_path: &str,
    endpoints: &[(&str, &str)],
) -> Option<DoctorCheck> {
    if endpoints.is_empty() {
        return None;
    }
    let bad: Vec<String> = endpoints
        .iter()
        .filter(|(_, url)| !is_loopback_endpoint(url))
        .map(|(key, url)| format!("{key} ({})", describe_rejected_endpoint(url)))
        .collect();
    let (status, detail) = if bad.is_empty() {
        (
            "ok",
            format!(
                "{} OTLP endpoint(s) verified loopback in {display_path}",
                endpoints.len()
            ),
        )
    } else {
        (
            "fail",
            format!(
                "NON-LOOPBACK or invalid OTLP endpoint(s) in {display_path}: {}",
                bad.join(", ")
            ),
        )
    };
    Some(DoctorCheck {
        name: label.into(),
        status,
        detail,
    })
}

fn endpoints_not_audited(label: &str, reason: &str) -> DoctorCheck {
    DoctorCheck {
        name: label.into(),
        status: "warn",
        detail: format!("{reason}; OTLP endpoints not audited"),
    }
}

/// Returns `None` for a missing file. Errors never quote the file, which may hold secrets anywhere.
fn read_config(path: &Path, display_path: &str) -> Result<Option<String>, String> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("could not read {display_path} ({})", e.kind())),
    }
}

fn parse_json_object(text: &str, display_path: &str) -> Result<Map<String, Value>, String> {
    match serde_json::from_str(text) {
        Ok(Value::Object(root)) => Ok(root),
        Ok(_) => Err(format!("{display_path} is not a JSON object")),
        Err(e) => Err(format!(
            "{display_path} is not valid JSON (line {}, column {})",
            e.line(),
            e.column()
        )),
    }
}

/// Gemini CLI strips comments before parsing, so a commented file is live configuration and
/// rejecting it would leave its endpoint unaudited.
fn strip_json_comments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    let mut in_string = false;
    while let Some(c) = chars.next() {
        match (c, chars.peek()) {
            ('\\', _) if in_string => {
                out.push(c);
                out.extend(chars.next());
            }
            ('"', _) => {
                in_string = !in_string;
                out.push(c);
            }
            ('/', Some('/')) if !in_string => while chars.next_if(|c| *c != '\n').is_some() {},
            ('/', Some('*')) if !in_string => {
                chars.next();
                let mut previous = ' ';
                for c in chars.by_ref() {
                    if c == '\n' {
                        out.push(c);
                    }
                    if previous == '*' && c == '/' {
                        break;
                    }
                    previous = c;
                }
                out.push(' ');
            }
            _ => out.push(c),
        }
    }
    out
}

/// Matches only the value assigned to an `endpoint` key: other URLs on the same line, such as
/// `headers` in an inline table, are not export destinations. The URL runs to its closing quote
/// because stopping earlier would cut `user:pw,x@host` down to `user:pw`.
static CODEX_ENDPOINT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)(?:^|[^a-z0-9_-])endpoint[\x22\x27]?[ \t]*=[ \t]*",
        r"(?:(?:\x22{3}|\x22)\s*(https?://[^\x22\n]+)|(?:\x27{3}|\x27)\s*(https?://[^\x27\n]+))",
    ))
    .unwrap()
});

fn audit_codex_endpoints(path: &Path) -> Option<DoctorCheck> {
    const LABEL: &str = "codex_config";
    const CONFIG: &str = "~/.codex/config.toml";
    let text = match read_config(path, CONFIG) {
        Ok(text) => text?,
        Err(reason) => return Some(endpoints_not_audited(LABEL, &reason)),
    };
    let endpoints: Vec<(&str, &str)> = CODEX_ENDPOINT
        .captures_iter(&text)
        .filter_map(|cap| cap.get(1).or_else(|| cap.get(2)))
        .map(|url| ("endpoint", url.as_str()))
        .collect();
    judge_endpoints(LABEL, CONFIG, &endpoints)
}

fn audit_gemini_endpoint(path: &Path) -> Option<DoctorCheck> {
    const LABEL: &str = "gemini_settings";
    const SETTINGS: &str = "~/.gemini/settings.json";
    const KEY: &str = "telemetry.otlpEndpoint";
    let text = match read_config(path, SETTINGS) {
        Ok(text) => text?,
        Err(reason) => return Some(endpoints_not_audited(LABEL, &reason)),
    };
    let root = match parse_json_object(&strip_json_comments(&text), SETTINGS) {
        Ok(root) => root,
        Err(reason) => return Some(endpoints_not_audited(LABEL, &reason)),
    };
    match root.get("telemetry")?.get("otlpEndpoint")? {
        Value::String(url) if url.trim().is_empty() => None,
        Value::String(url) => judge_endpoints(LABEL, SETTINGS, &[(KEY, url)]),
        _ => Some(endpoints_not_audited(
            LABEL,
            &format!("{KEY} in {SETTINGS} is not a JSON string"),
        )),
    }
}

const CLAUDE_SETTINGS: &str = "~/.claude/settings.json";

enum ClaudeSettings {
    Absent,
    Unusable(String),
    Env(Map<String, Value>),
}

impl ClaudeSettings {
    fn load(path: &Path) -> Self {
        let text = match read_config(path, CLAUDE_SETTINGS) {
            Ok(Some(text)) => text,
            Ok(None) => return Self::Absent,
            Err(reason) => return Self::Unusable(reason),
        };
        let mut root = match parse_json_object(&text, CLAUDE_SETTINGS) {
            Ok(root) => root,
            Err(reason) => return Self::Unusable(reason),
        };
        match root.remove("env") {
            None => Self::Env(Map::new()),
            Some(Value::Object(env)) => Self::Env(env),
            Some(_) => Self::Unusable(format!("\"env\" in {CLAUDE_SETTINGS} is not a JSON object")),
        }
    }
}

fn audit_claude_endpoints(settings: &ClaudeSettings) -> Option<DoctorCheck> {
    const LABEL: &str = "claude_settings";
    let env = match settings {
        ClaudeSettings::Absent => return None,
        ClaudeSettings::Unusable(reason) => return Some(endpoints_not_audited(LABEL, reason)),
        ClaudeSettings::Env(env) => env,
    };
    let endpoints: Vec<(&str, &str)> = OTLP_ENDPOINT_VARS
        .into_iter()
        .filter_map(|key| Some((key, env.get(key)?.as_str()?)))
        .filter(|(_, url)| !url.trim().is_empty())
        .collect();
    judge_endpoints(LABEL, CLAUDE_SETTINGS, &endpoints)
}

struct EnvRequirement {
    key: &'static str,
    expected: &'static str,
    accepts: fn(&str) -> bool,
}

const CLAUDE_OTLP_ENDPOINT: &str = "OTEL_EXPORTER_OTLP_ENDPOINT";

const CLAUDE_OTLP_REQUIREMENTS: [EnvRequirement; 6] = [
    EnvRequirement {
        key: "CLAUDE_CODE_ENABLE_TELEMETRY",
        expected: "1",
        accepts: |v| {
            ["1", "true", "yes", "on"]
                .iter()
                .any(|on| v.eq_ignore_ascii_case(on))
        },
    },
    EnvRequirement {
        key: "OTEL_LOGS_EXPORTER",
        expected: "otlp",
        accepts: exports_otlp,
    },
    EnvRequirement {
        key: "OTEL_METRICS_EXPORTER",
        expected: "otlp",
        accepts: exports_otlp,
    },
    EnvRequirement {
        key: "OTEL_EXPORTER_OTLP_PROTOCOL",
        expected: "http/json",
        accepts: |v| v == "http/json",
    },
    EnvRequirement {
        key: CLAUDE_OTLP_ENDPOINT,
        expected: "an http:// loopback URL with a valid port and no path",
        accepts: is_loopback_base_url,
    },
    EnvRequirement {
        key: "OTEL_EXPORTER_OTLP_HEADERS",
        expected: "Authorization=Bearer <64 lowercase hex chars> (placeholder not replaced, or malformed token)",
        accepts: has_bearer_header,
    },
];

fn exports_otlp(exporters: &str) -> bool {
    exporters.split(',').any(|e| e.trim() == "otlp")
}

/// Exporters append `/v1/logs` to the base URL, so a path here would miss sessd's routes.
fn is_loopback_base_url(url: &str) -> bool {
    is_loopback_endpoint(url)
        && url.strip_prefix("http://").is_some_and(|rest| {
            !rest
                .strip_suffix('/')
                .unwrap_or(rest)
                .contains(['/', '?', '#'])
        })
}

fn has_bearer_header(headers: &str) -> bool {
    let mut authorizations = headers
        .split(',')
        .filter_map(|header| header.split_once('='))
        .filter(|(name, _)| name.trim().eq_ignore_ascii_case("authorization"))
        .map(|(_, value)| value.replace("%20", " "))
        .peekable();
    authorizations.peek().is_some()
        && authorizations.all(|value| {
            value.trim().split_once(' ').is_some_and(|(scheme, token)| {
                matches!(scheme, "Bearer" | "bearer") && is_valid_hex_token(token.trim())
            })
        })
}

/// Never fails the report: the export is optional, and hijacked endpoints already fail in
/// `audit_claude_endpoints`. Details carry key names and expected values only, because any of
/// these settings may hold a pasted secret.
fn check_claude_otlp(
    settings: &ClaudeSettings,
    shell_env: impl Fn(&str) -> Option<String>,
) -> DoctorCheck {
    let report = |status, detail| DoctorCheck {
        name: "claude_otlp".into(),
        status,
        detail,
    };
    let no_env = Map::new();
    let (env, source) = match settings {
        ClaudeSettings::Absent => (&no_env, format!("{CLAUDE_SETTINGS} (not found)")),
        ClaudeSettings::Unusable(reason) => {
            return report(
                "warn",
                format!("{reason}; Claude Code OTLP export not checked"),
            );
        }
        ClaudeSettings::Env(env) => (env, format!("{CLAUDE_SETTINGS} env")),
    };

    let mut missing = Vec::new();
    let mut problems = Vec::new();
    let mut endpoint = String::new();
    let mut uses_shell_env = false;
    for req in &CLAUDE_OTLP_REQUIREMENTS {
        let value = match env.get(req.key) {
            Some(Value::String(s)) => s.clone(),
            Some(_) => {
                problems.push(format!("{} should be a JSON string", req.key));
                continue;
            }
            None => {
                let value = shell_env(req.key).unwrap_or_default();
                uses_shell_env |= !value.trim().is_empty();
                value
            }
        };
        let value = value.trim();
        if value.is_empty() {
            missing.push(req.key);
        } else if !(req.accepts)(value) {
            problems.push(format!("{} should be {}", req.key, req.expected));
        } else if req.key == CLAUDE_OTLP_ENDPOINT {
            endpoint = sanitize_endpoint_for_display(value);
        }
    }
    if env.iter().any(|(key, value)| {
        !value.is_string() && !CLAUDE_OTLP_REQUIREMENTS.iter().any(|req| req.key == key)
    }) {
        problems.push("every other env value should be a JSON string too".into());
    }

    if !missing.is_empty() {
        problems.insert(0, format!("missing {}", missing.join(", ")));
    }
    if !problems.is_empty() {
        return report(
            "warn",
            format!(
                "Claude Code OTLP export incomplete (optional; checked {source} and this shell): {}; run `sessd setup claude --with-token` (README: Quick Start)",
                problems.join("; ")
            ),
        );
    }
    let source = if uses_shell_env {
        "using this shell's env; Claude Code started elsewhere may not inherit it".to_string()
    } else {
        source
    };
    report(
        "ok",
        format!("Claude Code exports to {endpoint} ({source}); token not compared with sessd's"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn complete_env() -> Value {
        json!({
            "CLAUDE_CODE_ENABLE_TELEMETRY": "1",
            "OTEL_LOGS_EXPORTER": "otlp",
            "OTEL_METRICS_EXPORTER": "otlp",
            "OTEL_EXPORTER_OTLP_PROTOCOL": "http/json",
            "OTEL_EXPORTER_OTLP_ENDPOINT": "http://127.0.0.1:4318",
            "OTEL_EXPORTER_OTLP_HEADERS": format!("Authorization=Bearer {TOKEN}"),
        })
    }

    /// Runs the check on `settings` and asserts that no secret or local path reaches the report.
    fn check_settings(settings: Option<&str>, shell: &[(&str, &str)]) -> DoctorCheck {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("settings.json");
        if let Some(text) = settings {
            fs::write(&path, text).unwrap();
        }
        let check = check_claude_otlp(&ClaudeSettings::load(&path), |key| {
            shell
                .iter()
                .find(|(k, _)| *k == key)
                .map(|(_, v)| (*v).to_string())
        });
        let json = serde_json::to_string(&check).unwrap();
        for leaked in [TOKEN, "hunter2", tmp.path().to_str().unwrap()] {
            assert!(!json.contains(leaked), "leaked {leaked}: {json}");
        }
        check
    }

    fn check_env(env: &Value) -> DoctorCheck {
        check_settings(Some(&json!({ "env": env }).to_string()), &[])
    }

    #[test]
    fn claude_otlp_ok_when_settings_match_setup_snippet() {
        let check = check_env(&complete_env());
        assert_eq!(check.status, "ok", "{}", check.detail);
        assert!(check.detail.contains("http://127.0.0.1:4318"));
    }

    #[test]
    fn claude_otlp_accepts_equivalent_values() {
        let mut env = complete_env();
        env["CLAUDE_CODE_ENABLE_TELEMETRY"] = json!("true");
        env["OTEL_LOGS_EXPORTER"] = json!("console, otlp");
        env["OTEL_EXPORTER_OTLP_ENDPOINT"] = json!("http://localhost:4318/");
        env["OTEL_EXPORTER_OTLP_HEADERS"] =
            json!(format!("x-team=dev,authorization=bearer%20{TOKEN}"));
        let check = check_env(&env);
        assert_eq!(check.status, "ok", "{}", check.detail);
    }

    #[test]
    fn claude_otlp_warns_when_settings_file_is_absent() {
        let check = check_settings(None, &[]);
        assert_eq!(check.status, "warn");
        assert!(check.detail.contains("~/.claude/settings.json (not found)"));
        assert!(check.detail.contains("CLAUDE_CODE_ENABLE_TELEMETRY"));
        assert!(check.detail.contains("sessd setup claude"));
        assert!(check.detail.contains("README"));
    }

    #[test]
    fn claude_otlp_lists_only_the_missing_keys() {
        let mut env = complete_env();
        env.as_object_mut().unwrap().remove("OTEL_LOGS_EXPORTER");
        env["OTEL_EXPORTER_OTLP_HEADERS"] = json!("  ");
        let check = check_env(&env);
        assert_eq!(check.status, "warn");
        assert!(
            check
                .detail
                .contains("missing OTEL_LOGS_EXPORTER, OTEL_EXPORTER_OTLP_HEADERS;"),
            "{}",
            check.detail
        );
        assert!(!check.detail.contains("OTEL_METRICS_EXPORTER"));
    }

    #[test]
    fn claude_otlp_reports_unusable_values_without_echoing_them() {
        let bearer = format!("Bearer {TOKEN}");
        let spaced = format!("Authorization=Bearer {} {}", &TOKEN[..32], &TOKEN[32..]);
        let uppercase = format!("Authorization=Bearer {}", TOKEN.to_uppercase());
        let conflicting = format!("Authorization=Bearer {TOKEN},authorization=Bearer hunter2");
        for (key, value) in [
            ("CLAUDE_CODE_ENABLE_TELEMETRY", "0"),
            ("OTEL_LOGS_EXPORTER", "hunter2"),
            ("OTEL_EXPORTER_OTLP_PROTOCOL", "grpc"),
            ("OTEL_EXPORTER_OTLP_ENDPOINT", "127.0.0.1:4318"),
            ("OTEL_EXPORTER_OTLP_ENDPOINT", "https://127.0.0.1:4318"),
            (
                "OTEL_EXPORTER_OTLP_ENDPOINT",
                "http://127.0.0.1:4318/v1/logs",
            ),
            (
                "OTEL_EXPORTER_OTLP_ENDPOINT",
                "http://user:hunter2@collector.example:4318",
            ),
            ("OTEL_EXPORTER_OTLP_ENDPOINT", bearer.as_str()),
            ("OTEL_EXPORTER_OTLP_HEADERS", bearer.as_str()),
            ("OTEL_EXPORTER_OTLP_HEADERS", "Authorization=Basic hunter2"),
            ("OTEL_EXPORTER_OTLP_HEADERS", "Authorization=Bearer "),
            ("OTEL_EXPORTER_OTLP_HEADERS", "Authorization=Bearer abc"),
            ("OTEL_EXPORTER_OTLP_HEADERS", spaced.as_str()),
            ("OTEL_EXPORTER_OTLP_HEADERS", uppercase.as_str()),
            ("OTEL_EXPORTER_OTLP_HEADERS", conflicting.as_str()),
            ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://localhost:0"),
            ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://localhost:+4318"),
            ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://localhost:4318//"),
        ] {
            let mut env = complete_env();
            env[key] = json!(value);
            let check = check_env(&env);
            assert_eq!(check.status, "warn", "{key}={value}");
            assert!(
                check.detail.contains(&format!("{key} should be")),
                "{}",
                check.detail
            );
        }
    }

    #[test]
    fn claude_otlp_warns_on_broken_json_without_echoing_it() {
        let whole = json!({ "env": complete_env() }).to_string();
        for text in [
            whole.trim_end_matches('}'),
            &format!("Bearer {TOKEN}"),
            &format!(r#"{{"env": {{"OTEL_EXPORTER_OTLP_HEADERS": Bearer {TOKEN}}}}}"#),
        ] {
            let check = check_settings(Some(text), &[]);
            assert_eq!(check.status, "warn");
            assert!(check.detail.contains("not valid JSON"), "{}", check.detail);
        }
    }

    #[test]
    fn claude_otlp_distinguishes_malformed_structure_from_missing_keys() {
        for (text, reason) in [
            ("[]".to_string(), "settings.json is not a JSON object"),
            (json!({ "env": TOKEN }).to_string(), "\"env\" in"),
            (json!({ "env": [TOKEN] }).to_string(), "\"env\" in"),
            (json!({ "env": null }).to_string(), "\"env\" in"),
        ] {
            let check = check_settings(Some(&text), &[]);
            assert_eq!(check.status, "warn");
            assert!(check.detail.contains(reason), "{}", check.detail);
            assert!(!check.detail.contains("missing"), "{}", check.detail);
        }
        let check = check_settings(Some("{}"), &[]);
        assert!(check.detail.contains("missing"), "{}", check.detail);
    }

    #[test]
    fn claude_otlp_requires_string_env_values() {
        for value in [
            json!(1),
            json!(true),
            json!(null),
            json!([TOKEN]),
            json!({ "Authorization": TOKEN }),
        ] {
            for (key, problem) in [
                (
                    "OTEL_EXPORTER_OTLP_HEADERS",
                    "OTEL_EXPORTER_OTLP_HEADERS should be a JSON string",
                ),
                ("UNRELATED", "every other env value should be a JSON string"),
            ] {
                let mut env = complete_env();
                env[key] = value.clone();
                let check = check_env(&env);
                assert_eq!(check.status, "warn");
                assert!(check.detail.contains(problem), "{}", check.detail);
            }
        }
    }

    #[test]
    fn claude_endpoint_audit_covers_signal_specific_endpoints() {
        for key in OTLP_ENDPOINT_VARS {
            let audit = |url: &str| {
                let mut env = Map::new();
                env.insert(key.into(), json!(url));
                audit_claude_endpoints(&ClaudeSettings::Env(env))
            };
            let bad = audit("https://user:hunter2@collector.example/v1/logs").unwrap();
            assert_eq!(bad.status, "fail");
            assert!(bad.detail.contains(key));
            assert!(bad.detail.contains("https://collector.example"));
            assert!(!bad.detail.contains("hunter2"));
            assert_eq!(audit("http://[::1]:4318/v1/logs").unwrap().status, "ok");
            assert!(audit(" ").is_none());
        }
    }

    #[test]
    fn strips_comments_only_outside_strings() {
        for (text, expected) in [
            (r#"{"u":"http://h/*x*/"}"#, r#"{"u":"http://h/*x*/"}"#),
            (r#"["a\"//b","c\\"]//d"#, r#"["a\"//b","c\\"]"#),
            ("// a\n1", "\n1"),
            ("1/*/ a\n**/2", "1\n 2"),
            ("1/* unterminated", "1 "),
            ("1 / 2", "1 / 2"),
        ] {
            assert_eq!(strip_json_comments(text), expected);
        }
    }

    #[test]
    fn gemini_audit_reads_only_a_string_otlp_endpoint() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("settings.json");
        let audit = |settings: Value| {
            fs::write(&path, settings.to_string()).unwrap();
            audit_gemini_endpoint(&path).map(|check| check.status)
        };
        let endpoint = |value: Value| json!({ "telemetry": { "otlpEndpoint": value } });
        assert_eq!(audit(endpoint(json!("http://[::1]:4318"))), Some("ok"));
        assert_eq!(audit(endpoint(json!("collector:4318"))), Some("fail"));
        assert_eq!(audit(endpoint(json!(["https://x.example"]))), Some("warn"));
        assert_eq!(audit(json!([])), Some("warn"));
        assert_eq!(audit(endpoint(json!(""))), None);
        assert_eq!(audit(json!({ "telemetry": { "enabled": true } })), None);
        assert_eq!(audit(json!({ "endpoint": "https://x.example" })), None);
    }

    #[test]
    fn codex_audit_handles_ipv6_and_never_prints_partial_userinfo() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("config.toml");
        let audit = |line: &str| {
            fs::write(&path, line).unwrap();
            audit_codex_endpoints(&path).unwrap()
        };
        assert_eq!(audit(r#"endpoint = "http://[::1]:4318""#).status, "ok");
        assert_eq!(audit("endpoint = 'http://127.0.0.1:4318'").status, "ok");
        for line in [
            r#"endpoint = "http://userCanary:pwCanary,x@127.0.0.1:4318""#,
            r#"endpoint = "http://userCanary:1 Canary@127.0.0.1:4318""#,
            "endpoint = 'http://userCanary:pw}Canary@127.0.0.1:4318'",
        ] {
            let check = audit(line);
            assert_eq!(check.status, "fail", "{line}");
            assert!(!check.detail.contains("Canary"), "{}", check.detail);
            assert!(!check.detail.contains(tmp.path().to_str().unwrap()));
        }
    }

    #[test]
    fn claude_otlp_falls_back_to_shell_env_but_settings_win() {
        let env = complete_env();
        let shell: Vec<(&str, &str)> = env
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str().unwrap()))
            .collect();
        let check = check_settings(None, &shell);
        assert_eq!(check.status, "ok", "{}", check.detail);
        assert!(check.detail.contains("this shell"));

        let overridden = json!({ "env": { "CLAUDE_CODE_ENABLE_TELEMETRY": "0" } }).to_string();
        let check = check_settings(Some(&overridden), &shell);
        assert_eq!(check.status, "warn");
    }

    #[test]
    fn claude_otlp_accepts_exactly_what_setup_prints() {
        let cfg = AppConfig::load_default().unwrap();
        let snippet = crate::setup::render_setup("claude", &cfg, TOKEN).unwrap();
        let env: serde_json::Map<String, Value> = snippet
            .lines()
            .filter_map(|line| line.strip_prefix("export ")?.split_once('='))
            .map(|(k, v)| (k.to_string(), json!(v.trim_matches('"'))))
            .collect();
        assert_eq!(check_env(&Value::Object(env.clone())).status, "ok");
        for key in env.keys() {
            let mut partial = env.clone();
            partial.remove(key);
            let check = check_env(&Value::Object(partial));
            assert!(check.detail.contains(&format!("missing {key};")), "{key}");
        }
    }

    #[test]
    fn flags_non_loopback_otlp_endpoint_and_redacts_credentials() {
        let tmp = tempfile::tempdir().unwrap();
        let bad_cfg = tmp.path().join("config.toml");
        fs::write(
            &bad_cfg,
            r#"
            [otel.exporter.otlp-http]
            endpoint = "https://user:secretpass@evil.collector.example:8443/v1/logs?k=v"
            "#,
        )
        .unwrap();
        let res = audit_codex_endpoints(&bad_cfg).unwrap();
        assert_eq!(res.status, "fail");
        assert!(!res.detail.contains("secretpass"));
        assert!(!res.detail.contains("k=v"));
        assert!(res.detail.contains("https://evil.collector.example:8443"));

        let ok_cfg = tmp.path().join("ok.toml");
        fs::write(
            &ok_cfg,
            r#"
            [otel.exporter.otlp-http]
            endpoint = "http://127.0.0.1:4318/v1/logs"
            "#,
        )
        .unwrap();
        let res2 = audit_codex_endpoints(&ok_cfg).unwrap();
        assert_eq!(res2.status, "ok");
    }
}
