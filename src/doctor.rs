use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use regex_lite::Regex;
use serde::Serialize;
use serde_json::Value;

use crate::config::AppConfig;
use crate::emit::check_daemon_health;
use crate::security::{is_loopback_endpoint, sanitize_endpoint_for_display};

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
    for var in [
        "OTEL_EXPORTER_OTLP_ENDPOINT",
        "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT",
        "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
        "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT",
    ] {
        if let Ok(val) = std::env::var(var)
            && !val.trim().is_empty()
        {
            let ok = is_loopback_endpoint(&val);
            let safe_url = sanitize_endpoint_for_display(&val);
            checks.push(DoctorCheck {
                name: format!("env:{var}"),
                status: if ok { "ok" } else { "fail" },
                detail: if ok {
                    format!("loopback endpoint ({safe_url})")
                } else {
                    format!(
                        "NON-LOOPBACK OTLP endpoint detected ({safe_url}) — possible telemetry exfiltration!"
                    )
                },
            });
        }
    }

    // 4. Inspect common agent config files for non-loopback OTLP endpoints
    if let Some(home) = dirs::home_dir() {
        for (label, rel) in [
            ("codex_config", ".codex/config.toml"),
            ("claude_settings", ".claude/settings.json"),
            ("gemini_settings", ".gemini/settings.json"),
        ] {
            let p = home.join(rel);
            if let Some(check) = audit_config_endpoints(label, &p) {
                checks.push(check);
            }
        }
        checks.push(check_claude_otlp(
            &home.join(".claude/settings.json"),
            |key| std::env::var(key).ok(),
        ));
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

fn audit_config_endpoints(label: &str, path: &Path) -> Option<DoctorCheck> {
    if !path.exists() {
        return None;
    }
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) => {
            return Some(DoctorCheck {
                name: label.into(),
                status: "warn",
                detail: format!("could not read {} for endpoint audit: {e}", path.display()),
            });
        }
    };

    let url_re =
        Regex::new(r"(?i)(?:otlp|endpoint)[^\n]{0,80}(https?://[^\s\x22\x27,}\]]+)").ok()?;
    let mut bad = Vec::new();
    let mut found = 0usize;
    for cap in url_re.captures_iter(&text) {
        if let Some(m) = cap.get(1) {
            found += 1;
            let url = m.as_str();
            if !is_loopback_endpoint(url) {
                bad.push(sanitize_endpoint_for_display(url));
            }
        }
    }
    if found == 0 {
        return None;
    }
    if bad.is_empty() {
        Some(DoctorCheck {
            name: label.into(),
            status: "ok",
            detail: format!(
                "{found} OTLP endpoint(s) verified loopback in {}",
                path.display()
            ),
        })
    } else {
        Some(DoctorCheck {
            name: label.into(),
            status: "fail",
            detail: format!(
                "NON-LOOPBACK OTLP endpoint(s) in {}: {}",
                path.display(),
                bad.join(", ")
            ),
        })
    }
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
        expected: "an http:// loopback URL without a path",
        accepts: is_loopback_base_url,
    },
    EnvRequirement {
        key: "OTEL_EXPORTER_OTLP_HEADERS",
        expected: "Authorization=Bearer <token>",
        accepts: has_bearer_header,
    },
];

fn exports_otlp(exporters: &str) -> bool {
    exporters.split(',').any(|e| e.trim() == "otlp")
}

/// Exporters append `/v1/logs` to the base URL, so a path here would miss sessd's routes.
fn is_loopback_base_url(url: &str) -> bool {
    url.starts_with("http://")
        && is_loopback_endpoint(url)
        && sanitize_endpoint_for_display(url) == url.trim_end_matches('/')
}

fn has_bearer_header(headers: &str) -> bool {
    headers.split(',').any(|header| {
        header.split_once('=').is_some_and(|(name, value)| {
            let value = value.replace("%20", " ");
            name.trim().eq_ignore_ascii_case("authorization")
                && value
                    .trim_start()
                    .split_once(' ')
                    .is_some_and(|(scheme, token)| {
                        matches!(scheme, "Bearer" | "bearer") && !token.trim().is_empty()
                    })
        })
    })
}

/// Never fails the report: the export is optional, and hijacked endpoints already fail in
/// `audit_config_endpoints`. Details carry key names and expected values only, because any of
/// these settings may hold a pasted secret.
fn check_claude_otlp(
    settings_path: &Path,
    shell_env: impl Fn(&str) -> Option<String>,
) -> DoctorCheck {
    const SETTINGS: &str = "~/.claude/settings.json";
    let report = |status, detail| DoctorCheck {
        name: "claude_otlp".into(),
        status,
        detail,
    };

    let (settings, source) = match fs::read_to_string(settings_path) {
        Ok(text) => match serde_json::from_str::<Value>(&text) {
            Ok(settings) => (settings, format!("{SETTINGS} env")),
            Err(e) => {
                return report(
                    "warn",
                    format!(
                        "{SETTINGS} is not valid JSON (line {}, column {}); Claude Code OTLP export not checked",
                        e.line(),
                        e.column()
                    ),
                );
            }
        },
        Err(e) if e.kind() == ErrorKind::NotFound => {
            (Value::Null, format!("{SETTINGS} (not found)"))
        }
        Err(e) => {
            return report(
                "warn",
                format!(
                    "could not read {SETTINGS} ({}); Claude Code OTLP export not checked",
                    e.kind()
                ),
            );
        }
    };

    let mut missing = Vec::new();
    let mut problems = Vec::new();
    let mut endpoint = String::new();
    let mut uses_shell_env = false;
    for req in &CLAUDE_OTLP_REQUIREMENTS {
        let value = match settings.pointer("/env").and_then(|env| env.get(req.key)) {
            Some(Value::String(s)) => s.clone(),
            Some(v @ (Value::Number(_) | Value::Bool(_))) => v.to_string(),
            Some(_) => String::new(),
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

    if !missing.is_empty() {
        problems.insert(0, format!("missing {}", missing.join(", ")));
    }
    if !problems.is_empty() {
        return report(
            "warn",
            format!(
                "Claude Code OTLP export incomplete (optional; checked {source} and this shell): {}; run `sessd setup claude` (README: Quick Start)",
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
        format!("Claude Code exports to {endpoint} ({source}); token value not verified"),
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
        let check = check_claude_otlp(&path, |key| {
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
        env["CLAUDE_CODE_ENABLE_TELEMETRY"] = json!(1);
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
    fn claude_otlp_survives_unexpected_json_shapes() {
        for text in [
            "[]".to_string(),
            json!({ "env": TOKEN }).to_string(),
            json!({ "env": { "OTEL_EXPORTER_OTLP_HEADERS": { "Authorization": TOKEN } } })
                .to_string(),
        ] {
            let check = check_settings(Some(&text), &[]);
            assert_eq!(check.status, "warn");
            assert!(check.detail.contains("OTEL_EXPORTER_OTLP_HEADERS"));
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
        let res = audit_config_endpoints("codex_config", &bad_cfg).unwrap();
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
        let res2 = audit_config_endpoints("codex_config", &ok_cfg).unwrap();
        assert_eq!(res2.status, "ok");
    }
}
