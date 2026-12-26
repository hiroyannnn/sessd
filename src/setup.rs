use crate::config::AppConfig;

/// Generates ready-to-paste configuration snippets for each agent runtime.
/// Never mutates user config files automatically so users stay in explicit control.
pub fn render_setup(
    target: &str,
    cfg: &AppConfig,
    token_placeholder: &str,
) -> Result<String, String> {
    let port = cfg.otlp_addr.port();
    let base_url = format!("http://127.0.0.1:{port}");

    match target.to_ascii_lowercase().as_str() {
        "claude" | "claude-code" => Ok(format!(
            r#"# Add to your shell profile or ~/.claude/settings.json ("env" block)
# Never commit the token file (~/.config/sessd/otlp.token).
export CLAUDE_CODE_ENABLE_TELEMETRY=1
export OTEL_LOGS_EXPORTER=otlp
export OTEL_METRICS_EXPORTER=otlp
export OTEL_EXPORTER_OTLP_PROTOCOL=http/json
export OTEL_EXPORTER_OTLP_ENDPOINT="{base_url}"
export OTEL_EXPORTER_OTLP_HEADERS="Authorization=Bearer {token_placeholder}"
# Keep OTEL_LOG_USER_PROMPTS unset (default 0) to stay metadata-only.
# sessd counts tokens from /v1/logs only (metrics never double-count).
"#
        )),
        "codex" | "codex-cli" => Ok(format!(
            r#"# Add to ~/.codex/config.toml (keep trace_exporter disabled to avoid multi-MB internal spans)
[otel]
log_user_prompt = false

[otel.exporter.otlp-http]
endpoint = "{base_url}/v1/logs"
protocol = "json"
[otel.exporter.otlp-http.headers]
Authorization = "Bearer {token_placeholder}"
"#
        )),
        "gemini" | "gemini-cli" => Ok(format!(
            r#"// Add to ~/.gemini/settings.json
{{
  "telemetry": {{
    "enabled": true,
    "target": "local",
    "otlpEndpoint": "{base_url}",
    "otlpProtocol": "http",
    "logPrompts": false
  }}
}}
# Export header in your shell profile:
# export OTEL_EXPORTER_OTLP_HEADERS="Authorization=Bearer {token_placeholder}"
"#
        )),
        "antigravity" | "cursor" | "hook" => Ok(
            r#"# Lightweight Hook command (sub-ms startup, sends over owner-only Unix socket)
# Example for Stop / PostToolUse hooks:
sessd emit \
  --source antigravity \
  --session-id "$SESSION_ID" \
  --event-kind turn_completed \
  --status idle \
  --turn-complete \
  --project "$(basename "$PWD")" \
  --repo-path "$PWD"
"#
            .to_string(),
        ),
        "launchd" | "macos" => {
            let bin = std::env::current_exe()
                .ok()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "/usr/local/bin/sessd".into());
            let log_dir = cfg.data_dir.display();
            Ok(format!(
                r#"<!-- Save as ~/Library/LaunchAgents/dev.sessd.agent.plist and run:
     launchctl load -w ~/Library/LaunchAgents/dev.sessd.agent.plist -->
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>dev.sessd.agent</string>
  <key>ProgramArguments</key>
  <array>
    <string>{bin}</string>
    <string>serve</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>{log_dir}/sessd.stdout.log</string>
  <key>StandardErrorPath</key>
  <string>{log_dir}/sessd.stderr.log</string>
</dict>
</plist>
"#
            ))
        }
        "mcp" => {
            let bin = std::env::current_exe()
                .ok()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "sessd".into());
            Ok(format!(
                r#"// Read-only metadata-only MCP server entry
{{
  "mcpServers": {{
    "sessd": {{
      "command": "{bin}",
      "args": ["mcp"]
    }}
  }}
}}
"#
            ))
        }
        other => Err(format!(
            "unknown setup target '{other}'. Supported: claude, codex, gemini, hook, launchd, mcp"
        )),
    }
}
