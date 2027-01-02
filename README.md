# sessd

**Zero-trust local session ledger and live feed for AI coding agents via OpenTelemetry.**

`sessd` is a single-binary Rust daemon that aggregates session metadata, turns, token usage, and live lifecycle status across **Claude Code**, **Codex CLI**, **Gemini CLI**, **T3 Code**, **Antigravity**, and **Cursor** into a local owner-only SQLite ledger (`0600`) — without creating a prompt honeypot or making any outbound network calls.

## Why `sessd`?

- **Session Ledger, Not "Shared Memory"**: Stores immutable, allowlisted execution facts (session status, project/branch, provider/model, token usage, PR links) and drops multi-megabyte internal runtime spans (e.g. `fs.read_file`, `auth_storage`).
- **Zero-Trust Local Security Model**:
  - Loopback-only OTLP/HTTP receiver (`127.0.0.1:4318`) with **mandatory constant-time Bearer Token**, **strict `Host` validation**, and **browser `Origin` / `Sec-Fetch-*` rejection** (mitigates DNS rebinding & CSRF).
  - Control API, hook emitter, and **SSE Live Feed** run over an **owner-only Unix Domain Socket (`0600`)**, unreachable from browsers.
  - **Zero outbound HTTP client crates** (`deny.toml` bans `reqwest`/`ureq`/`surf`/`isahc`) and `#![forbid(unsafe_code)]`.
  - **Metadata-only by default**: PII (`user.email`, `user.account_id`, etc.) is dropped at ingest, short text fields are secret-redacted, and read-only MCP tools never expose raw prompt/tool bodies.
  - **`sessd doctor`**: audits your local env and agent configs to alert if any OTLP endpoint was hijacked to a non-loopback host.

## Architecture

```text
[Claude Code]  ── OTLP/HTTP JSON (Bearer) ──┐
[Codex CLI]    ── OTLP/HTTP JSON (Bearer) ──┤
[Gemini CLI]   ── OTLP/HTTP JSON (Bearer) ──┼──▶ 127.0.0.1:4318 (Bearer + Host/Origin guard)
[Hooks]        ── `sessd emit` (Unix sock)──┤      └─ Allowlist normalizer & PII/secret scrub
[T3 Code DB]   ── read-only SQLite sync ────┘      ▼
                                            ~/.local/share/sessd/sessd.sqlite (WAL, 0600)
                                                   │
                     ┌─────────────────────────────┼─────────────────────────────┐
                     ▼                             ▼                             ▼
           Unix Socket (0600)            CLI (`ls`, `show`, `watch`,      Read-only MCP (`sessd mcp`)
           SSE Live Feed                 `usage`, `digest`, `doctor`)     Metadata & rollups only
```

## Reading usage

- T3 v2 sync reads provider bindings and numeric `turnTokenUsage` fields from the local projections. Completed turns count even when usage is unavailable. Partial measurements include only reported values. A zero can mean missing telemetry.
- For a matching native session ID, OTLP or hook measurements take precedence over T3 for tokens and turns independently across the session. Different IDs stay separate. The daily report groups usage by UTC day and model.
- Claude Code OTLP counts user prompts. A prompt without a model appears under `unknown` until a token-bearing API request identifies the model on the same UTC day. Tool-loop requests do not add turns. Claude OTLP reports uncached input separately from cache reads and writes. T3 reports its own input total. Do not add cached tokens to that total.

Daily usage reports group Claude Code’s `claudeAgent` and `anthropic` under `anthropic`. T3 retains `provider_instance=claudeAgent` on the session. Matching IDs count once per day and model. Distinct native IDs stay separate even if timestamps and models match, so overlap across different IDs cannot be ruled out.

On the first writable open, sessd repairs missing legacy Claude CLI turns using the first subsequent API model in the same session and UTC day. It leaves existing token totals, session counts and ambiguous days untouched. Read-only MCP access never runs migrations.

## Quick Start

### Install

Prebuilt binaries (with `SHA256SUMS.txt`) are published on [GitHub Releases](https://github.com/hiroyannnn/sessd/releases), or build from source:

```bash
cargo install --git https://github.com/hiroyannnn/sessd --locked
```

1. Generate your `0600` OTLP bearer token and start the daemon:

```bash
sessd token
sessd serve
```

2. Print safe configuration snippets for your agents:

```bash
sessd setup claude --with-token
sessd setup codex --with-token
sessd setup gemini
sessd setup hook
sessd setup launchd
sessd setup mcp
```

3. Inspect live and historical sessions:

```bash
sessd ls
sessd watch
sessd usage --days 7
sessd digest --hours 24
sessd doctor
```

`sessd doctor` warns (`claude_otlp`) when the variables printed by `sessd setup claude` are missing or malformed in the `env` block of `~/.claude/settings.json` and in the current shell. `env` must be a JSON object whose values are all strings (`"1"`, not `1`), and the bearer token must be sessd's 64-character hex format. It names the keys to fix, never their values, and does not compare the token with sessd's. This warning alone leaves the exit code at 0.

## License

MIT
