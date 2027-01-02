use std::sync::LazyLock;

use axum::http::HeaderMap;
use regex_lite::Regex;
use subtle::ConstantTimeEq;

/// Reject browser-originated requests (CSRF / DNS rebinding) and verify Host & Bearer token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthReject {
    BrowserOriginForbidden,
    InvalidHost,
    MissingOrInvalidBearer,
}

pub fn verify_otlp_request(
    headers: &HeaderMap,
    expected_port: u16,
    expected_token: &str,
) -> Result<(), AuthReject> {
    // 1. Reject ANY Origin or Sec-Fetch-* header: real OTLP CLI/SDK emitters are non-browser.
    if headers.contains_key("origin")
        || headers.keys().any(|k| k.as_str().starts_with("sec-fetch-"))
    {
        return Err(AuthReject::BrowserOriginForbidden);
    }

    // 2. Strict Host header allowlist prevents DNS rebinding (`evil.com:4318` -> 127.0.0.1).
    let host = headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .ok_or(AuthReject::InvalidHost)?;
    if !is_allowed_loopback_host(host, expected_port) {
        return Err(AuthReject::InvalidHost);
    }

    // 3. Constant-time Bearer token check.
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .ok_or(AuthReject::MissingOrInvalidBearer)?;
    let provided = auth
        .strip_prefix("Bearer ")
        .or_else(|| auth.strip_prefix("bearer "))
        .ok_or(AuthReject::MissingOrInvalidBearer)?
        .trim();

    if provided.len() != expected_token.len()
        || provided
            .as_bytes()
            .ct_eq(expected_token.as_bytes())
            .unwrap_u8()
            != 1
    {
        return Err(AuthReject::MissingOrInvalidBearer);
    }

    Ok(())
}

pub fn is_allowed_loopback_host(host: &str, port: u16) -> bool {
    let lower = host.to_ascii_lowercase();
    let allowed = [
        format!("127.0.0.1:{port}"),
        format!("localhost:{port}"),
        format!("[::1]:{port}"),
        "127.0.0.1".to_string(),
        "localhost".to_string(),
        "[::1]".to_string(),
    ];
    allowed.iter().any(|candidate| candidate == &lower)
}

/// Checks whether a URL string points strictly to a loopback host (for `sessd doctor`).
/// Requires explicit `http://` or `https://` scheme, no userinfo, and a valid optional port.
pub fn is_loopback_endpoint(url: &str) -> bool {
    let trimmed = url.trim().to_ascii_lowercase();
    let Some(rest) = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
    else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    if let Some(after) = authority.strip_prefix("[::1]") {
        return after.is_empty()
            || after
                .strip_prefix(':')
                .is_some_and(|p| p.parse::<u16>().is_ok());
    }
    let mut parts = authority.split(':');
    let host = parts.next().unwrap_or("");
    let port_ok = match parts.next() {
        None => true,
        Some(p) => parts.next().is_none() && p.parse::<u16>().is_ok(),
    };
    port_ok && (host == "127.0.0.1" || host == "localhost")
}

/// Strips credentials (userinfo), path, query, and fragment from a URL before printing diagnostics.
pub fn sanitize_endpoint_for_display(url: &str) -> String {
    let trimmed = url.trim();
    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        ("https://", r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        ("http://", r)
    } else {
        return "[invalid-url]".to_string();
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    if host_port.is_empty() {
        "[invalid-url]".to_string()
    } else {
        format!("{scheme}{host_port}")
    }
}

/// Deterministic 128-bit FNV-1a-style hex fingerprint (no extra crypto crate needed)
/// used for idempotent OTLP event deduplication.
pub fn fingerprint_128(parts: &[&str]) -> String {
    const PRIME: u128 = 0x0000_0000_0100_0000_0000_0000_0000_013b;
    let mut hash: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;
    for part in parts {
        for &b in part.as_bytes() {
            hash ^= u128::from(b);
            hash = hash.wrapping_mul(PRIME);
        }
        hash ^= 0xff;
        hash = hash.wrapping_mul(PRIME);
    }
    format!("{hash:032x}")
}

static SECRET_PATTERNS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    vec![
        // GitHub tokens (classic, fine-grained, OAuth, app)
        Regex::new(r"\b(gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b").unwrap(),
        // Anthropic / OpenAI / generic sk- keys
        Regex::new(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_\-]{20,}\b").unwrap(),
        // AWS access key IDs
        Regex::new(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b").unwrap(),
        // Slack tokens
        Regex::new(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b").unwrap(),
        // Google API keys
        Regex::new(r"\bAIza[0-9A-Za-z\-_]{30,}\b").unwrap(),
        // Bearer tokens in text
        Regex::new(r"(?i)\bBearer\s+[A-Za-z0-9._\-]{16,}\b").unwrap(),
        // Private key headers
        Regex::new(r"-----BEGIN [A-Z0-9 ]+ PRIVATE KEY-----").unwrap(),
        // Emails (PII)
        Regex::new(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b").unwrap(),
    ]
});

// Truncation or redaction can turn unrelated session keys into the same identifier.
pub fn safe_identifier(value: &str) -> Option<String> {
    (!value.is_empty()
        && value.len() <= 512
        && !value.contains(['/', '\\'])
        && sanitize_short_text(value, 512) == value)
        .then(|| value.to_owned())
}

pub fn safe_pr_url(url: &str) -> Option<String> {
    static PR: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/pull/[0-9]+$").unwrap()
    });
    (PR.is_match(url) && sanitize_short_text(url, 512) == url).then(|| url.to_owned())
}

static LOCAL_PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|[\s(「\x60=:'\x22])(?:~?/[^/\s]|[A-Za-z]:\\)[^\s]*").unwrap()
});

/// Redacts secrets & PII and truncates to `max_chars` to prevent DB bloat or prompt-injection payloads.
pub fn sanitize_short_text(input: &str, max_chars: usize) -> String {
    let mut cleaned = input.replace(['\r', '\n', '\t'], " ");
    for re in SECRET_PATTERNS.iter() {
        cleaned = re.replace_all(&cleaned, "[REDACTED]").into_owned();
    }
    let cleaned = LOCAL_PATH.replace_all(&cleaned, " [PATH]");
    let trimmed = cleaned.trim();
    if trimmed.chars().count() <= max_chars {
        trimmed.to_string()
    } else {
        let truncated: String = trimmed.chars().take(max_chars).collect();
        format!("{truncated}...")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn verifies_valid_otlp_headers() {
        let mut h = HeaderMap::new();
        h.insert("host", HeaderValue::from_static("127.0.0.1:4318"));
        h.insert(
            "authorization",
            HeaderValue::from_static("Bearer secret123456"),
        );
        assert_eq!(verify_otlp_request(&h, 4318, "secret123456"), Ok(()));
    }

    #[test]
    fn blocks_browser_origin_sec_fetch_and_dns_rebinding_host() {
        let mut h = HeaderMap::new();
        h.insert("host", HeaderValue::from_static("127.0.0.1:4318"));
        h.insert("origin", HeaderValue::from_static("https://evil.example"));
        h.insert(
            "authorization",
            HeaderValue::from_static("Bearer secret123456"),
        );
        assert_eq!(
            verify_otlp_request(&h, 4318, "secret123456"),
            Err(AuthReject::BrowserOriginForbidden)
        );

        let mut h_sec = HeaderMap::new();
        h_sec.insert("host", HeaderValue::from_static("127.0.0.1:4318"));
        h_sec.insert("sec-fetch-dest", HeaderValue::from_static("empty"));
        h_sec.insert(
            "authorization",
            HeaderValue::from_static("Bearer secret123456"),
        );
        assert_eq!(
            verify_otlp_request(&h_sec, 4318, "secret123456"),
            Err(AuthReject::BrowserOriginForbidden)
        );

        let mut h2 = HeaderMap::new();
        h2.insert("host", HeaderValue::from_static("rebind.evil.example:4318"));
        h2.insert(
            "authorization",
            HeaderValue::from_static("Bearer secret123456"),
        );
        assert_eq!(
            verify_otlp_request(&h2, 4318, "secret123456"),
            Err(AuthReject::InvalidHost)
        );
    }

    #[test]
    fn rejects_userinfo_bypass_and_sanitizes_display_url() {
        assert!(is_loopback_endpoint("http://127.0.0.1:4318/v1/logs"));
        assert!(is_loopback_endpoint("http://localhost:4318"));
        assert!(is_loopback_endpoint("http://[::1]:4318"));
        assert!(!is_loopback_endpoint("127.0.0.1:4318")); // missing scheme
        assert!(!is_loopback_endpoint("http://127.0.0.1@evil.com:4318"));
        assert!(!is_loopback_endpoint("https://collector.evil.com/v1/logs"));
        assert!(!is_loopback_endpoint("http://localhost.evil.com:4318"));

        assert_eq!(
            sanitize_endpoint_for_display("https://user:secret@evil.com:8443/v1/logs?token=abc"),
            "https://evil.com:8443"
        );
    }

    #[test]
    fn redacts_tokens_and_emails() {
        let sample = "push failed with ghp_1234567890abcdefghij123456 and user@example.com";
        let out = sanitize_short_text(sample, 200);
        assert!(!out.contains("ghp_"));
        assert!(!out.contains("user@example.com"));
        assert!(out.contains("[REDACTED]"));
    }

    #[test]
    fn protects_metadata_without_truncating_provider_bindings() {
        let id = format!("provider-session:{}", "x".repeat(240));
        assert_eq!(safe_identifier(&id), Some(id));
        assert!(safe_identifier("/private/tmp/key").is_none());
        assert!(safe_identifier("ghp_1234567890abcdefghij123456").is_none());
        assert!(safe_pr_url("https://github.com/org/repo/pull/1?secret=value").is_none());
        for path in ["/Users/private/code", "~/private/code", r"C:\private\code"] {
            assert!(!sanitize_short_text(&format!("cwd={path}"), 120).contains("private"));
        }
        assert_eq!(sanitize_short_text("fix/path", 80), "fix/path");
    }
}
