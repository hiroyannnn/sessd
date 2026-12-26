use std::path::Path;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

use crate::model::NormalizedEvent;

const IPC_TIMEOUT: Duration = Duration::from_secs(1);
const HEADER_TIMEOUT: Duration = Duration::from_secs(5);
const STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(45);

/// Sends a normalized hook event to the running daemon over its owner-only Unix Domain Socket
/// with a strict 1-second timeout so agent hooks never hang.
#[cfg(unix)]
pub async fn send_emit_over_unix(
    socket_path: &Path,
    event: &NormalizedEvent,
) -> Result<(), String> {
    let body = serde_json::to_vec(event).map_err(|e| e.to_string())?;
    let fut = async {
        let mut stream = tokio::net::UnixStream::connect(socket_path)
            .await
            .map_err(|e| format!("unix socket connect failed: {e}"))?;

        let req = format!(
            "POST /v1/emit HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        stream.write_all(&body).await.map_err(|e| e.to_string())?;
        stream.flush().await.map_err(|e| e.to_string())?;

        let mut resp = Vec::new();
        stream
            .take(4096)
            .read_to_end(&mut resp)
            .await
            .map_err(|e| e.to_string())?;
        let header_line = String::from_utf8_lossy(&resp)
            .lines()
            .next()
            .unwrap_or("")
            .to_string();
        if header_line.contains(" 200 ") {
            Ok(())
        } else {
            Err(format!("daemon returned unexpected status: {header_line}"))
        }
    };
    tokio::time::timeout(IPC_TIMEOUT, fut)
        .await
        .map_err(|_| "unix socket emit timed out after 1s".to_string())?
}

#[cfg(not(unix))]
pub async fn send_emit_over_unix(
    _socket_path: &Path,
    _event: &NormalizedEvent,
) -> Result<(), String> {
    Err("unix domain sockets are not supported on this platform".into())
}

/// Triggers an atomic in-memory OTLP token reload on the running daemon over its Unix socket.
#[cfg(unix)]
pub async fn reload_daemon_token(socket_path: &Path) -> Result<(), String> {
    let fut = async {
        let mut stream = tokio::net::UnixStream::connect(socket_path)
            .await
            .map_err(|e| format!("daemon not reachable: {e}"))?;
        let req = "POST /v1/token/reload HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        stream.flush().await.map_err(|e| e.to_string())?;
        let mut resp = Vec::new();
        stream
            .take(4096)
            .read_to_end(&mut resp)
            .await
            .map_err(|e| e.to_string())?;
        let status = String::from_utf8_lossy(&resp)
            .lines()
            .next()
            .unwrap_or("")
            .to_string();
        if status.contains(" 200 ") {
            Ok(())
        } else {
            Err(format!("reload failed: {status}"))
        }
    };
    tokio::time::timeout(IPC_TIMEOUT, fut)
        .await
        .map_err(|_| "daemon reload timed out".to_string())?
}

#[cfg(not(unix))]
pub async fn reload_daemon_token(_socket_path: &Path) -> Result<(), String> {
    Err("unix domain sockets are not supported on this platform".into())
}

/// Checks `/healthz` on the daemon's Unix Domain Socket with a 1-second timeout.
#[cfg(unix)]
pub async fn check_daemon_health(socket_path: &Path) -> bool {
    let fut = async {
        let Ok(mut stream) = tokio::net::UnixStream::connect(socket_path).await else {
            return false;
        };
        let req = "GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        if stream.write_all(req.as_bytes()).await.is_err() {
            return false;
        }
        let mut resp = Vec::new();
        if stream.take(1024).read_to_end(&mut resp).await.is_err() {
            return false;
        }
        String::from_utf8_lossy(&resp).contains("200 OK")
    };
    tokio::time::timeout(IPC_TIMEOUT, fut)
        .await
        .unwrap_or(false)
}

#[cfg(not(unix))]
pub async fn check_daemon_health(_socket_path: &Path) -> bool {
    false
}

/// Streams SSE events from the daemon Unix Domain Socket, validating HTTP 200,
/// decoding HTTP/1.1 chunked framing when present, and forwarding `(event_name, data)`.
#[cfg(unix)]
pub async fn watch_live_stream<F>(socket_path: &Path, mut on_event: F) -> Result<(), String>
where
    F: FnMut(&str, &str),
{
    let mut stream =
        tokio::time::timeout(HEADER_TIMEOUT, tokio::net::UnixStream::connect(socket_path))
            .await
            .map_err(|_| "timed out connecting to sessd daemon".to_string())?
            .map_err(|e| {
                format!(
                    "cannot connect to sessd daemon at {}: {e}",
                    socket_path.display()
                )
            })?;

    let req = "GET /v1/events/stream HTTP/1.1\r\nHost: localhost\r\nAccept: text/event-stream\r\nConnection: keep-alive\r\n\r\n";
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    stream.flush().await.map_err(|e| e.to_string())?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let mut status_ok = false;
    let mut is_chunked = false;

    // Parse HTTP response headers with a deadline.
    tokio::time::timeout(HEADER_TIMEOUT, async {
        let mut first = true;
        loop {
            line.clear();
            let n = reader
                .read_line(&mut line)
                .await
                .map_err(|e| e.to_string())?;
            if n == 0 {
                return Err("daemon closed stream before headers completed".to_string());
            }
            if first {
                first = false;
                if line.contains(" 200 ") {
                    status_ok = true;
                } else {
                    return Err(format!("unexpected HTTP status: {}", line.trim()));
                }
            } else if line == "\r\n" || line == "\n" {
                break;
            } else if line
                .to_ascii_lowercase()
                .contains("transfer-encoding: chunked")
            {
                is_chunked = true;
            }
        }
        Ok::<(), String>(())
    })
    .await
    .map_err(|_| "timed out waiting for SSE headers".to_string())??;

    if !status_ok {
        return Err("daemon rejected SSE stream".into());
    }

    let mut pending = String::new();
    let mut current_event = String::from("session");

    loop {
        let chunk_text = if is_chunked {
            read_http_chunk(&mut reader).await?
        } else {
            let mut buf = [0u8; 4096];
            let n = tokio::time::timeout(STREAM_IDLE_TIMEOUT, reader.read(&mut buf))
                .await
                .map_err(|_| "SSE stream idle timeout (45s without keepalive)".to_string())?
                .map_err(|e| e.to_string())?;
            if n == 0 {
                None
            } else {
                Some(String::from_utf8_lossy(&buf[..n]).into_owned())
            }
        };

        let Some(text) = chunk_text else {
            break;
        };
        pending.push_str(&text);

        while let Some(pos) = pending.find('\n') {
            let raw_line = pending[..pos].trim_end_matches('\r').to_string();
            pending.drain(..=pos);
            if raw_line.is_empty() {
                current_event.clear();
                current_event.push_str("session");
            } else if let Some(ev_name) = raw_line.strip_prefix("event:") {
                current_event = ev_name.trim().to_string();
            } else if let Some(data) = raw_line.strip_prefix("data:") {
                let payload = data.trim();
                if !payload.is_empty() {
                    on_event(&current_event, payload);
                }
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
async fn read_http_chunk<R: AsyncBufReadExt + AsyncReadExt + Unpin>(
    reader: &mut R,
) -> Result<Option<String>, String> {
    let mut size_line = String::new();
    let n = tokio::time::timeout(STREAM_IDLE_TIMEOUT, reader.read_line(&mut size_line))
        .await
        .map_err(|_| "SSE stream idle timeout (45s without keepalive)".to_string())?
        .map_err(|e| e.to_string())?;
    if n == 0 {
        return Ok(None);
    }
    let hex = size_line.trim().split(';').next().unwrap_or("0");
    let len =
        usize::from_str_radix(hex, 16).map_err(|e| format!("invalid chunk size '{hex}': {e}"))?;
    if len == 0 {
        return Ok(None);
    }
    let mut buf = vec![0u8; len];
    tokio::time::timeout(STREAM_IDLE_TIMEOUT, reader.read_exact(&mut buf))
        .await
        .map_err(|_| "SSE chunk body timeout".to_string())?
        .map_err(|e| e.to_string())?;
    // Consume trailing CRLF after chunk payload.
    let mut crlf = [0u8; 2];
    let _ = reader.read_exact(&mut crlf).await;
    Ok(Some(String::from_utf8_lossy(&buf).into_owned()))
}

#[cfg(not(unix))]
pub async fn watch_live_stream<F>(_socket_path: &Path, _on_event: F) -> Result<(), String>
where
    F: FnMut(&str, &str),
{
    Err("unix domain socket streaming is not supported on this platform".into())
}
