//! Native Rust `ais mcp` Stdio JSON-RPC 2.0 Server
//!
//! Bridges IDE / local Ollama tool clients over stdin/stdout to the warm
//! `ais serve` daemon on `127.0.0.1:7331` (or executes locally via `ais-core`
//! if the daemon is not running).

use ais_core::lens::{handle_mcp_jsonrpc_with_topology, AgentRegistry};
use ais_core::workspace_graph::{build_workspace_topology_graph, WorkspaceTopologyGraph};
use reqwest::StatusCode;
use serde_json::Value;
use std::io::{self, BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

const DEFAULT_DAEMON_URL: &str = "http://127.0.0.1:7331";
const MAX_STDIO_LINE_BYTES: usize = 1024 * 1024;

/// Validate that a daemon URL strictly targets a loopback host over http/https (SSRF confinement).
pub fn resolve_safe_loopback_daemon_url(raw: Option<&str>) -> String {
    let Some(candidate) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return DEFAULT_DAEMON_URL.to_string();
    };
    let Ok(parsed) = reqwest::Url::parse(candidate) else {
        return DEFAULT_DAEMON_URL.to_string();
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return DEFAULT_DAEMON_URL.to_string();
    }
    let Some(host) = parsed.host_str() else {
        return DEFAULT_DAEMON_URL.to_string();
    };
    let is_loopback = host.eq_ignore_ascii_case("localhost")
        || host == "127.0.0.1"
        || host == "[::1]"
        || host == "::1";
    if !is_loopback {
        return DEFAULT_DAEMON_URL.to_string();
    }
    candidate.trim_end_matches('/').to_string()
}

#[derive(Debug, PartialEq)]
enum ForwardOutcome {
    Response(Value),
    AcceptedEmpty,
    Unavailable,
}

async fn forward_to_daemon(
    client: &reqwest::Client,
    daemon_url: &str,
    root: &Path,
    req: &Value,
) -> ForwardOutcome {
    let url = format!("{daemon_url}/mcp");
    let requested_root = req
        .get("params")
        .and_then(|p| p.get("arguments"))
        .and_then(|a| a.get("workspace_path"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| root.to_path_buf());
    let canon_root = std::fs::canonicalize(&requested_root).unwrap_or(requested_root);
    let Ok(resp) = client
        .post(&url)
        .header(
            reqwest::header::ACCEPT,
            "application/json, text/event-stream",
        )
        .header("MCP-Protocol-Version", "2025-06-18")
        .header(
            "X-AIS-Workspace-Root",
            canon_root.to_string_lossy().as_ref(),
        )
        .json(req)
        .send()
        .await
    else {
        return ForwardOutcome::Unavailable;
    };
    if resp.status() == StatusCode::ACCEPTED {
        return ForwardOutcome::AcceptedEmpty;
    }
    let is_bad_request = resp.status() == StatusCode::BAD_REQUEST;
    if !resp.status().is_success() && !is_bad_request {
        return ForwardOutcome::Unavailable;
    }
    const MAX_DAEMON_RESP_BYTES: usize = 8 * 1024 * 1024;
    if resp
        .content_length()
        .is_some_and(|len| len > MAX_DAEMON_RESP_BYTES as u64)
    {
        return ForwardOutcome::Unavailable;
    }
    let mut body = Vec::new();
    let mut resp = resp;
    for _ in 0..10_000usize {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                if body.len().saturating_add(chunk.len()) > MAX_DAEMON_RESP_BYTES {
                    return ForwardOutcome::Unavailable;
                }
                body.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(_) => return ForwardOutcome::Unavailable,
        }
    }
    match serde_json::from_slice::<Value>(&body) {
        Ok(val) => ForwardOutcome::Response(val),
        Err(_) => ForwardOutcome::Unavailable,
    }
}

fn resolve_mcp_effective_root(default_root: &Path, req: &Value) -> PathBuf {
    let raw = req
        .get("params")
        .and_then(|p| p.get("arguments"))
        .and_then(|a| a.get("workspace_path"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    match raw {
        Some(p) => {
            let pb = PathBuf::from(p);
            std::fs::canonicalize(&pb).unwrap_or(pb)
        }
        None => std::fs::canonicalize(default_root).unwrap_or_else(|_| default_root.to_path_buf()),
    }
}

pub(crate) fn ensure_cached_topology<'a>(
    root: &Path,
    req: &Value,
    cache: &'a mut Option<(PathBuf, WorkspaceTopologyGraph)>,
) -> Option<&'a WorkspaceTopologyGraph> {
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let needs_topology = match method {
        "tools/call" => req
            .get("params")
            .and_then(|p| p.get("name"))
            .and_then(Value::as_str)
            .is_some_and(|n| {
                matches!(
                    n,
                    "ais_architecture_map" | "ais_blast_radius" | "ais_context_pack"
                )
            }),
        "resources/read" => req
            .get("params")
            .and_then(|p| p.get("uri"))
            .and_then(Value::as_str)
            .is_some_and(|u| u == "ais://topology"),
        _ => false,
    };
    if !needs_topology {
        return None;
    }
    let eff_root = resolve_mcp_effective_root(root, req);
    let needs_rebuild = cache
        .as_ref()
        .is_none_or(|(cached_root, _)| *cached_root != eff_root);
    if needs_rebuild {
        let graph = build_workspace_topology_graph(&eff_root, true, usize::MAX);
        *cache = Some((eff_root, graph));
    }
    cache.as_ref().map(|(_, g)| g)
}

fn execute_local_jsonrpc(
    root: &Path,
    req: &Value,
    registry: &mut AgentRegistry,
    topo_cache: &mut Option<(PathBuf, WorkspaceTopologyGraph)>,
) -> Option<Value> {
    if let Value::Array(items) = req {
        if items.is_empty() {
            return Some(serde_json::json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": { "code": -32600, "message": "Invalid Request: empty batch" }
            }));
        }
        let mut responses = Vec::new();
        for item in items {
            let eff_root = resolve_mcp_effective_root(root, item);
            let topo = ensure_cached_topology(&eff_root, item, topo_cache);
            let (resp, _pulse) = handle_mcp_jsonrpc_with_topology(&eff_root, item, registry, topo);
            if let Some(r) = resp {
                responses.push(r);
            }
        }
        if responses.is_empty() {
            None
        } else {
            Some(Value::Array(responses))
        }
    } else {
        let eff_root = resolve_mcp_effective_root(root, req);
        let topo = ensure_cached_topology(&eff_root, req, topo_cache);
        let (local_resp, _pulse) = handle_mcp_jsonrpc_with_topology(&eff_root, req, registry, topo);
        local_resp
    }
}

#[cfg(test)]
pub fn process_jsonrpc_message(
    root: &Path,
    rt: &tokio::runtime::Runtime,
    http_client: &reqwest::Client,
    daemon_url: &str,
    req: &Value,
    local_registry: &mut AgentRegistry,
) -> Option<Value> {
    let mut topo_cache = None;
    process_jsonrpc_message_with_cache(
        root,
        rt,
        http_client,
        daemon_url,
        req,
        local_registry,
        &mut topo_cache,
    )
}

pub fn process_jsonrpc_message_with_cache(
    root: &Path,
    rt: &tokio::runtime::Runtime,
    http_client: &reqwest::Client,
    daemon_url: &str,
    req: &Value,
    local_registry: &mut AgentRegistry,
    topo_cache: &mut Option<(PathBuf, WorkspaceTopologyGraph)>,
) -> Option<Value> {
    let outcome = rt.block_on(forward_to_daemon(http_client, daemon_url, root, req));
    match outcome {
        ForwardOutcome::AcceptedEmpty => None,
        ForwardOutcome::Response(val) => {
            if req.is_object() && req.get("id").is_none() {
                None
            } else {
                Some(val)
            }
        }
        ForwardOutcome::Unavailable => execute_local_jsonrpc(root, req, local_registry, topo_cache),
    }
}

fn drain_until_newline<R: BufRead>(reader: &mut R) {
    const MAX_DRAIN_CHUNKS: usize = 16_384;
    for _ in 0..MAX_DRAIN_CHUNKS {
        let Ok(buf_slice) = reader.fill_buf() else {
            break;
        };
        if buf_slice.is_empty() {
            break;
        }
        if let Some(pos) = buf_slice.iter().position(|&b| b == b'\n') {
            reader.consume(pos + 1);
            break;
        }
        let len = buf_slice.len();
        reader.consume(len);
    }
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> io::Result<Option<Result<String, usize>>> {
    let mut buf = Vec::new();
    let limit = (max_bytes as u64).saturating_add(1);
    let n = reader.take(limit).read_until(b'\n', &mut buf)?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > max_bytes && !buf.ends_with(b"\n") {
        drain_until_newline(reader);
        return Ok(Some(Err(buf.len())));
    }
    let s = String::from_utf8(buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok(Some(Ok(s)))
}

pub fn run_mcp_stdio(root: &Path) -> ExitCode {
    let env_url = std::env::var("AIS_DAEMON_URL").ok();
    let daemon_url = resolve_safe_loopback_daemon_url(env_url.as_deref());
    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        eprintln!("Failed to initialize tokio runtime for ais mcp");
        return ExitCode::FAILURE;
    };
    let http_client = reqwest::Client::builder()
        .connect_timeout(Duration::from_millis(250))
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap_or_default();

    let mut local_registry = AgentRegistry::default();
    let mut topo_cache: Option<(PathBuf, WorkspaceTopologyGraph)> = None;
    let stdin = io::stdin();
    let mut stdin_lock = stdin.lock();
    let mut stdout = io::stdout();

    for line_res in
        std::iter::from_fn(|| read_bounded_line(&mut stdin_lock, MAX_STDIO_LINE_BYTES).transpose())
    {
        let Ok(line_res) = line_res else {
            break;
        };
        let Ok(line) = line_res else {
            let err = serde_json::json!({
                "jsonrpc": "2.0", "id": null,
                "error": { "code": -32600, "message": "Request frame exceeds maximum 1 MiB stdio limit" }
            });
            let _ = writeln!(stdout, "{err}");
            let _ = stdout.flush();
            continue;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(req) = serde_json::from_str::<Value>(trimmed) else {
            let err = serde_json::json!({
                "jsonrpc": "2.0", "id": null,
                "error": { "code": -32700, "message": "Parse error: invalid JSON" }
            });
            let _ = writeln!(stdout, "{err}");
            let _ = stdout.flush();
            continue;
        };
        if let Some(resp_val) = process_jsonrpc_message_with_cache(
            root,
            &rt,
            &http_client,
            &daemon_url,
            &req,
            &mut local_registry,
            &mut topo_cache,
        ) {
            if let Ok(serialized) = serde_json::to_string(&resp_val) {
                let _ = writeln!(stdout, "{serialized}");
                let _ = stdout.flush();
            }
        }
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_resolve_safe_loopback_daemon_url_rejects_non_loopback() {
        assert_eq!(
            resolve_safe_loopback_daemon_url(Some("http://169.254.169.254/latest")),
            DEFAULT_DAEMON_URL
        );
        assert_eq!(
            resolve_safe_loopback_daemon_url(Some("https://evil.example.com:7331")),
            DEFAULT_DAEMON_URL
        );
        assert_eq!(
            resolve_safe_loopback_daemon_url(Some("file:///etc/passwd")),
            DEFAULT_DAEMON_URL
        );
        assert_eq!(
            resolve_safe_loopback_daemon_url(Some("http://localhost:8331/")),
            "http://localhost:8331"
        );
        assert_eq!(
            resolve_safe_loopback_daemon_url(Some("http://127.0.0.1:7331")),
            "http://127.0.0.1:7331"
        );
    }

    #[test]
    fn test_local_batch_and_notification_handling() {
        let root = ais_core::structure::find_workspace_root(Path::new("."));
        let mut reg = AgentRegistry::default();
        let mut cache = None;

        let batch = json!([
            { "jsonrpc": "2.0", "method": "notifications/initialized" },
            { "jsonrpc": "2.0", "id": 1, "method": "ping" }
        ]);
        let resp = execute_local_jsonrpc(&root, &batch, &mut reg, &mut cache).unwrap();
        let arr = resp.as_array().unwrap();
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0]["id"], 1);

        let notif_only = json!([{ "jsonrpc": "2.0", "method": "notifications/initialized" }]);
        assert!(execute_local_jsonrpc(&root, &notif_only, &mut reg, &mut cache).is_none());

        let lens_req = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "ais_lens_file", "arguments": { "path": "Cargo.toml" } }
        });
        assert!(ensure_cached_topology(&root, &lens_req, &mut cache).is_none());
        assert!(
            cache.is_none(),
            "non-topology tools must not build full workspace topology"
        );
        let ctx_pack_req = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "ais_context_pack", "arguments": { "path": "Cargo.toml" } }
        });
        assert!(ensure_cached_topology(&root, &ctx_pack_req, &mut cache).is_some());
        assert!(
            cache.is_some(),
            "ais_context_pack must populate cached workspace topology"
        );
    }

    #[test]
    fn test_read_bounded_line_rejects_oversized_frame_and_recovers() {
        let payload = format!("{}\n{{\"id\":2}}\n", "x".repeat(64));
        let mut cursor = io::Cursor::new(payload.as_bytes());
        let first = read_bounded_line(&mut cursor, 16).unwrap().unwrap();
        assert!(first.is_err());
        let second = read_bounded_line(&mut cursor, 16).unwrap().unwrap();
        assert_eq!(second.unwrap().trim(), "{\"id\":2}");
        assert!(read_bounded_line(&mut cursor, 16).unwrap().is_none());
    }

    #[test]
    fn test_forward_202_accepted_does_not_fallback_or_double_execute() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let addr = rt.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                if let Ok((mut stream, _)) = listener.accept().await {
                    let mut buf = [0u8; 2048];
                    let _ = stream.read(&mut buf).await;
                    let _ = stream
                        .write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                }
            });
            addr
        });

        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .unwrap();
        let root = ais_core::structure::find_workspace_root(Path::new("."));
        let mut reg = AgentRegistry::default();
        let notif = json!({ "jsonrpc": "2.0", "method": "notifications/initialized" });
        let out = process_jsonrpc_message(
            &root,
            &rt,
            &client,
            &format!("http://{addr}"),
            &notif,
            &mut reg,
        );
        assert!(out.is_none());
        assert_eq!(reg.total_tool_calls, 0);
    }

    #[test]
    fn test_forward_400_returns_daemon_error_without_local_fallback() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let addr = rt.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                if let Ok((mut stream, _)) = listener.accept().await {
                    let mut buf = [0u8; 2048];
                    let _ = stream.read(&mut buf).await;
                    let body = r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"Invalid Request"}}"#;
                    let resp = format!(
                        "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                }
            });
            addr
        });
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .unwrap();
        let root = ais_core::structure::find_workspace_root(Path::new("."));
        let mut reg = AgentRegistry::default();
        let bad = json!(123);
        let out = process_jsonrpc_message(
            &root,
            &rt,
            &client,
            &format!("http://{addr}"),
            &bad,
            &mut reg,
        )
        .expect("400 error JSON");
        assert_eq!(out["error"]["code"], -32600);
        assert_eq!(reg.total_tool_calls, 0);
    }
}
