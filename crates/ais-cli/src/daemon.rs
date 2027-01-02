//! Native Rust `ais serve` Codebase Lens Daemon & SSE Pulse Hub
//!
//! Compliant with `ais.yaml`:
//! - `LANG-RUST-001`: Pure Rust binary, zero Node/V8 daemons
//! - `HW-ALIGN-001/002/004`: Dynamic Tokio sizing via local `HardwareEnvelope`
//! - `HW-ALIGN-005`: PSI memory-pressure admission control via `AdmissionController`
//! - `SEC-ALIGN-001`: Loopback-only (`127.0.0.1`) with sanitized relative paths

use crate::runtime_env::{AdmissionController, HardwareEnvelope, MemoryPressure};
use ais_core::disk_healer::{
    auto_heal_disk_if_needed, daemon_disk_heal_config, format_disk_bytes, snapshot_disk_health,
    DiskHealthSnapshot,
};
use ais_core::lens::{
    handle_mcp_jsonrpc_with_topology, is_sensitive_workspace_path, now_epoch_ms, AgentRegistry,
    PublicPulseEvent,
};
use ais_core::workspace_graph::{
    build_workspace_topology_graph, sanitize_relative_path, WorkspaceTopologyGraph,
};
use axum::body::Body;
use axum::extract::State;
use axum::http::uri::Authority;
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures::stream::Stream;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::convert::Infallible;
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, RwLock};
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::StreamExt;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::limit::RequestBodyLimitLayer;

pub const MAX_DAEMON_BODY_BYTES: usize = 1024 * 1024;
pub const MAX_MCP_BATCH_ITEMS: usize = 64;
const MCP_BATCH_CONCURRENCY: usize = 8;

#[derive(Clone)]
pub struct DaemonState {
    pub root: PathBuf,
    pub registry: Arc<RwLock<AgentRegistry>>,
    pub topology: Arc<RwLock<WorkspaceTopologyGraph>>,
    pub disk_telemetry: Arc<RwLock<DiskHealthSnapshot>>,
    pub pulse_tx: broadcast::Sender<PublicPulseEvent>,
    pub admission: Arc<AdmissionController>,
    pub started_at: Instant,
}

#[derive(Debug, Deserialize)]
pub struct AgentPulseInput {
    pub agent_id: String,
    pub model: Option<String>,
    pub path: String,
    pub symbol: Option<String>,
    pub intent: Option<String>,
    pub ttl_secs: Option<u64>,
}

async fn health_handler(State(state): State<DaemonState>) -> impl IntoResponse {
    let psi = MemoryPressure::read_cached();
    let mut reg = state.registry.write().await;
    let active = reg.list_active(now_epoch_ms());
    let disk = state.disk_telemetry.read().await.clone();
    Json(json!({
        "status": "healthy",
        "engine_merkle": ais_core::AIS_SOURCE_MERKLE_HEX,
        "workspace_root": state.root.to_string_lossy(),
        "uptime_secs": state.started_at.elapsed().as_secs(),
        "active_agents": active.len(),
        "total_tool_calls": reg.total_tool_calls,
        "psi_some_avg10": psi.some_avg10,
        "shedding": psi.some_avg10 > 5.0,
        "disk": disk,
    }))
}

async fn topology_handler(State(state): State<DaemonState>) -> impl IntoResponse {
    let topo = state.topology.read().await.clone();
    Json(topo)
}

async fn active_agents_handler(State(state): State<DaemonState>) -> impl IntoResponse {
    let mut reg = state.registry.write().await;
    let agents = reg.list_active(now_epoch_ms());
    Json(json!({
        "active_count": agents.len(),
        "agents": agents,
    }))
}

async fn agent_pulse_handler(
    State(state): State<DaemonState>,
    Json(input): Json<AgentPulseInput>,
) -> Response {
    if Path::new(&input.path)
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Path traversal '..' is not allowed" })),
        )
            .into_response();
    }
    let now = now_epoch_ms();
    let rel = sanitize_relative_path(&state.root, Path::new(&input.path));
    if is_sensitive_workspace_path(&rel) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "Cannot claim sensitive path" })),
        )
            .into_response();
    }
    let model = input.model.unwrap_or_else(|| "unknown".to_string());
    let intent = input.intent.unwrap_or_else(|| "inspect".to_string());
    let ttl = input.ttl_secs.unwrap_or(90);

    let mut reg = state.registry.write().await;
    let was_present = reg.claims.contains_key(&input.agent_id);
    let (claim, conflicts) = reg.claim_scope(
        input.agent_id.clone(),
        model.clone(),
        rel.clone(),
        intent.clone(),
        ttl,
        now,
    );
    drop(reg);

    if !was_present {
        let _ = state.pulse_tx.send(PublicPulseEvent::AgentJoin {
            agent_id: input.agent_id.clone(),
            model: model.clone(),
            timestamp_ms: now,
        });
    }
    let _ = state.pulse_tx.send(PublicPulseEvent::AgentFocus {
        agent_id: input.agent_id,
        model,
        path: rel,
        symbol: input.symbol,
        intent,
        timestamp_ms: now,
    });

    Json(json!({
        "claim": claim,
        "conflicts": conflicts,
    }))
    .into_response()
}

async fn dispatch_single_mcp_request(state: &DaemonState, req: &Value) -> Option<Value> {
    if let Err((code, msg)) = ais_core::lens::validate_jsonrpc_envelope(req) {
        let safe_id = match req.get("id") {
            Some(v @ (Value::String(_) | Value::Number(_) | Value::Null)) => v.clone(),
            _ => Value::Null,
        };
        return Some(json!({
            "jsonrpc": "2.0",
            "id": safe_id,
            "error": { "code": code, "message": msg }
        }));
    }
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    if method.is_empty() || method.starts_with("notifications/") || req.get("id").is_none() {
        return None;
    }

    let is_fast_or_stateful = match method {
        "initialize" | "ping" | "tools/list" | "resources/list" => true,
        "tools/call" => matches!(
            req.get("params")
                .and_then(|p| p.get("name"))
                .and_then(Value::as_str),
            Some("ais_claim_scope" | "ais_active_agents")
        ),
        _ => false,
    };

    let (resp, pulse) = if is_fast_or_stateful {
        let mut reg = state.registry.write().await;
        handle_mcp_jsonrpc_with_topology(&state.root, req, &mut reg, None)
    } else {
        let root = state.root.clone();
        let req_clone = req.clone();
        let cached_topo = state.topology.read().await.clone();
        let mut reg_snapshot = state.registry.read().await.clone();
        let join_res = tokio::task::spawn_blocking(move || {
            handle_mcp_jsonrpc_with_topology(
                &root,
                &req_clone,
                &mut reg_snapshot,
                Some(&cached_topo),
            )
        })
        .await;

        if method == "tools/call" {
            let mut reg = state.registry.write().await;
            reg.total_tool_calls += 1;
            reg.last_activity_ms = now_epoch_ms();
        }

        match join_res {
            Ok(out) => out,
            Err(e) => (
                Some(json!({
                    "jsonrpc": "2.0",
                    "id": req.get("id").cloned(),
                    "error": { "code": -32603, "message": format!("Internal blocking task failure: {e}") }
                })),
                None,
            ),
        }
    };

    if let Some(evt) = pulse {
        let _ = state.pulse_tx.send(evt);
    }

    resp
}

async fn dispatch_mcp_batch(state: &DaemonState, items: &[Value]) -> Vec<Value> {
    let mut responses = Vec::with_capacity(items.len());
    for chunk in items.chunks(MCP_BATCH_CONCURRENCY) {
        let wave = futures::future::join_all(
            chunk
                .iter()
                .map(|item| dispatch_single_mcp_request(state, item)),
        )
        .await;
        responses.extend(wave.into_iter().flatten());
    }
    responses
}

async fn mcp_get_handler() -> Response {
    (
        StatusCode::METHOD_NOT_ALLOWED,
        [(header::ALLOW, "POST")],
        Body::empty(),
    )
        .into_response()
}

async fn mcp_http_handler(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(req): Json<Value>,
) -> Response {
    if let Some(caller_root) = headers
        .get("x-ais-workspace-root")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let canon_caller =
            std::fs::canonicalize(caller_root).unwrap_or_else(|_| PathBuf::from(caller_root));
        let canon_daemon =
            std::fs::canonicalize(&state.root).unwrap_or_else(|_| state.root.clone());
        if canon_caller != canon_daemon {
            return (
                StatusCode::CONFLICT,
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": req.get("id").cloned(),
                    "error": {
                        "code": -32001,
                        "message": format!(
                            "Workspace mismatch: daemon bound to {}, caller requested {}",
                            canon_daemon.display(),
                            canon_caller.display()
                        )
                    }
                })),
            )
                .into_response();
        }
    }
    let proto_hdr_str = headers
        .get("mcp-protocol-version")
        .and_then(|v| v.to_str().ok())
        .map(str::trim);
    if let Some(proto_ver) = proto_hdr_str {
        let valid = matches!(proto_ver, "2025-11-25" | "2025-06-18" | "2025-03-26");
        if !valid {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": req.get("id").cloned(),
                    "error": { "code": -32600, "message": "Unsupported MCP-Protocol-Version header" }
                })),
            )
                .into_response();
        }
    }
    let _guard = match state.admission.try_admit(false) {
        Ok(g) => g,
        Err(status) => {
            return (
                status,
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": req.get("id").cloned(),
                    "error": { "code": -32000, "message": "PSI memory pressure load shedding active" }
                })),
            )
                .into_response();
        }
    };

    if let Value::Array(items) = req {
        if matches!(proto_hdr_str, Some("2025-06-18" | "2025-11-25")) {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32600, "message": "JSON-RPC batching is removed in MCP 2025-06-18+" }
                })),
            )
                .into_response();
        }
        if items.is_empty() {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32600, "message": "Invalid Request: empty batch" }
                })),
            )
                .into_response();
        }
        if items.len() > MAX_MCP_BATCH_ITEMS {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": {
                        "code": -32600,
                        "message": format!(
                            "Invalid Request: batch exceeds maximum size of {MAX_MCP_BATCH_ITEMS}"
                        )
                    }
                })),
            )
                .into_response();
        }
        let responses = dispatch_mcp_batch(&state, &items).await;
        return if responses.is_empty() {
            (StatusCode::ACCEPTED, Body::empty()).into_response()
        } else {
            (StatusCode::OK, Json(Value::Array(responses))).into_response()
        };
    }

    match dispatch_single_mcp_request(&state, &req).await {
        Some(body)
            if body
                .get("error")
                .and_then(|e| e.get("code"))
                .and_then(Value::as_i64)
                == Some(-32600) =>
        {
            (StatusCode::BAD_REQUEST, Json(body)).into_response()
        }
        Some(body) => (StatusCode::OK, Json(body)).into_response(),
        None => (StatusCode::ACCEPTED, Body::empty()).into_response(),
    }
}

async fn pulse_sse_handler(
    State(state): State<DaemonState>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let rx = state.pulse_tx.subscribe();
    let psi = MemoryPressure::read_cached();
    let initial = PublicPulseEvent::SentinelHeartbeat {
        psi_some_avg10: psi.some_avg10,
        uptime_secs: state.started_at.elapsed().as_secs(),
        timestamp_ms: now_epoch_ms(),
    };

    let initial_stream = futures::stream::once(async move {
        let json = serde_json::to_string(&initial).unwrap_or_default();
        Ok::<Event, Infallible>(Event::default().event("pulse").data(json))
    });

    let live_stream = BroadcastStream::new(rx).filter_map(|res| match res {
        Ok(evt) => {
            let json = serde_json::to_string(&evt).unwrap_or_default();
            Some(Ok::<Event, Infallible>(
                Event::default().event("pulse").data(json),
            ))
        }
        Err(_) => None,
    });

    Sse::new(initial_stream.chain(live_stream)).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("keep-alive"),
    )
}

pub fn parse_porcelain_paths(root: &Path, stdout: &str) -> HashSet<String> {
    let mut set = HashSet::new();
    for line in stdout.lines() {
        let Some(raw_rest) = line.get(3..) else {
            continue;
        };
        let target = raw_rest
            .split_once(" -> ")
            .map_or(raw_rest, |(_, dest)| dest)
            .trim()
            .trim_matches('"');
        if target.is_empty() {
            continue;
        }
        let clean = sanitize_relative_path(root, Path::new(target));
        if clean != "." && !is_sensitive_workspace_path(&clean) {
            set.insert(clean);
        }
    }
    set
}

async fn poll_git_status_and_refresh_topology(
    state: &DaemonState,
    last_dirty_set: &mut HashSet<String>,
    last_topo_refresh: &mut Instant,
    lifecycle_stage: &mut u8,
    now: u64,
    emit_events: bool,
) {
    if MemoryPressure::read_cached().some_avg10 > 5.0 {
        return;
    }
    let root_clone = state.root.clone();
    let dirty_res = tokio::task::spawn_blocking(move || {
        let out = ais_core::structure::clean_git_cmd()
            .args(["--no-optional-locks", "status", "--porcelain"])
            .current_dir(&root_clone)
            .output()
            .ok()?;
        let txt = String::from_utf8(out.stdout).ok()?;
        Some(parse_porcelain_paths(&root_clone, &txt))
    })
    .await
    .ok()
    .flatten();

    let Some(curr_dirty) = dirty_res else {
        return;
    };

    let any_change = curr_dirty != *last_dirty_set;
    if emit_events {
        for changed in curr_dirty.difference(last_dirty_set) {
            let _ = state.pulse_tx.send(PublicPulseEvent::FileModified {
                path: changed.clone(),
                delta_lines: 1,
                timestamp_ms: now,
            });
            let mut reg = state.registry.write().await;
            reg.last_activity_ms = now;
            *lifecycle_stage = 0;
        }
    }
    *last_dirty_set = curr_dirty;

    if emit_events && any_change && last_topo_refresh.elapsed() >= Duration::from_secs(15) {
        *last_topo_refresh = Instant::now();
        let root_topo = state.root.clone();
        if let Ok(fresh_topo) = tokio::task::spawn_blocking(move || {
            build_workspace_topology_graph(&root_topo, true, usize::MAX)
        })
        .await
        {
            let mut guard = state.topology.write().await;
            *guard = fresh_topo;
        }
    }
}

fn spawn_disk_watchdog(state: DaemonState) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        let mut tick_count: u64 = 0;
        loop {
            interval.tick().await;
            tick_count = tick_count.wrapping_add(1);
            let root_clone = state.root.clone();
            let refresh_snapshot = tick_count % 15 == 1;
            let outcome = tokio::task::spawn_blocking(move || {
                let cfg = daemon_disk_heal_config();
                let healed = auto_heal_disk_if_needed(&root_clone, &cfg);
                let snap = if healed.is_some() || refresh_snapshot {
                    Some(snapshot_disk_health(&root_clone, &cfg))
                } else {
                    None
                };
                (healed, snap)
            })
            .await;

            if let Ok((healed_opt, snap_opt)) = outcome {
                if let Some(snap) = snap_opt {
                    let mut guard = state.disk_telemetry.write().await;
                    *guard = snap;
                }
                if let Some(report) = healed_opt {
                    tracing::info!(
                        reclaimed = %format_disk_bytes(report.total_reclaimed_bytes),
                        available = %format_disk_bytes(report.snapshot_after.available_bytes),
                        targets = report.targets_cleaned.len(),
                        "AIS background disk healer reclaimed space"
                    );
                    let _ = state.pulse_tx.send(PublicPulseEvent::DiskHeal {
                        reclaimed_bytes: report.total_reclaimed_bytes,
                        available_bytes: report.snapshot_after.available_bytes,
                        targets_cleaned: report.targets_cleaned.len(),
                        timestamp_ms: now_epoch_ms(),
                    });
                }
            }
        }
    });
}

fn spawn_lifecycle_and_git_watcher(state: DaemonState) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(3));
        let mut last_dirty_set: HashSet<String> = HashSet::new();
        let mut last_topo_refresh = Instant::now();
        let mut lifecycle_stage: u8 = 0;

        // Seed baseline dirty set without flooding SSE with startup FileModified events.
        poll_git_status_and_refresh_topology(
            &state,
            &mut last_dirty_set,
            &mut last_topo_refresh,
            &mut lifecycle_stage,
            now_epoch_ms(),
            false,
        )
        .await;

        // POT-002: Daemon background lifecycle and git watcher loop
        loop {
            interval.tick().await;
            let now = now_epoch_ms();

            poll_git_status_and_refresh_topology(
                &state,
                &mut last_dirty_set,
                &mut last_topo_refresh,
                &mut lifecycle_stage,
                now,
                true,
            )
            .await;

            let mut reg = state.registry.write().await;
            reg.prune_expired(now);
            let active_count = reg.claims.len();
            let idle_ms = now.saturating_sub(reg.last_activity_ms);
            drop(reg);

            if active_count == 0 && idle_ms >= 35_000 {
                if lifecycle_stage < 2 {
                    lifecycle_stage = 2;
                    let _ = state
                        .pulse_tx
                        .send(PublicPulseEvent::Dissipate { timestamp_ms: now });
                } else {
                    let psi = MemoryPressure::read_cached();
                    let _ = state.pulse_tx.send(PublicPulseEvent::SentinelHeartbeat {
                        psi_some_avg10: psi.some_avg10,
                        uptime_secs: state.started_at.elapsed().as_secs(),
                        timestamp_ms: now,
                    });
                }
            } else if active_count == 0 && idle_ms >= 12_000 {
                if lifecycle_stage == 0 {
                    lifecycle_stage = 1;
                    let _ = state.pulse_tx.send(PublicPulseEvent::Cooldown {
                        active_agents: 0,
                        timestamp_ms: now,
                    });
                }
            } else {
                lifecycle_stage = 0;
            }
        }
    });
}

fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim();
    if trimmed.is_empty()
        || trimmed.contains('@')
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.chars().any(char::is_whitespace)
    {
        return false;
    }
    let Ok(auth) = trimmed.parse::<Authority>() else {
        return false;
    };
    let bare = auth.host();
    bare.eq_ignore_ascii_case("localhost") || bare == "127.0.0.1" || bare == "[::1]"
}

fn is_loopback_origin(origin: &str) -> bool {
    let trimmed = origin.trim();
    if trimmed.contains('@') || trimmed.contains('?') || trimmed.contains('#') {
        return false;
    }
    let after_scheme = if let Some(r) = trimmed.strip_prefix("http://") {
        r
    } else if let Some(r) = trimmed.strip_prefix("https://") {
        r
    } else {
        return false;
    };
    if after_scheme.contains('/') {
        return false;
    }
    let Ok(uri) = trimmed.parse::<Uri>() else {
        return false;
    };
    uri.authority()
        .is_some_and(|auth| is_loopback_host(auth.as_str()))
}

async fn loopback_guard_middleware(request: Request<Body>, next: Next) -> Response {
    let Some(host_val) = request.headers().get(header::HOST) else {
        return (StatusCode::FORBIDDEN, "Missing Host header").into_response();
    };
    let Ok(host_str) = host_val.to_str() else {
        return (StatusCode::FORBIDDEN, "Invalid Host header").into_response();
    };
    if !is_loopback_host(host_str) {
        return (StatusCode::FORBIDDEN, "Forbidden Host header").into_response();
    }

    if let Some(origin_val) = request.headers().get(header::ORIGIN) {
        let Ok(origin_str) = origin_val.to_str() else {
            return (StatusCode::FORBIDDEN, "Invalid Origin header").into_response();
        };
        if !is_loopback_origin(origin_str) {
            return (StatusCode::FORBIDDEN, "Forbidden Origin header").into_response();
        }
    }

    if let Some(fetch_site) = request.headers().get("sec-fetch-site") {
        let Ok(site_str) = fetch_site.to_str() else {
            return (StatusCode::FORBIDDEN, "Invalid Sec-Fetch-Site header").into_response();
        };
        if site_str.trim().eq_ignore_ascii_case("cross-site") {
            return (StatusCode::FORBIDDEN, "Forbidden cross-site request").into_response();
        }
    }

    next.run(request).await
}

async fn ontology_mcp_http_handler(
    State(state): State<DaemonState>,
    Json(req): Json<Value>,
) -> impl IntoResponse {
    let root = state.root.clone();
    let resp = tokio::task::spawn_blocking(move || {
        ais_core::ontology::handle_ontology_mcp_jsonrpc(&root, &req)
    })
    .await
    .unwrap_or_else(|_| json!({ "jsonrpc": "2.0", "id": null, "error": { "code": -32603, "message": "internal" } }));
    Json(resp)
}

async fn ontology_domains_http_handler(State(state): State<DaemonState>) -> impl IntoResponse {
    let domains = ais_core::ontology::list_domains(&state.root);
    Json(json!({ "domains": domains }))
}

async fn ontology_export_http_handler(State(state): State<DaemonState>) -> impl IntoResponse {
    let ttl = ais_core::ontology::export_turtle(&state.root);
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/turtle; charset=utf-8")],
        ttl,
    )
}

pub fn build_daemon_router(state: DaemonState) -> Router {
    let cors = CorsLayer::new()
        .allow_origin(AllowOrigin::predicate(|origin: &HeaderValue, _| {
            origin.to_str().is_ok_and(is_loopback_origin)
        }))
        .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
        .allow_headers([
            header::CONTENT_TYPE,
            header::ACCEPT,
            HeaderName::from_static("mcp-protocol-version"),
            HeaderName::from_static("mcp-session-id"),
            HeaderName::from_static("x-ais-workspace-root"),
            HeaderName::from_static("x-ais-token"),
        ]);

    Router::new()
        .route("/health", get(health_handler))
        .route("/api/topology", get(topology_handler))
        .route("/api/agents", get(active_agents_handler))
        .route("/api/agents/pulse", post(agent_pulse_handler))
        .route("/events/pulse", get(pulse_sse_handler))
        .route("/mcp", get(mcp_get_handler).post(mcp_http_handler))
        .route(
            "/api/2.1/unity-catalog/mcp/ontology",
            post(ontology_mcp_http_handler),
        )
        .route(
            "/api/2.1/unity-catalog/domains",
            get(ontology_domains_http_handler),
        )
        .route(
            "/api/2.1/unity-catalog/knowledge/export",
            get(ontology_export_http_handler),
        )
        .layer(axum::extract::DefaultBodyLimit::max(MAX_DAEMON_BODY_BYTES))
        .layer(RequestBodyLimitLayer::new(MAX_DAEMON_BODY_BYTES))
        .layer(
            tower_http::compression::CompressionLayer::new().compress_when(
                tower_http::compression::predicate::Predicate::and(
                    tower_http::compression::predicate::Predicate::and(
                        tower_http::compression::predicate::DefaultPredicate::new(),
                        tower_http::compression::predicate::SizeAbove::new(256),
                    ),
                    tower_http::compression::predicate::NotForContentType::const_new("video/"),
                ),
            ),
        )
        .layer(cors)
        .layer(middleware::from_fn(loopback_guard_middleware))
        .with_state(state)
}

pub fn run_serve_daemon(root: &Path, port: u16) -> ExitCode {
    let root_buf = ais_core::structure::find_workspace_root(root);
    let _singleton_guard =
        match ais_core::singleton::AisProcessSingleton::acquire(&root_buf, "ais-serve") {
            Ok(guard) => guard,
            Err(conflict) => {
                eprintln!("❌ {conflict}");
                return ExitCode::FAILURE;
            }
        };

    let env = HardwareEnvelope::probe();
    let rt = match env.build_tokio_runtime() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("Failed to initialize Tokio runtime via HardwareEnvelope: {e}");
            return ExitCode::FAILURE;
        }
    };

    let topology = build_workspace_topology_graph(&root_buf, true, usize::MAX);
    let disk_snapshot = snapshot_disk_health(&root_buf, &daemon_disk_heal_config());
    let (pulse_tx, _) = broadcast::channel(256);
    let admission = Arc::new(AdmissionController::new(64, env.recommended_pool_size, 5.0));

    let state = DaemonState {
        root: root_buf,
        registry: Arc::new(RwLock::new(AgentRegistry {
            last_activity_ms: now_epoch_ms(),
            ..AgentRegistry::default()
        })),
        topology: Arc::new(RwLock::new(topology)),
        disk_telemetry: Arc::new(RwLock::new(disk_snapshot)),
        pulse_tx,
        admission,
        started_at: Instant::now(),
    };

    println!("╔══════════════════════════════════════════════════════════════════╗");
    println!("║   AIS CODEBASE LENS DAEMON & MCP BRIDGE (Native Rust)            ║");
    println!("╚══════════════════════════════════════════════════════════════════╝");
    println!("🚀 Listening on http://127.0.0.1:{port}");
    println!("   • GET  /health        (Runtime, PSI & disk watchdog telemetry)");
    println!("   • GET  /events/pulse  (SSE PublicPulseEvent stream)");
    println!("   • GET  /api/topology  (Pre-positioned workspace graph)");
    println!("   • POST /mcp           (Streamable HTTP MCP JSON-RPC 2.0)");
    println!(
        "   • Workers: {} | Pool: {} | Safe Working Set: {} MB",
        env.worker_threads,
        env.recommended_pool_size,
        env.safe_working_set_bytes / (1024 * 1024)
    );

    rt.block_on(async move {
        spawn_lifecycle_and_git_watcher(state.clone());
        spawn_disk_watchdog(state.clone());
        let app = build_daemon_router(state);
        let addr = format!("127.0.0.1:{port}");
        let listener = match tokio::net::TcpListener::bind(&addr).await {
            Ok(l) => l,
            Err(e) => {
                eprintln!("Failed to bind {addr}: {e}");
                return ExitCode::FAILURE;
            }
        };
        if let Err(e) = axum::serve(listener, app).await {
            eprintln!("Daemon error: {e}");
            return ExitCode::FAILURE;
        }
        ExitCode::SUCCESS
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    #[tokio::test]
    async fn test_daemon_health_and_mcp_endpoints() {
        let root = ais_core::structure::find_workspace_root(Path::new("."));
        let (pulse_tx, _) = broadcast::channel(16);
        let state = DaemonState {
            root: root.clone(),
            registry: Arc::new(RwLock::new(AgentRegistry::default())),
            topology: Arc::new(RwLock::new(WorkspaceTopologyGraph::default())),
            disk_telemetry: Arc::new(RwLock::new(DiskHealthSnapshot::default())),
            pulse_tx,
            admission: Arc::new(AdmissionController::new(16, 4, 5.0)),
            started_at: Instant::now(),
        };
        let app = build_daemon_router(state);

        let health_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .header("host", "127.0.0.1:7331")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(health_res.status(), StatusCode::OK);

        let mcp_req = Request::builder()
            .method("POST")
            .uri("/mcp")
            .header("host", "127.0.0.1:7331")
            .header("content-type", "application/json")
            .header("mcp-protocol-version", "2025-11-25")
            .body(Body::from(
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
            ))
            .unwrap();
        let mcp_res = app.clone().oneshot(mcp_req).await.unwrap();
        assert_eq!(mcp_res.status(), StatusCode::OK);

        // Notification returns 202 Accepted with empty body per MCP Streamable HTTP
        let notif_req = Request::builder()
            .method("POST")
            .uri("/mcp")
            .header("host", "127.0.0.1:7331")
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            ))
            .unwrap();
        let notif_res = app.clone().oneshot(notif_req).await.unwrap();
        assert_eq!(notif_res.status(), StatusCode::ACCEPTED);
        let notif_bytes = axum::body::to_bytes(notif_res.into_body(), 1024)
            .await
            .unwrap();
        assert!(notif_bytes.is_empty());

        // DNS-rebinding & cross-origin protection
        let missing_host_req = Request::builder()
            .uri("/health")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.clone()
                .oneshot(missing_host_req)
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );

        let userinfo_host_req = Request::builder()
            .uri("/health")
            .header("host", "localhost:80@evil.com")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.clone()
                .oneshot(userinfo_host_req)
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );

        let userinfo_origin_req = Request::builder()
            .uri("/health")
            .header("host", "127.0.0.1:7331")
            .header("origin", "http://localhost:80@evil.com")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.clone()
                .oneshot(userinfo_origin_req)
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );

        let cross_site_req = Request::builder()
            .uri("/health")
            .header("host", "127.0.0.1:7331")
            .header("origin", "http://localhost:3000")
            .header("sec-fetch-site", "cross-site")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.clone().oneshot(cross_site_req).await.unwrap().status(),
            StatusCode::FORBIDDEN
        );

        let evil_origin_req = Request::builder()
            .uri("/health")
            .header("host", "127.0.0.1:7331")
            .header("origin", "https://evil.example.com")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.clone().oneshot(evil_origin_req).await.unwrap().status(),
            StatusCode::FORBIDDEN
        );

        let evil_host_req = Request::builder()
            .uri("/health")
            .header("host", "evil.example.com:7331")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.clone().oneshot(evil_host_req).await.unwrap().status(),
            StatusCode::FORBIDDEN
        );

        let good_origin_req = Request::builder()
            .uri("/health")
            .header("origin", "http://localhost:3000")
            .header("host", "127.0.0.1:7331")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.clone().oneshot(good_origin_req).await.unwrap().status(),
            StatusCode::OK
        );

        // Unsupported MCP-Protocol-Version header returns 400 Bad Request
        let bad_proto_req = Request::builder()
            .method("POST")
            .uri("/mcp")
            .header("host", "127.0.0.1:7331")
            .header("content-type", "application/json")
            .header("mcp-protocol-version", "1999-01-01")
            .body(Body::from(r#"{"jsonrpc":"2.0","id":9,"method":"ping"}"#))
            .unwrap();
        assert_eq!(
            app.clone().oneshot(bad_proto_req).await.unwrap().status(),
            StatusCode::BAD_REQUEST
        );

        // MCP 2025-03-26 GET /mcp returns 405 Method Not Allowed with Allow: POST
        let mcp_get_req = Request::builder()
            .method("GET")
            .uri("/mcp")
            .header("host", "127.0.0.1:7331")
            .body(Body::empty())
            .unwrap();
        let mcp_get_res = app.clone().oneshot(mcp_get_req).await.unwrap();
        assert_eq!(mcp_get_res.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(mcp_get_res.headers().get(header::ALLOW).unwrap(), "POST");

        // JSON-RPC batch array mixes notification + multiple requests (allowed on 2025-03-26 / legacy)
        let batch_req = Request::builder()
            .method("POST")
            .uri("/mcp")
            .header("host", "127.0.0.1:7331")
            .header("content-type", "application/json")
            .header("mcp-protocol-version", "2025-03-26")
            .body(Body::from(
                r#"[{"jsonrpc":"2.0","method":"notifications/initialized"},{"jsonrpc":"2.0","id":7,"method":"ping"},{"jsonrpc":"2.0","id":8,"method":"ping"},{"jsonrpc":"2.0","id":9,"method":"tools/list"}]"#,
            ))
            .unwrap();
        let batch_res = app.clone().oneshot(batch_req).await.unwrap();
        assert_eq!(batch_res.status(), StatusCode::OK);
        let batch_bytes = axum::body::to_bytes(batch_res.into_body(), 65536)
            .await
            .unwrap();
        let batch_json: Value = serde_json::from_slice(&batch_bytes).unwrap();
        let batch_arr = batch_json.as_array().unwrap();
        assert_eq!(batch_arr.len(), 3);
        assert_eq!(batch_arr[0]["id"], 7);
        assert_eq!(batch_arr[1]["id"], 8);
        assert_eq!(batch_arr[2]["id"], 9);

        // Notification-only batch returns 202 Accepted with an empty body
        let notif_batch_req = Request::builder()
            .method("POST")
            .uri("/mcp")
            .header("host", "127.0.0.1:7331")
            .header("content-type", "application/json")
            .header("mcp-protocol-version", "2025-03-26")
            .body(Body::from(
                r#"[{"jsonrpc":"2.0","method":"notifications/initialized"},{"jsonrpc":"2.0","method":"notifications/cancelled"}]"#,
            ))
            .unwrap();
        let notif_batch_res = app.clone().oneshot(notif_batch_req).await.unwrap();
        assert_eq!(notif_batch_res.status(), StatusCode::ACCEPTED);
        let notif_bytes = axum::body::to_bytes(notif_batch_res.into_body(), 4096)
            .await
            .unwrap();
        assert!(notif_bytes.is_empty());

        // Oversized JSON-RPC batch (> MAX_MCP_BATCH_ITEMS) fails closed with 400 (-32600)
        let oversized: Vec<Value> = (0..=MAX_MCP_BATCH_ITEMS)
            .map(|i| json!({ "jsonrpc": "2.0", "id": i, "method": "ping" }))
            .collect();
        let oversized_req = Request::builder()
            .method("POST")
            .uri("/mcp")
            .header("host", "127.0.0.1:7331")
            .header("content-type", "application/json")
            .header("mcp-protocol-version", "2025-03-26")
            .body(Body::from(serde_json::to_vec(&oversized).unwrap()))
            .unwrap();
        let oversized_res = app.clone().oneshot(oversized_req).await.unwrap();
        assert_eq!(oversized_res.status(), StatusCode::BAD_REQUEST);
        let oversized_bytes = axum::body::to_bytes(oversized_res.into_body(), 4096)
            .await
            .unwrap();
        let oversized_json: Value = serde_json::from_slice(&oversized_bytes).unwrap();
        assert_eq!(oversized_json["error"]["code"], -32600);

        // JSON-RPC batch array is rejected under MCP 2025-06-18+
        let batch_2025_06_req = Request::builder()
            .method("POST")
            .uri("/mcp")
            .header("host", "127.0.0.1:7331")
            .header("content-type", "application/json")
            .header("mcp-protocol-version", "2025-06-18")
            .body(Body::from(r#"[{"jsonrpc":"2.0","id":8,"method":"ping"}]"#))
            .unwrap();
        let batch_2025_06_res = app.clone().oneshot(batch_2025_06_req).await.unwrap();
        assert_eq!(batch_2025_06_res.status(), StatusCode::BAD_REQUEST);

        // Non-object JSON & missing jsonrpc/method must return 400 Bad Request (-32600), NEVER 202 Accepted
        for bad_body in [r#"123"#, r#"{}"#, r#"{"method":"ping"}"#] {
            let bad_req = Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("host", "127.0.0.1:7331")
                .header("content-type", "application/json")
                .body(Body::from(bad_body))
                .unwrap();
            let bad_res = app.clone().oneshot(bad_req).await.unwrap();
            assert_eq!(
                bad_res.status(),
                StatusCode::BAD_REQUEST,
                "payload={bad_body}"
            );
        }
    }

    #[test]
    fn test_parse_porcelain_paths_filters_secrets_and_parses_renames() {
        let root = ais_core::structure::find_workspace_root(Path::new("."));
        let porcelain = " M .env\n M .env.local\n?? keys/prod.pem\n M .git/config\nR  src/old.rs -> src/new.rs\n M crates/ais-core/src/lib.rs\n";
        let paths = parse_porcelain_paths(&root, porcelain);
        assert!(!paths.contains(".env"));
        assert!(!paths.contains(".env.local"));
        assert!(!paths.contains("keys/prod.pem"));
        assert!(!paths.contains(".git/config"));
        assert!(paths.contains("src/new.rs"));
        assert!(!paths.contains("src/old.rs"));
        assert!(paths.contains("crates/ais-core/src/lib.rs"));
    }
}
