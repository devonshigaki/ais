//! AIS Lens MCP Semantic Tooling & Live Agent Pulse Registry (Native Rust)
//!
//! Exposes 8 codebase lens tools and 2 resources shared between `ais mcp` (stdio)
//! and `ais serve` (`POST /mcp` Streamable HTTP + `/events/pulse` SSE).

use crate::ast::{
    extract_named_declarations, scan_tree_sitter_structural_violations, NodeKind, SupportedLanguage,
};
use crate::coupling::{analyze_workspace_coupling, detect_circular_dependencies};
use crate::doctor::run_ais_doctor_diagnostics;
use crate::graph::scan_taint_violations;
use crate::metrics::{compute_ccn, compute_maintainability_index};
use crate::structure::is_ignored_directory_name;
use crate::workspace_graph::{
    build_workspace_topology_graph, sanitize_relative_path, TopologyEdgeKind,
    WorkspaceTopologyGraph,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Component, Path, PathBuf};
use walkdir::WalkDir;

pub const MAX_AGENT_CLAIMS: usize = 256;

/// Sanitized real-time agent pulse event streamed over SSE (`/events/pulse`).
/// Contains zero raw source code, PII, or host absolute paths (SEC-ALIGN-001).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PublicPulseEvent {
    AgentJoin {
        agent_id: String,
        model: String,
        timestamp_ms: u64,
    },
    AgentFocus {
        agent_id: String,
        model: String,
        path: String,
        symbol: Option<String>,
        intent: String,
        timestamp_ms: u64,
    },
    ToolCall {
        agent_id: String,
        tool: String,
        target: Option<String>,
        timestamp_ms: u64,
    },
    FileModified {
        path: String,
        delta_lines: i32,
        timestamp_ms: u64,
    },
    Cooldown {
        active_agents: usize,
        timestamp_ms: u64,
    },
    Dissipate {
        timestamp_ms: u64,
    },
    SentinelHeartbeat {
        psi_some_avg10: f64,
        uptime_secs: u64,
        timestamp_ms: u64,
    },
    DiskHeal {
        reclaimed_bytes: u64,
        available_bytes: u64,
        targets_cleaned: usize,
        timestamp_ms: u64,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveAgentClaim {
    pub agent_id: String,
    pub model: String,
    pub path: String,
    pub intent: String,
    pub claimed_at_ms: u64,
    pub expires_at_ms: u64,
}

#[derive(Debug, Clone, Default)]
pub struct AgentRegistry {
    pub claims: HashMap<String, ActiveAgentClaim>,
    pub last_activity_ms: u64,
    pub total_tool_calls: u64,
}

impl AgentRegistry {
    pub fn prune_expired(&mut self, now_ms: u64) {
        self.claims.retain(|_, c| c.expires_at_ms > now_ms);
    }

    pub fn claim_scope(
        &mut self,
        agent_id: String,
        model: String,
        path: String,
        intent: String,
        ttl_secs: u64,
        now_ms: u64,
    ) -> (ActiveAgentClaim, Vec<ActiveAgentClaim>) {
        self.prune_expired(now_ms);
        self.last_activity_ms = now_ms;

        let agent_id: String = agent_id.chars().take(128).collect();
        let model: String = model.chars().take(128).collect();
        let intent: String = intent.chars().take(128).collect();

        if !self.claims.contains_key(&agent_id) && self.claims.len() >= MAX_AGENT_CLAIMS {
            if let Some(oldest_key) = self
                .claims
                .iter()
                .min_by_key(|(_, c)| (c.claimed_at_ms, c.expires_at_ms))
                .map(|(k, _)| k.clone())
            {
                self.claims.remove(&oldest_key);
            }
        }

        let conflicts: Vec<ActiveAgentClaim> = self
            .claims
            .values()
            .filter(|c| c.path == path && c.agent_id != agent_id)
            .cloned()
            .collect();

        let claim = ActiveAgentClaim {
            agent_id: agent_id.clone(),
            model,
            path,
            intent,
            claimed_at_ms: now_ms,
            expires_at_ms: now_ms.saturating_add(ttl_secs.clamp(5, 3600) * 1000),
        };
        self.claims.insert(agent_id, claim.clone());
        (claim, conflicts)
    }

    pub fn list_active(&mut self, now_ms: u64) -> Vec<ActiveAgentClaim> {
        self.prune_expired(now_ms);
        let mut out: Vec<_> = self.claims.values().cloned().collect();
        out.sort_by(|a, b| a.agent_id.cmp(&b.agent_id));
        out
    }
}

#[must_use]
pub fn now_epoch_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

#[must_use]
pub fn is_sensitive_workspace_path(rel_path: &str) -> bool {
    let parts: Vec<&str> = rel_path.split('/').collect();
    for seg in &parts {
        let lower = seg.to_ascii_lowercase();
        if lower == ".git"
            || lower == ".env"
            || lower.starts_with(".env.")
            || lower == "_private_vault"
            || lower == ".npmrc"
            || lower == ".netrc"
            || lower == ".pypirc"
        {
            return true;
        }
    }
    if let Some(file_name) = parts.last() {
        let lower = file_name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "id_rsa"
                | "id_ed25519"
                | "id_ecdsa"
                | "id_dsa"
                | "credentials.json"
                | "secrets.yaml"
                | "secrets.yml"
                | "pi_contact.local.json"
                | "daemon.token"
        ) {
            return true;
        }
        if [
            ".pem",
            ".key",
            ".p12",
            ".pfx",
            ".jwk",
            ".keystore",
            ".hpke",
            ".kdbx",
        ]
        .iter()
        .any(|ext| lower.ends_with(ext))
        {
            return true;
        }
    }
    false
}

/// Resolve and confine a workspace-relative file path against symlink escape and secret-file exfiltration.
pub fn resolve_safe_workspace_file(
    root: &Path,
    raw_path: &str,
) -> Result<(String, PathBuf), String> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Err("Missing or empty path".to_string());
    }
    let candidate = Path::new(trimmed);
    if candidate
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(format!("Path traversal '..' is not allowed: {trimmed}"));
    }
    if candidate.is_absolute() && candidate.strip_prefix(root).is_err() {
        return Err(format!("Absolute path outside workspace root: {trimmed}"));
    }

    let rel = sanitize_relative_path(root, candidate);
    if rel == "." || is_sensitive_workspace_path(&rel) {
        return Err(format!("Access denied to sensitive or invalid path: {rel}"));
    }

    let canon_root = fs::canonicalize(root)
        .map_err(|e| format!("Failed to canonicalize workspace root: {e}"))?;
    let abs = root.join(&rel);
    let canon_target =
        fs::canonicalize(&abs).map_err(|e| format!("Unable to resolve {rel}: {e}"))?;
    if !canon_target.starts_with(&canon_root) {
        return Err(format!("Path escapes workspace root via symlink: {rel}"));
    }

    Ok((rel, canon_target))
}

#[must_use]
pub fn mcp_tools_manifest() -> Value {
    json!({
        "tools": [
            {
                "name": "ais_lens_file",
                "description": "Inspect a workspace file's AST declarations, CCN/Maintainability Index, imports, and structural violations.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "Workspace-relative file path" },
                        "workspace_path": { "type": "string", "description": "Optional absolute workspace root path" }
                    },
                    "required": ["path"]
                },
                "outputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string" },
                        "language": { "type": "string" },
                        "loc": { "type": "integer" },
                        "ccn": { "type": "integer" },
                        "maintainability_index": { "type": "number" },
                        "imports": { "type": "array", "items": { "type": "string" } },
                        "symbols": { "type": "array" },
                        "structural_violations": { "type": "array" }
                    },
                    "required": ["path", "language", "loc", "ccn", "maintainability_index"]
                },
                "annotations": { "readOnlyHint": true, "idempotentHint": true }
            },
            {
                "name": "ais_blast_radius",
                "description": "Compute transitive reverse-dependency blast radius for a crate or file before editing.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target": { "type": "string", "description": "Crate name or relative file path" },
                        "max_depth": { "type": "integer", "default": 4 },
                        "workspace_path": { "type": "string", "description": "Optional absolute workspace root path" }
                    },
                    "required": ["target"]
                },
                "outputSchema": {
                    "type": "object",
                    "properties": {
                        "target": { "type": "string" },
                        "seed_matches": { "type": "array", "items": { "type": "string" } },
                        "impacted_count": { "type": "integer" },
                        "max_depth": { "type": "integer" },
                        "impacted": { "type": "array" }
                    },
                    "required": ["target", "seed_matches", "impacted_count", "max_depth", "impacted"]
                },
                "annotations": { "readOnlyHint": true, "idempotentHint": true }
            },
            {
                "name": "ais_architecture_map",
                "description": "Return workspace crate DAG, Robert C. Martin instability index (Ca/Ce/I), and cycle count.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "include_files": { "type": "boolean", "default": false },
                        "workspace_path": { "type": "string", "description": "Optional absolute workspace root path" }
                    }
                },
                "outputSchema": {
                    "type": "object",
                    "properties": {
                        "total_crates": { "type": "integer" },
                        "critical_path_depth": { "type": "integer" },
                        "avg_instability": { "type": "number" },
                        "circular_dependencies": { "type": "integer" },
                        "crates": { "type": "array" },
                        "topology": { "type": ["object", "null"] }
                    },
                    "required": ["total_crates", "critical_path_depth", "avg_instability"]
                },
                "annotations": { "readOnlyHint": true, "idempotentHint": true }
            },
            {
                "name": "ais_ast_search",
                "description": "Search AST function, struct, method, and trait declarations across Rust, TypeScript, JS, and Python.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": { "type": "string", "description": "Substring or symbol name to match" },
                        "limit": { "type": "integer", "default": 25 },
                        "workspace_path": { "type": "string", "description": "Optional absolute workspace root path" }
                    },
                    "required": ["query"]
                },
                "outputSchema": {
                    "type": "object",
                    "properties": {
                        "query": { "type": "string" },
                        "count": { "type": "integer" },
                        "matches": { "type": "array" }
                    },
                    "required": ["query", "count", "matches"]
                },
                "annotations": { "readOnlyHint": true, "idempotentHint": true }
            },
            {
                "name": "ais_preflight_check",
                "description": "Run fast scoped AST safety, CCN/MI, and taint checks on target files.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "paths": {
                            "type": "array",
                            "items": { "type": "string" },
                            "description": "Optional list of workspace-relative file paths"
                        },
                        "workspace_path": { "type": "string", "description": "Optional absolute workspace root path" }
                    }
                },
                "outputSchema": {
                    "type": "object",
                    "properties": {
                        "passed": { "type": "boolean" },
                        "files_checked": { "type": "integer" },
                        "structural_violations": { "type": "integer" },
                        "layout_violations": { "type": "array" },
                        "taint_findings": { "type": "array" },
                        "files": { "type": "array" }
                    },
                    "required": ["passed", "files_checked", "structural_violations"]
                },
                "annotations": { "readOnlyHint": true, "idempotentHint": true }
            },
            {
                "name": "ais_claim_scope",
                "description": "Claim an advisory multi-agent file lease with TTL and detect conflicting agent locks.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "agent_id": { "type": "string" },
                        "model": { "type": "string", "default": "unknown" },
                        "path": { "type": "string" },
                        "intent": { "type": "string", "default": "inspect" },
                        "ttl_secs": { "type": "integer", "default": 120 }
                    },
                    "required": ["agent_id", "path"]
                },
                "outputSchema": {
                    "type": "object",
                    "properties": {
                        "claim": { "type": "object" },
                        "conflicts": { "type": "array" },
                        "has_conflict": { "type": "boolean" }
                    },
                    "required": ["claim", "conflicts", "has_conflict"]
                },
                "annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": true }
            },
            {
                "name": "ais_active_agents",
                "description": "List active agents and their current file leases in the workspace.",
                "inputSchema": {
                    "type": "object",
                    "properties": {}
                },
                "outputSchema": {
                    "type": "object",
                    "properties": {
                        "active_count": { "type": "integer" },
                        "total_tool_calls": { "type": "integer" },
                        "agents": { "type": "array" }
                    },
                    "required": ["active_count", "total_tool_calls", "agents"]
                },
                "annotations": { "readOnlyHint": true, "idempotentHint": true }
            },
            {
                "name": "ais_doctor_status",
                "description": "Return AIS OBD-II self-diagnostic check status and runtime posture.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "workspace_path": { "type": "string", "description": "Optional absolute workspace root path" }
                    }
                },
                "outputSchema": {
                    "type": "object",
                    "properties": {
                        "healthy": { "type": "boolean" },
                        "total_tests": { "type": "integer" },
                        "passed_tests": { "type": "integer" },
                        "failed_tests": { "type": "integer" },
                        "dtcs": { "type": "array" }
                    },
                    "required": ["healthy", "total_tests", "passed_tests", "failed_tests"]
                },
                "annotations": { "readOnlyHint": true, "idempotentHint": true }
            },
            {
                "name": "ais_autoresearch",
                "description": "Run adversarial AST/boundary evasion autoresearch under fixed time budget and return recall/precision/evaluator SHA-256.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "budget_secs": { "type": "integer", "default": 1 },
                        "seed": { "type": "integer", "default": 42 },
                        "workspace_path": { "type": "string", "description": "Optional absolute workspace root path" }
                    }
                },
                "outputSchema": {
                    "type": "object",
                    "properties": {
                        "evaluator_sha256": { "type": "string" },
                        "true_positives": { "type": "integer" },
                        "total_evasion_probes": { "type": "integer" },
                        "false_positives": { "type": "integer" },
                        "recall": { "type": "number" },
                        "precision": { "type": "number" },
                        "score": { "type": "number" }
                    },
                    "required": ["evaluator_sha256", "true_positives", "total_evasion_probes", "false_positives", "recall", "precision", "score"]
                },
                "annotations": { "readOnlyHint": true, "idempotentHint": true }
            }
        ]
    })
}

#[must_use]
pub fn mcp_resources_manifest() -> Value {
    json!({
        "resources": [
            {
                "uri": "ais://constitution",
                "name": "AIS Governance Constitution (ais.yaml)",
                "description": "Repository architectural, hardware, security, and quality rules from ais.yaml",
                "mimeType": "text/yaml"
            },
            {
                "uri": "ais://topology",
                "name": "Workspace Dependency Topology",
                "description": "Pre-positioned crate/file/symbol topology graph JSON",
                "mimeType": "application/json"
            }
        ]
    })
}

pub fn execute_lens_tool(
    root: &Path,
    name: &str,
    args: &Value,
    registry: &mut AgentRegistry,
) -> Result<(Value, Option<PublicPulseEvent>), String> {
    execute_lens_tool_with_topology(root, name, args, registry, None)
}

fn resolve_effective_workspace_root(
    default_root: &Path,
    args: &Value,
) -> Result<(PathBuf, bool), String> {
    let Some(raw) = args.get("workspace_path").and_then(Value::as_str) else {
        return Ok((default_root.to_path_buf(), true));
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok((default_root.to_path_buf(), true));
    }
    let candidate = PathBuf::from(trimmed);
    if !candidate.is_absolute() || !candidate.is_dir() {
        return Err(format!(
            "workspace_path must be an existing absolute directory: {trimmed}"
        ));
    }
    let canon = fs::canonicalize(&candidate)
        .map_err(|e| format!("Failed to canonicalize workspace_path {trimmed}: {e}"))?;
    let is_repo_root = canon.join("ais.yaml").is_file()
        || canon.join("Cargo.toml").is_file()
        || canon.join(".git").exists();
    if !is_repo_root {
        return Err(format!(
            "workspace_path must point to a valid repository root (ais.yaml, Cargo.toml, or .git): {trimmed}"
        ));
    }
    let canon_default =
        fs::canonicalize(default_root).unwrap_or_else(|_| default_root.to_path_buf());
    let same_root = canon == canon_default;
    Ok((canon, same_root))
}

pub fn execute_lens_tool_with_topology(
    root: &Path,
    name: &str,
    args: &Value,
    registry: &mut AgentRegistry,
    cached_topology: Option<&WorkspaceTopologyGraph>,
) -> Result<(Value, Option<PublicPulseEvent>), String> {
    let (effective_root_buf, same_root) = resolve_effective_workspace_root(root, args)?;
    let root = effective_root_buf.as_path();
    let cached_topology = if same_root { cached_topology } else { None };
    let now = now_epoch_ms();
    registry.total_tool_calls += 1;
    registry.last_activity_ms = now;

    let agent_id = args
        .get("agent_id")
        .and_then(Value::as_str)
        .unwrap_or("mcp-client")
        .to_string();

    match name {
        "ais_lens_file" => {
            let raw_path = args
                .get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| "Missing required argument: path".to_string())?;
            let (rel, abs) = resolve_safe_workspace_file(root, raw_path)?;
            let content =
                fs::read_to_string(&abs).map_err(|e| format!("Unable to read {rel}: {e}"))?;
            let lang = SupportedLanguage::from_path(&abs);
            let decls = extract_named_declarations(&content, lang);
            let (ccn, mi, loc) = crate::metrics::analyze_file_metrics(&abs).unwrap_or_else(|| {
                let raw_loc = content.lines().filter(|l| !l.trim().is_empty()).count();
                let is_declarative_cfg = matches!(
                    abs.extension().and_then(|e| e.to_str()),
                    Some(
                        "yaml"
                            | "yml"
                            | "toml"
                            | "json"
                            | "md"
                            | "conf"
                            | "rules"
                            | "service"
                            | "socket"
                    )
                );
                if is_declarative_cfg {
                    return (1, 100.0, raw_loc);
                }
                let raw_ccn = compute_ccn(&content);
                let raw_mi = compute_maintainability_index(raw_ccn.max(1), raw_loc.max(1));
                (raw_ccn, raw_mi, raw_loc)
            });
            let active_pallets = crate::pallets::active_pallets(root);
            let skip_host_iso = active_pallets.contains(&crate::pallets::PalletKind::SovereignSrv)
                || rel.starts_with("crates/ais-")
                || rel.starts_with("xtask/")
                || rel.starts_with("crates/autoresearch-harness/");
            let is_test_or_bench = crate::provenance::is_test_or_mock_path(&abs)
                || rel.contains("/benches/")
                || rel.starts_with("benches/")
                || rel.contains("/examples/")
                || rel.starts_with("examples/")
                || rel.starts_with("xtask/");
            let mut structural_violations: Vec<Value> =
                if lang == SupportedLanguage::Rust && !is_test_or_bench {
                    let mut list: Vec<Value> = scan_tree_sitter_structural_violations(&content)
                        .into_iter()
                        .filter(|v| !(skip_host_iso && v.rule_code == "HOST-ISO-002"))
                        .map(|v| {
                            json!({
                                "rule": v.rule_code,
                                "line": v.start_line,
                                "message": v.description,
                            })
                        })
                        .collect();
                    for qv in crate::ast_queries::scan_rust_declarative_queries(&abs, &content) {
                        list.push(json!({
                            "rule": qv.rule_code,
                            "line": qv.line,
                            "message": qv.description,
                        }));
                    }
                    list
                } else {
                    Vec::new()
                };
            for bf in
                crate::boundary_rules::scan_file_boundaries(root, &abs, &content, &active_pallets)
            {
                structural_violations.push(json!({
                    "rule": bf.rule_code,
                    "line": bf.line,
                    "message": bf.message,
                }));
            }

            let symbols: Vec<Value> = decls
                .iter()
                .filter(|d| d.kind != NodeKind::Import)
                .take(40)
                .map(|d| {
                    json!({
                        "kind": format!("{:?}", d.kind),
                        "name": d.name,
                        "start_line": d.start_line,
                        "end_line": d.end_line,
                        "nesting_depth": d.nesting_depth,
                    })
                })
                .collect();
            let imports: Vec<String> = decls
                .iter()
                .filter(|d| d.kind == NodeKind::Import)
                .filter_map(|d| d.name.clone())
                .collect();

            let pulse = PublicPulseEvent::ToolCall {
                agent_id,
                tool: name.to_string(),
                target: Some(rel.clone()),
                timestamp_ms: now,
            };

            Ok((
                json!({
                    "path": rel,
                    "language": format!("{lang:?}"),
                    "loc": loc,
                    "ccn": ccn,
                    "maintainability_index": (mi * 10.0).round() / 10.0,
                    "imports": imports,
                    "symbols": symbols,
                    "structural_violations": structural_violations,
                }),
                Some(pulse),
            ))
        }
        "ais_blast_radius" => {
            let target = args
                .get("target")
                .or_else(|| args.get("path"))
                .and_then(Value::as_str)
                .ok_or_else(|| "Missing required argument: target".to_string())?;
            let max_depth = args
                .get("max_depth")
                .and_then(Value::as_u64)
                .unwrap_or(4)
                .clamp(1, 8) as usize;

            let graph = match cached_topology {
                Some(g) => g.clone(),
                None => build_workspace_topology_graph(root, false, 128),
            };
            let mut contains_children: HashMap<String, Vec<String>> = HashMap::new();
            let mut reverse_causal_adj: HashMap<String, Vec<String>> = HashMap::new();
            for edge in &graph.edges {
                match edge.kind {
                    TopologyEdgeKind::Contains => {
                        contains_children
                            .entry(edge.source.clone())
                            .or_default()
                            .push(edge.target.clone());
                    }
                    TopologyEdgeKind::Depends | TopologyEdgeKind::Imports => {
                        reverse_causal_adj
                            .entry(edge.target.clone())
                            .or_default()
                            .push(edge.source.clone());
                    }
                }
            }

            let sanitized_target = sanitize_relative_path(root, Path::new(target));
            let seed_ids: Vec<String> = graph
                .nodes
                .iter()
                .filter(|n| {
                    n.label == target
                        || n.path == sanitized_target
                        || n.id == format!("crate:{target}")
                        || n.id == format!("file:{sanitized_target}")
                })
                .map(|n| n.id.clone())
                .collect();

            // Phase 1: downward `contains` closure C^+ (crate -> files -> symbols)
            let mut visited: HashSet<String> = seed_ids.iter().cloned().collect();
            let mut containment_queue: VecDeque<(String, usize)> =
                seed_ids.iter().map(|id| (id.clone(), 0)).collect();
            let mut causal_seeds: Vec<String> = seed_ids.clone();
            while let Some((curr, c_depth)) = containment_queue.pop_front() {
                if c_depth >= 3 {
                    continue;
                }
                if let Some(children) = contains_children.get(&curr) {
                    for child in children {
                        if visited.insert(child.clone()) {
                            causal_seeds.push(child.clone());
                            containment_queue.push_back((child.clone(), c_depth + 1));
                        }
                    }
                }
            }

            // Phase 2: reverse causal BFS D^- along `depends` / `imports` edges only
            let mut queue: VecDeque<(String, usize)> =
                causal_seeds.into_iter().map(|id| (id, 0)).collect();
            let mut impacted = Vec::new();

            while let Some((curr, depth)) = queue.pop_front() {
                if depth >= max_depth {
                    continue;
                }
                if let Some(parents) = reverse_causal_adj.get(&curr) {
                    for p in parents {
                        if visited.insert(p.clone()) {
                            impacted.push(json!({ "id": p, "hop_depth": depth + 1 }));
                            queue.push_back((p.clone(), depth + 1));
                        }
                    }
                }
            }

            let pulse = PublicPulseEvent::ToolCall {
                agent_id,
                tool: name.to_string(),
                target: Some(sanitized_target.clone()),
                timestamp_ms: now,
            };

            Ok((
                json!({
                    "target": sanitized_target,
                    "seed_matches": seed_ids,
                    "impacted_count": impacted.len(),
                    "max_depth": max_depth,
                    "impacted": impacted,
                }),
                Some(pulse),
            ))
        }

        "ais_architecture_map" => {
            let include_files = args
                .get("include_files")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let coupling = analyze_workspace_coupling(root);
            let cycles = detect_circular_dependencies(root);
            let topology = if include_files {
                Some(match cached_topology {
                    Some(g) => g.clone(),
                    None => build_workspace_topology_graph(root, false, 12),
                })
            } else {
                None
            };

            let pulse = PublicPulseEvent::ToolCall {
                agent_id,
                tool: name.to_string(),
                target: None,
                timestamp_ms: now,
            };

            Ok((
                json!({
                    "total_crates": coupling.total_crates,
                    "critical_path_depth": coupling.critical_path_depth,
                    "avg_instability": coupling.avg_instability,
                    "circular_dependencies": cycles,
                    "crates": coupling.crates,
                    "topology": topology,
                }),
                Some(pulse),
            ))
        }
        "ais_ast_search" => {
            let query = args
                .get("query")
                .and_then(Value::as_str)
                .ok_or_else(|| "Missing required argument: query".to_string())?
                .to_lowercase();
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(25)
                .clamp(1, 100) as usize;

            let manifest_excludes = crate::pallets::compile_manifest_excludes(root);
            let mut matches = Vec::new();
            for entry in WalkDir::new(root)
                .into_iter()
                .filter_entry(|e| {
                    !e.file_name()
                        .to_str()
                        .is_some_and(is_ignored_directory_name)
                        && !crate::pallets::is_manifest_excluded(
                            root,
                            e.path(),
                            manifest_excludes.as_ref(),
                        )
                })
                .flatten()
            {
                if !entry.file_type().is_file() {
                    continue;
                }
                let lang = SupportedLanguage::from_path(entry.path());
                if !matches!(
                    lang,
                    SupportedLanguage::Rust
                        | SupportedLanguage::TypeScript
                        | SupportedLanguage::JavaScript
                        | SupportedLanguage::Python
                ) {
                    continue;
                }
                let Ok(content) = fs::read_to_string(entry.path()) else {
                    continue;
                };
                if !content.to_lowercase().contains(&query) {
                    continue;
                }
                let rel = sanitize_relative_path(root, entry.path());
                for d in extract_named_declarations(&content, lang) {
                    if d.kind == NodeKind::Import {
                        continue;
                    }
                    if let Some(ref sym_name) = d.name {
                        let sym_low = sym_name.to_lowercase();
                        if sym_low.contains(&query) {
                            let rank = if sym_low == query {
                                0u8
                            } else if sym_low.starts_with(&query) {
                                1u8
                            } else {
                                2u8
                            };
                            matches.push((
                                rank,
                                json!({
                                    "symbol": sym_name,
                                    "kind": format!("{:?}", d.kind),
                                    "path": rel,
                                    "start_line": d.start_line,
                                    "end_line": d.end_line,
                                }),
                            ));
                        }
                    }
                }
            }
            matches.sort_by_key(|(r, _)| *r);
            let matches: Vec<Value> = matches.into_iter().take(limit).map(|(_, v)| v).collect();

            let pulse = PublicPulseEvent::ToolCall {
                agent_id,
                tool: name.to_string(),
                target: Some(query.clone()),
                timestamp_ms: now,
            };

            Ok((
                json!({
                    "query": query,
                    "count": matches.len(),
                    "matches": matches,
                }),
                Some(pulse),
            ))
        }

        "ais_preflight_check" => {
            let paths_val = args.get("paths");
            let explicit_empty = paths_val
                .and_then(Value::as_array)
                .is_some_and(|arr| arr.is_empty());
            let mut raw_paths: Vec<String> = paths_val
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(ToString::to_string)
                        .collect()
                })
                .unwrap_or_default();
            if paths_val.is_none() || paths_val.is_some_and(Value::is_null) {
                if let Ok(out) = std::process::Command::new("git")
                    .args(["status", "--porcelain"])
                    .current_dir(root)
                    .output()
                {
                    if out.status.success() {
                        for line in String::from_utf8_lossy(&out.stdout).lines() {
                            if line.len() < 4 || line.starts_with("D ") || line.starts_with(" D") {
                                continue;
                            }
                            let rest = line[3..].trim();
                            let rel = rest.split(" -> ").last().unwrap_or(rest).trim_matches('"');
                            if !rel.is_empty() && root.join(rel).is_file() {
                                raw_paths.push(rel.to_string());
                            }
                        }
                    }
                }
                if raw_paths.is_empty() {
                    let inv = crate::structure::WorkspaceInventory::discover(root);
                    let manifest_excludes = crate::pallets::compile_manifest_excludes(root);
                    for abs_path in inv.collect_canonical_files(root) {
                        if raw_paths.len() >= 120 {
                            break;
                        }
                        if crate::pallets::is_manifest_excluded(
                            root,
                            &abs_path,
                            manifest_excludes.as_ref(),
                        ) {
                            continue;
                        }
                        if let Ok(rel) = abs_path.strip_prefix(root) {
                            let rel_s = rel.to_string_lossy().replace('\\', "/");
                            if !rel_s.is_empty() && abs_path.is_file() {
                                raw_paths.push(rel_s);
                            }
                        }
                    }
                }
            }

            let active_pallets = crate::pallets::active_pallets(root);
            let mut paths = Vec::new();
            let mut file_reports = Vec::new();
            let mut total_violations = 0usize;

            for raw_p in &raw_paths {
                let (rel, abs) = resolve_safe_workspace_file(root, raw_p)?;
                paths.push(rel.clone());
                if let Ok(content) = fs::read_to_string(&abs) {
                    let lang = SupportedLanguage::from_path(&abs);
                    let is_example_or_test_file = crate::provenance::is_test_or_mock_path(&abs)
                        || rel.contains("/examples/")
                        || rel.starts_with("examples/")
                        || rel.contains("/benches/")
                        || rel.starts_with("xtask/");
                    let active_pallets = crate::pallets::active_pallets(root);
                    let skip_host_iso = active_pallets
                        .contains(&crate::pallets::PalletKind::SovereignSrv)
                        || rel.starts_with("crates/ais-")
                        || rel.starts_with("xtask/")
                        || rel.starts_with("crates/autoresearch-harness/");
                    let mut violations_json: Vec<Value> = if lang == SupportedLanguage::Rust {
                        let mut list: Vec<Value> = if is_example_or_test_file {
                            Vec::new()
                        } else {
                            scan_tree_sitter_structural_violations(&content)
                                .into_iter()
                                .filter(|v| !(skip_host_iso && v.rule_code == "HOST-ISO-002"))
                                .map(|v| {
                                    json!({
                                        "rule": v.rule_code,
                                        "line": v.start_line,
                                        "message": v.description,
                                    })
                                })
                                .collect()
                        };
                        for qv in crate::ast_queries::scan_rust_declarative_queries(&abs, &content)
                        {
                            list.push(json!({
                                "rule": qv.rule_code,
                                "line": qv.line,
                                "message": qv.description,
                            }));
                        }
                        list
                    } else {
                        Vec::new()
                    };
                    for bf in crate::boundary_rules::scan_file_boundaries(
                        root,
                        &abs,
                        &content,
                        &active_pallets,
                    ) {
                        violations_json.push(json!({
                            "rule": bf.rule_code,
                            "line": bf.line,
                            "message": bf.message,
                        }));
                    }
                    total_violations += violations_json.len();
                    let file_loc = content.lines().filter(|l| !l.trim().is_empty()).count();
                    let file_ccn = compute_ccn(&content);
                    let (ccn, mi, loc) =
                        crate::metrics::analyze_file_metrics(&abs).unwrap_or_else(|| {
                            let is_declarative_cfg = matches!(
                                abs.extension().and_then(|e| e.to_str()),
                                Some(
                                    "yaml"
                                        | "yml"
                                        | "toml"
                                        | "json"
                                        | "md"
                                        | "conf"
                                        | "rules"
                                        | "service"
                                        | "socket"
                                        | "lock"
                                )
                            );
                            if is_declarative_cfg {
                                return (1, 100.0, file_loc);
                            }
                            let raw_mi =
                                compute_maintainability_index(file_ccn.max(1), file_loc.max(1));
                            (file_ccn, raw_mi, file_loc)
                        });
                    file_reports.push(json!({
                        "path": rel,
                        "ccn": ccn,
                        "mi": (mi * 10.0).round() / 10.0,
                        "loc": loc,
                        "file_ccn": file_ccn,
                        "violations": violations_json,
                    }));
                }
            }

            let mut layout_violations = Vec::new();
            let mut tmp_layout = Vec::new();
            crate::boundary_rules::check_workspace_layout_boundaries(
                root,
                &active_pallets,
                &mut tmp_layout,
            );
            for bf in tmp_layout {
                total_violations += 1;
                layout_violations.push(json!({
                    "rule": bf.rule_code,
                    "file": crate::workspace_graph::sanitize_relative_path(root, &bf.file),
                    "line": bf.line,
                    "message": bf.message,
                }));
            }
            if explicit_empty
                || raw_paths.is_empty()
                || paths.iter().any(|p| {
                    p.starts_with("infra/")
                        || p.ends_with("Cargo.toml")
                        || p.ends_with("package.json")
                        || p.ends_with("pyproject.toml")
                        || p.ends_with("wrangler.toml")
                })
            {
                for ef in crate::entity_isolation::scan_entity_isolation(root) {
                    total_violations += 1;
                    layout_violations.push(json!({
                        "rule": ef.rule_code,
                        "file": crate::workspace_graph::sanitize_relative_path(root, &ef.file),
                        "line": ef.line,
                        "message": ef.message,
                    }));
                }
            }

            let (_graph, taint) = scan_taint_violations(root);
            let relevant_taint: Vec<_> = taint
                .into_iter()
                .filter(|f| {
                    paths.is_empty()
                        || paths
                            .iter()
                            .any(|p| sanitize_relative_path(root, &f.file) == *p)
                })
                .map(|f| {
                    json!({
                        "rule": f.rule_code,
                        "file": sanitize_relative_path(root, &f.file),
                        "line": f.line,
                        "message": f.message,
                    })
                })
                .collect();

            let passed = total_violations == 0 && relevant_taint.is_empty();
            let pulse = PublicPulseEvent::ToolCall {
                agent_id,
                tool: name.to_string(),
                target: paths.first().cloned(),
                timestamp_ms: now,
            };

            Ok((
                json!({
                    "passed": passed,
                    "files_checked": file_reports.len(),
                    "structural_violations": total_violations,
                    "layout_violations": layout_violations,
                    "taint_findings": relevant_taint,
                    "files": file_reports,
                }),
                Some(pulse),
            ))
        }
        "ais_claim_scope" => {
            let model = args
                .get("model")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_string();
            let raw_path = args
                .get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| "Missing required argument: path".to_string())?;
            if Path::new(raw_path)
                .components()
                .any(|c| matches!(c, Component::ParentDir))
            {
                return Err("Path traversal '..' is not allowed".to_string());
            }
            let path = sanitize_relative_path(root, Path::new(raw_path));
            if is_sensitive_workspace_path(&path) {
                return Err(format!("Cannot claim sensitive path: {path}"));
            }
            let intent = args
                .get("intent")
                .and_then(Value::as_str)
                .unwrap_or("inspect")
                .to_string();
            let ttl_secs = args.get("ttl_secs").and_then(Value::as_u64).unwrap_or(120);

            let (claim, conflicts) = registry.claim_scope(
                agent_id.clone(),
                model.clone(),
                path.clone(),
                intent.clone(),
                ttl_secs,
                now,
            );

            let pulse = PublicPulseEvent::AgentFocus {
                agent_id,
                model,
                path,
                symbol: None,
                intent,
                timestamp_ms: now,
            };

            Ok((
                json!({
                    "claim": claim,
                    "conflicts": conflicts,
                    "has_conflict": !conflicts.is_empty(),
                }),
                Some(pulse),
            ))
        }
        "ais_active_agents" => {
            let active = registry.list_active(now);
            Ok((
                json!({
                    "active_count": active.len(),
                    "total_tool_calls": registry.total_tool_calls,
                    "agents": active,
                }),
                None,
            ))
        }
        "ais_doctor_status" => {
            type DoctorCacheEntry = (
                PathBuf,
                u64,
                std::time::Instant,
                crate::doctor::AisDoctorReport,
            );
            static DOCTOR_CACHE: std::sync::LazyLock<std::sync::Mutex<Option<DoctorCacheEntry>>> =
                std::sync::LazyLock::new(|| std::sync::Mutex::new(None));
            let fp = crate::cache::compute_engine_fingerprint(root);
            let report = {
                let cached = DOCTOR_CACHE.lock().ok().and_then(|g| {
                    g.as_ref().and_then(|(p, cached_fp, ts, rep)| {
                        if p == root
                            && *cached_fp == fp
                            && ts.elapsed() < std::time::Duration::from_secs(30)
                        {
                            Some(rep.clone())
                        } else {
                            None
                        }
                    })
                });
                match cached {
                    Some(rep) => rep,
                    None => {
                        let fresh = run_ais_doctor_diagnostics(root);
                        if let Ok(mut g) = DOCTOR_CACHE.lock() {
                            *g = Some((
                                root.to_path_buf(),
                                fp,
                                std::time::Instant::now(),
                                fresh.clone(),
                            ));
                        }
                        fresh
                    }
                }
            };
            let pulse = PublicPulseEvent::ToolCall {
                agent_id,
                tool: name.to_string(),
                target: None,
                timestamp_ms: now,
            };
            Ok((
                json!({
                    "healthy": report.failed_tests == 0,
                    "total_tests": report.total_tests,
                    "passed_tests": report.passed_tests,
                    "failed_tests": report.failed_tests,
                    "dtcs": report.dtcs,
                }),
                Some(pulse),
            ))
        }
        "ais_autoresearch" => {
            let budget_secs = args
                .get("budget_secs")
                .and_then(Value::as_u64)
                .unwrap_or(1)
                .clamp(1, 5);
            let seed = args.get("seed").and_then(Value::as_u64).unwrap_or(42);
            let rep = crate::autoresearch_scanner::run_scanner_autoresearch(
                root,
                budget_secs,
                seed,
                false,
            );
            let pulse = PublicPulseEvent::ToolCall {
                agent_id,
                tool: name.to_string(),
                target: None,
                timestamp_ms: now,
            };
            Ok((
                json!({
                    "evaluator_sha256": rep.evaluator_sha256,
                    "true_positives": rep.true_positives,
                    "total_evasion_probes": rep.total_evasion_probes,
                    "false_positives": rep.false_positives,
                    "recall": rep.recall,
                    "precision": rep.precision,
                    "score": rep.score,
                }),
                Some(pulse),
            ))
        }
        other => Err(format!("Unknown AIS Lens tool: {other}")),
    }
}

pub fn read_mcp_resource(root: &Path, uri: &str) -> Result<(String, String), String> {
    read_mcp_resource_with_topology(root, uri, None)
}

pub fn read_mcp_resource_with_topology(
    root: &Path,
    uri: &str,
    cached_topology: Option<&WorkspaceTopologyGraph>,
) -> Result<(String, String), String> {
    match uri {
        "ais://constitution" => {
            let content = fs::read_to_string(root.join("ais.yaml"))
                .map_err(|e| format!("Failed to read ais.yaml: {e}"))?;
            Ok(("text/yaml".to_string(), content))
        }
        "ais://topology" => {
            let body = match cached_topology {
                Some(g) => serde_json::to_string(g).map_err(|e| e.to_string())?,
                None => {
                    let graph = build_workspace_topology_graph(root, false, 16);
                    serde_json::to_string(&graph).map_err(|e| e.to_string())?
                }
            };
            Ok(("application/json".to_string(), body))
        }
        _ => Err(format!("Resource not found: {uri}")),
    }
}

/// Handle a single MCP JSON-RPC 2.0 request object and return a JSON-RPC response (or None for notifications).
pub fn handle_mcp_jsonrpc(
    root: &Path,
    req: &Value,
    registry: &mut AgentRegistry,
) -> (Option<Value>, Option<PublicPulseEvent>) {
    handle_mcp_jsonrpc_with_topology(root, req, registry, None)
}

/// Handle an MCP JSON-RPC 2.0 request using an optional precomputed topology graph.
pub fn handle_mcp_jsonrpc_with_topology(
    root: &Path,
    req: &Value,
    registry: &mut AgentRegistry,
    cached_topology: Option<&WorkspaceTopologyGraph>,
) -> (Option<Value>, Option<PublicPulseEvent>) {
    let id = req.get("id").cloned();
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

    if method.starts_with("notifications/") || id.is_none() {
        return (None, None);
    }

    let result_val = match method {
        "initialize" => {
            let requested_version = params.get("protocolVersion").and_then(Value::as_str);
            let negotiated_version = match requested_version {
                Some("2025-11-25") => "2025-11-25",
                Some("2025-06-18") => "2025-06-18",
                Some("2025-03-26") => "2025-03-26",
                _ => "2025-03-26",
            };
            Ok(json!({
                "protocolVersion": negotiated_version,
                "capabilities": {
                    "tools": { "listChanged": false },
                    "resources": { "subscribe": false, "listChanged": false }
                },
                "serverInfo": {
                    "name": "ais-lens-mcp",
                    "version": "1.0.0"
                }
            }))
        }
        "ping" => Ok(json!({})),
        "tools/list" => Ok(mcp_tools_manifest()),
        "tools/call" => {
            let Some(tool_name) = params.get("name").and_then(Value::as_str) else {
                return (
                    Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32602, "message": "Invalid params: missing tool name" }
                    })),
                    None,
                );
            };
            if !matches!(
                tool_name,
                "ais_lens_file"
                    | "ais_blast_radius"
                    | "ais_architecture_map"
                    | "ais_ast_search"
                    | "ais_preflight_check"
                    | "ais_claim_scope"
                    | "ais_active_agents"
                    | "ais_doctor_status"
                    | "ais_autoresearch"
            ) {
                return (
                    Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32602, "message": format!("Unknown tool: {tool_name}") }
                    })),
                    None,
                );
            }
            let args = match params.get("arguments") {
                None | Some(Value::Null) => json!({}),
                Some(Value::Object(_)) => params["arguments"].clone(),
                Some(_) => {
                    return (
                        Some(json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": { "code": -32602, "message": "Invalid params: arguments must be an object" }
                        })),
                        None,
                    );
                }
            };
            match execute_lens_tool_with_topology(root, tool_name, &args, registry, cached_topology)
            {
                Ok((val, pulse)) => {
                    let resp = json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [
                                {
                                    "type": "text",
                                    "text": serde_json::to_string_pretty(&val).unwrap_or_default()
                                }
                            ],
                            "structuredContent": val
                        }
                    });
                    return (Some(resp), pulse);
                }
                Err(msg) => {
                    let resp = json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "isError": true,
                            "content": [
                                {
                                    "type": "text",
                                    "text": msg
                                }
                            ]
                        }
                    });
                    return (Some(resp), None);
                }
            }
        }
        "resources/list" => Ok(mcp_resources_manifest()),
        "resources/read" => {
            let uri = params.get("uri").and_then(Value::as_str).unwrap_or("");
            match read_mcp_resource_with_topology(root, uri, cached_topology) {
                Ok((mime, text)) => Ok(json!({
                    "contents": [
                        {
                            "uri": uri,
                            "mimeType": mime,
                            "text": text
                        }
                    ]
                })),
                Err(msg) => Err((-32002, msg)),
            }
        }
        _ => Err((-32601, format!("Method not found: {method}"))),
    };

    let response = match result_val {
        Ok(res) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": res
        }),
        Err((code, msg)) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": code,
                "message": msg
            }
        }),
    };

    (Some(response), None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mcp_jsonrpc_initialize_and_tools_list() {
        let root = crate::structure::find_workspace_root(Path::new("."));
        let mut reg = AgentRegistry::default();

        let init_req = json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} });
        let (init_resp, _) = handle_mcp_jsonrpc(&root, &init_req, &mut reg);
        assert_eq!(
            init_resp.unwrap()["result"]["serverInfo"]["name"],
            "ais-lens-mcp"
        );

        let list_req = json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" });
        let (list_resp, _) = handle_mcp_jsonrpc(&root, &list_req, &mut reg);
        let tools = list_resp.unwrap()["result"]["tools"]
            .as_array()
            .unwrap()
            .len();
        assert_eq!(tools, 9);
        let auto_req = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "ais_autoresearch", "arguments": { "budget_secs": 1, "seed": 7 } }
        });
        let (auto_resp, _) = handle_mcp_jsonrpc(&root, &auto_req, &mut reg);
        let auto_sc = &auto_resp.unwrap()["result"]["structuredContent"];
        assert_eq!(auto_sc["false_positives"].as_u64(), Some(0));
        assert!(auto_sc["true_positives"].as_u64().unwrap_or(0) >= 26);
    }

    #[test]
    fn test_agent_registry_claim_conflict_detection() {
        let mut reg = AgentRegistry::default();
        let (_, conflicts_a) = reg.claim_scope(
            "gemini-1".into(),
            "gemini-2.5-pro".into(),
            "crates/ais-core/src/lib.rs".into(),
            "edit".into(),
            60,
            1000,
        );
        assert!(conflicts_a.is_empty());

        let (_, conflicts_b) = reg.claim_scope(
            "claude-1".into(),
            "claude-sonnet".into(),
            "crates/ais-core/src/lib.rs".into(),
            "edit".into(),
            60,
            1500,
        );
        assert_eq!(conflicts_b.len(), 1);
        assert_eq!(conflicts_b[0].agent_id, "gemini-1");
    }

    #[test]
    fn test_lens_file_and_resources() {
        let root = crate::structure::find_workspace_root(Path::new("."));
        let mut reg = AgentRegistry::default();
        let call = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "ais_lens_file",
                "arguments": { "path": "crates/ais-core/src/lib.rs" }
            }
        });
        let (resp, pulse) = handle_mcp_jsonrpc(&root, &call, &mut reg);
        let resp = resp.unwrap();
        assert!(resp["result"]["structuredContent"]["loc"].as_u64().unwrap() > 0);
        assert!(pulse.is_some());

        let (mime, yaml) = read_mcp_resource(&root, "ais://constitution").unwrap();
        assert_eq!(mime, "text/yaml");
        assert!(yaml.contains("HW-ALIGN-001"));
    }

    #[test]
    fn test_lens_blocks_sensitive_paths_traversal_and_symlinks() {
        let root = crate::structure::find_workspace_root(Path::new("."));
        let mut reg = AgentRegistry::default();

        for bad in [
            ".env",
            ".env.local",
            ".git/config",
            "keys/prod.pem",
            "../../etc/passwd",
            "/etc/passwd",
        ] {
            let err = execute_lens_tool(&root, "ais_lens_file", &json!({ "path": bad }), &mut reg)
                .unwrap_err();
            assert!(!err.is_empty(), "Expected error for {bad}");
        }

        #[cfg(unix)]
        {
            let tmp =
                std::env::temp_dir().join(format!("ais_lens_symlink_test_{}", std::process::id()));
            let _ = fs::remove_dir_all(&tmp);
            fs::create_dir_all(&tmp).unwrap();
            let link_path = tmp.join("escape.rs");
            std::os::unix::fs::symlink("/etc/hosts", &link_path).unwrap();
            let res = resolve_safe_workspace_file(&tmp, "escape.rs");
            assert!(res.is_err(), "Symlink outside root must be rejected");
            let _ = fs::remove_dir_all(&tmp);
        }
    }

    #[test]
    fn test_agent_registry_bounded_capacity_and_mcp_2025_annotations() {
        let mut reg = AgentRegistry::default();
        for i in 0..(MAX_AGENT_CLAIMS + 32) {
            reg.claim_scope(
                format!("agent-{i}"),
                "model".into(),
                "crates/ais-core/src/lib.rs".into(),
                "inspect".into(),
                120,
                1000 + i as u64,
            );
        }
        assert_eq!(reg.claims.len(), MAX_AGENT_CLAIMS);

        let root = crate::structure::find_workspace_root(Path::new("."));
        let init_req = json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} });
        let (init_resp, _) = handle_mcp_jsonrpc(&root, &init_req, &mut reg);
        assert_eq!(
            init_resp.unwrap()["result"]["protocolVersion"],
            "2025-03-26"
        );

        let manifest = mcp_tools_manifest();
        let tools = manifest["tools"].as_array().unwrap();
        assert!(tools
            .iter()
            .all(|t| t["annotations"]["readOnlyHint"].is_boolean()));
    }

    #[test]
    fn test_blast_radius_excludes_upward_contains_leakage() {
        use crate::workspace_graph::{
            TopologyCluster, TopologyEdge, TopologyNode, TopologyNodeKind,
        };

        let topo = WorkspaceTopologyGraph {
            version: "1".into(),
            total_clusters: 1,
            total_nodes: 3,
            total_edges: 2,
            clusters: vec![TopologyCluster {
                id: "c1".into(),
                name: "crate-a".into(),
                path: "crates/a".into(),
                archetype: "core".into(),
                instability: 0.1,
                ca_inbound: 1,
                ce_outbound: 0,
                x: 0.0,
                y: 0.0,
                radius: 50.0,
                color_group: "core".into(),
            }],
            nodes: vec![
                TopologyNode {
                    id: "crate:a".into(),
                    label: "crate-a".into(),
                    kind: TopologyNodeKind::Crate,
                    cluster_id: "c1".into(),
                    path: "crates/a".into(),
                    line: 1,
                    ccn: 1,
                    mi: 80.0,
                    loc: 10,
                    degree: 1,
                    x: 0.0,
                    y: 0.0,
                    radius: 10.0,
                },
                TopologyNode {
                    id: "file:crates/a/leaf.rs".into(),
                    label: "leaf.rs".into(),
                    kind: TopologyNodeKind::File,
                    cluster_id: "c1".into(),
                    path: "crates/a/leaf.rs".into(),
                    line: 1,
                    ccn: 1,
                    mi: 90.0,
                    loc: 5,
                    degree: 1,
                    x: 10.0,
                    y: 0.0,
                    radius: 5.0,
                },
                TopologyNode {
                    id: "file:crates/b/caller.rs".into(),
                    label: "caller.rs".into(),
                    kind: TopologyNodeKind::File,
                    cluster_id: "c2".into(),
                    path: "crates/b/caller.rs".into(),
                    line: 1,
                    ccn: 1,
                    mi: 90.0,
                    loc: 5,
                    degree: 1,
                    x: 20.0,
                    y: 0.0,
                    radius: 5.0,
                },
            ],
            edges: vec![
                TopologyEdge {
                    source: "crate:a".into(),
                    target: "file:crates/a/leaf.rs".into(),
                    kind: TopologyEdgeKind::Contains,
                    weight: 1.0,
                },
                TopologyEdge {
                    source: "file:crates/b/caller.rs".into(),
                    target: "crate:a".into(),
                    kind: TopologyEdgeKind::Imports,
                    weight: 1.0,
                },
            ],
        };

        let root = crate::structure::find_workspace_root(Path::new("."));
        let mut reg = AgentRegistry::default();
        let (leaf_res, _) = execute_lens_tool_with_topology(
            &root,
            "ais_blast_radius",
            &json!({ "target": "crates/a/leaf.rs", "max_depth": 4 }),
            &mut reg,
            Some(&topo),
        )
        .unwrap();
        assert_eq!(leaf_res["impacted_count"], 0);

        let (crate_res, _) = execute_lens_tool_with_topology(
            &root,
            "ais_blast_radius",
            &json!({ "target": "crate-a", "max_depth": 4 }),
            &mut reg,
            Some(&topo),
        )
        .unwrap();
        let impacted = crate_res["impacted"].as_array().unwrap();
        assert!(impacted
            .iter()
            .any(|v| v["id"] == "file:crates/b/caller.rs"));
    }

    #[test]
    fn test_mcp_2025_11_25_protocol_negotiation_output_schema_and_is_error() {
        let root = crate::structure::find_workspace_root(Path::new("."));
        let mut reg = AgentRegistry::default();

        for ver in ["2025-11-25", "2025-06-18", "2025-03-26"] {
            let init_req = json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": ver }
            });
            let (init_resp, _) = handle_mcp_jsonrpc(&root, &init_req, &mut reg);
            assert_eq!(init_resp.unwrap()["result"]["protocolVersion"], ver);
        }

        let manifest = mcp_tools_manifest();
        let tools = manifest["tools"].as_array().unwrap();
        assert!(tools.iter().all(|t| t["outputSchema"]["type"] == "object"));

        // Unknown tool -> JSON-RPC -32602 protocol error
        let unknown_req = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "nonexistent_tool", "arguments": {} }
        });
        let (unknown_resp, _) = handle_mcp_jsonrpc(&root, &unknown_req, &mut reg);
        assert_eq!(unknown_resp.unwrap()["error"]["code"], -32602);

        // Runtime tool execution failure (blocked .env) -> result.isError == true
        let blocked_req = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "ais_lens_file", "arguments": { "path": ".env" } }
        });
        let (blocked_resp, _) = handle_mcp_jsonrpc(&root, &blocked_req, &mut reg);
        let blocked = blocked_resp.unwrap();
        assert!(blocked.get("error").is_none());
        assert_eq!(blocked["result"]["isError"], true);
        assert!(blocked["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("Access denied"));
    }

    #[test]
    fn test_lens_workspace_path_override() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let alt_root = std::env::temp_dir().join(format!("ais_alt_ws_{nanos}"));
        let crate_dir = alt_root.join("crates/alt_ws_crate");
        let _ = std::fs::create_dir_all(crate_dir.join("src"));
        let _ = std::fs::write(
            alt_root.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/alt_ws_crate\"]\n",
        );
        let _ = std::fs::write(
            crate_dir.join("Cargo.toml"),
            "[package]\nname = \"alt_ws_crate\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        let _ = std::fs::write(
            crate_dir.join("src/lib.rs"),
            "pub fn alt_marker() -> u32 { 42 }\n",
        );
        let default_root = crate::structure::find_workspace_root(Path::new("."));
        let mut reg = AgentRegistry::default();
        let (res, _) = execute_lens_tool(
            &default_root,
            "ais_architecture_map",
            &json!({ "workspace_path": alt_root.to_string_lossy() }),
            &mut reg,
        )
        .unwrap();
        let _ = std::fs::remove_dir_all(&alt_root);
        let crates = res["crates"].as_array().unwrap();
        assert!(
            crates.iter().any(|c| c["crate_name"] == "alt_ws_crate"),
            "Expected workspace_path override to map alt_ws_crate: {res:?}"
        );
        let err = execute_lens_tool(
            &default_root,
            "ais_architecture_map",
            &json!({ "workspace_path": "/etc" }),
            &mut reg,
        )
        .unwrap_err();
        assert!(err.contains("valid repository root"));
    }
}
