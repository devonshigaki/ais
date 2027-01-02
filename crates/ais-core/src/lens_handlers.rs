use super::{
    is_sensitive_workspace_path, resolve_safe_workspace_file, AgentRegistry, PublicPulseEvent,
};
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
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Component, Path, PathBuf};
use walkdir::WalkDir;

fn fallback_file_metrics(
    abs: &Path,
    _content: &str,
    file_ccn: usize,
    file_loc: usize,
) -> (usize, f64, usize) {
    crate::metrics::analyze_file_metrics(abs).unwrap_or_else(|| {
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
        let raw_mi = compute_maintainability_index(file_ccn.max(1), file_loc.max(1));
        (file_ccn, raw_mi, file_loc)
    })
}

pub(super) fn handle_lens_file(
    root: &Path,
    args: &Value,
    agent_id: String,
    now: u64,
) -> Result<(Value, Option<PublicPulseEvent>), String> {
    let raw_path = args
        .get("path")
        .and_then(Value::as_str)
        .ok_or_else(|| "Missing required argument: path".to_string())?;
    let (rel, abs) = resolve_safe_workspace_file(root, raw_path)?;
    let content = fs::read_to_string(&abs).map_err(|e| format!("Unable to read {rel}: {e}"))?;
    let lang = SupportedLanguage::from_path(&abs);
    let decls = extract_named_declarations(&content, lang);
    let file_loc = content.lines().filter(|l| !l.trim().is_empty()).count();
    let file_ccn = compute_ccn(&content);
    let (ccn, mi, loc) = fallback_file_metrics(&abs, &content, file_ccn, file_loc);
    let active_pallets = crate::pallets::active_pallets(root);
    let mut structural_violations =
        collect_file_violations(root, &abs, &rel, &content, lang, &active_pallets);
    let _ = &mut structural_violations;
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
        tool: "ais_lens_file".to_string(),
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

fn collect_file_violations(
    root: &Path,
    abs: &Path,
    rel: &str,
    content: &str,
    lang: SupportedLanguage,
    active_pallets: &std::collections::BTreeSet<crate::pallets::PalletKind>,
) -> Vec<Value> {
    let skip_host_iso = active_pallets.contains(&crate::pallets::PalletKind::SovereignSrv)
        || rel.starts_with("crates/ais-")
        || rel.starts_with("xtask/")
        || rel.starts_with("crates/autoresearch-harness/");
    let is_test_or_bench = crate::provenance::is_test_or_mock_path(abs)
        || rel.contains("/benches/")
        || rel.starts_with("benches/")
        || rel.contains("/examples/")
        || rel.starts_with("examples/")
        || rel.starts_with("xtask/");
    let mut violations: Vec<Value> = if lang == SupportedLanguage::Rust {
        let mut list: Vec<Value> = if is_test_or_bench {
            Vec::new()
        } else {
            scan_tree_sitter_structural_violations(content)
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
        for qv in crate::ast_queries::scan_rust_declarative_queries(abs, content) {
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
    for bf in crate::boundary_rules::scan_file_boundaries(root, abs, content, active_pallets) {
        violations.push(json!({
            "rule": bf.rule_code,
            "line": bf.line,
            "message": bf.message,
            "why_rationale": rule_why_rationale(&bf.rule_code),
        }));
    }
    violations
}

fn rule_why_rationale(rule: &str) -> &'static str {
    if rule.starts_with("SRV-PRO-SSD") {
        "Prevents silent journal replay or unbacked wipe on returning personal SSD before dual SHA-256 verification."
    } else if rule.starts_with("SRV-CUDA") {
        "Prevents ld.so Vulkan shadowing via LD_LIBRARY_PATH and cgroup v2 OOM kills inside aiops.slice."
    } else if rule.starts_with("SRV-USB") || rule.starts_with("SRV-UPS") {
        "Keeps CyberPower 0764:* HID wildcard parity and non-world-writable USB permissions."
    } else if rule.starts_with("AI-CHASSIS-LOOPBACK") || rule.starts_with("AI-WATERFALL") {
        "Keeps inference local-first and PII roles strictly on chassis loopback."
    } else {
        "Enforces deterministic architectural, security, or hardware-envelope safety."
    }
}

fn load_matching_lessons(root: &Path, rel: &str) -> Vec<Value> {
    let p = root.join(".ais/lessons.jsonl");
    let Ok(raw) = fs::read_to_string(&p) else {
        return Vec::new();
    };
    let crate_prefix = rel.split('/').take(2).collect::<Vec<_>>().join("/");
    raw.lines()
        .rev()
        .filter_map(|l| serde_json::from_str::<Value>(l.trim()).ok())
        .filter(|v| {
            let target = v["file"].as_str().unwrap_or("");
            target == rel || (!crate_prefix.is_empty() && target.starts_with(&crate_prefix))
        })
        .take(5)
        .collect()
}

pub(super) fn handle_blast_radius(
    root: &Path,
    args: &Value,
    cached_topology: Option<&WorkspaceTopologyGraph>,
    agent_id: String,
    now: u64,
) -> Result<(Value, Option<PublicPulseEvent>), String> {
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
    let mut queue: VecDeque<(String, usize)> = causal_seeds.into_iter().map(|id| (id, 0)).collect();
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
        tool: "ais_blast_radius".to_string(),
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

pub(super) fn handle_architecture_map(
    root: &Path,
    args: &Value,
    cached_topology: Option<&WorkspaceTopologyGraph>,
    agent_id: String,
    now: u64,
) -> Result<(Value, Option<PublicPulseEvent>), String> {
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
        tool: "ais_architecture_map".to_string(),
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

pub(super) fn handle_ast_search(
    root: &Path,
    args: &Value,
    agent_id: String,
    now: u64,
) -> Result<(Value, Option<PublicPulseEvent>), String> {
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
                && !crate::pallets::is_manifest_excluded(root, e.path(), manifest_excludes.as_ref())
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
        collect_symbol_matches(&content, lang, &rel, &query, &mut matches);
    }
    matches.sort_by_key(|(r, _)| *r);
    let matches: Vec<Value> = matches.into_iter().take(limit).map(|(_, v)| v).collect();
    let pulse = PublicPulseEvent::ToolCall {
        agent_id,
        tool: "ais_ast_search".to_string(),
        target: Some(query.clone()),
        timestamp_ms: now,
    };
    Ok((
        json!({ "query": query, "count": matches.len(), "matches": matches }),
        Some(pulse),
    ))
}

fn collect_symbol_matches(
    content: &str,
    lang: SupportedLanguage,
    rel: &str,
    query: &str,
    matches: &mut Vec<(u8, Value)>,
) {
    for d in extract_named_declarations(content, lang) {
        if d.kind == NodeKind::Import {
            continue;
        }
        if let Some(ref sym_name) = d.name {
            let sym_low = sym_name.to_lowercase();
            if sym_low.contains(query) {
                let rank = if sym_low == query {
                    0u8
                } else if sym_low.starts_with(query) {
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

fn collect_preflight_raw_paths(root: &Path, args: &Value) -> (Vec<String>, bool) {
    let paths_val = args.get("paths");
    let all_files = args
        .get("all_files")
        .and_then(Value::as_bool)
        .unwrap_or(false);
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
    if all_files || paths_val.is_none() || paths_val.is_some_and(Value::is_null) {
        if !all_files {
            if let Ok(out) = crate::structure::clean_git_cmd()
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
        }
        if all_files || raw_paths.is_empty() {
            let max_files = if all_files { 500 } else { 120 };
            let inv = crate::structure::WorkspaceInventory::discover(root);
            let manifest_excludes = crate::pallets::compile_manifest_excludes(root);
            for abs_path in inv.collect_canonical_files(root) {
                if raw_paths.len() >= max_files {
                    break;
                }
                if crate::pallets::is_manifest_excluded(root, &abs_path, manifest_excludes.as_ref())
                {
                    continue;
                }
                if let Ok(rel) = abs_path.strip_prefix(root) {
                    let rel_s = rel.to_string_lossy().replace('\\', "/");
                    if !rel_s.is_empty()
                        && abs_path.is_file()
                        && !is_sensitive_workspace_path(&rel_s)
                        && !raw_paths.contains(&rel_s)
                    {
                        raw_paths.push(rel_s);
                    }
                }
            }
        }
    }
    (raw_paths, explicit_empty)
}

pub(super) fn handle_preflight_check(
    root: &Path,
    args: &Value,
    agent_id: String,
    now: u64,
) -> Result<(Value, Option<PublicPulseEvent>), String> {
    let (raw_paths, explicit_empty) = collect_preflight_raw_paths(root, args);
    let active_pallets = crate::pallets::active_pallets(root);
    let mut paths = Vec::new();
    let mut file_reports = Vec::new();
    let mut total_violations = 0usize;

    for raw_p in &raw_paths {
        let (rel, abs) = resolve_safe_workspace_file(root, raw_p)?;
        paths.push(rel.clone());
        if let Ok(content) = fs::read_to_string(&abs) {
            let lang = SupportedLanguage::from_path(&abs);
            let violations_json =
                collect_file_violations(root, &abs, &rel, &content, lang, &active_pallets);
            total_violations += violations_json.len();
            let file_loc = content.lines().filter(|l| !l.trim().is_empty()).count();
            let file_ccn = compute_ccn(&content);
            let (ccn, mi, loc) = fallback_file_metrics(&abs, &content, file_ccn, file_loc);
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

    let layout_violations = collect_layout_violations(
        root,
        &active_pallets,
        explicit_empty,
        &raw_paths,
        &paths,
        &mut total_violations,
    );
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
        tool: "ais_preflight_check".to_string(),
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

fn collect_layout_violations(
    root: &Path,
    active_pallets: &std::collections::BTreeSet<crate::pallets::PalletKind>,
    explicit_empty: bool,
    raw_paths: &[String],
    paths: &[String],
    total_violations: &mut usize,
) -> Vec<Value> {
    let mut layout_violations = Vec::new();
    let mut tmp_layout = Vec::new();
    crate::boundary_rules::check_workspace_layout_boundaries(root, active_pallets, &mut tmp_layout);
    for bf in tmp_layout {
        *total_violations += 1;
        layout_violations.push(json!({
            "rule": bf.rule_code,
            "file": sanitize_relative_path(root, &bf.file),
            "line": bf.line,
            "message": bf.message,
        }));
    }
    let check_entity = explicit_empty
        || raw_paths.is_empty()
        || paths.iter().any(|p| {
            p.starts_with("infra/")
                || p.ends_with("Cargo.toml")
                || p.ends_with("package.json")
                || p.ends_with("pyproject.toml")
                || p.ends_with("wrangler.toml")
        });
    if check_entity {
        for ef in crate::entity_isolation::scan_entity_isolation(root) {
            *total_violations += 1;
            layout_violations.push(json!({
                "rule": ef.rule_code,
                "file": sanitize_relative_path(root, &ef.file),
                "line": ef.line,
                "message": ef.message,
            }));
        }
    }
    layout_violations
}

pub(super) fn handle_claim_scope(
    root: &Path,
    args: &Value,
    registry: &mut AgentRegistry,
    agent_id: String,
    now: u64,
) -> Result<(Value, Option<PublicPulseEvent>), String> {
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

pub fn build_context_pack(
    root: &Path,
    raw_path: &str,
    symbol: Option<&str>,
    cached_topology: Option<&WorkspaceTopologyGraph>,
) -> Result<Value, String> {
    let (rel, abs) = resolve_safe_workspace_file(root, raw_path)?;
    let content = fs::read_to_string(&abs).map_err(|e| format!("Unable to read {rel}: {e}"))?;
    let lang = SupportedLanguage::from_path(&abs);
    let decls = extract_named_declarations(&content, lang);
    let lines: Vec<&str> = content.lines().collect();
    let active_pallets = crate::pallets::active_pallets(root);
    let violations = collect_file_violations(root, &abs, &rel, &content, lang, &active_pallets);

    let sym_filter = symbol.map(str::trim).filter(|s| !s.is_empty());
    let mut slices = Vec::new();
    for d in &decls {
        if d.kind == NodeKind::Import {
            continue;
        }
        let name = d.name.as_deref().unwrap_or("");
        if let Some(target_sym) = sym_filter {
            if name != target_sym && !name.contains(target_sym) {
                continue;
            }
        }
        let s = d.start_line.saturating_sub(1);
        let e = d.end_line.min(lines.len());
        let body = lines
            .get(s..e)
            .map(|sl| {
                sl.iter()
                    .take(120)
                    .enumerate()
                    .map(|(i, l)| format!("{}: {l}", d.start_line + i))
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .unwrap_or_default();
        slices.push(json!({
            "name": name,
            "kind": format!("{:?}", d.kind),
            "start_line": d.start_line,
            "end_line": d.end_line,
            "ccn": compute_ccn(&body),
            "snippet": body,
        }));
        if slices.len() >= 3 {
            break;
        }
    }

    let blast = if cached_topology.is_some() {
        handle_blast_radius(
            root,
            &json!({ "target": rel, "max_depth": 1 }),
            cached_topology,
            "context-pack".to_string(),
            0,
        )
        .map(|(v, _)| v)
        .unwrap_or_else(|_| json!({ "impacted_count": 0, "impacted": [] }))
    } else {
        json!({ "target": rel, "max_depth": 1, "impacted_count": 0, "impacted": [], "mode": "lightweight_no_daemon" })
    };

    let mut lean_guards: Vec<String> = fs::read_dir(root.join("docs/formal_methods"))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let p = e.path();
            (p.extension().and_then(|x| x.to_str()) == Some("lean"))
                .then(|| sanitize_relative_path(root, &p))
        })
        .collect();
    lean_guards.sort();

    let oracle_cmd = if root.join("Cargo.toml").is_file() {
        "cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace && ais scan --fast".to_string()
    } else {
        "ais scan --fast".to_string()
    };

    let consensus = crate::consensus::discover_repo_pattern_consensus_with_target(
        root,
        Some(&rel),
        Some(&content),
    );

    Ok(json!({
        "path": rel,
        "language": format!("{lang:?}"),
        "symbol_slices": slices,
        "blast_radius_1hop": blast,
        "structural_violations": violations,
        "repo_consensus_patterns": consensus.patterns,
        "lean_specs": lean_guards,
        "lessons": load_matching_lessons(root, &rel),
        "oracle_cmd": oracle_cmd,
    }))
}

pub(super) fn handle_context_pack(
    root: &Path,
    args: &Value,
    cached_topology: Option<&WorkspaceTopologyGraph>,
    agent_id: String,
    now: u64,
) -> Result<(Value, Option<PublicPulseEvent>), String> {
    let raw_path = args
        .get("path")
        .and_then(Value::as_str)
        .ok_or_else(|| "Missing required argument: path".to_string())?;
    let symbol = args.get("symbol").and_then(Value::as_str);
    let pack = build_context_pack(root, raw_path, symbol, cached_topology)?;
    let rel = pack["path"].as_str().unwrap_or(raw_path).to_string();
    let pulse = PublicPulseEvent::ToolCall {
        agent_id,
        tool: "ais_context_pack".to_string(),
        target: Some(rel),
        timestamp_ms: now,
    };
    Ok((pack, Some(pulse)))
}

pub(super) fn handle_doctor_status(
    root: &Path,
    agent_id: String,
    now: u64,
) -> Result<(Value, Option<PublicPulseEvent>), String> {
    type DoctorCacheEntry = (
        PathBuf,
        u64,
        std::time::Instant,
        crate::doctor::AisDoctorReport,
    );
    static DOCTOR_CACHE: std::sync::LazyLock<std::sync::Mutex<Option<DoctorCacheEntry>>> =
        std::sync::LazyLock::new(|| std::sync::Mutex::new(None));
    let fp = crate::cache::compute_engine_fingerprint(root);
    let cached = DOCTOR_CACHE.lock().ok().and_then(|g| {
        g.as_ref().and_then(|(p, cached_fp, ts, rep)| {
            if p == root && *cached_fp == fp && ts.elapsed() < std::time::Duration::from_secs(30) {
                Some(rep.clone())
            } else {
                None
            }
        })
    });
    let report = match cached {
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
    };
    let pulse = PublicPulseEvent::ToolCall {
        agent_id,
        tool: "ais_doctor_status".to_string(),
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

pub(super) fn handle_autoresearch(
    root: &Path,
    args: &Value,
    agent_id: String,
    now: u64,
) -> Result<(Value, Option<PublicPulseEvent>), String> {
    let budget_secs = args
        .get("budget_secs")
        .and_then(Value::as_u64)
        .unwrap_or(1)
        .clamp(1, 5);
    let seed = args.get("seed").and_then(Value::as_u64).unwrap_or(42);
    let rep = crate::autoresearch_scanner::run_scanner_autoresearch(root, budget_secs, seed, false);
    let pulse = PublicPulseEvent::ToolCall {
        agent_id,
        tool: "ais_autoresearch".to_string(),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collect_preflight_allows_env_example_and_filters_secret_env() {
        let dir = std::env::temp_dir().join(format!("ais_lens_env_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        assert!(fs::create_dir_all(&dir).is_ok());
        assert!(fs::write(dir.join(".env.example"), "FOO=bar\n").is_ok());
        assert!(fs::write(dir.join(".env"), "SECRET=1\n").is_ok());
        let (paths, _) = collect_preflight_raw_paths(&dir, &json!({ "all_files": true }));
        let _ = fs::remove_dir_all(&dir);
        assert!(paths.iter().any(|p| p == ".env.example"));
        assert!(!paths.iter().any(|p| p == ".env"));
    }
}
