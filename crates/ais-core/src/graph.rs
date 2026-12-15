//! Inter-Procedural Semantic Callgraph & AST Taint-Flow Engine (Native Rust)
//!
//! Maps function calls across architectural layers and traces untrusted data
//! from ingress sources (HTTP Path, Query, Json, Form) to sensitive sinks
//! (Database Execute, Subprocess Command, Log Output, File Storage).

use crate::findings::{Confidence, Finding, Severity};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

static PATH_PARAM_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    match regex::Regex::new(r#"(?:Axum)?Path\s*\(\s*\(?([a-zA-Z0-9_,\s]+)\)?\s*\)"#) {
        Ok(r) => r,
        Err(e) => panic!("invalid regex: {e}"),
    }
});

static QUERY_PARAM_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    match regex::Regex::new(r#"(?:Axum)?Query\s*\(\s*\(?([a-zA-Z0-9_,\s]+)\)?\s*\)"#) {
        Ok(r) => r,
        Err(e) => panic!("invalid regex: {e}"),
    }
});

static JSON_PARAM_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    match regex::Regex::new(r#"(?:Axum)?Json\s*\(\s*\(?([a-zA-Z0-9_,\s]+)\)?\s*\)"#) {
        Ok(r) => r,
        Err(e) => panic!("invalid regex: {e}"),
    }
});

static FORM_PARAM_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    match regex::Regex::new(r#"(?:Axum)?Form\s*\(\s*\(?([a-zA-Z0-9_,\s]+)\)?\s*\)"#) {
        Ok(r) => r,
        Err(e) => panic!("invalid regex: {e}"),
    }
});

static CALL_RE: LazyLock<regex::Regex> =
    LazyLock::new(|| match regex::Regex::new(r#"([a-zA-Z0-9_]+)\s*\("#) {
        Ok(r) => r,
        Err(e) => panic!("invalid regex: {e}"),
    });

static SQL_FORMAT_SINK: LazyLock<regex::Regex> = LazyLock::new(|| {
    match regex::Regex::new(
        r#"(?:query|execute)\s*\(\s*&?format!\s*\(\s*"(?:SELECT|INSERT|UPDATE|DELETE)[^"]*\{([a-zA-Z0-9_:?]*)\}"#,
    ) {
        Ok(r) => r,
        Err(e) => panic!("invalid regex: {e}"),
    }
});

static LOCAL_SQL_FORMAT_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    match regex::Regex::new(
        r#"let\s+(?:mut\s+)?([a-zA-Z0-9_]+)\s*=\s*format!\s*\(\s*"(?:SELECT|INSERT|UPDATE|DELETE)[^"]*\{[a-zA-Z0-9_:?]*\}"#,
    ) {
        Ok(r) => r,
        Err(e) => panic!("invalid regex: {e}"),
    }
});

static SQL_CALL_VAR_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    match regex::Regex::new(
        r#"\.(?:query|execute|query_one|query_opt)\s*\(\s*&?\s*([a-zA-Z0-9_]+)\b"#,
    ) {
        Ok(r) => r,
        Err(e) => panic!("invalid regex: {e}"),
    }
});

static CMD_SINK: LazyLock<regex::Regex> = LazyLock::new(|| {
    match regex::Regex::new(
        r#"Command::new\s*\(\s*([a-zA-Z0-9_]+)\s*\)|Command::new\s*\([^)]+\)[^;]*?\.arg\s*\(\s*&?\s*([a-zA-Z0-9_]+)\s*\)"#,
    ) {
        Ok(r) => r,
        Err(e) => panic!("invalid regex: {e}"),
    }
});

static HTML_SCRIPT_FORMAT_SINK: LazyLock<regex::Regex> =
    LazyLock::new(|| {
        match regex::Regex::new(r#"Html\s*\(\s*format!\s*\(.*<script[^>]*>.*\{([a-zA-Z0-9_]+)\}"#) {
            Ok(r) => r,
            Err(e) => panic!("invalid regex: {e}"),
        }
    });

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TaintSourceKind {
    HttpPath,
    HttpQuery,
    HttpJsonBody,
    HttpForm,
    ClientWebStorage,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TaintSinkKind {
    DatabaseQuery,
    CommandExecution,
    PlaintextLog,
    UnsanitizedTemplateRender,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaintFlow {
    pub source_kind: TaintSourceKind,
    pub source_file: PathBuf,
    pub source_line: usize,
    pub sink_kind: TaintSinkKind,
    pub sink_file: PathBuf,
    pub sink_line: usize,
    pub variable_name: String,
    pub call_depth: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CallGraphNode {
    pub name: String,
    pub file: PathBuf,
    pub line: usize,
    pub callers: HashSet<String>,
    pub callees: HashSet<String>,
    pub is_ingress: bool,
    pub ingress_sources: Vec<(TaintSourceKind, String, usize)>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct InterProceduralGraph {
    pub nodes: HashMap<String, CallGraphNode>,
    pub total_functions_indexed: usize,
    pub detected_taint_flows: Vec<TaintFlow>,
}

impl InterProceduralGraph {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_function(&mut self, name: &str, file: PathBuf, line: usize) {
        if let Some(node) = self.nodes.get_mut(name) {
            node.file = file.clone();
            node.line = line;
        } else {
            self.total_functions_indexed += 1;
            self.nodes.insert(
                name.to_string(),
                CallGraphNode {
                    name: name.to_string(),
                    file: file.clone(),
                    line,
                    callers: HashSet::new(),
                    callees: HashSet::new(),
                    is_ingress: false,
                    ingress_sources: Vec::new(),
                },
            );
        }

        // Also index qualified name for disambiguation without double-counting functions
        let qualified = format!("{}:{}", file.display(), name);
        self.nodes
            .entry(qualified)
            .or_insert_with(|| CallGraphNode {
                name: name.to_string(),
                file,
                line,
                callers: HashSet::new(),
                callees: HashSet::new(),
                is_ingress: false,
                ingress_sources: Vec::new(),
            });
    }

    pub fn add_edge(&mut self, caller: &str, callee: &str) {
        let caller_node = self.nodes.entry(caller.to_string()).or_insert_with(|| {
            self.total_functions_indexed += 1;
            CallGraphNode {
                name: caller.to_string(),
                file: PathBuf::new(),
                line: 0,
                callers: HashSet::new(),
                callees: HashSet::new(),
                is_ingress: false,
                ingress_sources: Vec::new(),
            }
        });
        caller_node.callees.insert(callee.to_string());

        let callee_node = self.nodes.entry(callee.to_string()).or_insert_with(|| {
            self.total_functions_indexed += 1;
            CallGraphNode {
                name: callee.to_string(),
                file: PathBuf::new(),
                line: 0,
                callers: HashSet::new(),
                callees: HashSet::new(),
                is_ingress: false,
                ingress_sources: Vec::new(),
            }
        });
        callee_node.callers.insert(caller.to_string());
    }
}

fn parse_ingress_params(params: &str, line_no: usize) -> Vec<(TaintSourceKind, String, usize)> {
    let mut sources = Vec::new();
    let patterns: [(&LazyLock<regex::Regex>, TaintSourceKind); 4] = [
        (&PATH_PARAM_RE, TaintSourceKind::HttpPath),
        (&QUERY_PARAM_RE, TaintSourceKind::HttpQuery),
        (&JSON_PARAM_RE, TaintSourceKind::HttpJsonBody),
        (&FORM_PARAM_RE, TaintSourceKind::HttpForm),
    ];
    for (re, kind) in patterns {
        for m in re.captures_iter(params) {
            if let Some(cap1) = m.get(1) {
                for ident in cap1.as_str().split(',') {
                    let clean = ident.trim();
                    if !clean.is_empty() && clean.chars().all(|c| c.is_alphanumeric() || c == '_') {
                        sources.push((kind.clone(), clean.to_string(), line_no));
                    }
                }
            }
        }
    }
    sources
}

fn extract_fn_and_params(header: &str) -> Option<(String, String)> {
    let fn_idx = header.find("fn ")?;
    let rest = header[fn_idx + 3..].trim_start();
    let paren_idx = rest.find('(')?;
    let mut name = rest[..paren_idx].trim();
    if let Some(angle_idx) = name.find('<') {
        name = name[..angle_idx].trim();
    }
    if name.is_empty() || !name.chars().all(|c| c.is_alphanumeric() || c == '_') {
        return None;
    }
    let after_paren = &rest[paren_idx..];
    let mut depth = 0;
    let mut end_idx = None;
    for (i, ch) in after_paren.char_indices() {
        if ch == '(' {
            depth += 1;
        } else if ch == ')' {
            depth -= 1;
            if depth == 0 {
                end_idx = Some(i);
                break;
            }
        }
    }
    let end = end_idx?;
    let params = &after_paren[1..end];
    Some((name.to_string(), params.to_string()))
}

#[derive(Debug, Clone)]
struct RecordedSink {
    caller: String,
    sink_kind: TaintSinkKind,
    file: PathBuf,
    line: usize,
    variable_name: String,
}

struct CallgraphCollector {
    graph: InterProceduralGraph,
    recorded_sinks: Vec<RecordedSink>,
    qualified_by_name: HashMap<String, Vec<String>>,
    raw_calls: Vec<(String, PathBuf, String)>,
}

fn is_ignored_dir_entry(entry: &walkdir::DirEntry) -> bool {
    entry.file_type().is_dir()
        && crate::structure::is_ignored_directory_name(&entry.file_name().to_string_lossy())
}

fn collect_workspace_rust_files(root: &Path) -> Vec<PathBuf> {
    let manifest_excludes = crate::pallets::compile_manifest_excludes(root);
    let inv = crate::structure::WorkspaceInventory::discover(root);
    let scan_dirs = if !inv.source_roots.is_empty() {
        inv.source_roots
    } else {
        vec![root.to_path_buf()]
    };

    let mut files = Vec::new();
    for dir in &scan_dirs {
        if !dir.exists() {
            continue;
        }
        for entry in walkdir::WalkDir::new(dir)
            .into_iter()
            .filter_entry(|e| !is_ignored_dir_entry(e))
            .flatten()
        {
            let is_rs = entry.file_type().is_file()
                && entry.path().extension().and_then(|s| s.to_str()) == Some("rs");
            if is_rs
                && !crate::pallets::is_manifest_excluded(
                    root,
                    entry.path(),
                    manifest_excludes.as_ref(),
                )
            {
                files.push(entry.into_path());
            }
        }
    }
    files
}

fn build_fn_header_line(lines: &[&str], idx: usize) -> String {
    let line = lines[idx];
    let mut header_line = line.to_string();
    if line.contains("fn ") && !line.contains(')') {
        for next_line in &lines[(idx + 1)..(idx + 8).min(lines.len())] {
            header_line.push(' ');
            header_line.push_str(next_line.trim());
            if next_line.contains(')') {
                break;
            }
        }
    }
    header_line
}

fn register_function_node(
    graph: &mut InterProceduralGraph,
    qualified_by_name: &mut HashMap<String, Vec<String>>,
    rel_path: &Path,
    line_no: usize,
    fn_name: &str,
    params: &str,
) -> (String, String) {
    graph.add_function(fn_name, rel_path.to_path_buf(), line_no);
    let fn_key = format!("{}:{}", rel_path.display(), fn_name);
    qualified_by_name
        .entry(fn_name.to_string())
        .or_default()
        .push(fn_key.clone());
    let sources = parse_ingress_params(params, line_no);
    if !sources.is_empty() {
        if let Some(node) = graph.nodes.get_mut(&fn_key) {
            node.is_ingress = true;
            node.ingress_sources.extend(sources);
        }
    }
    (fn_key, fn_name.to_string())
}

fn collect_line_calls(
    line: &str,
    caller_key: &str,
    caller_name: &str,
    rel_path: &Path,
    raw_calls: &mut Vec<(String, PathBuf, String)>,
) {
    for cap in CALL_RE.captures_iter(line) {
        if let Some(callee_match) = cap.get(1) {
            let callee = callee_match.as_str();
            if callee != caller_name && !callee.starts_with("test_") {
                raw_calls.push((
                    caller_key.to_string(),
                    rel_path.to_path_buf(),
                    callee.to_string(),
                ));
            }
        }
    }
}

fn build_format_check_line(lines: &[&str], idx: usize) -> String {
    let line = lines[idx];
    let mut check_line = line.to_string();
    if line.contains("format!") {
        for next_line in &lines[(idx + 1)..(idx + 4).min(lines.len())] {
            check_line.push(' ');
            check_line.push_str(next_line.trim());
        }
    }
    check_line
}

fn record_sql_sinks(
    line: &str,
    check_line: &str,
    caller_key: &str,
    rel_path: &Path,
    line_no: usize,
    tainted_sql_vars: &mut HashSet<String>,
    recorded_sinks: &mut Vec<RecordedSink>,
) {
    if let Some(cap) = LOCAL_SQL_FORMAT_RE.captures(check_line) {
        if let Some(var_m) = cap.get(1) {
            tainted_sql_vars.insert(var_m.as_str().to_string());
        }
    }

    if let Some(cap) = SQL_FORMAT_SINK.captures(check_line) {
        let var_name = cap
            .get(1)
            .map(|m| {
                m.as_str()
                    .split(':')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_string()
            })
            .unwrap_or_default();
        recorded_sinks.push(RecordedSink {
            caller: caller_key.to_string(),
            sink_kind: TaintSinkKind::DatabaseQuery,
            file: rel_path.to_path_buf(),
            line: line_no,
            variable_name: var_name,
        });
    } else if let Some(cap) = SQL_CALL_VAR_RE.captures(line) {
        if let Some(arg_m) = cap.get(1) {
            let arg_name = arg_m.as_str();
            if tainted_sql_vars.contains(arg_name) {
                recorded_sinks.push(RecordedSink {
                    caller: caller_key.to_string(),
                    sink_kind: TaintSinkKind::DatabaseQuery,
                    file: rel_path.to_path_buf(),
                    line: line_no,
                    variable_name: arg_name.to_string(),
                });
            }
        }
    }
}

fn record_cmd_and_html_sinks(
    check_line: &str,
    caller_key: &str,
    rel_path: &Path,
    line_no: usize,
    recorded_sinks: &mut Vec<RecordedSink>,
) {
    for cap in CMD_SINK.captures_iter(check_line) {
        if let Some(var_match) = cap.get(1).or_else(|| cap.get(2)) {
            recorded_sinks.push(RecordedSink {
                caller: caller_key.to_string(),
                sink_kind: TaintSinkKind::CommandExecution,
                file: rel_path.to_path_buf(),
                line: line_no,
                variable_name: var_match.as_str().to_string(),
            });
        }
    }

    if let Some(cap) = HTML_SCRIPT_FORMAT_SINK.captures(check_line) {
        let var_name = cap
            .get(1)
            .map(|m| m.as_str().to_string())
            .unwrap_or_default();
        recorded_sinks.push(RecordedSink {
            caller: caller_key.to_string(),
            sink_kind: TaintSinkKind::UnsanitizedTemplateRender,
            file: rel_path.to_path_buf(),
            line: line_no,
            variable_name: var_name,
        });
    }
}

fn analyze_rust_file(collector: &mut CallgraphCollector, root: &Path, path: &Path) {
    let Ok(content) = std::fs::read_to_string(path) else {
        return;
    };
    let eval_content = crate::ast::strip_cfg_test_blocks(&content);
    let rel_path = path.strip_prefix(root).unwrap_or(path).to_path_buf();
    let mut current_fn: Option<(String, String)> = None;
    let mut tainted_sql_vars: HashSet<String> = HashSet::new();

    let lines: Vec<&str> = eval_content.lines().collect();
    for (idx, line) in lines.iter().enumerate() {
        let line_no = idx + 1;
        let header_line = build_fn_header_line(&lines, idx);

        if let Some((fn_name, params)) = extract_fn_and_params(&header_line) {
            let fn_info = register_function_node(
                &mut collector.graph,
                &mut collector.qualified_by_name,
                &rel_path,
                line_no,
                &fn_name,
                &params,
            );
            tainted_sql_vars.clear();
            current_fn = Some(fn_info);
            continue;
        }

        if let Some((caller_key, caller_name)) = &current_fn {
            collect_line_calls(
                line,
                caller_key,
                caller_name,
                &rel_path,
                &mut collector.raw_calls,
            );
            let check_line = build_format_check_line(&lines, idx);
            record_sql_sinks(
                line,
                &check_line,
                caller_key,
                &rel_path,
                line_no,
                &mut tainted_sql_vars,
                &mut collector.recorded_sinks,
            );
            record_cmd_and_html_sinks(
                &check_line,
                caller_key,
                &rel_path,
                line_no,
                &mut collector.recorded_sinks,
            );
        }
    }
}

fn resolve_call_edges(
    graph: &mut InterProceduralGraph,
    qualified_by_name: &HashMap<String, Vec<String>>,
    raw_calls: Vec<(String, PathBuf, String)>,
) {
    // Pass 1.5: Resolve file-qualified call edges (prefer same-file callee, else unambiguous cross-file symbol)
    for (caller_key, caller_file, callee_bare) in raw_calls {
        let same_file_key = format!("{}:{}", caller_file.display(), callee_bare);
        if graph.nodes.contains_key(&same_file_key) {
            graph.add_edge(&caller_key, &same_file_key);
        } else if let Some(candidates) = qualified_by_name.get(&callee_bare) {
            if candidates.len() == 1 {
                graph.add_edge(&caller_key, &candidates[0]);
            }
        }
    }
}

fn build_taint_flow_if_ingress(
    curr_node: &CallGraphNode,
    sink: &RecordedSink,
    depth: usize,
) -> Option<TaintFlow> {
    if !curr_node.is_ingress {
        return None;
    }
    let (src, var, sline) = curr_node.ingress_sources.first()?;
    let final_var = if !sink.variable_name.is_empty() {
        sink.variable_name.clone()
    } else {
        var.clone()
    };
    Some(TaintFlow {
        source_kind: src.clone(),
        source_file: curr_node.file.clone(),
        source_line: *sline,
        sink_kind: sink.sink_kind.clone(),
        sink_file: sink.file.clone(),
        sink_line: sink.line,
        variable_name: final_var,
        call_depth: depth,
    })
}

fn trace_sink_reachability(graph: &mut InterProceduralGraph, sink: RecordedSink) {
    let mut visited = HashSet::new();
    let mut queue = std::collections::VecDeque::new();
    queue.push_back((sink.caller.clone(), 0usize));
    visited.insert(sink.caller.clone());

    while let Some((curr, depth)) = queue.pop_front() {
        let Some(curr_node) = graph.nodes.get(&curr) else {
            continue;
        };
        if let Some(flow) = build_taint_flow_if_ingress(curr_node, &sink, depth) {
            graph.detected_taint_flows.push(flow);
            break;
        }
        if depth < 3 {
            for parent in &curr_node.callers {
                if visited.insert(parent.clone()) {
                    queue.push_back((parent.clone(), depth + 1));
                }
            }
        }
    }
}

pub fn analyze_workspace_callgraph(root: &Path) -> InterProceduralGraph {
    let mut collector = CallgraphCollector {
        graph: InterProceduralGraph::new(),
        recorded_sinks: Vec::new(),
        qualified_by_name: HashMap::new(),
        raw_calls: Vec::new(),
    };

    for path in collect_workspace_rust_files(root) {
        analyze_rust_file(&mut collector, root, &path);
    }

    resolve_call_edges(
        &mut collector.graph,
        &collector.qualified_by_name,
        collector.raw_calls,
    );

    // Pass 2: Trace reachability from ingress handlers to sinks over file-qualified nodes
    for sink in collector.recorded_sinks {
        trace_sink_reachability(&mut collector.graph, sink);
    }

    collector.graph
}

pub fn scan_taint_violations(root: &Path) -> (InterProceduralGraph, Vec<Finding>) {
    let graph = analyze_workspace_callgraph(root);
    let mut findings = Vec::new();

    for flow in &graph.detected_taint_flows {
        let (code, msg) = match flow.sink_kind {
            TaintSinkKind::DatabaseQuery => (
                "TAINT-001",
                format!(
                    "Unsafe SQL format string interpolation with untrusted input parameter '{}' originating from {:?} at {}:{}",
                    flow.variable_name, flow.source_kind, flow.source_file.display(), flow.source_line
                ),
            ),
            TaintSinkKind::CommandExecution => (
                "TAINT-002",
                format!(
                    "Subprocess Command execution instantiated with untrusted input parameter '{}' originating from {:?} at {}:{}",
                    flow.variable_name, flow.source_kind, flow.source_file.display(), flow.source_line
                ),
            ),
            TaintSinkKind::UnsanitizedTemplateRender => (
                "TAINT-003",
                format!(
                    "Unsanitized inline script/HTML format string interpolation with untrusted input parameter '{}' originating from {:?} at {}:{}",
                    flow.variable_name, flow.source_kind, flow.source_file.display(), flow.source_line
                ),
            ),
            _ => ("TAINT-004", format!("Unsanitized taint flow: variable '{}'", flow.variable_name)),
        };

        findings.push(Finding {
            rule_code: code.to_string(),
            severity: Severity::Critical,
            message: msg,
            file: flow.sink_file.clone(),
            line: flow.sink_line,
            confidence: Confidence(0.95),
            suppressed: None,
            hint: Some("Use parameterized queries (? or $1) or whitelist allowed commands instead of dynamic formatting.".to_string()),
        });
    }

    (graph, findings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_fn_and_params_multi_extractor() {
        let sig = "pub async fn handle_route(State(state): State<Arc<AppState>>, Path(user_id): Path<String>, Json(body): Json<CreateReq>) -> Response";
        let (name, params) = extract_fn_and_params(sig).unwrap();
        assert_eq!(name, "handle_route");
        assert!(params.contains("Path(user_id)"));
        assert!(params.contains("Json(body)"));
        let sources = parse_ingress_params(&params, 1);
        assert_eq!(sources.len(), 2);
        assert_eq!(sources[0].0, TaintSourceKind::HttpPath);
        assert_eq!(sources[0].1, "user_id");
        assert_eq!(sources[1].0, TaintSourceKind::HttpJsonBody);
        assert_eq!(sources[1].1, "body");
    }

    #[test]
    fn test_callgraph_construction() {
        let mut graph = InterProceduralGraph::new();
        graph.add_function("handle_login", PathBuf::from("routes/auth.rs"), 10);
        graph.add_function("verify_password", PathBuf::from("services/auth.rs"), 45);
        graph.add_edge("handle_login", "verify_password");

        assert_eq!(graph.total_functions_indexed, 2);
        assert!(graph
            .nodes
            .get("handle_login")
            .unwrap()
            .callees
            .contains("verify_password"));
        assert!(graph
            .nodes
            .get("verify_password")
            .unwrap()
            .callers
            .contains("handle_login"));
    }

    #[test]
    fn test_forward_reference_callgraph_edge_preservation() {
        let mut graph = InterProceduralGraph::new();
        // Forward reference: handle_checkout calls process_payment before process_payment is declared
        graph.add_edge("handle_checkout", "process_payment");
        graph.add_function("process_payment", PathBuf::from("services/pay.rs"), 50);
        graph.add_function("handle_checkout", PathBuf::from("routes/checkout.rs"), 20);

        assert_eq!(graph.total_functions_indexed, 2);
        let caller_node = graph.nodes.get("handle_checkout").unwrap();
        let callee_node = graph.nodes.get("process_payment").unwrap();
        assert!(caller_node.callees.contains("process_payment"));
        assert!(callee_node.callers.contains("handle_checkout"));
        assert_eq!(callee_node.file, PathBuf::from("services/pay.rs"));
        assert_eq!(callee_node.line, 50);
    }

    #[test]
    fn test_taint_flow_serialization() {
        let flow = TaintFlow {
            source_kind: TaintSourceKind::HttpQuery,
            source_file: PathBuf::from("routes/search.rs"),
            source_line: 14,
            sink_kind: TaintSinkKind::DatabaseQuery,
            sink_file: PathBuf::from("routes/search.rs"),
            sink_line: 22,
            variable_name: "query_param".to_string(),
            call_depth: 0,
        };

        let json = serde_json::to_string(&flow).unwrap();
        assert!(json.contains("HttpQuery"));
        assert!(json.contains("DatabaseQuery"));
        assert!(json.contains("query_param"));
    }

    #[test]
    fn test_qualified_taint_disambiguation_and_two_step_sql_sink() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp = std::env::temp_dir().join(format!("ais_taint_qual_{nanos}"));
        let src = tmp.join("src");
        let _ = std::fs::create_dir_all(&src);
        let _ = std::fs::write(
            tmp.join("Cargo.toml"),
            "[package]\nname = \"taint_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        let _ = std::fs::write(
            src.join("a.rs"),
            "pub fn handler() {\n    run_sql();\n}\npub fn run_sql() {\n    let q = format!(\"SELECT * FROM t WHERE id = {}\", 1);\n    db.query(&q);\n}\n",
        );
        let _ = std::fs::write(
            src.join("b.rs"),
            "pub async fn handler(Path(user_id): Path<String>) {\n    exec_bad(&user_id);\n}\npub fn exec_bad(uid: &str) {\n    let sql = format!(\"SELECT * FROM users WHERE id = '{}'\", uid);\n    conn.query(&sql);\n}\n",
        );
        let (_graph, findings) = scan_taint_violations(&tmp);
        let _ = std::fs::remove_dir_all(&tmp);
        assert!(
            findings.iter().any(|f| {
                f.rule_code == "TAINT-001"
                    && f.file.to_string_lossy().ends_with("src/b.rs")
                    && f.message.contains("sql")
            }),
            "Expected TAINT-001 on src/b.rs two-step SQL sink: {findings:?}"
        );
        assert!(
            !findings
                .iter()
                .any(|f| f.file.to_string_lossy().ends_with("src/a.rs")),
            "Must NOT misattribute b.rs ingress taint to a.rs::handler: {findings:?}"
        );
    }

    #[test]
    fn test_taint_detects_axum_alias_tuple_and_command_arg_sink() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp = std::env::temp_dir().join(format!("ais_taint_r24_{nanos}"));
        let src = tmp.join("src");
        let _ = std::fs::create_dir_all(&src);
        let _ = std::fs::write(
            tmp.join("Cargo.toml"),
            "[package]\nname = \"taint_r24\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        let _ = std::fs::write(
            src.join("cmd.rs"),
            "pub async fn run_tool(AxumPath((tenant, user_arg)): AxumPath<(String, String)>) {\n    let _ = std::process::Command::new(\"sh\").arg(\"-c\").arg(user_arg);\n}\n",
        );
        let (_graph, findings) = scan_taint_violations(&tmp);
        let _ = std::fs::remove_dir_all(&tmp);
        assert!(
            findings
                .iter()
                .any(|f| f.rule_code == "TAINT-002" && f.message.contains("user_arg")),
            "Expected TAINT-002 on AxumPath tuple -> Command::arg(user_arg): {findings:?}"
        );
    }
}
