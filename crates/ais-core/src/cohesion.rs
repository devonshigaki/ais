//! LCOM4 (Lack of Cohesion of Methods) Architectural Engine
//!
//! Evaluates structural modularity and Single Responsibility Principle (SRP)
//! by calculating connected components in method-field access graphs.
//!
//! LCOM4 Definition:
//! - Vertices: Methods in an `impl Struct` block.
//! - Edges: Connect methods that access a common `self.<field>` or call each other.
//! - Score: Number of connected components (1 = Ideal Cohesion; >= 2 = Split-Brain / High Debt).

use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

static STRUCT_RE: LazyLock<Regex> = LazyLock::new(|| {
    match Regex::new(
        r"(?m)^\s*(?:pub(?:\([^\)]+\))?\s+)?struct\s+([A-Za-z0-9_]+)\s*(?:<[^>]+>)?(?:\s+where\s+[^{]+)?\s*\{([^}]*)\}",
    ) {
        Ok(r) => r,
        Err(e) => panic!("invalid regex: {e}"),
    }
});

static FIELD_RE: LazyLock<Regex> =
    LazyLock::new(
        || match Regex::new(r"(?m)^\s*(?:pub(?:\([^\)]+\))?\s+)?([A-Za-z0-9_]+)\s*:") {
            Ok(r) => r,
            Err(e) => panic!("invalid regex: {e}"),
        },
    );

static IMPL_RE: LazyLock<Regex> = LazyLock::new(|| {
    match Regex::new(
        r"(?m)^\s*impl(?:<[^>]+>)?\s+(?:[A-Za-z0-9_:]+(?:<[^>]+>)?\s+for\s+)?([A-Za-z0-9_]+)\s*(?:<[^>]+>)?(?:\s+where\s+[^{]+)?\s*\{",
    ) {
        Ok(r) => r,
        Err(e) => panic!("invalid regex: {e}"),
    }
});

static FN_RE: LazyLock<Regex> = LazyLock::new(|| {
    match Regex::new(
        r"(?m)^\s*(?:pub(?:\([^\)]+\))?\s+)?(?:(?:async|const)\s+)?fn\s+([A-Za-z0-9_]+)\s*(?:<[^>]+>)?\s*\(([^)]*)\)",
    ) {
        Ok(r) => r,
        Err(e) => panic!("invalid regex: {e}"),
    }
});

static CLASS_DECL_RE: LazyLock<Regex> = LazyLock::new(|| {
    match Regex::new(
        r"(?m)^\s*(?:(?:export\s+(?:default\s+)?|public\s+|private\s+|internal\s+|open\s+|final\s+|abstract\s+)*)(?:class|struct|contract)\s+([A-Za-z0-9_]+)",
    ) {
        Ok(r) => r,
        Err(e) => panic!("invalid regex: {e}"),
    }
});

static POLY_FIELD_RE: LazyLock<Regex> = LazyLock::new(|| {
    match Regex::new(
        r"(?m)^\s*(?:(?:public|private|protected|readonly|internal|fileprivate)\s+)*(?:var|let|val)?\s*([a-zA-Z0-9_]+)\s*(?::|;|\s*=)",
    ) {
        Ok(r) => r,
        Err(e) => panic!("invalid regex: {e}"),
    }
});

static POLY_METHOD_RE: LazyLock<Regex> = LazyLock::new(|| {
    match Regex::new(
        r"(?m)^\s*(?:(?:public|private|protected|internal|fileprivate|async|static|mutating|override|open|suspend)\s+)*(?:func|fun|function)?\s*([a-zA-Z0-9_]+)\s*(?:<[^>]+>)?\s*\([^)]*\)\s*(?::\s*[^{;]+)?\s*\{",
    ) {
        Ok(r) => r,
        Err(e) => panic!("invalid regex: {e}"),
    }
});

/// Evaluated cohesion metric for a struct
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StructCohesion {
    /// Name of struct
    pub struct_name: String,
    /// File containing the struct
    pub file_path: PathBuf,
    /// Number of methods evaluated
    pub method_count: usize,
    /// Number of fields evaluated
    pub field_count: usize,
    /// Lack of Cohesion of Methods (LCOM4 score)
    pub lcom4: usize,
    /// Whether struct violates cohesion thresholds (LCOM4 >= 2 with >= 4 methods)
    pub is_cohesion_violation: bool,
}

/// Workspace-wide LCOM4 architectural report
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WorkspaceCohesionReport {
    /// Total structs evaluated
    pub total_structs_evaluated: usize,
    /// Average LCOM4 score across all structs
    pub avg_lcom4: f64,
    /// Maximum observed LCOM4 score
    pub max_lcom4: usize,
    /// Number of structs with LCOM4 >= 2 and >= 4 methods
    pub cohesion_violations_count: usize,
    /// Top split-brain structs ranked by LCOM4 descending
    pub top_cohesion_debt: Vec<StructCohesion>,
}

/// Disjoint Set Union (Union-Find) for connected components
struct UnionFind {
    parent: Vec<usize>,
}

impl UnionFind {
    fn new(size: usize) -> Self {
        Self {
            parent: (0..size).collect(),
        }
    }

    fn find(&mut self, i: usize) -> usize {
        if self.parent[i] == i {
            i
        } else {
            let p = self.parent[i];
            self.parent[i] = self.find(p);
            self.parent[i]
        }
    }

    fn union(&mut self, i: usize, j: usize) {
        let root_i = self.find(i);
        let root_j = self.find(j);
        if root_i != root_j {
            self.parent[root_i] = root_j;
        }
    }
}
/// Compute LCOM4 for a struct given its fields and method bodies
pub fn compute_lcom4(fields: &[String], methods: &[(String, String)]) -> usize {
    compute_lcom4_for_struct("", fields, methods)
}

fn is_di_facade_fields(fields: &[String]) -> bool {
    const SUFFIXES: &[&str] = &[
        "_repo",
        "_client",
        "_adapter",
        "_store",
        "_service",
        "_resolver",
        "_executor",
        "_factory",
        "_builder",
        "_config",
        "_cache",
        "_db",
        "_pool",
    ];
    fields
        .iter()
        .all(|f| f == "adapters" || f == "executor" || SUFFIXES.iter().any(|suf| f.ends_with(suf)))
}

fn compute_direct_field_accesses(
    fields: &[String],
    methods: &[(String, String)],
) -> HashMap<String, HashSet<String>> {
    // AIS-PACIFIER-001: Strip dummy pacifier statements (`let _ = self.<field>;`)
    // so no-op reads cannot artificially unite cohesion components
    static PACIFIER_STRIP_RE: LazyLock<Regex> =
        LazyLock::new(
            || match Regex::new(r"^\s*let\s+_(?:[a-zA-Z0-9_]*)\s*=\s*(?:&)?self\.") {
                Ok(r) => r,
                Err(_) => unreachable!(),
            },
        );
    let mut direct_field_accesses = HashMap::new();
    for (m_name, body) in methods {
        let mut accessed = HashSet::new();
        let clean_body: String = body
            .lines()
            .filter(|l| !PACIFIER_STRIP_RE.is_match(l.trim()))
            .collect::<Vec<_>>()
            .join("\n");
        let normalized_body = clean_body.replace(['\n', '\r', '\t', ' '], "");
        for f in fields {
            let pattern = format!("self.{f}");
            if clean_body.contains(&pattern) || normalized_body.contains(&pattern) {
                accessed.insert(f.clone());
            }
        }
        direct_field_accesses.insert(m_name.clone(), accessed);
    }
    direct_field_accesses
}

fn is_trivial_getter_method(name: &str, trimmed: &str, fields: &[String]) -> bool {
    const PREFIXES: &[&str] = &["get_", "is_", "has_", "can_", "affects_", "should_", "age_"];
    const SUFFIXES: &[&str] = &["_dollars", "_cents", "_u8", "_pct"];
    let short_line = trimmed.lines().count() <= 4;
    let name_matches = short_line
        && (name == "id"
            || name == "size"
            || PREFIXES.iter().any(|p| name.starts_with(p))
            || SUFFIXES.iter().any(|s| name.ends_with(s))
            || (name.starts_with("check_") && trimmed.len() <= 60)
            || (name.starts_with("resolve_")
                && (name.ends_with("_key")
                    || name.ends_with("_config")
                    || name.ends_with("_url")))
            || ((name.starts_with("as_") || name.starts_with("to_")) && trimmed.len() <= 80));
    if name_matches {
        return true;
    }
    const FIELD_ACCESSORS: &[&str] = &[
        "",
        ".clone()",
        ";",
        ".clone();",
        ".is_some()",
        ".is_none()",
        ".is_empty()",
        ".len()",
        ".as_ref()",
        ".as_ref();",
        ".as_deref()",
        ".as_deref();",
        ".as_str()",
        ".as_str();",
        ".expose_secret()",
        ".expose_secret();",
        " as f64",
        " as f64;",
    ];
    fields.iter().any(|f| {
        trimmed == format!("&self.{f}")
            || trimmed == format!("&self.{f};")
            || trimmed == format!("round_to_u8(self.{f})")
            || trimmed == format!("round_to_u8(self.{f});")
            || FIELD_ACCESSORS
                .iter()
                .any(|s| trimmed == format!("self.{f}{s}"))
    })
}

fn is_builder_or_appender(
    name: &str,
    body: &str,
    trimmed: &str,
    fields: &[String],
    methods: &[(String, String)],
) -> bool {
    let calls_other = methods.iter().any(|(other, _)| {
        other != name
            && (body.contains(&format!("self.{other}("))
                || body.contains(&format!("this.{other}(")))
    });
    let is_appender = !calls_other
        && ["add_", "push_", "insert_"]
            .iter()
            .any(|p| name.starts_with(p))
        && trimmed.lines().count() <= 6
        && fields.iter().any(|f| {
            trimmed.contains(&format!("self.{f}.push("))
                || trimmed.contains(&format!("self.{f}.insert("))
        });
    let returns_self = trimmed == "self"
        || trimmed.ends_with(" self")
        || trimmed.ends_with(";self")
        || trimmed.ends_with("\nself")
        || trimmed.ends_with("self;");
    let is_builder = name.starts_with("with_")
        || (name.starts_with("set_")
            && (trimmed.ends_with("self") || trimmed.lines().count() <= 3))
        || (returns_self && fields.iter().any(|f| body.contains(&format!("self.{f}"))));
    is_appender || is_builder
}

fn collect_method_field_access(
    m_name: &str,
    body: &str,
    _fields: &[String],
    direct_field_accesses: &HashMap<String, HashSet<String>>,
) -> HashSet<String> {
    let mut accessed = HashSet::new();
    if let Some(direct) = direct_field_accesses.get(m_name) {
        accessed.extend(direct.iter().cloned());
    }
    let normalized_body = body.replace(['\n', '\r', '\t', ' '], "");
    for (other_name, other_fields) in direct_field_accesses {
        if other_name != m_name
            && (normalized_body.contains(&format!("self.{other_name}("))
                || normalized_body.contains(&format!("this.{other_name}("))
                || normalized_body.contains(&format!("Self::{other_name}(")))
        {
            accessed.extend(other_fields.iter().cloned());
        }
    }
    accessed
}

fn methods_call_each_other(a: &(String, String), b: &(String, String)) -> bool {
    let calls = |caller: &str, callee: &str| -> bool {
        let norm = caller.replace(['\n', '\r', '\t', ' '], "");
        norm.contains(&format!("self.{callee}("))
            || norm.contains(&format!("this.{callee}("))
            || norm.contains(&format!("Self::{callee}("))
    };
    calls(&a.1, &b.0) || calls(&b.1, &a.0)
}

/// Compute LCOM4 for a named struct given its name, fields, and method bodies
pub fn compute_lcom4_for_struct(
    _struct_name: &str,
    fields: &[String],
    methods: &[(String, String)],
) -> usize {
    if fields.len() <= 1 || methods.len() <= 1 || is_di_facade_fields(fields) {
        return 1;
    }

    let direct_field_accesses = compute_direct_field_accesses(fields, methods);

    let non_accessor_methods: Vec<&(String, String)> = methods
        .iter()
        .filter(|(name, body)| {
            let trimmed = body
                .trim()
                .trim_start_matches('{')
                .trim_end_matches('}')
                .trim();
            !is_trivial_getter_method(name, trimmed, fields)
                && !is_builder_or_appender(name, body, trimmed, fields, methods)
        })
        .collect();

    if non_accessor_methods.len() <= 1 {
        return 1;
    }

    let n = non_accessor_methods.len();
    let mut uf = UnionFind::new(n);
    let field_accesses: Vec<HashSet<String>> = non_accessor_methods
        .iter()
        .map(|(m_name, body)| {
            collect_method_field_access(m_name, body, fields, &direct_field_accesses)
        })
        .collect();

    for i in 0..n {
        for j in (i + 1)..n {
            let shares_field = field_accesses[i]
                .intersection(&field_accesses[j])
                .next()
                .is_some();
            if shares_field
                || methods_call_each_other(non_accessor_methods[i], non_accessor_methods[j])
            {
                uf.union(i, j);
            }
        }
    }

    // In Chidamber-Kemerer (1994) / Hitz-Montazeri (1995) LCOM4, only methods accessing
    // instance variables or calling other methods participate in the state graph.
    let stateful_indices: Vec<usize> = field_accesses
        .iter()
        .enumerate()
        .filter_map(|(i, accesses)| (!accesses.is_empty()).then_some(i))
        .collect();

    if stateful_indices.len() <= 1 {
        return 1;
    }

    let unique: HashSet<usize> = stateful_indices.iter().map(|&i| uf.find(i)).collect();
    unique.len().max(1)
}

type StructDefinition = (String, Vec<String>, Vec<(String, String)>);

fn extract_rust_structs(content: &str) -> Vec<StructDefinition> {
    let mut structs: HashMap<String, Vec<String>> = HashMap::new();
    for cap in STRUCT_RE.captures_iter(content) {
        let name = cap[1].to_string();
        let fields_block = &cap[2];
        let fields: Vec<String> = FIELD_RE
            .captures_iter(fields_block)
            .map(|f_cap| f_cap[1].to_string())
            .collect();
        if !fields.is_empty() {
            structs.insert(name, fields);
        }
    }

    if structs.is_empty() {
        return Vec::new();
    }

    let mut struct_methods: HashMap<String, Vec<(String, String)>> = HashMap::new();
    for cap in IMPL_RE.captures_iter(content) {
        let struct_name = &cap[1];
        if !structs.contains_key(struct_name) {
            continue;
        }

        let match_start = cap.get(0).map_or(0, |m| m.start());
        let rem = &content[match_start..];
        let Some(open_rel) = rem.find('{') else {
            continue;
        };
        let mut depth = 1;
        let mut end_rel = rem.len();
        for (idx, ch) in rem[open_rel + 1..].char_indices() {
            if ch == '{' {
                depth += 1;
            } else if ch == '}' {
                depth -= 1;
                if depth == 0 {
                    end_rel = open_rel + 1 + idx;
                    break;
                }
            }
        }
        let impl_block = &rem[open_rel..end_rel];
        for fn_cap in FN_RE.captures_iter(impl_block) {
            let fn_name = fn_cap[1].to_string();
            let params = &fn_cap[2];
            if params.contains("self") {
                let fn_start = fn_cap.get(0).map_or(0, |m| m.start());
                let fn_slice = &impl_block[fn_start..];
                if let Some(brace_rel) = fn_slice.find('{') {
                    let mut b_depth = 1;
                    let mut fn_end = fn_slice.len();
                    for (idx, ch) in fn_slice[brace_rel + 1..].char_indices() {
                        if ch == '{' {
                            b_depth += 1;
                        } else if ch == '}' {
                            b_depth -= 1;
                            if b_depth == 0 {
                                fn_end = brace_rel + 1 + idx + 1;
                                break;
                            }
                        }
                    }
                    let fn_body = fn_slice[brace_rel..fn_end].to_string();
                    struct_methods
                        .entry(struct_name.to_string())
                        .or_default()
                        .push((fn_name, fn_body));
                }
            }
        }
    }

    let mut results = Vec::new();
    for (name, fields) in structs {
        let methods = struct_methods.remove(&name).unwrap_or_default();
        results.push((name, fields, methods));
    }
    results
}

fn extract_polyglot_classes(content: &str, ext: &str) -> Vec<StructDefinition> {
    if ext == "rs" {
        return extract_rust_structs(content);
    }

    // Polyglot classes (TypeScript, Swift, Kotlin, Solidity)
    let mut results = Vec::new();
    for cap in CLASS_DECL_RE.captures_iter(content) {
        let class_name = cap[1].to_string();
        if class_name.starts_with("Mock") || class_name.ends_with("Mock") {
            continue;
        }

        let match_start = cap.get(0).map_or(0, |m| m.start());
        let rem = &content[match_start..];
        let Some(open_rel) = rem.find('{') else {
            continue;
        };

        let mut depth = 1;
        let mut end_rel = rem.len();
        for (idx, ch) in rem[open_rel + 1..].char_indices() {
            if ch == '{' {
                depth += 1;
            } else if ch == '}' {
                depth -= 1;
                if depth == 0 {
                    end_rel = open_rel + 1 + idx;
                    break;
                }
            }
        }

        let body_block = &rem[open_rel + 1..end_rel];
        let mut fields = Vec::new();
        for f_cap in POLY_FIELD_RE.captures_iter(body_block) {
            let f_name = f_cap[1].to_string();
            if !matches!(
                f_name.as_str(),
                "if" | "else"
                    | "for"
                    | "while"
                    | "return"
                    | "const"
                    | "let"
                    | "var"
                    | "function"
                    | "func"
                    | "fun"
                    | "public"
                    | "private"
                    | "protected"
            ) {
                fields.push(f_name);
            }
        }

        let mut methods = Vec::new();
        for m_cap in POLY_METHOD_RE.captures_iter(body_block) {
            let m_name = m_cap[1].to_string();
            if matches!(
                m_name.as_str(),
                "constructor" | "render" | "if" | "for" | "while" | "catch" | "switch"
            ) {
                continue;
            }

            let m_start = m_cap.get(0).map_or(0, |m| m.start());
            let m_slice = &body_block[m_start..];
            if let Some(brace_rel) = m_slice.find('{') {
                let mut b_depth = 1;
                let mut fn_end = m_slice.len();
                for (idx, ch) in m_slice[brace_rel + 1..].char_indices() {
                    if ch == '{' {
                        b_depth += 1;
                    } else if ch == '}' {
                        b_depth -= 1;
                        if b_depth == 0 {
                            fn_end = brace_rel + 1 + idx + 1;
                            break;
                        }
                    }
                }
                let fn_body = m_slice[brace_rel..fn_end].to_string();
                methods.push((m_name, fn_body));
            }
        }

        if !fields.is_empty() && methods.len() >= 3 {
            results.push((class_name, fields, methods));
        }
    }
    results
}

/// Analyze cohesion across all structs and classes in the workspace
pub fn analyze_workspace_cohesion(root: &Path) -> WorkspaceCohesionReport {
    use rayon::prelude::*;

    let inv = crate::structure::WorkspaceInventory::discover(root);
    let all_files = inv.collect_canonical_files(root);
    let engine_fp = crate::cache::compute_engine_fingerprint(root);
    let mut cache = crate::cache::load_layer_cache(root, engine_fp);

    let cache_saved_ns = cache.cache_saved_ns;
    let per_file_results: Vec<(String, u64, u64, u128, Vec<StructCohesion>, bool)> = all_files
        .into_par_iter()
        .filter_map(|path| {
            let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
            if !matches!(
                ext,
                "rs" | "ts" | "tsx" | "js" | "mjs" | "swift" | "kt" | "kts" | "sol"
            ) {
                return None;
            }

            let path_str = path.to_string_lossy();
            if crate::provenance::is_test_or_mock_path(&path)
                || path_str.contains("canary")
                || path_str.contains("fixtures")
                || path_str.contains(".min.")
                || path_str.contains(".bundle.")
                || path_str.contains("static/js/vendor")
                || path_str.contains("smoldot-bundle")
                || path_str.contains("nomt-wasm")
                || path_str.contains("node_modules")
                || path_str.contains("/target/")
            {
                return None;
            }

            let rel_path = path.strip_prefix(root).unwrap_or(&path).to_path_buf();
            let rel_str = rel_path.to_string_lossy().to_string();
            let (size_bytes, mtime_ns) = crate::cache::stat_file_sig(&path)?;
            if let Some(cached) = cache.cohesion.get(&rel_str) {
                if crate::cache::is_stat_fresh(
                    cached.size_bytes,
                    cached.mtime_ns,
                    size_bytes,
                    mtime_ns,
                    cache_saved_ns,
                ) {
                    return Some((
                        rel_str,
                        cached.hash,
                        size_bytes,
                        mtime_ns,
                        cached.structs.clone(),
                        false,
                    ));
                }
            }

            let content = fs::read_to_string(&path).ok()?;
            let eval_content = if ext == "rs" {
                crate::ast::strip_cfg_test_blocks(&content)
            } else {
                content
            };

            let hash = crate::cache::compute_content_hash(&eval_content);

            if let Some(cached) = cache.cohesion.get(&rel_str) {
                if cached.hash == hash {
                    return Some((
                        rel_str,
                        hash,
                        size_bytes,
                        mtime_ns,
                        cached.structs.clone(),
                        true,
                    ));
                }
            }

            let classes = extract_polyglot_classes(&eval_content, ext);
            let mut file_structs = Vec::new();
            for (name, fields, methods) in classes {
                if name.starts_with("Mock") || name.ends_with("Mock") {
                    continue;
                }
                if methods.len() >= 3 {
                    let lcom4 = compute_lcom4_for_struct(&name, &fields, &methods);
                    let is_violation = lcom4 >= 2 && methods.len() >= 4;

                    file_structs.push(StructCohesion {
                        struct_name: name,
                        file_path: rel_path.clone(),
                        method_count: methods.len(),
                        field_count: fields.len(),
                        lcom4,
                        is_cohesion_violation: is_violation,
                    });
                }
            }

            Some((rel_str, hash, size_bytes, mtime_ns, file_structs, true))
        })
        .collect();

    let mut struct_results = Vec::new();
    let mut updated = false;

    for (rel_str, hash, size_bytes, mtime_ns, file_structs, dirty_entry) in per_file_results {
        struct_results.extend(file_structs.clone());
        if dirty_entry {
            cache.cohesion.insert(
                rel_str,
                crate::cache::CachedFileCohesion {
                    hash,
                    size_bytes,
                    mtime_ns,
                    structs: file_structs,
                },
            );
            updated = true;
        }
    }

    if updated {
        crate::cache::save_layer_cache(root, &cache);
    }

    struct_results.sort_by(|a, b| b.lcom4.cmp(&a.lcom4));

    let total = struct_results.len();
    let violations = struct_results
        .iter()
        .filter(|s| s.is_cohesion_violation)
        .count();
    let max_lcom4 = struct_results.iter().map(|s| s.lcom4).max().unwrap_or(1);
    let avg_lcom4 = if total > 0 {
        let sum: usize = struct_results.iter().map(|s| s.lcom4).sum();
        ((sum as f64 / total as f64) * 100.0).round() / 100.0
    } else {
        1.0
    };

    WorkspaceCohesionReport {
        total_structs_evaluated: total,
        avg_lcom4,
        max_lcom4,
        cohesion_violations_count: violations,
        top_cohesion_debt: struct_results,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compute_lcom4_cohesive() {
        let fields = vec!["balance".to_string(), "owner".to_string()];
        let methods = vec![
            ("deposit".to_string(), "self.balance += 10;".to_string()),
            ("withdraw".to_string(), "self.balance -= 10;".to_string()),
            ("get_owner".to_string(), "self.owner.clone()".to_string()),
            (
                "print_summary".to_string(),
                "format!(\"{} {}\", self.owner, self.balance)".to_string(),
            ),
        ];

        let lcom4 = compute_lcom4(&fields, &methods);
        assert_eq!(lcom4, 1, "Expected single connected component (cohesive)");
    }

    #[test]
    fn test_compute_lcom4_split_brain() {
        let fields = vec!["audio_gain".to_string(), "video_fps".to_string()];
        let methods = vec![
            ("set_audio".to_string(), "self.audio_gain = 5;".to_string()),
            ("mute_audio".to_string(), "self.audio_gain = 0;".to_string()),
            ("set_video".to_string(), "self.video_fps = 60;".to_string()),
            ("pause_video".to_string(), "self.video_fps = 0;".to_string()),
        ];

        let lcom4 = compute_lcom4(&fields, &methods);
        assert_eq!(
            lcom4, 2,
            "Expected 2 independent method clusters (split-brain)"
        );
    }

    #[test]
    fn test_compute_lcom4_does_not_merge_unrelated_components_on_self_arg() {
        let fields = vec!["alpha".to_string(), "beta".to_string()];
        let methods = vec![
            (
                "use_alpha".to_string(),
                "helper(&self); self.alpha += 1;".to_string(),
            ),
            ("bump_alpha".to_string(), "self.alpha += 2;".to_string()),
            ("use_beta".to_string(), "self.beta += 1;".to_string()),
            ("bump_beta".to_string(), "self.beta += 2;".to_string()),
        ];

        let lcom4 = compute_lcom4(&fields, &methods);
        assert_eq!(
            lcom4, 2,
            "Passing &self to an external helper must not falsely merge disjoint field clusters"
        );
    }

    #[test]
    fn test_compute_lcom4_does_not_merge_on_external_dot_get_or_long_prefix_method() {
        let fields = vec!["alpha".to_string(), "beta".to_string()];
        // Long `get_alpha_report` (> 4 lines) and external `row.get(0)` must NOT collapse split-brain LCOM4!
        let methods = vec![
            (
                "get_alpha_report".to_string(),
                "let a = self.alpha;\nlet b = a + 1;\nlet c = b * 2;\nlet d = c + 3;\nlet e = d + 4;\ne"
                    .to_string(),
            ),
            (
                "get".to_string(),
                "let _ = self.alpha; 42".to_string(),
            ),
            (
                "update_beta".to_string(),
                "let x = row.get(0);\nlet _ = &self;\nself.beta = x;".to_string(),
            ),
            (
                "clear_beta".to_string(),
                "self.beta = 0;".to_string(),
            ),
        ];

        let lcom4 = compute_lcom4(&fields, &methods);
        assert_eq!(
            lcom4, 2,
            "External `row.get(...)` and long `get_*` methods must preserve LCOM4 = 2"
        );
    }

    #[test]
    fn test_compute_lcom4_connects_multiline_self_method_calls() {
        let fields = vec!["client".to_string(), "token".to_string()];
        let methods = vec![
            ("build_req".to_string(), "self.client.clone()".to_string()),
            ("get_tok".to_string(), "self.token.clone()".to_string()),
            (
                "call_api".to_string(),
                "let t = self\n            .get_tok();\nself\n            .build_req()".to_string(),
            ),
            ("helper".to_string(), "self.build_req()".to_string()),
        ];
        assert_eq!(
            compute_lcom4(&fields, &methods),
            1,
            "Multiline rustfmt self.method() calls must link connected components"
        );
    }
}
