//! Autonomous Opportunity & Architectural Consolidation Engine (Native Rust)
//!
//! Provides the mathematical mirror to the Issue Scanning Engine:
//! - OPP-ARCH-CLONE: Near-duplicate subroutine clusters mined via MinHash LSH
//! - OPP-DB-WRITER: Multi-writer database persistence consolidation
//! - OPP-COHESION-SPLIT: Split-brain struct decomposition recipes (LCOM4 >= 2)
//! - OPP-ASYNC-PURE: Synchronous subroutines unnecessarily wrapped in async Futures
//! - OPP-PRIM-FRAGMENT: Fragmented cross-cutting primitives (HMAC, retries, crypto)
//! - OPP-MONOLITH-BLOB: Inline HTML/SQL/CSS blobs embedded in Rust source files
//! - OPP-UX-HYPERMEDIA: Askama/HTMX partial swaps & edge cache headers

use crate::cohesion::analyze_workspace_cohesion;
use crate::dedup::FN_DECL_RE;
use crate::structure::WorkspaceInventory;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

struct DisjointSet {
    parent: Vec<usize>,
}

impl DisjointSet {
    fn new(n: usize) -> Self {
        Self {
            parent: (0..n).collect(),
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
        let ri = self.find(i);
        let rj = self.find(j);
        if ri != rj {
            if ri < rj {
                self.parent[rj] = ri;
            } else {
                self.parent[ri] = rj;
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum OpportunityCategory {
    ArchitectureConsolidation,
    DatabasePersistence,
    CohesionDecomposition,
    AsyncPerformance,
    PrimitiveHarmonization,
    MonolithDecomposition,
    HypermediaUx,
    ProactiveComplexity,
    SchemaHarmonization,
    DeadConfigSink,
    StateLifecycleAsymmetry,
    StyleCanonConsolidation,
    CiArtifactHygiene,
    ComputeEfficiency,
    TransactionSafety,
}

impl OpportunityCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ArchitectureConsolidation => "Architecture Consolidation",
            Self::DatabasePersistence => "Database Persistence",
            Self::CohesionDecomposition => "Cohesion Decomposition",
            Self::AsyncPerformance => "Async Performance",
            Self::PrimitiveHarmonization => "Primitive Harmonization",
            Self::MonolithDecomposition => "Monolith Decomposition",
            Self::HypermediaUx => "Hypermedia UX Acceleration",
            Self::ProactiveComplexity => "Proactive Complexity Decomposition",
            Self::SchemaHarmonization => "Schema Harmonization",
            Self::DeadConfigSink => "Dead-End Config Sink",
            Self::StateLifecycleAsymmetry => "State Lifecycle Asymmetry",
            Self::StyleCanonConsolidation => "Style Canon Consolidation",
            Self::CiArtifactHygiene => "CI/CD Artifact Hygiene",
            Self::ComputeEfficiency => "Compute Efficiency",
            Self::TransactionSafety => "Transaction Safety",
        }
    }
}

pub const ALL_OPPORTUNITY_CODES: &[&str] = &[
    "OPP-API-PROJECTION-BATCH",
    "OPP-ARCH-CLONE",
    "OPP-ASYNC-PURE",
    "OPP-ASYNC-WATERFALL",
    "OPP-BLOB-READ-UPLOAD",
    "OPP-CI-ARTIFACT",
    "OPP-COHESION-SPLIT",
    "OPP-COLUMNAR-PARQUET-DATASET",
    "OPP-COMPUTE-PUSHDOWN",
    "OPP-DB-SINGLE-WRITER",
    "OPP-DEAD-CONFIG-SINK",
    "OPP-HANDLER-CLUSTER",
    "OPP-HTMX-PARTIAL",
    "OPP-HTTP-CLIENT-SINGLETON",
    "OPP-HTTP-WIRE-COMPRESSION",
    "OPP-LOCK-CONTENTION-CACHE",
    "OPP-MONOLITH-BLOB",
    "OPP-PERF-CACHE",
    "OPP-PERF-LINE-ALLOC",
    "OPP-PRIM-FRAGMENT",
    "OPP-PROACTIVE-DECOMPOSE",
    "OPP-SCHEMA-DEDUP",
    "OPP-SHM-UNBOUNDED-STAGE",
    "OPP-SQL-BATCH-CHUNK",
    "OPP-SQL-WIDE-SELECT-STAR",
    "OPP-SQLITE-PARTIAL-PARAM",
    "OPP-STATE-LIFECYCLE",
    "OPP-STYLE-CANON",
    "OPP-TX-SAVEPOINT-SYMMETRY",
    "OPP-UPSERT-LATTICE",
    "OPP-UX-MICROCOPY",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpportunityRoi {
    pub engineering_hours_saved: f64,
    pub loc_reduction_estimate: usize,
    pub blast_radius: usize,
    pub roce_score: f64,
    pub priority_tier: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpportunitySignal {
    pub signal_code: String,
    pub category: OpportunityCategory,
    pub title: String,
    pub file: PathBuf,
    pub line: usize,
    pub target_locations: Vec<PathBuf>,
    pub potential_gain: String,
    pub deterministic_recipe: String,
    pub roi: OpportunityRoi,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OpportunityScanReport {
    pub total_opportunities_discovered: usize,
    pub category_breakdown: BTreeMap<String, usize>,
    pub total_projected_hours_saved: f64,
    pub total_projected_loc_reduction: usize,
    pub top_opportunities: Vec<OpportunitySignal>,
}
#[derive(Debug, Clone)]
pub struct IndexedSourceFile {
    pub path: PathBuf,
    pub rel_path: PathBuf,
    pub extension: String,
    pub clean_content: std::sync::Arc<str>,
}

pub type IndexedRustFile = IndexedSourceFile;

#[derive(Debug, Clone)]
pub struct WorkspaceSourceIndex {
    pub root: PathBuf,
    pub inventory: WorkspaceInventory,
    pub rust_files: Vec<IndexedSourceFile>,
    pub polyglot_files: Vec<IndexedSourceFile>,
}

impl WorkspaceSourceIndex {
    pub fn build(root: &Path) -> Self {
        let inventory = WorkspaceInventory::discover(root);
        let canonical_files = inventory.collect_canonical_files(root);

        use rayon::prelude::*;
        let indexed_files: Vec<IndexedSourceFile> = canonical_files
            .par_iter()
            .filter_map(|p| {
                let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
                if !matches!(
                    ext,
                    "rs" | "ts" | "tsx" | "js" | "mjs" | "swift" | "kt" | "kts" | "sol" | "html"
                ) {
                    return None;
                }

                let path_str = p.to_string_lossy();
                let rel_norm = p
                    .strip_prefix(root)
                    .unwrap_or(p)
                    .to_string_lossy()
                    .replace('\\', "/");
                if crate::provenance::is_test_or_mock_path(p)
                    || path_str.contains("canary")
                    || path_str.contains("fixtures")
                    || path_str.contains("/benches/")
                    || path_str.contains(".min.")
                    || path_str.contains(".bundle.")
                    || path_str.contains("/vendor/")
                    || path_str.contains("/patches/")
                    || path_str.contains("docker/patches")
                    || path_str.contains("compliance/rules")
                    || path_str.contains("smoldot-bundle")
                    || path_str.contains("nomt-wasm")
                    || path_str.contains("node_modules")
                    || path_str.contains("/target/")
                    || rel_norm.contains("crates/ais-core/src/doctor/")
                    || rel_norm.contains("crates/ais-core/src/boundary_rules/")
                    || rel_norm.ends_with("crates/ais-core/src/boundary_rules.rs")
                    || rel_norm.ends_with("crates/ais-core/src/autoresearch_scanner.rs")
                    || rel_norm.ends_with("crates/ais-core/src/autoresearch_holdout.rs")
                    || rel_norm.ends_with("crates/ais-core/src/ast_queries.rs")
                {
                    return None;
                }

                let content = fs::read_to_string(p).ok()?;
                let clean_content: std::sync::Arc<str> = if ext == "rs" {
                    std::sync::Arc::from(crate::ast::strip_cfg_test_blocks(&content))
                } else {
                    std::sync::Arc::from(content)
                };
                let rel_path = p.strip_prefix(root).unwrap_or(p).to_path_buf();
                Some(IndexedSourceFile {
                    path: p.clone(),
                    rel_path,
                    extension: ext.to_string(),
                    clean_content,
                })
            })
            .collect();

        let mut rust_files = Vec::new();
        let mut polyglot_files = Vec::new();
        for f in indexed_files {
            if f.extension == "rs" {
                rust_files.push(f.clone());
            }
            polyglot_files.push(f);
        }

        Self {
            root: root.to_path_buf(),
            inventory,
            rust_files,
            polyglot_files,
        }
    }
}

static ASYNC_FN_DECL_RE: LazyLock<Regex> = LazyLock::new(|| {
    match Regex::new(r#"(?m)^\s*(?:pub(?:\([^\)]+\))?\s+)?async\s+fn\s+([a-zA-Z0-9_]+)\s*\("#) {
        Ok(r) => r,
        Err(e) => panic!("invalid regex: {e}"),
    }
});

#[allow(dead_code)]
static IMPL_FOR_RE: LazyLock<Regex> = LazyLock::new(|| {
    match Regex::new(r#"(?m)^\s*impl(?:<[^>]+>)?\s+[A-Za-z0-9_:]+(?:<[^>]+>)?\s+for\s+"#) {
        Ok(r) => r,
        Err(e) => panic!("invalid regex: {e}"),
    }
});

static DML_WRITE_RE: LazyLock<Regex> = LazyLock::new(|| {
    match Regex::new(
        r#"(?i)\b(?:INSERT\s+INTO\s+([a-zA-Z0-9_]+)\s*(?:\(|\bVALUES\b|\bSELECT\b)|UPDATE\s+([a-zA-Z0-9_]+)\s+SET\b|DELETE\s+FROM\s+([a-zA-Z0-9_]+)\b)"#,
    ) {
        Ok(r) => r,
        Err(e) => panic!("invalid regex: {e}"),
    }
});

static HMAC_INIT_RE: LazyLock<Regex> =
    LazyLock::new(
        || match Regex::new(r#"(?:Hmac[A-Za-z0-9_:<>\s]*|Mac)::new_from_slice"#) {
            Ok(r) => r,
            Err(e) => panic!("invalid regex: {e}"),
        },
    );

static GENERIC_BTN_RE: LazyLock<Regex> = LazyLock::new(|| {
    match Regex::new(r#"<button[^>]*>\s*(?:Submit|Save|Click Here|Continue)\s*</button>"#) {
        Ok(r) => r,
        Err(e) => panic!("invalid regex: {e}"),
    }
});

static FULL_TAB_NAV_RE: LazyLock<Regex> = LazyLock::new(|| {
    match Regex::new(r#"<a\s+[^>]*href="(/consumer/[^"]+)"[^>]*class="[^"]*tab[^"]*""#) {
        Ok(r) => r,
        Err(e) => panic!("invalid regex: {e}"),
    }
});

fn is_axum_router_target(content: &str, fn_name: &str) -> bool {
    let verbs = ["get", "post", "put", "delete", "patch"];
    verbs.iter().any(|verb| {
        let pattern = format!("{verb}({fn_name})");
        content.contains(&pattern)
    })
}

/// 1. Detect async fn definitions that never call .await (zero-await async overhead)
pub fn scan_async_overhead_opportunities(index: &WorkspaceSourceIndex) -> Vec<OpportunitySignal> {
    let mut signals = Vec::new();

    for file in &index.rust_files {
        let path_str = file.rel_path.to_string_lossy();
        if crate::provenance::is_test_or_mock_path(&file.path)
            || path_str.contains("canary")
            || path_str.contains("mock")
            || path_str.contains("ais-core/src/opportunities.rs")
        {
            continue;
        }

        let lines: Vec<&str> = file.clean_content.lines().collect();
        let mut in_trait_block = false;
        let mut trait_brace_depth = 0i32;

        for (idx, line) in lines.iter().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with("//") {
                continue;
            }

            let is_trait_or_impl_for = if trimmed.starts_with("impl") {
                // Look ahead up to 5 lines for ' for ' and '{' to catch multi-line impl Trait for Type
                let mut decl = String::new();
                for l in lines.iter().skip(idx).take(5) {
                    decl.push_str(l.trim());
                    decl.push(' ');
                    if l.contains('{') || l.contains(';') {
                        break;
                    }
                }
                decl.contains(" for ")
            } else {
                trimmed.starts_with("pub trait ")
                    || trimmed.starts_with("pub(crate) trait ")
                    || trimmed.starts_with("pub(super) trait ")
                    || trimmed.starts_with("trait ")
            };

            if is_trait_or_impl_for {
                in_trait_block = true;
                trait_brace_depth = 0;
            }

            if in_trait_block {
                for ch in trimmed.chars() {
                    if ch == '{' {
                        trait_brace_depth += 1;
                    } else if ch == '}' {
                        trait_brace_depth -= 1;
                    }
                }
                if trait_brace_depth <= 0 && trimmed.contains('}') {
                    in_trait_block = false;
                }
            }

            if in_trait_block {
                continue;
            }

            if let Some(cap) = ASYNC_FN_DECL_RE.captures(line) {
                let fn_name = cap.get(1).map_or("", |m| m.as_str());

                // Gather full multi-line signature header from 'async fn' to '{'
                let mut sig_header = String::new();
                let mut open_brace_idx = idx;
                let mut has_body = false;
                for (s_idx, s_line) in lines.iter().enumerate().skip(idx) {
                    sig_header.push_str(s_line);
                    sig_header.push(' ');
                    if s_line.contains('{') {
                        open_brace_idx = s_idx;
                        has_body = true;
                        break;
                    }
                    if s_line.contains(';') {
                        break;
                    }
                }

                if !has_body {
                    continue;
                }

                if fn_name.is_empty()
                    || fn_name.ends_with("_page")
                    || fn_name.ends_with("_handler")
                    || fn_name.ends_with("_action")
                    || fn_name.ends_with("_callback")
                    || fn_name.ends_with("_start")
                    || fn_name.ends_with("_routes")
                    || fn_name.ends_with("_router")
                    || fn_name.starts_with("test_")
                    || sig_header.contains("IntoResponse")
                    || sig_header.contains("Response")
                    || sig_header.contains("StatusCode")
                    || sig_header.contains("Html<")
                    || sig_header.contains("Json<")
                    || sig_header.contains("Redirect")
                    || sig_header.contains("ApiResult<")
                    || sig_header.contains("Result<Json<")
                    || sig_header.contains("State(")
                    || sig_header.contains("Extension(")
                    || sig_header.contains("Path(")
                    || sig_header.contains("Query(")
                    || sig_header.contains("Json(")
                    || sig_header.contains("Form(")
                    || sig_header.contains("HeaderMap")
                    || sig_header.contains("AuthExtractor")
                    || sig_header.contains("RoleExtractor")
                    || sig_header.contains("ConnectInfo")
                    || sig_header.contains("BoxFuture")
                    || sig_header.contains("Pin<Box<")
                    || sig_header.contains("CallToolResult")
                    || sig_header.contains("RequestContext<")
                    || sig_header.contains("Parameters(")
                    || sig_header.contains("McpError")
                    || is_axum_router_target(&file.clean_content, fn_name)
                {
                    continue;
                }

                let mut brace_depth = 0;
                let mut started = false;
                let mut body_lines = Vec::new();
                for curr_line in lines.iter().skip(open_brace_idx) {
                    for ch in curr_line.chars() {
                        if ch == '{' {
                            brace_depth += 1;
                            started = true;
                        } else if ch == '}' {
                            brace_depth -= 1;
                        }
                    }
                    if started {
                        body_lines.push(*curr_line);
                        if brace_depth == 0 {
                            break;
                        }
                    }
                }

                let body_text = body_lines.join("\n");
                if body_lines.len() >= 6
                    && !body_text.contains(".await")
                    && !body_text.contains("yield")
                    && !body_text.contains("select!")
                    && !body_text.contains("join!")
                    && !body_text.contains("try_join!")
                    && !body_text.contains("spawn(")
                    && !is_axum_router_target(&file.clean_content, fn_name)
                {
                    let target = file.rel_path.clone();
                    signals.push(OpportunitySignal {
                        signal_code: "OPP-ASYNC-PURE".to_string(),
                        category: OpportunityCategory::AsyncPerformance,
                        title: format!(
                            "Convert Zero-Await async fn '{fn_name}' to Synchronous Subroutine"
                        ),
                        file: target.clone(),
                        line: idx + 1,
                        target_locations: vec![target],
                        potential_gain: "Eliminates Future state-machine allocation and Tokio poll scheduling overhead"
                            .to_string(),
                        deterministic_recipe: format!(
                            "Remove 'async' keyword from 'fn {fn_name}' and remove caller '.await' tokens"
                        ),
                        roi: OpportunityRoi {
                            engineering_hours_saved: 1.5,
                            loc_reduction_estimate: 2,
                            blast_radius: 1,
                            roce_score: 75.0,
                            priority_tier: "Quick Win (Fix First)".to_string(),
                        },
                    });
                }
            }
        }
    }

    signals
}

fn get_owning_service_domain(
    layout: &crate::layout::WorkspaceLayout,
    rel_path: &Path,
    _table: &str,
) -> PathBuf {
    let p = rel_path.to_string_lossy();
    if layout
        .product_domain_prefixes
        .iter()
        .any(|pref| p.starts_with(pref.as_str()))
    {
        return PathBuf::from("workspace-product");
    }
    for pref in &layout.satellite_prefixes {
        if p.starts_with(pref.as_str()) {
            let svc_name = p
                .strip_prefix(pref.as_str())
                .and_then(|r| r.split('/').next())
                .filter(|s| !s.is_empty())
                .unwrap_or("satellite");
            return PathBuf::from(format!("service-{svc_name}"));
        }
    }
    if p.starts_with("crates/sim-") {
        return PathBuf::from("sim-engine");
    }
    if let Some(pos) = p.find("src/") {
        let prefix = &p[..pos + 3];
        return PathBuf::from(prefix);
    }
    rel_path.parent().unwrap_or(rel_path).to_path_buf()
}

/// 2. Detect multi-writer persistence scattered across multiple services
pub fn scan_multi_writer_persistence_opportunities(
    index: &WorkspaceSourceIndex,
) -> Vec<OpportunitySignal> {
    let mut signals = Vec::new();
    let mut table_writers: BTreeMap<String, BTreeMap<PathBuf, BTreeSet<PathBuf>>> = BTreeMap::new();
    let layout = crate::layout::WorkspaceLayout::for_root(&index.root);

    for file in &index.rust_files {
        let path_str = file.rel_path.to_string_lossy();
        if path_str.contains("/bin/")
            || path_str.contains("migrations")
            || path_str.contains("fixtures")
            || path_str.contains("tests")
            || path_str.contains("xtask")
            || path_str.contains("schema_manager")
            || path_str.contains("services/account_deletion.rs")
            || path_str.ends_with("/render.rs")
        {
            continue;
        }

        for line in file.clean_content.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("//") {
                continue;
            }
            let line_upper = trimmed.to_uppercase();
            if !line_upper.contains("INSERT INTO")
                && !line_upper.contains("UPDATE ")
                && !line_upper.contains("DELETE FROM")
            {
                continue;
            }
            if let Some(cap) = DML_WRITE_RE.captures(trimmed) {
                let tbl = cap.get(1).or_else(|| cap.get(2)).or_else(|| cap.get(3));
                if let Some(tbl) = tbl {
                    let tbl_name = tbl.as_str().to_lowercase();
                    if tbl_name != "values" && tbl_name != "set" && tbl_name != "where" {
                        let domain = get_owning_service_domain(&layout, &file.rel_path, &tbl_name);
                        table_writers
                            .entry(tbl_name)
                            .or_default()
                            .entry(domain)
                            .or_default()
                            .insert(file.rel_path.clone());
                    }
                }
            }
        }
    }

    for (table, domain_map) in table_writers {
        if domain_map.len() >= 2 {
            let all_locs: Vec<PathBuf> = domain_map.values().flatten().cloned().collect();
            let primary = all_locs[0].clone();
            let count = domain_map.len();

            signals.push(OpportunitySignal {
                signal_code: "OPP-DB-SINGLE-WRITER".to_string(),
                category: OpportunityCategory::DatabasePersistence,
                title: format!(
                    "Consolidate Multi-Writer Table '{table}' to Canonical Repository Port"
                ),
                file: primary,
                line: 1,
                target_locations: all_locs,
                potential_gain: format!(
                    "Prevents split-brain database states and simplifies DML schema evolutions across {count} files"
                ),
                deterministic_recipe: format!(
                    "Route all DML mutations for table '{table}' through a single canonical repository service"
                ),
                roi: OpportunityRoi {
                    engineering_hours_saved: (count as f64) * 2.0,
                    loc_reduction_estimate: count * 15,
                    blast_radius: count,
                    roce_score: 85.0,
                    priority_tier: "Strategic Batch (Sequenced)".to_string(),
                },
            });
        }
    }

    signals
}

/// 3. Detect split-brain structs and output exact LCOM4 decomposition recipes
pub fn scan_cohesion_decomposition_opportunities(
    index: &WorkspaceSourceIndex,
) -> Vec<OpportunitySignal> {
    let mut signals = Vec::new();
    let report = analyze_workspace_cohesion(&index.root);

    for s in report.top_cohesion_debt {
        if s.lcom4 >= 2 && s.method_count >= 3 {
            let target = s.file_path.clone();
            signals.push(OpportunitySignal {
                signal_code: "OPP-COHESION-SPLIT".to_string(),
                category: OpportunityCategory::CohesionDecomposition,
                title: format!("Decompose Split-Brain Struct '{}' (LCOM4 = {})", s.struct_name, s.lcom4),
                file: target.clone(),
                line: 1,
                target_locations: vec![target],
                potential_gain: format!("Reduces method coupling across {} distinct sub-responsibilities and raises Maintainability Index", s.lcom4),
                deterministic_recipe: format!("Partition '{}' into {} focused structs with independent field-access graphs per Single Responsibility Principle", s.struct_name, s.lcom4),
                roi: OpportunityRoi {
                    engineering_hours_saved: 4.0,
                    loc_reduction_estimate: 25,
                    blast_radius: 2,
                    roce_score: 90.0,
                    priority_tier: "Strategic Batch (Sequenced)".to_string(),
                },
            });
        }
    }

    signals
}

const SKIP_CLONE_SCAN_SEGMENTS: &[&str] =
    &["scripts/", "fixtures", "canary", "mock", "libsql-browser"];
const SKIP_CLONE_FN_SUFFIXES: &[&str] = &["_routes", "_router"];

fn should_skip_clone_scan_file(path: &std::path::Path, rel_path: &std::path::Path) -> bool {
    let p_str = rel_path.to_string_lossy();
    crate::provenance::is_test_or_mock_path(path)
        || SKIP_CLONE_SCAN_SEGMENTS
            .iter()
            .any(|seg| p_str.contains(seg))
}

fn extract_brace_balanced_fn_end(lines: &[&str], start_idx: usize) -> Option<usize> {
    let mut brace_depth = 0i32;
    let mut started = false;
    for (curr_idx, curr_line) in lines.iter().enumerate().skip(start_idx) {
        for ch in curr_line.chars() {
            match ch {
                ';' if !started => return None,
                '{' => {
                    brace_depth += 1;
                    started = true;
                }
                '}' => brace_depth -= 1,
                _ => {}
            }
        }
        if started && brace_depth == 0 {
            return Some(curr_idx + 1);
        }
    }
    None
}

fn collect_file_clone_fingerprints(
    rel_path: &std::path::Path,
    clean_content: &str,
    fingerprints: &mut Vec<crate::dedup::FunctionFingerprint>,
) {
    let lines: Vec<&str> = clean_content.lines().collect();
    for (idx, line) in lines.iter().enumerate() {
        let Some(fn_name) = FN_DECL_RE
            .captures(line)
            .and_then(|cap| cap.get(1))
            .map(|m| m.as_str())
        else {
            continue;
        };
        if fn_name.starts_with("test_")
            || SKIP_CLONE_FN_SUFFIXES.iter().any(|s| fn_name.ends_with(s))
        {
            continue;
        }
        let Some(end_idx) = extract_brace_balanced_fn_end(&lines, idx) else {
            continue;
        };
        if end_idx <= idx {
            continue;
        }
        let fn_code = lines[idx..end_idx].join("\n");
        let fn_loc = fn_code.lines().filter(|l| !l.trim().is_empty()).count();
        if fn_loc >= 15 && fn_code.len() >= 260 {
            fingerprints.push(crate::dedup::fingerprint_code_snippet(
                rel_path.to_path_buf(),
                fn_name.to_string(),
                idx + 1,
                &fn_code,
            ));
        }
    }
}

const TRIVIAL_CLONE_FN_NAMES: &[&str] = &[
    "default",
    "fmt",
    "new",
    "clone",
    "into",
    "from",
    "as_ref",
    "as_str",
    "from_row",
    "from_pending_row",
    "from_create_request",
];
const CLIENT_PATH_SEGMENTS: &[&str] = &["/client", "/http"];
const SECTION_COMPONENT_SUFFIXES: &[&str] = &["Section", "_section"];
const ROUTE_ENDPOINT_SUFFIXES: &[&str] = &[
    "_page",
    "Page",
    "_callback",
    "_handler",
    "_start",
    "_staging",
    "Layout",
    "_layout",
];

fn ends_with_any(s: &str, suffixes: &[&str]) -> bool {
    suffixes.iter().any(|suf| s.ends_with(suf))
}

fn is_port_adapter_pair(path_a: &str, path_b: &str) -> bool {
    let a_is_db = path_a.contains("/db/");
    let b_is_db = path_b.contains("/db/");
    let a_is_client = CLIENT_PATH_SEGMENTS.iter().any(|seg| path_a.contains(seg));
    let b_is_client = CLIENT_PATH_SEGMENTS.iter().any(|seg| path_b.contains(seg));
    (a_is_db && b_is_client) || (b_is_db && a_is_client)
}

fn is_trivial_or_same_file_clone(dup: &crate::dedup::SemanticDuplicateCluster) -> bool {
    if dup.file_a == dup.file_b {
        return true;
    }
    [dup.function_a.as_str(), dup.function_b.as_str()]
        .iter()
        .any(|name| TRIVIAL_CLONE_FN_NAMES.contains(name) || name.starts_with("init_"))
}

fn is_excluded_boundary_pair(
    dup: &crate::dedup::SemanticDuplicateCluster,
    path_a: &str,
    path_b: &str,
) -> bool {
    let fns = [dup.function_a.as_str(), dup.function_b.as_str()];
    let both_distinct_sections = fns
        .iter()
        .all(|name| ends_with_any(name, SECTION_COMPONENT_SUFFIXES))
        && dup.function_a != dup.function_b;
    let both_staging = [path_a, path_b].iter().all(|p| p.contains("staging/"))
        && fns.iter().all(|name| name.starts_with("stage_"));
    let both_routes = fns
        .iter()
        .all(|name| ends_with_any(name, ROUTE_ENDPOINT_SUFFIXES));
    both_distinct_sections || both_staging || both_routes
}

fn is_actionable_clone_pair(dup: &crate::dedup::SemanticDuplicateCluster) -> bool {
    if is_trivial_or_same_file_clone(dup) {
        return false;
    }
    let path_a = dup.file_a.to_string_lossy();
    let path_b = dup.file_b.to_string_lossy();
    !is_port_adapter_pair(&path_a, &path_b) && !is_excluded_boundary_pair(dup, &path_a, &path_b)
}

type FnNodeKey<'a> = (&'a Path, &'a str, usize);

fn cluster_duplicate_equivalences<'a>(
    duplicates: &'a [crate::dedup::SemanticDuplicateCluster],
) -> (Vec<FnNodeKey<'a>>, BTreeMap<usize, Vec<usize>>) {
    let mut fn_ids: BTreeMap<FnNodeKey<'a>, usize> = BTreeMap::new();
    let mut id_to_fn: Vec<FnNodeKey<'a>> = Vec::new();
    let mut register = |key: FnNodeKey<'a>| {
        *fn_ids.entry(key).or_insert_with(|| {
            let id = id_to_fn.len();
            id_to_fn.push(key);
            id
        })
    };

    let mut pairs = Vec::with_capacity(duplicates.len());
    for dup in duplicates {
        let id_a = register((dup.file_a.as_path(), dup.function_a.as_str(), dup.line_a));
        let id_b = register((dup.file_b.as_path(), dup.function_b.as_str(), dup.line_b));
        pairs.push((id_a, id_b));
    }

    let mut dsu = DisjointSet::new(id_to_fn.len());
    for (id_a, id_b) in pairs {
        dsu.union(id_a, id_b);
    }

    let mut clusters: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for idx in 0..id_to_fn.len() {
        clusters.entry(dsu.find(idx)).or_default().push(idx);
    }
    (id_to_fn, clusters)
}

fn build_clone_cluster_signal(
    mut members: Vec<usize>,
    id_to_fn: &[FnNodeKey<'_>],
    fn_loc_map: &BTreeMap<FnNodeKey<'_>, usize>,
) -> OpportunitySignal {
    members.sort_by(|&a, &b| id_to_fn[a].cmp(&id_to_fn[b]));
    let lead = id_to_fn[members[0]];
    let member_locs: Vec<PathBuf> = members
        .iter()
        .map(|&idx| id_to_fn[idx].0.to_path_buf())
        .collect();
    let k = member_locs.len();

    // Exact LOC reduction from individual fingerprints
    let est_loc_reduction: usize = members
        .iter()
        .skip(1)
        .map(|&idx| fn_loc_map.get(&id_to_fn[idx]).copied().unwrap_or(25))
        .sum();
    let hours_saved = (k as f64) * 1.5;

    OpportunitySignal {
        signal_code: "OPP-ARCH-CLONE".to_string(),
        category: OpportunityCategory::ArchitectureConsolidation,
        title: format!(
            "Consolidate {k}-Site Subroutine Equivalence Cluster around '{}'",
            lead.1
        ),
        file: lead.0.to_path_buf(),
        line: lead.2,
        target_locations: member_locs,
        potential_gain: format!(
            "Consolidates {k} duplicate sites into 1 canonical helper, eliminating logic drift and saving ~{est_loc_reduction} LOC"
        ),
        deterministic_recipe: "Extract canonical subroutine into shared helper module (ensure <= 60 LOC per POT-004; if target module > 700 lines, extract to dedicated submodule per POT-011)".to_string(),
        roi: OpportunityRoi {
            engineering_hours_saved: hours_saved,
            loc_reduction_estimate: est_loc_reduction,
            blast_radius: k,
            roce_score: ((hours_saved * 100.0) / (k as f64 + 1.0) * 10.0).round() / 10.0,
            priority_tier: if k >= 4 {
                "Strategic Batch (Sequenced)".to_string()
            } else {
                "Quick Win (Fix First)".to_string()
            },
        },
    }
}

/// 4. Detect semantic clone clusters across subroutines via MinHash LSH and Union-Find clique collapse
pub fn scan_clone_consolidation_opportunities(
    index: &WorkspaceSourceIndex,
) -> Vec<OpportunitySignal> {
    let mut fingerprints = Vec::new();
    for file in &index.polyglot_files {
        if file.extension != "html" && !should_skip_clone_scan_file(&file.path, &file.rel_path) {
            collect_file_clone_fingerprints(&file.rel_path, &file.clean_content, &mut fingerprints);
        }
    }

    let duplicates = crate::dedup::detect_lsh_duplicate_clusters(&fingerprints, 95.0);
    // Filter out trivial std trait accessors, port-adapter correspondences, and require distinct files for cross-module clone detection
    let non_trivial_dups: Vec<_> = duplicates
        .into_iter()
        .filter(is_actionable_clone_pair)
        .collect();

    let fn_loc_map: BTreeMap<FnNodeKey<'_>, usize> = fingerprints
        .iter()
        .map(|fp| ((fp.file.as_path(), fp.name.as_str(), fp.line), fp.loc))
        .collect();

    let (id_to_fn, clusters) = cluster_duplicate_equivalences(&non_trivial_dups);
    clusters
        .into_values()
        .filter(|members| members.len() >= 2)
        .map(|members| build_clone_cluster_signal(members, &id_to_fn, &fn_loc_map))
        .collect()
}

/// 5. Detect large embedded inline HTML / SQL string blobs in Rust files
pub fn scan_monolith_blob_opportunities(index: &WorkspaceSourceIndex) -> Vec<OpportunitySignal> {
    let mut signals = Vec::new();

    for file in &index.rust_files {
        let path_str = file.rel_path.to_string_lossy();
        if path_str.contains("templates")
            || path_str.contains("xtask/")
            || crate::provenance::is_test_or_mock_path(&file.path)
        {
            continue;
        }

        let line_count = file
            .clean_content
            .lines()
            .filter(|l| {
                let t = l.trim();
                t.contains("<div")
                    || t.contains("<tr")
                    || t.contains("<td")
                    || t.contains("<!DOCTYPE html")
                    || t.contains("<table")
                    || t.contains("<form")
            })
            .count();

        if line_count >= 15 {
            let target = file.rel_path.clone();
            signals.push(OpportunitySignal {
                signal_code: "OPP-MONOLITH-BLOB".to_string(),
                category: OpportunityCategory::MonolithDecomposition,
                title: format!(
                    "Extract Embedded Inline HTML View ({line_count} markup lines) to Askama Template"
                ),
                file: target.clone(),
                line: 1,
                target_locations: vec![target],
                potential_gain:
                    "Decouples presentation layer from Rust compilation unit and enables Askama compile-time validation"
                        .to_string(),
                deterministic_recipe:
                    "Move inline markup strings to dedicated template in templates/ directory and render via Askama struct"
                        .to_string(),
                roi: OpportunityRoi {
                    engineering_hours_saved: 2.0,
                    loc_reduction_estimate: line_count,
                    blast_radius: 1,
                    roce_score: 85.0,
                    priority_tier: "Quick Win (Fix First)".to_string(),
                },
            });
        }
    }

    signals
}

/// 6. Detect fragmented cross-cutting concerns (e.g. repeated manual HMAC setup)
pub fn scan_primitive_fragmentation_opportunities(
    index: &WorkspaceSourceIndex,
) -> Vec<OpportunitySignal> {
    let mut signals = Vec::new();
    let mut hmac_files = BTreeSet::new();

    for file in &index.rust_files {
        let path_str = file.rel_path.to_string_lossy();
        if path_str.contains("packages/encryption")
            || path_str.contains("ais-core")
            || path_str.contains("xtask")
            || crate::provenance::is_test_or_mock_path(&file.path)
        {
            continue;
        }

        if HMAC_INIT_RE.is_match(&file.clean_content) {
            hmac_files.insert(file.rel_path.clone());
        }
    }

    if hmac_files.len() >= 3 {
        let all_files: Vec<PathBuf> = hmac_files.into_iter().collect();
        let primary = all_files[0].clone();
        signals.push(OpportunitySignal {
            signal_code: "OPP-PRIM-FRAGMENT".to_string(),
            category: OpportunityCategory::PrimitiveHarmonization,
            title: format!(
                "Harmonize {} Bespoke HMAC-SHA256 Verifiers into Canonical Security Trait",
                all_files.len()
            ),
            file: primary,
            line: 1,
            target_locations: all_files.clone(),
            potential_gain:
                "Guarantees constant-time verification and timestamp replay protection across all webhook entrypoints"
                    .to_string(),
            deterministic_recipe:
                "Replace manual Hmac::<Sha256> initialization with canonical packages/encryption::WebhookHmacVerifier"
                    .to_string(),
            roi: OpportunityRoi {
                engineering_hours_saved: 4.0,
                loc_reduction_estimate: all_files.len() * 12,
                blast_radius: all_files.len(),
                roce_score: 90.0,
                priority_tier: "Strategic Batch (Sequenced)".to_string(),
            },
        });
    }

    signals
}

/// 7. Scan template directories and route handlers for Hypermedia UX & edge caching opportunities
pub fn scan_ux_hypermedia_opportunities(index: &WorkspaceSourceIndex) -> Vec<OpportunitySignal> {
    let mut signals = Vec::new();
    let generic_btn_re = &*GENERIC_BTN_RE;
    let full_tab_nav_re = &*FULL_TAB_NAV_RE;

    for file in &index.polyglot_files {
        if file.extension != "html" {
            continue;
        }
        let rel_path = &file.rel_path;
        let content = &file.clean_content;

        let mut microcopy_lines: Vec<usize> = Vec::new();
        for (idx, line) in content.lines().enumerate() {
            let line_no = idx + 1;
            if generic_btn_re.is_match(line) {
                microcopy_lines.push(line_no);
            }

            if let Some(cap) = full_tab_nav_re.captures(line) {
                if !line.contains("hx-get") {
                    let target_url = cap.get(1).map_or("", |m| m.as_str());
                    let target = rel_path.clone();
                    signals.push(OpportunitySignal {
                        signal_code: "OPP-HTMX-PARTIAL".to_string(),
                        category: OpportunityCategory::HypermediaUx,
                        title: "Hypermedia Partial Swap Acceleration".to_string(),
                        file: target.clone(),
                        line: line_no,
                        target_locations: vec![target],
                        potential_gain: "Sub-40ms page transition without full browser reload"
                            .to_string(),
                        deterministic_recipe: format!(
                            "Add hx-get=\"{target_url}\" hx-target=\"#content-panel\""
                        ),
                        roi: OpportunityRoi {
                            engineering_hours_saved: 1.0,
                            loc_reduction_estimate: 0,
                            blast_radius: 1,
                            roce_score: 70.0,
                            priority_tier: "Quick Win (Fix First)".to_string(),
                        },
                    });
                }
            }
        }
        if let Some(&first_line) = microcopy_lines.first() {
            let count = microcopy_lines.len();
            let line_list = microcopy_lines
                .iter()
                .take(8)
                .map(|l| format!("L{l}"))
                .collect::<Vec<_>>()
                .join(", ");
            let target = rel_path.clone();
            signals.push(OpportunitySignal {
                signal_code: "OPP-UX-MICROCOPY".to_string(),
                category: OpportunityCategory::HypermediaUx,
                title: if count == 1 {
                    "High-Intent Action Microcopy Upgrade".to_string()
                } else {
                    format!("High-Intent Action Microcopy Upgrade ({count} generic CTAs: {line_list})")
                },
                file: target.clone(),
                line: first_line,
                target_locations: vec![target],
                potential_gain:
                    "Improves conversion clarity by replacing generic verb with intent-rich CTA"
                        .to_string(),
                deterministic_recipe:
                    "Replace generic 'Submit' / 'Click Here' labels in this template with context-rich action verbs"
                        .to_string(),
                roi: OpportunityRoi {
                    engineering_hours_saved: 0.5,
                    loc_reduction_estimate: 0,
                    blast_radius: 1,
                    roce_score: 60.0,
                    priority_tier: "Quick Win (Fix First)".to_string(),
                },
            });
        }
    }

    for file in &index.rust_files {
        let path_str = file.rel_path.to_string_lossy();
        if !path_str.contains("routes") {
            continue;
        }

        if file.clean_content.contains("-> impl IntoResponse")
            || file.clean_content.contains("-> Html<")
        {
            let lower_path = path_str.to_ascii_lowercase();
            let is_sensitive_route = lower_path.contains("/auth/")
                || lower_path.contains("/oauth/")
                || lower_path.contains("/login")
                || lower_path.contains("/logout")
                || lower_path.contains("/register")
                || lower_path.contains("/callback")
                || lower_path.contains("/vault/")
                || lower_path.contains("/session/")
                || lower_path.contains("/compliance/")
                || lower_path.contains("/billing/")
                || lower_path.contains("/admin/");
            let code_no_comments =
                crate::boundary_rules::strip_rust_line_comments_quote_aware(&file.clean_content);
            let is_sensitive_handler = code_no_comments.contains("AuthExtractor")
                || code_no_comments.contains("AuthenticatedUser")
                || code_no_comments.contains("CookieJar")
                || code_no_comments.contains("Session")
                || code_no_comments.contains("nonce");
            if is_sensitive_route || is_sensitive_handler {
                continue;
            }
            let lower = code_no_comments.to_lowercase();
            if !lower.contains("cachecontrol")
                && !lower.contains("headermap")
                && !lower.contains("cache-control")
                && !lower.contains("cache_control")
            {
                let target = file.rel_path.clone();
                signals.push(OpportunitySignal {
                    signal_code: "OPP-PERF-CACHE".to_string(),
                    category: OpportunityCategory::HypermediaUx,
                    title: "Edge & Browser Cache Header Optimization".to_string(),
                    file: target.clone(),
                    line: 1,
                    target_locations: vec![target],
                    potential_gain:
                        "Eliminates redundant database queries for static/infrequent views"
                            .to_string(),
                    deterministic_recipe:
                        "Return [(header::CACHE_CONTROL, \"private, max-age=60\")] tuple"
                            .to_string(),
                    roi: OpportunityRoi {
                        engineering_hours_saved: 1.0,
                        loc_reduction_estimate: 2,
                        blast_radius: 1,
                        roce_score: 65.0,
                        priority_tier: "Quick Win (Fix First)".to_string(),
                    },
                });
            }
        }
    }

    signals
}
/// 8. Detect near-duplicate route handlers across BFF and API layers
pub fn scan_handler_clustering_opportunities(
    index: &WorkspaceSourceIndex,
) -> Vec<OpportunitySignal> {
    let mut signals = Vec::new();
    let mut handler_profiles = Vec::new();

    for file in &index.rust_files {
        let path_str = file.rel_path.to_string_lossy();
        if !path_str.contains("/routes/") && !path_str.contains("/handlers/") {
            continue;
        }

        let lines: Vec<&str> = file.clean_content.lines().collect();
        for (idx, line) in lines.iter().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with("pub async fn ") || trimmed.starts_with("async fn ") {
                if let Some(cap) = FN_DECL_RE.captures(line) {
                    if let Some(fn_m) = cap.get(1) {
                        let fn_name = fn_m.as_str().to_string();
                        if fn_name.starts_with("test_") {
                            continue;
                        }

                        let mut brace_depth = 0;
                        let mut started = false;
                        let mut end_idx = idx;
                        for (curr_idx, curr_line) in lines.iter().enumerate().skip(idx) {
                            for ch in curr_line.chars() {
                                if ch == '{' {
                                    brace_depth += 1;
                                    started = true;
                                } else if ch == '}' {
                                    brace_depth -= 1;
                                }
                            }
                            if started && brace_depth == 0 {
                                end_idx = curr_idx + 1;
                                break;
                            }
                        }
                        if started && end_idx > idx {
                            let code = lines[idx..end_idx].join("\n");
                            if code.lines().count() >= 8 {
                                handler_profiles.push(crate::dedup::fingerprint_code_snippet(
                                    file.rel_path.clone(),
                                    fn_name,
                                    idx + 1,
                                    &code,
                                ));
                            }
                        }
                    }
                }
            }
        }
    }

    if handler_profiles.len() >= 2 {
        let duplicates = crate::dedup::detect_lsh_duplicate_clusters(&handler_profiles, 96.0);

        let mut fn_ids: BTreeMap<(&Path, &str, usize), usize> = BTreeMap::new();
        let mut id_to_fn: Vec<(&Path, &str, usize)> = Vec::new();

        let filtered_dups: Vec<_> = duplicates
            .into_iter()
            .filter(|dup| {
                dup.file_a != dup.file_b
                    && dup.function_a == dup.function_b
                    && dup.function_a != "execute"
                    && dup.function_a != "load_last_finalize"
                    && !dup.function_a.ends_with("_routes")
                    && !dup.function_b.ends_with("_routes")
                    && !dup.function_a.ends_with("_router")
                    && !dup.function_b.ends_with("_router")
                    && dup.function_a != "create_routes"
                    && dup.function_b != "create_routes"
            })
            .collect();

        for dup in &filtered_dups {
            let key_a = (dup.file_a.as_path(), dup.function_a.as_str(), dup.line_a);
            let id_a = *fn_ids.entry(key_a).or_insert_with(|| {
                let id = id_to_fn.len();
                id_to_fn.push(key_a);
                id
            });

            let key_b = (dup.file_b.as_path(), dup.function_b.as_str(), dup.line_b);
            let id_b = *fn_ids.entry(key_b).or_insert_with(|| {
                let id = id_to_fn.len();
                id_to_fn.push(key_b);
                id
            });
            let _ = (id_a, id_b);
        }

        let mut dsu = DisjointSet::new(id_to_fn.len());
        for dup in &filtered_dups {
            let key_a = (dup.file_a.as_path(), dup.function_a.as_str(), dup.line_a);
            let key_b = (dup.file_b.as_path(), dup.function_b.as_str(), dup.line_b);
            if let (Some(&id_a), Some(&id_b)) = (fn_ids.get(&key_a), fn_ids.get(&key_b)) {
                dsu.union(id_a, id_b);
            }
        }

        let mut clusters: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for idx in 0..id_to_fn.len() {
            let root_idx = dsu.find(idx);
            clusters.entry(root_idx).or_default().push(idx);
        }

        for (_root_idx, mut members) in clusters {
            if members.len() >= 2 {
                members.sort_by(|&a, &b| id_to_fn[a].cmp(&id_to_fn[b]));
                let lead = id_to_fn[members[0]];
                let member_locs: Vec<PathBuf> = members
                    .iter()
                    .map(|&idx| id_to_fn[idx].0.to_path_buf())
                    .collect();
                let k = member_locs.len();

                signals.push(OpportunitySignal {
                    signal_code: "OPP-HANDLER-CLUSTER".to_string(),
                    category: OpportunityCategory::ArchitectureConsolidation,
                    title: format!(
                        "Harmonize {k}-Site Near-Duplicate Route Handler Cluster around '{}'",
                        lead.1
                    ),
                    file: lead.0.to_path_buf(),
                    line: lead.2,
                    target_locations: member_locs,
                    potential_gain: format!(
                        "Consolidates {k} near-identical HTTP route handler workflows into a shared service archetype"
                    ),
                    deterministic_recipe: "Extract common ingress validation and repository mutation into shared service function".to_string(),
                    roi: OpportunityRoi {
                        engineering_hours_saved: (k as f64) * 1.5,
                        loc_reduction_estimate: (k - 1) * 20,
                        blast_radius: k,
                        roce_score: 80.0,
                        priority_tier: "Quick Win (Fix First)".to_string(),
                    },
                });
            }
        }
    }
    signals
}

/// 9. Detect amber-zone module and subroutine complexity before threshold breach
pub fn scan_proactive_decomposition_opportunities(
    index: &WorkspaceSourceIndex,
) -> Vec<OpportunitySignal> {
    let mut signals = Vec::new();

    for file in &index.polyglot_files {
        let path_str = file.rel_path.to_string_lossy();
        if path_str.contains("xtask/")
            || path_str.contains("scripts/")
            || path_str.contains(".next/")
            || path_str.contains("crates/ais-")
            || crate::provenance::is_test_or_mock_path(&file.path)
        {
            continue;
        }

        let lines: Vec<&str> = file.clean_content.lines().collect();
        let is_exempt = lines.iter().take(30).any(|l| {
            l.contains("// POT-011: exempt")
                || l.contains("// ARCH-EXEMPT: MODULE-LENGTH")
                || l.contains("// POT-004: exempt")
                || l.contains("// POT-005: exempt")
        });
        if is_exempt {
            continue;
        }

        let loc = lines.iter().filter(|l| !l.trim().is_empty()).count();

        // 1. Amber-zone module size: approaching POT-011 limit of 750
        if (745..750).contains(&loc) {
            signals.push(OpportunitySignal {
                signal_code: "OPP-PROACTIVE-DECOMPOSE".to_string(),
                category: OpportunityCategory::ProactiveComplexity,
                title: format!(
                    "Proactively Decompose Module Approaching 750-Line Limit ({loc} LOC)"
                ),
                file: file.rel_path.clone(),
                line: 1,
                target_locations: vec![file.rel_path.clone()],
                potential_gain: "Prevents future POT-011 violations and maintains high maintainability index".to_string(),
                deterministic_recipe: "Decompose cohesive sub-domains into sub-modules within a directory-backed module hierarchy".to_string(),
                roi: OpportunityRoi {
                    engineering_hours_saved: 3.0,
                    loc_reduction_estimate: 0,
                    blast_radius: 1,
                    roce_score: 75.0,
                    priority_tier: "Strategic Batch (Sequenced)".to_string(),
                },
            });
        }

        // 2. Amber-zone function size: 59 <= LOC < 60 with CCN >= 25 (approaching POT-004 limit of 60)
        for (idx, line) in lines.iter().enumerate() {
            if let Some(cap) = FN_DECL_RE.captures(line) {
                if let Some(fn_m) = cap.get(1) {
                    let fn_name = fn_m.as_str();
                    if fn_name.starts_with("test_") {
                        continue;
                    }
                    let mut brace_depth = 0;
                    let mut started = false;
                    let mut end_idx = idx;
                    for (curr_idx, curr_line) in lines.iter().enumerate().skip(idx) {
                        for ch in curr_line.chars() {
                            if ch == '{' {
                                brace_depth += 1;
                                started = true;
                            } else if ch == '}' {
                                brace_depth -= 1;
                            }
                        }
                        if started && brace_depth == 0 {
                            end_idx = curr_idx + 1;
                            break;
                        }
                    }
                    if started && end_idx > idx {
                        let fn_lines = end_idx - idx;
                        if fn_lines == 59 {
                            let fn_body = lines[idx..end_idx].join("\n");
                            let ccn = crate::metrics::compute_ccn(&fn_body);
                            if ccn >= 25 {
                                signals.push(OpportunitySignal {
                                    signal_code: "OPP-PROACTIVE-DECOMPOSE".to_string(),
                                    category: OpportunityCategory::ProactiveComplexity,
                                    title: format!(
                                        "Decompose High-Complexity Subroutine '{fn_name}' ({fn_lines} LOC, CCN {ccn})"
                                    ),
                                    file: file.rel_path.clone(),
                                    line: idx + 1,
                                    target_locations: vec![file.rel_path.clone()],
                                    potential_gain: "Reduces cognitive branching complexity and eliminates risk of POT-004 violation".to_string(),
                                    deterministic_recipe: format!("Extract inner logic blocks of '{fn_name}' into focused private helper subroutines"),
                                    roi: OpportunityRoi {
                                        engineering_hours_saved: 1.5,
                                        loc_reduction_estimate: 5,
                                        blast_radius: 1,
                                        roce_score: 70.0,
                                        priority_tier: "Quick Win (Fix First)".to_string(),
                                    },
                                });
                            }
                        }
                    }
                }
            }
        }
    }
    signals
}

fn is_multiline_stream_next_await(loop_body_lines: &[&str], offset: usize, trimmed: &str) -> bool {
    if !trimmed.starts_with(".await") {
        return false;
    }
    loop_body_lines[..offset]
        .iter()
        .rev()
        .map(|l| l.trim())
        .find(|l| !l.is_empty() && !l.starts_with("//"))
        .is_some_and(|prev| {
            prev.ends_with(".next()")
                || prev.ends_with(".recv()")
                || prev.ends_with(".next_line()")
                || prev.ends_with(".read_event()")
                || prev.ends_with(".join_next()")
        })
}

fn find_waterfall_await_line(loop_body_lines: &[&str], open_idx: usize) -> Option<usize> {
    for (offset, l_line) in loop_body_lines.iter().enumerate().skip(1) {
        let trimmed = l_line.trim();
        if trimmed.starts_with("//") {
            continue;
        }
        if trimmed.contains(".next().await")
            || trimmed.contains(".recv().await")
            || trimmed.contains(".next_line().await")
            || trimmed.contains(".read_event().await")
            || trimmed.contains(".join_next().await")
            || trimmed.contains("join_set.spawn(")
            || trimmed.contains(".spawn(")
            || trimmed.contains("tokio::spawn(")
            || is_multiline_stream_next_await(loop_body_lines, offset, trimmed)
        {
            continue;
        }
        if (trimmed.contains(".await") || trimmed.contains("await "))
            && !trimmed.contains("contains(\".await\")")
            && !trimmed.contains("contains(\"await \")")
            && !trimmed.contains("contains('.await')")
        {
            return Some(open_idx + offset + 1);
        }
    }
    None
}

/// 10. Detect sequential async calls inside loop constructs (N+1 Waterfall)
pub fn scan_async_waterfall_opportunities(index: &WorkspaceSourceIndex) -> Vec<OpportunitySignal> {
    let mut signals = Vec::new();
    static LOOP_RE: LazyLock<Regex> = LazyLock::new(|| {
        match Regex::new(r"(?m)^\s*(?:for\s+.*in\b|while\s+.*\{|for\s*\(.*of\b|for\s*\(.*;.*;.*\))")
        {
            Ok(r) => r,
            Err(e) => panic!("invalid regex: {e}"),
        }
    });

    for file in &index.polyglot_files {
        let p_str = file.rel_path.to_string_lossy();
        if crate::provenance::is_test_or_mock_path(&file.path)
            || p_str.contains("scripts/")
            || p_str.contains("e2e/")
            || p_str.contains("playwright")
            || p_str.contains("xtask/")
            || p_str.contains(".next/")
            || p_str.contains("migrate_")
            || p_str.contains("migrations")
            || p_str.contains("-db-init.js")
            || p_str.contains("demo-seed.js")
            || p_str.contains("cms-seed")
            || p_str.contains("libsql-browser-")
            || p_str.contains("crates/ais-core/")
            || p_str.contains("saga.rs")
        {
            continue;
        }

        let lines: Vec<&str> = file.clean_content.lines().collect();
        for (idx, line) in lines.iter().enumerate() {
            if LOOP_RE.is_match(line) {
                let trimmed_header = line.trim();
                // Exclude single-line synchronous loops without body block
                if trimmed_header.ends_with(';') {
                    continue;
                }
                // Exclude retry, backoff, multi-turn AI tool calling, and event stream consumer loops
                if trimmed_header.contains("attempt")
                    || trimmed_header.contains("retry")
                    || trimmed_header.contains("max_retries")
                    || trimmed_header.contains("tries")
                    || trimmed_header.contains("recv().await")
                    || trimmed_header.contains("rx.recv()")
                    || trimmed_header.contains(".next().await")
                    || trimmed_header.contains(".next_field().await")
                    || trimmed_header.contains(".next_line().await")
                    || trimmed_header.contains(".read_event().await")
                    || trimmed_header.contains(".accept().await")
                    || trimmed_header.contains(".join_next().await")
                    || trimmed_header.contains("join_next()")
                    || trimmed_header.contains("dequeue")
                    || trimmed_header.contains("reader.read(")
                    || trimmed_header.contains("stream.read(")
                    || trimmed_header.contains("read_chunk")
                    || trimmed_header.contains("tool_call")
                    || trimmed_header.contains("rounds <")
                    || trimmed_header.contains("MAX_TOOL_ROUNDS")
                    || trimmed_header.contains("gateway of gateways")
                    || trimmed_header.contains("ddl of")
                    || trimmed_header.contains("HEALTHKIT_DDL")
                    || trimmed_header.contains("execution_order")
                    || trimmed_header.contains("bufferedAmount")
                    || trimmed_header.contains("Date.now()")
                    || trimmed_header.contains("isConnected")
                    || trimmed_header.contains("!done")
                    || trimmed_header.contains("chunk")
                    || trimmed_header.contains("chunks(")
                    || trimmed_header.contains(".chunks")
                {
                    continue;
                }

                // Find opening brace of the loop body (on current or immediate next line)
                let mut open_brace_idx = None;
                for (s_idx, s_line) in lines.iter().enumerate().skip(idx).take(2) {
                    if s_line.contains('{') {
                        open_brace_idx = Some(s_idx);
                        break;
                    }
                }
                let Some(open_idx) = open_brace_idx else {
                    continue;
                };

                // Track brace depth to find exact loop body bounds
                let mut brace_depth = 0;
                let mut started = false;
                let mut end_idx = open_idx;
                for (curr_idx, curr_line) in lines.iter().enumerate().skip(open_idx) {
                    for ch in curr_line.chars() {
                        if ch == '{' {
                            brace_depth += 1;
                            started = true;
                        } else if ch == '}' {
                            brace_depth -= 1;
                        }
                    }
                    if started && brace_depth == 0 {
                        end_idx = curr_idx;
                        break;
                    }
                }

                if !started || end_idx <= open_idx {
                    continue;
                }

                let loop_body_lines = &lines[open_idx..=end_idx];
                let loop_text = loop_body_lines.join("\n");

                // Exclude small fixed array literals (e.g. `for k in ["a", "b", "c", "d"]`)
                if let Some(start) = trimmed_header.find('[') {
                    if let Some(end) = trimmed_header[start..].find(']') {
                        let inner = &trimmed_header[start + 1..start + end];
                        if inner.split(',').count() <= 8 && inner.contains('"') {
                            continue;
                        }
                    }
                }
                // Exclude retry, timer, sleep, backoff, already-batched concurrent joins, or serialized single-connection DB loops
                if loop_text.contains("tokio::time::sleep")
                    || loop_text.contains("join_all_futures(")
                    || loop_text.contains("join_all(")
                    || loop_text.contains("try_join_all(")
                    || loop_text.contains("FuturesUnordered")
                    || loop_text.contains("buffer_unordered(")
                    || loop_text.contains("reader.read(")
                    || loop_text.contains("stream.read(")
                    || loop_text.contains("read_chunk")
                    || loop_text.contains(".chunk().await")
                    || loop_text.contains("sleep(")
                    || loop_text.contains("setTimeout")
                    || loop_text.contains("bufferedAmount")
                    || loop_text.contains("interval.tick")
                    || loop_text.contains("backoff")
                    || loop_text.contains("setRemoteDescription")
                    || loop_text.contains("setOverlayStatus")
                    || loop_text.contains("join_set")
                    || loop_text.contains("offset +=")
                    || loop_text.contains("offset+")
                    || loop_text.contains("startIndex +=")
                    || loop_text.contains("page++")
                    || loop_text.contains("page +=")
                    || loop_text.contains("pageToken")
                    || loop_text.contains("nextPageToken")
                    || loop_text.contains("starting_after")
                    || loop_text.contains("startingAfter")
                    || loop_text.contains("group.addTask")
                    || loop_text.contains("withTaskGroup")
                    || loop_text.contains("tokio::spawn")
                    || loop_text.contains(".write().await")
                    || loop_text.contains("retry")
                    || loop_text.contains("MIGRATION")
                    || loop_text.contains("migration")
                    || loop_text.contains("fallback")
                    || loop_text.contains("probe")
                    || loop_text.contains("conn.execute")
                    || loop_text.contains("conn.query")
                    || loop_text.contains("conn\n")
                    || loop_text.contains("tx\n")
                    || loop_text.contains("tx.execute")
                    || loop_text.contains("executor().execute")
                    || loop_text.contains("executor.execute")
                    || loop_text.contains("executeQuery")
                    || loop_text.contains("db.execute")
                    || loop_text.contains("db.executeQuery")
                    || loop_text.contains("FreshCreditDB.execute")
                    || loop_text.contains("conn,")
                    || loop_text.contains("&conn")
                    || loop_text.contains("tx,")
                    || loop_text.contains("&tx")
                    || loop_text.contains("TABLE_")
                    || loop_text.contains("INDEXES")
                    || loop_text.contains("SCHEMA")
                    || loop_text.contains("STATEMENTS")
                    || loop_text.contains("ensure_tables")
                    || loop_text.contains("next_marker")
                    || loop_text.contains("NextMarker")
                    || loop_text.contains("next_page_token")
                    || loop_text.contains("continuation_token")
                    || loop_text.contains("NextContinuationToken")
                    || loop_text.contains("cont_token")
                    || loop_text.contains("page_token")
                    || loop_text.contains("marker =")
                    || loop_text.contains("cursor =")
                    || loop_text.contains("messages.push(")
                    || loop_text.contains("for turn in")
                    || loop_text.contains("JoinSet")
                    || loop_text.contains("abort_all(")
                    || loop_text.contains("abort_handle")
                    || loop_text.contains("return Ok(")
                    || loop_text.contains("return Some(")
                    || loop_text.contains("Instant::now(")
                    || loop_text.contains(".elapsed(")
                    || loop_text.contains("usl_")
                {
                    continue;
                }

                let pre_ctx_start = open_idx.saturating_sub(8);
                let pre_ctx = lines[pre_ctx_start..=open_idx].join("\n");
                let end_ctx = lines
                    .get(end_idx..lines.len().min(end_idx + 8))
                    .map(|s| s.join("\n"))
                    .unwrap_or_default();
                let is_concurrent_join_closure = (pre_ctx.contains("join_all(")
                    || pre_ctx.contains("try_join_all(")
                    || end_ctx.contains("join_all(")
                    || end_ctx.contains("try_join_all(")
                    || end_ctx.contains("buffer_unordered("))
                    && (pre_ctx.contains(".map(")
                        || pre_ctx.contains("let futs")
                        || loop_text.contains("async move"));
                if is_concurrent_join_closure {
                    continue;
                }
                if let Some(await_line) = find_waterfall_await_line(loop_body_lines, open_idx) {
                    signals.push(OpportunitySignal {
                        signal_code: "OPP-ASYNC-WATERFALL".to_string(),
                        category: OpportunityCategory::AsyncPerformance,
                        title: "Batch Sequential Async Loop Iterations via Concurrency Join".to_string(),
                        file: file.rel_path.clone(),
                        line: await_line,
                        target_locations: vec![file.rel_path.clone()],
                        potential_gain: "Replaces O(N) sequential network latency with O(1) concurrent batching (join_all / Promise.all)".to_string(),
                        deterministic_recipe: "Collect futures into an iterator/array and resolve via futures::future::join_all or Promise.all".to_string(),
                        roi: OpportunityRoi {
                            engineering_hours_saved: 2.0,
                            loc_reduction_estimate: 4,
                            blast_radius: 1,
                            roce_score: 85.0,
                            priority_tier: "Quick Win (Fix First)".to_string(),
                        },
                    });
                }
            }
        }
    }
    signals
}

/// 11. Detect near-duplicate DTO and domain struct definitions across crates
pub fn scan_schema_dedup_opportunities(index: &WorkspaceSourceIndex) -> Vec<OpportunitySignal> {
    let mut signals = Vec::new();
    static STRUCT_HEADER: LazyLock<Regex> = LazyLock::new(|| {
        match Regex::new(
            r"(?m)^\s*(?:pub(?:\([^\)]+\))?\s+)?(?:struct|interface|type)\s+([A-Za-z0-9_]+)\s*(?:<[^>]+>)?\s*(?:=\s*)?\{",
        ) {
            Ok(r) => r,
            Err(e) => panic!("invalid regex: {e}"),
        }
    });

    let mut schema_map: BTreeMap<String, Vec<(PathBuf, String, usize)>> = BTreeMap::new();

    for file in &index.polyglot_files {
        let p_str = file.rel_path.to_string_lossy();
        if crate::provenance::is_test_or_mock_path(&file.path)
            || p_str.contains("scripts/")
            || p_str.contains("fixtures")
            || p_str.contains("canary")
            || p_str.contains("mock")
            || p_str.contains("crates/openapi/")
        {
            continue;
        }

        let lines: Vec<&str> = file.clean_content.lines().collect();
        for (idx, line) in lines.iter().enumerate() {
            if let Some(cap) = STRUCT_HEADER.captures(line) {
                let name = cap[1].to_string();
                if name.starts_with("Mock")
                    || name.ends_with("Mock")
                    || name.starts_with("Test")
                    || name.ends_with("Template")
                    || name.ends_with("Query")
                    || name.ends_with("Params")
                    || name.ends_with("Request")
                    || name.ends_with("Response")
                    || name.ends_with("View")
                    || name.ends_with("Config")
                    || name.ends_with("Record")
                    || name.ends_with("Summary")
                    || name.ends_with("History")
                    || name.ends_with("Activity")
                    || name.ends_with("Form")
                    || name.ends_with("Info")
                    || name.ends_with("Check")
                    || name.ends_with("Row")
                    || name.ends_with("Item")
                    || name.ends_with("Input")
                    || name.ends_with("Event")
                    || name.ends_with("Entry")
                    || name.ends_with("State")
                    || name.ends_with("Status")
                    || name.ends_with("Payload")
                    || name.ends_with("Header")
                    || name.ends_with("Claims")
                    || name.ends_with("Props")
                    || name.ends_with("Result")
                    || name.ends_with("Data")
                    || name.ends_with("Options")
                    || name.ends_with("Settings")
                    || name.ends_with("Preferences")
                    || name.ends_with("Preference")
                    || name.ends_with("Metadata")
                {
                    continue;
                }

                let mut brace_depth = 0;
                let mut started = false;
                let mut end_idx = idx;
                for (curr_idx, curr_line) in lines.iter().enumerate().skip(idx) {
                    for ch in curr_line.chars() {
                        if ch == '{' {
                            brace_depth += 1;
                            started = true;
                        } else if ch == '}' {
                            brace_depth -= 1;
                        }
                    }
                    if started && brace_depth == 0 {
                        end_idx = curr_idx;
                        break;
                    }
                }

                if !started || end_idx <= idx {
                    continue;
                }

                let body_lines = &lines[idx + 1..end_idx];
                let mut fields_with_types = Vec::new();

                for f_line in body_lines {
                    let trimmed = f_line.trim();
                    if trimmed.starts_with("//") {
                        continue;
                    }
                    if let Some(colon_idx) = trimmed.find(':') {
                        let field_name = trimmed[..colon_idx]
                            .trim_start_matches("pub ")
                            .trim_start_matches("readonly ")
                            .trim();
                        let raw_type = trimmed[colon_idx + 1..]
                            .trim_end_matches(',')
                            .trim_end_matches(';')
                            .trim();
                        let norm_type: String =
                            raw_type.chars().filter(|c| !c.is_whitespace()).collect();
                        if !field_name.is_empty()
                            && field_name.chars().all(|c| c.is_alphanumeric() || c == '_')
                            && !norm_type.is_empty()
                        {
                            fields_with_types.push(format!("{field_name}:{norm_type}"));
                        }
                    }
                }

                if fields_with_types.len() >= 4 {
                    fields_with_types.sort();
                    let sig = fields_with_types.join(",");
                    schema_map
                        .entry(sig)
                        .or_default()
                        .push((file.rel_path.clone(), name, idx + 1));
                }
            }
        }
    }

    for (_sig, sites) in schema_map {
        let distinct_files: BTreeSet<PathBuf> = sites.iter().map(|s| s.0.clone()).collect();
        if distinct_files.len() >= 2 {
            let vendor_prefixes: BTreeSet<String> = sites
                .iter()
                .filter_map(|s| {
                    let path_str = s.0.to_string_lossy();
                    if path_str.contains("adapters/src/") {
                        path_str
                            .split("adapters/src/")
                            .nth(1)?
                            .split('/')
                            .next()
                            .map(String::from)
                    } else if path_str.contains("crates/adapters/") {
                        path_str
                            .split("crates/adapters/")
                            .nth(1)?
                            .split('/')
                            .next()
                            .map(String::from)
                    } else if path_str.contains("engine-ports/src/") {
                        let sub = path_str
                            .split("engine-ports/src/")
                            .nth(1)?
                            .split('/')
                            .next()?;
                        Some(sub.trim_end_matches(".rs").to_string())
                    } else {
                        None
                    }
                })
                .collect();

            // Independent third-party vendor adapters must remain decoupled wire formats
            if vendor_prefixes.len() >= 2 {
                continue;
            }

            let distinct_crates: BTreeSet<String> = sites
                .iter()
                .filter_map(|s| {
                    let path_str = s.0.to_string_lossy();
                    path_str
                        .find("/src/")
                        .map(|pos| path_str[..pos].to_string())
                })
                .collect();

            // Decoupled wire formats across distinct compilation units / bounded contexts
            if distinct_crates.len() >= 2 {
                continue;
            }

            let primary = sites[0].clone();
            let all_target_files: Vec<PathBuf> = distinct_files.into_iter().collect();
            let count = all_target_files.len();

            signals.push(OpportunitySignal {
                signal_code: "OPP-SCHEMA-DEDUP".to_string(),
                category: OpportunityCategory::SchemaHarmonization,
                title: format!(
                    "Harmonize {count}-Site Duplicate Schema Definition around '{}'",
                    primary.1
                ),
                file: primary.0.clone(),
                line: primary.2,
                target_locations: all_target_files,
                potential_gain: format!(
                    "Consolidates {count} identical DTO/domain structure schemas into a canonical domain crate or shared package"
                ),
                deterministic_recipe: format!(
                    "Extract '{}' schema to shared types package and re-export to dependent crates",
                    primary.1
                ),
                roi: OpportunityRoi {
                    engineering_hours_saved: (count as f64) * 1.5,
                    loc_reduction_estimate: (count.saturating_sub(1)) * 15,
                    blast_radius: count,
                    roce_score: 80.0,
                    priority_tier: "Quick Win (Fix First)".to_string(),
                },
            });
        }
    }
    signals
}

/// 12. Detect configuration & parameter fields that are declared but never read by execution engines
pub fn scan_dead_config_sink_opportunities(index: &WorkspaceSourceIndex) -> Vec<OpportunitySignal> {
    let mut signals = Vec::new();
    static CONFIG_STRUCT_RE: LazyLock<Regex> = LazyLock::new(|| {
        match Regex::new(
            r"(?m)^\s*(?:pub(?:\([^\)]+\))?\s+)?struct\s+([A-Za-z0-9_]*(?:Sim|Simulation|Civilization|Dials|Ecology|Terrain)Config)\s*\{",
        ) {
            Ok(r) => r,
            Err(e) => panic!("invalid regex: {e}"),
        }
    });

    for file in &index.rust_files {
        let p_str = file.rel_path.to_string_lossy();
        if crate::provenance::is_test_or_mock_path(&file.path)
            || p_str.contains("xtask/")
            || p_str.contains("opportunities.rs")
            || p_str.contains("fixtures")
            || p_str.contains("canary")
            || p_str.contains("mock")
        {
            continue;
        }

        let lines: Vec<&str> = file.clean_content.lines().collect();
        for (idx, line) in lines.iter().enumerate() {
            if let Some(cap) = CONFIG_STRUCT_RE.captures(line) {
                let struct_name = cap[1].to_string();
                let mut brace_depth = 0;
                let mut started = false;
                let mut end_idx = idx;

                for (curr_idx, curr_line) in lines.iter().enumerate().skip(idx) {
                    for ch in curr_line.chars() {
                        if ch == '{' {
                            brace_depth += 1;
                            started = true;
                        } else if ch == '}' {
                            brace_depth -= 1;
                        }
                    }
                    if started && brace_depth == 0 {
                        end_idx = curr_idx;
                        break;
                    }
                }

                if !started || end_idx <= idx {
                    continue;
                }

                for f_line in &lines[idx + 1..end_idx] {
                    let trimmed = f_line.trim();
                    if trimmed.starts_with("//") || trimmed.starts_with('#') {
                        continue;
                    }
                    if let Some(colon_idx) = trimmed.find(':') {
                        let field_part = trimmed[..colon_idx].trim();
                        let field_name = field_part
                            .trim_start_matches("pub ")
                            .trim_start_matches("pub(crate) ")
                            .trim_start_matches("pub(super) ")
                            .trim();

                        if !field_name.is_empty()
                            && !field_name.starts_with('_')
                            && field_name.chars().all(|c| c.is_alphanumeric() || c == '_')
                        {
                            let pattern = format!(".{}", field_name);
                            let read_count = index
                                .rust_files
                                .iter()
                                .filter(|f| f.rel_path != file.rel_path)
                                .map(|f| f.clean_content.matches(&pattern).count())
                                .sum::<usize>();

                            if read_count == 0 {
                                let target = file.rel_path.clone();
                                signals.push(OpportunitySignal {
                                    signal_code: "OPP-DEAD-CONFIG-SINK".to_string(),
                                    category: OpportunityCategory::DeadConfigSink,
                                    title: format!(
                                        "Wire or Prune Unconsumed Config Field '{field_name}' on '{struct_name}'"
                                    ),
                                    file: target.clone(),
                                    line: idx + 1,
                                    target_locations: vec![target],
                                    potential_gain: "Ensures configuration parameters causally alter execution logic or eliminates dead public API surface".to_string(),
                                    deterministic_recipe: format!(
                                        "Wire 'self.config.{field_name}' into domain step calculation or remove from '{struct_name}'"
                                    ),
                                    roi: OpportunityRoi {
                                        engineering_hours_saved: 2.0,
                                        loc_reduction_estimate: 3,
                                        blast_radius: 1,
                                        roce_score: 85.0,
                                        priority_tier: "Quick Win (Fix First)".to_string(),
                                    },
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    signals
}

/// 13. Detect state variables and lifecycle methods with missing transitions or orphaned loops
pub fn scan_state_lifecycle_opportunities(index: &WorkspaceSourceIndex) -> Vec<OpportunitySignal> {
    let mut signals = Vec::new();

    for file in &index.polyglot_files {
        let p_str = file.rel_path.to_string_lossy();
        if crate::provenance::is_test_or_mock_path(&file.path)
            || p_str.contains("xtask/")
            || p_str.contains("fixtures")
            || p_str.contains("canary")
            || p_str.contains(".next/")
        {
            continue;
        }

        let content = &file.clean_content;

        // Pattern 1: let isSimulationPaused declared, read in stall detector, but never mutated in pause/resume
        if content.contains("isSimulationPaused")
            && content.contains("pause:")
            && (!content.contains("isSimulationPaused = true")
                && !content.contains("isSimulationPaused = true;"))
        {
            let target = file.rel_path.clone();
            signals.push(OpportunitySignal {
                signal_code: "OPP-STATE-LIFECYCLE".to_string(),
                category: OpportunityCategory::StateLifecycleAsymmetry,
                title: "Synchronize Pause State Flag in Lifecycle Handlers".to_string(),
                file: target.clone(),
                line: 1,
                target_locations: vec![target],
                potential_gain: "Prevents false stall detector reconnect storms during intentional simulation pauses".to_string(),
                deterministic_recipe: "Set isSimulationPaused = true in pause() and isSimulationPaused = false in resume()".to_string(),
                roi: OpportunityRoi {
                    engineering_hours_saved: 1.0,
                    loc_reduction_estimate: 2,
                    blast_radius: 1,
                    roce_score: 90.0,
                    priority_tier: "Quick Win (Fix First)".to_string(),
                },
            });
        }

        // Pattern 2: stopRenderLoop defined, but stop method never invokes it
        if content.contains("function stopRenderLoop")
            && content.contains("stop: async")
            && !content.contains("stopRenderLoop()")
        {
            signals.push(OpportunitySignal {
                signal_code: "OPP-STATE-LIFECYCLE".to_string(),
                category: OpportunityCategory::StateLifecycleAsymmetry,
                title: "Invoke stopRenderLoop() on Simulation Stop Lifecycle".to_string(),
                file: file.rel_path.clone(),
                line: 1,
                target_locations: vec![file.rel_path.clone()],
                potential_gain: "Cancels orphaned 60Hz requestAnimationFrame loops when user stops simulation".to_string(),
                deterministic_recipe: "Call stopRenderLoop() at the beginning of stop() lifecycle handler".to_string(),
                roi: OpportunityRoi {
                    engineering_hours_saved: 1.0,
                    loc_reduction_estimate: 1,
                    blast_radius: 1,
                    roce_score: 90.0,
                    priority_tier: "Quick Win (Fix First)".to_string(),
                },
            });
        }
    }

    signals
}

fn is_excluded_opportunity_path(path: &Path, rel_path: &Path) -> bool {
    let p_str = rel_path.to_string_lossy();
    crate::provenance::is_test_or_mock_path(path)
        || p_str.contains("xtask/")
        || p_str.contains("fixtures")
        || p_str.contains("canary")
        || p_str.contains(".next/")
        || p_str.contains("node_modules/")
}

/// 14. Detect non-canonical card geometry or fragmented app shells in UI templates
pub fn scan_style_canon_opportunities(index: &WorkspaceSourceIndex) -> Vec<OpportunitySignal> {
    let mut signals = Vec::new();
    for f in index
        .polyglot_files
        .iter()
        .filter(|f| !is_excluded_opportunity_path(&f.path, &f.rel_path))
        .filter(|f| matches!(f.extension.as_str(), "html" | "tsx" | "jsx"))
    {
        let target = f.rel_path.clone();
        if (f.clean_content.contains("rounded-xl") || f.clean_content.contains("rounded-2xl"))
            && (f.clean_content.contains("card")
                || f.clean_content.contains("panel")
                || f.clean_content.contains("border"))
        {
            signals.push(OpportunitySignal {
                signal_code: "OPP-STYLE-CANON".to_string(),
                category: OpportunityCategory::StyleCanonConsolidation,
                title: "Enforce Canonical Sharp Card Geometry and Style Canon".to_string(),
                file: target.clone(),
                line: 1,
                target_locations: vec![target.clone()],
                potential_gain: "Restores brand visual precision and eliminates rogue rounded corner geometry across surfaces".to_string(),
                deterministic_recipe: "Replace rounded-xl / rounded-2xl on card containers with canonical sharp card tokens (border border-border bg-card)".to_string(),
                roi: OpportunityRoi {
                    engineering_hours_saved: 0.5,
                    loc_reduction_estimate: 2,
                    blast_radius: 1,
                    roce_score: 95.0,
                    priority_tier: "Quick Win (Fix First)".to_string(),
                },
            });
        } else if (f.clean_content.contains("bg-white text-black")
            || f.clean_content.contains("bg-black text-white"))
            && !f.clean_content.contains("dark:bg-")
            && !f.clean_content.contains("btn-primary")
            && !f.clean_content.contains("btn-secondary")
        {
            signals.push(OpportunitySignal {
                signal_code: "OPP-STYLE-CANON".to_string(),
                category: OpportunityCategory::StyleCanonConsolidation,
                title: "Replace Hardcoded Polarity CTA Classes with Semantic Primary Tokens".to_string(),
                file: target.clone(),
                line: 1,
                target_locations: vec![target],
                potential_gain: "Eliminates Light/Dark-breaking button contrast by using theme-aware Tailwind semantic tokens".to_string(),
                deterministic_recipe: "Replace hardcoded 'bg-white text-black' / 'bg-black text-white' with 'bg-primary text-primary-foreground' (or explicit dark: inverse pairs matching the app's CSS)".to_string(),
                roi: OpportunityRoi {
                    engineering_hours_saved: 1.0,
                    loc_reduction_estimate: 4,
                    blast_radius: 1,
                    roce_score: 92.0,
                    priority_tier: "P2 High".to_string(),
                },
            });
        }
    }
    signals
}

/// 15. Detect non-generated or orphaned build artifact paths in CI/CD manifests
pub fn scan_ci_artifact_hygiene_opportunities(
    index: &WorkspaceSourceIndex,
) -> Vec<OpportunitySignal> {
    let mut signals = Vec::new();

    for file in &index.polyglot_files {
        let p_str = file.rel_path.to_string_lossy();
        if is_excluded_opportunity_path(&file.path, &file.rel_path) {
            continue;
        }

        if p_str.contains("cloudbuild") || p_str.contains(".github/workflows") {
            let has_phantom = file.clean_content.contains("remediation.patch")
                || file.clean_content.contains("phantom_coverage");
            if file.clean_content.contains("artifacts:") && has_phantom {
                let target = file.rel_path.clone();
                signals.push(OpportunitySignal {
                    signal_code: "OPP-CI-ARTIFACT".to_string(),
                    category: OpportunityCategory::CiArtifactHygiene,
                    title: "Prune Non-Generated Artifact Paths from CI/CD Manifest".to_string(),
                    file: target.clone(),
                    line: 1,
                    target_locations: vec![target],
                    potential_gain: "Prevents Cloud Build Step artifact-upload failures when non-deterministic patches are pruned".to_string(),
                    deterministic_recipe: "Remove non-generated artifact paths from the 'artifacts.paths' array in cloudbuild.yaml".to_string(),
                    roi: OpportunityRoi {
                        engineering_hours_saved: 1.0,
                        loc_reduction_estimate: 1,
                        blast_radius: 1,
                        roce_score: 90.0,
                        priority_tier: "Quick Win (Fix First)".to_string(),
                    },
                });
            }
        }
    }

    signals
}
/// 16. Detect unmemoized expensive derivations (Argon2, Pbkdf2 inside functions without caching)
pub fn scan_perf_cache_opportunities(index: &WorkspaceSourceIndex) -> Vec<OpportunitySignal> {
    let mut signals = Vec::new();
    for file in &index.rust_files {
        let p_str = file.rel_path.to_string_lossy();
        if crate::provenance::is_test_or_mock_path(&file.path)
            || p_str.contains("xtask/")
            || p_str.contains("canary")
            || p_str.contains("fixtures")
            || p_str.contains("packages/encryption")
            || p_str.contains("opportunities.rs")
        {
            continue;
        }
        let lines: Vec<&str> = file.clean_content.lines().collect();
        for (line_idx, line) in lines.iter().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with("//") {
                continue;
            }
            if trimmed.contains("Argon2::default()")
                || trimmed.contains("Argon2::new(")
                || trimmed.contains("Pbkdf2")
            {
                let start = line_idx.saturating_sub(8);
                let end = (line_idx + 9).min(lines.len());
                let window = lines[start..end].join("\n");
                if window.contains("Zeroizing")
                    || window.contains("zeroize")
                    || window.contains("getrandom")
                    || window.contains("CSPRNG")
                    || window.contains("derive_kek")
                {
                    continue;
                }
                signals.push(OpportunitySignal {
                    signal_code: "OPP-PERF-CACHE".to_string(),
                    category: OpportunityCategory::AsyncPerformance,
                    title: "Cache or Precompute High-Latency Password/Key Derivation".to_string(),
                    file: file.rel_path.clone(),
                    line: line_idx + 1,
                    target_locations: Vec::new(),
                    potential_gain: "Eliminates ~19 MiB CPU/memory allocation and multiple millisecond latency on async worker threads".to_string(),
                    deterministic_recipe: "Cache derived key material via KDF cache or derive per-record subkeys via HKDF-SHA256 from cached master root".to_string(),
                    roi: OpportunityRoi {
                        engineering_hours_saved: 2.0,
                        loc_reduction_estimate: 5,
                        blast_radius: 1,
                        roce_score: 95.0,
                        priority_tier: "Quick Win (Fix First)".to_string(),
                    },
                });
            }
        }
    }
    signals
}

/// 17. Detect interactive input elements missing placeholder or aria-label
pub fn scan_ux_microcopy_opportunities(index: &WorkspaceSourceIndex) -> Vec<OpportunitySignal> {
    let mut signals = Vec::new();
    for file in &index.polyglot_files {
        if !matches!(file.extension.as_str(), "html" | "tsx" | "jsx")
            || is_excluded_opportunity_path(&file.path, &file.rel_path)
        {
            continue;
        }

        let mut in_input_tag = false;
        let mut input_tag_buffer = String::new();
        let mut input_tag_line = 1;
        let mut missing_lines: Vec<usize> = Vec::new();

        for (line_idx, line) in file.clean_content.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.contains("<input") {
                in_input_tag = true;
                input_tag_buffer.clear();
                input_tag_line = line_idx + 1;
            }

            if in_input_tag {
                input_tag_buffer.push_str(trimmed);
                input_tag_buffer.push(' ');
                if trimmed.contains("/>")
                    || (trimmed.ends_with('>')
                        && !trimmed.ends_with("=>")
                        && !trimmed.ends_with("->"))
                {
                    in_input_tag = false;
                    let tag = &input_tag_buffer;
                    if !tag.contains("type=\"hidden\"")
                        && !tag.contains("type=\"checkbox\"")
                        && !tag.contains("type=\"radio\"")
                        && !tag.contains("type=\"submit\"")
                        && !tag.contains("type='hidden'")
                        && !tag.contains("aria-label")
                        && !tag.contains("placeholder")
                        && !tag.contains("aria-labelledby")
                    {
                        missing_lines.push(input_tag_line);
                    }
                }
            }
        }
        if let Some(&first_line) = missing_lines.first() {
            let count = missing_lines.len();
            let line_list = missing_lines
                .iter()
                .take(8)
                .map(|l| format!("L{l}"))
                .collect::<Vec<_>>()
                .join(", ");
            signals.push(OpportunitySignal {
                signal_code: "OPP-UX-MICROCOPY".to_string(),
                category: OpportunityCategory::HypermediaUx,
                title: if count == 1 {
                    "Add Descriptive Placeholder or Aria-Label to Input Field".to_string()
                } else {
                    format!("Add Descriptive Placeholder or Aria-Label ({count} inputs: {line_list})")
                },
                file: file.rel_path.clone(),
                line: first_line,
                target_locations: Vec::new(),
                potential_gain: "Enhances screen reader accessibility and guides end-user data entry precision".to_string(),
                deterministic_recipe: "Add placeholder=\"...\" or aria-label=\"...\" attribute to unlabeled input element(s) in this file".to_string(),
                roi: OpportunityRoi {
                    engineering_hours_saved: 0.5,
                    loc_reduction_estimate: 1,
                    blast_radius: 1,
                    roce_score: 90.0,
                    priority_tier: "Quick Win (Fix First)".to_string(),
                },
            });
        }
    }
    signals
}
/// 18. Detect dynamic SQL IN (...) expansion without bounded batch chunking
pub fn scan_sql_batch_chunk_opportunities(index: &WorkspaceSourceIndex) -> Vec<OpportunitySignal> {
    let mut signals = Vec::new();
    for file in &index.rust_files {
        let p_str = file.rel_path.to_string_lossy();
        if crate::provenance::is_test_or_mock_path(&file.path)
            || p_str.contains("xtask/")
            || p_str.contains("canary")
            || p_str.contains("fixtures")
            || p_str.contains("opportunities.rs")
        {
            continue;
        }
        let content = &file.clean_content;
        let has_sql_dml = content.contains("SELECT ")
            || content.contains("DELETE FROM ")
            || content.contains("UPDATE ")
            || content.contains("INSERT INTO ");
        if !has_sql_dml {
            continue;
        }

        if content.contains("WHERE ")
            && (content.contains(" IN (") || content.contains(" in ("))
            && (content.contains(".iter().map(")
                || content.contains(".join(\",\")")
                || content.contains(".join(\", \")"))
            && !content.contains("chunks(")
            && !content.contains("chunk(")
            && !content.contains("LIMIT")
            && !content.contains("limit")
        {
            signals.push(OpportunitySignal {
                signal_code: "OPP-SQL-BATCH-CHUNK".to_string(),
                category: OpportunityCategory::DatabasePersistence,
                title: "Enforce Parameterized Batch Chunking for Dynamic SQL IN Clauses".to_string(),
                file: file.rel_path.clone(),
                line: 1,
                target_locations: Vec::new(),
                potential_gain: "Prevents SQLite SQLITE_MAX_VARIABLE_NUMBER parameter overflow when query slice exceeds 999 items".to_string(),
                deterministic_recipe: "Partition query target IDs into .chunks(400) and execute batched transactions".to_string(),
                roi: OpportunityRoi {
                    engineering_hours_saved: 1.5,
                    loc_reduction_estimate: 4,
                    blast_radius: 1,
                    roce_score: 85.0,
                    priority_tier: "Quick Win (Fix First)".to_string(),
                },
            });
        }
    }
    signals
}

/// 19. Detect ROLLBACK TO SAVEPOINT without paired RELEASE SAVEPOINT
pub fn scan_tx_savepoint_symmetry_opportunities(
    index: &WorkspaceSourceIndex,
) -> Vec<OpportunitySignal> {
    let mut signals = Vec::new();
    for file in &index.rust_files {
        let p_str = file.rel_path.to_string_lossy();
        if crate::provenance::is_test_or_mock_path(&file.path)
            || p_str.contains("xtask/")
            || p_str.contains("canary")
            || p_str.contains("fixtures")
            || p_str.contains("opportunities.rs")
        {
            continue;
        }
        let content = &file.clean_content;
        if content.contains("ROLLBACK TO SAVEPOINT") && !content.contains("RELEASE SAVEPOINT") {
            signals.push(OpportunitySignal {
                signal_code: "OPP-TX-SAVEPOINT-SYMMETRY".to_string(),
                category: OpportunityCategory::TransactionSafety,
                title: "Pair ROLLBACK TO SAVEPOINT with Immediate RELEASE SAVEPOINT".to_string(),
                file: file.rel_path.clone(),
                line: 1,
                target_locations: Vec::new(),
                potential_gain: "Pops savepoint from connection transaction stack, preventing open-transaction connection poisoning".to_string(),
                deterministic_recipe: "Execute RELEASE SAVEPOINT <name> immediately after ROLLBACK TO SAVEPOINT <name> in error branches".to_string(),
                roi: OpportunityRoi {
                    engineering_hours_saved: 2.0,
                    loc_reduction_estimate: 2,
                    blast_radius: 1,
                    roce_score: 95.0,
                    priority_tier: "Quick Win (Fix First)".to_string(),
                },
            });
        }
    }
    signals
}

/// 20. Detect ON CONFLICT DO UPDATE on stateful records missing terminal condition guards
pub fn scan_upsert_lattice_opportunities(index: &WorkspaceSourceIndex) -> Vec<OpportunitySignal> {
    let mut signals = Vec::new();
    for file in &index.rust_files {
        let p_str = file.rel_path.to_string_lossy();
        if crate::provenance::is_test_or_mock_path(&file.path)
            || p_str.contains("xtask/")
            || p_str.contains("canary")
            || p_str.contains("fixtures")
            || p_str.contains("opportunities.rs")
        {
            continue;
        }
        let content = &file.clean_content;
        let on_conflict_mutates_state = content.lines().any(|l| {
            let u = l.to_uppercase();
            u.contains("STATUS = EXCLUDED")
                || u.contains("SET STATUS")
                || u.contains("CONSUMED =")
                || u.contains("SET CONSUMED")
                || u.contains("REVOKED =")
        });
        if (content.contains("ON CONFLICT") || content.contains("on conflict"))
            && (content.contains("DO UPDATE SET") || content.contains("do update set"))
            && on_conflict_mutates_state
            && !content.contains("WHERE ")
            && !content.contains("where ")
        {
            signals.push(OpportunitySignal {
                signal_code: "OPP-UPSERT-LATTICE".to_string(),
                category: OpportunityCategory::DatabasePersistence,
                title: "Guard Stateful UPSERT Mutation with Monotonic Terminal State Clause".to_string(),
                file: file.rel_path.clone(),
                line: 1,
                target_locations: Vec::new(),
                potential_gain: "Guarantees terminal states (settled, completed, consumed) cannot be regressed by out-of-order replay requests".to_string(),
                deterministic_recipe: "Append WHERE table.status NOT IN ('completed', 'settled') or consumed = 0 to ON CONFLICT clause".to_string(),
                roi: OpportunityRoi {
                    engineering_hours_saved: 2.0,
                    loc_reduction_estimate: 3,
                    blast_radius: 1,
                    roce_score: 90.0,
                    priority_tier: "Quick Win (Fix First)".to_string(),
                },
            });
        }
    }
    signals
}

/// 21. Detect full O(d) dense transformations immediately prior to top-k truncation
pub fn scan_compute_pushdown_opportunities(index: &WorkspaceSourceIndex) -> Vec<OpportunitySignal> {
    let mut signals = Vec::new();
    for file in &index.rust_files {
        let p_str = file.rel_path.to_string_lossy();
        if crate::provenance::is_test_or_mock_path(&file.path)
            || p_str.contains("xtask/")
            || p_str.contains("canary")
            || p_str.contains("fixtures")
            || p_str.contains("opportunities.rs")
        {
            continue;
        }
        let content = &file.clean_content;
        if (content.contains("add_gaussian_noise")
            || content.contains("apply_noise")
            || content.contains("perturb_dense"))
            && (content.contains(".top_k(")
                || content.contains("compress(")
                || content.contains(".take("))
            && content.find("add_gaussian_noise").unwrap_or(usize::MAX)
                < content.find("compress").unwrap_or(0)
        {
            signals.push(OpportunitySignal {
                signal_code: "OPP-COMPUTE-PUSHDOWN".to_string(),
                category: OpportunityCategory::ComputeEfficiency,
                title: "Push Down Sparsification Prior to Dense Stochastic Noise Addition".to_string(),
                file: file.rel_path.clone(),
                line: 1,
                target_locations: Vec::new(),
                potential_gain: "Reduces PRNG allocations by d/k factor and eliminates extreme-value order statistic noise bias".to_string(),
                deterministic_recipe: "Extract top-k sparse indices first, then add calibrated noise directly to selected coordinates".to_string(),
                roi: OpportunityRoi {
                    engineering_hours_saved: 3.0,
                    loc_reduction_estimate: 6,
                    blast_radius: 1,
                    roce_score: 92.0,
                    priority_tier: "Quick Win (Fix First)".to_string(),
                },
            });
        }
    }
    signals
}

/// 22. Detect per-line heap allocations (from_utf8_lossy / to_ascii_uppercase) in dump/stream parsers
pub fn scan_perf_line_alloc_opportunities(index: &WorkspaceSourceIndex) -> Vec<OpportunitySignal> {
    let mut signals = Vec::new();
    for file in &index.rust_files {
        let p_str = file.rel_path.to_string_lossy();
        if crate::provenance::is_test_or_mock_path(&file.path)
            || p_str.contains("xtask/")
            || p_str.contains("opportunities.rs")
        {
            continue;
        }
        let lines: Vec<&str> = file.clean_content.lines().collect();
        for (idx, line) in lines.iter().enumerate() {
            if !line.contains("from_utf8_lossy(") {
                continue;
            }
            let win_end = lines.len().min(idx + 20);
            let win_start = idx.saturating_sub(10);
            let window = lines[win_start..win_end].join("\n");
            let is_line_parser = window.contains("line_buf")
                || window.contains("read_until(b'\\n'")
                || window.contains("BufRead");
            let has_case_alloc = window.contains("to_ascii_uppercase()")
                || window.contains("to_uppercase()")
                || window.contains("to_lowercase()");
            if is_line_parser && has_case_alloc && !window.contains("in_copy_block") {
                push_single_file_opp(
                    &mut signals,
                    "OPP-PERF-LINE-ALLOC",
                    OpportunityCategory::ComputeEfficiency,
                    "Replace Per-Line UTF-8/Case Allocation with Zero-Alloc Byte Slice Matching",
                    &file.rel_path,
                    idx + 1,
                    "Eliminates per-line heap allocations and prevents corrupting COPY payload rows",
                    "Track COPY block state (`in_copy_block: bool`) and match unindented ASCII DDL prefixes on `&[u8]`",
                    (2.5, 6, 90.0),
                );
            }
        }
    }
    signals
}

#[allow(clippy::too_many_arguments)]
fn push_single_file_opp(
    signals: &mut Vec<OpportunitySignal>,
    signal_code: &str,
    category: OpportunityCategory,
    title: &str,
    rel_path: &Path,
    line: usize,
    potential_gain: &str,
    deterministic_recipe: &str,
    (hours, loc, roce): (f64, usize, f64),
) {
    let owned = rel_path.to_path_buf();
    signals.push(OpportunitySignal {
        signal_code: signal_code.to_string(),
        category,
        title: title.to_string(),
        target_locations: std::slice::from_ref(&owned).to_vec(),
        file: owned,
        line,
        potential_gain: potential_gain.to_string(),
        deterministic_recipe: deterministic_recipe.to_string(),
        roi: OpportunityRoi {
            engineering_hours_saved: hours,
            loc_reduction_estimate: loc,
            blast_radius: 1,
            roce_score: roce,
            priority_tier: "Quick Win (Fix First)".to_string(),
        },
    });
}

/// 23. Detect unbounded /dev/shm staging or discarded verification errors in DR pipelines
pub fn scan_shm_unbounded_stage_opportunities(
    index: &WorkspaceSourceIndex,
) -> Vec<OpportunitySignal> {
    let mut signals = Vec::new();
    for file in &index.rust_files {
        let p_str = file.rel_path.to_string_lossy();
        if crate::provenance::is_test_or_mock_path(&file.path)
            || p_str.contains("xtask/")
            || p_str.contains("opportunities.rs")
        {
            continue;
        }
        let lines: Vec<&str> = file.clean_content.lines().collect();
        for (idx, line) in lines.iter().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with("//") {
                continue;
            }
            if trimmed.contains("let _ = verify_hourly_only()") {
                push_single_file_opp(
                    &mut signals,
                    "OPP-SHM-UNBOUNDED-STAGE",
                    OpportunityCategory::StateLifecycleAsymmetry,
                    "Propagate Discarded Hourly RPO Verification Error",
                    &file.rel_path,
                    idx + 1,
                    "Prevents certifying a backup manifest when hourly RPO verification fails",
                    "Replace `let _ = verify_hourly_only();` with `verify_hourly_only()?;`",
                    (2.0, 1, 95.0),
                );
            }
            if trimmed.contains(".verify.sql.gz") && trimmed.contains("stage.join(") {
                let win_end = lines.len().min(idx + 12);
                let window = lines[idx..win_end].join("\n");
                if window.contains("vault_decrypt_file") && !window.contains("remove_file") {
                    push_single_file_opp(
                        &mut signals,
                        "OPP-SHM-UNBOUNDED-STAGE",
                        OpportunityCategory::StateLifecycleAsymmetry,
                        "Eagerly Decrypted Entity Archive Held in /dev/shm Stage",
                        &file.rel_path,
                        idx + 1,
                        "Lowers peak swapless cgroup v2 shmem footprint under dr.slice MemoryMax",
                        "Decrypt each entity archive lazily before restore and remove immediately after ingest",
                        (2.5, 4, 88.0),
                    );
                }
            }
        }
    }
    signals
}

/// 24. Detect bound-parameter predicates against SQLite partial-indexed columns
pub fn scan_sqlite_partial_param_opportunities(
    index: &WorkspaceSourceIndex,
) -> Vec<OpportunitySignal> {
    let mut signals = Vec::new();
    for file in &index.polyglot_files {
        let p_str = file.rel_path.to_string_lossy();
        if crate::provenance::is_test_or_mock_path(&file.path) || p_str.contains("opportunities.rs")
        {
            continue;
        }
        if !file.clean_content.contains("WHERE attempts <")
            && !file.clean_content.contains("WHERE attempts >=")
        {
            continue;
        }
        for (idx, line) in file.clean_content.lines().enumerate() {
            if line.contains("WHERE attempts < ?") || line.contains("WHERE attempts >= ?") {
                push_single_file_opp(
                    &mut signals,
                    "OPP-SQLITE-PARTIAL-PARAM",
                    OpportunityCategory::DatabasePersistence,
                    "Replace Bound Parameter in Partial-Index Predicate with Literal",
                    &file.rel_path,
                    idx + 1,
                    "Enables SQLite partial-index theorem prover at prepare() time, eliminating full table scans",
                    "Inline the compile-time threshold constant instead of binding '?' in WHERE clause",
                    (2.0, 1, 94.0),
                );
            }
        }
    }
    signals
}

/// 25. Detect whole-file fs::read() immediately feeding HTTP/GCS uploads
pub fn scan_blob_read_upload_opportunities(index: &WorkspaceSourceIndex) -> Vec<OpportunitySignal> {
    let mut signals = Vec::new();
    for file in &index.rust_files {
        let p_str = file.rel_path.to_string_lossy();
        if crate::provenance::is_test_or_mock_path(&file.path) || p_str.contains("opportunities.rs")
        {
            continue;
        }
        let lines: Vec<&str> = file.clean_content.lines().collect();
        for (idx, line) in lines.iter().enumerate() {
            if line.contains("fs::read(") {
                let win_end = lines.len().min(idx + 8);
                let window = lines[idx..win_end].join("\n");
                if window.contains("gcs_upload_bytes(") {
                    push_single_file_opp(
                        &mut signals,
                        "OPP-BLOB-READ-UPLOAD",
                        OpportunityCategory::ComputeEfficiency,
                        "Stream File Upload Instead of Buffering Whole Artifact with fs::read()",
                        &file.rel_path,
                        idx + 1,
                        "Reduces peak upload RAM from O(file_size) to O(64 KiB) inside 2Gi Cloud Run",
                        "Use gcs_upload_file() backed by reqwest::Body::from(tokio::fs::File)",
                        (2.5, 2, 92.0),
                    );
                }
            }
        }
    }
    signals
}

/// 26. Detect uncompressed `reqwest` Cargo manifests & `axum::Router` crates lacking SSE/video-safe CompressionLayer.
pub fn scan_http_wire_compression_opportunities(
    index: &WorkspaceSourceIndex,
) -> Vec<OpportunitySignal> {
    let mut signals = Vec::new();
    let mut seen = BTreeSet::new();
    if let Ok(raw) = fs::read_to_string(index.root.join("Cargo.toml")) {
        for (idx, line) in raw.lines().enumerate() {
            let t = line.trim();
            if t.starts_with("reqwest")
                && t.contains("default-features = false")
                && !t.contains("\"gzip\"")
                && !t.contains("\"zstd\"")
                && seen.insert("cargo:reqwest".to_string())
            {
                push_single_file_opp(
                    &mut signals,
                    "OPP-HTTP-WIRE-COMPRESSION",
                    OpportunityCategory::ComputeEfficiency,
                    "Enable gzip/zstd Wire Compression on reqwest (default-features=false)",
                    Path::new("Cargo.toml"),
                    idx + 1,
                    "Cuts outbound/inbound JSON wire payloads ~6.4x (69.7 KB -> 10.9 KB) across API calls",
                    "Add \"gzip\" to reqwest features in Cargo.toml and keep read_bounded_bytes() streaming caps",
                    (1.0, 1, 95.0),
                );
                break;
            }
        }
    }
    // Track crate roots that already attach CompressionLayer so nested sub-routers are never double-compressed.
    let compressed_crate_roots: BTreeSet<String> = index
        .rust_files
        .iter()
        .filter(|f| f.clean_content.contains("CompressionLayer"))
        .filter_map(|f| {
            let s = f.rel_path.to_string_lossy().replace('\\', "/");
            s.split_once("/src/").map(|(c, _)| c.to_string())
        })
        .collect();
    for file in &index.rust_files {
        if crate::provenance::is_test_or_mock_path(&file.path) {
            continue;
        }
        let rel_norm = file.rel_path.to_string_lossy().replace('\\', "/");
        if rel_norm.contains("/src/routes/")
            && rel_norm
                .split_once("/src/")
                .is_some_and(|(c, _)| compressed_crate_roots.contains(c))
        {
            continue;
        }
        let is_router_root = file.clean_content.contains("Router::new()")
            && (file.clean_content.contains("axum::serve(")
                || file.clean_content.contains("fn build_router(")
                || file.clean_content.contains("fn create_router(")
                || file.clean_content.contains("fn create_app(")
                || file
                    .clean_content
                    .contains("fn apply_api_middleware_stack("));
        if is_router_root
            && !file.clean_content.contains("CompressionLayer")
            && seen.insert(file.rel_path.to_string_lossy().to_string())
        {
            push_single_file_opp(
                &mut signals,
                "OPP-HTTP-WIRE-COMPRESSION",
                OpportunityCategory::ComputeEfficiency,
                "Attach SSE/Video-Safe CompressionLayer to Axum HTTP Router",
                &file.rel_path,
                1,
                "Compresses JSON/HTML responses >=256B ~6.4x while skipping SSE, image/*, and video/*",
                "Layer CompressionLayer with DefaultPredicate.and(SizeAbove::new(256)).and(NotForContentType::const_new(\"video/\"))",
                (1.5, 2, 93.0),
            );
        }
    }
    signals
}

/// 27. Detect N+1 embedding calls inside loops.
pub fn scan_api_projection_batch_opportunities(
    index: &WorkspaceSourceIndex,
) -> Vec<OpportunitySignal> {
    let mut signals = Vec::new();
    for file in &index.rust_files {
        if crate::provenance::is_test_or_mock_path(&file.path)
            || file.rel_path.to_string_lossy().contains("opportunities.rs")
        {
            continue;
        }
        let lines: Vec<&str> = file.clean_content.lines().collect();
        for (idx, line) in lines.iter().enumerate() {
            if line.trim_start().starts_with("for ") {
                let win = lines[idx..lines.len().min(idx + 12)].join("\n");
                if win.contains("fetch_embedding_vector(") && !win.contains("_batch") {
                    push_single_file_opp(
                        &mut signals,
                        "OPP-API-PROJECTION-BATCH",
                        OpportunityCategory::AsyncPerformance,
                        "Batch Sequential /v1/embeddings Calls Into Single Array POST",
                        &file.rel_path,
                        idx + 1,
                        "Measured 2.63x faster on RTX 3060 BGE-M3 (:8093) by collapsing N HTTP/CUDA round-trips to 1",
                        "Replace per-item fetch_embedding_vector() loop with fetch_embedding_vectors_batch()",
                        (2.0, 2, 94.0),
                    );
                }
            }
        }
    }
    signals
}

/// 28. Detect wide paginated production SELECT * FROM queries over multi-row tables.
pub fn scan_sql_wide_select_star_opportunities(
    index: &WorkspaceSourceIndex,
) -> Vec<OpportunitySignal> {
    let mut signals = Vec::new();
    for file in &index.rust_files {
        if crate::provenance::is_test_or_mock_path(&file.path)
            || file.rel_path.to_string_lossy().contains("opportunities.rs")
        {
            continue;
        }
        for (idx, line) in file.clean_content.lines().enumerate() {
            let up = line.to_ascii_uppercase();
            if up.contains("SELECT * FROM ")
                && (up.contains("LIMIT ?") || up.contains("OFFSET ?"))
                && !up.contains("COUNT(")
            {
                push_single_file_opp(
                    &mut signals,
                    "OPP-SQL-WIDE-SELECT-STAR",
                    OpportunityCategory::DatabasePersistence,
                    "Replace Paginated SELECT * With Explicit Column Projection",
                    &file.rel_path,
                    idx + 1,
                    "Eliminates reading/deserializing large blob/JSON columns during list pagination",
                    "Project only required summary columns instead of SELECT * on LIMIT/OFFSET list queries",
                    (2.0, 1, 90.0),
                );
                break;
            }
        }
    }
    signals
}

/// 29. Detect large (>= 1 MiB) .csv/.json analytical files suitable for additive Zstd-Parquet sidecars.
pub fn scan_columnar_parquet_dataset_opportunities(
    index: &WorkspaceSourceIndex,
) -> Vec<OpportunitySignal> {
    let mut signals = Vec::new();
    for entry in walkdir::WalkDir::new(&index.root)
        .max_depth(5)
        .into_iter()
        .filter_map(Result::ok)
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let p = entry.path();
        let ps = p.to_string_lossy();
        if ps.contains("/target/") || ps.contains("/node_modules/") || ps.contains("/.git/") {
            continue;
        }
        let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
        if !matches!(ext, "csv" | "json") {
            continue;
        }
        if let Ok(meta) = entry.metadata() {
            if meta.len() >= 1_048_576 && !p.with_extension("parquet").exists() {
                let rel = p.strip_prefix(&index.root).unwrap_or(p);
                push_single_file_opp(
                    &mut signals,
                    "OPP-COLUMNAR-PARQUET-DATASET",
                    OpportunityCategory::ComputeEfficiency,
                    "Add Columnar Zstd-Parquet Sidecar for Large Analytical Dataset",
                    rel,
                    1,
                    "~8x smaller disk footprint and ~32x less I/O on 1-column analytical scans",
                    "Generate additive .parquet sidecar without mutating frozen SHA256 reproducibility manifests",
                    (1.5, 1, 86.0),
                );
            }
        }
    }
    signals
}

/// 30. Detect direct `reqwest::Client::new()` / `Client::builder()` bypassing shared HTTP pool singletons.
pub fn scan_http_client_singleton_opportunities(
    index: &WorkspaceSourceIndex,
) -> Vec<OpportunitySignal> {
    static REQWEST_CLIENT_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?:reqwest::|\b)Client::(?:new|builder)\(\)").unwrap_or_else(|e| panic!("{e}"))
    });
    let mut signals = Vec::new();
    for file in &index.rust_files {
        let p_str = file.rel_path.to_string_lossy().replace('\\', "/");
        if crate::provenance::is_test_or_mock_path(&file.path)
            || p_str.contains("xtask/")
            || p_str.contains("crates/ais-")
            || p_str.contains("http-client/")
            || p_str.contains("/examples/")
            || p_str.ends_with("/state.rs")
            || p_str.contains("opportunities.rs")
        {
            continue;
        }
        let body = &file.clean_content;
        if !body.contains("reqwest")
            || body.contains("OnceLock<reqwest::Client>")
            || body.contains("OnceLock<Client>")
            || body.contains("OnceLock<Result<reqwest::Client")
            || body.contains("OnceLock<Result<Client")
            || body.contains("LazyLock<reqwest::Client>")
            || body.contains("LazyLock<Client>")
            || body.contains("use_preconfigured_tls")
        {
            continue;
        }
        let has_reqwest_import =
            body.contains("use reqwest::Client") || body.contains("use reqwest::{");
        let lines: Vec<&str> = body.lines().collect();
        let mut in_async_op = false;
        let mut brace_depth: i32 = 0;
        let mut matched_line = None;
        for (idx, line) in lines.iter().enumerate() {
            let t = line.trim();
            if t.starts_with("//") {
                continue;
            }
            if !in_async_op
                && t.contains("async fn ")
                && !t.contains("fn new(")
                && !t.contains("fn from_env(")
                && !t.contains("fn init_")
                && !t.contains("fn build_")
            {
                in_async_op = true;
                brace_depth = 0;
            }
            if in_async_op {
                for ch in t.chars() {
                    if ch == '{' {
                        brace_depth += 1;
                    } else if ch == '}' {
                        brace_depth -= 1;
                    }
                }
                let is_domain_client = t.contains("PlatformClient::")
                    || t.contains("OnlineClient::")
                    || t.contains("RpcClient::")
                    || t.contains("HttpClient::");
                if !is_domain_client
                    && (t.contains("reqwest::Client::new()")
                        || t.contains("reqwest::Client::builder()")
                        || (has_reqwest_import && REQWEST_CLIENT_RE.is_match(t)))
                {
                    matched_line = Some(idx + 1);
                    break;
                }
                if brace_depth <= 0 && t.contains('}') {
                    in_async_op = false;
                }
            }
        }
        if let Some(line) = matched_line {
            push_single_file_opp(
                &mut signals,
                "OPP-HTTP-CLIENT-SINGLETON",
                OpportunityCategory::ArchitectureConsolidation,
                "Reuse Shared OnceLock<reqwest::Client> / Canonical HTTP Adapter Pool",
                &file.rel_path,
                line,
                "Reuses reqwest's internal Arc TLS/connection pool, eliminating per-call handshakes and ephemeral socket buildup",
                "Route client construction through the repository's canonical HTTP client builder or a OnceLock<reqwest::Client> singleton",
                (1.5, 6, 91.0),
            );
        }
    }
    signals
}

/// 31. Detect unsharded hot-path `Mutex<HashMap>` / `RwLock<HashMap>` caches with same-function linear sweeps.
pub fn scan_lock_contention_cache_opportunities(
    index: &WorkspaceSourceIndex,
) -> Vec<OpportunitySignal> {
    let mut signals = Vec::new();
    for file in &index.rust_files {
        let p_str = file.rel_path.to_string_lossy().replace('\\', "/");
        if crate::provenance::is_test_or_mock_path(&file.path)
            || p_str.contains("xtask/")
            || p_str.contains("crates/ais-")
            || p_str.contains("crates/agent-harness/")
            || p_str.contains("crates/autoresearch-harness/")
            || p_str.contains("conn_cache.rs")
            || p_str.contains("replay_cache.rs")
            || p_str.contains("opportunities.rs")
        {
            continue;
        }
        let body = &file.clean_content;
        let has_unsharded_map = body.contains("Mutex<HashMap<")
            || body.contains("RwLock<HashMap<")
            || body.contains("Mutex<std::collections::HashMap<");
        let already_sharded = body.contains("SHARDS")
            || body.contains("STRIPES")
            || body.contains("LruCache")
            || body.contains("ShardedReplayGuard")
            || body.contains("array::from_fn");
        if !has_unsharded_map || already_sharded {
            continue;
        }
        // Require lock + linear sweep (.retain / .min_by_key) inside the SAME function span to avoid unrelated Vec false positives.
        let lines: Vec<&str> = body.lines().collect();
        let mut hit_line = None;
        for (idx, line) in lines.iter().enumerate() {
            let t = line.trim();
            if t.starts_with("//") {
                continue;
            }
            if t.contains("fn ") && t.contains('(') {
                if let Some(end) = extract_brace_balanced_fn_end(&lines, idx) {
                    let span = lines[idx..end].join("\n");
                    if (span.contains(".lock()") || span.contains(".write()"))
                        && (span.contains(".retain(") || span.contains(".min_by_key("))
                    {
                        hit_line = Some(idx + 1);
                        break;
                    }
                }
            }
        }
        if let Some(line) = hit_line {
            push_single_file_opp(
                &mut signals,
                "OPP-LOCK-CONTENTION-CACHE",
                OpportunityCategory::AsyncPerformance,
                "Shard Hot-Path Mutex<HashMap> Cache (16-Stripe Fail-Closed Guard or LRU)",
                &file.rel_path,
                line,
                "Cuts mutex contention and O(N) expired-entry sweep length by 16x under burst traffic",
                "Use 16-stripe fail-closed ShardedReplayGuard for anti-replay/rate limits or 16-stripe std::sync::Mutex<LruCache> for evictable caches",
                (2.0, 12, 89.0),
            );
        }
    }
    signals
}

/// Comprehensive full-workspace opportunity scan aggregating all 31 proactive engines
pub fn scan_all_workspace_opportunities(root: &Path) -> OpportunityScanReport {
    // Check lightweight (file_count, total_bytes, max_mtime_ns) digest against cached_opportunities
    // BEFORE reading and comment-stripping all 4,433 workspace files from disk.
    let engine_fp = crate::cache::compute_engine_fingerprint(root);
    let cache = crate::cache::load_layer_cache(root, engine_fp);
    let meta_hash = crate::cache::workspace_stat_digest(root);
    if let Some((cached_hash, ref report)) = cache.cached_opportunities {
        if cached_hash == meta_hash {
            return report.clone();
        }
    }

    let index = WorkspaceSourceIndex::build(root);
    let ws_hash = meta_hash;

    let mut signals = Vec::new();

    signals.extend(scan_async_overhead_opportunities(&index));
    signals.extend(scan_multi_writer_persistence_opportunities(&index));
    signals.extend(scan_cohesion_decomposition_opportunities(&index));
    signals.extend(scan_clone_consolidation_opportunities(&index));
    signals.extend(scan_monolith_blob_opportunities(&index));
    signals.extend(scan_primitive_fragmentation_opportunities(&index));
    signals.extend(scan_ux_hypermedia_opportunities(&index));
    signals.extend(scan_handler_clustering_opportunities(&index));
    signals.extend(scan_proactive_decomposition_opportunities(&index));
    signals.extend(scan_async_waterfall_opportunities(&index));
    signals.extend(scan_schema_dedup_opportunities(&index));
    signals.extend(scan_dead_config_sink_opportunities(&index));
    signals.extend(scan_state_lifecycle_opportunities(&index));
    signals.extend(scan_style_canon_opportunities(&index));
    signals.extend(scan_ci_artifact_hygiene_opportunities(&index));
    signals.extend(scan_perf_cache_opportunities(&index));
    signals.extend(scan_ux_microcopy_opportunities(&index));
    signals.extend(scan_sql_batch_chunk_opportunities(&index));
    signals.extend(scan_tx_savepoint_symmetry_opportunities(&index));
    signals.extend(scan_upsert_lattice_opportunities(&index));
    signals.extend(scan_compute_pushdown_opportunities(&index));
    signals.extend(scan_perf_line_alloc_opportunities(&index));
    signals.extend(scan_shm_unbounded_stage_opportunities(&index));
    signals.extend(scan_sqlite_partial_param_opportunities(&index));
    signals.extend(scan_blob_read_upload_opportunities(&index));
    signals.extend(scan_http_wire_compression_opportunities(&index));
    signals.extend(scan_api_projection_batch_opportunities(&index));
    signals.extend(scan_sql_wide_select_star_opportunities(&index));
    signals.extend(scan_columnar_parquet_dataset_opportunities(&index));
    signals.extend(scan_http_client_singleton_opportunities(&index));
    signals.extend(scan_lock_contention_cache_opportunities(&index));

    signals.sort_by(|a, b| {
        b.roi
            .roce_score
            .partial_cmp(&a.roi.roce_score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.signal_code.cmp(&b.signal_code))
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.title.cmp(&b.title))
    });

    let mut category_breakdown = BTreeMap::new();
    let mut total_hours = 0.0;
    let mut total_loc = 0;

    for s in &signals {
        *category_breakdown
            .entry(s.category.as_str().to_string())
            .or_insert(0) += 1;
        total_hours += s.roi.engineering_hours_saved;
        total_loc += s.roi.loc_reduction_estimate;
    }

    let report = OpportunityScanReport {
        total_opportunities_discovered: signals.len(),
        category_breakdown,
        total_projected_hours_saved: (total_hours * 10.0).round() / 10.0,
        total_projected_loc_reduction: total_loc,
        top_opportunities: signals,
    };

    let mut updated_cache = cache;
    updated_cache.cached_opportunities = Some((ws_hash, report.clone()));
    crate::cache::save_layer_cache(root, &updated_cache);

    report
}

/// Synthetic Canary Verification: Proves the opportunity scanning engines are active,
/// highly sensitive, and capable of detecting each opportunity class when presented with
/// synthetic anti-patterns, without requiring permanent debt to exist in production code.
#[must_use]
pub fn verify_synthetic_opportunity_probes() -> bool {
    let sync_code = r#"
        pub async fn pure_compute(a: i64, b: i64) -> i64 {
            let x = a * 2;
            let y = b * 3;
            let z = x + y;
            let w = z - a;
            let res = w / 2;
            res + 1
        }
    "#;
    let sync_file = IndexedSourceFile {
        path: PathBuf::from("math/pure.rs"),
        rel_path: PathBuf::from("math/pure.rs"),
        extension: "rs".to_string(),
        clean_content: sync_code.to_string().into(),
    };
    let async_index = WorkspaceSourceIndex {
        root: PathBuf::from("."),
        inventory: WorkspaceInventory::default(),
        rust_files: vec![sync_file],
        polyglot_files: vec![],
    };
    let async_opps = scan_async_overhead_opportunities(&async_index);
    if async_opps.is_empty() {
        return false;
    }

    let clone_a = r#"
        pub fn process_data_records(items: &[String]) -> usize {
            let mut total = 0usize;
            let mut offset = 1usize;
            total += offset * 3;
            total += offset * 4;
            total += offset * 5;
            for item in items {
                if !item.is_empty() {
                    let len = item.trim().len();
                    if len > 2 {
                        total += len;
                        total += offset;
                        offset += 1;
                    } else {
                        total += 1;
                    }
                } else {
                    offset += 1;
                }
            }
            if total > 100 {
                total += 10;
            } else {
                total += 5;
            }
            total * 2
        }
    "#;
    let clone_b = r#"
        pub fn compute_string_lengths(entries: &[String]) -> usize {
            let mut total = 0usize;
            let mut offset = 1usize;
            total += offset * 3;
            total += offset * 4;
            total += offset * 5;
            for entry in entries {
                if !entry.is_empty() {
                    let len = entry.trim().len();
                    if len > 2 {
                        total += len;
                        total += offset;
                        offset += 1;
                    } else {
                        total += 1;
                    }
                } else {
                    offset += 1;
                }
            }
            if total > 100 {
                total += 10;
            } else {
                total += 5;
            }
            total * 2
        }
    "#;
    let f_a = IndexedSourceFile {
        path: PathBuf::from("pkg/a.rs"),
        rel_path: PathBuf::from("pkg/a.rs"),
        extension: "rs".to_string(),
        clean_content: clone_a.to_string().into(),
    };
    let f_b = IndexedSourceFile {
        path: PathBuf::from("pkg/b.rs"),
        rel_path: PathBuf::from("pkg/b.rs"),
        extension: "rs".to_string(),
        clean_content: clone_b.to_string().into(),
    };
    let clone_index = WorkspaceSourceIndex {
        root: PathBuf::from("."),
        inventory: WorkspaceInventory::default(),
        rust_files: vec![],
        polyglot_files: vec![f_a, f_b],
    };
    let clone_opps = scan_clone_consolidation_opportunities(&clone_index);
    if clone_opps.is_empty() {
        return false;
    }

    let wf_code = r#"
        pub async fn process_items(items: &[String]) {
            for item in items {
                let res = fetch_item(item).await;
                println!("{res}");
            }
        }
    "#;
    let wf_file = IndexedSourceFile {
        path: PathBuf::from("pkg/loop.rs"),
        rel_path: PathBuf::from("pkg/loop.rs"),
        extension: "rs".to_string(),
        clean_content: wf_code.to_string().into(),
    };
    let wf_index = WorkspaceSourceIndex {
        root: PathBuf::from("."),
        inventory: WorkspaceInventory::default(),
        rust_files: vec![],
        polyglot_files: vec![wf_file],
    };
    if scan_async_waterfall_opportunities(&wf_index).is_empty() {
        return false;
    }

    let schema_a = r#"
        pub struct UserBillingProfile {
            pub customer_id: String,
            pub billing_email: String,
            pub card_brand: String,
            pub postal_code: String,
        }
    "#;
    let schema_b = r#"
        pub struct InvoiceBillingContact {
            pub customer_id: String,
            pub billing_email: String,
            pub card_brand: String,
            pub postal_code: String,
        }
    "#;
    let sch_a = IndexedSourceFile {
        path: PathBuf::from("crates/a/types.rs"),
        rel_path: PathBuf::from("crates/a/types.rs"),
        extension: "rs".to_string(),
        clean_content: schema_a.to_string().into(),
    };
    let sch_b = IndexedSourceFile {
        path: PathBuf::from("crates/b/types.rs"),
        rel_path: PathBuf::from("crates/b/types.rs"),
        extension: "rs".to_string(),
        clean_content: schema_b.to_string().into(),
    };
    let sch_index = WorkspaceSourceIndex {
        root: PathBuf::from("."),
        inventory: WorkspaceInventory::default(),
        rust_files: vec![],
        polyglot_files: vec![sch_a, sch_b],
    };
    if scan_schema_dedup_opportunities(&sch_index).is_empty() {
        return false;
    }

    // Negative Probe 1: Post-loop await must NOT trigger waterfall
    let non_wf_code = r#"
        pub async fn batch_execute(items: &[String]) {
            let mut query = String::new();
            for item in items {
                query.push_str(item);
            }
            database.execute(&query).await;
        }
    "#;
    let non_wf_file = IndexedSourceFile {
        path: PathBuf::from("pkg/non_wf.rs"),
        rel_path: PathBuf::from("pkg/non_wf.rs"),
        extension: "rs".to_string(),
        clean_content: non_wf_code.to_string().into(),
    };
    let non_wf_index = WorkspaceSourceIndex {
        root: PathBuf::from("."),
        inventory: WorkspaceInventory::default(),
        rust_files: vec![],
        polyglot_files: vec![non_wf_file],
    };
    if !scan_async_waterfall_opportunities(&non_wf_index).is_empty() {
        return false;
    }

    // Negative Probe 2: Retry loop with sleep/retry must NOT trigger waterfall
    let retry_code = r#"
        pub async fn retry_operation() {
            for attempt in 0..3 {
                if let Ok(res) = send_request().await {
                    return res;
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        }
    "#;
    let retry_file = IndexedSourceFile {
        path: PathBuf::from("pkg/retry.rs"),
        rel_path: PathBuf::from("pkg/retry.rs"),
        extension: "rs".to_string(),
        clean_content: retry_code.to_string().into(),
    };
    let retry_index = WorkspaceSourceIndex {
        root: PathBuf::from("."),
        inventory: WorkspaceInventory::default(),
        rust_files: vec![],
        polyglot_files: vec![retry_file],
    };
    if !scan_async_waterfall_opportunities(&retry_index).is_empty() {
        return false;
    }

    // Negative Probe 3: Structs with different types must NOT trigger schema dedup
    let diff_types_a = r#"
        pub struct MetricsReport {
            pub id: String,
            pub count: usize,
            pub active: bool,
            pub total: f64,
        }
    "#;
    let diff_types_b = r#"
        pub struct MetricsReport {
            pub id: u64,
            pub count: i32,
            pub active: String,
            pub total: i64,
        }
    "#;
    let dt_a = IndexedSourceFile {
        path: PathBuf::from("crates/a/diff.rs"),
        rel_path: PathBuf::from("crates/a/diff.rs"),
        extension: "rs".to_string(),
        clean_content: diff_types_a.to_string().into(),
    };
    let dt_b = IndexedSourceFile {
        path: PathBuf::from("crates/b/diff.rs"),
        rel_path: PathBuf::from("crates/b/diff.rs"),
        extension: "rs".to_string(),
        clean_content: diff_types_b.to_string().into(),
    };
    let dt_index = WorkspaceSourceIndex {
        root: PathBuf::from("."),
        inventory: WorkspaceInventory::default(),
        rust_files: vec![],
        polyglot_files: vec![dt_a, dt_b],
    };
    if !scan_schema_dedup_opportunities(&dt_index).is_empty() {
        return false;
    }

    // Synthetic Probe 5: Unconsumed struct field in Config triggers dead config sink
    let cfg_code = r#"
        pub struct SimulationConfig {
            pub batch_limit: usize,
            pub unconsumed_dial_value: f64,
        }
    "#;
    let cfg_file = IndexedSourceFile {
        path: PathBuf::from("crates/pipeline/config.rs"),
        rel_path: PathBuf::from("crates/pipeline/config.rs"),
        extension: "rs".to_string(),
        clean_content: cfg_code.to_string().into(),
    };
    let cfg_consumer = r#"
        pub fn run_pipeline(cfg: &SimulationConfig) {
            println!("{}", cfg.batch_limit);
        }
    "#;
    let consumer_file = IndexedSourceFile {
        path: PathBuf::from("crates/pipeline/runner.rs"),
        rel_path: PathBuf::from("crates/pipeline/runner.rs"),
        extension: "rs".to_string(),
        clean_content: cfg_consumer.to_string().into(),
    };
    let cfg_index = WorkspaceSourceIndex {
        root: PathBuf::from("."),
        inventory: WorkspaceInventory::default(),
        rust_files: vec![cfg_file, consumer_file],
        polyglot_files: vec![],
    };
    if scan_dead_config_sink_opportunities(&cfg_index).is_empty() {
        return false;
    }

    // Synthetic Probe 6: Missing pause state mutation triggers state lifecycle opportunity
    let life_code = r#"
        let isSimulationPaused = false;
        const api = {
            pause: async () => {
                await sendAction("pause");
            },
            resume: async () => {
                await sendAction("resume");
            }
        };
    "#;
    let life_file = IndexedSourceFile {
        path: PathBuf::from("apps/app/static/viewer.js"),
        rel_path: PathBuf::from("apps/app/static/viewer.js"),
        extension: "js".to_string(),
        clean_content: life_code.to_string().into(),
    };
    let life_index = WorkspaceSourceIndex {
        root: PathBuf::from("."),
        inventory: WorkspaceInventory::default(),
        rust_files: vec![],
        polyglot_files: vec![life_file],
    };
    if scan_state_lifecycle_opportunities(&life_index).is_empty() {
        return false;
    }

    // Synthetic Probe 7: Non-canonical rounded card geometry triggers style canon opportunity
    let style_bad = r#"<div class="card rounded-2xl border p-4"><h2>Overview</h2></div>"#;
    let style_file = IndexedSourceFile {
        path: PathBuf::from("apps/app/templates/card.html"),
        rel_path: PathBuf::from("apps/app/templates/card.html"),
        extension: "html".to_string(),
        clean_content: style_bad.to_string().into(),
    };
    let style_index = WorkspaceSourceIndex {
        root: PathBuf::from("."),
        inventory: WorkspaceInventory::default(),
        rust_files: vec![],
        polyglot_files: vec![style_file],
    };
    if scan_style_canon_opportunities(&style_index).is_empty() {
        return false;
    }

    // Synthetic Probe 8: Non-generated artifact path triggers CI/CD artifact hygiene opportunity
    let ci_bad = r#"
        steps:
          - name: build
        artifacts:
          paths:
            - 'remediation.patch'
    "#;
    let ci_file = IndexedSourceFile {
        path: PathBuf::from("infra/cloudbuild.yaml"),
        rel_path: PathBuf::from("infra/cloudbuild.yaml"),
        extension: "yaml".to_string(),
        clean_content: ci_bad.to_string().into(),
    };
    let ci_index = WorkspaceSourceIndex {
        root: PathBuf::from("."),
        inventory: WorkspaceInventory::default(),
        rust_files: vec![],
        polyglot_files: vec![ci_file],
    };
    if scan_ci_artifact_hygiene_opportunities(&ci_index).is_empty() {
        return false;
    }

    // Synthetic Probe 9: Monolith inline HTML blob in Rust source triggers monolith opportunity
    let mut blob_lines = String::from("pub fn render_html() -> &'static str {\n");
    for i in 0..16 {
        blob_lines.push_str(&format!(
            "    let div_{i} = \"<div class='item'>Row {i}</div>\";\n"
        ));
    }
    blob_lines.push_str("    div_0\n}\n");
    let blob_file = IndexedSourceFile {
        path: PathBuf::from("apps/app/src/render_view.rs"),
        rel_path: PathBuf::from("apps/app/src/render_view.rs"),
        extension: "rs".to_string(),
        clean_content: blob_lines.into(),
    };
    let blob_index = WorkspaceSourceIndex {
        root: PathBuf::from("."),
        inventory: WorkspaceInventory::default(),
        rust_files: vec![blob_file],
        polyglot_files: vec![],
    };
    if scan_monolith_blob_opportunities(&blob_index).is_empty() {
        return false;
    }

    // Synthetic Probe 10: Fragmented bespoke HMAC-SHA256 verifiers trigger primitive fragmentation
    let hmac_snippet = r#"
        let mut mac = Hmac::<Sha256>::new_from_slice(secret)?;
        mac.update(payload);
        mac.verify_slice(sig)?;
    "#;
    let h1 = IndexedSourceFile {
        path: PathBuf::from("crates/webhook_a/verifier.rs"),
        rel_path: PathBuf::from("crates/webhook_a/verifier.rs"),
        extension: "rs".to_string(),
        clean_content: hmac_snippet.to_string().into(),
    };
    let h2 = IndexedSourceFile {
        path: PathBuf::from("crates/webhook_b/verifier.rs"),
        rel_path: PathBuf::from("crates/webhook_b/verifier.rs"),
        extension: "rs".to_string(),
        clean_content: hmac_snippet.to_string().into(),
    };
    let h3 = IndexedSourceFile {
        path: PathBuf::from("crates/webhook_c/verifier.rs"),
        rel_path: PathBuf::from("crates/webhook_c/verifier.rs"),
        extension: "rs".to_string(),
        clean_content: hmac_snippet.to_string().into(),
    };
    let hmac_index = WorkspaceSourceIndex {
        root: PathBuf::from("."),
        inventory: WorkspaceInventory::default(),
        rust_files: vec![h1, h2, h3],
        polyglot_files: vec![],
    };
    if scan_primitive_fragmentation_opportunities(&hmac_index).is_empty() {
        return false;
    }

    // Synthetic Probe 11: Generic UI button microcopy triggers hypermedia UX opportunity
    let micro_html = r#"<button type="submit">Click Here</button>"#;
    let micro_file = IndexedSourceFile {
        path: PathBuf::from("apps/app/templates/form.html"),
        rel_path: PathBuf::from("apps/app/templates/form.html"),
        extension: "html".to_string(),
        clean_content: micro_html.to_string().into(),
    };
    let micro_index = WorkspaceSourceIndex {
        root: PathBuf::from("."),
        inventory: WorkspaceInventory::default(),
        rust_files: vec![],
        polyglot_files: vec![micro_file],
    };
    if scan_ux_hypermedia_opportunities(&micro_index).is_empty() {
        return false;
    }

    // Synthetic Probe 12: Uncached Argon2 derivation triggers perf cache opportunity
    let perf_code = r#"
        pub fn hash_user_key(pw: &str) -> String {
            let res = Argon2::default().hash_password(pw.as_bytes(), &salt);
            match res {
                Ok(s) => s.to_string(),
                Err(_) => String::new(),
            }
        }
    "#;
    let perf_file = IndexedSourceFile {
        path: PathBuf::from("crates/auth/hasher.rs"),
        rel_path: PathBuf::from("crates/auth/hasher.rs"),
        extension: "rs".to_string(),
        clean_content: perf_code.to_string().into(),
    };
    let perf_index = WorkspaceSourceIndex {
        root: PathBuf::from("."),
        inventory: WorkspaceInventory::default(),
        rust_files: vec![perf_file],
        polyglot_files: vec![],
    };
    if scan_perf_cache_opportunities(&perf_index).is_empty() {
        return false;
    }

    // Synthetic Probe 13: Naked input element triggers UX microcopy opportunity
    let ux_code = r#"<form><input name="email" type="text" /></form>"#;
    let ux_file = IndexedSourceFile {
        path: PathBuf::from("apps/app/templates/login.html"),
        rel_path: PathBuf::from("apps/app/templates/login.html"),
        extension: "html".to_string(),
        clean_content: ux_code.to_string().into(),
    };
    let ux_index = WorkspaceSourceIndex {
        root: PathBuf::from("."),
        inventory: WorkspaceInventory::default(),
        rust_files: vec![],
        polyglot_files: vec![ux_file],
    };
    if scan_ux_microcopy_opportunities(&ux_index).is_empty() {
        return false;
    }

    // Synthetic Probe 14: Unchunked SQL IN clause triggers SQL batch chunk opportunity
    let sql_chunk_code = r#"
        pub async fn delete_many(ids: &[String]) {
            let placeholders = ids.iter().map(|_| "?").collect::<Vec<_>>().join(",");
            let mut sql = String::from("DELETE FROM records WHERE id IN (");
            sql.push_str(&placeholders);
            sql.push(')');
            conn.execute(&sql, ()).await;
        }
    "#;
    let sql_chunk_file = IndexedSourceFile {
        path: PathBuf::from("crates/db/repo.rs"),
        rel_path: PathBuf::from("crates/db/repo.rs"),
        extension: "rs".to_string(),
        clean_content: sql_chunk_code.to_string().into(),
    };
    let sql_chunk_index = WorkspaceSourceIndex {
        root: PathBuf::from("."),
        inventory: WorkspaceInventory::default(),
        rust_files: vec![sql_chunk_file],
        polyglot_files: vec![],
    };
    if scan_sql_batch_chunk_opportunities(&sql_chunk_index).is_empty() {
        return false;
    }

    // Synthetic Probe 15: ROLLBACK TO SAVEPOINT without RELEASE triggers savepoint symmetry opportunity
    let tx_sym_code = r#"
        pub async fn update_safely(conn: &Connection) -> Result<()> {
            conn.execute("SAVEPOINT op", ()).await?;
            if let Err(e) = do_write(conn).await {
                conn.execute("ROLLBACK TO SAVEPOINT op", ()).await?;
                return Err(e);
            }
            Ok(())
        }
    "#;
    let tx_sym_file = IndexedSourceFile {
        path: PathBuf::from("crates/db/tx.rs"),
        rel_path: PathBuf::from("crates/db/tx.rs"),
        extension: "rs".to_string(),
        clean_content: tx_sym_code.to_string().into(),
    };
    let tx_sym_index = WorkspaceSourceIndex {
        root: PathBuf::from("."),
        inventory: WorkspaceInventory::default(),
        rust_files: vec![tx_sym_file],
        polyglot_files: vec![],
    };
    if scan_tx_savepoint_symmetry_opportunities(&tx_sym_index).is_empty() {
        return false;
    }

    // Synthetic Probe 16: Unguarded ON CONFLICT update on status triggers upsert lattice opportunity
    let upsert_code = r#"
        pub async fn save_record(conn: &Connection) {
            let sql = "INSERT INTO orders (id, status) VALUES (?1, ?2) ON CONFLICT(id) DO UPDATE SET status = excluded.status";
            conn.execute(sql, ()).await;
        }
    "#;
    let upsert_file = IndexedSourceFile {
        path: PathBuf::from("crates/db/orders.rs"),
        rel_path: PathBuf::from("crates/db/orders.rs"),
        extension: "rs".to_string(),
        clean_content: upsert_code.to_string().into(),
    };
    let upsert_index = WorkspaceSourceIndex {
        root: PathBuf::from("."),
        inventory: WorkspaceInventory::default(),
        rust_files: vec![upsert_file],
        polyglot_files: vec![],
    };
    if scan_upsert_lattice_opportunities(&upsert_index).is_empty() {
        return false;
    }

    // Synthetic Probe 17: Dense noise perturbation before top_k triggers compute pushdown opportunity
    let pushdown_code = r#"
        pub fn process_gradients(delta: &mut [f32], k: usize) -> CompressedSparse {
            dp::add_gaussian_noise(delta, 1.0, 1.0);
            fl_compression::compress(delta, k)
        }
    "#;
    let pushdown_file = IndexedSourceFile {
        path: PathBuf::from("crates/fl/pipeline.rs"),
        rel_path: PathBuf::from("crates/fl/pipeline.rs"),
        extension: "rs".to_string(),
        clean_content: pushdown_code.to_string().into(),
    };
    let pushdown_index = WorkspaceSourceIndex {
        root: PathBuf::from("."),
        inventory: WorkspaceInventory::default(),
        rust_files: vec![pushdown_file],
        polyglot_files: vec![],
    };
    if scan_compute_pushdown_opportunities(&pushdown_index).is_empty() {
        return false;
    }

    // Synthetic Probe 18: Unlabeled input triggers UX microcopy opportunity; arrow-prop input does not
    let unlabeled_input = r#"<input type="text" name="address" />"#;
    let labeled_input =
        r#"<input type="text" onChange={(e) => foo(e)} placeholder="Enter name" />"#;
    let pos_ux_file = IndexedSourceFile {
        path: PathBuf::from("apps/app/templates/pos.html"),
        rel_path: PathBuf::from("apps/app/templates/pos.html"),
        extension: "html".to_string(),
        clean_content: unlabeled_input.to_string().into(),
    };
    let neg_ux_file = IndexedSourceFile {
        path: PathBuf::from("apps/app/templates/neg.html"),
        rel_path: PathBuf::from("apps/app/templates/neg.html"),
        extension: "html".to_string(),
        clean_content: labeled_input.to_string().into(),
    };
    let pos_ux_index = WorkspaceSourceIndex {
        root: PathBuf::from("."),
        inventory: WorkspaceInventory::default(),
        rust_files: vec![],
        polyglot_files: vec![pos_ux_file],
    };
    let neg_ux_index = WorkspaceSourceIndex {
        root: PathBuf::from("."),
        inventory: WorkspaceInventory::default(),
        rust_files: vec![],
        polyglot_files: vec![neg_ux_file],
    };
    if scan_ux_microcopy_opportunities(&pos_ux_index).is_empty()
        || !scan_ux_microcopy_opportunities(&neg_ux_index).is_empty()
    {
        return false;
    }

    let w123_sql = IndexedSourceFile {
        path: PathBuf::from("adapters/report_repo.rs"),
        rel_path: PathBuf::from("adapters/report_repo.rs"),
        extension: "rs".to_string(),
        clean_content:
            "const Q: &str = \"SELECT * FROM generated_reports ORDER BY created_at DESC LIMIT ? OFFSET ?\";\n"
                .to_string().into(),
    };
    let w123_batch = IndexedSourceFile {
        path: PathBuf::from("mcp/rag.rs"),
        rel_path: PathBuf::from("mcp/rag.rs"),
        extension: "rs".to_string(),
        clean_content: "for h in hits { let _ = fetch_embedding_vector(c, u, &h).await; }\n"
            .to_string().into(),
    };
    let w123_idx = WorkspaceSourceIndex {
        root: PathBuf::from("."),
        inventory: WorkspaceInventory::default(),
        rust_files: vec![w123_sql, w123_batch],
        polyglot_files: vec![],
    };
    if scan_sql_wide_select_star_opportunities(&w123_idx).is_empty()
        || scan_api_projection_batch_opportunities(&w123_idx).is_empty()
    {
        return false;
    }

    let http_bad = IndexedSourceFile {
        path: PathBuf::from("crates/svc/src/client.rs"),
        rel_path: PathBuf::from("crates/svc/src/client.rs"),
        extension: "rs".to_string(),
        clean_content: "pub async fn fetch() { let _c = reqwest::Client::builder().build(); }"
            .to_string().into(),
    };
    let http_good = IndexedSourceFile {
        path: PathBuf::from("crates/svc/src/pooled.rs"),
        rel_path: PathBuf::from("crates/svc/src/pooled.rs"),
        extension: "rs".to_string(),
        clean_content:
            "static C: OnceLock<reqwest::Client> = OnceLock::new(); pub fn c() { let _ = reqwest::Client::new(); }"
                .to_string().into(),
    };
    let lock_bad = IndexedSourceFile {
        path: PathBuf::from("crates/svc/src/cache.rs"),
        rel_path: PathBuf::from("crates/svc/src/cache.rs"),
        extension: "rs".to_string(),
        clean_content: "struct S { m: Mutex<HashMap<String, u64>> } impl S { fn f(&self) { let mut g = self.m.lock().unwrap(); g.retain(|_, _| true); } }".to_string().into(),
    };
    let lock_good = IndexedSourceFile {
        path: PathBuf::from("crates/svc/src/sharded.rs"),
        rel_path: PathBuf::from("crates/svc/src/sharded.rs"),
        extension: "rs".to_string(),
        clean_content: "const SHARDS: usize = 16; struct S { m: [Mutex<HashMap<String, u64>>; SHARDS] } impl S { fn f(&self) { self.m[0].lock().unwrap().retain(|_, _| true); } }".to_string().into(),
    };
    let s_idx = WorkspaceSourceIndex {
        root: PathBuf::from("."),
        inventory: WorkspaceInventory::default(),
        rust_files: vec![http_bad, http_good, lock_bad, lock_good],
        polyglot_files: vec![],
    };
    let h_opps = scan_http_client_singleton_opportunities(&s_idx);
    let l_opps = scan_lock_contention_cache_opportunities(&s_idx);
    if h_opps.len() != 1 || l_opps.len() != 1 {
        return false;
    }

    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_opportunity_scan_runs_cleanly() {
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
        let root = manifest.parent().unwrap().parent().unwrap();
        let report = scan_all_workspace_opportunities(root);
        assert!(verify_synthetic_opportunity_probes());
        let _ = report.total_opportunities_discovered;
    }

    #[test]
    fn test_bodiless_trait_methods_do_not_produce_clones() {
        let trait_code = r#"
            pub trait ExampleRepo {
                async fn find_one(&self, id: &str) -> Result<Option<String>>;
                async fn find_many(&self, filter: &str) -> Result<Vec<String>>;
                async fn delete_one(&self, id: &str) -> Result<bool>;
                async fn update_status(&self, id: &str, status: &str) -> Result<()>;
            }
        "#;
        let file = IndexedSourceFile {
            path: PathBuf::from("traits.rs"),
            rel_path: PathBuf::from("traits.rs"),
            extension: "rs".to_string(),
            clean_content: trait_code.to_string().into(),
        };
        let index = WorkspaceSourceIndex {
            root: PathBuf::from("."),
            inventory: WorkspaceInventory::default(),
            rust_files: vec![file.clone()],
            polyglot_files: vec![file],
        };
        let clones = scan_clone_consolidation_opportunities(&index);
        assert!(
            clones.is_empty(),
            "Bodiless trait declarations must not produce clone signals"
        );
    }
}
