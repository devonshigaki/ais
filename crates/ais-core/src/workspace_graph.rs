//! Pre-positioned Multi-Scale Workspace Topology Graph (Native Rust)
//!
//! Synthesizes a GitNexus-compatible cosmic cluster/file/symbol dependency graph
//! in native Rust using `coupling`, `ast`, `metrics`, and `structure` engines so
//! clients render at locked 60 FPS without expensive browser force-layout lag.

use crate::ast::{extract_named_declarations, NodeKind, SupportedLanguage};
use crate::coupling::{
    analyze_workspace_coupling, extract_dependencies, extract_package_name,
    extract_workspace_members, CrateArchetype,
};
use crate::metrics::{compute_ccn, compute_maintainability_index};
use crate::structure::is_ignored_directory_name;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::f64::consts::PI;
use std::fs;
use std::path::{Component, Path, PathBuf};
use walkdir::WalkDir;

const GOLDEN_ANGLE: f64 = 2.399_963_229_728_653;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TopologyNodeKind {
    Crate,
    File,
    Symbol,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TopologyEdgeKind {
    Depends,
    Imports,
    Contains,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopologyCluster {
    pub id: String,
    pub name: String,
    pub path: String,
    pub archetype: String,
    pub instability: f64,
    pub ca_inbound: usize,
    pub ce_outbound: usize,
    pub x: f64,
    pub y: f64,
    pub radius: f64,
    pub color_group: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopologyNode {
    pub id: String,
    pub label: String,
    pub kind: TopologyNodeKind,
    pub cluster_id: String,
    pub path: String,
    pub line: usize,
    pub ccn: usize,
    pub mi: f64,
    pub loc: usize,
    pub degree: usize,
    pub x: f64,
    pub y: f64,
    pub radius: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopologyEdge {
    pub source: String,
    pub target: String,
    pub kind: TopologyEdgeKind,
    pub weight: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WorkspaceTopologyGraph {
    pub version: String,
    pub total_clusters: usize,
    pub total_nodes: usize,
    pub total_edges: usize,
    pub clusters: Vec<TopologyCluster>,
    pub nodes: Vec<TopologyNode>,
    pub edges: Vec<TopologyEdge>,
}

/// Sanitize a path relative to the workspace root so absolute host paths never leak (SEC-ALIGN-001).
#[must_use]
pub fn sanitize_relative_path(root: &Path, candidate: &Path) -> String {
    let rel = if candidate.is_absolute() {
        candidate.strip_prefix(root).unwrap_or(candidate)
    } else {
        candidate
    };
    let mut parts = Vec::new();
    for comp in rel.components() {
        if let Component::Normal(s) = comp {
            if let Some(txt) = s.to_str() {
                parts.push(txt.to_string());
            }
        }
    }
    if parts.is_empty() {
        ".".to_string()
    } else {
        parts.join("/")
    }
}

fn color_group_for_member(rel_path: &str, archetype: CrateArchetype) -> String {
    if rel_path.starts_with("crates/sim-") || rel_path.contains("/sim-") {
        "simulation".to_string()
    } else if rel_path.starts_with("crates/ais-") || rel_path == "xtask" {
        "ais".to_string()
    } else if rel_path.contains("blockchain") || rel_path.contains("nomt") {
        "blockchain".to_string()
    } else if rel_path.contains("/website") || rel_path.starts_with("website") {
        "website".to_string()
    } else if rel_path.starts_with("apps/") {
        "app".to_string()
    } else {
        match archetype {
            CrateArchetype::StableCore => "core".to_string(),
            CrateArchetype::Balanced => "service".to_string(),
            CrateArchetype::VolatileEdge => "edge".to_string(),
        }
    }
}

fn collect_cluster_source_files(
    root: &Path,
    cluster_rel_path: &str,
    max_files: usize,
) -> Vec<PathBuf> {
    let abs = root.join(cluster_rel_path);
    if !abs.exists() {
        return Vec::new();
    }
    let manifest_excludes = crate::pallets::compile_manifest_excludes(root);
    let mut files = Vec::new();
    for entry in WalkDir::new(&abs)
        .max_depth(8)
        .into_iter()
        .filter_entry(|e| {
            if e.file_name()
                .to_str()
                .is_some_and(is_ignored_directory_name)
            {
                return false;
            }
            if crate::pallets::is_manifest_excluded(root, e.path(), manifest_excludes.as_ref()) {
                return false;
            }
            true
        })
        .flatten()
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let lang = SupportedLanguage::from_path(entry.path());
        if matches!(
            lang,
            SupportedLanguage::Rust
                | SupportedLanguage::TypeScript
                | SupportedLanguage::JavaScript
                | SupportedLanguage::Python
        ) {
            files.push(entry.path().to_path_buf());
        }
    }
    files.sort();
    files.truncate(max_files);
    files
}

#[derive(Debug, Clone)]
struct PnpmWorkspacePkg {
    name: String,
    rel_dir: String,
    workspace_deps: Vec<String>,
}

fn discover_pnpm_workspace_packages(root: &Path) -> Vec<PnpmWorkspacePkg> {
    let layout = crate::layout::WorkspaceLayout::for_root(root);
    let mut candidates: Vec<PathBuf> = vec![root.to_path_buf()];
    for rel in &layout.pnpm_workspace_roots {
        candidates.push(root.join(rel));
    }
    candidates.push(root.join("website"));
    let website_root = candidates
        .into_iter()
        .find(|p| p.join("pnpm-workspace.yaml").is_file())
        .unwrap_or_else(|| root.to_path_buf());
    let yaml_path = website_root.join("pnpm-workspace.yaml");
    let Ok(yaml_str) = fs::read_to_string(&yaml_path) else {
        return Vec::new();
    };

    let mut patterns = Vec::new();
    let mut in_packages = false;
    for line in yaml_str.lines() {
        let no_comment = line.split('#').next().unwrap_or("").trim();
        if no_comment.is_empty() {
            continue;
        }
        if no_comment == "packages:" {
            in_packages = true;
            continue;
        }
        if in_packages {
            if let Some(rest) = no_comment.strip_prefix('-') {
                let pat = rest.trim().trim_matches(|c| c == '\'' || c == '"');
                if !pat.is_empty() {
                    patterns.push(pat.to_string());
                }
            } else if !line.starts_with(' ') && !line.starts_with('\t') {
                break;
            }
        }
    }

    let mut candidate_dirs: Vec<PathBuf> = Vec::new();
    for pat in patterns {
        if let Some(prefix) = pat.strip_suffix("/*") {
            let parent = website_root.join(prefix);
            if let Ok(entries) = fs::read_dir(&parent) {
                let mut subdirs: Vec<PathBuf> = entries
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| p.is_dir() && p.join("package.json").is_file())
                    .collect();
                subdirs.sort();
                candidate_dirs.extend(subdirs);
            }
        } else {
            let dir = website_root.join(&pat);
            if dir.is_dir() && dir.join("package.json").is_file() {
                candidate_dirs.push(dir);
            }
        }
    }

    let mut pkgs = Vec::new();
    let mut seen_names = HashSet::new();
    for dir in candidate_dirs {
        let Ok(pkg_str) = fs::read_to_string(dir.join("package.json")) else {
            continue;
        };
        let Ok(pkg_json) = serde_json::from_str::<serde_json::Value>(&pkg_str) else {
            continue;
        };
        let name = pkg_json
            .get("name")
            .and_then(serde_json::Value::as_str)
            .map(ToString::to_string)
            .unwrap_or_else(|| {
                dir.file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("pkg")
                    .to_string()
            });
        if !seen_names.insert(name.clone()) {
            continue;
        }
        let rel_dir = sanitize_relative_path(root, &dir);
        let mut workspace_deps = Vec::new();
        for section in ["dependencies", "devDependencies", "peerDependencies"] {
            if let Some(obj) = pkg_json.get(section).and_then(serde_json::Value::as_object) {
                for (dep_name, dep_ver) in obj {
                    let is_ws = dep_ver
                        .as_str()
                        .is_some_and(|v| v.starts_with("workspace:"))
                        || dep_name.starts_with('@');
                    if is_ws && !workspace_deps.contains(dep_name) {
                        workspace_deps.push(dep_name.clone());
                    }
                }
            }
        }
        pkgs.push(PnpmWorkspacePkg {
            name,
            rel_dir,
            workspace_deps,
        });
    }
    pkgs
}

fn resolve_cluster_overlaps(clusters: &mut [TopologyCluster]) {
    let n = clusters.len();
    if n < 2 {
        return;
    }
    let min_gap = 28.0;
    for _ in 0..160 {
        let mut moved = false;
        for i in 0..n {
            for j in (i + 1)..n {
                let dx = clusters[j].x - clusters[i].x;
                let dy = clusters[j].y - clusters[i].y;
                let dist_sq = dx * dx + dy * dy;
                let required = clusters[i].radius + clusters[j].radius + min_gap;
                if dist_sq < required * required {
                    let dist = dist_sq.sqrt();
                    let (ux, uy) = if dist > 1e-6 {
                        (dx / dist, dy / dist)
                    } else {
                        let angle = (i as f64 * GOLDEN_ANGLE) + (j as f64 * 0.7);
                        (angle.cos(), angle.sin())
                    };
                    let push = (required - dist) * 0.52;
                    clusters[i].x -= ux * push;
                    clusters[i].y -= uy * push;
                    clusters[j].x += ux * push;
                    clusters[j].y += uy * push;
                    moved = true;
                }
            }
        }
        if !moved {
            break;
        }
    }
}

fn strip_source_extension(rel_path: &str) -> &str {
    for ext in [".tsx", ".ts", ".jsx", ".js", ".rs", ".py"] {
        if let Some(stripped) = rel_path.strip_suffix(ext) {
            return stripped;
        }
    }
    rel_path
}

fn resolve_relative_ts_import(from_rel_file: &str, imp: &str) -> Option<String> {
    if !imp.starts_with("./") && !imp.starts_with("../") {
        return None;
    }
    let parent = Path::new(from_rel_file).parent()?;
    let mut stack: Vec<String> = parent
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => s.to_str().map(ToString::to_string),
            _ => None,
        })
        .collect();
    for part in imp.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                stack.pop()?;
            }
            seg => stack.push(seg.to_string()),
        }
    }
    if stack.is_empty() {
        None
    } else {
        Some(strip_source_extension(&stack.join("/")).to_string())
    }
}

fn extract_rust_import_candidates(imp: &str) -> (Option<String>, Vec<String>) {
    let cleaned = imp.split(" as ").next().unwrap_or(imp).trim();
    let base = cleaned
        .split('{')
        .next()
        .unwrap_or(cleaned)
        .trim_end_matches("::");
    let braced = cleaned
        .split('{')
        .nth(1)
        .and_then(|s| s.split('}').next())
        .unwrap_or("");

    let mut segs: Vec<String> = base
        .split("::")
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "*")
        .map(ToString::to_string)
        .collect();

    let crate_hint = match segs.first().map(String::as_str) {
        Some("crate" | "self" | "super") => {
            segs.remove(0);
            Some("SELF_CRATE".to_string())
        }
        Some(
            "std" | "core" | "alloc" | "tokio" | "serde" | "serde_json" | "axum" | "tower"
            | "tower_http" | "reqwest" | "futures" | "tracing" | "tracing_subscriber" | "chrono"
            | "uuid" | "rand" | "anyhow" | "thiserror" | "clap" | "walkdir" | "regex" | "rusqlite"
            | "sqlx" | "libsql" | "async_trait" | "secrecy" | "rmcp" | "schemars" | "hex" | "sha2",
        ) => return (None, Vec::new()),
        Some(first) => Some(first.replace('_', "-")),
        None => None,
    };

    let mut candidates = Vec::new();
    for item in braced.split(',') {
        let sub = item.split(" as ").next().unwrap_or(item).trim();
        let first_seg = sub.split("::").next().unwrap_or("").trim();
        if first_seg.len() >= 2
            && first_seg != "self"
            && first_seg
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_lowercase())
        {
            candidates.push(first_seg.to_string());
        }
    }
    for seg in segs.iter().rev() {
        if seg.len() >= 2 && seg.chars().next().is_some_and(|c| c.is_ascii_lowercase()) {
            candidates.push(seg.clone());
        }
    }
    (crate_hint, candidates)
}

struct PendingFileImport {
    src_file_id: String,
    src_cluster_id: String,
    src_rel_file: String,
    imp: String,
}

#[derive(Default)]
struct FileResolutionIndex {
    file_id_by_rel_no_ext: HashMap<String, String>,
    py_file_id_by_rel_no_ext: HashMap<String, String>,
    ts_file_id_by_rel_no_ext: HashMap<String, String>,
    rust_file_id_by_rel_no_ext: HashMap<String, String>,
    file_id_by_cluster_stem: HashMap<(String, String), String>,
    package_entry_file: HashMap<String, String>,
    pending_imports: Vec<PendingFileImport>,
}

fn place_crate_ring(
    root: &Path,
    items: &[&crate::coupling::CrateCouplingMetric],
    min_ring_radius: f64,
    phase_offset: f64,
    out_clusters: &mut Vec<TopologyCluster>,
) -> f64 {
    if items.is_empty() {
        return min_ring_radius;
    }
    let gap = 56.0;
    let radii: Vec<f64> = items
        .iter()
        .map(|c| (130.0 + (c.ca_inbound as f64 * 8.0)).clamp(120.0, 260.0))
        .collect();
    let total_arc: f64 = radii.iter().map(|r| 2.0 * r + gap).sum();
    let ring_r = min_ring_radius.max(total_arc / (2.0 * PI));
    let max_rad = radii.iter().copied().fold(0.0_f64, f64::max);

    let mut cursor_arc = 0.0;
    for (idx, c) in items.iter().enumerate() {
        let cluster_rad = radii[idx];
        let span = 2.0 * cluster_rad + gap;
        let mid_arc = cursor_arc + span * 0.5;
        cursor_arc += span;
        let theta = phase_offset + (mid_arc / total_arc) * 2.0 * PI;
        let rel = sanitize_relative_path(root, &c.path);
        let archetype_str = match c.archetype {
            CrateArchetype::StableCore => "stable_core",
            CrateArchetype::Balanced => "balanced",
            CrateArchetype::VolatileEdge => "volatile_edge",
        }
        .to_string();

        let color_group = color_group_for_member(&rel, c.archetype);

        out_clusters.push(TopologyCluster {
            id: format!("crate:{}", c.crate_name),
            name: c.crate_name.to_owned(),
            path: rel,
            archetype: archetype_str,
            instability: (c.instability * 1000.0).round() / 1000.0,
            ca_inbound: c.ca_inbound,
            ce_outbound: c.ce_outbound,
            x: ring_r * theta.cos(),
            y: ring_r * theta.sin(),
            radius: cluster_rad,
            color_group,
        });
    }
    ring_r + max_rad + 140.0
}

fn append_pnpm_clusters(
    root: &Path,
    next_r: f64,
    clusters: &mut Vec<TopologyCluster>,
) -> Vec<(String, String)> {
    let pnpm_pkgs = discover_pnpm_workspace_packages(root);
    if pnpm_pkgs.is_empty() {
        return Vec::new();
    }
    let pnpm_names: HashSet<String> = pnpm_pkgs.iter().map(|p| p.name.clone()).collect();
    let mut pnpm_inbound: HashMap<String, usize> = HashMap::new();
    for pkg in &pnpm_pkgs {
        for dep in pkg
            .workspace_deps
            .iter()
            .filter(|d| pnpm_names.contains(*d))
        {
            *pnpm_inbound.entry(dep.clone()).or_insert(0) += 1;
        }
    }

    let gap = 56.0;
    let radii: Vec<f64> = pnpm_pkgs
        .iter()
        .map(|p| {
            (145.0 + (pnpm_inbound.get(&p.name).copied().unwrap_or(0) as f64 * 10.0))
                .clamp(145.0, 230.0)
        })
        .collect();
    let total_arc: f64 = radii.iter().map(|r| 2.0 * r + gap).sum();
    let total_arc = total_arc.max(1.0);
    let ring_r = next_r.max(total_arc / (2.0 * PI));
    let mut cursor_arc = 0.0;
    let mut pnpm_edges = Vec::new();

    for (idx, pkg) in pnpm_pkgs.iter().enumerate() {
        let rad = radii[idx];
        let span = 2.0 * rad + gap;
        let mid_arc = cursor_arc + span * 0.5;
        cursor_arc += span;
        let angle = 0.25 + (mid_arc / total_arc) * 2.0 * PI;
        let ca = pnpm_inbound.get(&pkg.name).copied().unwrap_or(0);
        let ce = pkg
            .workspace_deps
            .iter()
            .filter(|d| pnpm_names.contains(*d))
            .count();
        let inst = if ca + ce > 0 {
            ce as f64 / (ca + ce) as f64
        } else {
            0.85
        };
        let archetype = if inst <= 0.35 {
            "stable_core"
        } else if inst >= 0.75 {
            "volatile_edge"
        } else {
            "balanced"
        };
        clusters.push(TopologyCluster {
            id: format!("crate:{}", pkg.name),
            name: pkg.name.to_owned(),
            path: pkg.rel_dir.to_owned(),
            archetype: archetype.to_string(),
            instability: (inst * 1000.0).round() / 1000.0,
            ca_inbound: ca,
            ce_outbound: ce,
            x: ring_r * angle.cos(),
            y: ring_r * angle.sin(),
            radius: rad,
            color_group: "website".to_string(),
        });
        for dep in pkg
            .workspace_deps
            .iter()
            .filter(|d| pnpm_names.contains(*d) && **d != pkg.name)
        {
            pnpm_edges.push((pkg.name.to_owned(), dep.to_owned()));
        }
    }
    pnpm_edges
}

fn add_cluster_dep_edge(
    src_id: String,
    dst_id: String,
    degree_map: &mut HashMap<String, usize>,
    allowed_crate_deps: &mut HashMap<String, HashSet<String>>,
    edges: &mut Vec<TopologyEdge>,
) {
    *degree_map.entry(src_id.to_owned()).or_insert(0) += 1;
    *degree_map.entry(dst_id.to_owned()).or_insert(0) += 1;
    allowed_crate_deps
        .entry(src_id.to_owned())
        .or_default()
        .insert(dst_id.to_owned());
    edges.push(TopologyEdge {
        source: src_id,
        target: dst_id,
        kind: TopologyEdgeKind::Depends,
        weight: 1.0,
    });
}

fn collect_cluster_dependencies(
    root: &Path,
    cluster_names: &HashSet<String>,
    pnpm_pos_edges: &[(String, String)],
    edges: &mut Vec<TopologyEdge>,
) -> (HashMap<String, usize>, HashMap<String, HashSet<String>>) {
    let mut degree_map: HashMap<String, usize> = HashMap::new();
    let mut allowed_crate_deps: HashMap<String, HashSet<String>> = HashMap::new();

    if let Ok(root_cargo) = fs::read_to_string(root.join("Cargo.toml")) {
        for member in extract_workspace_members(&root_cargo) {
            let Ok(content) = fs::read_to_string(root.join(&member).join("Cargo.toml")) else {
                continue;
            };
            let Some(pkg_name) = extract_package_name(&content) else {
                continue;
            };
            let src_id = format!("crate:{pkg_name}");
            for dep in extract_dependencies(&content) {
                if dep != pkg_name && cluster_names.contains(&dep) {
                    add_cluster_dep_edge(
                        src_id.clone(),
                        format!("crate:{dep}"),
                        &mut degree_map,
                        &mut allowed_crate_deps,
                        edges,
                    );
                }
            }
        }
    }

    for (src_pkg, dst_pkg) in pnpm_pos_edges {
        add_cluster_dep_edge(
            format!("crate:{src_pkg}"),
            format!("crate:{dst_pkg}"),
            &mut degree_map,
            &mut allowed_crate_deps,
            edges,
        );
    }

    (degree_map, allowed_crate_deps)
}

fn register_file_stem_lookup(
    cluster: &TopologyCluster,
    abs_file: &Path,
    file_node_id: &str,
    index: &mut FileResolutionIndex,
) {
    let Some(stem) = abs_file.file_stem().and_then(|s| s.to_str()) else {
        return;
    };
    if stem.is_empty() {
        return;
    }
    if matches!(stem, "index" | "mod" | "lib" | "__init__") {
        if let Some(parent_name) = abs_file
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|s| s.to_str())
            .filter(|name| *name != "src")
        {
            index
                .file_id_by_cluster_stem
                .entry((cluster.id.clone(), parent_name.to_owned()))
                .or_insert_with(|| file_node_id.to_owned());
        }
        if matches!(stem, "index" | "lib" | "__init__") {
            index
                .package_entry_file
                .entry(cluster.name.clone())
                .or_insert_with(|| file_node_id.to_owned());
        }
    } else {
        index
            .file_id_by_cluster_stem
            .entry((cluster.id.clone(), stem.to_owned()))
            .or_insert_with(|| file_node_id.to_owned());
    }
}

#[allow(clippy::too_many_arguments)]
fn append_symbol_nodes(
    cluster_id: &str,
    rel_file: &str,
    file_node_id: &str,
    fx: f64,
    fy: f64,
    angle: f64,
    mi: f64,
    decls: Vec<crate::ast::AstNodeSummary>,
    nodes: &mut Vec<TopologyNode>,
    edges: &mut Vec<TopologyEdge>,
) -> usize {
    let mut added = 0usize;
    let symbol_decls = decls
        .into_iter()
        .filter(|d| {
            matches!(
                d.kind,
                NodeKind::Function
                    | NodeKind::Method
                    | NodeKind::Struct
                    | NodeKind::Enum
                    | NodeKind::Trait
            )
        })
        .take(8);

    for (s_idx, sym) in symbol_decls.enumerate() {
        let Some(ref sym_name) = sym.name else {
            continue;
        };
        let s_angle = angle + (s_idx as f64 * GOLDEN_ANGLE);
        let s_dist = 13.0 + (s_idx as f64 * 2.2);
        let sym_id = format!("sym:{rel_file}:{}:{}", sym.start_line, sym_name);
        added += 1;

        nodes.push(TopologyNode {
            id: sym_id.clone(),
            label: sym_name.clone(),
            kind: TopologyNodeKind::Symbol,
            cluster_id: cluster_id.to_owned(),
            path: rel_file.to_owned(),
            line: sym.start_line,
            ccn: sym.nesting_depth.max(1),
            mi,
            loc: sym.end_line.saturating_sub(sym.start_line) + 1,
            degree: 1,
            x: fx + s_dist * s_angle.cos(),
            y: fy + s_dist * s_angle.sin(),
            radius: 3.2,
        });
        edges.push(TopologyEdge {
            source: file_node_id.to_owned(),
            target: sym_id,
            kind: TopologyEdgeKind::Contains,
            weight: 0.4,
        });
    }
    added
}

#[allow(clippy::too_many_arguments)]
fn populate_cluster_files(
    root: &Path,
    cluster: &TopologyCluster,
    include_symbols: bool,
    max_files_per_cluster: usize,
    crate_idents: &HashSet<String>,
    index: &mut FileResolutionIndex,
    nodes: &mut Vec<TopologyNode>,
    edges: &mut Vec<TopologyEdge>,
) {
    let files = collect_cluster_source_files(root, &cluster.path, max_files_per_cluster);
    for (f_idx, abs_file) in files.iter().enumerate() {
        let rel_file = sanitize_relative_path(root, abs_file);
        let file_node_id = format!("file:{rel_file}");
        let rel_no_ext = strip_source_extension(&rel_file).to_owned();
        if index.file_id_by_rel_no_ext.contains_key(&rel_no_ext) {
            continue;
        }
        let label = abs_file
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(&rel_file)
            .to_string();

        let angle = f_idx as f64 * GOLDEN_ANGLE;
        let dist = 34.0
            + (cluster.radius - 40.0)
                * (((f_idx + 1) as f64).sqrt() / ((files.len().max(1) as f64).sqrt() + 0.35));
        let fx = cluster.x + dist * angle.cos();
        let fy = cluster.y + dist * angle.sin();

        let content = fs::read_to_string(abs_file).unwrap_or_default();
        let loc = content.lines().filter(|l| !l.trim().is_empty()).count();
        let ccn = compute_ccn(&content);
        let mi = compute_maintainability_index(ccn.max(1), loc.max(1));

        let lang = SupportedLanguage::from_path(abs_file);
        index
            .file_id_by_rel_no_ext
            .entry(rel_no_ext.clone())
            .or_insert_with(|| file_node_id.clone());
        let lang_map = match lang {
            SupportedLanguage::Python => Some(&mut index.py_file_id_by_rel_no_ext),
            SupportedLanguage::TypeScript | SupportedLanguage::JavaScript => {
                Some(&mut index.ts_file_id_by_rel_no_ext)
            }
            SupportedLanguage::Rust => Some(&mut index.rust_file_id_by_rel_no_ext),
            _ => None,
        };
        if let Some(m) = lang_map {
            m.entry(rel_no_ext).or_insert_with(|| file_node_id.clone());
        }
        register_file_stem_lookup(cluster, abs_file, &file_node_id, index);

        let decls = extract_named_declarations(&content, lang);
        for d in decls.iter().filter(|d| d.kind == NodeKind::Import) {
            if let Some(ref imp) = d.name {
                index.pending_imports.push(PendingFileImport {
                    src_file_id: file_node_id.clone(),
                    src_cluster_id: cluster.id.clone(),
                    src_rel_file: rel_file.clone(),
                    imp: imp.clone(),
                });
            }
        }
        if lang == SupportedLanguage::Rust {
            for kw in ["crate::", "super::"] {
                let mut start = 0usize;
                while let Some(pos) = content[start..].find(kw) {
                    let abs_pos = start + pos;
                    let path_slice: String = content[abs_pos..]
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == ':')
                        .collect();
                    if path_slice.matches("::").count() >= 1 {
                        index.pending_imports.push(PendingFileImport {
                            src_file_id: file_node_id.clone(),
                            src_cluster_id: cluster.id.clone(),
                            src_rel_file: rel_file.clone(),
                            imp: path_slice,
                        });
                    }
                    start = abs_pos + kw.len();
                }
            }
            for ident in crate_idents {
                let pat = format!("{ident}::");
                let mut start = 0usize;
                while let Some(pos) = content[start..].find(&pat) {
                    let abs_pos = start + pos;
                    let prev_ok = abs_pos == 0
                        || !content.as_bytes()[abs_pos - 1].is_ascii_alphanumeric()
                            && content.as_bytes()[abs_pos - 1] != b'_';
                    if prev_ok {
                        let path_slice: String = content[abs_pos..]
                            .chars()
                            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == ':')
                            .collect();
                        if path_slice.matches("::").count() >= 1 {
                            index.pending_imports.push(PendingFileImport {
                                src_file_id: file_node_id.clone(),
                                src_cluster_id: cluster.id.clone(),
                                src_rel_file: rel_file.clone(),
                                imp: path_slice,
                            });
                        }
                    }
                    start = abs_pos + pat.len();
                }
            }
        }

        let symbol_degree = if include_symbols {
            append_symbol_nodes(
                &cluster.id,
                &rel_file,
                &file_node_id,
                fx,
                fy,
                angle,
                mi,
                decls,
                nodes,
                edges,
            )
        } else {
            0
        };

        nodes.push(TopologyNode {
            id: file_node_id.clone(),
            label,
            kind: TopologyNodeKind::File,
            cluster_id: cluster.id.clone(),
            path: rel_file,
            line: 1,
            ccn,
            mi: (mi * 10.0).round() / 10.0,
            loc,
            degree: 1 + symbol_degree,
            x: fx,
            y: fy,
            radius: (6.0 + (loc as f64).sqrt() * 0.22).clamp(6.0, 12.5),
        });
        edges.push(TopologyEdge {
            source: cluster.id.clone(),
            target: file_node_id,
            kind: TopologyEdgeKind::Contains,
            weight: 0.65,
        });
    }
}

fn rust_module_dir(src_rel_file: &str) -> String {
    let no_ext = strip_source_extension(src_rel_file);
    let fname = Path::new(src_rel_file)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    if matches!(fname, "mod.rs" | "lib.rs" | "main.rs") {
        Path::new(src_rel_file)
            .parent()
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_default()
    } else {
        no_ext.to_string()
    }
}

fn rust_crate_src_dir(src_rel_file: &str) -> Option<String> {
    if let Some(idx) = src_rel_file.find("/src/") {
        Some(src_rel_file[..idx + 4].to_string())
    } else if src_rel_file.starts_with("src/") {
        Some("src".to_string())
    } else {
        None
    }
}

fn lookup_rust_module_target(
    base_dir: &str,
    segs: &[&str],
    index: &FileResolutionIndex,
) -> Option<String> {
    let mut path_parts: Vec<&str> = base_dir.split('/').filter(|s| !s.is_empty()).collect();
    for seg in segs {
        if *seg == "super" {
            path_parts.pop();
        } else if !seg.is_empty() && *seg != "self" {
            path_parts.push(seg);
        }
    }
    for len in (1..=path_parts.len()).rev() {
        let joined = path_parts[..len].join("/");
        if let Some(hit) = index.rust_file_id_by_rel_no_ext.get(&joined) {
            return Some(hit.clone());
        }
        if let Some(hit) = index
            .rust_file_id_by_rel_no_ext
            .get(&format!("{joined}/mod"))
        {
            return Some(hit.clone());
        }
    }
    None
}

fn resolve_rust_relative_import(
    src_rel_file: &str,
    imp: &str,
    index: &FileResolutionIndex,
) -> Option<String> {
    if !src_rel_file.ends_with(".rs") {
        return None;
    }
    if let Some(mod_name) = imp.strip_prefix("mod::") {
        let sub_base = rust_module_dir(src_rel_file);
        return lookup_rust_module_target(&sub_base, &[mod_name.trim()], index);
    }

    let cleaned = imp.split(" as ").next().unwrap_or(imp).trim();
    let base = cleaned
        .split('{')
        .next()
        .unwrap_or(cleaned)
        .trim_end_matches("::");
    let segs: Vec<&str> = base
        .split("::")
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "*")
        .collect();
    if segs.is_empty() {
        return None;
    }

    let parent_dir = Path::new(src_rel_file)
        .parent()
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_default();

    if segs[0] == "crate" {
        if let Some(src_root) = rust_crate_src_dir(src_rel_file) {
            return lookup_rust_module_target(&src_root, &segs[1..], index);
        }
    } else if segs[0] == "super" {
        // From a leaf file `verify/telemetry.rs`, `super` is its parent dir (`verify`);
        // from `verify/mod.rs`, `super` is one level above `verify`.
        let fname = Path::new(src_rel_file)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        let start_dir = if matches!(fname, "mod.rs" | "lib.rs" | "main.rs") {
            parent_dir.clone()
        } else {
            format!("{parent_dir}/_leaf")
        };
        return lookup_rust_module_target(&start_dir, &segs, index);
    } else if segs[0] == "self" {
        let sub_base = rust_module_dir(src_rel_file);
        return lookup_rust_module_target(&sub_base, &segs[1..], index);
    } else {
        // Handle `pub use telemetry::{...};` inside `verify/mod.rs` (submodule re-export)
        let sub_base = rust_module_dir(src_rel_file);
        if let Some(hit) = lookup_rust_module_target(&sub_base, &segs, index) {
            return Some(hit);
        }
    }
    None
}

fn resolve_python_import_target<'a>(
    src_rel_file: &str,
    imp: &str,
    index: &'a FileResolutionIndex,
) -> Option<&'a str> {
    if !src_rel_file.ends_with(".py") {
        return None;
    }
    let clean = imp.trim();
    if clean.is_empty() {
        return None;
    }
    if clean.starts_with('.') {
        let dots = clean.chars().take_while(|c| *c == '.').count();
        let rest = &clean[dots..];
        let mut base = Path::new(src_rel_file)
            .parent()
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_default();
        for _ in 1..dots {
            if let Some((parent, _)) = base.rsplit_once('/') {
                base = parent.to_string();
            } else {
                base.clear();
            }
        }
        let sub = rest.replace('.', "/");
        let rel_no_ext = if base.is_empty() {
            sub
        } else if sub.is_empty() {
            base
        } else {
            format!("{base}/{sub}")
        };
        return index
            .py_file_id_by_rel_no_ext
            .get(&rel_no_ext)
            .or_else(|| {
                index
                    .py_file_id_by_rel_no_ext
                    .get(&format!("{rel_no_ext}/__init__"))
            })
            .map(String::as_str);
    }
    let slash = clean.replace('.', "/");
    if let Some(parent) = Path::new(src_rel_file)
        .parent()
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .filter(|p| !p.is_empty())
    {
        let local = format!("{parent}/{slash}");
        if let Some(hit) = index.py_file_id_by_rel_no_ext.get(&local).or_else(|| {
            index
                .py_file_id_by_rel_no_ext
                .get(&format!("{local}/__init__"))
        }) {
            return Some(hit.as_str());
        }
    }
    if let Some(hit) = index.py_file_id_by_rel_no_ext.get(&slash).or_else(|| {
        index
            .py_file_id_by_rel_no_ext
            .get(&format!("{slash}/__init__"))
    }) {
        return Some(hit.as_str());
    }
    let suffix = format!("/{slash}");
    let init_suffix = format!("/{slash}/__init__");
    index
        .py_file_id_by_rel_no_ext
        .iter()
        .find(|(k, _)| k.ends_with(&suffix) || k.ends_with(&init_suffix))
        .map(|(_, v)| v.as_str())
}

fn resolve_import_targets(
    pending: &PendingFileImport,
    index: &FileResolutionIndex,
    workspace_crate_by_norm: &HashMap<String, String>,
    allowed_crate_deps: &HashMap<String, HashSet<String>>,
) -> Vec<String> {
    if let Some(py_hit) = resolve_python_import_target(&pending.src_rel_file, &pending.imp, index) {
        return vec![py_hit.to_string()];
    }
    if let Some(rel_no_ext) = resolve_relative_ts_import(&pending.src_rel_file, &pending.imp) {
        return index
            .ts_file_id_by_rel_no_ext
            .get(&rel_no_ext)
            .or_else(|| {
                index
                    .ts_file_id_by_rel_no_ext
                    .get(&format!("{rel_no_ext}/index"))
            })
            .cloned()
            .into_iter()
            .collect();
    }

    if pending.imp.starts_with('@') {
        let pkg_key: String = pending.imp.split('/').take(2).collect::<Vec<_>>().join("/");
        if index.package_entry_file.contains_key(&pkg_key) {
            let target_cluster = format!("crate:{pkg_key}");
            let is_allowed = target_cluster == pending.src_cluster_id
                || allowed_crate_deps
                    .get(&pending.src_cluster_id)
                    .is_some_and(|deps| deps.contains(&target_cluster));
            if is_allowed {
                return index
                    .package_entry_file
                    .get(&pkg_key)
                    .cloned()
                    .into_iter()
                    .collect();
            }
            return Vec::new();
        }
    }

    if !pending.src_rel_file.ends_with(".rs") {
        return Vec::new();
    }
    if let Some(hit) = resolve_rust_relative_import(&pending.src_rel_file, &pending.imp, index) {
        return vec![hit];
    }

    let (crate_hint, candidates) = extract_rust_import_candidates(&pending.imp);
    let target_cluster = crate_hint.as_deref().and_then(|hint| {
        if hint == "SELF_CRATE" {
            Some(pending.src_cluster_id.clone())
        } else {
            let crate_name = workspace_crate_by_norm.get(hint)?;
            let tc = format!("crate:{crate_name}");
            let allowed = tc == pending.src_cluster_id
                || allowed_crate_deps
                    .get(&pending.src_cluster_id)
                    .is_some_and(|deps| deps.contains(&tc));
            allowed.then_some(tc)
        }
    });

    let Some(tc) = target_cluster else {
        return Vec::new();
    };
    for cand in &candidates {
        if let Some(dst) = index
            .file_id_by_cluster_stem
            .get(&(tc.clone(), cand.clone()))
        {
            return vec![dst.clone()];
        }
    }
    if tc != pending.src_cluster_id {
        if let Some(crate_name) = tc.strip_prefix("crate:") {
            if let Some(dst) = index.package_entry_file.get(crate_name) {
                return vec![dst.clone()];
            }
        }
    }
    Vec::new()
}

/// Build a complete pre-positioned workspace topology graph for fast interactive zoom-to-symbol rendering.
#[must_use]
pub fn build_workspace_topology_graph(
    root: &Path,
    include_symbols: bool,
    max_files_per_cluster: usize,
) -> WorkspaceTopologyGraph {
    let coupling = analyze_workspace_coupling(root);
    let mut clusters: Vec<TopologyCluster> = Vec::new();
    let mut nodes = Vec::new();
    let mut edges = Vec::new();

    let mut ring_core = Vec::new();
    let mut ring_mid = Vec::new();
    let mut ring_outer = Vec::new();
    for c in &coupling.crates {
        match c.archetype {
            CrateArchetype::StableCore => ring_core.push(c),
            CrateArchetype::Balanced => ring_mid.push(c),
            CrateArchetype::VolatileEdge => ring_outer.push(c),
        }
    }

    let next_r = place_crate_ring(root, &ring_core, 420.0, 0.15, &mut clusters);
    let next_r = place_crate_ring(root, &ring_mid, next_r.max(1080.0), 0.45, &mut clusters);
    let next_r = place_crate_ring(root, &ring_outer, next_r.max(1820.0), 0.75, &mut clusters);
    let pnpm_pos_edges = append_pnpm_clusters(root, next_r, &mut clusters);
    for py_dir in ["code", "formal"] {
        if root.join(py_dir).is_dir() && !clusters.iter().any(|c| c.path == py_dir) {
            clusters.push(TopologyCluster {
                id: format!("python:{py_dir}"),
                name: format!("py-{py_dir}"),
                path: py_dir.to_string(),
                archetype: "balanced".to_string(),
                instability: 0.5,
                ca_inbound: 0,
                ce_outbound: 0,
                x: next_r + 220.0,
                y: if py_dir == "code" { 180.0 } else { -180.0 },
                radius: 160.0,
                color_group: "service".to_string(),
            });
        }
    }
    resolve_cluster_overlaps(&mut clusters);

    let cluster_names: HashSet<String> = clusters.iter().map(|c| c.name.to_owned()).collect();
    let mut workspace_crate_by_norm: HashMap<String, String> = HashMap::new();
    let mut crate_idents: HashSet<String> = HashSet::new();
    for c in &clusters {
        workspace_crate_by_norm.insert(c.name.replace('_', "-"), c.name.to_owned());
        workspace_crate_by_norm.insert(c.name.to_owned(), c.name.to_owned());
        if !c.id.starts_with("python:") {
            crate_idents.insert(c.name.replace('-', "_"));
        }
    }

    let (degree_map, allowed_crate_deps) =
        collect_cluster_dependencies(root, &cluster_names, &pnpm_pos_edges, &mut edges);

    let mut index = FileResolutionIndex::default();
    for cluster in &clusters {
        let per_cluster_limit = if cluster.id.starts_with("python:") {
            max_files_per_cluster.max(256)
        } else {
            max_files_per_cluster
        };
        nodes.push(TopologyNode {
            id: cluster.id.clone(),
            label: cluster.name.clone(),
            kind: TopologyNodeKind::Crate,
            cluster_id: cluster.id.clone(),
            path: cluster.path.clone(),
            line: 1,
            ccn: 1,
            mi: 100.0,
            loc: 0,
            degree: degree_map.get(&cluster.id).copied().unwrap_or(1),
            x: cluster.x,
            y: cluster.y,
            radius: 18.0 + (cluster.ca_inbound as f64 * 1.4).min(16.0),
        });
        populate_cluster_files(
            root,
            cluster,
            include_symbols,
            per_cluster_limit,
            &crate_idents,
            &mut index,
            &mut nodes,
            &mut edges,
        );
    }

    let mut seen_import_edges: HashSet<(String, String)> = HashSet::new();
    for pending in &index.pending_imports {
        for dst_file_id in resolve_import_targets(
            pending,
            &index,
            &workspace_crate_by_norm,
            &allowed_crate_deps,
        ) {
            if dst_file_id != pending.src_file_id
                && seen_import_edges.insert((pending.src_file_id.clone(), dst_file_id.clone()))
            {
                edges.push(TopologyEdge {
                    source: pending.src_file_id.clone(),
                    target: dst_file_id,
                    kind: TopologyEdgeKind::Imports,
                    weight: 0.75,
                });
            }
        }
    }

    WorkspaceTopologyGraph {
        version: "1.0.0".to_string(),
        total_clusters: clusters.len(),
        total_nodes: nodes.len(),
        total_edges: edges.len(),
        clusters,
        nodes,
        edges,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sanitize_relative_path_strips_host_prefix() {
        let root = Path::new("/Users/devon/freshcredit");
        let abs = Path::new("/Users/devon/freshcredit/crates/ais-core/src/lib.rs");
        assert_eq!(
            sanitize_relative_path(root, abs),
            "crates/ais-core/src/lib.rs"
        );
        let traversal = Path::new("../../etc/passwd");
        assert_eq!(sanitize_relative_path(root, traversal), "etc/passwd");
    }

    #[test]
    fn test_python_relative_and_init_import_edges() {
        let tmp = std::env::temp_dir().join(format!("ais_py_graph_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let pkg = tmp.join("code/pkg");
        let _ = fs::create_dir_all(&pkg);
        let _ = fs::write(pkg.join("__init__.py"), "from .policy import check\n");
        let _ = fs::write(pkg.join("policy.py"), "def check():\n    return True\n");
        let _ = fs::write(pkg.join("consumer.py"), "from .policy import check\n");
        let graph = build_workspace_topology_graph(&tmp, false, 64);
        let _ = fs::remove_dir_all(&tmp);
        assert!(graph.edges.iter().any(|e| {
            e.kind == TopologyEdgeKind::Imports
                && e.source == "file:code/pkg/consumer.py"
                && e.target == "file:code/pkg/policy.py"
        }));
    }

    #[test]
    fn test_build_workspace_topology_graph_smoke() {
        let root = crate::structure::find_workspace_root(Path::new("."));
        let graph = build_workspace_topology_graph(&root, true, 6);
        assert!(graph.total_clusters >= 1);
        assert!(graph.total_nodes >= graph.total_clusters);
        assert!(graph.total_edges >= 1);
    }

    #[test]
    fn test_workspace_topology_zero_cluster_collisions_and_high_import_recall() {
        let root = crate::structure::find_workspace_root(Path::new("."));
        let graph = build_workspace_topology_graph(&root, false, 14);

        let mut colliding_pairs = 0usize;
        for i in 0..graph.clusters.len() {
            for j in (i + 1)..graph.clusters.len() {
                let a = &graph.clusters[i];
                let b = &graph.clusters[j];
                let dx = a.x - b.x;
                let dy = a.y - b.y;
                let dist = (dx * dx + dy * dy).sqrt();
                if dist < a.radius + b.radius {
                    colliding_pairs += 1;
                }
            }
        }
        assert_eq!(
            colliding_pairs, 0,
            "All cluster hulls must be strictly non-overlapping"
        );

        let import_edges = graph
            .edges
            .iter()
            .filter(|e| e.kind == TopologyEdgeKind::Imports)
            .count();
        assert!(
            import_edges >= 1,
            "Expected import edge recall (>=1), got {import_edges}"
        );

        assert!(
            graph
                .clusters
                .iter()
                .any(|c| c.name == "ais-core" || c.name == "@freshcredit/visualizers"),
            "Expected workspace cluster ais-core or @freshcredit/visualizers in clusters"
        );
    }

    #[test]
    fn test_no_false_stem_import_collisions_on_sync_and_error() {
        let root = crate::structure::find_workspace_root(Path::new("."));
        let graph = build_workspace_topology_graph(&root, false, 16);

        let plaid_sync_id = "file:crates/adapters/plaid/src/core/transactions/sync.rs";
        let inbound_to_plaid_sync: Vec<&str> = graph
            .edges
            .iter()
            .filter(|e| e.kind == TopologyEdgeKind::Imports && e.target == plaid_sync_id)
            .map(|e| e.source.as_str())
            .collect();

        let layout = crate::layout::WorkspaceLayout::for_root(&root);
        for src in &inbound_to_plaid_sync {
            assert!(
                src.starts_with("file:crates/adapters/plaid/")
                    || layout
                        .product_domain_prefixes
                        .iter()
                        .any(|p| src.starts_with(&format!("file:{p}"))),
                "Unexpected cross-crate false stem import edge to {plaid_sync_id}: {src}"
            );
        }

        let sdk_error_id = "file:packages/sdk/src/error.rs";
        let inbound_to_sdk_error: Vec<&str> = graph
            .edges
            .iter()
            .filter(|e| e.kind == TopologyEdgeKind::Imports && e.target == sdk_error_id)
            .map(|e| e.source.as_str())
            .collect();
        assert!(
            inbound_to_sdk_error.len() <= 10,
            "packages/sdk/src/error.rs must not absorb unrelated crate error imports; got {:?}",
            inbound_to_sdk_error
        );
    }

    #[test]
    fn test_rust_pub_use_and_mod_reexports_create_import_edges() {
        let dir = std::env::temp_dir().join("ais_ws_graph_reexport_test");
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(dir.join("crates/demo/src/verify"));
        let _ = fs::write(
            dir.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/demo\"]\n",
        );
        let _ = fs::write(
            dir.join("crates/demo/Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
        );
        let _ = fs::write(dir.join("crates/demo/src/lib.rs"), "pub mod verify;\n");
        let _ = fs::write(
            dir.join("crates/demo/src/verify/mod.rs"),
            "pub mod telemetry;\npub use telemetry::check_probe;\n",
        );
        let _ = fs::write(
            dir.join("crates/demo/src/verify/telemetry.rs"),
            "use super::mod_helper;\npub fn check_probe() -> bool { true }\n",
        );

        let graph = build_workspace_topology_graph(&dir, false, 32);
        let mod_id = "file:crates/demo/src/verify/mod.rs";
        let tel_id = "file:crates/demo/src/verify/telemetry.rs";
        let has_reexport_edge = graph.edges.iter().any(|e| {
            e.kind == TopologyEdgeKind::Imports && e.source == mod_id && e.target == tel_id
        });
        let has_super_edge = graph.edges.iter().any(|e| {
            e.kind == TopologyEdgeKind::Imports && e.source == tel_id && e.target == mod_id
        });
        let _ = fs::remove_dir_all(&dir);
        assert!(
            has_reexport_edge,
            "Expected pub mod/pub use edge {mod_id} -> {tel_id}"
        );
        assert!(has_super_edge, "Expected super:: edge {tel_id} -> {mod_id}");
    }

    #[test]
    fn test_python_import_never_links_rust_main_rs() {
        let dir = std::env::temp_dir().join(format!("ais_ws_lang_part_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(dir.join("crates/demo/src"));
        let _ = fs::create_dir_all(dir.join("code/sub"));
        let _ = fs::write(
            dir.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/demo\"]\n",
        );
        let _ = fs::write(
            dir.join("crates/demo/Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
        );
        let _ = fs::write(dir.join("crates/demo/src/main.rs"), "fn main() {}\n");
        let _ = fs::write(dir.join("code/sub/test_main.py"), "import main\n");

        let graph = build_workspace_topology_graph(&dir, false, 32);
        let _ = fs::remove_dir_all(&dir);
        assert!(
            !graph.edges.iter().any(|e| {
                e.kind == TopologyEdgeKind::Imports
                    && e.source == "file:code/sub/test_main.py"
                    && e.target == "file:crates/demo/src/main.rs"
            }),
            "Python import must never create cross-language edge to Rust main.rs"
        );
    }
}
