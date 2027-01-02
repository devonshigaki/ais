//! Codebase Structural Hierarchy & Topology Enforcer (Native Rust)
//!
//! Enforces monorepo hygiene, root directory encapsulation, database spill prevention,
//! and clean architectural boundaries.

use crate::findings::{Confidence, Finding, Severity};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

/// Allowed files in the root of the workspace
pub static ALLOWED_ROOT_FILES: &[&str] = &[
    "Cargo.toml",
    "Cargo.lock",
    "Makefile",
    "deny.toml",
    "clippy.toml",
    ".clippy.toml",
    "rustfmt.toml",
    ".rustfmt.toml",
    "rust-toolchain.toml",
    "codecov.yml",
    "ais.yaml",
    ".env",
    ".env.example",
    "README.md",
    "LICENSE",
    "LICENSE-MIT",
    "LICENSE-APACHE",
    "CHANGELOG.md",
    "CONTRIBUTING.md",
    ".gitignore",
    ".gitattributes",
    ".gitmodules",
    ".gitmessage",
    ".dockerignore",
    ".gcloudignore",
    ".node-version",
    ".DS_Store",
    ".mcp.json",
    "CREDITS.md",
];

/// Allowed directories in the root of the workspace
pub static ALLOWED_ROOT_DIRS: &[&str] = &[
    "apps",
    "crates",
    "docs",
    "infra",
    "migrations",
    "scripts",
    "audit",
    "spec",
    "tests",
    "contracts",
    "packages",
    "data",
    "e2e",
    "workspace-hack",
    "xtask",
    "target",
    "src",
    "lib",
    "cmd",
    "pkg",
    "domain",
    "models",
    "product",
    "research",
    "system",
    "user",
    ".git",
    ".github",
    ".vscode",
    ".githooks",
    ".cargo",
    ".config",
    ".ais",
];
/// Canonical predicate for ignored directories across all AIS scanners and indexers
pub fn is_ignored_directory_name(name: &str) -> bool {
    matches!(
        name,
        "target"
            | "node_modules"
            | ".git"
            | ".cargo"
            | ".rustup"
            | ".turso"
            | ".next"
            | ".twenty"
            | "dist"
            | "build"
            | ".venv"
            | "venv"
            | "site-packages"
            | "__pycache__"
            | ".android-sdk"
            | "android-sdk"
            | ".gradle"
            | "fixtures"
            | ".cache"
            | ".ais"
            | ".freshcredit"
            | ".terraform"
            | "audit"
            | "playwright-report"
            | "test-results"
            | ".playwright-mcp"
            | "archive"
            | "scripts-backup"
            | ".lake"
            | ".tools"
            | ".pytest_cache"
            | ".mypy_cache"
            | "mutants.out"
            | "mutants.out.old"
            | "states"
    )
}

/// Summary report of structural audit
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StructureScanReport {
    pub total_violations: usize,
    pub root_violations: usize,
    pub db_leak_violations: usize,
    pub doc_topology_violations: usize,
    pub ais_isolation_violations: usize,
    pub findings: Vec<Finding>,
}

/// Find the true monorepo or workspace root by preferring ancestor `ais.yaml` / `.git` markers
/// over nested sub-package `package.json` files (preventing stray `.ais`/`.freshcredit` caches).
pub fn find_workspace_root(start: &Path) -> PathBuf {
    let base = if start == Path::new(".") {
        std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
    } else {
        start.to_path_buf()
    };
    let mut current = base.clone();
    loop {
        if current.join("ais.yaml").exists() {
            return current;
        }
        if !current.pop() {
            break;
        }
    }
    let mut current = base.clone();
    loop {
        if current.join(".git").exists()
            || (current.join("Cargo.lock").exists()
                && (current.join("apps").exists() || current.join("crates").exists()))
        {
            return current;
        }
        if !current.pop() {
            break;
        }
    }
    let mut current = base;
    loop {
        if current.join("Cargo.lock").exists()
            || current.join("package.json").exists()
            || current.join("pyproject.toml").exists()
        {
            return current;
        }
        if !current.pop() {
            return start.to_path_buf();
        }
    }
}

/// Canonical dynamic inventory of all codebase roots, routes, and templates.
/// Used across all AIS scanners to guarantee 100% monorepo coverage without hardcoded paths.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WorkspaceInventory {
    /// All Rust and polyglot source roots configured in `ais.yaml` (`workspace_layout.source_roots`)
    pub source_roots: Vec<PathBuf>,
    /// All directories containing Axum router declarations
    pub route_dirs: Vec<PathBuf>,
    /// All template directories (Askama/HTML) across product applications and services
    pub template_dirs: Vec<PathBuf>,
}

impl WorkspaceInventory {
    /// Dynamically discovers all workspace source roots, route directories, and template directories.
    pub fn discover(root: &Path) -> Self {
        let mut source_roots = Vec::new();
        let mut route_dirs = Vec::new();
        let mut template_dirs = Vec::new();

        let layout = crate::layout::WorkspaceLayout::for_root(root);
        // 1. Discover all architectural source roots configured in ais.yaml (with generic polyglot fallbacks)
        for parent_rel in &layout.source_roots {
            let parent = root.join(parent_rel);
            if parent.is_dir() {
                source_roots.push(parent);
            }
        }
        let manifest = crate::pallets::load_manifest(root);
        for allow_dir in &manifest.root_allow_dirs {
            if matches!(
                allow_dir.as_str(),
                "public" | "monitoring" | "runbooks" | "examples" | "docs"
            ) {
                continue;
            }
            let cand = root.join(allow_dir);
            if cand.is_dir() && !source_roots.contains(&cand) {
                source_roots.push(cand);
            }
        }
        if source_roots.is_empty() {
            source_roots.push(root.to_path_buf());
        }

        // 2. Discover all route directories and template directories across the codebase
        for entry in walkdir::WalkDir::new(root)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| {
                if e.file_type().is_dir() {
                    !is_ignored_directory_name(&e.file_name().to_string_lossy())
                } else {
                    true
                }
            })
            .flatten()
        {
            if entry.file_type().is_dir() {
                let name = entry.file_name().to_string_lossy();
                if name == "templates" {
                    template_dirs.push(entry.path().to_path_buf());
                } else if name == "routes" || name == "router" {
                    route_dirs.push(entry.path().to_path_buf());
                }
            }
        }

        // Add services with in-line routing configured in ais.yaml workspace_layout.inline_route_dirs
        for rel in &layout.inline_route_dirs {
            let cand = root.join(rel);
            if cand.is_dir() && !route_dirs.contains(&cand) {
                route_dirs.push(cand);
            }
        }

        source_roots.sort();
        source_roots.dedup();
        route_dirs.sort();
        route_dirs.dedup();
        template_dirs.sort();
        template_dirs.dedup();

        Self {
            source_roots,
            route_dirs,
            template_dirs,
        }
    }

    /// Returns a strictly deduplicated, canonical list of all workspace source/scannable files.
    /// Prefers git ls-files when in a repository, with fallback to deduplicated directory walks.
    pub fn collect_canonical_files(&self, root: &Path) -> Vec<PathBuf> {
        let tracked = crate::discovery::collect_git_tracked_files(root);
        if !tracked.is_empty() {
            let mut res: Vec<PathBuf> = tracked.into_iter().map(|p| root.join(p)).collect();
            res.sort();
            res.dedup();
            return res;
        }

        let mut files = Vec::new();
        for dir in &self.source_roots {
            if !dir.exists() {
                continue;
            }
            for entry in walkdir::WalkDir::new(dir)
                .follow_links(false)
                .into_iter()
                .filter_entry(|e| {
                    if e.file_type().is_dir() {
                        !is_ignored_directory_name(&e.file_name().to_string_lossy())
                    } else {
                        true
                    }
                })
                .flatten()
            {
                if entry.file_type().is_file() {
                    files.push(entry.path().to_path_buf());
                }
            }
        }
        files.sort();
        files.dedup();
        files
    }
}

/// Audit root directory hygiene (ROOT-001)
pub fn check_root_hygiene(root: &Path, findings: &mut Vec<Finding>) -> usize {
    let mut violations = 0;
    let mut allowed_files: HashSet<String> = ALLOWED_ROOT_FILES
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let allowed_dirs: HashSet<String> =
        ALLOWED_ROOT_DIRS.iter().map(|s| (*s).to_string()).collect();
    let manifest = crate::pallets::load_manifest(root);
    let layout = crate::layout::WorkspaceLayout::for_root(root);
    let mut allowed_dirs = allowed_dirs;
    allowed_files.extend(manifest.root_allow_files);
    allowed_dirs.extend(manifest.root_allow_dirs);
    let is_polyglot = fs::read_to_string(root.join("ais.yaml"))
        .map(|y| {
            y.contains("profile: \"polyglot\"")
                || y.contains("profile: 'polyglot'")
                || y.contains("profile: polyglot")
        })
        .unwrap_or(false);
    if is_polyglot {
        allowed_files.extend(
            [
                "SHA256_REPRODUCIBILITY_MANIFEST.json",
                "requirements.txt",
                "LICENSE-NC",
                "CITATION.cff",
                "pyproject.toml",
            ]
            .into_iter()
            .map(str::to_string),
        );
        allowed_dirs.extend(
            [
                "manuscripts",
                "formal",
                "protocols",
                "code",
                "figures",
                ".venv",
                ".pytest_cache",
            ]
            .into_iter()
            .map(str::to_string),
        );
    }
    if !crate::pallets::is_sovereign_managed_root(root) {
        allowed_files.extend(
            [
                "AUTHORS",
                "AUTHORS.md",
                "CMakeLists.txt",
                "CMakePresets.txt",
                "SECURITY.md",
                "CODE_OF_CONDUCT.md",
                "COPYING",
                "NOTICE",
                "VERSION",
                "flake.nix",
                "flake.lock",
                ".editorconfig",
                ".clang-format",
                ".clang-tidy",
                ".git-blame-ignore-revs",
                "build.zig",
                "meson.build",
                "pyproject.toml",
                "setup.py",
                "setup.cfg",
                "go.mod",
                "go.sum",
                "package.json",
                "package-lock.json",
                "pnpm-lock.yaml",
            ]
            .into_iter()
            .map(str::to_string),
        );
        allowed_dirs.extend(
            [
                "bindings", "examples", "benches", "include", "cmake", "ci", "man", "bench",
                "fuzz", "samples", "tools", "ggml", "common",
            ]
            .into_iter()
            .map(str::to_string),
        );
    }
    if root.join("package.json").is_file() {
        allowed_files.extend(
            [
                "package.json",
                "package-lock.json",
                "pnpm-lock.yaml",
                "pnpm-workspace.yaml",
                "tsconfig.json",
                "next-env.d.ts",
                "next.config.mjs",
                "next.config.js",
                "next.config.ts",
                "postcss.config.mjs",
                "tailwind.config.ts",
                "tailwind.config.js",
                "components.json",
                "playwright.config.ts",
                ".eslintrc.json",
                ".prettierrc",
                ".prettierignore",
                "Dockerfile",
            ]
            .into_iter()
            .map(str::to_string),
        );
        allowed_dirs.extend(
            ["app", "public", "components", "styles", "hooks"]
                .into_iter()
                .map(str::to_string),
        );
    }

    let Ok(entries) = fs::read_dir(root) else {
        return 0;
    };

    for entry in entries.flatten() {
        let path = entry.path();
        let name_str = entry.file_name().to_string_lossy().to_string();
        if path.is_dir()
            && (is_ignored_directory_name(&name_str) || layout.is_cache_dir_name(&name_str))
        {
            continue;
        }

        if path.is_file() {
            let is_git_worktree_pointer = name_str == ".git"
                && fs::read_to_string(&path).is_ok_and(|s| s.trim_start().starts_with("gitdir:"));
            let ignored_by_pattern = name_str.ends_with(".tsbuildinfo")
                && fs::read_to_string(root.join(".gitignore"))
                    .is_ok_and(|gi| gi.contains("*.tsbuildinfo"));
            if !allowed_files.contains(name_str.as_str())
                && !ignored_by_pattern
                && !is_git_worktree_pointer
            {
                violations += 1;
                findings.push(Finding {
                    rule_code: "ROOT-001".to_string(),
                    severity: Severity::High,
                    message: format!(
                        "Unauthorized rogue file '{name_str}' in workspace root. Move to canonical directory or add to .gitignore"
                    ),
                    file: path,
                    line: 1,
                    confidence: Confidence::new(0.95),
                    suppressed: None,
                    hint: Some("Root directory must only contain standard workspace manifests".to_string()),
                });
            }
        } else if path.is_dir() && !allowed_dirs.contains(name_str.as_str()) {
            violations += 1;
            findings.push(Finding {
                rule_code: "ROOT-001".to_string(),
                severity: Severity::High,
                message: format!(
                    "Unauthorized rogue directory '{name_str}' in workspace root. Move to canonical location or add to .gitignore"
                ),
                file: path,
                line: 1,
                confidence: Confidence::new(0.95),
                suppressed: None,
                hint: Some("Root directory must only contain standard architectural directories".to_string()),
            });
        }
    }
    violations
}

/// Audit database file leakage outside storage dirs (ROOT-002)
pub fn check_database_leakage(root: &Path, findings: &mut Vec<Finding>) -> usize {
    let mut violations = 0;
    let layout = crate::layout::WorkspaceLayout::for_root(root);

    for entry in walkdir::WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            let fname = e.file_name().to_string_lossy();
            if e.file_type().is_dir()
                && (is_ignored_directory_name(&fname) || layout.is_cache_dir_name(&fname))
            {
                return false;
            }
            let p = e.path().to_string_lossy();
            !p.contains("target")
                && !p.contains(".git")
                && !p.contains("node_modules")
                && !p.contains(".cargo")
                && !p.contains(".rustup")
                && !p.contains(".ais/data")
                && !p.contains("fixtures")
        })
        .flatten()
    {
        if entry.file_type().is_file() {
            let name = entry.file_name().to_string_lossy();
            let is_db = name.ends_with(".db")
                || name.ends_with(".sqlite")
                || name.ends_with(".sqlite3")
                || name.ends_with("-wal")
                || name.ends_with("-shm")
                || name.contains("DATABASE_URL");

            if is_db {
                violations += 1;
                findings.push(Finding {
                    rule_code: "ROOT-002".to_string(),
                    severity: Severity::Critical,
                    message: format!(
                        "Database or journal file '{}' found outside authorized data store directories",
                        entry.path().display()
                    ),
                    file: entry.path().to_path_buf(),
                    line: 1,
                    confidence: Confidence::new(1.0),
                    suppressed: None,
                    hint: Some("Store SQLite databases exclusively under .ais/data/".to_string()),
                });
            }
        }
    }

    violations
}

/// Audit broken symlinks across repository (HYGIENE-001)
pub fn check_broken_symlinks(root: &Path, findings: &mut Vec<Finding>) -> usize {
    let mut violations = 0;
    for entry in walkdir::WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            let p = e.path().to_string_lossy();
            !p.contains("target")
                && !p.contains(".git")
                && !p.contains("node_modules")
                && !p.contains(".cargo")
        })
        .flatten()
    {
        if entry.path_is_symlink() && fs::metadata(entry.path()).is_err() {
            violations += 1;
            findings.push(Finding {
                rule_code: "HYGIENE-001".to_string(),
                severity: Severity::High,
                message: format!(
                    "Broken symbolic link '{}' detected; target does not exist",
                    entry.path().display()
                ),
                file: entry.path().to_path_buf(),
                line: 1,
                confidence: Confidence::new(1.0),
                suppressed: None,
                hint: Some("Remove dangling symlink or repair its target path".to_string()),
            });
        }
    }
    violations
}

/// Audit AIS runtime cache and state isolation (AIS-ISO-001)
pub fn check_ais_isolation(root: &Path, findings: &mut Vec<Finding>) -> usize {
    let mut violations = 0;
    for entry in walkdir::WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            let p = e.path();
            if p == root {
                return true;
            }
            let name = e.file_name().to_string_lossy();
            if matches!(
                name.as_ref(),
                "node_modules" | ".git" | ".cargo" | ".rustup" | ".turso" | ".venv" | "venv"
            ) {
                return false;
            }
            if p.parent() == Some(root)
                && matches!(name.as_ref(), ".ais" | ".freshcredit" | "target")
            {
                return false;
            }
            if p != root && p.join("ais.yaml").is_file() {
                return false;
            }
            true
        })
        .flatten()
    {
        let name = entry.file_name().to_string_lossy();
        if entry.file_type().is_dir() && (name == ".freshcredit" || name == ".ais") {
            violations += 1;
            findings.push(Finding {
                rule_code: "AIS-ISO-001".to_string(),
                severity: Severity::High,
                message: format!(
                    "Stray nested AIS state directory '{}' resides outside canonical workspace root",
                    entry.path().display()
                ),
                file: entry.path().to_path_buf(),
                line: 1,
                confidence: Confidence::new(1.0),
                suppressed: None,
                hint: Some(
                    "Remove stray nested directory and anchor AIS runners via find_workspace_root()"
                        .to_string(),
                ),
            });
            continue;
        }
        if entry.file_type().is_file() && entry.file_name() == ".ais_scanner_cache.json" {
            violations += 1;
            findings.push(Finding {
                rule_code: "AIS-ISO-001".to_string(),
                severity: Severity::High,
                message: format!(
                    "AIS scanner cache '{}' resides outside authorized .ais/cache/ location",
                    entry.path().display()
                ),
                file: entry.path().to_path_buf(),
                line: 1,
                confidence: Confidence::new(1.0),
                suppressed: None,
                hint: Some(
                    "Relocate cache to .ais/cache/ to isolate AIS tooling from product code"
                        .to_string(),
                ),
            });
        }
    }

    violations
}
/// Audit unauthorized Python scripts and virtual environments outside strict allowlists (RUST-FIRST-001)
pub fn check_unauthorized_scripts(root: &Path, findings: &mut Vec<Finding>) -> usize {
    if !crate::pallets::is_sovereign_managed_root(root) {
        return 0;
    }
    let mut violations = 0;
    let ais_yaml = fs::read_to_string(root.join("ais.yaml")).unwrap_or_default();
    let allows_python = ais_yaml.contains("\"python\"")
        || ais_yaml.contains("'python'")
        || ais_yaml.contains("- python");
    let rust_mandate = ais_yaml.contains("LANG-RUST-001");
    let manifest = crate::pallets::load_manifest(root);
    let manifest_excludes = crate::pallets::compile_manifest_excludes(root);
    let shell_allow = crate::pallets::compile_shell_allowlist(root);
    let allowlist_files: Option<HashSet<String>> = manifest
        .rust_first_allowlist
        .as_deref()
        .and_then(|rel| fs::read_to_string(root.join(rel)).ok())
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
        .and_then(|val| val.get("files").and_then(|f| f.as_object()).cloned())
        .map(|obj| obj.keys().cloned().collect());

    for entry in walkdir::WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            let p = e.path().to_string_lossy();
            !crate::pallets::is_manifest_excluded(root, e.path(), manifest_excludes.as_ref())
                && !p.contains("target")
                && !p.contains(".git")
                && !p.contains("node_modules")
                && !p.contains(".cargo")
                && !p.contains(".lake")
                && !p.contains("fixtures")
                && !p.contains("docs/_archive")
                && !p.contains("/spec/")
                && !p.contains("transcribe")
                && !p.contains("native")
                && !p.contains("entra-external-id")
                && !p.contains("brian2_docas")
                && !p.contains("auth/app.py")
                && !(allows_python && (p.contains("/.venv") || p.contains("/__pycache__")))
        })
        .flatten()
    {
        let p = entry.path().to_string_lossy();
        let rel_str = entry
            .path()
            .strip_prefix(root)
            .unwrap_or(entry.path())
            .to_string_lossy()
            .replace('\\', "/");
        if allows_python
            && entry.file_type().is_file()
            && p.ends_with(".py")
            && !crate::pallets::is_manifest_excluded(root, entry.path(), manifest_excludes.as_ref())
        {
            if let Some(ref allowed) = allowlist_files {
                if !allowed.contains(&rel_str) {
                    violations += 1;
                    findings.push(Finding {
                        rule_code: "RUST-FIRST-001".to_string(),
                        severity: Severity::High,
                        message: format!(
                            "Unregistered Python script '{rel_str}' missing from {}",
                            manifest
                                .rust_first_allowlist
                                .as_deref()
                                .unwrap_or("rust_first_allowlist.json")
                        ),
                        file: entry.path().to_path_buf(),
                        line: 1,
                        confidence: Confidence::new(1.0),
                        suppressed: None,
                        hint: Some(
                            "Port script to Rust or register justification in rust_first_allowlist.json"
                                .to_string(),
                        ),
                    });
                }
            }
        }
        if !allows_python && entry.file_type().is_file() && p.ends_with(".py") {
            violations += 1;
            findings.push(Finding {
                rule_code: "RUST-FIRST-001".to_string(),
                severity: Severity::High,
                message: format!(
                    "Unauthorized Python script '{}' detected; operational tooling and scanners must be written in Rust (cargo xtask)",
                    entry.path().display()
                ),
                file: entry.path().to_path_buf(),
                line: 1,
                confidence: Confidence::new(1.0),
                suppressed: None,
                hint: Some("Migrate script logic into a cargo xtask subcommand or delete obsolete file".to_string()),
            });
        }
        if entry.file_type().is_file() && p.ends_with(".sh") {
            let fname = entry.file_name().to_str().unwrap_or("");
            let is_container_or_k3s_hook = matches!(
                fname,
                "entrypoint.sh"
                    | "finalize.sh"
                    | "user-patches.sh"
                    | "k3s-killall.sh"
                    | "k3s-uninstall.sh"
            );
            let is_shell_allowlisted =
                crate::pallets::is_manifest_excluded(root, entry.path(), shell_allow.as_ref());
            if rust_mandate && !is_container_or_k3s_hook && !is_shell_allowlisted {
                violations += 1;
                findings.push(Finding {
                    rule_code: "LANG-RUST-001".to_string(),
                    severity: Severity::Medium,
                    message: format!(
                        "Operational shell script '{}' violates Pure Rust Execution Mandate (LANG-RUST-001)",
                        entry.path().display()
                    ),
                    file: entry.path().to_path_buf(),
                    line: 1,
                    confidence: Confidence::new(0.95),
                    suppressed: None,
                    hint: Some("Migrate periodic/operational logic into native Rust (shigaki-srv or xtask)".to_string()),
                });
            }
        }
        if !allows_python
            && entry.file_type().is_dir()
            && (entry.file_name() == ".venv" || entry.file_name() == "__pycache__")
        {
            violations += 1;
            findings.push(Finding {
                rule_code: "RUST-FIRST-001".to_string(),
                severity: Severity::High,
                message: format!(
                    "Unauthorized Python virtualenv or bytecode directory '{}' detected",
                    entry.path().display()
                ),
                file: entry.path().to_path_buf(),
                line: 1,
                confidence: Confidence::new(1.0),
                suppressed: None,
                hint: Some("Purge virtual environment and gitignore bytecode".to_string()),
            });
        }
    }
    violations
}

pub fn clean_git_cmd() -> std::process::Command {
    let mut cmd = std::process::Command::new("git");
    for var in [
        "GIT_INDEX_FILE",
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    ] {
        cmd.env_remove(var);
    }
    cmd
}

fn collect_git_rs_paths(root: &Path) -> Option<(HashSet<String>, Vec<String>)> {
    if !root.join(".git").exists() {
        return None;
    }
    let root_s = root.to_string_lossy();
    let st_out = clean_git_cmd()
        .args([
            "-C",
            &root_s,
            "status",
            "--porcelain",
            "--untracked-files=all",
            "--",
            "*.rs",
        ])
        .output()
        .ok()?;
    if !st_out.status.success() {
        return None;
    }
    let untracked: HashSet<String> = String::from_utf8_lossy(&st_out.stdout)
        .lines()
        .filter_map(|l| l.strip_prefix("?? "))
        .map(|p| p.trim().trim_matches('"').replace('\\', "/"))
        .collect();
    if untracked.is_empty() {
        return None;
    }
    let ls_out = clean_git_cmd()
        .args(["-C", &root_s, "ls-files", "--", "*.rs"])
        .output()
        .ok()?;
    if !ls_out.status.success() {
        return None;
    }
    let tracked = String::from_utf8_lossy(&ls_out.stdout)
        .lines()
        .map(|l| l.trim().replace('\\', "/"))
        .filter(|l| !l.is_empty())
        .collect();
    Some((untracked, tracked))
}

fn parse_mod_path_attr(t: &str) -> Option<String> {
    let rest = t.strip_prefix("#[path")?;
    let (_, rhs) = rest.split_once('=')?;
    let q1 = rhs.find('"')?;
    let q2 = rhs[q1 + 1..].find('"')?;
    Some(rhs[q1 + 1..q1 + 1 + q2].to_string())
}

fn scan_staged_rs_blob(
    root: &Path,
    rel: &str,
    src: &str,
    untracked: &HashSet<String>,
    findings: &mut Vec<Finding>,
) -> usize {
    let parent_dir = Path::new(rel).parent().unwrap_or_else(|| Path::new(""));
    let mut pending_path: Option<String> = None;
    let mut violations = 0usize;
    for line in src.lines() {
        let t = line.trim();
        if t.starts_with("//") {
            continue;
        }
        if let Some(p) = parse_mod_path_attr(t) {
            pending_path = Some(p);
            continue;
        }
        let mod_name = t
            .strip_prefix("pub mod ")
            .or_else(|| t.strip_prefix("pub(crate) mod "))
            .or_else(|| t.strip_prefix("pub(super) mod "))
            .or_else(|| t.strip_prefix("mod "))
            .and_then(|tail| tail.strip_suffix(';').map(str::trim));
        let Some(mod_name) = mod_name else {
            pending_path = None;
            continue;
        };
        let candidates: Vec<String> = if let Some(p) = pending_path.take() {
            vec![parent_dir.join(p).to_string_lossy().replace('\\', "/")]
        } else {
            vec![
                parent_dir
                    .join(format!("{mod_name}.rs"))
                    .to_string_lossy()
                    .replace('\\', "/"),
                parent_dir
                    .join(mod_name)
                    .join("mod.rs")
                    .to_string_lossy()
                    .replace('\\', "/"),
            ]
        };
        for cand in candidates {
            let norm_cand = cand.trim_start_matches("./").to_string();
            if untracked.contains(&norm_cand) {
                violations += 1;
                findings.push(Finding {
                    rule_code: "GIT-STAGED-MOD-UNTRACKED-TARGET-001".to_string(),
                    severity: Severity::Critical,
                    message: format!(
                        "Staged/committed '{rel}' declares external module '{norm_cand}' which is untracked in Git index"
                    ),
                    file: root.join(rel),
                    line: 1,
                    confidence: Confidence::new(1.0),
                    suppressed: None,
                    hint: Some(format!("Run `git add {norm_cand}` before committing")),
                });
            }
        }
    }
    violations
}

pub fn check_staged_mod_targets_tracked(root: &Path, findings: &mut Vec<Finding>) -> usize {
    let Some((untracked, tracked)) = collect_git_rs_paths(root) else {
        return 0;
    };
    if untracked.is_empty() {
        return 0;
    }
    // Only a Rust file in the untracked file's own directory (or immediate parent dir for
    // `mod foo;` -> `foo/mod.rs`) can declare an untracked submodule target.
    let mut candidate_dirs: HashSet<String> = HashSet::new();
    for u in &untracked {
        if let Some(p1) = Path::new(u).parent() {
            let s1 = p1.to_string_lossy().replace('\\', "/");
            if !s1.is_empty() {
                candidate_dirs.insert(s1);
            }
            if let Some(p2) = p1.parent() {
                let s2 = p2.to_string_lossy().replace('\\', "/");
                if !s2.is_empty() {
                    candidate_dirs.insert(s2);
                }
            }
        }
    }
    if candidate_dirs.is_empty() {
        return 0;
    }
    let matching: Vec<&str> = tracked
        .iter()
        .filter(|rel| {
            let dir = Path::new(rel.as_str())
                .parent()
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_default();
            candidate_dirs.contains(&dir)
        })
        .map(String::as_str)
        .collect();
    if matching.is_empty() {
        return 0;
    }
    // Fetch all staged blobs in ONE `git cat-file --batch` subprocess instead of N `git show` forks.
    use std::io::{BufRead, BufReader, Read, Write};
    use std::process::Stdio;
    let Ok(mut child) = clean_git_cmd()
        .args(["-C", &root.to_string_lossy(), "cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return 0;
    };
    let mut stdin_buf = String::with_capacity(matching.len() * 64);
    for rel in &matching {
        stdin_buf.push(':');
        stdin_buf.push_str(rel);
        stdin_buf.push('\n');
    }
    let writer_handle = child.stdin.take().map(|mut stdin| {
        std::thread::spawn(move || {
            let _ = stdin.write_all(stdin_buf.as_bytes());
        })
    });
    let mut violations = 0usize;
    if let Some(stdout) = child.stdout.take() {
        let mut reader = BufReader::new(stdout);
        let mut header = String::new();
        for rel in &matching {
            header.clear();
            if reader.read_line(&mut header).ok().unwrap_or(0) == 0 {
                break;
            }
            let h = header.trim_end();
            if h.ends_with(" missing") {
                continue;
            }
            let Some(size_str) = h.split_whitespace().nth(2) else {
                continue;
            };
            let Ok(size) = size_str.parse::<usize>() else {
                continue;
            };
            let mut blob = vec![0u8; size];
            if reader.read_exact(&mut blob).is_err() {
                break;
            }
            let mut nl = [0u8; 1];
            let _ = reader.read_exact(&mut nl);
            let src = String::from_utf8_lossy(&blob);
            violations += scan_staged_rs_blob(root, rel, &src, &untracked, findings);
        }
    }
    if let Some(h) = writer_handle {
        let _ = h.join();
    }
    let _ = child.wait();
    violations
}

/// Execute full codebase structure audit
pub fn scan_codebase_structure(start: &Path) -> StructureScanReport {
    let root = find_workspace_root(start);
    let engine_fp = crate::cache::compute_engine_fingerprint(&root);
    let ws_digest = crate::cache::workspace_stat_digest(&root);
    let mut cache = crate::cache::load_layer_cache(&root, engine_fp);
    if let Some((cached_d, ref rep)) = cache.cached_structure {
        if cached_d == ws_digest {
            return rep.clone();
        }
    }
    let mut findings = Vec::new();
    let root_violations = check_root_hygiene(&root, &mut findings);
    let db_leak_violations = check_database_leakage(&root, &mut findings);
    let ais_isolation_violations = check_ais_isolation(&root, &mut findings);
    let broken_symlink_violations = check_broken_symlinks(&root, &mut findings);
    let script_drift_violations = check_unauthorized_scripts(&root, &mut findings);
    let staged_mod_violations = check_staged_mod_targets_tracked(&root, &mut findings);
    let total_violations = root_violations
        + db_leak_violations
        + ais_isolation_violations
        + broken_symlink_violations
        + script_drift_violations
        + staged_mod_violations;

    let report = StructureScanReport {
        total_violations,
        root_violations,
        db_leak_violations,
        doc_topology_violations: broken_symlink_violations,
        ais_isolation_violations,
        findings,
    };
    cache.cached_structure = Some((ws_digest, report.clone()));
    crate::cache::save_layer_cache(&root, &cache);
    report
}

/// Automatically remediate rogue artifacts and enforce structure
pub fn remediate_structure(root: &Path) -> (usize, Vec<String>) {
    let mut actions = Vec::new();

    // 1. Clean root cache if lingering
    let root_cache = root.join(".ais_scanner_cache.json");
    if fs::remove_file(&root_cache).is_ok() {
        actions.push("Purged legacy root .ais_scanner_cache.json".to_string());
    }

    // 2. Remove any database spill files in root
    if let Ok(entries) = fs::read_dir(root) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.contains("DATABASE_URL")
                || name.ends_with(".db")
                || name.ends_with("-wal")
                || name.ends_with("-shm")
            {
                let _ = fs::remove_file(entry.path());
                actions.push(format!("Purged rogue database spill file: {name}"));
            }
        }
    }

    // 3. Purge leaked test database files across repository (single O(N) walk)
    for entry in walkdir::WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            let p = e.path().to_string_lossy();
            !p.contains("target")
                && !p.contains(".git")
                && !p.contains("node_modules")
                && !p.contains(".freshcredit")
                && !p.contains("/data")
                && !p.contains("fixtures")
        })
        .flatten()
    {
        if entry.file_type().is_file() {
            let name = entry.file_name().to_string_lossy();
            let is_leak = name.ends_with(".db")
                || name.ends_with(".sqlite")
                || name.ends_with(".sqlite3")
                || name.ends_with("-wal")
                || name.ends_with("-shm")
                || name.contains("DATABASE_URL");

            if is_leak {
                let _ = fs::remove_file(entry.path());
                actions.push(format!(
                    "Purged leaked database artifact: {}",
                    entry.path().display()
                ));
            }
        }
    }

    // 4. Purge stale test database files in OS temp directory (std::env::temp_dir)
    let tmp_dir = std::env::temp_dir();
    if let Ok(entries) = fs::read_dir(&tmp_dir) {
        let mut purged_tmp_count = 0usize;
        let stale_cutoff = std::time::Duration::from_secs(3600);
        for entry in entries.flatten() {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            let is_test_db_or_tmp = (name.starts_with("test_")
                || name.starts_with("anchor_log_store_")
                || name.starts_with("sweep_store_")
                || name.starts_with("fc_vid_")
                || name.starts_with("plaid_tokens_test_")
                || name.starts_with("approve_canon_")
                || name.starts_with("test-upload")
                || name.starts_with("test-sim-")
                || name.starts_with("_pandoc_"))
                && (name.ends_with(".db")
                    || name.ends_with(".db-wal")
                    || name.ends_with(".db-shm")
                    || name.starts_with("test-upload")
                    || name.starts_with("test-sim-")
                    || name.starts_with("_pandoc_"));
            if !is_test_db_or_tmp {
                continue;
            }
            let is_stale = p
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|mtime| std::time::SystemTime::now().duration_since(mtime).ok())
                .is_some_and(|age| age > stale_cutoff);
            if is_stale && fs::remove_file(&p).is_ok() {
                purged_tmp_count += 1;
            }
        }
        if purged_tmp_count > 0 {
            actions.push(format!(
                "Purged {purged_tmp_count} stale test artifact(s) from {}",
                tmp_dir.display()
            ));
        }
    }

    // 3. Move root STYLE_CANON.md if present
    let root_style = root.join("STYLE_CANON.md");
    if root_style.exists() {
        let target_dir = root.join("docs/design");
        let _ = fs::create_dir_all(&target_dir);
        let target = target_dir.join("STYLE_CANON.md");
        if fs::rename(&root_style, &target).is_ok() {
            actions.push("Relocated STYLE_CANON.md to docs/design/STYLE_CANON.md".to_string());
        }
    }

    let count = actions.len();
    (count, actions)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_structure_scan_clean_root() {
        let root = Path::new(".");
        let report = scan_codebase_structure(root);
        assert_eq!(
            report.root_violations, 0,
            "Root must have 0 violations: {:?}",
            report.findings
        );
        assert_eq!(report.ais_isolation_violations, 0);
    }

    #[test]
    fn test_is_ignored_directory_name_vendor_and_build_dirs() {
        assert!(is_ignored_directory_name(".cargo"));
        assert!(is_ignored_directory_name(".rustup"));
        assert!(is_ignored_directory_name(".turso"));
        assert!(is_ignored_directory_name("target"));
        assert!(is_ignored_directory_name("node_modules"));
        assert!(is_ignored_directory_name(".git"));
        assert!(!is_ignored_directory_name("apps"));
        assert!(!is_ignored_directory_name("crates"));
    }

    #[test]
    fn test_staged_mod_untracked_target_caught() {
        let dir = std::env::temp_dir().join(format!("ais_git_mod_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).unwrap();
        let init = clean_git_cmd()
            .args(["init", "-q"])
            .current_dir(&dir)
            .status()
            .unwrap();
        assert!(init.success());
        fs::write(
            dir.join("src/lib.rs"),
            "#[path = \"missing_mod.rs\"]\nmod missing_mod;\n",
        )
        .unwrap();
        fs::write(dir.join("src/missing_mod.rs"), "pub fn ok() {}\n").unwrap();
        let add = clean_git_cmd()
            .args(["add", "src/lib.rs"])
            .current_dir(&dir)
            .status()
            .unwrap();
        assert!(add.success());

        let mut findings = Vec::new();
        let v = check_staged_mod_targets_tracked(&dir, &mut findings);
        assert_eq!(v, 1);
        assert_eq!(findings[0].rule_code, "GIT-STAGED-MOD-UNTRACKED-TARGET-001");

        let add2 = clean_git_cmd()
            .args(["add", "src/missing_mod.rs"])
            .current_dir(&dir)
            .status()
            .unwrap();
        assert!(add2.success());
        let mut clean = Vec::new();
        assert_eq!(check_staged_mod_targets_tracked(&dir, &mut clean), 0);
        let _ = fs::remove_dir_all(&dir);
    }
}
