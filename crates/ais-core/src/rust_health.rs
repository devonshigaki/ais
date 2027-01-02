//! Rust-Specific Idiomatic Health & Safety Metrics Engine
//!
//! Tracks language-level safety and architecture invariants:
//! - Unsafe block density (Target: 0 in binary crates, < 1% in core libraries)
//! - Production unwrap() & expect() panics outside #[cfg(test)]
//! - Dependency count from Cargo.lock (Target: < 250 unique third-party crates)
//! - Dynamic vs Static dispatch balance (dyn Trait vs generic monomorphization)
//! - Defect / Bug density normalized per thousand lines of code (KLOC)

use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::sync::LazyLock;
use walkdir::WalkDir;

static UNSAFE_RE: LazyLock<Regex> =
    LazyLock::new(
        || match Regex::new(r"\bunsafe\s*(?:\{|\bfn\b|\bimpl\b|\btrait\b)") {
            Ok(r) => r,
            Err(_) => unreachable!(),
        },
    );

static UNWRAP_RE: LazyLock<Regex> = LazyLock::new(|| match Regex::new(r"\.unwrap\(\)") {
    Ok(r) => r,
    Err(_) => unreachable!(),
});

static EXPECT_RE: LazyLock<Regex> = LazyLock::new(|| match Regex::new(r"\.expect\(") {
    Ok(r) => r,
    Err(_) => unreachable!(),
});

static PROD_ASSERT_RE: LazyLock<Regex> =
    LazyLock::new(|| match Regex::new(r"\bassert(?:_eq|_ne)?!\s*\(") {
        Ok(r) => r,
        Err(_) => unreachable!(),
    });

static DYN_TRAIT_RE: LazyLock<Regex> =
    LazyLock::new(
        || match Regex::new(r"\bdyn\s+(?:[a-z_][a-zA-Z0-9_]*::)*([A-Z][A-Za-z0-9_]*)") {
            Ok(r) => r,
            Err(_) => unreachable!(),
        },
    );

static GENERIC_IMPL_RE: LazyLock<Regex> = LazyLock::new(|| {
    match Regex::new(
        r"\b(?:impl\s*<|fn\s+[a-zA-Z0-9_]+\s*<|impl\s+[A-Z][a-zA-Z0-9_]*\s+for|:\s*impl\s+[A-Z]|->\s*impl\s+[A-Z])",
    ) {
        Ok(r) => r,
        Err(_) => unreachable!(),
    }
});

static CARGO_NAME_RE: LazyLock<Regex> =
    LazyLock::new(|| match Regex::new(r#"(?m)^\s*name\s*=\s*"([^"]+)""#) {
        Ok(r) => r,
        Err(_) => unreachable!(),
    });

/// Comprehensive Rust health report
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RustHealthReport {
    /// Total production Rust lines of code (excluding #[cfg(test)])
    pub production_loc: usize,
    /// Number of unsafe blocks in production code
    pub unsafe_blocks: usize,
    /// Percentage of lines containing unsafe blocks
    pub unsafe_density_pct: f64,
    /// Count of unwrap() calls in production paths
    pub production_unwraps: usize,
    /// Count of expect() calls in production paths
    pub production_expects: usize,
    /// Count of panicking assert! calls in production route/middleware/service paths
    pub production_asserts: usize,
    /// Count of dynamic dispatch (dyn Trait) instances
    pub dynamic_dispatch_count: usize,
    /// Count of generic monomorphized impls
    pub static_dispatch_count: usize,
    /// Unique crate count from Cargo.lock
    pub unique_dependency_crates: usize,
    /// Normalized defect density (bugs per 1,000 LOC)
    pub defect_density_per_kloc: f64,
    /// Whether `cargo-audit` binary is installed and available
    #[serde(default)]
    pub cargo_audit_available: bool,
    /// Whether `cargo-geiger` binary is installed and available
    #[serde(default)]
    pub cargo_geiger_available: bool,
    /// Explicit advisory warnings when static/security audit tools are missing
    #[serde(default)]
    pub tool_warnings: Vec<String>,
}

fn is_cargo_subcommand_available(bin_name: &str) -> bool {
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            if dir.join(bin_name).is_file() {
                return true;
            }
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let cargo_bin = Path::new(&home).join(".cargo").join("bin").join(bin_name);
        if cargo_bin.is_file() {
            return true;
        }
    }
    false
}

pub fn strip_raw_and_quoted_strings(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    while i < bytes.len() {
        let is_raw_start = (bytes[i] == b'r'
            || ((bytes[i] == b'b' || bytes[i] == b'c')
                && i + 1 < bytes.len()
                && bytes[i + 1] == b'r'))
            && (i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_'));
        if is_raw_start {
            let r_pos = if bytes[i] == b'r' { i } else { i + 1 };
            let mut j = r_pos + 1;
            let mut hashes = 0usize;
            while j < bytes.len() && bytes[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'"' {
                j += 1;
                while j < bytes.len() {
                    if bytes[j] == b'"' {
                        let mut k = 0usize;
                        while k < hashes && j + 1 + k < bytes.len() && bytes[j + 1 + k] == b'#' {
                            k += 1;
                        }
                        if k == hashes {
                            j += 1 + hashes;
                            break;
                        }
                    }
                    if bytes[j] == b'\n' {
                        out.push('\n');
                    }
                    j += 1;
                }
                out.push_str("\"\"");
                i = j;
                continue;
            }
        }
        let ch = src[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

pub fn strip_string_literals_for_scan(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut in_str = false;
    let mut escaped = false;
    for c in line.chars() {
        if in_str {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_str = false;
                out.push('"');
            }
        } else if c == '"' {
            in_str = true;
            out.push('"');
        } else {
            out.push(c);
        }
    }
    out
}

const STD_DYN_TRAIT_ALLOWLIST: &[&str] = &[
    "Error", "StdError", "Future", "Any", "Display", "Debug", "Stream", "Read", "Write", "Seek",
    "Iterator",
];

const ARCHITECTURAL_DYN_SUFFIXES: &[&str] = &[
    "Repo",
    "Repository",
    "Port",
    "Service",
    "Provider",
    "Client",
    "Store",
    "Adapter",
    "Handler",
    "Factory",
    "Manager",
    "Backend",
    "Verifier",
    "Validator",
    "Signer",
    "Resolver",
    "Executor",
    "Dispatcher",
    "Subscriber",
    "Transport",
    "Pipeline",
    "Sender",
    "Receiver",
    "Api",
    "Processor",
    "Registry",
    "Sink",
    "Source",
    "Policy",
    "Strategy",
    "Driver",
    "Oracle",
    "Clock",
    "Ledger",
    "Engine",
    "Kernel",
    "Authenticator",
    "Authorizer",
    "Encryptor",
    "Decryptor",
    "Config",
    "Connection",
];

fn is_allowed_dyn_trait(ident: &str) -> bool {
    STD_DYN_TRAIT_ALLOWLIST.contains(&ident)
        || ident.starts_with("Fn")
        || ARCHITECTURAL_DYN_SUFFIXES
            .iter()
            .any(|sfx| ident.ends_with(sfx))
}

#[derive(Default)]
struct FileHealthCounts {
    loc: usize,
    unsafe_blocks: usize,
    unwraps: usize,
    expects: usize,
    asserts: usize,
    dyn_dispatch: usize,
    static_dispatch: usize,
}

fn scan_rust_file_health(content: &str) -> FileHealthCounts {
    let prod_raw = crate::strip_cfg_test_blocks(content);
    let prod_string = strip_raw_and_quoted_strings(&prod_raw);
    let mut c = FileHealthCounts {
        loc: prod_string.lines().filter(|l| !l.trim().is_empty()).count(),
        static_dispatch: GENERIC_IMPL_RE.find_iter(&prod_string).count(),
        ..Default::default()
    };
    for l in prod_string.lines() {
        let trimmed = l.trim();
        if trimmed.starts_with("//")
            || trimmed.starts_with("/*")
            || trimmed.starts_with('*')
            || trimmed.starts_with('#')
        {
            continue;
        }
        let code_only = strip_string_literals_for_scan(trimmed);
        c.unsafe_blocks += UNSAFE_RE.find_iter(&code_only).count();
        c.unwraps += UNWRAP_RE.find_iter(&code_only).count();
        c.expects += EXPECT_RE.find_iter(&code_only).count();
        if PROD_ASSERT_RE.is_match(&code_only) {
            c.asserts += 1;
        }
        for cap in DYN_TRAIT_RE.captures_iter(&code_only) {
            if let Some(m) = cap.get(1) {
                let ident = m.as_str();
                if !is_allowed_dyn_trait(ident) {
                    c.dyn_dispatch += 1;
                }
            }
        }
    }
    c
}

/// Analyze workspace Rust health invariants
pub fn analyze_workspace_rust_health(
    root: &Path,
    active_findings_count: usize,
) -> RustHealthReport {
    use rayon::prelude::*;

    let engine_fp = crate::cache::compute_engine_fingerprint(root);
    let ws_digest = crate::cache::workspace_stat_digest(root);
    let mut cache = crate::cache::load_layer_cache(root, engine_fp);
    if active_findings_count == 0 {
        if let Some((cached_d, ref rep)) = cache.cached_rust_health {
            if cached_d == ws_digest {
                return rep.clone();
            }
        }
    }
    let manifest_excludes = crate::pallets::compile_manifest_excludes(root);
    let paths: Vec<std::path::PathBuf> = WalkDir::new(root)
        .into_iter()
        .filter_entry(|e| {
            !e.file_type().is_dir()
                || !crate::structure::is_ignored_directory_name(&e.file_name().to_string_lossy())
        })
        .filter_map(Result::ok)
        .map(|entry| entry.into_path())
        .filter(|path| {
            !(is_ignored_path(path)
                || crate::pallets::is_manifest_excluded(root, path, manifest_excludes.as_ref())
                || path.extension().and_then(|e| e.to_str()) != Some("rs")
                || crate::is_test_or_mock_path(path)
                || path.to_string_lossy().contains("canary"))
        })
        .collect();

    let per_file: Vec<FileHealthCounts> = paths
        .par_iter()
        .filter_map(|path| {
            fs::read_to_string(path)
                .ok()
                .map(|c| scan_rust_file_health(&c))
        })
        .collect();

    let mut production_loc = 0;
    let mut unsafe_blocks = 0;
    let mut production_unwraps = 0;
    let mut production_expects = 0;
    let mut production_asserts = 0;
    let mut dynamic_dispatch_count = 0;
    let mut static_dispatch_count = 0;
    for fc in per_file {
        production_loc += fc.loc;
        unsafe_blocks += fc.unsafe_blocks;
        production_unwraps += fc.unwraps;
        production_expects += fc.expects;
        production_asserts += fc.asserts;
        dynamic_dispatch_count += fc.dyn_dispatch;
        static_dispatch_count += fc.static_dispatch;
    }

    let unique_dependency_crates = count_unique_cargo_crates(root);

    let unsafe_density_pct = if production_loc > 0 {
        ((unsafe_blocks as f64 / production_loc as f64) * 100.0 * 1000.0).round() / 1000.0
    } else {
        0.0
    };

    let defect_density_per_kloc = if production_loc > 0 {
        ((active_findings_count as f64 / (production_loc as f64 / 1000.0)) * 100.0).round() / 100.0
    } else {
        0.0
    };

    let cargo_audit_available = is_cargo_subcommand_available("cargo-audit");
    let cargo_geiger_available = is_cargo_subcommand_available("cargo-geiger");
    let mut tool_warnings = Vec::new();
    if !cargo_audit_available {
        tool_warnings
            .push("cargo-audit not installed; CVE dependency verification degraded".to_string());
    }
    if !cargo_geiger_available {
        tool_warnings.push(
            "cargo-geiger not installed; transitive unsafe crate verification degraded".to_string(),
        );
    }

    let report = RustHealthReport {
        production_loc,
        unsafe_blocks,
        unsafe_density_pct,
        production_unwraps,
        production_expects,
        production_asserts,
        dynamic_dispatch_count,
        static_dispatch_count,
        unique_dependency_crates,
        defect_density_per_kloc,
        cargo_audit_available,
        cargo_geiger_available,
        tool_warnings,
    };
    if active_findings_count == 0 {
        cache.cached_rust_health = Some((ws_digest, report.clone()));
        crate::cache::save_layer_cache(root, &cache);
    }
    report
}

fn is_ignored_path(p: &Path) -> bool {
    let s = p.to_string_lossy();
    s.contains("/target/")
        || s.contains("/node_modules/")
        || s.contains("/.git/")
        || s.contains("/.cargo/")
        || s.contains("/.rustup/")
        || s.contains("/.turso/")
        || s.contains("/fixtures/")
        || s.contains("/docs/_archive/")
        || s.contains("/examples/")
        || s.contains("xtask/")
}

fn count_unique_cargo_crates(root: &Path) -> usize {
    let mut names = HashSet::new();
    let manifest_excludes = crate::pallets::compile_manifest_excludes(root);
    for entry in WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            if e.file_type().is_dir()
                && crate::structure::is_ignored_directory_name(&e.file_name().to_string_lossy())
            {
                return false;
            }
            if crate::pallets::is_manifest_excluded(root, e.path(), manifest_excludes.as_ref()) {
                return false;
            }
            !is_ignored_path(e.path())
        })
        .filter_map(Result::ok)
    {
        if !entry.file_type().is_file() || entry.file_name().to_string_lossy() != "Cargo.lock" {
            continue;
        }
        if let Ok(lock_content) = fs::read_to_string(entry.path()) {
            for cap in CARGO_NAME_RE.captures_iter(&lock_content) {
                names.insert(cap[1].to_string());
            }
        }
    }
    names.len()
}
