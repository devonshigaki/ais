//! Dynamic Repository AST Pattern Consensus Discovery
//!
//! Zero-prior extraction of dominant architectural invariants and parameter consensus
//! across any arbitrary repository (excluding the target file being patched to prevent self-leakage).

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use walkdir::WalkDir;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsensusPattern {
    pub pattern_id: String,
    pub family: String,
    pub dominant_value: String,
    pub occurrences: usize,
    pub total_observations: usize,
    pub files_matched: usize,
    pub consensus_ratio: f64,
    pub exemplar_files: Vec<String>,
    pub exemplar_snippet: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoConsensusReport {
    pub files_scanned: usize,
    pub excluded_target_file: String,
    pub patterns: Vec<ConsensusPattern>,
}

fn is_source_ext(p: &Path) -> bool {
    matches!(
        p.extension().and_then(|e| e.to_str()),
        Some(
            "rs" | "ts"
                | "tsx"
                | "js"
                | "mjs"
                | "py"
                | "sql"
                | "go"
                | "c"
                | "h"
                | "cc"
                | "cpp"
                | "cxx"
                | "hpp"
                | "hh"
                | "hxx"
        )
    )
}

fn extract_digits_after(haystack: &str, needle: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while let Some(idx) = haystack[pos..].find(needle) {
        let start = pos + idx + needle.len();
        let rest = haystack[start..].trim_start_matches([' ', '=', ':']);
        let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
        if !digits.is_empty() {
            out.push(digits);
        }
        pos = start;
    }
    out
}

fn push_obs(
    map: &mut BTreeMap<String, (usize, BTreeSet<String>, String)>,
    val: String,
    rel: &str,
    snippet: String,
) {
    let entry = map
        .entry(val)
        .or_insert_with(|| (0, BTreeSet::new(), snippet));
    entry.0 += 1;
    entry.1.insert(rel.to_string());
}

fn finalize_pattern(
    pattern_id: &str,
    family: &str,
    counts: &BTreeMap<String, (usize, BTreeSet<String>, String)>,
) -> Option<ConsensusPattern> {
    let total_observations: usize = counts.values().map(|(c, _, _)| *c).sum();
    if total_observations == 0 {
        return None;
    }
    let (dom_val, (occ, files, snip)) = counts
        .iter()
        .max_by(|a, b| a.1 .0.cmp(&b.1 .0).then_with(|| a.0.cmp(b.0)))?;
    Some(ConsensusPattern {
        pattern_id: pattern_id.to_string(),
        family: family.to_string(),
        dominant_value: dom_val.clone(),
        occurrences: *occ,
        total_observations,
        files_matched: files.len(),
        consensus_ratio: (*occ as f64) / (total_observations as f64),
        exemplar_files: files.iter().take(4).cloned().collect(),
        exemplar_snippet: snip.clone(),
    })
}
#[must_use]
pub fn discover_repo_pattern_consensus(
    root: &Path,
    exclude_rel_target: Option<&str>,
) -> RepoConsensusReport {
    discover_repo_pattern_consensus_with_target(root, exclude_rel_target, None)
}

#[must_use]
pub fn discover_repo_pattern_consensus_with_target(
    root: &Path,
    exclude_rel_target: Option<&str>,
    target_content: Option<&str>,
) -> RepoConsensusReport {
    let excl = exclude_rel_target
        .unwrap_or("")
        .trim()
        .trim_start_matches("./");
    let mut files_scanned = 0usize;
    let mut wal_limits: BTreeMap<String, (usize, BTreeSet<String>, String)> = BTreeMap::new();
    let mut busy_timeouts: BTreeMap<String, (usize, BTreeSet<String>, String)> = BTreeMap::new();
    let mut http_timeouts: BTreeMap<String, (usize, BTreeSet<String>, String)> = BTreeMap::new();
    let mut redirect_policies: BTreeMap<String, (usize, BTreeSet<String>, String)> =
        BTreeMap::new();
    let mut err_handling: BTreeMap<String, (usize, BTreeSet<String>, String)> = BTreeMap::new();

    for entry in WalkDir::new(root)
        .into_iter()
        .filter_entry(|e| {
            let name = e.file_name().to_string_lossy();
            !crate::structure::is_ignored_directory_name(&name) && name != ".ais" && name != ".git"
        })
        .flatten()
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        if !is_source_ext(path) {
            continue;
        }
        let rel = path
            .strip_prefix(root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        if !excl.is_empty() && rel == excl {
            continue;
        }
        let Ok(raw) = fs::read_to_string(path) else {
            continue;
        };
        files_scanned += 1;
        let prod = if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            crate::ast::strip_cfg_test_blocks(&raw)
        } else {
            raw
        };
        for d in extract_digits_after(&prod, "journal_size_limit") {
            push_obs(
                &mut wal_limits,
                d.clone(),
                &rel,
                format!("PRAGMA journal_size_limit={d};"),
            );
        }
        for d in extract_digits_after(&prod, "busy_timeout(Duration::from_millis(")
            .into_iter()
            .chain(extract_digits_after(
                &prod,
                "busy_timeout(std::time::Duration::from_millis(",
            ))
            .chain(extract_digits_after(&prod, "PRAGMA busy_timeout"))
        {
            push_obs(
                &mut busy_timeouts,
                d.clone(),
                &rel,
                format!("busy_timeout(Duration::from_millis({d}))"),
            );
        }
        for d in extract_digits_after(&prod, ".timeout(Duration::from_secs(") {
            push_obs(
                &mut http_timeouts,
                d.clone(),
                &rel,
                format!(".timeout(Duration::from_secs({d}))"),
            );
        }
        if prod.contains("redirect::Policy::none()") {
            push_obs(
                &mut redirect_policies,
                "Policy::none()".into(),
                &rel,
                ".redirect(reqwest::redirect::Policy::none())".into(),
            );
        }
        let checked_ops = prod.matches(".unwrap_or").count()
            + prod.matches(".map_err(").count()
            + prod.matches(".ok()?").count();
        if checked_ops > 0 {
            let e = err_handling
                .entry("checked_error_propagation".into())
                .or_insert_with(|| (0, BTreeSet::new(), "? / .unwrap_or / .map_err".into()));
            e.0 += checked_ops;
            e.1.insert(rel);
        }
    }

    let mut patterns = Vec::new();
    if let Some(p) = finalize_pattern("sqlite_journal_size_limit", "sqlite_wal", &wal_limits) {
        patterns.push(p);
    }
    if let Some(p) = finalize_pattern("sqlite_busy_timeout_ms", "sqlite_wal", &busy_timeouts) {
        patterns.push(p);
    }
    if let Some(p) = finalize_pattern("http_timeout_secs", "http_ssrf", &http_timeouts) {
        patterns.push(p);
    }
    if let Some(p) = finalize_pattern("http_redirect_policy", "http_ssrf", &redirect_policies) {
        patterns.push(p);
    }
    if let Some(p) = finalize_pattern("checked_error_handling", "panic_safety", &err_handling) {
        patterns.push(p);
    }

    if let Some(tc) = target_content {
        apply_single_file_ontology_fallbacks(&mut patterns, tc);
    }

    RepoConsensusReport {
        files_scanned,
        excluded_target_file: excl.to_string(),
        patterns,
    }
}

fn apply_single_file_ontology_fallbacks(
    patterns: &mut Vec<ConsensusPattern>,
    target_content: &str,
) {
    let touches_sqlite = target_content.contains("rusqlite")
        || target_content.contains("sqlite")
        || target_content.contains("journal_mode");
    if touches_sqlite
        && !patterns
            .iter()
            .any(|p| p.pattern_id == "sqlite_journal_size_limit")
    {
        patterns.push(ConsensusPattern {
            pattern_id: "sqlite_journal_size_limit".to_string(),
            family: "sqlite_wal".to_string(),
            dominant_value: "4194304".to_string(),
            occurrences: 0,
            total_observations: 0,
            files_matched: 0,
            consensus_ratio: 0.0,
            exemplar_files: vec!["ais-ontology://sqlite-wal-policy".to_string()],
            exemplar_snippet: "PRAGMA journal_size_limit=4194304; (governed ontology fallback: 0 peer files in repo)".to_string(),
        });
    }
    if touches_sqlite
        && !patterns
            .iter()
            .any(|p| p.pattern_id == "sqlite_busy_timeout_ms")
    {
        patterns.push(ConsensusPattern {
            pattern_id: "sqlite_busy_timeout_ms".to_string(),
            family: "sqlite_wal".to_string(),
            dominant_value: "5000".to_string(),
            occurrences: 0,
            total_observations: 0,
            files_matched: 0,
            consensus_ratio: 0.0,
            exemplar_files: vec!["ais-ontology://sqlite-wal-policy".to_string()],
            exemplar_snippet: "busy_timeout(Duration::from_millis(5000)) (governed ontology fallback: 0 peer files in repo)".to_string(),
        });
    }
    let touches_http =
        target_content.contains("reqwest::Client") || target_content.contains("Client::builder");
    if touches_http && !patterns.iter().any(|p| p.pattern_id == "http_timeout_secs") {
        patterns.push(ConsensusPattern {
            pattern_id: "http_timeout_secs".to_string(),
            family: "http_ssrf".to_string(),
            dominant_value: "15".to_string(),
            occurrences: 0,
            total_observations: 0,
            files_matched: 0,
            consensus_ratio: 0.0,
            exemplar_files: vec!["ais-ontology://http-ssrf-policy".to_string()],
            exemplar_snippet: ".timeout(Duration::from_secs(15)) (governed ontology fallback: 0 peer files in repo)".to_string(),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dynamic_consensus_adapts_when_repo_files_mutate() {
        let dir = std::env::temp_dir().join(format!("ais_consensus_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).unwrap();
        for i in 0..5 {
            fs::write(
                dir.join(format!("src/db_{i}.rs")),
                "pub fn open() { let _ = \"PRAGMA journal_mode=WAL; PRAGMA journal_size_limit=8388608;\"; }\n",
            )
            .unwrap();
        }
        fs::write(
            dir.join("src/target.rs"),
            "pub fn open() { let _ = \"PRAGMA journal_mode=WAL; PRAGMA journal_size_limit=67108864;\"; }\n",
        )
        .unwrap();

        let rep = discover_repo_pattern_consensus(&dir, Some("src/target.rs"));
        let wal = rep
            .patterns
            .iter()
            .find(|p| p.pattern_id == "sqlite_journal_size_limit")
            .expect("wal consensus");
        assert_eq!(wal.dominant_value, "8388608");
        assert_eq!(wal.files_matched, 5);
        assert_eq!(wal.consensus_ratio, 1.0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn single_file_concern_falls_back_to_governed_ontology_defaults() {
        let dir = std::env::temp_dir().join(format!("ais_consensus_single_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).unwrap();
        let src =
            "use rusqlite::Connection;\npub fn init() { let _ = Connection::open_in_memory(); }\n";
        fs::write(dir.join("src/only_sqlite.rs"), src).unwrap();

        let rep = discover_repo_pattern_consensus_with_target(
            &dir,
            Some("src/only_sqlite.rs"),
            Some(src),
        );
        let wal = rep
            .patterns
            .iter()
            .find(|p| p.pattern_id == "sqlite_journal_size_limit")
            .expect("fallback wal consensus");
        assert_eq!(wal.dominant_value, "4194304");
        assert_eq!(wal.files_matched, 0);
        assert!(wal.exemplar_files[0].starts_with("ais-ontology://"));
        let _ = fs::remove_dir_all(&dir);
    }
}
