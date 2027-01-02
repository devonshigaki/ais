//! Code Churn & Empirical Defect Hazard Engine (Data Science / SRE)
//!
//! Analyzes Git commit frequency, author entropy, and control-flow complexity
//! over a sliding window (default 90 days) to identify empirical defect hotspots
//! based on the Nagappan-Ball Pareto defect distribution model.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileChurnMetric {
    pub file_path: PathBuf,
    pub commit_count: usize,
    pub unique_authors: usize,
    pub lines_added: usize,
    pub lines_deleted: usize,
    pub hazard_score: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ChurnAnalysisReport {
    pub total_commits_analyzed: usize,
    pub total_files_tracked: usize,
    pub top_hazard_files: Vec<FileChurnMetric>,
}

/// Determines if a path represents genuine executable code rather than a changelog, documentation, or ledger.
pub fn is_code_source_file(p: &Path) -> bool {
    let path_str = p.to_string_lossy();
    if path_str.starts_with("audit/")
        || path_str.starts_with("docs/")
        || path_str.starts_with("spec/")
        || path_str.contains("/_archive/")
        || path_str.ends_with("CHANGELOG.md")
        || path_str.ends_with("Cargo.lock")
        || path_str.ends_with(".json")
        || path_str.ends_with(".md")
    {
        return false;
    }

    p.extension().and_then(|e| e.to_str()).is_some_and(|ext| {
        matches!(
            ext,
            "rs" | "ts" | "tsx" | "js" | "jsx" | "swift" | "kt" | "py" | "sql" | "sh" | "lean"
        )
    })
}

pub fn analyze_workspace_churn(root: &Path, days: usize) -> ChurnAnalysisReport {
    use std::hash::{Hash, Hasher};
    type ChurnMemoKey = (PathBuf, usize, String, u64);
    type ChurnMemoMap = std::collections::HashMap<ChurnMemoKey, ChurnAnalysisReport>;
    // Process-local + disk memoization keyed by (HEAD oid, days, porcelain digest) so
    // `ais backlog` (which calls churn inside both hotspots and test_gaps) never runs git log twice.
    static MEMO: std::sync::LazyLock<std::sync::Mutex<ChurnMemoMap>> =
        std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

    let head_oid = crate::structure::clean_git_cmd()
        .args(["rev-parse", "HEAD"])
        .current_dir(root)
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    let status_out = crate::structure::clean_git_cmd()
        .args(["status", "--porcelain"])
        .current_dir(root)
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    let mut sh = std::hash::DefaultHasher::new();
    status_out.hash(&mut sh);
    let status_hash = sh.finish();
    let memo_key = (root.to_path_buf(), days, head_oid.clone(), status_hash);
    if !head_oid.is_empty() {
        if let Ok(guard) = MEMO.lock() {
            if let Some(hit) = guard.get(&memo_key) {
                return hit.clone();
            }
        }
    }
    let cache_dir = crate::cache::resolve_layer_cache_path(root)
        .parent()
        .map_or_else(
            || crate::structure::find_workspace_root(root).join(".ais/cache"),
            Path::to_path_buf,
        );
    let disk_cache_path = cache_dir.join(format!("churn_{days}d.json"));
    if !head_oid.is_empty() {
        if let Ok(raw) = std::fs::read_to_string(&disk_cache_path) {
            if let Ok((c_head, c_status, c_report)) =
                serde_json::from_str::<(String, u64, ChurnAnalysisReport)>(&raw)
            {
                if c_head == head_oid && c_status == status_hash {
                    if let Ok(mut guard) = MEMO.lock() {
                        if guard.len() >= 16 {
                            guard.clear();
                        }
                        guard.insert(memo_key, c_report.clone());
                    }
                    return c_report;
                }
            }
        }
    }

    let since_arg = format!("--since={} days ago", days);
    let output = crate::structure::clean_git_cmd()
        .args([
            "--no-pager",
            "log",
            &since_arg,
            "--numstat",
            "--format=COMMIT|%an",
        ])
        .current_dir(root)
        .output();

    let Ok(out) = output else {
        return ChurnAnalysisReport::default();
    };

    let log_str = String::from_utf8_lossy(&out.stdout);
    let manifest_excludes = crate::pallets::compile_manifest_excludes(root);
    let mut file_commits: HashMap<PathBuf, usize> = HashMap::new();
    let mut file_authors: HashMap<PathBuf, HashMap<String, usize>> = HashMap::new();
    let mut file_lines_added: HashMap<PathBuf, usize> = HashMap::new();
    let mut file_lines_deleted: HashMap<PathBuf, usize> = HashMap::new();
    let mut current_author = String::new();
    let mut total_commits = 0;

    for line in log_str.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        if let Some(author) = trimmed.strip_prefix("COMMIT|") {
            current_author = author.to_string();
            total_commits += 1;
            continue;
        }

        let mut parts = trimmed.splitn(3, '\t');
        let (added, deleted, path_str) = match (parts.next(), parts.next(), parts.next()) {
            (Some(a), Some(d), Some(p)) => (
                a.trim().parse::<usize>().unwrap_or(0),
                d.trim().parse::<usize>().unwrap_or(0),
                p.trim(),
            ),
            _ => (0, 0, trimmed),
        };
        let p = PathBuf::from(path_str);
        if !is_code_source_file(&p)
            || crate::pallets::is_manifest_excluded(root, &p, manifest_excludes.as_ref())
            || (!p.is_file() && !root.join(&p).is_file())
        {
            continue;
        }

        *file_commits.entry(p.clone()).or_insert(0) += 1;
        *file_lines_added.entry(p.clone()).or_insert(0) += added;
        *file_lines_deleted.entry(p.clone()).or_insert(0) += deleted;
        if !current_author.is_empty() {
            *file_authors
                .entry(p)
                .or_default()
                .entry(current_author.clone())
                .or_insert(0) += 1;
        }
    }

    // Anticipate pending commit for staged/modified tracked files to guarantee pre-commit and post-commit metric parity
    if let Ok(status_output) = crate::structure::clean_git_cmd()
        .args(["status", "--porcelain"])
        .current_dir(root)
        .output()
    {
        let status_str = String::from_utf8_lossy(&status_output.stdout);
        for line in status_str.lines() {
            let trimmed = line.trim_end();
            if trimmed.len() > 3 {
                let status_code = &trimmed[..2];
                if status_code.contains('M') || status_code.contains('A') {
                    let file_part = trimmed[3..].trim();
                    let p = PathBuf::from(file_part);
                    if is_code_source_file(&p) && (p.is_file() || root.join(&p).is_file()) {
                        *file_commits.entry(p).or_insert(0) += 1;
                    }
                }
            }
        }
    }

    let mut metrics = Vec::new();
    for (path, commits) in &file_commits {
        let authors = file_authors.get(path).map(|a| a.len()).unwrap_or(1);
        let abs_path = root.join(path);
        let loc = if abs_path.is_file() {
            std::fs::read_to_string(&abs_path)
                .map(|c| {
                    if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                        let stripped = crate::ast::strip_cfg_test_blocks(&c);
                        stripped.lines().filter(|l| !l.trim().is_empty()).count()
                    } else {
                        c.lines().filter(|l| !l.trim().is_empty()).count()
                    }
                })
                .unwrap_or(1)
        } else {
            1
        };

        // Empirical Hazard Score: Commits * sqrt(Authors) * ln(LOC)
        let loc_factor = (loc as f64).ln().max(1.0);
        let author_factor = (authors as f64).sqrt();
        let hazard = (*commits as f64) * author_factor * loc_factor;

        metrics.push(FileChurnMetric {
            file_path: path.clone(),
            commit_count: *commits,
            unique_authors: authors,
            lines_added: *file_lines_added.get(path).unwrap_or(&0),
            lines_deleted: *file_lines_deleted.get(path).unwrap_or(&0),
            hazard_score: (hazard * 10.0).round() / 10.0,
        });
    }

    metrics.sort_by(|a, b| {
        b.hazard_score
            .partial_cmp(&a.hazard_score)
            .unwrap_or(std::cmp::Ordering::Equal)
    });

    let report = ChurnAnalysisReport {
        total_commits_analyzed: total_commits,
        total_files_tracked: metrics.len(),
        top_hazard_files: metrics.into_iter().take(150).collect(),
    };
    if !head_oid.is_empty() {
        if let Ok(mut guard) = MEMO.lock() {
            if guard.len() >= 16 {
                guard.clear();
            }
            guard.insert(memo_key, report.clone());
        }
        if let Ok(json) = serde_json::to_vec(&(&head_oid, status_hash, &report)) {
            let _ = crate::singleton::atomic_write_bytes(&disk_cache_path, &json);
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_code_source_file() {
        assert!(is_code_source_file(Path::new(
            "apps/product/app/src/main.rs"
        )));
        assert!(is_code_source_file(Path::new("packages/core/src/index.ts")));
        assert!(is_code_source_file(Path::new("apps/native/ios/App.swift")));
        assert!(!is_code_source_file(Path::new("CHANGELOG.md")));
        assert!(!is_code_source_file(Path::new("Cargo.lock")));
        assert!(!is_code_source_file(Path::new(
            "audit/raw/ratchet_baseline.json"
        )));
        assert!(!is_code_source_file(Path::new("docs/README.md")));
        assert!(!is_code_source_file(Path::new("spec/00-overview.md")));
    }

    #[test]
    fn test_churn_analysis_smoke() {
        let root = Path::new(".");
        let report = analyze_workspace_churn(root, 7);
        assert!(report.total_commits_analyzed <= 10_000_000);
        for file in &report.top_hazard_files {
            assert!(is_code_source_file(&file.file_path));
        }
    }
}
