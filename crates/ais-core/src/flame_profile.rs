//! Flame Chart (Folded Stacks) -> AIS Finding & Living Backlog Ingestion Engine

use crate::findings::{Finding, Severity};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FlameHotspot {
    pub symbol: String,
    pub file_hint: Option<PathBuf>,
    pub self_samples: u64,
    pub inclusive_samples: u64,
    pub self_pct: f64,
    pub inclusive_pct: f64,
    pub category: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FlameProfileReport {
    pub source_path: PathBuf,
    pub total_samples: u64,
    pub hotspots: Vec<FlameHotspot>,
}

fn classify_frame_category(sym: &str) -> &'static str {
    let l = sym.to_ascii_lowercase();
    if l.contains("futex") || l.contains("mutex") || l.contains("rwlock") || l.contains("lock_wait")
    {
        "lock_contention"
    } else if l.contains("sqlite") || l.contains("pg_") || l.contains("sqlx") || l.contains("psql")
    {
        "db_io"
    } else if l.contains("flate2")
        || l.contains("gzip")
        || l.contains("zlib")
        || l.contains("sha2")
        || l.contains("aes")
        || l.contains("argon2")
    {
        "crypto_compression"
    } else if l.contains("serde_json") || l.contains("regex") || l.contains("parse") {
        "parsing_serialization"
    } else if l.contains("malloc")
        || l.contains("free")
        || l.contains("realloc")
        || l.contains("drop_in_place")
        || l.contains("clone")
    {
        "alloc_churn"
    } else if l.contains("syscall")
        || l.contains("epoll")
        || l.contains("read")
        || l.contains("write")
        || l.contains("fsync")
    {
        "syscall_io"
    } else {
        "cpu_compute"
    }
}

fn is_system_noise_frame(frame: &str) -> bool {
    let f = frame.trim();
    f.is_empty()
        || f == "all"
        || f == "[unknown]"
        || f.starts_with("_start")
        || f.starts_with("__libc_start")
        || f.starts_with("start_thread")
        || f.starts_with("clone3")
        || f.starts_with("tokio::runtime::")
        || f.starts_with("std::sys::")
        || f.starts_with("core::ops::function::FnOnce")
}

pub fn parse_folded_stacks(folded: &str, top_n: usize) -> FlameProfileReport {
    let mut self_counts: BTreeMap<String, u64> = BTreeMap::new();
    let mut incl_counts: BTreeMap<String, u64> = BTreeMap::new();
    let mut total_samples: u64 = 0;

    for raw_line in folded.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((stack_part, count_str)) = line.rsplit_once(' ') else {
            continue;
        };
        let Ok(count) = count_str.trim().parse::<u64>() else {
            continue;
        };
        if count == 0 {
            continue;
        }
        total_samples = total_samples.saturating_add(count);
        let frames: Vec<&str> = stack_part
            .split(';')
            .map(str::trim)
            .filter(|f| !is_system_noise_frame(f))
            .collect();
        if frames.is_empty() {
            continue;
        }
        let leaf = frames.last().copied().unwrap_or_default();
        let attributed = frames
            .iter()
            .rev()
            .copied()
            .find(|f| infer_file_hint(f).is_some())
            .unwrap_or(leaf);
        let key = if attributed == leaf {
            leaf.to_string()
        } else {
            format!("{attributed} -> {leaf}")
        };
        *self_counts.entry(key).or_insert(0) += count;
        let mut seen = std::collections::BTreeSet::new();
        for f in frames {
            if seen.insert(f) {
                *incl_counts.entry(f.to_string()).or_insert(0) += count;
            }
        }
    }

    if total_samples == 0 {
        return FlameProfileReport::default();
    }

    let mut hotspots: Vec<FlameHotspot> = self_counts
        .into_iter()
        .map(|(symbol, self_samples)| {
            let inclusive_samples = incl_counts.get(&symbol).copied().unwrap_or(self_samples);
            let self_pct = (self_samples as f64) * 100.0 / (total_samples as f64);
            let inclusive_pct = (inclusive_samples as f64) * 100.0 / (total_samples as f64);
            FlameHotspot {
                category: classify_frame_category(&symbol).to_string(),
                file_hint: infer_file_hint(&symbol),
                symbol,
                self_samples,
                inclusive_samples,
                self_pct: (self_pct * 100.0).round() / 100.0,
                inclusive_pct: (inclusive_pct * 100.0).round() / 100.0,
            }
        })
        .collect();
    hotspots.sort_by(|a, b| {
        b.self_samples
            .cmp(&a.self_samples)
            .then_with(|| b.inclusive_samples.cmp(&a.inclusive_samples))
    });
    hotspots.truncate(top_n.max(1));

    FlameProfileReport {
        source_path: PathBuf::new(),
        total_samples,
        hotspots,
    }
}

fn infer_file_hint(symbol: &str) -> Option<PathBuf> {
    let (path_hint, _) = symbol.split_once(':')?;
    let norm = path_hint.trim();
    let is_src = [".rs", ".js", ".mjs", ".ts", ".tsx"]
        .iter()
        .any(|ext| norm.ends_with(ext));
    is_src.then(|| PathBuf::from(norm))
}

pub fn analyze_repo_flame_profile(
    root: &Path,
    min_self_pct: f64,
    top_n: usize,
) -> (Option<FlameProfileReport>, Vec<Finding>) {
    let folded_path = root.join(".ais/flamegraph.folded");
    let Ok(raw) = std::fs::read_to_string(&folded_path) else {
        return (None, Vec::new());
    };
    let mut report = parse_folded_stacks(&raw, top_n);
    report.source_path = folded_path.clone();
    let mut findings = Vec::new();
    for hs in &report.hotspots {
        if hs.self_pct < min_self_pct || hs.symbol.contains("[idle") {
            continue;
        }
        let sev = if hs.self_pct >= 15.0 {
            Severity::High
        } else if hs.self_pct >= 7.0 {
            Severity::Medium
        } else {
            Severity::Low
        };
        let target_file = hs
            .file_hint
            .as_ref()
            .map(|p| root.join(p))
            .unwrap_or_else(|| folded_path.clone());
        findings.push(Finding {
            rule_code: "AIS-PERF-FLAME-001".to_string(),
            severity: sev,
            message: format!(
                "Flame hotspot `{}` accounts for {:.2}% self-CPU ({:.2}% inclusive, {} samples, category={}); profile & optimize hot path",
                hs.symbol, hs.self_pct, hs.inclusive_pct, hs.self_samples, hs.category
            ),
            file: target_file,
            line: 1,
            suppressed: None,
            confidence: crate::findings::Confidence(0.95),
            hint: Some(format!(
                "Optimize {} in `{}` and verify with `xtask autoresearch`",
                hs.category, hs.symbol
            )),
        });
    }
    (Some(report), findings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_folded_stacks_and_ranks_hotspots() {
        let sample = "\
main;crates/shigaki-srv/src/dr/verify.rs:verify_component;flate2::gz_decode 45
main;crates/shigaki-srv/src/dr/verify.rs:verify_component;sqlite3_step 30
main;infra/cloudflare/failover-worker.js:computeView;serde_json::to_vec 15
main;tokio::runtime::worker;leaf_compute 10
";
        let report = parse_folded_stacks(sample, 10);
        assert_eq!(report.total_samples, 100);
        assert_eq!(
            report.hotspots[0].symbol,
            "crates/shigaki-srv/src/dr/verify.rs:verify_component -> flate2::gz_decode"
        );
        assert!((report.hotspots[0].self_pct - 45.0).abs() < 1e-6);
        assert_eq!(report.hotspots[0].category, "crypto_compression");
        assert_eq!(
            report.hotspots[0].file_hint.as_deref(),
            Some(Path::new("crates/shigaki-srv/src/dr/verify.rs"))
        );
        assert_eq!(
            report.hotspots[1].symbol,
            "crates/shigaki-srv/src/dr/verify.rs:verify_component -> sqlite3_step"
        );
        assert_eq!(report.hotspots[1].category, "db_io");
        assert_eq!(report.hotspots[2].category, "parsing_serialization");
    }

    #[test]
    fn emits_findings_above_threshold_from_repo_folded_file() {
        let dir = std::env::temp_dir().join(format!("ais_flame_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(".ais")).unwrap();
        std::fs::write(
            dir.join(".ais/flamegraph.folded"),
            "root;crates/foo.rs:hot_fn 20\nroot;crates/bar.rs:warm_fn 5\nroot;crates/baz.rs:tiny_fn 1\n",
        )
        .unwrap();
        let (rep, findings) = analyze_repo_flame_profile(&dir, 3.0, 10);
        let rep = rep.expect("report");
        assert_eq!(rep.total_samples, 26);
        assert_eq!(findings.len(), 3);
        assert_eq!(findings[0].rule_code, "AIS-PERF-FLAME-001");
        assert_eq!(findings[0].severity, Severity::High);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn idle_sla_headroom_counts_in_denominator_without_emitting_finding() {
        let dir = std::env::temp_dir().join(format!("ais_flame_idle_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(".ais")).unwrap();
        std::fs::write(
            dir.join(".ais/flamegraph.folded"),
            "xtask;crates/foo.rs:hot_fn 100\nxtask;[idle_sla_headroom] 999900\n",
        )
        .unwrap();
        let (rep, findings) = analyze_repo_flame_profile(&dir, 3.0, 10);
        let rep = rep.expect("report");
        assert_eq!(rep.total_samples, 1_000_000);
        assert!(findings.is_empty(), "idle headroom must never emit finding");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
