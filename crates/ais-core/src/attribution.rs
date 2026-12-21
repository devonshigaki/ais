//! AIS Attribution & Self-Monitoring Ledger (Ledger 3)
//!
//! Strictly measures AIS verifier & Unity Ontology performance lift (With AIS vs. Raw),
//! autoresearch recall/false-positive stability, Lean 4 coverage, and scanner self-health.
//! Explicitly excludes bare-metal server power/CapEx (owned by `shigaki-srv`)
//! and agent CRM/credit-pool ROI (owned by `agents`).

use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AisEvalLedgerEntry {
    pub task_id: String,
    pub suite: String,
    pub arm: String,
    pub mode: String,
    pub final_model_tier: String,
    pub escalated: bool,
    pub compile_ok: bool,
    pub ais_clean: bool,
    pub full_pass: bool,
    pub wall_ms: u64,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    #[serde(default)]
    pub reasoning_tokens: u64,
    pub estimated_cost_usd: f64,
    #[serde(default)]
    pub ontology_hit_count: usize,
    #[serde(default)]
    pub ontology_used_in_patch: bool,
    #[serde(default)]
    pub failure_bucket: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AisAttributionReport {
    pub schema_version: String,
    pub generated_at_unix: u64,
    pub sample_size_tasks: usize,
    pub pass_rate_raw: f64,
    pub pass_rate_with_ais: f64,
    pub relative_lift_pct: f64,
    pub silent_escape_rate_raw: f64,
    pub silent_escape_rate_with_ais: f64,
    pub escalation_rate_raw: f64,
    pub escalation_rate_with_ais: f64,
    pub tokens_per_pass_raw: f64,
    pub tokens_per_pass_with_ais: f64,
    pub autoresearch_power_score: f64,
    pub autoresearch_false_positives: usize,
    pub ontology_pages_published: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AisSelfMonitorReport {
    pub healthy: bool,
    pub engine_merkle_hex: String,
    pub failed_dtcs: usize,
    pub scan_fast_ms: u64,
    pub ontology_domains: usize,
    pub ontology_pages: usize,
    pub telemetry_lines: usize,
    pub lift_regression_detected: bool,
    pub notes: Vec<String>,
}

pub fn append_eval_ledger_entry(root: &Path, entry: &AisEvalLedgerEntry) -> Result<(), String> {
    let dir = root.join(".ais");
    fs::create_dir_all(&dir).map_err(|e| format!("mkdir .ais: {e}"))?;
    let line = serde_json::to_string(entry).map_err(|e| format!("serialize eval entry: {e}"))?;
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("eval_ledger.jsonl"))
        .map_err(|e| format!("open eval_ledger.jsonl: {e}"))?;
    writeln!(f, "{line}").map_err(|e| format!("write eval_ledger.jsonl: {e}"))
}

#[must_use]
pub fn load_eval_ledger_entries(root: &Path) -> Vec<AisEvalLedgerEntry> {
    let Ok(raw) = fs::read_to_string(root.join(".ais/eval_ledger.jsonl")) else {
        return Vec::new();
    };
    raw.lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str::<AisEvalLedgerEntry>(l.trim()).ok())
        .collect()
}

#[must_use]
pub fn compute_ais_attribution_report(
    root: &Path,
    entries: &[AisEvalLedgerEntry],
    now_unix: u64,
) -> AisAttributionReport {
    let raw_rows: Vec<&AisEvalLedgerEntry> = entries.iter().filter(|e| e.arm == "raw").collect();
    let ais_rows: Vec<&AisEvalLedgerEntry> = entries
        .iter()
        .filter(|e| e.arm == "ais_ontology" || e.arm == "ais_backlog")
        .collect();
    let rate = |rows: &[&AisEvalLedgerEntry], f: fn(&AisEvalLedgerEntry) -> bool| -> f64 {
        if rows.is_empty() {
            0.0
        } else {
            rows.iter().filter(|e| f(e)).count() as f64 / rows.len() as f64
        }
    };
    let pass_raw = rate(&raw_rows, |e| e.full_pass);
    let pass_ais = rate(&ais_rows, |e| e.full_pass);
    let lift_pct = if pass_raw > 0.0 {
        ((pass_ais - pass_raw) / pass_raw) * 100.0
    } else if pass_ais > 0.0 {
        100.0
    } else {
        0.0
    };
    let esc_raw = rate(&raw_rows, |e| e.compile_ok && !e.ais_clean);
    let esc_ais = rate(&ais_rows, |e| e.compile_ok && !e.ais_clean);
    let escalate_raw = rate(&raw_rows, |e| e.escalated);
    let escalate_ais = rate(&ais_rows, |e| e.escalated);
    let tok_per_pass = |rows: &[&AisEvalLedgerEntry]| -> f64 {
        let passes = rows.iter().filter(|e| e.full_pass).count().max(1) as f64;
        let tot: u64 = rows
            .iter()
            .map(|e| e.prompt_tokens + e.completion_tokens)
            .sum();
        tot as f64 / passes
    };
    let pub_pages = crate::ontology::list_pages(root)
        .into_iter()
        .filter(|p| p.state == crate::ontology::PageState::Published)
        .count();
    let (ar_score, ar_fp) = read_latest_autoresearch_metrics(root);

    AisAttributionReport {
        schema_version: "ais-attribution-v1".to_string(),
        generated_at_unix: now_unix,
        sample_size_tasks: raw_rows.len().max(ais_rows.len()),
        pass_rate_raw: (pass_raw * 1000.0).round() / 1000.0,
        pass_rate_with_ais: (pass_ais * 1000.0).round() / 1000.0,
        relative_lift_pct: (lift_pct * 10.0).round() / 10.0,
        silent_escape_rate_raw: (esc_raw * 1000.0).round() / 1000.0,
        silent_escape_rate_with_ais: (esc_ais * 1000.0).round() / 1000.0,
        escalation_rate_raw: (escalate_raw * 1000.0).round() / 1000.0,
        escalation_rate_with_ais: (escalate_ais * 1000.0).round() / 1000.0,
        tokens_per_pass_raw: tok_per_pass(&raw_rows).round(),
        tokens_per_pass_with_ais: tok_per_pass(&ais_rows).round(),
        autoresearch_power_score: ar_score,
        autoresearch_false_positives: ar_fp,
        ontology_pages_published: pub_pages,
    }
}

fn read_latest_autoresearch_metrics(root: &Path) -> (f64, usize) {
    let p = root.join(".ais/cache/autoresearch_scanner.tsv");
    let Ok(raw) = fs::read_to_string(p) else {
        return (0.0, 0);
    };
    let Some(last) = raw
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty() && !l.starts_with("eval_sha256"))
    else {
        return (0.0, 0);
    };
    let cols: Vec<&str> = last.split('\t').collect();
    if cols.len() >= 9 {
        let score = cols[2].parse::<f64>().unwrap_or(0.0);
        let fp = cols[8].parse::<usize>().unwrap_or(0);
        return (score, fp);
    }
    (0.0, 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ais_attribution_measures_lift_and_silent_escape_drop() {
        let dir = std::env::temp_dir().join(format!("ais_attr_t_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let rows = vec![
            AisEvalLedgerEntry {
                task_id: "t1".into(),
                suite: "A".into(),
                arm: "raw".into(),
                mode: "local".into(),
                final_model_tier: "35b".into(),
                escalated: true,
                compile_ok: true,
                ais_clean: false,
                full_pass: false,
                wall_ms: 80000,
                prompt_tokens: 900,
                completion_tokens: 800,
                reasoning_tokens: 0,
                estimated_cost_usd: 0.0,
                ontology_hit_count: 0,
                ontology_used_in_patch: false,
                failure_bucket: "ais_violation".into(),
            },
            AisEvalLedgerEntry {
                task_id: "t1".into(),
                suite: "A".into(),
                arm: "ais_ontology".into(),
                mode: "local".into(),
                final_model_tier: "9b".into(),
                escalated: false,
                compile_ok: true,
                ais_clean: true,
                full_pass: true,
                wall_ms: 8000,
                prompt_tokens: 1000,
                completion_tokens: 350,
                reasoning_tokens: 0,
                estimated_cost_usd: 0.0,
                ontology_hit_count: 1,
                ontology_used_in_patch: true,
                failure_bucket: String::new(),
            },
        ];
        let rep = compute_ais_attribution_report(&dir, &rows, 1_797_700_000);
        assert!(rep.pass_rate_with_ais > rep.pass_rate_raw);
        assert_eq!(rep.silent_escape_rate_raw, 1.0);
        assert_eq!(rep.silent_escape_rate_with_ais, 0.0);
        let _ = fs::remove_dir_all(&dir);
    }
}
