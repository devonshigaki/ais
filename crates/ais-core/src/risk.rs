//! Contextual Risk Scoring (CRS) & RICE Prioritization Engine

use crate::findings::{Finding, Severity};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskAssessment {
    #[serde(default)]
    pub issue_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logical_symbol: Option<String>,
    pub finding: Finding,
    pub contextual_risk_score: f32,
    pub financial: FinancialEngineeringDebt,
    pub priority: ActionPriority,
    pub rice: RiceTriage,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FinancialEngineeringDebt {
    pub principal_cost_usd: f32,
    pub annual_interest_usd: f32,
    pub remediation_hours: f32,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ActionPriority {
    P0Blocker,
    P1Urgent,
    P2Standard,
    P3Backlog,
}

impl std::fmt::Display for ActionPriority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::P0Blocker => write!(f, "P0 [IMMEDIATE BLOCKER]"),
            Self::P1Urgent => write!(f, "P1 [URGENT]"),
            Self::P2Standard => write!(f, "P2 [STANDARD]"),
            Self::P3Backlog => write!(f, "P3 [LOW RISK]"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiceTriage {
    pub reach: f32,
    pub impact: f32,
    pub confidence: f32,
    pub effort_hours: f32,
    pub rice_score: f32,
    pub batch_category: String,
}

fn extract_metric_value(haystack: &str, key: &str) -> Option<f32> {
    let lower = haystack.to_ascii_lowercase();
    let needle = key.to_ascii_lowercase();
    let idx = lower.find(&needle)?;
    let rest = &lower[idx + needle.len()..];
    let trimmed = rest.trim_start_matches(|c: char| c == '=' || c == ':' || c.is_whitespace());
    let num_str: String = trimmed
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    if !num_str.is_empty() {
        if let Ok(v) = num_str.parse::<f32>() {
            return Some(v);
        }
    }
    // Also match prefix forms like "(71 CCN > 10)"
    let before = lower[..idx].trim_end();
    let rev_num: String = before
        .chars()
        .rev()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    if rev_num.is_empty() {
        None
    } else {
        let fwd: String = rev_num.chars().rev().collect();
        fwd.parse::<f32>().ok()
    }
}

fn calculate_factors(
    path_str: &str,
    rule_code: &str,
    message: &str,
    severity: Severity,
    layout: &crate::layout::WorkspaceLayout,
) -> (f32, f32, f32) {
    let path = path_str.to_lowercase();
    let reach = if path.contains("tests/") || path.contains("test_") || path.contains("fixtures/") {
        0.25
    } else if layout
        .api_route_markers
        .iter()
        .any(|m| path.contains(&m.to_lowercase()))
        || path.contains("infra/cloudflare/")
    {
        1.30
    } else if layout
        .web_route_markers
        .iter()
        .any(|m| path.contains(&m.to_lowercase()))
        || path.contains("routes/")
        || path.contains("api/")
        || path.contains("infra/k8s/")
        || path.contains("infra/mail/")
    {
        1.15
    } else if layout
        .edge_path_markers
        .iter()
        .any(|m| path.contains(&m.to_lowercase()))
    {
        1.10
    } else if path.contains("crates/") || path.contains("services/") || path.contains("packages/") {
        1.00
    } else if path.contains("scripts/") || path.contains("xtask/") {
        0.70
    } else {
        0.90
    };

    let domain_criticality = if path.contains("vault")
        || path.contains("secret")
        || path.contains("crypto")
        || path.contains("auth")
        || path.contains("kms")
        || path.contains("unseal")
        || path.contains("failover")
        || path.contains("fencing")
    {
        1.35
    } else if path.contains("payment")
        || path.contains("billing")
        || path.contains("settlement")
        || path.contains("wallet")
        || path.contains("dr_backup")
        || path.contains("dr_restore")
        || path.contains("wal_stream")
        || path.contains("rpo")
    {
        1.30
    } else if path.contains("pii")
        || path.contains("identity")
        || path.contains("user_profile")
        || path.contains("postgres")
        || path.contains("sqld")
        || path.contains("traefik")
        || path.contains("prometheus")
    {
        1.25
    } else if path.contains("template")
        || path.contains("static")
        || path.contains("css")
        || path.contains("i18n")
    {
        0.80
    } else {
        1.00
    };

    let (sev_multiplier, base_score) = match severity {
        Severity::Critical => (1.5, 86.0),
        Severity::High => (1.2, 68.0),
        Severity::Medium => (1.0, 38.0),
        Severity::Low => (0.8, 18.0),
        Severity::Info => (0.5, 5.0),
    };

    // Continuous quantitative differentiation from embedded telemetry (CCN/MI/LOC) & rule domain
    let ccn_bonus = extract_metric_value(message, "ccn")
        .filter(|&c| c > 15.0)
        .map_or(0.0, |c| (c - 15.0).ln_1p() * 3.5);
    let mi_bonus = extract_metric_value(message, "mi")
        .filter(|&m| m < 65.0)
        .map_or(0.0, |m| (65.0 - m) * 0.25);
    let loc_bonus = extract_metric_value(message, "loc")
        .filter(|&l| l > 200.0)
        .map_or(0.0, |l| ((l - 200.0) / 100.0).ln_1p() * 2.5);
    let rule_upper = rule_code.to_ascii_uppercase();
    let rule_bonus = if rule_upper.contains("SEC")
        || rule_upper.contains("SSRF")
        || rule_upper.contains("SQL")
        || rule_upper.contains("CRYPTO")
        || rule_upper.contains("JWT")
        || rule_upper.contains("TAINT")
    {
        10.0
    } else if rule_upper.contains("PANIC")
        || rule_upper.contains("ASYNC")
        || rule_upper.contains("LOCK")
        || rule_upper.contains("TOCTOU")
    {
        4.0
    } else if rule_upper.contains("CCN")
        || rule_upper.contains("MI-")
        || rule_upper.contains("COMPLEX")
    {
        2.0
    } else {
        0.0
    };

    let mut effective_base =
        (base_score + ccn_bonus + mi_bonus + loc_bonus + rule_bonus).clamp(1.0, 99.0);
    // Keep mild Low-severity METRIC-* hygiene items strictly inside P3Backlog (< 35.0 CRS)
    // so P2Standard contains only actionable defects, UI failures, test gaps, singletons & perf wins.
    if matches!(severity, Severity::Low) && rule_upper.starts_with("METRIC-") {
        effective_base = effective_base.min(24.0);
    }
    let criticality = domain_criticality * sev_multiplier;
    (reach, criticality, effective_base)
}

fn calculate_priority(contextual_risk_score: f32) -> ActionPriority {
    if contextual_risk_score >= 80.0 {
        ActionPriority::P0Blocker
    } else if contextual_risk_score >= 60.0 {
        ActionPriority::P1Urgent
    } else if contextual_risk_score >= 35.0 {
        ActionPriority::P2Standard
    } else {
        ActionPriority::P3Backlog
    }
}

pub fn evaluate_risk(finding: &Finding) -> RiskAssessment {
    evaluate_risk_with_ontology(finding, None)
}

pub fn evaluate_risk_with_ontology(
    finding: &Finding,
    onto_meta: Option<&crate::ontology::RiceAssetMetadata>,
) -> RiskAssessment {
    let layout = crate::layout::WorkspaceLayout::default_arc();
    evaluate_risk_with_layout(finding, onto_meta, &layout)
}

pub fn evaluate_risk_for_root_with_ontology(
    root: &std::path::Path,
    finding: &Finding,
    onto_meta: Option<&crate::ontology::RiceAssetMetadata>,
) -> RiskAssessment {
    let layout = crate::layout::WorkspaceLayout::for_root(root);
    evaluate_risk_with_layout(finding, onto_meta, &layout)
}

pub fn evaluate_risk_with_layout(
    finding: &Finding,
    onto_meta: Option<&crate::ontology::RiceAssetMetadata>,
    layout: &crate::layout::WorkspaceLayout,
) -> RiskAssessment {
    let path_str = finding.file.to_string_lossy();
    let (mut reach, criticality, base_score) = calculate_factors(
        &path_str,
        &finding.rule_code,
        &finding.message,
        finding.severity,
        layout,
    );
    let mut onto_mult = 1.0f32;
    if let Some(meta) = onto_meta {
        onto_mult = meta.tier_multiplier();
        if meta.deprecated && !finding.rule_code.contains("SEC") {
            reach = reach.min(0.40);
        }
    }

    let contextual_risk_score =
        (base_score * reach * criticality * onto_mult * finding.confidence.0).clamp(0.0, 100.0);
    let priority = calculate_priority(contextual_risk_score);

    let effort_hours = match finding.severity {
        Severity::Critical => 4.0,
        Severity::High => 3.0,
        Severity::Medium => 2.0,
        _ => 1.0,
    };

    let impact = criticality * onto_mult;
    let normalized_base = (base_score / 68.0).clamp(0.15, 1.8);
    let rice_score = if effort_hours > 0.0 {
        ((reach * impact * finding.confidence.0 * normalized_base * 100.0) / effort_hours * 10.0)
            .round()
            / 10.0
    } else {
        100.0
    };

    let hourly_rate = 150.0;
    let principal_cost_usd = effort_hours * hourly_rate;
    let interest_multiplier = match priority {
        ActionPriority::P0Blocker => 2.0,
        ActionPriority::P1Urgent => 1.0,
        ActionPriority::P2Standard => 0.5,
        ActionPriority::P3Backlog => 0.1,
    };
    let annual_interest_usd = principal_cost_usd * interest_multiplier;

    let batch_category =
        if priority == ActionPriority::P0Blocker || priority == ActionPriority::P1Urgent {
            "Strategic Batch (Sequenced)".to_string()
        } else {
            "Opportunistic (Opportunistic Cleanups)".to_string()
        };

    let mut ra = RiskAssessment {
        issue_id: String::new(),
        logical_symbol: None,
        finding: finding.clone(),
        contextual_risk_score,
        financial: FinancialEngineeringDebt {
            principal_cost_usd,
            annual_interest_usd,
            remediation_hours: effort_hours,
        },
        priority,
        rice: RiceTriage {
            reach,
            impact,
            confidence: finding.confidence.0,
            effort_hours,
            rice_score,
            batch_category,
        },
    };
    let sym = extract_logical_symbol(&ra.finding.message, ra.finding.hint.as_deref());
    ra.issue_id = compute_structural_issue_id(None, &ra.finding, sym.as_deref(), None, 0);
    ra.logical_symbol = sym;
    ra
}

pub fn extract_logical_symbol(message: &str, hint: Option<&str>) -> Option<String> {
    for pat in ["(fn `", "fn `"] {
        if let Some((_, rest)) = message.split_once(pat) {
            if let Some((sym, _)) = rest.split_once('`') {
                let s = sym.trim();
                if !s.is_empty() && s.len() <= 128 {
                    return Some(s.to_string());
                }
            }
        }
    }
    if let Some(h) = hint {
        for marker in ["Symbol Hint:", "fn `", "symbol="] {
            if let Some((_, rest)) = h.split_once(marker) {
                let tok: String = rest
                    .trim_start()
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == ':')
                    .collect();
                if !tok.is_empty() && tok.len() <= 128 {
                    return Some(tok);
                }
            }
        }
    }
    None
}

pub fn canonicalize_issue_rel_path(
    root: Option<&std::path::Path>,
    file: &std::path::Path,
) -> String {
    let stripped = root.and_then(|r| file.strip_prefix(r).ok()).unwrap_or(file);
    let mut s = stripped.to_string_lossy().replace('\\', "/");
    if let Some((_, tail)) = s.split_once("/worktrees/run-") {
        if let Some((_, rel)) = tail.split_once('/') {
            s = rel.to_string();
        }
    }
    if let Some(r) = root {
        let r_norm = r.to_string_lossy().replace('\\', "/");
        let r_trim = r_norm.trim_end_matches('/');
        if !r_trim.is_empty() {
            if let Some(rest) = s.strip_prefix(r_trim) {
                s = rest.trim_start_matches('/').to_string();
            }
        }
    }
    while let Some(rest) = s.strip_prefix("./") {
        s = rest.to_string();
    }
    s
}

fn format_short_rule_tag(rule_code: &str) -> String {
    let trimmed_raw = rule_code.trim();
    let base = trimmed_raw
        .strip_prefix("AIS-")
        .or_else(|| trimmed_raw.strip_prefix("AIS_"))
        .or_else(|| trimmed_raw.strip_prefix("ais-"))
        .or_else(|| trimmed_raw.strip_prefix("ais_"))
        .unwrap_or(trimmed_raw);
    let mut out = String::new();
    for ch in base.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_uppercase());
        } else if (ch == '-' || ch == '_') && !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
        if out.len() >= 24 {
            break;
        }
    }
    let trimmed = out.trim_end_matches('-');
    if trimmed.is_empty() {
        "RULE".to_string()
    } else {
        trimmed.to_string()
    }
}

fn sha256_prefix_12(input: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(input.as_bytes());
    let mut hex = String::with_capacity(12);
    for b in digest.iter().take(6) {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

pub fn compute_structural_issue_id(
    root: Option<&std::path::Path>,
    finding: &Finding,
    logical_symbol: Option<&str>,
    line_sig: Option<&str>,
    ordinal: usize,
) -> String {
    let rel = canonicalize_issue_rel_path(root, &finding.file);
    let tag = format_short_rule_tag(&finding.rule_code);
    let rule = finding.rule_code.trim();
    let sym = logical_symbol.unwrap_or("");
    let sig = if !sym.is_empty() {
        ""
    } else {
        line_sig.unwrap_or("")
    };
    let hash_input = format!("sarif-v1|{rule}|{rel}|{sym}|{sig}|{ordinal}");
    let h12 = sha256_prefix_12(&hash_input);
    format!("AIS-{tag}-{h12}")
}

pub fn assign_structural_issue_ids(
    root: Option<&std::path::Path>,
    assessments: &mut [RiskAssessment],
) {
    let mut indices: Vec<usize> = (0..assessments.len()).collect();
    indices.sort_by(|&i, &j| {
        let a = &assessments[i].finding;
        let b = &assessments[j].finding;
        let ra = canonicalize_issue_rel_path(root, &a.file);
        let rb = canonicalize_issue_rel_path(root, &b.file);
        a.rule_code
            .cmp(&b.rule_code)
            .then_with(|| ra.cmp(&rb))
            .then_with(|| a.line.cmp(&b.line))
    });
    let mut file_cache: std::collections::HashMap<String, Option<String>> =
        std::collections::HashMap::new();
    let mut seen_counts: std::collections::BTreeMap<(String, String, String, String), usize> =
        std::collections::BTreeMap::new();
    for idx in indices {
        let a = &mut assessments[idx];
        let rel = canonicalize_issue_rel_path(root, &a.finding.file);
        let sym = extract_logical_symbol(&a.finding.message, a.finding.hint.as_deref());
        let needs_line_sig = sym.is_none() || a.finding.rule_code.starts_with("OPP-");
        let line_sig = if needs_line_sig && a.finding.line > 0 {
            if let Some(base) = root {
                let contents = file_cache
                    .entry(rel.clone())
                    .or_insert_with(|| std::fs::read_to_string(base.join(&rel)).ok());
                contents
                    .as_deref()
                    .and_then(|raw| raw.lines().nth(a.finding.line.saturating_sub(1)))
                    .map(|target| target.split_whitespace().collect::<Vec<_>>().join(" "))
                    .filter(|s| !s.is_empty())
            } else {
                None
            }
        } else {
            None
        };
        let key = (
            a.finding.rule_code.clone(),
            rel,
            sym.clone().unwrap_or_default(),
            line_sig.clone().unwrap_or_default(),
        );
        let ord = *seen_counts.entry(key).and_modify(|c| *c += 1).or_insert(0);
        a.issue_id =
            compute_structural_issue_id(root, &a.finding, sym.as_deref(), line_sig.as_deref(), ord);
        a.logical_symbol = sym;
    }
}

pub fn dedup_and_rank_assessments(assessments: Vec<RiskAssessment>) -> Vec<RiskAssessment> {
    dedup_and_rank_assessments_for_root(None, assessments)
}

pub fn dedup_and_rank_assessments_for_root(
    root: Option<&std::path::Path>,
    mut assessments: Vec<RiskAssessment>,
) -> Vec<RiskAssessment> {
    let mut best: std::collections::BTreeMap<(String, String, usize), RiskAssessment> =
        std::collections::BTreeMap::new();
    for a in assessments.drain(..) {
        let key = (
            a.finding.rule_code.clone(),
            canonicalize_issue_rel_path(root, &a.finding.file),
            a.finding.line,
        );
        best.entry(key)
            .and_modify(|cur| {
                if a.rice.rice_score > cur.rice.rice_score {
                    *cur = a.clone();
                }
            })
            .or_insert(a);
    }
    let mut out: Vec<RiskAssessment> = best.into_values().collect();
    assign_structural_issue_ids(root, &mut out);
    out.sort_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then_with(|| b.rice.rice_score.total_cmp(&a.rice.rice_score))
            .then_with(|| a.finding.rule_code.cmp(&b.finding.rule_code))
            .then_with(|| a.issue_id.cmp(&b.issue_id))
    });
    out
}

pub fn rank_findings_by_risk(findings: &mut [Finding]) {
    let layout = crate::layout::WorkspaceLayout::default_arc();
    findings.sort_by_cached_key(|f| {
        let bits = evaluate_risk_with_layout(f, None, &layout)
            .contextual_risk_score
            .to_bits();
        std::cmp::Reverse(if bits & 0x8000_0000 != 0 {
            !bits
        } else {
            bits ^ 0x8000_0000
        })
    });
}

pub fn rank_findings_by_risk_for_root(root: &std::path::Path, findings: &mut [Finding]) {
    let layout = crate::layout::WorkspaceLayout::for_root(root);
    findings.sort_by_cached_key(|f| {
        let bits = evaluate_risk_with_layout(f, None, &layout)
            .contextual_risk_score
            .to_bits();
        std::cmp::Reverse(if bits & 0x8000_0000 != 0 {
            !bits
        } else {
            bits ^ 0x8000_0000
        })
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::findings::Confidence;
    use std::path::PathBuf;

    #[test]
    fn prioritizes_sovereign_dr_and_edge_failover_above_generic_scripts() {
        let edge_finding = Finding::new(
            "TEST-001",
            Severity::Medium,
            "edge timeout",
            PathBuf::from("infra/cloudflare/failover-worker.js"),
            1,
        )
        .with_confidence(Confidence::new(0.9));
        let dr_finding = Finding::new(
            "TEST-002",
            Severity::Medium,
            "dr script gap",
            PathBuf::from("infra/scripts/unified_dr_backup.sh"),
            1,
        )
        .with_confidence(Confidence::new(0.9));
        let generic_script = Finding::new(
            "TEST-003",
            Severity::Medium,
            "helper script",
            PathBuf::from("scripts/dev_helper.sh"),
            1,
        )
        .with_confidence(Confidence::new(0.9));

        assert!(
            evaluate_risk(&edge_finding).contextual_risk_score
                > evaluate_risk(&generic_script).contextual_risk_score
        );
        assert!(
            evaluate_risk(&dr_finding).contextual_risk_score
                > evaluate_risk(&generic_script).contextual_risk_score
        );
    }

    #[test]
    fn differentiates_continuous_complexity_and_rule_severity_without_ties() {
        let high_ccn = Finding::new(
            "AST-CCN-001",
            Severity::Medium,
            "High cyclomatic complexity (CCN=71 > 15)",
            PathBuf::from("crates/demo/src/engine.rs"),
            10,
        );
        let low_ccn = Finding::new(
            "AST-CCN-001",
            Severity::Medium,
            "Moderate cyclomatic complexity (CCN=18 > 15)",
            PathBuf::from("crates/demo/src/helper.rs"),
            10,
        );
        let sec_finding = Finding::new(
            "SEC-SSRF-001",
            Severity::Medium,
            "Unvalidated outbound URL",
            PathBuf::from("crates/demo/src/client.rs"),
            10,
        );

        let r_high = evaluate_risk(&high_ccn);
        let r_low = evaluate_risk(&low_ccn);
        let r_sec = evaluate_risk(&sec_finding);
        assert!(
            r_high.contextual_risk_score > r_low.contextual_risk_score,
            "CCN=71 ({}) must strictly exceed CCN=18 ({})",
            r_high.contextual_risk_score,
            r_low.contextual_risk_score
        );
        assert!(
            r_sec.contextual_risk_score > r_low.contextual_risk_score,
            "Security rule ({}) must outrank plain complexity ({})",
            r_sec.contextual_risk_score,
            r_low.contextual_risk_score
        );
    }

    #[test]
    fn structural_issue_id_is_invariant_to_line_shift_metric_drift_and_worktree_prefix() {
        let f1 = Finding::new(
            "METRIC-CCN-001",
            Severity::Medium,
            "High cyclomatic complexity (20 CCN > 10) in src/lib.rs (fn `validate_draft_shape`)",
            PathBuf::from("/home/shigaki89/freshcredit/apps/product/src/drafts.rs"),
            27,
        );
        let f2 = Finding::new(
            "METRIC-CCN-001",
            Severity::Medium,
            "High cyclomatic complexity (19 CCN > 10) in src/lib.rs (fn `validate_draft_shape`)",
            PathBuf::from("/srv/samsung_raid0/autocode-sandbox/freshcredit/worktrees/run-123/apps/product/src/drafts.rs"),
            57,
        );
        let mut a = vec![evaluate_risk(&f1)];
        let mut b = vec![evaluate_risk(&f2)];
        let root = std::path::Path::new("/home/shigaki89/freshcredit");
        assign_structural_issue_ids(Some(root), &mut a);
        assign_structural_issue_ids(Some(root), &mut b);
        assert!(a[0].issue_id.starts_with("AIS-METRIC-CCN-001-"));
        assert_eq!(a[0].issue_id, b[0].issue_id);
        assert_eq!(a[0].logical_symbol.as_deref(), Some("validate_draft_shape"));
    }

    #[test]
    fn same_rule_same_file_distinct_sites_produce_distinct_issue_ids() {
        let f1 = Finding::new(
            "OPP-ASYNC-WATERFALL",
            Severity::Medium,
            "Batch Sequential Async Loop Iterations",
            PathBuf::from("crates/agent-core/src/inference.rs"),
            1105,
        );
        let f2 = Finding::new(
            "OPP-ASYNC-WATERFALL",
            Severity::Medium,
            "Batch Sequential Async Loop Iterations",
            PathBuf::from("crates/agent-core/src/inference.rs"),
            1383,
        );
        let out = dedup_and_rank_assessments(vec![evaluate_risk(&f1), evaluate_risk(&f2)]);
        assert_eq!(out.len(), 2);
        assert_ne!(out[0].issue_id, out[1].issue_id);
        let bij = Finding::new(
            "AIS-FOUNDATION-SRC-BIJECTION-001",
            Severity::High,
            "drift",
            PathBuf::from("crates/ais-core/src/ast_queries.rs"),
            1,
        );
        let bij_id = evaluate_risk(&bij).issue_id;
        assert!(bij_id.starts_with("AIS-FOUNDATION-"));
        assert!(!bij_id.starts_with("AIS-AIS-"));
    }
}
