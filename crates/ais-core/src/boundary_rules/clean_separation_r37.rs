use super::{extract_all_rust_fn_spans, make_finding, strip_rust_line_comments_quote_aware};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use std::collections::BTreeSet;
use std::path::Path;

pub(super) fn check_round37_rules(
    file: &Path,
    rel_str: &str,
    content: &str,
    pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    if rel_str.contains("compliance/rules/")
        || rel_str.contains("xtask/src/compliance/")
        || rel_str.contains("autoresearch-harness/")
        || rel_str.contains("crates/ais-")
    {
        return;
    }
    let norm_rel = rel_str.replace('\\', "/");
    if norm_rel.ends_with("scripts/sync-foundations.sh") && content.contains("verify_isolation()") {
        if !content.contains("verify_ais_source_parity") {
            findings.push(make_finding(
                "FOUNDATION-AIS-PARITY-005",
                Severity::High,
                "sync-foundations.sh verify_isolation() must enforce zero source drift between freshcredit and ais via verify_ais_source_parity",
                file.to_path_buf(),
                1,
            ));
        }
        return;
    }
    if !norm_rel.ends_with(".rs") {
        return;
    }
    let is_agents = pallets.contains(&PalletKind::Agents)
        || norm_rel.contains("crates/agent-")
        || norm_rel.contains("holdout_r37_");
    if !is_agents {
        return;
    }
    let prod = strip_rust_line_comments_quote_aware(content);
    check_imap_literal_framing_r37(file, &norm_rel, &prod, findings);
    check_bandit_lifecycle_and_social_r37(file, &norm_rel, &prod, findings);
}

fn check_imap_literal_framing_r37(
    file: &Path,
    rel_str: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for fn_name in ["read_imap_tagged_frames", "read_imap_tagged_response"] {
        for fn_body in super::extract_all_rust_fn_spans_with_1hop_helpers(prod, None, fn_name) {
            if fn_body.contains("read_until") && !fn_body.contains("read_exact") {
                findings.push(make_finding(
                    "IMAP-LITERAL-FRAMING-001",
                    Severity::Critical,
                    "IMAP response parser must read RFC 3501 {N}\\r\\n literals via read_exact before matching command tags",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
    if rel_str.ends_with("secretary_imap.rs") || rel_str.contains("holdout_r37_imap") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "connect_secretary_imaps") {
            if !fn_body.contains("read_imap_greeting") {
                findings.push(make_finding(
                    "IMAP-LITERAL-FRAMING-001",
                    Severity::Critical,
                    "connect_secretary_imaps must verify IMAP server * OK greeting via read_imap_greeting",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "imap_cmd") {
            if fn_body.contains("read_until") && !fn_body.contains("read_imap_tagged_frames") {
                findings.push(make_finding(
                    "IMAP-LITERAL-FRAMING-001",
                    Severity::Critical,
                    "imap_cmd must delegate to RFC 3501 literal-aware read_imap_tagged_frames",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
}

fn check_bandit_lifecycle_and_social_r37(
    file: &Path,
    rel_str: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for fn_body in extract_all_rust_fn_spans(prod, None, "record_interventional_bandit_decision") {
        if fn_body.contains("estimate_chosen_arm_propensity")
            || !fn_body.contains("logged_propensity")
        {
            findings.push(make_finding(
                "BANDIT-INTERVENTIONAL-PROPENSITY-001",
                Severity::High,
                "record_interventional_bandit_decision must log pre-assigned logged_propensity (excluding manual Kanban posts) rather than estimating post-hoc",
                file.to_path_buf(),
                1,
            ));
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "phipson_smyth_platform_pvals") {
        if !fn_body.contains("compute_martingale_simplex_pvals") {
            findings.push(make_finding(
                "BANDIT-INTERVENTIONAL-PROPENSITY-001",
                Severity::High,
                "phipson_smyth_platform_pvals must run variance-stabilized martingale inference when full simplex propensities are logged",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("entity_cell.rs") || rel_str.contains("holdout_r37_entity_cell") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "prune_stale_rows") {
            if !fn_body.contains("self.replay.prune_expired") {
                findings.push(make_finding(
                    "SQLITE-CELL-COMPLETE-LIFECYCLE-001",
                    Severity::High,
                    "EntityCell::prune_stale_rows must prune all cell SQLite stores including self.replay",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "checkpoint_truncate") {
            if !fn_body.contains("self.replay.checkpoint_truncate") {
                findings.push(make_finding(
                    "SQLITE-CELL-COMPLETE-LIFECYCLE-001",
                    Severity::High,
                    "EntityCell::checkpoint_truncate must truncate WAL on all cell SQLite stores including self.replay",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "publish_bluesky") {
        if fn_body.contains("unwrap_or(\"2026-") || fn_body.contains("\"2026-") {
            findings.push(make_finding(
                "SOCIAL-NO-HARDCODED-TIMESTAMP-001",
                Severity::Medium,
                "publish_bluesky must format current UTC RFC 3339 timestamps dynamically instead of hardcoding a 2026 fallback",
                file.to_path_buf(),
                1,
            ));
        }
    }
}
