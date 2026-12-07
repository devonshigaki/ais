use super::{make_finding, strip_rust_line_comments_quote_aware};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use std::collections::BTreeSet;
use std::path::Path;

pub(super) fn check_round13_rules(
    root: &Path,
    file: &Path,
    rel_str: &str,
    content: &str,
    pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    check_clean_sep_7repo_totality(root, file, rel_str, content, pallets, findings);
    check_gov_contract_and_local_ai(file, rel_str, content, findings);
    check_webhook_entity_scope_and_probes(file, rel_str, content, findings);
    check_bandit_causal_sutva(file, rel_str, content, findings);
    check_round14_wire_outbox_snips_stat(file, rel_str, content, findings);
}

fn check_clean_sep_7repo_totality(
    root: &Path,
    file: &Path,
    rel_str: &str,
    content: &str,
    pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    let is_agents_repo = !pallets.contains(&PalletKind::Research)
        && !pallets.contains(&PalletKind::FreshCredit)
        && !pallets.contains(&PalletKind::SovereignSrv)
        && (root.file_name().and_then(|n| n.to_str()) == Some("agents")
            || root.join("crates/agent-service/Cargo.toml").is_file()
            || std::fs::read_to_string(root.join("Cargo.toml"))
                .is_ok_and(|c| c.contains("agent-service")));
    if is_agents_repo {
        let legacy_residue = [
            "partiful_scraper",
            "linkedin_execution_log.json",
            "instagram_outreach_state.json",
            "techweek_rsvp_state.json",
            "playwright-report",
        ];
        if legacy_residue.iter().any(|k| rel_str.contains(k))
            || (rel_str.ends_with(".py")
                && !rel_str.starts_with(".ais/")
                && (!rel_str.starts_with("code/") || root.join(rel_str).exists()))
        {
            findings.push(make_finding(
                "CLEAN-SEP-7REPO-TOTALITY-001",
                Severity::High,
                format!(
                    "Archived scraper or legacy Python artifact '{rel_str}' forbidden in pure-Rust agents repo"
                ),
                file.to_path_buf(),
                1,
            ));
        }
        if rel_str == "ais.yaml"
            && (content.contains("packages/vscode-shim")
                || content.lines().any(|l| {
                    matches!(
                        l.trim(),
                        "- \"packages\"" | "- 'packages'" | "- packages" | "- \"packages/**\""
                    )
                }))
        {
            findings.push(make_finding(
                "CLEAN-SEP-7REPO-TOTALITY-001",
                Severity::High,
                "agents/ais.yaml must not exclude packages or packages/vscode-shim/** from SEC-IPC-SOCKET-001 scanning",
                file.to_path_buf(),
                1,
            ));
        }
    } else if rel_str.starts_with("crates/agent-")
        || rel_str.starts_with("crates/socialmedia-agent/")
        || rel_str.starts_with("crates/eventmanager-agent/")
    {
        findings.push(make_finding(
            "CLEAN-SEP-7REPO-TOTALITY-001",
            Severity::High,
            format!(
                "Agent crate artifact '{rel_str}' belongs solely in dedicated agents repository"
            ),
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_gov_contract_and_local_ai(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if !rel_str.ends_with(".rs") {
        return;
    }
    let prod = strip_rust_line_comments_quote_aware(content);
    if rel_str.ends_with("agent-core/src/inference.rs") {
        if prod.contains("\"agent\"") || prod.contains("\"media\"") {
            findings.push(make_finding(
                "SRV-GOV-CONTRACT-PARITY-001",
                Severity::Critical,
                "inference.rs must use typed GovernorRole matching shigaki-srv gpu_governor allowlist (never 'agent' or 'media')",
                file.to_path_buf(),
                1,
            ));
        }
        if prod.contains("chat_json_schema_for") && !prod.contains("is_local_inference_url") {
            findings.push(make_finding(
                "AI-LOCAL-CORPUS-ENFORCE-002",
                Severity::Critical,
                "HeavyInferenceLease::chat_json_schema_for must enforce is_local_inference_url before sending Support/Secretary corpora",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("agent-harness/src/lib.rs") && prod.contains("wake_satellite_blocking") {
        let missing_auth = !prod.contains("x-governor-token");
        let missing_wake_timeout = !prod.contains("Duration::from_secs(70)")
            && !prod.contains("Duration::from_secs(65)")
            && !prod.contains("Duration::from_secs(75)")
            && !prod.contains("Duration::from_secs(120)")
            && !prod.contains("Duration::from_secs(130)");
        if missing_auth || missing_wake_timeout {
            findings.push(make_finding(
                "SRV-GOV-CONTRACT-PARITY-001",
                Severity::High,
                "GovernorClient must propagate x-governor-token and configure >=65s timeout on Sablier blocking wakes",
                file.to_path_buf(),
                1,
            ));
        }
    }
}

fn check_webhook_entity_scope_and_probes(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if !rel_str.ends_with(".rs") {
        return;
    }
    let prod = strip_rust_line_comments_quote_aware(content);
    if rel_str.ends_with("agent-core/src/crypto.rs")
        && (prod.contains("verify_twenty_webhook(\n    secret:")
            || prod.contains("verify_twenty_webhook(secret:")
            || prod.contains("load_secret_with_fallback")
            || prod.contains("\"DOCUMENSO_WEBHOOK_SECRET\"")
            || prod.contains("\"FORMS_WEBHOOK_SECRET\""))
    {
        findings.push(make_finding(
            "SEC-WEBHOOK-ENTITY-SCOPE-002",
            Severity::Critical,
            "Webhook verification must bind EntitySlug into ReplayGuard scope and forbid cross-entity secret fallbacks",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("agent-core/src/outbox.rs")
        && prod.contains("fn build_idempotency_key(")
        && !prod
            .split("fn build_idempotency_key(")
            .nth(1)
            .and_then(|s| s.split(')').next())
            .is_some_and(|sig| sig.contains("EntitySlug"))
    {
        findings.push(make_finding(
            "SEC-WEBHOOK-ENTITY-SCOPE-002",
            Severity::High,
            "OutboxStore::build_idempotency_key must include EntitySlug to prevent cross-entity job collisions",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("agent-roles/src/lead.rs") {
        if prod.contains("fn mark_twenty_record_published(")
            && !prod.contains("is_safe_crm_record_id")
        {
            findings.push(make_finding(
                "SEC-WEBHOOK-ENTITY-SCOPE-002",
                Severity::High,
                "mark_twenty_record_published must validate draft_id via is_safe_crm_record_id before CRM PATCH",
                file.to_path_buf(),
                1,
            ));
        }
        if prod.contains("fn markdown_to_blog_blocks(") && !prod.contains("\"children\"") {
            findings.push(make_finding(
                "AGENT-PROBE-FAIL-NOISY-001",
                Severity::High,
                "markdown_to_blog_blocks must emit 'children' text nodes alongside flat fields for website renderers",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if (rel_str.ends_with("agent-roles/src/billing.rs")
        || rel_str.ends_with("agent-roles/src/research.rs")
        || rel_str.ends_with("agent-roles/src/security.rs"))
        && prod.contains("serde_json::from_slice(&bytes).unwrap_or_default()")
    {
        findings.push(make_finding(
            "AGENT-PROBE-FAIL-NOISY-001",
            Severity::High,
            "Satellite HTTP probes must check resp.status().is_success() and return Err on malformed JSON instead of unwrap_or_default()",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_bandit_causal_sutva(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if !rel_str.ends_with(".rs") {
        return;
    }
    let prod = strip_rust_line_comments_quote_aware(content);
    if rel_str.ends_with("agent-roles/src/lead.rs")
        && prod.contains("fn audit_cal_bookings_and_slots(")
        && prod.contains("saturating_sub(unconfirmed).max(1)")
    {
        findings.push(make_finding(
            "BANDIT-CAUSAL-SUTVA-001",
            Severity::High,
            "audit_cal_bookings_and_slots must compute free open_slots allowing 0 (never .max(1) over occupied bookings)",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("agent-core/src/outbox.rs")
        && prod.contains("fn resolve_pending_bandit_decisions(")
        && (prod.contains("(current_open_slots as i64) < prev_slots")
            || !prod.contains("compute_snips_arm_estimates"))
    {
        findings.push(make_finding(
            "BANDIT-CAUSAL-SUTVA-001",
            Severity::Critical,
            "resolve_pending_bandit_decisions must use positive booking-lift polarity per entity and expose SNIPS offline estimates",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("agent-service/src/scheduler.rs") {
        let sweep_section = prod
            .split("fn run_entity_activity_sweep(")
            .nth(1)
            .unwrap_or("");
        if sweep_section.contains("record_bandit_decision(") {
            findings.push(make_finding(
                "BANDIT-CAUSAL-SUTVA-001",
                Severity::High,
                "Read-only run_entity_activity_sweep must not log phantom bandit decisions outside SOCIAL publish execution",
                file.to_path_buf(),
                1,
            ));
        }
    }
}

fn check_round14_wire_outbox_snips_stat(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with(".rs")
        && !rel_str.contains("compliance/rules/")
        && !rel_str.contains("autoresearch-harness/")
    {
        let prod = strip_rust_line_comments_quote_aware(content);
        if (prod.contains("/v1/gpu/rent") || prod.contains("/v1/sablier/wake-permit"))
            && prod.contains(".bearer_auth(")
        {
            findings.push(make_finding(
                "SRV-GOV-WIRE-HEADER-002",
                Severity::Critical,
                "GPU governor clients must authenticate with header \"x-governor-token\" (forbid .bearer_auth())",
                file.to_path_buf(),
                1,
            ));
        }
        if rel_str.ends_with("agent-roles/src/lead.rs") {
            let doc_after_xyz = match (
                prod.find("job.kind == \"DOCUMENSO_SYNC\""),
                prod.find("has_published_xyz_post"),
            ) {
                (Some(d), Some(x)) => d > x,
                _ => false,
            };
            if doc_after_xyz || prod.contains("\"coverImageUrl\": draft.cta_urls") {
                findings.push(make_finding(
                    "OUTBOX-DOCUMENSO-BYPASS-DAG-001",
                    Severity::Critical,
                    "DOCUMENSO_SYNC must bypass the .xyz blog cascade gate in execute_approved_outbox_job, and coverImageUrl must not use cta_urls",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
        if rel_str.ends_with("agent-core/src/outbox.rs")
            && prod.contains("fn resolve_pending_bandit_decisions(")
            && !prod.contains("outcome_credit")
        {
            findings.push(make_finding(
                "BANDIT-SNIPS-CONSERVATION-002",
                Severity::Critical,
                "resolve_pending_bandit_decisions must record fractional outcome_credit per window so total conversions <= delta bookings",
                file.to_path_buf(),
                1,
            ));
        }
        if rel_str.ends_with("agent-core/src/bandit.rs")
            && prod.contains("fn compute_snips_estimate(")
            && prod.contains("&[(bool, f64)]")
        {
            findings.push(make_finding(
                "BANDIT-SNIPS-CONSERVATION-002",
                Severity::High,
                "compute_snips_estimate must accept continuous fractional rewards &[(f64, f64)] instead of binary &[(bool, f64)]",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with(".py")
        && rel_str.contains("validate_master_law")
        && content.contains("inner_skf.split")
        && content.contains("compute_fold_master_law_state")
    {
        let compact: String = content.chars().filter(|c| !c.is_whitespace()).collect();
        if let Some(cal_block) = compact.split("inner_skf.split(tr_idx").nth(1) {
            let pre_loop = compact.split("inner_skf.split(tr_idx").next().unwrap_or("");
            let tail_pre = pre_loop.rsplit("forfold_i").next().unwrap_or("");
            let inner_cal = cal_block.split("cal_g=").next().unwrap_or("");
            if tail_pre.contains("compute_fold_master_law_state(df,tr_idx,")
                && !inner_cal.contains("compute_fold_master_law_state(df,tr_idx[itr]")
            {
                findings.push(make_finding(
                    "STAT-NESTED-INNER-SCALE-001",
                    Severity::High,
                    "Nested inner-fold Platt calibration must compute fold volatility s_d strictly on tr_idx[itr], never outer tr_idx",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
}
