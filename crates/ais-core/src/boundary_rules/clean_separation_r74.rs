use super::{
    extract_all_rust_fn_spans, extract_all_rust_fn_spans_with_1hop_helpers, make_finding,
    RoundScanCtx,
};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round74_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let norm = ctx.norm.as_str();
    let is_agents = ctx.pallets.contains(&PalletKind::Agents)
        || norm.starts_with("relocated/")
        || norm.starts_with("alt_dir_")
        || norm.starts_with("holdout_");
    if !is_agents {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    check_twenty_webhook_r74(ctx, norm, prod, findings);
    check_report_probe_r74(ctx, norm, prod, findings);
    check_mail_phish_r74(ctx, norm, prod, findings);
    check_eod_keyring_r74(ctx, norm, prod, findings);
    check_sinks_r74(ctx, norm, prod, findings);
    check_cold_r74(ctx, norm, prod, findings);
}

fn check_twenty_webhook_r74(
    ctx: &RoundScanCtx<'_>,
    norm: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if norm.ends_with("/crm_hygiene.rs")
        || norm == "crm_hygiene.rs"
        || norm.contains("holdout_r74_webhook")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "ensure_twenty_webhook_registered") {
            if fn_body.contains("webhooks(paging:") || !fn_body.contains("webhooks {") {
                findings.push(make_finding(
                    "TWENTY-WEBHOOK-METADATA-FLAT-QUERY-001",
                    Severity::Critical,
                    "ensure_twenty_webhook_registered must query flat Twenty v2.2.0 `{ webhooks { ... } }` instead of Relay `edges` pagination",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if norm.ends_with("/crm_hygiene.rs")
        || norm == "crm_hygiene.rs"
        || norm.contains("holdout_r74_vitals_cache")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "finish_lead_outbound_sweep") {
            if fn_body.contains("lead:pagespeed_6h")
                && (!fn_body.contains("is_finite()") || fn_body.contains("cursor_val: fetched"))
            {
                findings.push(make_finding(
                    "RESEARCH-SIGNAL-AND-WEB-VITALS-SINK-PARITY-001",
                    Severity::High,
                    "finish_lead_outbound_sweep must gate lead:pagespeed_6h writes on finite performance_score and never cache `perf=n/a` as OK",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_report_probe_r74(
    ctx: &RoundScanCtx<'_>,
    norm: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if norm.ends_with("/secretary_crm.rs")
        || norm == "secretary_crm.rs"
        || norm.contains("holdout_r74_sec_crm")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "stage_report_envelope_for_crm") {
            let task_raw_slice = fn_body
                .split("let task_raw")
                .nth(1)
                .and_then(|s| s.split(';').next())
                .unwrap_or("");
            if !fn_body.contains("canonical_probe_slug") || task_raw_slice.contains("evidence_hash")
            {
                findings.push(make_finding(
                    "CRM-REPORT-AND-TASK-PROBE-BIJECTION-001",
                    Severity::High,
                    "stage_report_envelope_for_crm must key agentReports & tasks on canonical_probe_slug without volatile evidence_hash",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if norm.ends_with("agent-roles/src/security.rs")
        || norm.ends_with("r74/security.rs")
        || norm.contains("holdout_r74_sec_title")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "audit_blockchain_finality") {
            if fn_body.contains("/health") && fn_body.contains("\"Substrate Finality (") {
                findings.push(make_finding(
                    "CRM-REPORT-AND-TASK-PROBE-BIJECTION-001",
                    Severity::High,
                    "audit_blockchain_finality HTTP /health branch must use a distinct title (not colliding with Substrate GRANDPA RPC)",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_mail_phish_r74(
    ctx: &RoundScanCtx<'_>,
    norm: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if norm.ends_with("/mail_audit.rs")
        || norm == "mail_audit.rs"
        || norm.contains("holdout_r74_mail")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "classify_entity_mailboxes") {
            if !fn_body.contains("is_credential_phishing_or_solicitation") {
                findings.push(make_finding(
                    "MAIL-PHISHING-SIEVE-NO-P1-AMPLIFY-001",
                    Severity::Critical,
                    "classify_entity_mailboxes must suppress credential-phishing & cold-solicitation lures via is_credential_phishing_or_solicitation",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if norm.ends_with("/support.rs") || norm == "support.rs" || norm.contains("holdout_r74_support")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "enrich_eod_audit_with_ai_and_crm") {
            if !fn_body.contains("phishing") && !fn_body.contains("revalidation") {
                findings.push(make_finding(
                    "MAIL-PHISHING-SIEVE-NO-P1-AMPLIFY-001",
                    Severity::Critical,
                    "enrich_eod_audit_with_ai_and_crm prompt must explicitly instruct flagging phishing/revalidation lures rather than endorsing senders",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_eod_keyring_r74(
    ctx: &RoundScanCtx<'_>,
    norm: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if norm.ends_with("/scheduler.rs")
        || norm == "scheduler.rs"
        || norm.contains("holdout_r74_scheduler")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "emit_eod_rollups") {
            if fn_body.contains("AtomicU64") || !fn_body.contains("eod:rollup_utc_day") {
                findings.push(make_finding(
                    "EOD-ROLLUP-PER-ENTITY-WATERMARK-001",
                    Severity::High,
                    "emit_eod_rollups must latch per-entity via eod:rollup_utc_day watermark instead of process-global AtomicU64",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if norm.ends_with("/scheduler.rs")
        || norm == "scheduler.rs"
        || norm.contains("holdout_r74_keyring")
    {
        for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(
            prod,
            None,
            "build_entity_dashboard_snapshot",
        ) {
            if fn_body.contains("secret(\"STRIPE_SECRET_KEY\")") {
                findings.push(make_finding(
                    "KEYRING-SLOT-CALLER-BIJECTION-001",
                    Severity::Critical,
                    "build_entity_dashboard_snapshot must query canonical keyring slot STRIPE_SECRET (not unregistered STRIPE_SECRET_KEY)",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if norm.ends_with("/entity_cell_crypto.rs")
        || norm == "entity_cell_crypto.rs"
        || norm.contains("holdout_r74_keyring_reg")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "from_env_for") {
            if !fn_body.contains("\"JITSI_BASE_URL\"")
                || !fn_body.contains("\"JITSI_APP_ID\"")
                || !fn_body.contains("\"GITHUB_API_BASE\"")
            {
                findings.push(make_finding(
                    "KEYRING-SLOT-CALLER-BIJECTION-001",
                    Severity::Critical,
                    "SingleEntityKeyring::from_env_for must register JITSI_BASE_URL, JITSI_APP_ID, and GITHUB_API_BASE matching caller slots",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_sinks_r74(ctx: &RoundScanCtx<'_>, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    if (norm.ends_with("/sweeps_ext.rs")
        || norm == "sweeps_ext.rs"
        || norm.contains("holdout_r74_arxiv"))
        && (prod.contains("cat:cs.CR+OR+") || prod.contains("+OR+cat:"))
    {
        findings.push(make_finding(
            "RESEARCH-SIGNAL-AND-WEB-VITALS-SINK-PARITY-001",
            Severity::High,
            "fetch_arxiv_signals callers must pass space-separated boolean queries (`cat:cs.CR OR cat:cs.AI`), never literal `+OR+`",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if norm.ends_with("/crm_analytics.rs")
        || norm == "crm_analytics.rs"
        || norm.contains("holdout_r74_vitals")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "fetch_pagespeed_insights") {
            if !fn_body.contains("largest-contentful-paint")
                || !fn_body.contains("probe_origin_web_vitals_https")
            {
                findings.push(make_finding(
                    "RESEARCH-SIGNAL-AND-WEB-VITALS-SINK-PARITY-001",
                    Severity::High,
                    "fetch_pagespeed_insights must extract LCP/TBT/CLS audits and fall back to bounded probe_origin_web_vitals_https on 403/429",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if norm.ends_with("/research_cascade.rs")
        || norm == "research_cascade.rs"
        || norm.contains("holdout_r74_sig_sink")
    {
        for fn_body in
            extract_all_rust_fn_spans(prod, None, "process_research_campaign_backlog_and_tasks")
        {
            if !fn_body.contains("upsert_research_signal_in_crm") {
                findings.push(make_finding(
                    "RESEARCH-SIGNAL-AND-WEB-VITALS-SINK-PARITY-001",
                    Severity::High,
                    "process_research_campaign_backlog_and_tasks must project external literature anchors into Twenty researchSignals",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_cold_r74(ctx: &RoundScanCtx<'_>, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    if norm.ends_with("/entity_cell.rs")
        || norm == "entity_cell.rs"
        || norm.contains("holdout_r74_cold_dup")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "spawn_cold_role_sweeps_loop") {
            if fn_body.contains("run_lead_cursor_and_outbound_sweep") {
                findings.push(make_finding(
                    "COLD-SATELLITE-SINGLE-SWEEP-001",
                    Severity::Medium,
                    "spawn_cold_role_sweeps_loop must not duplicate run_lead_cursor_and_outbound_sweep already owned by scheduler 6h cold sweep",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}
