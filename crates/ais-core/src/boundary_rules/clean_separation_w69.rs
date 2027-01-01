use super::{extract_all_rust_fn_spans_with_1hop_helpers, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w69_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    if ctx.pallets.contains(&PalletKind::SovereignSrv) {
        check_w69_srv_configs(ctx, findings);
    }
    if ctx.pallets.contains(&PalletKind::Agents) {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_w69_agents_rust(ctx, prod, findings);
        }
    }
    if ctx.pallets.contains(&PalletKind::FreshCredit) {
        check_w69_fc_web(ctx, findings);
    }
}

fn emit_w69(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
    rule: &str,
    sev: Severity,
    msg: &str,
) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_w69_srv_configs(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !(ctx.norm.ends_with("sovereign-autocode.service")
        || ctx.norm.ends_with("/w69/sovereign-autocode.service"))
    {
        return;
    }
    let has_w70_p0 = ctx
        .raw
        .contains("/home/shigaki89/shigaki-srv,/home/shigaki89/ais,/home/shigaki89/agents");
    if ctx.raw.contains("Slice=burstllm.slice")
        || !ctx.raw.contains("Slice=autocode.slice")
        || (!has_w70_p0 && ctx.raw.contains("--portfolio /home/shigaki89/shigaki-srv,"))
    {
        emit_w69(
            ctx,
            findings,
            "SRV-AUTOCODE-FRESHCREDIT-SLICE-AND-MAC-GATE-001",
            Severity::High,
            "sovereign-autocode.service must isolate cargo in Slice=autocode.slice and target --portfolio /home/shigaki89/freshcredit",
        );
    }
}

fn check_w69_agents_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("crates/agent-loop/src/autocode.rs")
        || ctx.norm.ends_with("/w69/autocode.rs")
    {
        for s in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "run_autocode_cycle") {
            if !s.contains("probe_macbook_idle_gate_standalone")
                && !s.contains("probe_macbook_gate_status")
            {
                emit_w69(
                    ctx,
                    findings,
                    "SRV-AUTOCODE-FRESHCREDIT-SLICE-AND-MAC-GATE-001",
                    Severity::High,
                    "autocode.rs::run_autocode_cycle must probe MacBook coding gate even when local_client is None",
                );
                return;
            }
        }
        for s in
            extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "query_max_fn_ccn_for_files")
        {
            if !s.contains("files_above_ccn_goal") {
                emit_w69(
                    ctx,
                    findings,
                    "SRV-AUTOCODE-FRESHCREDIT-SLICE-AND-MAC-GATE-001",
                    Severity::High,
                    "query_max_fn_ccn_for_files must read ais metrics --json files_above_ccn_goal schema",
                );
                return;
            }
        }
        return;
    }
    if (ctx
        .norm
        .ends_with("crates/agent-loop/src/external_models.rs")
        || ctx.norm.ends_with("crates/agent-loop/src/gemini.rs"))
        || ctx.norm.ends_with("/w69/gemini.rs")
    {
        for s in
            extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "probe_macbook_gate_status")
        {
            if !s.contains("classify_macbook_gate_bytes") {
                emit_w69(
                    ctx,
                    findings,
                    "SRV-AUTOCODE-FRESHCREDIT-SLICE-AND-MAC-GATE-001",
                    Severity::High,
                    "gemini.rs::probe_macbook_gate_status must classify 3-state MacBook status via classify_macbook_gate_bytes",
                );
                return;
            }
        }
        return;
    }
    check_w69_agents_crm_and_mail(ctx, prod, findings);
}

fn check_w69_agents_crm_and_mail(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("crates/agent-roles/src/crm_hygiene.rs")
        || ctx.norm.ends_with("/w69/crm_hygiene.rs")
    {
        for s in extract_all_rust_fn_spans_with_1hop_helpers(
            prod,
            None,
            "run_lead_cursor_and_outbound_sweep",
        ) {
            if !s.contains("process_next_single_twenty_lead_for_entity") {
                emit_w69(
                    ctx,
                    findings,
                    "AGT-CRM-SINGLE-LEAD-FREE-FIRST-APOLLO-GATE-001",
                    Severity::High,
                    "run_lead_cursor_and_outbound_sweep must dispatch 1-by-1 single-lead pipeline",
                );
                return;
            }
        }
        return;
    }
    if ctx.norm.ends_with("crates/agent-roles/src/lead_single.rs")
        || ctx.norm.ends_with("/w69/lead_single.rs")
    {
        for s in extract_all_rust_fn_spans_with_1hop_helpers(
            prod,
            None,
            "process_next_single_twenty_lead_for_entity",
        ) {
            if !s.contains("compute_pre_apollo_lead_readiness")
                || !s.contains("eligible_for_apollo")
            {
                emit_w69(
                    ctx,
                    findings,
                    "AGT-CRM-SINGLE-LEAD-FREE-FIRST-APOLLO-GATE-001",
                    Severity::High,
                    "lead_single.rs must run free OSINT + compute_pre_apollo_lead_readiness before Apollo",
                );
                return;
            }
        }
        return;
    }
    if ctx.norm.ends_with("crates/agent-mcp/src/crm_analytics.rs")
        || ctx.norm.ends_with("/w69/crm_analytics.rs")
    {
        for s in extract_all_rust_fn_spans_with_1hop_helpers(
            prod,
            None,
            "classify_twenty_person_stage_a",
        ) {
            if !s.contains("newsletter") {
                emit_w69(
                    ctx,
                    findings,
                    "AGT-CRM-SINGLE-LEAD-FREE-FIRST-APOLLO-GATE-001",
                    Severity::High,
                    "classify_twenty_person_stage_a must quarantine newsletter/anonymous freemail bots",
                );
                return;
            }
        }
        for s in
            extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "fetch_apollo_person_match")
        {
            if !s.contains("match_confidence") {
                emit_w69(
                    ctx,
                    findings,
                    "AGT-CRM-SINGLE-LEAD-FREE-FIRST-APOLLO-GATE-001",
                    Severity::High,
                    "fetch_apollo_person_match must reject none/unverified-low match_confidence",
                );
                return;
            }
        }
        return;
    }
    check_w69_roi_secretary_and_media(ctx, prod, findings);
}

fn check_w69_roi_secretary_and_media(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if ctx
        .norm
        .ends_with("crates/agent-roles/src/roi_calculator.rs")
        || ctx.norm.ends_with("/w69/roi_calculator.rs")
    {
        if prod.contains("Drafted for review by") {
            emit_w69(
                ctx,
                findings,
                "AGT-ROI-CALCULATOR-NUMERIC-URL-PARITY-001",
                Severity::High,
                "roi_calculator.rs must not embed internal 'Drafted for review by' debug footers in advisor IMAP drafts",
            );
            return;
        }
        for s in extract_all_rust_fn_spans_with_1hop_helpers(
            prod,
            None,
            "build_advisor_roi_sales_email_draft",
        ) {
            if !s.contains("build_cost_calculator_report_url") {
                emit_w69(
                    ctx,
                    findings,
                    "AGT-ROI-CALCULATOR-NUMERIC-URL-PARITY-001",
                    Severity::High,
                    "build_advisor_roi_sales_email_draft must embed custom /cost?...&report=1 URL",
                );
                return;
            }
        }
        return;
    }
    if ctx
        .norm
        .ends_with("crates/agent-roles/src/secretary_tunnel.rs")
        || ctx.norm.ends_with("/w69/secretary_tunnel.rs")
    {
        for s in extract_all_rust_fn_spans_with_1hop_helpers(
            prod,
            None,
            "dispatch_daily_priority_reminders",
        ) {
            if !s.contains("daily_reminder_gate:") {
                emit_w69(
                    ctx,
                    findings,
                    "AGT-SECRETARY-DAILY-CAP-AND-PLAIN-PROSE-001",
                    Severity::High,
                    "dispatch_daily_priority_reminders must enforce <=1 daily_reminder_gate per recipient per day",
                );
                return;
            }
        }
        for s in extract_all_rust_fn_spans_with_1hop_helpers(
            prod,
            None,
            "collect_inbox_nudge_candidates",
        ) {
            if s.contains("[INBOX ") || s.contains(" <- ") {
                emit_w69(
                    ctx,
                    findings,
                    "AGT-SECRETARY-DAILY-CAP-AND-PLAIN-PROSE-001",
                    Severity::Medium,
                    "collect_inbox_nudge_candidates must format readable plain-English prose without [INBOX ] or <-",
                );
                return;
            }
        }
        return;
    }
    if ctx.norm.ends_with("crates/agent-media/src/lib.rs")
        || ctx.norm.ends_with("/w69/agent_media_lib.rs")
    {
        for s in extract_all_rust_fn_spans_with_1hop_helpers(
            prod,
            None,
            "synthesize_and_composite_asset_for_preset",
        ) {
            if !s.contains("validate_generated_png_bytes") {
                emit_w69(
                    ctx,
                    findings,
                    "AGT-MEDIA-PRE-REVIEW-ENTROPY-GATE-001",
                    Severity::High,
                    "agent-media must enforce Shannon pixel entropy validation via validate_generated_png_bytes",
                );
                return;
            }
        }
    }
}

fn check_w69_fc_web(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !(ctx.norm.ends_with("app/[locale]/cost/cost-calculator.tsx")
        || ctx.norm.ends_with("/w69/cost-calculator.tsx"))
    {
        return;
    }
    if !ctx.raw.contains("URLSearchParams(window.location.search)")
        || !ctx.raw.contains("Number.isFinite")
    {
        emit_w69(
            ctx,
            findings,
            "AGT-ROI-CALCULATOR-NUMERIC-URL-PARITY-001",
            Severity::High,
            "cost-calculator.tsx must hydrate strictly clamped finite numeric query params on mount",
        );
    }
}
