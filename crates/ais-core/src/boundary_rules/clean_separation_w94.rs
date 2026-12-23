use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w94_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core) {
        check_w94_agents_rust(ctx, prod, findings);
    }
}

fn check_w94_agents_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx
        .norm
        .ends_with("crates/agent-roles/src/roi_calculator.rs")
        || ctx.norm.ends_with("/w94/roi_calculator.rs"))
        && prod.contains("fn build_cost_calculator_report_url")
    {
        for span in extract_all_rust_fn_spans(prod, None, "build_cost_calculator_report_url") {
            if span.contains("&ltv=") || span.contains("&lt=") || span.contains("&gt=") {
                emit_w94(
                    ctx,
                    findings,
                    "AGENT-URL-NO-HTML-ENTITY-COLLISION-001",
                    Severity::High,
                    "roi_calculator.rs::build_cost_calculator_report_url must never emit HTML5 legacy entity prefix &ltv= (put ?ltv= first)",
                );
                return;
            }
        }
    }
    if (ctx.norm.ends_with("crates/agent-roles/src/lead.rs") || ctx.norm.ends_with("/w94/lead.rs"))
        && prod.contains("fn backfill_social_review_media")
    {
        for span in extract_all_rust_fn_spans(prod, None, "backfill_social_review_media") {
            if !span.contains("is_procedural_placeholder_png") {
                emit_w94(
                    ctx,
                    findings,
                    "AGENT-MEDIA-NO-PLACEHOLDER-POISONING-001",
                    Severity::High,
                    "lead.rs::backfill_social_review_media must upgrade procedural placeholder PNGs via is_procedural_placeholder_png",
                );
                return;
            }
        }
    }
    if (ctx.norm.ends_with("crates/agent-roles/src/lead_single.rs")
        || ctx.norm.ends_with("/w94/lead_single.rs"))
        && prod.contains("fn contains_mislabeled_roi_terms")
    {
        for span in extract_all_rust_fn_spans(prod, None, "contains_mislabeled_roi_terms") {
            if !span.contains("$65") || !span.contains("funded loan") {
                emit_w94(
                    ctx,
                    findings,
                    "AGENT-ROI-APPLES-TO-APPLES-UNIT-GUARD-001",
                    Severity::High,
                    "lead_single.rs::contains_mislabeled_roi_terms must block per-app ($65) vs per-funded-loan comparisons",
                );
                return;
            }
        }
    }
    if (ctx
        .norm
        .ends_with("crates/agent-roles/src/board_governance.rs")
        || ctx.norm.ends_with("/w94/board_governance.rs"))
        && prod.contains("fn build_30day_board_update_draft")
    {
        for span in extract_all_rust_fn_spans(prod, None, "build_30day_board_update_draft") {
            if !span.contains("sanitize_board_prose") {
                emit_w94(
                    ctx,
                    findings,
                    "AGENT-BOARD-PACKET-NO-RAW-JSON-LEAK-001",
                    Severity::High,
                    "board_governance.rs::build_30day_board_update_draft must scrub raw JSON telemetry via sanitize_board_prose",
                );
                return;
            }
        }
    }
    if (ctx.norm.ends_with("crates/agent-loop/src/sensors.rs")
        || ctx.norm.ends_with("/w94/sensors.rs"))
        && prod.contains("fn run_chaos_monkey_sensor")
    {
        for span in extract_all_rust_fn_spans(prod, None, "run_chaos_monkey_sensor") {
            if !span.contains("WEB_APP_URL") {
                emit_w94(
                    ctx,
                    findings,
                    "AGENT-CHAOS-SENSOR-WEB-APP-URL-001",
                    Severity::Medium,
                    "sensors.rs::run_chaos_monkey_sensor must pass WEB_APP_URL matching playwright.config.ts",
                );
                return;
            }
        }
    }
}

fn emit_w94(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
    code: &'static str,
    sev: Severity,
    msg: &str,
) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
