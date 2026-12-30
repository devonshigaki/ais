use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round340_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
        || ctx.norm.ends_with("_tests.rs")
        || super::should_ignore_fc_path(&ctx.norm, false)
    {
        return;
    }
    let rule = "STATIONARY-CASHFLOW-AND-UI-SEAMS-R340-FC-001";
    if (ctx
        .norm
        .ends_with("static/js/pages/provider-business-workflow.js")
        || ctx.norm.contains("r340_fc/workflow.js"))
        && ctx.raw.contains("Default Lending Model v2.1")
    {
        findings.push(make_finding(
            rule,
            Severity::Medium,
            "provider-business-workflow.js must load real models from GET /api/blockscore/models without simulated model_1..model_5 fallbacks",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if (ctx.norm.ends_with("consumer/actions/settings.rs")
        || ctx.norm.contains("r340_fc/consumer_settings.rs"))
        && prod.contains("fn apply_privacy_form")
        && !prod.contains("prefs.third_party_sharing")
    {
        findings.push(make_finding(
            rule,
            Severity::High,
            "apply_privacy_form must sync prefs.third_party_sharing with the consumer data_sharing toggle",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("consumer/actions/misc/marketplace.rs")
        || ctx.norm.contains("r340_fc/marketplace.rs"))
        && prod.contains("fn apply_submit")
        && !prod.contains("get_by_user_and_offer")
    {
        findings.push(make_finding(
            rule,
            Severity::High,
            "apply_submit must check get_by_user_and_offer and advance Viewed engagements in-place instead of creating duplicates",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("reports/generate/pipeline.rs")
        || ctx.norm.contains("r340_fc/pipeline.rs"))
        && prod.contains("fn build_report_financial_summary")
        && !prod.contains("rolling_averages")
    {
        findings.push(make_finding(
            rule,
            Severity::Medium,
            "build_report_financial_summary must compute and attach calendar-month rolling_averages",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("workflow_runner/impls/types.rs")
        || ctx.norm.contains("r340_fc/workflow_types.rs"))
        && prod.contains("fn populate_cashflow_canvas_features")
        && !prod.contains("stationary_monthly_cashflow")
    {
        findings.push(make_finding(
            rule,
            Severity::High,
            "populate_cashflow_canvas_features must normalize cashflow to stationary monthly rates via stationary_monthly_cashflow",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    fn run(rel: &str, content: &str) -> Vec<Finding> {
        let pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        let mut out = Vec::new();
        if let Some(ctx) = RoundScanCtx::new(Path::new(rel), rel, content, &pallets) {
            check_round340_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r340_fc_rules() {
        assert!(run(
            "relocated/r340_fc/consumer_settings.rs",
            "fn apply_privacy_form() { let _ = 1; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "STATIONARY-CASHFLOW-AND-UI-SEAMS-R340-FC-001"));
    }
}
