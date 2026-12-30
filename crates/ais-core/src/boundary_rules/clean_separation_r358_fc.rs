use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round358_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
        || ctx.norm.ends_with("_tests.rs")
        || super::should_ignore_fc_path(&ctx.norm, false)
    {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    let rule = "FLOW-DTI-TRANSFER-NEUTRAL-AND-RUNWAY-ACCOUNTS-R358-FC-001";
    if (ctx.norm.ends_with("reports/generate/pipeline.rs")
        || ctx.norm.contains("r358_fc/pipeline.rs"))
        && prod.contains("fn build_report_financial_summary")
        && prod.contains("compute_rolling_averages_json(&[],")
    {
        findings.push(make_finding(
            rule,
            Severity::High,
            "build_report_financial_summary must pass real accounts into compute_rolling_averages_json (never empty &[] which zeroes runway)",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("reports/generate/pipeline.rs")
        || ctx.norm.contains("r358_fc/pipeline.rs"))
        && prod.contains("fn summarize_transactions")
        && !prod.contains("is_internal_transfer_json")
    {
        findings.push(make_finding(
            rule,
            Severity::High,
            "summarize_transactions must exclude internal TRANSFER_IN/TRANSFER_OUT legs so bill payments never double-count income/expenses",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("workflow_runner/impls/types.rs")
        || ctx.norm.contains("r358_fc/workflow_types.rs"))
        && prod.contains("fn populate_cashflow_canvas_features")
        && !prod.contains("compute_flow_dti_score")
    {
        findings.push(make_finding(
            rule,
            Severity::High,
            "populate_cashflow_canvas_features must use monotonic CFPB flow DTI (compute_flow_dti_score) instead of stock/annual-income",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("consumer/pages/applications.rs")
        || ctx.norm.contains("r358_fc/applications.rs"))
        && prod.contains("async fn prefetch_application_caches")
        && prod.contains("unique_offers.chunks(4)")
    {
        findings.push(make_finding(
            rule,
            Severity::Medium,
            "prefetch_application_caches must batch offers & settlements via get_by_ids and load_settlement_accounts_batch (O(1) SQL RTTs)",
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
            check_round358_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r358_fc_rules() {
        assert!(run(
            "relocated/r358_fc/pipeline.rs",
            "fn build_report_financial_summary() { let _ = compute_rolling_averages_json(&[], &tx); }\n"
        )
        .iter()
        .any(|f| f.rule_code == "FLOW-DTI-TRANSFER-NEUTRAL-AND-RUNWAY-ACCOUNTS-R358-FC-001"));
    }
}
