use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round346_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
        || ctx.norm.ends_with("_tests.rs")
        || super::should_ignore_fc_path(&ctx.norm, false)
    {
        return;
    }
    let rule = "WORKFLOW-DECISION-SCORE-CONTRACT-AND-3SCALE-R346-FC-001";
    if (ctx
        .norm
        .ends_with("static/js/pages/provider-business-workflow.js")
        || ctx.norm.contains("r346_fc/workflow.js"))
        && ctx
            .raw
            .contains("workflowConnections.filter(c => c.fromNode !== nodeId")
    {
        findings.push(make_finding(
            rule,
            Severity::High,
            "provider-business-workflow.js deleteNodeFromConfig must filter edges by c.from / c.to (not only c.fromNode)",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if (ctx.norm.ends_with("workflow_runner/impls/types.rs")
        || ctx.norm.contains("r346_fc/workflow_types.rs"))
        && prod.contains("fn evaluate_report_against_model")
        && !prod.contains("threshold_value > 100.0")
    {
        findings.push(make_finding(
            rule,
            Severity::High,
            "evaluate_report_against_model must separate [0,1], (1,100] BlockScore percentage, and (100,850] FICO regimes",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("domain/ucp/rest/engagement.rs")
        || ctx.norm.contains("r346_fc/engagement.rs"))
        && prod.contains("impl FromStr for OfferEngagementStatus")
        && !prod.contains("\"declined\"")
    {
        findings.push(make_finding(
            rule,
            Severity::High,
            "OfferEngagementStatus::from_str must map provider form value 'declined' to Rejected instead of silently resetting to Viewed",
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
            check_round346_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r346_fc_rules() {
        assert!(run(
            "relocated/r346_fc/workflow_types.rs",
            "fn evaluate_report_against_model() { if threshold_value > 1.0 { return Some(300.0); } None }\n"
        )
        .iter()
        .any(|f| f.rule_code == "WORKFLOW-DECISION-SCORE-CONTRACT-AND-3SCALE-R346-FC-001"));
    }
}
