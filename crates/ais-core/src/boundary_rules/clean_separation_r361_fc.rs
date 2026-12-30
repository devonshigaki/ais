use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round361_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    let rule = "MULTI-GATE-DECISION-ROUTING-R361-FC-001";
    if (ctx.norm.ends_with("workflow_runner/impls/types.rs")
        || ctx.norm.contains("r361_fc/workflow_types.rs"))
        && prod.contains("fn evaluate_decisions")
        && (!prod.contains("DecisionCriterion::IdentityVerified")
            || !prod.contains("DecisionCriterion::ActiveConsent"))
    {
        findings.push(make_finding(
            rule,
            Severity::High,
            "evaluate_decisions must evaluate decision|consent and decision|kyc gates across yes/no edges",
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
            check_round361_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r361_fc_rules() {
        assert!(run(
            "relocated/r361_fc/workflow_types.rs",
            "fn evaluate_decisions() {}\n"
        )
        .iter()
        .any(|f| f.rule_code == "MULTI-GATE-DECISION-ROUTING-R361-FC-001"));
    }
}
