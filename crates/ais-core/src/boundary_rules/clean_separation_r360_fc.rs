use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round360_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    let rule = "ZERO-VALUE-PRIOR-INVERSION-GUARD-R360-FC-001";
    if (ctx.norm.ends_with("workflow_runner/impls/types.rs")
        || ctx.norm.contains("r360_fc/workflow_types.rs"))
        && prod.contains("fn populate_cashflow_canvas_features")
        && (!prod.contains("populate_supplemental_canvas_features")
            || !prod.contains("evaluate_summary_against_scoring_model"))
    {
        findings.push(make_finding(
            rule,
            Severity::High,
            "workflow_runner/impls/types.rs must score observed-zero cashflow features at boundary 0.0, populate all 10 active Model Builder elements, and expose evaluate_summary_against_scoring_model",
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
            check_round360_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r360_fc_rules() {
        assert!(run(
            "relocated/r360_fc/workflow_types.rs",
            "fn populate_cashflow_canvas_features() {}\n"
        )
        .iter()
        .any(|f| f.rule_code == "ZERO-VALUE-PRIOR-INVERSION-GUARD-R360-FC-001"));
    }
}
