use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round301_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    let is_metrics = ctx.norm.ends_with("packages/telemetry/src/metrics.rs")
        || ctx.norm.contains("r301_fc/metrics.rs");
    if is_metrics {
        let missing_upkeep = prod.contains("install_recorder()") && !prod.contains("run_upkeep");
        let high_card_label = prod.contains("\"provider_id\" =>")
            || prod.contains("\"flow_id\" =>")
            || prod.contains("\"user_id\" =>")
            || prod.contains("\"tenant_id\" =>");
        if missing_upkeep || high_card_label {
            findings.push(make_finding(
                "PROMETHEUS-BOUNDED-CARDINALITY-AND-UPKEEP-R301-FC-001",
                Severity::High,
                "Prometheus recorder must run periodic run_upkeep() and forbid unbounded entity-ID labels (provider_id/flow_id/user_id/tenant_id)",
                ctx.file.to_path_buf(),
                1,
            ));
        }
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
            check_round301_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r301_fc_rules() {
        assert!(run(
            "relocated/r301_fc/metrics.rs",
            "pub fn rec(p: &str) { metrics::counter!(\"x\", \"provider_id\" => p.to_string()).increment(1); }\n"
        )
        .iter()
        .any(|f| f.rule_code == "PROMETHEUS-BOUNDED-CARDINALITY-AND-UPKEEP-R301-FC-001"));
    }
}
