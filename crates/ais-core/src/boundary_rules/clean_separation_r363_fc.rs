use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round363_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    let rule = "BATCH-PROFILE-HYDRATION-AND-OFFER-ADMISSIBILITY-R363-FC-001";
    if (ctx.norm.ends_with("consumer/actions/misc/marketplace.rs")
        || ctx.norm.contains("r363_fc/marketplace.rs"))
        && prod.contains("pub async fn apply_submit")
        && !prod.contains("validate_offer_admissibility")
    {
        findings.push(make_finding(
            rule,
            Severity::High,
            "apply_submit must reject missing/inactive offers and out-of-range loan amounts via validate_offer_admissibility",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("consumer/pages/offers.rs") || ctx.norm.contains("r363_fc/offers.rs"))
        && prod.contains("async fn check_consumer_offers_eligibility")
        && prod.contains(".get_user_reports(")
    {
        findings.push(make_finding(
            rule,
            Severity::Medium,
            "consumer/pages/offers.rs must use narrow get_latest_ready_scoring_summary_for_owner instead of full-blob get_user_reports",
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
            check_round363_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r363_fc_rules() {
        assert!(run(
            "relocated/r363_fc/marketplace.rs",
            "pub async fn apply_submit() {}\n"
        )
        .iter()
        .any(|f| f.rule_code == "BATCH-PROFILE-HYDRATION-AND-OFFER-ADMISSIBILITY-R363-FC-001"));
    }
}
