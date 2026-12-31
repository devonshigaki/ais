use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round336_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    let rule = "PROVIDER-BOLA-AND-REPORT-ANCHOR-TIMEOUT-R336-FC-001";
    if (ctx.norm.ends_with("provider/pages/offers/builder.rs")
        || ctx.norm.contains("r336_fc/offers_builder.rs"))
        && prod.contains("fn load_builder_edit_offer")
        && !prod.contains("real_offer.provider_id == provider_id")
    {
        findings.push(make_finding(
            rule,
            Severity::High,
            "Offer builder edit page must enforce real_offer.provider_id == provider_id to close cross-provider BOLA",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("provider/pages/offers/detail.rs")
        || ctx.norm.contains("r336_fc/offers_detail.rs"))
        && prod.contains("fn load_real_detail_offer")
        && !prod.contains("real_offer.provider_id == provider_id")
    {
        findings.push(make_finding(
            rule,
            Severity::High,
            "Provider offer detail page must enforce real_offer.provider_id == provider_id to close cross-provider BOLA",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("provider/pages/models/detail.rs")
        || ctx.norm.contains("r336_fc/models_detail.rs"))
        && prod.contains("fn load_real_provider_model_detail")
        && !prod.contains("record.provider_id == provider_id")
    {
        findings.push(make_finding(
            rule,
            Severity::High,
            "Provider model detail page must enforce record owner check (user_id/provider_id == provider_id)",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("provider/pages/workflows.rs")
        || ctx.norm.contains("r336_fc/workflows.rs"))
        && prod.contains("fn load_real_provider_workflow_detail")
        && !prod.contains("wf.user_id == provider_id")
    {
        findings.push(make_finding(
            rule,
            Severity::High,
            "Provider workflow detail page must enforce wf.user_id == provider_id to close cross-provider BOLA",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("services/blockchain_anchor.rs")
        || ctx.norm.contains("r336_fc/blockchain_anchor.rs"))
        && prod.contains("fn anchor_report_payload_with_fallback")
        && !prod.contains("tokio::time::timeout(")
        && !prod.contains("BLOCKCHAIN_REPORT_ANCHOR_TOPIC")
    {
        findings.push(make_finding(
            rule,
            Severity::High,
            "anchor_report_payload_with_fallback must bound blockchain create_hash calls with tokio::time::timeout(ANCHOR_TIMEOUT, ...)",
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
            check_round336_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r336_fc_rules() {
        assert!(run(
            "relocated/r336_fc/offers_detail.rs",
            "async fn load_real_detail_offer() { let _ = repo.get_by_id(id).await; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "PROVIDER-BOLA-AND-REPORT-ANCHOR-TIMEOUT-R336-FC-001"));
    }
}
