use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round273_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    let in_fc_prod = ctx.norm.contains("apps/product/") || ctx.norm.contains("r273_fc/");
    if in_fc_prod
        && (prod.contains("SET is_default = 0 WHERE") || prod.contains("SET is_primary = 0 WHERE"))
        && !prod.contains("TransactionBehavior::Immediate")
    {
        findings.push(make_finding(
            "SQL-EXCLUSIVE-FLAG-IMMEDIATE-TX-GLOBAL-R273-FC-001",
            Severity::Critical,
            "Exclusive flag demotion (is_default = 0 / is_primary = 0) must execute inside TransactionBehavior::Immediate after verifying owner-scoped target rows_affected > 0",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("db/provider_offers/crud.rs")
        || ctx.norm.contains("r273_fc/provider_offers_crud.rs"))
        && prod.contains("DELETE FROM provider_offers WHERE id =")
    {
        findings.push(make_finding(
            "SQL-EXCLUSIVE-FLAG-IMMEDIATE-TX-GLOBAL-R273-FC-001",
            Severity::Critical,
            "LibSqlProviderOffersRepo::delete must fail closed; use delete_offer_for_provider(id, provider_id)",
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
            check_round273_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r273_fc_rules() {
        assert!(run(
            "relocated/r273_fc/prefs.rs",
            "async fn u() { conn.execute(\"UPDATE consumer_preferences SET is_primary = 0 WHERE consumer_id = ?\", ()).await; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "SQL-EXCLUSIVE-FLAG-IMMEDIATE-TX-GLOBAL-R273-FC-001"));
        assert!(run(
            "relocated/r273_fc/prefs.rs",
            "async fn u() { let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).await?; tx.execute(\"UPDATE consumer_preferences SET is_primary = 0 WHERE consumer_id = ?\", ()).await; }\n"
        )
        .is_empty());
    }
}
