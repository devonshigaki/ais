use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round314_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
        || ctx.norm.ends_with("_tests.rs")
        || super::should_ignore_fc_path(&ctx.norm, false)
    {
        return;
    }
    if let Some(prod) = ctx.rust_prod.as_deref() {
        let is_schema_evo = ctx.norm.ends_with("compliance/schema_evolution.rs")
            || ctx.norm.contains("r314_fc/schema_evo.rs");
        if is_schema_evo
            && prod.contains("DELETE FROM idempotency_records WHERE created_at < ?")
            && prod.contains("continue;")
        {
            findings.push(make_finding(
                "CLEAN-MIGRATION-CARDINALITY-POOL-HTTP-R314-FC-001",
                Severity::High,
                "schema_evolution.rs must not carve out an exemption for unprefixed DELETE FROM idempotency_records WHERE created_at < ?",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        let is_prov_settle = ctx.norm.ends_with("services/provider_settlement.rs")
            || ctx.norm.contains("r314_fc/provider_settle.rs");
        if is_prov_settle && prod.contains("e.offer_id = o.id OR e.offer_id = 'offer-' || o.id") {
            findings.push(make_finding(
                "CLEAN-MIGRATION-CARDINALITY-POOL-HTTP-R314-FC-001",
                Severity::High,
                "provider_settlement queries must use indexed e.offer_id IN (... UNION ALL ...) instead of correlated OR EXISTS full scan",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }
    let is_unified_schema = ctx.norm.ends_with("migrations/unified_schema.sql")
        || ctx.norm.contains("r314_fc/unified_schema.sql");
    if is_unified_schema
        && ctx.raw.contains("idx_consumed_receipts_canonical_id")
        && (!ctx.raw.contains("idx_consumed_receipts_lower_replay_key")
            || !ctx.raw.contains("idx_crypto_payment_intents_lower_tx_hash")
            || !ctx.raw.contains("idx_payments_provider_account_created"))
    {
        findings.push(make_finding(
            "CLEAN-MIGRATION-CARDINALITY-POOL-HTTP-R314-FC-001",
            Severity::High,
            "unified_schema.sql must preserve Migration 055 non-partial expression and composite hot-path indexes",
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
            check_round314_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r314_fc_rules() {
        assert!(run(
            "relocated/r314_fc/schema_evo.rs",
            "fn c(sql: &str) { if sql == \"DELETE FROM idempotency_records WHERE created_at < ?\" { continue; } }\n"
        )
        .iter()
        .any(|f| f.rule_code == "CLEAN-MIGRATION-CARDINALITY-POOL-HTTP-R314-FC-001"));
    }
}
