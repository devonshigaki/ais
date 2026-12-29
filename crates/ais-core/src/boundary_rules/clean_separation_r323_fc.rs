use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round323_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
        let is_data_req = ctx.norm.ends_with("db/data_requests.rs")
            || ctx.norm.contains("r323_fc/data_requests.rs");
        if is_data_req
            && prod.contains("fn claim_payment_aliases_tx")
            && !prod.contains("json_each(?1)")
        {
            findings.push(make_finding(
                "MIGRATION-056-AND-BATCH-ALIAS-CLAIM-R323-FC-001",
                Severity::High,
                "data_requests::claim_payment_aliases_tx must batch alias inserts via json_each(?1) (zero N+1 SQL loops)",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }
    let is_unified = ctx.norm.ends_with("migrations/unified_schema.sql")
        || ctx.norm.contains("r323_fc/unified_schema.sql");
    if is_unified
        && ctx.raw.contains("idx_payments_provider_account_created")
        && (!ctx.raw.contains("idx_outbox_unpublished_created_lease")
            || !ctx.raw.contains("idx_auth_sessions_user_last_activity")
            || !ctx.raw.contains("idx_user_payment_methods_user_created"))
    {
        findings.push(make_finding(
            "MIGRATION-056-AND-BATCH-ALIAS-CLAIM-R323-FC-001",
            Severity::High,
            "unified_schema.sql must preserve Migration 056 outbox and composite zero-TEMP-B-TREE sort indexes",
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
            check_round323_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r323_fc_rules() {
        assert!(run(
            "relocated/r323_fc/data_requests.rs",
            "async fn claim_payment_aliases_tx() { for a in aliases { tx.execute(\"INSERT\", ()).await; } }\n"
        )
        .iter()
        .any(|f| f.rule_code == "MIGRATION-056-AND-BATCH-ALIAS-CLAIM-R323-FC-001"));
    }
}
