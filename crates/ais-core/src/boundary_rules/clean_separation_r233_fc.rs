use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round233_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
        || super::should_ignore_fc_path(&ctx.norm, false)
    {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if (ctx.norm.ends_with("db/share_access_log/crud.rs")
        || ctx.norm.contains("r233_fc/share_access_log.rs"))
        && (prod.contains("UPDATE share_access_log SET")
            || prod.contains("DELETE FROM share_access_log"))
    {
        findings.push(make_finding(
            "AUDIT-LOG-APPEND-ONLY-R233-FC-001",
            Severity::Critical,
            "share_access_log is append-only; UPDATE and DELETE must fail closed",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("db/payment_gateway/payment_intent.rs")
        || ctx
            .norm
            .ends_with("db/payment_gateway/transaction_intent.rs")
        || ctx.norm.contains("r233_fc/intent_reaper.rs"))
        && prod.contains("async fn get_expired_pending")
        && !prod.contains("LIMIT 500")
    {
        findings.push(make_finding(
            "REAPER-BOUNDED-LIMIT-R233-FC-002",
            Severity::High,
            "Pending payment/transaction intent reapers must bound rows with ORDER BY datetime(expires_at) ASC LIMIT 500",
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
            check_round233_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r233_fc_rules() {
        assert!(run(
            "relocated/r233_fc/share_access_log.rs",
            "async fn del() { conn.execute(\"DELETE FROM share_access_log WHERE id = ?1\").await; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "AUDIT-LOG-APPEND-ONLY-R233-FC-001"));
        assert!(run(
            "relocated/r233_fc/intent_reaper.rs",
            "async fn get_expired_pending(&self) { query(\"SELECT * FROM payment_intents\").await; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "REAPER-BOUNDED-LIMIT-R233-FC-002"));
    }
}
