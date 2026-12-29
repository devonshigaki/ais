use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round302_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    let is_replay = ctx.norm.ends_with("db/data_requests.rs")
        || ctx.norm.ends_with("payment_gateway/consumed_receipt.rs")
        || ctx.norm.contains("r302_fc/replay_repo.rs");
    if is_replay && prod.contains("FROM sqlite_master") {
        findings.push(make_finding(
            "SQL-NO-SQLITE-MASTER-AND-AUTH-GC-LIMIT-R302-FC-001",
            Severity::High,
            "Payment/replay checks must not poll sqlite_master per request; use canonical migration 054 tables and catch 'no such table'",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    let is_auth_state = ctx.norm.ends_with("oidc/provider/impls/state.rs")
        || ctx.norm.ends_with("saml/request.rs")
        || ctx.norm.contains("r302_fc/auth_state.rs");
    if is_auth_state
        && (prod.contains("DELETE FROM oidc_auth_states WHERE")
            || prod.contains("DELETE FROM saml_pending_requests WHERE"))
        && !prod.contains("LIMIT 128")
    {
        findings.push(make_finding(
            "SQL-NO-SQLITE-MASTER-AND-AUTH-GC-LIMIT-R302-FC-001",
            Severity::High,
            "OIDC/SAML auth-state GC on login hot paths must be amortized and bounded with LIMIT 128",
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
            check_round302_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r302_fc_rules() {
        assert!(run(
            "relocated/r302_fc/replay_repo.rs",
            "async fn t(c: &Connection) { c.query(\"SELECT 1 FROM sqlite_master WHERE name='x'\", ()).await; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "SQL-NO-SQLITE-MASTER-AND-AUTH-GC-LIMIT-R302-FC-001"));
    }
}
