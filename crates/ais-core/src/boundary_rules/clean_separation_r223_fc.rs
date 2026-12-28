use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round223_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    check_bounded_http_fanout_r223(ctx, prod, findings);
    check_confirmation_hardcap_r223(ctx, prod, findings);
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_bounded_http_fanout_r223(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    let target = ctx.norm.ends_with("google/client/mod.rs")
        || ctx.norm.ends_with("coinbase/client.rs")
        || ctx.norm.ends_with("api/src/routes/account.rs")
        || ctx.norm.ends_with("api/src/services/user_vault.rs")
        || ctx.norm.contains("r223_fc/http_fanout.rs");
    if target
        && (prod.contains("async fn get_gmail_messages")
            || prod.contains("async fn get_all_data")
            || prod.contains("async fn revoke_user_plaid_items")
            || prod.contains("async fn delete_share_and_vault_dbs"))
        && !prod.contains(".chunks(4)")
    {
        emit(
            ctx,
            findings,
            "ADAPTER-BOUNDED-HTTP-FANOUT-R223-FC-001",
            Severity::High,
            "External OAuth/erasure HTTP loops must execute in bounded 4-way waves via .chunks(4)",
        );
    }
}

fn check_confirmation_hardcap_r223(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if (ctx.norm.ends_with("confirmation/manager.rs")
        || ctx.norm.contains("r223_fc/confirmation_cap.rs"))
        && prod.contains("MAX_PENDING_CONFIRMATIONS")
        && (!prod.contains("CONFIRMATION_GC_INTERVAL_SECS") || !prod.contains("min_by_key"))
    {
        emit(
            ctx,
            findings,
            "INMEM-CACHE-POST-RETAIN-HARDCAP-R223-FC-002",
            Severity::High,
            "ConfirmationManager must enforce post-retain oldest eviction and interval-throttled DB GC",
        );
    } else if (ctx.norm.ends_with("confirmation/manager.rs")
        || ctx.norm.contains("r223_fc/confirmation_cap.rs"))
        && prod.contains("confirmations.retain(")
        && !prod.contains("MAX_PENDING_CONFIRMATIONS")
    {
        emit(
            ctx,
            findings,
            "INMEM-CACHE-POST-RETAIN-HARDCAP-R223-FC-002",
            Severity::High,
            "ConfirmationManager must enforce hard MAX_PENDING_CONFIRMATIONS cap after retain()",
        );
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
            check_round223_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r223_fc_rules() {
        assert!(run(
            "relocated/r223_fc/http_fanout.rs",
            "async fn get_gmail_messages() { futures::future::join_all(fetches).await; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "ADAPTER-BOUNDED-HTTP-FANOUT-R223-FC-001"));
        assert!(run(
            "relocated/r223_fc/confirmation_cap.rs",
            "fn create() { confirmations.retain(|_, c| true); }\n"
        )
        .iter()
        .any(|f| f.rule_code == "INMEM-CACHE-POST-RETAIN-HARDCAP-R223-FC-002"));
    }
}
