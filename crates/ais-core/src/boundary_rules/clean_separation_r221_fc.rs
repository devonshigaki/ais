use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round221_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    check_notification_idor_sql_r221(ctx, prod, findings);
    check_checkout_and_ucp_r221(ctx, prod, findings);
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn has_unscoped_notification_update(prod: &str) -> bool {
    for table in ["in_app_notifications", "notifications"] {
        let needle = format!("UPDATE {table} SET read_status = 1 WHERE id =");
        let mut search_from = 0usize;
        while let Some(rel) = prod[search_from..].find(&needle) {
            let start = search_from + rel;
            let end = prod[start..]
                .find('"')
                .map_or(prod.len(), |off| start + off);
            let stmt = &prod[start..end];
            if !stmt.contains("user_id") {
                return true;
            }
            search_from = end.saturating_add(1);
        }
    }
    false
}

fn check_notification_idor_sql_r221(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let in_scope =
        ctx.norm.contains("apps/product/") || ctx.norm.contains("r221_fc/notification_idor.rs");
    if in_scope && has_unscoped_notification_update(prod) {
        emit(
            ctx,
            findings,
            "AUTH-USER-SCOPED-NOTIFICATION-SQL-R221-FC-001",
            Severity::Critical,
            "Notification read-status UPDATE must include AND user_id = ? tenant ownership scoping",
        );
    }
}

fn check_checkout_and_ucp_r221(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("consumer/pay/bolt.rs") || ctx.norm.contains("r221_fc/pay_bolt.rs"))
        && prod.contains("request_bolt_order_token(")
        && prod.contains("persist_provider_credit_ledger(")
    {
        let persist_pos = prod.find("persist_provider_credit_ledger(");
        let ext_pos = prod.find("request_bolt_order_token(");
        if persist_pos < ext_pos {
            emit(
                ctx,
                findings,
                "CHECKOUT-LEDGER-POST-SESSION-R221-FC-002",
                Severity::High,
                "persist_provider_credit_ledger must run only after request_bolt_order_token succeeds",
            );
        }
    }
    if (ctx.norm.ends_with("consumer/pay/stripe.rs") || ctx.norm.contains("r221_fc/pay_stripe.rs"))
        && prod.contains("create_connect_checkout_session(")
        && prod.contains("persist_provider_credit_ledger(")
    {
        let persist_pos = prod.find("persist_provider_credit_ledger(");
        let ext_pos = prod.find("create_connect_checkout_session(");
        if persist_pos < ext_pos {
            emit(
                ctx,
                findings,
                "CHECKOUT-LEDGER-POST-SESSION-R221-FC-002",
                Severity::High,
                "persist_provider_credit_ledger must run only after Stripe checkout session creation succeeds",
            );
        }
    }
    if (ctx.norm.ends_with("wiring_legacy/state/ucp.rs")
        || ctx.norm.contains("r221_fc/wiring_ucp.rs"))
        && prod.contains("fn create_ucp_checkout_service")
        && !prod.contains("stripe_processor")
    {
        emit(
            ctx,
            findings,
            "UCP-STRIPE-PROCESSOR-WIRED-R221-FC-003",
            Severity::High,
            "create_ucp_checkout_service must wire stripe_processor rather than hardcoding None",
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
            check_round221_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r221_fc_rules() {
        assert!(run(
            "relocated/r221_fc/notification_idor.rs",
            "const Q: &str = \"UPDATE notifications SET read_status = 1 WHERE id = ?\";\n"
        )
        .iter()
        .any(|f| f.rule_code == "AUTH-USER-SCOPED-NOTIFICATION-SQL-R221-FC-001"));
        assert!(run(
            "relocated/r221_fc/notification_idor.rs",
            "const Q: &str = \"UPDATE notifications SET read_status = 1 WHERE id = ?1 AND user_id = ?2\";\n"
        )
        .is_empty());
        assert!(run(
            "relocated/r221_fc/pay_bolt.rs",
            "async fn pay() { persist_provider_credit_ledger(); request_bolt_order_token(); }\n"
        )
        .iter()
        .any(|f| f.rule_code == "CHECKOUT-LEDGER-POST-SESSION-R221-FC-002"));
        assert!(run(
            "relocated/r221_fc/wiring_ucp.rs",
            "fn create_ucp_checkout_service() { with_all_processors(repo, url, offers, None, circle, trade); }\n"
        )
        .iter()
        .any(|f| f.rule_code == "UCP-STRIPE-PROCESSOR-WIRED-R221-FC-003"));
    }
}
