use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round357_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    let rule = "SPLIT-LEASE-BEFORE-EXTERNAL-RPC-R357-FC-001";
    if (ctx.norm.ends_with("stripe_connect/handlers.rs")
        || ctx.norm.contains("r357_fc/stripe_handlers.rs"))
        && prod.contains("verify_provider_account_access")
        && prod.contains("get_provider_payout_info")
    {
        if let (Some(v_idx), Some(rpc_idx)) = (
            prod.find("verify_provider_account_access"),
            prod.find("stripe_connect_service\n")
                .or_else(|| prod.find(".get_provider_payout_info(")),
        ) {
            if v_idx < rpc_idx {
                let between = &prod[v_idx..rpc_idx];
                if !between.contains('}') && !between.contains("drop(conn)") {
                    findings.push(make_finding(
                        rule,
                        Severity::High,
                        "stripe_connect/handlers.rs must drop or lexically scope the DB pool connection before awaiting outbound Stripe RPCs",
                        ctx.file.to_path_buf(),
                        1,
                    ));
                }
            }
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
            check_round357_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r357_fc_rules() {
        assert!(run(
            "relocated/r357_fc/stripe_handlers.rs",
            "async fn h() { let conn = pool.get_connection().await?; verify_provider_account_access(&conn).await?; svc.get_provider_payout_info().await; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "SPLIT-LEASE-BEFORE-EXTERNAL-RPC-R357-FC-001"));
    }
}
