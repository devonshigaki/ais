use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round321_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
        let is_poller = ctx.norm.ends_with("arc-poller/src/poller.rs")
            || ctx.norm.contains("r321_fc/poller.rs");
        if is_poller
            && prod.contains("provider.get_logs(&filter)")
            && !prod.contains("tokio::time::timeout(")
        {
            findings.push(make_finding(
                "ARC-POLLER-TIMEOUT-AND-1RTT-SYNC-R321-FC-001",
                Severity::High,
                "ArcEventPoller RPC calls must be wrapped in tokio::time::timeout(self.config.rpc_timeout, ...) so hung sockets recover via backoff",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        let is_sync_ops = ctx.norm.ends_with("services/sync/operations.rs")
            || ctx.norm.contains("r321_fc/sync_ops.rs");
        if is_sync_ops
            && prod.contains("probe_user_db_service_counts")
            && prod.contains("connect_hardened(&db)")
        {
            findings.push(make_finding(
                "ARC-POLLER-TIMEOUT-AND-1RTT-SYNC-R321-FC-001",
                Severity::High,
                "sync/operations.rs must use pooled connect_hardened_arc(&db) and 1-RTT scalar count query",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }
    let is_wallet_js =
        ctx.norm.ends_with("static/js/circle-wallet.js") || ctx.norm.contains("r321_fc/wallet.js");
    if is_wallet_js && ctx.raw.contains("setInterval(async") && !ctx.raw.contains("_pollInFlight") {
        findings.push(make_finding(
            "ARC-POLLER-TIMEOUT-AND-1RTT-SYNC-R321-FC-001",
            Severity::Medium,
            "circle-wallet.js async balance polling setInterval must guard re-entrancy with _pollInFlight",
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
            check_round321_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r321_fc_rules() {
        assert!(run(
            "relocated/r321_fc/poller.rs",
            "async fn p() { let _ = provider.get_logs(&filter).await; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "ARC-POLLER-TIMEOUT-AND-1RTT-SYNC-R321-FC-001"));
    }
}
