use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round333_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    if (ctx.norm.ends_with("db/provider_offers/repo.rs")
        || ctx.norm.contains("r333_fc/provider_offers_repo.rs"))
        && prod.contains("ensure_and_refresh_fts")
    {
        findings.push(make_finding(
            "NO-READ-PATH-FTS-REBUILD-OR-BOUNDED-X402-LEASE-R333-FC-001",
            Severity::High,
            "provider_offers search must use Migration 057 FTS5 triggers instead of read-path ensure_and_refresh_fts DDL/rebuild",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("middleware/x402/handlers/core.rs")
        || ctx.norm.contains("r333_fc/x402_core.rs"))
        && prod.contains("impl Drop for DurableX402Lease")
        && (!prod.contains("x402_lease_release_sender") || prod.contains("handle.spawn("))
    {
        findings.push(make_finding(
            "NO-READ-PATH-FTS-REBUILD-OR-BOUNDED-X402-LEASE-R333-FC-001",
            Severity::High,
            "DurableX402Lease::drop must enqueue onto bounded x402_lease_release_sender instead of detached handle.spawn",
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
            check_round333_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r333_fc_rules() {
        assert!(run(
            "relocated/r333_fc/provider_offers_repo.rs",
            "async fn search() { ensure_and_refresh_fts(&conn).await; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "NO-READ-PATH-FTS-REBUILD-OR-BOUNDED-X402-LEASE-R333-FC-001"));
    }
}
