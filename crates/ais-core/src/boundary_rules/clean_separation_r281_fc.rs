use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round281_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    if (ctx.norm.ends_with("wiring_legacy/state/session.rs")
        || ctx.norm.contains("r281_fc/session.rs"))
        && prod.contains("LibSqlSessionStorage::new(Arc::new(")
        && !prod.contains("PooledLibSqlSessionStorage")
    {
        findings.push(make_finding(
            "POOL-HOTPATH-AND-SESSION-LEASE-R281-FC-001",
            Severity::Critical,
            "Web session storage must wrap LibSqlSessionStorage in PooledLibSqlSessionStorage (16-lease 25s-TTL pool)",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("services/blockiq_audit.rs")
        || ctx.norm.ends_with("services/preference_compliance.rs")
        || ctx.norm.contains("r281_fc/hot_adapter.rs"))
        && prod.contains("shared_wiring::connect_hardened(")
    {
        findings.push(make_finding(
            "POOL-HOTPATH-AND-SESSION-LEASE-R281-FC-001",
            Severity::High,
            "Hot-path adapter must acquire pooled leases via shared_wiring::connect_hardened_arc instead of unpooled connect_hardened",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("usecases/cost_attribution_db.rs")
        || ctx.norm.ends_with("usecases/cost_attribution.rs")
        || ctx.norm.contains("r281_fc/cost_attr.rs"))
        && prod.contains("pub trait CostDbProvider")
        && !prod.contains("PooledCostDb")
    {
        findings.push(make_finding(
            "POOL-HOTPATH-AND-SESSION-LEASE-R281-FC-001",
            Severity::High,
            "CostAttributionService must expose PooledCostDb routing through connect_hardened_arc",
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
            check_round281_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r281_fc_rules() {
        assert!(run(
            "relocated/r281_fc/session.rs",
            "async fn c() { let s = LibSqlSessionStorage::new(Arc::new(conn)); }\n"
        )
        .iter()
        .any(|f| f.rule_code == "POOL-HOTPATH-AND-SESSION-LEASE-R281-FC-001"));
        assert!(run(
            "relocated/r281_fc/hot_adapter.rs",
            "async fn c(db: &Database) { shared_wiring::connect_hardened(db).await; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "POOL-HOTPATH-AND-SESSION-LEASE-R281-FC-001"));
    }
}
