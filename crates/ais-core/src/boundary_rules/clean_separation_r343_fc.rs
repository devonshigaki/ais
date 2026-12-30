use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round343_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    let rule = "LEASED-WORKFLOW-RUNNER-ARC-POOL-AND-M058-R343-FC-001";
    if (ctx.norm.ends_with("apps/product/app/src/main.rs")
        || ctx.norm.contains("r343_fc/app_main.rs"))
        && prod.contains("fn spawn_background_workers")
        && !prod.contains("spawn_workflow_runner_worker")
    {
        findings.push(make_finding(
            rule,
            Severity::High,
            "freshcredit-web must spawn the DB-leased in-app workflow runner worker in spawn_background_workers",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("workflow_runner/impls/mod.rs")
        || ctx.norm.contains("r343_fc/workflow_runner.rs"))
        && prod.contains("async fn run_workflow")
        && !prod.contains("try_acquire_workflow_lease")
    {
        findings.push(make_finding(
            rule,
            Severity::High,
            "WorkflowRunnerService::run_workflow must acquire the atomic workflows.lease_until DB lease before execution",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("services/sync/operations.rs")
        || ctx.norm.contains("r343_fc/sync_ops.rs"))
        && prod.contains("get_user_cloud_client(")
    {
        findings.push(make_finding(
            rule,
            Severity::High,
            "sync/operations.rs must use cached get_user_vault_handle(&user_id) for persistent Weak<Database> pool reuse",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("db/offer_analytics/repo/impls.rs")
        || ctx.norm.contains("r343_fc/offer_analytics.rs"))
        && prod.contains("oa.offer_id = po.id OR oa.offer_id = ('offer-' || po.id)")
    {
        findings.push(make_finding(
            rule,
            Severity::High,
            "offer_analytics LEFT JOIN provider_offers must use normalized PK CASE lookup instead of OR concatenation (eliminates SCAN po)",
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
            check_round343_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r343_fc_rules() {
        assert!(run(
            "relocated/r343_fc/offer_analytics.rs",
            "const Q: &str = \"LEFT JOIN provider_offers po ON (oa.offer_id = po.id OR oa.offer_id = ('offer-' || po.id))\";\n"
        )
        .iter()
        .any(|f| f.rule_code == "LEASED-WORKFLOW-RUNNER-ARC-POOL-AND-M058-R343-FC-001"));
    }
}
