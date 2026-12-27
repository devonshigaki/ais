use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round203_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
    {
        return;
    }
    if check_web_and_ios_r203(ctx, findings) || super::should_ignore_fc_path(&ctx.norm, false) {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if check_defi_and_dataplane_r203(ctx, prod, findings) {
        return;
    }
    check_cost_sso_and_physio_r203(ctx, prod, findings);
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_web_and_ios_r203(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) -> bool {
    let raw = ctx.raw;
    if (ctx.norm.ends_with("static/js/libsql-browser-indexeddb.js")
        || ctx.norm.contains("r203_fc/libsql-browser-indexeddb.js"))
        && raw.contains("removeForeignRowsPublic")
        && !raw.contains("deleteRecordsBatchTx")
    {
        emit(
            ctx,
            findings,
            "PHYSIO-DEFAULT-HEAL-AND-IDB-FOREIGN-BATCH-R203-FC-004",
            Severity::High,
            "removeForeignRowsPublic must batch foreign deletes via deleteRecordsBatchTx",
        );
        return true;
    }
    if (ctx
        .norm
        .ends_with("Capabilities/Location/LocationService.swift")
        || ctx.norm.contains("r203_fc/LocationService.swift"))
        && raw.contains("func requestAuthorizationIfNeeded")
        && (!raw.contains("authContinuationToken") || !raw.contains("withTaskCancellationHandler"))
    {
        emit(
            ctx,
            findings,
            "MOB-IOS-LOCATION-AUTH-CANCEL-R203-FC-005",
            Severity::High,
            "LocationService requestAuthorizationIfNeeded must fence authContinuationToken and withTaskCancellationHandler",
        );
        return true;
    }
    false
}

fn check_defi_and_dataplane_r203(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) -> bool {
    if (ctx.norm.ends_with("adapters/src/aave/client.rs")
        || ctx.norm.contains("r203_fc/aave_client.rs"))
        && prod.contains("fn fetch_health_factor")
        && (prod.contains("[160..192]")
            || !prod.contains("[320..384]")
            || !prod.contains("topology_refresh_lock")
            || !prod.contains("validate_evm_address(address)?"))
    {
        emit(
            ctx,
            findings,
            "DEFI-AAVE-ABI-WORD5-AND-ARC-POOLED-R203-FC-001",
            Severity::Critical,
            "AaveClient must decode ABI Word 5 ([320..384]), validate subgraph addresses, and single-flight refresh topology",
        );
        return true;
    }
    if (ctx.norm.ends_with("adapters/src/arc/adapter.rs")
        || ctx.norm.contains("r203_fc/arc_adapter.rs"))
        && prod.contains("fn create_read_provider")
        && prod.contains("ProviderBuilder::new().connect_http(url)")
        && !prod.contains("self.read_provider.clone()")
    {
        emit(
            ctx,
            findings,
            "DEFI-AAVE-ABI-WORD5-AND-ARC-POOLED-R203-FC-001",
            Severity::High,
            "ArcSettlementAdapter must cache pooled DynProvider handles",
        );
        return true;
    }
    if (ctx.norm.ends_with("api/src/routes/data_plane.rs")
        || ctx.norm.contains("r203_fc/data_plane.rs"))
        && prod.contains("fn pre_resolve_tenant_deks")
        && !prod.contains("batch_fetch_user_vault_keys")
    {
        emit(
            ctx,
            findings,
            "DATA-PLANE-BATCH-VAULT-KEYS-AND-SWEEP-TX-R203-FC-002",
            Severity::High,
            "data_plane pre_resolve_tenant_deks must use batch_fetch_user_vault_keys and drop conn before unwrap",
        );
        return true;
    }
    if (ctx.norm.ends_with("staging/src/staging/sweep.rs")
        || ctx.norm.contains("r203_fc/staging_sweep.rs"))
        && prod.contains("fn purge_user_staging_data")
        && (!prod.contains("TransactionBehavior::Immediate")
            || prod.contains("SELECT COUNT(*) FROM pragma_table_info(?1)"))
    {
        emit(
            ctx,
            findings,
            "DATA-PLANE-BATCH-VAULT-KEYS-AND-SWEEP-TX-R203-FC-002",
            Severity::High,
            "staging/sweep.rs must execute purge_user_staging_data in a dedicated Immediate transaction",
        );
        return true;
    }
    false
}

fn check_cost_sso_and_physio_r203(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx
        .norm
        .ends_with("engine/src/usecases/cost_attribution.rs")
        || ctx.norm.contains("r203_fc/cost_attribution.rs"))
        && prod.contains("fn get_cohort_cost_summary")
        && (!prod.contains("unique_dids") || !prod.contains("compute_user_moving_cost_inner"))
    {
        emit(
            ctx,
            findings,
            "COST-COHORT-DEDUP-BOUNDED-FANOUT-AND-SSO-R203-FC-003",
            Severity::High,
            "cost_attribution get_cohort_cost_summary must deduplicate DIDs and skip discarded count_active_cost_users",
        );
        return;
    }
    if (ctx.norm.ends_with("sso/src/service/session.rs")
        || ctx.norm.contains("r203_fc/sso_session.rs"))
        && prod.contains("struct InMemorySessionStorage")
        && (!prod.contains("MAX_IN_MEMORY_SSO_SESSIONS")
            || !prod.contains("s.is_active && !s.is_expired()"))
    {
        emit(
            ctx,
            findings,
            "COST-COHORT-DEDUP-BOUNDED-FANOUT-AND-SSO-R203-FC-003",
            Severity::High,
            "InMemorySessionStorage must cap capacity and filter expired/inactive sessions",
        );
        return;
    }
    if (ctx.norm.ends_with("adapters/src/deel/client.rs")
        || ctx.norm.ends_with("consumer/pages/offers.rs")
        || ctx.norm.ends_with("governance/pages.rs")
        || ctx.norm.contains("r203_fc/bounded_fanout.rs"))
        && prod.contains("join_all(")
        && !prod.contains("buffer_unordered(")
    {
        emit(
            ctx,
            findings,
            "COST-COHORT-DEDUP-BOUNDED-FANOUT-AND-SSO-R203-FC-003",
            Severity::High,
            "Deel/offers/governance fan-outs must use buffer_unordered",
        );
        return;
    }
    if (ctx
        .norm
        .ends_with("packages/native-core/src/estimators/mod.rs")
        || ctx.norm.contains("r203_fc/physio_estimator.rs"))
        && prod.contains("struct PhysiologicalEstimator")
        && (!prod.contains("heal_non_finite_baselines")
            || !prod.contains("impl Default for PhysiologicalEstimator"))
    {
        emit(
            ctx,
            findings,
            "PHYSIO-DEFAULT-HEAL-AND-IDB-FOREIGN-BATCH-R203-FC-004",
            Severity::High,
            "PhysiologicalEstimator must implement non-zero Default and call heal_non_finite_baselines",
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
            check_round203_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r203_fc_rules() {
        assert!(run(
            "relocated/r203_fc/aave_client.rs",
            "fn fetch_health_factor() { let _ = &x[160..192]; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "DEFI-AAVE-ABI-WORD5-AND-ARC-POOLED-R203-FC-001"));
        assert!(run(
            "relocated/r203_fc/LocationService.swift",
            "func requestAuthorizationIfNeeded() {}\n"
        )
        .iter()
        .any(|f| f.rule_code == "MOB-IOS-LOCATION-AUTH-CANCEL-R203-FC-005"));
        assert!(run(
            "relocated/r203_fc/bounded_fanout.rs",
            "fn f() { buffer_unordered(4); join_all(x); }\n"
        )
        .is_empty());
    }
}
