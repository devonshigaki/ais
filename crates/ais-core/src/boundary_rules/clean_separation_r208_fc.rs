use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round208_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
    {
        return;
    }
    if check_android_r208(ctx, findings) || super::should_ignore_fc_path(&ctx.norm, false) {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if check_batch_and_policy_r208(ctx, prod, findings) {
        return;
    }
    check_gov_dt_and_ais_r208(ctx, prod, findings);
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_android_r208(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) -> bool {
    let raw = ctx.raw;
    if (ctx
        .norm
        .ends_with("capabilities/health/HealthConnectManager.kt")
        || ctx.norm.contains("r208_fc/HealthConnectManager.kt"))
        && raw.contains("suspend fun fetchSnapshot")
        && (!raw.contains("Semaphore(") || raw.contains("val avgHrv = hrv.lastOrNull()"))
    {
        emit(
            ctx,
            findings,
            "ANDROID-HEALTH-MEAN-DECISION-FINITE-AND-JOURNAL-ZEROIZE-R208-FC-005",
            Severity::High,
            "HealthConnectManager must bound fetchSnapshot via Semaphore and compute true mean RMSSD",
        );
        return true;
    }
    if (ctx
        .norm
        .ends_with("capabilities/decision/DecisionContextEngine.kt")
        || ctx.norm.contains("r208_fc/DecisionContextEngine.kt"))
        && raw.contains("suspend fun generateReport")
        && (!raw.contains("unitScore(") || !raw.contains("coroutineScope"))
    {
        emit(
            ctx,
            findings,
            "ANDROID-HEALTH-MEAN-DECISION-FINITE-AND-JOURNAL-ZEROIZE-R208-FC-005",
            Severity::High,
            "DecisionContextEngine must fetch signals concurrently and clamp scores via unitScore()",
        );
        return true;
    }
    if (ctx.norm.ends_with("capabilities/journal/JournalStore.kt")
        || ctx.norm.contains("r208_fc/JournalStore.kt"))
        && raw.contains("suspend fun decrypt")
        && (!raw.contains("listSummaries") || !raw.contains(".fill(0)"))
    {
        emit(
            ctx,
            findings,
            "ANDROID-HEALTH-MEAN-DECISION-FINITE-AND-JOURNAL-ZEROIZE-R208-FC-005",
            Severity::High,
            "JournalStore must use listSummaries and zeroize key/plaintext ByteArrays",
        );
        return true;
    }
    false
}

fn check_batch_and_policy_r208(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) -> bool {
    if (ctx.norm.ends_with("repositories/data_plane_policy.rs")
        || ctx.norm.contains("r208_fc/data_plane_policy.rs"))
        && prod.contains("fn collect_and_verify_unshredded_subjects")
        && (!prod.contains("batch_resolve_dids_to_user_ids")
            || !prod.contains("batch_check_shredded_vaults")
            || prod.contains("IN ({placeholders})"))
    {
        emit(
            ctx,
            findings,
            "DATA-PLANE-POLICY-BATCH-JSON-EACH-AND-FAILCLOSED-R208-FC-001",
            Severity::Critical,
            "data_plane_policy.rs must use batch DID/shred lookups and chunked json_each(?1)",
        );
        return true;
    }
    if (ctx.norm.ends_with("db/report_repo/mod.rs") || ctx.norm.contains("r208_fc/report_repo.rs"))
        && prod.contains("fn persist_healed_report_scores")
        && (prod.contains("join_all(") || !prod.contains("PERSIST_HEALED_SCORES_BATCH_SQL"))
    {
        emit(
            ctx,
            findings,
            "REPORT-HEALED-BATCH-TX-AND-TEAM-ACTION-BATCH-R208-FC-002",
            Severity::High,
            "persist_healed_report_scores must use static json_each(?1) inside BEGIN IMMEDIATE",
        );
        return true;
    }
    if (ctx.norm.ends_with("provider/actions/team.rs")
        || ctx.norm.contains("r208_fc/provider_actions_team.rs"))
        && prod.contains("fn find_member_team")
        && (prod.contains("get_team_members(&team.id)")
            || !prod.contains("get_teams_members_batch"))
    {
        emit(
            ctx,
            findings,
            "REPORT-HEALED-BATCH-TX-AND-TEAM-ACTION-BATCH-R208-FC-002",
            Severity::High,
            "provider/actions/team.rs must use get_teams_members_batch and get_teams_invites_batch",
        );
        return true;
    }
    false
}

fn check_gov_dt_and_ais_r208(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("usecases/governance/mod.rs")
        || ctx.norm.contains("r208_fc/governance.rs"))
        && prod.contains("struct BallotCoordinator")
        && (prod.contains("locks.keys().next()") || !prod.contains("LruCache"))
    {
        emit(
            ctx,
            findings,
            "GOV-BALLOT-LRU-AND-WALLET-REPO-BOUNDED-R208-FC-003",
            Severity::High,
            "BallotCoordinator must use strict LruCache eviction",
        );
        return;
    }
    if (ctx.norm.ends_with("wallet/impls/repository.rs")
        || ctx.norm.contains("r208_fc/wallet_repo.rs"))
        && prod.contains("impl WalletRepository for InMemoryWalletRepository")
        && !prod.contains("MAX_IN_MEMORY_WALLETS")
    {
        emit(
            ctx,
            findings,
            "GOV-BALLOT-LRU-AND-WALLET-REPO-BOUNDED-R208-FC-003",
            Severity::High,
            "InMemoryWalletRepository must cap cardinality via MAX_IN_MEMORY_WALLETS",
        );
        return;
    }
    if (ctx.norm.ends_with("db/sso/session.rs")
        || ctx.norm.ends_with("db/report_shares/rest.rs")
        || ctx.norm.ends_with("db/payment_gateway/payment_intent.rs")
        || ctx
            .norm
            .ends_with("db/payment_gateway/transaction_intent.rs")
        || ctx.norm.ends_with("db/ucp/port.rs")
        || ctx.norm.ends_with("db/correlation/insights.rs")
        || ctx.norm.contains("r208_fc/adapter_dt.rs"))
        && (prod.contains("expires_at > ?") || prod.contains("expires_at < ?"))
    {
        emit(
            ctx,
            findings,
            "ADAPTERS-SARGABLE-DATETIME-EXPIRES-TOTALITY-R208-FC-004",
            Severity::High,
            "Adapter expires_at filters must use datetime(expires_at)",
        );
        return;
    }
    if (ctx.norm.ends_with("crates/ais-core/src/opportunities.rs")
        || ctx.norm.contains("r208_fc/opportunities.rs"))
        && prod.contains("fn find_waterfall_await_line")
        && !prod.contains("is_multiline_stream_next_await")
    {
        emit(
            ctx,
            findings,
            "AIS-WATERFALL-MULTILINE-CURSOR-ACCURACY-R208-FC-006",
            Severity::Medium,
            "find_waterfall_await_line must filter multiline cursor .next()\\n.await drains",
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
            check_round208_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r208_fc_rules_positive_and_negative() {
        assert!(run("relocated/r208_fc/data_plane_policy.rs", "async fn collect_and_verify_unshredded_subjects() { let s = \"IN ({placeholders})\"; }\n")
            .iter().any(|f| f.rule_code == "DATA-PLANE-POLICY-BATCH-JSON-EACH-AND-FAILCLOSED-R208-FC-001"));
        assert!(run(
            "relocated/r208_fc/report_repo.rs",
            "pub async fn persist_healed_report_scores() { join_all(f); }\n"
        )
        .iter()
        .any(|f| f.rule_code == "REPORT-HEALED-BATCH-TX-AND-TEAM-ACTION-BATCH-R208-FC-002"));
        assert!(run(
            "relocated/r208_fc/governance.rs",
            "struct BallotCoordinator {} fn f() { locks.keys().next(); }\n"
        )
        .iter()
        .any(|f| f.rule_code == "GOV-BALLOT-LRU-AND-WALLET-REPO-BOUNDED-R208-FC-003"));
        assert!(run(
            "relocated/r208_fc/adapter_dt.rs",
            "fn q() { let _ = \"expires_at > ?\"; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "ADAPTERS-SARGABLE-DATETIME-EXPIRES-TOTALITY-R208-FC-004"));
        assert!(run(
            "relocated/r208_fc/HealthConnectManager.kt",
            "suspend fun fetchSnapshot() { val avgHrv = hrv.lastOrNull() }\n"
        )
        .iter()
        .any(|f| f.rule_code
            == "ANDROID-HEALTH-MEAN-DECISION-FINITE-AND-JOURNAL-ZEROIZE-R208-FC-005"));
        assert!(run(
            "relocated/r208_fc/opportunities.rs",
            "fn find_waterfall_await_line() {}\n"
        )
        .iter()
        .any(|f| f.rule_code == "AIS-WATERFALL-MULTILINE-CURSOR-ACCURACY-R208-FC-006"));
        assert!(run(
            "relocated/r208_fc/opportunities.rs",
            "fn find_waterfall_await_line() { is_multiline_stream_next_await(); }\n"
        )
        .is_empty());
    }
}
