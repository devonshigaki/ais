use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round207_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
    {
        return;
    }
    if check_android_and_browser_r207(ctx, findings)
        || super::should_ignore_fc_path(&ctx.norm, false)
    {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if check_agentfs_and_team_r207(ctx, prod, findings) {
        return;
    }
    check_workflow_and_scoring_r207(ctx, prod, findings);
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_android_and_browser_r207(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) -> bool {
    let raw = ctx.raw;
    if (ctx.norm.ends_with("capabilities/weather/WeatherService.kt")
        || ctx.norm.contains("r207_fc/WeatherService.kt"))
        && raw.contains("fun getHistoricalRange")
        && (raw.contains("put(\"average_temperature_c\", 0)")
            || !raw.contains("MAX_HISTORICAL_DAYS")
            || !raw.contains("MAX_WEATHER_RESPONSE_BYTES")
            || !raw.contains("cacheMutex"))
    {
        emit(
            ctx,
            findings,
            "ANDROID-WEATHER-MEAN-BOUND-AND-MUSIC-CURSOR-SAFE-R207-FC-004",
            Severity::High,
            "WeatherService.kt must compute real daily midpoint average_temperature_c, bound date span/response bytes, and guard lastFetch with Mutex",
        );
        return true;
    }
    if (ctx.norm.ends_with("capabilities/music/MusicManager.kt")
        || ctx.norm.contains("r207_fc/MusicManager.kt"))
        && raw.contains("fun fetchLibrarySummary")
        && (raw.contains("cursor?.close()") || !raw.contains("QUERY_ARG_LIMIT"))
    {
        emit(
            ctx,
            findings,
            "ANDROID-WEATHER-MEAN-BOUND-AND-MUSIC-CURSOR-SAFE-R207-FC-004",
            Severity::High,
            "MusicManager.kt must close MediaStore cursors via .use and bound recently-played queries with QUERY_ARG_LIMIT",
        );
        return true;
    }
    if (ctx.norm.ends_with("static/js/staging-actions.js")
        || ctx.norm.contains("r207_fc/staging-actions.js"))
        && raw.contains("async function mirrorAndNavigate")
        && (!raw.contains("prefetchOauthPayloads") || !raw.contains("mirrorOauthPayloadsToOpfs"))
    {
        emit(
            ctx,
            findings,
            "BROWSER-FINALIZE-PREFETCH-AND-RATCHET-CEILING-R207-FC-005",
            Severity::Medium,
            "staging-actions.js mirrorAndNavigate must prefetch OAuth payloads in bounded batches via prefetchOauthPayloads and mirrorOauthPayloadsToOpfs",
        );
        return true;
    }
    false
}

fn check_agentfs_and_team_r207(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) -> bool {
    if (ctx.norm.ends_with("agent/service/src/agent/data.rs")
        || ctx.norm.contains("r207_fc/agent_data.rs"))
        && prod.contains("fn sync_agentfs")
        && (prod.contains("join_all(")
            || !prod.contains("MAX_AGENTFS_SYNC_OPS")
            || !prod.contains("TransactionBehavior::Immediate"))
    {
        emit(
            ctx,
            findings,
            "AGENTFS-CAUSAL-TX-AND-UNIFIED-CAP-R207-FC-001",
            Severity::Critical,
            "agent/service sync_agentfs must execute sequentially inside BEGIN IMMEDIATE without join_all and enforce MAX_AGENTFS_SYNC_OPS",
        );
        return true;
    }
    if (ctx.norm.ends_with("provider/pages/team.rs")
        || ctx.norm.contains("r207_fc/provider_team.rs"))
        && prod.contains("fn load_provider_invites_and_members")
        && (prod.contains("get_team_invites(&team.id)")
            || !prod.contains("get_teams_invites_batch")
            || !prod.contains("get_teams_members_batch")
            || !prod.contains("get_by_ids"))
    {
        emit(
            ctx,
            findings,
            "PROVIDER-TEAM-BATCH-AND-SESSION-BULK-REVOKE-R207-FC-002",
            Severity::High,
            "provider/pages/team.rs must batch-load invites, members, and deduplicated user profiles via json_each repo methods",
        );
        return true;
    }
    false
}

fn check_workflow_and_scoring_r207(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if (ctx.norm.ends_with("workflow_runner/impls/mod.rs")
        || ctx.norm.contains("r207_fc/workflow_runner.rs"))
        && prod.contains("fn resolve_node_refs")
        && (!prod.contains("preload_provider_models") || !prod.contains("prefetch_workflow_offers"))
    {
        emit(
            ctx,
            findings,
            "WORKFLOW-PRELOAD-AND-CONVEX-SCORING-WEIGHTS-R207-FC-003",
            Severity::High,
            "workflow_runner resolve_node_refs must preload scoring models once and deduplicate offers via prefetch_workflow_offers",
        );
        return;
    }
    if (ctx.norm.ends_with("usecases/models/scoring.rs") || ctx.norm.contains("r207_fc/scoring.rs"))
        && prod.contains("fn perform_validation")
        && (!prod.contains("sanitize_requirement_weight") || !prod.contains("chunks(4)"))
    {
        emit(
            ctx,
            findings,
            "WORKFLOW-PRELOAD-AND-CONVEX-SCORING-WEIGHTS-R207-FC-003",
            Severity::High,
            "models/scoring.rs must sanitize non-finite/negative weights via sanitize_requirement_weight and chunk custom requirement checks",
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
            check_round207_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r207_fc_detects_and_passes_all_rules() {
        let f1 = run(
            "relocated/r207_fc/agent_data.rs",
            "pub async fn sync_agentfs() { join_all(x); }\n",
        );
        assert!(f1
            .iter()
            .any(|f| f.rule_code == "AGENTFS-CAUSAL-TX-AND-UNIFIED-CAP-R207-FC-001"));
        let ok1 = run("relocated/r207_fc/agent_data.rs", "const MAX_AGENTFS_SYNC_OPS: usize = 250; pub async fn sync_agentfs() { let _ = TransactionBehavior::Immediate; }\n");
        assert!(ok1.iter().all(|f| !f.rule_code.contains("R207-FC")));

        let f2 = run(
            "relocated/r207_fc/provider_team.rs",
            "async fn load_provider_invites_and_members() { get_team_invites(&team.id); }\n",
        );
        assert!(f2
            .iter()
            .any(|f| f.rule_code == "PROVIDER-TEAM-BATCH-AND-SESSION-BULK-REVOKE-R207-FC-002"));
        let ok2 = run("relocated/r207_fc/provider_team.rs", "async fn load_provider_invites_and_members() { get_teams_invites_batch(); get_teams_members_batch(); get_by_ids(); }\n");
        assert!(ok2.iter().all(|f| !f.rule_code.contains("R207-FC")));

        let f3 = run(
            "relocated/r207_fc/workflow_runner.rs",
            "async fn resolve_node_refs() {}\n",
        );
        assert!(f3
            .iter()
            .any(|f| f.rule_code == "WORKFLOW-PRELOAD-AND-CONVEX-SCORING-WEIGHTS-R207-FC-003"));
        let ok3 = run("relocated/r207_fc/workflow_runner.rs", "async fn resolve_node_refs() { preload_provider_models(); prefetch_workflow_offers(); }\n");
        assert!(ok3.iter().all(|f| !f.rule_code.contains("R207-FC")));

        let f4 = run(
            "relocated/r207_fc/scoring.rs",
            "fn perform_validation() {}\n",
        );
        assert!(f4
            .iter()
            .any(|f| f.rule_code == "WORKFLOW-PRELOAD-AND-CONVEX-SCORING-WEIGHTS-R207-FC-003"));
        let ok4 = run(
            "relocated/r207_fc/scoring.rs",
            "fn perform_validation() { sanitize_requirement_weight(1.0); x.chunks(4); }\n",
        );
        assert!(ok4.iter().all(|f| !f.rule_code.contains("R207-FC")));

        let f5 = run(
            "relocated/r207_fc/WeatherService.kt",
            "suspend fun getHistoricalRange() { put(\"average_temperature_c\", 0) }\n",
        );
        assert!(
            f5.iter()
                .any(|f| f.rule_code
                    == "ANDROID-WEATHER-MEAN-BOUND-AND-MUSIC-CURSOR-SAFE-R207-FC-004")
        );
        let ok5 = run("relocated/r207_fc/WeatherService.kt", "const val MAX_HISTORICAL_DAYS = 366; const val MAX_WEATHER_RESPONSE_BYTES = 1048576; val cacheMutex = Mutex(); suspend fun getHistoricalRange() {}\n");
        assert!(ok5.iter().all(|f| !f.rule_code.contains("R207-FC")));

        let f6 = run(
            "relocated/r207_fc/MusicManager.kt",
            "fun fetchLibrarySummary() { cursor?.close() }\n",
        );
        assert!(
            f6.iter()
                .any(|f| f.rule_code
                    == "ANDROID-WEATHER-MEAN-BOUND-AND-MUSIC-CURSOR-SAFE-R207-FC-004")
        );
        let ok6 = run(
            "relocated/r207_fc/MusicManager.kt",
            "fun fetchLibrarySummary() { QUERY_ARG_LIMIT }\n",
        );
        assert!(ok6.iter().all(|f| !f.rule_code.contains("R207-FC")));

        let f7 = run(
            "relocated/r207_fc/staging-actions.js",
            "async function mirrorAndNavigate() {}\n",
        );
        assert!(f7
            .iter()
            .any(|f| f.rule_code == "BROWSER-FINALIZE-PREFETCH-AND-RATCHET-CEILING-R207-FC-005"));
        let ok7 = run("relocated/r207_fc/staging-actions.js", "async function mirrorAndNavigate() { prefetchOauthPayloads(); mirrorOauthPayloadsToOpfs(); }\n");
        assert!(ok7.iter().all(|f| !f.rule_code.contains("R207-FC")));

        let fix = run(
            "apps/product/fixtures/agent_data.rs",
            "pub async fn sync_agentfs() { join_all(x); }\n",
        );
        assert!(fix.iter().all(|f| !f.rule_code.contains("R207-FC")));
    }
}
