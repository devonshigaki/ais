use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round202_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
    {
        return;
    }
    if check_web_and_ios_r202(ctx, findings) || super::should_ignore_fc_path(&ctx.norm, false) {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if check_mcp_and_defi_r202(ctx, prod, findings) {
        return;
    }
    check_stat_and_agentfs_r202(ctx, prod, findings);
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_web_and_ios_r202(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) -> bool {
    let raw = ctx.raw;
    if (ctx.norm.ends_with("static/js/libsql-browser-indexeddb.js")
        || ctx.norm.contains("r202_fc/libsql-browser-indexeddb.js"))
        && raw.contains("async function fetchSessionEncryptionKey")
        && (!raw.contains("isZeroKnowledgeVaultEnabled()")
            || !raw.contains("X-CSRF-Token")
            || !raw.contains("sessionEncryptionKeyPromise = null"))
    {
        emit(ctx, findings, "WEB-IDB-KEY-LATCH-AND-OAUTH-POPUP-R202-FC-003", Severity::High, "libsql-browser-indexeddb.js fetchSessionEncryptionKey must guard ZK mode, attach X-CSRF-Token, and clear sessionEncryptionKeyPromise on failure/switch");
        return true;
    }
    if (ctx.norm.ends_with("static/js/agent-widget.js")
        || ctx.norm.contains("r202_fc/agent-widget.js"))
        && raw.contains("function openOAuthPopup")
        && (!raw.contains("activeAgentOAuthPopupCleanup")
            || !raw.contains("removeEventListener('focus'")
            || !raw.contains("BroadcastChannel"))
    {
        emit(ctx, findings, "WEB-IDB-KEY-LATCH-AND-OAUTH-POPUP-R202-FC-003", Severity::High, "agent-widget.js openOAuthPopup must listen on BroadcastChannel('fc-oauth-complete'), enforce singleton cleanup, and remove focus listener");
        return true;
    }
    if (ctx
        .norm
        .ends_with("Capabilities/Health/HealthManager.swift")
        || ctx.norm.contains("r202_fc/HealthManager.swift"))
        && raw.contains("class HealthManager")
        && (!raw.contains("LockedHealthQueryGate") || !raw.contains("store.stop(q)"))
    {
        emit(ctx, findings, "STAT-AND-IOS-HEALTH-CANCEL-R202-FC-004", Severity::High, "HealthManager.swift must gate and stop HKQuery instances on task cancellation via LockedHealthQueryGate");
        return true;
    }
    if (ctx.norm.ends_with("Capabilities/Music/MusicManager.swift")
        || ctx.norm.contains("r202_fc/MusicManager.swift"))
        && raw.contains("class MusicManager")
        && (!raw.contains("MediaAuthGate") || !raw.contains("cachedSongs"))
    {
        emit(ctx, findings, "STAT-AND-IOS-HEALTH-CANCEL-R202-FC-004", Severity::High, "MusicManager.swift must gate authorization via MediaAuthGate and unify summary reads onto a single cachedSongs snapshot");
        return true;
    }
    if (ctx.norm.ends_with("static/js/cognitive-switchboard.js")
        || ctx.norm.contains("r202_fc/cognitive-switchboard.js"))
        && raw.contains("function computeSdtDPrime")
        && (!raw.contains("safeGo") || !raw.contains("safeHits"))
    {
        emit(ctx, findings, "STAT-AND-IOS-HEALTH-CANCEL-R202-FC-004", Severity::High, "cognitive-switchboard.js must clamp SDT hits/total_go with safeGo/safeHits in lockstep with native-core cognitive.rs");
        return true;
    }
    false
}

fn check_mcp_and_defi_r202(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) -> bool {
    if (ctx.norm.ends_with("mcp/src/db/x402.rs") || ctx.norm.contains("r202_fc/mcp_x402.rs"))
        && prod.contains("fn ensure_x402_schemas_once")
        && (!prod.contains("x402_schema_mask") || prod.contains("FROM sqlite_master"))
    {
        emit(ctx, findings, "MCP-X402-MASK-ZERO-MASTER-SCAN-R202-FC-001", Severity::Critical, "mcp/src/db/x402.rs must use 2-bit x402_schema_mask and avoid sqlite_master scans inside BEGIN IMMEDIATE");
        return true;
    }
    if (ctx.norm.ends_with("adapters/src/morpho/client.rs")
        || ctx.norm.contains("r202_fc/morpho_client.rs"))
        && prod.contains("fn compute_usd_value")
        && (!prod.contains("buffer_unordered(")
            || !prod.contains("MorphoTokenSweepCache")
            || !prod.contains("seen_cursors")
            || !prod.contains("parse_decimal_units_f64")
            || prod.contains("unwrap_or(18)"))
    {
        emit(ctx, findings, "DEFI-UCP-BOUNDED-FANOUT-DECIMALS-R202-FC-002", Severity::Critical, "morpho/client.rs must bound enrichment with buffer_unordered, use MorphoTokenSweepCache + seen_cursors + parse_decimal_units_f64, and never default unknown decimals to 18");
        return true;
    }
    if (ctx.norm.ends_with("adapters/src/discovery/ucp/adapter.rs")
        || ctx.norm.contains("r202_fc/ucp_adapter.rs"))
        && prod.contains("fn fan_out_search")
        && (!prod.contains("buffer_unordered(") || !prod.contains("saturating_add("))
    {
        emit(ctx, findings, "DEFI-UCP-BOUNDED-FANOUT-DECIMALS-R202-FC-002", Severity::High, "ucp/adapter.rs must bound merchant fan-out with buffer_unordered and use saturating_add on total_available");
        return true;
    }
    false
}

fn check_stat_and_agentfs_r202(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("adapters/src/db/agentfs.rs") || ctx.norm.contains("r202_fc/agentfs.rs"))
        && prod.contains("fn process_sync")
        && (prod.contains("try_join_all(") || !prod.contains("MAX_AGENTFS_SYNC_OPS"))
    {
        emit(ctx, findings, "DEFI-UCP-BOUNDED-FANOUT-DECIMALS-R202-FC-002", Severity::High, "agentfs.rs process_sync must cap batch operations and execute sequentially on LocalClient");
        return;
    }
    if (ctx.norm.ends_with("packages/native-core/src/cognitive.rs")
        || ctx.norm.contains("r202_fc/cognitive.rs"))
        && prod.contains("fn compute_sdt_dprime")
        && (!prod.contains(".min(total_go)") || !prod.contains(".min(lure_n)"))
    {
        emit(
            ctx,
            findings,
            "STAT-AND-IOS-HEALTH-CANCEL-R202-FC-004",
            Severity::High,
            "cognitive.rs must clamp SDT hits/false_alarms and lure counts to denominator",
        );
        return;
    }
    if (ctx
        .norm
        .ends_with("packages/native-core/src/estimators/mod.rs")
        || ctx.norm.contains("r202_fc/estimators_mod.rs"))
        && prod.contains("struct FinancialEstimator")
        && !prod.contains("heal_non_finite_state")
    {
        emit(
            ctx,
            findings,
            "STAT-AND-IOS-HEALTH-CANCEL-R202-FC-004",
            Severity::High,
            "FinancialEstimator must heal non-finite deserialized state via heal_non_finite_state",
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
            check_round202_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r202_fc_rules() {
        assert!(run(
            "relocated/r202_fc/agentfs.rs",
            "fn process_sync() { try_join_all(x); }\n"
        )
        .iter()
        .any(|f| f.rule_code == "DEFI-UCP-BOUNDED-FANOUT-DECIMALS-R202-FC-002"));
        assert!(run(
            "relocated/r202_fc/estimators_mod.rs",
            "struct FinancialEstimator {}\n"
        )
        .iter()
        .any(|f| f.rule_code == "STAT-AND-IOS-HEALTH-CANCEL-R202-FC-004"));
        assert!(run(
            "relocated/r202_fc/estimators_mod.rs",
            "struct FinancialEstimator {} fn f() { heal_non_finite_state(); }\n"
        )
        .is_empty());
    }
}
