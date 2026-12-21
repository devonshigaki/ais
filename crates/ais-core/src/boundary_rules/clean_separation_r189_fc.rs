//! Round-189-FC boundary rules:
//!   1. DB-R189-FC-001 (Hot-path OR/auth/reaper zero-scan indexes, 12 prefix-shadow removals & datetime() expiry alignment)
//!   2. CONC-R189-FC-002 (DB-pointer WAL sharding, inline try_lock pool drop, zero-hold MCP auth, RAII UCP flight guard & per-proposal governance lock)
//!   3. MEM-R189-FC-003 (Bounded WalletConnect/TOTP/OLAP maps & .chunks(4) across remaining join_all fan-outs)
//!   4. MOB-R189-FC-004 (iOS WeakScriptMessageHandler + dismantleUIView & iOS/Android 150ms haptic tap debounce + safe JSON.parse)
//!   5. SEP-R189-FC-005 (schema_evolution redundant B-tree gate & zero commercial bleed in agents)

use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round189_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit) {
        return;
    }
    if (ctx
        .norm
        .ends_with("xtask/src/compliance/schema_evolution.rs")
        || ctx.norm.contains("r189_fc/schema_evolution.rs"))
        && ctx.raw.contains("verify_zero_unindexed_foreign_keys")
        && !ctx.raw.contains("verify_zero_redundant_btree_indexes")
    {
        emit(
            ctx,
            findings,
            "SEP-R189-FC-005",
            Severity::High,
            "schema_evolution.rs must invoke verify_zero_redundant_btree_indexes to reject prefix-shadowed B-tree indexes",
        );
        return;
    }
    if ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
        || super::should_ignore_fc_path(&ctx.norm, false)
    {
        return;
    }
    if check_sql_r189(ctx, findings) || check_mobile_r189(ctx, findings) {
        return;
    }
    if let Some(prod) = ctx.rust_prod.as_deref() {
        check_conc_db_r189(ctx, prod, findings);
        check_conc_service_r189(ctx, prod, findings);
        check_db_expiry_r189(ctx, prod, findings);
        check_mem_r189(ctx, prod, findings);
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_sql_r189(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) -> bool {
    if (ctx.norm.ends_with("migrations/unified_schema.sql")
        || ctx.norm.contains("r189_fc/unified_schema.sql"))
        && ctx.raw.contains("CREATE TABLE IF NOT EXISTS api_keys")
    {
        let missing_hot = !ctx.raw.contains("idx_api_keys_key_hash")
            || !ctx.raw.contains("idx_api_keys_lower_email")
            || !ctx.raw.contains("idx_user_profile_verified_credential_did")
            || !ctx.raw.contains("idx_outbox_published_at")
            || !ctx.raw.contains("idx_payments_external_id")
            || !ctx
                .raw
                .contains("idx_provider_settlement_accounts_account_provider")
            || !ctx.raw.contains("idx_generated_reports_status_created");
        let shadowed = [
            "idx_audit_events_created_at(",
            "idx_audit_events_event_type(",
            "idx_webhook_events_status(",
            "idx_credit_drawdown_tenant ",
            "idx_credit_drawdown_tenant(",
            "idx_p2p_messages_session_id(",
            "idx_tickets_status(",
            "idx_share_signals_share_id(",
            "idx_plaid_items_user_id(",
            "idx_revery_credit_alerts_user_id(",
            "idx_engagements_user_id(",
            "idx_data_approval_hashes_user_id(",
            "idx_ai_model_configs_user_id(",
        ]
        .iter()
        .any(|pat| ctx.raw.contains(pat));
        if missing_hot || shadowed {
            emit(
                ctx,
                findings,
                "DB-R189-FC-001",
                Severity::High,
                "unified_schema.sql must define all Round-189-FC hot-path indexes and drop all 12 prefix-shadowed single-column indexes",
            );
        }
        return true;
    }
    false
}

fn check_mobile_r189(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) -> bool {
    if (ctx.norm.ends_with("WebView/FreshCreditWebView.swift")
        || ctx.norm.contains("r189_fc/FreshCreditWebView.swift"))
        && ctx.raw.contains("WKScriptMessageHandler")
        && (!ctx.raw.contains("WeakScriptMessageHandler")
            || !ctx.raw.contains("dismantleUIView")
            || !ctx.raw.contains("__fcLastNativeHapticTap || 0) < 150"))
    {
        emit(
            ctx,
            findings,
            "MOB-R189-FC-004",
            Severity::High,
            "FreshCreditWebView.swift must break WKScriptMessageHandler retain cycles with WeakScriptMessageHandler + dismantleUIView and 150ms tap-haptic debounce",
        );
        return true;
    }
    if (ctx.norm.ends_with("webview/FreshCreditWebView.kt")
        || ctx.norm.contains("r189_fc/FreshCreditWebView.kt"))
        && ctx.raw.contains("FreshCreditNative")
        && (!ctx.raw.contains("__fcLastNativeHapticTap || 0) < 150")
            || (!ctx
                .raw
                .contains("try {\n                                var response = JSON.parse")
                && !ctx.raw.contains("try { var response = JSON.parse")))
    {
        emit(
            ctx,
            findings,
            "MOB-R189-FC-004",
            Severity::High,
            "FreshCreditWebView.kt must guard JSON.parse with try/catch and enforce 150ms tap-haptic debounce",
        );
        return true;
    }
    false
}

fn check_conc_db_r189(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("crates/shared-wiring/src/conn_cache.rs")
        || ctx.norm.contains("r189_fc/conn_cache.rs"))
        && prod.contains("maybe_checkpoint_wal_periodic")
        && prod.contains("std::ptr::from_ref(conn)")
    {
        emit(
            ctx,
            findings,
            "CONC-R189-FC-002",
            Severity::Critical,
            "maybe_checkpoint_wal_periodic must shard WAL_CHECKPOINT_SHARDS by db pointer identity, never caller &conn stack address",
        );
        return;
    }
    if (ctx.norm.ends_with("adapters/src/db/pool/impls.rs")
        || ctx.norm.contains("r189_fc/pool_impls.rs"))
        && prod.contains("impl Drop for PooledConnection")
        && (!prod.contains("try_lock()") || !prod.contains("is_autocommit()"))
    {
        emit(
            ctx,
            findings,
            "CONC-R189-FC-002",
            Severity::High,
            "PooledConnection::drop must try synchronous try_lock() checkin when !poisoned && is_autocommit()",
        );
        return;
    }
    if (ctx.norm.ends_with("apps/product/mcp/src/auth.rs")
        || ctx.norm.contains("r189_fc/mcp_auth.rs"))
        && prod.contains("mcp_auth_middleware")
        && prod.contains("hardened_conn().await")
    {
        if let Some(next_idx) = prod.find("next.run(") {
            let before = &prod[..next_idx];
            if before.contains("let Ok(conn) = db.hardened_conn()")
                && !before.contains("let shredded = {")
                && !before.contains("drop(conn)")
            {
                emit(
                    ctx,
                    findings,
                    "CONC-R189-FC-002",
                    Severity::High,
                    "mcp_auth_middleware must drop its pooled DB connection before awaiting next.run(request)",
                );
            }
        }
    }
}

fn check_conc_service_r189(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("engine/src/usecases/ucp/identity.rs")
        || ctx.norm.contains("r189_fc/ucp_identity.rs"))
        && prod.contains("in_flight_links")
        && !prod.contains("InFlightLinkGuard")
    {
        emit(
            ctx,
            findings,
            "CONC-R189-FC-002",
            Severity::High,
            "UcpIdentityService::complete_link_inner must guard in_flight_links with RAII Drop InFlightLinkGuard",
        );
        return;
    }
    if (ctx.norm.ends_with("engine/src/usecases/governance/mod.rs")
        || ctx.norm.contains("r189_fc/governance_mod.rs"))
        && prod.contains("BallotCoordinator")
        && !prod.contains("proposal_locks")
    {
        emit(
            ctx,
            findings,
            "CONC-R189-FC-002",
            Severity::High,
            "BallotCoordinator must shard proposal_locks per proposal instead of holding a global mutex across DB awaits",
        );
    }
}

fn check_db_expiry_r189(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("oidc/provider/impls/state.rs")
        || ctx.norm.contains("r189_fc/oidc_state.rs"))
        && prod.contains("DELETE FROM oidc_auth_states WHERE expires_at <")
    {
        emit(
            ctx,
            findings,
            "DB-R189-FC-001",
            Severity::High,
            "oidc_auth_states cleanup must compare datetime(expires_at) <= datetime(?1) to use idx_oidc_auth_states_dt_expires",
        );
        return;
    }
    if (ctx.norm.ends_with("db/correlation/insights.rs")
        || ctx.norm.contains("r189_fc/correlation_insights.rs"))
        && prod.contains("DELETE FROM correlation_insights")
        && prod.contains("AND expires_at <")
    {
        emit(
            ctx,
            findings,
            "DB-R189-FC-001",
            Severity::High,
            "correlation_insights cleanup must compare datetime(expires_at) <= datetime(?)",
        );
    }
}

fn check_mem_r189(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("adapters/src/wallet/impls/core.rs")
        || ctx.norm.contains("r189_fc/wallet_core.rs"))
        && prod.contains("self.sessions.insert(")
        && !prod.contains("MAX_WALLETCONNECT_SESSIONS")
    {
        emit(
            ctx,
            findings,
            "MEM-R189-FC-003",
            Severity::High,
            "WalletAdapter.sessions must enforce TTL retention and MAX_WALLETCONNECT_SESSIONS bound",
        );
        return;
    }
    if (ctx.norm.ends_with("adapters/src/auth/totp/impls/mfa.rs")
        || ctx.norm.contains("r189_fc/mfa_totp.rs"))
        && prod.contains("record_local_totp_step")
        && !prod.contains("MAX_CONSUMED_TOTP_STEPS")
    {
        emit(
            ctx,
            findings,
            "MEM-R189-FC-003",
            Severity::High,
            "MfaService::record_local_totp_step must evict stale windows and enforce MAX_CONSUMED_TOTP_STEPS",
        );
        return;
    }
    if (ctx
        .norm
        .ends_with("engine/src/usecases/data_plane/olap_budget.rs")
        || ctx.norm.contains("r189_fc/olap_budget.rs"))
        && prod.contains("record_budget_step_with_preflight")
        && !prod.contains("MAX_STANDALONE_DP_COHORTS")
    {
        emit(
            ctx,
            findings,
            "MEM-R189-FC-003",
            Severity::High,
            "PrivacyBudgetManager standalone caches must enforce fail-closed MAX_STANDALONE_DP_COHORTS/TENANTS caps",
        );
        return;
    }
    if (ctx
        .norm
        .ends_with("plaid/client/responses/impls/trait_impl.rs")
        || ctx.norm.ends_with("staging/financial/schema.rs")
        || ctx.norm.ends_with("staging/financial/ops/accounts.rs")
        || ctx.norm.ends_with("staging/financial/ops/approval.rs")
        || ctx.norm.ends_with("crates/fl/node/src/lib.rs")
        || ctx.norm.ends_with("crates/agent/service/src/agent/data.rs")
        || ctx
            .norm
            .ends_with("crates/agent/service/src/agent/orchestrator.rs")
        || ctx.norm.ends_with("routes/staging/finalize.rs")
        || ctx
            .norm
            .ends_with("routes/consumer/consumer_data/finalize.rs")
        || ctx.norm.ends_with("routes/provider/pages/team.rs")
        || ctx.norm.ends_with("routes/provider/actions/team.rs")
        || ctx.norm.contains("r189_fc/bounded_fanout.rs"))
        && (prod.contains("join_all(") || prod.contains("try_join_all("))
        && !prod.contains(".chunks(4)")
    {
        emit(
            ctx,
            findings,
            "MEM-R189-FC-003",
            Severity::High,
            "Plaid/staging/FL/agent/route async fan-outs must chunk join_all/try_join_all with .chunks(4)",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn test_r189_fc_rules_catch_pointer_domain_and_shadow_regression() {
        let fc = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        let run = |path: &str, raw: &str| {
            let ctx = super::RoundScanCtx::new(Path::new(path), path, raw, &fc).expect("ctx");
            let mut out = Vec::new();
            super::check_round189_fc_rules(&ctx, &mut out);
            out
        };
        assert!(run(
            "r189_fc/conn_cache.rs",
            "pub async fn maybe_checkpoint_wal_periodic(conn: &Conn) { let k = std::ptr::from_ref(conn); }\n",
        )
        .iter()
        .any(|f| f.rule_code == "CONC-R189-FC-002"));
        assert!(run(
            "r189_fc/schema_evolution.rs",
            "async fn scan() { verify_zero_unindexed_foreign_keys(&conn, &t, &mut d).await; }\n",
        )
        .iter()
        .any(|f| f.rule_code == "SEP-R189-FC-005"));
    }
}
