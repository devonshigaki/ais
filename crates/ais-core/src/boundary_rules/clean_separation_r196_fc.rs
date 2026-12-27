use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round196_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit) {
        return;
    }
    if ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
    {
        return;
    }
    if check_js_swift_html_r196(ctx, findings) {
        return;
    }
    if super::should_ignore_fc_path(&ctx.norm, false) {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    check_rust_r196(ctx, prod, findings);
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_js_swift_html_r196(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) -> bool {
    if (ctx.norm.ends_with("static/js/report-share-create.js")
        || ctx.norm.contains("r196_fc/report-share-create.js"))
        && ctx.raw.contains("function b64encode")
        && !ctx.raw.contains("0x8000")
    {
        emit(
            ctx,
            findings,
            "WEB-R196-FC-004",
            Severity::High,
            "report-share-create.js b64encode must use 0x8000 chunked encoding instead of O(N^2) char concatenation",
        );
        return true;
    }
    if (ctx
        .norm
        .ends_with("Capabilities/Finance/FinanceKitService.swift")
        || ctx.norm.contains("r196_fc/FinanceKitService.swift"))
        && ctx.raw.contains("dailyVals.count >= 2")
        && !ctx.raw.contains("dailyVals.count - 1")
    {
        emit(
            ctx,
            findings,
            "WEB-R196-FC-004",
            Severity::Medium,
            "FinanceKitService.swift must use Bessel (dailyVals.count - 1) denominator for sample variance",
        );
        return true;
    }
    if (ctx.norm.ends_with("templates/consumer/apply/index.html")
        || ctx.norm.contains("r196_fc/apply.html"))
        && (ctx.raw.contains("john.doe@example.com") || ctx.raw.contains("name=\"ssn\""))
    {
        emit(
            ctx,
            findings,
            "WEB-R196-FC-004",
            Severity::High,
            "consumer/apply/index.html must not hardcode sample PII or collect raw SSN inputs",
        );
        return true;
    }
    false
}

fn check_rust_r196(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("reports/generate/user_report.rs")
        || ctx.norm.contains("r196_fc/user_report.rs"))
        && prod.contains("fn sanitize_zk_financial_summary")
        && prod.contains("opt_num")
    {
        emit(
            ctx,
            findings,
            "DID-ZK-R196-FC-001",
            Severity::Critical,
            "sanitize_zk_financial_summary must redact exact dollar figures and categories on shared_db",
        );
        return;
    }
    if (ctx
        .norm
        .ends_with("services/report_persistence/snapshot.rs")
        || ctx.norm.contains("r196_fc/snapshot.rs"))
        && prod.contains("fn persist_gtt_snapshot")
        && (!prod.contains("is_user_did_zk_custody") || !prod.contains("connect_hardened_arc"))
    {
        emit(
            ctx,
            findings,
            "DID-ZK-R196-FC-001",
            Severity::Critical,
            "persist_gtt_snapshot must skip plaintext writes under DID-ZK custody and use pooled connect_hardened_arc",
        );
        return;
    }
    if ctx.norm.ends_with("services/user_database.rs")
        && prod.contains("fn query_vault_healthkit_data")
        && !prod.contains("is_user_did_zk_custody")
    {
        emit(
            ctx,
            findings,
            "DID-ZK-R196-FC-001",
            Severity::High,
            "query_vault_healthkit_data must skip DID-ZK vaults and use pooled connect_hardened_arc",
        );
        return;
    }
    if (ctx.norm.ends_with("routes/webhooks/plaid.rs")
        || ctx.norm.contains("r196_fc/webhooks_plaid.rs"))
        && prod.contains("fn purge_revoked_plaid_account_vault_and_staging")
        && (!prod.contains("zk_vault_records") || !prod.contains("connect_hardened_arc"))
    {
        emit(
            ctx,
            findings,
            "ANCHOR-R196-FC-002",
            Severity::High,
            "purge_revoked_plaid_account_vault_and_staging must tombstone zk_vault_records via pooled connect_hardened_arc",
        );
        return;
    }
    if (ctx.norm.ends_with("services/blockchain_anchor.rs")
        || ctx.norm.contains("r196_fc/blockchain_anchor.rs"))
        && prod.contains("fn try_begin_or_mark_snapshot")
        && (!prod.contains("MAX_COALESCED_SNAPSHOT_USERS")
            || !prod.contains("ensure_vault_integrity_schema_cached"))
    {
        emit(
            ctx,
            findings,
            "ANCHOR-R196-FC-002",
            Severity::High,
            "blockchain_anchor.rs must enforce MAX_COALESCED_SNAPSHOT_USERS and memoize integrity DDL outside BEGIN IMMEDIATE",
        );
        return;
    }
    if (ctx.norm.ends_with("routes/agent/chat/core.rs")
        || ctx.norm.contains("r196_fc/agent_chat_core.rs"))
        && prod.contains("fn maybe_setup_navigation_fallback")
        && (!prod.contains("pending_call") || !prod.contains("tool_result"))
    {
        emit(
            ctx,
            findings,
            "AGENT-R196-FC-003",
            Severity::High,
            "maybe_setup_navigation_fallback must consume pending_call/tool_result to advance multi-turn AI setup",
        );
        return;
    }
    if (ctx.norm.ends_with("crates/adapters/ai/src/local.rs")
        || ctx.norm.contains("r196_fc/ai_local.rs"))
        && prod.contains("struct LocalAiService")
        && !prod.contains("last_offline_epoch")
    {
        emit(
            ctx,
            findings,
            "AGENT-R196-FC-003",
            Severity::Medium,
            "LocalAiService::is_online must enforce negative-probe cooldown via last_offline_epoch",
        );
        return;
    }
    if (ctx.norm.ends_with("actions/misc/marketplace.rs")
        || ctx.norm.contains("r196_fc/marketplace.rs"))
        && prod.contains("struct ApplySubmitForm")
        && (prod.contains("pub ssn:") || !prod.contains("provider_offers_repo"))
    {
        emit(
            ctx,
            findings,
            "WEB-R196-FC-004",
            Severity::High,
            "marketplace.rs ApplySubmitForm must never collect raw ssn and must hydrate offer APR/term from provider_offers_repo",
        );
        return;
    }
    if (ctx.norm.ends_with("consumer/pages/onboarding.rs")
        || ctx.norm.contains("r196_fc/onboarding.rs"))
        && prod.contains("fn get_started_page")
        && !prod.contains("core_sovereign_ready")
    {
        emit(
            ctx,
            findings,
            "WEB-R196-FC-004",
            Severity::Medium,
            "get_started_page must gate core completion on Steps 1-3 (core_sovereign_ready) without blocking on report generation",
        );
    }
}
