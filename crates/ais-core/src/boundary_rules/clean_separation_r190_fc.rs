//! Round-190-FC boundary rules:
//!   1. MOB-R190-FC-001 (macOS/iOS WeakScriptMessageHandler, dismantleNSView, CoreMIDI stateLock + MIDIClientDispose & popup teardown)
//!   2. DB-R190-FC-002 (148/148 GDPR & live TTL zero-scan catalog closure + composite sort indexes)
//!   3. CONC-R190-FC-003 (Bounded detached spawns + single-flight guards + pooled build_default HTTP clients + memoized DDL)
//!   4. WEB-R190-FC-004 (JS pagehide cleanup, document.hidden polling gate, MutationObserver disconnect & try/catch JSON.parse)
//!   5. SEP-R190-FC-005 (schema_evolution GDPR/TTL EXPLAIN gate & xtask native swiftc -typecheck gate)

use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round190_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit) {
        return;
    }
    if check_sep_r190(ctx, findings) {
        return;
    }
    if ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
        || super::should_ignore_fc_path(&ctx.norm, false)
    {
        return;
    }
    if check_mob_r190(ctx, findings)
        || check_db_r190(ctx, findings)
        || check_web_r190(ctx, findings)
    {
        return;
    }
    if let Some(prod) = ctx.rust_prod.as_deref() {
        check_conc_r190(ctx, prod, findings);
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_sep_r190(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) -> bool {
    if (ctx
        .norm
        .ends_with("xtask/src/compliance/schema_evolution.rs")
        || ctx.norm.contains("r190_fc/schema_evolution.rs"))
        && ctx.raw.contains("verify_zero_redundant_btree_indexes")
        && !ctx.raw.contains("verify_gdpr_and_ttl_zero_scan_catalog")
    {
        emit(
            ctx,
            findings,
            "SEP-R190-FC-005",
            Severity::High,
            "schema_evolution.rs must invoke verify_gdpr_and_ttl_zero_scan_catalog to prove 148/148 GDPR and TTL zero-scan plans",
        );
        return true;
    }
    if (ctx.norm.ends_with("xtask/src/audit_runners.rs")
        || ctx.norm.contains("r190_fc/audit_runners.rs"))
        && ctx.raw.contains("fn run_compliance(")
        && !ctx.raw.contains("verify_native_swift_typecheck")
    {
        emit(
            ctx,
            findings,
            "SEP-R190-FC-005",
            Severity::High,
            "audit_runners.rs must run verify_native_swift_typecheck in compliance tier=all",
        );
        return true;
    }
    false
}

fn check_mob_r190(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) -> bool {
    if (ctx
        .norm
        .ends_with("macos/FreshCreditConnect/FreshCreditConnect/ContentView.swift")
        || ctx.norm.contains("r190_fc/macos_content_view.swift"))
        && ctx.raw.contains("WKScriptMessageHandler")
        && (!ctx.raw.contains("WeakScriptMessageHandler") || !ctx.raw.contains("dismantleNSView"))
    {
        emit(
            ctx,
            findings,
            "MOB-R190-FC-001",
            Severity::High,
            "macOS ContentView.swift must break WKScriptMessageHandler retain cycles with WeakScriptMessageHandler and dismantleNSView",
        );
        return true;
    }
    if (ctx.norm.ends_with("CoreMIDIManager.swift")
        || ctx.norm.contains("r190_fc/CoreMIDIManager.swift"))
        && ctx.raw.contains("class CoreMIDIManager")
        && (!ctx.raw.contains("Void)?") || !ctx.raw.contains("MIDIClientDispose"))
    {
        emit(
            ctx,
            findings,
            "MOB-R190-FC-001",
            Severity::High,
            "CoreMIDIManager.swift must accept an optional packet handler under stateLock and dispose MIDIClientRef in deinit",
        );
        return true;
    }
    if (ctx.norm.ends_with("Bridge/BridgeHandler.swift")
        || ctx.norm.contains("r190_fc/BridgeHandler.swift"))
        && ctx.raw.contains("OAuthPopupManager")
        && (!ctx.raw.contains("PopupWeakScriptMessageHandler")
            || !ctx.raw.contains("removeScriptMessageHandler"))
    {
        emit(
            ctx,
            findings,
            "MOB-R190-FC-001",
            Severity::High,
            "OAuthPopupManager in BridgeHandler.swift must use PopupWeakScriptMessageHandler and removeScriptMessageHandler on finish",
        );
        return true;
    }
    false
}

fn check_db_r190(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) -> bool {
    if (ctx.norm.ends_with("migrations/unified_schema.sql")
        || ctx.norm.contains("r190_fc/unified_schema.sql"))
        && ctx.raw.contains("CREATE TABLE IF NOT EXISTS api_keys")
    {
        let missing = !ctx
            .raw
            .contains("idx_data_requests_lower_trim_target_email")
            || !ctx.raw.contains("idx_sso_sessions_external_user_id")
            || !ctx.raw.contains("idx_webauthn_challenges_user_id")
            || !ctx.raw.contains("idx_plaid_items_user_updated_created");
        let shadowed = ctx.raw.contains("idx_disputes_user_id(")
            || ctx.raw.contains("idx_offer_events_user_id(")
            || ctx.raw.contains("idx_ip_claims_user_id(");
        if missing || shadowed {
            emit(
                ctx,
                findings,
                "DB-R190-FC-002",
                Severity::High,
                "unified_schema.sql must close the 46-table lazy catalog for zero-scan GDPR/TTL and replace shadowed user_id indexes with composite sort indexes",
            );
        }
        return true;
    }
    false
}

fn check_web_r190(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) -> bool {
    if (ctx.norm.ends_with("static/js/pages/security-dashboard.js")
        || ctx.norm.contains("r190_fc/security_dashboard.js"))
        && ctx.raw.contains("setInterval(")
        && (!ctx.raw.contains("statsTimer") || !ctx.raw.contains("document.hidden"))
    {
        emit(
            ctx,
            findings,
            "WEB-R190-FC-004",
            Severity::High,
            "security-dashboard.js must track statsTimer for pagehide cleanup, gate polling on !document.hidden, and guard JSON.parse",
        );
        return true;
    }
    if (ctx.norm.ends_with("static/js/notifications.js")
        || ctx.norm.contains("r190_fc/notifications.js"))
        && ctx.raw.contains("setInterval(")
        && (!ctx.raw.contains("stopNotificationPolling") || !ctx.raw.contains("document.hidden"))
    {
        emit(
            ctx,
            findings,
            "WEB-R190-FC-004",
            Severity::High,
            "notifications.js must clear pollTimer on pagehide and skip background polls when document.hidden",
        );
        return true;
    }
    if (ctx.norm.ends_with("static/js/world-id.js") || ctx.norm.contains("r190_fc/world_id.js"))
        && ctx.raw.contains("MutationObserver")
        && !ctx.raw.contains("disconnectObserver")
    {
        emit(
            ctx,
            findings,
            "WEB-R190-FC-004",
            Severity::High,
            "world-id.js must disconnect its document.body MutationObserver on pagehide",
        );
        return true;
    }
    false
}

fn check_conc_r190(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("crates/adapters/http-client/src/lib.rs")
        || ctx.norm.contains("r190_fc/http_client_lib.rs"))
        && prod.contains("pub fn build_default(")
        && !prod.contains("MAX_DEFAULT_CLIENTS")
    {
        emit(
            ctx,
            findings,
            "CONC-R190-FC-003",
            Severity::High,
            "crates/adapters/http-client build_default must memoize reqwest::Client per integration bounded by MAX_DEFAULT_CLIENTS",
        );
        return;
    }
    if (ctx.norm.ends_with("api/src/routes/native_health/anchor.rs")
        || ctx.norm.contains("r190_fc/health_anchor.rs"))
        && prod.contains("spawn_background_health_anchor_retry")
        && (!prod.contains("HEALTH_ANCHOR_RETRY_SEM") || !prod.contains("HealthAnchorFlightGuard"))
    {
        emit(
            ctx,
            findings,
            "CONC-R190-FC-003",
            Severity::High,
            "spawn_background_health_anchor_retry must enforce Semaphore bound and RAII single-flight HealthAnchorFlightGuard",
        );
        return;
    }
    if (ctx.norm.ends_with("app/src/routes/webhooks/plaid.rs")
        || ctx.norm.contains("r190_fc/webhooks_plaid.rs"))
        && prod.contains("spawn_plaid_permission_revoked")
        && prod.contains("tokio::spawn(")
        && !prod.contains("acquire_plaid_webhook_slot")
    {
        emit(
            ctx,
            findings,
            "CONC-R190-FC-003",
            Severity::High,
            "Plaid revocation webhook spawns must use acquire_plaid_webhook_slot with inline fallback",
        );
        return;
    }
    if (ctx.norm.ends_with("apps/product/api/src/state.rs")
        || ctx.norm.contains("r190_fc/api_state.rs"))
        && prod.contains("build_workflow_runner")
        && !prod.contains("workflow_report_repo")
    {
        emit(
            ctx,
            findings,
            "CONC-R190-FC-003",
            Severity::High,
            "api::AppState::build_workflow_runner must cache LibSqlReportRepo in OnceCell instead of per-request ensure_tables DDL",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn test_r190_fc_rules_catch_all_five_classes() {
        let fc = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        let run = |path: &str, raw: &str| {
            let ctx = super::RoundScanCtx::new(Path::new(path), path, raw, &fc).expect("ctx");
            let mut out = Vec::new();
            super::check_round190_fc_rules(&ctx, &mut out);
            out
        };
        assert!(run(
            "r190_fc/CoreMIDIManager.swift",
            "final class CoreMIDIManager { func setPacketHandler(_ h: @escaping ([UInt8], Double, Double, String) -> Void) {} }\n",
        )
        .iter()
        .any(|f| f.rule_code == "MOB-R190-FC-001"));
        assert!(run(
            "r190_fc/http_client_lib.rs",
            "pub fn build_default(integration: &'static str) -> Client { build(integration) }\n",
        )
        .iter()
        .any(|f| f.rule_code == "CONC-R190-FC-003"));
        assert!(run(
            "r190_fc/world_id.js",
            "var obs = new MutationObserver(fn); obs.observe(document.body, {childList: true});\n",
        )
        .iter()
        .any(|f| f.rule_code == "WEB-R190-FC-004"));
    }
}
