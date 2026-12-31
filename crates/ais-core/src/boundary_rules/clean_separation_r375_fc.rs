use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

fn check_r375_web_and_ios(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let is_fin = ctx.norm.ends_with("static/js/staging-actions.js")
        || ctx.norm.ends_with("finalization/render.rs")
        || ctx.norm.contains("r375_fc/finalize_sleep");
    if is_fin && ctx.raw.contains("processingDisplayMs = 3500") {
        findings.push(make_finding(
            "NO-SYNC-CHAIN-HASH-OR-FAKE-SLEEP-R375-FC-001",
            Severity::High,
            "Finalize flows must not impose artificial 3500ms sleeps",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    let is_fk = ctx
        .norm
        .ends_with("Capabilities/Finance/FinanceKitService.swift")
        || ctx.norm.contains("r375_fc/FinanceKitService.swift");
    if is_fk && ctx.raw.contains("transactionHistory(") && ctx.raw.contains("isMonitoring: true") {
        findings.push(make_finding(
            "IOS-HUB-VAULT-PERSIST-AND-FINANCEKIT-FINITE-R375-FC-005",
            Severity::High,
            "FinanceStore.transactionHistory must pass isMonitoring: false",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    let is_vault = ctx
        .norm
        .ends_with("Capabilities/Storage/LibSqlVaultActor.swift")
        || ctx.norm.contains("r375_fc/LibSqlVaultActor.swift");
    if is_vault
        && ctx.raw.contains("func insertMediaAnalysisRow")
        && !ctx.raw.contains("PiiRedactionPrePass.shared.scrub")
    {
        findings.push(make_finding(
            "PII-PREPASS-AND-COMMERCIAL-QUARANTINE-R375-FC-006",
            Severity::Critical,
            "insertMediaAnalysisRow must scrub transcripts via PiiRedactionPrePass",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_r375_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("services/outbox_relay.rs")
        || ctx.norm.contains("r375_fc/outbox_relay.rs"))
        && prod.contains("fn deliver_report_anchor")
        && !prod.contains("already promoted or removed")
    {
        findings.push(make_finding(
            "NO-SYNC-CHAIN-HASH-OR-FAKE-SLEEP-R375-FC-001",
            Severity::Critical,
            "deliver_report_anchor must execute a Phase-1 pre-RPC idempotency check",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    let is_summary = ctx.norm.ends_with("consumer/pages/vault.rs")
        || ctx.norm.ends_with("consumer/pages/onboarding.rs")
        || ctx.norm.ends_with("consumer/pages/rewards.rs")
        || ctx.norm.ends_with("consumer/apply.rs")
        || ctx.norm.ends_with("consumer/activity.rs")
        || ctx.norm.ends_with("provider/vault.rs")
        || ctx.norm.ends_with("provider/reports/mod.rs")
        || ctx.norm.ends_with("agent/chat/blockchain.rs")
        || ctx.norm.ends_with("agent/chat/connect.rs")
        || ctx.norm.contains("r375_fc/summary_route.rs");
    if is_summary && prod.contains(".get_user_reports(") {
        findings.push(make_finding(
            "NO-FULL-REPORT-BLOB-LOAD-ON-SUMMARY-ROUTES-R375-FC-002",
            Severity::High,
            "Summary/list/count routes must use narrow cards or count_user_reports",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("mcp/src/tools/dataplane.rs")
        || ctx.norm.contains("r375_fc/dataplane.rs"))
        && prod.contains("fn dp_budget_serialization_lock()")
    {
        findings.push(make_finding(
            "MCP-PERSONAL-VAULT-CONSENT-AND-STRIPED-LOCK-R375-FC-004",
            Severity::High,
            "MCP data plane must use 64-way subject-striped locks",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx
        .norm
        .ends_with("scheduler/src/jobs/consent_expiration.rs")
        || ctx.norm.contains("r375_fc/consent_expiration.rs"))
        && (!prod.contains("scopes_json") || !prod.contains("purpose"))
    {
        findings.push(make_finding(
            "SQLITE-NO-CASCADE-WIPE-INSERT-OR-REPLACE-R375-FC-003",
            Severity::High,
            "ensure_consents_schema_once must preserve scopes_json and purpose",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

pub(super) fn check_round375_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
        || ctx.norm.ends_with("_tests.rs")
        || super::should_ignore_fc_path(&ctx.norm, false)
    {
        return;
    }
    check_r375_web_and_ios(ctx, findings);
    if let Some(prod) = ctx.rust_prod.as_deref() {
        check_r375_rust(ctx, prod, findings);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn test_r375_fc_rules() {
        let fc = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        let run = |rel: &str, src: &str| {
            let ctx = RoundScanCtx::new(Path::new(rel), rel, src, &fc).unwrap();
            let mut out = Vec::new();
            check_round375_fc_rules(&ctx, &mut out);
            out
        };
        assert!(!run(
            "r375_fc/finalize_sleep.js",
            "const processingDisplayMs = 3500;"
        )
        .is_empty());
        assert!(run("r375_fc/finalize_sleep.js", "triggerSync();").is_empty());
        assert!(!run(
            "r375_fc/FinanceKitService.swift",
            "transactionHistory(isMonitoring: true)"
        )
        .is_empty());
        assert!(!run(
            "r375_fc/summary_route.rs",
            "let _ = s.get_user_reports(1,0,5);"
        )
        .is_empty());
        assert!(!run(
            "r375_fc/dataplane.rs",
            "fn dp_budget_serialization_lock() {}"
        )
        .is_empty());
        assert!(!run(
            "r375_fc/consent_expiration.rs",
            "CREATE TABLE consents (id TEXT);"
        )
        .is_empty());
    }
}
