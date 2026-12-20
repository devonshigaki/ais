//! Round-182-FC boundary rules:
//!   1. GLOBAL-LINEAL-BACKUP-LISTENER-AND-ZK-LABEL-REDACT-R182-FC-001
//!   2. GET-STARTED-FOUR-STEP-SOVEREIGN-FLOW-NO-PURGED-STAGED-GATE-R182-FC-002
//!   3. AGENT-ACTIONS-FAB-WIRING-AND-CONNECT-CARD-SOURCE-VAR-R182-FC-003
//!   4. ANDROID-COMING-SOON-AND-OCR-DIGITAL-FILE-CONNECTORS-R182-FC-004
//!   5. BOUNDED-BACKUP-WORKER-WINDOW-AND-AGENT-CONFIRMATION-INDEX-R182-FC-005

use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round182_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit) {
        return;
    }
    if ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
        || super::should_ignore_fc_path(&ctx.norm, false)
    {
        return;
    }

    if check_templates_and_js_r182(ctx, findings) {
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    check_rust_r182(ctx, prod, findings);
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_templates_and_js_r182(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) -> bool {
    if (ctx.norm.ends_with("templates/shared/app_base.html")
        || ctx.norm.contains("r182_fc/app_base.html"))
        && ctx.raw.contains("agent-widget.js")
        && (!ctx.raw.contains("vault-backup.js") || !ctx.raw.contains("agent-actions.js"))
    {
        emit(
            ctx,
            findings,
            "GLOBAL-LINEAL-BACKUP-LISTENER-AND-ZK-LABEL-REDACT-R182-FC-001",
            Severity::High,
            "app_base.html must globally load vault-backup.js and agent-actions.js on every v2 page",
        );
        return true;
    }
    if (ctx.norm.ends_with("static/js/agent-widget.js")
        || ctx.norm.contains("r182_fc/agent_widget.js"))
        && ctx.raw.contains("native_app_required")
        && ctx.raw.contains("catalogEntryFor(id)")
    {
        emit(
            ctx,
            findings,
            "AGENT-ACTIONS-FAB-WIRING-AND-CONNECT-CARD-SOURCE-VAR-R182-FC-003",
            Severity::High,
            "agent-widget.js runConnectAppCard must call catalogEntryFor(source), never undeclared id",
        );
        return true;
    }
    if (ctx.norm.ends_with("static/js/agent-actions.js")
        || ctx.norm.contains("r182_fc/agent_actions.js"))
        && ctx.raw.contains("startAgentAction")
        && !ctx.raw.contains("fc-agent-fab")
    {
        emit(
            ctx,
            findings,
            "AGENT-ACTIONS-FAB-WIRING-AND-CONNECT-CARD-SOURCE-VAR-R182-FC-003",
            Severity::High,
            "agent-actions.js must target #fc-agent-fab when opening the assistant panel",
        );
        return true;
    }
    if (ctx.norm.ends_with("static/js/vault-backup.js")
        || ctx.norm.contains("r182_fc/vault_backup.js"))
        && ctx.raw.contains("collectLocalVaultTables")
        && !ctx.raw.contains("BACKUP_READ_WINDOW")
    {
        emit(
            ctx,
            findings,
            "BOUNDED-BACKUP-WORKER-WINDOW-AND-AGENT-CONFIRMATION-INDEX-R182-FC-005",
            Severity::High,
            "vault-backup.js must bound OPFS table reads via BACKUP_READ_WINDOW instead of 145-way Promise.all",
        );
        return true;
    }
    false
}

fn check_rust_r182(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("routes/staging/finalize.rs")
        || ctx.norm.contains("r182_fc/finalize.rs"))
        && prod.contains("fn record_approved_metadata")
        && !prod.contains("DID-ZK sealed")
    {
        emit(
            ctx,
            findings,
            "GLOBAL-LINEAL-BACKUP-LISTENER-AND-ZK-LABEL-REDACT-R182-FC-001",
            Severity::Critical,
            "finalize::record_approved_metadata must redact approved_data.label under DID-ZK custody",
        );
        return;
    }
    if (ctx.norm.ends_with("routes/consumer/pages/onboarding.rs")
        || ctx.norm.contains("r182_fc/consumer_onboarding.rs"))
        && prod.contains("GET_STARTED_STEP_SPECS")
        && (!prod.contains("identity_did") || !prod.contains("load_approved_data"))
    {
        emit(
            ctx,
            findings,
            "GET-STARTED-FOUR-STEP-SOVEREIGN-FLOW-NO-PURGED-STAGED-GATE-R182-FC-002",
            Severity::High,
            "Get Started must align with 4 sovereign steps and key Step 2 on durable load_approved_data instead of purged staged_items",
        );
        return;
    }
    if (ctx.norm.ends_with("connect/catalog_data/mobile.rs")
        || ctx.norm.contains("r182_fc/catalog_mobile.rs"))
        && prod.contains("google_health_connect")
        && !prod.contains("Android companion coming soon")
    {
        emit(
            ctx,
            findings,
            "ANDROID-COMING-SOON-AND-OCR-DIGITAL-FILE-CONNECTORS-R182-FC-004",
            Severity::High,
            "catalog_data/mobile.rs must mark google_health_connect and google_wallet descriptions as Android companion coming soon",
        );
        return;
    }
    if (ctx.norm.ends_with("connect/catalog_data/financial.rs")
        || ctx.norm.contains("r182_fc/catalog_financial.rs"))
        && prod.contains("FINANCIAL_APPS")
        && (!prod.contains("\"document_ocr\"") || !prod.contains("\"digital_account_files\""))
    {
        emit(
            ctx,
            findings,
            "ANDROID-COMING-SOON-AND-OCR-DIGITAL-FILE-CONNECTORS-R182-FC-004",
            Severity::High,
            "catalog_data/financial.rs must expose document_ocr and digital_account_files tiles",
        );
        return;
    }
    if (ctx
        .norm
        .ends_with("orchestrator/src/confirmation/manager.rs")
        || ctx.norm.contains("r182_fc/confirmation_manager.rs"))
        && prod.contains("agent_confirmations")
        && !prod.contains("idx_agent_confirmations_expires")
    {
        emit(
            ctx,
            findings,
            "BOUNDED-BACKUP-WORKER-WINDOW-AND-AGENT-CONFIRMATION-INDEX-R182-FC-005",
            Severity::High,
            "ConfirmationManager must index agent_confirmations(expires_at) and prune expired tokens",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::check_round182_fc_rules;
    use crate::pallets::PalletKind;
    use std::collections::BTreeSet;
    use std::path::Path;

    fn run_probe(rel: &str, code: &str) -> Vec<crate::findings::Finding> {
        let fc = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        let mut findings = Vec::new();
        if let Some(ctx) = super::super::RoundScanCtx::new(Path::new(rel), rel, code, &fc) {
            check_round182_fc_rules(&ctx, &mut findings);
        }
        findings
    }

    #[test]
    fn test_r182_fc_rules_positive_and_negative() {
        assert!(run_probe(
            "r182_fc/finalize.rs",
            "async fn record_approved_metadata() { let label = source.label(approved_item); }\n",
        )
        .iter()
        .any(|f| f.rule_code == "GLOBAL-LINEAL-BACKUP-LISTENER-AND-ZK-LABEL-REDACT-R182-FC-001"));

        assert!(run_probe(
            "r182_fc/consumer_onboarding.rs",
            "const GET_STARTED_STEP_SPECS: [&str; 6] = [\"profile\", \"a\", \"b\", \"c\", \"d\", \"e\"];\n",
        )
        .iter()
        .any(|f| f.rule_code == "GET-STARTED-FOUR-STEP-SOVEREIGN-FLOW-NO-PURGED-STAGED-GATE-R182-FC-002"));

        assert!(
            run_probe(
                "r182_fc/agent_widget.js",
                "if (action.action === 'native_app_required') { const e = catalogEntryFor(id); }\n",
            )
            .iter()
            .any(|f| f.rule_code
                == "AGENT-ACTIONS-FAB-WIRING-AND-CONNECT-CARD-SOURCE-VAR-R182-FC-003")
        );

        assert!(run_probe(
            "r182_fc/catalog_mobile.rs",
            "struct A { id: &'static str, description: &'static str } const X: A = A { id: \"google_health_connect\", description: \"Live today\" };\n",
        )
        .iter()
        .any(|f| f.rule_code == "ANDROID-COMING-SOON-AND-OCR-DIGITAL-FILE-CONNECTORS-R182-FC-004"));

        assert!(run_probe(
            "r182_fc/confirmation_manager.rs",
            "const SQL: &str = \"CREATE TABLE IF NOT EXISTS agent_confirmations (token TEXT)\";\n",
        )
        .iter()
        .any(|f| f.rule_code
            == "BOUNDED-BACKUP-WORKER-WINDOW-AND-AGENT-CONFIRMATION-INDEX-R182-FC-005"));

        assert!(run_probe(
            "r182_fc/agent_widget.js",
            "if (action.action === 'native_app_required') { const e = catalogEntryFor(source); }\n",
        )
        .is_empty());
    }
}
