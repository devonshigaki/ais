use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round372_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    if (ctx.norm.ends_with("services/blockchain_anchor.rs")
        || ctx.norm.contains("r372_fc/blockchain_anchor.rs"))
        && prod.contains("fn anchor_report_payload_with_fallback")
        && prod.contains("state.blockchain_service.create_hash(")
    {
        findings.push(make_finding(
            "ASYNC-HASH-NO-REQUEST-BLOCK-R372-FC-001",
            Severity::High,
            "anchor_report_payload_with_fallback must emit 0xPENDING-<sha256> and enqueue outbox instead of blocking HTTP requests on create_hash",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("routes/playground/pilot_lab.rs")
        || ctx.norm.contains("r372_fc/pilot_lab.rs"))
        && prod.contains("pub async fn pilot_lab_page")
        && !prod.contains("can_access_pilot(")
    {
        findings.push(make_finding(
            "PILOT-DIFTD-GATE-R372-FC-001",
            Severity::High,
            "pilot_lab_page must enforce #DIFTD approval via can_access_pilot",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("apps/product/mcp/src/tools/catalog.rs")
        || ctx.norm.contains("r372_fc/mcp_catalog.rs"))
        && prod.contains("vault_query_raw_shared_db")
    {
        findings.push(make_finding(
            "MCP-NO-RAW-SQL-SHARED-DB-R372-FC-001",
            Severity::Critical,
            "MCP must never execute free-form SQL against multi-tenant shared_db",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("db/pilot_calibration.rs")
        || ctx.norm.contains("r372_fc/pilot_calibration.rs"))
        && prod.contains("FROM sqlite_master")
    {
        findings.push(make_finding(
            "NO-SQLITE-MASTER-IN-TX-R372-FC-001",
            Severity::Medium,
            "pilot_calibration must not probe sqlite_master inside a write transaction",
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
            check_round372_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r372_fc_rules() {
        assert!(run(
            "relocated/r372_fc/blockchain_anchor.rs",
            "pub async fn anchor_report_payload_with_fallback() { state.blockchain_service.create_hash(r).await; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "ASYNC-HASH-NO-REQUEST-BLOCK-R372-FC-001"));
        assert!(run(
            "relocated/r372_fc/pilot_lab.rs",
            "pub async fn pilot_lab_page() {}\n"
        )
        .iter()
        .any(|f| f.rule_code == "PILOT-DIFTD-GATE-R372-FC-001"));
    }
}
