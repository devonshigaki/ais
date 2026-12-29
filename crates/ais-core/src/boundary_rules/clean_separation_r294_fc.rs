use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round294_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    if (ctx.norm.ends_with("api/src/services/embed.rs") || ctx.norm.contains("r294_fc/embed.rs"))
        && prod.contains("UPDATE device_attestation_keys SET sign_count")
        && !prod.contains("sign_count < ?1")
    {
        findings.push(make_finding(
            "ATTEST-SIGNCOUNT-MONOTONIC-AND-SATELLITE-PANIC-R294-FC-001",
            Severity::Critical,
            "update_device_attestation_sign_count must enforce monotonic WHERE key_id = ?2 AND sign_count < ?1",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("db/compliance/paginated.rs")
        || ctx.norm.contains("r294_fc/compliance_paginated.rs"))
        && prod.contains("SELECT COUNT(*) FROM compliance_scans")
    {
        findings.push(make_finding(
            "ATTEST-SIGNCOUNT-MONOTONIC-AND-SATELLITE-PANIC-R294-FC-001",
            Severity::High,
            "LibSqlComplianceRepo::list_paginated must fail closed without triggered_by scope",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("apps/service/vote/src/lib.rs")
        || ctx.norm.ends_with("apps/product/scheduler/src/main.rs")
        || ctx.norm.ends_with("apps/product/blockchain/src/rpc/mod.rs")
        || ctx.norm.contains("r294_fc/satellite_router.rs"))
        && !prod.contains("CatchPanicLayer")
    {
        findings.push(make_finding(
            "ATTEST-SIGNCOUNT-MONOTONIC-AND-SATELLITE-PANIC-R294-FC-001",
            Severity::High,
            "HTTP server router must attach CatchPanicLayer to prevent unhandled panics and RwLock poisoning",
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
            check_round294_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r294_fc_rules() {
        assert!(run(
            "relocated/r294_fc/embed.rs",
            "async fn u() { conn.execute(\"UPDATE device_attestation_keys SET sign_count = ?1 WHERE key_id = ?2\", ()).await; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "ATTEST-SIGNCOUNT-MONOTONIC-AND-SATELLITE-PANIC-R294-FC-001"));
    }
}
