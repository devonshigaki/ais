use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round373_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
        || ctx.norm.ends_with("_tests.rs")
        || super::should_ignore_fc_path(&ctx.norm, false)
    {
        return;
    }
    if (ctx.norm.ends_with("Bridge/BridgeHandler.swift")
        || ctx.norm.contains("r373_fc/BridgeHandler.swift"))
        && (ctx.raw.contains("FinanceKitService().")
            || ctx.raw.contains("IdentityManager().")
            || ctx.raw.contains("JournalManager()"))
    {
        findings.push(make_finding(
            "IOS-SINGLETON-ADAPTER-CONVERGENCE-R373-FC-001",
            Severity::High,
            "BridgeHandler must reuse AppState capability singletons instead of re-instantiating per request",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx
        .norm
        .ends_with("Capabilities/Storage/LibSqlVaultActor.swift")
        || ctx.norm.contains("r373_fc/LibSqlVaultActor.swift"))
        && (ctx.raw.contains("syncInterval: 1")
            || !ctx.raw.contains("completeUntilFirstUserAuthentication"))
    {
        findings.push(make_finding(
            "IOS-LIBSQL-BG-LOCK-AND-NO-MAIN-SYNC-R373-FC-001",
            Severity::High,
            "LibSqlVaultActor must use syncInterval: 0 and completeUntilFirstUserAuthentication",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx
        .norm
        .ends_with("Capabilities/Health/HealthManager.swift")
        || ctx.norm.contains("r373_fc/HealthManager.swift"))
        && ctx.raw.contains("func fetchQuantitySamples")
        && (!ctx.raw.contains("\"uuid\": quantitySample.uuid.uuidString")
            || !ctx.raw.contains("\"tzOffsetMin\""))
    {
        findings.push(make_finding(
            "HEALTHKIT-UUID-TOMBSTONE-AND-BUNDLE-ID-R373-FC-001",
            Severity::High,
            "HealthManager must stamp uuid, sourceBundleId, and tzOffsetMin for tombstoning",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("Capabilities/Music/MusicManager.swift")
        || ctx.norm.contains("r373_fc/MusicManager.swift"))
        && ctx.raw.contains("musickit_cloud")
        && !ctx.raw.contains("order_only")
    {
        findings.push(make_finding(
            "MUSICKIT-NO-FAKE-TIMESTAMP-R373-FC-001",
            Severity::Medium,
            "MusicManager must tag musickit_cloud items as order_only instead of fabricating Date()",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if (ctx.norm.ends_with("services/native_health/database.rs")
        || ctx.norm.contains("r373_fc/native_health_database.rs"))
        && prod.contains("pub(crate) async fn batch_insert_records")
        && !prod.contains("TransactionBehavior::Immediate")
    {
        findings.push(make_finding(
            "HEALTHKIT-BATCH-IMMEDIATE-TX-R373-FC-001",
            Severity::Medium,
            "batch_insert_records must wrap chunks in TransactionBehavior::Immediate",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("core/ingest_envelope.rs")
        || ctx.norm.contains("r373_fc/ingest_envelope.rs"))
        && (!prod.contains("pii_scrubbed = 1")
            || !prod.contains("credit_decisioning_prohibited = 1"))
    {
        findings.push(make_finding(
            "PII-SCRUB-AND-FCRA-FIREWALL-R373-FC-001",
            Severity::Critical,
            "media_analysis_index must enforce pii_scrubbed = 1 and credit_decisioning_prohibited = 1",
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
            check_round373_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r373_fc_rules() {
        assert!(run(
            "relocated/r373_fc/BridgeHandler.swift",
            "return await FinanceKitService().getStatus()\n"
        )
        .iter()
        .any(|f| f.rule_code == "IOS-SINGLETON-ADAPTER-CONVERGENCE-R373-FC-001"));
        assert!(run(
            "relocated/r373_fc/native_health_database.rs",
            "pub(crate) async fn batch_insert_records() { conn.execute(\"INSERT\", ()).await; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "HEALTHKIT-BATCH-IMMEDIATE-TX-R373-FC-001"));
        assert!(run(
            "relocated/r373_fc/ingest_envelope.rs",
            "pub fn init() { \"CREATE TABLE media_analysis_index (id TEXT)\"; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "PII-SCRUB-AND-FCRA-FIREWALL-R373-FC-001"));
    }
}
