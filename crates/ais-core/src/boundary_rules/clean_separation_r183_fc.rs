//! Round-183-FC boundary rules:
//!   1. APPLE-HEALTH-DID-ZK-NO-PLAINTEXT-CLOUD-MIRROR-R183-FC-001
//!   2. DID-KEY-NO-PLAINTEXT-EXPORT-AND-RECOVERY-BRIDGE-R183-FC-002
//!   3. DURABLE-DIRTY-LINEAL-BACKUP-BATCH-RESTORE-AND-CAS-RETENTION-R183-FC-003
//!   4. FULL-CRUD-BLOCKCHAIN-ANCHOR-AND-ZK-TOMBSTONE-CASCADE-R183-FC-004
//!   5. ZK-REPORT-MULTI-SOURCE-AND-WORKFLOW-VECTOR-PARITY-R183-FC-005

use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round183_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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

    if check_js_r183(ctx, findings) {
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    check_rust_r183(ctx, prod, findings);
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_js_r183(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) -> bool {
    if (ctx.norm.ends_with("static/js/native-health-staging.js")
        || ctx.norm.contains("r183_fc/native_health_staging.js"))
        && ctx.raw.contains("approveItem")
        && (!ctx.raw.contains("X-CSRF-Token") || !ctx.raw.contains("persistApprovedToVault"))
    {
        emit(
            ctx,
            findings,
            "APPLE-HEALTH-DID-ZK-NO-PLAINTEXT-CLOUD-MIRROR-R183-FC-001",
            Severity::High,
            "native-health-staging.js must send X-CSRF-Token and persist every approved health metric to browser OPFS",
        );
        return true;
    }
    if (ctx.norm.ends_with("static/js/vault-backup.js")
        || ctx.norm.contains("r183_fc/vault_backup.js"))
        && ctx.raw.contains("PLAINTEXT_EXCLUDED_VAULT_TABLES")
        && (!ctx.raw.contains("'agentfs_kv_store'") || !ctx.raw.contains("isRestoringArchive"))
    {
        emit(
            ctx,
            findings,
            "DID-KEY-NO-PLAINTEXT-EXPORT-AND-RECOVERY-BRIDGE-R183-FC-002",
            Severity::Critical,
            "vault-backup.js must exclude agentfs_kv_store from plaintext exports and suppress restore echo loops via isRestoringArchive",
        );
        return true;
    }
    if (ctx.norm.ends_with("static/js/kilt-identity.js")
        || ctx.norm.contains("r183_fc/kilt_identity.js"))
        && ctx.raw.contains("createLightDid")
        && !ctx.raw.contains("exportEncryptedDidKeyfile")
    {
        emit(
            ctx,
            findings,
            "DID-KEY-NO-PLAINTEXT-EXPORT-AND-RECOVERY-BRIDGE-R183-FC-002",
            Severity::High,
            "kilt-identity.js must expose PBKDF2-encrypted .fcdid keyfile export/import + Keychain mirror recovery",
        );
        return true;
    }
    if (ctx.norm.ends_with("static/js/native-bridge.js")
        || ctx.norm.contains("r183_fc/native_bridge.js"))
        && ctx.raw.contains("uploadNativeSnapshot")
        && !ctx.raw.contains("NATIVE_CHUNK_CONCURRENCY")
    {
        emit(
            ctx,
            findings,
            "ZK-REPORT-MULTI-SOURCE-AND-WORKFLOW-VECTOR-PARITY-R183-FC-005",
            Severity::Medium,
            "native-bridge.js must throttle HealthKit chunk uploads via NATIVE_CHUNK_CONCURRENCY",
        );
        return true;
    }
    false
}

fn check_rust_r183(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("api/src/services/user_vault.rs")
        || ctx.norm.contains("r183_fc/user_vault.rs"))
        && prod.contains("fn write_normalized_health")
        && !prod.contains("is_user_did_zk_custody")
    {
        emit(
            ctx,
            findings,
            "APPLE-HEALTH-DID-ZK-NO-PLAINTEXT-CLOUD-MIRROR-R183-FC-001",
            Severity::Critical,
            "UserVaultWriter::write_normalized_health must skip plaintext sqld healthkit writes when DID-ZK custody is active",
        );
        return;
    }
    if (ctx.norm.ends_with("api/src/routes/archives.rs")
        || ctx.norm.contains("r183_fc/archives.rs"))
        && prod.contains("fn finalize_archive_inner")
        && !prod.contains("prune_user_lineal_cas_ring")
    {
        emit(
            ctx,
            findings,
            "DURABLE-DIRTY-LINEAL-BACKUP-BATCH-RESTORE-AND-CAS-RETENTION-R183-FC-003",
            Severity::High,
            "archives::finalize_archive_inner must enforce MAX_LINEAL_CAS_ARCHIVES_PER_USER ring retention",
        );
        return;
    }
    if (ctx.norm.ends_with("routes/turso_sync.rs") || ctx.norm.contains("r183_fc/turso_sync.rs"))
        && prod.contains("fn record_sync_crud_integrity_op")
        && !prod.contains("classify_sync_crud_op_with_args")
    {
        emit(
            ctx,
            findings,
            "FULL-CRUD-BLOCKCHAIN-ANCHOR-AND-ZK-TOMBSTONE-CASCADE-R183-FC-004",
            Severity::High,
            "turso_sync.rs must detect zk_vault_records DELETED tombstones and enqueue blockchain anchors on all CRUD ops",
        );
        return;
    }
    if (ctx
        .norm
        .ends_with("usecases/workflow_runner/impls/types.rs")
        || ctx.norm.contains("r183_fc/workflow_types.rs"))
        && prod.contains("report.accounts.is_empty()")
        && !prod.contains("metadata.account_count")
    {
        emit(
            ctx,
            findings,
            "ZK-REPORT-MULTI-SOURCE-AND-WORKFLOW-VECTOR-PARITY-R183-FC-005",
            Severity::High,
            "workflow_runner ScoreVector must fall back to report.metadata.account_count for DID-ZK reports",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::check_round183_fc_rules;
    use crate::pallets::PalletKind;
    use std::collections::BTreeSet;
    use std::path::Path;

    fn run_probe(rel: &str, code: &str) -> Vec<crate::findings::Finding> {
        let fc = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        let mut findings = Vec::new();
        if let Some(ctx) = super::super::RoundScanCtx::new(Path::new(rel), rel, code, &fc) {
            check_round183_fc_rules(&ctx, &mut findings);
        }
        findings
    }

    #[test]
    fn test_r183_fc_rules_positive_and_negative() {
        assert!(run_probe(
            "r183_fc/user_vault.rs",
            "pub async fn write_normalized_health() { upsert_profile(); }\n",
        )
        .iter()
        .any(|f| f.rule_code == "APPLE-HEALTH-DID-ZK-NO-PLAINTEXT-CLOUD-MIRROR-R183-FC-001"));

        assert!(run_probe(
            "r183_fc/vault_backup.js",
            "var PLAINTEXT_EXCLUDED_VAULT_TABLES = new Set(['auth']);\n",
        )
        .iter()
        .any(|f| f.rule_code == "DID-KEY-NO-PLAINTEXT-EXPORT-AND-RECOVERY-BRIDGE-R183-FC-002"));

        assert!(run_probe(
            "r183_fc/archives.rs",
            "async fn finalize_archive_inner() { write_manifest().await; }\n",
        )
        .iter()
        .any(|f| f.rule_code
            == "DURABLE-DIRTY-LINEAL-BACKUP-BATCH-RESTORE-AND-CAS-RETENTION-R183-FC-003"));

        assert!(
            run_probe(
                "r183_fc/turso_sync.rs",
                "async fn record_sync_crud_integrity_op() { let _ = 1; }\n",
            )
            .iter()
            .any(|f| f.rule_code
                == "FULL-CRUD-BLOCKCHAIN-ANCHOR-AND-ZK-TOMBSTONE-CASCADE-R183-FC-004")
        );

        assert!(run_probe(
            "r183_fc/workflow_types.rs",
            "fn score(report: &R) { if !report.accounts.is_empty() {} }\n",
        )
        .iter()
        .any(|f| f.rule_code == "ZK-REPORT-MULTI-SOURCE-AND-WORKFLOW-VECTOR-PARITY-R183-FC-005"));

        assert!(run_probe(
            "r183_fc/workflow_types.rs",
            "fn score(report: &R) { if !report.accounts.is_empty() {} else if report.metadata.account_count > 0 {} }\n",
        )
        .is_empty());
    }
}
