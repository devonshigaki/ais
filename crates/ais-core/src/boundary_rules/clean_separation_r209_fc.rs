use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round209_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
    {
        return;
    }
    if check_android_and_js_r209(ctx, findings) || super::should_ignore_fc_path(&ctx.norm, false) {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if check_archive_and_anchor_r209(ctx, prod, findings) {
        return;
    }
    check_corr_dt_and_fts_r209(ctx, prod, findings);
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_android_and_js_r209(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) -> bool {
    let raw = ctx.raw;
    if (ctx
        .norm
        .ends_with("capabilities/vault/VaultBackupManager.kt")
        || ctx.norm.contains("r209_fc/VaultBackupManager.kt"))
        && raw.contains("suspend fun saveVaultBackup")
        && (raw.contains("256 * 1024 * 1024")
            || !raw.contains("backupMutex")
            || !raw.contains(".fill(0)")
            || !raw.contains("jsonPayload.length > MAX_BACKUP_BYTES"))
    {
        emit(
            ctx,
            findings,
            "ANDROID-VAULT-BACKUP-CAP-MUTEX-ZEROIZE-R209-FC-005",
            Severity::High,
            "VaultBackupManager must enforce 64 MiB pre-encode cap, backupMutex, and Buffer.fill(0) zeroization",
        );
        return true;
    }
    if (ctx.norm.ends_with("static/js/agent-widget.js")
        || ctx.norm.contains("r209_fc/agent-widget.js"))
        && raw.contains("const VaultIndexer")
        && (!raw.contains("_preloadTableHashes")
            || raw.contains("SELECT content_hash FROM vault_chunks WHERE id = ?"))
    {
        emit(
            ctx,
            findings,
            "BROWSER-VAULT-INDEXER-PRELOAD-AND-FTS-TRIGGER-R209-FC-004",
            Severity::High,
            "VaultIndexer must preload (id, content_hash) per source_table instead of per-chunk SELECTs",
        );
        return true;
    }
    if (ctx.norm.ends_with("static/js/libsql-browser-opfs.js")
        || ctx.norm.contains("r209_fc/libsql-browser-opfs.js"))
        && raw.contains("CREATE VIRTUAL TABLE IF NOT EXISTS vault_chunks_fts")
        && !raw.contains("vault_chunks_ai")
    {
        emit(
            ctx,
            findings,
            "BROWSER-VAULT-INDEXER-PRELOAD-AND-FTS-TRIGGER-R209-FC-004",
            Severity::High,
            "libsql-browser-opfs.js must install vault_chunks_ai/ad/au triggers to keep vault_chunks_fts synced",
        );
        return true;
    }
    false
}

fn check_archive_and_anchor_r209(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) -> bool {
    if (ctx.norm.ends_with("api/src/routes/archives.rs")
        || ctx.norm.contains("r209_fc/archives.rs"))
        && prod.contains("fn assemble_cas_blob")
        && (!prod.contains("drop(finalize_permit)") || !prod.contains(".chunks(8)"))
    {
        emit(
            ctx,
            findings,
            "ARCHIVE-LOCK-DROP-AND-HEALTH-ANCHOR-CAP-R209-FC-001",
            Severity::High,
            "archives.rs must drop finalize_permit before cleanup and batch deletes in .chunks(8)",
        );
        return true;
    }
    if (ctx.norm.ends_with("api/src/routes/native_health/anchor.rs")
        || ctx.norm.contains("r209_fc/native_health_anchor.rs"))
        && prod.contains("HEALTH_ANCHOR_INFLIGHT")
        && !prod.contains("MAX_IN_FLIGHT_HEALTH_ANCHORS")
    {
        emit(
            ctx,
            findings,
            "ARCHIVE-LOCK-DROP-AND-HEALTH-ANCHOR-CAP-R209-FC-001",
            Severity::High,
            "native_health/anchor.rs must bound HEALTH_ANCHOR_INFLIGHT via MAX_IN_FLIGHT_HEALTH_ANCHORS",
        );
        return true;
    }
    false
}

fn check_corr_dt_and_fts_r209(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("db/correlation/generate/rest.rs")
        || ctx.norm.contains("r209_fc/corr_rest.rs"))
        && prod.contains("fn generate_financial_outlier_insights")
        && (!prod.contains("COALESCE(pending, 0) = 0") || !prod.contains("MIN_OUTLIER_SAMPLE_SIZE"))
    {
        emit(
            ctx,
            findings,
            "CORRELATION-STATIONARY-SETTLED-BESSEL-DEDUP-R209-FC-002",
            Severity::High,
            "correlation outlier stats must use 90-day settled COALESCE(pending, 0) = 0 Bessel variance with N >= 6",
        );
        return;
    }
    if (ctx.norm.ends_with("db/correlation/generate/mod.rs")
        || ctx.norm.contains("r209_fc/corr_mod.rs"))
        && prod.contains("fn store_insights")
        && (!prod.contains("json_each(?1)") || !prod.contains("DELETE FROM correlation_insights"))
    {
        emit(
            ctx,
            findings,
            "CORRELATION-STATIONARY-SETTLED-BESSEL-DEDUP-R209-FC-002",
            Severity::High,
            "store_insights must transactionally deduplicate active (user_id, title) rows via static json_each(?1)",
        );
        return;
    }
    if (ctx.norm.ends_with("db/data_requests.rs")
        || ctx.norm.ends_with("middleware/x402/handlers/core.rs")
        || ctx.norm.contains("r209_fc/dt_requests.rs"))
        && (prod.contains("expires_at > ?") || prod.contains("expires_at <= ?"))
    {
        emit(
            ctx,
            findings,
            "DATA-REQUEST-X402-DATETIME-AND-TX-CLEANUP-R209-FC-003",
            Severity::High,
            "data_requests and x402 handlers must normalize expires_at inequalities with datetime(...)",
        );
        return;
    }
    if (ctx.norm.ends_with("services/vault_retrieval.rs")
        || ctx.norm.contains("r209_fc/vault_retrieval.rs"))
        && prod.contains("fn ensure_retrieval_schema")
        && (!prod.contains("vault_chunks_ai") || !prod.contains("fetch_chunk_results_for_user"))
    {
        emit(
            ctx,
            findings,
            "BROWSER-VAULT-INDEXER-PRELOAD-AND-FTS-TRIGGER-R209-FC-004",
            Severity::High,
            "vault_retrieval.rs must install FTS5 sync triggers and expose fetch_chunk_results_for_user",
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
            check_round209_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r209_fc_rules_positive_and_negative() {
        assert!(run(
            "relocated/r209_fc/archives.rs",
            "async fn assemble_cas_blob() { cleanup(); }\n"
        )
        .iter()
        .any(|f| f.rule_code == "ARCHIVE-LOCK-DROP-AND-HEALTH-ANCHOR-CAP-R209-FC-001"));
        assert!(run(
            "relocated/r209_fc/native_health_anchor.rs",
            "static HEALTH_ANCHOR_INFLIGHT: u8 = 0;\n"
        )
        .iter()
        .any(|f| f.rule_code == "ARCHIVE-LOCK-DROP-AND-HEALTH-ANCHOR-CAP-R209-FC-001"));
        assert!(run(
            "relocated/r209_fc/corr_rest.rs",
            "async fn generate_financial_outlier_insights() {}\n"
        )
        .iter()
        .any(|f| f.rule_code == "CORRELATION-STATIONARY-SETTLED-BESSEL-DEDUP-R209-FC-002"));
        assert!(run(
            "relocated/r209_fc/dt_requests.rs",
            "fn q() { let _ = \"expires_at <= ?2\"; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "DATA-REQUEST-X402-DATETIME-AND-TX-CLEANUP-R209-FC-003"));
        assert!(run(
            "relocated/r209_fc/agent-widget.js",
            "const VaultIndexer = { async _upsertChunk() { 'SELECT content_hash FROM vault_chunks WHERE id = ?'; } };\n"
        )
        .iter()
        .any(|f| f.rule_code == "BROWSER-VAULT-INDEXER-PRELOAD-AND-FTS-TRIGGER-R209-FC-004"));
        assert!(run(
            "relocated/r209_fc/VaultBackupManager.kt",
            "class VaultBackupManager { suspend fun saveVaultBackup() { val MAX = 256 * 1024 * 1024 } }\n"
        )
        .iter()
        .any(|f| f.rule_code == "ANDROID-VAULT-BACKUP-CAP-MUTEX-ZEROIZE-R209-FC-005"));
        assert!(run(
            "relocated/r209_fc/archives.rs",
            "async fn assemble_cas_blob() { drop(finalize_permit); for b in x.chunks(8) {} }\n"
        )
        .is_empty());
    }
}
