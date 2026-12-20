//! Round-179-FC boundary rules:
//!   1. BROWSER-SYNC-BATCH-VIA-PROXY-NO-DIRECT-HRANA-WRITE-R179-FC-001
//!   2. ZK-DID-CUSTODY-INDEXEDDB-FALLBACK-PARITY-R179-FC-002
//!   3. ARCHIVE-PRE-SEMAPHORE-STREAMING-BACKPRESSURE-R179-FC-003
//!   4. POOLED-IDEMPOTENCY-AND-NONBLOCKING-WAL-CAP-R179-FC-004
//!   5. OPENAPI-THREE-TARGET-PARITY-AND-SCANNER-CACHE-HASH-R179-FC-005
//!   6. GRACEFUL-SHUTDOWN-SEALER-JOIN-AND-SNAPSHOT-COALESCE-R179-FC-006

use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round179_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let is_fc = ctx.pallets.contains(&PalletKind::FreshCredit);
    let is_srv = ctx.pallets.contains(&PalletKind::SovereignSrv);
    if !is_fc && !is_srv {
        return;
    }
    if ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
        || super::should_ignore_fc_path(&ctx.norm, false)
    {
        return;
    }

    if ctx.norm.ends_with("infra/k8s/05-core.yaml") || ctx.norm.contains("r179_fc/k8s_core.yaml") {
        if ctx.raw.contains("freshcredit-api")
            && ctx.raw.contains("terminationGracePeriodSeconds: 5")
        {
            emit(
                ctx,
                findings,
                "GRACEFUL-SHUTDOWN-SEALER-JOIN-AND-SNAPSHOT-COALESCE-R179-FC-006",
                Severity::High,
                "05-core.yaml workloads with preStop sleep 3 must set terminationGracePeriodSeconds >= 35",
            );
        }
        return;
    }

    if is_fc && check_js_sync_and_zk_r179(ctx, findings) {
        return;
    }

    if !is_fc {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    check_turso_sync_and_archives_r179(ctx, prod, findings);
    check_pool_wal_and_idempotency_r179(ctx, prod, findings);
    check_cache_and_shutdown_r179(ctx, prod, findings);
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_js_sync_and_zk_r179(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) -> bool {
    let is_opfs = ctx.norm.ends_with("static/js/libsql-browser-opfs.js")
        || ctx.norm.contains("r179_fc/opfs.js");
    let is_idb = ctx.norm.ends_with("static/js/libsql-browser-indexeddb.js")
        || ctx.norm.contains("r179_fc/indexeddb.js");
    if !is_opfs && !is_idb {
        return false;
    }
    if (ctx.raw.contains("pushTableRows") || ctx.raw.contains("executeCloudBatch"))
        && (!ctx.raw.contains("executeCloudBatchViaProxy")
            || (is_opfs
                && ctx.raw.contains("pullFromCloudHTTP")
                && !ctx.raw.contains("upsertPulledTableRows")))
    {
        emit(
            ctx,
            findings,
            "BROWSER-SYNC-BATCH-VIA-PROXY-NO-DIRECT-HRANA-WRITE-R179-FC-001",
            Severity::Critical,
            "Browser sync engines must batch via /api/turso-sync/batch (executeCloudBatchViaProxy) and commit pulls transactionally",
        );
    }
    if !ctx.raw.contains("vault-zk-codec.js") || !ctx.raw.contains("isVaultChunkTableSkippedInZk") {
        emit(
            ctx,
            findings,
            "ZK-DID-CUSTODY-INDEXEDDB-FALLBACK-PARITY-R179-FC-002",
            Severity::Critical,
            "Both OPFS and IndexedDB engines must share vault-zk-codec.js for FC-ZK-V1 sealing and vault_chunks skip parity",
        );
    }
    true
}

fn check_turso_sync_and_archives_r179(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if (ctx.norm.ends_with("routes/turso_sync.rs") || ctx.norm.contains("r179_fc/turso_sync.rs"))
        && prod.contains("fn create_router")
        && (!prod.contains("\"/batch\"") || !prod.contains("is_user_vault_shredded_cached"))
    {
        emit(
            ctx,
            findings,
            "BROWSER-SYNC-BATCH-VIA-PROXY-NO-DIRECT-HRANA-WRITE-R179-FC-001",
            Severity::Critical,
            "turso_sync must expose /batch and use is_user_vault_shredded_cached when BYOK is disabled",
        );
        return;
    }
    if (ctx.norm.ends_with("product/api/src/routes/archives.rs")
        || ctx.norm.contains("r179_fc/archives.rs"))
        && prod.contains("fn upload_archive_chunk")
        && (prod.contains("body: Bytes") || !prod.contains("read_chunk_bounded_under_permit"))
    {
        emit(
            ctx,
            findings,
            "ARCHIVE-PRE-SEMAPHORE-STREAMING-BACKPRESSURE-R179-FC-003",
            Severity::High,
            "upload_archive_chunk must acquire ARCHIVE_IO_SEMAPHORE before reading Body bytes",
        );
        return;
    }
    if (ctx
        .norm
        .ends_with("product/app/src/routes/archives_proxy.rs")
        || ctx.norm.contains("r179_fc/archives_proxy.rs"))
        && prod.contains("fn forward_request")
        && !prod.contains("into_data_stream")
    {
        emit(
            ctx,
            findings,
            "ARCHIVE-PRE-SEMAPHORE-STREAMING-BACKPRESSURE-R179-FC-003",
            Severity::High,
            "archives_proxy::forward_request must stream Body::into_data_stream() without buffering 64 MiB chunks",
        );
    }
}

fn check_pool_wal_and_idempotency_r179(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if (ctx.norm.ends_with("crates/shared-wiring/src/lib.rs")
        || ctx.norm.contains("r179_fc/shared_lib.rs"))
        && prod.contains("wal_autocheckpoint = 0")
        && (!prod.contains("journal_size_limit") || !prod.contains("maybe_checkpoint_wal_periodic"))
    {
        emit(
            ctx,
            findings,
            "POOLED-IDEMPOTENCY-AND-NONBLOCKING-WAL-CAP-R179-FC-004",
            Severity::High,
            "shared_wiring SQLite hardening must configure journal_size_limit and periodic PASSIVE checkpoints on pooled checkouts",
        );
        return;
    }
    if (ctx
        .norm
        .ends_with("crates/shared-wiring/src/idempotency.rs")
        || ctx.norm.contains("r179_fc/idempotency.rs"))
        && prod.contains("DurableIdempotencyStoreHandle")
        && !prod.contains("PooledDurableIdempotencyStore")
    {
        emit(
            ctx,
            findings,
            "POOLED-IDEMPOTENCY-AND-NONBLOCKING-WAL-CAP-R179-FC-004",
            Severity::High,
            "DurableIdempotencyStoreHandle must back onto PooledDurableIdempotencyStore instead of a singleton Connection",
        );
        return;
    }
    if (ctx.norm.ends_with("adapters/src/db/pool/mod.rs")
        || ctx.norm.contains("r179_fc/pool_mod.rs"))
        && prod.contains("DEFAULT_IDLE_TIMEOUT")
        && prod.contains("from_secs(600)")
    {
        emit(
            ctx,
            findings,
            "POOLED-IDEMPOTENCY-AND-NONBLOCKING-WAL-CAP-R179-FC-004",
            Severity::High,
            "adapters::db::pool::DEFAULT_IDLE_TIMEOUT must stay <= 25s to prevent stale Hrana stream batons",
        );
    }
}

fn check_cache_and_shutdown_r179(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("xtask/src/compliance/mod.rs")
        || ctx.norm.contains("r179_fc/compliance_mod.rs"))
        && prod.contains("COMPLIANCE_DIR_HASH")
        && !prod.contains("openapi.json")
    {
        emit(
            ctx,
            findings,
            "OPENAPI-THREE-TARGET-PARITY-AND-SCANNER-CACHE-HASH-R179-FC-005",
            Severity::High,
            "xtask compliance COMPLIANCE_DIR_HASH must include openapi.json specs so API-PARITY-001 never serves stale cache hits",
        );
        return;
    }
    if (ctx.norm.ends_with("app/src/main.rs") || ctx.norm.contains("r179_fc/app_main.rs"))
        && prod.contains("spawn_integrity_sealer")
        && (prod.contains("let _integrity_sealer") || !prod.contains("integrity_sealer.await"))
    {
        emit(
            ctx,
            findings,
            "GRACEFUL-SHUTDOWN-SEALER-JOIN-AND-SNAPSHOT-COALESCE-R179-FC-006",
            Severity::High,
            "app/src/main.rs must await integrity_sealer JoinHandle on graceful shutdown",
        );
        return;
    }
    if (ctx.norm.ends_with("services/blockchain_anchor.rs")
        || ctx.norm.contains("r179_fc/blockchain_anchor.rs"))
        && prod.contains("fn anchor_vault_snapshot")
        && (!prod.contains("ANCHOR_SNAPSHOT_SEM") || !prod.contains("SNAPSHOT_COALESCER"))
    {
        emit(
            ctx,
            findings,
            "GRACEFUL-SHUTDOWN-SEALER-JOIN-AND-SNAPSHOT-COALESCE-R179-FC-006",
            Severity::High,
            "anchor_vault_snapshot must bound and coalesce concurrent snapshot scans via ANCHOR_SNAPSHOT_SEM and SNAPSHOT_COALESCER",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    fn run_probe(rel: &str, code: &str) -> Vec<Finding> {
        let fc = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        let mut findings = Vec::new();
        if let Some(ctx) = super::super::RoundScanCtx::new(Path::new(rel), rel, code, &fc) {
            check_round179_fc_rules(&ctx, &mut findings);
        }
        findings
    }

    #[test]
    fn test_r179_fc_rules_positive_and_negative() {
        let bad_sync = run_probe(
            "r179_fc/turso_sync.rs",
            "pub fn create_router() -> Router { Router::new().route(\"/query\", post(proxy_query)) }\n",
        );
        assert!(bad_sync.iter().any(|f| {
            f.rule_code == "BROWSER-SYNC-BATCH-VIA-PROXY-NO-DIRECT-HRANA-WRITE-R179-FC-001"
        }));

        let bad_idb = run_probe(
            "r179_fc/indexeddb.js",
            "async function pushTableRows() { const x = resolveDirectHranaTarget(); }\n",
        );
        assert!(bad_idb
            .iter()
            .any(|f| f.rule_code == "ZK-DID-CUSTODY-INDEXEDDB-FALLBACK-PARITY-R179-FC-002"));

        let bad_arch = run_probe(
            "r179_fc/archives.rs",
            "pub async fn upload_archive_chunk(body: Bytes) {}\n",
        );
        assert!(bad_arch.iter().any(|f| {
            f.rule_code == "ARCHIVE-PRE-SEMAPHORE-STREAMING-BACKPRESSURE-R179-FC-003"
        }));

        let bad_wal = run_probe(
            "r179_fc/shared_lib.rs",
            "pub async fn connect_hardened() { conn.execute(\"PRAGMA wal_autocheckpoint = 0;\", ()).await; }\n",
        );
        assert!(bad_wal
            .iter()
            .any(|f| f.rule_code == "POOLED-IDEMPOTENCY-AND-NONBLOCKING-WAL-CAP-R179-FC-004"));

        let bad_cache = run_probe(
            "r179_fc/compliance_mod.rs",
            "static COMPLIANCE_DIR_HASH: LazyLock<u64> = LazyLock::new(|| 0);\n",
        );
        assert!(bad_cache.iter().any(|f| {
            f.rule_code == "OPENAPI-THREE-TARGET-PARITY-AND-SCANNER-CACHE-HASH-R179-FC-005"
        }));

        let bad_shut = run_probe(
            "r179_fc/app_main.rs",
            "fn spawn_background_workers() { let _integrity_sealer = spawn_integrity_sealer(); }\n",
        );
        assert!(bad_shut.iter().any(|f| {
            f.rule_code == "GRACEFUL-SHUTDOWN-SEALER-JOIN-AND-SNAPSHOT-COALESCE-R179-FC-006"
        }));

        let good_sync = run_probe(
            "r179_fc/turso_sync.rs",
            "pub fn create_router() -> Router { let _ = is_user_vault_shredded_cached; Router::new().route(\"/batch\", post(proxy_batch)) }\n",
        );
        assert!(good_sync.is_empty());
    }
}
