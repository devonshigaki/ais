use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round193_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit) {
        return;
    }
    if ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
    {
        return;
    }
    if check_js_and_swift_r193(ctx, findings) {
        return;
    }
    if super::should_ignore_fc_path(&ctx.norm, false) {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    check_rust_r193(ctx, prod, findings);
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_js_and_swift_r193(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) -> bool {
    if (ctx.norm.ends_with("static/js/libsql-browser-indexeddb.js")
        || ctx.norm.contains("r193_fc/libsql_idb.js"))
        && ctx.raw.contains("function pullFromCloud")
        && (!ctx.raw.contains("PULL_PAGE_LIMIT") || !ctx.raw.contains("'pull:' + table"))
    {
        emit(
            ctx,
            findings,
            "SYNC-R193-FC-003",
            Severity::High,
            "IndexedDB pullFromCloud must paginate with PULL_PAGE_LIMIT and incremental 'pull:' + table cursors",
        );
        return true;
    }
    if (ctx.norm.ends_with("Capabilities/Home/HomeKitManager.swift")
        || ctx.norm.contains("r193_fc/HomeKitManager.swift"))
        && ctx.raw.contains("loadContinuations")
        && (!ctx.raw.contains("NSLock") || !ctx.raw.contains("4.0"))
    {
        emit(
            ctx,
            findings,
            "MOB-R193-FC-006",
            Severity::High,
            "HomeKitManager loadContinuations must be synchronized by NSLock with a bounded timeout",
        );
        return true;
    }
    if (ctx.norm.ends_with("Bridge/BridgeHandler.swift")
        || ctx.norm.contains("r193_fc/BridgeHandler.swift"))
        && ctx.raw.contains("presentOAuthPopup")
        && !ctx.raw.contains("OnceContinuationGate")
    {
        emit(
            ctx,
            findings,
            "MOB-R193-FC-006",
            Severity::High,
            "BridgeHandler OAuth CheckedContinuation callbacks must be guarded by OnceContinuationGate",
        );
        return true;
    }
    if (ctx.norm.ends_with("static/js/plaid-popup.js")
        || ctx.norm.contains("r193_fc/plaid-popup.js"))
        && ctx.raw.contains("openPlaidPopup")
        && !ctx.raw.contains("cleanupListeners")
    {
        emit(
            ctx,
            findings,
            "WEB-R193-FC-007",
            Severity::High,
            "openPlaidPopup must tear down BroadcastChannel, timers, message, and storage listeners via cleanupListeners()",
        );
        return true;
    }
    if (ctx
        .norm
        .ends_with("blockchain/static/js/block-visualizer.js")
        || ctx.norm.contains("r193_fc/block-visualizer.js"))
        && ctx.raw.contains("EventSource('/api/events')")
        && !ctx.raw.contains("pagehide")
    {
        emit(
            ctx,
            findings,
            "WEB-R193-FC-007",
            Severity::High,
            "block-visualizer SSE EventSource must close on pagehide",
        );
        return true;
    }
    if (ctx.norm.ends_with("static/service-worker.js")
        || ctx.norm.contains("r193_fc/service-worker.js"))
        && ctx.raw.contains("STATIC_ASSETS")
        && (ctx.raw.contains("\n  '/',") || !ctx.raw.contains("OPTIONAL_STATIC_ASSETS"))
    {
        emit(
            ctx,
            findings,
            "WEB-R193-FC-007",
            Severity::High,
            "service-worker.js must not pre-cache '/' in STATIC_ASSETS and must isolate heavy optional assets via Promise.allSettled",
        );
        return true;
    }
    false
}

fn check_rust_r193(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("http-client/src/ssrf_pinned.rs")
        || ctx.norm.contains("r193_fc/ssrf_pinned.rs"))
        && prod.contains("struct DnsPinCache")
        && (!prod.contains("LruCache") || prod.contains("VecDeque"))
    {
        emit(
            ctx,
            findings,
            "MEM-R193-FC-001",
            Severity::High,
            "DnsPinCache and PinnedClientCache must use bounded lru::LruCache without unbounded VecDeque queues",
        );
        return;
    }
    if (ctx.norm.ends_with("db/pool/impls.rs") || ctx.norm.contains("r193_fc/pool_impls.rs"))
        && prod.contains("return_connection")
        && (prod.contains("maybe_spawn_periodic_checkpoint")
            || prod.contains("checkpoint_wal_serialized_arc"))
    {
        emit(
            ctx,
            findings,
            "CONC-R193-FC-002",
            Severity::High,
            "ConnectionPool must not spawn unpooled WAL checkpoints on connection return",
        );
        return;
    }
    if (ctx.norm.ends_with("services/vault_vectorization.rs")
        || ctx.norm.contains("r193_fc/vault_vec.rs"))
        && prod.contains("sync_vectors_for_user")
        && (!prod.contains("is_user_vault_shredded_cached")
            || !prod.contains("schema_readiness")
            || !prod.contains(".chunks(4)"))
    {
        emit(
            ctx,
            findings,
            "PRIV-R193-FC-004",
            Severity::High,
            "vault_vectorization must enforce DID-ZK + shred gates, schema_readiness(), and .chunks(4) fanout",
        );
        return;
    }
    if (ctx
        .norm
        .ends_with("engine/src/usecases/data_plane/pilot_calibration.rs")
        || ctx.norm.contains("r193_fc/pilot_cal.rs"))
        && prod.contains("derive_shrunk_docas_z_vector")
        && (prod.contains("observation_count.max(1)") || !prod.contains("weighted_observed_mean"))
    {
        emit(
            ctx,
            findings,
            "STAT-R193-FC-005",
            Severity::High,
            "derive_shrunk_docas_z_vector must return [0.0; 5] when observation_count == 0 and renormalize observed sub-modalities",
        );
        return;
    }
    if (ctx.norm.ends_with("routes/p2p/signaling.rs") || ctx.norm.contains("r193_fc/signaling.rs"))
        && prod.contains("session_notify_handle")
        && !prod.contains("MAX_ACTIVE_SIGNALING_NOTIFIERS")
    {
        emit(
            ctx,
            findings,
            "MEM-R193-FC-008",
            Severity::High,
            "session_notify_handle must enforce a hard MAX_ACTIVE_SIGNALING_NOTIFIERS bound on NOTIFIERS",
        );
    }
}
