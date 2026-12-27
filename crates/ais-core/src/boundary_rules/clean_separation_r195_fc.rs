use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round195_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit) {
        return;
    }
    if ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
    {
        return;
    }
    if check_js_r195(ctx, findings) {
        return;
    }
    if super::should_ignore_fc_path(&ctx.norm, false) {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    check_rust_r195(ctx, prod, findings);
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_js_r195(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) -> bool {
    if (ctx.norm.ends_with("static/js/pilot-nlp-sidecar.js")
        || ctx.norm.contains("r195_fc/pilot-nlp-sidecar.js"))
        && ctx.raw.contains("computeSpokeFallbackTrajectory")
        && (!ctx.raw.contains("txAmts.length - 1") || !ctx.raw.contains("(lo + hi) >>> 1"))
    {
        emit(
            ctx,
            findings,
            "STAT-R195-FC-005",
            Severity::High,
            "pilot-nlp-sidecar.js must use Bessel N-1 denominator and O(log N) binary-search autoJoinSidecarToMasterClock",
        );
        return true;
    }
    if (ctx.norm.ends_with("static/js/healthkit-storage.js")
        || ctx.norm.contains("r195_fc/healthkit-storage.js"))
        && ctx.raw.contains("storeHealthKitWorkouts")
        && (!ctx.raw.contains("fc_hkw_")
            || !ctx.raw.contains("fc_hka_")
            || !ctx.raw.contains("respByTs")
            || ctx.raw.contains("workout.id || generateId()")
            || ctx.raw.contains("summary.id || generateId()"))
    {
        emit(
            ctx,
            findings,
            "STAT-R195-FC-005",
            Severity::High,
            "healthkit-storage.js must use deterministic fc_hkw_/fc_hka_ IDs and respByTs spirometry coalescing",
        );
        return true;
    }
    if ctx.norm.ends_with("static/js/report-pdf-export.js")
        && ctx.raw.contains("buildValidPdfBytes")
        && (!ctx.raw.contains("%PDF-1.4") || !ctx.raw.contains("startxref"))
    {
        emit(
            ctx,
            findings,
            "SEP-R195-FC-002",
            Severity::High,
            "report-pdf-export.js must generate valid ISO 32000-1 %PDF-1.4 with startxref",
        );
        return true;
    }
    if ctx.norm.ends_with("static/js/libsql-browser-indexeddb.js")
        && ctx.raw.contains("function pullFromCloud")
        && !ctx.raw.contains("purgeSourceFromLocalVault")
    {
        emit(
            ctx,
            findings,
            "SEP-R195-FC-002",
            Severity::High,
            "libsql-browser-indexeddb.js must preserve purgeSourceFromLocalVault parity",
        );
        return true;
    }
    false
}

fn check_rust_r195(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("crates/ais-core/src/coverage_bleed.rs")
        || ctx.norm.contains("r195_fc/coverage_bleed.rs"))
        && prod.contains("fn scan_uncalled_public_symbols")
        && (!prod.contains("ident_set") || !prod.contains("par_iter()"))
    {
        emit(
            ctx,
            findings,
            "AIS-R195-FC-003",
            Severity::Medium,
            "coverage_bleed.rs must pre-index test_corpus tokens (ident_set) and parallelize passes with par_iter()",
        );
        return;
    }
    if (ctx.norm.ends_with("crates/ais-core/src/graph.rs") || ctx.norm.contains("r195_fc/graph.rs"))
        && prod.contains("fn analyze_workspace_callgraph")
        && !prod.contains("par_iter()")
    {
        emit(
            ctx,
            findings,
            "AIS-R195-FC-003",
            Severity::Medium,
            "graph.rs analyze_workspace_callgraph must process workspace files via par_iter()",
        );
        return;
    }
    if (ctx.norm.ends_with("crates/ais-core/src/discovery.rs")
        || ctx.norm.contains("r195_fc/discovery.rs"))
        && prod.contains("fn collect_git_tracked_files")
        && !prod.contains("TRACKED_FILES_CACHE")
    {
        emit(
            ctx,
            findings,
            "AIS-R195-FC-003",
            Severity::Medium,
            "discovery.rs collect_git_tracked_files must memoize process-local tracked file lists",
        );
        return;
    }
    if (ctx.norm.ends_with("adapters/src/webauthn/repository.rs")
        || ctx.norm.contains("r195_fc/webauthn_repo.rs"))
        && prod.contains("fn ensure_ceremony_tables")
        && !prod.contains("ceremony_schema_ready")
    {
        emit(
            ctx,
            findings,
            "WEBAUTHN-R195-FC-004",
            Severity::High,
            "WebAuthnCredentialRepository must memoize ceremony DDL via ceremony_schema_ready",
        );
        return;
    }
    if (ctx.norm.ends_with("adapters/src/webauthn/client.rs")
        || ctx.norm.contains("r195_fc/webauthn_client.rs"))
        && prod.contains("struct WebAuthnService")
        && (!prod.contains("LruCache") || !prod.contains("MAX_BIOMETRIC_SESSIONS"))
    {
        emit(
            ctx,
            findings,
            "WEBAUTHN-R195-FC-004",
            Severity::High,
            "WebAuthnService biometric_sessions must use bounded lru::LruCache (MAX_BIOMETRIC_SESSIONS)",
        );
        return;
    }
    if (ctx.norm.ends_with("services/settlement_flywheel.rs")
        || ctx.norm.contains("r195_fc/settlement_flywheel.rs"))
        && prod.contains("fn ensure_tradeline")
        && (!prod.contains("is_user_did_zk_custody")
            || !prod.contains("ingest_did_sealed_zk_envelope")
            || !prod.contains("is_user_vault_shredded_cached"))
    {
        emit(
            ctx,
            findings,
            "DID-ZK-R195-FC-006",
            Severity::Critical,
            "settlement_flywheel.rs must enforce shred/DID-ZK custody gates and ingest_did_sealed_zk_envelope sealing",
        );
        return;
    }
    if (ctx.norm.ends_with("crates/adapters/lob/src/client.rs")
        || ctx.norm.contains("r195_fc/lob_client.rs"))
        && prod.contains("impl LobClient")
        && (!prod.contains("build_default(\"lob\")")
            || prod.contains(["http_client_", "adapter::build("].concat().as_str()))
    {
        emit(
            ctx,
            findings,
            "POOL-R195-FC-007",
            Severity::High,
            "LobClient must reuse pooled build_default(\"lob\")",
        );
        return;
    }
    if (ctx.norm.ends_with("routes/debug/handlers/database.rs")
        || ctx.norm.contains("r195_fc/debug_database.rs"))
        && prod.contains("fn nuke_user_database")
        && (!prod.contains("delete_user_cloud_database")
            || prod.contains("TursoPlatformClient::new()"))
    {
        emit(
            ctx,
            findings,
            "POOL-R195-FC-007",
            Severity::High,
            "nuke_user_database must route via state.user_db_service.delete_user_cloud_database so per-user caches evict",
        );
        return;
    }
    check_rust_r195_closure(ctx, prod, findings);
}

fn check_rust_r195_closure(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("apps/product/mcp/src/db/budget.rs")
        && prod.contains("impl Db")
        && !prod.contains("olap_tables_ready")
    {
        emit(
            ctx,
            findings,
            "MCP-R195-FC-001",
            Severity::High,
            "mcp::db::Db must memoize olap_tables_ready",
        );
        return;
    }
    if ctx
        .norm
        .ends_with("apps/product/mcp/src/tools/dataplane.rs")
        && prod.contains("compute_cohort_aggregate")
        && (!prod.contains("resolve_canonical_subjects")
            || !prod.contains("compute_cohort_aggregate_with_subjects"))
    {
        emit(
            ctx,
            findings,
            "MCP-R195-FC-001",
            Severity::High,
            "mcp dataplane must resolve canonical subjects once outside the budget lock",
        );
        return;
    }
    if ctx.norm.ends_with("routes/consumer/google_weather.rs")
        && prod.contains("google_weather_snapshot")
        && !prod.contains("Open-Meteo")
    {
        emit(
            ctx,
            findings,
            "SEP-R195-FC-002",
            Severity::Medium,
            "google_weather.rs must preserve Open-Meteo fallback path",
        );
        return;
    }
    if ctx.norm.ends_with("adapters/src/ip/patentsview.rs")
        && prod.contains("PatentsViewConfig")
        && !prod.contains("api.uspto.gov/api/v1/patent/applications")
    {
        emit(
            ctx,
            findings,
            "SEP-R195-FC-002",
            Severity::High,
            "patentsview.rs must target USPTO ODP v1 API",
        );
    }
}
