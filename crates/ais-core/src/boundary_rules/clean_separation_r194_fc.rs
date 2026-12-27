use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round194_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit) {
        return;
    }
    if ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
    {
        return;
    }
    if check_js_swift_r194(ctx, findings) {
        return;
    }
    if super::should_ignore_fc_path(&ctx.norm, false) {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    check_rust_r194(ctx, prod, findings);
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_js_swift_r194(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) -> bool {
    if (ctx.norm.ends_with("static/js/libsql-browser-indexeddb.js")
        || ctx.norm.contains("r194_fc/libsql_idb.js"))
        && ctx.raw.contains("function pullFromCloud")
        && (!ctx.raw.contains("putRecordsGuardedBatch(table, plainRows)")
            || !ctx.raw.contains("mapChunkedConcurrent(pendingRows"))
    {
        emit(
            ctx,
            findings,
            "SYNC-R194-FC-005",
            Severity::High,
            "IndexedDB pullFromCloud must batch writes per page via mapChunkedConcurrent + putRecordsGuardedBatch(table, plainRows)",
        );
        return true;
    }
    if (ctx.norm.ends_with("static/js/kilt-identity.js")
        || ctx.norm.contains("r194_fc/kilt-identity.js"))
        && ctx.raw.contains("sealZeroKnowledgeCustody")
        && (!ctx.raw.contains("wrapDekWithDidPublicKey") || !ctx.raw.contains("client_did_wrap"))
    {
        emit(
            ctx,
            findings,
            "DID-ZK-R194-FC-001",
            Severity::High,
            "kilt-identity.js must support birth-time client_did_wrap via wrapDekWithDidPublicKey",
        );
        return true;
    }
    if (ctx.norm.ends_with("static/js/vault-backup.js")
        || ctx.norm.contains("r194_fc/vault-backup.js"))
        && ctx.raw.contains("sealAndUploadDidLinealBackup")
        && !ctx.raw.contains("lastUploadedSeq")
    {
        emit(
            ctx,
            findings,
            "PERF-R194-FC-002",
            Severity::High,
            "vault-backup.js must suppress quiescent uploads via lastUploadedSeq",
        );
        return true;
    }
    if (ctx.norm.ends_with("static/js/agent-widget.js")
        || ctx.norm.contains("r194_fc/agent-widget.js"))
        && ctx.raw.contains("triggerAction")
        && (!ctx.raw.contains("credentials: 'include'") || !ctx.raw.contains("X-CSRF-Token"))
    {
        emit(
            ctx,
            findings,
            "API-R194-FC-003",
            Severity::High,
            "agent-widget.js authenticated mutations must send credentials: 'include' and X-CSRF-Token",
        );
        return true;
    }
    if (ctx
        .norm
        .ends_with("Capabilities/Finance/FinanceKitService.swift")
        || ctx.norm.contains("r194_fc/FinanceKitService.swift"))
        && ctx.raw.contains("getSpendingPatterns")
        && !ctx.raw.contains("apple_wallet_ocr")
    {
        emit(
            ctx,
            findings,
            "API-R194-FC-003",
            Severity::High,
            "FinanceKitService.swift must expose apple_wallet_ocr fallback when entitlement is absent",
        );
        return true;
    }
    false
}

fn check_rust_r194(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if check_rust_r194_did_perf_api(ctx, prod, findings) {
        return;
    }
    if (ctx
        .norm
        .ends_with("crates/adapters/sso/src/saml/response/mod.rs")
        || ctx.norm.contains("r194_fc/saml_response.rs"))
        && prod.contains("record_consumed_assertion_and_request")
        && (prod.contains("MAX_CONSUMED_ASSERTIONS / 10")
            || prod.contains("ten_mins_ago")
            || !prod.contains("saturated"))
    {
        emit(ctx, findings, "AUTH-R194-FC-006", Severity::Critical, "SAML anti-replay must fail closed at saturation without active-window eviction and enforce strict expires_at > now");
        return;
    }
    if (ctx.norm.ends_with("adapters/src/auth/session.rs")
        || ctx.norm.contains("r194_fc/session_store.rs"))
        && prod.contains("impl SessionStore")
        && !prod.contains("MAX_IN_MEMORY_SESSIONS")
    {
        emit(
            ctx,
            findings,
            "AUTH-R194-FC-006",
            Severity::High,
            "SessionStore::save must prune expired sessions and enforce MAX_IN_MEMORY_SESSIONS",
        );
        return;
    }
    if (ctx.norm.ends_with("routes/agent/vault_search.rs")
        || ctx.norm.contains("r194_fc/vault_search.rs"))
        && prod.contains("pub async fn vault_search")
        && (!prod.contains("is_user_did_zk_custody")
            || !prod.contains("is_user_vault_shredded_cached")
            || !prod.contains("schema_readiness"))
    {
        emit(
            ctx,
            findings,
            "PRIV-R194-FC-007",
            Severity::High,
            "vault_search must gate on shred/DID-ZK custody and schema_readiness()",
        );
        return;
    }
    if (ctx.norm.ends_with("routes/consumer/dsar.rs") || ctx.norm.contains("r194_fc/dsar_route.rs"))
        && prod.contains("pub async fn create_dsar_request")
        && (!prod.contains("is_user_did_zk_custody")
            || !prod.contains("execute_dsar_without_plaintext_sql")
            || !prod.contains("is_user_vault_shredded_cached"))
    {
        emit(
            ctx,
            findings,
            "PRIV-R194-FC-007",
            Severity::Critical,
            "DSAR routes must reject shredded vaults and use DID-ZK server-blind dispatch",
        );
        return;
    }
    if (ctx.norm.ends_with("services/push_sender.rs")
        || ctx.norm.contains("r194_fc/push_sender.rs"))
        && prod.contains("register_push_token_for_user")
        && (!prod.contains("ensure_push_tokens_schema_once")
            || !prod.contains("is_user_did_zk_custody"))
    {
        emit(
            ctx,
            findings,
            "PRIV-R194-FC-007",
            Severity::High,
            "push_sender must gate DDL behind schema_readiness and redact device_name under DID-ZK",
        );
        return;
    }
    if ((ctx.norm.ends_with("auth/turso_mfa.rs") || ctx.norm.contains("r194_fc/turso_mfa.rs"))
        && prod.contains("conn_or_err")
        && !prod.contains("connect_hardened_arc"))
        || ((ctx.norm.ends_with("user_database/vault_queries.rs")
            || ctx.norm.ends_with("anchor/generator.rs")
            || ctx.norm.ends_with("report_service/healthkit.rs")
            || ctx.norm.ends_with("report_service/ip.rs")
            || ctx.norm.ends_with("report_service/publications.rs"))
            && prod.contains("shared_wiring::connect_hardened("))
    {
        emit(
            ctx,
            findings,
            "POOL-R194-FC-008",
            Severity::High,
            "Arc<Database> hot paths must use pooled shared_wiring::connect_hardened_arc",
        );
        return;
    }
    if (ctx.norm.ends_with("blockchain/src/helpers.rs")
        || ctx.norm.contains("r194_fc/blockchain_helpers.rs"))
        && prod.contains("pub fn spawn_nomt_store")
        && !prod.contains("NOMT_STORE_SEMAPHORE")
    {
        emit(
            ctx,
            findings,
            "POOL-R194-FC-008",
            Severity::High,
            "spawn_nomt_store must bound concurrency via NOMT_STORE_SEMAPHORE and timeout",
        );
    }
}

fn check_rust_r194_did_perf_api(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) -> bool {
    if (ctx.norm.ends_with("services/plaid_sync.rs")
        || ctx.norm.ends_with("services/sync_orchestrator.rs"))
        && prod.contains("did_uri")
        && !prod.contains("ingest_did_sealed_zk_envelope")
    {
        emit(
            ctx,
            findings,
            "DID-ZK-R194-FC-001",
            Severity::Critical,
            "Async sync services must seal records via ingest_did_sealed_zk_envelope under DID-ZK",
        );
        return true;
    }
    if ctx.norm.ends_with("services/vault_backup.rs")
        && prod.contains("CREATE INDEX")
        && !prod.contains("schema_readiness")
    {
        emit(
            ctx,
            findings,
            "PERF-R194-FC-002",
            Severity::High,
            "vault_backup.rs must gate index DDL behind schema_readiness()",
        );
        return true;
    }
    if ctx
        .norm
        .ends_with("product/api/src/routes/provider_models_workflows.rs")
        && prod.contains("create_model")
        && (!prod.contains("validate_model_weights") || !prod.contains("validate_workflow_dag"))
    {
        emit(
            ctx,
            findings,
            "API-R194-FC-003",
            Severity::High,
            "provider_models_workflows.rs must validate model weights and workflow DAGs",
        );
        return true;
    }
    if ctx.norm.ends_with("crates/ais-core/src/rust_health.rs")
        && prod.contains("analyze_workspace_rust_health")
        && !prod.contains("par_iter()")
    {
        emit(
            ctx,
            findings,
            "AIS-R194-FC-004",
            Severity::Medium,
            "AIS core hot scanners must use rayon par_iter()",
        );
        return true;
    }
    false
}
