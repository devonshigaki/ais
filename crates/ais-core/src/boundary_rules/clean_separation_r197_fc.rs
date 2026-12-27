use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round197_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit) {
        return;
    }
    if ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
    {
        return;
    }
    if check_js_r197(ctx, findings) {
        return;
    }
    if super::should_ignore_fc_path(&ctx.norm, false) {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    check_rust_r197(ctx, prod, findings);
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_js_r197(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) -> bool {
    if (ctx.norm.ends_with("static/js/agent-widget.js")
        || ctx.norm.contains("r197_fc/agent-widget.js"))
        && ctx.raw.contains("executeVaultSearchHybrid")
        && !ctx.raw.contains("on_device_required")
    {
        emit(
            ctx,
            findings,
            "DID-ZK-R197-FC-002",
            Severity::High,
            "agent-widget.js executeVaultSearchHybrid must honor data.on_device_required and fall back to TOOLS.search_vault",
        );
        return true;
    }
    if (ctx.norm.ends_with("static/js/pilot-vault-storage.js")
        || ctx.norm.contains("r197_fc/pilot-vault-storage.js"))
        && ctx.raw.contains("function bytesToBase64")
        && (!ctx.raw.contains("0x8000") || !ctx.raw.contains("HASH_CONCURRENCY"))
    {
        emit(
            ctx,
            findings,
            "WEB-R197-FC-004",
            Severity::High,
            "pilot-vault-storage.js must use 0x8000 chunked bytesToBase64 and concurrent HASH_CONCURRENCY batching",
        );
        return true;
    }
    if (ctx.norm.ends_with("static/js/kilt-identity.js")
        || ctx.norm.contains("r197_fc/kilt-identity.js")
        || ctx.norm.ends_with("static/js/report-p2p.js")
        || ctx.norm.contains("r197_fc/report-p2p.js"))
        && ctx.raw.contains("function b64urlEncode")
        && !ctx.raw.contains("0x8000")
    {
        emit(
            ctx,
            findings,
            "WEB-R197-FC-004",
            Severity::High,
            "kilt-identity.js and report-p2p.js b64urlEncode must use 0x8000 chunked encoding instead of O(N^2) concatenation",
        );
        return true;
    }
    false
}

fn check_rust_r197(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if check_morpho_r197(ctx, prod, findings) {
        return;
    }
    check_pressure_r197(ctx, prod, findings);
}

fn check_morpho_r197(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) -> bool {
    if (ctx.norm.ends_with("adapters/src/morpho/client.rs")
        || ctx.norm.contains("r197_fc/morpho_client.rs"))
        && prod.contains("struct MorphoClient")
        && (prod.contains("MORPHO_GRAPHQL_URL")
            || prod.contains("api.morpho.org/graphql")
            || !prod.contains("/v1/vaults-v2/"))
    {
        emit(
            ctx,
            findings,
            "MORPHO-R197-FC-001",
            Severity::High,
            "MorphoClient must use official REST Read API (/v0/, /v1/vaults-v2/) rather than deprecated GraphQL",
        );
        return true;
    }
    if (ctx.norm.ends_with("db/provider_offers/morpho_vaults.rs")
        || ctx.norm.contains("r197_fc/morpho_vaults.rs"))
        && prod.contains("struct LibSqlMorphoOfferVaultRepo")
        && (prod.contains(".execute_batch(")
            || !prod.contains("TransactionBehavior::Immediate")
            || !prod.contains("parse_u128_base_units")
            || !prod.contains("Ordering::Acquire"))
    {
        emit(
            ctx,
            findings,
            "MORPHO-R197-FC-001",
            Severity::Critical,
            "LibSqlMorphoOfferVaultRepo must use u128 conservation inside Immediate tx and Acquire/Release DDL memoization",
        );
        return true;
    }
    if (ctx.norm.ends_with("routes/provider_offers/morpho_vault.rs")
        || ctx.norm.contains("r197_fc/api_morpho_vault.rs"))
        && prod.contains("fn upsert_offer_funding_vault")
        && (!prod.contains("fetch_vault_v2_state") || prod.contains("max_deposit"))
    {
        emit(
            ctx,
            findings,
            "MORPHO-R197-FC-001",
            Severity::High,
            "upsert_offer_funding_vault must verify withdrawable_assets via fetch_vault_v2_state (never Vault V2 maxDeposit=0)",
        );
        return true;
    }
    false
}

fn check_pressure_r197(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("services/provider_settlement.rs")
        || ctx.norm.contains("r197_fc/provider_settlement.rs"))
        && prod.contains("fn load_settlement_account")
        && !prod.contains("ensure_settlement_tables_cached")
    {
        emit(
            ctx,
            findings,
            "PRESSURE-R197-FC-003",
            Severity::High,
            "provider_settlement.rs must memoize DDL via ensure_settlement_tables_cached instead of running DDL on every read",
        );
        return;
    }
    if (ctx.norm.ends_with("handlers/otp_claim.rs") || ctx.norm.contains("r197_fc/otp_claim.rs"))
        && prod.contains("fn connect_claim_db")
        && !prod.contains("schema_readiness")
    {
        emit(
            ctx,
            findings,
            "PRESSURE-R197-FC-003",
            Severity::High,
            "otp_claim.rs connect_claim_db must memoize ensure_otp_codes_table via schema_readiness",
        );
        return;
    }
    if (ctx.norm.ends_with("mcp/src/db/x402.rs") || ctx.norm.contains("r197_fc/mcp_x402.rs"))
        && prod.contains("fn verify_and_consume_x402")
        && !prod.contains("ensure_x402_schemas_once")
    {
        emit(
            ctx,
            findings,
            "PRESSURE-R197-FC-003",
            Severity::High,
            "mcp/src/db/x402.rs must memoize x402/audit DDL via ensure_x402_schemas_once",
        );
        return;
    }
    if (ctx.norm.ends_with("jobs/revery_scores_refresh.rs")
        || ctx.norm.contains("r197_fc/revery_refresh.rs"))
        && prod.contains("fn perform_consumer_score_refresh")
        && !prod.contains("resolve_pooled_conn")
    {
        emit(
            ctx,
            findings,
            "PRESSURE-R197-FC-003",
            Severity::High,
            "revery_scores_refresh.rs must split-lease DB connections around external HTTP calls",
        );
        return;
    }
    if (ctx.norm.ends_with("usecases/scores_dp_ledger.rs")
        || ctx.norm.contains("r197_fc/scores_dp_ledger.rs"))
        && prod.contains("struct ScoreDpLedgerStore")
        && (!prod.contains("LruCache") || prod.contains("rounds_by_user"))
    {
        emit(
            ctx,
            findings,
            "PRESSURE-R197-FC-003",
            Severity::High,
            "ScoreDpLedgerStore must unify rounds/odometer/cap inside a single Mutex<LruCache>",
        );
        return;
    }
    if ((ctx.norm.ends_with("shared-wiring/src/idempotency.rs")
        || ctx.norm.contains("r197_fc/idempotency.rs"))
        && prod.contains("fn try_acquire")
        && !prod.contains("MAX_IN_FLIGHT_IDEMPOTENCY"))
        || ((ctx.norm.ends_with("x402/handlers/core.rs")
            || ctx.norm.contains("r197_fc/x402_core.rs"))
            && prod.contains("fn try_acquire")
            && !prod.contains("MAX_IN_FLIGHT_X402"))
        || ((ctx.norm.ends_with("usecases/ucp/identity.rs")
            || ctx.norm.contains("r197_fc/ucp_identity.rs"))
            && prod.contains("in_flight_links")
            && !prod.contains("MAX_IN_FLIGHT_UCP_LINKS"))
    {
        emit(
            ctx,
            findings,
            "PRESSURE-R197-FC-003",
            Severity::High,
            "In-flight single-flight registries must enforce explicit MAX_IN_FLIGHT_* capacity ceilings",
        );
    }
}
