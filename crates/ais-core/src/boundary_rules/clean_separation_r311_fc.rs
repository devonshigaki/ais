use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round311_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    let is_mcp_x402 =
        ctx.norm.ends_with("mcp/src/db/x402.rs") || ctx.norm.contains("r311_fc/mcp_x402.rs");
    if is_mcp_x402
        && prod.contains("fn resolve_owned_payment_nullifiers_tx")
        && !prod.contains("crypto_payment_intents")
    {
        findings.push(make_finding(
            "DUAL-ALIAS-PAYMENT-AND-SCOPED-AUTH-R311-FC-001",
            Severity::Critical,
            "mcp x402 resolver must verify settled crypto_payment_intents and consume both payment_id and LOWER(tx_hash) aliases",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    let is_data_req =
        ctx.norm.ends_with("db/data_requests.rs") || ctx.norm.contains("r311_fc/data_requests.rs");
    if is_data_req
        && prod.contains("pub async fn mark_paid")
        && !prod.contains("resolve_settled_payment_aliases_for_payer")
    {
        findings.push(make_finding(
            "DUAL-ALIAS-PAYMENT-AND-SCOPED-AUTH-R311-FC-001",
            Severity::Critical,
            "data_requests::mark_paid must resolve and consume all canonical payment aliases (external_id/settlement_id and payment_id/lower(tx_hash)) atomically",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    let is_mcp_auth =
        ctx.norm.ends_with("mcp/src/auth.rs") || ctx.norm.contains("r311_fc/mcp_auth.rs");
    if is_mcp_auth
        && prod.contains("pub async fn mcp_auth_middleware")
        && prod.contains("find_api_key_by_hash(")
        && !prod.contains("find_api_key_by_hash_cached(")
    {
        findings.push(make_finding(
            "DUAL-ALIAS-PAYMENT-AND-SCOPED-AUTH-R311-FC-001",
            Severity::High,
            "mcp_auth_middleware must use bounded per-Db find_api_key_by_hash_cached to prevent stateless JSON-RPC DB floods",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    let is_turso_sync =
        ctx.norm.ends_with("routes/turso_sync.rs") || ctx.norm.contains("r311_fc/turso_sync.rs");
    if is_turso_sync
        && prod.contains("fn fetch_pilot_cloud_opt_in")
        && !prod.contains("peek_server_pilot_cloud_opt_in_cache")
    {
        findings.push(make_finding(
            "DUAL-ALIAS-PAYMENT-AND-SCOPED-AUTH-R311-FC-001",
            Severity::High,
            "turso_sync::fetch_pilot_cloud_opt_in must peek pilot_consent_cache before acquiring a shared DB pool connection",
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
            check_round311_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r311_fc_rules() {
        assert!(run(
            "relocated/r311_fc/mcp_x402.rs",
            "async fn resolve_owned_payment_nullifiers_tx() { /* only crypto_payments */ }\n"
        )
        .iter()
        .any(|f| f.rule_code == "DUAL-ALIAS-PAYMENT-AND-SCOPED-AUTH-R311-FC-001"));
    }
}
