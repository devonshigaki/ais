use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round313_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    let is_corr = ctx.norm.ends_with("correlation/generate/mod.rs")
        || ctx.norm.contains("r313_fc/corr_mod.rs");
    if is_corr
        && prod.contains("DELETE FROM correlation_insights")
        && prod.contains("WHERE EXISTS (")
        && prod.contains("json_each(?1)")
    {
        findings.push(make_finding(
            "ZERO-SCAN-ROWVALUE-TRIM-AND-TTL-R313-FC-001",
            Severity::High,
            "correlation_insights deduplication must use row-value (user_id, title) IN (...) instead of full-scanning WHERE EXISTS (... json_each)",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    let is_revocation = ctx.norm.ends_with("scim/storage/impls/revocation.rs")
        || ctx.norm.ends_with("db/users/mod.rs")
        || ctx.norm.contains("r313_fc/apikey_revoke.rs");
    if is_revocation && prod.contains("FROM api_keys WHERE LOWER(user_email)") {
        findings.push(make_finding(
            "ZERO-SCAN-ROWVALUE-TRIM-AND-TTL-R313-FC-001",
            Severity::High,
            "api_keys email lookup must match idx_api_keys_lower_email verbatim via lower(trim(user_email)) = lower(trim(?1))",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    let is_ttl = ctx.norm.ends_with("ttl_cleanup/src/operations.rs")
        || ctx.norm.contains("r313_fc/ttl_ops.rs");
    if is_ttl && prod.contains("DELETE FROM idempotency_records WHERE created_at < ?") {
        findings.push(make_finding(
            "ZERO-SCAN-ROWVALUE-TRIM-AND-TTL-R313-FC-001",
            Severity::High,
            "idempotency_records TTL delete must prefix status IN ('in_flight', 'completed') to use idx_idempotency_records_status_created",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    let is_prov_dash = ctx.norm.ends_with("provider_dashboard/payments.rs")
        || ctx.norm.contains("r313_fc/prov_dash.rs");
    if is_prov_dash && prod.contains("PRAGMA table_info('payments')") {
        findings.push(make_finding(
            "ZERO-SCAN-ROWVALUE-TRIM-AND-TTL-R313-FC-001",
            Severity::High,
            "provider_dashboard/payments.rs must memoize failure_reason detection per pool instead of running PRAGMA table_info per request",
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
            check_round313_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r313_fc_rules() {
        assert!(run(
            "relocated/r313_fc/apikey_revoke.rs",
            "const Q: &str = \"SELECT id FROM api_keys WHERE LOWER(user_email) = LOWER(?1)\";\n"
        )
        .iter()
        .any(|f| f.rule_code == "ZERO-SCAN-ROWVALUE-TRIM-AND-TTL-R313-FC-001"));
    }
}
