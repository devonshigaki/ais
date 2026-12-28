use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round218_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
        || super::should_ignore_fc_path(&ctx.norm, false)
    {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    check_limit_clamps_r218(ctx, prod, findings);
    check_split_lease_and_batch_r218(ctx, prod, findings);
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_limit_clamps_r218(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    let is_paginated = ctx.norm.ends_with("audit_trail/repo.rs")
        || ctx.norm.ends_with("report_repo/repo.rs")
        || ctx.norm.ends_with("mcp/src/db/mod.rs")
        || ctx.norm.contains("r218_fc/paged_repo.rs");
    if is_paginated
        && (prod.contains("LIMIT ? OFFSET ?") || prod.contains("async fn list_offers"))
        && (prod.contains("limit as usize") || !prod.contains("if limit <= 0"))
    {
        emit(
            ctx,
            findings,
            "SQLITE-SIGNED-LIMIT-OFFSET-CLAMP-R218-FC-001",
            Severity::High,
            "Paginated SQLite repositories must reject limit <= 0 and clamp limit/offset (no LIMIT -1 scan or negative usize wrap)",
        );
    }
}

fn check_split_lease_and_batch_r218(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if (ctx.norm.ends_with("verified_id/helpers.rs")
        || ctx.norm.contains("r218_fc/verified_id_helpers.rs"))
        && prod.contains("async fn heal_from_issuance_table")
        && !prod.contains("heal_profile_side_binding")
    {
        emit(
            ctx,
            findings,
            "VERIFIED-ID-SPLIT-LEASE-NO-EMAIL-LOG-R218-FC-002",
            Severity::High,
            "heal_from_issuance_table must drop shared DB lease before profile repo calls and scrub raw emails from logs",
        );
    }
    if (ctx.norm.ends_with("staging/finalize.rs") || ctx.norm.contains("r218_fc/finalize.rs"))
        && prod.contains("async fn persist_vault_oauth_credentials_from_raw")
        && !prod.contains("encrypt_vault_credential_tokens_batch")
    {
        emit(
            ctx,
            findings,
            "VAULT-OAUTH-SINGLE-SUBKEY-BATCH-R218-FC-003",
            Severity::High,
            "persist_vault_oauth_credentials_from_raw must seal tokens via single-subkey encrypt_vault_credential_tokens_batch",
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
            check_round218_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r218_fc_rules() {
        assert!(run(
            "relocated/r218_fc/paged_repo.rs",
            "async fn f(limit: i64) { let q = \"LIMIT ? OFFSET ?\"; let _ = limit as usize; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "SQLITE-SIGNED-LIMIT-OFFSET-CLAMP-R218-FC-001"));
        assert!(run(
            "relocated/r218_fc/verified_id_helpers.rs",
            "async fn heal_from_issuance_table() {}\n"
        )
        .iter()
        .any(|f| f.rule_code == "VERIFIED-ID-SPLIT-LEASE-NO-EMAIL-LOG-R218-FC-002"));
        assert!(run(
            "relocated/r218_fc/finalize.rs",
            "async fn persist_vault_oauth_credentials_from_raw() {}\n"
        )
        .iter()
        .any(|f| f.rule_code == "VAULT-OAUTH-SINGLE-SUBKEY-BATCH-R218-FC-003"));
    }
}
