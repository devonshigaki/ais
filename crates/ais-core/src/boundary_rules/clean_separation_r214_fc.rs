use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round214_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
    {
        return;
    }
    if check_vault_js_r214(ctx, findings) || super::should_ignore_fc_path(&ctx.norm, false) {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    check_scim_sql_and_hrana_r214(ctx, prod, findings);
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_vault_js_r214(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) -> bool {
    if (ctx.norm.ends_with("static/js/vault-backup.js")
        || ctx.norm.contains("r214_fc/vault_backup.js"))
        && ctx.raw.contains("async function unsealVaultBackupEnvelope")
        && (!ctx.raw.contains("MAX_SEALED_B64_CHARS") || !ctx.raw.contains("zeroizeBytes"))
    {
        emit(
            ctx,
            findings,
            "VAULT-JS-OUTER-ZEROIZE-64MIB-CAP-AND-PARALLEL-COL-ZK-R214-FC-003",
            Severity::High,
            "vault-backup.js must cap sealed Base64 size via MAX_SEALED_B64_CHARS and zeroize keyBytes via outer try/finally zeroizeBytes",
        );
        return true;
    }
    if (ctx.norm.ends_with("static/js/vault-zk-codec.js")
        || ctx.norm.contains("r214_fc/vault_zk_codec.js"))
        && ctx
            .raw
            .contains("export async function sealRowForZeroKnowledgeCloud")
        && !ctx.raw.contains("mapChunkedConcurrent(targetCols")
    {
        emit(
            ctx,
            findings,
            "VAULT-JS-OUTER-ZEROIZE-64MIB-CAP-AND-PARALLEL-COL-ZK-R214-FC-003",
            Severity::Medium,
            "vault-zk-codec.js must parallelize column seal/unseal via bounded mapChunkedConcurrent(targetCols, ...)",
        );
        return true;
    }
    false
}

fn check_scim_sql_and_hrana_r214(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("scim/types/storage.rs") || ctx.norm.contains("r214_fc/scim_storage.rs"))
        && prod.contains("impl ScimStorage for InMemoryScimStorage")
        && (!prod.contains("check_tenant_username_available")
            || !prod.contains("dedup_and_cap_group_members")
            || !prod.contains("!users.contains_key(&key)"))
    {
        emit(
            ctx,
            findings,
            "SCIM-PUT-404-PATCH-UNIQUENESS-AND-BOUNDED-LINEAR-MEMBERS-R214-FC-001",
            Severity::High,
            "InMemoryScimStorage must return 404 on PUT missing key, enforce userName uniqueness on PATCH, and dedup/cap group members linearly",
        );
        return;
    }
    if (ctx.norm.ends_with("sql_validator/mod.rs") || ctx.norm.contains("r214_fc/sql_validator.rs"))
        && prod.contains("fn split_statements_outside_quotes")
        && !prod.contains("enum SqlScanMode")
    {
        emit(
            ctx,
            findings,
            "SQL-SPLITTER-COMMENT-DFA-AND-SSRF-V6-LOW-CCN-R214-FC-002",
            Severity::High,
            "split_statements_outside_quotes must use comment-aware SqlScanMode DFA to prevent apostrophe-in-comment quote desync",
        );
        return;
    }
    if (ctx.norm.ends_with("routes/turso_sync.rs") || ctx.norm.contains("r214_fc/turso_sync.rs"))
        && prod.contains("fn format_single_hrana_arg")
        && !prod.contains("n.is_finite()")
    {
        emit(
            ctx,
            findings,
            "SQL-SPLITTER-COMMENT-DFA-AND-SSRF-V6-LOW-CCN-R214-FC-002",
            Severity::Medium,
            "format_single_hrana_arg must coerce non-finite f64 values (NaN/Inf) to Hrana null",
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
            check_round214_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r214_fc_rules_positive_and_negative() {
        assert!(run(
            "relocated/r214_fc/scim_storage.rs",
            "impl ScimStorage for InMemoryScimStorage {}\n"
        )
        .iter()
        .any(|f| f.rule_code
            == "SCIM-PUT-404-PATCH-UNIQUENESS-AND-BOUNDED-LINEAR-MEMBERS-R214-FC-001"));
        assert!(run(
            "relocated/r214_fc/sql_validator.rs",
            "pub fn split_statements_outside_quotes(sql: &str) -> Vec<&str> { vec![] }\n"
        )
        .iter()
        .any(|f| f.rule_code == "SQL-SPLITTER-COMMENT-DFA-AND-SSRF-V6-LOW-CCN-R214-FC-002"));
        assert!(
            run(
                "relocated/r214_fc/vault_backup.js",
                "async function unsealVaultBackupEnvelope() {}\n"
            )
            .iter()
            .any(|f| f.rule_code
                == "VAULT-JS-OUTER-ZEROIZE-64MIB-CAP-AND-PARALLEL-COL-ZK-R214-FC-003")
        );
        assert!(run(
            "relocated/r214_fc/sql_validator.rs",
            "enum SqlScanMode { Normal } pub fn split_statements_outside_quotes(sql: &str) -> Vec<&str> { vec![] }\n"
        )
        .is_empty());
    }
}
