use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round347_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    let rule = "REPORT-REPO-MEMOIZED-DDL-AND-ZERO-SCAN-SUMMARIES-R347-FC-001";
    if (ctx.norm.ends_with("db/report_repo/mod.rs") || ctx.norm.contains("r347_fc/report_repo.rs"))
        && prod.contains("async fn ensure_tables")
        && !prod.contains("is_schema_initialized")
    {
        findings.push(make_finding(
            rule,
            Severity::High,
            "LibSqlReportRepo::ensure_tables must memoize schema initialization via ConnectionPool::is_schema_initialized",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("db/libsql/staging/src/anchor_log.rs")
        || ctx.norm.contains("r347_fc/anchor_log.rs"))
        && prod.contains("pub async fn backfill_legacy_approval_hashes")
        && prod.contains("connect_hardened(")
    {
        findings.push(make_finding(
            rule,
            Severity::High,
            "backfill_legacy_approval_hashes must use split-lease + pooled connect_hardened_arc",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("db/pool/mod.rs") || ctx.norm.contains("r347_fc/pool_mod.rs"))
        && prod.contains("pub fn mark_schema_initialized")
        && !prod.contains("MAX_SCHEMA_MEMO_ENTRIES")
    {
        findings.push(make_finding(
            rule,
            Severity::High,
            "ConnectionPool::mark_schema_initialized must enforce a hard MAX_SCHEMA_MEMO_ENTRIES ceiling after retain",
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
            check_round347_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r347_fc_rules() {
        assert!(run(
            "relocated/r347_fc/report_repo.rs",
            "async fn ensure_tables(&self) -> Result<()> { Ok(()) }\n"
        )
        .iter()
        .any(|f| f.rule_code == "REPORT-REPO-MEMOIZED-DDL-AND-ZERO-SCAN-SUMMARIES-R347-FC-001"));
    }
}
