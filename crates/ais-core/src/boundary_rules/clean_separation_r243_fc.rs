use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round243_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    if (ctx.norm.contains("apps/product/adapters/src/db/") || ctx.norm.contains("r243_fc/"))
        && prod.contains("let limit = limit.unwrap_or(1000) as i64;")
    {
        findings.push(make_finding(
            "CRUD-REPO-NO-UNCLAMPED-USIZE-I64-AND-IMMUTABLE-AUDIT-R243-FC-001",
            Severity::High,
            "CrudRepository::list must clamp Option<usize> limits (.clamp(1, 1_000) as i64) to prevent usize::MAX -> -1 SQLite dumps",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("db/audit_trail/crud.rs")
        || ctx.norm.contains("r243_fc/audit_trail_crud.rs"))
        && prod.contains("DELETE FROM audit_trails")
    {
        findings.push(make_finding(
            "CRUD-REPO-NO-UNCLAMPED-USIZE-I64-AND-IMMUTABLE-AUDIT-R243-FC-001",
            Severity::Critical,
            "audit_trails is an immutable hash-chained ledger; LibSqlAuditTrailRepo::delete must fail closed",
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
            check_round243_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r243_fc_rules() {
        assert!(run(
            "relocated/r243_fc/crud.rs",
            "async fn list(limit: Option<usize>) { let limit = limit.unwrap_or(1000) as i64; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "CRUD-REPO-NO-UNCLAMPED-USIZE-I64-AND-IMMUTABLE-AUDIT-R243-FC-001"));
    }
}
