use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round254_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
        || ctx.norm.ends_with("_tests.rs")
        || ctx.norm.ends_with("/tests.rs")
        || super::should_ignore_fc_path(&ctx.norm, false)
    {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    let in_fc_prod = ctx.norm.contains("apps/product/") || ctx.norm.contains("r254_fc/");
    if !in_fc_prod {
        return;
    }
    // `mcp/src/db/cohort_sql.rs` executes under `sqlite3_set_authorizer` (`sqlite_authorizer.rs`),
    // which intentionally denies virtual tables including `json_each`.
    if !ctx.norm.ends_with("mcp/src/db/cohort_sql.rs")
        && (prod.contains("vec![\"?\";") || prod.contains("IN ({placeholders})"))
    {
        findings.push(make_finding(
            "SQL-NO-DYNAMIC-IN-PLACEHOLDERS-GLOBAL-001",
            Severity::High,
            "Dynamic SQL IN ({placeholders}) construction is forbidden; use static json_each(?1) for single-plan reuse",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if prod.contains("impl CrudRepository<") {
        for fn_body in super::extract_all_rust_fn_spans(prod, None, "list") {
            if fn_body.contains("LIMIT")
                && fn_body.contains("as i64")
                && !fn_body.contains(".clamp(")
                && !fn_body.contains(".min(")
                && !fn_body.contains("anyhow::bail!")
            {
                findings.push(make_finding(
                    "CRUD-LIST-LIMIT-CLAMP-GLOBAL-001",
                    Severity::High,
                    "CrudRepository::list must clamp LIMIT with .clamp(1, 1_000) or .min(...) before casting usize as i64",
                    ctx.file.to_path_buf(),
                    1,
                ));
            }
        }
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
            check_round254_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r254_fc_rules() {
        assert!(run(
            "relocated/r254_fc/repo.rs",
            "fn f() { let sql = format!(\"WHERE id IN ({placeholders})\"); }\n"
        )
        .iter()
        .any(|f| f.rule_code == "SQL-NO-DYNAMIC-IN-PLACEHOLDERS-GLOBAL-001"));
        assert!(run(
            "relocated/r254_fc/crud.rs",
            "impl CrudRepository<X> for R { async fn list(&self, limit: Option<usize>) { let l = limit.unwrap_or(100) as i64; let q = \"SELECT * FROM t LIMIT ?\"; } }\n"
        )
        .iter()
        .any(|f| f.rule_code == "CRUD-LIST-LIMIT-CLAMP-GLOBAL-001"));
        assert!(run(
            "relocated/r254_fc/crud.rs",
            "impl CrudRepository<X> for R { async fn list(&self, limit: Option<usize>) { let l = limit.unwrap_or(100).clamp(1, 1_000) as i64; let q = \"SELECT * FROM t LIMIT ?\"; } }\n"
        )
        .is_empty());
    }
}
