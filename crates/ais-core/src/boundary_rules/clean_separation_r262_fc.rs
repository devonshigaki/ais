use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round262_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    let in_fc_prod = ctx.norm.contains("apps/product/") || ctx.norm.contains("r262_fc/");
    if in_fc_prod
        && prod.contains("impl PaginatedRepository<")
        && (prod.contains("pagination.limit() as i64")
            || prod.contains("pagination.offset() as i64"))
    {
        findings.push(make_finding(
            "PAGINATION-SATURATING-AND-CLAMPED-GLOBAL-R262-FC-001",
            Severity::High,
            "PaginatedRepository must use pagination.clamped_limit_i64(...) / clamped_offset_i64(...) instead of raw `as i64`",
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
            check_round262_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r262_fc_rules() {
        assert!(run(
            "relocated/r262_fc/paginated.rs",
            "impl PaginatedRepository<X> for R { async fn list_paginated(&self, pagination: Pagination) { let l = pagination.limit() as i64; } }\n"
        )
        .iter()
        .any(|f| f.rule_code == "PAGINATION-SATURATING-AND-CLAMPED-GLOBAL-R262-FC-001"));
        assert!(run(
            "relocated/r262_fc/paginated.rs",
            "impl PaginatedRepository<X> for R { async fn list_paginated(&self, pagination: Pagination) { let l = pagination.clamped_limit_i64(1_000); } }\n"
        )
        .is_empty());
    }
}
