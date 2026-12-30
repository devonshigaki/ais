use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round364_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    let rule = "DISJOINT-INDEXED-REPORTS-LIST-R364-FC-001";
    if (ctx.norm.ends_with("api/src/services/reports.rs")
        || ctx.norm.contains("r364_fc/reports.rs"))
        && super::extract_all_rust_fn_spans(prod, None, "list_for_user")
            .iter()
            .any(|span| span.contains("OR (owner_user_id IS NULL AND user_id"))
    {
        findings.push(make_finding(
            rule,
            Severity::Medium,
            "ReportsService::list_for_user must use disjoint indexed owner/legacy queries instead of cross-column OR sorting",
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
            check_round364_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r364_fc_rules() {
        assert!(run(
            "relocated/r364_fc/reports.rs",
            "pub async fn list_for_user() { let _ = \"WHERE owner_user_id = ?1 OR (owner_user_id IS NULL AND user_id = ?2)\"; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "DISJOINT-INDEXED-REPORTS-LIST-R364-FC-001"));
    }
}
