use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round369_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    let rule = "NO-REPORT-LIST-FULL-BLOB-OR-INSERT-REREAD-R369-FC-001";
    if (ctx.norm.ends_with("services/report_persistence.rs")
        || ctx.norm.contains("r369_fc/report_persistence.rs"))
        && prod.contains("report_service.get_report(")
    {
        findings.push(make_finding(
            rule,
            Severity::Medium,
            "report_persistence.rs must compute completion scores before INSERT (zero post-insert SELECT * blob re-read)",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("consumer/reports/list.rs")
        || ctx.norm.contains("r369_fc/reports_list.rs"))
        && prod.contains("report_service.get_user_reports(")
    {
        findings.push(make_finding(
            rule,
            Severity::Medium,
            "consumer/reports/list.rs must use narrow list_consumer_report_cards projection instead of full-blob get_user_reports",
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
            check_round369_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r369_fc_rules() {
        assert!(run(
            "relocated/r369_fc/reports_list.rs",
            "async fn load_reports() { let _ = state.report_service.get_user_reports(1, 0, 50).await; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "NO-REPORT-LIST-FULL-BLOB-OR-INSERT-REREAD-R369-FC-001"));
    }
}
