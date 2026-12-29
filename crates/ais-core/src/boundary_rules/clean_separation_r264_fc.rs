use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round264_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    if (ctx.norm.ends_with("db/tradeline/crud.rs")
        || ctx.norm.contains("r264_fc/tradeline_crud.rs"))
        && prod.contains("UPDATE accounts SET")
        && !prod.contains("rows_affected == 0")
    {
        findings.push(make_finding(
            "TRADELINE-NO-SILENT-UPDATE-AND-PARSER-CCN-R264-FC-001",
            Severity::High,
            "LibSqlTradelineRepo::update must reject rows_affected == 0 on user mismatch instead of silently succeeding",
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
            check_round264_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r264_fc_rules() {
        assert!(run(
            "relocated/r264_fc/tradeline_crud.rs",
            "async fn update() { conn.execute(\"UPDATE accounts SET x = 1 WHERE id = ? AND user_id = ?\", ()).await?; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "TRADELINE-NO-SILENT-UPDATE-AND-PARSER-CCN-R264-FC-001"));
    }
}
