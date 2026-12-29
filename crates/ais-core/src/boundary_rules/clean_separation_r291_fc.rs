use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round291_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    if (ctx.norm.ends_with("repositories/cost_attribution.rs")
        || ctx.norm.contains("r291_fc/cost_repo.rs"))
        && (prod.contains("ORDER BY created_at ASC")
            || (prod.contains("USAGE_COST_LEDGER_DDL")
                && !prod.contains("idx_usage_cost_ledger_user_created"))
            || (prod.contains("fn query_user_cost_aggregates")
                && !prod.contains("unixepoch(created_at")))
    {
        findings.push(make_finding(
            "COST-LEDGER-SQL-AGG-NO-OLDEST-TRUNCATION-R291-FC-001",
            Severity::Critical,
            "Cost attribution repository must aggregate via UTC-normalized SQL unixepoch(created_at) with idx_usage_cost_ledger_user_created and never truncate oldest rows ASC",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("usecases/cost_attribution.rs")
        || ctx.norm.contains("r291_fc/cost_usecase.rs"))
        && prod.contains("fn compute_user_moving_cost_inner")
        && (!prod.contains("query_user_cost_aggregates")
            || !prod.contains("cached_active_cost_users"))
    {
        findings.push(make_finding(
            "COST-LEDGER-SQL-AGG-NO-OLDEST-TRUNCATION-R291-FC-001",
            Severity::High,
            "CostAttributionService must use query_user_cost_aggregates and TTL-cached active user counts",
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
            check_round291_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r291_fc_rules() {
        assert!(run(
            "relocated/r291_fc/cost_repo.rs",
            "const Q: &str = \"SELECT * FROM usage_cost_ledger WHERE user_did = ? ORDER BY created_at ASC\";\n"
        )
        .iter()
        .any(|f| f.rule_code == "COST-LEDGER-SQL-AGG-NO-OLDEST-TRUNCATION-R291-FC-001"));
    }
}
