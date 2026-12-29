use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round251_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    if (ctx.norm.ends_with("app/src/services/rewards.rs")
        || ctx.norm.contains("r251_fc/rewards.rs"))
        && prod.contains("fn get_points_balance")
        && (!prod.contains("needs_shared(\"rewards\")")
            || !prod.contains("mark_shared(\"rewards\")"))
    {
        findings.push(make_finding(
            "SQL-HOTPATH-DDL-AND-REAPER-R251-FC-001",
            Severity::High,
            "rewards.rs must memoize DDL via schema_readiness().needs_shared(\"rewards\") and reuse a single connection checkout",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("reports/detail/display.rs") || ctx.norm.contains("r251_fc/display.rs"))
        && prod.contains("ensure_counterparty_ratings_table")
        && !prod.contains("needs_shared(\"counterparty_ratings\")")
    {
        findings.push(make_finding(
            "SQL-HOTPATH-DDL-AND-REAPER-R251-FC-001",
            Severity::High,
            "display.rs must gate ensure_counterparty_ratings_table behind schema_readiness().needs_shared(\"counterparty_ratings\")",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("api/src/services/applications.rs")
        || ctx.norm.contains("r251_fc/applications.rs"))
        && super::extract_all_rust_fn_spans(prod, None, "record_status_history")
            .iter()
            .any(|b| b.contains("Self::ensure_tables(conn).await?;"))
    {
        findings.push(make_finding(
            "SQL-HOTPATH-DDL-AND-REAPER-R251-FC-001",
            Severity::High,
            "applications.rs must use optimistic execute_with_retry instead of unconditional Self::ensure_tables(conn).await?;",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("fl_coordinator/schema.rs") || ctx.norm.contains("r251_fc/fl_schema.rs"))
        && prod.contains("fn ensure_schema_arc")
        && (!prod.contains("Weak<libsql::Database>") || !prod.contains("Arc::ptr_eq"))
    {
        findings.push(make_finding(
            "SQL-HOTPATH-DDL-AND-REAPER-R251-FC-001",
            Severity::High,
            "fl_coordinator/schema.rs must memoize DDL with ABA-safe Weak<libsql::Database> + Arc::ptr_eq",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("api/src/main.rs") || ctx.norm.contains("r251_fc/api_main.rs"))
        && prod.contains("sweep_staging_client.sweep_expired")
        && !prod.contains("cleanup_expired_challenges")
    {
        findings.push(make_finding(
            "SQL-HOTPATH-DDL-AND-REAPER-R251-FC-001",
            Severity::High,
            "api/src/main.rs background sweep must call WebAuthnService::cleanup_expired_challenges()",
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
            check_round251_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r251_fc_rules() {
        assert!(run(
            "relocated/r251_fc/rewards.rs",
            "pub async fn get_points_balance() { ensure_schema(db).await; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "SQL-HOTPATH-DDL-AND-REAPER-R251-FC-001"));
        assert!(run(
            "relocated/r251_fc/rewards.rs",
            "pub async fn get_points_balance() { if db.schema_readiness().needs_shared(\"rewards\") { db.schema_readiness().mark_shared(\"rewards\"); } }\n"
        )
        .is_empty());
    }
}
