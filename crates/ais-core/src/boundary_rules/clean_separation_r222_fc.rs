use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round222_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    check_signed_limit_totality_r222(ctx, prod, findings);
    check_pool_deadlock_and_batch_r222(ctx, prod, findings);
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_signed_limit_totality_r222(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let in_db = ctx.norm.contains("apps/product/adapters/src/db/")
        || ctx.norm.contains("r222_fc/signed_limit_repo.rs");
    if !in_db {
        return;
    }
    let has_limit_sql = prod.contains("LIMIT ?") || prod.contains("LIMIT ?1");
    let has_runtime_clamp = prod.contains("limit.clamp(") || prod.contains("if limit <= 0");
    let has_debug_only_limit = (prod.contains("debug_assert!(limit > 0") && !has_runtime_clamp)
        || prod.contains("(limit as usize).min(");
    if has_limit_sql && has_debug_only_limit {
        emit(
            ctx,
            findings,
            "SQLITE-WORKSPACE-SIGNED-LIMIT-TOTALITY-R222-FC-001",
            Severity::High,
            "Signed SQLite LIMIT must be rejected/clamped at runtime (never debug_assert!(limit > 0) or (limit as usize).min(...))",
        );
    }
}

fn check_pool_deadlock_and_batch_r222(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if (ctx.norm.ends_with("db/pool/impls.rs") || ctx.norm.contains("r222_fc/pool_impls.rs"))
        && prod.contains("async fn create_pooled_connection")
        && !prod.contains("execute_batch(")
    {
        emit(
            ctx,
            findings,
            "DB-POOL-NO-NESTED-ACQUIRE-AND-BATCH-PRAGMAS-R222-FC-002",
            Severity::High,
            "ConnectionPool::create_pooled_connection must batch non-fatal tuning PRAGMAs via execute_batch",
        );
    }
    if (ctx.norm.ends_with("db/users/rest.rs") || ctx.norm.contains("r222_fc/users_rest.rs"))
        && prod.contains("async fn update_user")
        && prod.contains("self.get_by_id(id)")
        && !prod.contains("drop(conn);")
    {
        emit(
            ctx,
            findings,
            "DB-POOL-NO-NESTED-ACQUIRE-AND-BATCH-PRAGMAS-R222-FC-002",
            Severity::High,
            "LibSqlUserRepo::update_user must drop(conn) before re-acquiring a pool permit in self.get_by_id(id)",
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
            check_round222_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r222_fc_rules() {
        assert!(run(
            "relocated/r222_fc/signed_limit_repo.rs",
            "async fn q(limit: i64) { debug_assert!(limit > 0); let _ = \"LIMIT ? OFFSET ?\"; let _ = (limit as usize).min(1000); }\n"
        )
        .iter()
        .any(|f| f.rule_code == "SQLITE-WORKSPACE-SIGNED-LIMIT-TOTALITY-R222-FC-001"));
        assert!(run(
            "relocated/r222_fc/pool_impls.rs",
            "async fn create_pooled_connection() { conn.execute(\"PRAGMA journal_mode = WAL;\", ()).await; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "DB-POOL-NO-NESTED-ACQUIRE-AND-BATCH-PRAGMAS-R222-FC-002"));
        assert!(run(
            "relocated/r222_fc/users_rest.rs",
            "async fn update_user() { let conn = acquire(); self.get_by_id(id).await; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "DB-POOL-NO-NESTED-ACQUIRE-AND-BATCH-PRAGMAS-R222-FC-002"));
    }
}
