use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

fn has_reentrant_pool_acquire(prod: &str) -> bool {
    for fn_body in super::extract_all_rust_fn_spans(prod, None, "create_engagement")
        .into_iter()
        .chain(super::extract_all_rust_fn_spans(
            prod,
            None,
            "update_engagement",
        ))
        .chain(super::extract_all_rust_fn_spans(
            prod,
            None,
            "create_preferences",
        ))
        .chain(super::extract_all_rust_fn_spans(
            prod,
            None,
            "update_preferences",
        ))
        .chain(super::extract_all_rust_fn_spans(
            prod,
            None,
            "create_session",
        ))
        .chain(super::extract_all_rust_fn_spans(
            prod,
            None,
            "update_team_impl",
        ))
        .chain(super::extract_all_rust_fn_spans(
            prod,
            None,
            "add_member_impl",
        ))
        .chain(super::extract_all_rust_fn_spans(
            prod,
            None,
            "update_member_role_impl",
        ))
        .chain(super::extract_all_rust_fn_spans(
            prod,
            None,
            "suspend_member_impl",
        ))
        .chain(super::extract_all_rust_fn_spans(
            prod,
            None,
            "reactivate_member_impl",
        ))
    {
        let acquires = fn_body.contains("acquire_connection().await");
        let calls_nested = fn_body.contains("self.find_by_id(")
            || fn_body.contains("self.get_by_id(")
            || fn_body.contains("self.get_session_by_share_token_hash(")
            || fn_body.contains("self.get_team_by_id(")
            || fn_body.contains("self.get_member(");
        if acquires && calls_nested && !fn_body.contains("drop(conn);") {
            return true;
        }
    }
    false
}

pub(super) fn check_round271_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    if (ctx.norm.ends_with("db/pool/mod.rs") || ctx.norm.contains("r271_fc/pool_mod.rs"))
        && prod.contains("pub(crate) state: Mutex<PoolState>")
    {
        findings.push(make_finding(
            "POOL-STATE-SYNC-MUTEX-INLINE-DROP-R271-FC-001",
            Severity::Critical,
            "ConnectionPool::state must use std::sync::Mutex (StdMutex) so autocommit PooledConnection::drop checks in synchronously with zero spawned permit-holding tasks",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    let in_db = ctx.norm.contains("apps/product/adapters/src/db/") || ctx.norm.contains("r271_fc/");
    if in_db && has_reentrant_pool_acquire(prod) {
        findings.push(make_finding(
            "POOL-NO-REENTRANT-CONN-HOLD-GLOBAL-R271-FC-001",
            Severity::Critical,
            "Repository method must drop(conn) before calling nested self.<repo_method>().await to prevent pool hold-and-wait deadlock",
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
            check_round271_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r271_fc_rules() {
        assert!(run(
            "relocated/r271_fc/pool_mod.rs",
            "pub struct ConnectionPool { pub(crate) state: Mutex<PoolState> }\n"
        )
        .iter()
        .any(|f| f.rule_code == "POOL-STATE-SYNC-MUTEX-INLINE-DROP-R271-FC-001"));
        assert!(run(
            "relocated/r271_fc/repo.rs",
            "async fn create_engagement(&self) { let conn = self.executor.acquire_connection().await?; self.find_by_id(&id).await?; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "POOL-NO-REENTRANT-CONN-HOLD-GLOBAL-R271-FC-001"));
        assert!(run(
            "relocated/r271_fc/repo.rs",
            "async fn create_engagement(&self) { let conn = self.executor.acquire_connection().await?; drop(conn); self.find_by_id(&id).await?; }\n"
        )
        .is_empty());
    }
}
