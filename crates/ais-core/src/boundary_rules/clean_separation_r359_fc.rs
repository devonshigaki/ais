use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round359_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    let rule = "WEBHOOK-STATS-INTERNAL-RBAC-AND-FAILCLOSED-RESTORE-R359-FC-001";
    if (ctx.norm.ends_with("webhooks/handlers.rs")
        || ctx.norm.contains("r359_fc/webhook_handlers.rs"))
        && prod.contains("pub async fn get_webhook_stats")
        && !prod.contains("user_is_internal")
    {
        findings.push(make_finding(
            rule,
            Severity::High,
            "get_webhook_stats must require RoleExtractor and user_is_internal (matching sibling /api/webhooks/* routes)",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("services/vault_backup.rs")
        || ctx.norm.contains("r359_fc/vault_backup.rs"))
        && prod.contains("pub async fn restore_vault_backup")
        && (!prod.contains("verify_anti_rollback_with_tip_result")
            || !prod.contains("install_restored_local_vault"))
    {
        findings.push(make_finding(
            rule,
            Severity::Critical,
            "restore_vault_backup must fail closed on anti-rollback DB errors and atomically install the verified vault snapshot",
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
            check_round359_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r359_fc_rules() {
        assert!(run(
            "relocated/r359_fc/webhook_handlers.rs",
            "pub async fn get_webhook_stats(State(state): State<AppState>) { let _ = state; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "WEBHOOK-STATS-INTERNAL-RBAC-AND-FAILCLOSED-RESTORE-R359-FC-001"));
    }
}
