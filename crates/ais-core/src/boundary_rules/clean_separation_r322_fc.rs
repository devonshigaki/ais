use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round322_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    let is_ddl = ctx.norm.ends_with("db/blockiq/mod.rs")
        || ctx.norm.ends_with("db/notifications/mod.rs")
        || ctx.norm.ends_with("db/sso/mod.rs")
        || ctx.norm.contains("schema_manager/")
        || ctx.norm.ends_with("plaid/schema/web3.rs")
        || ctx.norm.ends_with("auth/turso_session.rs")
        || ctx.norm.contains("r322_fc/runtime_ddl.rs");
    let forbidden = [
        "idx_prefs_consumer ON",
        "idx_notifications_user_id ON in_app_notifications",
        "idx_notifications_user_id_legacy",
        "idx_sso_sessions_token ON",
        "idx_user_sso_links_provider_external ON",
        "idx_scim_tokens_hash ON",
        "idx_applications_consumer_id ON",
        "idx_staged_items_user_id ON",
        "idx_provider_staged_items_user_id ON",
        "idx_native_health_staging_user_id ON",
    ];
    if is_ddl && forbidden.iter().any(|tok| prod.contains(tok)) {
        findings.push(make_finding(
            "NO-RUNTIME-SHADOWED-BTREE-INDEX-R322-FC-001",
            Severity::High,
            "Runtime ensure_tables/schema_manager must not recreate prefix-shadowed or UNIQUE-duplicate B-tree indexes",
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
            check_round322_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r322_fc_rules() {
        assert!(run(
            "relocated/r322_fc/runtime_ddl.rs",
            "const S: &str = \"CREATE INDEX IF NOT EXISTS idx_sso_sessions_token ON sso_sessions (session_token)\";\n"
        )
        .iter()
        .any(|f| f.rule_code == "NO-RUNTIME-SHADOWED-BTREE-INDEX-R322-FC-001"));
    }
}
