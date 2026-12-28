use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round232_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    let is_auth_shred = ctx.norm.ends_with("api/src/middleware/auth/middleware.rs")
        || ctx.norm.ends_with("api/src/middleware/auth/extractor.rs")
        || ctx.norm.ends_with("app/src/middleware/auth/impls.rs")
        || ctx.norm.ends_with("mcp/src/auth.rs")
        || ctx.norm.contains("r232_fc/auth_shred.rs");
    if is_auth_shred
        && prod.contains("is_user_vault_shredded_cached(")
        && !prod.contains("peek_user_vault_shredded_cache(")
    {
        findings.push(make_finding(
            "AUTH-PRE-POOL-SHRED-CACHE-R232-FC-001",
            Severity::High,
            "Auth middleware must check peek_user_vault_shredded_cache() before acquiring a DB pool connection",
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
            check_round232_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r232_fc_rules() {
        assert!(run(
            "relocated/r232_fc/auth_shred.rs",
            "async fn check() { is_user_vault_shredded_cached(&conn, uid).await; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "AUTH-PRE-POOL-SHRED-CACHE-R232-FC-001"));
    }
}
