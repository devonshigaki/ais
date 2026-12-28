use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round241_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    let in_fc_app = ctx.norm.contains("apps/product/") || ctx.norm.contains("r241_fc/");
    if in_fc_app
        && prod.contains("if let Ok(sconn) = state.user_db_service.connect_shared_hardened().await")
        && prod.contains("is_user_vault_shredded_cached(")
    {
        findings.push(make_finding(
            "SHRED-CHECK-FAIL-CLOSED-AND-PRE-POOL-PEEK-R241-FC-001",
            Severity::Critical,
            "Vault shred check must check peek_user_vault_shredded_cache() first and fail closed on shared DB error (never if let Ok(sconn))",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("api/src/routes/embed/handlers.rs")
        || ctx.norm.contains("r241_fc/embed_handlers.rs"))
        && prod.contains("extract_and_verify_active_embed_token")
        && !prod.contains("StatusCode::SERVICE_UNAVAILABLE")
    {
        findings.push(make_finding(
            "SHRED-CHECK-FAIL-CLOSED-AND-PRE-POOL-PEEK-R241-FC-001",
            Severity::High,
            "Embed shred verification must return 503 SERVICE_UNAVAILABLE on DB pool failure (never retry-storming 401)",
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
            check_round241_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r241_fc_rules() {
        assert!(run(
            "relocated/r241_fc/dsar.rs",
            "async fn f() { if let Ok(sconn) = state.user_db_service.connect_shared_hardened().await { is_user_vault_shredded_cached(&sconn, uid).await; } }\n"
        )
        .iter()
        .any(|f| f.rule_code == "SHRED-CHECK-FAIL-CLOSED-AND-PRE-POOL-PEEK-R241-FC-001"));
    }
}
