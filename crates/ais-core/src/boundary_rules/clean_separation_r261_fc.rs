use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round261_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    if (ctx.norm.ends_with("provider_completion.rs")
        || ctx.norm.contains("r261_fc/provider_completion.rs"))
        && prod.contains("user_profile_repo.list(")
    {
        findings.push(make_finding(
            "ADMIN-BOOTSTRAP-NO-TRUNCATED-LIST-R261-FC-001",
            Severity::Critical,
            "Provider onboarding must call user_profile_repo.has_any_admin() rather than truncated user_profile_repo.list()",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("onboarding/partner/handlers.rs")
        || ctx.norm.contains("r261_fc/partner_handlers.rs"))
        && prod.contains("profile.is_admin = true;")
    {
        findings.push(make_finding(
            "ADMIN-BOOTSTRAP-NO-TRUNCATED-LIST-R261-FC-001",
            Severity::Critical,
            "Partner onboarding must enforce Verified ID and has_any_admin() instead of unconditional profile.is_admin = true",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("db/kilt.rs") || ctx.norm.contains("r261_fc/kilt.rs"))
        && prod.contains("self.find_by_id(&entity.did_uri)")
        && !prod.contains("drop(conn);")
    {
        findings.push(make_finding(
            "ADMIN-BOOTSTRAP-NO-TRUNCATED-LIST-R261-FC-001",
            Severity::High,
            "LibSqlKiltDidRepo::create must drop(conn) before calling self.find_by_id() to prevent nested pool deadlock",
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
            check_round261_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r261_fc_rules() {
        assert!(run(
            "relocated/r261_fc/provider_completion.rs",
            "async fn f() { state.user_profile_repo.list(None).await; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "ADMIN-BOOTSTRAP-NO-TRUNCATED-LIST-R261-FC-001"));
        assert!(run(
            "relocated/r261_fc/partner_handlers.rs",
            "async fn f() { profile.is_admin = true; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "ADMIN-BOOTSTRAP-NO-TRUNCATED-LIST-R261-FC-001"));
    }
}
