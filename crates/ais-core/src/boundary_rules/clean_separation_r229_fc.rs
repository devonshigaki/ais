use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round229_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
    {
        return;
    }
    if (ctx.norm.ends_with("shared-lib/src/tenant.ts") || ctx.norm.contains("r229_fc/tenant.ts"))
        && ctx.raw.contains("class TenantManager")
        && (!ctx.raw.contains("MAX_TRACKED_TENANTS") || !ctx.raw.contains("MAX_KEYS_PER_TENANT"))
    {
        findings.push(make_finding(
            "SHARED-LIB-SINGLETON-MAP-BOUNDS-R229-FC-001",
            Severity::High,
            "TenantManager must enforce MAX_TRACKED_TENANTS and MAX_KEYS_PER_TENANT FIFO eviction caps",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("shared-lib/src/rbac.ts") || ctx.norm.contains("r229_fc/rbac.ts"))
        && ctx.raw.contains("class RBAC")
        && !ctx.raw.contains("MAX_TRACKED_RBAC_USERS")
    {
        findings.push(make_finding(
            "SHARED-LIB-SINGLETON-MAP-BOUNDS-R229-FC-001",
            Severity::High,
            "RBAC singleton must enforce MAX_TRACKED_RBAC_USERS FIFO eviction cap",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if let Some(prod) = ctx.rust_prod.as_deref() {
        if (ctx.norm.ends_with("profile/validation/plaid.rs")
            || ctx.norm.contains("r229_fc/name_match.rs"))
            && prod.contains("fn validate_name_match")
            && prod.contains(".replace(\"  \", \" \")")
        {
            findings.push(make_finding(
                "PLAID-NAME-MATCH-MULTISPACE-NORM-R229-FC-002",
                Severity::Medium,
                "validate_name_match must tokenize via split_whitespace() instead of single-pass .replace(\"  \", \" \")",
                ctx.file.to_path_buf(),
                1,
            ));
        }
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
            check_round229_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r229_fc_rules() {
        assert!(run(
            "relocated/r229_fc/tenant.ts",
            "class TenantManager { private tenantData = new Map(); }\n"
        )
        .iter()
        .any(|f| f.rule_code == "SHARED-LIB-SINGLETON-MAP-BOUNDS-R229-FC-001"));
        assert!(run(
            "relocated/r229_fc/name_match.rs",
            "pub fn validate_name_match(s: &str) -> String { s.replace(\"  \", \" \") }\n"
        )
        .iter()
        .any(|f| f.rule_code == "PLAID-NAME-MATCH-MULTISPACE-NORM-R229-FC-002"));
    }
}
