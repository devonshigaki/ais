use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round244_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    if (ctx.norm.ends_with("healthkit/parser/impls/parsing.rs")
        || ctx.norm.contains("r244_fc/hk_parse.rs"))
        && prod.contains("self.max_records.unwrap_or(usize::MAX)")
    {
        findings.push(make_finding(
            "SQLITE-JSON-EACH-HK-CAP-AND-ASYNC-BCRYPT-R244-FC-001",
            Severity::High,
            "HealthKitParser must bound default record counts instead of unwrap_or(usize::MAX)",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("api_keys/helpers.rs")
        || ctx.norm.contains("r244_fc/api_key_helpers.rs"))
        && prod.contains("bcrypt::verify(")
        && !prod.contains("spawn_blocking(")
    {
        findings.push(make_finding(
            "SQLITE-JSON-EACH-HK-CAP-AND-ASYNC-BCRYPT-R244-FC-001",
            Severity::Medium,
            "api_keys/helpers.rs must expose a spawn_blocking async wrapper for bcrypt::verify",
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
            check_round244_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r244_fc_rules() {
        assert!(run(
            "relocated/r244_fc/hk_parse.rs",
            "fn parse_records(&self) { let max = self.max_records.unwrap_or(usize::MAX); }\n"
        )
        .iter()
        .any(|f| f.rule_code == "SQLITE-JSON-EACH-HK-CAP-AND-ASYNC-BCRYPT-R244-FC-001"));
    }
}
