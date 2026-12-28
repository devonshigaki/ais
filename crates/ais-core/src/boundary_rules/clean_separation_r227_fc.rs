use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round227_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    if (ctx.norm.ends_with("services/account_deletion.rs")
        || ctx.norm.contains("r227_fc/account_deletion.rs"))
        && prod.contains("async fn execute_full_account_deletion")
        && (!prod.contains("drop(shared_conn);") || !prod.contains(".chunks(4)"))
    {
        findings.push(make_finding(
            "GDPR-WEB-SPLIT-LEASE-AND-CHUNKED-REVOCATION-R227-FC-001",
            Severity::High,
            "execute_full_account_deletion must drop(shared_conn) before external I/O and execute erasure loops in .chunks(4) waves",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("services/credential_vault.rs")
        || ctx.norm.contains("r227_fc/credential_vault.rs"))
        && prod.contains("async fn send_oauth_revocations_http")
        && !prod.contains(".chunks(4)")
    {
        findings.push(make_finding(
            "GDPR-WEB-SPLIT-LEASE-AND-CHUNKED-REVOCATION-R227-FC-001",
            Severity::High,
            "credential_vault upstream OAuth/Plaid revocation loops must run in bounded .chunks(4) waves",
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
            check_round227_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r227_fc_rules() {
        assert!(run(
            "relocated/r227_fc/account_deletion.rs",
            "pub async fn execute_full_account_deletion() { let shared_conn = acquire().await; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "GDPR-WEB-SPLIT-LEASE-AND-CHUNKED-REVOCATION-R227-FC-001"));
        assert!(run(
            "relocated/r227_fc/credential_vault.rs",
            "async fn send_oauth_revocations_http() { for i in tokens { send(i).await; } }\n"
        )
        .iter()
        .any(|f| f.rule_code == "GDPR-WEB-SPLIT-LEASE-AND-CHUNKED-REVOCATION-R227-FC-001"));
    }
}
