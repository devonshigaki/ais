use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round231_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    if (ctx.norm.ends_with("engine-ports/src/authentication.rs")
        || ctx.norm.contains("r231_fc/mfa_port.rs"))
        && prod.contains("async fn try_consume_totp_step")
        && prod.contains("Ok(true)")
    {
        findings.push(make_finding(
            "MFA-TOTP-PORT-NO-FAILOPEN-DEFAULT-R231-FC-001",
            Severity::Critical,
            "MfaRepository::try_consume_totp_step must not default to Ok(true) (fail-open replay bypass)",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("engine-ports/src/governance.rs")
        || ctx.norm.contains("r231_fc/gov_port.rs"))
        && prod.contains("async fn claim_ballot_constituents")
        && prod.contains("Ok(())")
    {
        findings.push(make_finding(
            "PORT-NO-SILENT-DEFAULT-STUB-R231-FC-002",
            Severity::High,
            "VoteRepo::claim_ballot_constituents must not provide a silent Ok(()) default body",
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
            check_round231_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r231_fc_rules() {
        assert!(run(
            "relocated/r231_fc/mfa_port.rs",
            "pub trait MfaRepository { async fn try_consume_totp_step(&self) -> Result<bool> { Ok(true) } }\n"
        )
        .iter()
        .any(|f| f.rule_code == "MFA-TOTP-PORT-NO-FAILOPEN-DEFAULT-R231-FC-001"));
    }
}
