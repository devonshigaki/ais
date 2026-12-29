use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round283_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    if (ctx.norm.ends_with("db/governance/vote.rs") || ctx.norm.contains("r283_fc/vote.rs"))
        && prod.contains("INTO governance_votes")
        && prod.contains("DO UPDATE SET")
        && !prod.contains("governance_votes.voter_id = excluded.voter_id")
    {
        findings.push(make_finding(
            "GOVERNANCE-VOTE-OWNER-AND-LEDGER-R283-FC-001",
            Severity::Critical,
            "governance_votes ON CONFLICT DO UPDATE must guard voter_id and proposal_id ownership",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("db/governance/treasury.rs") || ctx.norm.contains("r283_fc/treasury.rs"))
        && prod.contains("INTO governance_treasury_transactions")
        && prod
            .split_once("DO UPDATE SET")
            .is_some_and(|(_, after_set)| {
                let set_clause = after_set
                    .split_once("WHERE ")
                    .map_or(after_set, |(before_where, _)| before_where);
                set_clause.contains("amount = excluded.amount")
            })
    {
        findings.push(make_finding(
            "GOVERNANCE-VOTE-OWNER-AND-LEDGER-R283-FC-001",
            Severity::Critical,
            "governance_treasury_transactions upsert must not overwrite committed ledger amount",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("db/governance/proposal.rs")
        || ctx.norm.ends_with("db/governance/delegation.rs")
        || ctx.norm.ends_with("db/compliance/crud.rs")
        || ctx.norm.contains("r283_fc/ledger.rs"))
        && (prod.contains("DELETE FROM governance_proposals WHERE id")
            || prod.contains("DELETE FROM governance_delegations WHERE id")
            || prod.contains("DELETE FROM compliance_scans WHERE id"))
    {
        findings.push(make_finding(
            "GOVERNANCE-VOTE-OWNER-AND-LEDGER-R283-FC-001",
            Severity::Critical,
            "Unscoped governance/compliance CrudRepository::delete must fail closed",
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
            check_round283_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r283_fc_rules() {
        assert!(run(
            "relocated/r283_fc/vote.rs",
            "const Q: &str = \"INSERT INTO governance_votes VALUES (1) ON CONFLICT(id) DO UPDATE SET vote = excluded.vote\";\n"
        )
        .iter()
        .any(|f| f.rule_code == "GOVERNANCE-VOTE-OWNER-AND-LEDGER-R283-FC-001"));
        assert!(run(
            "relocated/r283_fc/treasury.rs",
            "const Q: &str = \"INSERT INTO governance_treasury_transactions VALUES (1) ON CONFLICT(id) DO UPDATE SET amount = excluded.amount\";\n"
        )
        .iter()
        .any(|f| f.rule_code == "GOVERNANCE-VOTE-OWNER-AND-LEDGER-R283-FC-001"));
    }
}
