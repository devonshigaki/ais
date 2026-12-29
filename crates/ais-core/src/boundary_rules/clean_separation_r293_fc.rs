use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round293_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
        || ctx.norm.ends_with("_tests.rs")
        || super::should_ignore_fc_path(&ctx.norm, false)
    {
        return;
    }
    if ctx.norm.ends_with("migrations/unified_schema.sql")
        || ctx.norm.contains("r293_fc/unified_schema.sql")
    {
        let required = [
            "idx_blockchain_proofs_user_created",
            "idx_dp_blockchain_anchors_target_created",
            "idx_dp_webhook_outbox_status_created",
            "idx_job_leases_expires_at",
        ];
        if required.iter().any(|idx| !ctx.raw.contains(idx)) {
            findings.push(make_finding(
                "SCHEMA-PROOF-DATAPLANE-LEASE-INDEXES-R293-FC-001",
                Severity::High,
                "unified_schema.sql must declare composite indexes for blockchain_proofs, data_plane_blockchain_anchors, data_plane_webhook_outbox, and job_leases",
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
            check_round293_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r293_fc_rules() {
        assert!(run(
            "relocated/r293_fc/unified_schema.sql",
            "CREATE TABLE blockchain_proofs (id TEXT PRIMARY KEY);\n"
        )
        .iter()
        .any(|f| f.rule_code == "SCHEMA-PROOF-DATAPLANE-LEASE-INDEXES-R293-FC-001"));
    }
}
