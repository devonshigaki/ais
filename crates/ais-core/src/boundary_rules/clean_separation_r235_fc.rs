use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round235_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    if (ctx.norm.ends_with("shared-wiring/src/hardware.rs")
        || ctx.norm.contains("r235_fc/hardware.rs"))
        && prod.contains("fn sqlite_tuning_pragmas")
        && (!prod.contains("wal_autocheckpoint = 0")
            || !prod.contains("journal_size_limit = 67108864"))
    {
        findings.push(make_finding(
            "WAL-AUTOCHECKPOINT-ZERO-PARITY-R235-FC-001",
            Severity::High,
            "HardwareEnvelope::sqlite_tuning_pragmas must include wal_autocheckpoint = 0 and journal_size_limit = 67108864",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("crates/fl/node/src/lib.rs") || ctx.norm.contains("r235_fc/fl_node.rs"))
        && prod.contains("fn update_residual_from_sparse")
        && !prod.contains("MAX_TRACKED_FL_POOLS")
    {
        findings.push(make_finding(
            "FL-RESIDUAL-MAP-BOUND-R235-FC-002",
            Severity::Medium,
            "FlNode::update_residual_from_sparse must cap residuals map via MAX_TRACKED_FL_POOLS",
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
            check_round235_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r235_fc_rules() {
        assert!(run(
            "relocated/r235_fc/hardware.rs",
            "pub fn sqlite_tuning_pragmas() { let _ = \"PRAGMA journal_mode = WAL;\"; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "WAL-AUTOCHECKPOINT-ZERO-PARITY-R235-FC-001"));
        assert!(run(
            "relocated/r235_fc/fl_node.rs",
            "fn update_residual_from_sparse(&mut self) { self.residuals.insert(k, v); }\n"
        )
        .iter()
        .any(|f| f.rule_code == "FL-RESIDUAL-MAP-BOUND-R235-FC-002"));
    }
}
