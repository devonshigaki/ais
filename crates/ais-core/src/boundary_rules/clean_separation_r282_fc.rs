use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round282_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    let in_fc_prod = ctx.norm.contains("apps/product/") || ctx.norm.contains("r282_fc/");
    if in_fc_prod {
        let code_lines_hit = prod.lines().any(|line| {
            let trimmed = line.trim_start();
            !trimmed.starts_with("//") && trimmed.contains("last_insert_rowid()")
        });
        if code_lines_hit {
            findings.push(make_finding(
                "SQL-RETURNING-ID-GLOBAL-R282-FC-001",
                Severity::Critical,
                "Production Rust must use atomic 1-trip INSERT ... RETURNING id instead of connection-global last_insert_rowid()",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }
    if (ctx.norm.ends_with("services/user_payment_methods.rs")
        || ctx.norm.contains("r282_fc/user_pm.rs"))
        && prod.contains("fn add_card_payment_method")
        && !prod.contains("TransactionBehavior::Immediate")
    {
        findings.push(make_finding(
            "SQL-RETURNING-ID-GLOBAL-R282-FC-001",
            Severity::Critical,
            "add_card_payment_method must run inside TransactionBehavior::Immediate to prevent dual-default TOCTOU races",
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
            check_round282_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r282_fc_rules() {
        assert!(run(
            "relocated/r282_fc/repo.rs",
            "async fn ins(conn: &Connection) { let id = conn.last_insert_rowid(); }\n"
        )
        .iter()
        .any(|f| f.rule_code == "SQL-RETURNING-ID-GLOBAL-R282-FC-001"));
        assert!(run(
            "relocated/r282_fc/repo.rs",
            "/// avoids last_insert_rowid()\nasync fn ins() { let _ = \"INSERT INTO t VALUES (1) RETURNING id\"; }\n"
        )
        .is_empty());
    }
}
