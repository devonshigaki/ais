use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round253_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    if (ctx.norm.ends_with("payment_methods/repo/mod.rs")
        || ctx.norm.ends_with("payment_methods/crud.rs")
        || ctx.norm.contains("r253_fc/payment_methods.rs"))
        && prod.contains("SET is_default = 0 WHERE user_id =")
        && !prod.contains("TransactionBehavior::Immediate")
    {
        findings.push(make_finding(
            "PM-IMMEDIATE-TX-AND-DELETE-BOLA-R253-FC-001",
            Severity::Critical,
            "payment_methods default demotion must execute inside TransactionBehavior::Immediate after verifying target rows_affected > 0",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("webauthn/repository.rs")
        || ctx.norm.contains("r253_fc/webauthn_repo.rs"))
        && prod.contains("DELETE FROM webauthn_credentials WHERE id =")
        && !prod.contains("AND user_id =")
    {
        findings.push(make_finding(
            "PM-IMMEDIATE-TX-AND-DELETE-BOLA-R253-FC-001",
            Severity::Critical,
            "WebAuthn delete_credential must atomically enforce AND user_id = in SQL (zero TOCTOU)",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("report_repo/crud.rs")
        || ctx.norm.contains("r253_fc/report_repo_crud.rs"))
        && prod.contains("UPDATE generated_reports SET")
        && !prod.contains("WHERE id = ? AND user_id = ?")
    {
        findings.push(make_finding(
            "PM-IMMEDIATE-TX-AND-DELETE-BOLA-R253-FC-001",
            Severity::Critical,
            "execute_report_update must enforce WHERE id = ? AND user_id = ?",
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
            check_round253_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r253_fc_rules() {
        assert!(run(
            "relocated/r253_fc/payment_methods.rs",
            "async fn upd() { conn.execute(\"UPDATE user_payment_methods SET is_default = 0 WHERE user_id = ?1\", ()).await; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "PM-IMMEDIATE-TX-AND-DELETE-BOLA-R253-FC-001"));
        assert!(run(
            "relocated/r253_fc/webauthn_repo.rs",
            "async fn del() { conn.execute(\"DELETE FROM webauthn_credentials WHERE id = ?\", ()).await; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "PM-IMMEDIATE-TX-AND-DELETE-BOLA-R253-FC-001"));
    }
}
