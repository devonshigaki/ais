use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round272_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    let in_staging = ctx.norm.contains("crates/db/libsql/staging/src/staging/")
        || ctx.norm.contains("r272_fc/staging/");
    if in_staging && prod.contains("last_insert_rowid()") {
        findings.push(make_finding(
            "STAGING-RETURNING-ID-AND-POOLED-LEASE-R272-FC-001",
            Severity::Critical,
            "StagingClient inserts must use atomic 1-trip RETURNING id instead of racy split last_insert_rowid()",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("staging/src/staging/mod.rs")
        || ctx.norm.contains("r272_fc/staging_mod.rs"))
        && prod.contains("pub struct StagingClient")
        && (!prod.contains("connect_hardened_arc") || !prod.contains("StagingRows"))
    {
        findings.push(make_finding(
            "STAGING-RETURNING-ID-AND-POOLED-LEASE-R272-FC-001",
            Severity::High,
            "StagingClient must pool non-:memory: DBs via connect_hardened_arc and retain lease in StagingRows",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("auth/turso_session.rs")
        || ctx.norm.contains("r272_fc/turso_session.rs"))
        && prod.contains("pub struct TursoAuthenticationRepository")
        && !prod.contains("connect_hardened_arc")
    {
        findings.push(make_finding(
            "STAGING-RETURNING-ID-AND-POOLED-LEASE-R272-FC-001",
            Severity::High,
            "TursoAuthenticationRepository must support pooled connect_hardened_arc leases via with_database()",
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
            check_round272_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r272_fc_rules() {
        assert!(run(
            "relocated/r272_fc/staging/plaid.rs",
            "async fn s(&self) { let id = self.last_insert_rowid().await; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "STAGING-RETURNING-ID-AND-POOLED-LEASE-R272-FC-001"));
        assert!(run(
            "relocated/r272_fc/staging/plaid.rs",
            "async fn s(&self) { let _ = \"INSERT INTO plaid_staging_data VALUES (?) RETURNING id\"; }\n"
        )
        .is_empty());
    }
}
