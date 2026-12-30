use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round356_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || super::should_ignore_fc_path(&ctx.norm, false)
    {
        return;
    }
    let rule_temp = "TEST-SQLITE-TEMPDIR-ISOLATION-R356-FC-001";
    if (ctx.norm.contains("libsql/staging/src/staging/")
        || ctx.norm.contains("r356_fc/staging_uri.rs"))
        && ctx.raw.contains("\"file:test_staging_")
        && !ctx.raw.contains("std::env::temp_dir()")
    {
        findings.push(make_finding(
            rule_temp,
            Severity::Medium,
            "SQLite test DB URIs must be rooted under std::env::temp_dir() to prevent ROOT-002 .db-shm/.db-wal residue",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if ctx.norm.contains("/tests/") || ctx.norm.ends_with("_tests.rs") {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    let rule_fts = "NO-READ-PATH-FTS5-REBUILD-OR-UNMEMOIZED-DDL-R356-FC-002";
    if (ctx.norm.ends_with("services/offers_fts.rs") || ctx.norm.contains("r356_fc/offers_fts.rs"))
        && prod.contains("pub async fn fts_offer_ids")
        && prod.contains("match_offer_ids(&conn, query)")
    {
        findings.push(make_finding(
            rule_fts,
            Severity::High,
            "fts_offer_ids must delegate to trigger-maintained ProviderOffersRepo::search_offer_ids without read-path DDL or write-lock rebuilds",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("services/stripe_connect_ownership.rs")
        || ctx.norm.contains("r356_fc/stripe_ownership.rs"))
        && prod.contains("STRIPE_OWNERSHIP_DDL_READY")
        && !prod.contains("MAX_STRIPE_DDL_MEMO")
    {
        findings.push(make_finding(
            rule_fts,
            Severity::High,
            "STRIPE_OWNERSHIP_DDL_READY must enforce a hard MAX_STRIPE_DDL_MEMO ceiling after retain",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("db/pool/mod.rs") || ctx.norm.contains("r356_fc/pool_mod.rs"))
        && prod.contains("SHARED_POOLS")
        && !prod.contains("MAX_SHARED_POOLS")
    {
        findings.push(make_finding(
            rule_fts,
            Severity::High,
            "ConnectionPool::shared_for_database must enforce a hard MAX_SHARED_POOLS ceiling after retain",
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
            check_round356_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r356_fc_rules() {
        assert!(run(
            "relocated/r356_fc/staging_uri.rs",
            "let url = \"file:test_staging_leak.db\";\n"
        )
        .iter()
        .any(|f| f.rule_code == "TEST-SQLITE-TEMPDIR-ISOLATION-R356-FC-001"));
        assert!(run(
            "relocated/r356_fc/offers_fts.rs",
            "pub async fn fts_offer_ids(state: &AppState, query: &str) { let _ = match_offer_ids(&conn, query).await; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "NO-READ-PATH-FTS5-REBUILD-OR-UNMEMOIZED-DDL-R356-FC-002"));
    }
}
