use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round242_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    if (ctx.norm.ends_with("routes/database_token.rs")
        || ctx.norm.contains("r242_fc/database_token.rs"))
        && prod.contains("fn get_browser_database_token")
        && (!prod.contains("peek_user_vault_shredded_cache") || !prod.contains("drop(conn);"))
    {
        findings.push(make_finding(
            "DB-TOKEN-AND-SEARCH-NO-NESTED-OR-HTTP-LEASE-R242-FC-001",
            Severity::High,
            "get_browser_database_token must short-circuit via peek_user_vault_shredded_cache and drop(conn) before load_verified_identity / Turso HTTP",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("routes/agent/vault_search.rs")
        || ctx.norm.contains("r242_fc/vault_search.rs"))
        && prod.contains("fn vault_search")
        && prod.contains("tokio::join!(run_fts_leg(&conn, query)")
    {
        findings.push(make_finding(
            "DB-TOKEN-AND-SEARCH-NO-NESTED-OR-HTTP-LEASE-R242-FC-001",
            Severity::High,
            "vault_search must resolve external Gemini embedding before holding any SQLite vault connection",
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
            check_round242_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r242_fc_rules() {
        assert!(run(
            "relocated/r242_fc/database_token.rs",
            "pub async fn get_browser_database_token() { let conn = connect().await; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "DB-TOKEN-AND-SEARCH-NO-NESTED-OR-HTTP-LEASE-R242-FC-001"));
    }
}
