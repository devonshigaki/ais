use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round216_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
    {
        return;
    }
    if !check_js_ts_r216(ctx, findings) {
        let _ = check_swift_r216(ctx, findings);
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_js_ts_r216(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) -> bool {
    if (ctx.norm.ends_with("static/js/vault-zk-codec.js")
        || ctx.norm.contains("r216_fc/vault_zk_codec.js"))
        && ctx
            .raw
            .contains("export async function streamPushTableZkEnvelopes")
        && (!ctx.raw.contains("advanceStreamPushCursor") || !ctx.raw.contains("pushZkEnvelopePage"))
    {
        emit(
            ctx,
            findings,
            "VAULT-ZK-PK-TIEBREAK-AND-HYBRID-ROWID-KEYSET-R216-FC-001",
            Severity::High,
            "streamPushTableZkEnvelopes must use decomposed pushZkEnvelopePage and advanceStreamPushCursor with explicit 'id' tie-breaker",
        );
        return true;
    }
    if (ctx.norm.ends_with("static/js/vault-backup.js")
        || ctx.norm.contains("r216_fc/vault_backup.js"))
        && ctx.raw.contains("async function readTableRows(")
        && (!ctx.raw.contains("readTableRowsKeyset") || !ctx.raw.contains("BACKUP_ROWID_ALIAS"))
    {
        emit(
            ctx,
            findings,
            "VAULT-ZK-PK-TIEBREAK-AND-HYBRID-ROWID-KEYSET-R216-FC-001",
            Severity::High,
            "vault-backup.js readTableRows must use _rowid_ keyset fast-path (readTableRowsKeyset) with IndexedDB OFFSET fallback",
        );
        return true;
    }
    if (ctx.norm.ends_with("visualizers/src/mondrian-ledger.tsx")
        || ctx.norm.contains("r216_fc/mondrian_ledger.tsx"))
        && ctx.raw.contains("export function MondrianLedgerCanvas")
        && (!ctx.raw.contains("hoveredIndexRef") || !ctx.raw.contains("useContainerSize"))
    {
        emit(
            ctx,
            findings,
            "MONDRIAN-HOVER-BAILOUT-AND-FINANCEKIT-EFFECTIVE-GRID-R216-FC-002",
            Severity::Medium,
            "MondrianLedgerCanvas must short-circuit unchanged hover tiles via hoveredIndexRef and extract lifecycle hooks",
        );
        return true;
    }
    if (ctx.norm.ends_with("api/newsletter-signup/route.ts")
        || ctx.norm.contains("r216_fc/newsletter_route.ts"))
        && ctx.raw.contains("crm.upsertPerson(")
        && ctx.raw.contains("crm.createNote(")
        && (!ctx.raw.contains("parseNewsletterPayload")
            || !ctx.raw.contains("persistNewsletterToCrm"))
    {
        emit(
            ctx,
            findings,
            "NEWSLETTER-DECOMPOSED-LOW-CCN-HANDLER-R216-FC-003",
            Severity::Medium,
            "newsletter-signup/route.ts must decompose validation and CRM persistence via parseNewsletterPayload and persistNewsletterToCrm",
        );
        return true;
    }
    false
}

fn check_swift_r216(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) -> bool {
    if (ctx.norm.ends_with("Finance/FinanceKitService.swift")
        || ctx.norm.contains("r216_fc/FinanceKitService.swift"))
        && ctx.raw.contains("func getSpendingPatterns")
        && (!ctx.raw.contains("computeSpendingStability")
            || !ctx.raw.contains("startOfDay(for: effectiveStart)"))
    {
        emit(
            ctx,
            findings,
            "MONDRIAN-HOVER-BAILOUT-AND-FINANCEKIT-EFFECTIVE-GRID-R216-FC-002",
            Severity::High,
            "FinanceKitService.swift must compute spending stability over the clamped [effectiveStart, effectiveEnd] grid",
        );
        return true;
    }
    false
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
            check_round216_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r216_fc_rules_positive_and_negative() {
        assert!(run(
            "relocated/r216_fc/vault_backup.js",
            "async function readTableRows() {}\n"
        )
        .iter()
        .any(|f| f.rule_code == "VAULT-ZK-PK-TIEBREAK-AND-HYBRID-ROWID-KEYSET-R216-FC-001"));
        assert!(
            run(
                "relocated/r216_fc/FinanceKitService.swift",
                "func getSpendingPatterns() {}\n"
            )
            .iter()
            .any(|f| f.rule_code
                == "MONDRIAN-HOVER-BAILOUT-AND-FINANCEKIT-EFFECTIVE-GRID-R216-FC-002")
        );
        assert!(run(
            "relocated/r216_fc/newsletter_route.ts",
            "crm.upsertPerson({}); crm.createNote('a', 'b');\n"
        )
        .iter()
        .any(|f| f.rule_code == "NEWSLETTER-DECOMPOSED-LOW-CCN-HANDLER-R216-FC-003"));
        assert!(run(
            "relocated/r216_fc/newsletter_route.ts",
            "parseNewsletterPayload(); persistNewsletterToCrm(); crm.upsertPerson({}); crm.createNote('a', 'b');\n"
        )
        .is_empty());
    }
}
