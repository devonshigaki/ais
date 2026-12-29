use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round331_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    if (ctx.norm.ends_with("routes/reports/helpers.rs")
        || ctx.norm.contains("r331_fc/reports_helpers.rs"))
        && (!prod.contains("let is_owner = report.user_id == user_id;")
            || !(prod.contains("recipient_email") || prod.contains("is_report_shared_with_email")))
    {
        findings.push(make_finding(
            "REPORT-SHARED-ACCESS-OWNER-AND-RECIPIENT-BOLA-R331-FC-001",
            Severity::Critical,
            "fetch_report_with_shared_access must enforce owner check (report.user_id == user_id) or recipient_email-matched active share",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("routes/reports/handlers/api.rs")
        || ctx.norm.contains("r331_fc/reports_api.rs"))
        && prod.contains("pub async fn archive_report")
        && !prod.contains("r.user_id == caller_id")
    {
        findings.push(make_finding(
            "REPORT-SHARED-ACCESS-OWNER-AND-RECIPIENT-BOLA-R331-FC-001",
            Severity::Critical,
            "archive_report must verify report owner (r.user_id == caller_id) before archiving",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("routes/consumer/offers/handlers.rs")
        || ctx.norm.contains("r331_fc/consumer_offers_handlers.rs"))
        && prod.contains("generate_user_id_from_entra(&user.entra_id)")
    {
        findings.push(make_finding(
            "PRINCIPAL-HASH-CANONICAL-USER-ID-NO-ENTRA-SPLIT-R331-FC-002",
            Severity::High,
            "consumer offer handlers must hash canonical &user.user_id (never &user.entra_id) to prevent SSO preference split-brain",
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
            check_round331_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r331_fc_rules() {
        assert!(run(
            "relocated/r331_fc/reports_helpers.rs",
            "pub async fn fetch_report_with_shared_access() { Ok(report) }\n"
        )
        .iter()
        .any(|f| f.rule_code == "REPORT-SHARED-ACCESS-OWNER-AND-RECIPIENT-BOLA-R331-FC-001"));
        assert!(run(
            "relocated/r331_fc/consumer_offers_handlers.rs",
            "let uid = generate_user_id_from_entra(&user.entra_id);\n"
        )
        .iter()
        .any(|f| f.rule_code == "PRINCIPAL-HASH-CANONICAL-USER-ID-NO-ENTRA-SPLIT-R331-FC-002"));
    }
}
