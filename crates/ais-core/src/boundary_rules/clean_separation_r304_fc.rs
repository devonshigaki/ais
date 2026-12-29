use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round304_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    let is_chatbot =
        ctx.norm.ends_with("routes/chatbot/ai.rs") || ctx.norm.contains("r304_fc/chatbot_ai.rs");
    if is_chatbot
        && prod.contains("record_gemini_chat_cost")
        && prod.contains("request.conversation_id")
        && !prod.contains("resolve_gemini_cost_attribution_subject")
    {
        findings.push(make_finding(
            "FINOPS-AUTH-ATTRIBUTION-AND-WRITE-ONCE-ANCHOR-R304-FC-001",
            Severity::Critical,
            "api_ai_chat must attribute Gemini FinOps cost to AuthenticatedUser via resolve_gemini_cost_attribution_subject, never client conversation_id",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    let is_sal = ctx.norm.ends_with("db/share_access_log/port.rs")
        || ctx.norm.contains("r304_fc/share_access_port.rs");
    if is_sal
        && prod.contains("UPDATE share_access_log SET blockchain_hash")
        && !prod.contains("blockchain_hash IS NULL")
    {
        findings.push(make_finding(
            "FINOPS-AUTH-ATTRIBUTION-AND-WRITE-ONCE-ANCHOR-R304-FC-001",
            Severity::High,
            "ShareAccessLogRepo::update_blockchain_hash must enforce write-once WHERE id = ?2 AND (blockchain_hash IS NULL OR blockchain_hash = '')",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    let is_flywheel = ctx.norm.ends_with("services/settlement_flywheel.rs")
        || ctx.norm.contains("r304_fc/settlement_flywheel.rs");
    if is_flywheel
        && (prod.contains("format!(\"oauth_{source}_{user_id}\")")
            || prod.contains("INSERT OR REPLACE INTO staged_oauth_payloads"))
    {
        findings.push(make_finding(
            "FINOPS-AUTH-ATTRIBUTION-AND-WRITE-ONCE-ANCHOR-R304-FC-001",
            Severity::Critical,
            "settlement_flywheel must use length-prefixed staged_oauth_row_id and owner-guarded ON CONFLICT DO UPDATE (never delimiter-ambiguous INSERT OR REPLACE)",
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
            check_round304_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r304_fc_rules() {
        assert!(run(
            "relocated/r304_fc/share_access_port.rs",
            "async fn u() { conn.execute(\"UPDATE share_access_log SET blockchain_hash = ?1 WHERE id = ?2\", ()).await; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "FINOPS-AUTH-ATTRIBUTION-AND-WRITE-ONCE-ANCHOR-R304-FC-001"));
    }
}
