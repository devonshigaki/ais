use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round332_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    if (ctx
        .norm
        .ends_with("engine-ports/src/domain/provider_offers.rs")
        || ctx.norm.contains("r332_fc/provider_offers.rs"))
        && prod.contains("pub scoring_model_id: Option<i64>")
    {
        findings.push(make_finding(
            "OFFER-SCORING-MODEL-STRING-ID-AND-WEIGHT-COMPILER-R332-FC-001",
            Severity::High,
            "ProviderOffer.scoring_model_id must be Option<String> to match SQLite TEXT and UUID scoring_models.id",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("routes/blockscore/handlers/models.rs")
        || ctx.norm.contains("r332_fc/blockscore_models.rs"))
        && prod.contains("pub fn build_scoring_model_record")
        && !prod.contains("compile_scoring_model_weights")
    {
        findings.push(make_finding(
            "OFFER-SCORING-MODEL-STRING-ID-AND-WEIGHT-COMPILER-R332-FC-001",
            Severity::High,
            "Canvas model saves must compile tier weights into data_element_weights via compile_scoring_model_weights",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx
        .norm
        .ends_with("routes/blockscore/handlers/workflows.rs")
        || ctx.norm.contains("r332_fc/blockscore_workflows.rs"))
        && prod.contains("pub fn build_workflow_save_request")
        && !prod.contains("extract_canvas_trigger")
    {
        findings.push(make_finding(
            "WORKFLOW-CANVAS-TRIGGER-CONSENT-AND-CONSUMER-ID-R332-FC-002",
            Severity::High,
            "build_workflow_save_request must extract real Canvas trigger nodes via extract_canvas_trigger",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("workflow_runner/impls/actions.rs")
        || ctx.norm.contains("r332_fc/workflow_actions.rs"))
        && prod.contains("report.user_id.to_string()")
    {
        findings.push(make_finding(
            "WORKFLOW-CANVAS-TRIGGER-CONSENT-AND-CONSUMER-ID-R332-FC-002",
            Severity::Critical,
            "present_offer_to_consumers must write canonical report.owner_user_id (never numeric report.user_id.to_string())",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("workflow_runner/impls/mod.rs")
        || ctx.norm.contains("r332_fc/workflow_runner.rs"))
        && prod.contains("pub async fn run_due_workflows")
        && (!prod.contains("get_scoring_summaries_by_status")
            || !prod.contains("filter_consented_summaries"))
    {
        findings.push(make_finding(
            "WORKFLOW-CANVAS-TRIGGER-CONSENT-AND-CONSUMER-ID-R332-FC-002",
            Severity::High,
            "WorkflowRunnerService must use narrow get_scoring_summaries_by_status and filter_consented_summaries",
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
            check_round332_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r332_fc_rules() {
        assert!(run(
            "relocated/r332_fc/workflow_actions.rs",
            "let consumer_id = report.user_id.to_string();\n"
        )
        .iter()
        .any(|f| f.rule_code == "WORKFLOW-CANVAS-TRIGGER-CONSENT-AND-CONSUMER-ID-R332-FC-002"));
        assert!(run(
            "relocated/r332_fc/provider_offers.rs",
            "pub struct ProviderOffer { pub scoring_model_id: Option<i64>, }\n"
        )
        .iter()
        .any(|f| f.rule_code == "OFFER-SCORING-MODEL-STRING-ID-AND-WEIGHT-COMPILER-R332-FC-001"));
    }
}
