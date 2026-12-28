use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round220_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
    {
        return;
    }
    if !check_js_ts_r220(ctx, findings) && !super::should_ignore_fc_path(&ctx.norm, false) {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_rust_r220(ctx, prod, findings);
        }
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_js_ts_r220(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) -> bool {
    if (ctx
        .norm
        .ends_with("documenso-create-from-template.logic-function.ts")
        || ctx.norm.contains("r220_fc/documenso_create.ts"))
        && ctx.raw.contains("documenso_create_from_template")
        && (ctx
            .raw
            .contains("console.error('Documenso template/use error:', errText)")
            || !ctx.raw.contains("requestedDistribute === true"))
    {
        emit(
            ctx,
            findings,
            "DOCUMENSO-DRAFT-POLICY-PII-SAFE-R220-FC-002",
            Severity::High,
            "documenso_create_from_template must reject distributeDocument===true explicitly and scrub raw errText PII from logs",
        );
        return true;
    }
    if (ctx.norm.ends_with("static/js/activity-sankey.js")
        || ctx.norm.contains("r220_fc/activity_sankey.js"))
        && ctx.raw.contains("function renderSankeySVG(")
        && (!ctx.raw.contains("buildLeftNodes") || !ctx.raw.contains("sankeyBound"))
    {
        emit(
            ctx,
            findings,
            "HOTSPOT-LOW-CCN-SANKEY-AND-SOURCES-R220-FC-003",
            Severity::Medium,
            "activity-sankey.js must use declarative node builders and guard duplicate modal listeners via sankeyBound",
        );
        return true;
    }
    false
}

fn check_rust_r220(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("provider/data/workflows.rs")
        || ctx.norm.contains("r220_fc/provider_workflows.rs"))
        && prod.contains("fn compute_topological_levels")
        && !prod.contains("seen_edges")
    {
        emit(
            ctx,
            findings,
            "WORKFLOW-LINEAR-ADJ-TOPO-LAYOUT-R220-FC-001",
            Severity::High,
            "compute_topological_levels must pre-index adjacency lists and deduplicate edges for O(|V|+|E|) runtime",
        );
    }
    if (ctx.norm.ends_with("consumer/reports/sources.rs")
        || ctx.norm.contains("r220_fc/report_sources.rs"))
        && prod.contains("fn filter_available_report_sources_by_data")
        && !prod.contains("merge_vault_source_presence")
    {
        emit(
            ctx,
            findings,
            "HOTSPOT-LOW-CCN-SANKEY-AND-SOURCES-R220-FC-003",
            Severity::Medium,
            "consumer/reports/sources.rs must extract merge_vault_source_presence to keep filter_available_report_sources_by_data low-CCN",
        );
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
            check_round220_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r220_fc_rules() {
        assert!(run(
            "relocated/r220_fc/provider_workflows.rs",
            "fn compute_topological_levels() {}\n"
        )
        .iter()
        .any(|f| f.rule_code == "WORKFLOW-LINEAR-ADJ-TOPO-LAYOUT-R220-FC-001"));
        assert!(run(
            "relocated/r220_fc/documenso_create.ts",
            "name: 'documenso_create_from_template'; console.error('Documenso template/use error:', errText);\n"
        )
        .iter()
        .any(|f| f.rule_code == "DOCUMENSO-DRAFT-POLICY-PII-SAFE-R220-FC-002"));
        assert!(run(
            "relocated/r220_fc/activity_sankey.js",
            "function renderSankeySVG(topo) {}\n"
        )
        .iter()
        .any(|f| f.rule_code == "HOTSPOT-LOW-CCN-SANKEY-AND-SOURCES-R220-FC-003"));
    }
}
