use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round89_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !(ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core)) {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    for fn_body in extract_all_rust_fn_spans(prod, None, "fetch_layout_tab_and_widgets") {
        let compact: String = fn_body.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.contains("query($id:UUID!)")
            || compact.contains("widgets{idtitletypeobjectMetadataIdconfiguration}")
        {
            findings.push(make_finding(
                "TWENTY-GRAPHQL-LAYOUT-SCHEMA-PARITY-001",
                Severity::Critical,
                "fetch_layout_tab_and_widgets must use query($id: String!) and must not select bare WidgetConfiguration interface without subfields",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for fn_body in extract_all_rust_fn_spans(prod, None, "upsert_dashboard_widget") {
        if fn_body.contains("createPageLayoutWidget") && !fn_body.contains("\"gridPosition\"") {
            findings.push(make_finding(
                "TWENTY-GRAPHQL-LAYOUT-SCHEMA-PARITY-001",
                Severity::Critical,
                "upsert_dashboard_widget must provide required non-nullable gridPosition alongside position on CreatePageLayoutWidgetInput",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for fn_body in extract_all_rust_fn_spans(prod, None, "fetch_workspace_metadata") {
        let compact: String = fn_body.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.contains("widgets{idtitletypeobjectMetadataIdconfiguration}") {
            findings.push(make_finding(
                "TWENTY-GRAPHQL-LAYOUT-SCHEMA-PARITY-001",
                Severity::Critical,
                "fetch_workspace_metadata must select inline fragment ... on FieldConfiguration { fieldMetadataId } instead of bare WidgetConfiguration interface",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for fn_body in extract_all_rust_fn_spans(prod, None, "ensure_record_page_rich_text_editor") {
        if fn_body.contains("heightBehavior")
            || (fn_body.contains("createPageLayoutWidget") && !fn_body.contains("\"gridPosition\""))
        {
            findings.push(make_finding(
                "TWENTY-GRAPHQL-LAYOUT-SCHEMA-PARITY-001",
                Severity::Critical,
                "ensure_record_page_rich_text_editor must send required gridPosition and omit unsupported heightBehavior on PageLayoutWidgetVerticalListPosition",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    if prod.contains("pub async fn ai_chat_completions") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "ai_chat_completions") {
            if !fn_body.contains("split_browsing_context_and_compact_catalog")
                || !fn_body.contains("append_ephemeral_context_to_last_user")
            {
                findings.push(make_finding(
                    "AI-GATEWAY-EPHEMERAL-BROWSING-CONTEXT-TAIL-001",
                    Severity::High,
                    "ai_chat_completions must relocate volatile CONTEXT (what the user is currently viewing) from system messages[0] to the tail user message and compact CRUD catalog bloat",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    for fn_body in extract_all_rust_fn_spans(prod, None, "rich_text_cfg") {
        if fn_body.contains("STANDALONE_RICH_TEXT") && fn_body.contains("blocknote") {
            findings.push(make_finding(
                "DASHBOARD-AGGREGATE-OP-AND-TRI-ENTITY-SIM-SYNC-001",
                Severity::High,
                "rich_text_cfg must omit blocknote: null so Twenty server enrichRichTextConfigurationBody generates valid BlockNote JSON from markdown",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for fn_body in extract_all_rust_fn_spans(prod, None, "reconcile_agent_dashboards") {
        let compact: String = fn_body.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.contains("(\"resourceUsageSnapshot\",\"ramRssMib\",\"namespace\")")
            || compact.contains("(\"resourceUsageSnapshot\",\"ramRssMib\",\"COUNT\"")
        {
            findings.push(make_finding(
                "DASHBOARD-AGGREGATE-OP-AND-TRI-ENTITY-SIM-SYNC-001",
                Severity::High,
                "reconcile_agent_dashboards must use MAX aggregation on ramRssMib (never COUNT=1)",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for fn_body in
        extract_all_rust_fn_spans(prod, None, "process_research_campaign_backlog_and_tasks")
    {
        if !fn_body.contains("reconcile_missing_research_simulations_in_crm")
            || fn_body.contains("fetch_relevant_news_anchor(xyz_mcp, &sim, Some(lease))")
        {
            findings.push(make_finding(
                "DASHBOARD-AGGREGATE-OP-AND-TRI-ENTITY-SIM-SYNC-001",
                Severity::High,
                "process_research_campaign_backlog_and_tasks must reconcile missing GINA-filtered researchSimulations in .org/.com and gate news-anchor LLM lease on needs_xyz_stage",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn round89_catches_twenty_graphql_layout_ephemeral_ctx_and_sim_sync() {
        let ag = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);

        let bad_dash = RoundScanCtx::new(
            Path::new("relocated/dash.rs"),
            "relocated/dash.rs",
            "async fn fetch_layout_tab_and_widgets() { let q = \"query($id: UUID!) { getPageLayout(id: $id) { tabs { widgets { id title type objectMetadataId configuration } } } }\"; }\nfn rich_text_cfg(m: &str) -> Value { json!({ \"configurationType\": \"STANDALONE_RICH_TEXT\", \"body\": { \"markdown\": m, \"blocknote\": Value::Null } }) }\nasync fn reconcile_agent_dashboards() { let x = (\"resourceUsageSnapshot\", \"ramRssMib\", \"COUNT\", \"namespace\"); }\n",
            &ag,
        )
        .unwrap();
        let mut f1 = Vec::new();
        check_round89_rules(&bad_dash, &mut f1);
        assert!(f1
            .iter()
            .any(|x| x.rule_code == "TWENTY-GRAPHQL-LAYOUT-SCHEMA-PARITY-001"));
        assert!(f1
            .iter()
            .any(|x| x.rule_code == "DASHBOARD-AGGREGATE-OP-AND-TRI-ENTITY-SIM-SYNC-001"));

        let bad_gw = RoundScanCtx::new(
            Path::new("relocated/gw_ctx.rs"),
            "relocated/gw_ctx.rs",
            "pub async fn ai_chat_completions() { let _ = sys_parts.push(t.to_string()); }\n",
            &ag,
        )
        .unwrap();
        let mut f2 = Vec::new();
        check_round89_rules(&bad_gw, &mut f2);
        assert!(f2
            .iter()
            .any(|x| x.rule_code == "AI-GATEWAY-EPHEMERAL-BROWSING-CONTEXT-TAIL-001"));
    }
}
