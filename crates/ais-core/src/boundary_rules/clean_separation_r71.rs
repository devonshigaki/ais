use super::{
    extract_all_rust_fn_spans, make_finding, should_skip_round_rule_path,
    strip_rust_tests_and_comments,
};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use std::collections::BTreeSet;
use std::path::Path;

pub(super) fn check_round71_rules(
    file: &Path,
    rel_str: &str,
    content: &str,
    pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    let norm = rel_str.replace('\\', "/");
    if should_skip_round_rule_path(&norm) {
        return;
    }
    let is_agents = pallets.contains(&PalletKind::Agents)
        || norm.starts_with("relocated/")
        || norm.starts_with("holdout_");
    if !is_agents && !norm.ends_with("research_simulations_catalog.json") {
        return;
    }
    if norm.ends_with("data/research_simulations_catalog.json") || norm.contains("holdout_r71_cat")
    {
        check_sim_catalog_r71(file, content, findings);
        return;
    }
    if !norm.ends_with(".rs") {
        return;
    }
    let prod = strip_rust_tests_and_comments(content);
    check_sim_gina_r71(file, &norm, &prod, findings);
    check_sim_cascade_r71(file, &norm, &prod, findings);
    check_twenty_layout_r71(file, &norm, &prod, findings);
    check_twenty_dashboards_r71(file, &norm, &prod, findings);
    check_report_upsert_r71(file, &norm, &prod, findings);
    check_cold_sat_r71(file, &norm, &prod, findings);
}

fn check_sim_catalog_r71(file: &Path, content: &str, findings: &mut Vec<Finding>) {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(content) else {
        return;
    };
    let Some(sims) = v["simulations"].as_array() else {
        return;
    };
    let has_build_stub = sims.iter().any(|s| {
        let sid = s["sim_id"].as_str().unwrap_or("");
        sid.contains("lakefile") || sid.ends_with("/Check") || sid.ends_with("/Tilt")
    });
    let genomics_leaks = sims.iter().any(|s| {
        let sid = s["sim_id"].as_str().unwrap_or("").to_ascii_lowercase();
        let is_bio = sid.contains("genomics")
            || sid.contains("simcg1")
            || sid.contains("simd14")
            || sid.contains("simd15");
        is_bio && s["cascade_scope"].as_str() != Some("lab_and_nonprofit_only")
    });
    if sims.len() < 100 || has_build_stub || genomics_leaks {
        findings.push(make_finding(
            "SIM-CATALOG-NO-STUBS-AND-GINA-SCOPE-001",
            Severity::Critical,
            "research_simulations_catalog.json must enumerate >=100 real simulations without build stubs and tag genomics studies lab_and_nonprofit_only",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_sim_gina_r71(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    if norm.ends_with("crates/agent-core/src/verifier.rs") || norm.contains("holdout_r71_verifier")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "verify_nonprofit_cta_firewall") {
            if !fn_body.contains("FC-GINA-001") || !fn_body.contains("FreshcreditCom") {
                findings.push(make_finding(
                    "SIM-CATALOG-NO-STUBS-AND-GINA-SCOPE-001",
                    Severity::Critical,
                    "verify_nonprofit_cta_firewall must block biological/genomics markers from FreshcreditCom under FC-GINA-001",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if (norm.ends_with("crates/agent-roles/src/lead.rs") || norm.contains("holdout_r71_lead"))
        && prod.contains("struct TriEntityCampaignPlan")
        && !prod.contains("Option<DraftVerificationInput>")
    {
        findings.push(make_finding(
            "SIM-CATALOG-NO-STUBS-AND-GINA-SCOPE-001",
            Severity::High,
            "TriEntityCampaignPlan.com_commercial_blog must be Option<DraftVerificationInput> so lab_and_nonprofit_only studies omit .com",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_sim_cascade_r71(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    if norm.ends_with("crates/agent-roles/src/research_cascade.rs")
        || norm.contains("holdout_r71_cascade")
    {
        for fn_body in
            extract_all_rust_fn_spans(prod, None, "build_grounded_tri_entity_campaign_with_notes")
        {
            if !fn_body.contains("lab_and_nonprofit_only")
                || !fn_body.contains("deterministic_methodology_prose")
            {
                findings.push(make_finding(
                    "SIM-CATALOG-NO-STUBS-AND-GINA-SCOPE-001",
                    Severity::High,
                    "research_cascade must enforce lab_and_nonprofit_only scope and preserve deterministic_methodology_prose without 4-line stub wipe",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for fn_body in
            extract_all_rust_fn_spans(prod, None, "process_research_campaign_backlog_and_tasks")
        {
            if !fn_body.contains("hydrate_simulation_from_github") {
                findings.push(make_finding(
                    "SIM-CATALOG-NO-STUBS-AND-GINA-SCOPE-001",
                    Severity::High,
                    "process_research_campaign_backlog_and_tasks must hydrate primary simulation context via hydrate_simulation_from_github",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_twenty_layout_r71(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    if (norm.ends_with("crates/agent-roles/src/crm_hygiene.rs")
        || norm.contains("holdout_r71_hygiene"))
        && (!prod.contains("REDDIT")
            || !prod.contains("updateOneField")
            || !prod.contains("researchSimulation"))
    {
        findings.push(make_finding(
            "TWENTY-ENUM-AND-RECORD-EDITOR-BIJECTION-001",
            Severity::High,
            "crm_hygiene.rs must reconcile REDDIT via updateOneField and declare researchSimulation schema",
            file.to_path_buf(),
            1,
        ));
    }
    if norm.ends_with("crates/agent-roles/src/twenty_layout.rs")
        || norm.contains("holdout_r71_layout")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "ensure_record_page_rich_text_editor")
        {
            if !fn_body.contains("upsertFieldsWidget") || !fn_body.contains("\"EDITOR\"") {
                findings.push(make_finding(
                    "TWENTY-ENUM-AND-RECORD-EDITOR-BIJECTION-001",
                    Severity::High,
                    "ensure_record_page_rich_text_editor must wire upsertFieldsWidget and FIELD EDITOR widget for RICH_TEXT fields",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for fn_body in
            extract_all_rust_fn_spans(prod, None, "reconcile_twenty_navigation_and_views")
        {
            if !fn_body.contains("\"Products\"")
                || !fn_body.contains("\"Marketing\"")
                || !fn_body.contains("\"Research\"")
                || !fn_body.contains("deleteNavigationMenuItem")
            {
                findings.push(make_finding(
                    "TWENTY-SIDEBAR-AND-DASHBOARD-HOOK-PARITY-001",
                    Severity::High,
                    "reconcile_twenty_navigation_and_views must swap Projects/Products, reconcile Marketing/Research folders, and prune empty legacy tabs",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_twenty_dashboards_r71(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    if norm.ends_with("crates/agent-roles/src/twenty_dashboards.rs")
        || norm.contains("holdout_r71_dashboards")
    {
        if prod.contains("createPageLayout(") {
            findings.push(make_finding(
                "TWENTY-SIDEBAR-AND-DASHBOARD-HOOK-PARITY-001",
                Severity::Critical,
                "twenty_dashboards.rs must create dashboards via POST /rest/dashboards hook, never orphan createPageLayout",
                file.to_path_buf(),
                1,
            ));
        }
        if prod.contains("bar_count_cfg")
            && (!prod.contains("\"GRAPH\"") || !prod.contains("\"VERTICAL\""))
        {
            findings.push(make_finding(
                "TWENTY-SIDEBAR-AND-DASHBOARD-HOOK-PARITY-001",
                Severity::High,
                "twenty_dashboards.rs chart widgets must use WidgetType::GRAPH with required BarChart layout orientation",
                file.to_path_buf(),
                1,
            ));
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "reconcile_agent_dashboards") {
            if !fn_body.contains("detect_widget_uses_grid_position")
                || !fn_body.contains("archive_untouched_sample_dashboards")
                || !fn_body.contains("ensure_dashboard_and_layout_id")
            {
                findings.push(make_finding(
                    "TWENTY-SIDEBAR-AND-DASHBOARD-HOOK-PARITY-001",
                    Severity::High,
                    "reconcile_agent_dashboards must introspect CreatePageLayoutWidgetInput, archive SYSTEM samples, and use POST /rest/dashboards",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_report_upsert_r71(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    if norm.ends_with("crates/agent-roles/src/secretary_crm.rs")
        || norm.contains("holdout_r71_sec_crm")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "stage_report_envelope_for_crm") {
            let report_key_slice = fn_body.split("report_key").next().unwrap_or(&fn_body);
            if report_key_slice.contains("evidence_hash") {
                findings.push(make_finding(
                    "CRM-REPORT-DAILY-UPSERT-NO-SPAM-001",
                    Severity::High,
                    "stage_report_envelope_for_crm must key agentReports dedup_raw on (entity, utc_day, kind, role) without volatile evidence_hash",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_cold_sat_r71(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    if norm.ends_with("crates/agent-service/src/scheduler.rs")
        || norm.contains("holdout_r71_scheduler")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "heal_twenty_crm_cell") {
            if !fn_body.contains("reconcile_twenty_navigation_and_views") {
                findings.push(make_finding(
                    "COLD-SATELLITE-HYGIENE-PARITY-001",
                    Severity::High,
                    "heal_twenty_crm_cell must reconcile Twenty sidebar navigation and rich-text views",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "spawn_background_workers") {
            if let Some(cold_tail) = fn_body.split("COLD_SATELLITE_ENTITIES").nth(2) {
                let compact: String = cold_tail.chars().filter(|c| !c.is_whitespace()).collect();
                if compact.contains("false,now)") {
                    findings.push(make_finding(
                        "COLD-SATELLITE-HYGIENE-PARITY-001",
                        Severity::High,
                        "spawn_background_workers 6h COLD_SATELLITE_ENTITIES sweep must pass true for include_platform_and_hygiene",
                        file.to_path_buf(),
                        1,
                    ));
                    break;
                }
            }
        }
    }
}
