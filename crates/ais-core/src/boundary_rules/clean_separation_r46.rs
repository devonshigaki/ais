use super::{extract_all_rust_fn_spans, make_finding, strip_rust_line_comments_quote_aware};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use std::collections::BTreeSet;
use std::path::Path;

pub(super) fn check_round46_rules(
    file: &Path,
    rel_str: &str,
    content: &str,
    _pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    let norm = rel_str.replace('\\', "/");
    if norm.contains("compliance/rules/")
        || norm.contains("xtask/src/compliance/")
        || norm.contains("autoresearch-harness/")
        || norm.contains("boundary_rules/")
        || norm.contains("doctor/")
    {
        return;
    }

    if norm.ends_with(".js") || norm.ends_with(".mjs") {
        check_edge_js_r46(file, &norm, content, findings);
        return;
    }
    if norm.ends_with(".sh") {
        check_mail_sh_r46(file, &norm, content, findings);
        return;
    }
    if norm.ends_with(".yaml") || norm.ends_with(".yml") {
        check_k8s_yaml_r46(file, &norm, content, findings);
        return;
    }
    if !norm.ends_with(".rs") {
        return;
    }
    let prod = strip_rust_line_comments_quote_aware(content);
    check_research_cascade_r46(file, &norm, &prod, findings);
    check_social_parity_r46(file, &norm, &prod, findings);
    check_bandit_and_apollo_r46(file, &norm, &prod, findings);
}

fn check_edge_js_r46(file: &Path, norm: &str, content: &str, findings: &mut Vec<Finding>) {
    if (norm.ends_with("failover-worker.js") || norm.contains("holdout_r46_edge.js"))
        && content.contains("ALLOWED_WEBHOOK_HEADERS")
        && (!content.contains("x-apollo-webhook-token")
            || !content.contains("/webhooks/apollo-phone"))
    {
        findings.push(make_finding(
            "EDGE-APOLLO-SINGLE-DOOR-PARITY-001",
            Severity::Critical,
            "Cloudflare failover-worker must allow x-apollo-webhook-token and include /webhooks/apollo-phone in isAgentWebhookPath",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_mail_sh_r46(file: &Path, norm: &str, content: &str, findings: &mut Vec<Finding>) {
    if (norm.ends_with("user-patches.sh") || norm.contains("holdout_r46_sieve.sh"))
        && content.lines().any(|l| {
            let t = l.trim();
            !t.starts_with('#') && t.contains("sievec ") && t.contains("|| true")
        })
    {
        findings.push(make_finding(
            "EDGE-APOLLO-SINGLE-DOOR-PARITY-001",
            Severity::High,
            "Sieve compilation (sievec) must fail closed on syntax error without '|| true'",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_k8s_yaml_r46(file: &Path, norm: &str, content: &str, findings: &mut Vec<Finding>) {
    let is_k8s = norm.contains("infra/k8s/") || norm.contains("holdout_r46_k8s");
    if !is_k8s {
        return;
    }
    if content.contains("beta-webhooks.")
        || content.contains("pv-crm-integrations-data")
        || content.contains("pvc-crm-integrations-data")
    {
        findings.push(make_finding(
            "EDGE-APOLLO-SINGLE-DOOR-PARITY-001",
            Severity::High,
            "K8s/Cloudflare manifests must not retain retired beta-webhooks or legacy crm-integrations PVs",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_research_cascade_r46(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    let is_gh_surface = norm.ends_with("agent-service/src/lib.rs")
        || norm.contains("holdout_r46_gh_cascade.rs")
        || norm.starts_with("relocated/");
    if is_gh_surface {
        for fn_body in extract_all_rust_fn_spans(prod, None, "webhook_github") {
            if !fn_body.contains("RESEARCH_SIM_CAMPAIGN")
                && !fn_body.contains("map_changed_paths_to_simulations")
            {
                findings.push(make_finding(
                    "RESEARCH-DIFF-TO-CAMPAIGN-CASCADE-001",
                    Severity::Critical,
                    "webhook_github must trigger RESEARCH_SIM_CAMPAIGN simulation diff mapping rather than only logging a report",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    let is_sched_surface = norm.ends_with("agent-service/src/scheduler.rs")
        || norm.contains("holdout_r46_sched_schema.rs")
        || norm.starts_with("relocated/");
    if is_sched_surface {
        for fn_body in extract_all_rust_fn_spans(prod, None, "heal_twenty_crm_cell") {
            if fn_body.contains("if obj_count < 4") {
                findings.push(make_finding(
                    "RESEARCH-DIFF-TO-CAMPAIGN-CASCADE-001",
                    Severity::High,
                    "heal_twenty_crm_cell must compare against REQUIRED_TWENTY_SCHEMA_CHECKS rather than legacy < 4 threshold",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_social_parity_r46(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    let is_soc = norm.ends_with("social_publish.rs")
        || norm.contains("holdout_r46_social")
        || norm.starts_with("relocated/");
    if is_soc {
        for fn_body in extract_all_rust_fn_spans(prod, None, "publish_bluesky") {
            if !fn_body.contains("createSession") || !fn_body.contains("app.bsky.embed.external") {
                findings.push(make_finding(
                    "SOCIAL-FUNNEL-LINK-AND-PLATFORM-PARITY-001",
                    Severity::High,
                    "publish_bluesky must authenticate via createSession and attach app.bsky.embed.external link cards",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "publish_linkedin") {
            if fn_body.contains("\"202604\"") || !fn_body.contains("\"article\"") {
                findings.push(make_finding(
                    "SOCIAL-FUNNEL-LINK-AND-PLATFORM-PARITY-001",
                    Severity::High,
                    "publish_linkedin must use current LinkedIn-Version 202611 and attach content.article source URLs",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "publish_instagram_single_image") {
            if fn_body.contains("/v22.0/") {
                findings.push(make_finding(
                    "SOCIAL-FUNNEL-LINK-AND-PLATFORM-PARITY-001",
                    Severity::High,
                    "Instagram Graph API calls must use /v27.0/ instead of legacy /v22.0/",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    let is_lead = norm.ends_with("lead.rs")
        || norm.contains("holdout_r46_stage")
        || norm.starts_with("relocated/");
    if is_lead {
        for fn_body in extract_all_rust_fn_spans(prod, None, "stage_campaign_in_twenty_crm") {
            if fn_body.contains("/rest/socialPosts") && !fn_body.contains("targetUrl") {
                findings.push(make_finding(
                    "SOCIAL-FUNNEL-LINK-AND-PLATFORM-PARITY-001",
                    Severity::Critical,
                    "stage_campaign_in_twenty_crm must persist targetUrl on socialPosts payloads",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_bandit_and_apollo_r46(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    let is_outbox = norm.ends_with("outbox.rs")
        || norm.contains("holdout_r46_bandit")
        || norm.starts_with("relocated/");
    if is_outbox {
        for fn_body in extract_all_rust_fn_spans(prod, None, "resolve_pending_bandit_decisions") {
            if fn_body.contains("consumed_uids") || !fn_body.contains("cal:flow_mode:") {
                findings.push(make_finding(
                    "BANDIT-SIMPLEX-AND-BATCH-CONSERVATION-001",
                    Severity::Critical,
                    "resolve_pending_bandit_decisions must latch cal:flow_mode: and avoid LIMIT-64 consumed_uids credit loss",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    let is_crm_hygiene = norm.ends_with("crm_hygiene.rs")
        || norm.contains("holdout_r46_simplex")
        || norm.contains("holdout_r46_apollo")
        || norm.starts_with("relocated/");
    if is_crm_hygiene {
        if prod.contains("LEAD_OUTBOUND_SALES_DRAFT")
            && prod.contains("recommend_campaign_social_format(")
            && !prod.contains("recommend_campaign_social_format_with_simplex")
        {
            findings.push(make_finding(
                "BANDIT-SIMPLEX-AND-BATCH-CONSERVATION-001",
                Severity::High,
                "Lead outbound draft must call recommend_campaign_social_format_with_simplex so full 4-arm simplex probs are logged",
                file.to_path_buf(),
                1,
            ));
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "sync_apollo_saved_contacts_6h") {
            if fn_body.contains("crm.apollo_contacts_search")
                && (!fn_body.contains("enqueue_entity_task")
                    || !fn_body.contains("upsert_crm_index_batch"))
            {
                findings.push(make_finding(
                    "APOLLO-POLL-AND-CONTACT-PERSIST-001",
                    Severity::Critical,
                    "sync_apollo_saved_contacts_6h must persist vetted Apollo contacts into crm_entity_index and lead tasks",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    let is_crm_ana = norm.ends_with("crm_analytics.rs")
        || norm.contains("holdout_r46_apollo")
        || norm.starts_with("relocated/");
    if is_crm_ana {
        for fn_body in extract_all_rust_fn_spans(prod, None, "enrich_flagged_twenty_person") {
            if fn_body.contains("reveal_phone_number") && !fn_body.contains("poll_only") {
                findings.push(make_finding(
                    "APOLLO-POLL-AND-CONTACT-PERSIST-001",
                    Severity::Critical,
                    "enrich_flagged_twenty_person with reveal_phone_number must pass poll_only: true to avoid Apollo HTTP 400",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}
