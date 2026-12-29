use super::{make_finding, strip_rust_line_comments_quote_aware};
use crate::findings::{Finding, Severity};
use std::path::Path;

pub(super) fn check_round14_rules(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    check_beta_zero_clone_and_sim_layout(file, rel_str, content, findings);
    check_ingress_cloudflared_bijection(file, rel_str, content, findings);
    check_agent_publish_and_bandit_r14(file, rel_str, content, findings);
    check_cal_gov_and_twenty_cli_r14(file, rel_str, content, findings);
    check_round14_downstream_confluence(file, rel_str, content, findings);
}

fn check_beta_zero_clone_and_sim_layout(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.contains("/beta/") && rel_str.ends_with(".rs") {
        let prod = strip_rust_line_comments_quote_aware(content);
        if prod.contains("Router::new")
            || prod.contains(".route(")
            || prod.contains("sqlx::migrate")
        {
            findings.push(make_finding(
                "REPO-BETA-ZERO-CLONE-001",
                Severity::High,
                "Beta overlay crate must not duplicate app/API routers or SQL migrations; compile single trunk codebase per branch",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("scripts/sync-foundations.sh") && content.contains("research/simulator") {
        findings.push(make_finding(
            "CLEAN-SEP-SIM-IN-RESEARCH-002",
            Severity::High,
            "sync-foundations.sh SIM_DIR must point to top-level ${DEV_DIR}/simulator (not nested under research/)",
            file.to_path_buf(),
            1,
        ));
    }
    if (rel_str.ends_with("ais.yaml") || rel_str.ends_with(".sh") || rel_str.ends_with(".toml"))
        && (content.contains("ollama-models") || content.contains("/Developer/freshcredit-beta"))
    {
        findings.push(make_finding(
            "REPO-BETA-ZERO-CLONE-001",
            Severity::High,
            "Workspace manifest or script references retired top-level /ollama-models or /freshcredit-beta directory",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_ingress_cloudflared_bijection(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if !rel_str.ends_with("dynamic-k8s.yml") {
        return;
    }
    if let Some(pos) = content.find("sovereign-agent-http:") {
        let block: String = content[pos..].chars().take(420).collect();
        if block.contains("redirect-to-https") {
            findings.push(make_finding(
                "INGRESS-CLOUDFLARED-BIJECTION-001",
                Severity::Critical,
                "sovereign-agent-http (:80 behind cloudflared) must use edge-limits, never redirect-to-https (301 loop)",
                file.to_path_buf(),
                1,
            ));
        }
    }
    for line in content.lines() {
        let t = line.trim();
        if t.starts_with("sovereign-agent-media-") && t.ends_with("-https:") {
            let http_router = t.replacen("-https:", "-http:", 1);
            if !content.contains(&http_router) {
                findings.push(make_finding(
                    "INGRESS-CLOUDFLARED-BIJECTION-001",
                    Severity::Critical,
                    format!(
                        "HTTPS media router `{t}` lacks matching `:80` (`web`) router `{http_router}` for cloudflared"
                    ),
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
}

fn check_agent_publish_and_bandit_r14(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if !rel_str.ends_with(".rs") {
        return;
    }
    let prod = strip_rust_line_comments_quote_aware(content);
    if rel_str.ends_with("agent-roles/src/lead.rs")
        && prod.contains("fn execute_approved_outbox_job(")
        && !prod.contains("verify_publish_time_guards")
    {
        findings.push(make_finding(
            "AGENT-PUBLISH-FIREWALL-001",
            Severity::Critical,
            "execute_approved_outbox_job must enforce publish-time verify_publish_time_guards (closing CRM human-edit bypass)",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("agent-service/src/lib.rs") && prod.contains("fn webhook_documenso(") {
        let sec = prod.split("fn webhook_documenso(").nth(1).unwrap_or("");
        let body: String = sec.chars().take(2400).collect();
        if !body.contains("enqueue_approved") || !body.contains("envelopeId") {
            findings.push(make_finding(
                "AGENT-PUBLISH-FIREWALL-001",
                Severity::Critical,
                "webhook_documenso must persist via durable OutboxStore::enqueue_approved and extract Documenso envelopeId",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("agent-core/src/outbox.rs")
        && prod.contains("fn load_latest_bandit_context(")
        && (!prod.contains("entity_cal_snapshots")
            || !prod.contains("record_bandit_observation_weighted"))
    {
        findings.push(make_finding(
            "BANDIT-PROPENSITY-BASELINE-002",
            Severity::High,
            "OutboxStore must source bandit baselines from entity_cal_snapshots and attribute credit via record_bandit_observation_weighted",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("agent-service/src/scheduler.rs")
        && prod.contains("fn record_interventional_bandit_decision(")
        && !prod.contains("estimate_chosen_arm_propensity")
        && !prod.contains("logged_propensity")
    {
        findings.push(make_finding(
            "BANDIT-PROPENSITY-BASELINE-002",
            Severity::High,
            "record_interventional_bandit_decision must log estimate_chosen_arm_propensity for the actual published format",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_cal_gov_and_twenty_cli_r14(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with(".sh") && content.contains("twenty deploy") {
        findings.push(make_finding(
            "TWENTY-CLI-APPLY-002",
            Severity::Medium,
            "Use bounded `twenty app plan` / `twenty app apply` instead of deprecated `twenty deploy`",
            file.to_path_buf(),
            1,
        ));
    }
    if !rel_str.ends_with(".rs") {
        return;
    }
    let prod = strip_rust_line_comments_quote_aware(content);
    if rel_str.ends_with("agent-roles/src/lead.rs")
        && prod.contains("/api/v1/bookings")
        && !prod.contains("\"apiKey\"")
    {
        findings.push(make_finding(
            "CAL-API-V1-V2-AUTH-PARITY-001",
            Severity::High,
            "Cal.com /api/v1/bookings fallback must authenticate via ?apiKey= query parameter, not Bearer header",
            file.to_path_buf(),
            1,
        ));
    }
    if prod.contains("/v1/gpu/rent")
        && (!prod.contains("x-governor-token")
            || prod.contains("async fn rent_governor_slot(\n    cfg: &TranscriberConfig,\n    lane: &str,\n    est_tokens: u64,\n) -> Option<String>"))
    {
        findings.push(make_finding(
            "SRV-GOV-TOKEN-MANDATORY-002",
            Severity::Critical,
            "Every /v1/gpu/rent caller must send x-governor-token and fail closed on denied/unreachable governor leases",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_round14_downstream_confluence(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    let is_ts = (rel_str.ends_with(".ts") || rel_str.ends_with(".tsx"))
        && !rel_str.contains("__tests__")
        && !rel_str.ends_with(".test.ts")
        && !rel_str.ends_with(".test.tsx")
        && !rel_str.ends_with(".object.ts");
    if is_ts && (content.contains("SOVEREIGN_AGENT_FEED_URL") || content.contains("upstreamXyzUrl"))
    {
        let missing_xyz = content.contains("upstreamXyzUrl")
            && (!content.contains("sanitizeXyzUrl")
                || (content.contains("<a") && !content.contains("noopener noreferrer")));
        let missing_array = content.contains("blocks_json") && !content.contains("Array.isArray");
        let bad_flag = content.contains("cache: 'no-store'")
            || content.contains("cache: \"no-store\"")
            || content.contains("as unknown as string");
        if missing_xyz || missing_array || bad_flag {
            findings.push(make_finding(
                "WEB-AGENT-FEED-SAFE-001",
                Severity::High,
                "Website agent feed must sanitize upstreamXyzUrl/links, guard Array.isArray(blocks_json), avoid no-store ISR override, and forbid unsafe casts",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if !rel_str.ends_with(".rs") {
        return;
    }
    let prod = strip_rust_line_comments_quote_aware(content);
    if rel_str.ends_with("transcriber-rs/src/crm.rs")
        && (!prod.contains("resolve_entity_crm_credentials")
            || !prod.contains("is_valid_participant_email"))
    {
        findings.push(make_finding(
            "MEET-ENTITY-CRM-ISOLATION-001",
            Severity::Critical,
            "Meet CRM sync must isolate per-entity Twenty credentials and validate participant emails before lookup",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("adapters/src/plaid_webhook.rs")
        && (!prod.contains("PLAID_JWK_CACHE")
            || !prod.contains("PLAID_NEGATIVE_KID_CACHE")
            || !prod.contains("resolve_plaid_environment"))
    {
        findings.push(make_finding(
            "PLAID-JWK-SINGLETON-CACHE-001",
            Severity::Critical,
            "Canonical adapters/src/plaid_webhook.rs must provide bounded JWK cache, negative-kid cooldown, and unified env resolution",
            file.to_path_buf(),
            1,
        ));
    }
    if (rel_str.ends_with("api/src/utils/plaid_webhook.rs")
        || rel_str.ends_with("routes/webhooks/plaid.rs")
        || rel_str.ends_with("kyc/handlers/webhook.rs"))
        && (prod.contains("async fn fetch_plaid_jwk")
            || prod.contains("async fn fetch_and_validate_plaid_jwk")
            || prod.contains("pub fn verify_plaid_webhook_signature("))
    {
        findings.push(make_finding(
            "PLAID-JWK-SINGLETON-CACHE-001",
            Severity::Critical,
            "Plaid webhook handlers must delegate to canonical cached adapters::plaid_webhook without duplicate JWK fetchers",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("mcp/src/tools/dataplane.rs")
        && (prod.contains("if canonical_humans < 5")
            || !prod.contains("split_mcp_dp_epsilons")
            || (!prod.contains("reserve_privacy_budget_no_query_increment_with_preflight")
                && !prod.contains(
                    "reserve_privacy_budget_no_query_increment_and_resolve_canonical_subjects",
                )))
    {
        findings.push(make_finding(
            "DP-MCP-PUBLIC-BOUND-001",
            Severity::Critical,
            "MCP dataplane must preflight full eps before canonical_cohort_count and use public dedup_cohort bounds",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("jobs/webhook_processor_providers.rs")
        && prod.contains("fn process_entra_event")
        && !prod.contains("WHERE user_id IN (SELECT value FROM json_each")
    {
        findings.push(make_finding(
            "OUTBOX-BATCH-REVOCATION-001",
            Severity::High,
            "Scheduler process_entra_event must batch revocation via json_each instead of N+1 SQL loops",
            file.to_path_buf(),
            1,
        ));
    }
}
