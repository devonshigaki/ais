use super::{
    extract_all_rust_fn_spans, make_finding, should_skip_round_rule_path,
    strip_rust_tests_and_comments,
};
use crate::findings::{Finding, Severity};
use std::path::Path;

pub(super) fn check_round16_rules(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    let norm = rel_str.replace('\\', "/");
    if should_skip_round_rule_path(&norm) {
        return;
    }
    if norm.ends_with(".sh")
        || norm.ends_with(".toml")
        || norm.ends_with(".yaml")
        || norm.ends_with(".yml")
    {
        check_workspace_canonical_paths(file, &norm, content, findings);
        return;
    }
    if norm.ends_with(".service") {
        check_systemd_governor_and_llama_r16(file, &norm, content, findings);
        return;
    }
    if !norm.ends_with(".rs") {
        return;
    }
    let prod = strip_rust_tests_and_comments(content);
    check_governor_auth_and_recycle_r16(file, &norm, &prod, findings);
    check_sablier_kv_and_publish_r16(file, &norm, &prod, findings);
    check_bandit_conservation_and_by_r16(file, &norm, &prod, findings);
}

fn check_workspace_canonical_paths(
    file: &Path,
    _rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    for legacy_dir in [
        "/Developer/_archive",
        "/Developer/ollama-models",
        "/Developer/.git-root",
        "/Developer/freshcredit-beta",
    ] {
        if content.contains(legacy_dir) {
            findings.push(make_finding(
                "WS-TOPLEVEL-CANONICAL-001",
                Severity::High,
                "Config/script references retired top-level workspace directory (_archive, ollama-models, .git-root, or freshcredit-beta)",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_systemd_governor_and_llama_r16(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if !rel_str.ends_with(".service") {
        return;
    }
    let needs_gov_env = rel_str.ends_with("sovereign-gpu-governor.service")
        || rel_str.ends_with("sovereign-ai-gsd.service")
        || rel_str.ends_with("sovereign-ai-steward.service")
        || rel_str.ends_with("sovereign-meet-transcriber.service")
        || rel_str.ends_with("server-sync.service")
        || rel_str.ends_with("shigaki-srv.service");
    if needs_gov_env && !content.contains("/etc/freshcredit/governor.env") {
        findings.push(make_finding(
            "GOV-TOKEN-FAILCLOSED-ENV-001",
            Severity::Critical,
            "Host AI/governor systemd unit must load EnvironmentFile=-/etc/freshcredit/governor.env for authenticated :8097 access",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("sovereign-llama.service") && !content.contains("--cache-ram") {
        findings.push(make_finding(
            "SRV-LLAMA-RECYCLE-LEASE-GUARD-001",
            Severity::High,
            "sovereign-llama.service must bound --cache-ram <= 2048 MiB so KV cache does not trip cgroup RSS recycling",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_governor_auth_and_recycle_r16(
    file: &Path,
    rel_str: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let is_gov_srv = rel_str.ends_with("gpu_governor.rs")
        || (prod.contains("fn handle_http_conn(") && prod.contains("GOVERNOR_API_TOKEN"));
    if is_gov_srv
        && (prod.contains("auth_token: Option<Arc<String>>")
            || prod.contains("if let Some(ref expected) = auth_token"))
    {
        findings.push(make_finding(
            "GOV-TOKEN-FAILCLOSED-ENV-001",
            Severity::Critical,
            ":8097 GPU governor HTTP server must enforce GOVERNOR_API_TOKEN fail-closed (forbid Option fail-open auth)",
            file.to_path_buf(),
            1,
        ));
    }
    let llama_recycle_bad = (rel_str.ends_with("daemon.rs")
        && prod.contains("sovereign-llama.service")
        && !prod.contains("is_host_governor_or_slots_busy"))
        || extract_all_rust_fn_spans(prod, None, "should_recycle_idle_llama")
            .iter()
            .any(|b| !b.contains("governor_or_slots_busy"));
    if llama_recycle_bad {
        findings.push(make_finding(
            "SRV-LLAMA-RECYCLE-LEASE-GUARD-001",
            Severity::Critical,
            "daemon llama recycle guard must verify :8097 active_tickets and :8090/slots is_processing before restarting sovereign-llama.service",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_sablier_kv_and_publish_r16(
    file: &Path,
    rel_str: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if prod.contains("request_sablier_wake_permit(")
        && !prod.contains("fn request_sablier_wake_permit(")
        && !prod.contains("fn wake_satellite_blocking(")
    {
        findings.push(make_finding(
            "SABLIER-READY-HEADER-AND-RELEASE-002",
            Severity::High,
            "Callers must invoke wake_satellite_blocking (which pairs permit, Sablier blocking wait, and /v1/sablier/release) instead of raw request_sablier_wake_permit",
            file.to_path_buf(),
            1,
        ));
    }
    if extract_all_rust_fn_spans(prod, None, "wake_satellite_blocking")
        .iter()
        .any(|b| !b.contains("x-sablier-session-status"))
    {
        findings.push(make_finding(
            "SABLIER-READY-HEADER-AND-RELEASE-002",
            Severity::High,
            "wake_satellite_blocking must verify X-Sablier-Session-Status != not-ready on 200 OK",
            file.to_path_buf(),
            1,
        ));
    }
    if prod.contains("\"cache_prompt\": false") || prod.contains("\"cache_prompt\":false") {
        findings.push(make_finding(
            "KV-PROMPT-CACHE-SEMANTIC-002",
            Severity::Medium,
            "llama-server completions must never disable cache_prompt",
            file.to_path_buf(),
            1,
        ));
    }
    if ((rel_str.ends_with("ai_gsd.rs") && prod.contains("fn query_llama_schema_on("))
        || (rel_str.ends_with("ops/steward.rs") && prod.contains("fn query_gpu_ai_on("))
        || (rel_str.ends_with("inference.rs") && prod.contains("fn chat_json_schema_for(")))
        && !prod.contains("Sovereign Bare-Metal Fintech Trust-Stack Context")
    {
        findings.push(make_finding(
            "KV-PROMPT-CACHE-SEMANTIC-002",
            Severity::Medium,
            "Host and agent llama callers must share the canonical constitutional system preamble for --cache-reuse 128 KV hits",
            file.to_path_buf(),
            1,
        ));
    }
    if extract_all_rust_fn_spans(prod, None, "verify_publish_time_guards")
        .iter()
        .any(|b| !b.contains("verify_explicit_statistical_claims"))
    {
        findings.push(make_finding(
            "AGENT-PUBLISH-STAT-GROUND-002",
            Severity::Critical,
            "verify_publish_time_guards must verify statistical claims against sealed research ground truth at publish time",
            file.to_path_buf(),
            1,
        ));
    }
    if prod.contains("\"DOCUMENSO_SYNC\"")
        && prod.contains("fn execute_approved_outbox_job")
        && !prod.contains("extract_first_valid_email")
    {
        findings.push(make_finding(
            "AGENT-PUBLISH-STAT-GROUND-002",
            Severity::High,
            "DOCUMENSO_SYNC CRM persistence must extract a single valid primaryEmail via extract_first_valid_email",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_bandit_conservation_and_by_r16(
    file: &Path,
    rel_str: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if extract_all_rust_fn_spans(prod, None, "resolve_pending_bandit_decisions")
        .iter()
        .any(|b| {
            !b.contains("record_bandit_trial_fraction")
                && !b.contains("apply_bandit_trial_fraction_on")
        })
    {
        findings.push(make_finding(
            "BANDIT-TRIAL-CONSERVATION-BY-003",
            Severity::High,
            "resolve_pending_bandit_decisions must update Beta posteriors via conserved trial mass (da + db == 1.0) in record_bandit_trial_fraction",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("agent-service/src/sweeps_ext.rs")
        && !prod.contains("benjamini_yekutieli_discoveries")
    {
        findings.push(make_finding(
            "BANDIT-TRIAL-CONSERVATION-BY-003",
            Severity::Medium,
            "agent-service rollups must apply benjamini_yekutieli_discoveries under dependent calendar-slot competition",
            file.to_path_buf(),
            1,
        ));
    }
}
