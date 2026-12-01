use super::{make_finding, strip_rust_line_comments_quote_aware};
use crate::findings::{Finding, Severity};
use std::path::Path;

pub(super) fn check_round15_rules(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if !rel_str.ends_with(".rs") {
        return;
    }
    let prod = strip_rust_line_comments_quote_aware(content);
    check_kepler_governor_r15(file, rel_str, &prod, findings);
    check_sablier_duty_cycle_and_reachability_r15(file, rel_str, &prod, findings);
    check_host_ai_and_kv_cache_r15(file, rel_str, &prod, findings);
}

fn check_kepler_governor_r15(file: &Path, rel_str: &str, prod: &str, findings: &mut Vec<Finding>) {
    if !rel_str.ends_with("gpu_governor.rs") || !prod.contains("fn try_rent_slot(") {
        return;
    }
    let has_real_cross_lane_guard = prod.contains("SlotLane::HeavyExclusive")
        && prod.contains("SlotLane::Gpu0Fast")
        && prod.contains("SlotLane::Gpu1Fast")
        && prod.contains("lane_active_count")
        && !prod.contains("cross_lane_conflict = false");
    if !has_real_cross_lane_guard
        || prod.contains("Self::Gpu0Fast => 15")
        || prod.contains("Self::Gpu1Fast => 30")
    {
        findings.push(make_finding(
            "GOV-KEPLER-CROSS-LANE-LOCK-001",
            Severity::Critical,
            "gpu_governor must enforce HeavyExclusive <-> Gpu0Fast/Gpu1Fast cross-lane VRAM exclusion and >=90s fast-lane TTLs",
            file.to_path_buf(),
            1,
        ));
    }
    if !prod.contains("retired_tickets") || !prod.contains("/v1/sablier/release") {
        findings.push(make_finding(
            "GOV-SFQ-LATE-RELEASE-CHARGE-001",
            Severity::High,
            "gpu_governor must retain retired_tickets for late SFQ vruntime billing and expose POST /v1/sablier/release",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_sablier_duty_cycle_and_reachability_r15(
    file: &Path,
    rel_str: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("agent-harness/src/lib.rs")
        && prod.contains("fn wake_satellite_blocking(")
        && !prod.contains("/v1/sablier/release")
    {
        findings.push(make_finding(
            "SABLIER-DUTY-CYCLE-RESONANCE-001",
            Severity::High,
            "GovernorClient::wake_satellite_blocking must release /v1/sablier/release immediately upon wake completion",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("agent-service/src/scheduler.rs")
        && prod.contains("fn spawn_background_workers(")
    {
        let sec = prod
            .split("fn spawn_background_workers(")
            .nth(1)
            .unwrap_or("");
        if !sec.contains("ALWAYS_ON_ENTITIES") || !sec.contains("COLD_SATELLITE_ENTITIES") {
            findings.push(make_finding(
                "SABLIER-DUTY-CYCLE-RESONANCE-001",
                Severity::High,
                "spawn_background_workers must isolate ALWAYS_ON_ENTITIES (3m/15m) from sequential COLD_SATELLITE_ENTITIES (>=6h) to prevent Sablier RAM OOM",
                file.to_path_buf(),
                1,
            ));
        }
        if !sec.contains("run_crm_hygiene_for_entity")
            && !prod.contains("sweep_research_and_event_intel")
        {
            findings.push(make_finding(
                "AGENT-ROLE-REACHABILITY-001",
                Severity::Medium,
                "agent-service scheduler must invoke CRM hygiene, arXiv/Meet research, and enrichment capabilities from sweeps_ext",
                file.to_path_buf(),
                1,
            ));
        }
    }
}

fn check_host_ai_and_kv_cache_r15(
    file: &Path,
    rel_str: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if (rel_str.ends_with("shigaki-srv/src/ai_gsd.rs")
        && prod.contains("fn query_llama_schema_on("))
        || (rel_str.ends_with("shigaki-srv/src/ops/steward.rs")
            && prod.contains("fn query_gpu_ai_on("))
    {
        if !prod.contains("rent_host_slot_sync") || !prod.contains("cache_prompt") {
            findings.push(make_finding(
                "SRV-HOST-AI-GOVERNED-001",
                Severity::High,
                "Host llama/burst calls in ai_gsd.rs and steward.rs must acquire/release :8097 GPU slots and pass cache_prompt: true",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("agent-core/src/inference.rs")
        && prod.contains("fn chat_json_schema_for(")
        && (!prod.contains("cache_prompt") || !prod.contains("heartbeat_slot"))
    {
        findings.push(make_finding(
            "KV-CACHE-PROMPT-REUSE-001",
            Severity::Medium,
            "HeavyInferenceLease::chat_json_schema_for must pass cache_prompt: true and renew GPU leases via heartbeat_slot",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("transcriber-rs/src/main.rs")
        && prod.contains("enable_thinking")
        && !prod.contains("cache_prompt")
    {
        findings.push(make_finding(
            "KV-CACHE-PROMPT-REUSE-001",
            Severity::Medium,
            "Meet transcriber-rs llama chat completions must pass cache_prompt: true",
            file.to_path_buf(),
            1,
        ));
    }
}
