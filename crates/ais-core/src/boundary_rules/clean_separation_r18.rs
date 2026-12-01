use super::{make_finding, strip_rust_line_comments_quote_aware};
use crate::findings::{Finding, Severity};
use std::path::Path;

pub(super) fn check_round18_rules(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    check_web_form_and_feed_r18(file, rel_str, content, findings);
    check_k8s_and_docker_r18(file, rel_str, content, findings);
    if !rel_str.ends_with(".rs") {
        return;
    }
    let prod = strip_rust_line_comments_quote_aware(content);
    check_rust_cal_stat_beta_r18(file, rel_str, &prod, findings);
}

fn check_web_form_and_feed_r18(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    let is_ts = rel_str.ends_with(".ts") || rel_str.ends_with(".tsx");
    if !is_ts {
        return;
    }
    if content.contains("onSubmit={(e) => e.preventDefault()}")
        || content.contains("onSubmit={e => e.preventDefault()}")
    {
        findings.push(make_finding(
            "WEB-ENTITY-FORM-PARITY-001",
            Severity::Critical,
            "Contact/form handler silently swallows submissions with no-op e.preventDefault()",
            file.to_path_buf(),
            1,
        ));
    }
    let hash_throws_on_salt = content.split("function hash").skip(1).any(|blk| {
        let head: String = blk.chars().take(480).collect();
        head.contains("IP_HASH_SALT") && head.contains("throw new Error")
    });
    if hash_throws_on_salt {
        findings.push(make_finding(
            "WEB-ENTITY-FORM-PARITY-001",
            Severity::Critical,
            "IP/email GDPR log hashing must not throw uncaught 500s in production when IP_HASH_SALT is unset",
            file.to_path_buf(),
            1,
        ));
    }
    if (rel_str.contains("/api/")
        || rel_str.ends_with("route.ts")
        || rel_str.ends_with("route.tsx"))
        && content.contains("N8N_WEBHOOK_URL")
        && !content.contains("SOVEREIGN_AGENT_FORM_URL")
    {
        findings.push(make_finding(
            "WEB-ENTITY-FORM-PARITY-001",
            Severity::Critical,
            "Form API route targets legacy N8N_WEBHOOK_URL without HMAC SOVEREIGN_AGENT_FORM_URL forwarding",
            file.to_path_buf(),
            1,
        ));
    }
    if content.contains("SOVEREIGN_AGENT_FEED_URL") {
        let has_no_store =
            content.contains("cache: \"no-store\"") || content.contains("cache: 'no-store'");
        let has_cap = content.contains("MAX_AGENT_FEED_BYTES");
        let has_slug = content.contains("SLUG_RE") || content.contains("sanitizeAgentSlug");
        if has_no_store || !has_cap || !has_slug {
            findings.push(make_finding(
                "WEB-AGENT-FEED-SAFE-002",
                Severity::High,
                "SOVEREIGN_AGENT_FEED_URL feed loader must avoid cache:no-store, bound response bytes (MAX_AGENT_FEED_BYTES), and validate SLUG_RE",
                file.to_path_buf(),
                1,
            ));
        }
    }
}

fn check_k8s_and_docker_r18(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("07-marketing.yaml") {
        for doc in content.split("\n---") {
            if doc.contains("kind: Deployment")
                && doc.contains("SOVEREIGN_AGENT_FEED_URL")
                && !doc.contains("SOVEREIGN_AGENT_FORM_URL")
            {
                findings.push(make_finding(
                    "WEB-ENTITY-FORM-PARITY-001",
                    Severity::High,
                    "Marketing Deployment in 07-marketing.yaml consuming SOVEREIGN_AGENT_FEED_URL must wire SOVEREIGN_AGENT_FORM_URL + FORMS_WEBHOOK_SECRET",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if rel_str.ends_with("04-satellites.yaml") || rel_str.ends_with("04-entity-satellites.yaml") {
        for doc in content.split("\n---") {
            if (doc.contains("kind: Deployment") || doc.contains("kind: StatefulSet"))
                && doc.contains("sablierapp.dev/enable: \"true\"")
                && doc.contains("replicas: 1")
            {
                findings.push(make_finding(
                    "K8S-SABLIER-ZERO-REPLICA-SPEC-001",
                    Severity::Medium,
                    "Sablier-managed satellite Deployment must declare replicas: 0 in manifest so kubectl apply never force-wakes cold pods",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if rel_str.ends_with("dynamic-k8s.yml") && content.contains("sablierUrl:") {
        let bad_sab = content.split("sablierUrl:").skip(1).any(|blk| {
            let head: String = blk.chars().take(480).collect();
            head.contains("sessionDuration: \"15m\"") || !head.contains("\"^$\"")
        });
        if bad_sab {
            findings.push(make_finding(
                "SABLIER-SLIDING-SESSION-AND-EMPTY-UA-001",
                Severity::High,
                "Sablier public middlewares must cap sliding sessionDuration <= 5m and ignore empty User-Agent (\"^$\") probes",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("Dockerfile.sovereign")
        && content.contains("dist/${COMPONENT}")
        && (!content.contains("ARG GIT_COMMIT_SHA") || !content.contains("ENV GIT_COMMIT_SHA"))
    {
        findings.push(make_finding(
            "SRV-BETA-CANARY-SHA-VERIFY-002",
            Severity::High,
            "Dockerfile.sovereign must propagate ARG/ENV GIT_COMMIT_SHA into build_sha health provenance",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_rust_cal_stat_beta_r18(
    file: &Path,
    rel_str: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if prod.contains("fn audit_cal_bookings_and_slots(")
        && (!prod.contains("extract_cal_bookings_and_total")
            || prod.contains("wake_satellite_blocking(entity.as_str(), \"cal\", grp, \"15m\")")
            || (prod.contains("/api/v2/bookings")
                && !prod.contains("sortCreatedAt=desc")
                && !prod.contains("created_at_unix")))
    {
        findings.push(make_finding(
            "CAL-V2-ENVELOPE-AND-MONOTONIC-LIFT-002",
            Severity::High,
            "audit_cal_bookings_and_slots must parse nested Cal.com v2 data.bookings/items + createdAt flow, and use 5m Sablier wake",
            file.to_path_buf(),
            1,
        ));
    }
    if prod.contains("fn upsert_cal_snapshot(")
        && prod.contains("MAX(entity_cal_snapshots.confirmed_bookings")
        && !prod.contains("attributed_cal_bookings")
    {
        findings.push(make_finding(
            "CAL-V2-ENVELOPE-AND-MONOTONIC-LIFT-002",
            Severity::High,
            "OutboxStore must attribute bookings via deduplicated attributed_cal_bookings flow instead of peak upcoming stock MAX(...)",
            file.to_path_buf(),
            1,
        ));
    }
    if (rel_str.ends_with("sweeps_ext.rs") || prod.contains("benjamini_yekutieli_discoveries("))
        && (prod.contains("(-0.5 * z")
            || prod.contains("* z.max(0.0)).exp()")
            || (prod.contains("fn compute_by_fdr_summary(")
                && (!prod.contains("compute_snips_arm_estimates")
                    || (prod.contains(".floor() as u64") && prod.contains(", 0.10)")))))
    {
        findings.push(make_finding(
            "STAT-EXACT-BINOMIAL-TAIL-001",
            Severity::High,
            "Bandit FDR rollup must consume compute_snips_arm_estimates against empirical pooled baseline with calibrated binomial_upper_tail_p (never exp(-z^2/2) or hardcoded 0.10 null)",
            file.to_path_buf(),
            1,
        ));
    }
    if (rel_str.ends_with("beta_deploy.rs") || prod.contains("fn probe_beta_canary("))
        && (!prod.contains("verify_beta_health_payload") || !prod.contains("GIT_COMMIT_SHA="))
    {
        findings.push(make_finding(
            "SRV-BETA-CANARY-SHA-VERIFY-002",
            Severity::High,
            "beta_deploy probe_beta_canary must verify JSON status=='healthy', build_sha prefix, and X-Robots-Tag noindex",
            file.to_path_buf(),
            1,
        ));
    }
    check_ais_perf_boot_github_and_sablier_r19(file, rel_str, "", prod, findings);
}

fn check_ais_perf_boot_github_and_sablier_r19(
    file: &Path,
    rel_str: &str,
    _content: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if (rel_str.ends_with("boundary_rules/clean_separation.rs")
        && prod.contains("fn extract_all_rust_fn_spans(")
        && !prod.contains("!prod.contains(fn_name)"))
        || (rel_str.ends_with("ais-core/src/discovery.rs")
            && prod.contains("pub fn discover_manifests(")
            && !prod.contains("compile_manifest_excludes"))
    {
        findings.push(make_finding(
            "AIS-WALKDIR-SUBTREE-PRUNE-001",
            Severity::High,
            "ais-core discovery/CST extractors must prune manifest excludes inside WalkDir filter_entry and fast-reject on !prod.contains(fn_name)",
            file.to_path_buf(),
            1,
        ));
    }
    if prod.contains("fn spawn_background_workers(")
        && prod.contains("tokio::time::interval(")
        && !prod.contains("interval_at(")
    {
        findings.push(make_finding(
            "AGENT-BOOT-JITTER-AND-CADENCE-001",
            Severity::High,
            "spawn_background_workers must stagger startup via tokio::time::interval_at instead of simultaneous t=0 interval ticks",
            file.to_path_buf(),
            1,
        ));
    }
    if prod.contains("fn emit_eod_rollups(")
        && (!prod.contains("86_400") || prod.contains("for entity in EntitySlug::all()"))
    {
        findings.push(make_finding(
            "AGENT-BOOT-JITTER-AND-CADENCE-001",
            Severity::Medium,
            "emit_eod_rollups must gate on 86_400s UTC-day cadence and iterate only over swept entities",
            file.to_path_buf(),
            1,
        ));
    }
    if prod.contains("fetch_github_engineering_report(")
        && (prod.contains("\"devonshigaki/shigaki-srv\"")
            || prod.contains("\"devonshigaki/freshcredit\"")
            || prod.contains("\"devonshigaki/agents\""))
    {
        findings.push(make_finding(
            "AGENT-GITHUB-REMOTE-GROUNDED-001",
            Severity::High,
            "GitHub probe must never query air-gapped shigaki-srv or non-existent devonshigaki/freshcredit|agents repo slugs",
            file.to_path_buf(),
            1,
        ));
    }
}
