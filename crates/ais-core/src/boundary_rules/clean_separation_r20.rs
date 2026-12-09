use super::{extract_all_rust_fn_spans, make_finding, strip_rust_line_comments_quote_aware};
use crate::findings::{Finding, Severity};
use std::path::Path;

pub(super) fn check_round20_rules(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    check_r20_edge_and_infra(file, rel_str, content, findings);
    if !rel_str.ends_with(".rs")
        || rel_str.contains("xtask/src/compliance/")
        || rel_str.contains("crates/autoresearch-harness/")
    {
        return;
    }
    let prod = strip_rust_line_comments_quote_aware(content);
    check_r20_ais_and_meet(file, rel_str, &prod, findings);
    check_r20_dr_and_secretary(file, rel_str, &prod, findings);
    check_r20_replay_and_consistency(file, &prod, findings);
    check_r20_kepler_and_autoresearch(file, &prod, findings);
}

fn check_r20_edge_and_infra(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("failover-worker.js")
        && content.contains("X-Sovereign-Replay")
        && (!content.contains("verifyEdgeReplayRequest")
            || !content.contains("X-Sovereign-Replay-Signature"))
    {
        findings.push(make_finding(
            "EDGE-REPLAY-ATTESTATION-PARITY-002",
            Severity::Critical,
            "failover-worker.js must cryptographically sign & verify X-Sovereign-Replay-Signature instead of trusting raw X-Sovereign-Replay headers",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("sovereign-meet-transcriber.service")
        && (!content.contains("meet-transcribe.env")
            || !content.contains("MEET_RECORDINGS_DIR=")
            || !content.contains("MEET_ANALYSIS_DIR=")
            || !content.contains("WHISPER_API_URL=")
            || !content.contains("LLM_CHAT_COMPLETIONS_URL="))
    {
        findings.push(make_finding(
            "MEET-SYSTEMD-ENV-AND-HEARTBEAT-001",
            Severity::High,
            "sovereign-meet-transcriber.service must load meet-transcribe.env and wire MEET_RECORDINGS_DIR, MEET_ANALYSIS_DIR, WHISPER_API_URL, and LLM_CHAT_COMPLETIONS_URL",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("11-agent-service.yaml")
        && content.contains("sovereign-agent")
        && (!content.contains("MEET_ANALYSIS_DIR") || !content.contains("readOnly: true"))
    {
        findings.push(make_finding(
            "MEET-SYSTEMD-ENV-AND-HEARTBEAT-001",
            Severity::High,
            "11-agent-service.yaml must mount MEET_ANALYSIS_DIR readOnly: true for research Meet intelligence",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("07-marketing.yaml") {
        for doc in super::parse_yaml_docs(content) {
            let kind = doc.get("kind").and_then(|v| v.as_str()).unwrap_or("");
            let rendered = serde_yaml::to_string(&doc).unwrap_or_default();
            if kind == "Deployment"
                && rendered.contains("SOVEREIGN_AGENT_FEED_URL")
                && (rendered.contains("runAsUser: 1000")
                    || rendered.contains("gcr.io/")
                    || rendered.contains("us-central1-docker.pkg.dev/")
                    || !rendered.contains("name: PORT"))
            {
                findings.push(make_finding(
                    "K8S-MARKETING-PORT-UID-BIJECTION-001",
                    Severity::High,
                    "Marketing Deployment in 07-marketing.yaml must use sovereign image, runAsUser: 1001, and explicit PORT=8080",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if (rel_str.contains("zaplit-") || rel_str.contains("tisming"))
        && rel_str.ends_with("Dockerfile")
        && (content.contains("PORT=3000") || content.contains("EXPOSE 3000"))
    {
        findings.push(make_finding(
            "K8S-MARKETING-PORT-UID-BIJECTION-001",
            Severity::High,
            "Marketing Next.js Dockerfile must bind PORT=8080 and EXPOSE 8080 to match K8s Service/probe port",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_r20_ais_and_meet(file: &Path, rel_str: &str, prod: &str, findings: &mut Vec<Finding>) {
    if rel_str.ends_with("ais-core/src/ast.rs")
        || rel_str.ends_with("ais-core/src/coverage_bleed.rs")
    {
        let bad_slice = prod.contains("let upper = content.to_uppercase();")
            || (prod.contains("fn is_in_test_or_static_init(")
                && !prod.contains("is_char_boundary"));
        if bad_slice {
            findings.push(make_finding(
                "AIS-UTF8-CHAR-BOUNDARY-001",
                Severity::High,
                "ais-core UTF-8 byte slicers must clamp to is_char_boundary and use to_ascii_uppercase() before offset indexing",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("transcriber-rs/src/main.rs") && prod.contains("fn call_llama_json_on(") {
        let missing_hb = extract_all_rust_fn_spans(prod, None, "call_llama_json_on")
            .iter()
            .any(|b| {
                !b.contains("spawn_governor_heartbeat")
                    || !b.contains("CANONICAL_KV_SYSTEM_PREAMBLE")
            })
            || extract_all_rust_fn_spans(prod, None, "transcribe_audio_whisper")
                .iter()
                .any(|b| !b.contains("spawn_governor_heartbeat"));
        if missing_hb {
            findings.push(make_finding(
                "MEET-SYSTEMD-ENV-AND-HEARTBEAT-001",
                Severity::High,
                "meet transcriber-rs must renew :8097 GPU leases via spawn_governor_heartbeat and prepend CANONICAL_KV_SYSTEM_PREAMBLE",
                file.to_path_buf(),
                1,
            ));
        }
    }
}

fn check_r20_dr_and_secretary(file: &Path, rel_str: &str, prod: &str, findings: &mut Vec<Finding>) {
    if rel_str.ends_with("dr/backup.rs")
        && prod.contains("sovereign-agent-data/state")
        && (!prod.contains("sovereign_agent__")
            || !prod.contains("sovereign-agent-data/media")
            || !prod.contains("sovereign-agent-data/state/reports"))
    {
        findings.push(make_finding(
            "DR-RAID0-AGENT-RPO-TOTALITY-001",
            Severity::High,
            "dr/backup.rs must isolate sovereign-agent SQLite stores via sovereign_agent__ prefix and archive media + reports off-RAID",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("dr/verify.rs")
        && prod.contains("\"satellite_state_extra.enc\"")
        && !prod.contains("sovereign-agent-data/state/reports")
    {
        findings.push(make_finding(
            "DR-RAID0-AGENT-RPO-TOTALITY-001",
            Severity::High,
            "dr/verify.rs must verify sovereign-agent-data/state/reports inside satellite_state_extra.enc",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("dr/rpo.rs")
        && prod.contains("fn run_rpo_sync(")
        && !prod.contains("sync_rpo_agent_sqlite")
    {
        findings.push(make_finding(
            "DR-RAID0-AGENT-RPO-TOTALITY-001",
            Severity::High,
            "dr/rpo.rs must include sync_rpo_agent_sqlite for hourly RAID-0 agent SQLite RPO protection",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("timers/wal_stream.rs")
        && prod.contains("fn ship_sqlite_stores(")
        && !prod.contains("AGENT_STATE_DIR")
    {
        findings.push(make_finding(
            "DR-RAID0-AGENT-RPO-TOTALITY-001",
            Severity::High,
            "wal_stream::ship_sqlite_stores must stream sovereign-agent-data/state SQLite deltas",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("agent-roles/src/secretary.rs")
        && prod.contains("struct SecretaryReporter")
    {
        let bad_sec =
            extract_all_rust_fn_spans(prod, Some("SecretaryReporter"), "with_archive_dir")
                .iter()
                .any(|b| b.contains("read_to_string") || !b.contains("read_tail_envelopes"))
                || !prod.contains("compact_archive_atomic");
        if bad_sec {
            findings.push(make_finding(
                "AGENT-ARCHIVE-BOUNDED-COMPACT-001",
                Severity::High,
                "SecretaryReporter must use bounded read_tail_envelopes and compact_archive_atomic instead of unbounded read_to_string",
                file.to_path_buf(),
                1,
            ));
        }
    }
}

fn check_r20_replay_and_consistency(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    if prod.contains("struct ReplayGuard")
        && prod.contains("fn with_sqlite(")
        && (!prod.contains("idx_replay_nonces_expires")
            || !prod.contains("TransactionBehavior::Immediate"))
    {
        findings.push(make_finding(
            "EDGE-REPLAY-ATTESTATION-PARITY-002",
            Severity::High,
            "ReplayGuard::with_sqlite must index replay_nonces(expires_at) and insert inside TransactionBehavior::Immediate",
            file.to_path_buf(),
            1,
        ));
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "parse_webhook_timestamp_secs") {
        if !fn_body.contains("is_leap") || !fn_body.contains("dp.next().is_some()") {
            findings.push(make_finding(
                "EDGE-REPLAY-ATTESTATION-PARITY-002",
                Severity::High,
                "parse_webhook_timestamp_secs must enforce exact calendar month lengths (including leap years) and reject trailing segments",
                file.to_path_buf(),
                1,
            ));
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "run_with_lease") {
        if fn_body.contains("release_lease(") && !fn_body.contains("release_fenced_lease(") {
            findings.push(make_finding(
                "CONSISTENCY-FENCED-RELEASE-001",
                Severity::Critical,
                "run_with_lease must release leases via epoch-fenced release_fenced_lease(&token) (WHERE name=?1 AND holder=?2 AND epoch=?3)",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if prod.contains("struct Consistency") && prod.contains("fn connection(") {
        for fn_body in extract_all_rust_fn_spans(prod, Some("Consistency"), "connection") {
            if !fn_body.contains("foreign_keys = ON") {
                findings.push(make_finding(
                    "CONSISTENCY-FENCED-RELEASE-001",
                    Severity::High,
                    "Consistency::connection must enforce PRAGMA foreign_keys = ON and busy_timeout with error propagation",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
}

fn check_r20_kepler_and_autoresearch(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    for fn_body in extract_all_rust_fn_spans(prod, None, "simulate_24h_kepler_schedule") {
        if !fn_body.contains("compute_per_die_window_swing")
            || fn_body.contains("window_temps.len() > 5")
        {
            findings.push(make_finding(
                "KEPLER-PER-DIE-SLEW-FENCEPOST-002",
                Severity::High,
                "simulate_24h_kepler_schedule must evaluate per-die thermal slew across 6 fenceposts (5m + t=0 baseline) via compute_per_die_window_swing",
                file.to_path_buf(),
                1,
            ));
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "run_scanner_autoresearch") {
        if !fn_body.contains("worst_hold_tp") {
            findings.push(make_finding(
                "AUTORESEARCH-MULTISEED-HOLDOUT-001",
                Severity::High,
                "run_scanner_autoresearch must sweep evaluate_holdout_compositional_suite across multi-seed loop (worst_hold_tp)",
                file.to_path_buf(),
                1,
            ));
        }
    }
}
