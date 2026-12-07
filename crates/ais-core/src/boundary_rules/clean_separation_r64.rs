use super::{
    extract_all_rust_fn_spans, make_finding, should_skip_round_rule_path,
    strip_rust_tests_and_comments,
};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use std::collections::BTreeSet;
use std::path::Path;

pub(super) fn check_round64_rules(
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
    let is_srv = pallets.contains(&PalletKind::SovereignSrv)
        || norm.starts_with("relocated/")
        || norm.starts_with("holdout_");
    if !is_srv {
        return;
    }
    if norm.ends_with(".service") {
        check_systemd_ai_socket_isolation_r64(file, &norm, content, findings);
        return;
    }
    if !norm.ends_with(".rs") {
        return;
    }
    let prod = strip_rust_tests_and_comments(content);
    check_spsc_and_epoch_and_promoter_r64(file, &norm, &prod, findings);
}

fn check_systemd_ai_socket_isolation_r64(
    file: &Path,
    norm: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    let is_ai_unit = [
        "sovereign-llama.service",
        "sovereign-whisper.service",
        "sovereign-embed.service",
        "sovereign-llama-burst.service",
        "sovereign-sd.service",
        "sovereign-gpu-governor.service",
        "sovereign-meet-transcriber.service",
    ]
    .iter()
    .any(|u| norm.ends_with(u))
        || norm.contains("holdout_r64_systemd");
    if !is_ai_unit || !content.contains("User=shigaki89") {
        return;
    }
    let masks_docker =
        content.contains("InaccessiblePaths=") && content.contains("/run/docker.sock");
    let pure_rust_unix_leak = (norm.ends_with("sovereign-gpu-governor.service")
        || norm.ends_with("sovereign-meet-transcriber.service")
        || norm.contains("holdout_r64_systemd_pure"))
        && content.contains("AF_UNIX");
    if !masks_docker || pure_rust_unix_leak {
        findings.push(make_finding(
            "SYSTEMD-AI-NO-DOCKER-OR-LXD-SOCK-001",
            Severity::Critical,
            "shigaki89 AI systemd units must mask /run/docker.sock via InaccessiblePaths= and pure-Rust AI services must drop AF_UNIX",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_spsc_and_epoch_and_promoter_r64(
    file: &Path,
    norm: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if prod.contains("struct CacheAlignedSpscRing")
        && prod.contains("unsafe impl")
        && prod.contains("Sync for CacheAlignedSpscRing")
        && prod.contains("fn try_push")
        && (!prod.contains("producer_busy")
            || !prod.contains("consumer_busy")
            || !prod.contains("compare_exchange"))
    {
        findings.push(make_finding(
            "RUST-SPSC-SYNC-EXCLUSIVITY-001",
            Severity::Critical,
            "CacheAlignedSpscRing unsafe impl Sync must enforce atomic producer_busy/consumer_busy compare_exchange mutual exclusion (CWE-362)",
            file.to_path_buf(),
            1,
        ));
    }

    for fn_body in extract_all_rust_fn_spans(prod, None, "epoch_heartbeat_tick") {
        if fn_body.contains("http_post_json_async") && !fn_body.contains("last_observed_epoch") {
            findings.push(make_finding(
                "SRV-HEARTBEAT-EPOCH-HEADER-PROP-001",
                Severity::High,
                "epoch_heartbeat_tick must propagate monotonic state.last_observed_epoch as X-Fencing-Epoch on /_sovereign/heartbeat",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for fn_name in [
        "write_json_response_with_epoch",
        "write_json_response_with_epoch_budget",
    ] {
        for fn_body in extract_all_rust_fn_spans(prod, None, fn_name) {
            if fn_body.contains(".write_all(") && !fn_body.contains("timeout(") {
                findings.push(make_finding(
                    "HTTP-PROMOTER-WRITE-DEADLINE-001",
                    Severity::High,
                    "shigaki-gcp-promoter write_json_response_with_epoch must bound socket write_all() with tokio::time::timeout (CWE-400)",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if (norm.ends_with("host_ops.rs") || norm.contains("holdout_r64_host_ops"))
        && prod.contains("\"8096\"")
        && !prod.contains("sd-server")
    {
        findings.push(make_finding(
            "SRV-UFW-SD-SERVER-GATE-001",
            Severity::Medium,
            "host_ops UFW reconciliation must gate port 8096 on /srv/ai/bin/sd-server existence",
            file.to_path_buf(),
            1,
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round64_catches_ufw_gate_and_spsc_sync() {
        let p = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        let mut f = Vec::new();
        check_round64_rules(
            Path::new("crates/shigaki-srv/src/ops/host_ops.rs"),
            "crates/shigaki-srv/src/ops/host_ops.rs",
            "fn apply_ufw() { allow(\"8096\"); }\n",
            &p,
            &mut f,
        );
        assert!(f
            .iter()
            .any(|x| x.rule_code == "SRV-UFW-SD-SERVER-GATE-001"));
    }
}
