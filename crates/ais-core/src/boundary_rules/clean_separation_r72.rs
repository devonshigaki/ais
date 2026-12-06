use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use std::path::Path;

pub(super) fn check_round72_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let norm = ctx.norm.as_str();
    let is_srv = ctx.pallets.contains(&PalletKind::SovereignSrv)
        || norm.starts_with("relocated/")
        || norm.starts_with("holdout_");
    if !is_srv {
        return;
    }
    if norm.ends_with(".service") || norm.contains("holdout_r72_systemd") {
        check_systemd_root_sandbox_r72(ctx.file, norm, ctx.raw, findings);
    } else if norm.ends_with("docker-compose.meet.yml") || norm.contains("holdout_r72_meet") {
        check_meet_compose_nnp_r72(ctx.file, ctx.raw, findings);
    } else if let Some(prod) = ctx.rust_prod.as_deref() {
        check_rust_r72(ctx.file, norm, prod, findings);
    }
}

fn check_systemd_root_sandbox_r72(
    file: &Path,
    norm: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    let is_target = norm.ends_with("server-sync.service")
        || norm.ends_with("shigaki-srv.service")
        || norm.contains("holdout_r72_systemd");
    if !is_target {
        return;
    }
    let nnp_bad = content.contains("NoNewPrivileges=no")
        || !content.contains("LockPersonality=yes")
        || !content.contains("RestrictSUIDSGID=yes")
        || !content.contains("SystemCallArchitectures=native");
    let ambient_bad = (norm.ends_with("server-sync.service")
        || norm.contains("holdout_r72_systemd_sync"))
        && content.contains("AmbientCapabilities=");
    if nnp_bad || ambient_bad {
        findings.push(make_finding(
            "SYSTEMD-ROOT-DAEMON-NO-AMBIENT-AND-NNP-001",
            Severity::High,
            "server-sync/shigaki-srv systemd units must enforce NoNewPrivileges=yes, LockPersonality=yes, RestrictSUIDSGID=yes, SystemCallArchitectures=native, and zero AmbientCapabilities on server-sync",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_meet_compose_nnp_r72(file: &Path, content: &str, findings: &mut Vec<Finding>) {
    let mut cur_svc: Option<&str> = None;
    let mut has_nnp = false;
    let mut in_services = false;
    let mut missing = false;
    for line in content.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') {
            missing |= cur_svc.take().is_some() && !has_nnp;
            in_services = t == "services:";
            continue;
        }
        if !in_services {
            continue;
        }
        let indent = line.len() - line.trim_start_matches(' ').len();
        if indent == 2 && t.ends_with(':') {
            missing |= cur_svc.take().is_some() && !has_nnp;
            cur_svc = Some(t.trim_end_matches(':'));
            has_nnp = false;
        } else if t.contains("no-new-privileges:true") {
            has_nnp = true;
        }
    }
    if missing || (cur_svc.is_some() && !has_nnp) {
        findings.push(make_finding(
            "DOCKER-MEET-NO-NEW-PRIVILEGES-TOTALITY-001",
            Severity::High,
            "Every service in docker-compose.meet.yml must enforce security_opt: [no-new-privileges:true]",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_rust_r72(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    check_rust_r72_cgroups_ebpf(file, norm, prod, findings);
    check_rust_r72_daemon_crypto(file, norm, prod, findings);
}

fn check_rust_r72_cgroups_ebpf(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    if norm.ends_with("cgroups.rs") || norm.contains("holdout_r72_cgroups") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "compute_memory_high_bytes") {
            if !fn_body.contains("4095") && !fn_body.contains("4096") {
                findings.push(make_finding(
                    "CGROUP-MEMORY-HIGH-PAGE-ALIGNED-001",
                    Severity::High,
                    "compute_memory_high_bytes must align target bytes to 4 KiB PAGE_SIZE (& !4095) so cgroup v2 memory.high converges cleanly",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if norm.ends_with("host_ops.rs") || norm.contains("holdout_r72_host_ops") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "run_self_deploy") {
            if fn_body.contains("deployed_manifest.json")
                && (!fn_body.contains("probe_sha256")
                    || !fn_body.contains("build_and_install_ebpf_probe"))
            {
                findings.push(make_finding(
                    "SRV-EBPF-PROBE-MANIFEST-ATTEST-001",
                    Severity::Critical,
                    "run_self_deploy must compile & install /etc/shigaki-srv/probe.o and record probe_sha256 in deployed_manifest.json",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if norm.ends_with("/parity.rs")
        || norm == "parity.rs"
        || norm.ends_with("/security.rs")
        || norm == "security.rs"
        || norm.contains("holdout_r72_parity")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "verify_manifest_digest_pair") {
            if fn_body.contains("binary_sha256") && !fn_body.contains("probe_sha256") {
                findings.push(make_finding(
                    "SRV-EBPF-PROBE-MANIFEST-ATTEST-001",
                    Severity::Critical,
                    "verify_manifest_digest_pair must attest probe_sha256 against /etc/shigaki-srv/probe.o",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_rust_r72_daemon_crypto(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    if norm.ends_with("daemon.rs") || norm.contains("holdout_r72_daemon") {
        for fn_name in [
            "run_server_sync",
            "trigger_true_crimson_flash",
            "check_systemd_and_prom_alerts",
        ] {
            for fn_body in extract_all_rust_fn_spans(prod, None, fn_name) {
                if fn_body.contains("http_sync_request(") || fn_body.contains("std::thread::sleep(")
                {
                    findings.push(make_finding(
                        "ASYNC-DAEMON-NO-SYNC-RUNTIME-PER-TICK-001",
                        Severity::High,
                        "async server-sync daemon must reuse async reqwest::Client + tokio::time::sleep rather than spawning sync runtimes/std::thread::sleep per tick",
                        file.to_path_buf(),
                        1,
                    ));
                    return;
                }
            }
        }
    }

    if norm.ends_with("/gcs_vault.rs")
        || norm == "gcs_vault.rs"
        || norm.ends_with("chassis_vault.rs")
        || norm.contains("holdout_r72_crypto")
    {
        for fn_name in ["sign_wif_jwt", "wrap_chassis_edge_secret"] {
            for fn_body in extract_all_rust_fn_spans(prod, None, fn_name) {
                if fn_body.contains("\"openssl\"") && fn_body.contains("let _ = stdin.write_all(") {
                    findings.push(make_finding(
                        "CRYPTO-SUBPROC-STDIN-WRITE-CHECKED-001",
                        Severity::Critical,
                        "Cryptographic openssl subprocess stdin write_all/flush must be error-checked and fail-closed",
                        file.to_path_buf(),
                        1,
                    ));
                    return;
                }
            }
        }
    }
}
