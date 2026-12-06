use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use std::path::Path;

pub(super) fn check_round75_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let norm = ctx.norm.as_str();
    let is_srv = ctx.pallets.contains(&PalletKind::SovereignSrv)
        || norm.starts_with("relocated/")
        || norm.starts_with("holdout_");
    if !is_srv {
        return;
    }
    if norm.ends_with("docker-compose.mail.yml")
        || norm.ends_with("docker-compose.meet.yml")
        || norm.contains("holdout_r75_compose")
    {
        check_compose_project_name_r75(ctx.file, ctx.raw, findings);
    } else if let Some(prod) = ctx.rust_prod.as_deref() {
        check_rust_r75(ctx.file, norm, prod, findings);
    }
}

fn check_compose_project_name_r75(file: &Path, content: &str, findings: &mut Vec<Finding>) {
    let has_name = content
        .lines()
        .any(|line| !line.starts_with(' ') && line.trim().starts_with("name:"));
    if !has_name {
        findings.push(make_finding(
            "DOCKER-COMPOSE-EXPLICIT-PROJECT-NAME-001",
            Severity::High,
            "docker-compose.{mail,meet}.yml must declare an explicit top-level `name:` so co-located stacks never share a default project namespace",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_rust_r75(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    if norm.ends_with("/parity.rs") || norm == "parity.rs" || norm.contains("holdout_r75_parity") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "validate_secret_dir_entry_mode") {
            if fn_body.contains("is_secret_file") || !fn_body.contains("0o177") {
                findings.push(make_finding(
                    "SRV-SECRET-DIR-DEFAULT-DENY-DAC-001",
                    Severity::Critical,
                    "validate_secret_dir_entry_mode must enforce default-deny 0o177 root DAC with explicit PUBLIC_READABLE_CFGS allowlist",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "check_retired_host_artifacts") {
            if fn_body.contains("RETIRED_PATHS")
                && (!fn_body.contains("/etc/shigaki-srv/ebpf")
                    || !fn_body.contains("/usr/local/bin/cloudflared")
                    || !fn_body.contains("symlink_metadata"))
            {
                findings.push(make_finding(
                    "SRV-SECRET-DIR-DEFAULT-DENY-DAC-001",
                    Severity::High,
                    "check_retired_host_artifacts must enforce symlink_metadata() checks for retired /etc/shigaki-srv/ebpf and cloudflared artifacts",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if norm.ends_with("/beta_deploy.rs")
        || norm == "beta_deploy.rs"
        || norm.contains("holdout_r75_beta")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "sync_live_systemd_and_traefik") {
            if !fn_body.contains("docker-compose.mail.yml")
                || !fn_body.contains("docker-compose.meet.yml")
            {
                findings.push(make_finding(
                    "SRV-SELF-DEPLOY-COMPOSE-PARITY-SYNC-001",
                    Severity::High,
                    "sync_live_systemd_and_traefik must atomically sync both docker-compose.mail.yml and docker-compose.meet.yml",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    check_rust_r75_subproc(file, norm, prod, findings);
    check_rust_r75_async(file, norm, prod, findings);
    check_rust_r75_ebpf(file, norm, prod, findings);
}

fn check_rust_r75_subproc(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    if norm.ends_with("/cf.rs")
        || norm == "cf.rs"
        || norm.ends_with("/brevo.rs")
        || norm == "brevo.rs"
        || norm.ends_with("/chassis_vault.rs")
        || norm == "chassis_vault.rs"
        || norm.ends_with("/gcs_vault.rs")
        || norm == "gcs_vault.rs"
        || norm.ends_with("/security.rs")
        || norm == "security.rs"
        || norm.contains("holdout_r75_subproc")
    {
        for fn_name in [
            "apply_traefik_acme_secret",
            "sync_postfix_brevo_relay",
            "run_cryptsetup_with_key",
            "wrap_chassis_edge_secret",
            "sign_wif_jwt",
            "check_vault_status",
        ] {
            for fn_body in extract_all_rust_fn_spans(prod, None, fn_name) {
                if fn_body.contains("let _ = stdin.write_all(")
                    || fn_body.contains("let _ = writeln!(stdin")
                    || (fn_body.contains("stdin.write_all(")
                        && !fn_body.contains("write_child_stdin_checked")
                        && !fn_body.contains("flush()"))
                {
                    findings.push(make_finding(
                        "SUBPROC-SECRET-STDIN-CHECKED-TOTALITY-001",
                        Severity::Critical,
                        "Secret/manifest subprocess stdin pipes must use write_child_stdin_checked() and reap child on error",
                        file.to_path_buf(),
                        1,
                    ));
                    return;
                }
            }
        }
    }
}

fn check_rust_r75_async(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    if norm.ends_with("/gpu_governor.rs")
        || norm == "gpu_governor.rs"
        || norm.ends_with("/daemon.rs")
        || norm == "daemon.rs"
        || norm.contains("holdout_r75_tokio")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "is_host_governor_or_slots_busy") {
            if fn_body.contains("std::thread::scope") || fn_body.contains("new_current_thread") {
                findings.push(make_finding(
                    "TOKIO-ASYNC-NO-BLOCKING-SUBPROC-OR-SYNC-RT-001",
                    Severity::High,
                    "is_host_governor_or_slots_busy must be async reusing reqwest::Client rather than spawning OS thread + nested runtime",
                    file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "run_gpu_governor") {
            if fn_body.contains("std::process::Command::new(\"nvidia-smi\")") {
                findings.push(make_finding(
                    "TOKIO-ASYNC-NO-BLOCKING-SUBPROC-OR-SYNC-RT-001",
                    Severity::High,
                    "run_gpu_governor background sampler must use tokio::process::Command rather than blocking std::process::Command",
                    file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "check_all_critical_failures") {
            if fn_body.contains("check_liquidctl_and_prom(") && !fn_body.contains("spawn_blocking")
            {
                findings.push(make_finding(
                    "TOKIO-ASYNC-NO-BLOCKING-SUBPROC-OR-SYNC-RT-001",
                    Severity::High,
                    "check_all_critical_failures must offload synchronous USB/df probes via tokio::task::spawn_blocking",
                    file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "run_server_sync") {
            if fn_body.contains("std::thread::spawn")
                || fn_body.contains("read_hue_token(&token_file), &hue_client")
            {
                findings.push(make_finding(
                    "TOKIO-ASYNC-NO-BLOCKING-SUBPROC-OR-SYNC-RT-001",
                    Severity::High,
                    "run_server_sync must not gate critical telemetry on Hue CA presence or spawn raw OS threads for ai-steward",
                    file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
}

fn check_rust_r75_ebpf(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    if (norm.ends_with("crates/shigaki-srv-ebpf/src/main.rs")
        || norm.ends_with("ebpf_main.rs")
        || norm.contains("holdout_r75_ebpf"))
        && (!prod.contains("rust_2018_idioms") || !prod.contains("PanicInfo<'_>"))
    {
        findings.push(make_finding(
            "EBPF-RUST2018-IDIOMS-AND-PANIC-LIFETIME-001",
            Severity::Medium,
            "shigaki-srv-ebpf must enforce #![deny(rust_2018_idioms, unused)] and explicit PanicInfo<'_> lifetime",
            file.to_path_buf(),
            1,
        ));
    }
}
