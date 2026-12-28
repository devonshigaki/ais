use super::{extract_all_rust_fn_spans, iter_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_srv_w29_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::SovereignSrv) {
        return;
    }
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
    {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    check_crypto_private_key_and_imds_zeroize_w29(ctx, prod, findings);
    check_docker_no_secret_env_argv_w29(ctx, prod, findings);
    check_gpu_governor_smi_watchdog_w29(ctx, prod, findings);
    check_host_ops_and_mail_bounded_w29(ctx, prod, findings);
}

fn check_crypto_private_key_and_imds_zeroize_w29(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for span in extract_all_rust_fn_spans(prod, None, "extract_acme_cert_pair") {
        let compact: String = span.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.contains("decode_base64")
            && compact.contains("\"key\"")
            && (!compact.contains("Zeroizing::new(decode_base64")
                || !compact.contains("Zeroizing<Vec<u8>>"))
        {
            findings.push(make_finding(
                "CRYPTO-PRIVATE-KEY-AND-IMDS-TOKEN-ZEROIZE-001",
                Severity::High,
                "extract_acme_cert_pair must wrap decoded TLS private key bytes in Zeroizing<Vec<u8>>",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_name in ["run_sync_mail_cert", "mail_ssl_bundle_digest"] {
        for span in extract_all_rust_fn_spans(prod, None, fn_name) {
            let raw_key_read = span.match_indices("fs::read(").any(|(idx, _)| {
                let tail = &span[idx + "fs::read(".len()..];
                let arg_slice: String = tail.chars().take(80).collect();
                arg_slice.contains(".key")
                    || arg_slice.contains("key_dest")
                    || arg_slice.contains("key_path")
            });
            if raw_key_read {
                findings.push(make_finding(
                    "CRYPTO-PRIVATE-KEY-AND-IMDS-TOKEN-ZEROIZE-001",
                    Severity::High,
                    format!(
                        "{fn_name} must read TLS *.key files via read_secret_bytes_zeroizing rather than raw fs::read"
                    ),
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    for span in extract_all_rust_fn_spans(prod, None, "render_postfix_sasl_lines") {
        if !span.contains("Zeroizing<String>") {
            findings.push(make_finding(
                "CRYPTO-PRIVATE-KEY-AND-IMDS-TOKEN-ZEROIZE-001",
                Severity::High,
                "render_postfix_sasl_lines must return Vec<Zeroizing<String>> instead of plaintext Vec<String>",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_name in ["access_token", "fetch_access_token"] {
        for span in extract_all_rust_fn_spans(prod, None, fn_name) {
            if (span.contains("metadata_url") || span.contains("computeMetadata"))
                && !span.contains("Result<Zeroizing<String>")
                && !span.contains("Result<zeroize::Zeroizing<String>")
            {
                findings.push(make_finding(
                    "CRYPTO-PRIVATE-KEY-AND-IMDS-TOKEN-ZEROIZE-001",
                    Severity::High,
                    format!(
                        "{fn_name} must return Result<Zeroizing<String>, String> so IMDS/OAuth2 bearer tokens are zeroized on drop"
                    ),
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_docker_no_secret_env_argv_w29(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for (fn_name, body) in iter_rust_fn_spans(prod) {
        if body.contains("\"docker\"")
            && (body.contains("\"-e\"") || body.contains("\"--env\""))
            && (body.contains("POSTGRES_PASSWORD=")
                || body.contains("PGPASSWORD=")
                || body.contains("SECRET=")
                || body.contains("API_KEY=")
                || body.contains("PASSWORD="))
        {
            findings.push(make_finding(
                "PROC-NO-SECRET-ENV-IN-DOCKER-ARGV-001",
                Severity::Critical,
                format!(
                    "{fn_name} passes secret environment variables directly in docker argv (exposed via /proc/<pid>/cmdline; use 0o600 --env-file)"
                ),
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_gpu_governor_smi_watchdog_w29(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for span in extract_all_rust_fn_spans(prod, None, "run_gpu_governor")
        .into_iter()
        .chain(extract_all_rust_fn_spans(
            prod,
            None,
            "poll_nvidia_smi_sample",
        ))
    {
        if span.contains("nvidia-smi")
            && (!span.contains("timeout(")
                || !span.contains("kill_on_drop(true)")
                || !span.contains("consecutive_smi_timeouts"))
        {
            findings.push(make_finding(
                "GPU-GOVERNOR-SMI-TIMEOUT-AND-TOKEN-ZEROIZE-001",
                Severity::High,
                "run_gpu_governor must bound nvidia-smi with tokio::time::timeout, kill_on_drop(true), and consecutive_smi_timeouts tracking",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for span in extract_all_rust_fn_spans(prod, None, "thermal_mode_for_temp") {
        if !span.contains("consecutive_smi_timeouts") {
            findings.push(make_finding(
                "GPU-GOVERNOR-SMI-TIMEOUT-AND-TOKEN-ZEROIZE-001",
                Severity::High,
                "thermal_mode_for_temp must escalate Nominal -> DrainAtSavepoint when consecutive_smi_timeouts >= 3",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for span in extract_all_rust_fn_spans(prod, None, "ensure_governor_token_env_file") {
        if span.contains("GOVERNOR_API_TOKEN") && !span.contains("Zeroizing") {
            findings.push(make_finding(
                "GPU-GOVERNOR-SMI-TIMEOUT-AND-TOKEN-ZEROIZE-001",
                Severity::High,
                "ensure_governor_token_env_file must wrap GOVERNOR_API_TOKEN key material in Zeroizing",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for (fn_name, body) in iter_rust_fn_spans(prod) {
        if body.contains("var(\"GOVERNOR_API_TOKEN\")") && !body.contains("Zeroizing") {
            findings.push(make_finding(
                "GPU-GOVERNOR-SMI-TIMEOUT-AND-TOKEN-ZEROIZE-001",
                Severity::High,
                format!(
                    "{fn_name} must read GOVERNOR_API_TOKEN into Zeroizing<String> rather than plain String"
                ),
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_host_ops_and_mail_bounded_w29(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for span in extract_all_rust_fn_spans(prod, None, "run_power_tune") {
        let compact: String = span.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.contains("Command::new(\"nvidia-smi\")") {
            findings.push(make_finding(
                "HOST-OPS-BOUNDED-KUBECTL-AND-CHECKED-RELOAD-001",
                Severity::High,
                "run_power_tune must run nvidia-smi -pm 1 via daemon::run_cmd_bounded after CPU scaling clamp",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for span in extract_all_rust_fn_spans(prod, None, "sync_live_prometheus_config_and_reload") {
        let compact: String = span.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.contains("Command::new(\"k3s\")")
            || (!span.contains("parse_http_status_code")
                && !span.contains("trigger_prometheus_http_reload"))
        {
            findings.push(make_finding(
                "HOST-OPS-BOUNDED-KUBECTL-AND-CHECKED-RELOAD-001",
                Severity::High,
                "sync_live_prometheus_config_and_reload must bound k3s kubectl calls and verify 2xx HTTP status on POST /-/reload",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for span in extract_all_rust_fn_spans(prod, None, "warn_on_static_k8s_manifest_drift") {
        let compact: String = span.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.contains("Command::new(\"k3s\")") {
            findings.push(make_finding(
                "HOST-OPS-BOUNDED-KUBECTL-AND-CHECKED-RELOAD-001",
                Severity::High,
                "warn_on_static_k8s_manifest_drift must bound k3s kubectl diff via daemon::run_cmd_bounded",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_name in ["run_sync_mail_cert", "sync_postfix_sasl"] {
        for span in extract_all_rust_fn_spans(prod, None, fn_name) {
            let compact: String = span.chars().filter(|c| !c.is_whitespace()).collect();
            if compact.contains("Command::new(\"docker\")") {
                findings.push(make_finding(
                    "HOST-OPS-BOUNDED-KUBECTL-AND-CHECKED-RELOAD-001",
                    Severity::High,
                    format!(
                        "{fn_name} must bound docker exec sovereign-mailserver via timeout / daemon::run_cmd_bounded"
                    ),
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn w29_rules_detect_tls_key_imds_docker_argv_gpu_smi_and_host_ops_gaps() {
        let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        let bad_key = crate::boundary_rules::scan_file_boundaries(
            Path::new("."),
            Path::new("relocated/w29/gcs_vault.rs"),
            "pub fn extract_acme_cert_pair(s: &str, d: &str) -> Option<(Vec<u8>, Vec<u8>)> { let crt = decode_base64(\"a\")?; let key = decode_base64(entry[\"key\"].as_str()?)?; Some((crt, key)) }\n",
            &srv_pallets,
        );
        assert!(bad_key
            .iter()
            .any(|f| f.rule_code == "CRYPTO-PRIVATE-KEY-AND-IMDS-TOKEN-ZEROIZE-001"));

        let bad_imds = crate::boundary_rules::scan_file_boundaries(
            Path::new("."),
            Path::new("relocated/w29/promoter.rs"),
            "pub async fn access_token(&self) -> Result<String, String> { let _ = &self.cfg.metadata_url; Ok(String::new()) }\n",
            &srv_pallets,
        );
        assert!(bad_imds
            .iter()
            .any(|f| f.rule_code == "CRYPTO-PRIVATE-KEY-AND-IMDS-TOKEN-ZEROIZE-001"));

        let bad_docker = crate::boundary_rules::scan_file_boundaries(
            Path::new("."),
            Path::new("relocated/w29/verify.rs"),
            "fn run_pg() { let _ = Command::new(\"docker\").args([\"run\", \"-e\", \"POSTGRES_PASSWORD=pw\"]).status(); }\n",
            &srv_pallets,
        );
        assert!(bad_docker
            .iter()
            .any(|f| f.rule_code == "PROC-NO-SECRET-ENV-IN-DOCKER-ARGV-001"));

        let bad_smi = crate::boundary_rules::scan_file_boundaries(
            Path::new("."),
            Path::new("relocated/w29/gpu_governor.rs"),
            "pub async fn run_gpu_governor() { let _ = tokio::process::Command::new(\"nvidia-smi\").output().await; }\n",
            &srv_pallets,
        );
        assert!(bad_smi
            .iter()
            .any(|f| f.rule_code == "GPU-GOVERNOR-SMI-TIMEOUT-AND-TOKEN-ZEROIZE-001"));

        let bad_host = crate::boundary_rules::scan_file_boundaries(
            Path::new("."),
            Path::new("relocated/w29/host_ops.rs"),
            "fn sync_live_prometheus_config_and_reload(repo_dir: &Path) { let _ = Command::new(\"k3s\").args([\"kubectl\", \"diff\"]).status(); }\n",
            &srv_pallets,
        );
        assert!(bad_host
            .iter()
            .any(|f| f.rule_code == "HOST-OPS-BOUNDED-KUBECTL-AND-CHECKED-RELOAD-001"));

        if let Some(ctx) = RoundScanCtx::new(
            Path::new("relocated/w29/host_ops.rs"),
            "relocated/w29/host_ops.rs",
            "pub fn run_power_tune() -> bool { let _ = Command::new(\"nvidia-smi\").args([\"-pm\", \"1\"]).status(); true }\n",
            &srv_pallets,
        ) {
            let mut out = Vec::new();
            check_srv_w29_rules(&ctx, &mut out);
            assert!(out
                .iter()
                .any(|f| f.rule_code == "HOST-OPS-BOUNDED-KUBECTL-AND-CHECKED-RELOAD-001"));
        }
    }
}
