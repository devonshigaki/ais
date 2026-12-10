use super::{extract_all_rust_fn_spans, iter_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_srv_w33_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::SovereignSrv) {
        return;
    }
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
    {
        return;
    }

    if ctx.norm.ends_with(".yaml") || ctx.norm.ends_with(".yml") {
        check_prom_protected_vmswap_parity_w33(ctx, findings);
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    let is_srv_crates = ctx.norm.contains("crates/shigaki-srv/src/")
        || ctx.norm.contains("crates/shigaki-gcp-promoter/src/")
        || ctx.norm.contains("relocated/w33/");
    if !is_srv_crates {
        return;
    }

    check_universal_bounded_subproc_w33(ctx, prod, findings);
    check_universal_no_fs_shellout_w33(ctx, prod, findings);
    check_secret_json_dom_and_hue_url_zeroize_w33(ctx, prod, findings);
    check_steward_deterministic_grounding_and_argv_w33(ctx, prod, findings);
}

fn has_existing_subproc_finding(findings: &[Finding], file: &std::path::Path) -> bool {
    findings.iter().any(|f| {
        f.file == file
            && matches!(
                f.rule_code.as_str(),
                "AI-GSD-BOUNDED-SUBPROCESS-HELPERS-001"
                    | "VERIFY-NO-FAIL-OPEN-RAW-COMMAND-001"
                    | "ALERT-BRIDGE-CRIT-DEDUP-0600-AND-BOUNDED-STEWARD-001"
                    | "SQLITE-CLI-ISOLATED-HOME-AND-BATCH-001"
                    | "SUBPROC-CRITICAL-OPS-AND-DR-BOUNDED-001"
                    | "FAULT-PATH-BOUNDED-SUBPROC-AND-LOCK-001"
                    | "ASYNC-DAEMON-BOUNDED-SUBPROC-AND-STDLIB-FS-001"
                    | "CF-DEPLOY-WORKER-BOUNDED-NODE-AND-PROVENANCE-001"
                    | "GPU-GOVERNOR-SMI-TIMEOUT-AND-NO-FAILOPEN-001"
                    | "HOST-OPS-BOUNDED-KUBECTL-AND-SYSCTL-NO-IGNORE-001"
                    | "SRV-WAL-DR-KUBECTL-EXEC-TIMEOUT-001"
                    | "PSI-ASYNC-SHEDDER-NO-BLOCKING-CMD-INVERSION-001"
            )
    })
}

fn check_universal_bounded_subproc_w33(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if has_existing_subproc_finding(findings, ctx.file) {
        return;
    }

    for (fn_name, body) in iter_rust_fn_spans(prod) {
        if matches!(
            fn_name,
            "run_cmd_bounded"
                | "run_cmd_bounded_env"
                | "run_cmd_bounded_stdin"
                | "run_async_cmd_bounded"
        ) {
            continue;
        }
        let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.contains("tokio::process::Command::new(")
            && (!compact.contains("kill_on_drop(true)") || !compact.contains("timeout("))
        {
            findings.push(make_finding(
                "SUBPROC-UNIVERSAL-CRATES-BOUNDED-001",
                Severity::High,
                format!(
                    "{fn_name} in {} spawns tokio::process::Command::new without kill_on_drop(true) + tokio::time::timeout",
                    ctx.norm
                ),
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }

        let stripped = compact.replace("tokio::process::Command::new(", "");
        let has_rust_deadline = compact.contains("write_stdin_and_wait_checked(")
            || (compact.contains("try_wait()") && compact.contains("kill()"))
            || (compact.contains("recv_timeout(") && compact.contains("libc::kill("))
            || compact.contains(".exec()");
        if !has_rust_deadline
            && stripped
                .split("Command::new(")
                .skip(1)
                .any(|arg| !arg.starts_with("\"timeout\""))
        {
            findings.push(make_finding(
                "SUBPROC-UNIVERSAL-CRATES-BOUNDED-001",
                Severity::High,
                format!(
                    "{fn_name} in {} invokes untimed Command::new; route through run_cmd_bounded / Command::new(\"timeout\") / write_stdin_and_wait_checked",
                    ctx.norm
                ),
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_universal_no_fs_shellout_w33(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if findings.iter().any(|f| {
        f.file == ctx.file && f.rule_code == "ASYNC-DAEMON-BOUNDED-SUBPROC-AND-STDLIB-FS-001"
    }) {
        return;
    }
    const FS_UTILS: &[&str] = &[
        "chmod",
        "chown",
        "mkdir",
        "rm",
        "cp",
        "mv",
        "ln",
        "truncate",
        "mountpoint",
        "cat",
        "grep",
        "sed",
        "awk",
    ];
    for (fn_name, body) in iter_rust_fn_spans(prod) {
        let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect();
        let bad = FS_UTILS.iter().any(|util| {
            let direct = format!("Command::new(\"{util}\")");
            let bounded = format!("run_cmd_bounded(\"{util}\",");
            let bounded_env = format!("run_cmd_bounded_env(\"{util}\",");
            let bounded_stdin = format!("run_cmd_bounded_stdin(\"{util}\",");
            let async_bounded = format!("run_async_cmd_bounded(\"{util}\",");
            let timeout_direct = format!("\"{util}\",");
            compact.contains(&direct)
                || compact.contains(&bounded)
                || compact.contains(&bounded_env)
                || compact.contains(&bounded_stdin)
                || compact.contains(&async_bounded)
                || (compact.contains("Command::new(\"timeout\")")
                    && !compact.contains("\"docker\"")
                    && !compact.contains("\"kubectl\"")
                    && compact.contains(&timeout_direct)
                    && compact.contains("\"-k\","))
        });
        if bad {
            findings.push(make_finding(
                "FS-NO-SHELLOUT-UNIVERSAL-001",
                Severity::High,
                format!(
                    "{fn_name} in {} shells out to POSIX filesystem/text utility; use Rust stdlib/libc primitives (lchown, PermissionsExt, set_len, mountinfo)",
                    ctx.norm
                ),
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_secret_json_dom_and_hue_url_zeroize_w33(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for span in extract_all_rust_fn_spans(prod, None, "vault_unseal_key_target") {
        if !span.contains("ZeroizingJson(") {
            findings.push(make_finding(
                "CRYPTO-SECRET-JSON-DOM-ZEROIZE-001",
                Severity::High,
                "vault_unseal_key_target must wrap the Shamir unseal key JSON payload in ZeroizingJson",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for span in extract_all_rust_fn_spans(prod, None, "parse_vault_json_response") {
        if !span.contains("ZeroizingJson") {
            findings.push(make_finding(
                "CRYPTO-SECRET-JSON-DOM-ZEROIZE-001",
                Severity::High,
                "parse_vault_json_response must return ZeroizingJson so Vault DEK/token DOM strings scrub on drop",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_name in ["run_cf_consolidate_async", "ensure_workers_deploy_token"] {
        for span in extract_all_rust_fn_spans(prod, None, fn_name) {
            if span.contains("/tokens")
                && span.contains("cf_json_req(")
                && !span.contains("cf_secret_json_req(")
            {
                findings.push(make_finding(
                    "CRYPTO-SECRET-JSON-DOM-ZEROIZE-001",
                    Severity::High,
                    format!("{fn_name} must mint Cloudflare API tokens via cf_secret_json_req (ZeroizingJson)"),
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    for span in extract_all_rust_fn_spans(prod, None, "mint_gcs_access_token_native") {
        if span.contains("subjectToken") && !span.contains("ZeroizingJson") {
            findings.push(make_finding(
                "CRYPTO-SECRET-JSON-DOM-ZEROIZE-001",
                Severity::High,
                "mint_gcs_access_token_native must wrap WIF STS subjectToken JSON in ZeroizingJson",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for span in extract_all_rust_fn_spans(prod, None, "extract_acme_cert_pair") {
        if !span.contains("ZeroizingJson") {
            findings.push(make_finding(
                "CRYPTO-SECRET-JSON-DOM-ZEROIZE-001",
                Severity::High,
                "extract_acme_cert_pair must parse Traefik acme.json private keys inside ZeroizingJson",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for (fn_name, body) in iter_rust_fn_spans(prod) {
        if body.contains("/api/{}/") && !body.contains("Zeroizing::new(") {
            findings.push(make_finding(
                "CRYPTO-SECRET-JSON-DOM-ZEROIZE-001",
                Severity::High,
                format!("{fn_name} formats a URL containing an embedded Hue API path token without Zeroizing::new"),
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_prom_protected_vmswap_parity_w33(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let raw = ctx.raw;
    if !raw.contains("ProtectedProcessVmSwapNonZero") {
        return;
    }
    let required = [
        "shigaki_vault_vmswap_bytes",
        "shigaki_sqld_vmswap_bytes",
        "shigaki_postgres_vmswap_bytes",
        "shigaki_pgbouncer_vmswap_bytes",
        "shigaki_media_gateway_vmswap_bytes",
    ];
    if required.iter().any(|m| !raw.contains(m)) {
        findings.push(make_finding(
            "PROM-PROTECTED-VMSWAP-PARITY-001",
            Severity::High,
            "ProtectedProcessVmSwapNonZero in 09-prometheus.yaml must alert on all 5 eBPF-protected VmSwap gauges including shigaki_media_gateway_vmswap_bytes",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_steward_deterministic_grounding_and_argv_w33(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for span in extract_all_rust_fn_spans(prod, None, "collect_steward_telemetry") {
        if span.contains("\"cat\"")
            || !span.contains("\"short-iso\"")
            || !span.contains("summarize_journal_errors")
            || !span.contains("summarize_ups_prom")
        {
            findings.push(make_finding(
                "STEWARD-DETERMINISTIC-GROUNDING-AND-DEDUP-001",
                Severity::High,
                "collect_steward_telemetry must run journalctl -o short-iso, deduplicate via summarize_journal_errors, and include summarize_ups_prom grounding",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for span in extract_all_rust_fn_spans(prod, None, "build_steward_hardware_facts") {
        if !span.contains("drive_role_and_mount") {
            findings.push(make_finding(
                "STEWARD-DETERMINISTIC-GROUNDING-AND-DEDUP-001",
                Severity::High,
                "build_steward_hardware_facts must ground every drive with its deterministic [role -> mountpoint] via drive_role_and_mount",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    if !findings.iter().any(|f| {
        f.file == ctx.file && f.rule_code == "CRYPTO-HTTP-SERVER-SECRET-BUFFER-ZEROIZE-001"
    }) {
        for (fn_name, body) in iter_rust_fn_spans(prod) {
            if fn_name != "run_ai_steward"
                && body.contains("ai-steward")
                && body.contains("\"--details\"")
            {
                findings.push(make_finding(
                    "STEWARD-DETERMINISTIC-GROUNDING-AND-DEDUP-001",
                    Severity::High,
                    format!("{fn_name} passes --details on argv to ai-steward; use --details-stdin or record_steward_event"),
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
    fn w33_rules_detect_universal_subproc_fs_secret_json_prom_parity_and_steward_regressions() {
        let pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);

        let subproc_src = "pub fn run_ups_notify() { let _ = Command::new(\"sync\").status(); }\n";
        let ctx = RoundScanCtx::new(
            Path::new("crates/shigaki-srv/src/ops/host_ops.rs"),
            "crates/shigaki-srv/src/ops/host_ops.rs",
            subproc_src,
            &pallets,
        )
        .unwrap();
        let mut subproc_bad = Vec::new();
        check_srv_w33_rules(&ctx, &mut subproc_bad);
        assert!(subproc_bad
            .iter()
            .any(|f| f.rule_code == "SUBPROC-UNIVERSAL-CRATES-BOUNDED-001"));

        let fs_bad = crate::boundary_rules::scan_file_boundaries(
            Path::new("."),
            Path::new("crates/shigaki-srv/src/dr/mod.rs"),
            "pub fn is_mounted(p: &str) -> bool { crate::daemon::run_cmd_bounded(\"mountpoint\", &[\"-q\", p], 3).is_some() }\n",
            &pallets,
        );
        assert!(fs_bad
            .iter()
            .any(|f| f.rule_code == "FS-NO-SHELLOUT-UNIVERSAL-001"));

        let vault_bad = crate::boundary_rules::scan_file_boundaries(
            Path::new("."),
            Path::new("crates/shigaki-srv/src/vault_http.rs"),
            "fn vault_unseal_key_target(key: &str) { let payload = serde_json::json!({ \"key\": key }); }\n",
            &pallets,
        );
        assert!(vault_bad
            .iter()
            .any(|f| f.rule_code == "CRYPTO-SECRET-JSON-DOM-ZEROIZE-001"));

        let prom_bad = crate::boundary_rules::scan_file_boundaries(
            Path::new("."),
            Path::new("infra/k8s/09-prometheus.yaml"),
            "- alert: ProtectedProcessVmSwapNonZero\n  expr: shigaki_vault_vmswap_bytes > 0 or shigaki_sqld_vmswap_bytes > 0\n",
            &pallets,
        );
        assert!(prom_bad
            .iter()
            .any(|f| f.rule_code == "PROM-PROTECTED-VMSWAP-PARITY-001"));

        let steward_bad = crate::boundary_rules::scan_file_boundaries(
            Path::new("."),
            Path::new("crates/shigaki-srv/src/ops/steward.rs"),
            "fn collect_steward_telemetry() { let _ = run_argv_stdout(\"journalctl\", &[\"-o\", \"cat\"]); }\n",
            &pallets,
        );
        assert!(steward_bad
            .iter()
            .any(|f| f.rule_code == "STEWARD-DETERMINISTIC-GROUNDING-AND-DEDUP-001"));
    }
}
