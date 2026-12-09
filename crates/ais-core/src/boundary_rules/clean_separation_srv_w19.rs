use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use serde::Deserialize;

pub(super) fn check_srv_w19_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::SovereignSrv) {
        return;
    }
    if ctx.norm.contains("crates/ais-core/") || ctx.norm.contains("crates/autoresearch-harness/") {
        return;
    }
    if let Some(prod) = ctx.rust_prod.as_deref() {
        check_rust_w19(ctx, prod, findings);
    } else if ctx.norm.ends_with(".yaml") || ctx.norm.ends_with(".yml") {
        check_yaml_w19(ctx, ctx.raw, findings);
    }
}

fn check_rust_w19(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    check_pipe_stdin_drain_w19(ctx, prod, findings);
    check_fd_fstat_and_telemetry_zeroize_w19(ctx, prod, findings);
    check_mail_tls_and_control_plane_w19(ctx, prod, findings);
    check_workload_readiness_w19(ctx, prod, findings);
}

fn check_pipe_stdin_drain_w19(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    for fn_name in [
        "write_stdin_and_wait_checked",
        "stream_reader_into_child_stdin_checked",
    ] {
        for span in extract_all_rust_fn_spans(prod, None, fn_name) {
            let has_scope = span.contains("std::thread::scope") || span.contains("thread::scope");
            let status_pos = span.find("!out.status.success()");
            let last_write = span.rfind("write_res").or_else(|| span.rfind("copy_res"));
            let ordered_ok = match (status_pos, last_write) {
                (Some(s), Some(lw)) => s < lw,
                _ => false,
            };
            if !has_scope || !ordered_ok {
                findings.push(make_finding(
                    "SRV-PIPE-CONCURRENT-STDIN-DRAIN-001",
                    Severity::High,
                    format!("{fn_name} must stream stdin concurrently via std::thread::scope and check !out.status.success() before propagating stdin EPIPE"),
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    for fn_name in ["dump_sqld_namespace", "sqlite_exec"] {
        for span in extract_all_rust_fn_spans(prod, None, fn_name) {
            if span.contains("Stdio::piped()") && !span.contains("write_stdin_and_wait_checked") {
                findings.push(make_finding(
                    "SRV-PIPE-CONCURRENT-STDIN-DRAIN-001",
                    Severity::High,
                    format!("{fn_name} must use write_stdin_and_wait_checked to avoid 64 KiB POSIX two-pipe deadlocks"),
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if prod.contains("write_child_stdin_checked(")
        && prod.contains("wait_with_output(")
        && !prod.contains("write_stdin_and_wait_checked(")
    {
        findings.push(make_finding(
            "SRV-PIPE-CONCURRENT-STDIN-DRAIN-001",
            Severity::High,
            "Bi-directional piped child (stdin + wait_with_output) must use write_stdin_and_wait_checked instead of sequential write_child_stdin_checked",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    if prod.contains("child.stdin.take()")
        && (prod.contains("write_all(") || prod.contains("std::io::copy("))
        && prod.contains("wait_with_output(")
        && !prod.contains("thread::scope")
        && !prod.contains("thread::spawn")
        && !prod.contains("write_stdin_and_wait_checked")
        && !prod.contains("stream_reader_into_child_stdin_checked")
    {
        findings.push(make_finding(
            "SRV-PIPE-CONCURRENT-STDIN-DRAIN-001",
            Severity::High,
            "Piped child stdin + wait_with_output() must drain stdout/stderr concurrently via std::thread::scope",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_fd_fstat_and_telemetry_zeroize_w19(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for span in extract_all_rust_fn_spans(prod, None, "read_secret_fd_zeroizing") {
        let ok = span.contains("fd < 3")
            && span.contains("libc::fstat")
            && span.contains("S_IFREG")
            && span.contains("S_IFIFO")
            && span.contains("S_IFSOCK")
            && span.contains("F_GETFL")
            && span.contains("ManuallyDrop");
        if !ok {
            findings.push(make_finding(
                "SRV-FD-FSTAT-ZEROIZING-001",
                Severity::High,
                "read_secret_fd_zeroizing must validate fd >= 3, fstat S_IFREG|S_IFIFO|S_IFSOCK, F_GETFL readability, and ManuallyDrop",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    if prod.contains("File::from_raw_fd(")
        && (!prod.contains("libc::fstat") || !prod.contains("ManuallyDrop"))
    {
        findings.push(make_finding(
            "SRV-FD-FSTAT-ZEROIZING-001",
            Severity::High,
            "Secret FD callers must validate via libc::fstat + ManuallyDrop (or use ops::read_secret_fd_zeroizing) instead of unattested File::from_raw_fd",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    if prod.contains("struct TelemetrySinkConfig")
        && (prod.contains("pub api_key: String") || prod.contains("pub bearer_token: String"))
    {
        findings.push(make_finding(
            "SRV-FD-FSTAT-ZEROIZING-001",
            Severity::High,
            "TelemetrySinkConfig::{api_key, bearer_token} must be Zeroizing<String>",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    for span in extract_all_rust_fn_spans(prod, None, "emit_edge_event") {
        if span.contains("SINK_ENV_PATH") && !span.contains("read_secret_file_zeroizing") {
            findings.push(make_finding(
                "SRV-FD-FSTAT-ZEROIZING-001",
                Severity::High,
                "emit_edge_event must read telemetry sink credentials via read_secret_file_zeroizing",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for span in extract_all_rust_fn_spans(prod, None, "run_brevo_cli") {
        if span.contains("cred_file") && !span.contains("read_secret_file_zeroizing") {
            findings.push(make_finding(
                "SRV-FD-FSTAT-ZEROIZING-001",
                Severity::High,
                "Brevo --credentials-file must read via read_secret_file_zeroizing",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_mail_tls_and_control_plane_w19(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for span in extract_all_rust_fn_spans(prod, None, "run_sync_mail_cert") {
        let level_triggered =
            span.contains("mail_tls_reload_needed") && span.contains("MAIL_TLS_RELOAD_STAMP_PATH");
        let direct_argv = !span.contains("\"-c\"");
        let checked = !span.contains("let _ = Command::new(\"docker\")");
        if !level_triggered || !direct_argv || !checked {
            findings.push(make_finding(
                "SRV-MAIL-TLS-LEVEL-TRIGGERED-001",
                Severity::High,
                "run_sync_mail_cert must use level-triggered stamp reconciliation, direct-argv docker exec (no bash -c), and checked exit status",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for span in extract_all_rust_fn_spans(prod, None, "handle_ssh_lockdown_ctl") {
        if span.contains("let _ = Command::new(\"systemctl\").args([\"reload\", \"ssh\"])") {
            findings.push(make_finding(
                "SRV-MAIL-TLS-LEVEL-TRIGGERED-001",
                Severity::High,
                "handle_ssh_lockdown_ctl must propagate systemctl reload ssh failures",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for span in extract_all_rust_fn_spans(prod, None, "run_build_deploy") {
        if span.contains("let _ = crate::ops::run_apply_sqld_migrations") {
            findings.push(make_finding(
                "SRV-MAIL-TLS-LEVEL-TRIGGERED-001",
                Severity::High,
                "run_build_deploy must fail closed when run_apply_sqld_migrations returns false",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_workload_readiness_w19(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    let mut helper_spans = extract_all_rust_fn_spans(prod, None, "evaluate_ns_pods_status");
    helper_spans.extend(extract_all_rust_fn_spans(
        prod,
        None,
        "evaluate_ns_pods_status_with_starting",
    ));
    for span in extract_all_rust_fn_spans(prod, None, "count_ns_pods_phase") {
        let mut combined = span.clone();
        for hs in &helper_spans {
            combined.push('\n');
            combined.push_str(hs);
        }
        if !combined.contains("containerStatuses") || !combined.contains("CrashLoopBackOff") {
            findings.push(make_finding(
                "K8S-WORKLOAD-READY-AND-BETA-PARITY-001",
                Severity::High,
                "count_ns_pods_phase must inspect containerStatuses readiness and CrashLoopBackOff instead of counting phase==Running alone",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_yaml_w19(ctx: &RoundScanCtx<'_>, raw: &str, findings: &mut Vec<Finding>) {
    if !raw.contains("freshcredit-beta-")
        && !raw.contains("sovereign-pss-and-digest-policy")
        && !raw.contains("sovereign-pod-security-policy")
        && !raw.contains("sovereign-netpol-union-policy")
    {
        return;
    }
    for doc_de in serde_yaml::Deserializer::from_str(raw) {
        let Ok(doc) = serde_yaml::Value::deserialize(doc_de) else {
            break;
        };
        let kind = doc.get("kind").and_then(|v| v.as_str()).unwrap_or("");
        let name = doc
            .get("metadata")
            .and_then(|m| m.get("name"))
            .and_then(|n| n.as_str())
            .unwrap_or("");

        if kind == "Deployment"
            && (name == "freshcredit-beta-api" || name == "freshcredit-beta-web")
        {
            check_beta_blockchain_env_w19(ctx, name, &doc, findings);
        }

        if kind == "ValidatingAdmissionPolicy"
            && (name == "sovereign-pss-and-digest-policy"
                || name == "sovereign-pod-security-policy"
                || name == "sovereign-netpol-union-policy")
        {
            check_admission_policy_w19(ctx, name, &doc, findings);
        }
    }
}

fn check_beta_blockchain_env_w19(
    ctx: &RoundScanCtx<'_>,
    name: &str,
    doc: &serde_yaml::Value,
    findings: &mut Vec<Finding>,
) {
    let Some(containers) = doc
        .get("spec")
        .and_then(|s| s.get("template"))
        .and_then(|t| t.get("spec"))
        .and_then(|s| s.get("containers"))
        .and_then(|c| c.as_sequence())
    else {
        return;
    };
    let mut has_demo = false;
    let mut has_http = false;
    let mut has_svc = false;
    for ctr in containers {
        if let Some(env_list) = ctr.get("env").and_then(|e| e.as_sequence()) {
            for ev in env_list {
                match ev.get("name").and_then(|n| n.as_str()) {
                    Some("BLOCKCHAIN_DEMO_MODE") => has_demo = true,
                    Some("BLOCKCHAIN_HTTP_URL") => has_http = true,
                    Some("BLOCKCHAIN_SERVICE_URL") => has_svc = true,
                    _ => {}
                }
            }
        }
    }
    if !has_demo || !has_http || !has_svc {
        findings.push(make_finding(
            "K8S-WORKLOAD-READY-AND-BETA-PARITY-001",
            Severity::High,
            format!("{name} Deployment must define BLOCKCHAIN_DEMO_MODE, BLOCKCHAIN_HTTP_URL, and BLOCKCHAIN_SERVICE_URL"),
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_admission_policy_w19(
    ctx: &RoundScanCtx<'_>,
    name: &str,
    doc: &serde_yaml::Value,
    findings: &mut Vec<Finding>,
) {
    let Some(validations) = doc
        .get("spec")
        .and_then(|s| s.get("validations"))
        .and_then(|v| v.as_sequence())
    else {
        return;
    };
    let mut exprs = Vec::new();
    for val in validations {
        if let Some(e) = val.get("expression").and_then(|s| s.as_str()) {
            exprs.push(e);
        }
    }
    let joined = exprs.join("\n");
    if name == "sovereign-pss-and-digest-policy" || name == "sovereign-pod-security-policy" {
        let allows_remote_gar = joined.contains("us-central1-docker.pkg.dev/freshcredit-app/");
        let has_sovereign_pin = joined.contains("@sha256:") && joined.contains(":sovereign");
        let has_explorer_cel =
            joined.contains("c.name == 'explorer'") && joined.contains("envFrom");
        let has_cors_cel =
            joined.contains("--unsafe-rpc-external") && joined.contains("--rpc-cors=all");
        if allows_remote_gar || !has_sovereign_pin || !has_explorer_cel || !has_cors_cel {
            findings.push(make_finding(
                "K8S-ADMISSION-POLICY-PARITY-001",
                Severity::High,
                "sovereign-pod-security-policy CEL must ban remote GAR tags, block explorer envFrom, and block --unsafe-rpc-external + --rpc-cors=all",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    } else if name == "sovereign-netpol-union-policy" {
        for req in [
            "protect-entity-postgres",
            "protect-entity-redis",
            "allow-substrate-wg-chain-egress",
            "allow-nomt-coredns-and-explorer-egress",
        ] {
            if !joined.contains(req) {
                findings.push(make_finding(
                    "K8S-ADMISSION-POLICY-PARITY-001",
                    Severity::High,
                    format!("sovereign-netpol-union-policy DELETE guard must protect {req}"),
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
    fn srv_w19_catches_pipe_deadlock_raw_fd_edge_mail_tls_beta_env_and_admission_cel() {
        let srv = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);

        let bad_pipe = RoundScanCtx::new(
            Path::new("relocated/w19_wal.rs"),
            "relocated/w19_wal.rs",
            "fn dump_sqld_namespace() { let mut c = Command::new(\"sqlite3\").stdin(Stdio::piped()).spawn().unwrap(); c.stdin.take().unwrap().write_all(b\"x\"); let _ = c.wait_with_output(); }\n",
            &srv,
        )
        .unwrap();
        let mut f1 = Vec::new();
        check_srv_w19_rules(&bad_pipe, &mut f1);
        assert!(f1
            .iter()
            .any(|x| x.rule_code == "SRV-PIPE-CONCURRENT-STDIN-DRAIN-001"));

        let bad_fd = RoundScanCtx::new(
            Path::new("relocated/w19_cf.rs"),
            "relocated/w19_cf.rs",
            "fn read_master_token(fd: i32) { let _ = unsafe { File::from_raw_fd(fd) }; }\n",
            &srv,
        )
        .unwrap();
        let mut f2 = Vec::new();
        check_srv_w19_rules(&bad_fd, &mut f2);
        assert!(f2
            .iter()
            .any(|x| x.rule_code == "SRV-FD-FSTAT-ZEROIZING-001"));

        let bad_mail = RoundScanCtx::new(
            Path::new("relocated/w19_mail.rs"),
            "relocated/w19_mail.rs",
            "fn run_sync_mail_cert() -> bool { if !changed { return true; } let _ = Command::new(\"docker\").args([\"exec\", \"m\", \"bash\", \"-c\", \"x\"]).status(); true }\n",
            &srv,
        )
        .unwrap();
        let mut f3 = Vec::new();
        check_srv_w19_rules(&bad_mail, &mut f3);
        assert!(f3
            .iter()
            .any(|x| x.rule_code == "SRV-MAIL-TLS-LEVEL-TRIGGERED-001"));

        let bad_beta = RoundScanCtx::new(
            Path::new("relocated/w19_beta.yaml"),
            "relocated/w19_beta.yaml",
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: freshcredit-beta-api\nspec:\n  template:\n    spec:\n      containers:\n        - name: api\n          env:\n            - name: ENVIRONMENT\n              value: staging\n",
            &srv,
        )
        .unwrap();
        let mut f4 = Vec::new();
        check_srv_w19_rules(&bad_beta, &mut f4);
        assert!(f4
            .iter()
            .any(|x| x.rule_code == "K8S-WORKLOAD-READY-AND-BETA-PARITY-001"));

        let bad_adm = RoundScanCtx::new(
            Path::new("relocated/w19_adm.yaml"),
            "relocated/w19_adm.yaml",
            "apiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingAdmissionPolicy\nmetadata:\n  name: sovereign-pod-security-policy\nspec:\n  validations:\n    - expression: \"variables.podSpec.containers.all(c, c.image.startsWith('us-central1-docker.pkg.dev/freshcredit-app/'))\"\n",
            &srv,
        )
        .unwrap();
        let mut f5 = Vec::new();
        check_srv_w19_rules(&bad_adm, &mut f5);
        assert!(f5
            .iter()
            .any(|x| x.rule_code == "K8S-ADMISSION-POLICY-PARITY-001"));
    }
}
