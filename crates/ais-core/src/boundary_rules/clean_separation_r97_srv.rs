use super::{extract_all_js_fn_spans, extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use serde::Deserialize;

pub(super) fn check_round97_srv_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::SovereignSrv) {
        return;
    }
    if let Some(js_clean) = ctx.js_prod.as_deref() {
        check_edge_worker_r97(ctx, js_clean, findings);
    } else if let Some(prod) = ctx.rust_prod.as_deref() {
        check_rust_r97(ctx, prod, findings);
    } else if ctx.norm.ends_with(".yaml") || ctx.norm.ends_with(".yml") {
        check_yaml_r97(ctx, ctx.raw, findings);
    }
}

fn check_edge_worker_r97(ctx: &RoundScanCtx<'_>, js_clean: &str, findings: &mut Vec<Finding>) {
    for fn_name in ["tryBareMetalPrimaryFetch", "shouldReturnMutationTimeout"] {
        for span in extract_all_js_fn_spans(js_clean, fn_name) {
            if span.contains("controller.signal.aborted")
                && (!span.contains("!isWebhook") || !span.contains("isWebhook"))
            {
                findings.push(make_finding(
                    "EDGE-DO-WEBHOOK-TIMEOUT-BUFFER-AND-BOUNDED-AUDIT-001",
                    Severity::Critical,
                    "tryBareMetalPrimaryFetch must exempt isWebhook from 504 abort return so blackholed webhooks fall through to DO SQLite buffering",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    let table_handles_terminal_4xx = js_clean
        .find("TERMINAL_WEBHOOK_CLIENT_STATUSES")
        .and_then(|i| js_clean.get(i..i.saturating_add(160)))
        .is_some_and(|s| {
            s.contains("404") && s.contains("410") && !s.contains("401") && !s.contains("403")
        });
    for span in extract_all_js_fn_spans(js_clean, "recordWebhookReplayOutcome") {
        let uses_table =
            span.contains("TERMINAL_WEBHOOK_CLIENT_STATUSES") && table_handles_terminal_4xx;
        let handles_terminal_4xx = uses_table || (span.contains("404") && span.contains("410"));
        let drops_auth_drift = span.contains("401") || span.contains("403");
        if !handles_terminal_4xx || drops_auth_drift {
            findings.push(make_finding(
                "EDGE-DO-WEBHOOK-TIMEOUT-BUFFER-AND-BOUNDED-AUDIT-001",
                Severity::High,
                "recordWebhookReplayOutcome must delete terminal 404/410 rejections while retrying 401/403 auth-drift responses",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for span in extract_all_js_fn_spans(js_clean, "recordUnsealAudit") {
        if span.contains("INSERT INTO unseal_audit_log")
            && !span.contains("DELETE FROM unseal_audit_log")
        {
            findings.push(make_finding(
                "EDGE-DO-WEBHOOK-TIMEOUT-BUFFER-AND-BOUNDED-AUDIT-001",
                Severity::High,
                "recordUnsealAudit must bound unseal_audit_log row count via DELETE FROM unseal_audit_log",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for span in extract_all_js_fn_spans(js_clean, "handleUnsealUnwrap") {
        if span.contains("INSERT INTO unseal_audit_log")
            && !span.contains("DELETE FROM unseal_audit_log")
        {
            findings.push(make_finding(
                "EDGE-DO-WEBHOOK-TIMEOUT-BUFFER-AND-BOUNDED-AUDIT-001",
                Severity::High,
                "handleUnsealUnwrap must record bounded/throttled audit entries via recordUnsealAudit",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for span in extract_all_js_fn_spans(js_clean, "alarm") {
        if span.contains("buffered_webhooks") && !span.contains("DELETE FROM unseal_audit_log") {
            findings.push(make_finding(
                "EDGE-DO-WEBHOOK-TIMEOUT-BUFFER-AND-BOUNDED-AUDIT-001",
                Severity::High,
                "Durable Object alarm() must enforce unseal_audit_log retention and row ceiling",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for span in extract_all_js_fn_spans(js_clean, "waitForPrimaryOrPromotion") {
        if span.contains("fetch(")
            && (!span.contains("AbortController") || !span.contains("signal"))
        {
            findings.push(make_finding(
                "EDGE-DO-WEBHOOK-TIMEOUT-BUFFER-AND-BOUNDED-AUDIT-001",
                Severity::High,
                "waitForPrimaryOrPromotion must enforce an AbortController deadline on primary retry fetch()",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_tokio_supervision_and_spawn_blocking_r97(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for span in extract_all_rust_fn_spans(prod, None, "spawn_ring_consumer") {
        if !span.contains("JoinSet") || !span.contains("join_next") {
            findings.push(make_finding(
                "TOKIO-EBPF-RING-SUPERVISED-AND-SPAWN-BLOCKING-NETNS-001",
                Severity::Critical,
                "spawn_ring_consumer must supervise all background loops inside a tokio::task::JoinSet",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for span in extract_all_rust_fn_spans(prod, None, "main") {
        if span.contains("ebpf_trace::spawn_ring_consumer(")
            && (!span.contains("flatten_daemon_task(\"ebpf_ring\"")
                || !span.contains("AbortTasksOnDrop"))
        {
            findings.push(make_finding(
                "TOKIO-EBPF-RING-SUPERVISED-AND-SPAWN-BLOCKING-NETNS-001",
                Severity::Critical,
                "main() must supervise ebpf_ring inside tokio::try_join! and cancel sibling tasks via AbortTasksOnDrop",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for span in extract_all_rust_fn_spans(prod, None, "run_vault_unseal") {
        if (span.contains("vault_health") || span.contains("open_verified_pod_netns"))
            && !span.contains("spawn_blocking")
        {
            findings.push(make_finding(
                "TOKIO-EBPF-RING-SUPERVISED-AND-SPAWN-BLOCKING-NETNS-001",
                Severity::High,
                "async fn run_vault_unseal must offload blocking netns/TCP vault_http calls to tokio::task::spawn_blocking",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_tty_and_token_zeroize_r97(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let compact: String = prod.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.contains("Command::new(\"stty\")")
        && compact.contains("\"-echo\"")
        && !compact.contains("\"-F\"")
    {
        findings.push(make_finding(
            "TTY-SECRET-TERMIOS-RAII-AND-TOKEN-ZEROIZE-001",
            Severity::High,
            "Secret stdin prompts must use RAII termios NoEchoGuard instead of spawning stty -echo",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    for span in extract_all_rust_fn_spans(prod, None, "backup_k3s_and_vault") {
        if span.contains("VAULT_TOKEN_FILE")
            && !span.contains("Zeroizing")
            && !span.contains("read_secret_file_zeroizing")
        {
            findings.push(make_finding(
                "TTY-SECRET-TERMIOS-RAII-AND-TOKEN-ZEROIZE-001",
                Severity::High,
                "backup_k3s_and_vault must wrap VAULT_TOKEN_FILE contents in Zeroizing",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for span in extract_all_rust_fn_spans(prod, None, "read_hue_token") {
        if !span.contains("Zeroizing") {
            findings.push(make_finding(
                "TTY-SECRET-TERMIOS-RAII-AND-TOKEN-ZEROIZE-001",
                Severity::High,
                "read_hue_token must wrap bridge token material in zeroize::Zeroizing",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for span in extract_all_rust_fn_spans(prod, None, "mint_gcs_access_token_native") {
        if !span.contains("Zeroizing") {
            findings.push(make_finding(
                "TTY-SECRET-TERMIOS-RAII-AND-TOKEN-ZEROIZE-001",
                Severity::High,
                "mint_gcs_access_token_native must wrap WIF/STS/OAuth tokens in zeroize::Zeroizing",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_rust_r97(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    check_vault_netns_and_zeroize_r97(ctx, prod, findings);
    check_tokio_supervision_and_spawn_blocking_r97(ctx, prod, findings);
    check_tty_and_token_zeroize_r97(ctx, prod, findings);
    check_pitr_tcp_r97(ctx, prod, findings);
}

fn check_vault_netns_and_zeroize_r97(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for fn_name in ["fetch_vault_sealed_state", "run_vault_remote_unseal"] {
        for span in extract_all_rust_fn_spans(prod, None, fn_name) {
            let uses_kubectl_exec = span.contains("kubectl") && span.contains("\"exec\"");
            let missing_netns =
                !span.contains("open_verified_pod_netns") || !span.contains("vault_http");
            if uses_kubectl_exec || missing_netns {
                findings.push(make_finding(
                    "VAULT-NETNS-HTTP-NO-KUBECTL-EXEC-001",
                    Severity::Critical,
                    format!(
                        "{fn_name} must use attested PodNetnsHandle HTTP instead of kubectl exec"
                    ),
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
            if fn_name == "run_vault_remote_unseal"
                && !span.contains("Zeroizing")
                && !span.contains("read_secret_file_zeroizing")
            {
                findings.push(make_finding(
                    "VAULT-NETNS-HTTP-NO-KUBECTL-EXEC-001",
                    Severity::Critical,
                    "run_vault_remote_unseal must keep Shamir unseal shares inside zeroize::Zeroizing",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    for span in extract_all_rust_fn_spans(prod, None, "http_exchange_on_addr") {
        if (span.contains("X-Vault-Token") || span.contains("host_header"))
            && !span.contains("Zeroizing::new")
        {
            findings.push(make_finding(
                "VAULT-NETNS-HTTP-NO-KUBECTL-EXEC-001",
                Severity::High,
                "http_exchange_on_addr must wrap formatted request headers in Zeroizing::new",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for span in extract_all_rust_fn_spans(prod, None, "http_request_in_pod_netns") {
        if (span.contains("PodNetnsHandle") || prod.contains("enter_netns"))
            && (!span.contains("std::thread::spawn") || !span.contains("enter_netns"))
        {
            findings.push(make_finding(
                "VAULT-NETNS-HTTP-NO-KUBECTL-EXEC-001",
                Severity::Critical,
                "http_request_in_pod_netns must isolate setns(CLONE_NEWNET) onto a dedicated std::thread::spawn worker",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    if prod.contains("kubectl")
        && prod.contains("\"exec\"")
        && prod.contains("deploy/vault")
        && (prod.contains("vault token") || prod.contains("\"operator\""))
    {
        findings.push(make_finding(
            "VAULT-NETNS-HTTP-NO-KUBECTL-EXEC-001",
            Severity::Critical,
            "Vault token/operator calls must use attested PodNetnsHandle vault_http instead of kubectl exec",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_pitr_tcp_r97(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    for span in extract_all_rust_fn_spans(prod, None, "verify_pitr_container") {
        let missing_tcp = !span.contains("127.0.0.1");
        let missing_checked_psql =
            span.contains("pg_is_in_recovery") && !span.contains("status.success()");
        if missing_tcp || missing_checked_psql {
            findings.push(make_finding(
                "DR-PITR-TCP-READY-AND-CHECKED-RECOVERY-001",
                Severity::High,
                "verify_pitr_container must probe TCP 127.0.0.1 and check psql status.success() on pg_is_in_recovery",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_yaml_r97(ctx: &RoundScanCtx<'_>, raw: &str, findings: &mut Vec<Finding>) {
    if !raw.contains("loadBalancer")
        && !raw.contains("beta-core-web-https")
        && !raw.contains("--unsafe-rpc-external")
    {
        return;
    }
    for doc_de in serde_yaml::Deserializer::from_str(raw) {
        let Ok(doc) = serde_yaml::Value::deserialize(doc_de) else {
            break;
        };
        if let Some(http) = doc.get("http") {
            let routers = http.get("routers").and_then(|v| v.as_mapping());
            let services = http.get("services").and_then(|v| v.as_mapping());
            if let (Some(routers), Some(_)) = (routers, services) {
                let has_beta_web = routers.contains_key("beta-core-web-https");
                let has_beta_sse = routers.contains_key("beta-core-web-sse-http")
                    && routers.contains_key("beta-core-web-sse-https");
                if has_beta_web && !has_beta_sse {
                    findings.push(make_finding(
                        "TRAEFIK-STREAMING-FLUSH-AND-SUBSTRATE-NO-CORS-ALL-001",
                        Severity::High,
                        "Traefik dynamic config with beta-core-web-https must expose unbuffered beta-core-web-sse-http/https routers",
                        ctx.file.to_path_buf(),
                        1,
                    ));
                }
            }
            if let Some(services) = services {
                for svc_name in [
                    "core-web",
                    "beta-core-web",
                    "crm",
                    "crm-org",
                    "crm-xyz",
                    "crm-zaplit",
                    "crm-tism",
                ] {
                    let key = serde_yaml::Value::String(svc_name.to_string());
                    if let Some(svc) = services.get(&key) {
                        let has_flush = svc
                            .get("loadBalancer")
                            .and_then(|lb| lb.get("responseForwarding"))
                            .and_then(|rf| rf.get("flushInterval"))
                            .and_then(|v| v.as_str())
                            .is_some_and(|s| !s.trim().is_empty());
                        if !has_flush {
                            findings.push(make_finding(
                                "TRAEFIK-STREAMING-FLUSH-AND-SUBSTRATE-NO-CORS-ALL-001",
                                Severity::High,
                                format!("Traefik streaming service `{svc_name}` must configure loadBalancer.responseForwarding.flushInterval"),
                                ctx.file.to_path_buf(),
                                1,
                            ));
                            break;
                        }
                    }
                }
            }
        }

        if let Some(containers) = doc
            .get("spec")
            .and_then(|s| s.get("template"))
            .and_then(|t| t.get("spec"))
            .and_then(|s| s.get("containers"))
            .and_then(|c| c.as_sequence())
        {
            for ctr in containers {
                let Some(args) = ctr.get("args").and_then(|a| a.as_sequence()) else {
                    continue;
                };
                let is_ext_rpc = args
                    .iter()
                    .any(|a| a.as_str() == Some("--unsafe-rpc-external"));
                let has_cors_all = args
                    .iter()
                    .any(|a| a.as_str().is_some_and(|s| s.starts_with("--rpc-cors=all")));
                if is_ext_rpc && has_cors_all {
                    findings.push(make_finding(
                        "TRAEFIK-STREAMING-FLUSH-AND-SUBSTRATE-NO-CORS-ALL-001",
                        Severity::High,
                        "Validator nodes with --unsafe-rpc-external must not expose --rpc-cors=all (use --rpc-cors=none)",
                        ctx.file.to_path_buf(),
                        1,
                    ));
                    break;
                }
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
    fn round97_catches_worker_504_stty_cors_all_and_missing_flush_interval() {
        let srv = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);

        let bad_js = RoundScanCtx::new(
            Path::new("relocated/worker.js"),
            "relocated/worker.js",
            "async function tryBareMetalPrimaryFetch() { try { return await fetch(req); } catch (_) { if (controller.signal.aborted && !isReadOnly && !isSse) { return new Response('{}', { status: 504 }); } return null; } }\n",
            &srv,
        )
        .unwrap();
        let mut f1 = Vec::new();
        check_round97_srv_rules(&bad_js, &mut f1);
        assert!(f1
            .iter()
            .any(|x| x.rule_code == "EDGE-DO-WEBHOOK-TIMEOUT-BUFFER-AND-BOUNDED-AUDIT-001"));

        let bad_stty = RoundScanCtx::new(
            Path::new("relocated/cf.rs"),
            "relocated/cf.rs",
            "fn read_secret() { let _ = Command::new(\"stty\").arg(\"-echo\").status(); }\n",
            &srv,
        )
        .unwrap();
        let mut f2 = Vec::new();
        check_round97_srv_rules(&bad_stty, &mut f2);
        assert!(f2
            .iter()
            .any(|x| x.rule_code == "TTY-SECRET-TERMIOS-RAII-AND-TOKEN-ZEROIZE-001"));

        let ok_serial = RoundScanCtx::new(
            Path::new("relocated/flipper.rs"),
            "relocated/flipper.rs",
            "fn serial() { let _ = Command::new(\"stty\").args([\"-F\", p, \"raw\", \"-echo\"]).status(); }\n",
            &srv,
        )
        .unwrap();
        let mut f_ok = Vec::new();
        check_round97_srv_rules(&ok_serial, &mut f_ok);
        assert!(
            f_ok.is_empty(),
            "serial port stty -F falsely flagged: {f_ok:?}"
        );

        let bad_k8s = RoundScanCtx::new(
            Path::new("relocated/chain.yaml"),
            "relocated/chain.yaml",
            "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      containers:\n        - name: n\n          args:\n            - \"--unsafe-rpc-external\"\n            - \"--rpc-cors=all\"\n",
            &srv,
        )
        .unwrap();
        let mut f3 = Vec::new();
        check_round97_srv_rules(&bad_k8s, &mut f3);
        assert!(f3
            .iter()
            .any(|x| x.rule_code == "TRAEFIK-STREAMING-FLUSH-AND-SUBSTRATE-NO-CORS-ALL-001"));
    }
}
