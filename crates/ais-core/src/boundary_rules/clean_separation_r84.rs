use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round84_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::SovereignSrv) {
        return;
    }
    if let Some(js_clean) = ctx.js_prod.as_deref() {
        check_edge_worker_r84(ctx, js_clean, findings);
    } else if let Some(prod) = ctx.rust_prod.as_deref() {
        check_rust_r84(ctx, prod, findings);
    }
}

fn check_edge_worker_r84(ctx: &RoundScanCtx<'_>, js_clean: &str, findings: &mut Vec<Finding>) {
    if let Some((_, buf_tail)) = js_clean.split_once("handleBufferWebhook(") {
        let body = &buf_tail[..buf_tail.len().min(1800)];
        if !body.contains("atob(bodyB64)") {
            findings.push(make_finding(
                "EDGE-DO-WEBHOOK-INPUT-ATOB-AND-DLQ-PRUNE-001",
                Severity::High,
                "handleBufferWebhook must validate Base64 payloads with atob(bodyB64) on ingress before inserting into buffered_webhooks",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }
    if let Some((_, alarm_tail)) = js_clean.split_once("async alarm()") {
        let body = &alarm_tail[..alarm_tail.len().min(2200)];
        if !body.contains("DELETE FROM buffered_webhooks WHERE attempts >=") {
            findings.push(make_finding(
                "EDGE-DO-WEBHOOK-INPUT-ATOB-AND-DLQ-PRUNE-001",
                Severity::High,
                "Durable Object alarm() must prune expired dead-lettered webhook rows even when the active queue is empty",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }
}

fn check_rust_r84(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    for span in extract_all_rust_fn_spans(prod, None, "main") {
        let has_cli_fallthrough = span.contains("dispatch_daemon_cli")
            && !span.contains("Unknown")
            && !span.contains("exit(2)");
        let has_raw_try_join_handle = span.contains("tokio::spawn(")
            && span.contains("tokio::try_join!")
            && (!span.contains("flatten_daemon_task")
                || (span.contains("gatekeeper,")
                    && !span.contains("flatten_daemon_task(\"gatekeeper\"")));
        if has_cli_fallthrough || has_raw_try_join_handle {
            findings.push(make_finding(
                "CLI-UNKNOWN-SUBCOMMAND-AND-TRY-JOIN-FLATTEN-001",
                Severity::Critical,
                "main() must fail closed (exit 2) on unknown subcommands and flatten JoinHandle<Result> before tokio::try_join!",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }

    for fn_name in [
        "verify_logical_cluster_restore",
        "verify_entity_cluster_restore",
    ] {
        for span in extract_all_rust_fn_spans(prod, None, fn_name) {
            let raw_unix_probe = span.contains("pg_isready") && !span.contains("127.0.0.1");
            let unwaited_copy = span.contains("std::io::copy(")
                && !span.contains("stream_reader_into_child_stdin_checked");
            if raw_unix_probe || unwaited_copy {
                findings.push(make_finding(
                    "DR-SANDBOX-PG-TCP-READY-AND-PIPE-STDERR-001",
                    Severity::Critical,
                    format!("{fn_name} must wait for TCP 127.0.0.1:5432 readiness and wait_with_output() on psql before returning Broken pipe"),
                    ctx.file.to_path_buf(),
                    1,
                ));
            }
        }
    }
    for span in extract_all_rust_fn_spans(prod, None, "wait_chaos_postgres_tcp_ready") {
        if !span.contains("-h") || !span.contains("127.0.0.1") {
            findings.push(make_finding(
                "DR-SANDBOX-PG-TCP-READY-AND-PIPE-STDERR-001",
                Severity::Critical,
                "wait_chaos_postgres_tcp_ready must pass -h 127.0.0.1 to skip docker-entrypoint initdb Unix-socket server",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }

    if prod.contains("struct PromoterConfig")
        && !prod.contains("promoter_secret: Zeroizing<String>")
    {
        findings.push(make_finding(
            "SECRET-CONFIG-ZEROIZING-MEMORY-001",
            Severity::High,
            "PromoterConfig must store promoter_secret, static_access_token, and turso_auth_token inside zeroize::Zeroizing<String>",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    for span in extract_all_rust_fn_spans(prod, None, "read_coord_env") {
        if !span.contains("Zeroizing") {
            findings.push(make_finding(
                "SECRET-CONFIG-ZEROIZING-MEMORY-001",
                Severity::High,
                "read_coord_env must wrap env buffer and COORDINATOR_SECRET in zeroize::Zeroizing<String>",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }
}
