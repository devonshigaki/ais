use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round82_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::SovereignSrv) {
        return;
    }
    let norm = ctx.norm.as_str();
    if norm.ends_with("failover-worker.js") || norm.ends_with(".js") {
        check_edge_worker_r82(ctx, findings);
    } else if let Some(prod) = ctx.rust_prod.as_deref() {
        check_rust_r82(ctx, norm, prod, findings);
    }
}

fn check_edge_worker_r82(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let raw = ctx.raw;
    if raw.contains("replayBufferedWebhookRow") {
        let missing_atob_guard =
            raw.split("replayBufferedWebhookRow")
                .nth(1)
                .is_some_and(|fn_tail| {
                    let head = &fn_tail[..fn_tail.len().min(2200)];
                    !head.contains("catch")
                        || !head.contains("AbortController")
                        || !head.contains("signal")
                });
        if missing_atob_guard {
            findings.push(make_finding(
                "EDGE-DO-WEBHOOK-REPLAY-TIMEOUT-AND-ATOB-GUARD-001",
                Severity::Critical,
                "replayBufferedWebhookRow must guard atob() against poison-pill rows and attach an AbortController timeout signal to fetch()",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }
}

fn check_rust_r82(ctx: &RoundScanCtx<'_>, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    if norm.ends_with("alerts.rs")
        || norm.ends_with("gpu_governor.rs")
        || prod.contains("TcpStream")
    {
        for fn_name in ["handle_alert_conn", "handle_http_conn"] {
            for span in extract_all_rust_fn_spans(prod, None, fn_name) {
                if span.contains("sock.write_all(") && !span.contains("write_all_bounded") {
                    findings.push(make_finding(
                        "TCP-HTTP-SERVER-WRITE-DEADLINE-AND-LOCK-001",
                        Severity::High,
                        format!("{fn_name} must bound socket response writes with write_all_bounded_with(CONN_WRITE_DEADLINE)"),
                        ctx.file.to_path_buf(),
                        1,
                    ));
                }
            }
        }
        for span in extract_all_rust_fn_spans(prod, None, "handle_gpu_state") {
            if let Some(lock_pos) = span.find("state.lock().await") {
                if span[lock_pos..].contains("std::fs::read_to_string(\"/proc/") {
                    findings.push(make_finding(
                        "TCP-HTTP-SERVER-WRITE-DEADLINE-AND-LOCK-001",
                        Severity::High,
                        "handle_gpu_state must read /proc/pressure/memory before acquiring state.lock().await",
                        ctx.file.to_path_buf(),
                        1,
                    ));
                }
            }
        }
    }

    if prod.contains("package_throttle_count")
        && (prod.contains("for cpu in 0..8") || prod.contains("saturating_add(read_u64"))
    {
        findings.push(make_finding(
            "HW-PACKAGE-THROTTLE-NO-THREAD-SUM-001",
            Severity::Medium,
            "Read package_throttle_count once at cpu0 instead of summing identical package MSR counts across logical sibling threads",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    for span in extract_all_rust_fn_spans(prod, None, "evaluate_fault_tree") {
        if span.contains("wan_switchover_budget_s") || !span.contains("projected_full_redeploy_s") {
            findings.push(make_finding(
                "SLA-EXPECTED-DOWNTIME-PROB-WEIGHTED-001",
                Severity::Medium,
                "evaluate_fault_tree must weight expected annual downtime using l3_1y * projected_full_redeploy_s rather than an unweighted constant offset",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn round82_catches_unbounded_tcp_write() {
        let srv = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        let bad = RoundScanCtx::new(
            Path::new("crates/shigaki-srv/src/gpu_governor.rs"),
            "crates/shigaki-srv/src/gpu_governor.rs",
            "async fn handle_http_conn(mut sock: TcpStream) { let _ = sock.write_all(b\"hi\").await; }\n",
            &srv,
        )
        .unwrap();
        let mut f = Vec::new();
        check_round82_rules(&bad, &mut f);
        assert!(f
            .iter()
            .any(|x| x.rule_code == "TCP-HTTP-SERVER-WRITE-DEADLINE-AND-LOCK-001"));
    }
}
