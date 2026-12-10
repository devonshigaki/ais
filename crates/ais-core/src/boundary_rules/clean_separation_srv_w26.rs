use super::{extract_all_rust_fn_spans, iter_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_srv_w26_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::SovereignSrv) {
        return;
    }
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
    {
        return;
    }

    if ctx.norm.ends_with("failover-worker.js")
        && ctx.raw.contains("replayBufferedWebhookRow")
        && ctx.raw.contains("maybeVerifyCloudUnwrap")
        && (!ctx.raw.contains("if (this.replayingWebhooksInFlight)")
            || !ctx.raw.contains("if (this.verifyingUnwrapInFlight"))
    {
        findings.push(make_finding(
            "EDGE-DO-FETCH-REENTRANCY-GUARD-001",
            Severity::High,
            "Durable Object external fetch() paths (webhook replay & maybeVerifyCloudUnwrap) must enforce in-flight re-entrancy guards across await",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    let compact: String = prod.chars().filter(|c| !c.is_whitespace()).collect();
    if prod.contains("bpf_get_current_pid_tgid")
        && (compact.contains("letpid=(pid_tgid>>32)")
            || compact.contains("lettgid=pid_tgid")
            || compact.contains("lettgid=(pid_tgid&"))
    {
        findings.push(make_finding(
            "EBPF-PID-TGID-BITLAYOUT-AND-RING-DROPS-001",
            Severity::Critical,
            "eBPF bpf_get_current_pid_tgid() packs (tgid<<32)|pid; never assign >>32 to pid or low 32 bits to tgid",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if prod.contains("TELEMETRY_EVENTS.reserve") && !prod.contains("RING_DROPS") {
        findings.push(make_finding(
            "EBPF-PID-TGID-BITLAYOUT-AND-RING-DROPS-001",
            Severity::High,
            "eBPF RingBuf reserve sites must delegate to submit_telemetry_event or increment RING_DROPS on overflow",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    for span in extract_all_rust_fn_spans(prod, None, "handle_ssh_lockdown_ctl") {
        let lock_arm = span.split("\"ssh-lock\"").nth(1).unwrap_or(span.as_str());
        if lock_arm.contains("SSH_LOCKDOWN_CONF")
            && (!lock_arm.contains("validate_and_reload_sshd")
                || !lock_arm.contains("remove_file(SSH_LOCKDOWN_CONF)"))
        {
            findings.push(make_finding(
                "SRV-SSHD-LOCKDOWN-ATOMIC-ROLLBACK-001",
                Severity::Critical,
                "handle_ssh_lockdown_ctl ssh-lock must validate sshd -t and roll back SSH_LOCKDOWN_CONF before evicting SSH sessions",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    if ctx.norm.ends_with("ai_gsd.rs") || ctx.norm.contains("relocated/w26/ai_gsd") {
        for (fn_name, body) in iter_rust_fn_spans(prod) {
            let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect();
            let has_non_timeout_cmd = compact
                .split("Command::new(")
                .skip(1)
                .any(|arg| !arg.starts_with("\"timeout\""));
            if has_non_timeout_cmd {
                findings.push(make_finding(
                    "AI-GSD-BOUNDED-SUBPROCESS-HELPERS-001",
                    Severity::High,
                    format!("{fn_name} in ai_gsd.rs must route subprocesses through daemon::run_cmd_bounded or Command::new(\"timeout\")"),
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    } else {
        for fn_name in ["cmd_stdout", "pg_psql", "pg_psql_result"] {
            for span in extract_all_rust_fn_spans(prod, None, fn_name) {
                if span.contains("Command::new(") {
                    findings.push(make_finding(
                        "AI-GSD-BOUNDED-SUBPROCESS-HELPERS-001",
                        Severity::High,
                        format!("{fn_name} must route subprocesses through daemon::run_cmd_bounded instead of raw untimed Command::new("),
                        ctx.file.to_path_buf(),
                        1,
                    ));
                    break;
                }
            }
        }
    }

    for (fn_name, body) in iter_rust_fn_spans(prod) {
        if body.contains(".as_bytes().ct_eq(")
            && !body.contains("Sha256::digest")
            && !body.contains("len() != 64")
            && !body.contains("hmac")
        {
            findings.push(make_finding(
                "SRV-CT-EQ-FIXED-DIGEST-001",
                Severity::Critical,
                format!("{fn_name} calls slice ct_eq on variable-length secrets without fixed-size Sha256::digest / length normalization"),
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cst_iter_rust_fn_spans_ignores_brace_literals_comments_and_trait_sigs() {
        let src = r#"
trait Dummy { fn sig_only(&self); }
// fn phantom_in_comment() {
fn real_fn() {
    let _s = "}}";
    let _c = '}';
    let secret_after_braces = "marker_after_braces";
    let _ = secret_after_braces;
}
"#;
        let spans = iter_rust_fn_spans(src);
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].0, "real_fn");
        assert!(spans[0].1.contains("marker_after_braces"));

        let srv_pallets =
            std::collections::BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        if let Some(ctx) = RoundScanCtx::new(
            std::path::Path::new("relocated/w26/failover-worker.js"),
            "relocated/w26/failover-worker.js",
            "class C { async maybeVerifyCloudUnwrap() {} async replayBufferedWebhookRow() {} }",
            &srv_pallets,
        ) {
            let mut f = Vec::new();
            check_srv_w26_rules(&ctx, &mut f);
            assert!(f
                .iter()
                .any(|h| h.rule_code == "EDGE-DO-FETCH-REENTRANCY-GUARD-001"));
        }
    }
}
