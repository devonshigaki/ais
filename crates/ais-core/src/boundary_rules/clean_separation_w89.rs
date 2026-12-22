use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w89_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    if ctx.pallets.contains(&PalletKind::SovereignSrv) {
        check_w89_srv_text(ctx, findings);
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if ctx.pallets.contains(&PalletKind::SovereignSrv) {
        check_w89_srv_rust(ctx, prod, findings);
    }
    if ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core) {
        check_w89_agents_rust(ctx, prod, findings);
    }
}

fn check_w89_srv_text(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("-cni-proxy.socket")
        && ctx.raw.contains("WantedBy=sockets.target")
        && ctx.raw.contains("After=k3s.service")
    {
        emit_w89(
            ctx,
            findings,
            "SRV-SYSTEMD-SOCKET-NO-K3S-CYCLE-001",
            Severity::High,
            "sockets.target .socket units with FreeBind=yes must NOT declare After=k3s.service (causes boot ordering cycle with k3s -> sovereign-chassis-unlock)",
        );
    }
}

fn check_w89_srv_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("crates/shigaki-srv/src/daemon.rs")
        || ctx.norm.ends_with("/w89/daemon.rs")
    {
        if prod.contains("fn build_hue_async_client") {
            for span in extract_all_rust_fn_spans(prod, None, "build_hue_async_client") {
                if !span.contains("extract_x509_subject_cn_from_pem")
                    || !span.contains(".resolve(")
                    || span.contains("danger_accept_invalid_certs")
                {
                    emit_w89(
                        ctx,
                        findings,
                        "SRV-HUE-PINNED-SUBJECT-CN-AND-LED-FALLBACK-001",
                        Severity::High,
                        "daemon.rs::build_hue_async_client must bind pinned-CA subject CN via extract_x509_subject_cn_from_pem + .resolve() (never danger_accept_invalid_certs)",
                    );
                    return;
                }
            }
        }
        if prod.contains("fn enforce_live_vf_thermal_ratchet") {
            for span in extract_all_rust_fn_spans(prod, None, "enforce_live_vf_thermal_ratchet") {
                if !span.contains("read_proc_interrupts_mce_and_thr") || span.contains("\"dmesg\"")
                {
                    emit_w89(
                        ctx,
                        findings,
                        "SRV-MCE-PROC-INTERRUPTS-ZERO-FORK-001",
                        Severity::High,
                        "daemon.rs::enforce_live_vf_thermal_ratchet must read zero-fork /proc/interrupts via read_proc_interrupts_mce_and_thr instead of spawning dmesg",
                    );
                    return;
                }
            }
        }
    }
}

fn check_w89_agents_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("crates/agent-loop/src/bench.rs") || ctx.norm.ends_with("/w89/bench.rs"))
        && prod.contains("fn evaluate_arm")
    {
        for span in extract_all_rust_fn_spans(prod, None, "evaluate_arm") {
            if !span.contains("run_rustc_behavioral_oracle") {
                emit_w89(
                    ctx,
                    findings,
                    "AGENT-BENCH-BEHAVIORAL-RUSTC-TEST-ORACLE-001",
                    Severity::High,
                    "bench.rs::evaluate_arm must validate pure-Rust patches via compiled rustc --test run_rustc_behavioral_oracle",
                );
                return;
            }
        }
        return;
    }
    if (ctx.norm.ends_with("crates/agent-service/src/scheduler.rs")
        || ctx.norm.ends_with("/w89/scheduler.rs"))
        && prod.contains("fn run_single_agent_role_sweep")
    {
        for span in extract_all_rust_fn_spans(prod, None, "run_single_agent_role_sweep") {
            if span.contains("send_and_stage_report")
                && span.contains("reconcile_twenty_approved_records_for")
                && !span.contains("crm_already_awake")
            {
                emit_w89(
                    ctx,
                    findings,
                    "AGENT-SABLIER-NO-SELF-STAGE-FEEDBACK-WAKE-001",
                    Severity::High,
                    "scheduler.rs::run_single_agent_role_sweep must gate post-Content CRM sync on crm_already_awake rather than re-calling should_wake_crm_for_entity after self-staging",
                );
                return;
            }
        }
    }
}

fn emit_w89(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
    code: &'static str,
    sev: Severity,
    msg: &str,
) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
