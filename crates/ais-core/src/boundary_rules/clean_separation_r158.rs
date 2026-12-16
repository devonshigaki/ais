use super::{
    extract_all_rust_fn_spans, extract_all_rust_fn_spans_with_1hop_helpers, make_finding,
    RoundScanCtx,
};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round158_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
        || ctx.norm.contains("node_modules/")
        || ctx.norm.contains("/target/")
        || ctx.norm.ends_with(".md")
        || ctx.norm.contains("/docs/")
        || ctx.norm.starts_with("docs/")
    {
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if ctx.norm.ends_with("ais-cli/src/main.rs") || ctx.norm.contains("r158/ais_cli_main.rs") {
        for body in extract_all_rust_fn_spans(prod, None, "run_converge_signals_inner") {
            if body.contains("hardware_live_report.json")
                && !body.contains("crates/shigaki-srv/src/hw_telemetry.rs")
            {
                findings.push(make_finding(
                    "AIS-CONVERGE-REPO-SCOPED-TELEMETRY-AND-POSTHOG-HOST-R158-002",
                    Severity::High,
                    "run_converge_signals_inner must gate HOST-TELEMETRY-* on root/crates/shigaki-srv/src/hw_telemetry.rs",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if ctx.pallets.contains(&PalletKind::SovereignSrv) {
        check_srv_r158(ctx, prod, findings);
    }

    if ctx.pallets.contains(&PalletKind::Agents) {
        check_agents_r158(ctx, prod, findings);
    }
}

fn check_srv_r158(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    let mut deploy_bad = false;
    if (ctx.norm.ends_with("ops/agent_deploy.rs") || ctx.norm.contains("r158/agent_deploy.rs"))
        && prod.contains("/var/lib/shigaki-srv/agents")
    {
        deploy_bad = true;
    }
    if (ctx.norm.ends_with("ops/host_ops.rs") || ctx.norm.contains("r158/host_ops.rs"))
        && (prod.contains("/var/lib/shigaki-srv/freshcredit")
            || prod.contains("/var/lib/shigaki-srv/freshprotocol"))
    {
        deploy_bad = true;
    }
    if ctx.norm.ends_with("ops/pro_ssd.rs") || ctx.norm.contains("r158/pro_ssd.rs") {
        for body in extract_all_rust_fn_spans(prod, None, "run_ais_promote") {
            if !body.contains("setpriv") || !body.contains(".cargo/bin") {
                deploy_bad = true;
            }
        }
    }
    if ctx.norm.ends_with("ops/web_deploy.rs") || ctx.norm.contains("r158/web_deploy.rs") {
        for body in extract_all_rust_fn_spans(prod, None, "run_web_deploy") {
            if body.contains("args.first()") || !body.contains("select_web_deploy_targets") {
                deploy_bad = true;
            }
        }
    }
    if deploy_bad {
        findings.push(make_finding(
            "SRV-DEPLOY-CANONICAL-REPO-SETPRIV-AND-MULTI-WEB-R158-003",
            Severity::High,
            "Deploy ops must default to /home/shigaki89/* SSOT repos, run ais-promote build via setpriv, and support multi-target web-deploy",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_agents_r158(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("agent-loop/src/autocode.rs") || ctx.norm.contains("r158/autocode.rs") {
        let mut check_bad = false;
        for body in extract_all_rust_fn_spans(prod, None, "measure_parity_and_capture") {
            if body.contains("v.extend([\"--lib\".into(), \"--bins\".into()])")
                || !body.contains("partition_cargo_packages_by_lib_target")
                || !body.contains("build_partitioned_cargo_check_args")
            {
                check_bad = true;
            }
        }
        for body in extract_all_rust_fn_spans(prod, None, "exec_tool") {
            if body.contains("run_fast_check")
                && body.contains("check_args.extend([\"--lib\".into(), \"--bins\".into()])")
            {
                check_bad = true;
            }
        }
        if check_bad {
            findings.push(make_finding(
                "AUTOCODE-CARGO-CHECK-BIN-TARGET-PARTITION-R158-001",
                Severity::Critical,
                "autocode.rs must partition -p packages via partition_cargo_packages_by_lib_target instead of forcing --lib on bin-only crates",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }

    if ctx.norm.ends_with("agent-loop/src/sandbox.rs") || ctx.norm.contains("r158/sandbox.rs") {
        let missing_prefix =
            prod.contains("FORBIDDEN_EDIT_PREFIXES") && !prod.contains("\".ais/\"");
        let missing_cleanup = extract_all_rust_fn_spans(prod, None, "commit_and_persist")
            .into_iter()
            .any(|b| !b.contains(".ais/telemetry.jsonl"));
        if missing_prefix || missing_cleanup {
            findings.push(make_finding(
                "AUTOCODE-CARGO-CHECK-BIN-TARGET-PARTITION-R158-001",
                Severity::Critical,
                "sandbox.rs must forbid .ais/ edits and clean untracked .ais/telemetry.jsonl before commit_and_persist",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }

    if ctx.norm.ends_with("agent-loop/src/sensors.rs") || ctx.norm.contains("r158/sensors.rs") {
        for body in extract_all_rust_fn_spans_with_1hop_helpers(
            prod,
            None,
            "poll_posthog_project_telemetry",
        ) {
            if !body.contains("resolve_surface_posthog_hosts") || !body.contains("properties.$host")
            {
                findings.push(make_finding(
                    "AIS-CONVERGE-REPO-SCOPED-TELEMETRY-AND-POSTHOG-HOST-R158-002",
                    Severity::High,
                    "sensors.rs poll_posthog_project_telemetry must scope HogQL by resolve_surface_posthog_hosts(worktree) and properties.$host",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if ctx.norm.ends_with("agent-roles/src/mail_audit.rs")
        || ctx.norm.contains("r158/mail_audit.rs")
    {
        for body in
            extract_all_rust_fn_spans(prod, None, "detect_cross_domain_template_burst_subjects")
        {
            if !body.contains("has_cold_deal_teaser_framing") || !body.contains("replied_contacts")
            {
                findings.push(make_finding(
                    "AGT-MAIL-TOKEN-BURST-BOTNET-FILTER-R158-004",
                    Severity::High,
                    "mail_audit.rs must detect varied-prefix deal-teaser bursts over unreplied external domains while preserving fintech partner nouns",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}
