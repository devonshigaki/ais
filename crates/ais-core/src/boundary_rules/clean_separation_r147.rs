use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round147_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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

    let is_ag =
        ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core);
    let is_srv =
        ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core);

    if is_srv
        && (ctx.norm.ends_with("infra/host-configs/ups.conf") || ctx.norm.contains("r147/ups.conf"))
    {
        for line in ctx.raw.lines() {
            let t = line.trim();
            if t.starts_with('#') || t.is_empty() {
                continue;
            }
            if let Some((k, v)) = t.split_once('=') {
                if k.trim() == "offdelay" {
                    if let Ok(sec) = v.trim().parse::<u64>() {
                        if sec < 60 {
                            findings.push(make_finding(
                                "SRV-NUT-CPS-OFFDELAY-60S-AND-UNCLIP-001",
                                Severity::Critical,
                                "ups.conf offdelay must be >= 60s (CyberPower cps-hid divides offdelay/60 and rounds down, cutting AC in 0s when < 60)",
                                ctx.file.to_path_buf(),
                                1,
                            ));
                            return;
                        }
                    }
                }
            }
        }
        return;
    }

    if (is_ag || is_srv)
        && (ctx.norm.ends_with("sovereign-autocode.service")
            || ctx.norm.contains("r147/sovereign-autocode.service"))
    {
        if ctx
            .raw
            .lines()
            .any(|l| l.trim().starts_with("ExecStart=") && l.contains("--dry-run"))
        {
            findings.push(make_finding(
                "AI-AUTOCODE-PERSIST-APPROVED-BRANCH-AND-STEP-JOURNAL-001",
                Severity::Critical,
                "sovereign-autocode.service ExecStart must not pass --dry-run (discards approved patches)",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if is_srv {
        check_srv_round147(ctx, prod, findings);
    }
    if is_ag {
        check_agents_round147(ctx, prod, findings);
    }
}

fn check_srv_round147(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("shigaki-srv/src/timers/ups.rs") || ctx.norm.contains("r147/ups.rs"))
        && prod.contains("fn format_ups_prom_with_devnum")
        && !prod.contains("resolve_effective_ups_nominal_watts")
    {
        findings.push(make_finding(
            "SRV-NUT-CPS-OFFDELAY-60S-AND-UNCLIP-001",
            Severity::Critical,
            "timers/ups.rs must unclip NUT 2.8.1 CyberPower LogMax<=512W via resolve_effective_ups_nominal_watts",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    if (ctx.norm.ends_with("shigaki-srv/src/ops/host_ops.rs")
        || ctx.norm.contains("r147/host_ops.rs"))
        && !prod.contains("include_str!(\"../../../../infra/tuning/models.ini\")")
        && (prod.contains("moe-cache-cpu-share = 0.25")
            || (prod.contains("MODELS_RTX3060_INI") && !prod.contains("moe-cache-cpu-share = 0.0")))
    {
        findings.push(make_finding(
            "SRV-IVYBRIDGE-3770K-ZERO-CPU-MOE-SHARE-001",
            Severity::High,
            "host_ops.rs must set moe-cache-cpu-share = 0.0 on i7-3770K (AVX1-only) to route MoE misses over PCIe 3.0 to Ampere GPU",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_agents_round147(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ((ctx.norm.ends_with("agent-loop/src/external_models.rs")
        || ctx.norm.ends_with("agent-loop/src/gemini.rs"))
        || ctx.norm.contains("r147/gemini.rs"))
        && prod.contains("fn resolve_burst_model")
        && prod.contains("qwen4-35b-a3b")
        && !prod.contains("LOCAL_AI_PREFER_QWEN4")
    {
        findings.push(make_finding(
            "SRV-IVYBRIDGE-3770K-ZERO-CPU-MOE-SHARE-001",
            Severity::High,
            "gemini.rs resolve_burst_model must keep DDR3-resident qwen36-35b-a3b as default unless LOCAL_AI_PREFER_QWEN4 is set",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    if (ctx.norm.ends_with("agent-loop/src/autocode.rs") || ctx.norm.contains("r147/autocode.rs"))
        && (prod.contains("FROM steps")
            || (prod.contains("fn run_autocode_cycle")
                && (!prod.contains("commit_and_persist")
                    || !prod.contains("resolve_github_owner_repo"))))
    {
        findings.push(make_finding(
            "AI-AUTOCODE-PERSIST-APPROVED-BRANCH-AND-STEP-JOURNAL-001",
            Severity::Critical,
            "autocode.rs must query FROM step_journal (not FROM steps) and persist approved commits via commit_and_persist + resolve_github_owner_repo",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    if ctx.norm.ends_with("agent-service/src/entity_cell.rs")
        || ctx.norm.contains("r147/entity_cell.rs")
    {
        for b in extract_all_rust_fn_spans(prod, None, "spawn_cold_role_sweeps_loop") {
            if b.contains("run_entity_security_sweep") && !b.contains("load_control") {
                findings.push(make_finding(
                    "AGENT-LOOPS-NO-VACUOUS-SWEEP-OR-UNGATED-SUPERVISOR-001",
                    Severity::Critical,
                    "entity_cell.rs spawn_cold_role_sweeps_loop must gate sweeps on AgentStore load_control().enabled",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if ctx.norm.ends_with("agent-service/src/scheduler.rs")
        || ctx.norm.contains("r147/scheduler.rs")
    {
        for b in extract_all_rust_fn_spans(prod, None, "run_single_agent_role_sweep") {
            if b.contains("SecurityBlue | SecurityRed")
                || !b.contains("run_entity_red_team_probe")
                || !b.contains("load_dependency_sbom_packages_for")
                || !b.contains("reconcile_crm_self_cleanup")
            {
                findings.push(make_finding(
                    "AGENT-LOOPS-NO-VACUOUS-SWEEP-OR-UNGATED-SUPERVISOR-001",
                    Severity::Critical,
                    "scheduler.rs run_single_agent_role_sweep must run distinct SecurityRed probes, real SBOM SecurityBlue, and CRM self-cleanup + flush",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}
