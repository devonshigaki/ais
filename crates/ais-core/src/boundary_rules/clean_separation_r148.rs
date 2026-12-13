use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round148_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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

    if (is_ag || is_srv)
        && (ctx.norm.ends_with("sovereign-autocode.timer")
            || ctx.norm.contains("r148/sovereign-autocode.timer"))
    {
        if !ctx.raw.contains("OnUnitInactiveSec=") || !ctx.raw.contains("OnBootSec=") {
            findings.push(make_finding(
                "AI-AUTOCODE-700USD-CONTINUOUS-CARBON-HYDROGEN-AND-RATCHET-001",
                Severity::Critical,
                "sovereign-autocode.timer must declare both OnBootSec= and OnUnitInactiveSec= for nonstop 24/7 execution",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if ctx.pallets.contains(&PalletKind::Core) {
        check_ais_backlog_round148(ctx, prod, findings);
    }
    if is_ag {
        check_agents_round148(ctx, prod, findings);
    }
    if is_srv {
        check_srv_round148(ctx, prod, findings);
    }
}

fn check_ais_backlog_round148(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("r148/telemetry.rs")
        && prod.contains("fn parse_json_log_finding")
        && (!prod.contains("\"rule_code\"")
            || (!prod.contains("HashMap")
                && !prod.contains("HashSet")
                && !prod.contains("BTreeSet")))
    {
        findings.push(make_finding(
            "AIS-BACKLOG-TOTAL-CONVERGENCE-AND-TELEMETRY-RULECODE-001",
            Severity::High,
            "telemetry.rs must preserve custom rule_code metadata and deduplicate signals before RICE triage",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    if (ctx.norm.ends_with("ais-cli/src/main.rs") || ctx.norm.contains("r148/ais_cli_main.rs"))
        && ((prod.contains("fn run_backlog") && prod.contains("rep.findings.into_iter().take("))
            || (prod.contains("fn build_backlog_assessments")
                && !prod.contains("collect_ratchet_regression_findings")))
    {
        findings.push(make_finding(
            "AIS-BACKLOG-TOTAL-CONVERGENCE-AND-TELEMETRY-RULECODE-001",
            Severity::High,
            "ais-cli backlog must ingest all deduplicated telemetry signals before RICE truncation and include ratchet regressions",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_agents_round148(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("agent-loop/src/autocode.rs") || ctx.norm.contains("r148/autocode.rs"))
        && ((prod.contains("fn effective_daily_usd_cap") && prod.contains(".min(4.0)"))
            || (prod.contains("fn run_autocode_cycle") && !prod.contains("mark_completed"))
            || (prod.contains("fn run_local_tool_loop") && !prod.contains("force_finalize")))
    {
        findings.push(make_finding(
            "AI-AUTOCODE-700USD-CONTINUOUS-CARBON-HYDROGEN-AND-RATCHET-001",
            Severity::Critical,
            "autocode.rs must not clamp daily budget to $4, must mark completed backlog fingerprints, and must finalize local tool loops cleanly",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    if (ctx.norm.ends_with("agent-loop/src/sandbox.rs") || ctx.norm.contains("r148/sandbox.rs"))
        && prod.contains("struct ParityVector")
        && !prod.contains("max_ccn")
    {
        findings.push(make_finding(
            "AI-AUTOCODE-700USD-CONTINUOUS-CARBON-HYDROGEN-AND-RATCHET-001",
            Severity::Critical,
            "ParityVector must track max_ccn and avg_mi_x10 to enforce non-regressing baseline ratchets",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    if (ctx.norm.ends_with("agent-loop/src/sensors.rs") || ctx.norm.contains("r148/sensors.rs"))
        && prod.contains("fn evaluate_idle_admission")
        && (!prod.contains("admit_external")
            || !prod.contains("ingest_screenshot_inbox_to_telemetry")
            || !prod.contains("run_chaos_monkey_sensor"))
    {
        findings.push(make_finding(
            "AI-CHAOS-MONKEY-AND-SCREENSHOT-INBOX-TO-BACKLOG-001",
            Severity::High,
            "sensors.rs must separate admit_external from local GPU admission and wire screenshot + Chaos Monkey telemetry feeders",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    if (ctx.norm.ends_with("agent-roles/src/security.rs") || ctx.norm.contains("r148/security.rs"))
        && prod.contains("fn run_entity_red_team_probe")
        && !prod.contains("emit_red_team_telemetry")
    {
        findings.push(make_finding(
            "AI-CHAOS-MONKEY-AND-SCREENSHOT-INBOX-TO-BACKLOG-001",
            Severity::High,
            "security.rs run_entity_red_team_probe must emit RED-TEAM-001 findings into .ais/telemetry.jsonl via emit_red_team_telemetry",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_srv_round148(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("shigaki-srv/src/ops/host_ops.rs")
        || ctx.norm.contains("r148/host_ops.rs"))
        && ((prod.contains("MODELS_RTX3060_INI") && prod.contains("gemma-4-12b-it-qat-q4_0.gguf"))
            || (prod.contains("fn run_model_vault_sync")
                && (!prod.contains("GGUF") || !prod.contains("/archive/ai-models-vault"))))
    {
        findings.push(make_finding(
            "SRV-SOVEREIGN-MODEL-VAULT-GGUF-MAGIC-AND-ARCHIVE-MIRROR-001",
            Severity::High,
            "host_ops.rs must use verified ungated HF filenames and verify GGUF/GGML magic headers + /archive/ai-models-vault mirror",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}
