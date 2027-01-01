use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round144_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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

    let is_ag =
        ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core);
    let is_srv =
        ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core);
    let is_core = ctx.pallets.contains(&PalletKind::Core);

    if (is_ag || is_core)
        && ((ctx.norm.ends_with("agent-loop/src/external_models.rs")
            || ctx.norm.ends_with("agent-loop/src/gemini.rs"))
            || ctx.norm.contains("r144/router.rs")
            || ctx.norm.contains("r144/gemini.rs"))
        && prod.contains("gemini-4-argon")
    {
        findings.push(make_finding(
            "AIS-ROUTER-NO-RETIRED-MODEL-001",
            Severity::High,
            "Retired model identifier 'gemini-4-argon' must not remain in AIS router or agent-loop",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    if is_ag {
        if (ctx.norm.ends_with("agent-loop/src/autocode.rs")
            || ctx.norm.contains("r144/autocode.rs"))
            && (prod.contains("is_nocturnal_window")
                || !prod.contains("evaluate_idle_admission")
                || !prod.contains("fetch_ais_context_pack_snippet"))
        {
            findings.push(make_finding(
                "AI-IDLE-WATERFALL-NO-WALLCLOCK-NOCTURNAL-001",
                Severity::High,
                "autocode.rs must gate on evaluate_idle_admission + fetch_ais_context_pack_snippet instead of wall-clock is_nocturnal_window",
                ctx.file.to_path_buf(),
                1,
            ));
        }

        if (ctx.norm.ends_with("agent-loop/src/sandbox.rs") || ctx.norm.contains("r144/sandbox.rs"))
            && prod.contains("poll_trusted_issues")
            && !prod.contains("author_association")
        {
            findings.push(make_finding(
                "SEC-UNTRUSTED-ISSUE-AND-TELEMETRY-GATE-001",
                Severity::Critical,
                "GitHub issue/PR intake must verify trusted author_association before autonomous execution",
                ctx.file.to_path_buf(),
                1,
            ));
        }

        if (ctx.norm.ends_with("agent-loop/src/sensors.rs") || ctx.norm.contains("r144/sensors.rs"))
            && (!prod.contains("is_readonly_hogql") || prod.contains("\"@current\""))
        {
            findings.push(make_finding(
                "SEC-UNTRUSTED-ISSUE-AND-TELEMETRY-GATE-001",
                Severity::Critical,
                "PostHog telemetry sensor must enforce is_readonly_hogql and explicit numeric per-project isolation",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }

    if is_core
        && (ctx.norm.ends_with("ais-cli/src/main.rs") || ctx.norm.contains("r144/ais_cli.rs"))
        && (!prod.contains("ingest_telemetry_file")
            || !prod.contains("execute_codebase_discovery")
            || !prod.contains("run_trickle_verify"))
    {
        findings.push(make_finding(
            "AIS-COHESIVE-CONTEXT-PACK-AND-TELEMETRY-001",
            Severity::High,
            "ais-cli must unify .ais/telemetry.jsonl ingestion, execute_codebase_discovery (DISC-*), context-pack, and trickle-verify",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    if is_srv
        && (ctx.norm.ends_with("shigaki-srv/src/timers/ups.rs") || ctx.norm.contains("r144/ups.rs"))
        && (!prod.contains("SUPPORTED_HID_UPS_USB_IDS")
            || !prod.contains("estimate_peukert_runtime_secs_with_nominal"))
    {
        findings.push(make_finding(
            "SRV-UPS-MULTIVENDOR-PEUKERT-SCALING-001",
            Severity::High,
            "timers/ups.rs must define SUPPORTED_HID_UPS_USB_IDS and scale Peukert Wh with ups.realpower.nominal",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}
