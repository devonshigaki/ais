use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w162_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/")
        || ctx.norm.contains("node_modules/")
        || ctx.norm.contains("/tests/")
        || ctx.norm.ends_with("_tests.rs")
        || ctx.norm.ends_with("_test.rs")
        || ctx.norm.contains("/fixtures/")
    {
        return;
    }
    let relevant = ctx.pallets.contains(&PalletKind::SovereignSrv)
        || ctx.pallets.contains(&PalletKind::Agents)
        || ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.pallets.contains(&PalletKind::Core);
    if !relevant {
        return;
    }
    let prod = ctx.rust_prod.as_deref().unwrap_or(ctx.raw);

    // W162-001: stress-test must use non-flashing read-only Hue/cooler probe, and run_hue_flash_red
    // must honor quiet hours (9PM-5AM PST) without violating W35 LED-before-token ordering.
    if (ctx
        .norm
        .ends_with("crates/shigaki-srv/src/ops/verify_cli.rs")
        || ctx.norm.contains("w162/verify_cli.rs"))
        && prod.contains("pub fn run_stress_test")
        && prod.contains("run_hue_flash_red()")
    {
        emit(
            ctx,
            findings,
            "HUE-ALERT-QUIET-HOURS-OFFICE-SCOPE-AND-NONINTRUSIVE-STRESS-W162-001",
            Severity::High,
            "verify_cli.rs::run_stress_test must use non-flashing verify_hue_and_cooler_connectivity() instead of run_hue_flash_red()",
        );
    }
    if (ctx.norm.ends_with("crates/shigaki-srv/src/ops/steward.rs")
        || ctx.norm.contains("w162/steward.rs"))
        && prod.contains("pub fn run_hue_flash_red")
        && !prod.contains("is_quiet_hours_now_pst")
    {
        emit(
            ctx,
            findings,
            "HUE-ALERT-QUIET-HOURS-OFFICE-SCOPE-AND-NONINTRUSIVE-STRESS-W162-001",
            Severity::High,
            "steward.rs::run_hue_flash_red must check is_quiet_hours_now_pst() before flashing room lights",
        );
    }

    // W162-002: hw_telemetry.rs must compute BCLK via invariant TSC (never divide trailing
    // APERF/MPERF scaling_cur_freq by instantaneous MSR_PERF_STATUS 0x198).
    if (ctx.norm.ends_with("crates/shigaki-srv/src/hw_telemetry.rs")
        || ctx.norm.contains("w162/hw_telemetry.rs"))
        && prod.contains("pub fn collect_silicon_readiness")
        && prod.contains("read_msr_u64(0, 0x198)")
    {
        emit(
            ctx,
            findings,
            "HW-BCLK-INVARIANT-TSC-ONCELOCK-NO-SCALING-FREQ-DIV-W162-002",
            Severity::High,
            "hw_telemetry.rs::collect_silicon_readiness must use invariant TSC (OnceLock + /var/log/dmesg + ΔTSC/Δt), never scaling_cur_freq / MSR 0x198",
        );
    }

    // W162-003: research_gov.rs crt.sh probe must use bimodal dedup+raw fallback, streaming prefix
    // extraction, and a circuit breaker so large enterprises (pge.com / upstart.com) never drop.
    if (ctx.norm.ends_with("crates/agent-mcp/src/research_gov.rs")
        || ctx.norm.contains("w162/research_gov.rs"))
        && prod.contains("pub async fn fetch_crtsh_domain_infra")
        && (!prod.contains("exclude=expired") || !prod.contains("CRTSH_CIRCUIT_OPEN_UNTIL"))
    {
        emit(
            ctx,
            findings,
            "OSINT-CRTSH-BIMODAL-STREAM-PREFIX-AND-CIRCUIT-W162-003",
            Severity::High,
            "research_gov.rs::fetch_crtsh_domain_infra must combine exclude=expired&deduplicate=Y, streaming prefix extraction, and CRTSH_CIRCUIT_OPEN_UNTIL",
        );
    }

    // W162-004: autocode.rs BacklogQuarantine must include rule-family circuit breaker so repeated
    // terminal failures on sibling hashes of one rule prefix pause that family without throttling peak 24/7 work.
    if (ctx.norm.ends_with("crates/agent-loop/src/autocode.rs")
        || ctx.norm.contains("w162/autocode.rs"))
        && prod.contains("pub(crate) fn record_failure")
        && !prod.contains("extract_rule_family_key")
    {
        emit(
            ctx,
            findings,
            "AUTOCODE-RULE-FAMILY-CIRCUIT-BREAKER-W162-004",
            Severity::High,
            "autocode.rs BacklogQuarantine must pause dead-end rule families via extract_rule_family_key after >=2 terminal strikes",
        );
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, code: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
