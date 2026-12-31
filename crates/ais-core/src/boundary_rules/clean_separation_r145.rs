use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round145_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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

    if (is_ag || is_srv) && ctx.norm.ends_with("sovereign-autocode.service") {
        for line in ctx.raw.lines() {
            let t = line.trim();
            if let Some(paths) = t.strip_prefix("ReadWritePaths=") {
                if paths
                    .split_whitespace()
                    .any(|p| p.contains("cargo_target/autocode") && !p.starts_with('-'))
                {
                    findings.push(make_finding(
                        "SRV-SYSTEMD-OPTIONAL-RW-PATHS-001",
                        Severity::High,
                        "sovereign-autocode.service optional ReadWritePaths must prefix '-' so systemd does not fail with 226/NAMESPACE before creation",
                        ctx.file.to_path_buf(),
                        1,
                    ));
                    break;
                }
            }
        }
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if is_ag {
        if ((ctx.norm.ends_with("agent-loop/src/external_models.rs")
            || ctx.norm.ends_with("agent-loop/src/gemini.rs"))
            || ctx.norm.contains("r145/gemini.rs"))
            && (!prod.contains("service_tier") || !prod.contains("resolve_burst_model"))
        {
            findings.push(make_finding(
                "AI-HYBRID-PAID-CANARY-TIER-AND-SPEND-001",
                Severity::High,
                "gemini.rs must inspect InteractionResponse.service_tier in verify_paid_tier_canary and resolve burst models dynamically from /v1/models",
                ctx.file.to_path_buf(),
                1,
            ));
        }

        if (ctx.norm.ends_with("agent-loop/src/autocode.rs")
            || ctx.norm.contains("r145/autocode.rs"))
            && (!prod.contains("generate_morning_report") || !prod.contains("morning_report.md"))
        {
            findings.push(make_finding(
                "AI-MORNING-REPORT-AND-BUDGET-LEDGER-001",
                Severity::Medium,
                "autocode.rs must provide generate_morning_report summarizing autocode_journal.db, gemini_spend, and host UPS/SLA health",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }
}
