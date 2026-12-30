use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w140_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/")
        || ctx.norm.contains("node_modules/")
        || ctx.norm.contains("/tests/")
        || ctx.norm.ends_with("_tests.rs")
        || ctx.norm.ends_with("_test.rs")
    {
        return;
    }
    let agt_or_core =
        ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core);
    if !agt_or_core {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if ctx.norm.ends_with("crates/agent-core/src/inference.rs")
        && prod.contains("pub const DEFAULT_BURST_MODEL")
        && !prod.contains("DEFAULT_BURST_MODEL: &str = \"ternary-bonsai-27b-mtp\"")
    {
        emit(
            ctx,
            findings,
            "AGT-CORE-DEFAULT-BURST-BONSAI-W140-001",
            Severity::High,
            "agent-core DEFAULT_BURST_MODEL must default to all-VRAM ternary-bonsai-27b-mtp to avoid 55s cold mmap thrash",
        );
    }

    if ctx.norm.ends_with("crates/agent-roles/src/lead_single.rs")
        && prod.contains("fn enrich_qualified_unenriched_batch")
        && !prod.contains("run_deep_person_company_dossier_pass")
    {
        emit(
            ctx,
            findings,
            "AGT-LEAD-PASS2-DEEP-DOSSIER-W140-002",
            Severity::High,
            "lead_single.rs must transition to Stage-3 run_deep_person_company_dossier_pass when unscored==0 and Apollo is exhausted",
        );
    }

    if ctx.norm.ends_with("crates/agent-roles/src/support.rs")
        && prod.contains("fn run_entity_eod_email_audit")
        && !prod.contains("is_cold_sdr_pitch_subject")
    {
        emit(
            ctx,
            findings,
            "AGT-MAIL-COLD-SDR-NO-FALSE-P1-W140-003",
            Severity::High,
            "support.rs must filter low-Rspamd cold B2B SDR/fundraising pitches out of P1 SLA breaches",
        );
    }

    if ctx.norm.ends_with("crates/agent-loop/src/autocode.rs")
        && prod.contains("w100_target_still_open")
        && !prod.contains("FAIL-CLOSED BEFORE CARBON AUDIT")
    {
        emit(
            ctx,
            findings,
            "AGT-AUTOCODE-FAILCLOSED-STILL-OPEN-W140-004",
            Severity::High,
            "autocode.rs must fail closed before Carbon audit when --verify-resolved reports STILL_OPEN on the final attempt",
        );
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, code: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
