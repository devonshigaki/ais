use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w157_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    if (ctx.norm.ends_with("crates/agent-core/src/inference.rs")
        || ctx.norm.contains("w157/inference.rs"))
        && prod.contains("fn build_google_credit_endpoint")
        && !prod.contains("resolve_google_api_key_from_env")
    {
        emit(
            ctx,
            findings,
            "AGENT-ESCALATION-SANITIZED-CLOUD-FALLBACK-AND-PII-CONFINEMENT-W157-001",
            Severity::Critical,
            "inference.rs must resolve entity-scoped GOOGLE_API_KEY_* fallbacks for sanitized Tier-3 cloud escalation",
        );
    }
    if (ctx.norm.ends_with("crates/agent-roles/src/voice_agent.rs")
        || ctx.norm.contains("w157/voice_agent.rs"))
        && prod.contains("struct VoiceSessionMachine")
        && (!prod.contains("CancelAndClearPlayback") || !prod.contains("redact_pre_tts_output"))
    {
        emit(
            ctx,
            findings,
            "VOICE-TWILIO-SIG-BARGEIN-GUARDRAILS-AND-BRAND-LEXICON-W157-002",
            Severity::Critical,
            "voice_agent.rs must enforce barge-in clear preemption and pre-TTS PII redaction",
        );
    }
    if (ctx.norm.ends_with("crates/agent-roles/src/lead_single.rs")
        || ctx.norm.contains("w157/lead_single.rs"))
        && prod.contains("fn gather_free_lead_research")
        && !prod.contains("cached_corroboration")
    {
        emit(
            ctx,
            findings,
            "LEAD-APEX-WWW-REDIRECT-AND-CORROBORATED-DRAFT-GATE-W157-003",
            Severity::High,
            "lead_single.rs must reconstruct EvidenceRef on corroborated cache hits and follow bounded apex<->www redirects",
        );
    }
    if (ctx
        .norm
        .ends_with("crates/agent-roles/src/threat_hunter.rs")
        || ctx.norm.contains("w157/threat_hunter.rs"))
        && prod.contains("fn aggregate_rba_notables")
        && (!prod.contains("compute_modified_z_score") || !prod.contains("shannon_entropy"))
    {
        emit(
            ctx,
            findings,
            "SEC-THREAT-HUNTER-MAD-SHANNON-LEVENSHTEIN-RBA-W157-004",
            Severity::High,
            "threat_hunter.rs must expose Modified Z-Score (MAD), Shannon entropy, and RBA aggregation",
        );
    }
    if (ctx.norm.ends_with("crates/agent-roles/src/billing.rs")
        || ctx.norm.contains("w157/billing.rs"))
        && prod.contains("fn run_entity_billing_sweep")
        && !prod.contains("classify_fpa_variance")
    {
        emit(
            ctx,
            findings,
            "FINOPS-FPA-VARIANCE-AND-APPROVAL-AUDIT-THREE-LEDGER-SAFE-W157-005",
            Severity::High,
            "billing.rs must provide FP&A variance/runway helpers preserving strict 3-ledger separation",
        );
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, code: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
