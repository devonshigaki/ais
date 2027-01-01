use super::make_finding;
use super::RoundScanCtx;
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round139_agents_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/ais-cli/")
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

    if !ctx.pallets.contains(&PalletKind::Agents) && !ctx.pallets.contains(&PalletKind::Core) {
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    let rule = "AI-GEMINI4-INTERACTIONS-AND-WORKTREE-GUARD-001";

    if (ctx.norm.ends_with("agent-loop/src/external_models.rs")
        || ctx.norm.ends_with("agent-loop/src/gemini.rs"))
        || ctx.norm.contains("r139_ag/gemini.rs")
    {
        let valid_url = prod.contains("/v1beta/interactions");
        let valid_models = prod.contains("\"gemini-4-carbon\"")
            && (prod.contains("\"gemini-helium\"") || prod.contains("\"gemini-4-hydrogen\""));
        let has_zeroize = prod.contains("Zeroizing");
        let has_canary = prod.contains("verify_paid_tier_canary")
            && !prod.contains("Some(\"minimal\".to_string())");
        let has_sanitize = prod.contains("sanitize_for_external_llm");
        if !valid_url || !valid_models || !has_zeroize || !has_canary || !has_sanitize {
            findings.push(make_finding(
                rule,
                Severity::Critical,
                "agent-loop gemini.rs must target /v1beta/interactions with gemini-4-carbon/hydrogen, Zeroizing keys, sanitize_for_external_llm, and non-minimal Paid-Tier canary",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        return;
    }

    if ctx.norm.ends_with("agent-loop/src/sandbox.rs") || ctx.norm.contains("r139_ag/sandbox.rs") {
        let guards_paths = prod.contains(".github/")
            && prod.contains("autoresearch_holdout.rs")
            && prod.contains("is_protected_branch");
        let draft_only = prod.contains("\"draft\": true") && prod.contains("autocode/");
        let has_zeroize = prod.contains("Zeroizing");
        if !guards_paths || !draft_only || !has_zeroize {
            findings.push(make_finding(
                rule,
                Severity::Critical,
                "agent-loop sandbox.rs must enforce path denylist (.github/, autoresearch_holdout.rs), autocode/* branch isolation, Zeroizing PAT, and draft-only PR creation",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        return;
    }

    if ctx.norm.ends_with("agent-loop/src/autocode.rs") || ctx.norm.contains("r139_ag/autocode.rs")
    {
        let has_durability = prod.contains("StepJournal")
            && prod.contains("GovernorClient")
            && prod.contains("verify_paid_tier_canary")
            && prod.contains("strictly_non_regressing_over")
            && prod.contains("InteractionStep::Thought");
        if !has_durability {
            findings.push(make_finding(
                rule,
                Severity::Critical,
                "agent-loop autocode.rs must enforce StepJournal, GovernorClient, Paid-Tier canary, Thought signature preservation, and strict Pareto non-regression",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }
}
