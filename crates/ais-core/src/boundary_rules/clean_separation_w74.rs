use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w74_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    check_w74_ais(ctx, prod, findings);
    if ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core) {
        check_w74_agents(ctx, prod, findings);
    }
}

fn emit_w74(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
    rule: &str,
    sev: Severity,
    msg: &str,
) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_w74_ais(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("crates/ais-core/src/risk.rs") || ctx.norm.ends_with("/w74/risk.rs"))
        && prod.contains("fn evaluate_risk_with_ontology")
        && (!prod.contains("normalized_base") || !prod.contains("dedup_and_rank_assessments"))
    {
        emit_w74(
            ctx,
            findings,
            "AIS-RICE-MONOTONE-SINGLE-CONVERGE-001",
            Severity::High,
            "risk.rs must incorporate normalized_base monotonically in rice_score and provide dedup_and_rank_assessments",
        );
    }
    if (ctx.norm.ends_with("crates/ais-core/src/ontology.rs")
        || ctx.norm.ends_with("/w74/ontology.rs"))
        && prod.contains("fn create_draft_page")
    {
        for s in extract_all_rust_fn_spans(prod, None, "create_draft_page") {
            if s.contains("PageState::Published") {
                emit_w74(
                    ctx,
                    findings,
                    "ONTOLOGY-ENCLAVE-AND-BUDGET-ISOLATION-001",
                    Severity::Critical,
                    "create_draft_page must always create PageState::Draft (never auto-publish)",
                );
                return;
            }
        }
        if !prod.contains("MAX_ONTOLOGY_SEARCH_RESULTS") || !prod.contains("PageState::Published") {
            emit_w74(
                ctx,
                findings,
                "ONTOLOGY-ENCLAVE-AND-BUDGET-ISOLATION-001",
                Severity::High,
                "ontology.rs must clamp search results via MAX_ONTOLOGY_SEARCH_RESULTS and enforce Published-only RICE indexing",
            );
        }
    }
}

fn check_w74_agents(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ((ctx
        .norm
        .ends_with("crates/agent-loop/src/external_models.rs")
        || ctx.norm.ends_with("crates/agent-loop/src/gemini.rs"))
        || ctx.norm.ends_with("/w74/gemini.rs"))
        && prod.contains("fn probe_ctx_limit")
    {
        let has_nonzero_filter = extract_all_rust_fn_spans(prod, None, "probe_ctx_limit")
            .iter()
            .any(|s| {
                s.contains("filter(|&n| n > 0)")
                    || s.contains("n > 0")
                    || s.contains("*n > 0")
                    || s.contains("== 0")
            });
        if !has_nonzero_filter || !prod.contains("resolve_heavy_moe_local_model") {
            emit_w74(
                ctx,
                findings,
                "LOCAL-LLM-ROUTER-CTX-AND-ENV-PARITY-001",
                Severity::High,
                "gemini.rs must ignore n_ctx==0 router /props and expose resolve_heavy_moe_local_model before frontier escalation",
            );
        }
        return;
    }
    if (ctx.norm.ends_with("crates/agent-loop/src/autocode.rs")
        || ctx.norm.ends_with("/w74/autocode.rs"))
        && prod.contains("fn resolve_task_from_ais_backlog")
        && (!prod.contains("\"--converge\"") || !prod.contains("frontier_constrained_tools"))
    {
        emit_w74(
            ctx,
            findings,
            "AIS-RICE-MONOTONE-SINGLE-CONVERGE-001",
            Severity::High,
            "autocode.rs must pass --converge to ais backlog and gate frontier escalations via frontier_constrained_tools",
        );
        return;
    }
    if (ctx.norm.ends_with("crates/socialmedia-agent/src/lib.rs")
        || ctx.norm.ends_with("/w74/socialmedia.rs"))
        && prod.contains("journal_mode=WAL")
        && !has_bounded_wal_journal_limit(prod)
    {
        emit_w74(
            ctx,
            findings,
            "ONTOLOGY-ENCLAVE-AND-BUDGET-ISOLATION-001",
            Severity::High,
            "socialmedia-agent WAL must cap journal_size_limit within 1 MiB..=16 MiB (e.g. 4194304 or repo consensus)",
        );
    }
}

fn has_bounded_wal_journal_limit(prod: &str) -> bool {
    let mut found_bounded = false;
    let mut pos = 0usize;
    while let Some(idx) = prod[pos..].find("journal_size_limit") {
        let start = pos + idx + "journal_size_limit".len();
        let rest = prod[start..].trim_start_matches([' ', '=', ':']);
        let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
        if let Ok(val) = digits.parse::<u64>() {
            if !(1_048_576..=16_777_216).contains(&val) {
                return false;
            }
            found_bounded = true;
        }
        pos = start;
    }
    found_bounded
}
