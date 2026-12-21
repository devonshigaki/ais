use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w83_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    if ctx.pallets.contains(&PalletKind::SovereignSrv) {
        check_w83_srv_text(ctx, findings);
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if ctx.pallets.contains(&PalletKind::SovereignSrv) {
        check_w83_srv_rust(ctx, prod, findings);
    }
    if ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core) {
        check_w83_agents_and_cli(ctx, prod, findings);
    }
}

fn check_w83_srv_text(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("infra/tuning/models_primary.ini")
        || ctx.norm.ends_with("/w83/models_primary.ini"))
        && ctx.raw.contains("[qwen35-9b]")
    {
        let sec = ctx
            .raw
            .split_once("[qwen35-9b]")
            .map(|(_, r)| r.split("\n[").next().unwrap_or(r))
            .unwrap_or("");
        if !sec.contains("spec-type = ngram-simple") {
            emit_w83(
                ctx,
                findings,
                "SRV-SPEC-DENSE-NGRAM-AND-DFLASH2-001",
                Severity::High,
                "models_primary.ini [qwen35-9b] must configure zero-VRAM spec-type = ngram-simple for arithmetic-intensity lift",
            );
            return;
        }
    }
    if (ctx.norm.ends_with("infra/tuning/models.ini") || ctx.norm.ends_with("/w83/models.ini"))
        && ctx.raw.contains("[qwen4-35b-a3b-dflash2]")
    {
        let sec = ctx
            .raw
            .split_once("[qwen4-35b-a3b-dflash2]")
            .map(|(_, r)| r.split("\n[").next().unwrap_or(r))
            .unwrap_or("");
        if !sec.contains("spec-type = draft-dflash2")
            || !sec.contains("dflash-Qwen4-35B-A3B-Q4_K_M.gguf")
        {
            emit_w83(
                ctx,
                findings,
                "SRV-SPEC-DENSE-NGRAM-AND-DFLASH2-001",
                Severity::High,
                "models.ini [qwen4-35b-a3b-dflash2] must wire spec-type = draft-dflash2 with dflash-Qwen4-35B-A3B-Q4_K_M.gguf",
            );
        }
    }
}

fn check_w83_srv_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("crates/shigaki-srv/src/daemon.rs")
        || ctx.norm.ends_with("/w83/daemon.rs"))
        && prod.contains("fn check_and_recycle_idle_llama")
    {
        for span in extract_all_rust_fn_spans(prod, None, "check_and_recycle_idle_llama") {
            if !span.contains("unload_idle_burst_router_models") {
                emit_w83(
                    ctx,
                    findings,
                    "SRV-IDLE-BURST-8094-UNLOAD-001",
                    Severity::High,
                    "daemon.rs check_and_recycle_idle_llama must unload idle :8094 burst models when governor leases are 0",
                );
                return;
            }
        }
    }
}

fn check_w83_agents_and_cli(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("crates/agent-loop/src/bench.rs") || ctx.norm.ends_with("/w83/bench.rs"))
        && prod.contains("fn cmd_bench_counterfactual")
    {
        for span in extract_all_rust_fn_spans(prod, None, "cmd_bench_counterfactual") {
            if !span.contains("/models/unload") {
                emit_w83(
                    ctx,
                    findings,
                    "AGENT-BENCH-UNLOADS-BURST-8094-001",
                    Severity::High,
                    "bench.rs cmd_bench_counterfactual must POST /models/unload on exit to prevent :8094 VRAM leaks",
                );
                return;
            }
        }
        return;
    }
    if (ctx.norm.ends_with("crates/agent-roles/src/lead_single.rs")
        || ctx.norm.ends_with("/w83/lead_single.rs"))
        && prod.contains("fn query_free_public_api_signals")
    {
        for span in extract_all_rust_fn_spans(prod, None, "query_free_public_api_signals") {
            if span.contains("contact_name") || !span.contains("validate_b2b_org_only_query") {
                emit_w83(
                    ctx,
                    findings,
                    "LEAD-B2B-NO-PERSON-OSINT-AND-BUDGET-PIVOT-001",
                    Severity::Critical,
                    "lead_single.rs query_free_public_api_signals must never send natural-person contact_name to external OSINT and must enforce validate_b2b_org_only_query",
                );
                return;
            }
        }
        return;
    }
    if (ctx.norm.ends_with("crates/agent-core/src/cell_store.rs")
        || ctx.norm.ends_with("/w83/cell_store.rs"))
        && prod.contains("fn upsert_entity_ontology_page")
    {
        for span in extract_all_rust_fn_spans(prod, None, "upsert_entity_ontology_page") {
            if !span.contains("reject_pii_in_ontology_content") {
                emit_w83(
                    ctx,
                    findings,
                    "ONTOLOGY-GTM-NAMESPACE-AND-ZERO-PII-WRITE-001",
                    Severity::Critical,
                    "cell_store.rs upsert_entity_ontology_page must enforce reject_pii_in_ontology_content before persisting Ontology pages",
                );
                return;
            }
        }
        return;
    }
    if (ctx.norm.ends_with("crates/ais-cli/src/main.rs")
        || ctx.norm.ends_with("/w83/ais_cli_main.rs"))
        && prod.contains("fn top_complex_prod_functions")
        && !prod.contains("strip_cfg_test_blocks")
    {
        emit_w83(
            ctx,
            findings,
            "AIS-METRIC-CCN-EXCLUDES-CFG-TEST-001",
            Severity::High,
            "ais-cli top_complex_prod_functions must filter Rust files through strip_cfg_test_blocks before reporting top CCN/MI functions",
        );
    }
}

fn emit_w83(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
    code: &'static str,
    sev: Severity,
    msg: &str,
) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
