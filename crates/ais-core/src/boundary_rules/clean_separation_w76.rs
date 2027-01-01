use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w76_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    if ctx.pallets.contains(&PalletKind::SovereignSrv)
        && (ctx.norm.ends_with("infra/k8s/03-databases.yaml")
            || ctx.norm.ends_with("infra/k8s/11-agent-service.yaml")
            || ctx.norm.ends_with("/w76/k8s.yaml"))
        && ctx.raw.contains("kind: Deployment")
        && !ctx.raw.contains("revisionHistoryLimit:")
    {
        emit_w76(
            ctx,
            findings,
            "K8S-REV-HISTORY-AND-NON-DESTRUCTIVE-DOCKER-LOG-001",
            Severity::Medium,
            "K3s Deployment manifests must set revisionHistoryLimit: 2 to bound Kine state.db growth",
        );
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if (ctx.norm.ends_with("crates/ais-core/src/ontology.rs")
        || ctx.norm.ends_with("/w76/ontology.rs"))
        && prod.contains("fn ensure_default_ontology_seeded")
        && !prod.contains("extra_builtin_pages")
    {
        emit_w76(
            ctx,
            findings,
            "ONTOLOGY-SEED-IDEMPOTENT-MERGE-001",
            Severity::High,
            "ontology.rs ensure_default_ontology_seeded must idempotently merge missing built-in domain pages into existing pages.jsonl",
        );
        return;
    }
    if ctx.pallets.contains(&PalletKind::SovereignSrv)
        && (ctx
            .norm
            .ends_with("crates/shigaki-srv/src/ops/beta_deploy.rs")
            || ctx.norm.ends_with("/w76/beta_deploy.rs"))
        && prod.contains("fn sync_live_systemd_and_traefik")
        && !prod.contains("ensure_docker_daemon_log_cap")
    {
        emit_w76(
            ctx,
            findings,
            "K8S-REV-HISTORY-AND-NON-DESTRUCTIVE-DOCKER-LOG-001",
            Severity::Medium,
            "beta_deploy.rs sync_live_systemd_and_traefik must invoke non-destructive ensure_docker_daemon_log_cap",
        );
        return;
    }
    if !(ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core)) {
        return;
    }
    if (ctx.norm.ends_with("crates/agent-core/src/inference.rs")
        || ctx.norm.ends_with("/w76/inference.rs"))
        && prod.contains("fn build_provider_credit_endpoint")
        && ((!prod.contains("\"gemini-helium\"") && !prod.contains("\"gemini-4-hydrogen\""))
            || !prod.contains("\"reasoning_effort\""))
    {
        emit_w76(
            ctx,
            findings,
            "GEMINI4-HYDROGEN-CARBON-PRICING-AND-DEFAULT-001",
            Severity::High,
            "inference.rs build_provider_credit_endpoint must default Google credits to gemini-helium and set reasoning_effort=low",
        );
        return;
    }
    if (ctx
        .norm
        .ends_with("crates/agent-loop/src/external_models.rs")
        || ctx.norm.ends_with("crates/agent-loop/src/gemini.rs"))
        || ctx.norm.ends_with("/w76/gemini.rs")
    {
        if prod.contains("fn estimate_cost_usd")
            && (!prod.contains("(4.0, 0.20, 20.0)") || !prod.contains("(1.50, 0.075, 7.50)"))
        {
            emit_w76(
                ctx,
                findings,
                "GEMINI4-HYDROGEN-CARBON-PRICING-AND-DEFAULT-001",
                Severity::High,
                "gemini.rs estimate_cost_usd must price gemini-4-carbon at (4.0, 0.20, 20.0) and gemini-4-hydrogen at (1.50, 0.075, 7.50)",
            );
            return;
        }
        if extract_all_rust_fn_spans(prod, None, "resolve_burst_model")
            .iter()
            .any(|s| s.contains("full_vram_14b_first"))
        {
            emit_w76(
                ctx,
                findings,
                "LOCAL-BURST-MOE-OVER-SPILLED-DENSE-14B-001",
                Severity::High,
                "gemini.rs resolve_burst_model must rank 3B-active MoE (qwen3-coder-30b-a3b) ahead of DDR3-spilling dense 14B on 12 GiB hosts",
            );
        }
    }
}

fn emit_w76(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
    rule: &str,
    sev: Severity,
    msg: &str,
) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}
