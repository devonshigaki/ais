use super::{extract_all_rust_fn_spans, make_finding, parse_yaml_docs, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w92_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    if ctx.pallets.contains(&PalletKind::SovereignSrv) {
        check_w92_srv_text(ctx, findings);
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if ctx.pallets.contains(&PalletKind::SovereignSrv) {
        check_w92_srv_rust(ctx, prod, findings);
    }
    if ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core) {
        check_w92_agents_rust(ctx, prod, findings);
    }
}

fn check_w92_srv_text(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("sovereign-autocode.service")
        && !ctx.raw.contains("RequiresMountsFor=/srv/samsung_raid0")
    {
        emit_w92(
            ctx,
            findings,
            "SRV-AUTOCODE-UNIT-REQUIRES-MOUNTS-001",
            Severity::High,
            "sovereign-autocode.service must require RequiresMountsFor=/srv/samsung_raid0",
        );
    }
    if ctx.norm.ends_with("03-pgbouncer.yaml") || ctx.norm.ends_with("/w92/03-pgbouncer.yaml") {
        for doc in parse_yaml_docs(ctx.raw) {
            for c in doc["spec"]["template"]["spec"]["containers"]
                .as_sequence()
                .into_iter()
                .flatten()
            {
                for e in c["env"].as_sequence().into_iter().flatten() {
                    if e["name"].as_str() == Some("PGBOUNCER_DEFAULT_POOL_SIZE") {
                        let pool = e["value"]
                            .as_str()
                            .and_then(|s| s.trim().parse::<u32>().ok())
                            .unwrap_or(0);
                        if !(16..=32).contains(&pool) {
                            emit_w92(
                                ctx,
                                findings,
                                "SRV-NVME-PGBOUNCER-LITTLES-LAW-001",
                                Severity::High,
                                "03-pgbouncer.yaml PGBOUNCER_DEFAULT_POOL_SIZE must be 16..=32 for 4 cores + 8 NVMe queues",
                            );
                            return;
                        }
                    }
                }
            }
        }
    }
    if (ctx.norm.ends_with("03-databases.yaml") || ctx.norm.ends_with("/w92/03-databases.yaml"))
        && (ctx.raw.contains("max_connections = 60")
            || ctx.raw.contains("effective_io_concurrency = 32"))
    {
        emit_w92(
            ctx,
            findings,
            "SRV-NVME-PGBOUNCER-LITTLES-LAW-001",
            Severity::High,
            "03-databases.yaml must align max_connections >= 80 and effective_io_concurrency >= 200 to NVMe",
        );
    }
}

fn check_w92_srv_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("crates/shigaki-srv/src/cgroups.rs")
        || ctx.norm.ends_with("/w92/cgroups.rs"))
        && prod.contains("fn run_burst_cache_reclaim_loop")
    {
        for span in extract_all_rust_fn_spans(prod, None, "run_burst_cache_reclaim_loop") {
            if !span.contains("reclaim_aiops_p0_file_cache_in") {
                emit_w92(
                    ctx,
                    findings,
                    "SRV-AIOPS-P0-FILE-CACHE-RECLAIM-001",
                    Severity::High,
                    "cgroups.rs::run_burst_cache_reclaim_loop must invoke reclaim_aiops_p0_file_cache_in",
                );
                return;
            }
        }
    }
}

fn check_w92_agents_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("crates/agent-loop/src/main.rs") || ctx.norm.ends_with("/w92/main.rs"))
        && prod.contains("fn collect_mac_idle_snapshot")
    {
        for span in extract_all_rust_fn_spans(prod, None, "collect_mac_idle_snapshot") {
            if !span.contains("screen_locked") || !span.contains("is_active_process_over_cpu_floor")
            {
                emit_w92(
                    ctx,
                    findings,
                    "AGENT-MAC-SCREEN-LOCK-AND-CPU-FLOOR-001",
                    Severity::High,
                    "main.rs::collect_mac_idle_snapshot must emit screen_locked and filter processes by CPU floor",
                );
                return;
            }
        }
    }
    if (ctx.norm.ends_with("crates/agent-loop/src/sensors.rs")
        || ctx.norm.ends_with("/w92/sensors.rs"))
        && prod.contains("fn classify_macbook_gate_for_surface")
    {
        for span in extract_all_rust_fn_spans(prod, None, "classify_macbook_gate_for_surface") {
            if !span.contains("screen_locked") || !span.contains("dirty_repo_names") {
                emit_w92(
                    ctx,
                    findings,
                    "AGENT-MAC-SCREEN-LOCK-AND-CPU-FLOOR-001",
                    Severity::High,
                    "sensors.rs::classify_macbook_gate_for_surface must honor screen_locked and dirty_repo_names",
                );
                return;
            }
        }
    }
    if ((ctx
        .norm
        .ends_with("crates/agent-loop/src/external_models.rs")
        || ctx.norm.ends_with("crates/agent-loop/src/gemini.rs"))
        || ctx.norm.ends_with("/w92/gemini.rs"))
        && prod.contains("fn estimate_cost_usd")
    {
        for span in extract_all_rust_fn_spans(prod, None, "estimate_cost_usd") {
            if !span.contains("helium") || !span.contains("neon") {
                emit_w92(
                    ctx,
                    findings,
                    "AGENT-GEMINI-HELIUM-AND-BRANDED-MSA-SLA-001",
                    Severity::High,
                    "gemini.rs::estimate_cost_usd must price gemini-helium and gemini-4-neon",
                );
                return;
            }
        }
    }
    if (ctx.norm.ends_with("crates/agent-mcp/src/satellites.rs")
        || ctx.norm.ends_with("/w92/satellites.rs"))
        && prod.contains("fn standard_agreement_clauses")
    {
        let low = prod.to_ascii_lowercase();
        if low.contains("bolt") || low.contains("nexus") {
            emit_w92(
                ctx,
                findings,
                "AGENT-GEMINI-HELIUM-AND-BRANDED-MSA-SLA-001",
                Severity::High,
                "satellites.rs template generator must remain counterparty-agnostic",
            );
            return;
        }
        for span in extract_all_rust_fn_spans(prod, None, "msa_agreement_clauses") {
            if !span.contains("99.99%") || !span.contains("4,000 TPS") {
                emit_w92(
                    ctx,
                    findings,
                    "AGENT-GEMINI-HELIUM-AND-BRANDED-MSA-SLA-001",
                    Severity::High,
                    "satellites.rs::msa_agreement_clauses must link empirical 99.99% / 4,000 TPS SLAs",
                );
                return;
            }
        }
    }
}

fn emit_w92(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
    code: &'static str,
    sev: Severity,
    msg: &str,
) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
