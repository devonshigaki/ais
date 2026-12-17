use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w55_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    if !ctx.pallets.contains(&PalletKind::SovereignSrv) {
        return;
    }
    if ctx.norm.ends_with("infra/hardware/stock_specs.json")
        || ctx.norm.ends_with("/w55/stock_specs.json")
    {
        let missing = !ctx.raw.contains("NVIDIA GeForce RTX 3060")
            || !ctx.raw.contains("S12SNEAD311970W")
            || !ctx.raw.contains("CP1500PFCLCDa")
            || ctx.raw.contains("GTX 670")
            || ctx.raw.contains("APC Back-UPS");
        if missing {
            emit_w55(
                ctx,
                findings,
                "SRV-STOCK-SPECS-HARDWARE-SSOT-001",
                Severity::High,
                "infra/hardware/stock_specs.json must reflect single RTX 3060 12GB, Samsung 840 PRO S12SNEAD311970W, and CyberPower CP1500PFCLCDa 1000W UPS",
            );
        }
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    check_w55_ai_and_governor(ctx, prod, findings);
    check_w55_sla_stress_and_sqlite(ctx, prod, findings);
}

fn emit_w55(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
    rule: &str,
    sev: Severity,
    msg: &str,
) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_w55_ai_and_governor(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("crates/shigaki-srv/src/ops/host_ops.rs")
        || ctx.norm.ends_with("/w55/host_ops.rs")
    {
        let bad_ini = prod.contains("ctv = iq4_nl");
        let bad_cutover = extract_all_rust_fn_spans(prod, None, "run_rtx3060_cutover")
            .into_iter()
            .any(|s| s.contains("-ctv iq4_nl"));
        if bad_ini || bad_cutover {
            emit_w55(
                ctx,
                findings,
                "SRV-CUDA-FA-SYMMETRIC-KV-AND-CACHE-RAM-001",
                Severity::Critical,
                "RTX 3060 CUDA configs must use symmetric q8_0 KV cache instead of iq4_nl",
            );
        }
        return;
    }

    if ctx.norm.ends_with("crates/shigaki-srv/src/gpu_governor.rs")
        || ctx.norm.ends_with("/w55/gpu_governor.rs")
    {
        let bad_pool = extract_all_rust_fn_spans(prod, None, "try_rent_slot")
            .into_iter()
            .any(|s| !s.contains("single_gpu_pool_saturated") && s.contains("gpu_count == 1"));
        let bad_conflict = extract_all_rust_fn_spans(prod, None, "has_cross_lane_conflict")
            .into_iter()
            .any(|s| s.contains("self.active_heavy.is_none()"));
        if bad_pool || bad_conflict {
            emit_w55(
                ctx,
                findings,
                "SRV-GPU-GOVERNOR-SINGLE-CARD-POOL-001",
                Severity::High,
                "gpu_governor.rs must enforce unified single-GPU fast slot cap <= 4 and check HeavyExclusive tickets for P0",
            );
        }
    }
}

fn check_w55_sla_stress_and_sqlite(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if ctx
        .norm
        .ends_with("crates/shigaki-srv/src/hw_reliability.rs")
        || ctx.norm.ends_with("/w55/hw_reliability.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "query_live_smart_inputs") {
            if s.contains("3060") && !s.contains("compute_ampere_gpu_risk") {
                emit_w55(
                    ctx,
                    findings,
                    "SRV-SLA-AMPERE-AND-PEUKERT-216WH-001",
                    Severity::High,
                    "hw_reliability.rs must evaluate RTX 3060 via compute_ampere_gpu_risk",
                );
                break;
            }
        }
        return;
    }

    if ctx.norm.ends_with("crates/shigaki-srv/src/timers/ups.rs")
        || ctx.norm.ends_with("/w55/ups.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "estimate_peukert_runtime_secs_with_nominal")
        {
            if !s.contains("216.0") {
                emit_w55(
                    ctx,
                    findings,
                    "SRV-SLA-AMPERE-AND-PEUKERT-216WH-001",
                    Severity::High,
                    "timers/ups.rs must calibrate >=900W CyberPower Peukert energy at 216.0 Wh",
                );
                break;
            }
        }
        return;
    }

    if ctx
        .norm
        .ends_with("crates/shigaki-srv/src/ops/verify_cli.rs")
        || ctx.norm.ends_with("/w55/verify_cli.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "run_stress_test") {
            if s.contains("passed >= total - 1")
                || s.contains("GTX 670")
                || !s.contains("passed == total")
            {
                emit_w55(
                    ctx,
                    findings,
                    "SRV-STRESS-STRICT-CONCURRENT-GATE-001",
                    Severity::High,
                    "ops/verify_cli.rs::run_stress_test must require passed == total without stale GTX 670 labels",
                );
                break;
            }
        }
        return;
    }

    if ctx.norm.ends_with("crates/shigaki-srv/src/ai_gsd.rs")
        || ctx.norm.ends_with("/w55/ai_gsd.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "sqlite_exec") {
            if s.contains("let _sqlite_lock") && !s.contains("let Some(_sqlite_lock)") {
                emit_w55(
                    ctx,
                    findings,
                    "SRV-SQLITE-FLOCK-FAILCLOSED-001",
                    Severity::Critical,
                    "ai_gsd.rs::sqlite_exec must fail closed when shigaki-ai-gsd-sqlite.lock times out",
                );
                break;
            }
        }
    }
}
