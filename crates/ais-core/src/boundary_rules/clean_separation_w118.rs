use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w118_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    if !(ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core))
    {
        return;
    }
    check_w118_systemd(ctx, findings);
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    check_w118_rust(ctx, prod, findings);
}

fn check_w118_systemd(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let is_live_sys1 = ctx
        .norm
        .ends_with("infra/systemd/sovereign-systemone.service")
        && !ctx.norm.contains("/w44/")
        && !ctx.norm.contains("/w52/")
        && !ctx.norm.contains("/w67/")
        && !ctx.norm.contains("/w81/")
        && !ctx.norm.contains("/w84/");
    if is_live_sys1
        && ctx.raw.contains("llama-server-cuda")
        && (!ctx.raw.contains("--device CUDA0")
            || !ctx.raw.contains("-ngl 99")
            || !ctx.raw.contains("-fa on")
            || !ctx.raw.contains("CUDA_MODULE_LOADING=LAZY")
            || !ctx.raw.contains("--cache-ram 512"))
    {
        emit(
            ctx,
            findings,
            "SRV-SYSTEMONE-RTX3060-CUDA-AND-GOVERNOR-MUTEX-001",
            Severity::Critical,
            "sovereign-systemone.service must run on RTX 3060 CUDA0 (-ngl 99 -fa on --cache-ram 512, CUDA_MODULE_LOADING=LAZY)",
        );
    }
}

fn check_w118_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("crates/shigaki-srv/src/gpu_governor.rs")
        && prod.contains("async fn handle_gpu_rent(")
        && (!prod.contains("evict_primary_for_heavy_if_needed")
            || !prod.contains("restore_primary_after_heavy_if_idle")
            || !prod.contains("has_any_heavy_holder"))
    {
        emit(
            ctx,
            findings,
            "SRV-SYSTEMONE-RTX3060-CUDA-AND-GOVERNOR-MUTEX-001",
            Severity::Critical,
            "gpu_governor.rs must enforce :8090 <-> :8094 mutual exclusion across HeavyExclusive rent/lease/epoch and TTL expiry",
        );
    }
    if ctx.norm.ends_with("crates/shigaki-srv/src/flipper.rs")
        && prod.contains("pub fn run_speaker_ir_cli(")
        && (!prod.contains("parse_kanto_ir_sequence")
            || !prod.contains("execute_ir_sequence_and_rearm")
            || !prod.contains("subghz rx 433920000 0"))
    {
        emit(
            ctx,
            findings,
            "FLIPPER-SINGLE-OWNER-IR-ALLOWLIST-AND-SUBGHZ-REARM-001",
            Severity::Critical,
            "flipper.rs must allowlist Kanto IR commands and re-arm CC1101 433.92 MHz RX after every IR dispatch",
        );
    }
    if ctx.norm.ends_with("crates/shigaki-srv/src/stonith.rs")
        && prod.contains("pub fn run_plug_cli(")
    {
        let missing_guard = extract_all_rust_fn_spans(prod, None, "run_plug_cli")
            .into_iter()
            .any(|s| {
                !s.contains("is_speaker_power_cut_allowed") || !s.contains("--force-power-cut")
            });
        if missing_guard {
            emit(
                ctx,
                findings,
                "STONITH-SPEAKER-NORMAL-ON-NO-BLIND-POWER-TOGGLE-001",
                Severity::High,
                "stonith.rs::run_plug_cli must refuse speaker off without --force-power-cut to preserve YU4 warm AUX Auto-Power-Up",
            );
        }
    }
    if ctx
        .norm
        .ends_with("crates/shigaki-srv/src/ops/pg_integrity.rs")
        && prod.contains("pub fn build_twenty_cursor_index_sql(")
        && (!prod.contains("CONCURRENTLY IF NOT EXISTS")
            || !prod.contains("ASC NULLS FIRST")
            || !prod.contains("\\\"deletedAt\\\" IS NULL"))
    {
        emit(
            ctx,
            findings,
            "POSTGRES-TWENTY-5ENTITY-NULLS-FIRST-INDEX-001",
            Severity::High,
            "pg_integrity.rs must build Twenty CRM partial indexes CONCURRENTLY with ASC NULLS FIRST and deletedAt IS NULL",
        );
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, code: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
