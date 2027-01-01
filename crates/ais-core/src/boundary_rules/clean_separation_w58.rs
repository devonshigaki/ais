use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w58_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    if !ctx.pallets.contains(&PalletKind::SovereignSrv) {
        return;
    }
    if ctx.norm.ends_with("infra/systemd/aiops.slice")
        || ctx.norm.ends_with("/w58/aiops.slice")
        || ctx.norm.ends_with("infra/tuning/models.ini")
        || ctx.norm.ends_with("/w58/models.ini")
        || (ctx.norm.contains("infra/systemd/sovereign-") && ctx.norm.ends_with(".service"))
    {
        check_w58_configs(ctx, findings);
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    check_w58_srv_rust(ctx, prod, findings);
}

fn emit_w58(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
    rule: &str,
    sev: Severity,
    msg: &str,
) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_w58_configs(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("aiops.slice") {
        if ctx.raw.contains("AllowedCPUs=3,7") {
            emit_w58(
                ctx,
                findings,
                "SRV-RTX3060-170W-STOCK-TDP-AND-NO-DRAFT-MAX-001",
                Severity::High,
                "aiops.slice must allocate 2 physical AVX cores (AllowedCPUs=2,3,6,7), not single-core HT siblings 3,7",
            );
        }
        return;
    }
    if ctx.norm.ends_with("models.ini") {
        if ctx.raw.contains("draft-max =") || !ctx.raw.contains("spec-draft-n-max =") {
            emit_w58(
                ctx,
                findings,
                "SRV-RTX3060-170W-STOCK-TDP-AND-NO-DRAFT-MAX-001",
                Severity::Critical,
                "models.ini must replace removed draft-max with spec-draft-n-max",
            );
        }
        return;
    }
    if (ctx.norm.ends_with("sovereign-llama.service")
        || ctx.norm.ends_with("sovereign-llama-burst.service")
        || ctx.norm.ends_with("sovereign-whisper.service")
        || ctx.norm.ends_with("sovereign-embed.service"))
        && !ctx.raw.contains("CUDA_MODULE_LOADING=LAZY")
    {
        emit_w58(
            ctx,
            findings,
            "SRV-RTX3060-170W-STOCK-TDP-AND-NO-DRAFT-MAX-001",
            Severity::Medium,
            "CUDA systemd units must explicitly pin CUDA_MODULE_LOADING=LAZY",
        );
    }
}

fn check_w58_srv_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("crates/shigaki-srv/src/ops/host_ops.rs")
        || ctx.norm.ends_with("/w58/host_ops.rs")
    {
        if prod.contains("draft-max =") {
            emit_w58(
                ctx,
                findings,
                "SRV-RTX3060-170W-STOCK-TDP-AND-NO-DRAFT-MAX-001",
                Severity::Critical,
                "host_ops.rs MODELS_RTX3060_INI must use spec-draft-n-max instead of removed draft-max",
            );
        }
        for s in extract_all_rust_fn_spans(prod, None, "run_power_tune") {
            if !s.contains("\"170\"")
                && !s.contains("\"212\"")
                && !s.contains("select_rtx3060_power_limit_watts")
            {
                emit_w58(
                    ctx,
                    findings,
                    "SRV-RTX3060-170W-STOCK-TDP-AND-NO-DRAFT-MAX-001",
                    Severity::High,
                    "host_ops.rs::run_power_tune must unlock stock 170W RTX 3060 TDP on >=900W UPS",
                );
                break;
            }
        }
        for s in extract_all_rust_fn_spans(prod, None, "run_model_vault_sync") {
            if !s.contains("/mnt/dr_ssd/ai-models-vault") {
                emit_w58(
                    ctx,
                    findings,
                    "SRV-MODEL-VAULT-DUAL-SSD-AND-ARCHIVE-PARITY-001",
                    Severity::High,
                    "run_model_vault_sync must mirror verified models to /mnt/dr_ssd/ai-models-vault alongside /archive",
                );
                break;
            }
        }
        return;
    }
    if ctx.norm.ends_with("crates/shigaki-srv/src/daemon.rs")
        || ctx.norm.ends_with("/w58/daemon.rs")
    {
        if prod.contains("across both Keplers") {
            emit_w58(
                ctx,
                findings,
                "SRV-RTX3060-170W-STOCK-TDP-AND-NO-DRAFT-MAX-001",
                Severity::Low,
                "daemon.rs Prometheus telemetry must reference RTX 3060 rather than retired Keplers",
            );
        }
        return;
    }
    if ctx.norm.ends_with("crates/shigaki-srv/src/audio.rs") || ctx.norm.ends_with("/w58/audio.rs")
    {
        let missing = !prod.contains("shigaki-audio.lock")
            || !prod.contains("should_prepend_wake_pilot")
            || !prod.contains("is_quiet_hours_for_hour")
            || !prod.contains("upmix_pcm16_wav_to_8ch");
        if missing {
            emit_w58(
                ctx,
                findings,
                "SRV-AUDIO-WAKE-PILOT-QUIET-HOURS-AND-NOPOP-001",
                Severity::High,
                "audio.rs must enforce shigaki-audio.lock, standby wake pilot, quiet-hours gating & 8ch line-out upmix",
            );
        }
        return;
    }
    if ctx
        .norm
        .ends_with("crates/shigaki-srv/src/ops/beta_deploy.rs")
        || ctx.norm.ends_with("/w58/beta_deploy.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "sync_live_systemd_and_traefik") {
            if !s.contains("shigaki-audio.conf") {
                emit_w58(
                    ctx,
                    findings,
                    "SRV-AUDIO-WAKE-PILOT-QUIET-HOURS-AND-NOPOP-001",
                    Severity::High,
                    "beta_deploy.rs::sync_live_systemd_and_traefik must sync shigaki-audio.conf (power_save=0)",
                );
                break;
            }
        }
    }
}
