use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w117_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    if !(ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core))
    {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if ctx.norm.ends_with("crates/shigaki-srv/src/stonith.rs") {
        let missing_aes = !prod.contains("derive_meross_aes_key")
            || !prod.contains("meross_aes_encrypt_b64")
            || !prod.contains("is_safe_host_toggle_target")
            || !prod.contains("set_allowlisted_plug_relay");
        let missing_guard = extract_all_rust_fn_spans(prod, None, "set_allowlisted_plug_relay")
            .into_iter()
            .any(|s| !s.contains("is_safe_host_toggle_target"));
        if missing_aes || missing_guard {
            emit(
                ctx,
                findings,
                "STONITH-AES256-LOCAL-CONTROL-ALLOWLIST-ONLY-001",
                Severity::Critical,
                "stonith.rs must gate AES-256-CBC local ToggleX behind is_safe_host_toggle_target (lamp/speaker only)",
            );
        }
    }
    if ctx.norm.ends_with("crates/shigaki-srv/src/audio.rs")
        && (!prod.contains("apply_software_gain_pcm16_wav")
            || !prod.contains("synthesize_soft_bell_chime_wav")
            || !prod.contains("run_sound_check_cli"))
    {
        emit(
            ctx,
            findings,
            "AUDIO-UNITY-WAKE-WITH-SOFTWARE-GAIN-STAGE-001",
            Severity::Medium,
            "audio.rs must keep hardware unity wake decoupled from software PCM gain staging",
        );
    }
    if ctx
        .norm
        .ends_with("crates/shigaki-srv/src/verify/telemetry.rs")
        && prod.contains("fn should_flag_systemone_cancels(")
        && !prod.contains("SYSTEMONE_BOOT_WARMUP_SECS")
    {
        emit(
            ctx,
            findings,
            "TELEMETRY-BOOT-WARMUP-SYSTEMONE-CANCEL-001",
            Severity::Medium,
            "verify/telemetry.rs must gate systemone cancel threshold with SYSTEMONE_BOOT_WARMUP_SECS",
        );
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, code: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
