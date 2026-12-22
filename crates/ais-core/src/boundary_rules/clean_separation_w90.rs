use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w90_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    if ctx.pallets.contains(&PalletKind::SovereignSrv) {
        check_w90_srv_text(ctx, findings);
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if ctx.pallets.contains(&PalletKind::SovereignSrv) {
        check_w90_srv_rust(ctx, prod, findings);
    }
    if ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core) {
        check_w90_agents_rust(ctx, prod, findings);
    }
}

fn check_w90_srv_text(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let is_p0_unit = ctx.norm.ends_with("sovereign-llama.service")
        || ctx.norm.ends_with("sovereign-whisper.service")
        || ctx.norm.ends_with("sovereign-embed.service");
    if is_p0_unit && ctx.raw.contains("IOSchedulingClass=idle") {
        emit_w90(
            ctx,
            findings,
            "SRV-P0-INFERENCE-NO-IDLE-IOPRIO-001",
            Severity::High,
            "P0 interactive AI units (sovereign-llama, sovereign-whisper, sovereign-embed) must NOT run with IOSchedulingClass=idle; use IOSchedulingClass=best-effort",
        );
    }
}

fn check_w90_srv_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("crates/shigaki-srv/src/daemon.rs")
        || ctx.norm.ends_with("/w90/daemon.rs"))
        && prod.contains("fn apply_pwm")
    {
        for span in extract_all_rust_fn_spans(prod, None, "apply_pwm") {
            if !span.contains("MIN_CHASSIS_FAN_PWM") || !prod.contains("restore_smart_fan_failsafe")
            {
                emit_w90(
                    ctx,
                    findings,
                    "SRV-FAN-PWM-HARDWARE-FAILSAFE-RESTORE-001",
                    Severity::High,
                    "daemon.rs::apply_pwm must enforce MIN_CHASSIS_FAN_PWM floor and pair with restore_smart_fan_failsafe Drop guard",
                );
                return;
            }
        }
    }
    if ctx.norm.ends_with("crates/shigaki-srv/src/audio.rs") || ctx.norm.ends_with("/w90/audio.rs")
    {
        if prod.contains("fn synthesize_kokoro_tts_wav") {
            for span in extract_all_rust_fn_spans(prod, None, "synthesize_kokoro_tts_wav") {
                if span.contains(".to_ascii_lowercase()")
                    || !span.contains("normalize_tts_speech_text")
                    || !span.contains("KOKORO_SILENCE_SCALE")
                {
                    emit_w90(
                        ctx,
                        findings,
                        "SRV-AUDIO-KOKORO-PROSODY-AND-VOICE-REF-PIN-001",
                        Severity::High,
                        "audio.rs::synthesize_kokoro_tts_wav must use normalize_tts_speech_text + KOKORO_SILENCE_SCALE (never .to_ascii_lowercase())",
                    );
                    return;
                }
            }
        }
        if prod.contains("fn synthesize_cloned_voice_wav") {
            for span in extract_all_rust_fn_spans(prod, None, "synthesize_cloned_voice_wav") {
                if !span.contains("verify_pinned_voice_reference_wav") {
                    emit_w90(
                        ctx,
                        findings,
                        "SRV-AUDIO-KOKORO-PROSODY-AND-VOICE-REF-PIN-001",
                        Severity::High,
                        "audio.rs::synthesize_cloned_voice_wav must attest voice reference path & SHA-256 via verify_pinned_voice_reference_wav",
                    );
                    return;
                }
            }
        }
    }
}

fn check_w90_agents_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("crates/agent-core/src/inference.rs")
        || ctx.norm.ends_with("/w90/inference.rs"))
        && prod.contains("fn submit_video_gen_job")
    {
        for span in extract_all_rust_fn_spans(prod, None, "submit_video_gen_job") {
            if !span.contains("is_chassis_loopback_url")
                || !span.contains("yield_primary_for_heavy_burst_at")
                || !span.contains("host_avail_ram_gib")
            {
                emit_w90(
                    ctx,
                    findings,
                    "AGENT-VIDEO-LEASE-RAM-GUARD-AND-NVENC-001",
                    Severity::High,
                    "inference.rs::submit_video_gen_job must enforce chassis-loopback isolation, :8090 yield, and low-RAM :8094 burst unload parity",
                );
                return;
            }
        }
    }
    if (ctx.norm.ends_with("crates/agent-media/src/lib.rs")
        || ctx.norm.ends_with("/w90/agent_media.rs"))
        && prod.contains("fn build_explainer_nvenc_args")
    {
        for span in extract_all_rust_fn_spans(prod, None, "build_explainer_nvenc_args") {
            if !span.contains("h264_nvenc") || !span.contains("loudnorm=I=-16") {
                emit_w90(
                    ctx,
                    findings,
                    "AGENT-MEDIA-NVENC-LOUDNORM-EXPLAINER-001",
                    Severity::High,
                    "agent-media::build_explainer_nvenc_args must hardware-encode via h264_nvenc and normalize narration via EBU R128 loudnorm=I=-16",
                );
                return;
            }
        }
    }
}

fn emit_w90(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
    code: &'static str,
    sev: Severity,
    msg: &str,
) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
