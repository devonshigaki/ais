use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w112_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    if !(ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core))
    {
        return;
    }
    if ctx.norm.ends_with("infra/host-configs/asound.conf")
        && (!ctx.raw.contains("hw:PCH,0") || !ctx.raw.contains("card PCH"))
    {
        emit(
            ctx,
            findings,
            "AUDIO-DEFAULT-PCH-ASOUND-AND-YU4-UNITY-WAKE-001",
            Severity::High,
            "asound.conf must pin Realtek ALC892 PCH as default ALSA speaker instead of Loopback",
        );
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if ctx.norm.ends_with("crates/shigaki-srv/src/stonith.rs") {
        let missing_ids = !prod.contains("c4:e7:ae:33:a0:b3")
            || !prod.contains("26052905603399510704c4e7ae33a0b3")
            || !prod.contains("c4:e7:ae:33:a0:ae")
            || !prod.contains("26052971952128510704c4e7ae33a0ae")
            || !prod.contains("is_safe_host_speaker_wake_target")
            || !prod.contains("STONITH_MIN_OFF_DWELL_SECS: u64 = 25")
            || !prod.contains("pch_afterg3_power_on");
        if missing_ids || prod.contains("\"onoff\":0") || prod.contains("\"onoff\": 0") {
            emit(
                ctx,
                findings,
                "STONITH-DISJOINT-MAC-UUID-NO-SELF-OFF-001",
                Severity::Critical,
                "stonith.rs must pin disjoint server/speaker (MAC, UUID) pairs, >=25s dwell, AFTERG3 check, and forbid host self-off",
            );
        }
    }
    if ctx.norm.ends_with("crates/shigaki-srv/src/audio.rs") {
        for span in extract_all_rust_fn_spans(prod, None, "speak_blocking") {
            if span.contains("/dev/snd/pcmC2D0p")
                || !span.contains("PCH_ASOUND_CARD_PATH")
                || !span.contains("YU4_WAKE_SETTLE_MS")
            {
                emit(
                    ctx,
                    findings,
                    "AUDIO-DEFAULT-PCH-ASOUND-AND-YU4-UNITY-WAKE-001",
                    Severity::High,
                    "audio.rs::speak_blocking must check /proc/asound/PCH (no hardcoded pcmC2D0p) and use YU4_WAKE_SETTLE_MS",
                );
                break;
            }
        }
    }
}

fn emit(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
    code: &str,
    sev: Severity,
    msg: &str,
) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
