use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w115_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
        let missing_macs = !prod.contains("c4:e7:ae:33:96:fd")
            || !prod.contains("ROUTER_PLUG_MAC")
            || !prod.contains("parse_meross_sign_locked_uuid");
        let missing_guard =
            extract_all_rust_fn_spans(prod, None, "is_safe_host_speaker_wake_target")
                .into_iter()
                .any(|s| !s.contains("ROUTER_PLUG_MAC") || !s.contains("ROUTER_PLUG_UUID"));
        if missing_macs || missing_guard {
            emit(
                ctx,
                findings,
                "STONITH-NO-ROUTER-SELF-CUT-AND-5001-DIAG-001",
                Severity::Critical,
                "stonith.rs must forbid targeting router plug 96:fd and parse Meross code 5001 sign-lock diagnostics",
            );
        }
    }
    if ctx.norm.ends_with("crates/shigaki-srv/src/ops/host_ops.rs")
        && prod.contains("fn sync_managed_host_configs(")
        && !prod.contains("sync_ufw_iot_mac_rules_diff_gated")
    {
        emit(
            ctx,
            findings,
            "IOT-4PACK-MAC-ISOLATION-AND-UFW-SYNC-001",
            Severity::Critical,
            "sync_managed_host_configs must diff-sync all 4 Meross 4-pack MAC DROP rules into UFW",
        );
    }
    if ctx
        .norm
        .ends_with("crates/shigaki-srv/src/verify/security.rs")
        && prod.contains("fn check_live_repo_parity(")
        && !prod.contains("asound.conf")
    {
        emit(
            ctx,
            findings,
            "VERIFY-ASOUND-AND-FSTAB-REPO-PARITY-001",
            Severity::High,
            "check_live_repo_parity must enforce SHA-256 parity for /etc/asound.conf alongside /etc/fstab",
        );
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, code: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
