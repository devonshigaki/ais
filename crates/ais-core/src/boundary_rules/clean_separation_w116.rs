use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w116_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
        let missing_semver = !prod.contains("parse_fw_semver_tuple")
            || !prod.contains("supports_unauthenticated_debug_ns")
            || !prod.contains("shigaki_stonith_plug_fw_hardened");
        let dup_cli_probe = extract_all_rust_fn_spans(prod, None, "run_stonith_status_cli")
            .into_iter()
            .any(|s| s.contains("export_stonith_prom(") || !s.contains("write_stonith_prom("));
        let empty_metric = extract_all_rust_fn_spans(prod, None, "push_plug_metric_i64")
            .into_iter()
            .any(|s| !s.contains("is_some()"));
        if missing_semver || dup_cli_probe || empty_metric {
            emit(
                ctx,
                findings,
                "STONITH-FW7346-SEMVER-SINGLE-PASS-AND-OPENMETRICS-001",
                Severity::High,
                "stonith.rs must use numeric semver >= (7,3,46) debug gate, single-pass write_stonith_prom, and omit empty OpenMetrics families",
            );
        }
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, code: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
