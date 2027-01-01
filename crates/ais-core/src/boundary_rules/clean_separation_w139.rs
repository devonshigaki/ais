use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w139_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/")
        || ctx.norm.contains("node_modules/")
        || ctx.norm.contains("/tests/")
        || ctx.norm.ends_with("_tests.rs")
        || ctx.norm.ends_with("_test.rs")
    {
        return;
    }
    let srv_or_core =
        ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core);
    let agt_or_core =
        ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core);

    if srv_or_core
        && (ctx.norm.ends_with("infra/host-configs/smartd.conf")
            || ctx.norm.ends_with("infra/host-configs/hdparm.conf"))
    {
        let has_active_retired = ctx.raw.lines().any(|l| {
            let t = l.trim();
            !t.starts_with('#') && t.contains("ST3000DM001-9YN166_W1F0BTA2")
        });
        if has_active_retired {
            emit(
                ctx,
                findings,
                "SRV-RETIRED-HDD-NO-ACTIVE-POLL-W139-001",
                Severity::High,
                "smartd.conf and hdparm.conf must not actively poll retired ST3000DM001-9YN166_W1F0BTA2",
            );
        }
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if agt_or_core
        && (ctx
            .norm
            .ends_with("crates/agent-loop/src/external_models.rs")
            || ctx.norm.ends_with("crates/agent-loop/src/gemini.rs"))
    {
        for span in super::extract_all_rust_fn_spans(prod, None, "select_burst_model_id") {
            if !span.contains("ternary-bonsai-27b-mtp") || !span.contains("qwen4-35b-a3b") {
                emit(
                    ctx,
                    findings,
                    "AGT-BONSAI-FAST-FIRST-QWEN4-LONGCTX-W139-002",
                    Severity::High,
                    "gemini.rs::select_burst_model_id must route short/medium bursts to ternary-bonsai-27b-mtp and long-ctx to qwen4-35b-a3b",
                );
            }
        }
    }

    if srv_or_core
        && ctx.norm.ends_with("crates/shigaki-srv/src/stonith.rs")
        && prod.contains("fn evaluate_router_dc_ups_warning")
        && (!prod.contains("PreFailoverDcUpsBattery")
            || !prod.contains("ROUTER_DC_UPS_HOLDUP_FLOOR_SECS"))
    {
        emit(
            ctx,
            findings,
            "SRV-ROUTER-DC-UPS-PREFAILOVER-WARN-W139-003",
            Severity::High,
            "stonith.rs must expose router DC-UPS PreFailoverDcUpsBattery warning with ROUTER_DC_UPS_HOLDUP_FLOOR_SECS",
        );
    }

    if srv_or_core
        && ctx.norm.ends_with("crates/shigaki-srv/src/finops.rs")
        && prod.contains("CLOUD_VM_EQUIV_MONTHLY_USD")
        && prod.contains("\"CLOUD_VM_EQUIV_MONTHLY_USD\", 285.0")
    {
        emit(
            ctx,
            findings,
            "FINOPS-HISTORICAL-7K-INFRA-BASELINE-W139-004",
            Severity::Medium,
            "finops.rs must use actual historical $7,000/mo cloud infra baseline instead of placeholder $285.0",
        );
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, code: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
