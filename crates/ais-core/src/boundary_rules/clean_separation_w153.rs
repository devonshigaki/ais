use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w153_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/")
        || ctx.norm.contains("node_modules/")
        || ctx.norm.contains("/tests/")
        || ctx.norm.ends_with("_tests.rs")
        || ctx.norm.ends_with("_test.rs")
        || ctx.norm.contains("/fixtures/")
    {
        return;
    }
    if (ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core))
        && (ctx.norm.ends_with("infra/cloudflare/failover-worker.js")
            || ctx.norm.contains("w153/failover-worker.js"))
        && ctx.raw.contains("analytics.freshcredit.com")
        && ctx.raw.contains("us.posthog.com/project/817780")
    {
        emit(
            ctx,
            findings,
            "SRV-LOCAL-ANALYTICS-NO-POSTHOG-CLOUD-REDIRECT-W153-001",
            Severity::High,
            "analytics.freshcredit.com must route to local self-hosted PostHog instead of redirecting to us.posthog.com",
        );
    }
    if (ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core))
        && (ctx.norm.ends_with("crates/agent-loop/src/autocode.rs")
            || ctx.norm.contains("w153/autocode.rs"))
    {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            for span in extract_all_rust_fn_spans(prod, None, "exec_tool") {
                if span.contains("\"edit_file\"") && !span.contains("create_new(true)") {
                    emit(
                        ctx,
                        findings,
                        "AUTOCODE-ATOMIC-CREATE-NEW-AND-ATTEMPT3-CARBON-W153-002",
                        Severity::High,
                        "autocode exec_tool edit_file must support atomic O_EXCL create_new(true) for TEST-GAP-001 new test files",
                    );
                    break;
                }
            }
        }
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, code: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
