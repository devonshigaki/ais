use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round224_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
    {
        return;
    }
    check_bg_sync_honest_r224(ctx, findings);
    check_shared_sse_r224(ctx, findings);
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_bg_sync_honest_r224(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let is_browser_db = ctx.norm.ends_with("static/js/libsql-browser-opfs.js")
        || ctx.norm.ends_with("static/js/libsql-browser-indexeddb.js")
        || ctx.norm.contains("r224_fc/browser_bg_sync.js");
    if is_browser_db && ctx.raw.contains("export function startBackgroundSync(") {
        let Some(pos) = ctx.raw.find("export function startBackgroundSync(") else {
            return;
        };
        let end = ctx.raw.len().min(pos + 2_200);
        let body = &ctx.raw[pos..end];
        if body.contains("await syncToCloud();")
            && !body.contains("const syncResult = await syncToCloud();")
        {
            emit(
                ctx,
                findings,
                "BROWSER-BG-SYNC-HONEST-STATUS-R224-FC-001",
                Severity::High,
                "startBackgroundSync must inspect syncToCloud() status before setting syncStatus = 'synced'",
            );
        }
    }
}

fn check_shared_sse_r224(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let is_sse_route = ctx.norm.ends_with("api/blocks/events/route.ts")
        || ctx.norm.ends_with("api/pulse/stream/route.ts")
        || ctx.norm.contains("r224_fc/sse_route.ts");
    if is_sse_route && ctx.raw.contains("async function openBoundedSseStream(") {
        emit(
            ctx,
            findings,
            "SHARED-BOUNDED-SSE-STREAM-R224-FC-002",
            Severity::Medium,
            "SSE routes must reuse @freshcredit/shared-lib/sse-stream instead of duplicating openBoundedSseStream",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    fn run(rel: &str, content: &str) -> Vec<Finding> {
        let pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        let mut out = Vec::new();
        if let Some(ctx) = RoundScanCtx::new(Path::new(rel), rel, content, &pallets) {
            check_round224_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r224_fc_rules() {
        assert!(run(
            "relocated/r224_fc/browser_bg_sync.js",
            "export function startBackgroundSync() { await syncToCloud(); syncStatus = 'synced'; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "BROWSER-BG-SYNC-HONEST-STATUS-R224-FC-001"));
        assert!(run(
            "relocated/r224_fc/sse_route.ts",
            "async function openBoundedSseStream() {}\n"
        )
        .iter()
        .any(|f| f.rule_code == "SHARED-BOUNDED-SSE-STREAM-R224-FC-002"));
    }
}
