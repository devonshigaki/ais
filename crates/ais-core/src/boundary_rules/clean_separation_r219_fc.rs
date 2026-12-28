use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round219_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
    {
        return;
    }
    if !check_browser_sync_r219(ctx, findings) && !super::should_ignore_fc_path(&ctx.norm, false) {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_rust_r219(ctx, prod, findings);
        }
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_browser_sync_r219(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) -> bool {
    let is_engine = ctx.norm.ends_with("static/js/libsql-browser-opfs.js")
        || ctx.norm.ends_with("static/js/libsql-browser-indexeddb.js")
        || ctx.norm.contains("r219_fc/browser_sync.js");
    if is_engine
        && ctx.raw.contains("function setupNetworkListeners(")
        && (!ctx.raw.contains("MAX_OFFLINE_SYNC_QUEUE") || !ctx.raw.contains("enqueueOfflineSync"))
    {
        emit(
            ctx,
            findings,
            "BROWSER-SYNC-QUEUE-BOUNDED-HONEST-RECONNECT-R219-FC-001",
            Severity::High,
            "Browser sync engines must coalesce/cap syncQueue via MAX_OFFLINE_SYNC_QUEUE and confirm syncToCloud() before marking synced",
        );
        return true;
    }
    false
}

fn check_rust_r219(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("sharing/envelope/mod.rs")
        || ctx.norm.contains("r219_fc/sharing_envelope.rs"))
        && prod.contains("fn validate_method_and_mode")
        && !prod.contains("is_valid_base64_envelope")
    {
        emit(
            ctx,
            findings,
            "SHARE-ZERO-ALLOC-BASE64-AND-BOUNDED-PARSERS-R219-FC-002",
            Severity::High,
            "validate_method_and_mode must validate Base64 envelopes zero-alloc via is_valid_base64_envelope",
        );
    }
    if (ctx.norm.ends_with("staging/universal_parsers.rs")
        || ctx.norm.contains("r219_fc/universal_parsers.rs"))
        && prod.contains("fn parse_irs_transcript")
        && (!prod.contains("MAX_PARSED_ROWS") || !prod.contains("MAX_LINE_CHARS"))
    {
        emit(
            ctx,
            findings,
            "SHARE-ZERO-ALLOC-BASE64-AND-BOUNDED-PARSERS-R219-FC-002",
            Severity::High,
            "universal_parsers must enforce MAX_PARSED_ROWS and MAX_LINE_CHARS bounds",
        );
    }
    if (ctx.norm.ends_with("routes/telemetry_proxy.rs")
        || ctx.norm.contains("r219_fc/telemetry_proxy.rs"))
        && prod.contains("fn is_safe_proxy_subpath")
        && !prod.contains("has_blocked_percent_ctrl")
    {
        emit(
            ctx,
            findings,
            "TELEMETRY-PROXY-PERCENT-CTRL-GUARD-R219-FC-003",
            Severity::High,
            "telemetry_proxy::is_safe_proxy_subpath must reject percent-encoded control/delimiter smuggling via has_blocked_percent_ctrl",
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
            check_round219_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r219_fc_rules() {
        assert!(run(
            "relocated/r219_fc/browser_sync.js",
            "function setupNetworkListeners() { syncQueue.push({}); }\n"
        )
        .iter()
        .any(|f| f.rule_code == "BROWSER-SYNC-QUEUE-BOUNDED-HONEST-RECONNECT-R219-FC-001"));
        assert!(run(
            "relocated/r219_fc/universal_parsers.rs",
            "pub fn parse_irs_transcript(raw: &str) -> Vec<()> { vec![] }\n"
        )
        .iter()
        .any(|f| f.rule_code == "SHARE-ZERO-ALLOC-BASE64-AND-BOUNDED-PARSERS-R219-FC-002"));
        assert!(run(
            "relocated/r219_fc/telemetry_proxy.rs",
            "fn is_safe_proxy_subpath(p: &str) -> bool { !p.is_empty() }\n"
        )
        .iter()
        .any(|f| f.rule_code == "TELEMETRY-PROXY-PERCENT-CTRL-GUARD-R219-FC-003"));
    }
}
