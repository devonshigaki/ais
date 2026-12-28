use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round228_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
    {
        return;
    }
    let is_browser_db = ctx.norm.ends_with("static/js/libsql-browser-opfs.js")
        || ctx.norm.ends_with("static/js/libsql-browser-indexeddb.js")
        || ctx.norm.contains("r228_fc/browser_cloud_fetch.js");
    if is_browser_db
        && ctx
            .raw
            .contains("async function executeCloudQueryViaProxy(")
        && !ctx.raw.contains("fetchWithDisarmedTimeout")
    {
        findings.push(make_finding(
            "BROWSER-CLOUD-FETCH-DISARMED-TIMEOUT-R228-FC-001",
            Severity::High,
            "executeCloudQueryViaProxy/Direct must use fetchWithDisarmedTimeout (AbortController + clearTimeout) so Web Locks never wedge",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    let is_offline = ctx.norm.ends_with("static/js/agent-offline.js")
        || ctx.norm.contains("r228_fc/agent_offline.js");
    if is_offline
        && ctx.raw.contains("syncQueuedMessages()")
        && (!ctx.raw.contains("MAX_OFFLINE_MESSAGE_QUEUE") || !ctx.raw.contains("ackPromises"))
    {
        findings.push(make_finding(
            "OFFLINE-AGENT-ACK-GATED-BOUNDED-QUEUE-R228-FC-002",
            Severity::High,
            "OfflineAgent must cap queue via MAX_OFFLINE_MESSAGE_QUEUE and retain messages until detail.ack resolves true",
            ctx.file.to_path_buf(),
            1,
        ));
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
            check_round228_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r228_fc_rules() {
        assert!(run(
            "relocated/r228_fc/browser_cloud_fetch.js",
            "async function executeCloudQueryViaProxy() { return fetch('/api'); }\n"
        )
        .iter()
        .any(|f| f.rule_code == "BROWSER-CLOUD-FETCH-DISARMED-TIMEOUT-R228-FC-001"));
        assert!(run(
            "relocated/r228_fc/agent_offline.js",
            "class OfflineAgent { async syncQueuedMessages() { this.messageQueue = []; } }\n"
        )
        .iter()
        .any(|f| f.rule_code == "OFFLINE-AGENT-ACK-GATED-BOUNDED-QUEUE-R228-FC-002"));
    }
}
