use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round236_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
    {
        return;
    }
    if (ctx.norm.ends_with("static/js/libsql-browser-opfs.js")
        || ctx.norm.contains("r236_fc/opfs_lock.js"))
        && ctx.raw.contains("function withOpfsTabLock")
        && (!ctx.raw.contains("OPFS_TAB_LOCK_TIMEOUT_MS") || !ctx.raw.contains("AbortController"))
    {
        findings.push(make_finding(
            "WEB-OPFS-LOCK-ACQUIRE-TIMEOUT-R236-FC-001",
            Severity::High,
            "withOpfsTabLock must bound Web Lock acquisition via AbortController + OPFS_TAB_LOCK_TIMEOUT_MS (disarmed on grant)",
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
            check_round236_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r236_fc_rules() {
        assert!(run(
            "relocated/r236_fc/opfs_lock.js",
            "export async function withOpfsTabLock(k, fn) { return navigator.locks.request(k, fn); }\n"
        )
        .iter()
        .any(|f| f.rule_code == "WEB-OPFS-LOCK-ACQUIRE-TIMEOUT-R236-FC-001"));
    }
}
