use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

fn check_r376_ios(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let is_keychain = ctx
        .norm
        .ends_with("Capabilities/Auth/EncryptionKeyManager.swift")
        || ctx.norm.contains("r376_fc/EncryptionKeyManager.swift");
    if is_keychain && ctx.raw.contains("SecItemDelete(") {
        findings.push(make_finding(
            "IOS-KEYCHAIN-NO-DESTRUCTIVE-WIPE-ON-LOCK-R376-FC-001",
            Severity::Critical,
            "EncryptionKeyManager must never delete an existing Keychain encryption key on lock/duplicate status",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    let is_bridge = ctx.norm.ends_with("Bridge/BridgeHandler.swift")
        || ctx.norm.contains("r376_fc/BridgeHandler.swift");
    if is_bridge
        && ctx.raw.contains("func routeIngestMethod")
        && !ctx.raw.contains("authoritativeVaultUserId")
    {
        findings.push(make_finding(
            "IOS-BRIDGE-KEYCHAIN-USERID-PRECEDENCE-R376-FC-004",
            Severity::High,
            "BridgeHandler ingest/vault routes must enforce Keychain authenticated userId over JS params",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_r376_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("agent/chat/blockchain.rs")
        || ctx.norm.contains("r376_fc/chat_blockchain.rs"))
        && prod.contains("fn fill_report_blockchain_response")
        && !prod.contains("0xPENDING-")
    {
        findings.push(make_finding(
            "PENDING-HASH-UNIFIED-PREDICATE-AND-OUTBOX-PROMOTE-R376-FC-002",
            Severity::Critical,
            "Blockchain verification status must reject 0xPENDING- hashes and zero block_number",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("mcp/src/db/personal_vault.rs")
        || ctx.norm.contains("r376_fc/personal_vault.rs"))
        && (!prod.contains("recipient_id IN") || !prod.contains("AND domain = ?2"))
    {
        findings.push(make_finding(
            "MCP-CONSENT-RECIPIENT-AND-SQL-DOMAIN-PUSHDOWN-R376-FC-003",
            Severity::Critical,
            "personal_vault must enforce recipient_id scoping and push domain filter into SQL",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    let is_summary = ctx.norm.ends_with("consumer/profile.rs")
        || ctx.norm.ends_with("consumer/dashboard/activities.rs")
        || ctx.norm.contains("r376_fc/profile_summary.rs");
    if is_summary && prod.contains(".get_user_reports(") {
        findings.push(make_finding(
            "NO-FULL-REPORT-BLOB-GLOBAL-ROUTES-R376-FC-005",
            Severity::High,
            "Profile and overview activity routes must use narrow report cards instead of get_user_reports",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("services/blockchain_anchor.rs")
        || ctx.norm.contains("r376_fc/blockchain_anchor.rs"))
        && prod.contains("LAST_ENQUEUED_WATERMARK")
        && prod.contains("guard.clear()")
    {
        findings.push(make_finding(
            "BOUNDED-LRU-NO-CLIFF-CLEAR-AND-ZERO-TEMP-BTREE-CANONICAL-R376-FC-006",
            Severity::High,
            "LAST_ENQUEUED_WATERMARK must use O(1) LruCache eviction instead of HashMap::clear() cliff eviction",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

pub(super) fn check_round376_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
        || ctx.norm.ends_with("_tests.rs")
        || super::should_ignore_fc_path(&ctx.norm, false)
    {
        return;
    }
    check_r376_ios(ctx, findings);
    if let Some(prod) = ctx.rust_prod.as_deref() {
        check_r376_rust(ctx, prod, findings);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn test_r376_fc_rules() {
        let fc = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        let run = |rel: &str, src: &str| {
            let ctx = RoundScanCtx::new(Path::new(rel), rel, src, &fc).unwrap();
            let mut out = Vec::new();
            check_round376_fc_rules(&ctx, &mut out);
            out
        };
        assert!(!run(
            "r376_fc/EncryptionKeyManager.swift",
            "SecItemDelete(q as CFDictionary)"
        )
        .is_empty());
        assert!(run(
            "r376_fc/EncryptionKeyManager.swift",
            "status == errSecItemNotFound"
        )
        .is_empty());
        assert!(!run(
            "r376_fc/BridgeHandler.swift",
            "private func routeIngestMethod() {}"
        )
        .is_empty());
        assert!(!run(
            "r376_fc/chat_blockchain.rs",
            "fn fill_report_blockchain_response() { \"verified\" }"
        )
        .is_empty());
        assert!(!run(
            "r376_fc/personal_vault.rs",
            "SELECT * FROM v_canonical_telemetry"
        )
        .is_empty());
        assert!(!run(
            "r376_fc/profile_summary.rs",
            "let _ = s.get_user_reports(1, 0, 10);"
        )
        .is_empty());
        assert!(!run(
            "r376_fc/blockchain_anchor.rs",
            "static LAST_ENQUEUED_WATERMARK: u8 = 0; guard.clear();"
        )
        .is_empty());
    }
}
