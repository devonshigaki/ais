//! Round-178-FC boundary rules:
//!   1. ZK-DID-CUSTODY-NO-SERVER-UNWRAP-R178-FC-001
//!   2. CRUD-DELETE-AND-SYNC-BLOCKCHAIN-ANCHOR-R178-FC-002
//!   3. PROVIDER-API-MODELS-WORKFLOWS-BOLA-R178-FC-003
//!   4. BOUNDED-ARCHIVE-INDEXER-AND-POOLED-VAULT-CONN-R178-FC-004

use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round178_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit) {
        return;
    }
    if ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
        || super::should_ignore_fc_path(&ctx.norm, false)
    {
        return;
    }

    if ctx.norm.ends_with("static/js/agent-widget.js")
        || ctx.norm.contains("r178_fc/agent_widget.js")
    {
        if ctx.raw.contains("VaultIndexer") && !ctx.raw.contains("_indexChunked") {
            emit(
                ctx,
                findings,
                "BOUNDED-ARCHIVE-INDEXER-AND-POOLED-VAULT-CONN-R178-FC-004",
                Severity::High,
                "VaultIndexer.run() must chunk indexing via _indexChunked to avoid WASM queryQueueDepth > 100 spikes",
            );
        }
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    check_zk_did_custody_r178(ctx, prod, findings);
    check_crud_delete_sync_anchor_r178(ctx, prod, findings);
    check_provider_api_and_nav_r178(ctx, prod, findings);
    check_bounded_archive_and_pooled_conn_r178(ctx, prod, findings);
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_zk_did_custody_r178(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("shared-wiring/src/vault_keys.rs")
        || ctx.norm.contains("r178_fc/vault_keys.rs"))
        && prod.contains("resolve_user_dek_bytes")
        && (!prod.contains("KEY_VERSION_DID_ZK") || !prod.contains("ClientDidCustodyOnly"))
    {
        emit(
            ctx,
            findings,
            "ZK-DID-CUSTODY-NO-SERVER-UNWRAP-R178-FC-001",
            Severity::Critical,
            "vault_keys::resolve_user_dek_bytes must fail closed with ClientDidCustodyOnly when KEY_VERSION_DID_ZK is sealed",
        );
    }
}

fn check_crud_delete_sync_anchor_r178(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if (ctx.norm.ends_with("routes/turso_sync.rs") || ctx.norm.contains("r178_fc/turso_sync.rs"))
        && prod.contains("async fn proxy_query")
        && (!prod.contains("classify_sync_crud_op")
            || !prod.contains("record_sync_crud_integrity_op"))
    {
        emit(
            ctx,
            findings,
            "CRUD-DELETE-AND-SYNC-BLOCKCHAIN-ANCHOR-R178-FC-002",
            Severity::Critical,
            "turso_sync::proxy_query must record integrity_ops and anchor sync_delete/sync_insert/sync_update mutations",
        );
        return;
    }
    if (ctx.norm.ends_with("consumer_data/reset.rs") || ctx.norm.contains("r178_fc/reset.rs"))
        && prod.contains("reset_user_data")
        && (!prod.contains("vault_delete_reset") || !prod.contains("anchor_vault_snapshot"))
    {
        emit(
            ctx,
            findings,
            "CRUD-DELETE-AND-SYNC-BLOCKCHAIN-ANCHOR-R178-FC-002",
            Severity::Critical,
            "consumer_data::reset_user_data must record vault_delete_reset integrity op and anchor_vault_snapshot",
        );
    }
}

fn check_provider_api_and_nav_r178(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if (ctx.norm.ends_with("api/src/routes/groups/provider.rs")
        || ctx.norm.contains("r178_fc/provider_group.rs"))
        && prod.contains("/provider-offers")
        && (!prod.contains("\"/models\"") || !prod.contains("\"/workflows\""))
    {
        emit(
            ctx,
            findings,
            "PROVIDER-API-MODELS-WORKFLOWS-BOLA-R178-FC-003",
            Severity::High,
            "API provider route group must expose /models and /workflows alongside /provider-offers",
        );
        return;
    }
    if (ctx.norm.ends_with("agent/chat/declarations.rs")
        || ctx.norm.contains("r178_fc/declarations.rs"))
        && prod.contains("TOOL_WHITELIST")
        && !prod.contains("\"ui.navigate\"")
    {
        emit(
            ctx,
            findings,
            "PROVIDER-API-MODELS-WORKFLOWS-BOLA-R178-FC-003",
            Severity::High,
            "Agent TOOL_WHITELIST must expose ui.navigate for guided setup navigation",
        );
    }
}

fn check_bounded_archive_and_pooled_conn_r178(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if (ctx.norm.ends_with("/api/src/routes/archives.rs")
        || ctx.norm.contains("r178_fc/archives.rs"))
        && prod.contains("upload_archive_chunk")
        && !prod.contains("ARCHIVE_IO_SEMAPHORE")
    {
        emit(
            ctx,
            findings,
            "BOUNDED-ARCHIVE-INDEXER-AND-POOLED-VAULT-CONN-R178-FC-004",
            Severity::High,
            "archives::upload_archive_chunk must gate 64 MiB buffers behind ARCHIVE_IO_SEMAPHORE",
        );
        return;
    }
    if (ctx.norm.ends_with("consumer/dsar.rs")
        || ctx.norm.ends_with("discovery/registry.rs")
        || ctx.norm.ends_with("webauthn/repository.rs")
        || ctx.norm.contains("r178_fc/dsar.rs"))
        && prod.contains("connect_hardened(&")
    {
        emit(
            ctx,
            findings,
            "BOUNDED-ARCHIVE-INDEXER-AND-POOLED-VAULT-CONN-R178-FC-004",
            Severity::High,
            "Hot routes/adapters must use pooled connect_hardened_arc instead of unpooled connect_hardened(&",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    fn run_probe(rel: &str, code: &str) -> Vec<Finding> {
        let fc = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        let mut findings = Vec::new();
        if let Some(ctx) = super::super::RoundScanCtx::new(Path::new(rel), rel, code, &fc) {
            check_round178_fc_rules(&ctx, &mut findings);
        }
        findings
    }

    #[test]
    fn test_r178_fc_rules_positive_and_negative() {
        let bad_zk = run_probe(
            "r178_fc/vault_keys.rs",
            "pub async fn resolve_user_dek_bytes() -> Result<[u8; 32], VaultKeyError> { Err(VaultKeyError::ByokDisabled) }\n",
        );
        assert!(bad_zk
            .iter()
            .any(|f| f.rule_code == "ZK-DID-CUSTODY-NO-SERVER-UNWRAP-R178-FC-001"));

        let bad_sync = run_probe(
            "r178_fc/turso_sync.rs",
            "async fn proxy_query() { let _ = 1; }\n",
        );
        assert!(bad_sync
            .iter()
            .any(|f| f.rule_code == "CRUD-DELETE-AND-SYNC-BLOCKCHAIN-ANCHOR-R178-FC-002"));

        let bad_api = run_probe(
            "r178_fc/provider_group.rs",
            "pub fn create_routes() { Router::new().route(\"/provider-offers\", get(list)); }\n",
        );
        assert!(bad_api
            .iter()
            .any(|f| f.rule_code == "PROVIDER-API-MODELS-WORKFLOWS-BOLA-R178-FC-003"));

        let bad_arch = run_probe(
            "r178_fc/archives.rs",
            "pub async fn upload_archive_chunk() {}\n",
        );
        assert!(bad_arch.iter().any(|f| {
            f.rule_code == "BOUNDED-ARCHIVE-INDEXER-AND-POOLED-VAULT-CONN-R178-FC-004"
        }));

        let good_arch = run_probe(
            "r178_fc/archives.rs",
            "pub async fn upload_archive_chunk() { let _ = ARCHIVE_IO_SEMAPHORE.acquire().await; }\n",
        );
        assert!(good_arch.is_empty());
    }
}
