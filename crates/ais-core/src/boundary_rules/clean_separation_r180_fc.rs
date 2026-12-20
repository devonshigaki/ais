//! Round-180-FC boundary rules:
//!   1. ZK-ENVELOPE-TABLE-AND-FINALIZE-GATE-R180-FC-001
//!   2. KEY-STATUS-DID-ZK-BYOK-INDEPENDENT-R180-FC-002
//!   3. UI-DID-SEAL-AND-COALESCED-LINEAL-ARCHIVE-R180-FC-003
//!   4. APPLE-FINANCEKIT-BOUNDED-HEALTHKIT-CHUNKED-OCR-R180-FC-004
//!   5. ARC-CACHE-BOUND-AND-KILT-NONCE-INDEX-R180-FC-005

use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round180_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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

    if check_js_and_swift_r180(ctx, findings) {
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    check_rust_zk_and_cache_r180(ctx, prod, findings);
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_js_and_swift_r180(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) -> bool {
    if (ctx.norm.ends_with("static/js/agent-widget.js")
        || ctx.norm.contains("r180_fc/agent_widget.js"))
        && ctx.raw.contains("executeVaultSearchHybrid")
        && !ctx.raw.contains("isZeroKnowledgeEnabled")
    {
        emit(
            ctx,
            findings,
            "ZK-ENVELOPE-TABLE-AND-FINALIZE-GATE-R180-FC-001",
            Severity::Critical,
            "agent-widget.js must gate VaultIndexer and hybrid search on !isZeroKnowledgeEnabled()",
        );
        return true;
    }
    if (ctx.norm.ends_with("static/js/vault-zk-codec.js")
        || ctx.norm.contains("r180_fc/vault_zk_codec.js"))
        && ctx.raw.contains("sealRowForZeroKnowledgeCloud")
        && !ctx.raw.contains("zk_vault_records")
    {
        emit(
            ctx,
            findings,
            "ZK-ENVELOPE-TABLE-AND-FINALIZE-GATE-R180-FC-001",
            Severity::Critical,
            "vault-zk-codec.js must support full-row zk_vault_records envelope sync",
        );
        return true;
    }
    if (ctx.norm.ends_with("templates/consumer/identity/index.html")
        || ctx.norm.contains("r180_fc/identity_index.html"))
        && ctx.raw.contains("kiltRegisterBtn")
        && !ctx.raw.contains("sealZeroKnowledgeCustody")
    {
        emit(
            ctx,
            findings,
            "UI-DID-SEAL-AND-COALESCED-LINEAL-ARCHIVE-R180-FC-003",
            Severity::High,
            "identity/index.html must wire sealZeroKnowledgeCustody after DID registration",
        );
        return true;
    }
    if (ctx.norm.ends_with("static/js/vault-backup.js")
        || ctx.norm.contains("r180_fc/vault_backup.js"))
        && ctx.raw.contains("uploadLinealArchiveToServer")
        && (!ctx.raw.contains("sealAndUploadDidLinealBackup")
            || !ctx.raw.contains("restoreLatestLinealArchiveFromServer"))
    {
        emit(
            ctx,
            findings,
            "UI-DID-SEAL-AND-COALESCED-LINEAL-ARCHIVE-R180-FC-003",
            Severity::High,
            "vault-backup.js must wire sealAndUploadDidLinealBackup and restoreLatestLinealArchiveFromServer",
        );
        return true;
    }
    if (ctx.norm.ends_with("static/js/native-bridge.js")
        || ctx.norm.contains("r180_fc/native_bridge.js"))
        && ctx.raw.contains("connectAppleWallet")
        && !ctx.raw.contains("financeGetSpendingPatterns")
    {
        emit(
            ctx,
            findings,
            "APPLE-FINANCEKIT-BOUNDED-HEALTHKIT-CHUNKED-OCR-R180-FC-004",
            Severity::High,
            "connectAppleWallet must enrich PassKit passes with FinanceKit financeGetSpendingPatterns when available",
        );
        return true;
    }
    if (ctx
        .norm
        .ends_with("Capabilities/Health/HealthManager.swift")
        || ctx.norm.contains("r180_fc/HealthManager.swift"))
        && ctx.raw.contains("func fetchSnapshot")
        && !ctx.raw.contains("maxConcurrentQueries")
    {
        emit(
            ctx,
            findings,
            "APPLE-FINANCEKIT-BOUNDED-HEALTHKIT-CHUNKED-OCR-R180-FC-004",
            Severity::High,
            "HealthManager.fetchSnapshot must bound concurrent HealthKit queries via maxConcurrentQueries",
        );
        return true;
    }
    if (ctx.norm.ends_with("static/js/connect-direct-sensor.js")
        || ctx.norm.contains("r180_fc/connect_direct_sensor.js"))
        && ctx.raw.contains("importClinicalOcrFile")
        && (ctx.raw.contains("+= String.fromCharCode")
            || !ctx.raw.contains("encodeBytesToBase64Chunked"))
    {
        emit(
            ctx,
            findings,
            "APPLE-FINANCEKIT-BOUNDED-HEALTHKIT-CHUNKED-OCR-R180-FC-004",
            Severity::High,
            "connect-direct-sensor.js must encode OCR binaries in chunks (encodeBytesToBase64Chunked) without O(N^2) string concat",
        );
        return true;
    }
    false
}

fn check_rust_zk_and_cache_r180(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("routes/staging/finalize.rs")
        || ctx.norm.contains("r180_fc/finalize.rs"))
        && prod.contains("fn ingest_domain_payload_on_finalize")
        && !prod.contains("is_user_did_zk_custody")
    {
        emit(
            ctx,
            findings,
            "ZK-ENVELOPE-TABLE-AND-FINALIZE-GATE-R180-FC-001",
            Severity::Critical,
            "finalize.rs must skip server-side plaintext domain ingestion when is_user_did_zk_custody is true",
        );
        return;
    }
    if (ctx.norm.ends_with("routes/session/encryption_key.rs")
        || ctx.norm.contains("r180_fc/encryption_key.rs"))
        && prod.contains("fn get_vault_key_status")
        && (!prod.contains("connect_shared_hardened")
            || !prod.contains("resolve_vault_key_status_from_conn"))
    {
        emit(
            ctx,
            findings,
            "KEY-STATUS-DID-ZK-BYOK-INDEPENDENT-R180-FC-002",
            Severity::Critical,
            "get_vault_key_status must check shared DB DID-ZK custody before BYOK_ENABLED env gating",
        );
        return;
    }
    if (ctx.norm.ends_with("routes/consumer/backup.rs")
        || ctx.norm.contains("r180_fc/consumer_backup.rs"))
        && prod.contains("fn export_backup")
        && (!prod.contains("fn get_server_blind_proof")
            || !prod.contains("fn record_lineal_archive_receipt"))
    {
        emit(
            ctx,
            findings,
            "KEY-STATUS-DID-ZK-BYOK-INDEPENDENT-R180-FC-002",
            Severity::Critical,
            "consumer/backup.rs must expose get_server_blind_proof and record_lineal_archive_receipt",
        );
        return;
    }
    if (ctx.norm.ends_with("adapters/src/arc/adapter.rs")
        || ctx.norm.contains("r180_fc/arc_adapter.rs"))
        && prod.contains("receipt_cache")
        && !prod.contains("MAX_ARC_RECEIPT_CACHE")
    {
        emit(
            ctx,
            findings,
            "ARC-CACHE-BOUND-AND-KILT-NONCE-INDEX-R180-FC-005",
            Severity::High,
            "ArcSettlementAdapter::receipt_cache must bound capacity with MAX_ARC_RECEIPT_CACHE eviction",
        );
        return;
    }
    if (ctx.norm.ends_with("app/src/services/kilt_light.rs")
        || ctx.norm.contains("r180_fc/kilt_light.rs"))
        && prod.contains("fn consume_pop_nonce")
        && (!prod.contains("POP_NONCE_SCHEMA_READY")
            || !prod.contains("idx_kilt_pop_nonces_expires"))
    {
        emit(
            ctx,
            findings,
            "ARC-CACHE-BOUND-AND-KILT-NONCE-INDEX-R180-FC-005",
            Severity::High,
            "kilt_light::consume_pop_nonce must guard schema DDL via POP_NONCE_SCHEMA_READY and index expires_at",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::check_round180_fc_rules;
    use crate::pallets::PalletKind;
    use std::collections::BTreeSet;
    use std::path::Path;

    fn run_probe(rel: &str, code: &str) -> Vec<crate::findings::Finding> {
        let fc = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        let mut findings = Vec::new();
        if let Some(ctx) = super::super::RoundScanCtx::new(Path::new(rel), rel, code, &fc) {
            check_round180_fc_rules(&ctx, &mut findings);
        }
        findings
    }

    #[test]
    fn test_r180_fc_rules_positive_and_negative() {
        assert!(run_probe(
            "r180_fc/finalize.rs",
            "async fn ingest_domain_payload_on_finalize() { normalize_and_ingest_domain_payload(); }\n",
        )
        .iter()
        .any(|f| f.rule_code == "ZK-ENVELOPE-TABLE-AND-FINALIZE-GATE-R180-FC-001"));

        assert!(run_probe(
            "r180_fc/encryption_key.rs",
            "pub async fn get_vault_key_status() { if !byok_enabled() { return; } }\n",
        )
        .iter()
        .any(|f| f.rule_code == "KEY-STATUS-DID-ZK-BYOK-INDEPENDENT-R180-FC-002"));

        assert!(run_probe(
            "r180_fc/vault_backup.js",
            "async function uploadLinealArchiveToServer() {}\n",
        )
        .iter()
        .any(|f| f.rule_code == "UI-DID-SEAL-AND-COALESCED-LINEAL-ARCHIVE-R180-FC-003"));

        assert!(run_probe(
            "r180_fc/HealthManager.swift",
            "func fetchSnapshot() { group.addTask { } }\n",
        )
        .iter()
        .any(|f| f.rule_code == "APPLE-FINANCEKIT-BOUNDED-HEALTHKIT-CHUNKED-OCR-R180-FC-004"));

        assert!(run_probe(
            "r180_fc/arc_adapter.rs",
            "fn write_receipt() { self.receipt_cache.lock().await.insert(k, v); }\n",
        )
        .iter()
        .any(|f| f.rule_code == "ARC-CACHE-BOUND-AND-KILT-NONCE-INDEX-R180-FC-005"));

        assert!(run_probe(
            "r180_fc/finalize.rs",
            "async fn ingest_domain_payload_on_finalize() { if is_user_did_zk_custody(s, u).await { return; } }\n",
        )
        .is_empty());
    }
}
