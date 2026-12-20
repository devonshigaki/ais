//! Round-185-FC boundary rules:
//!   1. ZK-KEYSET-PULL-BOUNDED-PROXY-R185-FC-001
//!   2. IDB-BATCH-LWW-TOMBSTONE-COMPACT-R185-FC-002
//!   3. PILOT-SCHEMA-DDL-CLOSURE-R185-FC-003
//!   4. EPHEMERAL-GC-CHUNKS-SIGNALING-SHARES-R185-FC-004
//!   5. POOLED-HARDENED-ARC-AND-REPORT-CCN-R185-FC-005
//!   6. AIS-SWIFT-KOTLIN-BRACE-SPAN-R185-FC-006

use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round185_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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

    if check_js_r185(ctx, findings) {
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    check_rust_r185(ctx, prod, findings);
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_js_r185(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) -> bool {
    if (ctx.norm.ends_with("static/js/vault-zk-codec.js")
        || ctx.norm.contains("r185_fc/vault_zk_codec.js"))
        && ctx.raw.contains("function buildZkEnvelopePullQuery")
        && (!ctx.raw.contains("ZK_PULL_BATCH_LIMIT")
            || !ctx.raw.contains("replace(updated_at, 'T', ' ')"))
    {
        emit(
            ctx,
            findings,
            "ZK-KEYSET-PULL-BOUNDED-PROXY-R185-FC-001",
            Severity::Critical,
            "buildZkEnvelopePullQuery must paginate with ZK_PULL_BATCH_LIMIT and row-value (replace(updated_at, 'T', ' '), id) keyset",
        );
        return true;
    }
    if (ctx.norm.ends_with("static/js/libsql-browser-indexeddb.js")
        || ctx.norm.contains("r185_fc/libsql_idb.js"))
        && ctx.raw.contains("async function pullFromCloudZkEnvelope")
        && (!ctx.raw.contains("putRecordsGuardedBatch")
            || !ctx.raw.contains("networkListenersBound"))
    {
        emit(
            ctx,
            findings,
            "IDB-BATCH-LWW-TOMBSTONE-COMPACT-R185-FC-002",
            Severity::High,
            "IndexedDB ZK pull must batch in one readwrite transaction with LWW (putRecordsGuardedBatch) and guard networkListenersBound",
        );
        return true;
    }
    if (ctx.norm.ends_with("static/js/libsql-browser-opfs.js")
        || ctx.norm.ends_with("static/js/libsql-browser-indexeddb.js")
        || ctx.norm.contains("r185_fc/pilot_schema.js"))
        && ctx.raw.contains("function getTableCreateStatement")
        && (!ctx.raw.contains("daily_telemetry_master: `CREATE TABLE")
            || !ctx.raw.contains("healthkit_sleep_records: `CREATE TABLE"))
    {
        emit(
            ctx,
            findings,
            "PILOT-SCHEMA-DDL-CLOSURE-R185-FC-003",
            Severity::High,
            "getTableCreateStatement must close DDLs for all 52 SEQUESTERED_PILOT_TABLES including daily_telemetry_master and healthkit_sleep_records",
        );
        return true;
    }
    false
}

fn check_rust_r185(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("app/src/routes/turso_sync.rs")
        || ctx.norm.contains("r185_fc/turso_sync.rs"))
        && prod.contains("read_bounded_text(")
        && prod.contains("unwrap_or_default()")
    {
        emit(
            ctx,
            findings,
            "ZK-KEYSET-PULL-BOUNDED-PROXY-R185-FC-001",
            Severity::High,
            "turso_sync must surface bounded-read/oversize failures as explicit RESPONSE_TOO_LARGE errors rather than unwrap_or_default()",
        );
        return;
    }
    if (ctx
        .norm
        .ends_with("staging/src/staging/plaid/schema/consumer.rs")
        || ctx.norm.contains("r185_fc/chunks_schema.rs"))
        && prod.contains("native_health_upload_chunks")
        && !prod.contains("expires_at")
    {
        emit(
            ctx,
            findings,
            "EPHEMERAL-GC-CHUNKS-SIGNALING-SHARES-R185-FC-004",
            Severity::High,
            "native_health_upload_chunks schema must carry expires_at for 24h StagingClient::sweep_expired() retention",
        );
        return;
    }
    if (ctx.norm.ends_with("adapters/src/db/p2p_signaling/mod.rs")
        || ctx.norm.contains("r185_fc/p2p_signaling.rs"))
        && prod.contains("fn cleanup_expired")
        && !prod.contains("DELETE FROM p2p_signaling_messages")
    {
        emit(
            ctx,
            findings,
            "EPHEMERAL-GC-CHUNKS-SIGNALING-SHARES-R185-FC-004",
            Severity::High,
            "p2p_signaling cleanup_expired must delete delivered/expired rows from p2p_signaling_messages",
        );
        return;
    }
    if (ctx.norm.ends_with("adapters/src/db/libsql_local.rs")
        || ctx.norm.ends_with("adapters/src/data_ingestion.rs")
        || ctx
            .norm
            .ends_with("adapters/src/services/pii_encryption_service.rs")
        || ctx.norm.ends_with("app/src/routes/staging/finalize.rs")
        || ctx.norm.ends_with("app/src/services/push_sender.rs")
        || ctx
            .norm
            .ends_with("app/src/services/settlement_flywheel.rs")
        || ctx.norm.contains("r185_fc/pooled_arc.rs"))
        && prod.contains("connect_hardened(&")
    {
        emit(
            ctx,
            findings,
            "POOLED-HARDENED-ARC-AND-REPORT-CCN-R185-FC-005",
            Severity::Medium,
            "Hot-path Arc<Database> callers must use connect_hardened_arc instead of per-call connect_hardened",
        );
        return;
    }
    if (ctx.norm.ends_with("ais-core/src/ast.rs") || ctx.norm.contains("r185_fc/ais_ast.rs"))
        && prod.contains("parse_regex_swift_declaration")
        && !prod.contains("extract_brace_scoped_declarations")
    {
        emit(
            ctx,
            findings,
            "AIS-SWIFT-KOTLIN-BRACE-SPAN-R185-FC-006",
            Severity::Medium,
            "Swift/Kotlin AST span extraction must use brace-balanced extract_brace_scoped_declarations",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn test_r185_fc_rules_positive_and_negative() {
        let pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        let run = |path: &str, raw: &str| {
            let ctx = super::RoundScanCtx::new(Path::new(path), path, raw, &pallets).expect("ctx");
            let mut out = Vec::new();
            super::check_round185_fc_rules(&ctx, &mut out);
            out
        };
        assert!(run(
            "r185_fc/vault_zk_codec.js",
            "export function buildZkEnvelopePullQuery(u) { return { sql: 'SELECT * FROM zk_vault_records WHERE user_id = ? AND updated_at > ?' }; }"
        )
        .iter()
        .any(|f| f.rule_code == "ZK-KEYSET-PULL-BOUNDED-PROXY-R185-FC-001"));
        assert!(run(
            "r185_fc/libsql_idb.js",
            "async function pullFromCloudZkEnvelope() { await putRecord(tbl, plainRow); }"
        )
        .iter()
        .any(|f| f.rule_code == "IDB-BATCH-LWW-TOMBSTONE-COMPACT-R185-FC-002"));
        assert!(run(
            "r185_fc/pilot_schema.js",
            "function getTableCreateStatement(t) { return { accounts: `CREATE TABLE IF NOT EXISTS accounts` }[t]; }"
        )
        .iter()
        .any(|f| f.rule_code == "PILOT-SCHEMA-DDL-CLOSURE-R185-FC-003"));
        assert!(run(
            "r185_fc/p2p_signaling.rs",
            "async fn cleanup_expired(&self) { conn.execute(\"UPDATE p2p_signaling_sessions SET status = 'expired'\", ()).await; }"
        )
        .iter()
        .any(|f| f.rule_code == "EPHEMERAL-GC-CHUNKS-SIGNALING-SHARES-R185-FC-004"));
        assert!(run(
            "r185_fc/pooled_arc.rs",
            "async fn write(&self) { let conn = shared_wiring::connect_hardened(&self.db).await; }"
        )
        .iter()
        .any(|f| f.rule_code == "POOLED-HARDENED-ARC-AND-REPORT-CCN-R185-FC-005"));
        assert!(run(
            "r185_fc/ais_ast.rs",
            "fn extract() { let _ = parse_regex_swift_declaration(t, i, d); }"
        )
        .iter()
        .any(|f| f.rule_code == "AIS-SWIFT-KOTLIN-BRACE-SPAN-R185-FC-006"));
        assert!(run(
            "r185_fc/pooled_arc.rs",
            "async fn write(&self) { let conn = shared_wiring::connect_hardened_arc(&self.db).await; }"
        )
        .is_empty());
    }
}
