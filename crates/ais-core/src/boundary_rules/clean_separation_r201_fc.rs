use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round201_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
    {
        return;
    }
    if check_mobile_and_idb_r201(ctx, findings) || super::should_ignore_fc_path(&ctx.norm, false) {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if check_push_and_fl_r201(ctx, prod, findings) {
        return;
    }
    check_dp_and_revery_r201(ctx, prod, findings);
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_mobile_and_idb_r201(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) -> bool {
    let raw = ctx.raw;
    if (ctx.norm.ends_with("static/js/libsql-browser-indexeddb.js")
        || ctx.norm.contains("r201_fc/libsql-browser-indexeddb.js"))
        && raw.contains("executeUpdateStatement")
        && (!raw.contains("updateRecordsBatchTx")
            || !raw.contains("deleteRecordsWithTombstonesBatchTx")
            || !raw.contains("db.objectStoreNames.contains(SYNC_DELETIONS_TABLE)"))
    {
        emit(ctx, findings, "IDB-BATCH-TX-R201-FC-003", Severity::High, "libsql-browser-indexeddb.js must batch UPDATE/DELETE into a single synchronous IDBTransaction guarded by objectStoreNames.contains");
        return true;
    }
    if (ctx.norm.ends_with("Capabilities/Books/BooksManager.swift")
        || ctx.norm.contains("r201_fc/BooksManager.swift"))
        && raw.contains("UIDocumentPickerViewController")
        && (!raw.contains("UIAdaptivePresentationControllerDelegate")
            || !raw.contains("activePickerId")
            || !raw.contains("maxPdfReadabilityPages"))
    {
        emit(ctx, findings, "MOB-LIFECYCLE-R201-FC-004", Severity::High, "BooksManager.swift must handle swipe dismissal, UUID-fence cancel, and bound PDF/text readability");
        return true;
    }
    if (ctx
        .norm
        .ends_with("Capabilities/Journal/JournalManager.swift")
        || ctx.norm.contains("r201_fc/JournalManager.swift"))
        && raw.contains("pickerHost")
        && !raw.contains("withTaskCancellationHandler")
    {
        emit(
            ctx,
            findings,
            "MOB-LIFECYCLE-R201-FC-004",
            Severity::High,
            "JournalManager.swift must dismiss .overFullScreen pickerHost on task cancellation",
        );
        return true;
    }
    if (ctx
        .norm
        .ends_with("Capabilities/Messaging/MessagingManager.swift")
        || ctx.norm.contains("r201_fc/MessagingManager.swift"))
        && raw.contains("CNContactStore")
        && (!raw.contains(".limited") || !raw.contains("ContactsAuthContinuationGate"))
    {
        emit(ctx, findings, "MOB-LIFECYCLE-R201-FC-004", Severity::High, "MessagingManager.swift must accept iOS 18 .limited contacts access and guard continuation resumption");
        return true;
    }
    if (ctx.norm.ends_with("capabilities/books/BooksManager.kt")
        || ctx.norm.contains("r201_fc/BooksManager.kt"))
        && raw.contains("suspend fun")
        && (!raw.contains("continuation.isActive")
            || !raw.contains("MAX_READABILITY_BYTES")
            || !raw.contains("computeReadabilityStreaming"))
    {
        emit(ctx, findings, "MOB-ANDROID-CONT-AND-STREAM-R201-FC-005", Severity::High, "Android BooksManager.kt must guard continuation.isActive and use bounded streaming readability");
        return true;
    }
    if (ctx.norm.ends_with("capabilities/wallet/WalletManager.kt")
        || ctx.norm.ends_with("capabilities/music/MusicManager.kt")
        || ctx
            .norm
            .ends_with("capabilities/health/HealthConnectManager.kt")
        || ctx.norm.contains("r201_fc/AndroidCont.kt"))
        && raw.contains("continuation.resume(")
        && !raw.contains("continuation.isActive")
    {
        emit(
            ctx,
            findings,
            "MOB-ANDROID-CONT-AND-STREAM-R201-FC-005",
            Severity::High,
            "Android async continuation.resume callbacks must be guarded by continuation.isActive",
        );
        return true;
    }
    false
}

fn check_push_and_fl_r201(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) -> bool {
    if (ctx.norm.ends_with("app/src/services/push_sender.rs")
        || ctx.norm.contains("r201_fc/push_sender.rs"))
        && prod.contains("fn gcp_access_token")
        && (!prod.contains("GCP_META_TOKEN_CACHE")
            || !prod.contains("buffer_unordered(")
            || !prod.contains("\"\\\"UNREGISTERED\\\"\"")
            || !prod.contains("json_each(?1)")
            || !prod.contains("LIMIT 100"))
    {
        emit(ctx, findings, "POOL-PUSH-FANOUT-R201-FC-002", Severity::Critical, "push_sender.rs must cache metadata tokens, bound FCM concurrency, use LIMIT 100 + json_each(?1), and only evict strict 410/UNREGISTERED tokens");
        return true;
    }
    if (ctx.norm.ends_with("app/src/routes/fl.rs") || ctx.norm.contains("r201_fc/fl_route.rs"))
        && prod.contains("pub async fn aggregate_round")
        && (!prod.contains("spawn_blocking") || !prod.contains("execute_round_aggregation_split"))
    {
        emit(ctx, findings, "POOL-FL-SPLIT-R201-FC-002", Severity::Critical, "routes/fl.rs aggregate_round must split DB leases around spawn_blocking decryption/FedAvg");
        return true;
    }
    if (ctx.norm.ends_with("app/src/services/fl_coordinator.rs")
        || ctx.norm.contains("r201_fc/fl_coordinator.rs"))
        && prod.contains("fn get_current_round_conn")
        && !prod.contains("is_missing_fl_table_error")
    {
        emit(ctx, findings, "PERF-FL-LAZY-DDL-AND-PUSH-JSON-EACH-R201-FC-006", Severity::High, "fl_coordinator.rs warm *_conn methods must use lazy is_missing_fl_table_error fallback");
        return true;
    }
    if (ctx.norm.ends_with("crates/ais-core/src/graph.rs") || ctx.norm.contains("r201_fc/graph.rs"))
        && prod.contains("fn analyze_workspace_callgraph")
        && (!prod.contains(".par_iter()") || !prod.contains("scan_single_rs_callgraph"))
    {
        emit(ctx, findings, "PERF-FL-LAZY-DDL-AND-PUSH-JSON-EACH-R201-FC-006", Severity::High, "graph.rs analyze_workspace_callgraph must retain par_iter() and modular scan_single_rs_callgraph");
        return true;
    }
    false
}

fn check_dp_and_revery_r201(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("crates/fl/dp/src/ledger.rs")
        || ctx.norm.contains("r201_fc/dp_ledger.rs"))
        && prod.contains("fn effective_epsilon")
        && (!prod.contains("has_nonzero_rdp") || !prod.contains("!self.has_nonzero_rdp()"))
    {
        emit(
            ctx,
            findings,
            "DP-ZERO-ROUND-AMNESIA-R201-FC-001",
            Severity::Critical,
            "RenyiOdometerState must guard rounds == 0 fast paths with !self.has_nonzero_rdp()",
        );
        return;
    }
    if (ctx.norm.ends_with("crates/shared-wiring/src/dp_ledger.rs")
        || ctx.norm.contains("r201_fc/shared_dp_ledger.rs"))
        && prod.contains("fn decode_score_row")
        && !prod.contains("has_nonzero_rdp()")
    {
        emit(
            ctx,
            findings,
            "DP-ZERO-ROUND-AMNESIA-R201-FC-001",
            Severity::Critical,
            "shared-wiring dp_ledger must reject zero-round odometers with non-zero RDP spend",
        );
        return;
    }
    if (ctx.norm.ends_with("app/src/services/revery/schema.rs")
        || ctx.norm.contains("r201_fc/revery_schema.rs"))
        && prod.contains("async fn ensure_schema")
        && !prod.contains("self.schema_ready")
    {
        emit(
            ctx,
            findings,
            "PERF-WARM-DDL-R201-FC-002",
            Severity::High,
            "ReveryService::ensure_schema must fast-path on schema_ready AtomicBool",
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
            check_round201_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r201_fc_rules() {
        assert!(run(
            "relocated/r201_fc/dp_ledger.rs",
            "fn effective_epsilon() {}\n"
        )
        .iter()
        .any(|f| f.rule_code == "DP-ZERO-ROUND-AMNESIA-R201-FC-001"));
        assert!(run(
            "relocated/r201_fc/AndroidCont.kt",
            "continuation.resume(x)\n"
        )
        .iter()
        .any(|f| f.rule_code == "MOB-ANDROID-CONT-AND-STREAM-R201-FC-005"));
        assert!(run(
            "relocated/r201_fc/revery_schema.rs",
            "async fn ensure_schema(&self) { self.schema_ready; }\n"
        )
        .is_empty());
    }
}
