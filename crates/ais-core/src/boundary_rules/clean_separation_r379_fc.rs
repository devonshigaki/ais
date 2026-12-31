use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

fn check_r379_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    let f = ctx.file.to_path_buf();
    let n = &ctx.norm;
    if (n.ends_with("services/user_database.rs") || n.contains("r379_fc/user_database.rs"))
        && prod.contains("is_explicit_external_turso")
        && (!prod.contains("get_service_credential_secret")
            || !prod.contains("PROVIDER_TURSO_BYOK_REQUIRED"))
    {
        findings.push(make_finding(
            "PROVIDER-TURSO-BYOK-RUNTIME-FAIL-CLOSED-R379-FC-001",
            Severity::Critical,
            "UserDatabaseService must resolve provider external Turso from api_keys and fail closed",
            f.clone(), 1,
        ));
    }
    if (n.ends_with("ingestion_lego/compression.rs") || n.contains("r379_fc/compression.rs"))
        && extract_all_rust_fn_spans(prod, None, "compute_chunk_merkle_root")
            .into_iter()
            .any(|b| b.contains("unwrap_or(pair[0])") || !b.contains("0x00"))
    {
        findings.push(make_finding(
            "RFC6962-MERKLE-DOMAIN-SEP-NO-DUP-R379-FC-002",
            Severity::Critical,
            "compute_chunk_merkle_root must use RFC 6962 0x00/0x01 prefixes without odd-leaf dup",
            f.clone(),
            1,
        ));
    }
    if (n.ends_with("routes/turso_sync.rs") || n.contains("r379_fc/turso_sync.rs"))
        && extract_all_rust_fn_spans(prod, None, "classify_sync_crud_op_with_args")
            .into_iter()
            .any(|b| b.contains("trimmed.to_ascii_uppercase()"))
    {
        findings.push(make_finding(
            "ZERO-ALLOC-SYNC-CLASSIFIER-AND-IDLE-CONN-REAP-R379-FC-006",
            Severity::Medium,
            "classify_sync_crud_op_with_args must avoid full-SQL uppercase heap clones",
            f.clone(),
            1,
        ));
    }
    if (n.ends_with("shared-wiring/src/conn_cache.rs") || n.contains("r379_fc/conn_cache.rs"))
        && prod.contains("pub(crate) fn checkin")
        && !prod.contains("MAX_IDLE_CONN_AGE")
    {
        findings.push(make_finding(
            "ZERO-ALLOC-SYNC-CLASSIFIER-AND-IDLE-CONN-REAP-R379-FC-006",
            Severity::Medium,
            "conn_cache::checkin must prune expired idle connections before parking",
            f,
            1,
        ));
    }
}

fn check_r379_swift(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let f = ctx.file.to_path_buf();
    let n = &ctx.norm;
    if (n.ends_with("Home/HomeKitManager.swift") || n.contains("r379_fc/HomeKitManager.swift"))
        && ctx.raw.contains("func decodeSfloat16")
        && !ctx.raw.contains("0x07FE")
    {
        findings.push(make_finding(
            "IEEE11073-SFLOAT-NAN-SENTINEL-GUARD-R379-FC-003",
            Severity::High,
            "decodeSfloat16 must reject IEEE-11073 sentinels (0x07FE..=0x0802) as NaN",
            f.clone(),
            1,
        ));
    }
    if (n.ends_with("Ingest/NativeTelemetryAdapter.swift")
        || n.contains("r379_fc/NativeTelemetryAdapter.swift"))
        && ctx.raw.contains("class SensorKitManager")
        && (!ctx.raw.contains("SRSensorReaderDelegate")
            || !ctx.raw.contains("embargoSeconds")
            || !ctx.raw.contains("startRecording()"))
    {
        findings.push(make_finding(
            "SENSORKIT-DELEGATE-RETENTION-AND-24H-EMBARGO-R379-FC-004",
            Severity::High,
            "SensorKitManager must retain reader, conform to delegate, startRecording, and embargo",
            f.clone(),
            1,
        ));
    }
    if (n.ends_with("Storage/LibSqlVaultActor.swift")
        || n.contains("r379_fc/LibSqlVaultActor.swift"))
        && ctx.raw.contains("func exportUnsyncedStatements")
        && (ctx.raw.contains("ORDER BY created_at_utc_ms DESC LIMIT 20")
            || !ctx.raw.contains("cloud_cdc_chunk_rowid")
            || !ctx.raw.contains("cloud_cdc_media_rowid"))
    {
        findings.push(make_finding(
            "MULTI-CURSOR-CDC-NO-UNBOUNDED-RESEND-R379-FC-005",
            Severity::High,
            "LibSqlVaultActor must use monotonic rowid cursors across events, chunks, and media",
            f,
            1,
        ));
    }
}

pub(super) fn check_round379_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
        || ctx.norm.ends_with("_tests.rs")
        || super::should_ignore_fc_path(&ctx.norm, false)
    {
        return;
    }
    check_r379_swift(ctx, findings);
    if let Some(prod) = ctx.rust_prod.as_deref() {
        check_r379_rust(ctx, prod, findings);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn test_r379_fc_rules() {
        let fc = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        let run = |rel: &str, src: &str| {
            let ctx = RoundScanCtx::new(Path::new(rel), rel, src, &fc).unwrap();
            let mut out = Vec::new();
            check_round379_fc_rules(&ctx, &mut out);
            out
        };
        assert!(!run(
            "r379_fc/compression.rs",
            "pub fn compute_chunk_merkle_root() { pair.get(1).unwrap_or(pair[0]) }"
        )
        .is_empty());
        assert!(run(
            "r379_fc/compression.rs",
            "pub fn compute_chunk_merkle_root() { h.update([0x00]); }"
        )
        .is_empty());
        assert!(!run(
            "r379_fc/user_database.rs",
            "fn is_explicit_external_turso() { self.platform_client }"
        )
        .is_empty());
        assert!(!run(
            "r379_fc/HomeKitManager.swift",
            "static func decodeSfloat16() { return 0 }"
        )
        .is_empty());
        assert!(!run(
            "r379_fc/NativeTelemetryAdapter.swift",
            "class SensorKitManager {}"
        )
        .is_empty());
        assert!(!run(
            "r379_fc/LibSqlVaultActor.swift",
            "func exportUnsyncedStatements() { ORDER BY created_at_utc_ms DESC LIMIT 20 }"
        )
        .is_empty());
    }
}
