use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round205_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
    {
        return;
    }
    if check_ios_env_r205(ctx, findings) || super::should_ignore_fc_path(&ctx.norm, false) {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if check_sync_and_webhook_r205(ctx, prod, findings) {
        return;
    }
    check_sched_staging_dp_r205(ctx, prod, findings);
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_ios_env_r205(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) -> bool {
    let raw = ctx.raw;
    if (ctx
        .norm
        .ends_with("Environment/EnvironmentSensorManager.swift")
        || ctx.norm.contains("r205_fc/EnvironmentSensorManager.swift"))
        && raw.contains("func sampleZeroPixelCameraLight")
        && (!raw.contains("cameraQueue")
            || !raw.contains("CameraStopGate")
            || !raw.contains("deactivateLowLatencyAudio"))
    {
        emit(
            ctx,
            findings,
            "SCORE-DP-FINITE-AND-IOS-CAMERA-QUEUE-R205-FC-005",
            Severity::High,
            "EnvironmentSensorManager must serialize AVCaptureSession on cameraQueue, guard stop via CameraStopGate, and expose deactivateLowLatencyAudio",
        );
        return true;
    }
    false
}

fn check_sync_and_webhook_r205(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) -> bool {
    if (ctx.norm.ends_with("services/sync_orchestrator.rs")
        || ctx.norm.contains("r205_fc/sync_orchestrator.rs"))
        && prod.contains("fn is_due")
        && !prod.contains("parse_sync_utc_timestamp")
    {
        emit(
            ctx,
            findings,
            "SYNC-ORCHESTRATOR-CADENCE-AND-BATCH-R205-FC-001",
            Severity::High,
            "sync_orchestrator must parse both RFC-3339 and legacy SQLite space timestamps via parse_sync_utc_timestamp",
        );
        return true;
    }
    if (ctx.norm.ends_with("db/webhooks/repo.rs") || ctx.norm.contains("r205_fc/webhook_repo.rs"))
        && prod.contains("fn store_webhook_events_batch")
        && (!prod.contains("build_webhook_multirow_insert_sql")
            || !prod.contains("RETURNING event_id"))
    {
        emit(
            ctx,
            findings,
            "WEBHOOK-MULTIROW-RETURNING-BATCH-R205-FC-002",
            Severity::High,
            "store_webhook_events_batch must use multi-row VALUES ... RETURNING event_id instead of per-row execute loops",
        );
        return true;
    }
    false
}

fn check_sched_staging_dp_r205(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("jobs/api_key_auto_disable.rs")
        || ctx.norm.ends_with("jobs/api_key_rotation.rs")
        || ctx.norm.contains("r205_fc/api_key_job.rs"))
        && prod.contains("FROM api_keys")
        && prod.contains("created_at < ?")
    {
        emit(
            ctx,
            findings,
            "SCHED-SARGABLE-DATETIME-AND-ACTIVE-REVOCATION-R205-FC-003",
            Severity::High,
            "api_keys timestamp filters must use SARGable datetime(...) normalization and clear is_active = 0 on revocation",
        );
        return;
    }
    if (ctx.norm.ends_with("jobs/consent_expiration.rs")
        || ctx.norm.contains("r205_fc/consent_expiration.rs"))
        && prod.contains("ensure_columns")
        && !prod.contains("Weak<libsql::Database>")
    {
        emit(
            ctx,
            findings,
            "SCHED-SARGABLE-DATETIME-AND-ACTIVE-REVOCATION-R205-FC-003",
            Severity::High,
            "consent_expiration must memoize schema readiness per Weak<libsql::Database>",
        );
        return;
    }
    if (ctx.norm.ends_with("routes/staging_publications.rs")
        || ctx.norm.contains("r205_fc/staging_publications.rs"))
        && prod.contains("fn flip_all_pending_publications")
        && !prod.contains("approve_all_pending_publications")
    {
        emit(
            ctx,
            findings,
            "STAGING-BATCH-PUBLICATIONS-TX-R205-FC-004",
            Severity::High,
            "flip_all_pending_publications must use single-SQL approve_all_pending_publications / reject_all_pending_publications",
        );
        return;
    }
    if (ctx.norm.ends_with("staging_publications/orcid.rs")
        || ctx.norm.contains("r205_fc/orcid_sync.rs"))
        && prod.contains("fn sync_orcid_works")
        && !prod.contains("stage_publications_batch")
    {
        emit(
            ctx,
            findings,
            "STAGING-BATCH-PUBLICATIONS-TX-R205-FC-004",
            Severity::High,
            "sync_orcid_works must batch-stage works atomically via stage_publications_batch",
        );
        return;
    }
    if (ctx.norm.ends_with("usecases/scores.rs") || ctx.norm.contains("r205_fc/scores.rs"))
        && prod.contains("fn apply_dp_perturbation")
        && !prod.contains("if raw.is_finite()")
    {
        emit(
            ctx,
            findings,
            "SCORE-DP-FINITE-AND-IOS-CAMERA-QUEUE-R205-FC-005",
            Severity::High,
            "apply_dp_perturbation must sanitize non-finite inputs before fl_dp::l2_clip",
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
            check_round205_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r205_fc_rules_positive_and_negative() {
        assert!(run(
            "relocated/r205_fc/EnvironmentSensorManager.swift",
            "func sampleZeroPixelCameraLight() async {}\n"
        )
        .iter()
        .any(|f| f.rule_code == "SCORE-DP-FINITE-AND-IOS-CAMERA-QUEUE-R205-FC-005"));
        assert!(run("relocated/r205_fc/EnvironmentSensorManager.swift", "func sampleZeroPixelCameraLight() { cameraQueue; CameraStopGate; deactivateLowLatencyAudio() }\n")
            .iter().all(|f| !f.rule_code.contains("R205-FC")));

        assert!(run(
            "relocated/r205_fc/sync_orchestrator.rs",
            "fn is_due() -> bool { true }\n"
        )
        .iter()
        .any(|f| f.rule_code == "SYNC-ORCHESTRATOR-CADENCE-AND-BATCH-R205-FC-001"));
        assert!(run(
            "relocated/r205_fc/sync_orchestrator.rs",
            "fn is_due() -> bool { parse_sync_utc_timestamp() }\n"
        )
        .iter()
        .all(|f| !f.rule_code.contains("R205-FC")));

        assert!(run(
            "relocated/r205_fc/webhook_repo.rs",
            "async fn store_webhook_events_batch() {}\n"
        )
        .iter()
        .any(|f| f.rule_code == "WEBHOOK-MULTIROW-RETURNING-BATCH-R205-FC-002"));
        assert!(run("relocated/r205_fc/webhook_repo.rs", "async fn store_webhook_events_batch() { build_webhook_multirow_insert_sql(); \"RETURNING event_id\" }\n")
            .iter().all(|f| !f.rule_code.contains("R205-FC")));

        assert!(run(
            "relocated/r205_fc/api_key_job.rs",
            "fn q() { let _ = \"SELECT 1 FROM api_keys WHERE created_at < ?\"; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "SCHED-SARGABLE-DATETIME-AND-ACTIVE-REVOCATION-R205-FC-003"));
        assert!(run(
            "relocated/r205_fc/consent_expiration.rs",
            "fn ensure_columns() {}\n"
        )
        .iter()
        .any(|f| f.rule_code == "SCHED-SARGABLE-DATETIME-AND-ACTIVE-REVOCATION-R205-FC-003"));
        assert!(run(
            "relocated/r205_fc/consent_expiration.rs",
            "fn ensure_columns(w: Weak<libsql::Database>) {}\n"
        )
        .iter()
        .all(|f| !f.rule_code.contains("R205-FC")));

        assert!(run(
            "relocated/r205_fc/staging_publications.rs",
            "fn flip_all_pending_publications() {}\n"
        )
        .iter()
        .any(|f| f.rule_code == "STAGING-BATCH-PUBLICATIONS-TX-R205-FC-004"));
        assert!(run(
            "relocated/r205_fc/orcid_sync.rs",
            "fn sync_orcid_works() {}\n"
        )
        .iter()
        .any(|f| f.rule_code == "STAGING-BATCH-PUBLICATIONS-TX-R205-FC-004"));
        assert!(run(
            "relocated/r205_fc/scores.rs",
            "fn apply_dp_perturbation() {}\n"
        )
        .iter()
        .any(|f| f.rule_code == "SCORE-DP-FINITE-AND-IOS-CAMERA-QUEUE-R205-FC-005"));
    }
}
