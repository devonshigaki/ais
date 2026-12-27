use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round211_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
        || super::should_ignore_fc_path(&ctx.norm, false)
    {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if check_scheduler_datetime_r211(ctx, prod, findings)
        || check_scheduler_json_fk_env_r211(ctx, prod, findings)
    {
        return;
    }
    check_revery_fair_refresh_r211(ctx, prod, findings);
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

const SCHEDULER_EPOCH_ALLOWLIST: &[&str] = &["ttl_cleanup.rs", "operations.rs"];

fn has_raw_scheduler_timestamp_inequality(prod: &str) -> bool {
    [
        "AND created_at > ?",
        "WHERE created_at > ?",
        "AND a.created_at > ?",
        "WHERE settlement_date <= ?",
        "WHERE initiated_at <= ?",
        "last_retry_at < ?",
        "AND created_at < ?",
        "WHERE last_synced_at < ?",
        "WHERE resolved_at >= ?",
        "WHERE created_at >= ?",
    ]
    .iter()
    .any(|needle| prod.contains(needle))
}

fn check_scheduler_datetime_r211(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) -> bool {
    let is_scheduler_job = ctx.norm.contains("apps/product/scheduler/src/jobs/")
        || ctx.norm.contains("r211_fc/scheduler_dt.rs");
    if is_scheduler_job
        && !SCHEDULER_EPOCH_ALLOWLIST
            .iter()
            .any(|ok| ctx.norm.ends_with(ok))
        && has_raw_scheduler_timestamp_inequality(prod)
    {
        emit(
            ctx,
            findings,
            "SCHEDULER-SARGABLE-DATETIME-AND-COALESCE-SYNC-R211-FC-001",
            Severity::Critical,
            "Scheduler TEXT timestamp filters must use SARGable datetime(...) bounds (and COALESCE(last_synced_at, created_at) for nullable sync timestamps)",
        );
        return true;
    }
    false
}

fn check_scheduler_json_fk_env_r211(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) -> bool {
    if (ctx
        .norm
        .ends_with("scheduler/src/jobs/security_response/impls.rs")
        || ctx.norm.ends_with("scheduler/src/jobs/webhook_retry.rs")
        || ctx.norm.contains("r211_fc/scheduler_in.rs"))
        && prod.contains("IN ({placeholders})")
    {
        emit(
            ctx,
            findings,
            "SCHEDULER-JSON-EACH-FK-USERID-AND-ENV-TTL-R211-FC-002",
            Severity::High,
            "Scheduler batch queries must use static json_each(?...) instead of dynamic IN ({placeholders}) expansion",
        );
        return true;
    }
    if (ctx
        .norm
        .ends_with("scheduler/src/jobs/secret_exposure_scanner.rs")
        || ctx.norm.contains("r211_fc/secret_scanner.rs"))
        && prod.contains("secret-scanning/alerts?state=open")
        && (!prod.contains("per_page=100") || !prod.contains("in_app_notifications"))
    {
        emit(
            ctx,
            findings,
            "SCHEDULER-JSON-EACH-FK-USERID-AND-ENV-TTL-R211-FC-002",
            Severity::High,
            "secret_exposure_scanner must paginate GitHub alerts (per_page=100) and deliver alerts to in_app_notifications using resolved user_id",
        );
        return true;
    }
    if (ctx.norm.ends_with("scheduler/src/jobs/api_key_rotation.rs")
        || ctx.norm.contains("r211_fc/api_key_rotation.rs"))
        && prod.contains("fn batch_insert_expiring_notifications")
        && !prod.contains("in_app_notifications")
    {
        emit(
            ctx,
            findings,
            "SCHEDULER-JSON-EACH-FK-USERID-AND-ENV-TTL-R211-FC-002",
            Severity::High,
            "api_key_rotation must write expiring-key alerts to in_app_notifications using resolved user_profile.id",
        );
        return true;
    }
    if (ctx
        .norm
        .ends_with("scheduler/src/jobs/idempotency_cleanup.rs")
        || ctx
            .norm
            .ends_with("scheduler/src/jobs/rate_limit_cleanup.rs")
        || ctx.norm.contains("r211_fc/ttl_job.rs"))
        && prod.contains("TtlCleanupConfig::default()")
    {
        emit(
            ctx,
            findings,
            "SCHEDULER-JSON-EACH-FK-USERID-AND-ENV-TTL-R211-FC-002",
            Severity::Medium,
            "Scheduler TTL cleanup jobs must use TtlCleanupConfig::from_env() to avoid config split-brain with TtlCleanupJobImpl",
        );
        return true;
    }
    false
}

fn check_revery_fair_refresh_r211(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx
        .norm
        .ends_with("scheduler/src/jobs/revery_scores_refresh.rs")
        || ctx.norm.contains("r211_fc/revery_refresh.rs"))
        && prod.contains("fn query_verified_consumers")
        && (!prod.contains("ORDER BY COALESCE(datetime(updated_at)")
            || !prod.contains("LIMIT ?1")
            || !prod.contains("batch_check_shredded_vaults")
            || !prod.contains("RETURNING id")
            || !prod.contains("chunks(4)"))
    {
        emit(
            ctx,
            findings,
            "SCHEDULER-REVERY-FAIR-ROTATION-AND-BATCH-CUSTODY-R211-FC-003",
            Severity::High,
            "revery_scores_refresh must order oldest-first with SQL LIMIT ?1, batch-prefilter shredded vaults, use RETURNING id, and bound concurrency to chunks(4)",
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
            check_round211_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r211_fc_rules_positive_and_negative() {
        assert!(run(
            "relocated/r211_fc/scheduler_dt.rs",
            "fn q() { let s = \"WHERE created_at > ?\"; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "SCHEDULER-SARGABLE-DATETIME-AND-COALESCE-SYNC-R211-FC-001"));
        assert!(run(
            "relocated/r211_fc/scheduler_in.rs",
            "fn q() { let s = \"WHERE ip_address IN ({placeholders})\"; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "SCHEDULER-JSON-EACH-FK-USERID-AND-ENV-TTL-R211-FC-002"));
        assert!(run(
            "relocated/r211_fc/revery_refresh.rs",
            "async fn query_verified_consumers() {}\n"
        )
        .iter()
        .any(|f| f.rule_code == "SCHEDULER-REVERY-FAIR-ROTATION-AND-BATCH-CUSTODY-R211-FC-003"));
        assert!(run(
            "relocated/r211_fc/ttl_job.rs",
            "fn run() { let _ = TtlCleanupConfig::default(); }\n"
        )
        .iter()
        .any(|f| f.rule_code == "SCHEDULER-JSON-EACH-FK-USERID-AND-ENV-TTL-R211-FC-002"));
        assert!(run(
            "relocated/r211_fc/scheduler_dt.rs",
            "fn q() { let s = \"WHERE created_at >= datetime(?1, '-1 day') AND datetime(created_at) > datetime(?1)\"; }\n"
        )
        .is_empty());
    }
}
