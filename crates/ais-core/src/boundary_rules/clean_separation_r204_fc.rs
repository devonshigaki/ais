use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round204_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
    {
        return;
    }
    if check_web_and_ios_r204(ctx, findings) || super::should_ignore_fc_path(&ctx.norm, false) {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if check_batch_and_sched_r204(ctx, prod, findings) {
        return;
    }
    check_stat_and_detail_r204(ctx, prod, findings);
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_web_and_ios_r204(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) -> bool {
    let raw = ctx.raw;
    if (ctx.norm.ends_with("static/js/libsql-browser-opfs.js")
        || ctx.norm.contains("r204_fc/libsql-browser-opfs.js"))
        && raw.contains("function getSessionEncryptionKey")
        && (!raw.contains("sessionEncryptionKeyUserId")
            || !raw.contains("sessionEncryptionKeyPromise")
            || !raw.contains("resetSessionEncryptionKeyCache"))
    {
        emit(ctx, findings, "WEB-OPFS-KEY-USER-SCOPE-AND-SINGLEFLIGHT-R204-FC-001", Severity::Critical, "OPFS getSessionEncryptionKey must scope cache to userId, coalesce inflight requests, and reset on closeDatabase");
        return true;
    }
    if (ctx.norm.ends_with("Bridge/BridgeHandler.swift")
        || ctx.norm.contains("r204_fc/BridgeHandler.swift"))
        && raw.contains("func presentOAuthPopup")
        && (!raw.contains("withTaskCancellationHandler")
            || !raw.contains("prevManager?.finish(.cancelled)"))
    {
        emit(ctx, findings, "MOB-IOS-BRIDGE-OAUTH-PLAID-CANCEL-R204-FC-005", Severity::High, "BridgeHandler OAuth/Plaid continuations must cancel superseded managers and handle task cancellation");
        return true;
    }
    false
}

fn check_batch_and_sched_r204(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) -> bool {
    if (ctx.norm.ends_with("routes/sharing/p2p_signals.rs")
        || ctx.norm.contains("r204_fc/p2p_signals.rs"))
        && prod.contains("fn get_share_signals")
        && !prod.contains("mark_signals_consumed_batch")
    {
        emit(
            ctx,
            findings,
            "P2P-SIGNAL-AND-WEBHOOK-BATCH-PERSIST-R204-FC-002",
            Severity::High,
            "get_share_signals must batch-consume signals via mark_signals_consumed_batch",
        );
        return true;
    }
    if (ctx.norm.ends_with("routes/webhooks/handlers.rs")
        || ctx.norm.contains("r204_fc/webhook_handlers.rs"))
        && (prod.contains("fn persist_brevo_events") || prod.contains("fn persist_sendgrid_events"))
        && !prod.contains("store_webhook_events_batch")
    {
        emit(
            ctx,
            findings,
            "P2P-SIGNAL-AND-WEBHOOK-BATCH-PERSIST-R204-FC-002",
            Severity::High,
            "Brevo/SendGrid batch webhooks must persist atomically via store_webhook_events_batch",
        );
        return true;
    }
    if (ctx.norm.ends_with("jobs/sla_breach_notification.rs")
        || ctx.norm.contains("r204_fc/sla_job.rs"))
        && prod.contains("evaluate_ticket_breaches")
        && (!prod.contains("parse_ticket_utc_timestamp") || !prod.contains("unixepoch("))
    {
        emit(ctx, findings, "SCHED-SLA-SQL-DEADLINE-AND-DDL-MEMO-R204-FC-003", Severity::High, "sla_breach_notification must filter SLA deadlines in SQL using unixepoch() and parse SQLite space timestamps");
        return true;
    }
    if (ctx.norm.ends_with("jobs/settlement_status.rs")
        || ctx.norm.ends_with("jobs/plaid_freshness.rs")
        || ctx.norm.contains("r204_fc/sched_ddl_memo.rs"))
        && prod.contains("ensure_columns")
        && !prod.contains("Weak<libsql::Database>")
    {
        emit(
            ctx,
            findings,
            "SCHED-SLA-SQL-DEADLINE-AND-DDL-MEMO-R204-FC-003",
            Severity::High,
            "Scheduler jobs must memoize schema readiness per Weak<libsql::Database>",
        );
        return true;
    }
    false
}

fn check_stat_and_detail_r204(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("data_plane/pilot_calibration.rs")
        || ctx.norm.contains("r204_fc/pilot_calibration.rs"))
        && prod.contains("fn dedup_consented_cohort")
        && (!prod.contains("accum: HashMap<String, ([f64; 5], u64)>")
            || !prod.contains("v.is_finite() && *v >= 0.0"))
    {
        emit(ctx, findings, "STAT-PILOT-PERMUTATION-INVARIANT-AND-DETAIL-O1-R204-FC-004", Severity::High, "pilot_calibration must average per-subject vectors before l2_clip and filter negative ratio sentinels");
        return;
    }
    if (ctx.norm.ends_with("consumer/pages/applications.rs")
        || ctx.norm.contains("r204_fc/applications.rs"))
        && prod.contains("fn applications_page_detail")
        && !prod.contains("load_single_consumer_application")
    {
        emit(ctx, findings, "STAT-PILOT-PERMUTATION-INVARIANT-AND-DETAIL-O1-R204-FC-004", Severity::High, "applications_page_detail must hydrate only the matching engagement via load_single_consumer_application");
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
            check_round204_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r204_fc_rules() {
        assert!(run(
            "relocated/r204_fc/libsql-browser-opfs.js",
            "function getSessionEncryptionKey() {}\n"
        )
        .iter()
        .any(|f| f.rule_code == "WEB-OPFS-KEY-USER-SCOPE-AND-SINGLEFLIGHT-R204-FC-001"));
        assert!(run(
            "relocated/r204_fc/p2p_signals.rs",
            "fn get_share_signals() {}\n"
        )
        .iter()
        .any(|f| f.rule_code == "P2P-SIGNAL-AND-WEBHOOK-BATCH-PERSIST-R204-FC-002"));
        assert!(run(
            "relocated/r204_fc/applications.rs",
            "fn applications_page_detail() { load_single_consumer_application(); }\n"
        )
        .is_empty());
    }
}
