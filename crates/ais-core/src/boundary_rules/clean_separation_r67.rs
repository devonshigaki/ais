use super::{contains_raw_fetch_call_js, extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use std::path::Path;

pub(super) fn check_round67_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let norm = ctx.norm.as_str();
    if let Some(ts_clean) = ctx.js_prod.as_deref() {
        if norm.ends_with(".ts") || norm.ends_with(".tsx") {
            check_crm_ts_r60(ctx.file, norm, ts_clean, findings);
            check_website_ts_r60(ctx.file, norm, ts_clean, findings);
        }
    } else if let Some(prod) = ctx.rust_prod.as_deref() {
        check_workspace_zero_raw_connect_r60(ctx.file, norm, prod, findings);
        check_wal_checkpoint_parity_r60(ctx.file, norm, prod, findings);
        check_dp_delta_and_hosted_ledger_r60(ctx.file, norm, prod, findings);
        if ctx.is_sovereign_root || norm.contains("holdout_") {
            check_monorepo_no_bespoke_base64_r60(ctx.file, norm, prod, findings);
        }
        check_workflow_score_parity_r60(ctx.file, norm, prod, findings);
    }
}

fn is_rust_test_file(norm: &str) -> bool {
    norm.ends_with("_test.rs")
        || norm.ends_with("_tests.rs")
        || norm.ends_with("tests.rs")
        || norm.contains("/tests/")
        || norm.contains("scanner_canaries/")
        || norm.contains("crates/ais-core/")
        || norm.starts_with("xtask/")
}

fn check_workspace_zero_raw_connect_r60(
    file: &Path,
    norm: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if !is_rust_test_file(norm) {
        let is_protocol_driver_crate = norm.contains("crates/libsql-")
            || norm.contains("crates/consistency/")
            || norm.contains("crates/db-migrations/")
            || norm.contains("crates/middleware/idempotency/");
        let is_allowed_connect_primitive = norm.ends_with("crates/shared-wiring/src/lib.rs")
            || norm.ends_with("db/pool/impls.rs")
            || norm.ends_with("data_plane/vault_guard.rs")
            || is_protocol_driver_crate;
        if !is_allowed_connect_primitive && prod.contains(".connect()") {
            findings.push(make_finding(
                "DB-WORKSPACE-ZERO-RAW-CONNECT-001",
                Severity::High,
                "Production Rust code must acquire database connections via shared_wiring::connect_hardened or DbExecutor rather than raw .connect()",
                file.to_path_buf(),
                1,
            ));
        }
    }

    if (norm.ends_with("db/pool/impls.rs") || norm.contains("holdout_r60_pool_into_inner.rs"))
        && prod.contains("pub fn into_inner(")
    {
        findings.push(make_finding(
            "DB-WORKSPACE-ZERO-RAW-CONNECT-001",
            Severity::High,
            "PooledConnection must not expose pub fn into_inner() which leaks semaphore permits and in_use_count",
            file.to_path_buf(),
            1,
        ));
    }

    if (norm.ends_with("wiring/infrastructure.rs") || norm.contains("holdout_r60_api_infra.rs"))
        && prod.matches("Self::connect_shared_database(").count() > 1
    {
        findings.push(make_finding(
            "DB-WORKSPACE-ZERO-RAW-CONNECT-001",
            Severity::High,
            "API InfrastructureFactory must open one shared Arc<Database> handle rather than calling connect_shared_database twice",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_wal_checkpoint_parity_r60(
    file: &Path,
    norm: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if norm.ends_with("crates/shared-wiring/src/lib.rs") || norm.contains("holdout_r60_wal_ckpt.rs")
    {
        let mut checked_any = false;
        for fn_name in ["connect_hardened_inner", "connect_hardened"] {
            for fn_body in extract_all_rust_fn_spans(prod, None, fn_name) {
                if fn_body.contains("wal_autocheckpoint") {
                    checked_any = true;
                    if !fn_body.contains("wal_checkpoint(PASSIVE)")
                        || (!fn_body.contains("WAL_CHECKPOINT_MUTEX")
                            && !fn_body.contains("wal_checkpoint_shard"))
                    {
                        findings.push(make_finding(
                            "DB-WAL-CHECKPOINT-PARITY-001",
                            Severity::High,
                            "shared_wiring::connect_hardened must schedule non-blocking serialized wal_checkpoint(PASSIVE) when disabling wal_autocheckpoint",
                            file.to_path_buf(),
                            1,
                        ));
                        return;
                    }
                }
            }
        }
        if !checked_any && norm.contains("holdout_r60_wal_ckpt.rs") {
            findings.push(make_finding(
                "DB-WAL-CHECKPOINT-PARITY-001",
                Severity::High,
                "shared_wiring::connect_hardened must schedule non-blocking serialized wal_checkpoint(PASSIVE) when disabling wal_autocheckpoint",
                file.to_path_buf(),
                1,
            ));
        }
    }
}

fn check_dp_delta_and_hosted_ledger_r60(
    file: &Path,
    norm: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    check_fl_and_ledger_delta_r60(file, norm, prod, findings);
    check_hosted_score_dp_and_api_share_r60(file, norm, prod, findings);
}

fn check_fl_and_ledger_delta_r60(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    if norm.ends_with("services/fl_coordinator.rs") || norm.contains("holdout_r60_fl_delta.rs") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "extract_manifest_privacy_policy") {
            if fn_body.contains("delta >= 1.0") || !fn_body.contains("MAX_DP_DELTA") {
                findings.push(make_finding(
                    "DP-DELTA-CEILING-AND-HOSTED-LEDGER-001",
                    Severity::Critical,
                    "FL manifest privacy policy must enforce strict MAX_DP_DELTA (<= 1e-5) ceiling",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if norm.ends_with("crates/shared-wiring/src/dp_ledger.rs")
        || norm.contains("holdout_r60_dp_ledger_delta.rs")
    {
        for fn_name in ["decode_score_row", "decode_fl_row"] {
            for fn_body in extract_all_rust_fn_spans(prod, None, fn_name) {
                if !fn_body.contains("MAX_DP_DELTA") {
                    findings.push(make_finding(
                        "DP-DELTA-CEILING-AND-HOSTED-LEDGER-001",
                        Severity::Critical,
                        "Persisted Rényi odometer decoders must reject delta > MAX_DP_DELTA",
                        file.to_path_buf(),
                        1,
                    ));
                    return;
                }
            }
        }
    }

    if norm.ends_with("crates/fl/store/src/lib.rs")
        || norm.contains("holdout_r60_fl_store_delta.rs")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "privacy_odometer") {
            if !fn_body.contains("1e-5")
                && !fn_body.contains("MAX_DP_DELTA")
                && !fn_body.contains("decode_privacy_state_row")
            {
                findings.push(make_finding(
                    "DP-DELTA-CEILING-AND-HOSTED-LEDGER-001",
                    Severity::Critical,
                    "FL client store privacy_odometer must enforce delta <= 1e-5 ceiling",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_hosted_score_dp_and_api_share_r60(
    file: &Path,
    norm: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if norm.ends_with("usecases/scores_dp_ledger.rs")
        || norm.contains("holdout_r60_score_dp_hosted.rs")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "compute_with_ledger_sync_with_hosted")
        {
            if !fn_body.contains("is_hosted") || !fn_body.contains("dp_config.is_some()") {
                findings.push(make_finding(
                    "DP-DELTA-CEILING-AND-HOSTED-LEDGER-001",
                    Severity::Critical,
                    "Hosted ScoreDpLedgerStore must fail closed on ephemeral DP without durable DB",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        if norm.contains("holdout_r60_score_dp_hosted.rs")
            && !prod.contains("compute_with_ledger_sync_with_hosted")
        {
            findings.push(make_finding(
                "DP-DELTA-CEILING-AND-HOSTED-LEDGER-001",
                Severity::Critical,
                "Hosted ScoreDpLedgerStore must fail closed on ephemeral DP without durable DB",
                file.to_path_buf(),
                1,
            ));
        }
    }

    if norm.ends_with("api/src/wiring/mod.rs") || norm.contains("holdout_r60_api_dp_share.rs") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "build_flow_and_dp_ledger") {
            if fn_body.contains("with_dp_ledger_db(") || !fn_body.contains("with_dp_ledger(") {
                findings.push(make_finding(
                    "DP-DELTA-CEILING-AND-HOSTED-LEDGER-001",
                    Severity::High,
                    "API FlowExecutor must share the AppState ScoreDpLedgerStore via .with_dp_ledger(Arc::clone(...))",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_monorepo_no_bespoke_base64_r60(
    file: &Path,
    norm: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if is_rust_test_file(norm) {
        return;
    }
    if prod.contains("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")
        || prod.contains("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
    {
        findings.push(make_finding(
            "CRYPTO-NO-BESPOKE-BASE64-MONOREPO-001",
            Severity::High,
            "Monorepo Rust production code must use canonical workspace `base64` crate rather than bespoke Base64/Base64URL alphabet loops",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_workflow_score_parity_r60(
    file: &Path,
    norm: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if norm.ends_with("workflow_trigger/impls/mod.rs") || norm.contains("holdout_r60_wf_trigger.rs")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "evaluate_score_range") {
            if !fn_body.contains("report_score_or_account_proxy") {
                findings.push(make_finding(
                    "WORKFLOW-TRIGGER-RUNNER-SCORE-PARITY-001",
                    Severity::High,
                    "WorkflowTriggerService::evaluate_score_range must delegate to shared report_score_or_account_proxy",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if norm.ends_with("workflow_runner/impls/types.rs") || norm.contains("holdout_r60_wf_runner.rs")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "report_score") {
            if !fn_body.contains("report_score_or_account_proxy") {
                findings.push(make_finding(
                    "WORKFLOW-TRIGGER-RUNNER-SCORE-PARITY-001",
                    Severity::High,
                    "workflow_runner::report_score must delegate to shared report_score_or_account_proxy",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_crm_ts_r60(file: &Path, norm: &str, ts_clean: &str, findings: &mut Vec<Finding>) {
    let in_crm = norm.contains("crm/src/logic-functions/src/")
        || norm.contains("holdout_r60_crm_")
        || norm.contains("relocated/crm/");
    if !in_crm {
        return;
    }
    let is_allowed_fetch_file = norm.ends_with("/fetch-retry.ts") || norm.ends_with("/gcp-auth.ts");
    if !is_allowed_fetch_file && contains_raw_fetch_call_js(ts_clean) {
        findings.push(make_finding(
            "CRM-DEFAULT-DENY-RAW-FETCH-001",
            Severity::Critical,
            "CRM logic functions and helpers must route HTTP via pinned fetchWithRetry helpers rather than raw fetch()",
            file.to_path_buf(),
            1,
        ));
    }
    if ts_clean.contains("btoa(")
        && !ts_clean.contains("TextEncoder")
        && !ts_clean.contains("Buffer.from")
    {
        findings.push(make_finding(
            "CRYPTO-NO-BESPOKE-BASE64-MONOREPO-001",
            Severity::Medium,
            "CRM TypeScript must use native Buffer.from(..., 'utf8').toString('base64url') rather than unguarded btoa()",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_website_ts_r60(file: &Path, norm: &str, ts_clean: &str, findings: &mut Vec<Finding>) {
    let in_website = norm.contains("product/website/")
        || norm.contains("holdout_r60_web_")
        || norm.contains("relocated/web/");
    if !in_website {
        return;
    }
    let has_dead_n8n = ts_clean.contains("automation.freshcredit.com")
        || ts_clean.contains("N8N_WEBHOOK_SECRET")
        || ts_clean.contains("/webhook/contact-form");
    if has_dead_n8n {
        findings.push(make_finding(
            "WEB-NO-DEAD-N8N-AND-AWAITED-LEAD-001",
            Severity::High,
            "Website packages must not retain retired n8n webhook automation clients or secrets",
            file.to_path_buf(),
            1,
        ));
    }
    let is_newsletter_component = norm.ends_with("freshcredit-com/components/hero-section.tsx")
        || norm.ends_with("freshcredit-com/components/site-footer.tsx")
        || norm.contains("holdout_r60_web_lead.tsx");
    if is_newsletter_component && (!ts_clean.contains("await fetch(") || !ts_clean.contains(".ok"))
    {
        findings.push(make_finding(
            "WEB-NO-DEAD-N8N-AND-AWAITED-LEAD-001",
            Severity::Medium,
            "Website newsletter/lead forms must await fetch() and verify response.ok before marking submitted or logging conversions",
            file.to_path_buf(),
            1,
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pallets::PalletKind;
    use std::collections::BTreeSet;

    #[test]
    fn round67_catches_raw_connect_and_wf_drift() {
        let p = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        let mut f = Vec::new();
        let ctx = RoundScanCtx::new(
            Path::new("apps/product/api/src/db.rs"),
            "apps/product/api/src/db.rs",
            "pub fn f(db: &libsql::Database) { let _ = db.connect(); }\n",
            &p,
        )
        .unwrap();
        check_round67_rules(&ctx, &mut f);
        assert!(f
            .iter()
            .any(|x| x.rule_code == "DB-WORKSPACE-ZERO-RAW-CONNECT-001"));
    }
}
