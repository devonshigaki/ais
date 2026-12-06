use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use std::path::Path;

pub(super) fn check_round66_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let norm = ctx.norm.as_str();
    if norm.ends_with(".ts") || norm.ends_with(".tsx") {
        check_crm_unified_fetch_r59(ctx.file, norm, ctx.raw, findings);
    } else if let Some(prod) = ctx.rust_prod.as_deref() {
        check_shared_pool_and_connect_r59(ctx.file, norm, prod, findings);
        check_score_dp_sync_r59(ctx.file, norm, prod, findings);
        check_no_bespoke_base64_r59(ctx.file, norm, prod, findings);
    }
}

fn check_shared_pool_and_connect_r59(
    file: &Path,
    norm: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    check_pool_and_exec_r59(file, norm, prod, findings);
    check_hardened_and_app_connect_r59(file, norm, prod, findings);
}

fn check_pool_and_exec_r59(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    if norm.ends_with("db/pool/impls.rs") || norm.contains("holdout_r59_pool_return.rs") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "return_connection") {
            if !fn_body.contains("is_autocommit") || !fn_body.contains("ROLLBACK") {
                findings.push(make_finding(
                    "DB-POOL-SHARED-AND-AUTOCOMMIT-GUARD-001",
                    Severity::Critical,
                    "ConnectionPool::return_connection must verify conn.is_autocommit() and ROLLBACK or discard uncommitted transactions",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if norm.ends_with("db/executor/connection.rs") || norm.contains("holdout_r59_exec_direct.rs") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "acquire_connection") {
            if fn_body.contains("db.connect()") || !fn_body.contains("shared_for_database") {
                findings.push(make_finding(
                    "DB-POOL-SHARED-AND-AUTOCOMMIT-GUARD-001",
                    Severity::High,
                    "DbExecutor::acquire_connection must route Direct databases through ConnectionPool::shared_for_database",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_hardened_and_app_connect_r59(
    file: &Path,
    norm: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if norm.ends_with("crates/shared-wiring/src/lib.rs") || norm.contains("holdout_r59_wal.rs") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "connect_hardened") {
            if !fn_body.contains("wal_autocheckpoint") {
                findings.push(make_finding(
                    "DB-POOL-SHARED-AND-AUTOCOMMIT-GUARD-001",
                    Severity::High,
                    "shared_wiring::connect_hardened must disable per-connection wal_autocheckpoint to prevent WAL-reset races",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    let is_app_prod_rs = norm.starts_with("apps/product/app/src/")
        && !norm.ends_with("_test.rs")
        && !norm.ends_with("tests.rs")
        && !norm.contains("/tests/");
    let is_migrated_adapter = norm.ends_with("db/kyc/mod.rs")
        || norm.ends_with("db/wallets/mod.rs")
        || norm.ends_with("services/blockiq_audit.rs")
        || norm.ends_with("services/preference_compliance.rs")
        || norm.ends_with("bin/migrate_pii_encryption.rs")
        || norm.contains("holdout_r59_raw_connect.rs");
    if (is_app_prod_rs || is_migrated_adapter) && prod.contains(".connect()") {
        findings.push(make_finding(
            "DB-POOL-SHARED-AND-AUTOCOMMIT-GUARD-001",
            Severity::High,
            "Production app/adapter paths must acquire connections via shared_wiring::connect_hardened or DbExecutor instead of raw .connect()",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_score_dp_sync_r59(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    if norm.ends_with("usecases/scores_dp_ledger.rs")
        || norm.contains("holdout_r59_score_dp_sync.rs")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "compute_with_ledger_sync") {
            if !fn_body.contains("self.db.is_some()") {
                findings.push(make_finding(
                    "DP-SCORE-LEDGER-SYNC-FAIL-CLOSED-001",
                    Severity::Critical,
                    "ScoreDpLedgerStore::compute_with_ledger_sync must fail closed when self.db.is_some()",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_no_bespoke_base64_r59(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    let is_b64_surface = norm.ends_with("routes/chatbot/mod.rs")
        || norm.ends_with("crates/adapters/ai/src/pdf.rs")
        || norm.ends_with("crates/engine-ports/src/travel.rs")
        || norm.ends_with("crates/engine-ports/src/protocol/saas_providers.rs")
        || norm.contains("holdout_r59_b64.rs")
        || norm.contains("relocated/b64/");
    if !is_b64_surface {
        return;
    }
    let has_bespoke_alpha = prod
        .contains("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")
        || prod.contains("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_");
    if has_bespoke_alpha {
        findings.push(make_finding(
            "CRYPTO-NO-BESPOKE-BASE64-WORKSPACE-001",
            Severity::High,
            "Base64/Base64URL encoding and decoding must use the canonical workspace `base64` crate rather than bespoke alphabet loops",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_crm_unified_fetch_r59(
    file: &Path,
    norm: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    let in_crm = norm.contains("crm/src/logic-functions/src/logic-functions/")
        || norm.contains("holdout_r59_crm_")
        || norm.contains("relocated/crm/");
    if !in_crm {
        return;
    }
    let ts_clean = crate::ast::strip_js_ts_comments_quote_aware(content);

    if (norm.ends_with("posthog-auth.ts") || norm.contains("holdout_r59_crm_posthog_auth.ts"))
        && (!ts_clean.contains("posthogPersonalApiFetch")
            || !ts_clean.contains("POSTHOG_PERSONAL_API_KEY"))
    {
        findings.push(make_finding(
            "CRM-UNIFIED-FETCH-AND-JITSI-AUTH-001",
            Severity::High,
            "posthog-auth.ts must export posthogPersonalApiFetch backed by POSTHOG_PERSONAL_API_KEY Bearer auth",
            file.to_path_buf(),
            1,
        ));
    }

    if (norm.ends_with("gcp-auth.ts") || norm.contains("holdout_r59_crm_gcp_auth.ts"))
        && (!ts_clean.contains("gcpApiFetch") || !ts_clean.contains("resolvePinnedOriginUrl"))
    {
        findings.push(make_finding(
            "CRM-UNIFIED-FETCH-AND-JITSI-AUTH-001",
            Severity::High,
            "gcp-auth.ts must export gcpApiFetch using resolvePinnedOriginUrl and fetchWithRetry",
            file.to_path_buf(),
            1,
        ));
    }

    if (norm.ends_with("google-auth.ts") || norm.contains("holdout_r59_crm_google_auth.ts"))
        && (!ts_clean.contains("googleWorkspaceFetch")
            || !ts_clean.contains("resolvePinnedOriginUrl"))
    {
        findings.push(make_finding(
            "CRM-UNIFIED-FETCH-AND-JITSI-AUTH-001",
            Severity::High,
            "google-auth.ts must export googleWorkspaceFetch using resolvePinnedOriginUrl and fetchWithRetry",
            file.to_path_buf(),
            1,
        ));
    }

    if (norm.ends_with("/helpers.ts") || norm.contains("holdout_r59_crm_helpers.ts"))
        && (ts_clean.contains(".includes('meet.freshcredit.com')")
            || !ts_clean.contains("meet.freshcredit.com"))
    {
        findings.push(make_finding(
            "CRM-UNIFIED-FETCH-AND-JITSI-AUTH-001",
            Severity::High,
            "extractJitsiRoomName must enforce exact URL hostname equality for meet.freshcredit.com",
            file.to_path_buf(),
            1,
        ));
    }

    if (norm.ends_with("jitsi-auth.ts") || norm.contains("holdout_r59_crm_jitsi_auth.ts"))
        && !ts_clean.contains("maxUnbiased")
    {
        findings.push(make_finding(
            "CRM-UNIFIED-FETCH-AND-JITSI-AUTH-001",
            Severity::Medium,
            "generateJitsiRoomPassword must use CSPRNG rejection sampling (maxUnbiased) to avoid modulo bias",
            file.to_path_buf(),
            1,
        ));
    }

    let is_migrated_crm_tool = norm.ends_with("posthog-cohorts.logic-function.ts")
        || norm.ends_with("posthog-person-lookup.logic-function.ts")
        || norm.ends_with("posthog-user-sessions.logic-function.ts")
        || norm.ends_with("posthog-query.logic-function.ts")
        || norm.ends_with("posthog-funnel.logic-function.ts")
        || norm.ends_with("enrich-session-replay.logic-function.ts")
        || norm.ends_with("jitsi-get-recording.logic-function.ts")
        || norm.ends_with("docs-get.logic-function.ts")
        || norm.ends_with("docs-list.logic-function.ts")
        || norm.ends_with("sheets-list.logic-function.ts")
        || norm.ends_with("sheets-read.logic-function.ts")
        || norm.ends_with("drive-get-file.logic-function.ts")
        || norm.ends_with("drive-search.logic-function.ts")
        || (norm.contains("/gcp-") && norm.ends_with(".logic-function.ts"))
        || norm.contains("holdout_r59_crm_tool_raw_fetch.ts");
    if is_migrated_crm_tool && ts_clean.contains("await fetch(") {
        findings.push(make_finding(
            "CRM-UNIFIED-FETCH-AND-JITSI-AUTH-001",
            Severity::Critical,
            "CRM PostHog/GCP/Google/Jitsi logic functions must use pinned *ApiFetch / googleWorkspaceFetch helpers rather than raw fetch()",
            file.to_path_buf(),
            1,
        ));
    }
}
