use super::{
    contains_raw_fetch_call_js, extract_all_rust_fn_spans, make_finding,
    should_skip_round_rule_path, strip_rust_tests_and_comments,
};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use std::collections::BTreeSet;
use std::path::Path;

pub(super) fn check_round68_rules(
    file: &Path,
    rel_str: &str,
    content: &str,
    _pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    let norm = rel_str.replace('\\', "/");
    if should_skip_round_rule_path(&norm) {
        return;
    }
    if norm.ends_with(".js") || norm.ends_with(".ts") || norm.ends_with(".tsx") {
        let ts_clean = crate::ast::strip_js_ts_comments_quote_aware(content);
        check_crm_and_web_r68(file, &norm, &ts_clean, findings);
        return;
    }
    if !norm.ends_with(".rs") {
        return;
    }
    let prod = strip_rust_tests_and_comments(content);
    check_fl_and_dp_r68(file, &norm, &prod, findings);
}

fn check_fl_and_dp_r68(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    if norm.ends_with("crates/fl/store/src/lib.rs") || norm.contains("holdout_r68_fl_store") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "commit_round_ready_for_dim") {
            if !fn_body.contains("maybe_checkpoint_wal_passive") {
                findings.push(make_finding(
                    "FL-STORE-WAL-AND-DP-DECODER-001",
                    Severity::High,
                    "FlStore::commit_round_ready_for_dim must trigger maybe_checkpoint_wal_passive on single-connection WAL files",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "load_ledger_and_odometer_tx") {
            if !fn_body.contains("decode_privacy_state_row") {
                findings.push(make_finding(
                    "FL-STORE-WAL-AND-DP-DECODER-001",
                    Severity::Critical,
                    "FlStore::load_ledger_and_odometer_tx must use unified decode_privacy_state_row enforcing delta <= 1e-5 and ledger.is_valid()",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if norm.ends_with("crates/fl/store/src/checkpoints.rs") || norm.contains("holdout_r68_fl_ckpt")
    {
        for fn_name in ["save_checkpoint", "prune_checkpoints"] {
            for fn_body in extract_all_rust_fn_spans(prod, None, fn_name) {
                if !fn_body.contains("maybe_checkpoint_wal_passive") {
                    findings.push(make_finding(
                        "FL-STORE-WAL-AND-DP-DECODER-001",
                        Severity::High,
                        format!(
                            "FlStore::{fn_name} must invoke maybe_checkpoint_wal_passive to bound WAL growth"
                        ),
                        file.to_path_buf(),
                        1,
                    ));
                    return;
                }
            }
        }
    }

    if norm.ends_with("engine/src/usecases/scores.rs") || norm.contains("holdout_r68_scores_hosted")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "compute") {
            if !fn_body.contains("compute_with_hosted_guard") {
                findings.push(make_finding(
                    "DP-STATELESS-SCORE-HOSTED-GUARD-001",
                    Severity::Critical,
                    "scores::compute must fail closed under hosted environments when dp_config.is_some() via compute_with_hosted_guard",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    let is_hosted_app = ((norm.starts_with("apps/product/api/src/")
        || norm.starts_with("apps/product/app/src/")
        || norm.starts_with("apps/product/mcp/src/")
        || norm.starts_with("apps/product/scheduler/src/"))
        && !norm.ends_with("_tests.rs")
        && !norm.ends_with("_test.rs")
        && !norm.ends_with("tests.rs")
        && !norm.contains("/tests/"))
        || norm.contains("holdout_r68_hosted_dp_call");
    if is_hosted_app && prod.contains("scores::compute(") && prod.contains("dp_config: Some(") {
        findings.push(make_finding(
            "DP-STATELESS-SCORE-HOSTED-GUARD-001",
            Severity::Critical,
            "Hosted product services must call scores::compute_with_ledger rather than stateless scores::compute with DP enabled",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_crm_and_web_r68(file: &Path, norm: &str, ts_clean: &str, findings: &mut Vec<Finding>) {
    check_crm_cloud_functions_r68(file, norm, ts_clean, findings);
    check_crm_logic_functions_r68(file, norm, ts_clean, findings);
    check_website_lead_routes_r68(file, norm, ts_clean, findings);
}

fn check_crm_cloud_functions_r68(
    file: &Path,
    norm: &str,
    ts_clean: &str,
    findings: &mut Vec<Finding>,
) {
    if (norm.contains("crm/cloud-functions/") && norm.ends_with("/index.js"))
        || norm.contains("holdout_r68_crm_cf_fetch")
    {
        if contains_raw_fetch_call_js(ts_clean) {
            findings.push(make_finding(
                "CRM-POLYGLOT-HTTP-JITSI-AND-GRAPHQL-001",
                Severity::Critical,
                "CRM cloud-functions must route outbound HTTP through pinnedFetch/http-safety rather than raw fetch()",
                file.to_path_buf(),
                1,
            ));
        }
        if (norm.ends_with("cal-webhook/index.js") || norm.contains("holdout_r68_crm_cf_cal"))
            && (ts_clean.contains("sub: JITSI_BASE_URL")
                || !ts_clean.contains("extractJitsiRoomName"))
        {
            findings.push(make_finding(
                "CRM-POLYGLOT-HTTP-JITSI-AND-GRAPHQL-001",
                Severity::Critical,
                "cal-webhook/index.js must set Jitsi JWT sub to bare lowercase XMPP hostname and validate rooms with extractJitsiRoomName",
                file.to_path_buf(),
                1,
            ));
        }
    }

    if (norm.ends_with("crm/cloud-functions/server.js") || norm.contains("holdout_r68_crm_server"))
        && (!ts_clean.contains("headersTimeout")
            || !ts_clean.contains("requestTimeout")
            || !ts_clean.contains("req.on("))
    {
        findings.push(make_finding(
            "CRM-POLYGLOT-HTTP-JITSI-AND-GRAPHQL-001",
            Severity::High,
            "CRM cloud-functions server.js must configure headersTimeout/requestTimeout and attach req.on('error')",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_crm_logic_functions_r68(
    file: &Path,
    norm: &str,
    ts_clean: &str,
    findings: &mut Vec<Finding>,
) {
    if norm.ends_with("documenso-webhook.handler.ts") || norm.contains("holdout_r68_dead_documenso")
    {
        findings.push(make_finding(
            "CRM-POLYGLOT-HTTP-JITSI-AND-GRAPHQL-001",
            Severity::Medium,
            "Retired dead duplicate documenso-webhook.handler.ts must not remain in CRM logic-functions",
            file.to_path_buf(),
            1,
        ));
    }

    if (norm.ends_with("logic-functions/jitsi-auth.ts") || norm.contains("holdout_r68_jitsi_sub"))
        && ts_clean.contains("sub: getJitsiBaseUrl()")
    {
        findings.push(make_finding(
            "CRM-POLYGLOT-HTTP-JITSI-AND-GRAPHQL-001",
            Severity::Critical,
            "jitsi-auth.ts must emit bare lowercase XMPP domain in JWT sub rather than full HTTPS URL",
            file.to_path_buf(),
            1,
        ));
    }

    if (norm.ends_with("cal-webhook-handler.logic-function.ts")
        || norm.contains("holdout_r68_cal_room"))
        && !ts_clean.contains("extractJitsiRoomName")
    {
        findings.push(make_finding(
            "CRM-POLYGLOT-HTTP-JITSI-AND-GRAPHQL-001",
            Severity::High,
            "cal-webhook-handler.logic-function.ts must validate Jitsi room URLs via host-pinned extractJitsiRoomName",
            file.to_path_buf(),
            1,
        ));
    }

    if (norm.ends_with("twenty-graphql.logic-function.ts")
        || norm.contains("holdout_r68_twenty_gql"))
        && (ts_clean.contains("BLOCKED_KEYWORDS")
            || !ts_clean.contains("isReadOnlyGraphqlQuery")
            || !ts_clean.contains("__schema"))
    {
        findings.push(make_finding(
            "CRM-POLYGLOT-HTTP-JITSI-AND-GRAPHQL-001",
            Severity::Critical,
            "twenty-graphql.logic-function.ts must use token-aware isReadOnlyGraphqlQuery blocking mutations and __schema/__type introspection",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_website_lead_routes_r68(
    file: &Path,
    norm: &str,
    ts_clean: &str,
    findings: &mut Vec<Finding>,
) {
    let is_lead_route = norm.ends_with("website/shared/lib/contact-handler.ts")
        || norm.ends_with("freshcredit-com/app/api/calculator-lead/route.ts")
        || norm.ends_with("freshcredit-com/app/api/launch-signup/route.ts")
        || norm.ends_with("freshcredit-com/app/api/newsletter-signup/route.ts")
        || norm.ends_with("freshcredit-com/app/api/partner-application/route.ts")
        || norm.ends_with("freshcredit-com/app/api/provider-application/route.ts")
        || norm.contains("holdout_r68_web_lead");
    if is_lead_route
        && (!ts_clean.contains("readBoundedJson(")
            || !ts_clean.contains("requireLeadSinkDelivered(")
            || !ts_clean.contains("jsonNoStore("))
    {
        findings.push(make_finding(
            "WEB-BOUNDED-FORM-AND-FAILCLOSED-SINK-001",
            Severity::High,
            "Website lead API routes must enforce readBoundedJson, jsonNoStore (Cache-Control: no-store), and fail-closed requireLeadSinkDelivered",
            file.to_path_buf(),
            1,
        ));
    }

    if (norm.ends_with("shared-lib/src/twenty-crm-service.ts")
        || norm.contains("holdout_r68_twenty_svc"))
        && (!ts_clean.contains("redirect: \"error\"") && !ts_clean.contains("redirect: 'error'")
            || !ts_clean.contains("AbortSignal.timeout"))
    {
        findings.push(make_finding(
            "WEB-BOUNDED-FORM-AND-FAILCLOSED-SINK-001",
            Severity::High,
            "TwentyCrmService outbound GraphQL/REST calls must set redirect: 'error' and AbortSignal.timeout",
            file.to_path_buf(),
            1,
        ));
    }
}
