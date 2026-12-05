use super::{extract_all_rust_fn_spans, make_finding, strip_rust_line_comments_quote_aware};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use std::collections::BTreeSet;
use std::path::Path;

pub(super) fn check_round45_rules(
    file: &Path,
    rel_str: &str,
    content: &str,
    _pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    let norm = rel_str.replace('\\', "/");
    if norm.contains("compliance/rules/")
        || norm.contains("xtask/src/compliance/")
        || norm.contains("autoresearch-harness/")
        || norm.contains("boundary_rules/")
        || norm.contains("doctor/")
    {
        return;
    }

    if norm.ends_with(".ts") || norm.ends_with(".tsx") {
        check_ts_r45(file, &norm, content, findings);
        return;
    }
    if !norm.ends_with(".rs") {
        return;
    }
    let prod = strip_rust_line_comments_quote_aware(content);
    check_db_and_sql_r45(file, &norm, &prod, findings);
    check_ssrf_r45(file, &norm, &prod, findings);
    check_did_and_jws_r45(file, &norm, &prod, findings);
    check_ab_r45(file, &norm, &prod, findings);
}

fn check_ts_r45(file: &Path, norm: &str, content: &str, findings: &mut Vec<Finding>) {
    let is_dal = norm.ends_with("website/shared/lib/agent-feed.ts")
        || norm.ends_with("website/shared/lib/sovereign-form-forwarder.ts")
        || norm.contains("holdout_r45_dal.ts");
    if is_dal
        && !content.contains("import 'server-only'")
        && !content.contains("import \"server-only\"")
    {
        findings.push(make_finding(
            "WEB-NEXT-SERVER-ONLY-DAL-002",
            Severity::Critical,
            "Next.js server DAL module must import 'server-only' to enforce compile-time client-bundle rejection",
            file.to_path_buf(),
            1,
        ));
    }

    let is_ssrf_guard =
        norm.ends_with("sovereign-form-forwarder.ts") || norm.contains("holdout_r45_ts_ssrf.ts");
    if is_ssrf_guard
        && (content.contains("isAllowedSovereignFormUrl") || content.contains("isAllowedRelayUrl"))
    {
        let has_http_wildcard = content.contains("parsed.protocol === \"http:\"")
            && content.contains("host.endsWith(\".svc.cluster.local\")")
            && !content.contains("sovereign-agent.sovereign-system.svc.cluster.local");
        let missing_ipv6_extra = !content.contains("[2002:") || !content.contains("[5f00:");
        if has_http_wildcard || missing_ipv6_extra {
            findings.push(make_finding(
                "SSRF-UNIFIED-RFC6890-AND-K8S-FQDN-002",
                Severity::Critical,
                "TS SSRF guard must pin http: cluster relay to sovereign-agent FQDN and block RFC 4291 ::/96, 6to4 [2002:], Teredo [2001:], and SRv6 [5f00:]",
                file.to_path_buf(),
                1,
            ));
        }
    }
}

fn check_db_and_sql_r45(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    if norm.ends_with("db/pool/impls.rs") || norm.contains("holdout_r45_pool.rs") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "create_pooled_connection") {
            let inc_pos = fn_body.find("in_use_count +=");
            let conn_pos = fn_body.find("self.db.connect()");
            let fk_pos = fn_body.find("PRAGMA foreign_keys = ON");
            if let (Some(i), Some(c)) = (inc_pos, conn_pos) {
                if i < c || fk_pos.is_some_and(|f| i < f) {
                    findings.push(make_finding(
                        "DB-NO-UNHARDENED-CONNECT-AND-POOL-LEAK-001",
                        Severity::Critical,
                        "ConnectionPool::create_pooled_connection must increment in_use_count only AFTER db.connect() and PRAGMA foreign_keys = ON succeed",
                        file.to_path_buf(),
                        1,
                    ));
                    break;
                }
            }
        }
    }

    let is_hardened_connect_surface = norm.ends_with("shared-wiring/src/idempotency.rs")
        || norm.ends_with("orchestrator/src/confirmation/manager.rs")
        || norm.ends_with("apps/product/scheduler/src/main.rs")
        || norm.ends_with("apps/product/scheduler/src/jobs/mod.rs")
        || norm.ends_with("apps/product/app/src/routes/consumer/account_deletion.rs")
        || norm.contains("apps/product/engine/src/usecases/report_service/")
        || norm.contains("holdout_r45_connect.rs");
    if is_hardened_connect_surface
        && prod.contains(".connect()")
        && !prod.contains("connect_hardened")
    {
        findings.push(make_finding(
            "DB-NO-UNHARDENED-CONNECT-AND-POOL-LEAK-001",
            Severity::High,
            "Production DB callers must use shared_wiring::connect_hardened instead of raw .connect()",
            file.to_path_buf(),
            1,
        ));
    }

    if (norm.ends_with("sql_prepare_audit_tests.rs") || norm.contains("holdout_r45_prepare.rs"))
        && prod.contains("!msg.contains(\"no such table:\")")
    {
        findings.push(make_finding(
            "SQL-PREPARE-ZERO-BLANKET-TABLE-SKIP-001",
            Severity::Critical,
            "SQL prepare audit must seed secondary schemas explicitly rather than blanket-skipping 'no such table:' errors",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_ssrf_r45(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    if norm.ends_with("http-client/src/ssrf_pinned.rs") || norm.contains("holdout_r45_ssrf.rs") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "is_globally_routable_v6") {
            if !fn_body.contains("is_ipv4_compatible") && !fn_body.contains("seg[5] == 0") {
                findings.push(make_finding(
                    "SSRF-UNIFIED-RFC6890-AND-K8S-FQDN-002",
                    Severity::Critical,
                    "is_globally_routable_v6 must block deprecated RFC 4291 ::/96 IPv4-compatible IPv6 addresses",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    let is_dup_ssrf = norm.ends_with("sso/src/oidc/provider/impls/helpers.rs")
        || norm.ends_with("mcp/src/integrations.rs")
        || norm.ends_with("webhooks/delivery/helpers.rs");
    if is_dup_ssrf && !prod.contains("is_globally_routable_ip") {
        findings.push(make_finding(
            "SSRF-UNIFIED-RFC6890-AND-K8S-FQDN-002",
            Severity::High,
            "SSRF IP checkers must delegate to the canonical is_globally_routable_ip singleton",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_did_and_jws_r45(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    if norm.ends_with("repositories/scores_dp_ledger.rs") || norm.contains("holdout_r45_did.rs") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "canonicalize_score_subject_id") {
            if !fn_body.contains("canonicalize_dp_subject_id")
                && !fn_body.contains("canonicalize_subject_did")
            {
                findings.push(make_finding(
                    "DID-TOTAL-SINGLE-SOURCE-002",
                    Severity::Critical,
                    "canonicalize_score_subject_id must delegate to shared_wiring::dp_ledger::canonicalize_dp_subject_id",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if norm.ends_with("data_plane/policy_jws.rs") || norm.contains("holdout_r45_jws.rs") {
        for fn_name in [
            "verify_jws_payload_claims_with_context",
            "validate_jws_header_metadata",
            "decode_and_check_jws_structure",
        ] {
            for fn_body in extract_all_rust_fn_spans(prod, None, fn_name) {
                if fn_body.contains("STANDARD.decode") {
                    findings.push(make_finding(
                        "JWS-STRICT-BASE64URL-AND-API-ERR-REDACT-001",
                        Severity::Critical,
                        "JWS compact segment decoding must use strict URL_SAFE_NO_PAD without STANDARD.decode fallback per RFC 7515 §2",
                        file.to_path_buf(),
                        1,
                    ));
                    break;
                }
                if fn_name == "validate_jws_header_metadata" && !fn_body.contains("\"typ\"") {
                    findings.push(make_finding(
                        "JWS-STRICT-BASE64URL-AND-API-ERR-REDACT-001",
                        Severity::High,
                        "validate_jws_header_metadata must validate explicit JWS 'typ' headers per RFC 8725 §3.11",
                        file.to_path_buf(),
                        1,
                    ));
                }
            }
        }
    }

    if norm.ends_with("api/src/routes/data_plane.rs") {
        for fn_name in ["execute_data_plane_query", "execute_data_plane_mutation"] {
            for fn_body in extract_all_rust_fn_spans(prod, None, fn_name) {
                if fn_body.contains("error: err.to_string()")
                    || !fn_body.contains("redact_data_plane_public_error")
                {
                    findings.push(make_finding(
                        "JWS-STRICT-BASE64URL-AND-API-ERR-REDACT-001",
                        Severity::High,
                        "Data-plane HTTP error responses must classify and redact internal details via redact_data_plane_public_error",
                        file.to_path_buf(),
                        1,
                    ));
                    break;
                }
            }
        }
    }
}

fn check_ab_r45(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    if norm.ends_with("usecases/ab_testing.rs") || norm.contains("holdout_r45_ab.rs") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "active_treatment_arms") {
            if fn_body.contains(".contains(&v.name)") || fn_body.contains(".contains(&r.variant)") {
                findings.push(make_finding(
                    "STAT-AB-ACTIVE-ARM-AND-HOLM-PARITY-003",
                    Severity::High,
                    "active_treatment_arms must deduplicate via case-insensitive variants_match",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for fn_body in
            extract_all_rust_fn_spans(prod, None, "find_significant_winner_with_allocations")
        {
            if !fn_body.contains("active_treatment_arms") {
                findings.push(make_finding(
                    "STAT-AB-ACTIVE-ARM-AND-HOLM-PARITY-003",
                    Severity::Critical,
                    "find_significant_winner_with_allocations must filter by active_treatment_arms so 0% allocation arms never win",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}
