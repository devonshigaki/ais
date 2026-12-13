use super::{extract_all_rust_fn_spans, make_finding, strip_rust_line_comments_quote_aware};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use std::collections::BTreeSet;
use std::path::Path;

pub(super) fn check_round41_rules(
    file: &Path,
    rel_str: &str,
    content: &str,
    _pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    let norm_rel = rel_str.replace('\\', "/");
    if norm_rel.contains("compliance/rules/")
        || norm_rel.contains("xtask/src/compliance/")
        || norm_rel.contains("autoresearch-harness/")
        || norm_rel.contains("boundary_rules/")
        || norm_rel.contains("doctor/")
    {
        return;
    }

    if norm_rel.contains("Dockerfile.")
        && content.contains("DEPS_IMAGE")
        && content.contains("CARGO_TARGET_DIR=/app/target-")
    {
        findings.push(make_finding(
            "DOCKER-CHEF-TARGET-CACHE-PARITY-001",
            Severity::High,
            "DEPS_IMAGE service Dockerfiles must reuse /app/target instead of overriding CARGO_TARGET_DIR=/app/target-<svc>",
            file.to_path_buf(),
            1,
        ));
    }

    if norm_rel.ends_with(".ts") || norm_rel.ends_with(".tsx") {
        check_ts_r41(file, &norm_rel, content, findings);
        return;
    }

    if !norm_rel.ends_with(".rs") {
        return;
    }
    let prod = strip_rust_line_comments_quote_aware(content);
    check_did_and_jws_r41(file, &norm_rel, &prod, findings);
    check_db_ttl_stat_and_ais_r41(file, &norm_rel, content, &prod, findings);
}

fn check_ts_r41(file: &Path, norm_rel: &str, content: &str, findings: &mut Vec<Finding>) {
    let trimmed = content.trim_start();
    let is_client = trimmed.starts_with("'use client'") || trimmed.starts_with("\"use client\"");
    if is_client
        && (content.contains("sovereign-form-forwarder")
            || content.contains("/agent-feed'")
            || content.contains("/agent-feed\"")
            || content.contains("lib/posts")
            || content.contains("lib/blog-posts"))
    {
        findings.push(make_finding(
            "WEB-CLIENT-SERVER-DAL-SEPARATION-001",
            Severity::Critical,
            "'use client' components must import pure *-sanitize modules rather than server webhook/feed DAL modules",
            file.to_path_buf(),
            1,
        ));
    }
    if (norm_rel.ends_with("sovereign-form-forwarder.ts")
        || norm_rel.ends_with("lib/posts.ts")
        || norm_rel.ends_with("lib/blog-posts.ts")
        || norm_rel.ends_with("api/contact/route.ts")
        || norm_rel.ends_with("api/submit-form/route.ts")
        || norm_rel.contains("holdout_r41_web"))
        && (content.contains("isAllowedSovereignFormUrl") || content.contains("isAllowedRelayUrl"))
        && content.contains("192.168.")
        && !content.contains("100.")
        && !content.contains("100\\.")
    {
        findings.push(make_finding(
            "WEB-CLIENT-SERVER-DAL-SEPARATION-001",
            Severity::High,
            "Outbound SSRF URL guard must block RFC 6598 CGNAT 100.64.0.0/10 alongside RFC 1918",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_did_and_jws_r41(file: &Path, norm_rel: &str, prod: &str, findings: &mut Vec<Finding>) {
    let is_did_surface = norm_rel.ends_with("olap_budget.rs")
        || norm_rel.ends_with("mcp/src/privacy.rs")
        || norm_rel.ends_with("data_plane/policy.rs")
        || norm_rel.ends_with("fl_coordinator.rs")
        || norm_rel.contains("holdout_r41_did");
    if is_did_surface {
        for fn_name in [
            "canonicalize_did",
            "canonicalize_tenant_did",
            "canonicalize_subject_key",
            "canonicalize_fl_user_id",
        ] {
            for fn_body in extract_all_rust_fn_spans(prod, None, fn_name) {
                if !fn_body.contains("canonicalize_subject_did")
                    || fn_body.contains("to_ascii_lowercase()")
                {
                    findings.push(make_finding(
                        "DID-W3C-CASE-AND-SINGLE-SOURCE-001",
                        Severity::Critical,
                        "DID canonicalizers must delegate to shared_wiring::dp_ledger::canonicalize_subject_did (preserving W3C Base58/Base64url case)",
                        file.to_path_buf(),
                        1,
                    ));
                    break;
                }
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "hydrate_from_entries") {
            if fn_body.contains("did.trim().to_ascii_lowercase()") {
                findings.push(make_finding(
                    "DID-W3C-CASE-AND-SINGLE-SOURCE-001",
                    Severity::Critical,
                    "hydrate_from_entries must use normalize_did_method_case so case-sensitive Base58 DIDs never collide",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if norm_rel.ends_with("policy_jws.rs") || norm_rel.contains("holdout_r41_jws") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "resolve_verification_secret_with") {
            if fn_body.contains("\"JWT_SECRET\"")
                || fn_body.contains("\"SESSION_ENCRYPTION_SECRET\"")
            {
                findings.push(make_finding(
                    "JWS-RFC8725-ALG-AND-SECRET-ISOLATION-001",
                    Severity::Critical,
                    "policy_jws must enforce RFC 8725 §3.12 secret domain isolation (never fall back to JWT_SECRET or SESSION_ENCRYPTION_SECRET)",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for fn_body in extract_all_rust_fn_spans(
            prod,
            None,
            "validate_presentation_cryptography_with_context",
        ) {
            if !fn_body.contains("trusted_ed25519_keys.is_some()") || !fn_body.contains("did:key:")
            {
                findings.push(make_finding(
                    "JWS-RFC8725-ALG-AND-SECRET-ISOLATION-001",
                    Severity::Critical,
                    "validate_presentation_cryptography_with_context must reject HS256 downgrade when Ed25519 keys or asymmetric DIDs are used (RFC 8725 §3.1)",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_db_ttl_stat_and_ais_r41(
    file: &Path,
    norm_rel: &str,
    raw_content: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    check_db_fk_r41(file, norm_rel, raw_content, prod, findings);
    check_ttl_r41(file, norm_rel, prod, findings);
    check_stat_and_ais_r41(file, norm_rel, prod, findings);
}

fn check_db_fk_r41(
    file: &Path,
    norm_rel: &str,
    raw_content: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if norm_rel.ends_with("shared-wiring/src/lib.rs") || norm_rel.contains("holdout_r41_fk") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "connect_hardened") {
            if fn_body.contains("try_enable_foreign_keys")
                && (fn_body.matches("anyhow::anyhow!").count() < 2
                    || fn_body.contains("warn!(\"Failed enabling PRAGMA foreign_keys"))
            {
                findings.push(make_finding(
                    "DB-CONNECT-HARDENED-FAIL-CLOSED-002",
                    Severity::Critical,
                    "connect_hardened must fail closed with Err(...) if PRAGMA foreign_keys = ON fails",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if norm_rel.ends_with("sql_prepare_audit_tests.rs") || norm_rel.contains("holdout_r41_sql") {
        for fn_body in extract_all_rust_fn_spans(
            raw_content,
            None,
            "test_libsql_prepare_all_production_sql_against_unified_schema",
        ) {
            if !fn_body.contains("PRAGMA foreign_key_check") || !fn_body.contains("\"crates\"") {
                findings.push(make_finding(
                    "DB-CONNECT-HARDENED-FAIL-CLOSED-002",
                    Severity::High,
                    "sql_prepare_audit_tests must cover both apps and crates and verify PRAGMA foreign_key_check",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_ttl_r41(file: &Path, norm_rel: &str, prod: &str, findings: &mut Vec<Finding>) {
    if !(norm_rel.ends_with("ttl_cleanup/src/operations.rs")
        || norm_rel.contains("holdout_r41_ttl"))
    {
        return;
    }
    if prod.contains("DELETE FROM x402_consumed_proofs") {
        findings.push(make_finding(
            "TTL-LIVE-SCHEMA-AND-NULLIFIER-IMMUTABILITY-001",
            Severity::Critical,
            "Permanent blockchain payment nullifier table x402_consumed_proofs must never be pruned by TTL cleanup",
            file.to_path_buf(),
            1,
        ));
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "cleanup_sessions") {
        if !(fn_body.contains("data_plane_consumed_jtis")
            || (fn_body.contains("cleanup_auth_and_replay_tables")
                && prod.contains("data_plane_consumed_jtis")))
        {
            findings.push(make_finding(
                "TTL-LIVE-SCHEMA-AND-NULLIFIER-IMMUTABILITY-001",
                Severity::High,
                "ttl_cleanup::cleanup_sessions must prune expired data_plane_consumed_jtis replay entries",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for (fn_name, zombie) in [
        ("cleanup_rate_limits", "\"rate_limits\""),
        ("cleanup_staged_payloads", "\"staged_payloads\""),
        ("cleanup_idempotency_keys", "\"idempotency_keys\""),
    ] {
        for fn_body in extract_all_rust_fn_spans(prod, None, fn_name) {
            if fn_body.contains(zombie) {
                findings.push(make_finding(
                    "TTL-LIVE-SCHEMA-AND-NULLIFIER-IMMUTABILITY-001",
                    Severity::High,
                    "ttl_cleanup must not target retired nonexistent tables",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_stat_and_ais_r41(file: &Path, norm_rel: &str, prod: &str, findings: &mut Vec<Finding>) {
    if norm_rel.ends_with("ab_testing.rs") || norm_rel.contains("holdout_r41_ab") {
        for fn_name in [
            "find_sequential_winner_with_allocations",
            "find_significant_winner_with_allocations",
        ] {
            for fn_body in extract_all_rust_fn_spans(prod, None, fn_name) {
                if !fn_body.contains("control_impressions < min_sample_size")
                    || !fn_body.contains("aggregate_variant_results")
                {
                    findings.push(make_finding(
                        "STAT-AB-CTRL-FLOOR-AND-AGG-002",
                        Severity::High,
                        "A/B winner selection must enforce control_impressions >= min_sample_size and aggregate multi-row variants",
                        file.to_path_buf(),
                        1,
                    ));
                    break;
                }
            }
        }
    }
    if norm_rel.ends_with("sim-core/src/stats.rs") || norm_rel.contains("holdout_r41_sim_stats") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "cohens_d_with_ci") {
            if fn_body.contains("eprintln!(") {
                findings.push(make_finding(
                    "STAT-AB-CTRL-FLOOR-AND-AGG-002",
                    Severity::Medium,
                    "sim-core stat kernels must not emit eprintln! warnings to library stderr",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if norm_rel.ends_with("ais-core/src/lens.rs") || norm_rel.contains("holdout_r41_ais_lens") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "is_sensitive_workspace_path") {
            if !fn_body.contains(".env.example") {
                findings.push(make_finding(
                    "AIS-MCP-AND-SCAN-PARITY-002",
                    Severity::High,
                    "is_sensitive_workspace_path must exempt .env.example/.env.sample templates so ais_preflight_check does not crash",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if norm_rel.ends_with("ais-cli/src/main.rs") || norm_rel.contains("holdout_r41_ais_cli") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "run_scan") {
            if !fn_body.contains("&& rustfmt_ok") {
                findings.push(make_finding(
                    "AIS-MCP-AND-SCAN-PARITY-002",
                    Severity::High,
                    "ais scan --json must include && rustfmt_ok in top-level status verdict",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round41_catches_client_dal_and_allowlists_sanitize() {
        let pallets = BTreeSet::from([PalletKind::Core]);
        let mut f_bad = Vec::new();
        check_round41_rules(
            Path::new("blocks.tsx"),
            "blocks.tsx",
            "'use client';\nimport { x } from '../lib/agent-feed';\n",
            &pallets,
            &mut f_bad,
        );
        assert!(f_bad
            .iter()
            .any(|f| f.rule_code == "WEB-CLIENT-SERVER-DAL-SEPARATION-001"));

        let mut f_ok = Vec::new();
        check_round41_rules(
            Path::new("blocks.tsx"),
            "blocks.tsx",
            "'use client';\nimport { x } from '../lib/agent-feed-sanitize';\n",
            &pallets,
            &mut f_ok,
        );
        assert!(f_ok.is_empty());
    }
}
