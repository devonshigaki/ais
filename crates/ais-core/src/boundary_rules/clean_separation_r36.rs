use super::{extract_all_rust_fn_spans, make_finding, strip_rust_line_comments_quote_aware};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use std::collections::BTreeSet;
use std::path::Path;

pub(super) fn check_round36_rules(
    file: &Path,
    rel_str: &str,
    content: &str,
    _pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    if rel_str.contains("xtask/src/compliance/")
        || rel_str.contains("crates/autoresearch-harness/")
        || rel_str.contains("crates/ais-")
    {
        return;
    }
    let norm_rel = rel_str.replace('\\', "/");

    if norm_rel == "Cargo.toml" {
        if content.contains("[workspace.lints.clippy]")
            && (!content.contains("unwrap_used") || !content.contains("disallowed_methods"))
        {
            findings.push(make_finding(
                "RUST-WORKSPACE-LINTS-PARITY-001",
                Severity::High,
                "Workspace Cargo.toml [workspace.lints.clippy] must deny unwrap_used and disallowed_methods",
                file.to_path_buf(),
                1,
            ));
        }
        return;
    }
    if norm_rel == "deny.toml" || norm_rel.ends_with("/deny.toml") {
        if content.contains("[bans]")
            && !content.contains("FreshCredit/enomt")
            && (!content.contains("wildcards = \"deny\"")
                || !content.contains("unknown-registry = \"deny\"")
                || !content.contains("unknown-git = \"deny\""))
        {
            findings.push(make_finding(
                "CARGO-DENY-HAKARI-INTEGRITY-001",
                Severity::High,
                "deny.toml must enforce wildcards = \"deny\", unknown-registry = \"deny\", and unknown-git = \"deny\"",
                file.to_path_buf(),
                1,
            ));
        }
        return;
    }
    if norm_rel == ".config/hakari.toml" || norm_rel.ends_with("/.config/hakari.toml") {
        if !content.contains("[final-excludes]") || !content.contains("fl-dp") {
            findings.push(make_finding(
                "CARGO-DENY-HAKARI-INTEGRITY-001",
                Severity::High,
                ".config/hakari.toml must isolate fl-* foundation crates under [final-excludes]",
                file.to_path_buf(),
                1,
            ));
        }
        return;
    }
    if norm_rel == ".cargo/config.toml" || norm_rel.ends_with("/.cargo/config.toml") {
        let non_comment: String = content
            .lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n");
        if non_comment.contains("[profile.release]") && non_comment.contains("panic = \"abort\"") {
            findings.push(make_finding(
                "CARGO-CONFIG-PROFILE-SHADOW-001",
                Severity::Critical,
                ".cargo/config.toml must not override Cargo.toml [profile.release] panic = \"unwind\" with panic = \"abort\"",
                file.to_path_buf(),
                1,
            ));
        }
        return;
    }
    if norm_rel == "rust-toolchain.toml" || norm_rel.ends_with("/rust-toolchain.toml") {
        if content.contains("channel = \"nightly\"") {
            findings.push(make_finding(
                "CARGO-CONFIG-PROFILE-SHADOW-001",
                Severity::High,
                "rust-toolchain.toml must pin stable channel (RUSTSEC-2026-0620 curve25519-dalek AVX-512 is nightly-only)",
                file.to_path_buf(),
                1,
            ));
        }
        return;
    }

    if norm_rel.ends_with("scripts/sync-foundations.sh") && content.contains("verify_isolation()") {
        if !content.contains("verify_proto_lockfile_parity") {
            findings.push(make_finding(
                "FOUNDATION-LOCKFILE-HEAD-PARITY-004",
                Severity::High,
                "sync-foundations.sh verify_isolation() must enforce Cargo.lock SHA parity via verify_proto_lockfile_parity",
                file.to_path_buf(),
                1,
            ));
        }
        return;
    }

    if norm_rel.ends_with(".ts") || norm_rel.ends_with(".tsx") {
        check_web_sovereign_url_allowlist(file, &norm_rel, content, findings);
        return;
    }

    if !norm_rel.ends_with(".rs") {
        return;
    }
    let prod = strip_rust_line_comments_quote_aware(content);
    check_dp_alias_consolidation_atomic(file, &norm_rel, &prod, findings);
    check_sql_fin_no_float_cast(file, &norm_rel, &prod, findings);
    check_db_pragma_fk_restore(file, &norm_rel, &prod, findings);
    check_agents_r36(file, &norm_rel, &prod, findings);
}

fn check_db_pragma_fk_restore(file: &Path, rel: &str, prod: &str, findings: &mut Vec<Finding>) {
    if rel.contains("boundary_rules") || rel.contains("doctor/") {
        return;
    }
    if prod.contains("PRAGMA foreign_keys = OFF") && !prod.contains("PRAGMA foreign_keys = ON") {
        findings.push(make_finding(
            "DB-PRAGMA-FK-RESTORE-001",
            Severity::Critical,
            "Code disabling PRAGMA foreign_keys = OFF must unconditionally restore PRAGMA foreign_keys = ON before returning",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_agents_r36(file: &Path, rel: &str, prod: &str, findings: &mut Vec<Finding>) {
    if rel.ends_with("crates/agent-core/src/inference.rs") || rel.contains("holdout_r36_") {
        for fn_name in ["chat_json_schema_for", "generate_image_b64", "embed_text"] {
            for fn_body in extract_all_rust_fn_spans(prod, None, fn_name) {
                if fn_body.contains("rent_with_retry") && !fn_body.contains("SlotLeaseGuard") {
                    findings.push(make_finding(
                        "GPU-SLOT-RAII-GUARD-001",
                        Severity::High,
                        "GPU inference slot lease must be wrapped in RAII SlotLeaseGuard so async cancellation/timeout aborts heartbeat and releases slot",
                        file.to_path_buf(),
                        1,
                    ));
                    break;
                }
            }
        }
    }
    if rel.ends_with("crates/agent-roles/src/security.rs") || rel.contains("holdout_r36_") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "fetch_osv_chunk_hits") {
            if !fn_body.contains("next_page_token") {
                findings.push(make_finding(
                    "OSV-BATCH-PAGINATION-PRIORITY-001",
                    Severity::High,
                    "fetch_osv_chunk_hits must drain paginated OSV next_page_token responses without truncating vulnerabilities",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "scan_osv_batch") {
            if !fn_body.contains("RUSTSEC-") {
                findings.push(make_finding(
                    "OSV-BATCH-PAGINATION-PRIORITY-001",
                    Severity::High,
                    "scan_osv_batch must prioritize RUSTSEC- advisories before slicing",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if rel.ends_with("crates/agent-core/src/cell_store.rs") || rel.contains("holdout_r36_") {
        let target_fn =
            if !extract_all_rust_fn_spans(prod, None, "claim_pending_tasks_filtered").is_empty() {
                "claim_pending_tasks_filtered"
            } else if !extract_all_rust_fn_spans(prod, None, "claim_pending_tasks_at").is_empty() {
                "claim_pending_tasks_at"
            } else {
                "claim_pending_tasks"
            };
        for fn_body in extract_all_rust_fn_spans(prod, None, target_fn) {
            if !fn_body.contains("TransactionBehavior::Immediate") {
                findings.push(make_finding(
                    "TASK-CLAIM-ATOMIC-LEASE-001",
                    Severity::Critical,
                    "claim_pending_tasks must acquire TransactionBehavior::Immediate before selecting and leasing pending entity tasks",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if rel.ends_with("crates/agent-roles/src/crm_hygiene.rs") || rel.contains("holdout_r36_") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "finish_lead_outbound_sweep") {
            if !fn_body.contains("release_claimed_tasks") {
                findings.push(make_finding(
                    "LEAD-HANDOFF-NO-SILENT-DROP-001",
                    Severity::High,
                    "finish_lead_outbound_sweep must release claimed tasks on transient LLM errors instead of silently marking them DONE",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if rel.ends_with("crates/eventmanager-agent/src/lib.rs") || rel.contains("holdout_r36_") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "clean_company_domain") {
            if !fn_body.contains("Url::parse") {
                findings.push(make_finding(
                    "DOMAIN-CANONICAL-AUTHORITY-001",
                    Severity::High,
                    "clean_company_domain must use standard RFC 3986 url::Url::parse authority extraction",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_web_sovereign_url_allowlist(
    file: &Path,
    norm_rel: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    let is_feed_file = norm_rel.ends_with("agent-feed.ts")
        || norm_rel.ends_with("blog-posts.ts")
        || norm_rel.ends_with("posts.ts");
    if is_feed_file
        && content.contains("SOVEREIGN_AGENT_FEED_URL")
        && content.contains("fetch(")
        && !content.contains("isAllowedSovereignFormUrl")
        && !content.contains("isAllowedRelayUrl")
    {
        findings.push(make_finding(
            "WEB-SOVEREIGN-URL-ALLOWLIST-003",
            Severity::High,
            "SOVEREIGN_AGENT_FEED_URL SSR fetcher must validate URL through isAllowedSovereignFormUrl / isAllowedRelayUrl",
            file.to_path_buf(),
            1,
        ));
    }
    if (norm_rel.ends_with("sovereign-form-forwarder.ts")
        || norm_rel.ends_with("agent-feed.ts")
        || norm_rel.contains("relocated/web/")
        || norm_rel.ends_with("lib/posts.ts")
        || norm_rel.ends_with("lib/blog-posts.ts")
        || norm_rel.ends_with("api/contact/route.ts")
        || norm_rel.ends_with("api/submit-form/route.ts"))
        && (content.contains("isAllowedSovereignFormUrl") || content.contains("isAllowedRelayUrl"))
        && content.contains("parsed.protocol === \"https:\"")
        && (!content.contains("192.168.")
            || !content.contains("startsWith(\"127.\")")
            || !content.contains("::ffff:")
            || !content.contains("64:ff9b:"))
    {
        findings.push(make_finding(
            "WEB-SOVEREIGN-URL-ALLOWLIST-004",
            Severity::High,
            "SSRF URL validator must block full 127.0.0.0/8, RFC1918, ::ffff: IPv4-mapped IPv6, and 64:ff9b: NAT64",
            file.to_path_buf(),
            1,
        ));
    }
    if (is_feed_file
        || norm_rel.ends_with("sovereign-form-forwarder.ts")
        || norm_rel.ends_with("api/contact/route.ts")
        || norm_rel.ends_with("api/submit-form/route.ts"))
        && content.contains("fetch(")
        && !content.contains("redirect: \"error\"")
        && !content.contains("redirect: 'error'")
    {
        findings.push(make_finding(
            "WEB-SOVEREIGN-URL-ALLOWLIST-004",
            Severity::High,
            "SSR feed and webhook fetch() calls must set redirect: 'error' to prevent 301/302/307/308 SSRF redirect bypasses",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_dp_alias_consolidation_atomic(
    file: &Path,
    rel: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for fn_name in [
        "upsert_score_dp_ledger_state_with_cap_tx",
        "upsert_fl_budget_row_tx",
    ] {
        for fn_body in extract_all_rust_fn_spans(prod, None, fn_name) {
            if fn_body.contains("resolve_subject_aliases_tx") && !fn_body.contains("DELETE FROM") {
                findings.push(make_finding(
                    "DP-ALIAS-CONSOLIDATION-ATOMIC-001",
                    Severity::Critical,
                    "DP ledger alias upsert must atomically DELETE absorbed sibling alias rows in the same IMMEDIATE tx",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if rel.ends_with("olap_budget.rs") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "hydrate_from_entries") {
            if !fn_body.contains("eps_to_nanos_ceil") {
                findings.push(make_finding(
                    "DP-ALIAS-CONSOLIDATION-ATOMIC-001",
                    Severity::Critical,
                    "olap_budget::hydrate_from_entries must sum distinct raw alias keys in nano-epsilons rather than collapsing via .max(eps)",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_sql_fin_no_float_cast(file: &Path, rel: &str, prod: &str, findings: &mut Vec<Finding>) {
    if rel.contains("/db/") || rel.contains("payments") || rel.contains("x402") {
        if prod.contains("CAST(COALESCE(amount")
            || prod.contains("CAST(amount AS REAL)")
            || prod.contains("CAST(amount_cents AS REAL)")
        {
            findings.push(make_finding(
                "SQL-FIN-NO-FLOAT-CAST-001",
                Severity::Critical,
                "Financial payment verification must parse amounts with strict fixed-point integers rather than SQLite CAST(... AS REAL)",
                file.to_path_buf(),
                1,
            ));
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "insert_nullifier_claims_tx") {
            if fn_body.contains("[a, b, ..]") {
                findings.push(make_finding(
                    "SQL-FIN-NO-FLOAT-CAST-001",
                    Severity::Critical,
                    "insert_nullifier_claims_tx must insert all resolved nullifiers via chunks() instead of truncating with [a, b, ..]",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}
