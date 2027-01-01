use super::{extract_all_rust_fn_spans, make_finding, strip_rust_line_comments_quote_aware};
use crate::findings::{Finding, Severity};
use std::path::Path;

pub(super) fn check_round24_rules(
    root: &Path,
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.contains("xtask/src/compliance/") || rel_str.contains("crates/autoresearch-harness/")
    {
        return;
    }
    check_brand_cross_bleed(root, file, rel_str, content, findings);
    if rel_str.ends_with("scripts/sync-foundations.sh") && content.contains("verify_isolation()") {
        let missing_repos = ["agents", "shigaki-srv", "research", "tisming", "zaplit"]
            .iter()
            .any(|repo| !content.contains(repo));
        if missing_repos {
            findings.push(make_finding(
                "FOUNDATION-ISOLATION-TOTALITY-003",
                Severity::High,
                "sync-foundations.sh verify_isolation must cover all standalone repositories (ais, simulator, freshprotocol, agents, shigaki-srv, research, tisming, zaplit)",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with(".ts") || rel_str.ends_with(".tsx") {
        check_web_ssr_bounded_fetch(file, content, findings);
        return;
    }
    if !rel_str.ends_with(".rs") {
        return;
    }
    let prod = strip_rust_line_comments_quote_aware(content);
    check_auth_vendor_and_rfc9110_bearer(file, rel_str, &prod, findings);
    check_ai_prompt_redact_and_imds(file, &prod, findings);
    check_crypto_merkle_rfc9162(file, &prod, findings);
    check_master_law_domain_and_hlc(file, &prod, findings);
    check_stat_delong_and_murphy(file, &prod, findings);
}

fn check_brand_cross_bleed(
    root: &Path,
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    let is_code = rel_str.ends_with(".ts")
        || rel_str.ends_with(".tsx")
        || rel_str.ends_with(".js")
        || rel_str.ends_with(".mjs")
        || rel_str.ends_with(".rs");
    if !is_code {
        return;
    }
    let root_name = root.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let is_tisming = (root_name == "tisming" || rel_str.starts_with("tisming/"))
        && !rel_str.contains("components/sections/");
    let is_zaplit = root_name == "zaplit"
        || rel_str.starts_with("zaplit-com/")
        || rel_str.starts_with("zaplit-org/");
    if !is_tisming && !is_zaplit {
        return;
    }
    let lower = content
        .to_ascii_lowercase()
        .replace("analytics.freshcredit.com", "");
    let comm_domain = ["freshcredit", ".com"].concat();
    let org_domain = ["freshcredit", ".org"].concat();
    let xyz_domain = ["freshcredit", ".xyz"].concat();
    if (is_tisming && (lower.contains("zaplit") || lower.contains(&comm_domain)))
        || (is_zaplit
            && (lower.contains("tisming")
                || lower.contains(&comm_domain)
                || lower.contains(&org_domain)
                || lower.contains(&xyz_domain)))
    {
        findings.push(make_finding(
            "BRAND-CROSS-BLEED-001",
            Severity::High,
            "Marketing repository must remain isolated without cross-brand (tisming/zaplit) or commercial freshcredit.com coupling",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_web_ssr_bounded_fetch(file: &Path, content: &str, findings: &mut Vec<Finding>) {
    if !content.contains("SOVEREIGN_AGENT_FEED_URL") || !content.contains("fetch(") {
        return;
    }
    if !(content.contains("MAX_AGENT_FEED_BYTES") || content.contains("await res.text()")) {
        return;
    }
    let unbounded_ssr_text = content.contains("const rawText = await res.text()")
        || content.contains("let rawText = await res.text()");
    let missing_redirect_err =
        !content.contains("redirect: \"error\"") && !content.contains("redirect: 'error'");
    if unbounded_ssr_text || missing_redirect_err {
        findings.push(make_finding(
            "WEB-SSR-BOUNDED-FETCH-002",
            Severity::High,
            "Next.js SSR feed fetchers must stream via bounded getReader() and set redirect: \"error\" instead of buffering via await res.text()",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_auth_vendor_and_rfc9110_bearer(
    file: &Path,
    rel_str: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if !rel_str.ends_with("auth/src/jwt/mod.rs") && !prod.contains("struct JwtManager") {
        return;
    }
    if prod.contains("struct JwtManager")
        && (!prod.contains("fn with_issuer_and_audience(") || !prod.contains("fn try_new("))
    {
        findings.push(make_finding(
            "PROTO-VENDOR-AGNOSTIC-001",
            Severity::High,
            "Protocol JwtManager must expose configurable non-panicking with_issuer_and_audience and try_new constructors",
            file.to_path_buf(),
            1,
        ));
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "extract_bearer_token") {
        if fn_body.contains("strip_prefix(\"Bearer \")")
            || !fn_body.contains("eq_ignore_ascii_case")
            || !fn_body.contains("is_empty()")
        {
            findings.push(make_finding(
                "HTTP-AUTH-RFC9110-BEARER-001",
                Severity::High,
                "extract_bearer_token must match Bearer case-insensitively (RFC 9110 §11.1) and reject empty tokens",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_ai_prompt_redact_and_imds(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    for fn_body in extract_all_rust_fn_spans(prod, None, "is_local_inference_url") {
        if fn_body.contains("is_link_local") || !fn_body.contains("Ipv6Addr") {
            findings.push(make_finding(
                "AI-PROMPT-REDACT-AND-IMDS-003",
                Severity::Critical,
                "is_local_inference_url must reject link-local cloud IMDS (169.254.0.0/16) and validate IPv4-mapped IPv6 addresses",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "sanitize_external_llm_prompt") {
        if !fn_body.contains("redact_next_cred")
            || (!fn_body.contains("\"sk-\"") && !fn_body.contains("is_secret_token_shape"))
        {
            findings.push(make_finding(
                "AI-PROMPT-REDACT-AND-IMDS-003",
                Severity::Critical,
                "sanitize_external_llm_prompt must redact credential tokens following Bearer and hyphenated sk-/github_pat_/AKIA/JWT secrets",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_crypto_merkle_rfc9162(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    for fn_body in extract_all_rust_fn_spans(prod, None, "compute_merkle_root") {
        if fn_body.contains("ordered_leaves.is_empty()")
            && fn_body.contains("compute_leaf_hash(b\"empty\")")
        {
            findings.push(make_finding(
                "CRYPTO-MERKLE-RFC9162-002",
                Severity::Critical,
                "compute_merkle_root(&[]) must return RFC 9162 empty-tree hash BLAKE3(\"\") instead of colliding with compute_leaf_hash(b\"empty\")",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "verify_against") {
        if fn_body.contains("self.root != expected_root") {
            findings.push(make_finding(
                "CRYPTO-MERKLE-RFC9162-002",
                Severity::High,
                "NomtProof::verify_against must decode and compare 32-byte digests instead of case-sensitive hex string equality",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_master_law_domain_and_hlc(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    for fn_name in ["step_clamped", "apply_validation_event"] {
        for fn_body in extract_all_rust_fn_spans(prod, None, fn_name) {
            if fn_body.contains(".clamp(0.0, 1.0)")
                && (!fn_body.contains("next_s.is_finite()")
                    && !fn_body.contains("raw_next.is_finite()"))
            {
                findings.push(make_finding(
                    "PROTO-MASTER-LAW-DOMAIN-AND-HLC-001",
                    Severity::Critical,
                    "Master Law float transition must verify post-arithmetic finiteness before clamp(0.0, 1.0) to prevent Inf*0 NaN smuggling",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "replay_gset_fixed_i64") {
        if fn_body.contains(".or_insert(op)") {
            findings.push(make_finding(
                "PROTO-MASTER-LAW-DOMAIN-AND-HLC-001",
                Severity::Critical,
                "replay_gset_fixed_i64 must reject conflicting duplicate (hlc, event_id) keys instead of first-writer-wins .or_insert(op)",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, Some("HlcGSetEngine"), "insert_op") {
        if !fn_body.contains("verify_digest") {
            findings.push(make_finding(
                "PROTO-MASTER-LAW-DOMAIN-AND-HLC-001",
                Severity::Critical,
                "HlcGSetEngine::insert_op must verify op.verify_digest() to preserve Strong Eventual Consistency",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_stat_delong_and_murphy(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    for fn_body in extract_all_rust_fn_spans(prod, None, "fast_delong_paired_test") {
        if fn_body.contains("var_diff.max(1e-18)") {
            findings.push(make_finding(
                "STAT-DELONG-AND-MURPHY-002",
                Severity::High,
                "fast_delong_paired_test must handle var_diff <= 1e-18 with exact permutation/conservative SE instead of dividing by 1e-9",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "murphy_brier_decomposition") {
        if fn_body.contains("y_true.iter().map(") {
            findings.push(make_finding(
                "STAT-DELONG-AND-MURPHY-002",
                Severity::High,
                "murphy_brier_decomposition must compute y_bar and uncertainty strictly over valid finite binary pairs",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}
