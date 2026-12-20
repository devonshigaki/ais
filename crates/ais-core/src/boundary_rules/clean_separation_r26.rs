use super::{extract_all_rust_fn_spans, make_finding, strip_rust_line_comments_quote_aware};
use crate::findings::{Finding, Severity};
use std::path::Path;

pub(super) fn check_round26_rules(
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
    if rel_str.ends_with(".ts") || rel_str.ends_with(".tsx") {
        check_standalone_form_relay(file, rel_str, content, findings);
        return;
    }
    if !rel_str.ends_with(".rs") {
        return;
    }
    if is_uncompiled_orphan_rs(root, file, rel_str) {
        findings.push(make_finding(
            "MIGRATION-UNCOMPILED-ORPHAN-RS-002",
            Severity::High,
            format!("Uncompiled orphan Rust source file '{rel_str}' is not declared by any parent or sibling mod"),
            file.to_path_buf(),
            1,
        ));
    }
    let prod = strip_rust_line_comments_quote_aware(content);
    check_session_expiry_and_fk_cascade(file, &prod, findings);
    check_rate_limit_ext_ipv6_and_method(file, &prod, findings);
    check_nomt_sidecar_failclosed_and_timeout(file, rel_str, &prod, findings);
    check_ais_mutation_quote_aware(file, rel_str, &prod, findings);
    check_security_env_vendor_agnostic(file, rel_str, &prod, findings);
}

pub(crate) fn is_uncompiled_orphan_rs(root: &Path, file: &Path, rel_str: &str) -> bool {
    let lower = rel_str.to_ascii_lowercase();
    if lower.contains("/tests/")
        || lower.contains("/bin/")
        || lower.contains("/examples/")
        || lower.contains("/benches/")
        || lower.contains("/fixtures/")
    {
        return false;
    }
    let abs = if file.is_absolute() {
        file.to_path_buf()
    } else {
        root.join(file)
    };
    if !abs.is_file() {
        return false;
    }
    let Some(fname) = abs.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    if matches!(fname, "lib.rs" | "main.rs" | "mod.rs" | "build.rs") {
        return false;
    }
    let Some(stem) = abs.file_stem().and_then(|s| s.to_str()) else {
        return false;
    };
    let Some(parent) = abs.parent() else {
        return false;
    };
    let mut candidates = Vec::new();
    if let Ok(entries) = std::fs::read_dir(parent) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p != abs && p.extension().and_then(|e| e.to_str()) == Some("rs") {
                candidates.push(p);
            }
        }
    }
    if let Some(grand) = parent.parent() {
        if let Some(p_name) = parent.file_name().and_then(|s| s.to_str()) {
            candidates.push(grand.join(format!("{p_name}.rs")));
        }
        candidates.push(grand.join("lib.rs"));
        candidates.push(grand.join("main.rs"));
        candidates.push(grand.join("mod.rs"));
    }
    let mod_pat = format!("mod {stem}");
    let raw_mod_pat = format!("mod r#{stem}");
    !candidates.iter().any(|cand| {
        std::fs::read_to_string(cand).is_ok_and(|txt| {
            txt.contains(&mod_pat) || txt.contains(&raw_mod_pat) || txt.contains(fname)
        })
    })
}

fn check_standalone_form_relay(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if !(rel_str.ends_with("/api/contact/route.ts")
        || rel_str.ends_with("/api/submit-form/route.ts"))
        || !content.contains("SOVEREIGN_AGENT_FORM_URL")
    {
        return;
    }
    if rel_str.contains("/website/") {
        return;
    }
    let prefix_ssrf = content.contains("startsWith(\"http://sovereign-agent")
        || content.contains("startsWith('http://sovereign-agent");
    let missing_url_check = !content.contains("new URL(");
    let missing_redirect_err =
        !content.contains("redirect: \"error\"") && !content.contains("redirect: 'error'");
    let naive_xff_pop = content.contains("x-forwarded-for")
        && content.contains(".pop()")
        && !content.contains("isTrustedProxyIp")
        && !content.contains("isTrustedClusterProxyIp");
    let retries_4xx = content.contains("withRetry(") && !content.contains("NonRetryableHttpError");
    if prefix_ssrf || missing_url_check || missing_redirect_err || naive_xff_pop || retries_4xx {
        findings.push(make_finding(
            "WEB-STANDALONE-FORM-RELAY-002",
            Severity::High,
            "Standalone Next.js form relay must validate exact hostname via new URL(), set redirect:\"error\", skip cluster proxy hops in XFF, and avoid retrying 4xx responses",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_session_expiry_and_fk_cascade(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    for fn_body in extract_all_rust_fn_spans(prod, None, "get_and_refresh") {
        if fn_body.contains("UPDATE sessions")
            && fn_body.contains("expires_at = ?")
            && !fn_body.contains("expires_at > ?")
        {
            findings.push(make_finding(
                "SESSION-EXPIRY-AND-FK-CASCADE-002",
                Severity::Critical,
                "get_and_refresh UPDATE sessions ... RETURNING must enforce WHERE id = ? AND expires_at > ? to prevent idle-expired session resurrection",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    if prod.contains("session_artifacts")
        && prod.contains("ON DELETE CASCADE")
        && !prod.contains("foreign_keys = ON")
    {
        findings.push(make_finding(
            "SESSION-EXPIRY-AND-FK-CASCADE-002",
            Severity::High,
            "LibSqlSessionStorage::init must execute PRAGMA foreign_keys = ON so ON DELETE CASCADE purges session_artifacts",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_rate_limit_ext_ipv6_and_method(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    for fn_body in extract_all_rust_fn_spans(prod, None, "extract_identifier") {
        if fn_body.contains("extensions().get::<String>()")
            || (fn_body.contains("X-Forwarded-For") && !fn_body.contains("canonical_ip_bucket"))
        {
            findings.push(make_finding(
                "RATE-LIMIT-EXT-IPV6-AND-METHOD-002",
                Severity::High,
                "Rate-limit extract_identifier must require typed RateLimitSubject (never bare String) and parse IpAddr with IPv6 /64 prefixing",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "should_exempt_from_rate_limit") {
        if fn_body.contains(".starts_with(\"/business\")") && !fn_body.contains("is_read_only") {
            findings.push(make_finding(
                "RATE-LIMIT-EXT-IPV6-AND-METHOD-002",
                Severity::High,
                "should_exempt_from_rate_limit must restrict UI/business exemptions to read-only GET/HEAD methods",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_nomt_sidecar_failclosed_and_timeout(
    file: &Path,
    rel_str: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("nomt-sidecar/src/main.rs")
        && prod.contains("NOMT_REQUIRE_API_KEY")
        && !prod.contains("PEER_SYNC_ENABLED")
    {
        findings.push(make_finding(
            "NOMT-SIDECAR-FAILCLOSED-AND-TIMEOUT-002",
            Severity::Critical,
            "nomt-sidecar sidecar_auth_middleware must fail closed (503) in PRODUCTION / PEER_SYNC_ENABLED when NOMT_SIDECAR_API_KEY is unset",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("nomt-sidecar/src/anchoring.rs")
        && prod.contains("struct AnchoringService")
        && prod.contains(&["http_client: reqwest::", "Client::new()"].concat())
    {
        findings.push(make_finding(
            "NOMT-SIDECAR-FAILCLOSED-AND-TIMEOUT-002",
            Severity::High,
            "AnchoringService must build reqwest::Client with bounded connect/request timeouts and redirect::Policy::none()",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("nomt-sidecar/src/peer_sync.rs")
        && prod.contains("struct PeerSyncService")
        && !prod.contains("broadcast_sem")
    {
        findings.push(make_finding(
            "NOMT-SIDECAR-FAILCLOSED-AND-TIMEOUT-002",
            Severity::High,
            "PeerSyncService must use redirect::Policy::none() and bound broadcast_store concurrency with a Semaphore",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_ais_mutation_quote_aware(
    file: &Path,
    rel_str: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if !rel_str.ends_with("ais-core/src/mutation.rs") {
        return;
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "collect_inline_test_corpus") {
        if fn_body.contains("for ch in line.chars()") && !fn_body.contains("in_str") {
            findings.push(make_finding(
                "AIS-MUTATION-QUOTE-AWARE-001",
                Severity::High,
                "mutation::collect_inline_test_corpus must track string/char literals and comments before counting braces",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_security_env_vendor_agnostic(
    file: &Path,
    rel_str: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let legacy_enc_key = ["FRESH", "CREDIT_TOKEN_ENCRYPTION_KEY"].concat();
    if rel_str.ends_with("security/src/encryption.rs")
        && prod.contains(&legacy_enc_key)
        && !prod.contains("TOKEN_ENCRYPTION_KEY")
    {
        findings.push(make_finding(
            "PROTO-VENDOR-AGNOSTIC-001",
            Severity::High,
            "Protocol EncryptionConfig::from_env must support vendor-neutral TOKEN_ENCRYPTION_KEY alongside legacy env aliases",
            file.to_path_buf(),
            1,
        ));
    }
}
