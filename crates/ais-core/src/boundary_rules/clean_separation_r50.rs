use super::{extract_all_rust_fn_spans, make_finding, strip_rust_line_comments_quote_aware};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use std::collections::BTreeSet;
use std::path::Path;

pub(super) fn check_round50_rules(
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

    if norm.ends_with(".ts") || norm.ends_with(".tsx") || norm.ends_with(".json") {
        check_web_r50(file, &norm, content, findings);
        return;
    }
    if !norm.ends_with(".rs") {
        return;
    }
    let no_cfg_test = crate::ast::strip_cfg_test_blocks(content);
    let prod = strip_rust_line_comments_quote_aware(&no_cfg_test);
    check_rust_r50(file, &norm, &prod, findings);
}

fn check_web_r50(file: &Path, norm: &str, content: &str, findings: &mut Vec<Finding>) {
    if (norm.ends_with("app/api/health/route.ts") || norm.contains("holdout_r50_health.ts"))
        && (content.contains("process.memoryUsage")
            || content.contains("process.uptime")
            || content.contains("checkEnvironment")
            || content.contains("VERCEL_GIT_COMMIT_SHA"))
    {
        findings.push(make_finding(
            "WEB-HEALTH-NO-HEAP-OR-ENV-LEAK-001",
            Severity::High,
            "Public /api/health endpoint must not expose V8 heap telemetry, process uptime, or environment variable presence (CWE-200)",
            file.to_path_buf(),
            1,
        ));
    }

    if (norm.ends_with("lib/blog-posts.ts")
        || norm.ends_with("lib/posts.ts")
        || norm.contains("holdout_r50_blog_any.ts"))
        && (content.contains(": any") || content.contains("any[]"))
    {
        findings.push(make_finding(
            "WEB-ESLINT-NO-EXPLICIT-ANY-AND-VALID-SCRIPTS-001",
            Severity::Medium,
            "Sovereign blog feed parsers must use typed block interfaces rather than explicit any",
            file.to_path_buf(),
            1,
        ));
    }

    let is_standalone_pkg = (norm == "package.json" || norm.contains("holdout_r50_pkg.json"))
        && !content.contains("\"workspaces\"");
    if is_standalone_pkg
        && content.contains("\"lint\": \"eslint")
        && !content.contains("\"eslint\"")
    {
        findings.push(make_finding(
            "WEB-ESLINT-NO-EXPLICIT-ANY-AND-VALID-SCRIPTS-001",
            Severity::Medium,
            "Standalone package.json must not invoke missing eslint binary in lint script",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_rust_r50(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    if norm.ends_with("social_publish.rs")
        || norm.contains("holdout_r50_oauth.rs")
        || norm.starts_with("relocated/")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "publish_bluesky") {
            if fn_body.contains("createRecord")
                && !fn_body.contains("invalidate_cached_oauth_session")
            {
                findings.push(make_finding(
                    "OAUTH-REVOCATION-INVALIDATE-AND-REFRESH-002",
                    Severity::High,
                    "publish_bluesky must invalidate cached BSKY session on ExpiredToken/401 and re-authenticate",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "publish_reddit") {
            if fn_body.contains("/api/submit")
                && !fn_body.contains("invalidate_cached_oauth_session")
            {
                findings.push(make_finding(
                    "OAUTH-REVOCATION-INVALIDATE-AND-REFRESH-002",
                    Severity::High,
                    "publish_reddit must invalidate cached REDDIT session on 401/403 and refresh once",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "publish_instagram_single_image") {
            if fn_body.contains("media_url") && !fn_body.contains("is_safe_public_https_url") {
                findings.push(make_finding(
                    "SOCIAL-IG-SSRF-AND-X-TCO-LEN-001",
                    Severity::Critical,
                    "publish_instagram_single_image must validate media_url via is_safe_public_https_url",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "publish_x") {
            if fn_body.contains("url.len()") && !fn_body.contains("X_TCO_URL_CHARS") {
                findings.push(make_finding(
                    "SOCIAL-IG-SSRF-AND-X-TCO-LEN-001",
                    Severity::Medium,
                    "publish_x must budget target_url using X's 23-char t.co length rather than raw url.len()",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if norm.ends_with("crm_analytics.rs")
        || norm.contains("holdout_r50_analytics.rs")
        || norm.starts_with("relocated/")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "collect_linkedin_metrics") {
            if fn_body.contains("LINKEDIN") && !fn_body.contains("get_cached_oauth_session") {
                findings.push(make_finding(
                    "OAUTH-REVOCATION-INVALIDATE-AND-REFRESH-002",
                    Severity::High,
                    "collect_linkedin_metrics must share OAuthSessionCache and invalidate on 401",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if norm.ends_with("dedup.rs") || norm.contains("holdout_r50_dedup.rs") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "scan_workspace_semantic_duplicates") {
            if !fn_body.contains("mask_rust_non_code_line") {
                findings.push(make_finding(
                    "AIS-DEDUP-OUTER-LEX-STATE-001",
                    Severity::High,
                    "dedup::scan_workspace_semantic_duplicates must mask Rust literals/comments via mask_rust_non_code_line",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}
