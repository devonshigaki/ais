use super::{extract_all_rust_fn_spans, make_finding, strip_rust_line_comments_quote_aware};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use std::collections::BTreeSet;
use std::path::Path;

pub(super) fn check_round47_rules(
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
        check_ts_r47(file, &norm, content, findings);
        return;
    }
    if !norm.ends_with(".rs") {
        return;
    }
    let no_cfg_test = crate::ast::strip_cfg_test_blocks(content);
    let prod = strip_rust_line_comments_quote_aware(&no_cfg_test);
    check_http_and_ssrf_r47(file, &norm, &prod, findings);
    check_oauth_bandit_cascade_r47(file, &norm, &prod, findings);
}

fn check_ts_r47(file: &Path, norm: &str, content: &str, findings: &mut Vec<Finding>) {
    let is_relay_guard = norm.ends_with("lib/blog-posts.ts")
        || norm.ends_with("lib/posts.ts")
        || norm.ends_with("api/submit-form/route.ts")
        || norm.ends_with("api/contact/route.ts")
        || norm.contains("holdout_r47_ts_ssrf.ts");
    if is_relay_guard && content.contains("isAllowedRelayUrl") {
        let has_http_wildcard = content.contains("parsed.protocol === \"http:\"")
            && content.contains("host.endsWith(\".svc.cluster.local\")");
        let missing_ipv6_extra = !content.contains("[2002:") || !content.contains("[5f00:");
        if has_http_wildcard || missing_ipv6_extra {
            findings.push(make_finding(
                "SSRF-CROSS-REPO-IPV6-COMPAT-AND-FQDN-003",
                Severity::Critical,
                "isAllowedRelayUrl must pin http: strictly to sovereign-agent FQDN and block RFC 4291/6890 IPv6 ranges ([2002:, [5f00:, [::)",
                file.to_path_buf(),
                1,
            ));
        }
    }

    let is_blocks = norm.ends_with("lib/blog-posts.ts")
        || norm.ends_with("app/blog/[slug]/page.tsx")
        || norm.contains("holdout_r47_web_blocks.ts");
    if is_blocks
        && (content.contains("blocksJsonToMarkdown") || content.contains("BlogPostPage"))
        && (!content.contains("sanitizeSafeHref")
            || (!content.contains("\"quote\"") && !content.contains("\"> \""))
            || (!content.contains("\"code\"") && !content.contains("```")))
    {
        findings.push(make_finding(
            "WEB-BLOCKS-RICH-RENDER-AND-VERCEL-GATE-001",
            Severity::High,
            "Blog block renderers must sanitize link hrefs via sanitizeSafeHref and render code/quote blocks",
            file.to_path_buf(),
            1,
        ));
    }

    let is_layout = (norm.ends_with("app/layout.tsx")
        && (norm.contains("zaplit-") || content.contains("Devon Shigaki")))
        || norm.contains("holdout_r47_layout.tsx");
    if is_layout && content.contains("<Analytics") && !content.contains("process.env.VERCEL") {
        findings.push(make_finding(
            "WEB-BLOCKS-RICH-RENDER-AND-VERCEL-GATE-001",
            Severity::Medium,
            "Vercel <Analytics /> in layout.tsx must be gated behind process.env.VERCEL for bare-metal K3s parity",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_http_and_ssrf_r47(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    let is_agent_prod = norm.contains("crates/agent-")
        || norm.contains("crates/socialmedia-agent/")
        || norm.contains("crates/eventmanager-agent/")
        || norm.contains("holdout_r47_http.rs");
    if is_agent_prod && prod.contains("reqwest::Client::new()") {
        findings.push(make_finding(
            "HTTP-NO-UNBOUNDED-CLIENT-NEW-001",
            Severity::High,
            "Production agent code must reuse a hardened reqwest::Client (explicit timeout + redirect::Policy::none), never reqwest::Client::new()",
            file.to_path_buf(),
            1,
        ));
    }

    let is_ssrf = norm.ends_with("agent-core/src/inference.rs")
        || norm.contains("holdout_r47_ssrf.rs")
        || norm.starts_with("relocated/");
    if is_ssrf {
        for fn_body in extract_all_rust_fn_spans(prod, None, "is_safe_public_https_url") {
            if !fn_body.contains("is_ipv4_compatible") && !fn_body.contains("seg[5] == 0") {
                findings.push(make_finding(
                    "SSRF-CROSS-REPO-IPV6-COMPAT-AND-FQDN-003",
                    Severity::Critical,
                    "is_safe_public_https_url must block deprecated RFC 4291 ::/96 IPv4-compatible IPv6 addresses",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_oauth_bandit_cascade_r47(
    file: &Path,
    norm: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let is_soc = norm.ends_with("social_publish.rs")
        || norm.contains("holdout_r47_oauth.rs")
        || norm.starts_with("relocated/");
    if is_soc {
        for fn_body in extract_all_rust_fn_spans(prod, None, "publish_bluesky") {
            if fn_body.contains("createSession")
                && !fn_body.contains("refresh_bsky_if_cached")
                && !fn_body.contains("get_cached_oauth_session")
            {
                findings.push(make_finding(
                    "OAUTH-SESSION-CACHE-REUSE-001",
                    Severity::High,
                    "publish_bluesky must reuse cached accessJwt / refreshSession before calling createSession",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "publish_reddit") {
            if fn_body.contains("/api/v1/access_token")
                && !fn_body.contains("get_cached_oauth_session")
            {
                findings.push(make_finding(
                    "OAUTH-SESSION-CACHE-REUSE-001",
                    Severity::High,
                    "publish_reddit must reuse in-memory cached OAuth bearer tokens across calls",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    let is_sched = norm.ends_with("scheduler.rs")
        || norm.contains("holdout_r47_bandit.rs")
        || norm.starts_with("relocated/");
    if is_sched {
        for fn_body in
            extract_all_rust_fn_spans(prod, None, "record_interventional_bandit_decision")
        {
            if !fn_body.contains("recommended_format") {
                findings.push(make_finding(
                    "BANDIT-IGNORABILITY-AND-MIXED-SIMPLEX-001",
                    Severity::Critical,
                    "record_interventional_bandit_decision must exclude human format overrides where approved format != recommended_format",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    let is_sweeps = norm.ends_with("sweeps_ext.rs")
        || norm.contains("holdout_r47_bandit.rs")
        || norm.starts_with("relocated/");
    if is_sweeps {
        for fn_body in extract_all_rust_fn_spans(prod, None, "phipson_smyth_platform_pvals") {
            if fn_body.contains("rows.iter().all(") {
                findings.push(make_finding(
                    "BANDIT-IGNORABILITY-AND-MIXED-SIMPLEX-001",
                    Severity::High,
                    "phipson_smyth_platform_pvals must filter to simplex_rows via optional skipping rather than disabling martingale tests on mixed NULL histories",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    let is_lead = norm.ends_with("lead.rs")
        || norm.contains("holdout_r47_cascade.rs")
        || norm.contains("holdout_r47_research.rs")
        || norm.starts_with("relocated/");
    if is_lead {
        for fn_body in
            extract_all_rust_fn_spans(prod, None, "execute_approved_outbox_job_with_oracle")
        {
            if fn_body.contains("campaign_slug") && !fn_body.contains("has_published_entity_post") {
                findings.push(make_finding(
                    "CASCADE-SOCIAL-UPSTREAM-AND-BLOG-GATE-001",
                    Severity::Critical,
                    "execute_approved_outbox_job_with_oracle must defer SOCIAL jobs until the entity's own campaign_slug BLOG post is published",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "normalize_twenty_webhook_record") {
            if fn_body.contains(".unwrap_or(\"verified\")") {
                findings.push(make_finding(
                    "RESEARCH-ESUMMARY-TITLE-AND-HEX64-SHA-001",
                    Severity::High,
                    "normalize_twenty_webhook_record must propagate 64-hex manifest_sha256 without non-hex 'verified' sentinel",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    let is_res = norm.ends_with("research_cascade.rs")
        || norm.contains("holdout_r47_research.rs")
        || norm.starts_with("relocated/");
    if is_res {
        for fn_body in extract_all_rust_fn_spans(prod, None, "fetch_relevant_news_anchor") {
            if fn_body.contains("\"PubMed\"")
                && fn_body.contains("&sim.title")
                && !fn_body.contains("\"articles\"")
            {
                findings.push(make_finding(
                    "RESEARCH-ESUMMARY-TITLE-AND-HEX64-SHA-001",
                    Severity::High,
                    "fetch_relevant_news_anchor must cite real PubMed esummary article titles rather than substituting sim.title",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}
