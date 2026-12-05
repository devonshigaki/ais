use super::{extract_all_rust_fn_spans, make_finding, strip_rust_line_comments_quote_aware};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use std::collections::BTreeSet;
use std::path::Path;

pub(super) fn check_round49_rules(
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

    if norm.ends_with(".ts")
        || norm.ends_with(".tsx")
        || norm.ends_with(".json")
        || norm.ends_with(".yaml")
        || norm.ends_with(".yml")
    {
        check_web_ci_r49(file, &norm, content, findings);
        return;
    }
    if !norm.ends_with(".rs") {
        return;
    }
    let no_cfg_test = crate::ast::strip_cfg_test_blocks(content);
    let prod = strip_rust_line_comments_quote_aware(&no_cfg_test);
    check_rust_r49(file, &norm, &prod, findings);
}

fn check_web_ci_r49(file: &Path, norm: &str, content: &str, findings: &mut Vec<Finding>) {
    let is_zaplit_mw = (norm.ends_with("zaplit-com/middleware.ts")
        || norm.ends_with("zaplit-org/middleware.ts"))
        || norm.contains("holdout_r49_cors.ts");
    if is_zaplit_mw {
        let has_vercel_wildcard = content.contains(".vercel.app");
        let has_legacy_wh_hdr = content.contains("X-Webhook-Secret");
        let has_prod_localhost =
            content.contains("\"http://localhost:3000\"") && !content.contains("NODE_ENV");
        let missing_vary = !content.contains("\"Vary\"") && !content.contains("'Vary'");
        let org_cross_brand = norm.ends_with("zaplit-org/middleware.ts")
            && content.contains("\"https://zaplit.com\"");
        if has_vercel_wildcard
            || has_legacy_wh_hdr
            || has_prod_localhost
            || missing_vary
            || org_cross_brand
        {
            findings.push(make_finding(
                "WEB-CORS-DOMAIN-ISOLATION-AND-VARY-001",
                Severity::High,
                "Zaplit middleware.ts must isolate per-brand origins (zero .vercel.app, zero prod localhost, zero X-Webhook-Secret) and emit Vary: Origin",
                file.to_path_buf(),
                1,
            ));
        }
    }

    if norm.ends_with("zaplit-com/cloudbuild.yaml")
        || norm.ends_with("zaplit-org/cloudbuild.yaml")
        || norm.contains("holdout_r49_cloudbuild.yaml")
    {
        let bad_ctx = content.lines().any(|l| {
            let t = l.trim();
            t == "- './zaplit-com'" || t == "- './zaplit-org'"
        });
        if bad_ctx || content.contains("TWENTY_API_KEY") {
            findings.push(make_finding(
                "DOCKER-MONOREPO-CONTEXT-PARITY-001",
                Severity::High,
                "Zaplit cloudbuild.yaml must build from monorepo root context ('.') with -f ./zaplit-{com,org}/Dockerfile and omit retired TWENTY_API_KEY",
                file.to_path_buf(),
                1,
            ));
        }
    }

    if (norm.ends_with("zaplit-com/package.json")
        || norm.ends_with("zaplit-org/package.json")
        || norm.contains("holdout_r49_pkg.json"))
        && !content.contains("\"test:run\"")
    {
        findings.push(make_finding(
            "WEB-VITEST-SCRIPT-AND-ENV-PARITY-001",
            Severity::Medium,
            "Zaplit app package.json must define test:run script matching root pnpm test runner",
            file.to_path_buf(),
            1,
        ));
    }

    if (norm.ends_with("zaplit-com/vitest.config.ts")
        || norm.ends_with("zaplit-org/vitest.config.ts")
        || norm.contains("holdout_r49_vitest.ts"))
        && (content.contains("environment: 'jsdom'") || content.contains("environment: \"jsdom\""))
    {
        findings.push(make_finding(
            "WEB-VITEST-SCRIPT-AND-ENV-PARITY-001",
            Severity::Medium,
            "Zaplit vitest.config.ts must use installed environment: 'node' rather than uninstalled jsdom",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_rust_r49(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    if norm.ends_with("verifier.rs")
        || norm.contains("holdout_r49_verifier.rs")
        || norm.starts_with("relocated/")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "strip_stat_edges") {
            if !fn_body.contains("'*'") || !fn_body.contains("'`'") {
                findings.push(make_finding(
                    "AI-CLAIM-MARKDOWN-AND-501C3-URL-TOCTOU-001",
                    Severity::Critical,
                    "strip_stat_edges must strip Markdown formatting delimiters (*, _, `, ~) so **p=...** cannot evade AI-CLAIM-GROUND-001",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "verify_publish_time_guards") {
            if !fn_body.contains("collect_block_urls") {
                findings.push(make_finding(
                    "AI-CLAIM-MARKDOWN-AND-501C3-URL-TOCTOU-001",
                    Severity::Critical,
                    "verify_publish_time_guards must walk JSON blocks via collect_block_urls to enforce the 501(c)(3) commercial-CTA firewall",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if norm.ends_with("lead.rs")
        || norm.contains("holdout_r49_lead.rs")
        || norm.contains("holdout_r49_campaign.rs")
        || norm.starts_with("relocated/")
    {
        for fn_body in
            extract_all_rust_fn_spans(prod, None, "execute_approved_outbox_job_with_oracle")
        {
            if fn_body.contains("verify_publish_time_guards") && !fn_body.contains("\"target_url\"")
            {
                findings.push(make_finding(
                    "AI-CLAIM-MARKDOWN-AND-501C3-URL-TOCTOU-001",
                    Severity::Critical,
                    "execute_approved_outbox_job_with_oracle must include payload[\"target_url\"] in social_ctas passed to verify_publish_time_guards",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "stage_campaign_in_twenty_crm") {
            if fn_body.contains("/rest/contentCampaigns")
                && !fn_body.contains("researchSourceUrl%5Beq%5D")
            {
                findings.push(make_finding(
                    "CASCADE-CAMPAIGN-CRM-IDEMPOTENT-001",
                    Severity::High,
                    "stage_campaign_in_twenty_crm must query contentCampaigns?filter=researchSourceUrl[eq] before POST to avoid duplicates",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if norm.ends_with("reconciler.rs")
        || norm.contains("holdout_r49_reconciler.rs")
        || norm.starts_with("relocated/")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "classify_rule_tier") {
            if !fn_body.contains("\"SSRF-\"")
                || !fn_body.contains("\"WEBHOOK-\"")
                || !fn_body.contains("\"AI-CLAIM-\"")
            {
                findings.push(make_finding(
                    "AIS-RECONCILER-TIER-TOTALITY-001",
                    Severity::High,
                    "reconciler::classify_rule_tier must classify SSRF-, WEBHOOK-, and AI-CLAIM- rules explicitly above ErgonomicConvenience",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}
