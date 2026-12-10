use super::{extract_all_rust_fn_spans_with_1hop_helpers, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round121_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/ais-cli/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
        || ctx.norm.ends_with(".md")
        || ctx.norm.contains("/docs/")
        || ctx.norm.starts_with("docs/")
    {
        return;
    }

    let is_agents =
        ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core);
    let is_srv =
        ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core);
    let is_research = ctx.pallets.contains(&PalletKind::Research);

    if (is_agents || is_srv) && !is_research && ctx.norm.ends_with("rust-toolchain.toml") {
        check_toolchain_components_r121(ctx, findings);
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if is_agents {
        if prod.contains("EntitySlug::FreshcreditOrg")
            || prod.contains("sync_twenty_flagged_apollo_enrichment")
        {
            check_org_sat_and_enrich_r121(ctx, prod, findings);
        }
        if prod.contains("should_trash_secretary_garbage")
            || prod.contains("BODY.PEEK[HEADER.FIELDS")
        {
            check_imap_header_sieve_bijection_r121(ctx, prod, findings);
        }
        if prod.contains("fn disambiguate_openalex_authors") {
            check_openalex_failclosed_disambig_r121(ctx, prod, findings);
        }
        if prod.contains("fn verify_statistical_claims_with_mode")
            || prod.contains("fn collect_attested_tokens")
        {
            check_stat_inequality_and_sign_r121(ctx, prod, findings);
        }
        if prod.contains("fn collect_linkedin_metrics")
            || prod.contains("fn collect_reddit_metrics")
            || prod.contains("fn summarize_stripe_subscriptions")
            || prod.contains("fn fetch_stripe_summary_with_base")
        {
            check_mcp_analytics_and_stripe_net_mrr_r121(ctx, prod, findings);
        }
    }
}

fn check_toolchain_components_r121(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let has_all = ctx.raw.contains("components")
        && ctx.raw.contains("\"rustfmt\"")
        && ctx.raw.contains("\"clippy\"")
        && ctx.raw.contains("\"rust-analyzer\"");
    if !has_all {
        findings.push(make_finding(
            "RUST-WORKSPACE-TOOLCHAIN-COMPONENTS-001",
            Severity::High,
            "agents/shigaki-srv rust-toolchain.toml must declare components = [\"rustfmt\", \"clippy\", \"rust-analyzer\"] (leaving research/rust-toolchain.toml untouched for OSF SHA256 reproducibility)",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_org_sat_and_enrich_r121(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    let lines: Vec<&str> = prod.lines().collect();
    for (idx, line) in lines.iter().enumerate() {
        if line.contains("EntitySlug::FreshcreditOrg") && line.contains("=>") {
            let window = lines[idx..(idx + 3).min(lines.len())].join(" ");
            if window.contains("devonshigaki/freshcredit") {
                findings.push(make_finding(
                    "CLEAN-SEP-ORG-SAT-AND-ENRICH-ENTITY-001",
                    Severity::Critical,
                    "501(c)(3) FreshcreditOrg satellite repo must map to FreshCredit/fresh-protocol, not commercial devonshigaki/freshcredit",
                    ctx.file.to_path_buf(),
                    idx + 1,
                ));
                return;
            }
        }
    }

    for seg in prod
        .split("pub async fn sync_twenty_flagged_apollo_enrichment")
        .skip(1)
    {
        let sig = seg.split('{').next().unwrap_or(seg);
        if !sig.contains("EntitySlug") {
            findings.push(make_finding(
                "CLEAN-SEP-ORG-SAT-AND-ENRICH-ENTITY-001",
                Severity::Critical,
                "sync_twenty_flagged_apollo_enrichment* must accept explicit entity: EntitySlug with zero FreshcreditCom fallback wrappers",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}

fn check_imap_header_sieve_bijection_r121(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if prod.contains("BODY.PEEK[HEADER.FIELDS") {
        for seg in prod.split("BODY.PEEK[HEADER.FIELDS").skip(1) {
            let hdrs = seg.split(')').next().unwrap_or("");
            for req in ["TO", "CC", "REPLY-TO", "AUTO-SUBMITTED", "X-RSPAMD-ACTION"] {
                if !hdrs.contains(req) {
                    findings.push(make_finding(
                        "IMAP-HEADER-SIEVE-BIJECTION-001",
                        Severity::Critical,
                        format!("Secretary IMAP UID FETCH header list missing '{req}' required by mail_audit sieves"),
                        ctx.file.to_path_buf(),
                        1,
                    ));
                    return;
                }
            }
        }
    }

    if prod.contains("fn should_trash_secretary_garbage") {
        for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(
            prod,
            None,
            "should_trash_secretary_garbage",
        ) {
            if !fn_body.contains("msg.to_hdr")
                || !fn_body.contains("msg.cc_hdr")
                || !fn_body.contains("msg.reply_to")
                || !fn_body.contains("msg.auto_submitted")
            {
                findings.push(make_finding(
                    "IMAP-HEADER-SIEVE-BIJECTION-001",
                    Severity::Critical,
                    "should_trash_secretary_garbage must pass parsed to_hdr, cc_hdr, reply_to, and auto_submitted (never empty strings)",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
}

fn check_openalex_failclosed_disambig_r121(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for fn_body in
        extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "disambiguate_openalex_authors")
    {
        if fn_body.contains(".or_else(|| results.first())") || !fn_body.contains("affiliations") {
            findings.push(make_finding(
                "AGENT-OPENALEX-FAILCLOSED-DISAMBIG-001",
                Severity::High,
                "disambiguate_openalex_authors must check last_known_institutions and affiliations.{display_name,ror} and fail closed (None) when target_institution misses",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}

fn check_stat_inequality_and_sign_r121(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if prod.contains("fn verify_statistical_claims_with_mode") {
        for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(
            prod,
            None,
            "verify_statistical_claims_with_mode",
        ) {
            if !fn_body.contains("strip_prefix(\"p<=\")")
                || !fn_body.contains("strip_prefix(\"p>=\")")
                || !fn_body.contains("strip_prefix(\"p>\")")
            {
                findings.push(make_finding(
                    "AI-CLAIM-STAT-INEQUALITY-AND-SIGN-001",
                    Severity::Critical,
                    "verify_statistical_claims_with_mode must strip p<=, p>=, and p> before p< so inequality claims cannot evade manifest verification",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }

    if prod.contains("fn collect_attested_tokens") {
        for fn_body in
            extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "collect_attested_tokens")
        {
            if !fn_body.contains("strip_prefix('-')") {
                findings.push(make_finding(
                    "AI-CLAIM-STAT-INEQUALITY-AND-SIGN-001",
                    Severity::Critical,
                    "collect_attested_tokens must classify negative numeric scalars (strip_prefix('-')) into attested_numbers",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
}

fn check_mcp_analytics_and_stripe_net_mrr_r121(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if prod.contains("fn collect_linkedin_metrics") {
        for fn_body in
            extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "collect_linkedin_metrics")
        {
            if !fn_body.contains("ugcPosts=List(") {
                findings.push(make_finding(
                    "MCP-LINKEDIN-UGC-REDDIT-REFRESH-AND-STRIPE-NET-MRR-001",
                    Severity::High,
                    "collect_linkedin_metrics must issue separate Rest.li 2.0 ugcPosts=List(...) query alongside shares=List(...)",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }

    if prod.contains("fn collect_reddit_metrics") {
        for fn_body in
            extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "collect_reddit_metrics")
        {
            if !fn_body.contains("refresh_reddit_access_token_with_base") {
                findings.push(make_finding(
                    "MCP-LINKEDIN-UGC-REDDIT-REFRESH-AND-STRIPE-NET-MRR-001",
                    Severity::High,
                    "collect_reddit_metrics must refresh OAuth token via refresh_reddit_access_token_with_base and retry on 401/403",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }

    if prod.contains("fn summarize_stripe_subscriptions") {
        for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(
            prod,
            None,
            "summarize_stripe_subscriptions",
        ) {
            if !fn_body.contains("cancel_at_period_end")
                || !fn_body.contains("discounts")
                || !fn_body.contains("percent_off")
                || !fn_body.contains("duration")
            {
                findings.push(make_finding(
                    "MCP-LINKEDIN-UGC-REDDIT-REFRESH-AND-STRIPE-NET-MRR-001",
                    Severity::High,
                    "summarize_stripe_subscriptions must exclude cancel_at_period_end and deduct recurring discounts/coupons (ignoring duration==\"once\")",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }

    if prod.contains("fn fetch_stripe_summary_with_base") {
        for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(
            prod,
            None,
            "fetch_stripe_summary_with_base",
        ) {
            if !fn_body.contains("expand[]=data.discounts.source.coupon") {
                findings.push(make_finding(
                    "MCP-LINKEDIN-UGC-REDDIT-REFRESH-AND-STRIPE-NET-MRR-001",
                    Severity::High,
                    "fetch_stripe_summary_with_base must expand data.discounts.source.coupon on /v1/subscriptions",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
}
