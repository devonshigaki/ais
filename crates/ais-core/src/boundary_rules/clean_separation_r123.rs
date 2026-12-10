use super::{extract_all_rust_fn_spans_with_1hop_helpers, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round123_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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

    if is_srv && ctx.norm.ends_with("infra/mail/user-patches.sh") {
        check_mail_rfc8058_opendkim_r123(ctx, findings);
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if is_srv && prod.contains("fn ensure_agent_host_storage_and_secrets") {
        for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(
            prod,
            None,
            "ensure_agent_host_storage_and_secrets",
        ) {
            if fn_body.contains("sovereign-agent-secrets")
                && !fn_body.contains("EDGE_REPLAY_SECRET")
            {
                findings.push(make_finding(
                    "EDGE-REPLAY-SECRET-DEPLOY-PREFLIGHT-001",
                    Severity::Critical,
                    "ensure_agent_host_storage_and_secrets must verify EDGE_REPLAY_SECRET exists in sovereign-agent-secrets before rollout",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if !is_agents {
        return;
    }

    if prod.contains("fn ai_chat_completions")
        || prod.contains("fn chat_raw_openai_for")
        || prod.contains("fn chat_raw_openai_stream_for")
        || prod.contains("fn embed_text")
    {
        check_ai_local_slot_budget_r123(ctx, prod, findings);
    }

    if prod.contains("entity_canonical_github_repo")
        || prod.contains("fn entity_github_repos")
        || prod.contains("fn finish_lead_outbound_sweep")
        || prod.contains("\"zaplit/zaplit\"")
        || prod.contains("\"devonshigaki/tisming\"")
    {
        check_github_ssot_and_enclave_probe_r123(ctx, prod, findings);
    }

    if prod.contains("wake_satellite_blocking")
        || prod.contains("fn is_grounded_entity_outbound_draft")
        || prod.contains("fn dispatch_daily_role_digests")
    {
        check_sablier_wake_and_draft_hygiene_r123(ctx, prod, findings);
    }
}

fn check_mail_rfc8058_opendkim_r123(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !(ctx.raw.contains("postconf") || ctx.raw.contains("opendkim")) {
        return;
    }
    let ok = ctx.raw.contains("OmitHeaders")
        && ctx.raw.contains("List-Unsubscribe")
        && ctx.raw.contains("List-Unsubscribe-Post")
        && ctx.raw.contains("*@updates.");
    if !ok {
        findings.push(make_finding(
            "MAIL-RFC8058-OPENDKIM-UNSUB-AND-SUBDOMAIN-SIGN-001",
            Severity::Critical,
            "user-patches.sh must remove List-Unsubscribe from OpenDKIM OmitHeaders, oversign List-Unsubscribe-Post (RFC 8058 s4), and add *@updates.<domain> to SigningTable",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_ai_local_slot_budget_r123(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if prod.contains("fn ai_chat_completions") {
        for fn_body in
            extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "ai_chat_completions")
        {
            if !fn_body.contains("compact_tools_for_slot") {
                findings.push(make_finding(
                    "AI-LOCAL-TOOL-COMPACT-AND-SLOT-FLOOR-001",
                    Severity::Critical,
                    "ai_chat_completions must compact & cap tool JSON schemas via compact_tools_for_slot so 55+ Twenty tools never overflow 4096/8192 llama-server slots",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }

    for fn_name in ["chat_raw_openai_for", "chat_raw_openai_stream_for"] {
        if prod.contains(fn_name) {
            for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, fn_name) {
                let compact: String = fn_body.chars().filter(|c| !c.is_whitespace()).collect();
                if compact.contains("max(8_000)")
                    || compact.contains("max(8000)")
                    || compact.contains("max(4_200)")
                    || compact.contains("max(4200)")
                {
                    findings.push(make_finding(
                        "AI-LOCAL-TOOL-COMPACT-AND-SLOT-FLOOR-001",
                        Severity::Critical,
                        format!("{fn_name} must not enforce post-subtraction .max(8_000)/.max(4_200) floors that overflow 4096/8192 slots"),
                        ctx.file.to_path_buf(),
                        1,
                    ));
                    return;
                }
            }
        }
    }

    if prod.contains("fn embed_text") {
        for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "embed_text") {
            if fn_body.contains(".take(1500)") || fn_body.contains(".take(1_500)") {
                findings.push(make_finding(
                    "AI-LOCAL-TOOL-COMPACT-AND-SLOT-FLOOR-001",
                    Severity::High,
                    "embed_text must bound input <= 1000 chars for :8093 bge-small-en-v1.5 -c 512",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
}

fn check_github_ssot_and_enclave_probe_r123(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if prod.contains("fn entity_canonical_github_repo")
        || prod.contains("\"zaplit/zaplit\"")
        || prod.contains("\"devonshigaki/tisming\"")
    {
        findings.push(make_finding(
            "CLEAN-SEP-GITHUB-REPO-SSOT-NO-404-SLUGS-001",
            Severity::High,
            "Remove duplicate entity_canonical_github_repo / 404 repo slugs and delegate exclusively to entity_github_repos",
            ctx.file.to_path_buf(),
            1,
        ));
        return;
    }

    if prod.contains("fn entity_github_repos") {
        for fn_body in
            extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "entity_github_repos")
        {
            if fn_body.contains("\"devonshigaki/agents\"")
                || fn_body.contains("\"devonshigaki/shigaki-srv\"")
                || fn_body.contains("\"devonshigaki/freshcredit\"")
            {
                findings.push(make_finding(
                    "CLEAN-SEP-GITHUB-REPO-SSOT-NO-404-SLUGS-001",
                    Severity::High,
                    "entity_github_repos must exclude private bare-metal 404 slugs (devonshigaki/agents, devonshigaki/shigaki-srv) and use FreshCredit/beta",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }

    if prod.contains("fn finish_lead_outbound_sweep") {
        for fn_body in
            extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "finish_lead_outbound_sweep")
        {
            if fn_body.contains("analytics.pagespeed_insights")
                && !fn_body.contains("ZeroHumanEyesEnclave")
            {
                findings.push(make_finding(
                    "CLEAN-SEP-GITHUB-REPO-SSOT-NO-404-SLUGS-001",
                    Severity::High,
                    "finish_lead_outbound_sweep must skip analytics.pagespeed_insights on ZeroHumanEyesEnclave (NXDOMAIN freshprotocol.org)",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
}

fn check_sablier_wake_and_draft_hygiene_r123(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if prod.contains("wake_satellite_blocking") {
        let compact: String = prod.chars().filter(|c| !c.is_whitespace()).collect();
        let mut rest = compact.as_str();
        while let Some(pos) = rest.find("wake_satellite_blocking") {
            let prefix = &rest[..pos];
            let stmt_start = prefix
                .rfind(';')
                .max(prefix.rfind('{'))
                .map(|i| i + 1)
                .unwrap_or(0);
            let stmt_head = &prefix[stmt_start..];
            if stmt_head.starts_with("let_=") {
                findings.push(make_finding(
                    "AGENT-SABLIER-WAKE-AND-DRAFT-HYGIENE-001",
                    Severity::High,
                    "Never discard Sablier wake_satellite_blocking(...) return value with `let _ =`; fail closed or return cleanly when false",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
            rest = &rest[pos + "wake_satellite_blocking".len()..];
        }
    }

    if prod.contains("fn is_grounded_entity_outbound_draft") {
        for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(
            prod,
            None,
            "is_grounded_entity_outbound_draft",
        ) {
            if !fn_body.contains("[industry]")
                || !fn_body.contains("we do not have any partnerships")
            {
                findings.push(make_finding(
                    "AGENT-SABLIER-WAKE-AND-DRAFT-HYGIENE-001",
                    Severity::High,
                    "is_grounded_entity_outbound_draft must reject bracket placeholders ([industry]) and polite-rejection copy",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }

    if prod.contains("fn dispatch_daily_role_digests") {
        for fn_body in
            extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "dispatch_daily_role_digests")
        {
            if fn_body.contains("LEAD_OUTBOUND_SALES_DRAFT")
                && !fn_body.contains("no_eligible_commercial_recipient")
            {
                findings.push(make_finding(
                    "AGENT-SABLIER-WAKE-AND-DRAFT-HYGIENE-001",
                    Severity::High,
                    "dispatch_daily_role_digests must terminally complete LEAD_OUTBOUND_SALES_DRAFT when roster has no commercial recipient",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
}
