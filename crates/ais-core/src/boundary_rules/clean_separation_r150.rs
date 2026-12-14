use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round150_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
        || ctx.norm.contains("node_modules/")
        || ctx.norm.contains("/target/")
        || ctx.norm.ends_with(".md")
        || ctx.norm.contains("/docs/")
        || ctx.norm.starts_with("docs/")
    {
        return;
    }

    let is_ag =
        ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core);
    let is_fc =
        ctx.pallets.contains(&PalletKind::FreshCredit) || ctx.pallets.contains(&PalletKind::Core);

    if is_fc {
        if (ctx
            .norm
            .ends_with("shared/packages/shared-lib/src/posthog.ts")
            || ctx.norm.contains("r150/posthog.ts"))
            && (!ctx.raw.contains("ph.__SV = 1.2")
                || !ctx.raw.contains("persistence: 'localStorage'"))
        {
            findings.push(make_finding(
                "POSTHOG-STUB-QUEUE-PROXY-MATCHER-AND-CALIBRATED-FISHER-001",
                Severity::High,
                "website shared-lib posthog.ts must install window.posthog.__SV = 1.2 stub queue and persistence: 'localStorage' for first-party /_fc_t proxy",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        if ((ctx.norm.ends_with("/proxy.ts") && ctx.norm.contains("apps/product/website/"))
            || ctx.norm.contains("r150/website_proxy.ts"))
            && ctx.raw.contains("matcher:")
            && !ctx.raw.contains("_fc_t")
        {
            findings.push(make_finding(
                "POSTHOG-STUB-QUEUE-PROXY-MATCHER-AND-CALIBRATED-FISHER-001",
                Severity::High,
                "Next.js proxy.ts matcher must exclude _fc_t so next-intl never redirects PostHog capture traffic",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if !is_ag {
        return;
    }
    check_agents_round150(ctx, prod, findings);
}

fn check_agents_round150(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("agent-loop/src/main.rs")
        || ctx.norm.contains("r150/agent_loop_main.rs"))
        && prod.contains("select_next_portfolio_index")
        && !prod.contains("budget_db_path")
    {
        findings.push(make_finding(
            "AUTOCODE-PORTFOLIO-SHARED-BUDGET-AND-BASE-BRANCH-001",
            Severity::Critical,
            "agent-loop --portfolio must share one root budget_db_path across all portfolio repos",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    if (ctx.norm.ends_with("agent-loop/src/autocode.rs") || ctx.norm.contains("r150/autocode.rs"))
        && ((prod.contains("create_draft_pr(") && !prod.contains("base_branch"))
            || (prod.contains("fn measure_parity_and_capture") && !prod.contains("run_fmt"))
            || (prod.contains("run_carbon_multimodal_audit(") && !prod.contains("changed_files()")))
    {
        let rule = if prod.contains("create_draft_pr(") && !prod.contains("base_branch") {
            "AUTOCODE-PORTFOLIO-SHARED-BUDGET-AND-BASE-BRANCH-001"
        } else {
            "AUTOCODE-BASELINE-NO-FMT-AND-NONEMPTY-DIFF-GATE-001"
        };
        findings.push(make_finding(
            rule,
            Severity::Critical,
            "autocode.rs must resolve base_branch dynamically, skip cargo fmt on baseline_v0, and enforce non-empty changed_files() before multimodal audit",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    if (ctx.norm.ends_with("agent-loop/src/sandbox.rs") || ctx.norm.contains("r150/sandbox.rs"))
        && prod.contains("fn strictly_non_regressing_over")
        && (prod.contains("self.max_ccn == 0") || !prod.contains("base_branch"))
    {
        findings.push(make_finding(
            "AUTOCODE-PORTFOLIO-SHARED-BUDGET-AND-BASE-BRANCH-001",
            Severity::Critical,
            "sandbox.rs ParityVector must fail closed on zero max_ccn collapse and WorktreeSandbox must track base_branch",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    if (ctx.norm.ends_with("agent-loop/src/sensors.rs") || ctx.norm.contains("r150/sensors.rs"))
        && prod.contains("fn poll_posthog_project_telemetry")
        && (prod.contains("is_significant_dropoff(0,") || prod.contains("checkout_completed"))
    {
        findings.push(make_finding(
            "POSTHOG-STUB-QUEUE-PROXY-MATCHER-AND-CALIBRATED-FISHER-001",
            Severity::High,
            "sensors.rs poll_posthog_project_telemetry must compare 24h vs trailing 7d conversion over real instrumented events (no 0-dropoff tautology)",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    if ctx.norm.ends_with("agent-roles/src/secretary_imap.rs")
        || ctx.norm.contains("r150/secretary_imap.rs")
    {
        for body in extract_all_rust_fn_spans(prod, None, "append_draft_over_imap_stream") {
            if body.contains("format_rfc5321_data_body")
                || body.contains(".replace(\"\\r\\n..\"")
                || !body.contains("build_rfc5322_headers_for_sender")
            {
                findings.push(make_finding(
                    "IMAP-DRAFTS-LITERAL-NO-SMTP-DOTSTUFF-AND-SENDER-NAME-001",
                    Severity::High,
                    "append_draft_over_imap_stream must use sender's display name (build_rfc5322_headers_for_sender) and raw RFC 3501 literal CRLF framing without SMTP dot-stuffing",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if ctx.norm.ends_with("agent-roles/src/billing.rs") || ctx.norm.contains("r150/billing.rs") {
        for body in extract_all_rust_fn_spans(prod, None, "audit_pending_agreements") {
            if body.contains("ensure_documenso_4stage_templates") {
                findings.push(make_finding(
                    "DOCUMENSO-WAKE-ORDER-AND-PER-SEAT-BOARD-RECAP-001",
                    Severity::High,
                    "ensure_documenso_4stage_templates must execute after Sablier sign wake inside fetch_pending_documenso_docs, not before",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if ctx.norm.ends_with("agent-roles/src/secretary_tunnel.rs")
        || ctx.norm.contains("r150/secretary_tunnel.rs")
    {
        for body in extract_all_rust_fn_spans(prod, None, "dispatch_post_meeting_recaps") {
            if body.contains("board_roster_members") && !body.contains("meet_recap:{room}:{}") {
                findings.push(make_finding(
                    "DOCUMENSO-WAKE-ORDER-AND-PER-SEAT-BOARD-RECAP-001",
                    Severity::High,
                    "Board post-meeting recap dispatch must claim per-seat meet_recap:{room}:{email} slots and release only failed seats",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}
