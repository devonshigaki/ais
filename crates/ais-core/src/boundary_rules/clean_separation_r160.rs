use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round160_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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

    if !ctx.pallets.contains(&PalletKind::Agents) {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    check_autocode_jail_r160(ctx, prod, findings);
    check_sensors_visitor_day_r160(ctx, prod, findings);
    check_mail_rfc8601_r160(ctx, prod, findings);
    check_chassis_loopback_r160(ctx, prod, findings);
    check_single_session_imap_r160(ctx, prod, findings);
}

fn check_autocode_jail_r160(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if !(ctx.norm.ends_with("agent-loop/src/autocode.rs") || ctx.norm.contains("r160/autocode.rs"))
    {
        return;
    }
    for body in extract_all_rust_fn_spans(prod, None, "resolve_worktree_path") {
        if body.contains("if let (Ok(") {
            findings.push(make_finding(
                "AUTOCODE-WORKTREE-FAILCLOSED-READ-AND-RG-TERMINATOR-R160-001",
                Severity::Critical,
                "resolve_worktree_path must fail closed when canonicalize fails (never fall through via `if let (Ok(...))`)",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
    for body in extract_all_rust_fn_spans(prod, None, "exec_tool") {
        let missing_read_jail =
            body.contains("\"read_file\"") && !body.contains("resolve_worktree_read_path(");
        let missing_rg_term = body.contains("Command::new(\"rg\")")
            && (!body.contains("\"-e\"")
                || !body.contains("\"--\"")
                || !body.contains("resolve_worktree_search_dir("));
        if missing_read_jail || missing_rg_term {
            findings.push(make_finding(
                "AUTOCODE-WORKTREE-FAILCLOSED-READ-AND-RG-TERMINATOR-R160-001",
                Severity::Critical,
                "autocode exec_tool must jail read_file/read_symbol_span/search_code via fail-closed worktree canonicalization and pass `rg -e pat --`",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}

fn check_sensors_visitor_day_r160(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if !(ctx.norm.ends_with("agent-loop/src/sensors.rs") || ctx.norm.contains("r160/sensors.rs")) {
        return;
    }
    for body in extract_all_rust_fn_spans(prod, None, "poll_posthog_project_telemetry") {
        if body.contains("GROUP BY win, event, pathname ORDER BY cnt DESC LIMIT 100")
            || !body.contains("build_posthog_visitor_day_funnel_hogql")
        {
            findings.push(make_finding(
                "AGT-POSTHOG-VISITOR-DAY-UNTRUNCATED-FUNNEL-R160-002",
                Severity::High,
                "poll_posthog_project_telemetry must compute visitor-day funnel drop-off via untruncated uniqExactIf HogQL instead of LIMIT 100 pathname-grouped rows",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}

fn check_mail_rfc8601_r160(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("agent-roles/src/mail_audit.rs")
        || ctx.norm.contains("r160/mail_audit.rs")
    {
        for body in extract_all_rust_fn_spans(prod, None, "is_spoofed_brand_or_unaligned") {
            if body.contains("auth_low.contains(\"dmarc=pass\")")
                || !body.contains("evaluate_topmost_trusted_auth_header")
            {
                findings.push(make_finding(
                    "AGT-MAIL-RFC8601-TOPMOST-AUTHSERV-COMMENT-STRIP-R160-003",
                    Severity::High,
                    "is_spoofed_brand_or_unaligned must evaluate topmost Authentication-Results via evaluate_topmost_trusted_auth_header",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for body in extract_all_rust_fn_spans(prod, None, "apply_unfolded_header_line") {
            if body.contains("m.authentication_results.push_str") {
                findings.push(make_finding(
                    "AGT-MAIL-RFC8601-TOPMOST-AUTHSERV-COMMENT-STRIP-R160-003",
                    Severity::High,
                    "apply_unfolded_header_line must keep only the topmost Authentication-Results header per RFC 8601 §5",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if ctx.norm.ends_with("agent-roles/src/secretary_imap.rs")
        || ctx.norm.contains("r160/secretary_imap.rs")
    {
        for body in extract_all_rust_fn_spans(prod, None, "has_authenticated_dmarc_or_dkim_pass") {
            if !body.contains("evaluate_topmost_trusted_auth_header") {
                findings.push(make_finding(
                    "AGT-MAIL-RFC8601-TOPMOST-AUTHSERV-COMMENT-STRIP-R160-003",
                    Severity::High,
                    "has_authenticated_dmarc_or_dkim_pass must verify trusted authserv-id and strip RFC 5322 comments via evaluate_topmost_trusted_auth_header",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_chassis_loopback_r160(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("agent-core/src/inference.rs") || ctx.norm.contains("r160/inference.rs") {
        for body in extract_all_rust_fn_spans(prod, None, "embed_text") {
            if !body.contains("is_chassis_loopback_url(") {
                findings.push(make_finding(
                    "AGT-CHASSIS-LOOPBACK-EMBED-AND-SYSTEMONE-R160-004",
                    Severity::High,
                    "embed_text must enforce is_chassis_loopback_url before dispatching embedding payloads",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for body in extract_all_rust_fn_spans(prod, None, "evaluate_systemone_triage") {
            if !body.contains("is_chassis_loopback_url(") {
                findings.push(make_finding(
                    "AGT-CHASSIS-LOOPBACK-EMBED-AND-SYSTEMONE-R160-004",
                    Severity::High,
                    "evaluate_systemone_triage must enforce is_chassis_loopback_url on /v1/systemone",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if ctx.norm.ends_with("agent-mcp/src/satellites.rs") || ctx.norm.contains("r160/satellites.rs")
    {
        for body in extract_all_rust_fn_spans(prod, None, "fetch_embedding_vector") {
            if !body.contains("is_chassis_loopback_url(") {
                findings.push(make_finding(
                    "AGT-CHASSIS-LOOPBACK-EMBED-AND-SYSTEMONE-R160-004",
                    Severity::High,
                    "fetch_embedding_vector must enforce is_chassis_loopback_url before POSTing exemplars",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_single_session_imap_r160(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if !(ctx.norm.ends_with("agent-roles/src/secretary_imap.rs")
        || ctx.norm.contains("r160/secretary_imap.rs"))
    {
        return;
    }
    for body in extract_all_rust_fn_spans(prod, None, "append_draft_to_mailbox_imaps") {
        if body.contains("draft_exists_over_imap_stream(")
            || !body.contains("append_draft_over_imap_stream_if_absent(")
        {
            findings.push(make_finding(
                "AGT-IMAP-SINGLE-SESSION-DRAFT-DEDUP-APPEND-R160-005",
                Severity::Medium,
                "append_draft_to_mailbox_imaps must deduplicate and append in a single IMAPS TLS session via append_draft_over_imap_stream_if_absent",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}
