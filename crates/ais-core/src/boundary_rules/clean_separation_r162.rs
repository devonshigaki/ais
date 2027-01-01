use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round162_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    check_git_clean_env_r162(ctx, prod, findings);
    if !ctx.pallets.contains(&PalletKind::Agents) {
        return;
    }
    check_autocode_r162(ctx, prod, findings);
    check_secretary_and_inference_r162(ctx, prod, findings);
    check_mail_rfc5322_r162(ctx, prod, findings);
    check_sqlite_hardened_r162(ctx, prod, findings);
}

fn check_git_clean_env_r162(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    let is_cli_git = !ctx.pallets.contains(&PalletKind::FreshCredit)
        && (ctx.norm.ends_with("crates/ais-cli/src/daemon.rs")
            || ctx.norm.contains("r162/ais_cli_daemon.rs"));
    let is_agent_git = ctx.norm.ends_with("agent-loop/src/autocode.rs")
        || ctx.norm.ends_with("agent-loop/src/state.rs")
        || ctx.norm.contains("r162/autocode_git.rs");
    if (is_cli_git || is_agent_git) && prod.contains("Command::new(\"git\")") {
        findings.push(make_finding(
            "GIT-SUBPROCESS-CLEAN-ENV-ISOLATION-R162-003",
            Severity::High,
            "Git subprocesses must use clean_git_cmd() removing GIT_DIR/GIT_INDEX_FILE/GIT_WORK_TREE so parent hooks never corrupt core.bare",
            ctx.file.to_path_buf(),
            1,
        ));
        return;
    }
    if ctx.norm.ends_with("agent-loop/src/sandbox.rs") || ctx.norm.contains("r162/sandbox.rs") {
        for body in extract_all_rust_fn_spans(prod, None, "clean_git_cmd") {
            if !body.contains("GIT_DIR")
                || !body.contains("GIT_INDEX_FILE")
                || !body.contains("GIT_WORK_TREE")
            {
                findings.push(make_finding(
                    "GIT-SUBPROCESS-CLEAN-ENV-ISOLATION-R162-003",
                    Severity::High,
                    "clean_git_cmd must strip GIT_DIR, GIT_INDEX_FILE, and GIT_WORK_TREE",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
}

fn check_autocode_r162(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if !(ctx.norm.ends_with("agent-loop/src/autocode.rs") || ctx.norm.contains("r162/autocode.rs"))
    {
        return;
    }
    for body in extract_all_rust_fn_spans(prod, None, "run_local_plan") {
        if !body.contains("has_coding_capable_endpoint(") {
            findings.push(make_finding(
                "AUTOCODE-CAPABILITY-ROUTING-AND-STALL-ESCALATION-R162-001",
                Severity::High,
                "run_local_plan must verify has_coding_capable_endpoint before routing refactors",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
        if !body.contains("run_local_tool_loop_inner(") {
            findings.push(make_finding(
                "AUTOCODE-AUDIT-UNIFIED-DIFF-AND-SINGLE-LEASE-JSON-R162-004",
                Severity::High,
                "run_local_plan must repair PlanSpec JSON inside a single GPU slot lease via run_local_tool_loop_inner",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for body in extract_all_rust_fn_spans(prod, None, "run_autocode_cycle") {
        if !body.contains("has_coding_capable_endpoint(")
            || (body.contains("changed_after.is_empty()") && !body.contains("zero_edit_attempt"))
        {
            findings.push(make_finding(
                "AUTOCODE-CAPABILITY-ROUTING-AND-STALL-ESCALATION-R162-001",
                Severity::High,
                "run_autocode_cycle must gate local complexity>=3 routing on coding capability and record stall strike on zero-edit attempts",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_name in ["run_carbon_multimodal_audit", "run_local_multimodal_audit"] {
        for body in extract_all_rust_fn_spans(prod, None, fn_name) {
            if !body.contains("read_bounded_unified_diff(")
                || !body.contains("build_multimodal_audit_prompt(")
            {
                findings.push(make_finding(
                    "AUTOCODE-AUDIT-UNIFIED-DIFF-AND-SINGLE-LEASE-JSON-R162-004",
                    Severity::High,
                    "multimodal audit must supply bounded unified git diff and repo-capability-aware criteria",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
}

fn check_secretary_and_inference_r162(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if ctx.norm.ends_with("agent-roles/src/secretary_imap.rs")
        || ctx.norm.contains("r162/secretary_imap.rs")
    {
        for body in extract_all_rust_fn_spans(prod, None, "flush_single_sales_roi_draft") {
            if !body.contains("BoardSecretary") || !body.contains("LlcOperator") {
                findings.push(make_finding(
                    "AGT-SECRETARY-DRAFT-ENTITY-SEAT-TOTALITY-R162-002",
                    Severity::High,
                    "flush_single_sales_roi_draft must support BoardSecretary and LlcOperator fallback across non-sales entities",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
    if ctx.norm.ends_with("agent-core/src/inference.rs") || ctx.norm.contains("r162/inference.rs") {
        for body in extract_all_rust_fn_spans(prod, None, "classify_inference_failure") {
            if !body.contains("governor gpu slot denied or busy") {
                findings.push(make_finding(
                    "AGT-SECRETARY-DRAFT-ENTITY-SEAT-TOTALITY-R162-002",
                    Severity::High,
                    "classify_inference_failure must classify :8097 governor GPU slot contention as SystemFailure",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
}

fn check_mail_rfc5322_r162(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if !(ctx.norm.ends_with("agent-roles/src/mail_audit.rs")
        || ctx.norm.contains("r162/mail_audit.rs"))
    {
        return;
    }
    for body in extract_all_rust_fn_spans(prod, None, "is_unthreaded_external_fake_reply") {
        if !body.contains("sent_msg_ids") || !body.contains("own_org") {
            findings.push(make_finding(
                "AGT-MAIL-RFC5322-SENT-PROVENANCE-FAKE-REPLY-R162-005",
                Severity::High,
                "is_unthreaded_external_fake_reply must verify thread_ids against sent_msg_ids and own_org so foreign gmail/outlook step-2 fake replies are filtered",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}

fn check_sqlite_hardened_r162(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("agent-core/src/freshprotocol_bridge.rs")
        || ctx.norm.contains("r162/freshprotocol_bridge.rs")
    {
        for body in extract_all_rust_fn_spans(prod, None, "open_hardened_sqlite") {
            if !body.contains("journal_mode=WAL")
                || !body.contains("foreign_keys=ON")
                || !body.contains("set_permissions")
            {
                findings.push(make_finding(
                    "AGT-SQLITE-HARDENED-PRAGMA-AND-PERM-PARITY-R162-006",
                    Severity::High,
                    "open_hardened_sqlite must enforce 0o600 permissions, WAL, synchronous=FULL, and foreign_keys=ON",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
    if (ctx.norm.ends_with("agent-loop/src/external_models.rs")
        || ctx.norm.ends_with("agent-loop/src/gemini.rs"))
        || ctx.norm.contains("r162/gemini.rs")
    {
        for body in extract_all_rust_fn_spans(prod, None, "open") {
            if body.contains("gemini_spend")
                && (!body.contains("set_permissions") || !body.contains("foreign_keys=ON"))
            {
                findings.push(make_finding(
                    "AGT-SQLITE-HARDENED-PRAGMA-AND-PERM-PARITY-R162-006",
                    Severity::High,
                    "BudgetLedger::open must enforce 0o600 permissions and foreign_keys=ON",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
}
