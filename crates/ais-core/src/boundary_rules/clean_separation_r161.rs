use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round161_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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

    check_ais_cli_cargo_bin_r161(ctx, prod, findings);

    if !ctx.pallets.contains(&PalletKind::Agents) {
        return;
    }

    check_sales_draft_terminal_and_placeholders_r161(ctx, prod, findings);
    check_autocode_gpu_retry_history_and_grep_r161(ctx, prod, findings);
}

fn check_sales_draft_terminal_and_placeholders_r161(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if ctx.norm.ends_with("agent-roles/src/crm_hygiene.rs")
        || ctx.norm.contains("r161/crm_hygiene.rs")
    {
        for body in extract_all_rust_fn_spans(prod, None, "is_grounded_entity_outbound_draft") {
            if !body.contains("has_unexpanded_bracket_placeholder(")
                && !body.contains("[sender name]")
            {
                findings.push(make_finding(
                    "AGT-SALES-DRAFT-TERMINAL-CLAIM-AND-PLACEHOLDER-R161-001",
                    Severity::High,
                    "is_grounded_entity_outbound_draft must reject unexpanded [Sender ...]/[Recipient ...] bracket placeholders",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }

    if ctx.norm.ends_with("agent-roles/src/secretary_imap.rs")
        || ctx.norm.contains("r161/secretary_imap.rs")
    {
        for body in extract_all_rust_fn_spans(prod, None, "flush_single_sales_roi_draft") {
            let missing_ground_gate = !body.contains("is_grounded_entity_outbound_draft(");
            let missing_terminal_reject = body.matches("complete_entity_task(").count() < 2;
            let missing_sec_fallback =
                body.contains("TeamUnit::SalesAdvisors") && !body.contains("BoardSecretary");
            if missing_ground_gate || missing_terminal_reject || missing_sec_fallback {
                findings.push(make_finding(
                    "AGT-SALES-DRAFT-TERMINAL-CLAIM-AND-PLACEHOLDER-R161-001",
                    Severity::Critical,
                    "flush_single_sales_roi_draft must re-verify draft groundedness, support BoardSecretary/LlcOperator fallback, and mark invalid/ungrounded claimed tasks DONE",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
}

fn check_autocode_gpu_retry_history_and_grep_r161(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if !(ctx.norm.ends_with("agent-loop/src/autocode.rs") || ctx.norm.contains("r161/autocode.rs"))
    {
        return;
    }

    for body in extract_all_rust_fn_spans(prod, None, "run_local_tool_loop") {
        let orphan_compact = body.contains("messages.remove(2)")
            && !body.contains("\"tool\"")
            && !body.contains("compact_tool_loop_history(");
        let no_slot_retry = body.contains("rent_gpu_slot(")
            && !body.contains("for ")
            && !body.contains("while ")
            && !body.contains("loop ");
        if orphan_compact || no_slot_retry {
            findings.push(make_finding(
                "AUTOCODE-GPU-RETRY-NONORPHAN-TOOL-AND-GREP-FALLBACK-R161-002",
                Severity::High,
                "run_local_tool_loop must retry transient GPU slot contention with backoff and drop orphan tool turns during compaction",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }

    for body in extract_all_rust_fn_spans(prod, None, "record_or_diagnose_failure") {
        if body.contains("diagnose_failure_with_carbon(") && !body.contains("SystemFailure") {
            findings.push(make_finding(
                "AUTOCODE-GPU-RETRY-NONORPHAN-TOOL-AND-GREP-FALLBACK-R161-002",
                Severity::High,
                "record_or_diagnose_failure must short-circuit FailureClass::SystemFailure without spending paid Carbon API calls",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }

    for fn_name in ["exec_tool", "run_code_search_cmd"] {
        for body in extract_all_rust_fn_spans(prod, None, fn_name) {
            if body.contains("Command::new(\"rg\")")
                && (!body.contains("\"grep\"") || !body.contains("NotFound"))
            {
                findings.push(make_finding(
                    "AUTOCODE-GPU-RETRY-NONORPHAN-TOOL-AND-GREP-FALLBACK-R161-002",
                    Severity::High,
                    "autocode search_code must fall back to POSIX grep -rnI -E -e pat -- when rg is missing (ErrorKind::NotFound)",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
}

fn check_ais_cli_cargo_bin_r161(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.pallets.contains(&PalletKind::FreshCredit) {
        return;
    }
    if !(ctx.norm.ends_with("crates/ais-cli/src/main.rs")
        || ctx.norm.contains("r161/ais_cli_main.rs"))
    {
        return;
    }
    if prod.contains("Command::new(\"cargo\")") {
        findings.push(make_finding(
            "AIS-CLI-CARGO-BIN-PATH-RESOLUTION-R161-003",
            Severity::High,
            "ais-cli must invoke resolve_cargo_bin() rather than bare Command::new(\"cargo\") so rustfmt/xtask gates work under non-login systemd/SSH PATH",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}
