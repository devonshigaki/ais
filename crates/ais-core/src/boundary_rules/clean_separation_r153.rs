use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round153_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    if !(ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core)) {
        return;
    }
    check_ag_service_round153(ctx, findings);
    if let Some(prod) = ctx.rust_prod.as_deref() {
        check_ag_crm_and_canary_round153(ctx, prod, findings);
        check_ag_inference_and_autocode_r153(ctx, prod, findings);
    }
}

fn check_ag_service_round153(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if (ctx
        .norm
        .ends_with("infra/autocode/sovereign-autocode.service")
        || ctx.norm.contains("r153/sovereign-autocode.service"))
        && ctx.raw.contains("TimeoutStartSec=1800")
    {
        findings.push(make_finding(
            "AUTOCODE-WRITEAHEAD-QUARANTINE-AND-DEADLINE-R153-003",
            Severity::High,
            "sovereign-autocode.service must raise TimeoutStartSec>=2700 alongside soft cycle deadline",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_ag_crm_and_canary_round153(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if ctx.norm.ends_with("agent-roles/src/crm_hygiene.rs")
        || ctx.norm.contains("r153/crm_hygiene.rs")
    {
        let mut comma_bad = false;
        for body in extract_all_rust_fn_spans(prod, None, "sync_select_options_if_needed") {
            if !body.contains("replace(',', \"\")") {
                comma_bad = true;
            }
        }
        if comma_bad {
            findings.push(make_finding(
                "AGT-TWENTY-SELECT-NO-COMMA-AND-FASTCHECK-R153-001",
                Severity::Critical,
                "sync_select_options_if_needed must strip commas from Twenty SELECT option labels",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }
    if ctx.norm.ends_with("agent-mcp/src/satellites.rs") || ctx.norm.contains("r153/satellites.rs")
    {
        for body in extract_all_rust_fn_spans(prod, None, "run_8satellite_integration_canary") {
            if !body.contains("/api/auth/csrf") {
                findings.push(make_finding(
                    "AGT-CANARY-CAL-CSRF-PARITY-AND-P3-AUTORESOLVE-R153-004",
                    Severity::High,
                    "run_8satellite_integration_canary must include /api/auth/csrf fallback for single-container Cal.com",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if ctx.norm.ends_with("agent-service/src/scheduler.rs")
        || ctx.norm.contains("r153/scheduler.rs")
    {
        for body in extract_all_rust_fn_spans(prod, None, "run_entity_activity_sweep_for") {
            if body.contains("8satellite_canary")
                && !body.contains("Probe Degraded [8satellite_canary] ({}): healthy")
            {
                findings.push(make_finding(
                    "AGT-CANARY-CAL-CSRF-PARITY-AND-P3-AUTORESOLVE-R153-004",
                    Severity::High,
                    "run_entity_activity_sweep_for must emit symmetric P3 healthy report for 8satellite_canary auto-resolution",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for body in extract_all_rust_fn_spans(prod, None, "heal_twenty_crm_cell") {
            if !body.contains("twenty wake deferred") {
                findings.push(make_finding(
                    "AGT-SABLIER-LEASE-CACHE-AND-UNCONDITIONAL-EPOCH-REQUEUE-R153-005",
                    Severity::High,
                    "heal_twenty_crm_cell must fail closed without P2 schema degradation on transient twenty wake deferred",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if ctx.norm.ends_with("agent-harness/src/lib.rs") || ctx.norm.contains("r153/harness_lib.rs") {
        for body in extract_all_rust_fn_spans(prod, None, "wake_satellite_blocking") {
            if !body.contains("active_wake_leases") && !body.contains("has_active_wake_lease") {
                findings.push(make_finding(
                    "AGT-SABLIER-LEASE-CACHE-AND-UNCONDITIONAL-EPOCH-REQUEUE-R153-005",
                    Severity::High,
                    "GovernorClient::wake_satellite_blocking must cache active Sablier session leases to prevent self-contention",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_ag_inference_and_autocode_r153(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if ctx.norm.ends_with("agent-core/src/inference.rs") || ctx.norm.contains("r153/inference.rs") {
        for body in extract_all_rust_fn_spans(prod, None, "sanitize_external_llm_prompt") {
            if body.contains("split_whitespace") || body.contains("join(\" \")") {
                findings.push(make_finding(
                    "AGT-LLM-SANITIZER-WHITESPACE-AND-SYNTAX-FIDELITY-R153-002",
                    Severity::Critical,
                    "sanitize_external_llm_prompt must preserve newlines, indentation, and syntax punctuation instead of split_whitespace().join(\" \")",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if ctx.norm.ends_with("agent-loop/src/autocode.rs") || ctx.norm.contains("r153/autocode.rs") {
        for body in extract_all_rust_fn_spans(prod, None, "measure_parity_and_capture") {
            if !body.contains("\"--bins\"") {
                findings.push(make_finding(
                    "AGT-TWENTY-SELECT-NO-COMMA-AND-FASTCHECK-R153-001",
                    Severity::High,
                    "autocode measure_parity_and_capture targeted cargo test must include --bins alongside --lib for binary-only crates",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for body in extract_all_rust_fn_spans(prod, None, "exec_tool") {
            if body.contains("run_fast_check")
                && (!body.contains("\"cargo_check\"") || !body.contains("\"fmt\""))
            {
                findings.push(make_finding(
                    "AGT-TWENTY-SELECT-NO-COMMA-AND-FASTCHECK-R153-001",
                    Severity::High,
                    "autocode exec_tool run_fast_check must support cargo_check and run cargo fmt before ais scan --fast",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for body in extract_all_rust_fn_spans(prod, None, "run_autocode_cycle") {
            if !body.contains("inflight_pre_compile_strike")
                || !body.contains("NOOP_CLEAN_BACKLOG")
                || !body.contains("cycle_start.elapsed()")
            {
                findings.push(make_finding(
                    "AUTOCODE-WRITEAHEAD-QUARANTINE-AND-DEADLINE-R153-003",
                    Severity::High,
                    "run_autocode_cycle must record write-ahead quarantine strikes, noop clean non-UI backlogs, and enforce soft cycle deadline",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}
