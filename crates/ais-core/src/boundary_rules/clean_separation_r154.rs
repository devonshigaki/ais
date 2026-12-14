use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round154_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    let is_srv =
        ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core);

    if let Some(prod) = ctx.rust_prod.as_deref() {
        if is_srv {
            check_srv_posthog_r154(ctx, prod, findings);
        }
        if is_ag {
            check_ag_autocode_r154(ctx, prod, findings);
            check_ag_crm_and_sweeps_r154(ctx, prod, findings);
        }
    }
}

fn check_srv_posthog_r154(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if !(ctx.norm.ends_with("shigaki-srv/src/ops/posthog.rs")
        || ctx.norm.contains("r154/posthog.rs"))
    {
        return;
    }
    let mut bad = false;
    for body in extract_all_rust_fn_spans(prod, None, "parse_env_value") {
        if !body.contains("trim_inline_env_comment") {
            bad = true;
        }
    }
    for body in extract_all_rust_fn_spans(prod, None, "run_provision_posthog_inner") {
        if !body.contains("resolve_matching_project") || !body.contains("/flags?v=2") {
            bad = true;
        }
    }
    if bad {
        findings.push(make_finding(
            "SRV-POSTHOG-PHC-PHX-PROJECT-SYNC-AND-ENV-COMMENT-R154-002",
            Severity::Critical,
            "posthog.rs must strip inline env comments, validate phc_ via /flags?v=2, and sync POSTHOG_API_KEY alongside phx_",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_ag_autocode_r154(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if !(ctx.norm.ends_with("agent-loop/src/autocode.rs") || ctx.norm.contains("r154/autocode.rs"))
    {
        return;
    }
    let mut bad = false;
    for body in extract_all_rust_fn_spans(prod, None, "compute_target_blob_fp") {
        if !body.contains("normalize_worktree_rel_path") {
            bad = true;
        }
    }
    for body in extract_all_rust_fn_spans(prod, None, "resolve_task_from_ais_backlog") {
        if !body.contains("normalize_worktree_rel_path") {
            bad = true;
        }
    }
    for body in extract_all_rust_fn_spans(prod, None, "measure_parity_and_capture") {
        if !body.contains("partition_cargo_packages_by_lib_target") {
            bad = true;
        }
    }
    if bad {
        findings.push(make_finding(
            "AUTOCODE-WORKTREE-REL-FP-AND-BIN-TARGET-TEST-R154-001",
            Severity::High,
            "autocode.rs must normalize worktree-relative paths for quarantine/completion keys and partition lib vs bin-only Cargo tests",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_ag_crm_and_sweeps_r154(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("agent-mcp/src/crm_analytics.rs")
        || ctx.norm.contains("r154/crm_analytics.rs")
    {
        for body in extract_all_rust_fn_spans(prod, None, "classify_twenty_person_stage_a") {
            if !body.contains("calendar.google.com") || !body.contains("system_calendar_identifier")
            {
                findings.push(make_finding(
                    "AGT-STAGEA-CALENDAR-ID-AND-TRANSITIVE-DEDUP-R154-003",
                    Severity::High,
                    "classify_twenty_person_stage_a must disqualify *.calendar.google.com at Stage A",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if ctx.norm.ends_with("agent-core/src/cell_store.rs") || ctx.norm.contains("r154/cell_store.rs")
    {
        for body in extract_all_rust_fn_spans(prod, None, "find_exact_domain_duplicate_groups") {
            if !body.contains("COUNT(DISTINCT norm_name) = 1") {
                findings.push(make_finding(
                    "AGT-STAGEA-CALENDAR-ID-AND-TRANSITIVE-DEDUP-R154-003",
                    Severity::High,
                    "find_exact_domain_duplicate_groups must require COUNT(DISTINCT norm_name) = 1 on shared platform domains",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for body in extract_all_rust_fn_spans(
            prod,
            None,
            "find_single_or_empty_domain_exact_brand_company_dup_clusters",
        ) {
            if !body.contains("CASE WHEN reg_domain <> '' THEN 0 ELSE 1 END") {
                findings.push(make_finding(
                    "AGT-DOMAINLESS-BRAND-SURVIVOR-PRIORITY-R154-005",
                    Severity::High,
                    "find_single_or_empty_domain_exact_brand_company_dup_clusters must prioritize domain-bearing survivor index 0",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if ctx.norm.ends_with("agent-roles/src/crm_hygiene.rs")
        || ctx.norm.contains("r154/crm_hygiene.rs")
    {
        for body in extract_all_rust_fn_spans(prod, None, "find_crm_duplicate_candidates") {
            if !body.contains("ambiguous_brands") {
                findings.push(make_finding(
                    "AGT-STAGEA-CALENDAR-ID-AND-TRANSITIVE-DEDUP-R154-003",
                    Severity::High,
                    "find_crm_duplicate_candidates must guard empty-domain matches against ambiguous multi-domain brands",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for body in extract_all_rust_fn_spans(prod, None, "reconcile_exact_crm_duplicates") {
            if !body.contains("co_merged < 8 && ppl_merged < 8") {
                findings.push(make_finding(
                    "AGT-DOMAINLESS-BRAND-SURVIVOR-PRIORITY-R154-005",
                    Severity::High,
                    "reconcile_exact_crm_duplicates must only write 6h cooldown when batch merges did not saturate MAX_MERGES_PER_PASS",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if ctx.norm.ends_with("agent-service/src/scheduler.rs")
        || ctx.norm.contains("r154/scheduler.rs")
    {
        for body in extract_all_rust_fn_spans(prod, None, "run_single_agent_role_sweep") {
            if body.contains("StewardOps") && !body.contains("ALWAYS_ON_ENTITIES.contains") {
                findings.push(make_finding(
                    "AGT-STEWARD-NO-ALWAYSON-OVERLAP-AND-STABLE-EOD-HASH-R154-004",
                    Severity::High,
                    "run_single_agent_role_sweep StewardOps must not duplicate ALWAYS_ON_ENTITIES sweep_single_entity",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if ctx.norm.ends_with("agent-roles/src/mail_audit.rs")
        || ctx.norm.contains("r154/mail_audit.rs")
    {
        for body in extract_all_rust_fn_spans(prod, None, "format_eod_mail_report") {
            if !body.contains("stable_key") || body.contains("sha256_hex(summary.as_bytes())") {
                findings.push(make_finding(
                    "AGT-STEWARD-NO-ALWAYSON-OVERLAP-AND-STABLE-EOD-HASH-R154-004",
                    Severity::High,
                    "format_eod_mail_report must compute evidence_hash from stable_key excluding volatile age_hours",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}
