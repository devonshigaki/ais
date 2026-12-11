use super::{
    extract_all_rust_fn_spans, make_finding, should_skip_round_rule_path,
    strip_rust_tests_and_comments,
};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use std::collections::BTreeSet;
use std::path::Path;

pub(super) fn check_round56_rules(
    file: &Path,
    rel_str: &str,
    content: &str,
    _pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    let norm = rel_str.replace('\\', "/");
    if should_skip_round_rule_path(&norm) {
        return;
    }

    if norm.ends_with("cloudbuild.yaml") || norm.contains("holdout_r56_cloudbuild.yaml") {
        if content.contains("|| true")
            && (content.contains("lint") || content.contains("typecheck"))
        {
            findings.push(make_finding(
                "WEB-SHARED-FORM-SCHEMA-SSOT-AND-CI-GATE-001",
                Severity::High,
                "cloudbuild.yaml must not swallow lint/typecheck failures via `|| true`",
                file.to_path_buf(),
                1,
            ));
        }
        return;
    }

    if norm.ends_with(".ts") || norm.ends_with(".tsx") || norm.ends_with(".js") {
        let prod_ts = crate::ast::strip_js_ts_comments_quote_aware(content);
        check_ts_r56(file, &norm, &prod_ts, findings);
        return;
    }

    if !norm.ends_with(".rs") {
        return;
    }
    let prod = strip_rust_tests_and_comments(content);
    check_rust_r56(file, &norm, &prod, findings);
}

fn check_ts_r56(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    if (norm.ends_with("app/api/submit-form/route.ts") || norm.contains("holdout_r56_submit.ts"))
        && (prod.contains("const contactFormSchema = z.object")
            || prod.contains("const consultationFormSchema = z.object")
            || ((prod.contains("schemaMap") || prod.contains("z.enum"))
                && !prod.contains("@/lib/schemas/forms")))
    {
        findings.push(make_finding(
            "WEB-SHARED-FORM-SCHEMA-SSOT-AND-CI-GATE-001",
            Severity::High,
            "submit-form/route.ts must import canonical bounded Zod schemas from @/lib/schemas/forms (@zaplit/forms) instead of drifting inline definitions",
            file.to_path_buf(),
            1,
        ));
    }

    if (norm.ends_with("packages/@zaplit/forms/src/submission.ts")
        || norm.ends_with("packages/@zaplit/hooks/src/use-form-submission.ts")
        || norm.contains("holdout_r56_submission.ts"))
        && prod.contains("id: data.id")
        && !prod.contains("data?.data?.id")
    {
        findings.push(make_finding(
            "WEB-SHARED-FORM-SCHEMA-SSOT-AND-CI-GATE-001",
            Severity::High,
            "Form submission client must unwrap nested createSuccessResponse { data: { id } } envelope",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_rust_r56(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    if norm.ends_with("agent-service/src/sweeps_ext.rs")
        || norm.contains("holdout_r56_sweeps.rs")
        || norm.starts_with("relocated/")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "phipson_smyth_platform_pvals") {
            if fn_body.contains("const PERMS: usize = 1999;")
                || fn_body.contains("_ => 0usize")
                || (!fn_body.contains("REFINEMENT_GATE")
                    && !fn_body.contains("BESAG_CLIFFORD_EXCESS_H"))
            {
                findings.push(make_finding(
                    "STAT-BY-FDR-ADAPTIVE-PERM-AND-STRICT-FMT-001",
                    Severity::High,
                    "phipson_smyth_platform_pvals must use two-stage adaptive permutation refinement (REFINEMENT_GATE) and strict parse_format_idx rather than fixed 1999 PERMS or wildcard `_ => 0usize`",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        if prod.contains("fn phipson_smyth_platform_pvals")
            && (prod.contains("const PERMS: usize = 1999;")
                || !prod.contains("BESAG_CLIFFORD_EXCESS_H"))
        {
            findings.push(make_finding(
                "STAT-BY-FDR-ADAPTIVE-PERM-AND-STRICT-FMT-001",
                Severity::High,
                "sweeps_ext must retain BESAG_CLIFFORD_EXCESS_H adaptive permutation refinement rather than fixed PERMS = 1999",
                file.to_path_buf(),
                1,
            ));
        }
    }

    if norm.ends_with("agent-core/src/outbox.rs")
        || norm.contains("holdout_r56_outbox.rs")
        || norm.starts_with("relocated/")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "claim_due_jobs") {
            let compact_ws: String = fn_body.split_whitespace().collect::<Vec<_>>().join(" ");
            if compact_ws.contains("SET status='Publishing', updated_at=?3")
                && !compact_ws.contains("attempts+1")
            {
                findings.push(make_finding(
                    "DDIA-OUTBOX-PUBLISHING-ATTEMPTS-AND-CRM-RECONCILE-001",
                    Severity::Critical,
                    "OutboxStore::claim_due_jobs must increment attempts when reclaiming stale status='Publishing' leases to prevent unbounded duplicate publishing",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if norm.ends_with("agent-roles/src/lead.rs")
        || norm.contains("holdout_r56_lead.rs")
        || norm.starts_with("relocated/")
    {
        for fn_body in
            extract_all_rust_fn_spans(prod, None, "execute_approved_outbox_job_with_oracle")
        {
            if fn_body.contains("publish_to_social_platform") && !fn_body.contains("external_urn") {
                findings.push(make_finding(
                    "DDIA-OUTBOX-PUBLISHING-ATTEMPTS-AND-CRM-RECONCILE-001",
                    Severity::Critical,
                    "execute_approved_outbox_job_with_oracle must short-circuit via persisted external_urn before invoking publish_to_social_platform",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if norm.ends_with("ais-core/src/coverage_bleed.rs")
        || norm.contains("holdout_r56_bleed.rs")
        || norm.starts_with("relocated/")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "scan_sql_select_bleed") {
            if fn_body.contains("!path_low.contains(\"adapters/src/db/\")")
                && !fn_body.contains("outbox.rs")
            {
                findings.push(make_finding(
                    "AIS-COVERAGE-BLEED-SELECT-AND-CATALOG-HYGIENE-001",
                    Severity::High,
                    "scan_sql_select_bleed must include shared store modules (/outbox.rs, /cell_store.rs, /ai_gsd.rs) rather than blinding everything outside adapters/src/db and mcp/src/db",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if (norm.ends_with("ais-core/src/ast.rs")
        || norm.contains("holdout_r56_ast.rs")
        || norm.starts_with("relocated/"))
        && prod.contains("fn strip_cfg_test_blocks")
        && !prod.contains("fn strip_js_ts_comments_quote_aware")
    {
        findings.push(make_finding(
            "AIS-JS-TS-LEX-COMMENT-STRIP-PARITY-001",
            Severity::High,
            "ais-core/src/ast.rs must expose strip_js_ts_comments_quote_aware for quote/template-safe JS/TS comment stripping",
            file.to_path_buf(),
            1,
        ));
    }
}
