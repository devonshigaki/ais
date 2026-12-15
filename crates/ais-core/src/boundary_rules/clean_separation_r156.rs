use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round156_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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

    if (ctx.norm.ends_with("components/posthog-tracker.tsx")
        || ctx.norm.contains("r156/posthog-tracker.tsx"))
        && ctx.raw.contains("as any")
    {
        findings.push(make_finding(
            "WEB-POSTHOG-TRACKER-TYPED-WINDOW-NO-ANY-R156-004",
            Severity::Medium,
            "posthog-tracker.tsx must use typed PostHogWindow interfaces rather than `as any`",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    if !ctx.pallets.contains(&PalletKind::Agents) {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if ctx.norm.ends_with("agent-roles/src/security.rs") || ctx.norm.contains("r156/security.rs") {
        let mut csp_bad = !prod.contains("fn validate_strict_w3c_csp3_no_eval");
        for body in extract_all_rust_fn_spans(prod, None, "validate_strict_w3c_csp3_no_eval") {
            if !body.contains("'unsafe-eval'") || !body.contains(";;") {
                csp_bad = true;
            }
        }
        for body in extract_all_rust_fn_spans(prod, None, "run_entity_red_team_probe") {
            if !body.contains("validate_strict_w3c_csp3_no_eval") {
                csp_bad = true;
            }
        }
        if csp_bad {
            findings.push(make_finding(
                "AGT-REDTEAM-W3C-CSP3-NO-SITE-UNSAFE-EVAL-R156-001",
                Severity::High,
                "security.rs must enforce W3C CSP3 §4.4.1 unconditional no-unsafe-eval and no empty ;; directives on entity site_url() via validate_strict_w3c_csp3_no_eval",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }

    if ctx.norm.ends_with("agent-loop/src/autocode.rs") || ctx.norm.contains("r156/autocode.rs") {
        for body in extract_all_rust_fn_spans(prod, None, "resolve_task_from_ais_backlog") {
            if !body.contains("\"DISC-\"") || !body.contains("\".github/\"") {
                findings.push(make_finding(
                    "AUTOCODE-BACKLOG-SKIP-UNMEASURED-DISC-AND-PROTECTED-R156-002",
                    Severity::High,
                    "autocode resolve_task_from_ais_backlog must skip unmeasured DISC-* discovery items and protected .github/ paths",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if ctx.norm.ends_with("agent-service/src/zaplit_ui.rs")
        || ctx.norm.contains("r156/zaplit_ui.rs")
    {
        for body in extract_all_rust_fn_spans(prod, None, "zaplit_agent_trace_api") {
            if !body.contains("list_recent_exemplars")
                || body.contains("search_context_exemplars(role.as_str()")
            {
                findings.push(make_finding(
                    "AGT-FTS5-TRACE-LIST-AND-ATTESTED-SEED-R156-003",
                    Severity::High,
                    "zaplit_agent_trace_api must read exemplars via list_recent_exemplars instead of MATCHing UNINDEXED role column",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if ctx.norm.ends_with("agent-service/src/entity_cell.rs")
        || ctx.norm.contains("r156/entity_cell.rs")
    {
        for body in extract_all_rust_fn_spans(prod, None, "open") {
            if prod.contains("struct EntityCell")
                && !body.contains("seed_baseline_role_exemplars_if_empty")
            {
                findings.push(make_finding(
                    "AGT-FTS5-TRACE-LIST-AND-ATTESTED-SEED-R156-003",
                    Severity::High,
                    "EntityCell::open must seed baseline attested exemplars when context_exemplars_fts is empty",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}
