use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round152_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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

    if ctx.pallets.contains(&PalletKind::FreshCredit) || ctx.pallets.contains(&PalletKind::Core) {
        check_fc_web_round152(ctx, findings);
    }
    if ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core) {
        check_srv_round152(ctx, findings);
    }
    if ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core) {
        check_ag_service_round152(ctx, findings);
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_ag_crm_round152(ctx, prod, findings);
            check_ag_security_and_autocode_r152(ctx, prod, findings);
        }
    }
}

fn check_fc_web_round152(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("zaplit-com/next.config.mjs")
        || ctx.norm.ends_with("zaplit-org/next.config.mjs")
        || ctx.norm.ends_with("tisming/next.config.mjs")
        || ctx.norm.contains("r152/zaplit_next.config.mjs"))
        && ctx.raw.contains("Content-Security-Policy")
    {
        let bad_xss = ctx.raw.contains("1; mode=block");
        let missing_powered = !ctx.raw.contains("poweredByHeader: false");
        let missing_dirs = !ctx.raw.contains("frame-ancestors 'none'")
            || !ctx.raw.contains("object-src 'none'")
            || !ctx.raw.contains("base-uri 'self'");
        let raw_eval = ctx.raw.contains("'unsafe-eval'") && !ctx.raw.contains("isDev");
        if bad_xss || missing_powered || missing_dirs || raw_eval {
            findings.push(make_finding(
                "WEB-ZAPLIT-TISM-STRICT-CSP-NO-UNSAFE-EVAL-R152-004",
                Severity::High,
                "next.config.mjs must set poweredByHeader: false, X-XSS-Protection: 0, frame-ancestors 'none', object-src 'none', base-uri 'self', and never ship prod 'unsafe-eval'",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }
    if (ctx
        .norm
        .ends_with("shared/packages/shared-lib/src/security-headers.ts")
        || ctx.norm.contains("r152/security-headers.ts"))
        && !ctx.raw.contains("frame-ancestors 'none'")
    {
        findings.push(make_finding(
            "WEB-ZAPLIT-TISM-STRICT-CSP-NO-UNSAFE-EVAL-R152-004",
            Severity::High,
            "FreshCredit website security-headers.ts must enforce frame-ancestors 'none'",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_srv_round152(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("infra/k8s/07-marketing.yaml")
        || ctx.norm.contains("r152/07-marketing.yaml"))
        && ctx.raw.contains("name: tism-web")
        && !ctx.raw.contains("path: /api/health")
    {
        findings.push(make_finding(
            "AUTOCODE-NONINCREMENTAL-JOBS2-AND-HEALTH-R152-005",
            Severity::High,
            "07-marketing.yaml tism-web deployment must use HTTP /api/health readiness and liveness probes",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_ag_service_round152(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if (ctx
        .norm
        .ends_with("infra/autocode/sovereign-autocode.service")
        || ctx.norm.contains("r152/sovereign-autocode.service"))
        && !ctx.raw.contains("CARGO_INCREMENTAL=0")
    {
        findings.push(make_finding(
            "AUTOCODE-NONINCREMENTAL-JOBS2-AND-HEALTH-R152-005",
            Severity::High,
            "sovereign-autocode.service must set CARGO_INCREMENTAL=0 for ephemeral worktrees",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_ag_crm_round152(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("agent-roles/src/crm_hygiene.rs")
        || ctx.norm.contains("r152/crm_hygiene.rs")
    {
        let mut enum_bad = prod.contains("REQUIRED_TWENTY_SCHEMA_CHECKS: usize = 23;");
        for body in extract_all_rust_fn_spans(prod, None, "verify_twenty_content_schema") {
            if !body.contains("select_field_has_all_options") || !body.contains("options") {
                enum_bad = true;
            }
        }
        for body in extract_all_rust_fn_spans(prod, None, "sync_select_options_if_needed") {
            if !body.contains("deterministic_twenty_option_uuid")
                || !body.contains("parse_graphql_json")
            {
                enum_bad = true;
            }
        }
        if enum_bad {
            findings.push(make_finding(
                "AGT-TWENTY-SELECT-ENUM-BIJECTION-R152-001",
                Severity::Critical,
                "crm_hygiene must verify all Twenty SELECT options, assign deterministic option UUIDs, and validate GraphQL responses",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        for body in extract_all_rust_fn_spans(prod, None, "reconcile_exact_crm_duplicates") {
            if !body.contains("mergeCompanies") || !body.contains("mergePeople") {
                findings.push(make_finding(
                    "AGT-CRM-NATIVE-MERGE-DEDUP-R152-003",
                    Severity::High,
                    "reconcile_exact_crm_duplicates must merge exact company/person clusters via native mergeCompanies/mergePeople mutations",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if ctx.norm.ends_with("agent-service/src/scheduler.rs")
        || ctx.norm.contains("r152/scheduler.rs")
    {
        for body in extract_all_rust_fn_spans(prod, None, "heal_twenty_crm_cell") {
            if !body.contains("requeue_sync_failed_crm_activities") {
                findings.push(make_finding(
                    "AGT-TWENTY-SELECT-ENUM-BIJECTION-R152-001",
                    Severity::High,
                    "heal_twenty_crm_cell must trigger bounded requeue_sync_failed_crm_activities after schema healing",
                    ctx.file.to_path_buf(),
                    1,
                ));
            }
            if !body.contains("reconcile_exact_crm_duplicates") {
                findings.push(make_finding(
                    "AGT-CRM-NATIVE-MERGE-DEDUP-R152-003",
                    Severity::High,
                    "heal_twenty_crm_cell must run reconcile_exact_crm_duplicates to close duplicate CRM clusters",
                    ctx.file.to_path_buf(),
                    1,
                ));
            }
        }
    }
}

fn check_ag_security_and_autocode_r152(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if ctx.norm.ends_with("agent-roles/src/security.rs") || ctx.norm.contains("r152/security.rs") {
        for body in extract_all_rust_fn_spans(prod, None, "run_entity_red_team_probe") {
            if !body.contains("validate_production_csp_header") || !body.contains("x-powered-by") {
                findings.push(make_finding(
                    "AGT-REDTEAM-STRICT-CSP-DIRECTIVES-R152-002",
                    Severity::High,
                    "run_entity_red_team_probe must enforce directive-level CSP validation and x-powered-by absence",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if ctx.norm.ends_with("agent-loop/src/autocode.rs") || ctx.norm.contains("r152/autocode.rs") {
        for body in extract_all_rust_fn_spans(prod, None, "measure_parity_and_capture") {
            if !body.contains("CARGO_INCREMENTAL") {
                findings.push(make_finding(
                    "AUTOCODE-NONINCREMENTAL-JOBS2-AND-HEALTH-R152-005",
                    Severity::High,
                    "autocode.rs measure_parity_and_capture must set CARGO_INCREMENTAL=0 for ephemeral worktrees",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}
