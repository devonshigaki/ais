use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w128_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/")
        || ctx.norm.contains("node_modules/")
        || ctx.norm.contains("/tests/")
        || ctx.norm.ends_with("_tests.rs")
        || ctx.norm.ends_with("_test.rs")
    {
        return;
    }
    if ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core) {
        check_w128_srv_configs(ctx, findings);
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_w128_srv_rust(ctx, prod, findings);
        }
    }
    if ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core) {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_w128_agents_rust(ctx, prod, findings);
        }
        check_w128_portal_assets(ctx, findings);
    }
}

fn check_w128_srv_configs(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("infra/meet/meet-nginx.conf")
        && (!ctx.raw.contains("map $request_method $login_limit_key")
            || !ctx.raw.contains("proxy_hide_header Cache-Control"))
    {
        emit(
            ctx,
            findings,
            "MEET-NGINX-POST-ONLY-REALIP-RATELIMIT-AND-BREACH-W128-001",
            Severity::High,
            "meet-nginx.conf must limit login strictly on POST per real client IP and hide duplicate Cache-Control headers",
        );
    }
    if ctx.norm.ends_with("infra/k8s/10-sovereign-drive.yaml")
        && ctx.raw.contains("kind: Deployment")
        && (!ctx.raw.contains("ocis-init") || !ctx.raw.contains("PROXY_HTTP_ADDR"))
    {
        emit(
            ctx,
            findings,
            "OCIS-INIT-NONLOOPBACK-AND-DOC-HYGIENE-SUPERSESSION-W128-003",
            Severity::High,
            "10-sovereign-drive.yaml must run PSS-compliant ocis-init and bind PROXY_HTTP_ADDR=0.0.0.0:9200",
        );
    }
}

fn check_w128_srv_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx
        .norm
        .ends_with("crates/shigaki-srv/src/ops/pg_integrity.rs")
        && prod.contains("fn documenso_background_job_maintenance_sql")
    {
        let ok = extract_all_rust_fn_spans(prod, None, "documenso_background_job_maintenance_sql")
            .iter()
            .all(|s| s.contains("FAILED") && s.contains("PENDING"));
        if !ok {
            emit(
                ctx,
                findings,
                "PG-DOCUMENSO-STALE-JOB-PRUNE-W128-005",
                Severity::High,
                "documenso_background_job_maintenance_sql must prune stale COMPLETED (3d), FAILED (14d), and abandoned PENDING (30d) rows",
            );
        }
    }
}

fn check_w128_agents_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("crates/agent-loop/src/autocode.rs")
        && prod.contains("struct AutocodeRunawayPolicy")
        && (!prod.contains("AUTOCODE_EXECUTION_MODE") || !prod.contains("is_public_doc_fetch_ip"))
    {
        emit(
            ctx,
            findings,
            "AUTOCODE-FRONTIER-SWITCH-RICE-RUNAWAY-AND-SSRF-DOCS-W128-002",
            Severity::High,
            "autocode.rs must honor independent AUTOCODE_EXECUTION_MODE, RICE runaway policy (<= $25), and SSRF-safe web_fetch_doc",
        );
    }
    if ctx.norm.ends_with("crates/agent-mcp/src/doc_hygiene.rs")
        && prod.contains("fn classify_and_chunk_documents")
        && (!prod.contains("SecretQuarantined") || !prod.contains("Superseded"))
    {
        emit(
            ctx,
            findings,
            "OCIS-INIT-NONLOOPBACK-AND-DOC-HYGIENE-SUPERSESSION-W128-003",
            Severity::High,
            "doc_hygiene.rs must quarantine secrets and supersede older document versions before RAG chunking",
        );
    }
    if ctx
        .norm
        .ends_with("crates/agent-service/src/team_portal.rs")
        && prod.contains("portal_docs_status_api")
        && (!prod.contains("enforce_same_origin") || !prod.contains("no-store"))
    {
        emit(
            ctx,
            findings,
            "TEAM-PORTAL-ENTITY-ISOLATED-MONOCHROME-NO-INNERHTML-W128-004",
            Severity::High,
            "team_portal.rs must enforce Sec-Fetch-Site same-origin and Cache-Control: no-store",
        );
    }
}

fn check_w128_portal_assets(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("team_portal.js") && ctx.raw.contains(".innerHTML") {
        emit(
            ctx,
            findings,
            "TEAM-PORTAL-ENTITY-ISOLATED-MONOCHROME-NO-INNERHTML-W128-004",
            Severity::Critical,
            "team_portal.js must forbid .innerHTML sinks (use textContent only)",
        );
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, code: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
