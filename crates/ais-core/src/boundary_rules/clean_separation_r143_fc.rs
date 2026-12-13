use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round143_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if should_ignore_path(&ctx.norm) {
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    let is_fc =
        ctx.pallets.contains(&PalletKind::FreshCredit) || ctx.pallets.contains(&PalletKind::Core);
    let is_res = ctx.pallets.contains(&PalletKind::Research)
        || ctx.pallets.contains(&PalletKind::FreshCredit);

    if is_fc {
        check_composition_root_split_brain_r143_fc(ctx, prod, findings);
        check_gdpr_schema_closure_r143_fc(ctx, prod, findings);
        check_http_signed_limit_bounds_r143_fc(ctx, prod, findings);
        check_http_inline_html_csp_r143_fc(ctx, prod, findings);
    }
    if is_fc || is_res {
        check_olap_chan_variance_r143_fc(ctx, prod, findings);
    }
    if is_res || is_fc {
        check_honest_r2_and_extractors_r143_fc(ctx, prod, findings);
    }
}

fn should_ignore_path(norm: &str) -> bool {
    norm.contains("crates/ais-core/")
        || norm.contains("crates/ais-cli/")
        || norm.contains("crates/autoresearch-harness/")
        || norm.contains("xtask/")
        || norm.contains("node_modules/")
        || norm.contains("/target/")
        || norm.ends_with(".md")
        || norm.contains("/docs/")
        || norm.starts_with("docs/")
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_composition_root_split_brain_r143_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let rule = "COMPOSITION-ROOT-NO-SPLIT-BRAIN-LOCAL-DB-001";
    let in_app_wiring = ctx.norm.contains("apps/product/app/src/")
        || ctx.norm.contains("apps/product/api/src/")
        || ctx.norm.contains("apps/product/scheduler/src/")
        || ctx.norm.contains("r143_fc/wiring")
        || ctx.norm.contains("r143_fc/api_infra")
        || ctx.norm.contains("r143_fc/sched_main")
        || ctx.norm.contains("r143_fc/schema_core");
    if !in_app_wiring {
        return;
    }

    if prod.contains("create_legacy_report_repo(")
        || prod.contains("open_turso_replica(")
        || prod.contains("legacy_repo.database(")
        || prod.contains("fn get_shared_db(")
    {
        emit(
            ctx,
            findings,
            rule,
            Severity::Critical,
            "Composition root must wire all services onto pooled shared_db without split-brain local app.db or replica fallbacks",
        );
        return;
    }

    if (ctx.norm.ends_with("api/src/wiring/infrastructure.rs")
        || ctx.norm.contains("r143_fc/api_infra.rs"))
        && prod.contains("resolve_database_url")
        && (!prod.contains("resolve_database_url_with")
            || prod.contains("contains(\"/app/data/\")"))
    {
        emit(
            ctx,
            findings,
            rule,
            Severity::Critical,
            "API infrastructure DB resolver must reject all non-remote URLs in hosted environments (including bare relative paths)",
        );
        return;
    }

    if (ctx.norm.ends_with("scheduler/src/main.rs") || ctx.norm.contains("r143_fc/sched_main.rs"))
        && prod.contains("init_scheduler_database")
        && !prod.contains("is_hosted")
    {
        emit(
            ctx,
            findings,
            rule,
            Severity::Critical,
            "Scheduler database initialization must fail closed in hosted environments instead of falling back to file:local.db",
        );
        return;
    }

    if (ctx.norm.ends_with("schema_manager/core.rs") || ctx.norm.contains("r143_fc/schema_core.rs"))
        && prod.contains("initialize_shared_db")
        && (!prod.contains("is_hosted") || !prod.contains("TURSO_DATABASE_URL"))
    {
        emit(
            ctx,
            findings,
            rule,
            Severity::Critical,
            "SchemaManager::initialize_shared_db must resolve TURSO_DATABASE_URL/TURSO_URL/DATABASE_URL and fail closed when is_hosted()",
        );
    }
}

fn check_gdpr_schema_closure_r143_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if !(ctx.norm.ends_with("shared-wiring/src/gdpr_erasure.rs")
        || ctx.norm.contains("r143_fc/gdpr_erasure.rs"))
    {
        return;
    }
    let required = [
        "payment_methods",
        "payments",
        "workflow_runs",
        "workflows",
        "ticket_comments",
        "ticket_assignments",
        "ticket_sla_events",
        "gtt_physio_stream",
        "gtt_fin_estimator_state",
        "provider_user_connections",
        "platform_auth_audit_events",
        "offer_images",
    ];
    if required.iter().any(|tbl| !prod.contains(tbl)) {
        emit(
            ctx,
            findings,
            "GDPR-SHARED-DB-SCHEMA-CLOSURE-001",
            Severity::Critical,
            "gdpr_erasure.rs SSOT must cover all SchemaManager user-scoped shared_db tables in child-before-parent FK order",
        );
    }
}

fn check_http_signed_limit_bounds_r143_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let is_route = ctx.norm.contains("apps/product/api/src/routes/")
        || ctx.norm.contains("apps/product/app/src/routes/")
        || ctx.norm.contains("apps/product/mcp/src/")
        || ctx.norm.contains("r143_fc/http_limit");
    if !is_route || !prod.contains("Query(") || !prod.contains(".limit") {
        return;
    }

    let language = tree_sitter_rust::language();
    let mut parser = tree_sitter::Parser::new();
    if parser.set_language(&language).is_err() {
        return;
    }
    let Some(tree) = parser.parse(prod, None) else {
        return;
    };
    let mut stack = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        if node.kind() == "function_item" {
            let fn_body = node.utf8_text(prod.as_bytes()).unwrap_or("");
            if fn_body.contains(".limit") {
                let has_range_guard = fn_body.contains(".clamp(")
                    || fn_body.contains("usize::try_from(")
                    || fn_body.contains("!(1..=");
                let raw_vec_cap = fn_body.contains("Vec::with_capacity(limit") && !has_range_guard;
                let debug_assert_limit = fn_body.contains("debug_assert!")
                    && (fn_body.contains("debug_assert!(limit")
                        || fn_body.contains("debug_assert!(offset"));
                let upper_only_signed_min = fn_body.contains(".limit.unwrap_or(")
                    && fn_body.contains(").min(")
                    && !has_range_guard
                    && !fn_body.contains("== Some(0)");
                if raw_vec_cap || debug_assert_limit || upper_only_signed_min {
                    emit(
                        ctx,
                        findings,
                        "HTTP-SIGNED-LIMIT-VEC-CAPACITY-AND-SQLITE-BOUND-001",
                        Severity::Critical,
                        "HTTP query pagination limit/offset must be runtime-validated within [1, MAX] (no negative SQLite LIMIT, debug_assert!, or unchecked limit as usize Vec::with_capacity)",
                    );
                    return;
                }
            }
        }
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            stack.push(child);
        }
    }
}

fn check_http_inline_html_csp_r143_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let is_route = ctx.norm.contains("apps/product/api/src/routes/")
        || ctx.norm.contains("apps/product/app/src/routes/")
        || ctx.norm.contains("r143_fc/http_html");
    if !is_route {
        return;
    }
    if !(prod.contains("text/html") && prod.contains("CONTENT_DISPOSITION")) {
        return;
    }
    let has_csp = prod.contains("CONTENT_SECURITY_POLICY") && prod.contains("default-src 'none'");
    let has_nosniff = prod.contains("X_CONTENT_TYPE_OPTIONS") && prod.contains("nosniff");
    let has_sanitizer = prod.contains("is_ascii_alphanumeric()");
    if !has_csp || !has_nosniff || !has_sanitizer {
        emit(
            ctx,
            findings,
            "HTTP-INLINE-HTML-CSP-AND-CONTENT-DISPOSITION-001",
            Severity::High,
            "Inline text/html report responses with Content-Disposition must set default-src 'none' CSP, X-Content-Type-Options: nosniff, and RFC 6266 sanitized filenames",
        );
    }
}

fn check_olap_chan_variance_r143_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let rule = "BIOSTAT-OLAP-CHAN-VARIANCE-NO-TEXTBOOK-CANCELLATION-001";
    if ctx.norm.ends_with("data_plane/olap_leaf.rs") || ctx.norm.contains("r143_fc/olap_leaf.rs") {
        let missing_m2 = ["reduce_variance", "reduce_stddev"]
            .into_iter()
            .any(|name| {
                extract_all_rust_fn_spans(prod, None, name)
                    .into_iter()
                    .any(|b| !b.contains("compute_variance_from_m2"))
            });
        if missing_m2 {
            emit(
                ctx,
                findings,
                rule,
                Severity::Critical,
                "OLAP variance/stddev reduction must use Chan-Golub-LeVeque shifted M2 accumulation (compute_variance_from_m2) rather than textbook sum_sq - n*mean^2",
            );
            return;
        }
    }

    if ctx.norm.ends_with("data_plane/compiler.rs") || ctx.norm.contains("r143_fc/olap_compiler.rs")
    {
        let bad_sql = extract_all_rust_fn_spans(prod, None, "build_leaf_sql")
            .into_iter()
            .any(|b| {
                b.contains("AggregateKind::Variance")
                    && (!b.contains("IS NOT NULL") || !b.contains("leaf_sum_d2"))
            });
        if bad_sql {
            emit(
                ctx,
                findings,
                rule,
                Severity::Critical,
                "OLAP compiler variance leaf SQL must use IS NOT NULL first-datum shift anchor and leaf_sum_d2 to prevent cancellation and leading-NULL collapse",
            );
        }
    }
}

fn check_honest_r2_and_extractors_r143_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let rule = "BIOSTAT-HONEST-R2-NO-SYNTHETIC-METRIC-CLAMP-001";
    let in_sim = ctx.norm.contains("crates/sim-core/src/")
        || ctx.norm.contains("crates/sim-runner/src/")
        || ctx.norm.contains("crates/sim-service/src/")
        || ctx.norm.contains("r143_fc/sim");
    if !in_sim {
        return;
    }

    for fn_name in ["r2", "compute_r2", "compute_r2_f64"] {
        for body in extract_all_rust_fn_spans(prod, None, fn_name) {
            let bad_clamp = body.contains("ss_res / ss_tot")
                && (body.contains(".clamp(0.0") || body.contains(".clamp(-1.0"));
            let bad_floor = body.contains("ss_tot > 1e-12") && body.contains("ss_res <= 1e-12");
            if bad_clamp || bad_floor {
                emit(
                    ctx,
                    findings,
                    rule,
                    Severity::Critical,
                    "R^2 estimators must use scale-relative machine tolerances and preserve negative out-of-sample R^2 via .min(1.0) without 1e-12 micro-scale inversion",
                );
                return;
            }
        }
    }

    if ctx.norm.contains("experiment/extractors") || ctx.norm.contains("r143_fc/sim_extractors.rs")
    {
        let compact: String = prod.chars().filter(|c| !c.is_whitespace()).collect();
        let bad_clamp = compact.contains("compute_r2(&") && compact.contains(".unwrap_or(0.82)")
            || compact
                .contains("compute_correlation_single(&serotonins,&emotional_stabilities).max(")
            || compact.contains("compute_correlation_single(&drifts,&trusts).min(")
            || (compact.contains("eu_coop=trust*3.0") && compact.contains("eu_defect=trust*5.0"));
        if bad_clamp {
            emit(
                ctx,
                findings,
                rule,
                Severity::Critical,
                "Simulation experiment extractors must report unfalsified empirical metrics without post-hoc acceptance-threshold clamps or broken payoff inequalities",
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    fn fc_pallets() -> BTreeSet<PalletKind> {
        BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit])
    }

    fn res_pallets() -> BTreeSet<PalletKind> {
        BTreeSet::from([PalletKind::Core, PalletKind::Research])
    }

    #[test]
    fn test_r143_fc_rules_positive_and_negative_controls() {
        let fc = fc_pallets();
        let res = res_pallets();

        let bad_limit = "pub async fn list(Query(q): Query<Q>) { let limit = q.limit.unwrap_or(50); let mut v = Vec::with_capacity(limit as usize); }\n";
        let mut f1 = Vec::new();
        if let Some(ctx) = RoundScanCtx::new(
            Path::new("apps/product/api/src/routes/claims/handlers/core.rs"),
            "apps/product/api/src/routes/claims/handlers/core.rs",
            bad_limit,
            &fc,
        ) {
            check_round143_fc_rules(&ctx, &mut f1);
        }
        assert!(f1
            .iter()
            .any(|f| f.rule_code == "HTTP-SIGNED-LIMIT-VEC-CAPACITY-AND-SQLITE-BOUND-001"));

        let good_limit = "pub async fn list(Query(q): Query<Q>) { if q.limit.is_some_and(|l| !(1..=200).contains(&l)) { return; } let limit = q.limit.unwrap_or(50).clamp(1, 200); let mut v = Vec::with_capacity(usize::try_from(limit).unwrap_or(50)); }\n";
        let mut f1_ok = Vec::new();
        if let Some(ctx) = RoundScanCtx::new(
            Path::new("apps/product/api/src/routes/claims/handlers/core.rs"),
            "apps/product/api/src/routes/claims/handlers/core.rs",
            good_limit,
            &fc,
        ) {
            check_round143_fc_rules(&ctx, &mut f1_ok);
        }
        assert!(!f1_ok
            .iter()
            .any(|f| f.rule_code == "HTTP-SIGNED-LIMIT-VEC-CAPACITY-AND-SQLITE-BOUND-001"));

        let bad_html = "fn dl(id: &str) { let h = [(header::CONTENT_TYPE, \"text/html\"), (header::CONTENT_DISPOSITION, \"inline\")]; }\n";
        let mut f2 = Vec::new();
        if let Some(ctx) = RoundScanCtx::new(
            Path::new("apps/product/app/src/routes/reports/handlers/pages/download.rs"),
            "apps/product/app/src/routes/reports/handlers/pages/download.rs",
            bad_html,
            &fc,
        ) {
            check_round143_fc_rules(&ctx, &mut f2);
        }
        assert!(f2
            .iter()
            .any(|f| f.rule_code == "HTTP-INLINE-HTML-CSP-AND-CONTENT-DISPOSITION-001"));

        let bad_r2 = "pub fn compute_r2(actual: &[f32], pred: &[f32]) -> Option<f32> { Some((1.0 - ss_res / ss_tot).clamp(0.0, 1.0)) }\n";
        let mut f3 = Vec::new();
        if let Some(ctx) = RoundScanCtx::new(
            Path::new("crates/sim-runner/src/experiment/stats.rs"),
            "crates/sim-runner/src/experiment/stats.rs",
            bad_r2,
            &res,
        ) {
            check_round143_fc_rules(&ctx, &mut f3);
        }
        assert!(f3
            .iter()
            .any(|f| f.rule_code == "BIOSTAT-HONEST-R2-NO-SYNTHETIC-METRIC-CLAMP-001"));
    }
}
