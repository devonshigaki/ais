use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round140_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if should_ignore_path(&ctx.norm) {
        return;
    }

    let is_fc =
        ctx.pallets.contains(&PalletKind::FreshCredit) || ctx.pallets.contains(&PalletKind::Core);
    let is_res = ctx.pallets.contains(&PalletKind::Research)
        || ctx.pallets.contains(&PalletKind::FreshCredit);

    if is_fc && ctx.norm.ends_with("Cargo.toml") {
        check_zero_cloudclient_manifest_r140_fc(ctx, findings);
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if is_fc {
        check_zero_cloudclient_rust_r140_fc(ctx, prod, findings);
        check_http_no_debug_assert_on_extractor_r140_fc(ctx, prod, findings);
        check_mcp_sandbox_isolation_r140_fc(ctx, prod, findings);
        check_fl_canonical_aad_and_dedup_r140_fc(ctx, prod, findings);
    }
    if is_res {
        check_biostat_equilibration_and_causal_r140_fc(ctx, prod, findings);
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

fn check_zero_cloudclient_manifest_r140_fc(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if (ctx.norm.starts_with("apps/product/") || ctx.norm.contains("r140_fc/app_Cargo.toml"))
        && ctx.raw.contains("freshcredit-libsql-cloud")
    {
        emit(
            ctx,
            findings,
            "CLEAN-SEP-ZERO-CLOUDCLIENT-AND-FOUNDATION-PARITY-001",
            Severity::High,
            "apps/product manifests must not depend on retired freshcredit-libsql-cloud after CloudClient migration",
        );
    }
}

fn check_zero_cloudclient_rust_r140_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if !ctx.norm.contains("crates/db/libsql/")
        && (prod.contains("vault_client_cache") || prod.contains("get_user_cloud_client_wrapper"))
    {
        emit(
            ctx,
            findings,
            "CLEAN-SEP-ZERO-CLOUDCLIENT-AND-FOUNDATION-PARITY-001",
            Severity::Critical,
            "Dead CloudClient wrapper/cache must remain removed after full vault_queries migration",
        );
    }
}

fn extract_axum_extractor_bindings(sig: &str) -> Vec<String> {
    let mut bindings = Vec::new();
    for wrapper in ["Json(", "AxumJson(", "Query(", "Form("] {
        let mut rest = sig;
        while let Some(idx) = rest.find(wrapper) {
            let after = &rest[idx + wrapper.len()..];
            let mut ident = after
                .split(')')
                .next()
                .unwrap_or("")
                .trim()
                .trim_start_matches("mut ")
                .trim();
            if let Some(colon) = ident.find(':') {
                ident = ident[..colon].trim();
            }
            if !ident.is_empty()
                && ident
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                bindings.push(ident.to_string());
            }
            rest = after;
        }
    }
    bindings
}

fn check_http_no_debug_assert_on_extractor_r140_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if !prod.contains("debug_assert") {
        return;
    }
    let has_axum_extractor = prod.contains("Json(")
        || prod.contains("AxumJson(")
        || prod.contains("Query(")
        || prod.contains("Form(");
    if !has_axum_extractor {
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
            let fn_txt = node.utf8_text(prod.as_bytes()).unwrap_or("");
            let sig = fn_txt.split('{').next().unwrap_or("");
            let bindings = extract_axum_extractor_bindings(sig);
            if !bindings.is_empty() && fn_txt.contains("debug_assert") {
                for seg in fn_txt.split("debug_assert").skip(1) {
                    let arg_span = seg.split(';').next().unwrap_or(seg);
                    if bindings.iter().any(|b| {
                        let dot = format!("{b}.");
                        let paren = format!("{b})");
                        arg_span.contains(&dot) || arg_span.contains(&paren)
                    }) {
                        emit(
                            ctx,
                            findings,
                            "HTTP-NO-DEBUG-ASSERT-ON-UNTRUSTED-REQUEST-INPUT-001",
                            Severity::Critical,
                            "Axum HTTP handlers must validate untrusted Json/Query/Form inputs at runtime (400 Bad Request), never via debug_assert!",
                        );
                        return;
                    }
                }
            }
        }
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            stack.push(child);
        }
    }
}

fn check_mcp_sandbox_isolation_r140_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let rule = "MCP-SANDBOX-SCOPE-ISOLATION-AND-ENV-GATE-001";
    if (ctx.norm.ends_with("mcp/src/auth.rs") || ctx.norm.contains("r140_fc/mcp_auth.rs"))
        && extract_all_rust_fn_spans(prod, None, "parse_scopes_from_permissions")
            .into_iter()
            .any(|b| {
                b.contains("prod_defaults") && !b.contains("Environment::Production")
                    || !b.contains("read:dataplane")
                    || !b.contains("write:integrations")
            })
    {
        emit(
            ctx,
            findings,
            rule,
            Severity::Critical,
            "MCP parse_scopes_from_permissions must strictly confine read:dataplane, write:integrations, and admin:compliance to Environment::Production",
        );
        return;
    }

    if ctx.norm.ends_with("mcp/src/tools/dataplane.rs")
        || ctx.norm.contains("r140_fc/mcp_dataplane.rs")
    {
        let query_ok = extract_all_rust_fn_spans(prod, None, "data_plane_query")
            .into_iter()
            .all(|b| b.contains("Environment::Production"));
        let inspect_ok = extract_all_rust_fn_spans(prod, None, "data_plane_inspect_receipt")
            .into_iter()
            .all(|b| b.contains("Environment::Production"));
        if !query_ok || !inspect_ok {
            emit(
                ctx,
                findings,
                rule,
                Severity::Critical,
                "MCP data_plane_query and data_plane_inspect_receipt must reject Sandbox keys via Environment::Production check",
            );
        }
    }
}

fn check_fl_canonical_aad_and_dedup_r140_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let rule = "FL-CANONICAL-LENGTH-PREFIXED-AAD-AND-ONE-HUMAN-ONE-VOTE-001";
    if !(ctx.norm.ends_with("routes/fl.rs") || ctx.norm.contains("r140_fc/routes_fl.rs")) {
        return;
    }
    let bad_aad = extract_all_rust_fn_spans(prod, None, "decode_node_update_with_key")
        .into_iter()
        .any(|b| !b.contains("format_fl_update_aad_v2"));
    let bad_dedup = extract_all_rust_fn_spans(prod, None, "collect_round_updates")
        .into_iter()
        .any(|b| !b.contains("seen_canon_humans") && !b.contains("canonical_id"));
    if bad_aad || bad_dedup {
        emit(
            ctx,
            findings,
            rule,
            Severity::Critical,
            "FL enclave must bind length-prefixed canonical user_id AAD (format_fl_update_aad_v2) and deduplicate round updates per CanonicalSubject",
        );
    }
}

fn check_biostat_equilibration_and_causal_r140_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let rule = "BIOSTAT-META-EQUILIBRATION-MORRIS-AND-PC-STABLE-F64-001";
    if (ctx.norm.ends_with("validation/meta/heterogeneity.rs")
        || ctx.norm.contains("r140_fc/meta_heterogeneity.rs"))
        && (prod.contains("MIN_STUDY_VARIANCE")
            || prod.contains("info <= 1e-12")
            || prod.contains("sum_w <= 1e-12")
            || prod.contains("< 1e-8"))
    {
        emit(
            ctx,
            findings,
            rule,
            Severity::Critical,
            "Meta-analysis heterogeneity estimators must use median-variance equilibration and relative step-halving Fisher convergence without 1e-12/1e-8 cutoffs",
        );
        return;
    }

    if (ctx.norm.ends_with("validation/meta/analysis.rs")
        || ctx.norm.contains("r140_fc/meta_analysis.rs"))
        && prod.contains("standard_error.max(1e-6)")
    {
        emit(
            ctx,
            findings,
            rule,
            Severity::Critical,
            "MetaAnalyzer::analyze must equilibrate by median SE before squaring instead of clamping standard_error.max(1e-6)",
        );
        return;
    }

    if (ctx.norm.ends_with("validation/meta/bias.rs") || ctx.norm.contains("r140_fc/meta_bias.rs"))
        && (prod.contains("ss_xx <= 1e-12")
            || extract_all_rust_fn_spans(prod, None, "egger_test")
                .into_iter()
                .any(|b| !b.contains("median_positive_se")))
    {
        emit(
            ctx,
            findings,
            rule,
            Severity::Critical,
            "Publication bias tests must equilibrate precision via median_positive_se and use scale-relative ss_xx degeneracy bounds",
        );
        return;
    }

    if (ctx.norm.ends_with("validation/sensitivity/morris.rs")
        || ctx.norm.contains("r140_fc/morris.rs"))
        && prod.contains("(high - low).abs() < 1e-12")
    {
        emit(
            ctx,
            findings,
            rule,
            Severity::High,
            "MorrisAnalyzer::value_to_level must use scale-relative span tolerance instead of fixed 1e-12",
        );
        return;
    }

    if (ctx.norm.ends_with("research/causal.rs") || ctx.norm.contains("r140_fc/causal.rs"))
        && (extract_all_rust_fn_spans(prod, None, "partial_corr_1")
            .into_iter()
            .any(|b| b.contains("denom > 1e-4") || b.contains("num.abs() <= min_eff"))
            || extract_all_rust_fn_spans(prod, None, "prune_order1_and_2")
                .into_iter()
                .any(|b| !b.contains("test_order2_single_neighborhood")))
    {
        emit(
            ctx,
            findings,
            rule,
            Severity::Critical,
            "PC-stable causal discovery must compute f64 partial correlations without dimensional denom>1e-4 cutoffs and restrict order-2 conditioning to single neighborhoods",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn test_r140_fc_rules_positive_and_negative_smoke() {
        let fc = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        let res = BTreeSet::from([PalletKind::Core, PalletKind::Research]);
        let mut f = Vec::new();
        let bad_http = "pub async fn h(Json(req): Json<Req>) -> Result<(), ()> { debug_assert!(!req.id.is_empty()); Ok(()) }\n";
        if let Some(ctx) = RoundScanCtx::new(
            Path::new("r140_fc/handler.rs"),
            "r140_fc/handler.rs",
            bad_http,
            &fc,
        ) {
            check_round140_fc_rules(&ctx, &mut f);
        }
        assert!(f
            .iter()
            .any(|x| x.rule_code == "HTTP-NO-DEBUG-ASSERT-ON-UNTRUSTED-REQUEST-INPUT-001"));

        let mut f_ok = Vec::new();
        let ok_http = "pub async fn h(Json(req): Json<Req>) -> Result<(), ()> { if req.id.is_empty() { return Err(()); } Ok(()) }\n";
        if let Some(ctx) = RoundScanCtx::new(
            Path::new("r140_fc/handler.rs"),
            "r140_fc/handler.rs",
            ok_http,
            &fc,
        ) {
            check_round140_fc_rules(&ctx, &mut f_ok);
        }
        assert!(f_ok.is_empty());

        let mut f_meta = Vec::new();
        let bad_meta = "pub fn reml_estimator() { if info <= 1e-12 { return; } }\n";
        if let Some(ctx) = RoundScanCtx::new(
            Path::new("r140_fc/meta_heterogeneity.rs"),
            "r140_fc/meta_heterogeneity.rs",
            bad_meta,
            &res,
        ) {
            check_round140_fc_rules(&ctx, &mut f_meta);
        }
        assert!(f_meta
            .iter()
            .any(|x| x.rule_code == "BIOSTAT-META-EQUILIBRATION-MORRIS-AND-PC-STABLE-F64-001"));
    }
}
