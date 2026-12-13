use super::{
    extract_all_rust_fn_spans, extract_all_rust_fn_spans_with_1hop_helpers, make_finding,
    RoundScanCtx,
};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round147_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if should_ignore_path(&ctx.norm) {
        return;
    }

    let is_fc =
        ctx.pallets.contains(&PalletKind::FreshCredit) || ctx.pallets.contains(&PalletKind::Core);
    let is_res = ctx.pallets.contains(&PalletKind::Research)
        || ctx.pallets.contains(&PalletKind::FreshCredit);

    if (is_fc || is_res)
        && (ctx.norm.ends_with(".lean") || ctx.norm.contains("r147_fc/lean_r2"))
        && ctx.raw.contains("def r2Permille ")
        && ctx.raw.contains("ss_res.min ss_tot")
    {
        emit(
            ctx,
            findings,
            "LEAN-SIGNED-R2-AND-DETERMINISTIC-BASELINE-001",
            Severity::High,
            "Lean R2 specification must use uncensored signed r2PermilleSigned without ss_res.min ss_tot clamping",
        );
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if is_fc {
        check_hosted_db_and_residue_r147_fc(ctx, prod, findings);
        check_mcp_scope_and_prod_guard_r147_fc(ctx, prod, findings);
        check_visual_hash_determinism_r147_fc(ctx, prod, findings);
    }
    if is_fc || is_res {
        check_csv_defang_and_csp_r147_fc(ctx, prod, findings);
        check_sim_pagination_clamp_r147_fc(ctx, prod, findings);
        check_biostat_sstot_and_extractors_r147_fc(ctx, prod, findings);
    }
}

fn should_ignore_path(norm: &str) -> bool {
    norm.contains("crates/ais-core/")
        || norm.contains("crates/ais-cli/")
        || norm.contains("crates/autoresearch-harness/")
        || (norm.contains("xtask/") && !norm.contains("visual_regression/"))
        || norm.contains("node_modules/")
        || norm.contains("/target/")
        || norm.ends_with(".md")
        || norm.contains("/docs/")
        || norm.starts_with("docs/")
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_hosted_db_and_residue_r147_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let rule = "HOSTED-REMOTE-DB-FAIL-CLOSED-ALL-SURFACES-001";
    let is_mcp_cfg =
        ctx.norm.ends_with("mcp/src/config.rs") || ctx.norm.contains("r147_fc/mcp_config.rs");
    if is_mcp_cfg
        && prod.contains("fn from_env")
        && (!prod.contains("validate_hosted_remote_db") || !prod.contains("TURSO_DATABASE_URL"))
    {
        emit(
            ctx,
            findings,
            rule,
            Severity::Critical,
            "MCP config must honor TURSO_DATABASE_URL and enforce validate_hosted_remote_db in hosted runtimes",
        );
        return;
    }

    let is_dp = ctx.norm.ends_with("api/src/routes/data_plane.rs")
        || ctx.norm.contains("r147_fc/data_plane.rs");
    if is_dp
        && extract_all_rust_fn_spans(prod, None, "resolve_vault_entry_path")
            .into_iter()
            .any(|b| !b.contains("is_hosted") || !b.contains("return None"))
    {
        emit(
            ctx,
            findings,
            rule,
            Severity::Critical,
            "Data-plane vault resolver must fail closed when is_hosted instead of falling open to :memory:",
        );
        return;
    }

    let in_product = ctx.norm.contains("apps/product/") || ctx.norm.contains("r147_fc/residue.rs");
    if in_product
        && (prod.contains("PLATFORM_DB_SCHEMA")
            || prod.contains("USER_META_DB_SCHEMA")
            || prod.contains("fn normalize_turso_url(")
            || prod.contains("fn open_libsql_database("))
    {
        emit(
            ctx,
            findings,
            rule,
            Severity::High,
            "Dead legacy platform schema constants and libsql_util/wiring_legacy helpers must be removed",
        );
    }
}

fn check_mcp_scope_and_prod_guard_r147_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let rule = "MCP-ENV-SCOPE-ALLOWLIST-AND-PROD-GUARD-001";
    if (ctx.norm.ends_with("mcp/src/auth.rs") || ctx.norm.contains("r147_fc/mcp_auth.rs"))
        && extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "parse_scopes_from_permissions")
            .into_iter()
            .any(|b| !b.contains("env_defaults.contains"))
    {
        emit(
            ctx,
            findings,
            rule,
            Severity::Critical,
            "MCP scope parser must enforce explicit env_defaults.contains allowlist without wildcard explicit pass-through",
        );
        return;
    }

    if (ctx.norm.ends_with("mcp/src/tools/dataplane.rs")
        || ctx.norm.contains("r147_fc/mcp_dataplane.rs"))
        && extract_all_rust_fn_spans(prod, None, "verify_blockchain_anchor")
            .into_iter()
            .any(|b| !b.contains("Environment::Production"))
    {
        emit(
            ctx,
            findings,
            rule,
            Severity::Critical,
            "MCP verify_blockchain_anchor must reject non-Production sandbox keys",
        );
    }
}

fn check_csv_defang_and_csp_r147_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let is_target = ctx.norm.contains("apps/product/app/src/routes/")
        || ctx.norm.contains("crates/sim-service/src/")
        || ctx.norm.contains("r147_fc/csv_export.rs");
    if !is_target {
        return;
    }

    let is_csv_response = prod.contains("text/csv")
        && (prod.contains("into_response") || prod.contains("CONTENT_TYPE"));
    let missing_csv_headers =
        is_csv_response && (!prod.contains("nosniff") || !prod.contains("default-src 'none'"));
    let raw_csv_builder = prod.contains("fn export_csv")
        && !prod.contains("escape_csv_cell")
        && !prod.contains("csv_escape");
    let weak_csv_escaper =
        prod.contains("fn csv_escape(") && (!prod.contains("FF1D") || !prod.contains("\\n"));
    if missing_csv_headers || raw_csv_builder || weak_csv_escaper {
        emit(
            ctx,
            findings,
            "HTTP-CSV-FORMULA-DEFANG-AND-DOWNLOAD-CSP-001",
            Severity::High,
            "CSV exports must defang OWASP CWE-1236 triggers (including newline & full-width) and emit nosniff + default-src 'none' CSP",
        );
    }
}

fn check_sim_pagination_clamp_r147_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let is_target = ctx.norm.contains("crates/sim-service/src/api/")
        || ctx.norm.contains("r147_fc/sim_page.rs");
    if !is_target || !prod.contains(".limit.unwrap_or(") {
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
            let body = node.utf8_text(prod.as_bytes()).unwrap_or("");
            if body.contains(".limit.unwrap_or(")
                && !body.contains(".clamp(")
                && !body.contains(".min(")
            {
                emit(
                    ctx,
                    findings,
                    "HTTP-UNBOUNDED-PAGINATION-LIMIT-CLAMP-001",
                    Severity::High,
                    "sim-service API query pagination limit must be bounded with .clamp(1, MAX)",
                );
                return;
            }
        }
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            stack.push(child);
        }
    }
}

fn has_bad_extractor_clamps_r147_fc(norm: &str, compact: &str) -> bool {
    const PATTERNS: &[&str] = &[
        "r2.clamp(0.0,1.0)",
        ".unwrap_or(0.87)",
        ".unwrap_or(0.75)",
        ".unwrap_or(0.90)",
        "lambda_direct.clamp(0.53",
        "mean_cross_r.clamp(0.45",
        "metrics.insert(\"sigma\".to_string(),1.0)",
    ];
    (norm.contains("experiment/extractors") || norm.contains("r147_fc/biostat_ext"))
        && PATTERNS.iter().any(|p| compact.contains(p))
}

fn check_biostat_sstot_and_extractors_r147_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let is_target = ctx.norm.contains("crates/sim-core/src/")
        || ctx.norm.contains("crates/sim-runner/src/")
        || ctx.norm.contains("packages/native-core/src/")
        || ctx.norm.contains("r147_fc/biostat");
    if !is_target {
        return;
    }
    let compact: String = prod.chars().filter(|c| !c.is_whitespace()).collect();
    let bad_fixed_tol = ["compute_hick_slope", "fit_avalanche_sizes", "fit_power_law"]
        .into_iter()
        .any(|fn_name| {
            extract_all_rust_fn_spans(prod, None, fn_name)
                .into_iter()
                .any(|b| b.contains("1e-12") || b.contains("1e-10"))
        });
    if compact.contains("letmean=50.0;")
        || compact.contains("ss_tot=total_gdp.powi(2)")
        || bad_fixed_tol
        || has_bad_extractor_clamps_r147_fc(&ctx.norm, &compact)
    {
        emit(
            ctx,
            findings,
            "BIOSTAT-CENTERED-SSTOT-AND-HONEST-EXTRACTOR-001",
            Severity::Critical,
            "Biostatistics/simulator must center SS_tot at sample mean, use scale-relative tolerances, and emit honest unclamped extractor metrics",
        );
    }
}

fn check_visual_hash_determinism_r147_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if (ctx.norm.contains("visual_regression/") || ctx.norm.contains("r147_fc/visual_hash.rs"))
        && prod.contains("DefaultHasher::new")
    {
        emit(
            ctx,
            findings,
            "LEAN-SIGNED-R2-AND-DETERMINISTIC-BASELINE-001",
            Severity::High,
            "Persisted visual regression baselines must use deterministic SHA-256 instead of std::collections::hash_map::DefaultHasher",
        );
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
    fn test_r147_fc_rules_positive_and_negative_controls() {
        let fc = fc_pallets();
        let res = res_pallets();

        let bad_mcp_auth = "fn parse_scopes_from_permissions(raw: &str) { match tok { explicit => push_unique(explicit) } }\n";
        let mut f_auth = Vec::new();
        if let Some(ctx) = RoundScanCtx::new(
            Path::new("apps/product/mcp/src/auth.rs"),
            "apps/product/mcp/src/auth.rs",
            bad_mcp_auth,
            &fc,
        ) {
            check_round147_fc_rules(&ctx, &mut f_auth);
        }
        assert!(f_auth
            .iter()
            .any(|f| f.rule_code == "MCP-ENV-SCOPE-ALLOWLIST-AND-PROD-GUARD-001"));

        let good_mcp_auth = "fn parse_scopes_from_permissions(raw: &str) { match tok { explicit => { if env_defaults.contains(&explicit) { push_unique(explicit); } } } }\n";
        let mut f_auth_ok = Vec::new();
        if let Some(ctx) = RoundScanCtx::new(
            Path::new("apps/product/mcp/src/auth.rs"),
            "apps/product/mcp/src/auth.rs",
            good_mcp_auth,
            &fc,
        ) {
            check_round147_fc_rules(&ctx, &mut f_auth_ok);
        }
        assert!(!f_auth_ok
            .iter()
            .any(|f| f.rule_code == "MCP-ENV-SCOPE-ALLOWLIST-AND-PROD-GUARD-001"));

        let bad_csv = "fn export_csv() -> impl IntoResponse { ([(CONTENT_TYPE, \"text/csv\")], format!(\"{}\", row.name)) }\n";
        let mut f_csv = Vec::new();
        if let Some(ctx) = RoundScanCtx::new(
            Path::new("crates/sim-service/src/api/export.rs"),
            "crates/sim-service/src/api/export.rs",
            bad_csv,
            &res,
        ) {
            check_round147_fc_rules(&ctx, &mut f_csv);
        }
        assert!(f_csv
            .iter()
            .any(|f| f.rule_code == "HTTP-CSV-FORMULA-DEFANG-AND-DOWNLOAD-CSP-001"));

        let bad_hof = "fn calculate_r2() { let mean = 50.0; }\n";
        let mut f_hof = Vec::new();
        if let Some(ctx) = RoundScanCtx::new(
            Path::new("crates/sim-core/src/experiments/hofstede_prediction.rs"),
            "crates/sim-core/src/experiments/hofstede_prediction.rs",
            bad_hof,
            &res,
        ) {
            check_round147_fc_rules(&ctx, &mut f_hof);
        }
        assert!(f_hof
            .iter()
            .any(|f| f.rule_code == "BIOSTAT-CENTERED-SSTOT-AND-HONEST-EXTRACTOR-001"));
    }
}
