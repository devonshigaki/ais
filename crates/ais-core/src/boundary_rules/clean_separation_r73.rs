use super::{contains_raw_fetch_call_js, extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use std::path::Path;

fn is_r73_target(norm: &str, suffixes: &[&str], holdout_tag: &str) -> bool {
    suffixes.iter().any(|s| norm.ends_with(s)) || norm.contains(holdout_tag)
}

pub(super) fn check_round73_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let norm = ctx.norm.as_str();
    if let Some(ts_clean) = ctx.js_prod.as_deref() {
        check_crm_graphql_ast_r73(ctx.file, norm, ts_clean, findings);
        check_website_api_streams_r73(ctx.file, norm, ts_clean, findings);
        return;
    }
    if norm == ".clippy.toml" || norm.contains("holdout_r73_clippy") {
        if !ctx.raw.contains("reqwest::Client::new") {
            findings.push(make_finding(
                "BUILD-POLYGLOT-TSC-AND-REQWEST-GATE-001",
                Severity::High,
                ".clippy.toml disallowed-methods must ban unbounded reqwest::Client::new",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        return;
    }
    if let Some(prod) = ctx.rust_prod.as_deref() {
        check_api_routes_pool_r73(ctx.file, norm, prod, findings);
        check_fl_store_pragma_strict_r73(ctx.file, norm, prod, findings);
        check_workspace_validator_tsc_r73(ctx.file, norm, prod, findings);
    }
}

fn check_api_routes_pool_r73(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    let is_api_route = (norm.contains("apps/product/api/src/routes/")
        && !norm.ends_with("_test.rs")
        && !norm.ends_with("_tests.rs")
        && !norm.ends_with("/tests.rs"))
        || norm.contains("holdout_r73_api_route");
    if is_api_route
        && ((prod.contains("connect_hardened(") && prod.contains(".shared_db"))
            || prod.contains("connect_hardened(&shared_db")
            || prod.contains("shared_db.connect()"))
    {
        findings.push(make_finding(
            "API-ROUTES-SHARED-DB-POOL-ONLY-001",
            Severity::Critical,
            "API route handlers must acquire pooled connections via state.db_pool.get_connection() rather than unpooled shared_db connect_hardened",
            file.to_path_buf(),
            1,
        ));
    }

    let is_legacy_allowed = norm.contains("apps/product/app/src/wiring_legacy/")
        || norm.ends_with("apps/product/adapters/src/database.rs")
        || norm.contains("crates/ais-core/")
        || norm.contains("crates/autoresearch-harness/")
        || norm.ends_with("_test.rs")
        || norm.ends_with("_tests.rs");
    if !is_legacy_allowed
        && (prod.contains("adapters::database::ConnectionPool")
            || prod.contains("adapters::database::{ConnectionPool"))
    {
        findings.push(make_finding(
            "API-ROUTES-SHARED-DB-POOL-ONLY-001",
            Severity::High,
            "New code must use pooled adapters::db::pool::ConnectionPool instead of legacy adapters::database::ConnectionPool",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_fl_store_pragma_strict_r73(
    file: &Path,
    norm: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if is_r73_target(norm, &["crates/fl/store/src/lib.rs"], "holdout_r73_fl_lib") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "connect") {
            if !fn_body.contains("busy_timeout")
                || !fn_body.contains("foreign_keys = ON")
                || !fn_body.contains("journal_mode = WAL")
                || !fn_body.contains("wal_autocheckpoint = 0")
            {
                findings.push(make_finding(
                    "FL-STORE-PRAGMA-STRICT-AND-WAL-GUARD-001",
                    Severity::Critical,
                    "FlStore::connect must enforce busy_timeout, PRAGMA foreign_keys = ON, journal_mode = WAL, and wal_autocheckpoint = 0",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if is_r73_target(
        norm,
        &["crates/fl/store/src/schema.rs"],
        "holdout_r73_fl_schema",
    ) && (!prod.contains("STRICT") || !prod.contains("delta <= 1e-5") || !prod.contains("1e308"))
    {
        findings.push(make_finding(
            "FL-STORE-PRAGMA-STRICT-AND-WAL-GUARD-001",
            Severity::Critical,
            "FlStore schema tables must enforce SQLite STRICT typing and finite CHECK domain bounds (delta <= 1e-5, < 1e308)",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_crm_graphql_ast_r73(file: &Path, norm: &str, ts_clean: &str, findings: &mut Vec<Finding>) {
    if !is_r73_target(
        norm,
        &["twenty-graphql.logic-function.ts"],
        "holdout_r73_twenty_gql",
    ) {
        return;
    }
    let has_legacy_denylist = ts_clean.contains("tokenizeGraphqlIdentifiers")
        || ts_clean.contains("BLOCKED_GRAPHQL_IDENTIFIERS");
    let has_ast_allowlist = ts_clean.contains("parse(")
        && ts_clean.contains("maxTokens")
        && ts_clean.contains("ALLOWED_ROOT_QUERY_FIELDS")
        && ts_clean.contains("MAX_GRAPHQL_DEPTH");
    if has_legacy_denylist || !has_ast_allowlist {
        findings.push(make_finding(
            "CRM-GRAPHQL-AST-ALLOWLIST-AND-DEPTH-001",
            Severity::Critical,
            "twenty-graphql.logic-function.ts must parse queries via graphql AST (parse + maxTokens) with root-field allowlist and depth bounds",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_website_api_streams_r73(
    file: &Path,
    norm: &str,
    ts_clean: &str,
    findings: &mut Vec<Finding>,
) {
    if is_r73_target(
        norm,
        &["apps/product/website/shared/lib/logo-proxy.ts"],
        "holdout_r73_logo_proxy",
    ) && ts_clean.contains("handleLogoProxyRequest")
        && !ts_clean.contains("readBoundedBytes")
    {
        findings.push(make_finding(
            "WEB-API-STREAM-BOUND-AND-UPSTREAM-REDIRECT-001",
            Severity::High,
            "logo-proxy.ts must stream-bound upstream responses via readBoundedBytes/getReader() rather than unbounded response.arrayBuffer()",
            file.to_path_buf(),
            1,
        ));
    }

    let is_web_api_route = (norm.contains("apps/product/website/")
        && norm.contains("/app/api/")
        && norm.ends_with("/route.ts"))
        || norm.contains("holdout_r73_web_api_route");
    if is_web_api_route
        && contains_raw_fetch_call_js(ts_clean)
        && (!ts_clean.contains("redirect:") || !ts_clean.contains("AbortSignal"))
    {
        findings.push(make_finding(
            "WEB-API-STREAM-BOUND-AND-UPSTREAM-REDIRECT-001",
            Severity::High,
            "Website API route upstream fetch() calls must enforce redirect: 'error'/'manual' and AbortSignal timeouts",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_workspace_validator_tsc_r73(
    file: &Path,
    norm: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if is_r73_target(
        norm,
        &["xtask/src/workspace_validator.rs"],
        "holdout_r73_ws_val",
    ) && (!prod.contains("check_polyglot_typescript") || !prod.contains("typecheck"))
    {
        findings.push(make_finding(
            "BUILD-POLYGLOT-TSC-AND-REQWEST-GATE-001",
            Severity::High,
            "workspace_validator.rs must enforce polyglot TypeScript tsc --noEmit checks via check_polyglot_typescript",
            file.to_path_buf(),
            1,
        ));
    }
}
