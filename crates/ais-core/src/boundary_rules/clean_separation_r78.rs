use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use std::path::Path;

const DP_BUDGET_TABLES: &[&str] = &[
    "data_plane_tenant_privacy_budget",
    "data_plane_cohort_privacy_budget",
    "score_dp_ledger",
    "fl_user_privacy_budget",
];

pub(super) fn check_round78_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let is_fc = ctx.pallets.contains(&PalletKind::FreshCredit);
    if !is_fc {
        return;
    }
    let norm = ctx.norm.as_str();
    if let Some(prod) = ctx.rust_prod.as_deref() {
        check_rust_r76(ctx.file, norm, prod, findings);
    } else if let Some(js_clean) = ctx.js_prod.as_deref() {
        check_js_ts_r76(ctx.file, js_clean, findings);
    } else if norm.ends_with(".sql") {
        check_sql_r78(ctx.file, norm, ctx.raw, findings);
    } else if norm.ends_with("pnpm-workspace.yaml") || norm.ends_with("website/package.json") {
        check_pnpm11_config_r76(ctx.file, norm, ctx.raw, findings);
    }
}

fn check_rust_r76(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    let has_dynamic_values_vec = (prod.contains("vec![\"(?") || prod.contains("vec! [\"(?"))
        && prod.contains(".join(")
        && !prod.contains(".chunks(");
    if has_dynamic_values_vec {
        findings.push(make_finding(
            "SQL-BULK-BIND-CHUNK-AND-DP-FINITE-CHECK-001",
            Severity::High,
            "Dynamic SQL VALUES placeholder expansion (`vec![\"(?...\"]`) must use bounded `.chunks(...)` + `json_each` to stay below SQLITE_MAX_VARIABLE_NUMBER",
            file.to_path_buf(),
            1,
        ));
    }

    for tbl in DP_BUDGET_TABLES {
        let create_pat = format!("CREATE TABLE IF NOT EXISTS {tbl}");
        let trigger_pat = format!("BEFORE INSERT ON {tbl}");
        if prod.contains(&create_pat) && (!prod.contains("1e308") || !prod.contains(&trigger_pat)) {
            findings.push(make_finding(
                "SQL-BULK-BIND-CHUNK-AND-DP-FINITE-CHECK-001",
                Severity::Critical,
                format!(
                    "SQLite DDL for `{tbl}` must enforce finite `< 1e308` CHECK bounds and BEFORE INSERT/UPDATE triggers (STRICT alone admits +Inf)"
                ),
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    if norm.ends_with("xtask/src/workspace_validator.rs")
        && prod.contains("fn check_polyglot_typescript")
        && (!prod.contains("vitest") || !prod.contains("--test"))
    {
        findings.push(make_finding(
            "POLYGLOT-TEST-GATE-PARITY-001",
            Severity::High,
            "workspace_validator::check_polyglot_typescript must run website `vitest run` and CRM `tsx --test` alongside `tsc`",
            file.to_path_buf(),
            1,
        ));
    }
}

fn is_historical_immutable_sql_migration(norm: &str) -> bool {
    let Some(rest) = norm
        .rsplit("migrations/versioned/")
        .next()
        .filter(|_| norm.contains("migrations/versioned/"))
    else {
        return false;
    };
    let Some(prefix) = rest.split('_').next() else {
        return false;
    };
    prefix.parse::<u32>().is_ok_and(|n| n < 43)
}

fn check_sql_r78(file: &Path, norm: &str, raw: &str, findings: &mut Vec<Finding>) {
    if norm.contains(".down.sql") || is_historical_immutable_sql_migration(norm) {
        return;
    }
    for tbl in DP_BUDGET_TABLES {
        let create_pat = format!("CREATE TABLE IF NOT EXISTS {tbl}");
        let trigger_pat = format!("BEFORE INSERT ON {tbl}");
        if raw.contains(&create_pat) && (!raw.contains("1e308") || !raw.contains(&trigger_pat)) {
            findings.push(make_finding(
                "SQL-BULK-BIND-CHUNK-AND-DP-FINITE-CHECK-001",
                Severity::Critical,
                format!(
                    "SQL migration `{tbl}` must enforce finite `< 1e308` CHECK bounds and BEFORE INSERT/UPDATE triggers"
                ),
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_js_ts_r76(file: &Path, js_clean: &str, findings: &mut Vec<Finding>) {
    if js_clean.contains("isReadOnlyGraphqlQuery") && js_clean.contains("parse(") {
        let guards_fragments = (js_clean.contains("FRAGMENT_SPREAD")
            || js_clean.contains("FragmentSpread"))
            && (js_clean.contains("visiting") || js_clean.contains("NoFragmentCycles"));
        let guards_directives = js_clean.contains("ALLOWED_GRAPHQL_DIRECTIVES")
            || js_clean.contains("areDirectivesAllowed");
        if !guards_fragments || !guards_directives {
            findings.push(make_finding(
                "GRAPHQL-EXPANDED-FRAGMENT-AND-DIRECTIVE-GUARD-001",
                Severity::Critical,
                "isReadOnlyGraphqlQuery must evaluate expanded FRAGMENT_SPREAD DAGs with cycle detection and allowlist GraphQL directives",
                file.to_path_buf(),
                1,
            ));
        }
    }

    let upper = js_clean.to_ascii_uppercase();
    let mut idx = 0usize;
    while let Some(pos) = upper[idx..].find("UPDATE USER_PREFERENCES SET") {
        let slice = &upper[idx + pos..];
        let end = slice
            .find(';')
            .or_else(|| slice.find('\n'))
            .unwrap_or(slice.len().min(220));
        let stmt = &slice[..end];
        if !stmt.contains("WHERE ") {
            findings.push(make_finding(
                "JS-SQL-MULTI-TENANT-UPDATE-WHERE-001",
                Severity::High,
                "UPDATE user_preferences in client JS must include an explicit WHERE user_id = ? scope",
                file.to_path_buf(),
                1,
            ));
            break;
        }
        idx += pos + "UPDATE USER_PREFERENCES SET".len();
    }
}

fn check_pnpm11_config_r76(file: &Path, norm: &str, raw: &str, findings: &mut Vec<Finding>) {
    if norm.ends_with("pnpm-workspace.yaml")
        && raw.contains("onlyBuiltDependencies:")
        && !raw.contains("allowBuilds:")
    {
        findings.push(make_finding(
            "POLYGLOT-TEST-GATE-PARITY-001",
            Severity::High,
            "pnpm@11 pnpm-workspace.yaml must use `allowBuilds:` instead of deprecated `onlyBuiltDependencies:`",
            file.to_path_buf(),
            1,
        ));
    }
    if norm.ends_with("website/package.json") && raw.contains("\"packageManager\": \"pnpm@10.") {
        findings.push(make_finding(
            "POLYGLOT-TEST-GATE-PARITY-001",
            Severity::High,
            "website/package.json packageManager must align with Dockerfile pnpm@11.1.2",
            file.to_path_buf(),
            1,
        ));
    }
}
