use super::{extract_all_rust_fn_spans_with_1hop_helpers, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round108_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
    {
        return;
    }

    let is_srv = ctx.pallets.contains(&PalletKind::SovereignSrv);
    if is_srv
        && (ctx.norm.ends_with("ups.conf.example")
            || ctx.norm.ends_with("/ups.conf")
            || ctx.norm == "ups.conf")
    {
        let has_pollonly = ctx
            .raw
            .lines()
            .any(|l| l.trim() == "pollonly" && !l.trim_start().starts_with('#'));
        let is_cyberpower = ctx.raw.contains("0764");
        if has_pollonly && !is_cyberpower {
            findings.push(make_finding(
                "SRV-NUT-INTERRUPT-MODE-NO-POLLONLY-001",
                Severity::High,
                "ups.conf must not enable `pollonly` on APC Back-UPS HID (051d:0002); use Interrupt-In mode (`pollinterval = 2`, `pollfreq = 30`) so EP0 polling does not stall USB",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if ctx.pallets.contains(&PalletKind::FreshCredit) || ctx.pallets.contains(&PalletKind::Core) {
        check_fc_any_fn_alter_table_r108(ctx, prod, findings);
    }
    if ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core) {
        check_agents_sablier_watermarks_r108(ctx, prod, findings);
    }
}

fn iter_all_rust_fn_names(prod: &str) -> Vec<&str> {
    let mut names = Vec::new();
    let mut pos = 0usize;
    while let Some(rel) = prod[pos..].find("fn ") {
        let abs = pos + rel;
        let boundary_ok = abs == 0
            || prod.as_bytes()[abs - 1].is_ascii_whitespace()
            || prod.as_bytes()[abs - 1] == b';';
        if boundary_ok {
            let after = &prod[abs + 3..];
            let end = after
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(0);
            let name = &after[..end];
            if !name.is_empty() && !names.contains(&name) {
                names.push(name);
            }
        }
        pos = abs + 3;
    }
    names
}

pub(super) fn has_per_stmt_nonconst_add_column(prod: &str) -> bool {
    let mut pos = 0usize;
    while let Some(rel) = prod[pos..].find("ALTER TABLE ") {
        let abs = pos + rel;
        let tail = &prod[abs..abs.saturating_add(240).min(prod.len())];
        let stmt = tail.split('"').next().unwrap_or(tail);
        if stmt.contains("ADD COLUMN") && stmt.contains("DEFAULT (") {
            return true;
        }
        pos = abs + "ALTER TABLE ".len();
    }
    false
}

fn check_fc_any_fn_alter_table_r108(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let is_test_rs = ctx.norm.ends_with("_tests.rs")
        || ctx.norm.ends_with("/tests.rs")
        || ctx.norm.contains("/tests/");
    let is_runtime_surface = !is_test_rs
        && !ctx.norm.contains("migrations/")
        && !ctx.norm.contains("db-migrations/")
        && !ctx.norm.contains("gcs_vault")
        && !ctx.norm.contains("sql_validator")
        && !ctx.norm.contains("schema_manager")
        && !ctx.norm.contains("crates/fl/store/")
        && (ctx.norm.contains("adapters/")
            || ctx.norm.contains("engine/")
            || ctx.norm.contains("scheduler/")
            || ctx.norm.contains("api/")
            || ctx.norm.contains("app/"));
    if !is_runtime_surface {
        return;
    }

    if has_per_stmt_nonconst_add_column(prod) {
        findings.push(make_finding(
            "NO-RUNTIME-HOTPATH-BLIND-ALTER-TABLE-003",
            Severity::High,
            "SQLite forbids non-constant DEFAULT (...) expressions (e.g. datetime('now')) in ALTER TABLE ADD COLUMN",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    if !(prod.contains("ALTER TABLE ") || prod.contains("CREATE TABLE ")) {
        return;
    }

    for fn_name in iter_all_rust_fn_names(prod) {
        for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, fn_name) {
            let low = fn_body.to_ascii_lowercase();
            if fn_body.contains("ALTER TABLE ")
                && fn_body.contains("ADD COLUMN")
                && !low.contains("pragma_table_info")
                && !low.contains("pragma table_info")
                && !fn_body.contains("table_has_columns")
                && !fn_body.contains("ensure_table")
            {
                findings.push(make_finding(
                    "NO-RUNTIME-HOTPATH-BLIND-ALTER-TABLE-003",
                    Severity::High,
                    format!("{fn_name} must pre-check PRAGMA table_info / table_has_columns before ALTER TABLE ADD COLUMN"),
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
            if fn_body.contains("tx.execute(\"ALTER TABLE")
                || fn_body.contains("tx\n                    .execute(\"ALTER TABLE")
            {
                findings.push(make_finding(
                    "NO-RUNTIME-HOTPATH-BLIND-ALTER-TABLE-003",
                    Severity::High,
                    format!("{fn_name} must not execute ALTER TABLE DDL inside an active write transaction"),
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
            let takes_bare_conn = fn_body.contains("conn: &libsql::Connection")
                || fn_body.contains("conn: &Connection");
            let has_global_static = fn_body.contains("static ")
                && (fn_body.contains("OnceLock") || fn_body.contains("AtomicBool"));
            if takes_bare_conn
                && has_global_static
                && (fn_body.contains("CREATE TABLE") || fn_body.contains("ALTER TABLE"))
            {
                findings.push(make_finding(
                    "NO-RUNTIME-HOTPATH-BLIND-ALTER-TABLE-003",
                    Severity::Critical,
                    format!("{fn_name} takes &Connection and must NOT cache schema readiness in a process-global static"),
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
}

fn check_agents_sablier_watermarks_r108(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "heal_twenty_crm_cell") {
        if fn_body.contains("verify_twenty_content_schema")
            && !fn_body.contains("twenty:schema_layout_6h")
        {
            findings.push(make_finding(
                "AGENT-SABLIER-WATERMARK-AND-ZERO-CO-QUIET-001",
                Severity::High,
                "heal_twenty_crm_cell must check twenty:schema_layout_6h cooldown before waking Sablier CRM pods",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in
        extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "run_entity_activity_sweep_for")
    {
        if fn_body.contains("reconcile_agent_dashboards") && !fn_body.contains("twenty:dashboards_")
        {
            findings.push(make_finding(
                "AGENT-SABLIER-WATERMARK-AND-ZERO-CO-QUIET-001",
                Severity::High,
                "run_entity_activity_sweep_for must gate dashboard snapshots & reconcile_agent_dashboards behind twenty:dashboards_* watermarks",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(
        prod,
        None,
        "fetch_and_audit_crm_duplicates_with_store",
    ) {
        if fn_body.contains("twenty:companies")
            && fn_body.contains("if recs.is_empty()")
            && !fn_body.contains("has_completed_index_pass")
        {
            findings.push(make_finding(
                "AGENT-SABLIER-WATERMARK-AND-ZERO-CO-QUIET-001",
                Severity::High,
                "fetch_and_audit_crm_duplicates_with_store must gate HTTP fallback on !has_completed_index_pass instead of recs.is_empty() so 0-company entities keep Sablier CRM asleep",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}
