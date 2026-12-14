use super::{
    extract_all_rust_fn_spans_with_1hop_helpers, iter_rust_fn_spans, make_finding, RoundScanCtx,
};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round109_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
    {
        return;
    }

    if ctx.norm == "Cargo.lock" || ctx.norm.ends_with("/Cargo.lock") {
        check_lockfile_min_serde_json_r109(ctx, findings);
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if !ctx.pallets.contains(&PalletKind::FreshCredit)
        && (ctx.pallets.contains(&PalletKind::Agents)
            || ctx.pallets.contains(&PalletKind::SovereignSrv)
            || ctx.pallets.contains(&PalletKind::Core))
    {
        check_sqlite_unguarded_alter_all_pallets_r109(ctx, prod, findings);
    }

    if ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core) {
        check_agent_crm_recovery_and_cleanup_r109(ctx, prod, findings);
        check_agent_imap_rfc3501_r109(ctx, prod, findings);
    }
}

fn check_lockfile_min_serde_json_r109(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    for blk in ctx.raw.split("[[package]]").skip(1) {
        if !blk.contains("name = \"serde_json\"") {
            continue;
        }
        for line in blk.lines() {
            let t = line.trim();
            if let Some(rest) = t.strip_prefix("version = \"") {
                if let Some(ver) = rest.strip_suffix('"') {
                    let mut parts = ver.split('.');
                    if let (Some(maj), Some(min), Some(pat)) = (
                        parts.next().and_then(|s| s.parse::<u32>().ok()),
                        parts.next().and_then(|s| s.parse::<u32>().ok()),
                        parts.next().and_then(|s| s.parse::<u32>().ok()),
                    ) {
                        if (maj, min, pat) < (1, 0, 157) {
                            findings.push(make_finding(
                                "CARGO-LOCK-MIN-SAFE-SERDE-AND-SBOM-SIBLING-BIJECTION-001",
                                Severity::High,
                                format!("Cargo.lock pins vulnerable serde_json {ver} (< 1.0.157; RUSTSEC-2026-0649/0650)"),
                                ctx.file.to_path_buf(),
                                1,
                            ));
                            return;
                        }
                    }
                }
            }
        }
    }
}

fn check_sqlite_unguarded_alter_all_pallets_r109(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let is_test_rs = ctx.norm.ends_with("_tests.rs")
        || ctx.norm.ends_with("/tests.rs")
        || ctx.norm.contains("/tests/");
    if is_test_rs
        || ctx.norm.contains("migrations/")
        || ctx.norm.contains("db-migrations/")
        || ctx.norm.contains("gcs_vault")
        || ctx.norm.contains("sql_validator")
        || ctx.norm.contains("schema_manager")
        || ctx.norm.contains("crates/fl/store/")
    {
        return;
    }

    if super::clean_separation_r108::has_per_stmt_nonconst_add_column(prod) {
        findings.push(make_finding(
            "SQLITE-NO-UNGUARDED-ALTER-TABLE-ALL-PALLETS-001",
            Severity::High,
            "SQLite forbids non-constant DEFAULT (...) expressions in ALTER TABLE ADD COLUMN",
            ctx.file.to_path_buf(),
            1,
        ));
        return;
    }

    if !(prod.contains("ALTER TABLE ") || prod.contains("CREATE TABLE ")) {
        return;
    }

    for (fn_name, raw_span) in iter_rust_fn_spans(prod) {
        let relevant = raw_span.contains("ALTER TABLE")
            || raw_span.contains("CREATE TABLE")
            || raw_span.contains("conn:");
        if !relevant {
            continue;
        }
        for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, fn_name) {
            let low = fn_body.to_ascii_lowercase();
            let has_guard = low.contains("pragma_table_info")
                || low.contains("pragma table_info")
                || low.contains("pragma_table_xinfo")
                || low.contains("pragma table_xinfo")
                || fn_body.contains("table_has_columns")
                || fn_body.contains("column_exists")
                || fn_body.contains("ensure_sqlite_column")
                || fn_body.contains("ensure_table");
            let executes_sql = fn_body.contains(".execute(") || fn_body.contains("sqlite_exec(");
            if executes_sql
                && fn_body.contains("ALTER TABLE ")
                && fn_body.contains("ADD COLUMN")
                && !has_guard
            {
                findings.push(make_finding(
                    "SQLITE-NO-UNGUARDED-ALTER-TABLE-ALL-PALLETS-001",
                    Severity::High,
                    format!("{fn_name} must pre-check PRAGMA table_info/table_xinfo before ALTER TABLE ADD COLUMN"),
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
            if fn_body.contains("tx.execute(\"ALTER TABLE") {
                findings.push(make_finding(
                    "SQLITE-NO-UNGUARDED-ALTER-TABLE-ALL-PALLETS-001",
                    Severity::High,
                    format!(
                        "{fn_name} must not execute ALTER TABLE inside an active write transaction"
                    ),
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
            let takes_bare_conn = fn_body.contains("conn: &libsql::Connection")
                || fn_body.contains("conn: &Connection")
                || fn_body.contains("conn: &rusqlite::Connection");
            let has_global_static = fn_body.contains("static ")
                && (fn_body.contains("OnceLock") || fn_body.contains("AtomicBool"));
            if takes_bare_conn
                && has_global_static
                && (fn_body.contains("CREATE TABLE") || fn_body.contains("ALTER TABLE"))
            {
                findings.push(make_finding(
                    "SQLITE-NO-UNGUARDED-ALTER-TABLE-ALL-PALLETS-001",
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

fn check_agent_crm_recovery_and_cleanup_r109(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for fn_body in
        extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "reconcile_crm_self_cleanup")
    {
        if fn_body.contains("cleanup_crm_tasks_and_reports_with_cap")
            && !fn_body.contains("list_active_crm_record_ids")
        {
            findings.push(make_finding(
                "AGENT-CRM-PATCH-STALE-ID-AND-LINKED-CLEANUP-001",
                Severity::Critical,
                "reconcile_crm_self_cleanup must protect active crm_activity_links record IDs via list_active_crm_record_ids before task cleanup",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in
        extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "flush_staged_crm_activities")
    {
        if fn_body.contains("is_patch") && fn_body.contains("404") && !fn_body.contains("400") {
            findings.push(make_finding(
                "AGENT-CRM-PATCH-STALE-ID-AND-LINKED-CLEANUP-001",
                Severity::High,
                "flush_staged_crm_activities must recover from both HTTP 404/410 and HTTP 400 not-found PATCH responses via clear_crm_activity_record_id",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "stage_crm_activity") {
        if fn_body.contains("crm_activity_links") && !fn_body.contains("SYNC_FAILED") {
            findings.push(make_finding(
                "AGENT-CRM-PATCH-STALE-ID-AND-LINKED-CLEANUP-001",
                Severity::High,
                "stage_crm_activity must revive SYNC_FAILED rows after bounded backoff",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_agent_imap_rfc3501_r109(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    for fn_body in
        extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "is_unthreaded_fake_reply_to_role")
    {
        if !fn_body.contains("is_generic_role_inbox") {
            findings.push(make_finding(
                "AGENT-IMAP-RFC3501-ANSWERED-UNDELETED-AND-ROLE-SCOPE-001",
                Severity::High,
                "is_unthreaded_fake_reply_to_role must scope to is_generic_role_inbox so replied_contacts filtering is never dead-code bypassed",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in
        extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "examine_and_peek_folder")
    {
        if fn_body.contains("UID SEARCH SINCE") && !fn_body.contains("UID SEARCH UNDELETED SINCE") {
            findings.push(make_finding(
                "AGENT-IMAP-RFC3501-ANSWERED-UNDELETED-AND-ROLE-SCOPE-001",
                Severity::High,
                "examine_and_peek_folder must issue UID SEARCH UNDELETED SINCE to exclude \\Deleted messages",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in
        extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "classify_entity_mailboxes")
    {
        if fn_body.contains("replied_ids")
            && (!fn_body.contains("msg.answered") || !fn_body.contains("msg.deleted"))
        {
            findings.push(make_finding(
                "AGENT-IMAP-RFC3501-ANSWERED-UNDELETED-AND-ROLE-SCOPE-001",
                Severity::High,
                "classify_entity_mailboxes must honor RFC 3501 \\Answered and \\Deleted flags",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}
