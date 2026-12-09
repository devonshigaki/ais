use super::{extract_all_rust_fn_spans_with_1hop_helpers, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round105_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
    {
        return;
    }

    if ctx.norm == "Cargo.lock" || ctx.norm.ends_with("/Cargo.lock") {
        if ctx.raw.contains("name = \"serde\"\nversion = \"1.0.229\"")
            || ctx
                .raw
                .contains("name = \"serde_core\"\nversion = \"1.0.229\"")
            || ctx
                .raw
                .contains("name = \"serde_derive\"\nversion = \"1.0.229\"")
        {
            findings.push(make_finding(
                "CARGO-LOCK-NO-YANKED-SERDE-229-001",
                Severity::High,
                "Cargo.lock pins yanked serde_core/serde_derive 1.0.229; update to >= 1.0.230",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        return;
    }

    let is_fc_or_proto =
        ctx.pallets.contains(&PalletKind::FreshCredit) || ctx.pallets.contains(&PalletKind::Core);
    if !is_fc_or_proto {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    for fn_name in ["is_hrana_baton_error_msg", "is_hrana_stream_error"] {
        for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, fn_name) {
            let lower = fn_body.to_ascii_lowercase();
            let matches_hrana_or_stream =
                lower.contains("\"hrana\"") || lower.contains("\"stream\"");
            let excludes_sqlite_stream_err =
                lower.contains("stream error:") && lower.contains("sqlite");
            if matches_hrana_or_stream || !excludes_sqlite_stream_err {
                findings.push(make_finding(
                    "HRANA-ERROR-CLASSIFIER-NO-SQLITE-FALSE-POSITIVE-001",
                    Severity::Critical,
                    format!("{fn_name} must exclude `stream error:` / SQLite errors and never match bare `hrana`/`stream`"),
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    for fn_body in
        extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "handle_if_hrana_baton_error")
    {
        if fn_body.contains("clear_idle(") {
            findings.push(make_finding(
                "HRANA-ERROR-CLASSIFIER-NO-SQLITE-FALSE-POSITIVE-001",
                Severity::Critical,
                "handle_if_hrana_baton_error must only poison the single failed connection and never call pool.clear_idle()",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "reconnect") {
        if fn_body.contains("last_used_ms") && fn_body.contains(".execute_batch(") {
            findings.push(make_finding(
                "HRANA-ERROR-CLASSIFIER-NO-SQLITE-FALSE-POSITIVE-001",
                Severity::High,
                "ReconnectingConnection::reconnect must execute single PRAGMA via .execute(...) instead of .execute_batch(",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    let is_runtime_repo_surface = !ctx.norm.contains("db-migrations")
        && !ctx.norm.contains("migrations/")
        && !ctx.norm.contains("gcs_vault")
        && (ctx.norm.contains("report_repo") || ctx.norm.contains("report_persistence"));
    if is_runtime_repo_surface {
        for fn_name in [
            "run_migrations",
            "ensure_report_columns",
            "migrate_score_and_status_columns",
            "insert_report_row",
        ] {
            for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, fn_name) {
                let has_blind_alter = fn_body.contains("ALTER TABLE ");
                let has_guard = fn_body.contains("pragma_table_info")
                    || fn_body.contains("OnceLock")
                    || fn_body.contains("GENERATED_REPORTS_SCHEMA_READY");
                if has_blind_alter && !has_guard {
                    findings.push(make_finding(
                        "NO-RUNTIME-HOTPATH-BLIND-ALTER-TABLE-001",
                        Severity::High,
                        format!("{fn_name} must pre-check pragma_table_info / once-per-DB schema cache before firing ALTER TABLE DDL on runtime hot paths"),
                        ctx.file.to_path_buf(),
                        1,
                    ));
                    break;
                }
            }
        }
    }
}
