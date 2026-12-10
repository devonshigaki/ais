use super::{extract_all_rust_fn_spans, iter_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_srv_w27_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::SovereignSrv) {
        return;
    }
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
    {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    check_alert_bridge_and_steward_w27(ctx, prod, findings);
    check_sqlite_cli_isolation_w27(ctx, prod, findings);
    check_hw_reliability_smart_w27(ctx, prod, findings);
    check_dr_worm_integrity_w27(ctx, prod, findings);
    check_verify_fail_closed_w27(ctx, prod, findings);
}

fn check_alert_bridge_and_steward_w27(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for span in extract_all_rust_fn_spans(prod, None, "should_log_alert_payload") {
        let compact: String = span.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.contains("if!critical.is_empty(){returntrue;}") {
            findings.push(make_finding(
                "ALERT-BRIDGE-CRIT-DEDUP-0600-AND-BOUNDED-STEWARD-001",
                Severity::High,
                "should_log_alert_payload must deduplicate repeated critical payloads with a bounded TTL instead of returning true unconditionally",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for span in extract_all_rust_fn_spans(prod, None, "handle_alert_conn") {
        let compact: String = span.chars().filter(|c| !c.is_whitespace()).collect();
        if (compact.contains("OpenOptions::new().create(true).append(true)")
            && !compact.contains(".mode(0o600)"))
            || (span.contains("ai-steward")
                && (span.contains("Command::new(\"journalctl\")")
                    || span.contains("Command::new(\"systemctl\")")
                    || span.contains("Command::new(\"/usr/local/bin/shigaki-srv\")")))
        {
            findings.push(make_finding(
                "ALERT-BRIDGE-CRIT-DEDUP-0600-AND-BOUNDED-STEWARD-001",
                Severity::High,
                "handle_alert_conn must open sovereign_alerts.jsonl with 0600 at open(2) and bound journalctl/systemctl/ai-steward via run_cmd_bounded",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    if (ctx.norm.ends_with("ops/steward.rs") || ctx.norm.contains("relocated/w27/"))
        && prod.contains("EVENTS_JSONL")
    {
        let compact: String = prod.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.contains("OpenOptions::new().create(true).append(true)")
            && !compact.contains(".mode(0o600)")
        {
            findings.push(make_finding(
                "ALERT-BRIDGE-CRIT-DEDUP-0600-AND-BOUNDED-STEWARD-001",
                Severity::High,
                "steward.rs must create EVENTS_JSONL / LIVE_EVENTS_MD via open_append_0600_nofollow (0600 at open(2))",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }

    for (fn_name, body) in iter_rust_fn_spans(prod) {
        if body.contains("\"ai-steward\"")
            && body.contains("child.wait().await")
            && !body.contains("timeout(")
        {
            findings.push(make_finding(
                "ALERT-BRIDGE-CRIT-DEDUP-0600-AND-BOUNDED-STEWARD-001",
                Severity::High,
                format!("{fn_name} must wrap spawned ai-steward child.wait().await in tokio::time::timeout"),
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_sqlite_cli_isolation_w27(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    let is_srv_runtime = ctx.norm.contains("crates/shigaki-srv/src/")
        || ctx.norm.contains("crates/shigaki-gcp-promoter/src/")
        || ctx.norm.contains("relocated/w27/")
        || ctx.norm.contains("relocated/w28/");
    if !is_srv_runtime {
        return;
    }

    for (fn_name, body) in iter_rust_fn_spans(prod) {
        let compact_body: String = body.chars().filter(|c| !c.is_whitespace()).collect();
        let raw_sqlite_bad = body
            .split("Command::new(\"sqlite3\")")
            .skip(1)
            .any(|chain| {
                let end = chain
                    .find(".spawn(")
                    .or_else(|| chain.find(".output("))
                    .or_else(|| chain.find(".status("))
                    .unwrap_or(chain.len());
                let stmt = &chain[..end];
                let has_rust_deadline = body.contains("try_wait()") && body.contains("kill()");
                !stmt.contains("\"-batch\"")
                    || !stmt.contains("\"HOME\"")
                    || (!stmt.contains("timeout") && !has_rust_deadline)
            });
        let timeout_sqlite_bad = body
            .split("\"sqlite3\"")
            .skip(1)
            .any(|_| !body.contains("-batch") || !body.contains("HOME"));
        let wrapper_sqlite_bad = compact_body.contains("run_cmd_checked(\"sqlite3\",")
            || compact_body.contains("run_cmd_checked_bounded(\"sqlite3\",")
            || compact_body.contains("run_cmd_bounded(\"sqlite3\",")
            || compact_body.contains("stream_cmd_to_gzip(\"sqlite3\",");
        let has_setpriv_sqlite = body.contains("setpriv") && body.contains("sqlite3");
        let setpriv_bad = has_setpriv_sqlite
            && (!body.contains("sqlite3 -batch")
                || !body.contains("HOME=")
                || !body.contains("timeout"));
        if raw_sqlite_bad || timeout_sqlite_bad || wrapper_sqlite_bad || setpriv_bad {
            findings.push(make_finding(
                "SQLITE-CLI-ISOLATED-HOME-AND-BATCH-001",
                Severity::High,
                format!("{fn_name} invokes sqlite3 CLI without both -batch and isolated HOME (causes ~/.sqliterc journal spam & rc-injection risk)"),
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_hw_reliability_smart_w27(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    let has_compute = !extract_all_rust_fn_spans(prod, None, "compute_component_risk").is_empty();
    let has_live = !extract_all_rust_fn_spans(prod, None, "query_live_smart_inputs").is_empty();
    if !has_compute && !has_live {
        return;
    }

    let missing_compute = extract_all_rust_fn_spans(prod, None, "compute_component_risk")
        .into_iter()
        .any(|s| !s.contains("reallocated_sectors") || !s.contains("reported_uncorrect"));
    let missing_standby = extract_all_rust_fn_spans(prod, None, "apply_standby_fallback")
        .into_iter()
        .any(|s| !s.contains("reallocated_sectors") || !s.contains("reported_uncorrect"));
    let missing_smart_ids = extract_all_rust_fn_spans(prod, None, "query_live_smart_inputs")
        .into_iter()
        .any(|s| {
            (s.contains("ata_smart_attributes") || s.contains("smartctl"))
                && (!s.contains("reallocated_sectors") || !s.contains("reported_uncorrect"))
        });

    if missing_compute || missing_standby || missing_smart_ids {
        findings.push(make_finding(
            "HW-RELIABILITY-SMART-REALLOC-AND-UNCORRECT-001",
            Severity::High,
            "hw_reliability.rs must parse SMART ID 5 (reallocated_sectors) and ID 187 (reported_uncorrect), persist through standby cache, and weight hazard",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_dr_worm_integrity_w27(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    for span in extract_all_rust_fn_spans(prod, None, "gcs_upload_append_only") {
        if !span.contains("verify_gcs_insert_response_size") {
            findings.push(make_finding(
                "DR-CLOUD-WORM-RESPONSE-INTEGRITY-001",
                Severity::High,
                "gcs_upload_append_only must verify GCS Object JSON response size & generation via verify_gcs_insert_response_size",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for span in extract_all_rust_fn_spans(prod, None, "upload_bytes_to_url") {
        if span.contains("use_gcs_auth") && !span.contains("verify_gcs_insert_response_size") {
            findings.push(make_finding(
                "DR-CLOUD-WORM-RESPONSE-INTEGRITY-001",
                Severity::High,
                "wal_stream::upload_bytes_to_url must verify GCS Object JSON response size when use_gcs_auth is true",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for span in extract_all_rust_fn_spans(prod, None, "azure_upload_worm") {
        if !span.contains("verify_azure_put_blob_headers") {
            findings.push(make_finding(
                "DR-CLOUD-WORM-RESPONSE-INTEGRITY-001",
                Severity::High,
                "azure_upload_worm must verify Azure Put Blob ETag, integrity digest & server-encrypted headers via verify_azure_put_blob_headers",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_verify_fail_closed_w27(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    let is_verify_target = ctx.norm.contains("crates/shigaki-srv/src/verify/")
        || ctx.norm.contains("relocated/w27/verify_")
        || ctx.norm.contains("relocated/w28/verify_")
        || ctx.norm.contains("relocated/w31/verify_");
    if !is_verify_target {
        return;
    }

    for (fn_name, body) in iter_rust_fn_spans(prod) {
        let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect();
        let has_raw_non_timeout_cmd = compact
            .split("Command::new(")
            .skip(1)
            .any(|arg| !arg.starts_with("\"timeout\""));
        let fail_open_ok = compact.contains("ifletOk(") && body.contains("Command::new(");
        if (body.contains("errs") && fail_open_ok) || has_raw_non_timeout_cmd {
            findings.push(make_finding(
                "VERIFY-NO-FAIL-OPEN-RAW-COMMAND-001",
                Severity::High,
                format!("{fn_name} uses untimed/fail-open raw Command::new(...) instead of run_verify_cmd / run_verify_cmd_checked / run_cmd_bounded"),
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn w27_rules_detect_const_secret_alerts_sqlite_smart_worm_and_verify() {
        let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        let bad_alerts = crate::boundary_rules::scan_file_boundaries(
            Path::new("."),
            Path::new("relocated/w27/alerts.rs"),
            "fn should_log_alert_payload(critical: &[String]) -> bool { if !critical.is_empty() { return true; } false }\n",
            &srv_pallets,
        );
        assert!(bad_alerts
            .iter()
            .any(|f| f.rule_code == "ALERT-BRIDGE-CRIT-DEDUP-0600-AND-BOUNDED-STEWARD-001"));

        let bad_sqlite = crate::boundary_rules::scan_file_boundaries(
            Path::new("."),
            Path::new("relocated/w27/wal_stream.rs"),
            "fn snap() { let _ = Command::new(\"sqlite3\").arg(\"x.db\").output(); }\n",
            &srv_pallets,
        );
        assert!(bad_sqlite
            .iter()
            .any(|f| f.rule_code == "SQLITE-CLI-ISOLATED-HOME-AND-BATCH-001"));

        if let Some(ctx) = RoundScanCtx::new(
            Path::new("relocated/w27/wal_stream.rs"),
            "relocated/w27/wal_stream.rs",
            "fn snap() { let _ = Command::new(\"sqlite3\").arg(\"x.db\").output(); }\n",
            &srv_pallets,
        ) {
            let mut f = Vec::new();
            check_srv_w27_rules(&ctx, &mut f);
            assert!(f
                .iter()
                .any(|h| h.rule_code == "SQLITE-CLI-ISOLATED-HOME-AND-BATCH-001"));
        }
    }
}
