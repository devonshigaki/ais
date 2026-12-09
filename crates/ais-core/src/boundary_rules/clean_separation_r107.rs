use super::{extract_all_rust_fn_spans_with_1hop_helpers, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round107_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
    {
        return;
    }

    let is_fc = ctx.pallets.contains(&PalletKind::FreshCredit);
    let is_proto = is_fc || ctx.pallets.contains(&PalletKind::Core);
    let is_srv = ctx.pallets.contains(&PalletKind::SovereignSrv);
    let is_agents =
        ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core);

    if is_fc
        && (ctx.norm == "Cargo.toml"
            || ctx.norm == "workspace-hack/Cargo.toml"
            || ctx.norm.ends_with("/Cargo.toml"))
    {
        check_protocol_v018_floor(ctx, findings);
        return;
    }

    if is_srv && ctx.norm.ends_with("nut-noswap.conf") {
        if !ctx.raw.contains("MemorySwapMax=0") || ctx.raw.contains("MemoryHigh") {
            findings.push(make_finding(
                "SRV-UPS-FD-ATTESTATION-AND-NOSWAP-001",
                Severity::High,
                "nut-noswap.conf must set MemorySwapMax=0 without MemoryHigh (HW-CGROUP-006)",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if is_proto {
        check_fc_hrana_and_alter_r107(ctx, prod, findings);
    }
    if is_srv {
        check_srv_ups_and_gsd_r107(ctx, prod, findings);
    }
    if is_agents {
        check_agents_determinism_and_sablier_r107(ctx, prod, findings);
    }
}

fn check_protocol_v018_floor(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx
        .raw
        .contains("https://github.com/FreshCredit/fresh-protocol")
    {
        return;
    }
    for line in ctx.raw.lines() {
        if !line.contains("https://github.com/FreshCredit/fresh-protocol") {
            continue;
        }
        if let Some((_, after)) = line.split_once("tag = \"") {
            if let Some((tag, _)) = after.split_once('"') {
                if tag == "v0.1.7" {
                    findings.push(make_finding(
                        "CLEAN-SEP-PROTOCOL-LOCK-AND-NO-BARE-BATCH-001",
                        Severity::High,
                        "freshcredit Cargo.toml / workspace-hack must pin fresh-protocol tags >= v0.1.8 (v0.1.7 has StreamError false-positive loop)",
                        ctx.file.to_path_buf(),
                        1,
                    ));
                    return;
                }
            }
        }
    }
}

fn has_single_arg_execute_batch_await(prod: &str) -> bool {
    let mut pos = 0usize;
    while let Some(rel) = prod[pos..].find(".execute_batch(") {
        let start = pos + rel + ".execute_batch(".len();
        let mut depth = 1usize;
        let mut end = None;
        let mut has_top_comma = false;
        let mut in_str = false;
        let mut prev_bs = false;
        for (off, ch) in prod[start..].char_indices() {
            if in_str {
                if ch == '\\' && !prev_bs {
                    prev_bs = true;
                    continue;
                }
                if ch == '"' && !prev_bs {
                    in_str = false;
                }
                prev_bs = false;
                continue;
            }
            match ch {
                '"' => in_str = true,
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(start + off);
                        break;
                    }
                }
                ',' if depth == 1 => has_top_comma = true,
                _ => {}
            }
        }
        if let Some(e) = end {
            let tail = prod[e + 1..].trim_start();
            if !has_top_comma && tail.starts_with(".await") {
                return true;
            }
            pos = e + 1;
        } else {
            break;
        }
    }
    false
}

fn check_fc_hrana_and_alter_r107(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    let is_test_rs = ctx.norm.ends_with("_tests.rs")
        || ctx.norm.ends_with("/tests.rs")
        || ctx.norm.contains("/tests/");
    let is_remote_fc_surface = !is_test_rs
        && !ctx.norm.contains("crates/fl/store/")
        && !ctx.norm.contains("crates/sim-service/")
        && (ctx.norm.contains("adapters/")
            || ctx.norm.contains("mcp/")
            || ctx.norm.contains("api/")
            || ctx.norm.contains("app/")
            || ctx.norm.contains("engine/")
            || ctx.norm.contains("shared-wiring/"));
    if is_remote_fc_surface && has_single_arg_execute_batch_await(prod) {
        findings.push(make_finding(
            "HRANA-NO-EXECUTE-BATCH-AND-TRIGGER-SAFE-DDL-002",
            Severity::Critical,
            "Production libsql/Hrana paths must execute DDL statements individually via conn.execute(...) instead of async 1-arg .execute_batch(",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    let is_runtime_alter_surface = !is_test_rs
        && !ctx.norm.contains("migrations/")
        && !ctx.norm.contains("db-migrations/")
        && !ctx.norm.contains("gcs_vault")
        && !ctx.norm.contains("sql_validator")
        && !ctx.norm.contains("schema_manager")
        && (ctx.norm.contains("adapters/")
            || ctx.norm.contains("engine/")
            || ctx.norm.contains("app/src/services/"));
    if is_runtime_alter_surface {
        for fn_name in [
            "ensure_schema",
            "ensure_user_id_column",
            "ensure_settlement_tables",
            "ensure_score_dp_ledger_schema",
            "ensure_generated_reports_schema",
            "migrate_score_and_status_columns",
            "run_migrations",
            "init",
        ] {
            for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, fn_name) {
                let lower_body = fn_body.to_ascii_lowercase();
                if fn_body.contains("ALTER TABLE ")
                    && fn_body.contains("ADD COLUMN")
                    && !lower_body.contains("pragma_table_info")
                    && !lower_body.contains("pragma table_info")
                {
                    findings.push(make_finding(
                        "NO-RUNTIME-HOTPATH-BLIND-ALTER-TABLE-002",
                        Severity::High,
                        format!("{fn_name} must pre-check pragma_table_info before executing ALTER TABLE ADD COLUMN on runtime paths"),
                        ctx.file.to_path_buf(),
                        1,
                    ));
                    break;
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
                        "NO-RUNTIME-HOTPATH-BLIND-ALTER-TABLE-002",
                        Severity::Critical,
                        format!("{fn_name} takes &Connection (multi-tenant/test isolation) and must NOT cache schema readiness in a process-global static"),
                        ctx.file.to_path_buf(),
                        1,
                    ));
                    break;
                }
            }
        }
    }
}

fn check_srv_ups_and_gsd_r107(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    let has_usb_fd_inspector = prod.contains("/dev/bus/usb/") && prod.contains("(deleted)");
    for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "run_ups_metrics") {
        let wired_fd_check = fn_body.contains("ensure_nut_driver_usb_fd_live")
            || fn_body.contains("inspect_pid_usb_fd_health");
        let inline_fd_check = fn_body.contains("/dev/bus/usb/") && fn_body.contains("(deleted)");
        if fn_body.contains("query_upsd_vars")
            && !inline_fd_check
            && !(has_usb_fd_inspector && wired_fd_check)
        {
            findings.push(make_finding(
                "SRV-UPS-FD-ATTESTATION-AND-NOSWAP-001",
                Severity::Critical,
                "run_ups_metrics must inspect /proc/<pid>/fd for /dev/bus/usb/ (deleted) descriptors and fail closed before trusting upsd cache",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    if prod.contains("\"sovereign-epoch-heartbeat\"") {
        for fn_body in
            extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "check_systemd_daemons")
        {
            if !fn_body.contains("\"nut-driver@apc\"")
                || !fn_body.contains("\"nut-server\"")
                || !fn_body.contains("\"nut-monitor\"")
            {
                findings.push(make_finding(
                    "SRV-UPS-FD-ATTESTATION-AND-NOSWAP-001",
                    Severity::High,
                    "check_systemd_daemons must attest nut-driver@apc, nut-server, and nut-monitor",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if prod.contains("CREATE TABLE IF NOT EXISTS gsd_units")
        && !prod.contains("DELETE FROM gsd_units WHERE id NOT IN")
    {
        findings.push(make_finding(
            "SRV-UPS-FD-ATTESTATION-AND-NOSWAP-001",
            Severity::Medium,
            "ai_gsd init_db must prune retired unit rows via DELETE FROM gsd_units WHERE id NOT IN (...)",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_agents_determinism_and_sablier_r107(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for fn_body in
        extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "find_crm_duplicate_candidates")
    {
        if fn_body.contains("HashMap") && !fn_body.contains(".sort(") {
            findings.push(make_finding(
                "AGENT-DETERMINISTIC-HASH-AND-SABLIER-QUIET-001",
                Severity::High,
                "find_crm_duplicate_candidates must call pairs.sort() so HashMap SipHash order cannot churn report evidence_hash",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(
        prod,
        None,
        "find_exact_domain_duplicate_groups",
    ) {
        if fn_body.contains("GROUP_CONCAT")
            && (!fn_body.contains("ORDER BY reg_domain") || !fn_body.contains(".sort("))
        {
            findings.push(make_finding(
                "AGENT-DETERMINISTIC-HASH-AND-SABLIER-QUIET-001",
                Severity::High,
                "find_exact_domain_duplicate_groups must use ORDER BY reg_domain and ids.sort() for deterministic evidence hashes",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "stage_crm_activity") {
        if fn_body.contains("crm_activity_links") && !fn_body.contains("semantic_crm_payload_hash")
        {
            findings.push(make_finding(
                "AGENT-DETERMINISTIC-HASH-AND-SABLIER-QUIET-001",
                Severity::High,
                "stage_crm_activity must compare semantic_crm_payload_hash (stripping observedAt/dueAt) so unchanged reports do not wake sleeping Sablier pods",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in
        extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "flush_staged_crm_activities")
    {
        if fn_body.contains("mark_crm_activity_synced")
            && !fn_body.contains("semantic_crm_payload_hash")
        {
            findings.push(make_finding(
                "AGENT-DETERMINISTIC-HASH-AND-SABLIER-QUIET-001",
                Severity::High,
                "flush_staged_crm_activities must persist semantic_crm_payload_hash symmetrically with stage_crm_activity",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in
        extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "stage_report_envelope_for_crm")
    {
        if fn_body.contains("\"dueAt\"") && !fn_body.contains("get_crm_activity_link") {
            findings.push(make_finding(
                "AGENT-DETERMINISTIC-HASH-AND-SABLIER-QUIET-001",
                Severity::High,
                "stage_report_envelope_for_crm must preserve existing open task dueAt via get_crm_activity_link instead of sliding SLA deadlines forward",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}
