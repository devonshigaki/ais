use super::{
    extract_all_rust_fn_spans, extract_all_rust_fn_spans_with_1hop_helpers, make_finding,
    RoundScanCtx,
};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_srv_w43_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
        || ctx.norm.contains("node_modules/")
        || ctx.norm.contains("/target/")
    {
        return;
    }

    if (ctx.pallets.contains(&PalletKind::SovereignSrv)
        || ctx.pallets.contains(&PalletKind::Core)
        || ctx.pallets.contains(&PalletKind::FreshCredit))
        && ctx.raw.contains("/v1/namespaces/")
    {
        check_sqld_admin_valid_get_routes_w43(ctx, findings);
    }

    if !ctx.pallets.contains(&PalletKind::SovereignSrv) {
        return;
    }

    if ctx.norm.ends_with("03-databases.yaml")
        || ctx.norm.contains("relocated/w43/03-databases.yaml")
    {
        check_redis_no_dual_rdb_aof_w43(ctx, findings);
        return;
    }

    if ctx.norm.ends_with("workloads.toml") || ctx.norm.contains("relocated/w43/workloads.toml") {
        check_workloads_toml_scheduler_unfence_w43(ctx, findings);
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    let is_srv_crates = ctx.norm.contains("crates/shigaki-srv/src/")
        || ctx.norm.contains("crates/shigaki-gcp-promoter/src/")
        || ctx.norm.contains("relocated/w43/");
    if !is_srv_crates {
        return;
    }

    check_dr_sqld_per_ns_jwt_and_failback_w43(ctx, prod, findings);
    check_hrana_baton_unfence_and_heal_w43(ctx, prod, findings);
    check_documenso_job_maintenance_w43(ctx, prod, findings);
}

fn check_sqld_admin_valid_get_routes_w43(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let haystack = ctx.rust_prod.as_deref().unwrap_or(ctx.raw);
    let lines: Vec<&str> = haystack.lines().collect();
    for (idx, line) in lines.iter().enumerate() {
        if !line.contains("/v1/namespaces/") {
            continue;
        }
        let win_start = idx.saturating_sub(4);
        let win_end = (idx + 12).min(lines.len());
        let window = lines[win_start..win_end].join("\n");
        let is_get = window.contains(".get(")
            || (!window.contains(".post(")
                && !window.contains(".delete(")
                && !window.contains(".patch(")
                && window.contains("fetch(")
                && !window.contains("POST")
                && !window.contains("DELETE"));
        if !is_get {
            continue;
        }
        let has_valid_suffix = line.contains("/config")
            || line.contains("/stats")
            || line.contains("/create")
            || line.contains("/fork")
            || line.contains("/checkpoint")
            || window.contains("/config")
            || window.contains("/stats");
        if !has_valid_suffix {
            findings.push(make_finding(
                "SQLD-ADMIN-API-VALID-ROUTES-NO-BARE-GET-NAMESPACE-001",
                Severity::High,
                "libsql-server admin API rejects bare GET /v1/namespaces/{ns} with 405 Method Not Allowed; use GET /v1/namespaces/{ns}/config or /stats",
                ctx.file.to_path_buf(),
                idx + 1,
            ));
            return;
        }
    }
}

fn check_redis_no_dual_rdb_aof_w43(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    for line in ctx.raw.lines() {
        if line.contains("redis-server")
            && line.contains("--appendonly yes")
            && (!line.contains("--save \"\"") || !line.contains("--auto-aof-rewrite-min-size"))
        {
            findings.push(make_finding(
                "DB-REDIS-NO-DUAL-RDB-AOF-AND-DOCUMENSO-JOB-INDEX-001",
                Severity::High,
                "03-databases.yaml redis-server with --appendonly yes must disable dual RDB snapshots (--save \"\") and set --auto-aof-rewrite-min-size",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}

fn check_workloads_toml_scheduler_unfence_w43(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if let Some(idx) = ctx.raw.find("name = \"freshcredit-scheduler\"") {
        let end = (idx + 120).min(ctx.raw.len());
        let block = &ctx.raw[idx..end];
        let next_blk = block.find("[[fenced_deployment]]").unwrap_or(block.len());
        if !block[..next_blk].contains("restart_on_unfence = true") {
            findings.push(make_finding(
                "SQLD-HRANA-BATON-UNFENCE-AND-SELF-HEAL-001",
                Severity::High,
                "workloads.toml freshcredit-scheduler must set restart_on_unfence = true so Hrana batons rotate after sqld unfence",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }
}
fn check_dr_sqld_per_ns_jwt_and_failback_w43(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if ctx.norm.ends_with("timers/wal_stream.rs")
        || ctx.norm.contains("relocated/w43/wal_stream.rs")
    {
        for span in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "ship_sqlite_stores") {
            if !span.contains("mint_core_sqld_jwt")
                || span.contains("fetch_turso_auth_token_cached")
            {
                findings.push(make_finding(
                    "DR-SQLD-PER-NAMESPACE-JWT-AND-FAILBACK-EXPORT-001",
                    Severity::Critical,
                    "timers/wal_stream.rs::ship_sqlite_stores must mint per-namespace core sqld JWTs via mint_core_sqld_jwt instead of default-scoped fetch_turso_auth_token_cached",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
    if ctx.norm.ends_with("dr/rpo.rs") || ctx.norm.contains("relocated/w43/rpo.rs") {
        for span in extract_all_rust_fn_spans(prod, None, "sync_rpo_sqld") {
            if !span.contains("mint_core_sqld_jwt") || span.contains("fetch_turso_auth_token") {
                findings.push(make_finding(
                    "DR-SQLD-PER-NAMESPACE-JWT-AND-FAILBACK-EXPORT-001",
                    Severity::Critical,
                    "dr/rpo.rs::sync_rpo_sqld must mint per-namespace core sqld JWTs via mint_core_sqld_jwt instead of default-scoped fetch_turso_auth_token",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
    if ctx.norm.ends_with("dr/helpers.rs") || ctx.norm.contains("relocated/w43/helpers.rs") {
        for span in extract_all_rust_fn_spans(prod, None, "backup_sqlite_stores") {
            if !span.contains("mint_core_sqld_jwt") || span.contains("fetch_turso_auth_token") {
                findings.push(make_finding(
                    "DR-SQLD-PER-NAMESPACE-JWT-AND-FAILBACK-EXPORT-001",
                    Severity::Critical,
                    "dr/helpers.rs::backup_sqlite_stores must mint per-namespace core sqld JWTs via mint_core_sqld_jwt instead of default-scoped fetch_turso_auth_token",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
    if ctx.norm.ends_with("shigaki-gcp-promoter/src/gcp.rs")
        || ctx.norm.contains("relocated/w43/gcp_export.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "export_standby_sqlite") {
            if !span.contains("\"namespace_exports\":") || !span.contains("\"namespaces\"") {
                findings.push(make_finding(
                    "DR-SQLD-PER-NAMESPACE-JWT-AND-FAILBACK-EXPORT-001",
                    Severity::Critical,
                    "gcp.rs::export_standby_sqlite must export all promoted namespaces into namespace_exports (not default.localhost alone)",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
}
fn check_hrana_baton_unfence_and_heal_w43(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if ctx.norm.ends_with("workloads_cfg.rs") || ctx.norm.contains("relocated/w43/workloads_cfg.rs")
    {
        for line in prod.lines() {
            if line.contains("\"freshcredit-scheduler\"") && line.contains("false)") {
                findings.push(make_finding(
                    "SQLD-HRANA-BATON-UNFENCE-AND-SELF-HEAL-001",
                    Severity::High,
                    "workloads_cfg.rs freshcredit-scheduler must set restart_on_unfence=true so Hrana batons rotate after sqld unfence",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
    if ctx.norm.ends_with("timers/vault_unseal.rs")
        || ctx.norm.contains("relocated/w43/vault_unseal.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "run_vault_unseal") {
            if !span.contains("heal_stale_hrana_baton_clients") {
                findings.push(make_finding(
                    "SQLD-HRANA-BATON-UNFENCE-AND-SELF-HEAL-001",
                    Severity::High,
                    "timers/vault_unseal.rs::run_vault_unseal must invoke heal_stale_hrana_baton_clients to auto-roll stale Hrana clients after sqld restarts",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
    if ctx.norm.ends_with("verify/telemetry.rs")
        || ctx.norm.contains("relocated/w43/verify_telemetry.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "check_baton_and_node_exporter") {
            if !span.contains("Invalid MAC on baton")
                || !span.contains("freshcredit-libsql")
                || !span.contains("zaplit-libsql")
            {
                findings.push(make_finding(
                    "SQLD-HRANA-BATON-UNFENCE-AND-SELF-HEAL-001",
                    Severity::High,
                    "verify/telemetry.rs::check_baton_and_node_exporter must check freshcredit-libsql and zaplit-libsql logs for Invalid MAC on baton",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
}

fn check_documenso_job_maintenance_w43(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if ctx.norm.ends_with("ops/pg_integrity.rs")
        || ctx.norm.contains("relocated/w43/pg_integrity.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "run_pg_integrity_check") {
            if !span.contains("maintain_documenso_background_jobs") {
                findings.push(make_finding(
                    "DB-REDIS-NO-DUAL-RDB-AOF-AND-DOCUMENSO-JOB-INDEX-001",
                    Severity::High,
                    "ops/pg_integrity.rs::run_pg_integrity_check must invoke maintain_documenso_background_jobs to maintain partial index and 7d COMPLETED pruning",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
}
