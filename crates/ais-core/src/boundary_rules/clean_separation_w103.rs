use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w103_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    if ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core) {
        check_w103_srv_text(ctx, findings);
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_w103_srv_rust(ctx, prod, findings);
        }
    }
    if ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core) {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_w103_agents_rust(ctx, prod, findings);
        }
    }
}

fn check_w103_srv_text(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("infra/systemd/dr.slice") && !ctx.raw.contains("MemoryMax=") {
        emit_w103(
            ctx,
            findings,
            "DR-VERIFY-SINGLE-CLUSTER-SHM-AND-ORPHAN-GC-001",
            Severity::Critical,
            "infra/systemd/dr.slice must bound MemoryMax (without swapless MemoryHigh livelock) to prevent /dev/shm exhaustion",
        );
    }
    if (ctx.norm.ends_with("infra/systemd/unified-dr.timer")
        || ctx.norm.ends_with("infra/systemd/rpo-hourly-db.timer"))
        && ctx.raw.contains("OnCalendar=")
        && !ctx.raw.contains("UTC")
    {
        emit_w103(
            ctx,
            findings,
            "SYSTEMD-TIMER-EXPLICIT-UTC-001",
            Severity::High,
            "DR systemd timers must specify explicit UTC in OnCalendar= to prevent PST/UTC overlap collisions",
        );
    }
    if ctx
        .norm
        .ends_with("infra/host-configs/99-shigaki-sovereign.conf")
        && !ctx.raw.contains("kernel.softlockup_panic = 1")
    {
        emit_w103(
            ctx,
            findings,
            "SRV-HARDWARE-WATCHDOG-AND-SOFTLOCKUP-PANIC-001",
            Severity::Critical,
            "99-shigaki-sovereign.conf must set kernel.softlockup_panic = 1 so unattended memory-reclaim lockups reboot automatically",
        );
    }
}

fn check_w103_srv_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("crates/shigaki-srv/src/dr/verify.rs")
        && prod.contains("fn verify_logical_cluster_restore")
        && (!prod.contains("ScopedTempDirGuard")
            || !prod.contains("sweep_stale_shm_and_tmp_snapshots_in"))
    {
        emit_w103(
            ctx,
            findings,
            "DR-VERIFY-SINGLE-CLUSTER-SHM-AND-ORPHAN-GC-001",
            Severity::Critical,
            "dr/verify.rs must clean pgdata_* via RAII ScopedTempDirGuard per cluster and sweep orphaned /dev/shm DR dirs",
        );
    }
    if ctx.norm.ends_with("crates/shigaki-gcp-promoter/src/gcp.rs")
        && prod.contains("fn route_pg_dump_line")
    {
        let missing_portable = !prod.contains("parse_pg_connect_db")
            || !prod.contains("should_strip_pg_portable_line")
            || !prod.contains("\"importUser\": \"cal\"");
        let leaks_raw_cluster =
            extract_all_rust_fn_spans(prod, None, "hydrate_latest_postgres_snapshot")
                .iter()
                .any(|s| s.contains("promoted/latest_postgres_cluster.sql.gz"));
        if missing_portable || leaks_raw_cluster {
            emit_w103(
                ctx,
                findings,
                "PROMOTER-PG-SLICE-QUOTE-STRIP-AND-NO-RAW-CLUSTER-001",
                Severity::Critical,
                "promoter gcp.rs must parse quoted \\connect \"default\", strip role/owner/ACL DDL, pass importUser=cal, and never upload raw cluster-wide SCRAM hashes to promoted/",
            );
        }
    }
    if ctx.norm.ends_with("crates/shigaki-gcp-promoter/src/gcp.rs")
        && prod.contains("fn decrypt_and_publish_prefixed_sqld_key_blob")
        && !prod.contains("empty_uninitialized_tenant_db")
    {
        emit_w103(
            ctx,
            findings,
            "PROMOTER-EMPTY-TENANT-SQLD-ISOLATION-001",
            Severity::Critical,
            "promoter gcp.rs must skip uninitialized <100B non-default tenant sqld blobs instead of aborting global /promote",
        );
    }
    if ctx.norm.ends_with("crates/shigaki-srv/src/psi.rs")
        && prod.contains("fn epoch_heartbeat_tick")
    {
        for span in extract_all_rust_fn_spans(prod, None, "epoch_heartbeat_tick") {
            if !span.contains("is_coordinator_degraded_response") {
                emit_w103(
                    ctx,
                    findings,
                    "SRV-HEARTBEAT-DEGRADED-NO-SPURIOUS-FENCE-001",
                    Severity::High,
                    "psi.rs::epoch_heartbeat_tick must not spuriously self-fence bareMetal on COORDINATOR_DEGRADED alone",
                );
                break;
            }
        }
    }
    if ctx
        .norm
        .ends_with("crates/shigaki-srv/src/timers/wal_stream.rs")
        && prod.contains("fn dump_sqld_namespace")
        && !prod.contains("is_valid_sqlite_file_len_and_magic")
    {
        emit_w103(
            ctx,
            findings,
            "PROMOTER-EMPTY-TENANT-SQLD-ISOLATION-001",
            Severity::High,
            "wal_stream.rs::dump_sqld_namespace must verify >=100B SQLite magic before shipping .enc blobs",
        );
    }
}

fn check_w103_agents_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("crates/agent-core/src/cell_store.rs")
        && prod.contains("CREATE TABLE IF NOT EXISTS crm_entity_index")
        && !prod.contains("idx_crm_idx_email")
    {
        emit_w103(
            ctx,
            findings,
            "AGENT-SQLITE-RETENTION-AND-EMAIL-INDEX-001",
            Severity::High,
            "cell_store.rs must index crm_entity_index(object_type, email_norm) to prevent O(N^2) scans during bulk lead ingest",
        );
    }
    if ctx.norm.ends_with("crates/agent-harness/src/lib.rs")
        && prod.contains("CREATE TABLE IF NOT EXISTS step_journal")
        && !prod.contains("idx_step_journal_committed_at")
    {
        emit_w103(
            ctx,
            findings,
            "AGENT-SQLITE-RETENTION-AND-EMAIL-INDEX-001",
            Severity::High,
            "agent-harness step_journal must index committed_at so periodic retention pruning never scans output_json blobs",
        );
    }
}

fn emit_w103(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
    rule: &str,
    sev: Severity,
    msg: &str,
) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}
