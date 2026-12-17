use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w56_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if ctx.pallets.contains(&PalletKind::SovereignSrv) {
        check_w56_srv_ops(ctx, prod, findings);
        check_w56_srv_storage_and_hydration(ctx, prod, findings);
    }
    if ctx.pallets.contains(&PalletKind::Agents)
        && (ctx.norm.ends_with("crates/agent-core/src/inference.rs")
            || ctx.norm.ends_with("/w56/inference.rs"))
    {
        for s in extract_all_rust_fn_spans(prod, None, "evaluate_systemone_triage") {
            let short_timeout =
                s.contains("Duration::from_secs(30)") || s.contains("Duration::from_secs(12)");
            let unbounded_state = s.contains("\"state\": state,") && !s.contains("1200");
            if short_timeout || unbounded_state {
                emit_w56(
                    ctx,
                    findings,
                    "AGT-SYSTEMONE-CPU-BOUNDED-DEADLINE-001",
                    Severity::High,
                    "evaluate_systemone_triage must bound state payload <=1200 chars and allow >=45s CPU timeout",
                );
                break;
            }
        }
    }
}

fn emit_w56(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
    rule: &str,
    sev: Severity,
    msg: &str,
) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_w56_srv_ops(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("crates/shigaki-srv/src/daemon.rs")
        || ctx.norm.ends_with("/w56/daemon.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "check_and_recycle_idle_llama") {
            if s.contains("memory.current") && !s.contains("read_cgroup_anon_bytes") {
                emit_w56(
                    ctx,
                    findings,
                    "SRV-CGROUP-ANON-RSS-RECLAIM-001",
                    Severity::High,
                    "check_and_recycle_idle_llama must measure cgroup memory.stat anon RSS rather than reclaimable mmap memory.current",
                );
                break;
            }
        }
        return;
    }

    if ctx.norm.ends_with("crates/shigaki-srv/src/ops/steward.rs")
        || ctx.norm.ends_with("/w56/steward.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "run_whisper_launch") {
            if s.contains("\"-t\", \"4\"") {
                emit_w56(
                    ctx,
                    findings,
                    "SRV-WHISPER-CPUSET-THREADS-AND-580-HOLD-001",
                    Severity::High,
                    "run_whisper_launch must cap Whisper CPU threads to aiops.slice AllowedCPUs (-t 2, never -t 4)",
                );
                break;
            }
        }
        return;
    }

    if ctx.norm.ends_with("crates/shigaki-srv/src/ops/host_ops.rs")
        || ctx.norm.ends_with("/w56/host_ops.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "run_system_update") {
            if s.contains("nvidia-driver-470") || !s.contains("nvidia-driver-580-server") {
                emit_w56(
                    ctx,
                    findings,
                    "SRV-WHISPER-CPUSET-THREADS-AND-580-HOLD-001",
                    Severity::High,
                    "run_system_update must hold nvidia-driver-580-server instead of retired nvidia-driver-470",
                );
                break;
            }
        }
    }
}

fn check_w56_srv_storage_and_hydration(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if ctx
        .norm
        .ends_with("crates/shigaki-srv/src/chassis_vault.rs")
        || ctx.norm.ends_with("/w56/chassis_vault.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "unlock_and_mount_pro_ssd_if_present") {
            if !s.contains("0o755") || !s.contains("cargo_target") {
                emit_w56(
                    ctx,
                    findings,
                    "SRV-PRO-SSD-BIND-AND-TRI-RPO-001",
                    Severity::High,
                    "unlock_and_mount_pro_ssd_if_present must set 0o755 on /mnt/pro_ssd (0o700 personal_vault) and bind-mount cargo_target",
                );
                break;
            }
        }
        return;
    }

    if ctx.norm.ends_with("crates/shigaki-srv/src/dr/rpo.rs") || ctx.norm.ends_with("/w56/rpo.rs") {
        for s in extract_all_rust_fn_spans(prod, None, "run_rpo_sync") {
            if !s.contains("sync_pro_ssd_hourly_rpo") {
                emit_w56(
                    ctx,
                    findings,
                    "SRV-PRO-SSD-BIND-AND-TRI-RPO-001",
                    Severity::High,
                    "dr/rpo.rs::run_rpo_sync must replicate hourly RPO onto /mnt/pro_ssd via sync_pro_ssd_hourly_rpo",
                );
                break;
            }
        }
        return;
    }

    if ctx
        .norm
        .ends_with("crates/shigaki-gcp-promoter/src/bin/hydrate_sqld.rs")
        || ctx.norm.ends_with("/w56/hydrate_sqld.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "hydrate_all_namespaces") {
            if s.contains("for (ns, sha) in namespaces")
                && s.contains("hydrate_single_namespace")
                && !s.contains("JoinSet")
                && !s.contains("buffer_unordered")
            {
                emit_w56(
                    ctx,
                    findings,
                    "SRV-HYDRATE-SQLD-BOUNDED-CONCURRENCY-001",
                    Severity::Medium,
                    "hydrate_sqld must hydrate independent namespaces with bounded concurrency (JoinSet / buffer_unordered)",
                );
                break;
            }
        }
    }
}
