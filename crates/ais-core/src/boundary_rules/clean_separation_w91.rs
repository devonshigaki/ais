use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w91_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    if ctx.pallets.contains(&PalletKind::SovereignSrv) {
        check_w91_srv_text(ctx, findings);
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if ctx.pallets.contains(&PalletKind::SovereignSrv) {
        check_w91_srv_rust(ctx, prod, findings);
    }
    if ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core) {
        check_w91_agents_rust(ctx, prod, findings);
    }
}

fn check_w91_srv_text(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("sovereign-chassis-unlock.service")
        && (!ctx.raw.contains("time-sync.target") || ctx.raw.contains("StartLimitBurst=3\n"))
    {
        emit_w91(
            ctx,
            findings,
            "SRV-CHASSIS-UNLOCK-TIMESYNC-AND-BURST-001",
            Severity::High,
            "sovereign-chassis-unlock.service must order After=time-sync.target and allow StartLimitBurst > 3",
        );
    }
}

fn check_w91_srv_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("crates/shigaki-srv/src/ops/nvme_ssd.rs")
        || ctx.norm.ends_with("/w91/nvme_ssd.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "select_nvme_luks_sector_size") {
            if span.contains("\"512\"") || !span.contains("\"4096\"") {
                emit_w91(
                    ctx,
                    findings,
                    "SRV-NVME-LUKS-4K-SECTOR-AND-CUTOVER-MOUNT-GUARD-001",
                    Severity::High,
                    "nvme_ssd.rs::select_nvme_luks_sector_size must use 4096-byte LUKS2 sectors",
                );
                return;
            }
        }
        for span in extract_all_rust_fn_spans(prod, None, "run_nvme_provision") {
            if !span.contains("verify_cutover_base_mounts_ready") {
                emit_w91(
                    ctx,
                    findings,
                    "SRV-NVME-LUKS-4K-SECTOR-AND-CUTOVER-MOUNT-GUARD-001",
                    Severity::High,
                    "nvme_ssd.rs::run_nvme_provision must call verify_cutover_base_mounts_ready",
                );
                return;
            }
        }
        for span in extract_all_rust_fn_spans(prod, None, "sync_option_c_datasets") {
            if !span.contains("is_same_block_device") {
                emit_w91(
                    ctx,
                    findings,
                    "SRV-NVME-LUKS-4K-SECTOR-AND-CUTOVER-MOUNT-GUARD-001",
                    Severity::High,
                    "nvme_ssd.rs::sync_option_c_datasets must check is_same_block_device",
                );
                return;
            }
        }
    }
    if ctx
        .norm
        .ends_with("crates/shigaki-srv/src/chassis_vault.rs")
        || ctx.norm.ends_with("/w91/chassis_vault.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "mount_chassis_and_state_lv") {
            if !span.contains("mount_state_lv_and_base_binds") {
                emit_w91(
                    ctx,
                    findings,
                    "SRV-CHASSIS-BASE-MOUNT-BEFORE-NVME-BIND-001",
                    Severity::High,
                    "chassis_vault.rs::mount_chassis_and_state_lv must call mount_state_lv_and_base_binds",
                );
                return;
            }
        }
        for span in extract_all_rust_fn_spans(prod, None, "unwrap_k_edge_via_gate") {
            if !span.contains("wait_for_wall_clock_ntp_sync") {
                emit_w91(
                    ctx,
                    findings,
                    "SRV-CHASSIS-BASE-MOUNT-BEFORE-NVME-BIND-001",
                    Severity::High,
                    "chassis_vault.rs::unwrap_k_edge_via_gate must call wait_for_wall_clock_ntp_sync",
                );
                return;
            }
        }
    }
    check_w91_srv_power_and_hw(ctx, prod, findings);
}

fn check_w91_srv_power_and_hw(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("crates/shigaki-srv/src/ops/host_ops.rs")
        || ctx.norm.ends_with("/w91/host_ops.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "run_power_tune") {
            if !span.contains("disable_deep_cpuidle_c3_c6_in")
                || !span.contains("program_vf_turbo_ratio_msr")
            {
                emit_w91(
                    ctx,
                    findings,
                    "SRV-POWER-TUNE-NCT6779-VF-AND-CPUIDLE-NAME-001",
                    Severity::High,
                    "host_ops.rs::run_power_tune must call disable_deep_cpuidle_c3_c6_in and program_vf_turbo_ratio_msr",
                );
                return;
            }
        }
        for span in extract_all_rust_fn_spans(prod, None, "tune_block_and_disk_apm") {
            if !span.contains("nvme_vault_crypt") {
                emit_w91(
                    ctx,
                    findings,
                    "SRV-POWER-TUNE-NCT6779-VF-AND-CPUIDLE-NAME-001",
                    Severity::High,
                    "host_ops.rs::tune_block_and_disk_apm must tune nvme_vault_crypt",
                );
                return;
            }
        }
    }
    if (ctx.norm.ends_with("crates/shigaki-srv/src/hw_telemetry.rs")
        || ctx.norm.ends_with("/w91/hw_telemetry.rs"))
        && prod.contains("fn collect_cpu_telemetry")
    {
        for span in extract_all_rust_fn_spans(prod, None, "collect_cpu_telemetry") {
            if span.contains("cpuidle/state2/disable")
                || !span.contains("is_cpuidle_cstate_disabled_in")
            {
                emit_w91(
                    ctx,
                    findings,
                    "SRV-POWER-TUNE-NCT6779-VF-AND-CPUIDLE-NAME-001",
                    Severity::High,
                    "hw_telemetry.rs::collect_cpu_telemetry must use is_cpuidle_cstate_disabled_in",
                );
                return;
            }
        }
    }
}

fn check_w91_agents_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("crates/agent-mcp/src/crm_analytics.rs")
        || ctx.norm.ends_with("/w91/crm_analytics.rs"))
        && prod.contains("fn fetch_apollo_person_match")
    {
        for span in extract_all_rust_fn_spans(prod, None, "fetch_apollo_person_match") {
            if !span.contains("credits_exhausted") {
                emit_w91(
                    ctx,
                    findings,
                    "AGENT-APOLLO-422-CREDITS-NO-ATTEMPT-TOMBSTONE-001",
                    Severity::High,
                    "crm_analytics.rs::fetch_apollo_person_match must detect HTTP 422 credits_exhausted body",
                );
                return;
            }
        }
    }
    if (ctx.norm.ends_with("crates/agent-roles/src/lead_single.rs")
        || ctx.norm.ends_with("/w91/lead_single.rs"))
        && prod.contains("fn run_score_gated_apollo_enrichment")
    {
        for span in extract_all_rust_fn_spans(prod, None, "run_score_gated_apollo_enrichment") {
            if !span.contains("record_apollo_credits_exhausted_cooldown") {
                emit_w91(
                    ctx,
                    findings,
                    "AGENT-APOLLO-422-CREDITS-NO-ATTEMPT-TOMBSTONE-001",
                    Severity::High,
                    "lead_single.rs::run_score_gated_apollo_enrichment must trip record_apollo_credits_exhausted_cooldown on credit errors",
                );
                return;
            }
        }
    }
}

fn emit_w91(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
    code: &'static str,
    sev: Severity,
    msg: &str,
) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
