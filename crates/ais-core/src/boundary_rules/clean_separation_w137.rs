use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w137_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/")
        || ctx.norm.contains("node_modules/")
        || ctx.norm.contains("/tests/")
        || ctx.norm.ends_with("_tests.rs")
        || ctx.norm.ends_with("_test.rs")
    {
        return;
    }
    if ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core) {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            if ctx.norm.ends_with("crates/shigaki-srv/src/gpu_governor.rs")
                && prod.contains("fn read_governor_mem_psi_and_avail")
                && !prod.contains("select_edge_mem_pressure")
            {
                emit(
                    ctx,
                    findings,
                    "SRV-PSI-MMAP-ISOLATION-SSOT-W137-001",
                    Severity::High,
                    "gpu_governor.rs must route memory PSI through psi::select_edge_mem_pressure so burst mmap cache reclaim never triggers false CRITICAL_PREEMPT",
                );
            }
        }
        if ctx.norm.ends_with("09-prometheus.yaml")
            && ctx.raw.contains("alert: HostMemoryPressureHigh")
            && !ctx
                .raw
                .contains("node_memory_MemAvailable_bytes < 12884901888")
        {
            emit(
                ctx,
                findings,
                "SRV-PSI-MMAP-ISOLATION-SSOT-W137-001",
                Severity::High,
                "09-prometheus.yaml HostMemoryPressureHigh must gate on node_memory_MemAvailable_bytes < 12 GiB",
            );
        }
        if (ctx.norm.ends_with("sovereign-gpu-governor.service")
            || ctx.norm.ends_with("sovereign-llama.service")
            || ctx.norm.ends_with("sovereign-llama-burst.service")
            || ctx.norm.ends_with("sovereign-systemone.service")
            || ctx.norm.ends_with("sovereign-embed.service")
            || ctx.norm.ends_with("sovereign-whisper.service"))
            && !ctx.raw.contains("LimitNOFILE=65536")
        {
            emit(
                ctx,
                findings,
                "SRV-SYSTEMD-AI-NOFILE-65536-W137-002",
                Severity::High,
                "Bare-metal AI and Governor systemd units must set LimitNOFILE=65536 to prevent 1024-FD EMFILE cliffs",
            );
        }
        if ctx.norm.ends_with("infra/hardware/stock_specs.json")
            && (!ctx.raw.contains("Samsung_SSD_9100_PRO_2TB")
                || !ctx.raw.contains("\"pcie_expected_width\": 8"))
        {
            emit(
                ctx,
                findings,
                "SRV-STOCK-SPECS-NVME-9100-BIFURCATION-W137-004",
                Severity::Medium,
                "stock_specs.json must register Samsung_SSD_9100_PRO_2TB NVMe and GPU pcie_expected_width: 8",
            );
        }
    }
    if ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core) {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            if ctx.norm.ends_with("crates/agent-loop/src/bench.rs")
                && prod.contains("proceeding without Governor epoch lease")
            {
                emit(
                    ctx,
                    findings,
                    "AGENT-BENCH-RENEWABLE-FAILCLOSED-LEASE-W137-003",
                    Severity::High,
                    "bench.rs must fail closed when :8097 Governor epoch lease is unavailable and hold one renewable lease across burst runs",
                );
            }
        }
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, code: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
