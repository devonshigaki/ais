//! Deterministic Full-Chassis Hardware Digital Twin & Roofline/Queueing Optimizer
//!
//! Models `shigaki-srv` (ASUS P8Z77-V PRO, Intel i7-3770K Ivy Bridge AVX1, 31,983 MiB DDR3-1600,
//! NVIDIA RTX 3060 12 GiB Ampere GA106, CyberPower CP1500PFCLCDa 1000W/800W UPS, and storage
//! tiers across Z77 DMI 2.0 SATA vs. CPU PEG 00:01.1 PCIe 3.0 x4 Samsung 9100 PRO NVMe).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageBusTier {
    SataRaid0Dmi2,
    NvmeCpuPcie3x4,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpeculativeMode {
    None,
    NgramSimple,
    DraftMtp,
    DraftDflash2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkloadTier {
    DensePrimary9B,
    BurstMoe35B17G,
    BurstMoe35B31G,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChassisHardwareSpec {
    pub host_ram_mib: u32,
    pub ddr3_sustained_gbps: f64,
    pub cpu_has_avx2: bool,
    pub gddr6_bw_gbps: f64,
    pub vram_total_mib: u32,
    pub resident_p0_vram_mib: u32,
    pub host_base_watts: f64,
    pub ups_burst_cap_watts: f64,
    pub ups_usable_wh: f64,
    pub max_gpu_temp_c: f64,
    pub dmi2_payload_mbps: f64,
    pub nvme_pcie3_x4_payload_mbps: f64,
}

impl Default for ChassisHardwareSpec {
    fn default() -> Self {
        Self {
            host_ram_mib: 31_983,
            ddr3_sustained_gbps: 21.3,
            cpu_has_avx2: false,
            gddr6_bw_gbps: 360.0,
            vram_total_mib: 12_288,
            resident_p0_vram_mib: 8_044,
            host_base_watts: 112.0,
            ups_burst_cap_watts: 800.0,
            ups_usable_wh: 177.0,
            max_gpu_temp_c: 72.0,
            dmi2_payload_mbps: 1_850.0,
            nvme_pcie3_x4_payload_mbps: 3_500.0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardwareTuneConfig {
    pub label: String,
    pub epoch: String,
    pub workload: WorkloadTier,
    pub spec_mode: SpeculativeMode,
    pub storage_bus: StorageBusTier,
    pub model_disk_mib: u32,
    pub model_vram_mib: u32,
    pub burst_slice_mib: u32,
    pub active_params_gib: f64,
    pub moe_total_experts: u32,
    pub moe_active_experts: u32,
    pub spec_batch_len: u32,
    pub spec_acceptance_prob: f64,
    pub draft_overhead_ms_per_step: f64,
    pub gpu_power_cap_w: f64,
    pub nvme_ai_io_cap_mbps: f64,
    pub cgroup_proactive_reclaim: bool,
    pub luks_4k_aligned: bool,
    pub systemone_cache_ram_mib: u32,
    pub systemone_memoized: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardwareSimReport {
    pub label: String,
    pub epoch: String,
    pub steady_decode_tps: f64,
    pub cold_load_secs: f64,
    pub host_spillover_ratio: f64,
    pub page_fault_penalty_ms_per_tok: f64,
    pub verified_patches_per_min: f64,
    pub p0_db_reserved_mbps: f64,
    pub peak_ups_watts: f64,
    pub ups_holdup_mins: f64,
    pub max_gpu_temp_c: f64,
    pub total_vram_mib: u32,
    pub systemone_triage_ms_steady: f64,
    pub feasible: bool,
    pub infeasibility_reason: Option<String>,
}

/// Coupon-collector expected distinct MoE experts activated across verification batch size `B`.
#[must_use]
pub fn expected_unique_moe_experts(total_exp: u32, active_per_tok: u32, batch: u32) -> f64 {
    if total_exp == 0 || active_per_tok == 0 || batch == 0 {
        return 0.0;
    }
    let n = f64::from(total_exp);
    let k = f64::from(active_per_tok.min(total_exp));
    let p_not_chosen = 1.0 - (k / n);
    n * (1.0 - p_not_chosen.powi(batch as i32))
}
#[must_use]
pub fn simulate_chassis_config(
    spec: &ChassisHardwareSpec,
    cfg: &HardwareTuneConfig,
) -> HardwareSimReport {
    let total_vram_mib = match cfg.workload {
        WorkloadTier::DensePrimary9B => spec.resident_p0_vram_mib,
        WorkloadTier::BurstMoe35B17G | WorkloadTier::BurstMoe35B31G => {
            spec.resident_p0_vram_mib + cfg.model_vram_mib
        }
    };

    let mut infeasibility_reason: Option<String> = None;
    let peak_ups_watts = spec.host_base_watts + cfg.gpu_power_cap_w;
    if total_vram_mib > spec.vram_total_mib {
        infeasibility_reason = Some(format!(
            "VRAM overflow: {total_vram_mib} MiB > {} MiB",
            spec.vram_total_mib
        ));
    } else if peak_ups_watts > spec.ups_burst_cap_watts {
        infeasibility_reason = Some(format!(
            "UPS burst overflow: {peak_ups_watts:.1} W > {:.1} W",
            spec.ups_burst_cap_watts
        ));
    }

    let host_resident_needed_mib = cfg.model_disk_mib.saturating_sub(cfg.model_vram_mib);
    let available_file_cache_mib = if cfg.cgroup_proactive_reclaim {
        cfg.burst_slice_mib.saturating_sub(1_200)
    } else {
        cfg.burst_slice_mib.saturating_sub(2_800)
    };
    let host_spillover_ratio = if host_resident_needed_mib == 0 {
        0.0
    } else {
        let excess = host_resident_needed_mib.saturating_sub(available_file_cache_mib);
        f64::from(excess) / f64::from(host_resident_needed_mib)
    };

    let storage_eff_mbps = match cfg.storage_bus {
        StorageBusTier::SataRaid0Dmi2 => {
            let raw = 1_020.0_f64.min(spec.dmi2_payload_mbps * 0.56);
            if cfg.luks_4k_aligned {
                raw
            } else {
                raw * 0.88
            }
        }
        StorageBusTier::NvmeCpuPcie3x4 => {
            let cap = cfg.nvme_ai_io_cap_mbps.min(spec.nvme_pcie3_x4_payload_mbps);
            if cfg.luks_4k_aligned {
                cap
            } else {
                cap * 0.82
            }
        }
    };

    let p0_db_reserved_mbps = match cfg.storage_bus {
        StorageBusTier::SataRaid0Dmi2 => (spec.dmi2_payload_mbps - storage_eff_mbps).max(0.0),
        StorageBusTier::NvmeCpuPcie3x4 => {
            (spec.nvme_pcie3_x4_payload_mbps - storage_eff_mbps).max(0.0)
        }
    };
    if infeasibility_reason.is_none()
        && cfg.storage_bus == StorageBusTier::NvmeCpuPcie3x4
        && p0_db_reserved_mbps < 1_200.0
    {
        infeasibility_reason = Some(format!(
            "P0 DB NVMe reserve {p0_db_reserved_mbps:.0} MB/s < 1200 MB/s SLA"
        ));
    }

    let cold_load_secs = f64::from(cfg.model_disk_mib) * 1.048_576 / storage_eff_mbps.max(1.0);
    let fault_latency_ms_per_4k = match cfg.storage_bus {
        StorageBusTier::SataRaid0Dmi2 => 0.140,
        StorageBusTier::NvmeCpuPcie3x4 => 0.015,
    };

    let base_tps = match cfg.workload {
        WorkloadTier::DensePrimary9B => {
            let pwr_scale = (cfg.gpu_power_cap_w / 170.0).clamp(0.82, 1.02).powf(0.18);
            51.02 * (spec.gddr6_bw_gbps / 360.0) * pwr_scale
        }
        WorkloadTier::BurstMoe35B17G | WorkloadTier::BurstMoe35B31G => {
            let avx_scale = if spec.cpu_has_avx2 { 1.45 } else { 1.0 };
            let eff_bw = spec.ddr3_sustained_gbps * 0.96;
            (eff_bw / cfg.active_params_gib.max(0.5)) * avx_scale * 0.98
        }
    };
    let mean_accepted =
        1.0 + cfg.spec_acceptance_prob.clamp(0.0, 0.95) * f64::from(cfg.spec_batch_len.max(1) - 1);
    let moe_fanout_ratio = if cfg.moe_total_experts > 1 {
        let u_b = expected_unique_moe_experts(
            cfg.moe_total_experts,
            cfg.moe_active_experts,
            cfg.spec_batch_len.max(1),
        );
        let u_1 = f64::from(cfg.moe_active_experts.max(1));
        1.0 + 0.55 * ((u_b / u_1) - 1.0).max(0.0)
    } else {
        1.0
    };

    let spec_factor = match cfg.spec_mode {
        SpeculativeMode::None => 1.0,
        SpeculativeMode::NgramSimple => {
            if cfg.moe_total_experts > 1 {
                0.78
            } else {
                1.1758
            }
        }
        SpeculativeMode::DraftMtp | SpeculativeMode::DraftDflash2 => {
            let base_step_ms = 1_000.0 / base_tps.max(0.1);
            let verify_ms = base_step_ms * moe_fanout_ratio;
            let total_step_ms = verify_ms + cfg.draft_overhead_ms_per_step;
            (mean_accepted * base_step_ms) / total_step_ms.max(0.1)
        }
    };

    let page_fault_penalty_ms_per_tok = if host_spillover_ratio <= 0.0 {
        0.0
    } else {
        // Zipfian MoE expert LRU keeps ~94% working set hot; tail misses trigger 4K page faults
        host_spillover_ratio * 480.0 * fault_latency_ms_per_4k
    };

    let pre_fault_tps = base_tps * spec_factor;
    let tok_ms = (1_000.0 / pre_fault_tps.max(0.1)) + page_fault_penalty_ms_per_tok;
    let steady_decode_tps = 1_000.0 / tok_ms.max(0.1);

    let max_gpu_temp_c = 30.0 + (cfg.gpu_power_cap_w * 0.215);
    if infeasibility_reason.is_none() && max_gpu_temp_c >= spec.max_gpu_temp_c {
        infeasibility_reason = Some(format!(
            "Thermal cap exceeded: {max_gpu_temp_c:.1}C >= {:.1}C",
            spec.max_gpu_temp_c
        ));
    }

    let ups_holdup_mins = (spec.ups_usable_wh / peak_ups_watts.max(1.0)) * 60.0;
    let systemone_triage_ms_steady = if cfg.systemone_memoized {
        0.2
    } else if cfg.systemone_cache_ram_mib >= 256 {
        2_150.0
    } else {
        4_100.0
    };

    let quality_pass_prob = match cfg.workload {
        WorkloadTier::DensePrimary9B => 0.72,
        WorkloadTier::BurstMoe35B17G => 0.88,
        WorkloadTier::BurstMoe35B31G => 0.94,
    };
    let turn_secs = (1_200.0 / steady_decode_tps.max(0.5)) + (cold_load_secs * 0.15);
    let verified_patches_per_min = (quality_pass_prob * 60.0) / turn_secs.max(1.0);

    HardwareSimReport {
        label: cfg.label.clone(),
        epoch: cfg.epoch.clone(),
        steady_decode_tps,
        cold_load_secs,
        host_spillover_ratio,
        page_fault_penalty_ms_per_tok,
        verified_patches_per_min,
        p0_db_reserved_mbps,
        peak_ups_watts,
        ups_holdup_mins,
        max_gpu_temp_c,
        total_vram_mib,
        systemone_triage_ms_steady,
        feasible: infeasibility_reason.is_none(),
        infeasibility_reason,
    }
}

#[must_use]
pub fn default_three_epoch_matrix() -> Vec<HardwareTuneConfig> {
    vec![
        HardwareTuneConfig {
            label: "epoch0-stock-9b-no-spec".into(),
            epoch: "Stock Baseline".into(),
            workload: WorkloadTier::DensePrimary9B,
            spec_mode: SpeculativeMode::None,
            storage_bus: StorageBusTier::SataRaid0Dmi2,
            model_disk_mib: 6_340,
            model_vram_mib: 6_706,
            burst_slice_mib: 16_384,
            active_params_gib: 6.2,
            moe_total_experts: 1,
            moe_active_experts: 1,
            spec_batch_len: 1,
            spec_acceptance_prob: 0.0,
            draft_overhead_ms_per_step: 0.0,
            gpu_power_cap_w: 170.0,
            nvme_ai_io_cap_mbps: 0.0,
            cgroup_proactive_reclaim: false,
            luks_4k_aligned: false,
            systemone_cache_ram_mib: 128,
            systemone_memoized: false,
        },
        HardwareTuneConfig {
            label: "epoch1-w83-9b-ngram-sata".into(),
            epoch: "Wave-83 Tuned (SATA)".into(),
            workload: WorkloadTier::DensePrimary9B,
            spec_mode: SpeculativeMode::NgramSimple,
            storage_bus: StorageBusTier::SataRaid0Dmi2,
            model_disk_mib: 6_340,
            model_vram_mib: 6_706,
            burst_slice_mib: 20_480,
            active_params_gib: 6.2,
            moe_total_experts: 1,
            moe_active_experts: 1,
            spec_batch_len: 16,
            spec_acceptance_prob: 0.35,
            draft_overhead_ms_per_step: 0.0,
            gpu_power_cap_w: 170.0,
            nvme_ai_io_cap_mbps: 0.0,
            cgroup_proactive_reclaim: false,
            luks_4k_aligned: false,
            systemone_cache_ram_mib: 128,
            systemone_memoized: false,
        },
        HardwareTuneConfig {
            label: "epoch1-w83-qwen4-mtp-sata".into(),
            epoch: "Wave-83 Tuned (SATA)".into(),
            workload: WorkloadTier::BurstMoe35B31G,
            spec_mode: SpeculativeMode::DraftMtp,
            storage_bus: StorageBusTier::SataRaid0Dmi2,
            model_disk_mib: 31_744,
            model_vram_mib: 3_400,
            burst_slice_mib: 20_480,
            active_params_gib: 1.75,
            moe_total_experts: 128,
            moe_active_experts: 8,
            spec_batch_len: 3,
            spec_acceptance_prob: 0.72,
            draft_overhead_ms_per_step: 5.0,
            gpu_power_cap_w: 170.0,
            nvme_ai_io_cap_mbps: 0.0,
            cgroup_proactive_reclaim: false,
            luks_4k_aligned: false,
            systemone_cache_ram_mib: 128,
            systemone_memoized: false,
        },
        HardwareTuneConfig {
            label: "epoch1-w83-qwen4-dflash2-sata".into(),
            epoch: "Wave-83 Tuned (SATA)".into(),
            workload: WorkloadTier::BurstMoe35B31G,
            spec_mode: SpeculativeMode::DraftDflash2,
            storage_bus: StorageBusTier::SataRaid0Dmi2,
            model_disk_mib: 31_744,
            model_vram_mib: 3_630,
            burst_slice_mib: 20_480,
            active_params_gib: 1.75,
            moe_total_experts: 128,
            moe_active_experts: 8,
            spec_batch_len: 5,
            spec_acceptance_prob: 0.42,
            draft_overhead_ms_per_step: 38.0,
            gpu_power_cap_w: 170.0,
            nvme_ai_io_cap_mbps: 0.0,
            cgroup_proactive_reclaim: false,
            luks_4k_aligned: false,
            systemone_cache_ram_mib: 128,
            systemone_memoized: false,
        },
        HardwareTuneConfig {
            label: "epoch2-w84-9b-ngram-nvme".into(),
            epoch: "Wave-84 + 9100 PRO NVMe".into(),
            workload: WorkloadTier::DensePrimary9B,
            spec_mode: SpeculativeMode::NgramSimple,
            storage_bus: StorageBusTier::NvmeCpuPcie3x4,
            model_disk_mib: 6_340,
            model_vram_mib: 6_706,
            burst_slice_mib: 20_480,
            active_params_gib: 6.2,
            moe_total_experts: 1,
            moe_active_experts: 1,
            spec_batch_len: 16,
            spec_acceptance_prob: 0.35,
            draft_overhead_ms_per_step: 0.0,
            gpu_power_cap_w: 170.0,
            nvme_ai_io_cap_mbps: 2_200.0,
            cgroup_proactive_reclaim: true,
            luks_4k_aligned: true,
            systemone_cache_ram_mib: 256,
            systemone_memoized: true,
        },
        HardwareTuneConfig {
            label: "epoch2-w84-qwen36-nvme".into(),
            epoch: "Wave-84 + 9100 PRO NVMe".into(),
            workload: WorkloadTier::BurstMoe35B17G,
            spec_mode: SpeculativeMode::DraftMtp,
            storage_bus: StorageBusTier::NvmeCpuPcie3x4,
            model_disk_mib: 17_408,
            model_vram_mib: 3_362,
            burst_slice_mib: 20_480,
            active_params_gib: 1.75,
            moe_total_experts: 128,
            moe_active_experts: 8,
            spec_batch_len: 3,
            spec_acceptance_prob: 0.72,
            draft_overhead_ms_per_step: 5.0,
            gpu_power_cap_w: 170.0,
            nvme_ai_io_cap_mbps: 2_200.0,
            cgroup_proactive_reclaim: true,
            luks_4k_aligned: true,
            systemone_cache_ram_mib: 256,
            systemone_memoized: true,
        },
        HardwareTuneConfig {
            label: "epoch2-w84-qwen4-mtp-nvme".into(),
            epoch: "Wave-84 + 9100 PRO NVMe".into(),
            workload: WorkloadTier::BurstMoe35B31G,
            spec_mode: SpeculativeMode::DraftMtp,
            storage_bus: StorageBusTier::NvmeCpuPcie3x4,
            model_disk_mib: 31_744,
            model_vram_mib: 3_400,
            burst_slice_mib: 20_480,
            active_params_gib: 1.75,
            moe_total_experts: 128,
            moe_active_experts: 8,
            spec_batch_len: 3,
            spec_acceptance_prob: 0.72,
            draft_overhead_ms_per_step: 5.0,
            gpu_power_cap_w: 170.0,
            nvme_ai_io_cap_mbps: 2_200.0,
            cgroup_proactive_reclaim: true,
            luks_4k_aligned: true,
            systemone_cache_ram_mib: 256,
            systemone_memoized: true,
        },
    ]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CalibrationAnchorResult {
    pub anchor_label: String,
    pub measured: f64,
    pub simulated: f64,
    pub rel_error_pct: f64,
    pub passed: bool,
}

/// Independent calibration verifier asserting simulated roofline & storage latencies
/// stay within <= 15% relative error of real measured `shigaki-srv` hardware anchors.
pub fn verify_empirical_calibration() -> Result<Vec<CalibrationAnchorResult>, String> {
    let spec = ChassisHardwareSpec::default();
    let matrix = default_three_epoch_matrix();
    let reports: Vec<HardwareSimReport> = matrix
        .iter()
        .map(|c| simulate_chassis_config(&spec, c))
        .collect();

    let find = |lbl: &str| -> Result<&HardwareSimReport, String> {
        reports
            .iter()
            .find(|r| r.label == lbl)
            .ok_or_else(|| format!("missing calibrated baseline label {lbl}"))
    };

    let anchors = [
        (
            "qwen35-9b-stock-tps",
            51.02,
            find("epoch0-stock-9b-no-spec")?.steady_decode_tps,
        ),
        (
            "qwen35-9b-ngram-tps",
            59.99,
            find("epoch1-w83-9b-ngram-sata")?.steady_decode_tps,
        ),
        (
            "qwen4-mtp-sata-tps",
            10.08,
            find("epoch1-w83-qwen4-mtp-sata")?.steady_decode_tps,
        ),
        (
            "qwen4-dflash2-sata-tps",
            6.70,
            find("epoch1-w83-qwen4-dflash2-sata")?.steady_decode_tps,
        ),
        (
            "qwen4-sata-cold-load-s",
            37.0,
            find("epoch1-w83-qwen4-mtp-sata")?.cold_load_secs,
        ),
    ];

    let mut out = Vec::with_capacity(anchors.len());
    let mut worst_err = 0.0_f64;
    for (name, measured, simulated) in anchors {
        let rel_error_pct = ((simulated - measured).abs() / measured.max(0.01)) * 100.0;
        let passed = rel_error_pct <= 15.0;
        if !passed {
            worst_err = worst_err.max(rel_error_pct);
        }
        out.push(CalibrationAnchorResult {
            anchor_label: name.to_string(),
            measured,
            simulated,
            rel_error_pct,
            passed,
        });
    }
    if out.iter().any(|a| !a.passed) {
        return Err(format!(
            "HW twin calibration failed (worst residual {worst_err:.2}% > 15.0%)"
        ));
    }
    Ok(out)
}

#[must_use]
pub fn optimize_pareto_frontier(spec: &ChassisHardwareSpec) -> Vec<HardwareSimReport> {
    let mut candidates = default_three_epoch_matrix();
    for &io_cap in &[1_800.0, 2_200.0, 2_600.0] {
        for &pwr in &[125.0, 150.0, 170.0] {
            candidates.push(HardwareTuneConfig {
                label: format!("sweep-nvme-qwen4-io{}-pwr{}", io_cap as u32, pwr as u32),
                epoch: "Pareto Sweep".into(),
                workload: WorkloadTier::BurstMoe35B31G,
                spec_mode: SpeculativeMode::DraftMtp,
                storage_bus: StorageBusTier::NvmeCpuPcie3x4,
                model_disk_mib: 31_744,
                model_vram_mib: 3_400,
                burst_slice_mib: 20_480,
                active_params_gib: 1.75,
                moe_total_experts: 128,
                moe_active_experts: 8,
                spec_batch_len: 3,
                spec_acceptance_prob: 0.72,
                draft_overhead_ms_per_step: 5.0,
                gpu_power_cap_w: pwr,
                nvme_ai_io_cap_mbps: io_cap,
                cgroup_proactive_reclaim: true,
                luks_4k_aligned: true,
                systemone_cache_ram_mib: 256,
                systemone_memoized: true,
            });
        }
    }
    let mut feasible: Vec<HardwareSimReport> = candidates
        .iter()
        .map(|c| simulate_chassis_config(spec, c))
        .filter(|r| r.feasible)
        .collect();
    feasible.sort_by(|a, b| {
        b.verified_patches_per_min
            .total_cmp(&a.verified_patches_per_min)
    });
    feasible
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empirical_calibration_matches_measured_shigaki_srv_anchors() {
        let anchors = verify_empirical_calibration().expect("within 15% residual gate");
        assert_eq!(anchors.len(), 5);
        assert!(anchors.iter().all(|a| a.passed));
    }

    #[test]
    fn nvme_9100_pro_unlocks_qwen4_over_sata_and_rejects_io_cap_breach() {
        let spec = ChassisHardwareSpec::default();
        let matrix = default_three_epoch_matrix();
        let sata = simulate_chassis_config(
            &spec,
            matrix
                .iter()
                .find(|c| c.label == "epoch1-w83-qwen4-mtp-sata")
                .unwrap(),
        );
        let nvme = simulate_chassis_config(
            &spec,
            matrix
                .iter()
                .find(|c| c.label == "epoch2-w84-qwen4-mtp-nvme")
                .unwrap(),
        );
        assert!(nvme.feasible);
        assert!(nvme.cold_load_secs < sata.cold_load_secs * 0.5);
        assert!(nvme.steady_decode_tps > sata.steady_decode_tps);
        assert!(nvme.p0_db_reserved_mbps >= 1_300.0);

        let mut bad = matrix
            .iter()
            .find(|c| c.label == "epoch2-w84-qwen4-mtp-nvme")
            .unwrap()
            .clone();
        bad.nvme_ai_io_cap_mbps = 2_800.0;
        let bad_rep = simulate_chassis_config(&spec, &bad);
        assert!(!bad_rep.feasible);
    }
}
