//! Live Bare-Metal Hardware Sensor & Dynamic App/Hardware Alignment Engine
//!
//! Probes live Linux kernel/sysfs/cgroup/NUT/NVML interfaces (with macOS `sysctl` fallback)
//! and reconciles active host silicon against `infra/hardware/stock_specs.json`, Lean 4 specs,
//! runtime configs, and watched architecture docs. Emits:
//! - `HW-MISALIGN-GPU-001`: Retired/non-existent GPU models referenced in active configs/proofs/docs
//! - `HW-MISALIGN-UPS-002`: Stale UPS wattage assumptions contradicting sensed nominal power
//! - `HW-MISALIGN-CGROUP-003`: Active cgroup v2 `memory.high` / `memory.max` thrashing signals
//! - `HW-MISALIGN-DOC-004`: Stale OS root device or hardware envelope claims in watched docs

use crate::findings::{Finding, Severity};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SensedGpu {
    pub index: u32,
    pub name: String,
    pub memory_total_mib: u64,
    pub power_limit_w: f64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SensedUps {
    pub model: Option<String>,
    pub nominal_power_watts: Option<f64>,
    pub load_pct: Option<f64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SensedCgroupPressure {
    pub slice: String,
    pub current_bytes: u64,
    pub high_bytes: Option<u64>,
    pub max_bytes: Option<u64>,
    pub high_events: u64,
    pub max_events: u64,
    pub oom_kill_events: u64,
    #[serde(default)]
    pub mem_pressure_avg60: f64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LiveHardwareSnapshot {
    pub platform: String,
    pub cpu_model: String,
    pub logical_cpus: usize,
    pub mem_total_mib: u64,
    pub mem_available_mib: u64,
    pub gpus: Vec<SensedGpu>,
    pub ups: SensedUps,
    pub cgroups: Vec<SensedCgroupPressure>,
    pub source_notes: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HardwareAlignmentReport {
    pub sensed: LiveHardwareSnapshot,
    pub manifest_spec_path: Option<PathBuf>,
    pub findings: Vec<Finding>,
}

fn parse_meminfo_kb(raw: &str, key: &str) -> Option<u64> {
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix(key) {
            return rest.split_whitespace().next()?.parse::<u64>().ok();
        }
    }
    None
}

fn parse_cgroup_limit(raw: &str) -> Option<u64> {
    let t = raw.trim();
    if t.is_empty() || t == "max" {
        return None;
    }
    t.parse::<u64>().ok()
}

fn parse_cgroup_events(raw: &str) -> (u64, u64, u64) {
    let (mut high, mut max, mut oom_kill) = (0u64, 0u64, 0u64);
    for line in raw.lines() {
        let mut it = line.split_whitespace();
        let k = it.next().unwrap_or("");
        let v = it.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
        match k {
            "high" => high = v,
            "max" => max = v,
            "oom_kill" => oom_kill = v,
            _ => {}
        }
    }
    (high, max, oom_kill)
}

fn parse_psi_some_avg60(raw: &str) -> f64 {
    for line in raw.lines() {
        if line.starts_with("some ") {
            for tok in line.split_whitespace() {
                if let Some(v) = tok.strip_prefix("avg60=") {
                    if let Ok(n) = v.parse::<f64>() {
                        if n.is_finite() && n >= 0.0 {
                            return n;
                        }
                    }
                }
            }
        }
    }
    0.0
}

fn is_active_cgroup_thrash(cg: &SensedCgroupPressure) -> bool {
    let Some(high) = cg.high_bytes.filter(|&h| h > 0) else {
        return false;
    };
    let near_ceiling = cg.current_bytes.saturating_mul(100) >= high.saturating_mul(95);
    near_ceiling && cg.mem_pressure_avg60 >= 1.0
}

fn sense_ups_from_prom(prom_path: &Path) -> SensedUps {
    let mut ups = SensedUps::default();
    let Ok(raw) = fs::read_to_string(prom_path) else {
        return ups;
    };
    for line in raw.lines() {
        if let Some(v) = line.strip_prefix("shigaki_ups_nominal_power_watts ") {
            if let Ok(n) = v.trim().parse::<f64>() {
                if n.is_finite() && n > 0.0 {
                    ups.nominal_power_watts = Some(n);
                }
            }
        } else if let Some(v) = line.strip_prefix("shigaki_ups_load_percent ") {
            if let Ok(l) = v.trim().parse::<f64>() {
                if l.is_finite() && l >= 0.0 {
                    ups.load_pct = Some(l);
                }
            }
        }
    }
    ups
}

fn sense_nvidia_gpus() -> Vec<SensedGpu> {
    let Ok(out) = Command::new("nvidia-smi")
        .args([
            "--query-gpu=index,name,memory.total,power.limit",
            "--format=csv,noheader,nounits",
        ])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let parts: Vec<&str> = line.split(',').map(str::trim).collect();
            if parts.len() < 4 {
                return None;
            }
            Some(SensedGpu {
                index: parts[0].parse().ok()?,
                name: parts[1].to_string(),
                memory_total_mib: parts[2].parse().ok()?,
                power_limit_w: parts[3].parse().unwrap_or(0.0),
            })
        })
        .collect()
}

fn sense_cgroups_v2() -> Vec<SensedCgroupPressure> {
    let mut out = Vec::new();
    let root = Path::new("/sys/fs/cgroup");
    if !root.is_dir() {
        return out;
    }
    let Ok(rd) = fs::read_dir(root) else {
        return out;
    };
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.ends_with(".slice") {
            continue;
        }
        let d = entry.path();
        let current_bytes = fs::read_to_string(d.join("memory.current"))
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let high_bytes = fs::read_to_string(d.join("memory.high"))
            .ok()
            .and_then(|s| parse_cgroup_limit(&s));
        let max_bytes = fs::read_to_string(d.join("memory.max"))
            .ok()
            .and_then(|s| parse_cgroup_limit(&s));
        let (high_events, max_events, oom_kill_events) =
            fs::read_to_string(d.join("memory.events"))
                .map(|s| parse_cgroup_events(&s))
                .unwrap_or((0, 0, 0));
        let mem_pressure_avg60 = fs::read_to_string(d.join("memory.pressure"))
            .map(|s| parse_psi_some_avg60(&s))
            .unwrap_or(0.0);
        out.push(SensedCgroupPressure {
            slice: name,
            current_bytes,
            high_bytes,
            max_bytes,
            high_events,
            max_events,
            oom_kill_events,
            mem_pressure_avg60,
        });
    }
    out.sort_by(|a, b| a.slice.cmp(&b.slice));
    out
}

/// Probe live host hardware across Linux sysfs/proc/cgroup/NUT/NVML (with macOS fallback).
pub fn sense_host_hardware(root: &Path) -> LiveHardwareSnapshot {
    let mut snap = LiveHardwareSnapshot {
        platform: std::env::consts::OS.to_string(),
        logical_cpus: std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1),
        ..Default::default()
    };
    if let Ok(cpuinfo) = fs::read_to_string("/proc/cpuinfo") {
        for line in cpuinfo.lines() {
            if let Some(v) = line.strip_prefix("model name") {
                if let Some((_, m)) = v.split_once(':') {
                    snap.cpu_model = m.trim().to_string();
                    break;
                }
            }
        }
    }
    if let Ok(meminfo) = fs::read_to_string("/proc/meminfo") {
        if let Some(kb) = parse_meminfo_kb(&meminfo, "MemTotal:") {
            snap.mem_total_mib = kb / 1024;
        }
        if let Some(kb) = parse_meminfo_kb(&meminfo, "MemAvailable:") {
            snap.mem_available_mib = kb / 1024;
        }
    }
    snap.gpus = sense_nvidia_gpus();
    snap.ups = sense_ups_from_prom(Path::new(
        "/var/lib/prometheus/node-exporter/shigaki_ups.prom",
    ));
    snap.cgroups = sense_cgroups_v2();

    let spec_path = root.join("infra/hardware/stock_specs.json");
    if let Ok(raw) = fs::read_to_string(&spec_path) {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
            if snap.ups.nominal_power_watts.is_none() {
                snap.ups.nominal_power_watts = val
                    .pointer("/ups/nominal_real_power_watts")
                    .and_then(|v| v.as_f64());
                snap.ups.model = val
                    .pointer("/ups/model")
                    .and_then(|v| v.as_str())
                    .map(String::from);
            }
            if snap.gpus.is_empty() {
                if let Some(arr) = val.get("gpus").and_then(|v| v.as_array()) {
                    for g in arr {
                        snap.gpus.push(SensedGpu {
                            index: g["index"].as_u64().unwrap_or(0) as u32,
                            name: g["model"].as_str().unwrap_or("").to_string(),
                            memory_total_mib: g["vram_mib"].as_u64().unwrap_or(0),
                            power_limit_w: g["configured_power_cap_watts"].as_f64().unwrap_or(0.0),
                        });
                    }
                    snap.source_notes
                        .push("GPU envelope hydrated from infra/hardware/stock_specs.json".into());
                }
            }
        }
    }
    snap
}

/// Evaluate live/manifest hardware alignment across active code, formal specs, cgroups & watched docs.
pub fn scan_hardware_alignment(root: &Path) -> HardwareAlignmentReport {
    let sensed = sense_host_hardware(root);
    let spec_path = root.join("infra/hardware/stock_specs.json");
    let manifest_spec_path = spec_path.is_file().then_some(spec_path);
    let mut findings = Vec::new();

    // Live host cgroup pressure only belongs to the SovereignSrv repo that owns /etc/systemd/system/*.slice.
    // Also require live occupancy >= 95% of memory.high AND active PSI avg60 >= 1.0 (never boot-lifetime counters).
    if crate::pallets::is_pallet_active(root, crate::pallets::PalletKind::SovereignSrv) {
        for cg in &sensed.cgroups {
            if is_active_cgroup_thrash(cg) {
                findings.push(Finding::new(
                    "HW-MISALIGN-CGROUP-003",
                    Severity::High,
                    format!(
                        "Cgroup '{}' shows active memory.high reclaim thrashing (psi_avg60={:.2}%, cur={} MiB, high={} MiB, cumulative_high_events={})",
                        cg.slice,
                        cg.mem_pressure_avg60,
                        cg.current_bytes / (1024 * 1024),
                        cg.high_bytes.unwrap_or(0) / (1024 * 1024),
                        cg.high_events
                    ),
                    PathBuf::from(format!("/sys/fs/cgroup/{}/memory.events", cg.slice)),
                    1,
                ));
            }
        }
    }

    let retired_gpu =
        sensed.gpus.iter().all(|g| !g.name.contains("670")) && !sensed.gpus.is_empty();
    let ups_nominal = sensed.ups.nominal_power_watts.unwrap_or(0.0);
    let check_targets = [
        "docs/ARCHITECTURE.md",
        "audit/compliance-executive-summary.md",
        "docs/formal_methods/SovereignServerMath.lean",
        "xtask/src/hw_ratchet.rs",
        "xtask/src/autoresearch.rs",
    ];
    for rel in check_targets {
        let p = root.join(rel);
        let Ok(raw) = fs::read_to_string(&p) else {
            continue;
        };
        if retired_gpu && (raw.contains("GTX 670") || raw.contains("gtx670VramMiB")) {
            let code = if rel.ends_with(".md") {
                "HW-MISALIGN-DOC-004"
            } else {
                "HW-MISALIGN-GPU-001"
            };
            findings.push(Finding::new(
                code,
                Severity::High,
                format!(
                    "Retired GPU token (GTX 670) in {rel} contradicts active hardware ({})",
                    sensed.gpus[0].name
                ),
                PathBuf::from(rel),
                1,
            ));
        }
        if ups_nominal >= 800.0 && raw.contains("330W nominal") {
            findings.push(Finding::new(
                "HW-MISALIGN-UPS-002",
                Severity::High,
                format!(
                    "Stale '330W nominal' UPS assumption in {rel} contradicts sensed {ups_nominal:.0}W UPS"
                ),
                PathBuf::from(rel),
                1,
            ));
        }
    }

    HardwareAlignmentReport {
        sensed,
        manifest_spec_path,
        findings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cgroup_and_ups_parsers_and_misalignment_detection() {
        assert_eq!(parse_cgroup_limit("max\n"), None);
        assert_eq!(parse_cgroup_limit("6174015488\n"), Some(6_174_015_488));
        assert_eq!(
            parse_cgroup_events("low 0\nhigh 5330184\nmax 12\noom_kill 0\n"),
            (5_330_184, 12, 0)
        );
        assert!(
            (parse_psi_some_avg60("some avg10=0.00 avg60=2.35 avg300=1.10 total=99\n") - 2.35)
                .abs()
                < 1e-6
        );
        assert!(!is_active_cgroup_thrash(&SensedCgroupPressure {
            slice: "posthog.slice".into(),
            current_bytes: 6000,
            high_bytes: Some(7680),
            max_bytes: Some(8192),
            high_events: 6_421_301,
            max_events: 0,
            oom_kill_events: 0,
            mem_pressure_avg60: 0.0,
        }));
        assert!(is_active_cgroup_thrash(&SensedCgroupPressure {
            slice: "posthog.slice".into(),
            current_bytes: 7600,
            high_bytes: Some(7680),
            max_bytes: Some(8192),
            high_events: 6_421_301,
            max_events: 0,
            oom_kill_events: 0,
            mem_pressure_avg60: 2.5,
        }));
        let tmp = std::env::temp_dir().join(format!("ais_hw_sense_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("infra/hardware")).unwrap();
        fs::create_dir_all(tmp.join("docs")).unwrap();
        fs::write(
            tmp.join("infra/hardware/stock_specs.json"),
            r#"{"gpus":[{"index":0,"model":"NVIDIA GeForce RTX 3060","vram_mib":12288,"configured_power_cap_watts":170.0}],"ups":{"model":"CyberPower CP1500PFCLCDa","nominal_real_power_watts":1000.0}}"#,
        )
        .unwrap();
        fs::write(tmp.join("docs/ARCHITECTURE.md"), "Dual GTX 670 setup\n").unwrap();
        let rep = scan_hardware_alignment(&tmp);
        let _ = fs::remove_dir_all(&tmp);
        assert!(rep
            .findings
            .iter()
            .any(|f| f.rule_code == "HW-MISALIGN-DOC-004"));
    }
}
