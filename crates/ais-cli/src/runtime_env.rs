//! Standalone Hardware Envelope & PSI Memory Pressure Admission Control
//!
//! Pure stdlib/tokio implementation with zero external product crate dependencies.

use axum::http::StatusCode;
use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Debug, Clone, Copy, Default)]
pub struct MemoryPressure {
    pub some_avg10: f64,
}

impl MemoryPressure {
    pub fn read_cached() -> Self {
        let Ok(txt) = fs::read_to_string("/proc/pressure/memory") else {
            return Self { some_avg10: 0.0 };
        };
        for line in txt.lines() {
            if line.starts_with("some ") {
                for tok in line.split_whitespace() {
                    if let Some(val) = tok.strip_prefix("avg10=") {
                        if let Ok(parsed) = val.parse::<f64>() {
                            if parsed.is_finite() {
                                return Self { some_avg10: parsed };
                            }
                        }
                    }
                }
            }
        }
        Self { some_avg10: 0.0 }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct HardwareEnvelope {
    pub worker_threads: usize,
    pub recommended_pool_size: usize,
    pub safe_working_set_bytes: u64,
}

impl HardwareEnvelope {
    pub fn probe() -> Self {
        let cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4);
        let host_mem = read_host_mem_bytes().unwrap_or(8 * 1024 * 1024 * 1024);
        let cgroup_mem = read_cgroup_mem_bytes();
        let eff_mem = cgroup_mem.map_or(host_mem, |c| host_mem.min(c));
        let safe_working_set_bytes = (eff_mem as f64 * 0.60) as u64;
        let recommended_pool_size = ((2 * cpus) + 2).clamp(4, 100);
        Self {
            worker_threads: cpus.clamp(2, 16),
            recommended_pool_size,
            safe_working_set_bytes,
        }
    }

    pub fn build_tokio_runtime(&self) -> std::io::Result<tokio::runtime::Runtime> {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(self.worker_threads)
            .enable_all()
            .build()
    }
}

fn read_host_mem_bytes() -> Option<u64> {
    let meminfo = fs::read_to_string("/proc/meminfo").ok()?;
    for line in meminfo.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
            return Some(kb.saturating_mul(1024));
        }
    }
    None
}

fn read_cgroup_mem_bytes() -> Option<u64> {
    if let Ok(raw) = fs::read_to_string("/sys/fs/cgroup/memory.max") {
        let t = raw.trim();
        if t != "max" {
            return t.parse::<u64>().ok();
        }
    }
    None
}

pub struct AdmissionGuard<'a> {
    counter: &'a AtomicUsize,
}

impl Drop for AdmissionGuard<'_> {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

pub struct AdmissionController {
    max_http: usize,
    max_db: usize,
    psi_threshold: f64,
    active_http: AtomicUsize,
    active_db: AtomicUsize,
}

impl AdmissionController {
    pub fn new(max_http: usize, max_db: usize, psi_threshold: f64) -> Self {
        Self {
            max_http,
            max_db,
            psi_threshold,
            active_http: AtomicUsize::new(0),
            active_db: AtomicUsize::new(0),
        }
    }

    pub fn try_admit(&self, is_db: bool) -> Result<AdmissionGuard<'_>, StatusCode> {
        if !is_db && MemoryPressure::read_cached().some_avg10 > self.psi_threshold {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        let (counter, limit) = if is_db {
            (&self.active_db, self.max_db)
        } else {
            (&self.active_http, self.max_http)
        };
        counter
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                (cur < limit).then_some(cur + 1)
            })
            .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
        Ok(AdmissionGuard { counter })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hardware_envelope_and_admission_guard_lifecycle() {
        let env = HardwareEnvelope::probe();
        assert!(env.worker_threads >= 2 && env.recommended_pool_size >= 4);
        let ctrl = AdmissionController::new(1, 1, 100.0);
        let g1 = ctrl.try_admit(false).expect("first http admitted");
        assert_eq!(
            ctrl.try_admit(false).err(),
            Some(StatusCode::TOO_MANY_REQUESTS)
        );
        drop(g1);
        assert!(ctrl.try_admit(false).is_ok());
        let _db = ctrl.try_admit(true).expect("db admitted");
        assert_eq!(
            ctrl.try_admit(true).err(),
            Some(StatusCode::TOO_MANY_REQUESTS)
        );
    }
}
