//! Autonomous Disk Space Monitor & Build Artifact Healer (Native Rust)
//!
//! Cross-platform (macOS + Linux) disk pressure watchdog that prevents developer
//! workstations and CI/daemon hosts from hitting ENOSPC due to Rust `target/`
//! incremental cohort accumulation, `.rcgu.o` codegen objects, superseded `deps/`
//! hash cohorts, and leaked temporary test artifacts.

use crate::singleton::atomic_write_bytes;
use crate::structure::find_workspace_root;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const GIB: u64 = 1024 * 1024 * 1024;
const MIB: u64 = 1024 * 1024;
const MAX_SIBLING_REPOS: usize = 64;
const MAX_TEMP_ENTRIES: usize = 8192;
const MAX_DIR_ENTRIES: usize = 65_536;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskHealConfig {
    pub min_free_bytes: u64,
    pub critical_free_bytes: u64,
    pub max_target_bytes: u64,
    pub max_incremental_bytes: u64,
    pub stale_days: u64,
    pub scan_sibling_repos: bool,
    pub prune_package_managers: bool,
    pub dry_run: bool,
}

impl Default for DiskHealConfig {
    fn default() -> Self {
        Self {
            min_free_bytes: 35 * GIB,
            critical_free_bytes: 20 * GIB,
            max_target_bytes: 25 * GIB,
            max_incremental_bytes: GIB,
            stale_days: 7,
            scan_sibling_repos: true,
            prune_package_managers: false,
            dry_run: false,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DiskHealthSnapshot {
    pub available_bytes: u64,
    pub total_bytes: u64,
    pub capacity_pct: u8,
    pub status: String,
    pub target_bytes_total: u64,
    pub targets_scanned: usize,
    pub last_heal_epoch_ms: Option<u64>,
    pub last_reclaimed_bytes: u64,
    pub total_reclaimed_bytes: u64,
    pub heal_cycles_executed: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetHealSummary {
    pub workspace_name: String,
    pub target_path: PathBuf,
    pub before_bytes: u64,
    pub reclaimed_bytes: u64,
    pub incremental_pruned: usize,
    pub rcgu_pruned: usize,
    pub deps_pruned: usize,
    pub aux_pruned: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskHealReport {
    pub snapshot_before: DiskHealthSnapshot,
    pub snapshot_after: DiskHealthSnapshot,
    pub targets_cleaned: Vec<TargetHealSummary>,
    pub temp_artifacts_pruned: usize,
    pub temp_bytes_reclaimed: u64,
    pub total_reclaimed_bytes: u64,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PersistedDiskHealerState {
    last_check_epoch_ms: u64,
    last_heal_epoch_ms: Option<u64>,
    last_reclaimed_bytes: u64,
    total_reclaimed_bytes: u64,
    heal_cycles_executed: u64,
}

pub fn format_disk_bytes(bytes: u64) -> String {
    if bytes >= GIB {
        format!("{:.2} GiB", bytes as f64 / GIB as f64)
    } else {
        format!("{:.2} MiB", bytes as f64 / MIB as f64)
    }
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Probe `(available_bytes, total_bytes, capacity_pct)` for the filesystem containing `path`.
pub fn probe_disk_space(path: &Path) -> Option<(u64, u64, u8)> {
    let target = if path.exists() {
        path
    } else {
        path.parent().unwrap_or_else(|| Path::new("."))
    };
    let output = Command::new("df").arg("-k").arg(target).output().ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let line = text.lines().nth(1)?;
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() >= 5 {
        let total_kib = parts[1].parse::<u64>().ok()?;
        let avail_kib = parts[3].parse::<u64>().ok()?;
        let cap_pct = parts[4].trim_end_matches('%').parse::<u8>().unwrap_or(0);
        return Some((
            avail_kib.saturating_mul(1024),
            total_kib.saturating_mul(1024),
            cap_pct,
        ));
    }
    None
}

fn dir_size_bounded(path: &Path, depth: usize) -> u64 {
    if depth > 16 {
        return 0;
    }
    let Ok(entries) = fs::read_dir(path) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in entries.flatten().take(MAX_DIR_ENTRIES) {
        let p = entry.path();
        if p.is_symlink() {
            continue;
        }
        if let Ok(meta) = entry.metadata() {
            if meta.is_dir() {
                total = total.saturating_add(dir_size_bounded(&p, depth + 1));
            } else {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

/// Discover `target/` directories in `root` and optionally immediate sibling Cargo workspaces.
pub fn discover_cargo_targets(root: &Path, include_siblings: bool) -> Vec<PathBuf> {
    let ws_root = find_workspace_root(root);
    let mut seen = HashSet::new();
    let mut targets = Vec::new();

    let primary_target = ws_root.join("target");
    if primary_target.is_dir() {
        if let Ok(canon) = primary_target.canonicalize() {
            if seen.insert(canon.clone()) {
                targets.push(canon);
            }
        }
    }
    let xtask_target = ws_root.join(".ais/xtask-target");
    if xtask_target.is_dir() {
        if let Ok(canon) = xtask_target.canonicalize() {
            if seen.insert(canon.clone()) {
                targets.push(canon);
            }
        }
    }

    if include_siblings {
        if let Some(parent) = ws_root.parent() {
            if let Ok(entries) = fs::read_dir(parent) {
                for entry in entries.flatten().take(MAX_SIBLING_REPOS) {
                    let repo = entry.path();
                    if repo.is_symlink() || !repo.is_dir() {
                        continue;
                    }
                    if !repo.join("Cargo.toml").is_file() {
                        continue;
                    }
                    for rel in ["target", ".ais/xtask-target"] {
                        let sib_target = repo.join(rel);
                        if !sib_target.is_dir() {
                            continue;
                        }
                        if let Ok(canon) = sib_target.canonicalize() {
                            if seen.insert(canon.clone()) {
                                targets.push(canon);
                            }
                        }
                    }
                }
            }
        }
    }

    targets
}

fn state_file_path(root: &Path) -> PathBuf {
    find_workspace_root(root).join(".ais/cache/disk_healer_state.json")
}

fn load_persisted_state(root: &Path) -> PersistedDiskHealerState {
    let path = state_file_path(root);
    fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str::<PersistedDiskHealerState>(&raw).ok())
        .unwrap_or_default()
}

fn save_persisted_state(root: &Path, state: &PersistedDiskHealerState) {
    if let Ok(bytes) = serde_json::to_vec_pretty(state) {
        let _ = atomic_write_bytes(&state_file_path(root), &bytes);
    }
}

pub fn snapshot_disk_health(root: &Path, cfg: &DiskHealConfig) -> DiskHealthSnapshot {
    let (available_bytes, total_bytes, capacity_pct) =
        probe_disk_space(root).unwrap_or((u64::MAX, 0, 0));
    let targets = discover_cargo_targets(root, cfg.scan_sibling_repos);
    let target_bytes_total: u64 = targets
        .iter()
        .map(|t| dir_size_bounded(t, 0))
        .fold(0u64, u64::saturating_add);
    let persisted = load_persisted_state(root);

    let status = if available_bytes < cfg.critical_free_bytes {
        "critical"
    } else if available_bytes < cfg.min_free_bytes
        || target_bytes_total > cfg.max_target_bytes.saturating_mul(2)
    {
        "warning"
    } else {
        "healthy"
    };

    DiskHealthSnapshot {
        available_bytes,
        total_bytes,
        capacity_pct,
        status: status.to_string(),
        target_bytes_total,
        targets_scanned: targets.len(),
        last_heal_epoch_ms: persisted.last_heal_epoch_ms,
        last_reclaimed_bytes: persisted.last_reclaimed_bytes,
        total_reclaimed_bytes: persisted.total_reclaimed_bytes,
        heal_cycles_executed: persisted.heal_cycles_executed,
    }
}

fn is_stale_since(path: &Path, cutoff: Duration) -> bool {
    path.metadata()
        .and_then(|m| m.modified())
        .ok()
        .and_then(|mtime| SystemTime::now().duration_since(mtime).ok())
        .is_some_and(|age| age > cutoff)
}

fn is_target_actively_building(target_dir: &Path) -> bool {
    let locks = [
        target_dir.join(".cargo-lock"),
        target_dir.join("debug").join(".cargo-lock"),
        target_dir.join("release").join(".cargo-lock"),
    ];
    for lock_path in locks {
        if let Ok(file) = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock_path)
        {
            #[allow(clippy::incompatible_msrv)]
            if file.try_lock().is_err() {
                return true;
            }
        }
    }
    false
}
fn prune_stale_temp_artifacts(dry_run: bool) -> (usize, u64) {
    let mut dirs = vec![std::env::temp_dir()];
    let posix_tmp = PathBuf::from("/tmp");
    if dirs[0] != posix_tmp {
        dirs.push(posix_tmp);
    }

    let cutoff = Duration::from_secs(3600);
    let mut pruned = 0usize;
    let mut reclaimed = 0u64;

    for dir in dirs {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten().take(MAX_TEMP_ENTRIES) {
            let p = entry.path();
            let name = p.file_name().unwrap_or_default().to_string_lossy();
            let is_temp_junk = name.starts_with("test-upload")
                || name.starts_with("_pandoc_")
                || name.starts_with("test-sim-")
                || name.starts_with("test_profile_")
                || ((name.starts_with("test_deadline_")
                    || name.starts_with("test_domain_brier_")
                    || name.starts_with("test_dot_empty_"))
                    && name.ends_with(".json"))
                || ((name.starts_with("test_")
                    || name.starts_with("anchor_log_store_")
                    || name.starts_with("sweep_store_")
                    || name.starts_with("fc_vid_")
                    || name.starts_with("plaid_tokens_test_")
                    || name.starts_with("approve_canon_"))
                    && (name.ends_with(".db")
                        || name.ends_with(".db-wal")
                        || name.ends_with(".db-shm")));
            if !is_temp_junk || !is_stale_since(&p, cutoff) {
                continue;
            }
            let is_dir = entry.file_type().map(|ft| ft.is_dir()).unwrap_or(false);
            let sz = if is_dir {
                dir_size_bounded(&p, 0)
            } else {
                entry.metadata().map(|m| m.len()).unwrap_or(0)
            };
            let removed = match (dry_run, is_dir) {
                (true, _) => true,
                (false, true) => fs::remove_dir_all(&p).is_ok(),
                (false, false) => fs::remove_file(&p).is_ok(),
            };
            if removed {
                pruned += 1;
                reclaimed = reclaimed.saturating_add(sz);
            }
        }
    }

    (pruned, reclaimed)
}

fn discover_profile_dirs(target_dir: &Path) -> Vec<PathBuf> {
    let mut profiles = Vec::new();
    let Ok(entries) = fs::read_dir(target_dir) else {
        return profiles;
    };
    for entry in entries.flatten().take(MAX_DIR_ENTRIES) {
        let p = entry.path();
        if !p.is_dir() || p.is_symlink() {
            continue;
        }
        let name = p.file_name().unwrap_or_default().to_string_lossy();
        if name == "rust-analyzer" || name.starts_with('.') {
            continue;
        }
        if p.join("deps").is_dir() || p.join("incremental").is_dir() {
            profiles.push(p);
        }
    }
    profiles
}

fn clean_single_target(
    target_dir: &Path,
    cfg: &DiskHealConfig,
    current_exe_canonical: Option<&Path>,
    active_build: bool,
    critical_pressure: bool,
    emergency_pressure: bool,
) -> TargetHealSummary {
    let workspace_name = target_dir
        .parent()
        .and_then(|p| p.file_name())
        .unwrap_or_default()
        .to_string_lossy()
        .to_string();
    let before_bytes = dir_size_bounded(target_dir, 0);
    let mut reclaimed_bytes = 0u64;
    let mut incremental_pruned = 0usize;
    let mut rcgu_pruned = 0usize;
    let mut deps_pruned = 0usize;
    let mut aux_pruned = 0usize;

    let aux_names = [
        "llvm-cov-target",
        "healer_check",
        "tmp",
        "test-backend-audit",
        "mutants",
    ];
    for aux in aux_names {
        let aux_dir = target_dir.join(aux);
        if aux_dir.is_dir() && (!active_build || is_stale_since(&aux_dir, Duration::from_secs(600)))
        {
            let sz = dir_size_bounded(&aux_dir, 0);
            let ok = cfg.dry_run || fs::remove_dir_all(&aux_dir).is_ok();
            if ok {
                aux_pruned += 1;
                reclaimed_bytes = reclaimed_bytes.saturating_add(sz);
            }
        }
    }

    let inc_budget = if emergency_pressure {
        256 * MIB
    } else if critical_pressure {
        512 * MIB
    } else {
        cfg.max_incremental_bytes
    };

    for profile_dir in discover_profile_dirs(target_dir) {
        let profile_name = profile_dir
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();

        // Under critical disk pressure, prune stale custom profiles (e.g., release-fast, llvm-cov)
        if critical_pressure
            && !active_build
            && profile_name != "debug"
            && profile_name != "release"
            && is_stale_since(&profile_dir, Duration::from_secs(3600))
        {
            let sz = dir_size_bounded(&profile_dir, 0);
            if cfg.dry_run || fs::remove_dir_all(&profile_dir).is_ok() {
                aux_pruned += 1;
                reclaimed_bytes = reclaimed_bytes.saturating_add(sz);
                continue;
            }
        }

        let inc_dir = profile_dir.join("incremental");
        if inc_dir.is_dir() {
            let (cnt, bytes) =
                prune_incremental_cohorts(&inc_dir, inc_budget, cfg.dry_run, active_build);
            incremental_pruned += cnt;
            reclaimed_bytes = reclaimed_bytes.saturating_add(bytes);
        }

        if active_build {
            continue;
        }

        let deps_dir = profile_dir.join("deps");
        if deps_dir.is_dir() {
            let (rcgu_cnt, rcgu_bytes) =
                prune_rcgu_objects(&deps_dir, cfg.dry_run, current_exe_canonical);
            rcgu_pruned += rcgu_cnt;
            reclaimed_bytes = reclaimed_bytes.saturating_add(rcgu_bytes);

            let (dep_cnt, dep_bytes) = prune_superseded_deps(
                &deps_dir,
                cfg.stale_days,
                cfg.dry_run,
                current_exe_canonical,
                critical_pressure,
            );
            deps_pruned += dep_cnt;
            reclaimed_bytes = reclaimed_bytes.saturating_add(dep_bytes);
        }
    }

    TargetHealSummary {
        workspace_name,
        target_path: target_dir.to_path_buf(),
        before_bytes,
        reclaimed_bytes,
        incremental_pruned,
        rcgu_pruned,
        deps_pruned,
        aux_pruned,
    }
}
fn prune_incremental_cohorts(
    inc_dir: &Path,
    max_incremental_bytes: u64,
    dry_run: bool,
    active_build: bool,
) -> (usize, u64) {
    let Ok(entries) = fs::read_dir(inc_dir) else {
        return (0, 0);
    };
    let mut by_crate: HashMap<String, Vec<(PathBuf, u64, SystemTime)>> = HashMap::new();
    for entry in entries.flatten().take(MAX_DIR_ENTRIES) {
        let p = entry.path();
        if !p.is_dir() {
            continue;
        }
        if active_build && !is_stale_since(&p, Duration::from_secs(600)) {
            continue;
        }
        let dir_name = p
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();
        let crate_prefix = match dir_name.rfind('-') {
            Some(idx) if dir_name[idx + 1..].len() >= 8 => &dir_name[..idx],
            _ => dir_name.as_str(),
        };
        let sz = dir_size_bounded(&p, 0);
        let mtime = p
            .metadata()
            .and_then(|m| m.modified())
            .unwrap_or(UNIX_EPOCH);
        by_crate
            .entry(crate_prefix.to_string())
            .or_default()
            .push((p, sz, mtime));
    }

    let mut pruned_count = 0usize;
    let mut pruned_bytes = 0u64;
    let mut retained: Vec<(PathBuf, u64, SystemTime)> = Vec::new();

    for (_, mut dirs) in by_crate {
        dirs.sort_by(|a, b| b.2.cmp(&a.2));
        for (idx, item) in dirs.into_iter().enumerate() {
            if idx >= 1 {
                if dry_run || fs::remove_dir_all(&item.0).is_ok() {
                    pruned_count += 1;
                    pruned_bytes = pruned_bytes.saturating_add(item.1);
                }
            } else {
                retained.push(item);
            }
        }
    }

    let mut total_retained: u64 = retained.iter().map(|i| i.1).fold(0u64, u64::saturating_add);
    if total_retained > max_incremental_bytes {
        retained.sort_by(|a, b| a.2.cmp(&b.2));
        for (old_dir, sz, _) in retained {
            if total_retained <= max_incremental_bytes {
                break;
            }
            if dry_run || fs::remove_dir_all(&old_dir).is_ok() {
                pruned_count += 1;
                pruned_bytes = pruned_bytes.saturating_add(sz);
                total_retained = total_retained.saturating_sub(sz);
            }
        }
    }

    (pruned_count, pruned_bytes)
}

fn is_protected_exe(path: &Path, current_exe_canonical: Option<&Path>) -> bool {
    let Some(exe) = current_exe_canonical else {
        return false;
    };
    path.canonicalize().ok().is_some_and(|canon| canon == exe)
}

fn prune_rcgu_objects(
    deps_dir: &Path,
    dry_run: bool,
    current_exe_canonical: Option<&Path>,
) -> (usize, u64) {
    let Ok(entries) = fs::read_dir(deps_dir) else {
        return (0, 0);
    };
    let mut count = 0usize;
    let mut bytes = 0u64;
    for entry in entries.flatten().take(MAX_DIR_ENTRIES) {
        let p = entry.path();
        if !p.is_file() || is_protected_exe(&p, current_exe_canonical) {
            continue;
        }
        let name = p.file_name().unwrap_or_default().to_string_lossy();
        if name.ends_with(".rcgu.o") || (name.ends_with(".o") && !name.starts_with("lib")) {
            let sz = p.metadata().map(|m| m.len()).unwrap_or(0);
            if dry_run || fs::remove_file(&p).is_ok() {
                count += 1;
                bytes = bytes.saturating_add(sz);
            }
        }
    }
    (count, bytes)
}
fn prune_superseded_deps(
    deps_dir: &Path,
    stale_days: u64,
    dry_run: bool,
    current_exe_canonical: Option<&Path>,
    critical_pressure: bool,
) -> (usize, u64) {
    let Ok(entries) = fs::read_dir(deps_dir) else {
        return (0, 0);
    };
    #[allow(clippy::type_complexity)]
    let mut cohorts: HashMap<(String, String), Vec<(PathBuf, u64, SystemTime)>> = HashMap::new();
    let max_age = Duration::from_secs(stale_days.saturating_mul(86_400));
    let mut pruned_count = 0usize;
    let mut pruned_bytes = 0u64;

    for entry in entries.flatten().take(MAX_DIR_ENTRIES) {
        let p = entry.path();
        if !p.is_file() || is_protected_exe(&p, current_exe_canonical) {
            continue;
        }
        let file_name = p
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();
        let Ok(meta) = p.metadata() else {
            continue;
        };
        let len = meta.len();
        let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
        let (stem, ext) = match file_name.rsplit_once('.') {
            Some((s, e)) => (s, e),
            None => (file_name.as_str(), ""),
        };
        if let Some(dash_idx) = stem.rfind('-') {
            let hash_part = &stem[dash_idx + 1..];
            if hash_part.len() == 16 && hash_part.chars().all(|c| c.is_ascii_hexdigit()) {
                let prefix = &stem[..dash_idx];
                cohorts
                    .entry((prefix.to_string(), ext.to_string()))
                    .or_default()
                    .push((p, len, mtime));
                continue;
            }
        }
        if stale_days > 0 {
            if let Ok(age) = SystemTime::now().duration_since(mtime) {
                if age > max_age && (dry_run || fs::remove_file(&p).is_ok()) {
                    pruned_count += 1;
                    pruned_bytes = pruned_bytes.saturating_add(len);
                }
            }
        }
    }

    for ((_, ext), mut items) in cohorts {
        // Multi-feature Cargo workspaces can legitimately produce 3-4 active hashes per library crate
        let max_keep = if critical_pressure {
            if ext.is_empty() {
                1
            } else {
                2
            }
        } else if ext.is_empty() {
            2
        } else {
            4
        };
        if items.len() > max_keep {
            items.sort_by(|a, b| b.2.cmp(&a.2));
            for (old_path, sz, mtime) in items.into_iter().skip(max_keep) {
                let recently_used = SystemTime::now()
                    .duration_since(mtime)
                    .is_ok_and(|age| age < Duration::from_secs(3600));
                if recently_used {
                    continue;
                }
                if dry_run || fs::remove_file(&old_path).is_ok() {
                    pruned_count += 1;
                    pruned_bytes = pruned_bytes.saturating_add(sz);
                }
            }
        }
    }

    (pruned_count, pruned_bytes)
}

/// Execute disk healing across `root` and configured sibling Cargo workspaces.
pub fn heal_disk_space(root: &Path, cfg: &DiskHealConfig) -> DiskHealReport {
    let snapshot_before = snapshot_disk_health(root, cfg);
    let current_exe_canonical = std::env::current_exe()
        .ok()
        .and_then(|p| p.canonicalize().ok());

    let (temp_artifacts_pruned, temp_bytes_reclaimed) = prune_stale_temp_artifacts(cfg.dry_run);
    let low_pressure = snapshot_before.available_bytes < cfg.min_free_bytes;
    let critical_pressure = snapshot_before.available_bytes < cfg.critical_free_bytes;
    let emergency_pressure = snapshot_before.available_bytes < 8 * GIB;
    let targets = discover_cargo_targets(root, cfg.scan_sibling_repos);
    let mut targets_cleaned = Vec::new();
    let mut total_reclaimed_bytes = temp_bytes_reclaimed;

    for target_dir in targets {
        let active_build = is_target_actively_building(&target_dir);
        let summary = clean_single_target(
            &target_dir,
            cfg,
            current_exe_canonical.as_deref(),
            active_build,
            critical_pressure,
            emergency_pressure,
        );
        total_reclaimed_bytes = total_reclaimed_bytes.saturating_add(summary.reclaimed_bytes);
        targets_cleaned.push(summary);
    }

    if !cfg.dry_run && (cfg.prune_package_managers || low_pressure) {
        if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
            if cfg!(target_os = "macos") {
                for cache_dir in [
                    home.join("Library/Developer/Xcode/DerivedData"),
                    home.join("Library/Caches/org.swift.swiftpm"),
                ] {
                    if let Ok(entries) = fs::read_dir(&cache_dir) {
                        for entry in entries.flatten().take(MAX_DIR_ENTRIES) {
                            let p = entry.path();
                            if is_stale_since(
                                &p,
                                Duration::from_secs(cfg.stale_days.saturating_mul(86_400)),
                            ) || critical_pressure
                            {
                                let is_dir =
                                    entry.file_type().map(|ft| ft.is_dir()).unwrap_or(false);
                                let sz = if is_dir {
                                    dir_size_bounded(&p, 0)
                                } else {
                                    entry.metadata().map(|m| m.len()).unwrap_or(0)
                                };
                                let ok = if is_dir {
                                    fs::remove_dir_all(&p).is_ok()
                                } else {
                                    fs::remove_file(&p).is_ok()
                                };
                                if ok {
                                    total_reclaimed_bytes =
                                        total_reclaimed_bytes.saturating_add(sz);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if !cfg.dry_run && (cfg.prune_package_managers || critical_pressure) {
        if cfg!(target_os = "macos") {
            let _ = Command::new("xcrun")
                .args(["simctl", "delete", "unavailable"])
                .output();
            let _ = Command::new("xcrun")
                .args(["simctl", "runtime", "delete", "--notUsedSinceDays", "30"])
                .output();
            let _ = Command::new("tmutil")
                .args(["thinlocalsnapshots", "/", "21474836480", "4"])
                .output();
        }
        let _ = Command::new("pnpm").args(["store", "prune"]).output();
    }

    if !cfg.dry_run {
        let now = now_epoch_ms();
        let mut persisted = load_persisted_state(root);
        persisted.last_check_epoch_ms = now;
        persisted.last_heal_epoch_ms = Some(now);
        persisted.last_reclaimed_bytes = total_reclaimed_bytes;
        persisted.total_reclaimed_bytes = persisted
            .total_reclaimed_bytes
            .saturating_add(total_reclaimed_bytes);
        persisted.heal_cycles_executed = persisted.heal_cycles_executed.saturating_add(1);
        save_persisted_state(root, &persisted);
    }

    let snapshot_after = snapshot_disk_health(root, cfg);
    DiskHealReport {
        snapshot_before,
        snapshot_after,
        targets_cleaned,
        temp_artifacts_pruned,
        temp_bytes_reclaimed,
        total_reclaimed_bytes,
        dry_run: cfg.dry_run,
    }
}

pub fn daemon_disk_heal_config() -> DiskHealConfig {
    DiskHealConfig {
        scan_sibling_repos: true,
        ..DiskHealConfig::default()
    }
}

/// Opportunistic or daemon-loop disk healer gated by thresholds and adaptive cooldown.
/// Checks persisted cooldown and fast `df -k` BEFORE walking `target/` directories so idle daemons use ~0% CPU.
pub fn auto_heal_disk_if_needed(root: &Path, cfg: &DiskHealConfig) -> Option<DiskHealReport> {
    if std::env::var("BUILD_ID").is_ok() || std::env::var("CI").is_ok() {
        return None;
    }

    let now = now_epoch_ms();
    let persisted = load_persisted_state(root);
    let (available_bytes, _, _) = probe_disk_space(root).unwrap_or((u64::MAX, 0, 0));
    let cooldown_ms: u64 = if available_bytes < cfg.critical_free_bytes {
        300_000
    } else {
        900_000
    };

    if now.saturating_sub(persisted.last_check_epoch_ms) < cooldown_ms {
        return None;
    }

    let snapshot = snapshot_disk_health(root, cfg);
    let needs_heal = snapshot.available_bytes < cfg.min_free_bytes
        || snapshot.target_bytes_total > cfg.max_target_bytes.saturating_mul(2);
    if !needs_heal {
        let mut updated = persisted;
        updated.last_check_epoch_ms = now;
        save_persisted_state(root, &updated);
        return None;
    }

    Some(heal_disk_space(root, cfg))
}
#[cfg(test)]
mod tests {
    use super::*;

    fn unique_tmp(prefix: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!("{prefix}_{nanos}"))
    }

    #[test]
    fn test_discover_cargo_targets_includes_primary_and_siblings() {
        let parent = unique_tmp("ais_disk_healer_siblings");
        let repo_a = parent.join("repo_a");
        let repo_b = parent.join("repo_b");
        let non_cargo = parent.join("notes");
        let _ = fs::create_dir_all(repo_a.join("target"));
        let _ = fs::create_dir_all(repo_b.join("target"));
        let _ = fs::create_dir_all(non_cargo.join("target"));
        let _ = fs::write(repo_a.join("Cargo.toml"), "[package]\nname = \"a\"\n");
        let _ = fs::write(repo_b.join("Cargo.toml"), "[package]\nname = \"b\"\n");

        let found = discover_cargo_targets(&repo_a, true);
        assert_eq!(found.len(), 2);

        let only_primary = discover_cargo_targets(&repo_a, false);
        assert_eq!(only_primary.len(), 1);
        let _ = fs::remove_dir_all(&parent);
    }

    #[test]
    fn test_heal_disk_space_prunes_rcgu_and_incremental_cohorts() {
        let ws = unique_tmp("ais_disk_healer_prune");
        let deps = ws.join("target/debug/deps");
        let inc = ws.join("target/debug/incremental");
        let aux = ws.join("target/healer_check");
        let ra_dir = ws.join("target/rust-analyzer/debug/deps");
        let _ = fs::create_dir_all(&deps);
        let _ = fs::create_dir_all(inc.join("mycrate-aaaa1111"));
        let _ = fs::create_dir_all(inc.join("mycrate-bbbb2222"));
        let _ = fs::create_dir_all(&aux);
        let _ = fs::create_dir_all(&ra_dir);
        let _ = fs::write(ws.join("Cargo.toml"), "[package]\nname = \"ws\"\n");
        let _ = fs::write(deps.join("foo.rcgu.o"), vec![0u8; 4096]);
        let _ = fs::write(aux.join("blob.bin"), vec![0u8; 2048]);
        let _ = fs::write(ra_dir.join("libdb_macros.dylib"), vec![0u8; 512]);
        let _ = fs::write(inc.join("mycrate-aaaa1111/dep.bin"), vec![0u8; 1024]);
        let _ = fs::write(inc.join("mycrate-bbbb2222/dep.bin"), vec![0u8; 1024]);

        let cfg = DiskHealConfig {
            scan_sibling_repos: false,
            ..DiskHealConfig::default()
        };
        let report = heal_disk_space(&ws, &cfg);
        assert!(report.total_reclaimed_bytes >= 6144);
        assert!(!deps.join("foo.rcgu.o").exists());
        assert!(!aux.exists());
        assert!(ra_dir.join("libdb_macros.dylib").exists());
        let remaining_inc = fs::read_dir(&inc).map(|r| r.count()).unwrap_or(0);
        assert_eq!(remaining_inc, 1);
        let _ = fs::remove_dir_all(&ws);
    }
}
