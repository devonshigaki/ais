//! Incremental Content-Hash Scanner & Layer Cache Engine
//!
//! Provides Docker-layer-style content-addressed caching for:
//! 1. File metrics (CCN, Maintainability Index, LOC)
//! 2. Structural cohesion (LCOM4 class and struct components)
//! 3. Subroutine fingerprints (64-permutation MinHash signatures)
//! 4. Scanner findings and opportunity reports

use crate::cohesion::StructCohesion;
use crate::dedup::FunctionFingerprint;
use crate::findings::Finding;
use crate::opportunities::OpportunityScanReport;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::path::Path;

pub const DEFAULT_CACHE_FILE: &str = ".ais/cache/ais_scanner_cache.json";
pub const AIS_LAYER_CACHE_FILE: &str = ".ais/cache/ais_layer_cache.json";

/// Resolve the active layer-cache file path anchored at the canonical workspace root,
/// honoring `AIS_CACHE_DIR` or `ais.yaml` `cache_dir:`/`cache_file:` before falling back to `.ais/cache`.
pub fn resolve_layer_cache_path(root: &Path) -> std::path::PathBuf {
    let env_dir = std::env::var("AIS_CACHE_DIR").ok();
    resolve_layer_cache_path_with_override(root, env_dir.as_deref())
}

pub fn resolve_layer_cache_path_with_override(
    root: &Path,
    env_override: Option<&str>,
) -> std::path::PathBuf {
    let canonical_root = crate::structure::find_workspace_root(root);
    if let Some(dir) = env_override {
        let trimmed = dir.trim();
        if !trimmed.is_empty() {
            let candidate = Path::new(trimmed);
            let base = if candidate.is_absolute() {
                candidate.to_path_buf()
            } else {
                canonical_root.join(candidate)
            };
            return base.join("ais_layer_cache.json");
        }
    }
    if let Ok(cfg) = std::fs::read_to_string(canonical_root.join("ais.yaml")) {
        for line in cfg.lines() {
            let t = line.trim();
            if let Some(rest) = t
                .strip_prefix("cache_dir:")
                .or_else(|| t.strip_prefix("cache_file:"))
            {
                let rel = rest.trim().trim_matches(['"', '\'']);
                let dir_rel = if t.starts_with("cache_dir:") {
                    Path::new(rel)
                } else {
                    Path::new(rel).parent().unwrap_or_else(|| Path::new(""))
                };
                if !dir_rel.as_os_str().is_empty() {
                    let dir_path = canonical_root.join(dir_rel);
                    return dir_path.join("ais_layer_cache.json");
                }
            }
        }
    }
    canonical_root.join(AIS_LAYER_CACHE_FILE)
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ScannerCache {
    pub rules_count: usize,
    pub scanner_fingerprint: u64,
    pub entries: BTreeMap<String, CacheEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheEntry {
    pub hash: u64,
    #[serde(default)]
    pub size_bytes: u64,
    #[serde(default)]
    pub mtime_ns: u128,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedFileMetrics {
    pub hash: u64,
    #[serde(default)]
    pub size_bytes: u64,
    #[serde(default)]
    pub mtime_ns: u128,
    pub ccn: usize,
    pub mi: f64,
    pub loc: usize,
    #[serde(default)]
    pub top_line: usize,
    #[serde(default)]
    pub top_sym: Option<String>,
    #[serde(default)]
    pub top_hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedFileCohesion {
    pub hash: u64,
    #[serde(default)]
    pub size_bytes: u64,
    #[serde(default)]
    pub mtime_ns: u128,
    pub structs: Vec<StructCohesion>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedFileFingerprints {
    pub hash: u64,
    pub fingerprints: Vec<FunctionFingerprint>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AisLayerCache {
    pub engine_fingerprint: u64,
    #[serde(default)]
    pub cache_saved_ns: u128,
    pub metrics: BTreeMap<String, CachedFileMetrics>,
    pub cohesion: BTreeMap<String, CachedFileCohesion>,
    pub fingerprints: BTreeMap<String, CachedFileFingerprints>,
    #[serde(default)]
    pub ast_findings: BTreeMap<String, CacheEntry>,
    #[serde(default)]
    pub p10_findings: BTreeMap<String, CacheEntry>,
    #[serde(default)]
    pub boundary_findings: BTreeMap<String, CacheEntry>,
    pub cached_opportunities: Option<(u64, OpportunityScanReport)>,
    #[serde(default)]
    pub cached_rust_health: Option<(u64, crate::RustHealthReport)>,
    #[serde(default)]
    pub cached_taint: Option<(u64, Vec<Finding>)>,
    #[serde(default)]
    pub cached_test_gaps: Option<(u64, usize, crate::test_gaps::TestGapAnalysisReport)>,
    #[serde(default)]
    pub cached_coverage_bleed: Option<(u64, crate::coverage_bleed::ConstructCoverageReport)>,
    #[serde(default)]
    pub cached_structure: Option<(u64, crate::structure::StructureScanReport)>,
    #[serde(default)]
    pub cached_discovery: Option<(u64, crate::discovery::CodebaseDiscoveryPlan)>,
    #[serde(default)]
    pub cached_ui_closure: Option<(u64, crate::ui_closure::UiAuditReport)>,
}

/// Process-local TTL-memoized `(rel_path, size_bytes, mtime_ns)` digest across all canonical workspace files.
/// Uses a short 1.5s TTL so single CLI invocations compute once while long-lived `ais serve` / `ais mcp`
/// daemons always observe recent filesystem edits.
pub fn workspace_stat_digest(root: &Path) -> u64 {
    static DIGEST_MEM: std::sync::LazyLock<
        std::sync::Mutex<std::collections::HashMap<std::path::PathBuf, (std::time::Instant, u64)>>,
    > = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    let canonical = crate::structure::find_workspace_root(root);
    let skip_ttl = cfg!(test);
    if !skip_ttl {
        if let Ok(g) = DIGEST_MEM.lock() {
            if let Some(&(ts, h)) = g.get(&canonical) {
                if ts.elapsed() < std::time::Duration::from_millis(1500) {
                    return h;
                }
            }
        }
    }
    let inv = crate::structure::WorkspaceInventory::discover(&canonical);
    let manifest_excludes = crate::pallets::compile_manifest_excludes(&canonical);
    let mut files = inv.collect_canonical_files(&canonical);
    files.sort();
    let mut hasher = DefaultHasher::new();
    for p in &files {
        if crate::pallets::is_manifest_excluded(&canonical, p, manifest_excludes.as_ref()) {
            continue;
        }
        p.strip_prefix(&canonical).unwrap_or(p).hash(&mut hasher);
        if let Some((sz, ns)) = stat_file_sig(p) {
            sz.hash(&mut hasher);
            ns.hash(&mut hasher);
        }
    }
    let h = hasher.finish();
    if !skip_ttl {
        if let Ok(mut g) = DIGEST_MEM.lock() {
            if g.len() >= 64 {
                g.clear();
            }
            g.insert(canonical, (std::time::Instant::now(), h));
        }
    }
    h
}

#[inline]
pub fn now_unix_ns() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos())
}

#[inline]
pub fn stat_file_sig(path: &Path) -> Option<(u64, u128)> {
    let m = std::fs::metadata(path).ok()?;
    let ns = m
        .modified()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_nanos();
    Some((m.len(), ns))
}

/// Racy-safe stat-cache predicate (per Git racy-git specification):
/// A stat match is trusted without reading file bytes only when the file's
/// mtime is strictly older than `cache_saved_ns`.
#[inline]
pub fn is_stat_fresh(
    entry_size: u64,
    entry_mtime_ns: u128,
    cur_size: u64,
    cur_mtime_ns: u128,
    cache_saved_ns: u128,
) -> bool {
    cache_saved_ns > 0
        && entry_size == cur_size
        && entry_mtime_ns == cur_mtime_ns
        && cur_mtime_ns < cache_saved_ns
}

pub fn compute_content_hash(s: &str) -> u64 {
    debug_assert!(s.is_char_boundary(0), "char boundary valid");
    debug_assert!(s.len() < 100_000_000, "string bounded");
    let mut hasher = DefaultHasher::new();
    s.hash(&mut hasher);
    hasher.finish()
}

fn static_base_engine_fingerprint() -> u64 {
    static BASE: std::sync::LazyLock<u64> = std::sync::LazyLock::new(|| {
        let mut hasher = DefaultHasher::new();
        env!("CARGO_PKG_VERSION").hash(&mut hasher);
        crate::AIS_SOURCE_MERKLE_HEX.hash(&mut hasher);
        include_str!("metrics.rs").hash(&mut hasher);
        include_str!("cohesion.rs").hash(&mut hasher);
        include_str!("dedup.rs").hash(&mut hasher);
        include_str!("entity_isolation.rs").hash(&mut hasher);
        include_str!("opportunities.rs").hash(&mut hasher);
        include_str!("flame_profile.rs").hash(&mut hasher);
        include_str!("boundary_rules/clean_separation_w103.rs").hash(&mut hasher);
        include_str!("boundary_rules/clean_separation_w104.rs").hash(&mut hasher);
        include_str!("boundary_rules/clean_separation_w105.rs").hash(&mut hasher);
        include_str!("boundary_rules/clean_separation_w106.rs").hash(&mut hasher);
        include_str!("boundary_rules/clean_separation_w107.rs").hash(&mut hasher);
        include_str!("boundary_rules/clean_separation_w108.rs").hash(&mut hasher);
        include_str!("boundary_rules/clean_separation_w109.rs").hash(&mut hasher);
        include_str!("boundary_rules/clean_separation_w110.rs").hash(&mut hasher);
        include_str!("boundary_rules/clean_separation_w111.rs").hash(&mut hasher);
        include_str!("boundary_rules/clean_separation_w112.rs").hash(&mut hasher);
        include_str!("boundary_rules/clean_separation_w113.rs").hash(&mut hasher);
        include_str!("boundary_rules/clean_separation_w114.rs").hash(&mut hasher);
        include_str!("boundary_rules/clean_separation_w115.rs").hash(&mut hasher);
        include_str!("boundary_rules/clean_separation_w116.rs").hash(&mut hasher);
        include_str!("boundary_rules/clean_separation_w117.rs").hash(&mut hasher);
        include_str!("boundary_rules/clean_separation_w118.rs").hash(&mut hasher);
        include_str!("boundary_rules/clean_separation_w119.rs").hash(&mut hasher);
        include_str!("boundary_rules/clean_separation_w120.rs").hash(&mut hasher);
        include_str!("boundary_rules/clean_separation_w122.rs").hash(&mut hasher);
        include_str!("boundary_rules/clean_separation_w123.rs").hash(&mut hasher);
        hasher.finish()
    });
    *BASE
}

/// Computes a self-invalidating content-addressed fingerprint across ais-core engine & workspace manifest
pub fn compute_engine_fingerprint(root: &Path) -> u64 {
    let mut hasher = DefaultHasher::new();
    static_base_engine_fingerprint().hash(&mut hasher);
    if let Ok(manifest) = std::fs::read_to_string(root.join("ais.yaml")) {
        manifest.hash(&mut hasher);
    }
    hasher.finish()
}

type ProcessLayerCacheMap =
    std::collections::HashMap<std::path::PathBuf, (Option<(u64, u128)>, AisLayerCache)>;

fn process_layer_cache() -> &'static std::sync::Mutex<ProcessLayerCacheMap> {
    static MEM: std::sync::LazyLock<std::sync::Mutex<ProcessLayerCacheMap>> =
        std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    &MEM
}

fn warn_cache_write_once(cache_path: &Path, err: &std::io::Error) {
    static WARNED: std::sync::LazyLock<
        std::sync::Mutex<std::collections::HashSet<std::path::PathBuf>>,
    > = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashSet::new()));
    let should_warn = WARNED
        .lock()
        .map(|mut s| s.insert(cache_path.to_path_buf()))
        .unwrap_or(true);
    if should_warn {
        eprintln!(
            "ais cache warning: failed atomic write to {}: {err}",
            cache_path.display()
        );
    }
}

fn merge_layer_cache_into(dst: &mut AisLayerCache, src: &AisLayerCache) {
    if dst.engine_fingerprint != src.engine_fingerprint {
        *dst = src.clone();
        return;
    }
    for (k, v) in &src.metrics {
        dst.metrics.insert(k.clone(), v.clone());
    }
    for (k, v) in &src.cohesion {
        dst.cohesion.insert(k.clone(), v.clone());
    }
    for (k, v) in &src.fingerprints {
        dst.fingerprints.insert(k.clone(), v.clone());
    }
    for (k, v) in &src.ast_findings {
        dst.ast_findings.insert(k.clone(), v.clone());
    }
    for (k, v) in &src.p10_findings {
        dst.p10_findings.insert(k.clone(), v.clone());
    }
    for (k, v) in &src.boundary_findings {
        dst.boundary_findings.insert(k.clone(), v.clone());
    }
    if src.cached_opportunities.is_some() {
        dst.cached_opportunities = src.cached_opportunities.clone();
    }
    if src.cached_rust_health.is_some() {
        dst.cached_rust_health = src.cached_rust_health.clone();
    }
    if src.cached_taint.is_some() {
        dst.cached_taint = src.cached_taint.clone();
    }
    if src.cached_test_gaps.is_some() {
        dst.cached_test_gaps = src.cached_test_gaps.clone();
    }
    if src.cached_coverage_bleed.is_some() {
        dst.cached_coverage_bleed = src.cached_coverage_bleed.clone();
    }
    if src.cached_structure.is_some() {
        dst.cached_structure = src.cached_structure.clone();
    }
    if src.cached_discovery.is_some() {
        dst.cached_discovery = src.cached_discovery.clone();
    }
    if src.cached_ui_closure.is_some() {
        dst.cached_ui_closure = src.cached_ui_closure.clone();
    }
}

fn batch_state() -> &'static std::sync::Mutex<(usize, std::collections::HashSet<std::path::PathBuf>)>
{
    static BATCH: std::sync::LazyLock<
        std::sync::Mutex<(usize, std::collections::HashSet<std::path::PathBuf>)>,
    > = std::sync::LazyLock::new(|| std::sync::Mutex::new((0, std::collections::HashSet::new())));
    &BATCH
}

/// RAII guard coalescing all mid-command `save_layer_cache` updates into a single
/// advisory-`flock`-merged atomic write on drop (eliminating 8/9ths of disk I/O).
pub struct LayerCacheBatchGuard {
    root: std::path::PathBuf,
}

impl LayerCacheBatchGuard {
    #[must_use]
    pub fn enter(root: &Path) -> Self {
        if let Ok(mut g) = batch_state().lock() {
            g.0 = g.0.saturating_add(1);
        }
        Self {
            root: crate::structure::find_workspace_root(root),
        }
    }
}

impl Drop for LayerCacheBatchGuard {
    fn drop(&mut self) {
        let should_flush = if let Ok(mut g) = batch_state().lock() {
            g.0 = g.0.saturating_sub(1);
            g.0 == 0
        } else {
            true
        };
        if should_flush {
            flush_dirty_layer_caches(Some(&self.root));
        }
    }
}

fn prune_stale_deleted_keys(root: &Path, cache: &mut AisLayerCache) {
    cache.metrics.retain(|k, _| root.join(k).exists());
    cache.cohesion.retain(|k, _| root.join(k).exists());
    cache.fingerprints.retain(|k, _| root.join(k).exists());
    cache.ast_findings.retain(|k, _| root.join(k).exists());
    cache.p10_findings.retain(|k, _| root.join(k).exists());
    cache
        .boundary_findings
        .retain(|k, _| k.starts_with("__layout__") || root.join(k).exists());
}

fn write_layer_cache_flocked(root: &Path, cache_path: &Path, local: &AisLayerCache) {
    if let Some(parent) = cache_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let lock_path = cache_path.with_extension("lock");
    let lock_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .ok();
    #[allow(clippy::incompatible_msrv)]
    if let Some(ref lf) = lock_file {
        let _ = lf.lock();
    }
    let mut disk = std::fs::read_to_string(cache_path)
        .ok()
        .and_then(|c| serde_json::from_str::<AisLayerCache>(&c).ok())
        .filter(|c| c.engine_fingerprint == local.engine_fingerprint)
        .unwrap_or_else(|| AisLayerCache {
            engine_fingerprint: local.engine_fingerprint,
            ..Default::default()
        });
    merge_layer_cache_into(&mut disk, local);
    prune_stale_deleted_keys(root, &mut disk);
    disk.cache_saved_ns = now_unix_ns();
    if let Ok(json) = serde_json::to_string(&disk) {
        if let Err(err) = crate::singleton::atomic_write_bytes(cache_path, json.as_bytes()) {
            warn_cache_write_once(cache_path, &err);
        }
    }
    #[allow(clippy::incompatible_msrv)]
    if let Some(ref lf) = lock_file {
        let _ = lf.unlock();
    }
}

/// Flushes all dirty coalesced layer-cache entries under companion `ais_layer_cache.lock`.
pub fn flush_dirty_layer_caches(root_hint: Option<&Path>) {
    let dirty_paths: Vec<std::path::PathBuf> = if let Ok(mut g) = batch_state().lock() {
        g.1.drain().collect()
    } else {
        return;
    };
    if dirty_paths.is_empty() {
        return;
    }
    for cache_path in dirty_paths {
        let snapshot = process_layer_cache()
            .lock()
            .ok()
            .and_then(|g| g.get(&cache_path).map(|(_, c)| c.clone()));
        if let Some(snap) = snapshot {
            let root = root_hint
                .map(crate::structure::find_workspace_root)
                .unwrap_or_else(|| {
                    cache_path
                        .parent()
                        .and_then(|p| p.parent())
                        .and_then(|p| p.parent())
                        .unwrap_or_else(|| Path::new("."))
                        .to_path_buf()
                });
            write_layer_cache_flocked(&root, &cache_path, &snap);
            if let Ok(mut g) = process_layer_cache().lock() {
                if let Some(entry) = g.get_mut(&cache_path) {
                    entry.0 = stat_file_sig(&cache_path);
                }
            }
        }
    }
}

pub fn load_layer_cache(root: &Path, engine_fingerprint: u64) -> AisLayerCache {
    let cache_path = resolve_layer_cache_path(root);
    let disk_sig = stat_file_sig(&cache_path);
    if let Ok(guard) = process_layer_cache().lock() {
        if let Some((cached_sig, hit)) = guard.get(&cache_path) {
            if hit.engine_fingerprint == engine_fingerprint && *cached_sig == disk_sig {
                return hit.clone();
            }
        }
    }
    let loaded = std::fs::read_to_string(&cache_path)
        .ok()
        .and_then(|c| serde_json::from_str::<AisLayerCache>(&c).ok())
        .filter(|c| c.engine_fingerprint == engine_fingerprint)
        .unwrap_or_else(|| AisLayerCache {
            engine_fingerprint,
            ..Default::default()
        });
    if let Ok(mut guard) = process_layer_cache().lock() {
        guard.insert(cache_path, (disk_sig, loaded.clone()));
    }
    loaded
}

fn mark_cache_path_dirty_if_batched(cache_path: &Path) -> bool {
    if let Ok(mut bg) = batch_state().lock() {
        if bg.0 > 0 {
            bg.1.insert(cache_path.to_path_buf());
            return true;
        }
    }
    false
}

pub fn save_layer_cache(root: &Path, cache: &AisLayerCache) {
    let canonical_root = crate::structure::find_workspace_root(root);
    let cache_path = resolve_layer_cache_path(&canonical_root);
    let save_ts = now_unix_ns();
    let merged = if let Ok(mut guard) = process_layer_cache().lock() {
        let entry = guard.entry(cache_path.clone()).or_insert_with(|| {
            let sig = stat_file_sig(&cache_path);
            let disk = std::fs::read_to_string(&cache_path)
                .ok()
                .and_then(|c| serde_json::from_str::<AisLayerCache>(&c).ok())
                .filter(|c| c.engine_fingerprint == cache.engine_fingerprint)
                .unwrap_or_else(|| AisLayerCache {
                    engine_fingerprint: cache.engine_fingerprint,
                    ..Default::default()
                });
            (sig, disk)
        });
        merge_layer_cache_into(&mut entry.1, cache);
        entry.1.cache_saved_ns = save_ts;
        entry.1.clone()
    } else {
        let mut c = cache.clone();
        c.cache_saved_ns = save_ts;
        c
    };
    if !mark_cache_path_dirty_if_batched(&cache_path) {
        write_layer_cache_flocked(&canonical_root, &cache_path, &merged);
        if let Ok(mut guard) = process_layer_cache().lock() {
            if let Some(entry) = guard.get_mut(&cache_path) {
                entry.0 = stat_file_sig(&cache_path);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn save_layer_cache_unions_concurrent_layer_updates() {
        let tmp = std::env::temp_dir().join(format!("ais_cache_union_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let fp = 42u64;
        let mut c1 = AisLayerCache {
            engine_fingerprint: fp,
            ..Default::default()
        };
        c1.metrics.insert(
            "a.rs".into(),
            CachedFileMetrics {
                hash: 1,
                size_bytes: 100,
                mtime_ns: 1,
                ccn: 3,
                mi: 90.0,
                loc: 10,
                top_line: 0,
                top_sym: None,
                top_hint: None,
            },
        );
        save_layer_cache(&tmp, &c1);
        let mut c2 = AisLayerCache {
            engine_fingerprint: fp,
            ..Default::default()
        };
        c2.boundary_findings.insert(
            "b.rs".into(),
            CacheEntry {
                hash: 2,
                size_bytes: 200,
                mtime_ns: 1,
                findings: Vec::new(),
            },
        );
        save_layer_cache(&tmp, &c2);
        let reloaded = load_layer_cache(&tmp, fp);
        let _ = std::fs::remove_dir_all(&tmp);
        assert!(reloaded.metrics.contains_key("a.rs"));
        assert!(reloaded.boundary_findings.contains_key("b.rs"));
        assert!(is_stat_fresh(10, 100, 10, 100, 101));
        assert!(!is_stat_fresh(10, 100, 10, 100, 100));
        assert!(!is_stat_fresh(10, 100, 10, 101, 100));
        assert!(!is_stat_fresh(10, 100, 11, 100, 200));
    }
}
