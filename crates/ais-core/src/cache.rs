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
    let canonical_root = crate::structure::find_workspace_root(root);
    if let Ok(dir) = std::env::var("AIS_CACHE_DIR") {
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
                    if dir_path.is_dir() {
                        return dir_path.join("ais_layer_cache.json");
                    }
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
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedFileMetrics {
    pub hash: u64,
    pub ccn: usize,
    pub mi: f64,
    pub loc: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedFileCohesion {
    pub hash: u64,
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
    pub metrics: BTreeMap<String, CachedFileMetrics>,
    pub cohesion: BTreeMap<String, CachedFileCohesion>,
    pub fingerprints: BTreeMap<String, CachedFileFingerprints>,
    pub cached_opportunities: Option<(u64, OpportunityScanReport)>,
}

pub fn compute_content_hash(s: &str) -> u64 {
    debug_assert!(s.is_char_boundary(0), "char boundary valid");
    debug_assert!(s.len() < 100_000_000, "string bounded");
    let mut hasher = DefaultHasher::new();
    s.hash(&mut hasher);
    hasher.finish()
}

/// Computes a self-invalidating content-addressed fingerprint across ais-core engine & workspace manifest
pub fn compute_engine_fingerprint(root: &Path) -> u64 {
    let mut hasher = DefaultHasher::new();
    env!("CARGO_PKG_VERSION").hash(&mut hasher);
    crate::AIS_SOURCE_MERKLE_HEX.hash(&mut hasher);
    include_str!("metrics.rs").hash(&mut hasher);
    include_str!("cohesion.rs").hash(&mut hasher);
    include_str!("dedup.rs").hash(&mut hasher);
    include_str!("entity_isolation.rs").hash(&mut hasher);
    if let Ok(manifest) = std::fs::read_to_string(root.join("ais.yaml")) {
        manifest.hash(&mut hasher);
    }
    let src_dir = root.join("crates/ais-core/src");
    if src_dir.is_dir() {
        let mut paths: Vec<std::path::PathBuf> = walkdir::WalkDir::new(&src_dir)
            .into_iter()
            .filter_map(Result::ok)
            .filter(|e| e.file_type().is_file())
            .map(|e| e.into_path())
            .filter(|p| p.extension().is_some_and(|e| e == "rs"))
            .collect();
        paths.sort();
        for p in paths {
            if let Ok(content) = std::fs::read_to_string(&p) {
                p.strip_prefix(&src_dir)
                    .unwrap_or(&p)
                    .to_string_lossy()
                    .hash(&mut hasher);
                content.hash(&mut hasher);
            }
        }
    }
    hasher.finish()
}

pub fn load_layer_cache(root: &Path, engine_fingerprint: u64) -> AisLayerCache {
    let cache_path = resolve_layer_cache_path(root);
    if let Ok(content) = std::fs::read_to_string(&cache_path) {
        if let Ok(cache) = serde_json::from_str::<AisLayerCache>(&content) {
            if cache.engine_fingerprint == engine_fingerprint {
                return cache;
            }
        }
    }
    AisLayerCache {
        engine_fingerprint,
        ..Default::default()
    }
}

fn atomic_write_bytes(dest: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let parent = match dest.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    std::fs::create_dir_all(parent)?;
    let fname = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("ais_cache");
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = parent.join(format!(".{fname}.{}.{nanos}.tmp", std::process::id()));
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)?;
    let write_res = f.write_all(bytes).and_then(|()| f.sync_all());
    drop(f);
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&tmp, dest) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Ok(dir) = std::fs::File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

pub fn save_layer_cache(root: &Path, cache: &AisLayerCache) {
    let cache_path = resolve_layer_cache_path(root);
    if let Ok(json) = serde_json::to_string(cache) {
        let _ = atomic_write_bytes(&cache_path, json.as_bytes());
    }
}
