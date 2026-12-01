//! AIS Modular Pallet Registry & `ais.yaml` Manifest Loader
//!
//! Separates universal, language-agnostic AIS core invariants (`Core`) from
//! domain-specific project pallets (`SovereignSrv`, `FreshCredit`, `Research`)
//! so business-model, fee, biometric, or host-infrastructure rules never leak
//! across unrelated repositories.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PalletKind {
    /// Universal agnostic engine (metrics, AST, taint, dedup, disk healer, lens, core ratchet)
    Core,
    /// Bare-metal sovereign server infrastructure & legal-entity isolation (`shigaki-srv`)
    SovereignSrv,
    /// Commercial fintech product, fee/unit-economics, & settlement rules (`freshcredit`)
    FreshCredit,
    /// Biometric, physiological, & statistical equivalence research (`tisming` / `research`)
    Research,
}

impl PalletKind {
    pub fn from_token(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "core" => Some(Self::Core),
            "sovereign-srv" | "sovereign_srv" | "shigaki-srv" | "shigaki_srv" | "server" => {
                Some(Self::SovereignSrv)
            }
            "freshcredit" | "product" | "fintech" => Some(Self::FreshCredit),
            "research" | "biometric" | "biometrics" | "tisming" => Some(Self::Research),
            _ => None,
        }
    }

    pub fn id(self) -> &'static str {
        match self {
            Self::Core => "core",
            Self::SovereignSrv => "sovereign-srv",
            Self::FreshCredit => "freshcredit",
            Self::Research => "research",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EntityMappingEntry {
    pub id: String,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub namespaces: Vec<String>,
    #[serde(default)]
    pub skins: Vec<String>,
    #[serde(default)]
    pub forbidden_keywords: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AisManifest {
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub pallets: Vec<String>,
    #[serde(default)]
    pub exclude: Vec<String>,
    #[serde(default)]
    pub rust_first_allowlist: Option<String>,
    #[serde(default)]
    pub shell_allowlist: Vec<String>,
    #[serde(default)]
    pub root_allow_files: Vec<String>,
    #[serde(default)]
    pub root_allow_dirs: Vec<String>,
    #[serde(default)]
    pub entity_isolation: Vec<EntityMappingEntry>,
    #[serde(default)]
    pub rules: BTreeMap<String, serde_yaml::Value>,
}

/// Convert a gitignore/YAML glob pattern (supporting `**`, `*`, `?`) into an anchored regex.
pub fn glob_to_regex_pattern(glob: &str) -> String {
    let norm = glob.trim().replace('\\', "/");
    let norm = norm.strip_prefix("./").unwrap_or(&norm);
    let mut re = String::from("^");
    let chars: Vec<char> = norm.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '*' && chars.get(i + 1) == Some(&'*') {
            if chars.get(i + 2) == Some(&'/') {
                re.push_str("(?:.*/)?");
                i += 3;
            } else {
                re.push_str(".*");
                i += 2;
            }
        } else if chars[i] == '*' {
            re.push_str("[^/]*");
            i += 1;
        } else if chars[i] == '?' {
            re.push_str("[^/]");
            i += 1;
        } else {
            let mut buf = [0u8; 4];
            let s = chars[i].encode_utf8(&mut buf);
            re.push_str(&regex::escape(s));
            i += 1;
        }
    }
    re.push('$');
    re
}

pub fn compile_manifest_excludes(root: &Path) -> Option<regex::RegexSet> {
    let manifest = load_manifest(root);
    if manifest.exclude.is_empty() {
        return None;
    }
    let patterns: Vec<String> = manifest
        .exclude
        .iter()
        .filter(|s| !s.trim().is_empty())
        .map(|g| glob_to_regex_pattern(g))
        .collect();
    regex::RegexSet::new(patterns).ok()
}

pub fn compile_shell_allowlist(root: &Path) -> Option<regex::RegexSet> {
    let manifest = load_manifest(root);
    if manifest.shell_allowlist.is_empty() {
        return None;
    }
    let patterns: Vec<String> = manifest
        .shell_allowlist
        .iter()
        .filter(|s| !s.trim().is_empty())
        .map(|g| glob_to_regex_pattern(g))
        .collect();
    regex::RegexSet::new(patterns).ok()
}

pub fn is_manifest_excluded(root: &Path, path: &Path, excludes: Option<&regex::RegexSet>) -> bool {
    let Some(set) = excludes else {
        return false;
    };
    let rel = path.strip_prefix(root).unwrap_or(path);
    let rel_str = rel.to_string_lossy().replace('\\', "/");
    set.is_match(&rel_str) || set.is_match(&format!("{rel_str}/"))
}

pub fn load_manifest(root: &Path) -> AisManifest {
    let path = root.join("ais.yaml");
    let Ok(raw) = fs::read_to_string(&path) else {
        return AisManifest::default();
    };
    serde_yaml::from_str::<AisManifest>(&raw).unwrap_or_default()
}

pub fn active_pallets(root: &Path) -> BTreeSet<PalletKind> {
    let mut set = BTreeSet::new();
    set.insert(PalletKind::Core);

    if let Ok(env_val) = std::env::var("AIS_PALLETS") {
        let lower = env_val.trim().to_ascii_lowercase();
        if lower == "all" || lower == "*" {
            set.insert(PalletKind::SovereignSrv);
            set.insert(PalletKind::FreshCredit);
            set.insert(PalletKind::Research);
            return set;
        }
        for tok in env_val.split(',') {
            if let Some(p) = PalletKind::from_token(tok) {
                set.insert(p);
            }
        }
    }

    let manifest = load_manifest(root);
    for tok in &manifest.pallets {
        if let Some(p) = PalletKind::from_token(tok) {
            set.insert(p);
        }
    }
    set
}

pub fn all_pallets() -> BTreeSet<PalletKind> {
    [
        PalletKind::Core,
        PalletKind::SovereignSrv,
        PalletKind::FreshCredit,
        PalletKind::Research,
    ]
    .into_iter()
    .collect()
}

pub fn is_pallet_active(root: &Path, pallet: PalletKind) -> bool {
    active_pallets(root).contains(&pallet)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_manifest_without_pallets_defaults_to_core_only() {
        let dir = std::env::temp_dir().join("ais_pallets_core_only_test");
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(&dir);
        let _ = fs::write(dir.join("ais.yaml"), "version: 1.0.0\nprofile: rust\n");
        let active = active_pallets(&dir);
        assert!(active.contains(&PalletKind::Core));
        assert!(!active.contains(&PalletKind::SovereignSrv));
        assert!(!active.contains(&PalletKind::FreshCredit));
        assert!(!active.contains(&PalletKind::Research));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_manifest_explicit_sovereign_srv_pallet_isolates_freshcredit_and_research() {
        let dir = std::env::temp_dir().join("ais_pallets_srv_test");
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(&dir);
        let _ = fs::write(
            dir.join("ais.yaml"),
            "version: 1.0.0\npallets:\n  - sovereign-srv\n",
        );
        let active = active_pallets(&dir);
        assert!(active.contains(&PalletKind::Core));
        assert!(active.contains(&PalletKind::SovereignSrv));
        assert!(!active.contains(&PalletKind::FreshCredit));
        assert!(!active.contains(&PalletKind::Research));
        let _ = fs::remove_dir_all(&dir);
    }
}
