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
    /// Multi-entity autonomous agent runtime, MCP, mail, & bandit telemetry (`agents`)
    Agents,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PalletDomain {
    Core,
    Product,
    Services,
}

impl PalletKind {
    #[must_use]
    pub fn domain(self) -> PalletDomain {
        match self {
            Self::Core => PalletDomain::Core,
            Self::FreshCredit | Self::Research => PalletDomain::Product,
            Self::SovereignSrv | Self::Agents => PalletDomain::Services,
        }
    }

    pub fn from_token(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "core" => Some(Self::Core),
            "sovereign-srv" | "sovereign_srv" | "shigaki-srv" | "shigaki_srv" | "server" => {
                Some(Self::SovereignSrv)
            }
            "freshcredit" | "product" | "fintech" => Some(Self::FreshCredit),
            "research" | "biometric" | "biometrics" | "tisming" => Some(Self::Research),
            "agents" | "agent" | "agent-service" => Some(Self::Agents),
            _ => None,
        }
    }

    pub fn is_compiled_in(self) -> bool {
        match self {
            Self::Core => true,
            Self::SovereignSrv => cfg!(feature = "pallet-sovereign-srv"),
            Self::FreshCredit => cfg!(feature = "pallet-freshcredit"),
            Self::Research => cfg!(feature = "pallet-research"),
            Self::Agents => cfg!(feature = "pallet-agents"),
        }
    }

    pub fn id(self) -> &'static str {
        match self {
            Self::Core => "core",
            Self::SovereignSrv => "sovereign-srv",
            Self::FreshCredit => "freshcredit",
            Self::Research => "research",
            Self::Agents => "agents",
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
pub struct BoundaryMatrixRule {
    pub id: String,
    pub path_glob: String,
    #[serde(default)]
    pub forbidden_substrings: Vec<String>,
    #[serde(default)]
    pub required_substrings: Vec<String>,
    #[serde(default)]
    pub severity: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct QualityGatesConfig {
    #[serde(default)]
    pub min_maintainability_index: Option<f64>,
    #[serde(default)]
    pub max_cyclomatic_complexity: Option<f64>,
    #[serde(default)]
    pub min_file_maintainability_index: Option<f64>,
    #[serde(default)]
    pub max_file_cyclomatic_complexity: Option<usize>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ModelsConfig {
    #[serde(default)]
    pub fast_tier: Option<String>,
    #[serde(default)]
    pub balanced_tier: Option<String>,
    #[serde(default)]
    pub deep_reasoning_tier: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RatchetConfig {
    #[serde(default)]
    pub baseline_path: Option<String>,
    #[serde(default)]
    pub strict_ci_mode: Option<bool>,
    #[serde(default)]
    pub min_maintainability_index: Option<f64>,
    #[serde(default)]
    pub target_maintainability_index_avg: Option<f64>,
    #[serde(default)]
    pub max_cyclomatic_complexity: Option<f64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TelemetryConfig {
    #[serde(default)]
    pub log_source: Option<String>,
    #[serde(default)]
    pub runtime_panic_rule: Option<String>,
    #[serde(default)]
    pub runtime_error_rule: Option<String>,
    #[serde(default)]
    pub prometheus_url: Option<String>,
    #[serde(default)]
    pub posthog_project_id: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ThemeConfig {
    #[serde(default)]
    pub token_source: Option<String>,
    #[serde(default)]
    pub compiled_css: Option<String>,
    #[serde(default)]
    pub tailwind_config: Option<String>,
    #[serde(default)]
    pub template_dirs: Vec<String>,
    #[serde(default)]
    pub js_dirs: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TechStackConfig {
    #[serde(default)]
    pub approved_vendors: Vec<String>,
    #[serde(default)]
    pub banned_technologies: Vec<String>,
    #[serde(default)]
    pub retired_models: Vec<String>,
    #[serde(default)]
    pub retired_hardware: Vec<String>,
    #[serde(default)]
    pub watched_docs: Vec<String>,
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
    pub boundary_matrix: Vec<BoundaryMatrixRule>,
    #[serde(default)]
    pub quality_gates: Option<QualityGatesConfig>,
    #[serde(default)]
    pub models: Option<ModelsConfig>,
    #[serde(default)]
    pub ratchet: Option<RatchetConfig>,
    #[serde(default)]
    pub telemetry: Option<TelemetryConfig>,
    #[serde(default)]
    pub theme: Option<ThemeConfig>,
    #[serde(default)]
    pub tech_stack: Option<TechStackConfig>,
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

fn compile_glob_list(globs: &[String]) -> Option<regex::RegexSet> {
    if globs.is_empty() {
        return None;
    }
    let patterns: Vec<String> = globs
        .iter()
        .filter(|s| !s.trim().is_empty())
        .map(|g| glob_to_regex_pattern(g))
        .collect();
    regex::RegexSet::new(patterns).ok()
}

pub fn compile_manifest_excludes(root: &Path) -> Option<regex::RegexSet> {
    compile_glob_list(&load_manifest(root).exclude)
}

pub fn compile_shell_allowlist(root: &Path) -> Option<regex::RegexSet> {
    compile_glob_list(&load_manifest(root).shell_allowlist)
}

pub fn is_manifest_excluded(root: &Path, path: &Path, excludes: Option<&regex::RegexSet>) -> bool {
    let Some(set) = excludes else {
        return false;
    };
    let rel = path.strip_prefix(root).unwrap_or(path);
    let rel_str = rel.to_string_lossy().replace('\\', "/");
    set.is_match(&rel_str) || set.is_match(&format!("{rel_str}/"))
}

pub fn load_manifest_checked(root: &Path) -> Result<AisManifest, String> {
    let path = root.join("ais.yaml");
    if !path.is_file() {
        return Ok(AisManifest::default());
    }
    let raw = fs::read_to_string(&path).map_err(|e| format!("ais.yaml read error: {e}"))?;
    serde_yaml::from_str::<AisManifest>(&raw).map_err(|e| format!("ais.yaml parse error: {e}"))
}

pub fn load_manifest(root: &Path) -> AisManifest {
    load_manifest_checked(root).unwrap_or_default()
}

pub fn active_pallets(root: &Path) -> BTreeSet<PalletKind> {
    let mut set = BTreeSet::new();
    set.insert(PalletKind::Core);

    if let Ok(env_val) = std::env::var("AIS_PALLETS") {
        let lower = env_val.trim().to_ascii_lowercase();
        if lower == "all" || lower == "*" {
            for p in all_pallets() {
                if p.is_compiled_in() {
                    set.insert(p);
                }
            }
            return set;
        }
        for tok in env_val.split(',') {
            if let Some(p) = PalletKind::from_token(tok) {
                if p.is_compiled_in() {
                    set.insert(p);
                }
            }
        }
    }
    let manifest = load_manifest(root);
    for tok in &manifest.pallets {
        if let Some(p) = PalletKind::from_token(tok) {
            if p.is_compiled_in() {
                set.insert(p);
            }
        }
    }
    set
}

#[must_use]
pub fn is_sovereign_managed_root(root: &Path) -> bool {
    root == Path::new(".") || root.join("ais.yaml").is_file()
}

pub fn all_pallets() -> BTreeSet<PalletKind> {
    [
        PalletKind::Core,
        PalletKind::SovereignSrv,
        PalletKind::FreshCredit,
        PalletKind::Research,
        PalletKind::Agents,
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
        assert_eq!(
            active.contains(&PalletKind::SovereignSrv),
            cfg!(feature = "pallet-sovereign-srv")
        );
        assert!(!active.contains(&PalletKind::FreshCredit));
        assert!(!active.contains(&PalletKind::Research));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_manifest_float_ccn_gate_parses_and_bad_yaml_fails_checked() {
        let dir = std::env::temp_dir().join("ais_pallets_float_ccn_test");
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(&dir);
        let _ = fs::write(
            dir.join("ais.yaml"),
            "pallets:\n  - research\nquality_gates:\n  min_maintainability_index: 65.0\n  max_cyclomatic_complexity: 15.0\n",
        );
        let parsed = load_manifest_checked(&dir).expect("float max_ccn must parse");
        assert_eq!(parsed.pallets, vec!["research".to_string()]);
        assert_eq!(
            parsed
                .quality_gates
                .as_ref()
                .and_then(|q| q.max_cyclomatic_complexity),
            Some(15.0)
        );
        let _ = fs::write(dir.join("ais.yaml"), "pallets: [unclosed\n");
        assert!(load_manifest_checked(&dir).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
