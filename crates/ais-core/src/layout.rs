//! Repo-agnostic workspace layout resolver parsed from `ais.yaml` (`workspace_layout:`).

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Mutex, OnceLock};

#[derive(Debug, Clone)]
pub struct WorkspaceLayout {
    pub cache_dir_names: Vec<String>,
    pub source_roots: Vec<String>,
    pub inline_route_dirs: Vec<String>,
    pub api_route_markers: Vec<String>,
    pub web_route_markers: Vec<String>,
    pub edge_path_markers: Vec<String>,
    pub satellite_prefixes: Vec<String>,
    pub domain_prefixes: Vec<String>,
    pub product_domain_prefixes: Vec<String>,
    pub pnpm_workspace_roots: Vec<String>,
    pub native_test_dirs: Vec<String>,
    pub static_test_dirs: Vec<String>,
    pub hosted_env_vars: Vec<String>,
    pub cluster_rules: Vec<(String, String)>,
}

fn sv(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

impl Default for WorkspaceLayout {
    fn default() -> Self {
        Self {
            cache_dir_names: sv(&[".ais"]),
            source_roots: sv(&[
                "crates",
                "packages",
                "apps",
                "services",
                "contracts",
                "infra",
                "migrations",
                "e2e",
                "spec",
                "xtask",
                "scripts",
                "src",
                "lib",
                "cmd",
                "pkg",
                "code",
                "formal",
            ]),
            inline_route_dirs: Vec::new(),
            api_route_markers: sv(&["routes/v1/", "api/src/routes/", "/routes/", "/handlers/"]),
            web_route_markers: sv(&["src/routes/", "routes/"]),
            edge_path_markers: sv(&[
                "infra/terraform",
                "infra/gcp",
                "infra/scripts/",
                "/verify/",
                "/psi",
                "/ebpf",
                "native/",
            ]),
            satellite_prefixes: sv(&["services/", "satellites/"]),
            domain_prefixes: sv(&[
                "apps/",
                "services/",
                "crates/",
                "packages/",
                "infra/",
                "contracts/",
                "e2e/",
                "xtask/",
                "migrations/",
                "spec/",
                "docs/",
                "scripts/",
                "workspace-hack/",
                "code/",
                "formal/",
                "protocols/",
                ".github/",
            ]),
            product_domain_prefixes: sv(&[
                "crates/adapters/",
                "crates/agent/",
                "crates/engine-ports/",
            ]),
            pnpm_workspace_roots: Vec::new(),
            native_test_dirs: sv(&["native/tests"]),
            static_test_dirs: sv(&["tests"]),
            hosted_env_vars: sv(&["ENVIRONMENT", "APP_ENV", "NODE_ENV"]),
            cluster_rules: Vec::new(),
        }
    }
}

fn parse_yaml_lists(raw: &str) -> BTreeMap<String, Vec<String>> {
    let (mut in_l, mut key) = (false, None::<String>);
    let mut lists: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if t == "workspace_layout:" {
            in_l = true;
            key = None;
            continue;
        }
        if in_l && !line.starts_with(' ') && !line.starts_with('\t') {
            break;
        }
        if !in_l {
            continue;
        }
        if let Some(item) = t.strip_prefix("- ") {
            if let Some(ref k) = key {
                let c = item.trim().trim_matches('"').trim_matches('\'');
                if !c.is_empty() {
                    lists.entry(k.clone()).or_default().push(c.into());
                }
            }
        } else if let Some(k) = t.strip_suffix(':') {
            key = Some(k.trim().into());
        }
    }
    lists
}

fn set_ne(dst: &mut Vec<String>, val: Option<Vec<String>>) {
    if let Some(v) = val.filter(|x| !x.is_empty()) {
        *dst = v;
    }
}

impl WorkspaceLayout {
    #[must_use]
    pub fn for_root(root: &Path) -> std::sync::Arc<Self> {
        use std::sync::Arc;
        static CACHE: OnceLock<Mutex<BTreeMap<String, Arc<WorkspaceLayout>>>> = OnceLock::new();
        let canonical = crate::structure::find_workspace_root(root);
        let key = canonical.to_string_lossy().into_owned();
        let store = CACHE.get_or_init(|| Mutex::new(BTreeMap::new()));
        if let Ok(g) = store.lock() {
            if let Some(hit) = g.get(&key) {
                return Arc::clone(hit);
            }
        }
        let parsed = Arc::new(Self::parse_from_ais_yaml(&canonical));
        if let Ok(mut g) = store.lock() {
            if g.len() > 64 {
                g.clear();
            }
            g.insert(key, Arc::clone(&parsed));
        }
        parsed
    }

    #[must_use]
    pub fn default_arc() -> std::sync::Arc<Self> {
        static DEF: OnceLock<std::sync::Arc<WorkspaceLayout>> = OnceLock::new();
        std::sync::Arc::clone(DEF.get_or_init(|| std::sync::Arc::new(Self::default())))
    }

    #[must_use]
    pub fn cached_or_default() -> std::sync::Arc<Self> {
        Self::default_arc()
    }

    #[must_use]
    pub fn is_cache_dir_name(&self, name: &str) -> bool {
        name == ".ais" || self.cache_dir_names.iter().any(|c| c == name)
    }

    fn parse_from_ais_yaml(root: &Path) -> Self {
        let mut l = Self::default();
        let Ok(raw) = std::fs::read_to_string(root.join("ais.yaml")) else {
            return l;
        };
        for line in raw.lines() {
            if let Some(rest) = line.trim().strip_prefix("cache_file:") {
                let val = rest.trim().trim_matches('"').trim_matches('\'');
                if let Some(first) = val.split('/').next().filter(|s| s.starts_with('.')) {
                    if !l.cache_dir_names.iter().any(|c| c == first) {
                        l.cache_dir_names.push(first.into());
                    }
                }
            }
        }
        let mut m = parse_yaml_lists(&raw);
        for item in m.remove("cache_dir_names").unwrap_or_default() {
            if !l.cache_dir_names.iter().any(|c| c == &item) {
                l.cache_dir_names.push(item);
            }
        }
        set_ne(&mut l.source_roots, m.remove("source_roots"));
        if let Some(v) = m.remove("inline_route_dirs") {
            l.inline_route_dirs = v;
        }
        set_ne(&mut l.api_route_markers, m.remove("api_route_markers"));
        set_ne(&mut l.web_route_markers, m.remove("web_route_markers"));
        set_ne(&mut l.edge_path_markers, m.remove("edge_path_markers"));
        set_ne(&mut l.satellite_prefixes, m.remove("satellite_prefixes"));
        set_ne(&mut l.domain_prefixes, m.remove("domain_prefixes"));
        set_ne(
            &mut l.product_domain_prefixes,
            m.remove("product_domain_prefixes"),
        );
        if let Some(v) = m.remove("pnpm_workspace_roots") {
            l.pnpm_workspace_roots = v;
        }
        set_ne(&mut l.native_test_dirs, m.remove("native_test_dirs"));
        set_ne(&mut l.static_test_dirs, m.remove("static_test_dirs"));
        for item in m.remove("hosted_env_vars").unwrap_or_default() {
            if !l.hosted_env_vars.iter().any(|c| c == &item) {
                l.hosted_env_vars.push(item);
            }
        }
        for e in m.remove("cluster_rules").unwrap_or_default() {
            if let Some((p, g)) = e.split_once('=') {
                l.cluster_rules.push((p.trim().into(), g.trim().into()));
            }
        }
        l
    }
}
