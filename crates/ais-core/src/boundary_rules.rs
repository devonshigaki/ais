//! Clean Codebase Separation, K8s PodSecurity, HPKE, & Autoresearch Boundary Scanners
//!
//! Enforces pallet-scoped architectural isolation and zero-bypass autoresearch invariants:
//! - Core: K8S-PSS-001, K8S-002, SEC-HPKE-001, AUTO-SANDBOX-001, AUTO-HONEST-001, AIS-FORK-001
//! - SovereignSrv: SRV-APP-001, SRV-CNI-001, SRV-CRON-001
//! - FreshCredit: FC-GINA-001, FC-PORTABLE-001, FC-MEDIA-001
//! - Research: RES-CUSTODY-001

use crate::findings::{Confidence, Finding, Severity};
use crate::pallets::{active_pallets, load_manifest, PalletKind};
use crate::structure::WorkspaceInventory;
use regex::Regex;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

pub(crate) use clean_separation::strip_rust_line_comments_quote_aware;

static MUTABLE_K8S_IMG_RE: LazyLock<Regex> = LazyLock::new(|| {
    match Regex::new(
        r#"(?i)image:\s*['"]?(?:docker\.io/)?(?:library/|hashicorp/|cloudflare/|pgbouncer/|calcom/|documenso/|twentycrm/|sablierapp/|tursodatabase/|cgr\.dev/[^/\s]+/)?(?:busybox|nginx|redis|postgres|alpine|velero|fluent|prom|grafana|vault|cloudflared|traefik|pgbouncer|cal\.com|documenso|twenty|sablier|libsql-server|minio)[^@\s"']*:[\w.\-]+['"]?"#,
    ) {
        Ok(r) => r,
        Err(_) => unreachable!(),
    }
});

static HARDCODED_HOLDOUT_SEED_RE: LazyLock<Regex> = LazyLock::new(|| {
    match Regex::new(
        r#"(?m)(?:val_users|vault_users)\s*=\s*_gen_cohort\([^)]*(?:seed\s*=\s*\d+|,\s*\d+\s*\))"#,
    ) {
        Ok(r) => r,
        Err(_) => unreachable!(),
    }
});

static HARDWARE_IMPORT_RE: LazyLock<Regex> = LazyLock::new(|| {
    match Regex::new(
        r#"(?m)^\s*(?:import|from)\s+(?:brainflow|bleak|pylsl|mido|rtmidi|fastapi|uvicorn|sounddevice|pyaudio|pyobjc)\b"#,
    ) {
        Ok(r) => r,
        Err(_) => unreachable!(),
    }
});

fn make_finding(
    rule: &str,
    sev: Severity,
    msg: impl Into<String>,
    file: PathBuf,
    line: usize,
) -> Finding {
    Finding::new(rule, sev, msg, file, line).with_confidence(Confidence::new(0.97))
}

#[path = "boundary_rules/autoresearch_rules.rs"]
mod autoresearch_rules;
#[path = "boundary_rules/ci_and_bio.rs"]
mod ci_and_bio;
#[path = "boundary_rules/clean_separation.rs"]
mod clean_separation;
#[path = "boundary_rules/policy_isolation.rs"]
mod policy_isolation;
#[path = "boundary_rules/py_deser_stats.rs"]
mod py_deser_stats;
#[path = "boundary_rules/py_lexer.rs"]
mod py_lexer;
#[path = "boundary_rules/sovereign_srv.rs"]
mod sovereign_srv;

use py_lexer::strip_py_comments;

fn is_test_or_vendor(rel_str: &str) -> bool {
    let lower = rel_str.to_ascii_lowercase();
    lower.contains("/target/")
        || lower.contains("/.git/")
        || lower.contains("/node_modules/")
        || lower.contains("/.venv/")
        || lower.contains("/fixtures/")
        || lower.contains("/tests/")
        || lower.contains("/__tests__/")
        || lower.contains("crates/ais-core/src/doctor/")
        || lower.contains("crates/ais-core/src/boundary_rules")
        || lower.ends_with("crates/ais-core/src/autoresearch_scanner.rs")
        || lower.ends_with("crates/ais-core/src/autoresearch_holdout.rs")
        || lower == "tests.rs"
        || lower == "test.rs"
        || lower.ends_with("/tests.rs")
        || lower.ends_with("/test.rs")
        || lower.ends_with("_test.rs")
        || lower.ends_with("_tests.rs")
        || lower.ends_with(".test.ts")
        || lower.ends_with(".test.tsx")
        || lower.ends_with(".spec.ts")
        || lower.ends_with(".spec.tsx")
}

/// Scans a single file against Core + active pallet boundary rules (used by `ais_preflight_check` & workspace scan).
pub fn scan_file_boundaries(
    root: &Path,
    file: &Path,
    content: &str,
    pallets: &BTreeSet<PalletKind>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let rel = file.strip_prefix(root).unwrap_or(file);
    let rel_str = rel.to_string_lossy().replace('\\', "/");

    check_k8s_manifest_file(file, &rel_str, content, &mut findings);
    check_lean_formal_file(root, file, &rel_str, content, &mut findings);
    check_tlc_formal_file(file, &rel_str, content, &mut findings);
    check_hpke_pinning_file(file, &rel_str, content, &mut findings);
    check_raw_http_file(file, &rel_str, content, &mut findings);
    check_rust_unsafe_and_fd_hygiene(file, &rel_str, content, &mut findings);
    autoresearch_rules::check_autoresearch_file(file, &rel_str, content, &mut findings);
    check_promoter_and_edge_security(file, &rel_str, content, &mut findings);
    check_agent_hook_security(file, &rel_str, content, &mut findings);
    check_shred_hygiene(file, &rel_str, content, &mut findings);
    check_python_exec_deser_and_kdf(file, &rel_str, content, &mut findings);
    check_rust_pkg_and_test_vacuity(root, file, &rel_str, content, &mut findings);
    ci_and_bio::check_all(file, &rel_str, content, &mut findings);
    clean_separation::check_all(root, file, &rel_str, content, pallets, &mut findings);
    policy_isolation::check_cross_repo_and_hpke_and_dsp(
        file,
        &rel_str,
        content,
        pallets,
        &mut findings,
    );
    py_deser_stats::check_py_deser_tmp_drop_and_stats(
        file,
        &rel_str,
        content,
        pallets,
        &mut findings,
    );

    if pallets.contains(&PalletKind::SovereignSrv) {
        sovereign_srv::check_sovereign_srv_file(file, &rel_str, content, &mut findings);
    }
    if pallets.contains(&PalletKind::FreshCredit) {
        check_freshcredit_file(file, &rel_str, content, &mut findings);
    }
    if pallets.contains(&PalletKind::Research) {
        check_research_file(file, &rel_str, content, &mut findings);
    }

    evaluate_declarative_boundary_matrix(root, file, &rel_str, content, &mut findings);

    findings
}

struct CompiledMatrixRule {
    id: String,
    path_re: Regex,
    severity: Severity,
    forbidden: Vec<String>,
    required: Vec<String>,
    message: Option<String>,
}

fn load_compiled_boundary_matrix(root: &Path) -> std::sync::Arc<Vec<CompiledMatrixRule>> {
    use std::sync::{Arc, Mutex};
    struct MatrixCacheEntry {
        yaml_path: PathBuf,
        raw_bytes: Vec<u8>,
        rules: Arc<Vec<CompiledMatrixRule>>,
    }
    static MATRIX_CACHE: LazyLock<Mutex<Vec<MatrixCacheEntry>>> =
        LazyLock::new(|| Mutex::new(Vec::new()));

    let yaml_path = root.join("ais.yaml");
    let Ok(raw_bytes) = fs::read(&yaml_path) else {
        return Arc::new(Vec::new());
    };
    if let Ok(guard) = MATRIX_CACHE.lock() {
        if let Some(hit) = guard
            .iter()
            .find(|e| e.yaml_path == yaml_path && e.raw_bytes == raw_bytes)
        {
            return Arc::clone(&hit.rules);
        }
    }
    let manifest = load_manifest(root);
    let mut compiled = Vec::with_capacity(manifest.boundary_matrix.len());
    for rule in manifest.boundary_matrix {
        if rule.id.trim().is_empty() || rule.path_glob.trim().is_empty() {
            continue;
        }
        let pat = crate::pallets::glob_to_regex_pattern(&rule.path_glob);
        let Ok(path_re) = Regex::new(&pat) else {
            continue;
        };
        let severity = match rule
            .severity
            .as_deref()
            .unwrap_or("HIGH")
            .to_ascii_uppercase()
            .as_str()
        {
            "CRITICAL" => Severity::Critical,
            "MEDIUM" => Severity::Medium,
            "LOW" => Severity::Low,
            _ => Severity::High,
        };
        compiled.push(CompiledMatrixRule {
            id: rule.id,
            path_re,
            severity,
            forbidden: rule.forbidden_substrings,
            required: rule.required_substrings,
            message: rule.message,
        });
    }
    let arc = Arc::new(compiled);
    if let Ok(mut guard) = MATRIX_CACHE.lock() {
        guard.retain(|e| e.yaml_path != yaml_path);
        if guard.len() >= 16 {
            guard.remove(0);
        }
        guard.push(MatrixCacheEntry {
            yaml_path,
            raw_bytes,
            rules: Arc::clone(&arc),
        });
    }
    arc
}

fn evaluate_declarative_boundary_matrix(
    root: &Path,
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    let rules = load_compiled_boundary_matrix(root);
    for rule in rules.iter() {
        if !rule.path_re.is_match(rel_str) {
            continue;
        }
        for bad in &rule.forbidden {
            if !bad.is_empty() && content.contains(bad.as_str()) {
                findings.push(make_finding(
                    &rule.id,
                    rule.severity,
                    rule.message
                        .clone()
                        .unwrap_or_else(|| format!("{rel_str} matched forbidden pattern '{bad}'")),
                    file.to_path_buf(),
                    1,
                ));
            }
        }
        for req in &rule.required {
            if !req.is_empty() && !content.contains(req.as_str()) {
                findings.push(make_finding(
                    &rule.id,
                    rule.severity,
                    rule.message
                        .clone()
                        .unwrap_or_else(|| format!("{rel_str} missing required pattern '{req}'")),
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
}

/// Extract all Rust `function_item` spans matching `fn_name` (and optional `impl_type`) via Tree-sitter.
#[must_use]
pub fn extract_rust_fn_spans(src: &str, impl_type: Option<&str>, fn_name: &str) -> Vec<String> {
    clean_separation::extract_all_rust_fn_spans(src, impl_type, fn_name)
}

/// Extract all Rust `function_item` spans whose body contains `needle` via Tree-sitter.
#[must_use]
pub fn extract_rust_fn_spans_containing(src: &str, needle: &str) -> Vec<String> {
    clean_separation::extract_all_rust_fn_spans_containing(src, needle)
}

/// Extract innermost TypeScript/TSX function spans that contain an AST `call_expression` to `callee`.
#[must_use]
pub fn ts_fn_bodies_calling_callee(src: &str, is_tsx: bool, callee: &str) -> Vec<String> {
    clean_separation::ts_fn_bodies_calling(src, is_tsx, callee)
}

/// Return true when `src` contains an AST `call_expression` invoking `callee`.
#[must_use]
pub fn ts_subtree_calls_callee(src: &str, is_tsx: bool, callee: &str) -> bool {
    clean_separation::ts_calls_fn(src, is_tsx, callee)
}

/// Scans an entire workspace for Core + active pallet boundary violations.
#[must_use]
pub fn scan_workspace_boundaries(root: &Path) -> Vec<Finding> {
    let pallets = active_pallets(root);
    let inv = WorkspaceInventory::discover(root);
    let files = inv.collect_canonical_files(root);
    let manifest_excludes = crate::pallets::compile_manifest_excludes(root);
    let mut findings = Vec::new();

    check_workspace_layout_boundaries(root, &pallets, &mut findings);

    for abs_path in files {
        let rel = abs_path.strip_prefix(root).unwrap_or(&abs_path);
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        if rel_str.contains("target/")
            || rel_str.contains(".git/")
            || crate::pallets::is_manifest_excluded(root, &abs_path, manifest_excludes.as_ref())
        {
            continue;
        }
        let Ok(content) = fs::read_to_string(&abs_path) else {
            continue;
        };
        findings.extend(scan_file_boundaries(root, &abs_path, &content, &pallets));
    }

    if pallets.contains(&PalletKind::SovereignSrv) {
        sovereign_srv::check_sovereign_cni_pairing(root, &mut findings);
        sovereign_srv::check_sovereign_cgroup_5way_parity(root, &mut findings);
    }

    findings
}

pub fn check_workspace_layout_boundaries(
    root: &Path,
    pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    let manifest_name = fs::read_to_string(root.join("Cargo.toml")).unwrap_or_default();
    let is_canonical_ais = manifest_name.contains("name = \"ais-core\"")
        || (manifest_name.contains("\"crates/ais-core\"")
            && manifest_name.contains("\"crates/ais-cli\""))
        || root.file_name().and_then(|n| n.to_str()) == Some("ais");
    let is_managed_mirror = root.join("scripts/sync-foundations.sh").is_file();
    if !is_canonical_ais && !is_managed_mirror && root.join("crates/ais-core/src/lib.rs").is_file()
    {
        let has_boundaries = root.join("crates/ais-core/src/boundary_rules.rs").is_file();
        let (code, sev, msg) = if !has_boundaries {
            (
                "AIS-FORK-001",
                Severity::High,
                "Vendored duplicate crates/ais-core detected (missing boundary_rules.rs); consume canonical `ais` repository to prevent rule drift",
            )
        } else {
            (
                "AIS-SYNC-001",
                Severity::Medium,
                "Vendored crates/ais-core present; consume canonical `ais` repository instead of maintaining a copy",
            )
        };
        findings.push(make_finding(
            code,
            sev,
            msg,
            root.join("crates/ais-core/src/lib.rs"),
            1,
        ));
    }

    if pallets.contains(&PalletKind::Research) {
        let manifest_path = root.join("SHA256_REPRODUCIBILITY_MANIFEST.json");
        if let Ok(m_txt) = fs::read_to_string(&manifest_path) {
            if m_txt.contains("_private_vault") {
                findings.push(make_finding(
                    "RES-MANIFEST-001",
                    Severity::Critical,
                    "SHA256_REPRODUCIBILITY_MANIFEST.json must never index gitignored `_private_vault/` files",
                    manifest_path.clone(),
                    1,
                ));
            }
        }
        let dup_ckpt_dir =
            root.join("code/simulations/brainit_fmri/results/saved_models/checkpoints");
        if dup_ckpt_dir.is_dir() {
            findings.push(make_finding(
                "RES-MANIFEST-001",
                Severity::Medium,
                "Duplicate unreferenced brainit_fmri checkpoints/ directory detected alongside saved_models/*.pth",
                dup_ckpt_dir,
                1,
            ));
        }
        for legacy_path in [
            "code/genomics_engine",
            "protocols/ios_research_kiosk/uniffi_bridge",
            "protocols/ios_research_kiosk/DOCAS_PILOT_1_Kiosk.mobileconfig",
            "protocols/ios_research_kiosk/DOCAS_PILOT_1_Financial_Notifications.mobileconfig",
            "code/simulations/wearables_pipeline/ingest_live_stage1.py",
            "code/simulations/wearables_pipeline/stream_muse_athena.py",
            "code/simulations/wearables_pipeline/run_evening_mpk_battery.py",
        ] {
            let p = root.join(legacy_path);
            if p.exists() {
                findings.push(make_finding(
                    "BND-MIGRATE-001",
                    Severity::High,
                    format!("Migrated legacy Research artifact '{legacy_path}' must not be re-introduced"),
                    p,
                    1,
                ));
            }
        }
        for tracked_irb in [
            "protocols/irb/wcg_irb/WCG_IRB_PROTOCOL.pdf",
            "protocols/irb/wcg_irb/WCG_IRB_PROTOCOL.docx",
            "protocols/irb/wcg_irb/WCG_IRB_INFORMED_CONSENT.pdf",
            "protocols/irb/wcg_irb/WCG_IRB_INFORMED_CONSENT.docx",
            "protocols/irb/wcg_irb/WCG_HRP_216_FINANCIAL_DISCLOSURE.docx",
            "protocols/irb/wcg_irb/WCG_HRP_216_FINANCIAL_DISCLOSURE.pdf",
            "protocols/irb/wcg_irb/SIM_PILOT_V4_6_PRE_REGISTRATION.md",
            "protocols/irb/wcg_irb/SIM_PILOT_V4_6_PRE_REGISTRATION.docx",
            "protocols/irb/wcg_irb/SIM_PILOT_V4_6_PRE_REGISTRATION.pdf",
            "protocols/irb/wcg_irb/WCG_IRB_SUBMISSION_CHECKLIST.md",
            "protocols/irb/wcg_irb/WCG_PI_CV_DEVON_SHIGAKI.md",
            "protocols/irb/wcg_irb/WCG_PI_CV_DEVON_SHIGAKI.docx",
            "protocols/irb/wcg_irb/WCG_PI_CV_DEVON_SHIGAKI.pdf",
            "protocols/irb/wcg_irb/OHRP_FOUNDATIONAL_TRAINING_CERTIFICATES_DEVON_SHIGAKI.pdf",
        ] {
            let p = root.join(tracked_irb);
            if p.exists() {
                findings.push(make_finding(
                    "RES-PII-002",
                    Severity::Critical,
                    format!("Tracked WCG IRB export/CV/disclosure '{tracked_irb}' must reside exclusively in gitignored `_private_vault/`"),
                    p,
                    1,
                ));
            }
        }
        let irb_dir = root.join("protocols/irb");
        if irb_dir.is_dir() {
            for entry in walkdir::WalkDir::new(&irb_dir)
                .follow_links(false)
                .into_iter()
                .filter_entry(|e| e.file_name().to_string_lossy() != "_private_vault")
                .flatten()
            {
                let ep = entry.path();
                if entry.file_type().is_file()
                    && ep.extension().and_then(|e| e.to_str()) == Some("docx")
                {
                    findings.push(make_finding(
                        "RES-PII-002",
                        Severity::Critical,
                        format!(
                            "Unredacted binary IRB DOCX '{}' must reside exclusively in gitignored `_private_vault/`",
                            ep.display()
                        ),
                        ep.to_path_buf(),
                        1,
                    ));
                }
            }
        }
        for pytest_rel in [
            ".venv/bin/pytest",
            "code/empirical/genomics_panel/.venv/bin/pytest",
        ] {
            let p = root.join(pytest_rel);
            if let Ok(raw) = fs::read(&p) {
                let first_line = String::from_utf8_lossy(&raw[..raw.len().min(200)]);
                if first_line.contains("Desktop/Research") || first_line.contains("genomics_engine")
                {
                    findings.push(make_finding(
                        "RES-MANIFEST-001",
                        Severity::Medium,
                        format!("Stale pre-migration virtualenv shebang in '{pytest_rel}' points to moved path"),
                        p,
                        1,
                    ));
                }
            }
        }
    }

    let tsv_path = root.join("audit/raw/autoresearch_results.tsv");
    if let Ok(tsv_txt) = fs::read_to_string(&tsv_path) {
        autoresearch_rules::check_autoresearch_file(
            &tsv_path,
            "audit/raw/autoresearch_results.tsv",
            &tsv_txt,
            findings,
        );
    }

    if pallets.contains(&PalletKind::Research) {
        for sub_ais in ["code/genomics_engine/ais.yaml", "code/ais.yaml"] {
            let p = root.join(sub_ais);
            if p.exists() {
                findings.push(make_finding(
                    "BND-CLEAN-TREE-001",
                    Severity::High,
                    format!("Stray sub-workspace manifest '{sub_ais}' violates clean root hygiene"),
                    p,
                    1,
                ));
            }
        }
        let prot_dir = root.join("protocols");
        if prot_dir.is_dir() {
            for entry in walkdir::WalkDir::new(&prot_dir)
                .follow_links(false)
                .into_iter()
                .filter_map(Result::ok)
            {
                let ep = entry.path();
                let name = entry.file_name().to_string_lossy();
                if name.ends_with(".mobileconfig") || name == "uniffi-bindgen.rs" {
                    findings.push(make_finding(
                        "BND-CLEAN-TREE-001",
                        Severity::High,
                        format!("Migrated mobile/UniFFI artifact '{name}' must not reside under protocols/"),
                        ep.to_path_buf(),
                        1,
                    ));
                }
            }
        }
    }

    if pallets.contains(&PalletKind::SovereignSrv) {
        for forbidden in [
            "crates/shigaki-srv/src/media_ai",
            "crates/docas-genomics-promoter",
            "infra/systemd/sovereign-media-gateway.service",
            "infra/tuning/media_models.toml",
            "infra/host-configs/99-sovereign-av.rules",
            "infra/cloud-burst/ephemeral_vm_bootstrap.sh",
            "infra/cloudflare/genomics-standby",
        ] {
            let p = root.join(forbidden);
            if p.exists() {
                findings.push(make_finding(
                    "SRV-APP-001",
                    Severity::Critical,
                    format!("Migrated application/genomics artifact '{forbidden}' must not reside in shigaki-srv"),
                    p,
                    1,
                ));
            }
        }
    }

    if pallets.contains(&PalletKind::FreshCredit) {
        let m = load_manifest(root);
        if m.pallets.iter().any(|p| p.eq_ignore_ascii_case("research")) {
            findings.push(make_finding(
                "FC-GINA-001",
                Severity::High,
                "Commercial FreshCredit ais.yaml must not activate the `research` biometric/genomics pallet",
                root.join("ais.yaml"),
                1,
            ));
        }
    } else if root.join(".freshcredit").exists() {
        findings.push(make_finding(
            "BND-REPO-001",
            Severity::Medium,
            "Cross-repo `.freshcredit/` state directory present inside non-FreshCredit repository",
            root.join(".freshcredit"),
            1,
        ));
    }

    findings.extend(crate::entity_isolation::check_manifest_entity_cohesion(
        root,
    ));
    check_nested_cargo_workspace_boundaries(root, findings);
    autoresearch_rules::check_autoresearch_ledgers(root, findings);
    policy_isolation::check_pallet_manifest_and_orphan_bytecode(root, pallets, findings);
    py_deser_stats::check_subworkspace_lockfiles(root, findings);
    check_toolchain_parity_and_split_brain(root, pallets, findings);
    if pallets.contains(&PalletKind::Research) {
        py_deser_stats::check_rust_first_allowlist_bijection(root, findings);
    }
}

fn check_toolchain_parity_and_split_brain(
    root: &Path,
    pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    check_workspace_toolchain_parity(root, findings);
    check_ais_sim_split_brain(root, findings);
    if is_managed_repo_root(root) {
        check_repo_root_governance_and_hooks(root, findings);
        check_freshcredit_foundation_parity_and_ghosts(root, pallets, findings);
        check_archive_secret_hygiene(root, findings);
    }
}

fn is_managed_repo_root(root: &Path) -> bool {
    root.join(".git").exists()
        && (root.join("Cargo.toml").is_file() || root.join("package.json").is_file())
}

fn find_excluded_toolchain_channel(root: &Path, cargo_str: &str) -> Option<String> {
    for excl in extract_workspace_exclude(cargo_str) {
        let tc = root.join(&excl).join("rust-toolchain.toml");
        if let Ok(tc_str) = fs::read_to_string(&tc) {
            if let Some(ch) = extract_toolchain_channel(&tc_str) {
                return Some(ch);
            }
        }
    }
    None
}

fn check_workspace_toolchain_parity(root: &Path, findings: &mut Vec<Finding>) {
    let root_cargo = root.join("Cargo.toml");
    let Ok(cargo_str) = fs::read_to_string(&root_cargo) else {
        return;
    };
    if !cargo_str.contains("[workspace]") {
        return;
    }
    let Some(expected_ch) = find_excluded_toolchain_channel(root, &cargo_str) else {
        return;
    };
    let root_tc = root.join("rust-toolchain.toml");
    let actual = fs::read_to_string(&root_tc)
        .ok()
        .and_then(|s| extract_toolchain_channel(&s));
    if actual.as_deref() != Some(expected_ch.as_str()) {
        findings.push(make_finding(
            "PKG-TOOLCHAIN-PARITY-001",
            Severity::High,
            format!(
                "Root rust-toolchain.toml missing or mismatched with excluded sub-workspace channel '{expected_ch}'"
            ),
            root_tc,
            1,
        ));
    }
}

fn check_ais_sim_split_brain(root: &Path, findings: &mut Vec<Finding>) {
    check_split_brain_sync_contract(root, findings);
    check_ais_merkle_lock(root, findings);
}

fn check_split_brain_sync_contract(root: &Path, findings: &mut Vec<Finding>) {
    let has_ais = root.join("crates/ais-core/src/lib.rs").is_file();
    let has_sim = root.join("crates/sim-core/src/lib.rs").is_file();
    let is_canonical_ais = has_ais && !has_sim && root.join("crates/ais-cli/src/main.rs").is_file();
    let has_sync_contract = root.join("scripts/sync-foundations.sh").is_file();
    if has_ais && has_sim && !is_canonical_ais && !has_sync_contract {
        findings.push(make_finding(
            "BND-SPLIT-BRAIN-001",
            Severity::High,
            "Both ais-core and sim-core vendored without scripts/sync-foundations.sh parity contract",
            root.join("crates/ais-core/src/lib.rs"),
            1,
        ));
    }
}

fn check_ais_merkle_lock(root: &Path, findings: &mut Vec<Finding>) {
    let lib_path = root.join("crates/ais-core/src/lib.rs");
    if !lib_path.is_file() {
        return;
    }
    let lib_ok = fs::read_to_string(&lib_path).is_ok_and(|s| s.contains("AIS_SOURCE_MERKLE_HEX"));
    if !lib_ok || !root.join("crates/ais-core/build.rs").is_file() {
        findings.push(make_finding(
            "AIS-SPLIT-BRAIN-LOCK-002",
            Severity::High,
            "crates/ais-core must pin AIS_SOURCE_MERKLE_HEX via build.rs for split-brain lock verification",
            lib_path,
            1,
        ));
    }
}

fn check_repo_root_governance_and_hooks(root: &Path, findings: &mut Vec<Finding>) {
    check_repo_root_manifests(root, findings);
    check_git_hook_isolation(root, findings);
    check_precommit_ratchet_gate(root, findings);
}

fn check_repo_root_manifests(root: &Path, findings: &mut Vec<Finding>) {
    if !root.join("ais.yaml").is_file() {
        findings.push(make_finding(
            "CLEAN-SEP-9REPO-TOTALITY-001",
            Severity::High,
            "Managed repository root missing governance ais.yaml manifest",
            root.join("ais.yaml"),
            1,
        ));
    }
    if let Ok(gi) = fs::read_to_string(root.join(".gitignore")) {
        if !gi.contains(".ais") {
            findings.push(make_finding(
                "CLEAN-SEP-9REPO-TOTALITY-001",
                Severity::Medium,
                ".gitignore must ignore .ais/ runtime cache directory",
                root.join(".gitignore"),
                1,
            ));
        }
    }
    if !root.join(".mcp.json").is_file() && !root.join(".vscode/mcp.json").is_file() {
        findings.push(make_finding(
            "MCP-LENS-PARITY-001",
            Severity::Low,
            "Managed repository root missing .mcp.json AIS Lens registration",
            root.join(".mcp.json"),
            1,
        ));
    }
    if root.join("crates/nomt-wasm").exists() && !root.join("crates/nomt-wasm/Cargo.toml").is_file()
    {
        findings.push(make_finding(
            "CLEAN-SEP-WORKSPACE-CLIPPY-AND-GITIGNORE-001",
            Severity::Low,
            "Empty orphan directory crates/nomt-wasm must be removed (nomt-wasm lives in freshprotocol)",
            root.join("crates/nomt-wasm"),
            1,
        ));
    }
}

fn check_git_hook_isolation(root: &Path, findings: &mut Vec<Finding>) {
    let Ok(git_cfg) = fs::read_to_string(root.join(".git/config")) else {
        return;
    };
    let root_str = root.to_string_lossy();
    for line in git_cfg.lines() {
        let Some((k, v)) = line.trim().split_once('=') else {
            continue;
        };
        if !k.trim().eq_ignore_ascii_case("hookspath") {
            continue;
        }
        let hp = v.trim();
        let points_outside =
            hp.contains("../") || (hp.starts_with('/') && !hp.starts_with(root_str.as_ref()));
        if points_outside {
            findings.push(make_finding(
                "GIT-HOOK-ISOLATION-001",
                Severity::High,
                format!(
                    "Repository .git/config core.hooksPath ({hp}) points into a sibling repository; use repo-local .githooks"
                ),
                root.join(".git/config"),
                1,
            ));
        }
    }
}

fn check_precommit_ratchet_gate(root: &Path, findings: &mut Vec<Finding>) {
    if !root.join("xtask/Cargo.toml").is_file()
        || !root.join("audit/raw/ratchet_baseline.json").is_file()
    {
        return;
    }
    let hook_path = root.join(".githooks/pre-commit");
    if let Ok(hook_txt) = fs::read_to_string(&hook_path) {
        if !hook_txt.contains("ratchet") {
            findings.push(make_finding(
                "PRECOMMIT-RATCHET-GATE-001",
                Severity::High,
                ".githooks/pre-commit must enforce `xtask -- ratchet` when audit/raw/ratchet_baseline.json exists",
                hook_path,
                1,
            ));
        }
    }
}

fn check_freshcredit_foundation_parity_and_ghosts(
    root: &Path,
    pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    if !pallets.contains(&PalletKind::FreshCredit) {
        return;
    }
    check_ais_foundation_bijection(root, findings);
    check_freshcredit_ghost_crates(root, findings);
    check_sim_foundation_bijection(root, findings);
}

fn check_ais_foundation_bijection(root: &Path, findings: &mut Vec<Finding>) {
    let Some(parent) = root.parent() else {
        return;
    };
    let ais_repo = parent.join("ais");
    if !ais_repo.join("crates/ais-core/src").is_dir() {
        return;
    }
    let ais_pairs = [
        ("crates/ais-core/src", "crates/ais-core/src"),
        ("crates/ais-cli/src", "crates/ais-cli/src"),
    ];
    let drift = find_first_sim_bijection_drift(root, &ais_repo, &ais_pairs)
        .or_else(|| find_first_sim_bijection_drift(&ais_repo, root, &ais_pairs));
    if let Some(drift_path) = drift {
        findings.push(make_finding(
            "AIS-FOUNDATION-SRC-BIJECTION-001",
            Severity::High,
            format!(
                "Vendored crates/ais-{{core,cli}}/src drift against ../ais ({}); run scripts/sync-foundations.sh",
                drift_path.display()
            ),
            drift_path,
            1,
        ));
    }
}

fn check_freshcredit_ghost_crates(root: &Path, findings: &mut Vec<Finding>) {
    for ghost_crate in [
        "agent-core",
        "agent-harness",
        "agent-loop",
        "agent-mcp",
        "agent-media",
        "agent-roles",
        "agent-service",
        "eventmanager-agent",
        "socialmedia-agent",
        "libsql-local",
        "libsql-cloud",
        "libsql-common",
        "libsql-schema-validator",
        "consistency",
        "db-migrations",
        "fresh-protocol-spec",
        "freshcredit-nomt-core",
        "blockchain-client",
        "nomt-client",
        "nomt-server",
        "nomt-sidecar",
    ] {
        let dir_p = root.join("crates").join(ghost_crate);
        if dir_p.exists() && !dir_p.join("Cargo.toml").is_file() {
            findings.push(make_finding(
                "CLEAN-SEP-9REPO-REVERSE-DAG-AND-GHOST-DIR-001",
                Severity::High,
                format!(
                    "Orphan extracted foundation directory crates/{ghost_crate} without Cargo.toml must be removed"
                ),
                dir_p,
                1,
            ));
        }
    }
}

fn check_sim_foundation_bijection(root: &Path, findings: &mut Vec<Finding>) {
    let Some(parent) = root.parent() else {
        return;
    };
    let sim_repo = parent.join("research/simulator");
    if !sim_repo.join("crates/sim-core/src").is_dir() {
        return;
    }
    let app_sim_rel = ["apps/", "product/simulator"].concat();
    let pairs = [
        ("crates/sim-core", "crates/sim-core"),
        ("crates/sim-artifacts", "crates/sim-artifacts"),
        ("crates/sim-report", "crates/sim-report"),
        ("crates/sim-runner", "crates/sim-runner"),
        ("crates/sim-service", "crates/sim-service"),
        ("crates/testnet-agent-bridge", "crates/testnet-agent-bridge"),
        (app_sim_rel.as_str(), "apps/simulator"),
    ];
    let rev_pairs = [
        ("crates/sim-core", "crates/sim-core"),
        ("crates/sim-artifacts", "crates/sim-artifacts"),
        ("crates/sim-report", "crates/sim-report"),
        ("crates/sim-runner", "crates/sim-runner"),
        ("crates/sim-service", "crates/sim-service"),
        ("crates/testnet-agent-bridge", "crates/testnet-agent-bridge"),
        ("apps/simulator", app_sim_rel.as_str()),
    ];
    let drift = find_first_sim_bijection_drift(root, &sim_repo, &pairs)
        .or_else(|| find_first_sim_bijection_drift(&sim_repo, root, &rev_pairs));
    if let Some(drift_path) = drift {
        findings.push(make_finding(
            "SIM-FOUNDATION-SRC-BIJECTION-001",
            Severity::High,
            format!(
                "Simulator foundation drift against ../research/simulator ({}); run scripts/sync-foundations.sh --push-sim",
                drift_path.display()
            ),
            drift_path,
            1,
        ));
    }
}

fn check_archive_secret_hygiene(root: &Path, findings: &mut Vec<Finding>) {
    let Some(parent) = root.parent() else {
        return;
    };
    let auth_dir = parent.join("_archive/socialmedia-agent/auth");
    if !auth_dir.is_dir() {
        return;
    }
    for f in [
        "linkedin_auth.json",
        "instagram_auth.json",
        "partiful_auth.json",
        "facebook_auth.json",
    ] {
        let p = auth_dir.join(f);
        if p.is_file() {
            findings.push(make_finding(
                "ARCHIVE-SECRET-HYGIENE-001",
                Severity::Critical,
                format!(
                    "Cleartext Playwright cookie file present in sibling archive: {}",
                    p.display()
                ),
                p,
                1,
            ));
        }
    }
}

fn find_first_sim_bijection_drift(
    fc_root: &Path,
    sim_root: &Path,
    pairs: &[(&str, &str)],
) -> Option<PathBuf> {
    fn walk_dir_diff(lhs_dir: &Path, rhs_dir: &Path) -> Option<PathBuf> {
        let entries = fs::read_dir(lhs_dir).ok()?;
        let mut names: Vec<_> = entries.flatten().map(|e| e.file_name()).collect();
        names.sort();
        for fname in names {
            let s = fname.to_string_lossy();
            if matches!(
                s.as_ref(),
                "target" | "output" | ".git" | ".freshcredit" | ".ais" | ".DS_Store" | "Cargo.toml"
            ) || s.ends_with(".lock")
                || s.ends_with(".log")
            {
                continue;
            }
            let lhs = lhs_dir.join(&fname);
            let rhs = rhs_dir.join(&fname);
            if lhs.is_dir() {
                if !rhs.is_dir() {
                    return Some(lhs);
                }
                if let Some(d) = walk_dir_diff(&lhs, &rhs) {
                    return Some(d);
                }
            } else if lhs.is_file() {
                let lb = fs::read(&lhs).ok();
                let rb = fs::read(&rhs).ok();
                if lb != rb {
                    return Some(lhs);
                }
            }
        }
        None
    }
    for (fc_rel, sim_rel) in pairs {
        let lhs = fc_root.join(fc_rel);
        let rhs = sim_root.join(sim_rel);
        if lhs.is_dir() && rhs.is_dir() {
            if let Some(drift) = walk_dir_diff(&lhs, &rhs) {
                return Some(drift);
            }
        }
    }
    None
}

fn check_tlc_formal_file(file: &Path, rel_str: &str, content: &str, findings: &mut Vec<Finding>) {
    if (rel_str.ends_with(".py") || rel_str.ends_with(".sh"))
        && (content.contains("os.path.join(sibling_root, \"simulator\")")
            || content.contains("DEV_DIR}/simulator\""))
    {
        findings.push(make_finding(
            "CLEAN-SEP-SIM-NESTED-003",
            Severity::High,
            "Scripts must reference canonical research/simulator instead of retired sibling ../simulator fallback",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("scripts/sync-foundations.sh")
        && content.contains("core.hooksPath")
        && content.contains("${ROOT_DIR}/.githooks")
    {
        findings.push(make_finding(
            "GIT-HOOK-ISOLATION-001",
            Severity::High,
            "sync-foundations.sh must configure repo-local .githooks instead of cross-wiring sibling repos to ${ROOT_DIR}/.githooks",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str == "Cargo.toml"
        && content.contains("name = \"ais\"")
        && content.contains("reqwest =")
        && (!content.contains("rustls-tls") || !content.contains("default-features = false"))
    {
        findings.push(make_finding(
            "AIS-PURE-RUSTLS-AND-PARITY-001",
            Severity::High,
            "ais Cargo.toml must configure reqwest with default-features = false and rustls-tls (no C OpenSSL)",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str == ".githooks/pre-commit"
        && content.contains("xtask")
        && content.contains("compliance")
        && !content.contains("ratchet")
    {
        findings.push(make_finding(
            "PRECOMMIT-RATCHET-GATE-001",
            Severity::High,
            ".githooks/pre-commit must invoke `xtask -- ratchet` alongside compliance checks",
            file.to_path_buf(),
            1,
        ));
    }
    if (rel_str == "deny.toml" || rel_str.ends_with("/deny.toml"))
        && content.contains("[advisories]")
        && (!content.contains("yanked = \"deny\"") || content.contains("version = 2"))
    {
        findings.push(make_finding(
            "CARGO-DENY-NO-YANKED-001",
            Severity::High,
            "deny.toml [advisories] must enforce `yanked = \"deny\"` and omit deprecated `version = 2`",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("scripts/sync-foundations.sh")
        && content.contains("PROTO_DIR")
        && !content.contains("fresh-protocol")
    {
        findings.push(make_finding(
            "PROTO-SYNC-STATUS-001",
            Severity::Medium,
            "sync-foundations.sh must verify freshprotocol git parity status",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with(".cfg")
        && content.contains("SYMMETRY")
        && (content.contains("PROPERTY") || content.contains("Eventual"))
    {
        findings.push(make_finding(
            "FORMAL-TLC-BOUND-001",
            Severity::High,
            "TLC .cfg combines SYMMETRY with temporal PROPERTY liveness (unsound under TLC symmetry reduction)",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with(".tla")
        && content.contains("ByzantineInjectMsg")
        && !content.contains("msg \\notin networkMsgs")
    {
        findings.push(make_finding(
            "FORMAL-TLC-BOUND-001",
            Severity::High,
            "ByzantineInjectMsg must deduplicate (msg \\notin networkMsgs) and bound redundant unattested packets to avoid TLC state explosion",
            file.to_path_buf(),
            1,
        ));
    }
}

fn extract_toolchain_channel(content: &str) -> Option<String> {
    for line in content.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("channel") {
            let val = rest.trim().strip_prefix('=')?.trim();
            let clean = val.trim_matches('"').trim_matches('\'');
            if !clean.is_empty() {
                return Some(clean.to_string());
            }
        }
    }
    None
}

fn extract_workspace_exclude(content: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut in_ws = false;
    let mut in_excl = false;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_ws = trimmed == "[workspace]";
            in_excl = false;
            continue;
        }
        if !in_ws {
            continue;
        }
        if trimmed.starts_with("exclude") && trimmed.contains('[') {
            if let Some((_, rhs)) = trimmed.split_once('[') {
                if let Some((inline, _)) = rhs.split_once(']') {
                    for item in inline.split(',') {
                        let c = item
                            .split('#')
                            .next()
                            .unwrap_or("")
                            .trim()
                            .trim_matches(|ch| ch == '"' || ch == '\'' || ch == ' ');
                        if !c.is_empty() {
                            out.push(c.to_string());
                        }
                    }
                    continue;
                }
            }
            in_excl = true;
            continue;
        }
        if in_excl {
            if trimmed.starts_with(']') {
                in_excl = false;
                continue;
            }
            let c = trimmed
                .split('#')
                .next()
                .unwrap_or("")
                .trim()
                .trim_matches(|ch| ch == '"' || ch == '\'' || ch == ',' || ch == ' ');
            if !c.is_empty() {
                out.push(c.to_string());
            }
        }
    }
    out
}

fn check_nested_cargo_workspace_boundaries(root: &Path, findings: &mut Vec<Finding>) {
    let root_cargo = root.join("Cargo.toml");
    let Ok(cargo_str) = fs::read_to_string(&root_cargo) else {
        return;
    };
    if !cargo_str.contains("[workspace]") {
        return;
    }
    let members = crate::coupling::extract_workspace_members(&cargo_str);
    let excluded = extract_workspace_exclude(&cargo_str);
    let manifest_excludes = crate::pallets::compile_manifest_excludes(root);

    for m in crate::discovery::discover_manifests(root) {
        if m.kind != "Cargo" || m.path == Path::new("Cargo.toml") {
            continue;
        }
        if crate::pallets::is_manifest_excluded(root, &m.path, manifest_excludes.as_ref()) {
            continue;
        }
        let Some(parent) = m.path.parent() else {
            continue;
        };
        let parent_str = parent.to_string_lossy().replace('\\', "/");
        if parent_str.is_empty() {
            continue;
        }
        let covered = members.iter().chain(excluded.iter()).any(|entry| {
            let norm = entry.trim_end_matches('/');
            if let Some(prefix) = norm.strip_suffix("/*") {
                parent_str.starts_with(prefix)
            } else {
                parent_str == norm || parent_str.starts_with(&format!("{norm}/"))
            }
        });
        if !covered {
            findings.push(make_finding(
                "RES-CARGO-001",
                Severity::High,
                format!(
                    "Nested Cargo package `{parent_str}` is neither in root `[workspace].members` nor `[workspace].exclude`"
                ),
                root.join(&m.path),
                1,
            ));
        }
    }
}

fn check_k8s_manifest_file(file: &Path, rel_str: &str, content: &str, findings: &mut Vec<Finding>) {
    if !rel_str.contains("infra/k8s/") || !(rel_str.ends_with(".yaml") || rel_str.ends_with(".yml"))
    {
        return;
    }
    if content.contains("kind: ValidatingAdmissionPolicy") {
        // Guard against workload-controller policies that omit core v1/pods, pods/ephemeralcontainers,
        // PSS Baseline flags (privileged/hostPID/hostIPC), or use an incomplete namespace allowlist.
        if content.contains("\"deployments\"")
            && (!content.contains("\"pods\"")
                || !content.contains("\"pods/ephemeralcontainers\"")
                || !content.contains("ephemeralContainers")
                || !content.contains("privileged")
                || !content.contains("hostPID")
                || !content.contains("hostIPC")
                || (content.contains("kubernetes.io/metadata.name")
                    && !content.contains("operator: NotIn")))
        {
            findings.push(make_finding(
                "K8S-VAP-POD-001",
                Severity::Critical,
                "ValidatingAdmissionPolicy lacks pods/ephemeralcontainers, PSS Baseline flags (privileged/hostPID/hostIPC), or NotIn namespace coverage",
                file.to_path_buf(),
                1,
            ));
        }
        if content.contains("sovereign-pss-and-digest-policy")
            && (!content.contains("hostPort") || !content.contains("seccompProfile"))
        {
            findings.push(make_finding(
                "K8S-VAP-POD-002",
                Severity::High,
                "sovereign-pss-and-digest-policy must enforce hostPort (Traefik-only) and seccompProfile RuntimeDefault/Localhost",
                file.to_path_buf(),
                1,
            ));
        }
        if content.contains("sovereign-netpol-union-policy")
            && (!content.contains("\"DELETE\"") || !content.contains("oldObject"))
        {
            findings.push(make_finding(
                "K8S-VAP-POD-002",
                Severity::High,
                "sovereign-netpol-union-policy must guard DELETE operations via oldObject on critical NetworkPolicies",
                file.to_path_buf(),
                1,
            ));
        }
        // Admission policies legitimately name forbidden capabilities/hostPath inside CEL denylists.
        return;
    }

    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            continue;
        }
        if MUTABLE_K8S_IMG_RE.is_match(trimmed) && !trimmed.contains("@sha256:") {
            findings.push(make_finding(
                "K8S-002",
                Severity::High,
                format!("Unpinned third-party image tag without @sha256: digest: '{trimmed}'"),
                file.to_path_buf(),
                idx + 1,
            ));
        }
        if trimmed.contains("DAC_OVERRIDE") || trimmed.contains("FOWNER") {
            findings.push(make_finding(
                "K8S-PSS-001",
                Severity::High,
                "Pod/initContainer requests restricted capability (DAC_OVERRIDE/FOWNER); use fsGroup + non-root UID instead",
                file.to_path_buf(),
                idx + 1,
            ));
        }
    }

    let is_pv_manifest = rel_str.ends_with("01-storage.yaml");
    if !is_pv_manifest && content.contains("hostPath:") {
        let line = content
            .lines()
            .position(|l| l.trim().starts_with("hostPath:"))
            .map_or(1, |i| i + 1);
        findings.push(make_finding(
            "K8S-PSS-001",
            Severity::High,
            "Workload manifest mounts hostPath volume (violates Kubernetes Restricted Pod Security Standard)",
            file.to_path_buf(),
            line,
        ));
    }

    if content.contains("kind: CronJob") {
        for doc in content.split("\n---") {
            if doc.contains("kind: CronJob")
                && (!doc.contains("successfulJobsHistoryLimit:")
                    || !doc.contains("failedJobsHistoryLimit:")
                    || !doc.contains("ttlSecondsAfterFinished:"))
            {
                findings.push(make_finding(
                    "K8S-PSS-001",
                    Severity::High,
                    "CronJob manifest omits successfulJobsHistoryLimit, failedJobsHistoryLimit, or ttlSecondsAfterFinished retention bounds",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }

    if content.contains("kind: Service") {
        let has_manual_ep =
            content.contains("kind: Endpoints") || content.contains("kind: EndpointSlice");
        for doc in content.split("\n---") {
            let is_svc = doc.lines().any(|l| {
                let t = l.trim();
                t == "kind: Service" || t == "kind: \"Service\""
            });
            if is_svc
                && doc.contains("ports:")
                && !doc.contains("selector:")
                && !doc.contains("clusterIP: None")
                && !doc.contains("type: ExternalName")
                && !has_manual_ep
            {
                findings.push(make_finding(
                    "K8S-SVC-SELECTOR-001",
                    Severity::Critical,
                    "Kubernetes Service declares ports without a pod `selector:` (zero EndpointSlices / blackholed traffic)",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }

    if content.contains("kind: NetworkPolicy") {
        for doc in content.split("\n---") {
            if doc.contains("name: protect-vault") && !doc.contains("egress: []") {
                findings.push(make_finding(
                    "K8S-NETPOL-001",
                    Severity::Critical,
                    "NetworkPolicy protect-vault must enforce egress: [] to lock Vault KMS loopback-only",
                    file.to_path_buf(),
                    1,
                ));
            }
            if doc.contains("operator: NotIn")
                && (doc.contains("egress:") || doc.contains("- Egress"))
                && (doc.contains("0.0.0.0/0") || doc.contains("10.42.0.0/16"))
            {
                let must_exclude = [
                    "vault",
                    "freshcredit-media-gateway",
                    "substrate-node",
                    "nomt-sidecar",
                    "cloudflared",
                    "satellite-postgres",
                    "satellite-redis",
                    "pgbouncer",
                    "freshcredit-libsql",
                ];
                let missing: Vec<&str> = must_exclude
                    .into_iter()
                    .filter(|app| !doc.contains(app))
                    .collect();
                if !missing.is_empty() {
                    findings.push(make_finding(
                        "K8S-NETPOL-001",
                        Severity::Critical,
                        format!(
                            "Catch-all NotIn NetworkPolicy egress missing isolated apps {:?} (Kubernetes additive union bypass)",
                            missing
                        ),
                        file.to_path_buf(),
                        1,
                    ));
                }
            }
        }
    }
}

fn check_lean_formal_file(
    root: &Path,
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if !rel_str.ends_with(".lean") || rel_str.contains(".lake/") {
        return;
    }
    let is_env_check_harness = rel_str.ends_with("Check.lean");
    let mut in_block_comment = false;
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.contains("/-") && !trimmed.contains("-/") {
            in_block_comment = true;
        }
        if in_block_comment {
            if trimmed.contains("-/") {
                in_block_comment = false;
            }
            continue;
        }
        let code = trimmed.split("--").next().unwrap_or("").trim();
        if code.is_empty() {
            continue;
        }
        let has_and_false = code.contains("&& false") && !code.contains("&& false =");
        let has_false_and = code.contains(":= false &&")
            || code.contains("(false &&")
            || code.starts_with("false &&");
        let has_or_true = code.contains("|| true") && !code.contains("|| true =");
        let has_true_or =
            code.contains(":= true ||") || code.contains("(true ||") || code.starts_with("true ||");
        let has_meta_escape = !is_env_check_harness
            && (code.contains("@[implemented_by")
                || code.contains("@[extern")
                || code.starts_with("opaque ")
                || code.starts_with("unsafe "));
        let has_vacuous = has_and_false
            || has_false_and
            || has_or_true
            || has_true_or
            || has_meta_escape
            || code.contains("False ->")
            || code.contains("False →")
            || code == "sorry"
            || code.ends_with(" sorry")
            || code.contains("sorryAx")
            || code.starts_with("axiom ");
        if has_vacuous {
            findings.push(make_finding(
                "FORMAL-VACUITY-001",
                Severity::Critical,
                format!("Lean 4 formal proof contains vacuous/unproven construct: '{code}'"),
                file.to_path_buf(),
                idx + 1,
            ));
        }
    }
    if is_env_check_harness
        && content.contains("TrustStack")
        && !content.contains("Lean.collectAxioms")
    {
        findings.push(make_finding(
            "FORMAL-LEAN-002",
            Severity::High,
            "Lean 4 Check.lean must programmatically invoke Lean.collectAxioms across all TrustStack theorems",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.contains("docs/formal_methods/") || rel_str.contains("formal/lean/TrustStack/") {
        let companion_check = if rel_str.contains("formal/lean/TrustStack/") {
            fs::read_to_string(root.join("formal/lean/Check.lean")).unwrap_or_default()
        } else {
            String::new()
        };
        for (idx, line) in content.lines().enumerate() {
            let code = line.trim().split("--").next().unwrap_or("").trim();
            if let Some(rest) = code.strip_prefix("theorem ") {
                let thm_name: String = rest
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                let verified_inline = content.contains(&format!("#print axioms {thm_name}"));
                let verified_in_check = !companion_check.is_empty()
                    && companion_check.contains(&format!("#print axioms {thm_name}"));
                if !thm_name.is_empty() && !verified_inline && !verified_in_check {
                    findings.push(make_finding(
                        "FORMAL-AXIOM-001",
                        Severity::High,
                        format!(
                            "Lean 4 theorem '{thm_name}' missing `#print axioms {thm_name}` attestation"
                        ),
                        file.to_path_buf(),
                        idx + 1,
                    ));
                }
            }
        }
    }
}

fn check_hpke_pinning_file(file: &Path, rel_str: &str, content: &str, findings: &mut Vec<Finding>) {
    if is_test_or_vendor(rel_str)
        || !(rel_str.ends_with(".rs")
            || rel_str.ends_with(".py")
            || rel_str.ends_with(".js")
            || rel_str.ends_with(".mjs")
            || rel_str.ends_with(".ts"))
    {
        return;
    }
    let has_open = content.contains("fn open_bytes_rfc9180(")
        || content.contains("def open_hpke_bundle(")
        || content.contains("def _hpke_open_x25519_aad(")
        || content.contains("function openHpkeBundleInBrowser(");
    let has_aad = content.contains("expected_aad") || content.contains("expectedAad");
    let has_info = content.contains("expected_info") || content.contains("expectedInfo");
    if has_open && (!has_aad || !has_info) {
        findings.push(make_finding(
            "SEC-HPKE-001",
            Severity::Critical,
            "HPKE decryptor must enforce caller-pinned expected_aad and expected_info (RFC 9180 context binding)",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_raw_http_file(file: &Path, rel_str: &str, content: &str, findings: &mut Vec<Finding>) {
    if is_test_or_vendor(rel_str) || !rel_str.ends_with(".rs") {
        return;
    }
    let prod = crate::ast::strip_cfg_test_blocks(content);
    let is_split_http_req_reader = prod.contains("TcpStream")
        && (prod.contains("400 Bad Request")
            || prod.contains("408 Request Timeout")
            || prod.contains("Request Header"));
    let is_raw_http_server = (prod.contains("TcpListener::bind") || is_split_http_req_reader)
        && (prod.contains(r#"b"\r\n\r\n""#) || prod.contains(r#""\r\n\r\n""#));
    let has_header_cap = prod.contains("MAX_REQ_HEAD")
        || prod.contains("MAX_HEADER_BYTES")
        || prod.contains("65536")
        || prod.contains("65_536")
        || prod.contains("431");
    if is_raw_http_server && !has_header_cap {
        findings.push(make_finding(
            "RAW-HTTP-001",
            Severity::Critical,
            "Raw TcpListener/TcpStream HTTP parser lacks explicit pre-header byte cap (MAX_HEADER_BYTES / MAX_REQ_HEAD_BYTES / 431)",
            file.to_path_buf(),
            1,
        ));
    }
    if let Some(idx) = prod.find("fn constant_time_eq(") {
        let snippet: String = prod[idx..].chars().take(240).collect();
        if snippet.contains("a.len() != b.len()") && !snippet.contains("Sha256") {
            findings.push(make_finding(
                "RAW-HTTP-001",
                Severity::High,
                "constant_time_eq short-circuits on a.len() != b.len() before fixed-width digest comparison",
                file.to_path_buf(),
                1,
            ));
        }
    }
}

fn check_rust_unsafe_and_fd_hygiene(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if is_test_or_vendor(rel_str) || !rel_str.ends_with(".rs") {
        return;
    }
    let prod = crate::ast::strip_cfg_test_blocks(content);
    if prod.contains("opcode::Read::new(")
        && prod.contains("let mut buf = [0u8;")
        && prod.contains("submit_and_wait(")
        && prod.contains("submit_and_wait(1)?")
    {
        findings.push(make_finding(
            "RUST-UNSAFE-URING-001",
            Severity::Critical,
            "io_uring opcode::Read references stack-local `[0u8; N]` across `submit_and_wait(1)?` early-return (EINTR use-after-return UB)",
            file.to_path_buf(),
            1,
        ));
    }
    if prod.contains("File::from_raw_fd(") && !prod.contains("ManuallyDrop") {
        findings.push(make_finding(
            "RUST-UNSAFE-URING-001",
            Severity::High,
            "File::from_raw_fd without ManuallyDrop risks closing inherited caller FD; use ManuallyDrop + bounded .take()",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("crates/shigaki-srv-common/src/shigv2.rs")
        && prod.contains("!expected_sha.is_empty() && actual_sha != expected_sha")
    {
        findings.push(make_finding(
            "CRYPTO-SHIGV2-001",
            Severity::High,
            "shigv2::decrypt_v2_stream fails open when expected_sha is empty or compares non-constant-time",
            file.to_path_buf(),
            1,
        ));
    }
    // CRYPTO-KDF-BOUND-001: Unauthenticated deserialized Argon2id parameters must enforce upper bounds before KDF memory allocation.
    if (prod.contains("header.m_kib")
        || prod.contains("header.t_cost")
        || prod.contains("header.p_cost"))
        && prod.contains("derive_kek(")
        && !(prod.contains("MAX_M_KIB") || prod.contains("MAX_KDF_M_KIB"))
    {
        findings.push(make_finding(
            "CRYPTO-KDF-BOUND-001",
            Severity::Critical,
            "Deserialized KDF header parameters (m_kib/t_cost/p_cost) lack upper bounds prior to Argon2id allocation (pre-AEAD OOM DoS)",
            file.to_path_buf(),
            1,
        ));
    }
    // FS-ATOMIC-001: Secret/atomic writers must not collide on .with_extension("tmp"), write before chmod 0600, or skip sync_all().
    if (prod.contains(".with_extension(\"tmp\")") || prod.contains(".with_extension(\"enc.tmp\")"))
        && (prod.contains("OpenOptions") || prod.contains("fs::rename"))
    {
        findings.push(make_finding(
            "FS-ATOMIC-001",
            Severity::High,
            "Atomic file replace uses colliding .with_extension(\"tmp\"); generate unique per-file PID/random temp path with OpenOptionsExt::mode + sync_all",
            file.to_path_buf(),
            1,
        ));
    }
    if prod.contains("fn atomic_write_file(")
        && (prod.contains("fs::write(&tmp") || !prod.contains("sync_all("))
    {
        findings.push(make_finding(
            "FS-ATOMIC-001",
            Severity::High,
            "atomic_write_file writes temp file before restricting mode or omits sync_all() before rename()",
            file.to_path_buf(),
            1,
        ));
    }
    if (rel_str.ends_with("bootstrap.rs") || prod.contains("ALPHAGENOME_API_KEY"))
        && prod.contains("OpenOptions::new()")
        && prod.contains(".create(true)")
        && !prod.contains(".mode(0o600)")
        && !prod.contains(".mode(0o400)")
    {
        findings.push(make_finding(
            "FS-ATOMIC-008",
            Severity::Critical,
            "Secret/bootstrap file created via OpenOptions::new().create(true) without atomic OpenOptionsExt::mode(0o600/0o400) (pre-chmod race)",
            file.to_path_buf(),
            1,
        ));
    }
    // FS-RENAME-SIBLING-007: Enforce sibling staging + sync_all + sync_parent_dir across critical stores & streams.
    if (rel_str.ends_with("crates/ais-core/src/cache.rs")
        && prod.contains("std::fs::write(&cache_path"))
        || (rel_str.ends_with("crates/shigaki-srv-common/src/shigv2.rs")
            && prod.contains("fs::rename(&tmp_path, dest)")
            && !prod.contains("sync_parent_dir"))
        || (rel_str.ends_with("crates/shigaki-srv/src/dr/crypto_io.rs")
            && prod.contains("enc.v2tmp"))
        || (rel_str.ends_with("crates/shigaki-srv/src/ops/host_ops.rs")
            && prod.contains(".shigaki-srv.new"))
        || (rel_str.ends_with("crates/shigaki-srv/src/chassis_vault.rs")
            && prod.contains("CHASSIS_LUKS_IMG.tmp"))
        || (rel_str.ends_with("crates/shigaki-srv/src/disk_healer.rs")
            && prod.contains("fn write_baselines_json")
            && prod.contains("fs::write(path"))
        || (rel_str.ends_with("crates/shigaki-srv/src/dr/rpo.rs")
            && prod.contains("fs::write(&last_lsn_path"))
    {
        findings.push(make_finding(
            "FS-RENAME-SIBLING-007",
            Severity::High,
            "Persistence writer uses cross-mount/static rename or unsynced fs::write; stage sibling temp + sync_all + sync_parent_dir",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_freshcredit_file(file: &Path, rel_str: &str, content: &str, findings: &mut Vec<Finding>) {
    if is_test_or_vendor(rel_str)
        || rel_str.starts_with("crates/ais-")
        || (rel_str.starts_with("crates/autoresearch-harness/") && !rel_str.contains("genomics"))
        || rel_str.ends_with("freshcredit-org/lib/genomics-opfs-vault.mjs")
    {
        return;
    }
    if rel_str.starts_with("apps/") || rel_str.starts_with("crates/") {
        if rel_str.contains("/genomics/") || rel_str.contains("/wetlab/") {
            findings.push(make_finding(
                "FC-GINA-001",
                Severity::Critical,
                format!("Forbidden genomics/wetlab directory artifact '{rel_str}' inside commercial FreshCredit repository"),
                file.to_path_buf(),
                1,
            ));
            return;
        }
        for marker in [
            "docas_genomics",
            "AlphaGenomeAdapter",
            "build_boltz2_docking_spec",
            "extract_pgx_pgs_and_sim_genome",
            "/v1/process/genome",
            "SIM_LOCUS_GENOTYPE_MAP",
            "build_alphagenome_avi_payload",
            "score_alphagenome_variants",
            "muse_fnirs_raw",
            "Library/Messages/chat.db",
            "knowledgeC.db",
        ] {
            if content.contains(marker) {
                findings.push(make_finding(
                    "FC-GINA-001",
                    Severity::Critical,
                    format!("Statutory GINA/ECOA firewall breach: commercial FreshCredit references '{marker}'"),
                    file.to_path_buf(),
                    1,
                ));
            }
        }
        if matches!(
            file.extension().and_then(|e| e.to_str()),
            Some("rs" | "py" | "js" | "ts" | "tsx")
        ) && !rel_str.starts_with("crates/ais-")
            && !rel_str.starts_with("crates/autoresearch-harness/")
        {
            let prod = if rel_str.ends_with(".rs") {
                crate::ast::strip_cfg_test_blocks(content)
            } else {
                content.to_string()
            };
            for (idx, line) in prod.lines().enumerate() {
                let t = line.trim();
                if t.starts_with("//") || t.starts_with('#') {
                    continue;
                }
                for bad in [
                    "/srv/",
                    "/etc/freshcredit/",
                    "/dev/shm/freshcredit_",
                    "/var/lib/docker/",
                    "/home/shigaki89/",
                    "Command::new(\"curl\")",
                    "Logitech BRIO",
                    "Blue Yeti",
                    "avfoundation",
                ] {
                    if t.contains(bad) {
                        findings.push(make_finding(
                            "FC-PORTABLE-001",
                            Severity::High,
                            format!("Bare-metal host path or single-vendor device '{bad}' hardcoded in portable FreshCredit app/crate"),
                            file.to_path_buf(),
                            idx + 1,
                        ));
                    }
                }
            }
        }
    }
    let mgw_docker = ["apps/", "service/media-gateway/Dockerfile"].concat();
    if rel_str == mgw_docker && !content.contains("USER 65532:65532") {
        findings.push(make_finding(
            "FC-MEDIA-001",
            Severity::Critical,
            "media-gateway Dockerfile must run rootless as USER 65532:65532",
            file.to_path_buf(),
            1,
        ));
    }
    let mgw_video = ["apps/", "service/media-gateway/src/video.rs"].concat();
    if rel_str == mgw_video && content.contains("fps=5") {
        findings.push(make_finding(
            "FC-MEDIA-001",
            Severity::High,
            "rPPG video frame extraction below 15 fps causes Nyquist aliasing across 45..=180 BPM",
            file.to_path_buf(),
            1,
        ));
    }
}
fn check_research_file(file: &Path, rel_str: &str, content: &str, findings: &mut Vec<Finding>) {
    if is_test_or_vendor(rel_str) || rel_str.contains("_private_vault") {
        return;
    }
    if (rel_str.contains("docas_genomics") || rel_str.contains("docas-genomics"))
        && !rel_str.ends_with("test_cross_repo_parity.py")
        && content.contains("freshcredit-app")
        && !content.contains("!r1.contains(\"freshcredit-app\")")
    {
        findings.push(make_finding(
            "RES-CUSTODY-001",
            Severity::High,
            "Non-commercial genomics module defaults to commercial GCP project 'freshcredit-app'; use 'docas-research-org'",
            file.to_path_buf(),
            1,
        ));
    }

    let is_hermetic_zone = (rel_str.starts_with("code/simulations/")
        || rel_str.starts_with("code/empirical/")
        || rel_str.starts_with("formal/"))
        && !rel_str.contains("ephemeral_compute/")
        && !rel_str.contains("test_cross_repo_parity.py");
    if is_hermetic_zone && rel_str.ends_with(".py") {
        if let Some(m) = HARDWARE_IMPORT_RE.find(content) {
            let line = content[..m.start()].lines().count() + 1;
            findings.push(make_finding(
                "RES-HERMETIC-001",
                Severity::High,
                format!(
                    "Hermetic Research simulation/empirical module imports live hardware/TCC/web-service dependency '{}'",
                    m.as_str().trim()
                ),
                file.to_path_buf(),
                line,
            ));
        }
        for tcc in [
            "Library/Messages/chat.db",
            "open_chat_db_readonly",
            "chat.db",
            "AddressBook",
            "Safari/History.db",
            "knowledgeC.db",
            "CoreBluetooth",
        ] {
            if content.contains(tcc) {
                findings.push(make_finding(
                    "RES-HERMETIC-001",
                    Severity::High,
                    format!("Hermetic Research module references host-only macOS TCC/hardware artifact '{tcc}'"),
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }

    if (rel_str.starts_with("protocols/")
        || rel_str.starts_with("code/")
        || rel_str.starts_with("docs/"))
        && !rel_str.ends_with("boundary_rules.rs")
        && !rel_str.contains("check_manuscript_sync.py")
    {
        for (pii, desc) in [
            ("765-1764", "PI personal phone number"),
            ("4257651764", "PI personal phone digits"),
            ("UNIT 2007", "PI residential unit number"),
            ("devonshigaki@gmail.com", "PI personal Gmail address"),
            (
                "Submission ID 200183749",
                "Active WCG IRB portal submission ID",
            ),
        ] {
            if content.contains(pii) {
                findings.push(make_finding(
                    "RES-PII-001",
                    Severity::Critical,
                    format!(
                        "Tracked Research file leaks redacted {desc} outside `_private_vault/`"
                    ),
                    file.to_path_buf(),
                    1,
                ));
            }
        }
        if (rel_str.starts_with("protocols/irb/") || rel_str.ends_with("build_irb_packets.py"))
            && content.contains("ChaCha20Poly1305")
        {
            findings.push(make_finding(
                "RES-PII-001",
                Severity::Medium,
                "IRB packet references ChaCha20Poly1305 instead of implemented RFC 9180 AES-256-GCM",
                file.to_path_buf(),
                1,
            ));
        }
        let norm_py: String = strip_py_comments(content)
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        if rel_str.ends_with("build_irb_packets.py")
            && (content.contains("private_mode") || content.contains("--private"))
            && norm_py.contains("_write(\"wcg_irb\"")
            && !content.contains("if not private_mode:")
        {
            findings.push(make_finding(
                "RES-PII-002",
                Severity::Critical,
                "IRB packet builder writes private-interpolated WCG files outside `_private_vault/` when private_mode=True",
                file.to_path_buf(),
                1,
            ));
        }
        let prod_py = strip_py_comments(content);
        if (rel_str.ends_with("process_fnirs_mbll.py") || rel_str.contains("fnirs_"))
            && (prod_py.contains("sosfiltfilt(") || prod_py.contains("filtfilt("))
            && !prod_py.contains("sosfilt(")
        {
            findings.push(make_finding(
                "RES-CAUSAL-DSP-001",
                Severity::High,
                "fNIRS/EEG event-contrast module uses acausal zero-phase filtfilt/sosfiltfilt without exposing causal forward sosfilt() mode (pre-stimulus leakage)",
                file.to_path_buf(),
                1,
            ));
        }
        if rel_str.ends_with("muse_lsl_vault_bridge.py")
            && prod_py.contains("def tddr_motion_correct(")
            && (!prod_py.contains("sosfilt(") || !prod_py.contains("sosfilt_zi("))
        {
            findings.push(make_finding(
                "RES-CAUSAL-DSP-003",
                Severity::High,
                "muse_lsl_vault_bridge TDDR filter runs acausal filtfilt without causal sosfilt + sosfilt_zi online mode",
                file.to_path_buf(),
                1,
            ));
        }
        if rel_str.contains("wetlab_hardware/") && prod_py.contains("CREATE TABLE") {
            let compact_sq: String = prod_py.chars().filter(|c| !c.is_whitespace()).collect();
            if !compact_sq.contains("credit_decisioning_prohibited")
                || !compact_sq.contains("CHECK(credit_decisioning_prohibited=1)")
            {
                findings.push(make_finding(
                    "RES-SEQUESTER-DDL-001",
                    Severity::Critical,
                    "Wet-lab SQLite schema omits statutory Sequestration Wall column/CHECK (credit_decisioning_prohibited = 1)",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
}

fn check_python_exec_deser_and_kdf(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if is_test_or_vendor(rel_str) || !rel_str.ends_with(".py") {
        return;
    }
    let prod_py = strip_py_comments(content);
    let compact_py: String = prod_py.chars().filter(|c| !c.is_whitespace()).collect();
    if prod_py.contains("pbkdf2_hmac(")
        && prod_py.contains("kdf_iterations")
        && !(prod_py.contains("MAX_KDF_ITERATIONS") && prod_py.contains("MIN_KDF_ITERATIONS"))
    {
        findings.push(make_finding(
            "CRYPTO-KDF-BOUND-001",
            Severity::Critical,
            "Python PBKDF2 decryptor reads untrusted `kdf_iterations` without BOTH MIN_KDF_ITERATIONS and MAX_KDF_ITERATIONS bounds (CWE-326/CWE-400)",
            file.to_path_buf(),
            1,
        ));
    }
    if compact_py.contains("ifverify_sha256andbundle.get(\"sha256_manifest\"):") {
        findings.push(make_finding(
            "CRYPTO-KDF-BOUND-001",
            Severity::High,
            "Bundle verification fails open when `sha256_manifest` key is omitted (require manifest when verify_sha256=True)",
            file.to_path_buf(),
            1,
        ));
    }
    if prod_py.contains("def verify_sealed_ledger(")
        && (!prod_py.contains("_compute_witness_tag")
            || !prod_py.contains("expected_min_entries")
            || !prod_py.contains("expected_head_hash"))
    {
        findings.push(make_finding(
            "SEC-VAULT-TAIL-001",
            Severity::Critical,
            "Sealed vault verifier lacks HMAC witness head authentication (_compute_witness_tag) and caller-pinned expected_min_entries/expected_head_hash tail-truncation guard",
            file.to_path_buf(),
            1,
        ));
    }
    if prod_py.contains("def hash_challenge(") && !prod_py.contains("len(tag") {
        findings.push(make_finding(
            "SEC-VAULT-TAIL-001",
            Severity::High,
            "Standalone Fiat-Shamir hash_challenge omits 4-byte length-prefixed domain-tag serialization (Frozen Heart ambiguity)",
            file.to_path_buf(),
            1,
        ));
    }
    if (prod_py.contains("\"docker\", \"run\"") || prod_py.contains("'docker', 'run'"))
        && (!prod_py.contains("--cap-drop=ALL")
            || !prod_py.contains("no-new-privileges")
            || !prod_py.contains("--network=none"))
    {
        findings.push(make_finding(
            "SEC-CONTAINER-PHI-001",
            Severity::Critical,
            "Genomic/structural Docker runner lacks --network=none, --cap-drop=ALL, or --security-opt=no-new-privileges least-privilege flags",
            file.to_path_buf(),
            1,
        ));
    }
    if prod_py.contains("[\"gcloud\"")
        && (!prod_py.contains("gs://")
            || !prod_py.contains("\"--\"")
            || !prod_py.contains("timeout="))
    {
        findings.push(make_finding(
            "SEC-CONTAINER-PHI-001",
            Severity::High,
            "GCS transfer subprocess lacks strict gs:// URI validation, `--` option termination, or explicit timeout=",
            file.to_path_buf(),
            1,
        ));
    }
    for (line_num, stmt) in py_lexer::iter_py_logical_statements(content) {
        let code = py_lexer::compact_py_stmt(&stmt);
        if code.is_empty() {
            continue;
        }
        if code.contains("os.system(") && !rel_str.ends_with("candidate_estimator.py") {
            findings.push(make_finding(
                "SEC-EXEC-DESER-001",
                Severity::Critical,
                "Python module executes shell via os.system() (CWE-78); use argument-list subprocess.run([...])",
                file.to_path_buf(),
                line_num,
            ));
        }
        if code.contains("pickle.loads(")
            || code.contains("pickle.load(")
            || code.contains("allow_pickle=True")
        {
            findings.push(make_finding(
                "SEC-EXEC-DESER-001",
                Severity::Critical,
                "Unsafe pickle/allow_pickle=True deserialization permits arbitrary code execution (CWE-502)",
                file.to_path_buf(),
                line_num,
            ));
        }
        if code.contains("torch.load(")
            && code.contains("weights_only=False")
            && !prod_py.contains("ALLOW_UNSAFE")
        {
            findings.push(make_finding(
                "SEC-EXEC-DESER-001",
                Severity::Critical,
                "Unconditional torch.load(..., weights_only=False) fallback opens pickle RCE (CWE-502)",
                file.to_path_buf(),
                line_num,
            ));
        }
        if code.contains("trust_remote_code=True") && !prod_py.contains("TRUST_REMOTE_CODE") {
            findings.push(make_finding(
                "SEC-EXEC-DESER-001",
                Severity::High,
                "Unconditional trust_remote_code=True executes remote model code without explicit opt-in guard (CWE-94)",
                file.to_path_buf(),
                line_num,
            ));
        }
    }
}

fn check_rust_pkg_and_test_vacuity(
    root: &Path,
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    let lower = rel_str.to_ascii_lowercase();
    if lower.contains("/target/")
        || lower.contains("/.git/")
        || lower.contains("/fixtures/")
        || lower.contains("crates/ais-core/src/doctor/")
        || lower.contains("crates/ais-core/src/boundary_rules")
        || lower.ends_with("crates/ais-core/src/autoresearch_scanner.rs")
        || lower.ends_with("crates/ais-core/src/autoresearch_holdout.rs")
        || lower.ends_with("crates/ais-core/src/meta.rs")
        || !rel_str.ends_with(".rs")
    {
        return;
    }

    // PKG-HERMETIC-001: include_str!/include_bytes! must not escape enclosing [workspace] root.
    if content.contains("include_str!(\"../") || content.contains("include_bytes!(\"../") {
        let abs_file = if file.is_absolute() {
            file.to_path_buf()
        } else {
            root.join(file)
        };
        let mut ws_root_opt: Option<PathBuf> = None;
        if abs_file.exists() {
            let mut cur = abs_file.parent();
            while let Some(d) = cur {
                let cargo = d.join("Cargo.toml");
                if cargo.is_file() {
                    if let Ok(txt) = fs::read_to_string(&cargo) {
                        if txt.contains("[workspace]") {
                            ws_root_opt = Some(d.to_path_buf());
                            break;
                        }
                    }
                }
                cur = d.parent();
            }
        }
        let depth_under_ws = ws_root_opt
            .as_ref()
            .and_then(|ws| abs_file.parent()?.strip_prefix(ws).ok())
            .map(|p| p.components().count())
            .unwrap_or_else(|| {
                Path::new(rel_str)
                    .parent()
                    .and_then(|p| p.file_name())
                    .map_or(1, |n| if n == "src" { 1 } else { 2 })
            });
        for (idx, line) in content.lines().enumerate() {
            let t = line.trim();
            if t.starts_with("//") {
                continue;
            }
            for pat in ["include_str!(\"", "include_bytes!(\""] {
                if let Some(pos) = t.find(pat) {
                    let arg = &t[pos + pat.len()..];
                    let inc_path = arg.split('"').next().unwrap_or("");
                    let ups = inc_path.matches("../").count();
                    if ups > depth_under_ws {
                        findings.push(make_finding(
                            "PKG-HERMETIC-001",
                            Severity::High,
                            format!(
                                "Compile-time `{pat}{inc_path}\")` escapes enclosing [workspace] root (breaks cargo package & cargo-mutants)"
                            ),
                            file.to_path_buf(),
                            idx + 1,
                        ));
                    }
                }
            }
        }
    }

    // TEST-VACUITY-001: Flag #[test] functions asserting only self-computed `.pass` / `.all_criteria_pass` without relational bounds.
    let lines: Vec<&str> = content.lines().collect();
    let mut i = 0usize;
    while i < lines.len() {
        if lines[i].trim().starts_with("#[test]") {
            let mut body = String::new();
            let mut brace_depth = 0i32;
            let mut saw_brace = false;
            let mut j = i + 1;
            while j < lines.len() {
                body.push_str(lines[j]);
                body.push('\n');
                for ch in lines[j].chars() {
                    if ch == '{' {
                        brace_depth += 1;
                        saw_brace = true;
                    } else if ch == '}' {
                        brace_depth -= 1;
                    }
                }
                if saw_brace && brace_depth <= 0 {
                    break;
                }
                j += 1;
            }
            let asserts_self_pass = body.contains(".all_criteria_pass)")
                || body.contains(".all_pass)")
                || body.contains("().pass)");
            let has_numeric_assert = body.contains("assert_eq!")
                || body.contains("assert_ne!")
                || body.contains('<')
                || body.contains('>')
                || body.contains("==");
            if asserts_self_pass && !has_numeric_assert {
                findings.push(make_finding(
                    "TEST-VACUITY-001",
                    Severity::Medium,
                    "Rust #[test] asserts only self-computed `.pass` / `.all_criteria_pass` boolean without quantitative invariants",
                    file.to_path_buf(),
                    i + 1,
                ));
            }
            i = j + 1;
            continue;
        }
        i += 1;
    }

    let is_sham_test_exempt = rel_str.starts_with("xtask/")
        || lower.contains("/xtask/")
        || lower.contains("/tests/")
        || lower.ends_with("_test.rs")
        || lower.ends_with("_tests.rs")
        || lower.ends_with("/tests.rs")
        || crate::provenance::is_test_or_mock_path(file);
    if !is_sham_test_exempt && crate::test_gaps::is_tautological_inline_rust_test_block(content) {
        findings.push(make_finding(
            "TEST-VACUITY-002",
            Severity::High,
            "Inline #[cfg(test)] block references zero production symbols defined in this file (tautological stub)",
            file.to_path_buf(),
            1,
        ));
    }

    let prod_rs = crate::ast::strip_cfg_test_blocks(content);
    if (prod_rs.contains("TFP_AUDIT_V2:") || prod_rs.contains("fn verify_audit_chain("))
        && (!prod_rs.contains("contains(':')")
            || !prod_rs.contains("checked_add")
            || !prod_rs.contains("entries.is_empty()"))
    {
        findings.push(make_finding(
            "CRYPTO-AUDIT-CHAIN-001",
            Severity::High,
            "Audit-chain builder/verifier must reject ':' delimiter in tenant_id, use checked_add on version, and fail closed on empty chains",
            file.to_path_buf(),
            1,
        ));
    }
    if prod_rs.contains("while i < n") && prod_rs.contains("let j = i + 1 +") {
        findings.push(make_finding(
            "POT-INDEX-LOOP-002",
            Severity::Medium,
            "Unbounded while-cursor loop advancing by multi-term arithmetic risks mutation-test infinite loops; bound with `for _ in 0..n`",
            file.to_path_buf(),
            1,
        ));
    }
    if prod_rs.contains("fn verify_manifest_file(")
        && (!prod_rs.contains("ParentDir") || !prod_rs.contains("meta.bytes"))
    {
        findings.push(make_finding(
            "SEC-MANIFEST-BIJ-001",
            Severity::High,
            "Manifest verifier must reject ParentDir/absolute traversal and verify total_files_hashed & meta.bytes",
            file.to_path_buf(),
            1,
        ));
    }
    if prod_rs.contains("fn verify_manifest_file(") && !prod_rs.contains("UNSEALED_ASSET") {
        findings.push(make_finding(
            "SEC-MANIFEST-BIJ-002",
            Severity::High,
            "Rust verify_manifest_file checks only manifest->disk; enforce bidirectional bijection (UNSEALED_ASSET)",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_promoter_and_edge_security(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if is_test_or_vendor(rel_str) {
        return;
    }
    let fname = file.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if (rel_str.contains("promoter") || fname == "http.rs")
        && rel_str.ends_with(".rs")
        && content.contains("MAX_ACTIVE_JOBS")
    {
        if let Some(idx) = content.find("MAX_ACTIVE_JOBS") {
            let tail: String = content[idx..].chars().take(600).collect();
            if tail.contains("g.remove(") && !tail.contains("429") {
                findings.push(make_finding(
                    "SEC-PROMOTER-001",
                    Severity::High,
                    "Ephemeral promoter silently evicts tracked active_jobs entries at MAX_ACTIVE_JOBS instead of failing closed with HTTP 429",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }

    if fname.ends_with("standby-worker.js") && content.contains("async function proxyToUpstream") {
        let lower = content.to_ascii_lowercase();
        let strips_auth = lower.contains("headers.delete(\"cookie\")")
            && lower.contains("headers.delete(\"authorization\")");
        let checks_origin = content.contains("new URL(") && content.contains(".origin");
        if !strips_auth || !checks_origin {
            findings.push(make_finding(
                "SEC-PROMOTER-001",
                Severity::High,
                "Cloudflare edge proxy must strip Cookie/Authorization headers and enforce URL origin-equality before upstream fetch()",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if fname.ends_with("standby-worker.js")
        && content.contains("ALLOWED_GET_PATHS")
        && content
            .lines()
            .any(|l| l.contains("ALLOWED_GET_PATHS") && l.contains("\"/healthz\""))
    {
        findings.push(make_finding(
            "SEC-EDGE-HEALTH-002",
            Severity::High,
            "Edge standby worker places `/healthz` in public ALLOWED_GET_PATHS, bypassing handleHealthCheck / REQUIRE_PROBE_AUTH",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_agent_hook_security(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if is_test_or_vendor(rel_str) || !rel_str.ends_with("hooks.rs") {
        return;
    }
    let prod = crate::ast::strip_cfg_test_blocks(content);
    if !prod.contains("struct PreToolUseInput") {
        return;
    }
    let has_string_params = prod
        .find("struct PreToolUseInput")
        .map(|pos| {
            let slice: String = prod[pos..].chars().take(300).collect();
            let end = slice.find('}').unwrap_or(slice.len());
            slice[..end].contains("BTreeMap<String, String>")
        })
        .unwrap_or(false);
    if has_string_params || prod.contains("serde_json::from_str(raw_stdin).unwrap_or_default()") {
        findings.push(make_finding(
            "AGENT-HOOK-FAILCLOSED-001",
            Severity::Critical,
            "Agent PreToolUse hook uses BTreeMap<String, String> or unwrap_or_default() on raw_stdin, failing open on JSON arrays or malformed payloads",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_shred_hygiene(file: &Path, rel_str: &str, content: &str, findings: &mut Vec<Finding>) {
    if is_test_or_vendor(rel_str) {
        return;
    }
    if rel_str.ends_with(".sh")
        && content.contains("cryptsetup close")
        && content.contains("docas_nvme_crypt")
    {
        if let (Some(find_pos), Some(crypt_pos)) = (
            content.find("find \"${SCRATCH_DIR}\" -type f -exec shred"),
            content.find("cryptsetup close docas_nvme_crypt"),
        ) {
            if find_pos < crypt_pos {
                let between = &content[find_pos..crypt_pos];
                let guarded_after_crypt =
                    between.contains("else") && content[..find_pos].contains("cryptsetup close");
                if !guarded_after_crypt {
                    findings.push(make_finding(
                        "RES-SHRED-001",
                        Severity::High,
                        "Ephemeral NVMe cleanup runs O(N) file shred before O(1) dm-crypt cryptographic erase (`cryptsetup close`) under 90s preemption budget",
                        file.to_path_buf(),
                        1,
                    ));
                }
            }
        }
    }
    if rel_str.ends_with(".sh")
        && content.contains("mdadm --create /dev/md0")
        && content.contains("blkdiscard")
    {
        let sh_code: String = content
            .lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n");
        if sh_code.contains("blkdiscard")
            && (!sh_code.contains("mdadm --stop /dev/md0")
                || sh_code
                    .find("mdadm --stop /dev/md0")
                    .is_none_or(|stop_pos| {
                        sh_code
                            .find("blkdiscard")
                            .is_some_and(|blk_pos| stop_pos > blk_pos)
                    }))
        {
            findings.push(make_finding(
                "RES-SHRED-002",
                Severity::High,
                "RAID-0 ephemeral NVMe teardown must run `mdadm --stop /dev/md0` before `blkdiscard` so kernel MD holder claims do not block discard",
                file.to_path_buf(),
                1,
            ));
        }
    }

    if rel_str.ends_with(".rs") && content.contains("fn overwrite_and_unlink(") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("while remaining > 0") {
            findings.push(make_finding(
                "POT-SHRED-LOOP-001",
                Severity::High,
                "Unbounded `while remaining > 0` file-shred loop risks infinite zero-fill under mutation; bound with `for _ in 0..` and `saturating_sub`",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with(".rs") && content.contains("fn shred_") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if let Some(pos) = prod.find("fn shred_") {
            let snippet: String = prod[pos..].chars().take(1200).collect();
            let uses_lstat =
                snippet.contains("file_type()") || snippet.contains("symlink_metadata");
            if !uses_lstat && (snippet.contains(".is_file()") || snippet.contains(".is_dir()")) {
                findings.push(make_finding(
                    "RES-SHRED-001",
                    Severity::Critical,
                    "Privileged shred routine uses symlink-following .is_file()/.is_dir() (CWE-59); use symlink_metadata()/file_type()",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_k8s_pss_and_digest_detection() {
        let mut f = Vec::new();
        let bad = "image: busybox:1.36\nadd: [\"DAC_OVERRIDE\"]\nhostPath:\n  path: /dev/shm\n";
        check_k8s_manifest_file(
            Path::new("infra/k8s/03-databases.yaml"),
            "infra/k8s/03-databases.yaml",
            bad,
            &mut f,
        );
        assert!(f.iter().any(|x| x.rule_code == "K8S-002"));
        assert!(f.iter().any(|x| x.rule_code == "K8S-PSS-001"));
    }

    #[test]
    fn test_autoresearch_sandbox_and_honesty() {
        let mut f = Vec::new();
        autoresearch_rules::check_autoresearch_file(
            Path::new("src/adversary.rs"),
            "crates/autoresearch-harness/src/adversary.rs",
            "pub fn leak() { let _ = std::fs::read_to_string(\"x\"); }",
            &mut f,
        );
        autoresearch_rules::check_autoresearch_file(
            Path::new("prepare.py"),
            "code/tools/autoresearch/prepare.py",
            "val_users = _gen_cohort(250, seed=20000)",
            &mut f,
        );
        autoresearch_rules::check_autoresearch_file(
            Path::new("autoresearch_results.tsv"),
            "audit/raw/autoresearch_results.tsv",
            "a283dd5\t32.2\t0.19\t0.0\tmeasured\tC0_baseline_daily_only",
            &mut f,
        );
        autoresearch_rules::check_autoresearch_file(
            Path::new("autoresearch_results.tsv"),
            "audit/raw/autoresearch_results.tsv",
            "a283dd5\t32.2\t0.19\t0.0\tmeasured\tcustom_bench",
            &mut f,
        );
        assert_eq!(
            f.iter()
                .filter(|x| x.rule_code == "AUTO-SANDBOX-001")
                .count(),
            2
        );
        assert_eq!(
            f.iter()
                .filter(|x| x.rule_code == "AUTO-TSV-SCHEMA-001")
                .count(),
            1
        );
        assert_eq!(
            f.iter()
                .filter(|x| x.rule_code == "AUTO-HONEST-001")
                .count(),
            1
        );
    }

    #[test]
    fn test_freshcredit_gina_and_research_custody() {
        let mut fc = Vec::new();
        check_freshcredit_file(
            Path::new("crates/sim-core/research/genomics/service.py"),
            "crates/sim-core/research/genomics/service.py",
            "from docas_genomics.pgx_and_pgs import CLINICAL_PANEL",
            &mut fc,
        );
        assert!(fc.iter().any(|x| x.rule_code == "FC-GINA-001"));

        let mut res = Vec::new();
        check_research_file(
            Path::new("code/empirical/genomics_panel/ephemeral_compute/docas-genomics-promoter/src/lib.rs"),
            "code/empirical/genomics_panel/ephemeral_compute/docas-genomics-promoter/src/lib.rs",
            "let p = \"freshcredit-app\";",
            &mut res,
        );
        assert!(res.iter().any(|x| x.rule_code == "RES-CUSTODY-001"));
    }

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let id = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "ais_boundary_test_{prefix}_{}_{}",
                std::process::id(),
                id
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create temp test dir");
            Self { path }
        }

        fn write(&self, rel: &str, content: &str) {
            let p = self.path.join(rel);
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent).expect("create parent dir");
            }
            fs::write(p, content).expect("write temp file");
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn test_toolchain_parity_detection() {
        let dir = TempDirGuard::new("toolchain_parity");
        dir.write(
            "Cargo.toml",
            "[workspace]\nmembers = [\"crates/a\"]\nexclude = [\"sub/ws\"]\n",
        );
        dir.write(
            "sub/ws/rust-toolchain.toml",
            "[toolchain]\nchannel = \"1.86.0\"\n",
        );
        dir.write("rust-toolchain.toml", "[toolchain]\nchannel = \"1.84.0\"\n");

        let mut findings = Vec::new();
        check_toolchain_parity_and_split_brain(&dir.path, &BTreeSet::new(), &mut findings);
        assert_eq!(
            findings
                .iter()
                .filter(
                    |x| x.rule_code == "PKG-TOOLCHAIN-PARITY-001" && x.severity == Severity::High
                )
                .count(),
            1
        );

        dir.write("rust-toolchain.toml", "[toolchain]\nchannel = \"1.86.0\"\n");
        let mut clean = Vec::new();
        check_toolchain_parity_and_split_brain(&dir.path, &BTreeSet::new(), &mut clean);
        assert!(!clean
            .iter()
            .any(|x| x.rule_code == "PKG-TOOLCHAIN-PARITY-001"));
    }

    #[test]
    fn test_split_brain_and_merkle_lock_detection() {
        let dir = TempDirGuard::new("split_brain");
        dir.write("crates/ais-core/src/lib.rs", "pub fn ok() {}\n");
        dir.write("crates/sim-core/src/lib.rs", "pub fn sim() {}\n");

        let mut findings = Vec::new();
        check_toolchain_parity_and_split_brain(&dir.path, &BTreeSet::new(), &mut findings);
        assert!(findings
            .iter()
            .any(|x| x.rule_code == "BND-SPLIT-BRAIN-001" && x.severity == Severity::High));
        assert!(findings
            .iter()
            .any(|x| x.rule_code == "AIS-SPLIT-BRAIN-LOCK-002" && x.severity == Severity::High));

        dir.write("scripts/sync-foundations.sh", "#!/bin/sh\n");
        dir.write(
            "crates/ais-core/src/lib.rs",
            "pub const AIS_SOURCE_MERKLE_HEX: &str = \"abc\";\n",
        );
        dir.write("crates/ais-core/build.rs", "fn main() {}\n");

        let mut clean = Vec::new();
        check_toolchain_parity_and_split_brain(&dir.path, &BTreeSet::new(), &mut clean);
        assert!(!clean
            .iter()
            .any(|x| x.rule_code == "BND-SPLIT-BRAIN-001"
                || x.rule_code == "AIS-SPLIT-BRAIN-LOCK-002"));
    }

    #[test]
    fn test_git_hook_isolation_detection() {
        let dir = TempDirGuard::new("git_hooks");
        dir.write("Cargo.toml", "[package]\nname = \"demo\"\n");
        dir.write("ais.yaml", "pallets: []\n");
        dir.write(".mcp.json", "{}\n");
        dir.write(
            ".git/config",
            "[core]\n\thooksPath = ../sibling/.githooks\n",
        );

        let mut findings = Vec::new();
        check_toolchain_parity_and_split_brain(&dir.path, &BTreeSet::new(), &mut findings);
        assert_eq!(
            findings
                .iter()
                .filter(|x| x.rule_code == "GIT-HOOK-ISOLATION-001" && x.severity == Severity::High)
                .count(),
            1
        );

        dir.write(".git/config", "[core]\n\thooksPath = .githooks\n");
        let mut clean = Vec::new();
        check_toolchain_parity_and_split_brain(&dir.path, &BTreeSet::new(), &mut clean);
        assert!(!clean
            .iter()
            .any(|x| x.rule_code == "GIT-HOOK-ISOLATION-001"));
    }

    #[test]
    fn test_freshcredit_ghost_crate_detection() {
        let dir = TempDirGuard::new("ghost_crate");
        dir.write("Cargo.toml", "[package]\nname = \"demo\"\n");
        dir.write("ais.yaml", "pallets: [freshcredit]\n");
        dir.write(".mcp.json", "{}\n");
        dir.write(".git/HEAD", "ref: refs/heads/main\n");
        dir.write("crates/agent-core/src/lib.rs", "// orphan\n");

        let mut pallets = BTreeSet::new();
        pallets.insert(PalletKind::FreshCredit);

        let mut findings = Vec::new();
        check_toolchain_parity_and_split_brain(&dir.path, &pallets, &mut findings);
        assert_eq!(
            findings
                .iter()
                .filter(|x| {
                    x.rule_code == "CLEAN-SEP-9REPO-REVERSE-DAG-AND-GHOST-DIR-001"
                        && x.severity == Severity::High
                })
                .count(),
            1
        );

        dir.write(
            "crates/agent-core/Cargo.toml",
            "[package]\nname = \"agent-core\"\n",
        );
        let mut clean = Vec::new();
        check_toolchain_parity_and_split_brain(&dir.path, &pallets, &mut clean);
        assert!(!clean
            .iter()
            .any(|x| x.rule_code == "CLEAN-SEP-9REPO-REVERSE-DAG-AND-GHOST-DIR-001"));
    }
}
