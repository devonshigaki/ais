use super::py_lexer::{compact_py_stmt, iter_py_logical_statements, strip_py_comments};
use super::{extract_workspace_exclude, is_test_or_vendor, make_finding};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::Path;
use walkdir::WalkDir;

fn collect_py_aliases(prod_py: &str) -> (HashMap<String, String>, HashMap<String, String>) {
    let mut mod_aliases = HashMap::new();
    let mut fn_aliases = HashMap::new();
    for line in prod_py.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("import ") {
            for part in rest.split(',') {
                if let Some((orig, alias)) = part.trim().split_once(" as ") {
                    let o = orig.trim();
                    if matches!(
                        o,
                        "pickle" | "os" | "marshal" | "shelve" | "yaml" | "subprocess"
                    ) {
                        mod_aliases.insert(alias.trim().to_string(), o.to_string());
                    }
                }
            }
        } else if let Some(rest) = t.strip_prefix("from ") {
            if let Some((m, names)) = rest.split_once(" import ") {
                let m = m.trim();
                for part in names.split(',') {
                    let p = part.trim();
                    let (orig, alias) = p
                        .split_once(" as ")
                        .map(|(o, a)| (o.trim(), a.trim()))
                        .unwrap_or((p, p));
                    let full = format!("{m}.{orig}");
                    if matches!(
                        full.as_str(),
                        "pickle.load"
                            | "pickle.loads"
                            | "os.system"
                            | "os.popen"
                            | "marshal.load"
                            | "marshal.loads"
                            | "shelve.open"
                    ) {
                        fn_aliases.insert(alias.to_string(), full);
                    }
                }
            }
        }
    }
    (mod_aliases, fn_aliases)
}

pub(super) fn check_py_deser_tmp_drop_and_stats(
    file: &Path,
    rel_str: &str,
    content: &str,
    pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    let lower = rel_str.to_ascii_lowercase();
    if lower.contains("/target/")
        || lower.contains("/.git/")
        || lower.contains("/fixtures/")
        || !rel_str.ends_with(".py")
    {
        return;
    }
    let prod_py = strip_py_comments(content);
    if prod_py.contains("os.walk")
        && (prod_py.contains("fc_dir") || prod_py.contains("freshcredit"))
        && prod_py.contains("docas_genomics")
        && !prod_py.contains("ais-core")
    {
        findings.push(make_finding(
            "BND-LINTER-SELF-001",
            Severity::Medium,
            "Cross-repo GINA firewall walker must exclude `ais-core` to avoid tripping on compliance rule literals",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("build_osf_sha256_manifest.py")
        && prod_py.contains("def verify_manifest(")
        && (!prod_py.contains("_discover_manifest_candidates")
            || (prod_py.contains("\".yaml\"") && !prod_py.contains("\".yml\""))
            || prod_py.contains("\".mobileconfig\""))
    {
        findings.push(make_finding(
            "SEC-MANIFEST-BIJ-001",
            Severity::High,
            "Manifest verifier must share `_discover_manifest_candidates`, seal both `.yaml` and `.yml` workflows, and drop tombstoned `.mobileconfig`",
            file.to_path_buf(),
            1,
        ));
    }
    if is_test_or_vendor(rel_str) || rel_str.ends_with("test_cross_repo_parity.py") {
        return;
    }
    let (mod_aliases, fn_aliases) = collect_py_aliases(&prod_py);
    let allow_pickle = prod_py.contains("ALLOW_UNSAFE_PICKLE");
    let allow_yaml = prod_py.contains("ALLOW_UNSAFE_YAML");
    for (line_num, stmt) in iter_py_logical_statements(content) {
        let compact = compact_py_stmt(&stmt);
        check_py_deser_line(
            file,
            line_num,
            &compact,
            &prod_py,
            allow_pickle,
            allow_yaml,
            &mod_aliases,
            &fn_aliases,
            findings,
        );
    }

    let compact_all: String = prod_py.chars().filter(|c| !c.is_whitespace()).collect();
    if prod_py.contains("urlopen(")
        && !compact_all.contains("startswith(\"https://\")")
        && !compact_all.contains("startswith('https://')")
        && !compact_all.contains(".scheme!=\"https\"")
        && !compact_all.contains(".scheme==\"https\"")
    {
        findings.push(make_finding(
            "SEC-PY-TMP-001",
            Severity::High,
            "urllib urlopen() lacks explicit https:// scheme validation (CWE-22/SSRF)",
            file.to_path_buf(),
            1,
        ));
    }
    if (prod_py.contains("DROP TABLE") || prod_py.contains("drop table"))
        && !(prod_py.contains("RENAME TO") && prod_py.contains("INSERT INTO"))
    {
        findings.push(make_finding("DB-PY-DROP-001", Severity::High, "Python SQLite DDL executes destructive DROP TABLE without non-destructive RENAME TO + INSERT INTO migration", file.to_path_buf(), 1));
    }
    if prod_py.contains("ALTER TABLE")
        && prod_py.contains("RENAME TO")
        && prod_py.contains("DROP TABLE")
        && (!prod_py.contains("foreign_key_check") || !prod_py.contains("PRAGMA foreign_keys"))
    {
        findings.push(make_finding("DB-SQLITE-MIGRATE-002", Severity::High, "SQLite 12-step table rebuild must manage PRAGMA foreign_keys and verify PRAGMA foreign_key_check", file.to_path_buf(), 1));
    }
    if prod_py.contains("def _hpke_open_")
        && prod_py.contains("aead_id")
        && !prod_py.contains("aead_id not in (1, 2)")
        && !prod_py.contains("aead_id in (1, 2)")
    {
        findings.push(make_finding("CRYPTO-HPKE-SUITE-002", Severity::Critical, "RFC 9180 HPKE opener accepts aead_id without explicit (1, 2) suite whitelist validation", file.to_path_buf(), 1));
    }
    if pallets.contains(&PalletKind::Research) {
        if prod_py.contains("def benjamini_yekutieli_fdr")
            && (!prod_py.contains("isfinite") || !prod_py.contains("<= 1.0"))
        {
            let ln = content
                .lines()
                .position(|l| l.contains("def benjamini_yekutieli_fdr"))
                .map_or(1, |i| i + 1);
            findings.push(make_finding("STAT-FDR-NAN-001", Severity::High, "BY-FDR function lacks finite [0.0, 1.0] p-value domain validation against NaN rank corruption", file.to_path_buf(), ln));
        }
        let norm_py: String = prod_py.chars().filter(|c| !c.is_whitespace()).collect();
        if prod_py.contains("def compute_one_sample_ttest")
            && norm_py.contains("max(1e-9,s/")
            && !norm_py.contains("1e-12*max(1.0")
        {
            let ln = content
                .lines()
                .position(|l| l.contains("def compute_one_sample_ttest"))
                .map_or(1, |i| i + 1);
            findings.push(make_finding("STAT-FDR-NAN-001", Severity::High, "One-sample t-test lacks relative zero-variance guard (s <= 1e-12 * max(1,|m|)) against constant-sensor IEEE-754 cancellation", file.to_path_buf(), ln));
        }
        if prod_py.contains("def compute_one_sample_ttest")
            && (!prod_py.contains("\"two-sided\"") || !prod_py.contains("ValueError"))
        {
            let ln = content
                .lines()
                .position(|l| l.contains("def compute_one_sample_ttest"))
                .map_or(1, |i| i + 1);
            findings.push(make_finding("STAT-HYP-GUARD-002", Severity::High, "compute_one_sample_ttest must handle alternative='two-sided' explicitly and reject invalid alternative strings", file.to_path_buf(), ln));
        }
        if prod_py.contains("def compute_welch_ttest")
            && (!prod_py.contains("np.isfinite") || !prod_py.contains("1e-12 * max(1.0"))
        {
            let ln = content
                .lines()
                .position(|l| l.contains("def compute_welch_ttest"))
                .map_or(1, |i| i + 1);
            findings.push(make_finding(
                "STAT-HYP-GUARD-002",
                Severity::High,
                "compute_welch_ttest lacks finite check and scale-relative zero-variance SE guard",
                file.to_path_buf(),
                ln,
            ));
        }
        if prod_py.contains("def compute_pearson_correlation") && !prod_py.contains("np.isfinite") {
            let ln = content
                .lines()
                .position(|l| l.contains("def compute_pearson_correlation"))
                .map_or(1, |i| i + 1);
            findings.push(make_finding(
                "STAT-HYP-GUARD-002",
                Severity::High,
                "compute_pearson_correlation lacks np.isfinite domain check",
                file.to_path_buf(),
                ln,
            ));
        }
        if prod_py.contains("def evaluate_concordance(")
            && prod_py.contains("def benjamini_yekutieli_fdr_py(")
            && (!prod_py.contains("family_size") || !prod_py.contains("startswith(\"SKIPPED_\")"))
        {
            let ln = content
                .lines()
                .position(|l| l.contains("def evaluate_concordance("))
                .map_or(1, |i| i + 1);
            findings.push(make_finding(
                "STAT-SKIP-ATTRITION-001",
                Severity::High,
                "Concordance evaluator must fail closed (`all_passed = False`) on SKIPPED_* endpoints and support pre-registered family_size in BY-FDR",
                file.to_path_buf(),
                ln,
            ));
        }
        if prod_py.contains("np.linalg.pinv(")
            && (prod_py.contains("def _cluster_robust_cov(")
                || prod_py.contains("def _newey_west_cov("))
            && (!prod_py.contains("matrix_rank") && !prod_py.contains("eff_rank"))
        {
            findings.push(make_finding(
                "STAT-CR1-RANK-001",
                Severity::High,
                "Econometric pinv() sandwich covariance uses raw X.shape[1] instead of matrix_rank / eff_rank in DoF correction",
                file.to_path_buf(),
                1,
            ));
        }
        if prod_py.contains("def _hc3_cov")
            && prod_py.contains("1.0 - h")
            && !prod_py.contains("max_h")
        {
            findings.push(make_finding(
                "STAT-CR1-RANK-001",
                Severity::Medium,
                "HC3 covariance floors (1 - h_ii) leverage without surfacing max_h high-leverage warning",
                file.to_path_buf(),
                1,
            ));
        }
        if prod_py.contains("cross_val_score(")
            && (prod_py.contains("agent_id")
                || prod_py.contains("subject_id")
                || prod_py.contains("groups="))
            && !prod_py.contains("GroupKFold")
            && !prod_py.contains("StratifiedGroupKFold")
        {
            let ln = content
                .lines()
                .position(|l| l.contains("cross_val_score("))
                .map_or(1, |i| i + 1);
            findings.push(make_finding(
                "STAT-GROUP-CV-001",
                Severity::High,
                "Longitudinal/repeated-subject cross_val_score leaks agent/subject identities across folds; use GroupKFold/StratifiedGroupKFold",
                file.to_path_buf(),
                ln,
            ));
        }
        if prod_py.contains("oof_gtt_calibrated")
            && prod_py.contains("logit_gtt")
            && prod_py.contains("cal_g = LogisticRegression(")
            && !prod_py.contains("in_logit_g")
        {
            findings.push(make_finding(
                "STAT-CAL-SPLIT-INDEP-001",
                Severity::High,
                "Post-hoc OOF Platt calibration must fit on nested inner-fold logits (in_logit_g) rather than reusing pooled outer OOF splits",
                file.to_path_buf(),
                1,
            ));
        }
        let compact_stat: String = prod_py.chars().filter(|c| !c.is_whitespace()).collect();
        if compact_stat.contains("cross_val_score(")
            && (compact_stat.contains("StandardScaler().fit_transform(")
                || compact_stat.contains(".scaler.fit_transform("))
            && !compact_stat.contains("make_pipeline(")
            && !compact_stat.contains("Pipeline(")
        {
            findings.push(make_finding(
                "STAT-PRECV-SCALE-001",
                Severity::High,
                "Pre-CV StandardScaler().fit_transform() leaks validation fold statistics; wrap in sklearn make_pipeline()",
                file.to_path_buf(),
                1,
            ));
        }
        if prod_py.contains("np.random.shuffle(") && prod_py.contains(".values") {
            findings.push(make_finding(
                "STAT-COW-SHUFFLE-001",
                Severity::High,
                "In-place np.random.shuffle() on pandas .values array view crashes under CoW (>=2.2) or mutates source DataFrame; use rng.permutation()",
                file.to_path_buf(),
                1,
            ));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn check_py_deser_line(
    file: &Path,
    line_num: usize,
    code: &str,
    prod_py: &str,
    allow_pickle: bool,
    allow_yaml: bool,
    mod_aliases: &HashMap<String, String>,
    fn_aliases: &HashMap<String, String>,
    findings: &mut Vec<Finding>,
) {
    for (alias, mod_name) in mod_aliases {
        if !allow_pickle
            && mod_name == "pickle"
            && (code.contains(&format!("{alias}.load("))
                || code.contains(&format!("{alias}.loads(")))
        {
            findings.push(make_finding("SEC-EXEC-DESER-002", Severity::Critical, format!("Aliased pickle deserialization `{alias}.load*` permits arbitrary code execution (CWE-502)"), file.to_path_buf(), line_num));
        }
        if mod_name == "os"
            && (code.contains(&format!("{alias}.system("))
                || code.contains(&format!("{alias}.popen(")))
        {
            findings.push(make_finding(
                "SEC-EXEC-DESER-002",
                Severity::Critical,
                format!("Aliased shell execution `{alias}.system/.popen` (CWE-78)"),
                file.to_path_buf(),
                line_num,
            ));
        }
        if matches!(mod_name.as_str(), "marshal" | "shelve")
            && (code.contains(&format!("{alias}.load("))
                || code.contains(&format!("{alias}.loads("))
                || code.contains(&format!("{alias}.open(")))
        {
            findings.push(make_finding(
                "SEC-EXEC-DESER-002",
                Severity::Critical,
                format!("Unsafe aliased `{mod_name}` deserialization `{alias}` (CWE-502)"),
                file.to_path_buf(),
                line_num,
            ));
        }
        if !allow_yaml
            && mod_name == "yaml"
            && code.contains(&format!("{alias}.load("))
            && !code.contains("SafeLoader")
            && !code.contains("CSafeLoader")
        {
            findings.push(make_finding(
                "SEC-EXEC-DESER-002",
                Severity::Critical,
                format!("Aliased `{alias}.load()` without SafeLoader/CSafeLoader permits arbitrary object instantiation (CWE-502)"),
                file.to_path_buf(),
                line_num,
            ));
        }
    }
    for (alias, full) in fn_aliases {
        if (!allow_pickle || !full.starts_with("pickle.")) && code.contains(&format!("{alias}(")) {
            findings.push(make_finding(
                "SEC-EXEC-DESER-002",
                Severity::Critical,
                format!("Imported-alias dangerous sink `{full}` via `{alias}(`"),
                file.to_path_buf(),
                line_num,
            ));
        }
    }
    if code.contains("yaml.load(")
        && !allow_yaml
        && !code.contains("SafeLoader")
        && !code.contains("CSafeLoader")
    {
        findings.push(make_finding("SEC-EXEC-DESER-002", Severity::Critical, "yaml.load() without SafeLoader/CSafeLoader permits arbitrary Python object instantiation (CWE-502)", file.to_path_buf(), line_num));
    }
    if code.contains("torch.load(")
        && !code.contains("weights_only=True")
        && !code.contains("weights_only = True")
    {
        findings.push(make_finding(
            "SEC-EXEC-DESER-002",
            Severity::Critical,
            "torch.load() without weights_only=True permits pickle RCE (CWE-502)",
            file.to_path_buf(),
            line_num,
        ));
    }
    if code.contains("joblib.load(")
        || (code.contains("np.load(") && code.contains("allow_pickle=True"))
    {
        findings.push(make_finding(
            "SEC-EXEC-DESER-002",
            Severity::Critical,
            "Unsafe pickle-backed joblib.load() or np.load(..., allow_pickle=True) (CWE-502)",
            file.to_path_buf(),
            line_num,
        ));
    }
    if code.contains("shell=True")
        && (code.contains("subprocess.") || prod_py.contains("subprocess"))
    {
        findings.push(make_finding(
            "SEC-EXEC-DESER-002",
            Severity::High,
            "subprocess invoked with shell=True (CWE-78); pass argv list",
            file.to_path_buf(),
            line_num,
        ));
    }
    if code.contains(".extractall(") && !code.contains("filter=") {
        findings.push(make_finding(
            "SEC-EXEC-DESER-002",
            Severity::High,
            "tarfile.extractall() omits PEP 706 filter='data' (unsafe on Python <3.14)",
            file.to_path_buf(),
            line_num,
        ));
    }
    if code.contains("os.makedirs(\"/tmp/")
        || code.contains("os.makedirs('/tmp/")
        || code.contains("os.mkdir(\"/tmp/")
        || code.contains("os.mkdir('/tmp/")
    {
        findings.push(make_finding(
            "SEC-PY-TMP-001",
            Severity::High,
            "Predictable world-writable /tmp directory creation (CWE-377); use tempfile.mkdtemp()",
            file.to_path_buf(),
            line_num,
        ));
    }
    if code.contains("os.getpid") && (code.contains(".tmp") || code.contains("tmp_path")) {
        findings.push(make_finding(
            "SEC-PY-TMP-002",
            Severity::Medium,
            "Predictable PID-suffixed atomic tempfile permits symlink/race collision (CWE-377); use tempfile.mkstemp()",
            file.to_path_buf(),
            line_num,
        ));
    }
}

pub(super) fn check_subworkspace_lockfiles(root: &Path, findings: &mut Vec<Finding>) {
    let Ok(cargo_txt) = fs::read_to_string(root.join("Cargo.toml")) else {
        return;
    };
    for excl in extract_workspace_exclude(&cargo_txt) {
        let sub_dir = root.join(&excl);
        let sub_toml = sub_dir.join("Cargo.toml");
        if let Ok(sub_txt) = fs::read_to_string(&sub_toml) {
            if sub_txt.contains("[workspace]") && !sub_dir.join("Cargo.lock").is_file() {
                findings.push(make_finding(
                    "BND-SUBWS-LOCK-001",
                    Severity::High,
                    format!("Excluded sub-workspace '{excl}' lacks its own Cargo.lock for --locked & cargo-mutants hermeticity"),
                    sub_toml,
                    1,
                ));
            }
        }
    }
}

pub(super) fn check_rust_first_allowlist_bijection(root: &Path, findings: &mut Vec<Finding>) {
    let allowlist_path = root.join("code/tools/rust_first_allowlist.json");
    if !allowlist_path.is_file() {
        return;
    }
    let Ok(raw) = fs::read_to_string(&allowlist_path) else {
        return;
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        findings.push(make_finding(
            "BND-ALLOWLIST-BIJ-001",
            Severity::High,
            "rust_first_allowlist.json is malformed JSON",
            allowlist_path,
            1,
        ));
        return;
    };
    let Some(files_map) = val.get("files").and_then(|v| v.as_object()) else {
        return;
    };
    let mut disk_py = BTreeSet::new();
    for top in ["code", "formal", "protocols", "figures", "manuscripts"] {
        let dir = root.join(top);
        if !dir.is_dir() {
            continue;
        }
        let it = WalkDir::new(&dir)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| {
                let name = e.file_name().to_string_lossy();
                if matches!(
                    name.as_ref(),
                    ".venv" | ".lake" | "__pycache__" | ".pytest_cache" | "target" | ".git"
                ) {
                    return false;
                }
                if let Ok(rel) = e.path().strip_prefix(root) {
                    let rs = rel.to_string_lossy().replace('\\', "/");
                    if rs == "code/simulations/vec2vec" || rs == "code/simulations/brainit_fmri" {
                        return false;
                    }
                }
                true
            });
        for entry in it.flatten() {
            if entry.file_type().is_file()
                && entry.path().extension().and_then(|e| e.to_str()) == Some("py")
            {
                if let Ok(rel) = entry.path().strip_prefix(root) {
                    disk_py.insert(rel.to_string_lossy().replace('\\', "/"));
                }
            }
        }
    }
    for reg in files_map.keys() {
        if !disk_py.contains(reg) {
            findings.push(make_finding(
                "BND-ALLOWLIST-BIJ-001",
                Severity::High,
                format!("Stale rust_first_allowlist.json entry '{reg}' missing on disk"),
                allowlist_path.clone(),
                1,
            ));
        }
    }
    for py_rel in &disk_py {
        if !files_map.contains_key(py_rel) {
            findings.push(make_finding("BND-ALLOWLIST-BIJ-001", Severity::High, format!("Unregistered Python script '{py_rel}' violates rust_first_allowlist.json bijection"), root.join(py_rel), 1));
        }
    }
}
