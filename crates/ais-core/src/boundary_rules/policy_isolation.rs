use super::py_lexer::{compact_py_stmt, iter_py_logical_statements, strip_py_comments};
use super::{is_test_or_vendor, make_finding};
use crate::findings::{Finding, Severity};
use crate::pallets::{load_manifest, PalletKind};
use std::collections::BTreeSet;
use std::path::Path;
use walkdir::WalkDir;

pub(super) fn check_cross_repo_and_hpke_and_dsp(
    file: &Path,
    rel_str: &str,
    content: &str,
    pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    let fname = file.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let is_code_ext = matches!(
        file.extension().and_then(|e| e.to_str()),
        Some("rs" | "py" | "js" | "mjs" | "ts" | "tsx" | "sh")
    );
    if is_code_ext
        && !is_test_or_vendor(rel_str)
        && !rel_str.contains("crates/ais-core/src/boundary_rules")
        && !rel_str.ends_with("crates/ais-core/src/autoresearch_scanner.rs")
        && !rel_str.ends_with("crates/ais-core/src/autoresearch_holdout.rs")
        && !rel_str.starts_with("crates/ais-core/src/doctor/")
    {
        let scan_text = if rel_str.ends_with(".py") {
            strip_py_comments(content)
        } else if rel_str.ends_with(".rs") {
            crate::ast::strip_cfg_test_blocks(content)
        } else {
            content.to_string()
        };
        for (idx, line) in scan_text.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with("//") || trimmed.starts_with('#') {
                continue;
            }
            for pat in [
                "~/Developer/",
                "/Users/devonshigaki/Developer/",
                "../freshcredit/",
                "../freshcredit\"",
                "../shigaki-srv/",
                "../shigaki-srv\"",
                "../research/",
                "../research\"",
                "../simulator/",
                "../simulator\"",
                "../freshprotocol/",
                "../freshprotocol\"",
                "../agents/",
                "../agents\"",
                "../ais/",
                "../ais\"",
                "../tisming/",
                "../tisming\"",
                "../zaplit/",
                "../zaplit\"",
                "Developer/trust-stack-research-collection",
                "../trust-stack-research-collection",
            ] {
                if trimmed.contains(pat) {
                    findings.push(make_finding(
                        "BND-REPO-002",
                        Severity::High,
                        format!("Cross-repo filesystem coupling '{pat}' violates clean repository separation"),
                        file.to_path_buf(),
                        idx + 1,
                    ));
                    break;
                }
            }
        }
    }

    if !is_test_or_vendor(rel_str) && rel_str.ends_with(".py") {
        let prod_py = strip_py_comments(content);
        check_python_hpke_sandbox_and_gina(
            file, rel_str, fname, content, &prod_py, pallets, findings,
        );
    }
}

fn check_python_hpke_sandbox_and_gina(
    file: &Path,
    rel_str: &str,
    fname: &str,
    content: &str,
    prod_py: &str,
    pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    check_py_hpke_and_candidate(file, fname, content, prod_py, findings);
    check_py_prepare_sandbox(file, rel_str, fname, prod_py, pallets, findings);
}

fn check_py_hpke_and_candidate(
    file: &Path,
    fname: &str,
    content: &str,
    prod_py: &str,
    findings: &mut Vec<Finding>,
) {
    if (prod_py.contains("expected_aad if expected_aad is not None else aad_bytes")
        || prod_py.contains("expected_info if expected_info is not None else info_bytes"))
        || (prod_py.contains("def open_hpke_bundle(")
            && prod_py.contains("recipient_pub_sha256")
            && !prod_py.contains("bundle.recipient_pub_sha256"))
    {
        findings.push(make_finding(
            "CRYPTO-HPKE-AAD-001",
            Severity::Critical,
            "RFC 9180 HPKE opener uses self-comparing AAD/info tautology or omits recipient_pub_sha256 digest verification",
            file.to_path_buf(),
            1,
        ));
    }

    if fname.starts_with("candidate_") && fname.ends_with(".py") {
        let mut mod_aliases: std::collections::HashMap<String, String> =
            std::collections::HashMap::new();
        let mut banned_from_aliases: std::collections::HashSet<String> =
            std::collections::HashSet::new();
        for (line_num, stmt) in iter_py_logical_statements(content) {
            let trimmed = stmt.trim();
            if let Some(rest) = trimmed.strip_prefix("import ") {
                for part in rest.split(',') {
                    let tokens: Vec<&str> = part.split_whitespace().collect();
                    if tokens.len() == 3 && tokens[1] == "as" {
                        mod_aliases.insert(tokens[2].to_string(), tokens[0].to_string());
                    } else if let Some(&m) = tokens.first() {
                        mod_aliases.insert(m.to_string(), m.to_string());
                    }
                }
            } else if let Some(rest) = trimmed.strip_prefix("from ") {
                if let Some((mod_part, imp_part)) = rest.split_once(" import ") {
                    let mod_root = mod_part.trim();
                    for item in imp_part.split(',') {
                        let toks: Vec<&str> = item.split_whitespace().collect();
                        let sym = toks.first().copied().unwrap_or("");
                        let alias = if toks.len() == 3 && toks[1] == "as" {
                            toks[2]
                        } else {
                            sym
                        };
                        if (mod_root == "scipy" && sym == "io")
                            || (mod_root == "sys" && matches!(sym, "modules" | "_getframe"))
                        {
                            banned_from_aliases.insert(alias.to_string());
                        }
                    }
                }
            }
            let compact = compact_py_stmt(&stmt);
            for bad in [
                "sys.modules",
                "__subclasses__",
                "__bases__",
                "__globals__",
                "__builtins__",
                "np.fromfile",
                "np.loadtxt",
                "np.genfromtxt",
                "np.load(",
                "np.save(",
                "np.memmap",
                "scipy.io",
            ] {
                if compact.contains(bad) {
                    findings.push(make_finding(
                        "AUTO-SANDBOX-002",
                        Severity::Critical,
                        format!("Mutable Python autoresearch candidate uses forbidden reflection/C-extension I/O escape '{bad}'"),
                        file.to_path_buf(),
                        line_num,
                    ));
                }
            }
            for ffi_sub in ["ctypeslib", "f2py", "distutils", "scipy.odr"] {
                if compact.contains(ffi_sub) {
                    findings.push(make_finding(
                        "AUTO-SANDBOX-005",
                        Severity::Critical,
                        format!("Mutable Python autoresearch candidate accesses banned C-API/FFI submodule '{ffi_sub}'"),
                        file.to_path_buf(),
                        line_num,
                    ));
                }
            }
            for (alias, target_mod) in &mod_aliases {
                if target_mod == "sys"
                    && (compact.contains(&format!("{alias}.modules"))
                        || compact.contains(&format!("{alias}._getframe"))
                        || compact.contains(&format!("{alias}.addaudithook")))
                {
                    findings.push(make_finding(
                        "AUTO-SANDBOX-004",
                        Severity::Critical,
                        format!(
                            "Aliased `sys` reflection escape via `{alias}` in candidate estimator"
                        ),
                        file.to_path_buf(),
                        line_num,
                    ));
                }
                if target_mod == "scipy" && compact.contains(&format!("{alias}.io")) {
                    findings.push(make_finding(
                        "AUTO-SANDBOX-004",
                        Severity::Critical,
                        format!(
                            "Aliased `scipy.io` I/O escape via `{alias}` in candidate estimator"
                        ),
                        file.to_path_buf(),
                        line_num,
                    ));
                }
            }
            for sym in &banned_from_aliases {
                if compact.contains(sym) && !trimmed.starts_with("from ") {
                    findings.push(make_finding(
                        "AUTO-SANDBOX-004",
                        Severity::Critical,
                        format!("Direct imported escape symbol `{sym}` in candidate estimator"),
                        file.to_path_buf(),
                        line_num,
                    ));
                }
            }
        }
    }
}

fn check_py_prepare_sandbox(
    file: &Path,
    rel_str: &str,
    fname: &str,
    prod_py: &str,
    pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    check_py_prepare_sandbox_core(file, fname, prod_py, findings);
    check_py_gina_and_vault(file, rel_str, prod_py, pallets, findings);
}

fn check_py_prepare_sandbox_core(
    file: &Path,
    fname: &str,
    prod_py: &str,
    findings: &mut Vec<Finding>,
) {
    if fname == "prepare.py"
        && prod_py.contains("def _run_candidate_sandboxed(")
        && (!prod_py.contains("addaudithook") || !prod_py.contains("__subclasses__"))
    {
        findings.push(make_finding(
            "AUTO-SANDBOX-002",
            Severity::High,
            "Autoresearch prepare.py lacks PEP 578 sys.addaudithook defense-in-depth or dunder __subclasses__ AST guard",
            file.to_path_buf(),
            1,
        ));
    }

    if fname == "prepare.py"
        && prod_py.contains("def _run_candidate_sandboxed(")
        && (!prod_py.contains("os.fsdecode")
            || !prod_py.contains("isinstance(p, int)")
            || !prod_py.contains("sqlite3.")
            || !prod_py.contains("deny file-read-data (subpath"))
    {
        findings.push(make_finding(
            "AUTO-SANDBOX-003",
            Severity::High,
            "Autoresearch prepare.py PEP 578 hook must reject int FDs, normalize bytes/PathLike via os.fsdecode, block sqlite3., and enforce Seatbelt subpath read-deny",
            file.to_path_buf(),
            1,
        ));
    }

    if fname == "prepare.py"
        && prod_py.contains("def _run_candidate_sandboxed(")
        && (!prod_py.contains("sys._getframe")
            || !prod_py.contains("gc.get_")
            || !prod_py.contains("os.fwalk")
            || !prod_py.contains("glob.glob"))
    {
        findings.push(make_finding(
            "AUTO-SANDBOX-004",
            Severity::High,
            "Autoresearch prepare.py PEP 578 BANNED_EV must block sys._getframe, gc.get_*, os.fwalk, and glob.glob",
            file.to_path_buf(),
            1,
        ));
    }

    if fname == "prepare.py"
        && prod_py.contains("def _check_candidate_ast_node(")
        && (!prod_py.contains("allowed_open_call_ids") || !prod_py.contains("(deny file-write*)"))
    {
        findings.push(make_finding(
            "AUTO-SANDBOX-OPEN-ALIAS-006",
            Severity::Critical,
            "prepare.py must block first-class open() aliases / in_path reassignment and enforce XNU (deny file-write*)",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_py_gina_and_vault(
    file: &Path,
    rel_str: &str,
    prod_py: &str,
    pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    if pallets.contains(&PalletKind::FreshCredit)
        && (rel_str.starts_with("apps/") || rel_str.starts_with("crates/"))
    {
        for marker in [
            "import docas_genomics",
            "from docas_genomics",
            "pgx_and_pgs",
            "alphagenome_v1_atlas",
            "alphagenome_v2_api",
        ] {
            if prod_py.contains(marker) {
                findings.push(make_finding(
                    "FC-GINA-002",
                    Severity::Critical,
                    format!("Commercial FreshCredit Python module imports/references genomics symbol '{marker}'"),
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }

    if pallets.contains(&PalletKind::Research) {
        if rel_str.contains("docas_genomics/") {
            for marker in [
                "import fresh_engine",
                "from fresh_engine",
                "import credit_scoring",
                "from credit_scoring",
                "import freshcredit",
                "from freshcredit",
            ] {
                if prod_py.contains(marker) {
                    findings.push(make_finding(
                        "FC-GINA-002",
                        Severity::Critical,
                        format!("Research docas_genomics module imports commercial credit symbol '{marker}'"),
                        file.to_path_buf(),
                        1,
                    ));
                }
            }
        }

        if (rel_str.ends_with("process_fnirs_mbll.py") || rel_str.contains("fnirs_"))
            && prod_py.contains("signal.sosfilt(")
            && (!prod_py.contains("sosfilt_zi(")
                || (prod_py.contains("repair_motion_tddr(")
                    && !prod_py.contains("repair_motion_tddr(delta_od[w], fs=fs, causal="))
                || (prod_py.contains("_numpy_bandpass(")
                    && !prod_py.contains("if causal and not HAS_SCIPY:")))
        {
            findings.push(make_finding(
                "RES-CAUSAL-DSP-002",
                Severity::High,
                "Causal fNIRS pipeline missing sosfilt_zi() DC-step equilibrium, causal TDDR mode, or fail-closed HAS_SCIPY guard",
                file.to_path_buf(),
                1,
            ));
        }

        if rel_str.ends_with("pgx_and_pgs.py")
            && prod_py.contains("def _classify_pgx(")
            && (!prod_py.contains("if c2c9 >= 2:") || !prod_py.contains("pgs_coverage[k] == 0.0"))
        {
            findings.push(make_finding(
                "RES-PGX-PGS-001",
                Severity::High,
                "PGx/PGS classifier must classify diploid-saturated LoF (>=2) as Poor before unsequenced fallback and keep 0-coverage PGS scores neutral (0.0)",
                file.to_path_buf(),
                1,
            ));
        }

        if rel_str.ends_with("sequestered_event_study.py") && prod_py.contains("def run_") {
            let mut cur_fn: Option<(String, usize, String)> = None;
            let flush_fn = |fn_info: Option<(String, usize, String)>, out: &mut Vec<Finding>| {
                if let Some((nm, ln, body)) = fn_info {
                    if !body.contains("evaluate_policy(") {
                        out.push(make_finding(
                            "RES-POLICY-GATE-001",
                            Severity::Critical,
                            format!("Genomics event-study entrypoint `{nm}` omits custody firewall `evaluate_policy(...)`"),
                            file.to_path_buf(),
                            ln,
                        ));
                    }
                }
            };
            for (idx, line) in prod_py.lines().enumerate() {
                if line.starts_with("def ") {
                    flush_fn(cur_fn.take(), findings);
                    if line.starts_with("def run_") {
                        let nm = line
                            .trim_start_matches("def ")
                            .split('(')
                            .next()
                            .unwrap_or("run")
                            .to_string();
                        cur_fn = Some((nm, idx + 1, String::new()));
                    }
                } else if let Some((_, _, ref mut body)) = cur_fn {
                    body.push_str(line);
                    body.push('\n');
                }
            }
            flush_fn(cur_fn.take(), findings);
        }
    }

    if rel_str.ends_with("seal_blinded_vault.py")
        && (prod_py.contains("manifest_hex not in")
            || prod_py.contains("str(aad_obj[\"pseudonymized_subject_id\"]) !="))
    {
        findings.push(make_finding(
            "CRYPTO-HPKE-DIGEST-002",
            Severity::High,
            "Sealed vault manifest/pseudonymized_subject_id digest check uses non-constant-time equality; use hmac.compare_digest",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("vault_export.py")
        && prod_py.contains("def open_hpke_bundle(")
        && !prod_py.contains("require_digests")
    {
        findings.push(make_finding(
            "CRYPTO-HPKE-DIGEST-002",
            Severity::High,
            "HPKE opener must expose strict `require_digests` enforcement and validate hex digest format whenever present",
            file.to_path_buf(),
            1,
        ));
    }
}

pub(super) fn check_pallet_manifest_and_orphan_bytecode(
    root: &Path,
    pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    let manifest = load_manifest(root);
    for rule_key in manifest.rules.keys() {
        let foreign_srv = !pallets.contains(&PalletKind::SovereignSrv)
            && (rule_key.starts_with("SRV-")
                || rule_key.starts_with("HW-PHY-")
                || rule_key.starts_with("BND-ENT-")
                || rule_key.starts_with("PERF-RATCHET-")
                || rule_key.starts_with("DR-DEGRADED-")
                || rule_key.starts_with("EDGE-PROVENANCE-"));
        let foreign_fc = !pallets.contains(&PalletKind::FreshCredit)
            && (rule_key.starts_with("FC-")
                || rule_key.starts_with("SETTLE-")
                || rule_key.starts_with("OIDC-")
                || rule_key.starts_with("COMMERCIAL-CARGO-DAG-")
                || rule_key.starts_with("FOUNDATION-SYNC-"));
        let foreign_res = !pallets.contains(&PalletKind::Research) && rule_key.starts_with("RES-");
        if foreign_srv || foreign_fc || foreign_res {
            findings.push(make_finding(
                "BND-PALLET-001",
                Severity::Medium,
                format!(
                    "ais.yaml declares cross-pallet rule '{rule_key}' outside its active pallets"
                ),
                root.join("ais.yaml"),
                1,
            ));
        }
    }

    if !root.exists() {
        return;
    }
    let it = WalkDir::new(root).into_iter().filter_entry(|e| {
        let name = e.file_name().to_string_lossy();
        !matches!(
            name.as_ref(),
            ".git" | ".venv" | "target" | "node_modules" | ".lake" | "mutants.out"
        )
    });
    for entry in it.flatten() {
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        if path.components().any(|c| c.as_os_str() == ".pytest_cache") {
            if path.file_name().and_then(|n| n.to_str()) == Some("README.md") {
                findings.push(make_finding(
                    "BND-PALLET-001",
                    Severity::Low,
                    "Residual .pytest_cache directory artifact present in workspace",
                    path.to_path_buf(),
                    1,
                ));
            }
            continue;
        }
        if path.extension().and_then(|e| e.to_str()) != Some("pyc") {
            continue;
        }
        let Some(pycache_dir) = path.parent() else {
            continue;
        };
        if pycache_dir.file_name().and_then(|n| n.to_str()) != Some("__pycache__") {
            continue;
        }
        let Some(pkg_dir) = pycache_dir.parent() else {
            continue;
        };
        let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if let Some((stem, _)) = fname.split_once('.') {
            if !pkg_dir.join(format!("{stem}.py")).is_file() {
                findings.push(make_finding(
                    "BND-PALLET-001",
                    Severity::Low,
                    format!(
                        "Orphan __pycache__ bytecode '{}' has no corresponding source .py",
                        fname
                    ),
                    path.to_path_buf(),
                    1,
                ));
            }
        }
    }
}
