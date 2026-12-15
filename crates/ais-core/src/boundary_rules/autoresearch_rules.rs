use super::py_lexer::{strip_py_comments, strip_py_line_comment};
use super::{is_test_or_vendor, make_finding, HARDCODED_HOLDOUT_SEED_RE};
use crate::findings::{Finding, Severity};
use std::fs;
use std::path::Path;

struct ContentRuleSpec {
    id: &'static str,
    severity: Severity,
    message: &'static str,
    when_all: &'static [&'static str],
    when_any: &'static [&'static str],
    missing_all_of: &'static [&'static str],
    missing_any_of: &'static [&'static str],
    forbidden_any: &'static [&'static str],
}

fn matches_rule_spec(text: &str, spec: &ContentRuleSpec) -> bool {
    let in_scope = spec.when_all.iter().all(|s| text.contains(s))
        && (spec.when_any.is_empty() || spec.when_any.iter().any(|s| text.contains(s)));
    if !in_scope {
        return false;
    }
    let missing_all =
        !spec.missing_all_of.is_empty() && spec.missing_all_of.iter().all(|s| !text.contains(s));
    let missing_any = spec.missing_any_of.iter().any(|s| !text.contains(s));
    let has_forbidden = spec.forbidden_any.iter().any(|s| text.contains(s));
    missing_all || missing_any || has_forbidden
}

fn apply_rule_specs(
    file: &Path,
    text: &str,
    specs: &[ContentRuleSpec],
    findings: &mut Vec<Finding>,
) {
    for spec in specs {
        if matches_rule_spec(text, spec) {
            findings.push(make_finding(
                spec.id,
                spec.severity,
                spec.message,
                file.to_path_buf(),
                1,
            ));
        }
    }
}

fn is_valid_budget_ledger(v: &serde_json::Value) -> bool {
    let used = v.get("queries_used").and_then(|x| x.as_u64());
    let max_q = v.get("max_queries").and_then(|x| x.as_u64());
    let tau_finite = v
        .get("tau_tilde")
        .and_then(|x| x.as_f64())
        .is_some_and(f64::is_finite);
    let hmac_ok = v
        .get("hmac")
        .and_then(|x| x.as_str())
        .is_some_and(|h| h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit()));
    let budget_ok = matches!((used, max_q), (Some(u), Some(m)) if u <= m && m > 0);
    budget_ok && tau_finite && hmac_ok
}

fn check_budget_ledger_file(p: &Path, findings: &mut Vec<Finding>) {
    if !p.is_file() {
        return;
    }
    let Ok(raw) = fs::read_to_string(p) else {
        return;
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) else {
        findings.push(make_finding(
            "AUTO-LEDGER-001",
            Severity::Critical,
            "Corrupted non-JSON .thresholdout_budget.json holdout ledger",
            p.to_path_buf(),
            1,
        ));
        return;
    };
    if !is_valid_budget_ledger(&v) {
        findings.push(make_finding(
            "AUTO-LEDGER-001",
            Severity::Critical,
            "Invalid Thresholdout budget ledger (over-budget, non-finite tau_tilde, or missing 64-hex HMAC)",
            p.to_path_buf(),
            1,
        ));
    }
}

fn has_non_finite_metric(cols: &[&str]) -> bool {
    cols.iter()
        .skip(1)
        .take(5)
        .any(|c| c.eq_ignore_ascii_case("nan") || c.eq_ignore_ascii_case("inf"))
}

fn check_results_tsv_line(
    res_tsv: &Path,
    idx: usize,
    line: &str,
    prev_gen: &mut Option<i64>,
    findings: &mut Vec<Finding>,
) {
    let trimmed = line.trim();
    if idx == 0 || trimmed.is_empty() {
        return;
    }
    let cols: Vec<&str> = trimmed.split('\t').collect();
    if let Some(g) = cols.first().and_then(|s| s.parse::<i64>().ok()) {
        if prev_gen.is_some_and(|p| g < p) {
            findings.push(make_finding(
                "AUTO-LEDGER-001",
                Severity::High,
                "Autoresearch results.tsv generation index is non-monotonic",
                res_tsv.to_path_buf(),
                idx + 1,
            ));
        }
        *prev_gen = Some(g);
    }
    if has_non_finite_metric(&cols) {
        findings.push(make_finding(
            "AUTO-LEDGER-001",
            Severity::High,
            "Autoresearch results.tsv contains non-finite NaN/Inf metric",
            res_tsv.to_path_buf(),
            idx + 1,
        ));
    }
}

fn check_results_tsv(res_tsv: &Path, findings: &mut Vec<Finding>) {
    let Ok(tsv_txt) = fs::read_to_string(res_tsv) else {
        return;
    };
    let mut prev_gen: Option<i64> = None;
    for (idx, line) in tsv_txt.lines().enumerate() {
        check_results_tsv_line(res_tsv, idx, line, &mut prev_gen, findings);
    }
}

pub(super) fn check_autoresearch_ledgers(root: &Path, findings: &mut Vec<Finding>) {
    for rel_ledger in [
        ".thresholdout_budget.json",
        "code/tools/autoresearch/.thresholdout_budget.json",
    ] {
        check_budget_ledger_file(&root.join(rel_ledger), findings);
    }
    check_results_tsv(&root.join("code/tools/autoresearch/results.tsv"), findings);
}

const FORBIDDEN_CANDIDATE_PRIMS: &[&str] = &[
    "subprocess",
    "socket",
    "urllib",
    "ctypes",
    "os.system",
    "os.popen",
    "__import__",
    "importlib",
    "getattr(",
    "eval(",
    "exec(",
    "compile(",
    "pathlib",
    "FileIO",
    "io.open",
    "codecs.open",
    "shutil",
    "http.client",
    "requests",
    "open(",
];

fn is_allowed_cli_arg_open(bad: &str, content: &str, code: &str) -> bool {
    bad == "open("
        && content.contains("sys.argv[1]")
        && content.contains("sys.argv[2]")
        && (code.contains("open(sys.argv")
            || code.contains("open(in_path")
            || code.contains("open(out_path"))
}

fn check_candidate_py_line(
    file: &Path,
    content: &str,
    line_num: usize,
    code: &str,
    findings: &mut Vec<Finding>,
) {
    for bad in FORBIDDEN_CANDIDATE_PRIMS {
        if code.contains(bad) && !is_allowed_cli_arg_open(bad, content, code) {
            findings.push(make_finding(
                "AUTO-SANDBOX-001",
                Severity::Critical,
                format!("Mutable Python autoresearch candidate uses forbidden I/O or process primitive '{bad}'"),
                file.to_path_buf(),
                line_num,
            ));
        }
    }
}

fn check_candidate_py(file: &Path, content: &str, findings: &mut Vec<Finding>) {
    for (idx, line) in content.lines().enumerate() {
        let code = strip_py_line_comment(line).trim();
        if code.is_empty() {
            continue;
        }
        check_candidate_py_line(file, content, idx + 1, code, findings);
    }
}

fn has_estimator_leak_token(t: &str) -> bool {
    t.contains("DOCAS_AUTORESEARCH_SECRET_HEX")
        || t.contains("os.environ[")
        || t.contains(".thresholdout_budget.json")
}

fn check_coldstart_fallback(file: &Path, content: &str, findings: &mut Vec<Finding>) {
    let prod_py = strip_py_comments(content);
    let norm_py: String = prod_py.chars().filter(|c| !c.is_whitespace()).collect();
    let has_sign_branch = prod_py.contains("eps > 0")
        && prod_py.contains("eps < 0")
        && (prod_py.contains("lamp_hat") || prod_py.contains("lamm_hat"));
    let has_fallback = norm_py.contains("np.any(pos)") && norm_py.contains("np.any(neg)");
    if has_sign_branch && !has_fallback {
        findings.push(make_finding(
            "AUTO-COLDSTART-001",
            Severity::High,
            "Asymmetric sign-branch estimator lacks np.any(pos)/np.any(neg) cold-start fallback to pooled lam_hat (0/1e-12 collapse)",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_candidate_estimator_py(file: &Path, content: &str, findings: &mut Vec<Finding>) {
    for (idx, line) in content.lines().enumerate() {
        let t = line.split('#').next().unwrap_or("").trim();
        if !t.is_empty() && has_estimator_leak_token(t) {
            findings.push(make_finding(
                "AUTO-LEAK-002",
                Severity::Critical,
                "Autoresearch candidate_estimator.py accesses holdout secret, os.environ mutation, or Thresholdout budget ledger",
                file.to_path_buf(),
                idx + 1,
            ));
        }
    }
    check_coldstart_fallback(file, content, findings);
}

fn check_redteam_py(
    file: &Path,
    fname: &str,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if is_test_or_vendor(rel_str) || !fname.starts_with("redteam_") || !fname.ends_with(".py") {
        return;
    }
    if !content.contains("rng.uniform") && !content.contains("rng.dirichlet") {
        return;
    }
    let lower = content.to_ascii_lowercase();
    let has_boundary_probes = ["nan", "inf", "-0.0", "1e-9", "eps", "min_bond_usd -"]
        .iter()
        .any(|k| lower.contains(k));
    if !has_boundary_probes {
        findings.push(make_finding(
            "AUTO-REDTEAM-001",
            Severity::Medium,
            "Adversarial redteam harness relies on smooth random draws without deterministic boundary/float-edge probes (NaN, Inf, -0.0, MIN_BOND - eps)",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_python_autoresearch_files(
    file: &Path,
    fname: &str,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if fname.starts_with("candidate_") && fname.ends_with(".py") {
        check_candidate_py(file, content, findings);
    }
    if fname == "candidate_estimator.py" {
        check_candidate_estimator_py(file, content, findings);
    }
    if fname == "prepare.py" {
        check_prepare_py(file, content, findings);
    }
    check_redteam_py(file, fname, rel_str, content, findings);
}

const PREPARE_PY_RULES: &[ContentRuleSpec] = &[
    ContentRuleSpec {
        id: "AUTO-SANDBOX-001",
        severity: Severity::High,
        message: "Autoresearch prepare.py _run_candidate_sandboxed lacks AST allowlist, Python -I -B isolation, or Seatbelt (deny file-write*) confinement",
        when_all: &["def _run_candidate_sandboxed("],
        when_any: &[],
        missing_all_of: &[],
        missing_any_of: &["ast.walk", "sandbox-exec", "deny file-write*", "\"-I\"", "\"-B\""],
        forbidden_any: &[],
    },
    ContentRuleSpec {
        id: "AUTO-COMPLEXITY-001",
        severity: Severity::High,
        message: "prepare.py _verify_candidate_ast_sandbox counts ast_nodes without enforcing MAX_AST_NODES complexity cap",
        when_all: &["def _verify_candidate_ast_sandbox("],
        when_any: &[],
        missing_all_of: &["MAX_AST_NODES"],
        missing_any_of: &[],
        forbidden_any: &[],
    },
    ContentRuleSpec {
        id: "AUTO-SANDBOX-005",
        severity: Severity::Critical,
        message: "prepare.py AST allowlist permits C-API/FFI NumPy/SciPy submodules (ctypeslib, f2py, distutils, odr)",
        when_all: &["def _verify_candidate_ast_sandbox("],
        when_any: &[],
        missing_all_of: &[],
        missing_any_of: &["ctypeslib", "f2py", "distutils"],
        forbidden_any: &[],
    },
    ContentRuleSpec {
        id: "AUTO-LEDGER-001",
        severity: Severity::High,
        message: "Autoresearch prepare.py Thresholdout budget ledger missing monotonic epoch seed rotation, above-threshold resampling/cap, or 0o600 atomic persistence",
        when_all: &["def _load_or_init_budget("],
        when_any: &[],
        missing_all_of: &[],
        missing_any_of: &["epoch", "overfit_used", "0o600"],
        forbidden_any: &[],
    },
    ContentRuleSpec {
        id: "AUTO-EVAL-PIN-001",
        severity: Severity::High,
        message: "Autoresearch prepare.py missing SHA-256 candidate/harness lock pin (LOCKED_CANDIDATE_SHA256)",
        when_all: &[],
        when_any: &[],
        missing_all_of: &["LOCKED_CANDIDATE_SHA256", "LOCKED_EVALUATOR_SHA256"],
        missing_any_of: &[],
        forbidden_any: &[],
    },
    ContentRuleSpec {
        id: "AUTO-LEAK-002",
        severity: Severity::High,
        message: "Global pre-split scaler/normalization detected before train/val holdout split",
        when_all: &[],
        when_any: &[],
        missing_all_of: &[],
        missing_any_of: &[],
        forbidden_any: &["StandardScaler().fit(all_", "fit_transform(all_"],
    },
    ContentRuleSpec {
        id: "AUTO-VAULT-001",
        severity: Severity::Critical,
        message: "Autoresearch prepare.py --unlock-vault bypasses one-shot HMAC holdout lockout on mutated candidates",
        when_all: &[],
        when_any: &["unlock_vault", "--unlock-vault"],
        missing_all_of: &["vault_unlocked_sha256", "ALLOW_ONE_SHOT_VAULT_UNLOCK"],
        missing_any_of: &[],
        forbidden_any: &[],
    },
    ContentRuleSpec {
        id: "AUTO-CAND-SHA-001",
        severity: Severity::High,
        message: "prepare.py _candidate_sha256 hashes a static byte literal instead of candidate source bytes",
        when_all: &["def _candidate_sha256("],
        when_any: &[],
        missing_all_of: &[],
        missing_any_of: &[],
        forbidden_any: &["hashlib.sha256(b\"", "hashlib.sha256(b'"],
    },
];

fn check_prepare_holdout_seed(file: &Path, prod_py: &str, findings: &mut Vec<Finding>) {
    if HARDCODED_HOLDOUT_SEED_RE.is_match(prod_py) {
        findings.push(make_finding(
            "AUTO-SANDBOX-001",
            Severity::High,
            "Autoresearch prepare.py embeds deterministic literal integer seed for val/vault holdout split; derive via HMAC-SHA256 external key",
            file.to_path_buf(),
            1,
        ));
    } else if (prod_py.contains("val_users = _gen_cohort(")
        || prod_py.contains("vault_users = _gen_cohort("))
        && !prod_py.contains("hmac")
    {
        findings.push(make_finding(
            "AUTO-SANDBOX-001",
            Severity::High,
            "Autoresearch prepare.py lacks HMAC-SHA256 external key derivation for val/vault holdout splits",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_prepare_subproc_timeout(file: &Path, prod_py: &str, findings: &mut Vec<Finding>) {
    let Some(pos) = prod_py.find("subprocess.run(") else {
        return;
    };
    let call_slice: String = prod_py[pos..].chars().take(240).collect();
    if !call_slice.contains("timeout=") {
        findings.push(make_finding(
            "AUTO-SUBPROC-TIMEOUT-001",
            Severity::High,
            "prepare.py invokes subprocess.run() without explicit timeout= bound on candidate execution",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_prepare_py(file: &Path, content: &str, findings: &mut Vec<Finding>) {
    let prod_py = strip_py_comments(content);
    check_prepare_holdout_seed(file, &prod_py, findings);
    apply_rule_specs(file, &prod_py, PREPARE_PY_RULES, findings);
    check_prepare_subproc_timeout(file, &prod_py, findings);
}

const XTASK_AUTORESEARCH_RULES: &[ContentRuleSpec] = &[
    ContentRuleSpec {
        id: "AUTO-EVAL-PIN-001",
        severity: Severity::High,
        message: "Autoresearch runner missing LOCKED_EVALUATOR_SHA256 anti-Goodhart verification",
        when_all: &[],
        when_any: &["fn run_autoresearch(", "pub fn run("],
        missing_all_of: &["LOCKED_EVALUATOR_SHA256"],
        missing_any_of: &[],
        forbidden_any: &[],
    },
    ContentRuleSpec {
        id: "AUTO-EVAL-DIR-PIN-001",
        severity: Severity::High,
        message: "Multi-file evaluator runner pins EVALUATOR_REL_PATHS without read_dir() completeness check against unpinned .rs side-files",
        when_all: &["EVALUATOR_REL_PATHS"],
        when_any: &[],
        missing_all_of: &["read_dir("],
        missing_any_of: &[],
        forbidden_any: &[],
    },
    ContentRuleSpec {
        id: "AUTO-CAPACITY-BUDGET-001",
        severity: Severity::High,
        message: "autoresearch.rs lacks AUTO-SPEND-001 sequential baseline budget enforcement",
        when_all: &["\"simulated\"", "save_baseline_with_config"],
        when_any: &[],
        missing_all_of: &["AUTO-SPEND-001"],
        missing_any_of: &[],
        forbidden_any: &[],
    },
    ContentRuleSpec {
        id: "AUTO-SANDBOX-001",
        severity: Severity::Critical,
        message: "Autoresearch benchmark interpolates tuning config into `sh -c`; invoke Command::new(\"sqlite3\"/\"k3s\") directly with validated argv",
        when_all: &[],
        when_any: &[],
        missing_all_of: &[],
        missing_any_of: &[],
        forbidden_any: &["sh(&format!(\"sqlite3", "sh(&format!(\"k3s"],
    },
    ContentRuleSpec {
        id: "AUTO-EVAL-NO-SHELL-002",
        severity: Severity::High,
        message: "Autoresearch runner invokes `Command::new(\"sh\")`; use direct Command::new(\"git\"/\"k3s\"/\"getconf\") argv execution",
        when_all: &[],
        when_any: &[],
        missing_all_of: &[],
        missing_any_of: &[],
        forbidden_any: &["Command::new(\"sh\")"],
    },
    ContentRuleSpec {
        id: "AUTO-HONEST-001",
        severity: Severity::High,
        message: "Autoresearch runner allows logging 'measured' TSV rows with fewer than 3 trials",
        when_all: &["append_tsv(", "\"measured\""],
        when_any: &[],
        missing_all_of: &["trials < 3", "trials >= 3", "check_measured_trial_floor("],
        missing_any_of: &[],
        forbidden_any: &[],
    },
    ContentRuleSpec {
        id: "AUTO-STAT-001",
        severity: Severity::High,
        message: "Autoresearch benchmark logs 'measured' medians without non-parametric dispersion (MAD / robust CV%) gating",
        when_all: &["append_tsv(", "\"measured\""],
        when_any: &[],
        missing_all_of: &["cv_pct", "mad", "iqr"],
        missing_any_of: &[],
        forbidden_any: &[],
    },
    ContentRuleSpec {
        id: "AUTO-WARMUP-001",
        severity: Severity::High,
        message: "DB autoresearch benchmark lacks untimed warmup pass before timed trials (Trial-0 cold-faulting bias)",
        when_all: &[],
        when_any: &["fn bench_sqlite_shm", "fn bench_postgres"],
        missing_all_of: &["warmup", "Warmup"],
        missing_any_of: &[],
        forbidden_any: &[],
    },
    ContentRuleSpec {
        id: "AUTO-STAT-002",
        severity: Severity::High,
        message: "autoresearch baseline lacks sequential alpha-spending query counter (\"_queries\")",
        when_all: &["fn save_baseline_samples("],
        when_any: &[],
        missing_all_of: &["\"_queries\""],
        missing_any_of: &[],
        forbidden_any: &[],
    },
    ContentRuleSpec {
        id: "FS-ATOMIC-002",
        severity: Severity::Medium,
        message: "save_baseline_samples writes autoresearch_baselines.json non-atomically with fs::write",
        when_all: &["fn save_baseline_samples("],
        when_any: &[],
        missing_all_of: &[],
        missing_any_of: &[],
        forbidden_any: &["fs::write(BASELINES_PATH"],
    },
];

fn has_stale_probe_pins(content: &str) -> bool {
    if !content.contains("EVALUATOR_REL_PATHS") {
        return false;
    }
    (content.contains("probes_round4.rs") && !content.contains("probes_round6.rs"))
        || (content.contains("probes_round6.rs") && !content.contains("probes_round7.rs"))
        || (content.contains("probes_round7.rs") && !content.contains("probes_round8.rs"))
}

fn check_superiority_gating(file: &Path, content: &str, findings: &mut Vec<Finding>) {
    if !content.contains("append_tsv(") || !content.contains("\"measured\"") {
        return;
    }
    let has_hl = content.contains("hodges_lehmann") || content.contains("hl_shift");
    let has_mw =
        content.contains("mann_whitney_a12") || content.contains("autoresearch_baselines.json");
    let has_empty_baseline =
        content.contains("evaluate_nonparametric_superiority(&ops_per_sec, &[]");
    if !has_hl || !has_mw || has_empty_baseline {
        findings.push(make_finding(
            "AUTO-SUPERIORITY-001",
            Severity::High,
            "Autoresearch benchmark lacks persisted baseline Hodges-Lehmann / Mann-Whitney A12 superiority gating (or passes empty `&[]` baseline)",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_fn_warmup_before_loop(
    file: &Path,
    content: &str,
    fn_sig: &str,
    warmup_call: &str,
    message: &'static str,
    findings: &mut Vec<Finding>,
) {
    let Some(idx) = content.find(fn_sig) else {
        return;
    };
    let body: String = content[idx..].chars().take(1800).collect();
    let loop_pos = body.find("for _ in 0..trials");
    let warm_pos = body.find(warmup_call);
    if loop_pos.is_some_and(|lp| warm_pos.is_none_or(|wp| wp > lp)) {
        findings.push(make_finding(
            "AUTO-WARMUP-001",
            Severity::High,
            message,
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_container_runtime_actuator(file: &Path, content: &str, findings: &mut Vec<Finding>) {
    let Some(c_idx) = content.find("fn bench_container_runtime_overhead(") else {
        return;
    };
    let c_body: String = content[c_idx..].chars().take(1800).collect();
    if !c_body.contains("\"cri-dockerd\"")
        || !c_body.contains("load_container_runtime_actuator_snapshot")
    {
        findings.push(make_finding(
            "AUTO-ACTUATOR-001",
            Severity::High,
            "bench_container_runtime_overhead must sample cri-dockerd and bind live actuator config snapshot",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_hardcoded_cand_sha(file: &Path, content: &str, findings: &mut Vec<Finding>) {
    for (idx, line) in content.lines().enumerate() {
        let t = line.trim();
        let has_cand = t.contains("cand_sha") || t.contains("let cand_sha");
        let has_lit = t.contains("sha256_hex(b\"") || t.contains("sha256_hex(\"");
        if has_cand && has_lit {
            findings.push(make_finding(
                "AUTO-CAND-SHA-001",
                Severity::High,
                "Autoresearch benchmark hashes a hardcoded static literal for cand_sha instead of live actuator/file digest",
                file.to_path_buf(),
                idx + 1,
            ));
        }
    }
}

fn check_xtask_autoresearch_rs(file: &Path, content: &str, findings: &mut Vec<Finding>) {
    apply_rule_specs(file, content, XTASK_AUTORESEARCH_RULES, findings);
    if has_stale_probe_pins(content) {
        findings.push(make_finding(
            "AUTORESEARCH-EVALUATOR-PIN-001",
            Severity::High,
            "autoresearch.rs EVALUATOR_REL_PATHS omits latest probes_round6/7.rs from evaluator SHA-256 hash pin",
            file.to_path_buf(),
            1,
        ));
    }
    check_superiority_gating(file, content, findings);
    check_fn_warmup_before_loop(
        file,
        content,
        "fn bench_whisper_vulkan(",
        "post_whisper_inference(",
        "bench_whisper_vulkan lacks untimed warmup inference before timed trial loop",
        findings,
    );
    check_fn_warmup_before_loop(
        file,
        content,
        "fn bench_burst_vulkan(",
        "query_llama_at(",
        "bench_burst_vulkan lacks untimed warmup inference before timed trial loop",
        findings,
    );
    check_container_runtime_actuator(file, content, findings);
    check_hardcoded_cand_sha(file, content, findings);
    check_xtask_autoresearch_gates(file, content, findings);
}

const XTASK_AUTORESEARCH_GATE_RULES: &[ContentRuleSpec] = &[
    ContentRuleSpec {
        id: "AUTO-QUIESCE-001",
        severity: Severity::High,
        message: "Autoresearch runner lacks Linux PSI (/proc/pressure/) quiescence gate or strict cv_pct <= 8.0 baseline ratification floor",
        when_all: &[],
        when_any: &["fn bench_sqlite_shm", "fn bench_postgres"],
        missing_all_of: &[],
        missing_any_of: &["/proc/pressure/", "8.0"],
        forbidden_any: &[],
    },
    ContentRuleSpec {
        id: "AUTO-SPEND-001",
        severity: Severity::High,
        message: "autoresearch.rs must decouple query alpha-spending from noisy runs and cap horizon via MAX_BASELINE_QUERIES",
        when_all: &["fn load_baseline_and_alpha("],
        when_any: &[],
        missing_all_of: &[],
        missing_any_of: &["record_baseline_query(", "MAX_BASELINE_QUERIES"],
        forbidden_any: &[],
    },
    ContentRuleSpec {
        id: "AUTO-CARRYOVER-001",
        severity: Severity::High,
        message: "run_sqlite_abba_pair shares one SQLite DB across ABBA treatments causing 1,000-page wal_autocheckpoint carryover; isolate twin tmpfs DBs (db_a, db_b)",
        when_all: &["fn run_sqlite_abba_pair("],
        when_any: &[],
        missing_all_of: &["db_a"],
        missing_any_of: &[],
        forbidden_any: &[],
    },
    ContentRuleSpec {
        id: "AUTO-ACTUATOR-001",
        severity: Severity::High,
        message: "bench_postgres uses unlogged CREATE TEMP TABLE (bypasses shared_buffers, WAL compression, and synchronous_commit); benchmark permanent logged table in ephemeral container",
        when_all: &["fn bench_postgres("],
        when_any: &[],
        missing_all_of: &[],
        missing_any_of: &[],
        forbidden_any: &["CREATE TEMP TABLE"],
    },
    ContentRuleSpec {
        id: "AUTO-ACTUATOR-001",
        severity: Severity::High,
        message: "bench_vulkan hashes llama_vulkan.env without verifying live llama-server /proc/<pid>/cmdline flags (placebo config risk)",
        when_all: &["fn bench_vulkan("],
        when_any: &[],
        missing_all_of: &["verify_live_vulkan_actuator"],
        missing_any_of: &[],
        forbidden_any: &[],
    },
    ContentRuleSpec {
        id: "AUTO-ACTUATOR-001",
        severity: Severity::High,
        message: "bench_sqlite_shm ignores SQLITE_WAL_AUTOCHECKPOINT from sqlite_pragmas.env",
        when_all: &["fn bench_sqlite_shm("],
        when_any: &[],
        missing_all_of: &["wal_autocheckpoint"],
        missing_any_of: &[],
        forbidden_any: &[],
    },
    ContentRuleSpec {
        id: "AUTO-SPEND-002",
        severity: Severity::High,
        message: "autoresearch.rs must record baseline peeks BEFORE candidate execution (`check_pre_peek_budget`) so noisy retries cannot bypass alpha spending",
        when_all: &["fn bench_sqlite_shm("],
        when_any: &[],
        missing_all_of: &["check_pre_peek_budget"],
        missing_any_of: &[],
        forbidden_any: &[],
    },
    ContentRuleSpec {
        id: "AUTO-SPEND-002",
        severity: Severity::High,
        message: "maybe_confirm_sqlite_abba must use serial gatekeeping STAGE2_GATEKEEPING_ALPHA / STAGE2_ABBA_BLOCKS",
        when_all: &["fn maybe_confirm_sqlite_abba("],
        when_any: &[],
        missing_all_of: &["STAGE2_GATEKEEPING_ALPHA"],
        missing_any_of: &[],
        forbidden_any: &[],
    },
    ContentRuleSpec {
        id: "AUTO-SPEND-002",
        severity: Severity::High,
        message: "autoresearch.rs Vulkan probe must use native TcpStream/direct nvidia-smi argv (zero curl or sh -c)",
        when_all: &["fn query_llama("],
        when_any: &[],
        missing_all_of: &[],
        missing_any_of: &[],
        forbidden_any: &["Command::new(\"curl\")", "sh(\"nvidia-smi"],
    },
    ContentRuleSpec {
        id: "AUTO-SPEND-002",
        severity: Severity::High,
        message: "verify_live_vulkan_actuator must verify GGML_VK_VISIBLE_DEVICES/CUDA_VISIBLE_DEVICES in live /proc/<pid>/environ",
        when_all: &["fn verify_live_vulkan_actuator("],
        when_any: &[],
        missing_all_of: &["GGML_VK_VISIBLE_DEVICES"],
        missing_any_of: &[],
        forbidden_any: &[],
    },
    ContentRuleSpec {
        id: "AUTO-EVAL-SYNC-DURABILITY-001",
        severity: Severity::High,
        message: "autoresearch atomic_write_baselines_json must sync_all() file and parent directory across fs::rename",
        when_all: &["fn atomic_write_baselines_json(", "fs::rename(&tmp, path)"],
        when_any: &[],
        missing_all_of: &["sync_all()"],
        missing_any_of: &[],
        forbidden_any: &[],
    },
];

fn check_window_psi_gate(file: &Path, content: &str, findings: &mut Vec<Finding>) {
    if !content.contains("fn bench_vulkan(") && !content.contains("fn bench_sqlite_shm(") {
        return;
    }
    let has_psi = content.contains("read_psi_total_us");
    let has_cv_gate = content.contains("d_stats.cv_pct > 8.0")
        || content.contains("validate_baseline_ratification(");
    if !has_psi || !has_cv_gate {
        findings.push(make_finding(
            "AUTO-WINDOW-PSI-001",
            Severity::High,
            "Autoresearch runner lacks in-window PSI total_us stall-delta check or cv_pct <= 8.0 baseline floor on Vulkan",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_contemp_gate(file: &Path, content: &str, findings: &mut Vec<Finding>) {
    if !content.contains("fn bench_sqlite_shm(") {
        return;
    }
    let has_neg_ctrl = content.contains("unchanged_config_hold")
        || content.contains("evaluate_negative_control_or_drift");
    if !content.contains("_config_sha256") || !has_neg_ctrl || !content.contains("_config_snapshot")
    {
        findings.push(make_finding(
            "AUTO-CONTEMP-001",
            Severity::High,
            "autoresearch.rs lacks _config_sha256 negative-control A=A guard, _config_snapshot baseline comparison, or contemporary ABBA confirmation",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_xtask_autoresearch_gates(file: &Path, content: &str, findings: &mut Vec<Finding>) {
    apply_rule_specs(file, content, XTASK_AUTORESEARCH_GATE_RULES, findings);
    check_window_psi_gate(file, content, findings);
    check_contemp_gate(file, content, findings);
}

const BANNED_ADVERSARY_CAPABILITIES: &[&str] = &[
    "std::fs",
    "tokio::fs",
    "std::process",
    "tokio::process",
    "std::net",
    "tokio::net",
    "std::env::set_var",
    "include_str!",
    "include_bytes!",
    "extern\"C\"",
];

fn check_adversary_rs_line(file: &Path, line_num: usize, line: &str, findings: &mut Vec<Finding>) {
    let code_only = line.split("//").next().unwrap_or("");
    let compact: String = code_only.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.is_empty() {
        return;
    }
    for banned in BANNED_ADVERSARY_CAPABILITIES {
        if compact.contains(banned) {
            findings.push(make_finding(
                "AUTO-SANDBOX-001",
                Severity::Critical,
                format!("Mutable autoresearch adversary.rs uses forbidden capability '{banned}'"),
                file.to_path_buf(),
                line_num,
            ));
        }
    }
}

fn check_adversary_rs(file: &Path, content: &str, findings: &mut Vec<Finding>) {
    let prod = crate::ast::strip_cfg_test_blocks(content);
    for (idx, line) in prod.lines().enumerate() {
        check_adversary_rs_line(file, idx + 1, line, findings);
    }
}

fn check_baseline_json_entry(
    file: &Path,
    key: &str,
    v: &serde_json::Value,
    findings: &mut Vec<Finding>,
) {
    if let Some(arr) = v.as_array() {
        let all_zero = !arr.is_empty() && arr.iter().all(|x| x.as_f64() == Some(0.0));
        if all_zero {
            findings.push(make_finding(
                "AUTO-HONEST-001",
                Severity::High,
                format!(
                    "autoresearch_baselines.json target '{key}' contains zero-placeholder samples"
                ),
                file.to_path_buf(),
                1,
            ));
        }
    } else if v.get("mean").and_then(|x| x.as_f64()) == Some(0.0)
        && v.get("status").and_then(|x| x.as_str()) != Some("diagnostic_no_baseline")
    {
        findings.push(make_finding(
            "AUTO-HONEST-001",
            Severity::High,
            format!("autoresearch_baselines.json target '{key}' has mean=0.0 without status='diagnostic_no_baseline'"),
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_autoresearch_baselines_json(file: &Path, content: &str, findings: &mut Vec<Finding>) {
    for req in [
        "\"postgres\"",
        "\"sqlite-shm\"",
        "\"vulkan\"",
        "\"burst-vulkan\"",
        "\"whisper-vulkan\"",
        "\"_config_sha256\"",
    ] {
        if !content.contains(req) {
            findings.push(make_finding(
                "AUTO-CAPACITY-BUDGET-001",
                Severity::High,
                format!("autoresearch_baselines.json missing pinned subsystem or _config_sha256 key '{req}'"),
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    let Ok(val) = serde_json::from_str::<serde_json::Value>(content) else {
        return;
    };
    let Some(obj) = val.as_object() else {
        return;
    };
    for (k, v) in obj {
        if !k.starts_with('_') {
            check_baseline_json_entry(file, k, v, findings);
        }
    }
}

fn check_audit_results_tsv_line(
    file: &Path,
    line_num: usize,
    line: &str,
    findings: &mut Vec<Finding>,
) {
    if !line.contains("\tmeasured\t") {
        return;
    }
    if line.contains("C0_") || line.contains("C3_") || line.contains("C4_") {
        findings.push(make_finding(
            "AUTO-HONEST-001",
            Severity::Critical,
            "autoresearch_results.tsv logs analytic Hitachi data-model row as 'measured' instead of 'simulated'",
            file.to_path_buf(),
            line_num,
        ));
        return;
    }
    let missing_verdict =
        (line.contains("hl=") || line.contains("a12=")) && !line.contains("verdict=");
    if !line.contains("cv=") || missing_verdict {
        findings.push(make_finding(
            "AUTO-TSV-SCHEMA-001",
            Severity::High,
            "autoresearch_results.tsv 'measured' row lacks dispersion/verdict provenance (cv=/verdict=)",
            file.to_path_buf(),
            line_num,
        ));
    }
}

fn check_plain_results_tsv(file: &Path, content: &str, findings: &mut Vec<Finding>) {
    for (idx, line) in content.lines().enumerate() {
        let is_analytic_measured = line.contains("\tmeasured\t")
            && (line.contains("C0_") || line.contains("C3_") || line.contains("C4_"));
        if is_analytic_measured {
            findings.push(make_finding(
                "AUTO-HONEST-001",
                Severity::High,
                "Analytic storage model row logged as 'measured' instead of 'simulated'",
                file.to_path_buf(),
                idx + 1,
            ));
        }
    }
}

fn check_autoresearch_results_tsv(
    file: &Path,
    fname: &str,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("audit/raw/autoresearch_results.tsv") {
        for (idx, line) in content.lines().enumerate() {
            check_audit_results_tsv_line(file, idx + 1, line, findings);
        }
    } else if fname == "autoresearch_results.tsv" {
        check_plain_results_tsv(file, content, findings);
    }
}

const AUTORESEARCH_EVAL_RULES: &[ContentRuleSpec] = &[
    ContentRuleSpec {
        id: "AUTO-SUPERIORITY-001",
        severity: Severity::High,
        message: "evaluate_two_stage_gate allows 'promote' below the Mann-Whitney alpha<=0.05 sample-size floor (candidate.len() >= 4 && baseline.len() >= 4)",
        when_all: &["fn evaluate_two_stage_gate("],
        when_any: &[],
        missing_all_of: &["candidate.len() >= 4"],
        missing_any_of: &[],
        forbidden_any: &[],
    },
    ContentRuleSpec {
        id: "AUTO-STAT-002",
        severity: Severity::High,
        message: "evaluate_two_stage_gate lacks exact permutation p-value, regularized Brunner-Munzel, or jitter-explosion gating",
        when_all: &["fn evaluate_two_stage_gate("],
        when_any: &[],
        missing_all_of: &[],
        missing_any_of: &["brunner_munzel", "exact_permutation"],
        forbidden_any: &[],
    },
    ContentRuleSpec {
        id: "AUTO-DRIFT-001",
        severity: Severity::High,
        message: "autoresearch_eval.rs lacks Kendall tau serial trial-drift guard or ABBA paired sign-flip permutation test",
        when_all: &["fn evaluate_two_stage_gate("],
        when_any: &[],
        missing_all_of: &[],
        missing_any_of: &["kendall_tau_drift", "exact_paired_sign_flip_pvalue"],
        forbidden_any: &[],
    },
    ContentRuleSpec {
        id: "AUTO-SPEND-001",
        severity: Severity::High,
        message: "autoresearch_eval.rs lacks combinatoric min_two_sided_perm_pvalue reachability check ('underpowered_hold')",
        when_all: &["fn evaluate_two_stage_gate("],
        when_any: &[],
        missing_all_of: &[],
        missing_any_of: &["min_two_sided_perm_pvalue", "underpowered_hold"],
        forbidden_any: &[],
    },
];

const GPU_AUTORESEARCH_RULES: &[ContentRuleSpec] = &[ContentRuleSpec {
    id: "AUTO-KEPLER-EVAL-001",
    severity: Severity::High,
    message: "gpu_autoresearch.rs must enforce LOCKED_KEPLER_EVALUATOR_SHA256, 5m slew, Coffin-Manson stress, and 'simulated' provenance",
    when_all: &["fn simulate_24h_kepler_schedule("],
    when_any: &[],
    missing_all_of: &[],
    missing_any_of: &[
        "LOCKED_KEPLER_EVALUATOR_SHA256",
        "coffin_manson_stress_multiplier",
        "max_5m_swing_c",
        "\"simulated\"",
    ],
    forbidden_any: &[],
}];

const HW_RATCHET_RULES: &[ContentRuleSpec] = &[ContentRuleSpec {
    id: "AUTO-HONEST-001",
    severity: Severity::High,
    message: "Hardware flash-wear ledger stored in volatile /tmp; persist under /var/lib/shigaki-srv or .ais/cache",
    when_all: &[],
    when_any: &[],
    missing_all_of: &[],
    missing_any_of: &[],
    forbidden_any: &["/tmp/shigaki_hw_bench_wear.json"],
}];

const HITACHI_MODEL_RULES: &[ContentRuleSpec] = &[ContentRuleSpec {
    id: "AUTO-HONEST-001",
    severity: Severity::High,
    message: "Analytic bench_hitachi_data_models() must label model outputs as 'simulated'",
    when_all: &["fn bench_hitachi_data_models"],
    when_any: &[],
    missing_all_of: &["\"simulated\""],
    missing_any_of: &[],
    forbidden_any: &[],
}];

const SCANNER_AUTORESEARCH_RULES: &[ContentRuleSpec] = &[ContentRuleSpec {
    id: "AUTORESEARCH-MULTISEED-HOLDOUT-001",
    severity: Severity::High,
    message: "run_scanner_autoresearch must sweep evaluate_holdout_compositional_suite across multi-seed loop (worst_hold_tp)",
    when_all: &["fn run_scanner_autoresearch("],
    when_any: &[],
    missing_all_of: &["worst_hold_tp"],
    missing_any_of: &[],
    forbidden_any: &[],
}];

fn check_autoresearch_rs_variants(
    file: &Path,
    fname: &str,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("xtask/src/autoresearch_eval.rs") {
        apply_rule_specs(file, content, AUTORESEARCH_EVAL_RULES, findings);
    }
    if fname == "hw_ratchet.rs" {
        apply_rule_specs(file, content, HW_RATCHET_RULES, findings);
    }
    if rel_str.ends_with("autoresearch.rs") {
        apply_rule_specs(file, content, HITACHI_MODEL_RULES, findings);
    }
    if rel_str.ends_with("gpu_autoresearch.rs") {
        apply_rule_specs(file, content, GPU_AUTORESEARCH_RULES, findings);
    }
    if rel_str.ends_with("autoresearch_scanner.rs") {
        apply_rule_specs(file, content, SCANNER_AUTORESEARCH_RULES, findings);
    }
}

pub(super) fn check_autoresearch_file(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    let fname = file.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if fname == "adversary.rs" {
        check_adversary_rs(file, content, findings);
    }
    check_python_autoresearch_files(file, fname, rel_str, content, findings);
    if rel_str.ends_with("xtask/src/autoresearch.rs") {
        check_xtask_autoresearch_rs(file, content, findings);
    }
    if rel_str.ends_with("audit/raw/autoresearch_baselines.json") {
        check_autoresearch_baselines_json(file, content, findings);
    }
    check_autoresearch_results_tsv(file, fname, rel_str, content, findings);
    check_autoresearch_rs_variants(file, fname, rel_str, content, findings);
}
