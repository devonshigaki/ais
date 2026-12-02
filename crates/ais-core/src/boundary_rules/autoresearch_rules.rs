use super::py_lexer::{strip_py_comments, strip_py_line_comment};
use super::{is_test_or_vendor, make_finding, HARDCODED_HOLDOUT_SEED_RE};
use crate::findings::{Finding, Severity};
use std::fs;
use std::path::Path;

pub(super) fn check_autoresearch_ledgers(root: &Path, findings: &mut Vec<Finding>) {
    for rel_ledger in [
        ".thresholdout_budget.json",
        "code/tools/autoresearch/.thresholdout_budget.json",
    ] {
        let p = root.join(rel_ledger);
        if !p.is_file() {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&p) else {
            continue;
        };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) else {
            findings.push(make_finding(
                "AUTO-LEDGER-001",
                Severity::Critical,
                "Corrupted non-JSON .thresholdout_budget.json holdout ledger",
                p,
                1,
            ));
            continue;
        };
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
        if !budget_ok || !tau_finite || !hmac_ok {
            findings.push(make_finding(
                "AUTO-LEDGER-001",
                Severity::Critical,
                "Invalid Thresholdout budget ledger (over-budget, non-finite tau_tilde, or missing 64-hex HMAC)",
                p,
                1,
            ));
        }
    }

    let res_tsv = root.join("code/tools/autoresearch/results.tsv");
    if let Ok(tsv_txt) = fs::read_to_string(&res_tsv) {
        let mut prev_gen: Option<i64> = None;
        for (idx, line) in tsv_txt.lines().enumerate() {
            let trimmed = line.trim();
            if idx == 0 || trimmed.is_empty() {
                continue;
            }
            let cols: Vec<&str> = trimmed.split('\t').collect();
            if let Some(g) = cols.first().and_then(|s| s.parse::<i64>().ok()) {
                if prev_gen.is_some_and(|p| g < p) {
                    findings.push(make_finding(
                        "AUTO-LEDGER-001",
                        Severity::High,
                        "Autoresearch results.tsv generation index is non-monotonic",
                        res_tsv.clone(),
                        idx + 1,
                    ));
                }
                prev_gen = Some(g);
            }
            if cols
                .iter()
                .skip(1)
                .take(5)
                .any(|c| c.eq_ignore_ascii_case("nan") || c.eq_ignore_ascii_case("inf"))
            {
                findings.push(make_finding(
                    "AUTO-LEDGER-001",
                    Severity::High,
                    "Autoresearch results.tsv contains non-finite NaN/Inf metric",
                    res_tsv.clone(),
                    idx + 1,
                ));
            }
        }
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
        for (idx, line) in content.lines().enumerate() {
            let code = strip_py_line_comment(line).trim();
            if code.is_empty() {
                continue;
            }
            for bad in [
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
            ] {
                let is_allowed_cli_arg_open = bad == "open("
                    && content.contains("sys.argv[1]")
                    && content.contains("sys.argv[2]")
                    && (code.contains("open(sys.argv")
                        || code.contains("open(in_path")
                        || code.contains("open(out_path"));
                if code.contains(bad) && !is_allowed_cli_arg_open {
                    findings.push(make_finding(
                        "AUTO-SANDBOX-001",
                        Severity::Critical,
                        format!("Mutable Python autoresearch candidate uses forbidden I/O or process primitive '{bad}'"),
                        file.to_path_buf(),
                        idx + 1,
                    ));
                }
            }
        }
    }

    if fname == "candidate_estimator.py" {
        let prod_py = strip_py_comments(content);
        for (idx, line) in content.lines().enumerate() {
            let t = line.split('#').next().unwrap_or("").trim();
            if t.is_empty() {
                continue;
            }
            if t.contains("DOCAS_AUTORESEARCH_SECRET_HEX")
                || t.contains("os.environ[")
                || t.contains(".thresholdout_budget.json")
            {
                findings.push(make_finding(
                    "AUTO-LEAK-002",
                    Severity::Critical,
                    "Autoresearch candidate_estimator.py accesses holdout secret, os.environ mutation, or Thresholdout budget ledger",
                    file.to_path_buf(),
                    idx + 1,
                ));
            }
        }
        let norm_py: String = prod_py.chars().filter(|c| !c.is_whitespace()).collect();
        if prod_py.contains("eps > 0")
            && prod_py.contains("eps < 0")
            && (prod_py.contains("lamp_hat") || prod_py.contains("lamm_hat"))
            && !(norm_py.contains("np.any(pos)") && norm_py.contains("np.any(neg)"))
        {
            findings.push(make_finding(
                "AUTO-COLDSTART-001",
                Severity::High,
                "Asymmetric sign-branch estimator lacks np.any(pos)/np.any(neg) cold-start fallback to pooled lam_hat (0/1e-12 collapse)",
                file.to_path_buf(),
                1,
            ));
        }
    }

    if fname == "prepare.py" {
        check_prepare_py(file, content, findings);
    }

    if !is_test_or_vendor(rel_str)
        && fname.starts_with("redteam_")
        && fname.ends_with(".py")
        && (content.contains("rng.uniform") || content.contains("rng.dirichlet"))
    {
        let has_boundary_probes = ["nan", "inf", "-0.0", "1e-9", "eps", "MIN_BOND_USD -"]
            .iter()
            .any(|k| {
                content
                    .to_ascii_lowercase()
                    .contains(&k.to_ascii_lowercase())
            });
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
}

fn check_prepare_py(file: &Path, content: &str, findings: &mut Vec<Finding>) {
    let prod_py = strip_py_comments(content);
    if HARDCODED_HOLDOUT_SEED_RE.is_match(&prod_py) {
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
    if prod_py.contains("def _run_candidate_sandboxed(")
        && (!prod_py.contains("ast.walk")
            || !prod_py.contains("sandbox-exec")
            || !prod_py.contains("deny file-write*")
            || !prod_py.contains("\"-I\"")
            || !prod_py.contains("\"-B\""))
    {
        findings.push(make_finding(
            "AUTO-SANDBOX-001",
            Severity::High,
            "Autoresearch prepare.py _run_candidate_sandboxed lacks AST allowlist, Python -I -B isolation, or Seatbelt (deny file-write*) confinement",
            file.to_path_buf(),
            1,
        ));
    }
    if prod_py.contains("def _verify_candidate_ast_sandbox(") && !prod_py.contains("MAX_AST_NODES")
    {
        findings.push(make_finding(
            "AUTO-COMPLEXITY-001",
            Severity::High,
            "prepare.py _verify_candidate_ast_sandbox counts ast_nodes without enforcing MAX_AST_NODES complexity cap",
            file.to_path_buf(),
            1,
        ));
    }
    if prod_py.contains("def _verify_candidate_ast_sandbox(")
        && (!prod_py.contains("ctypeslib")
            || !prod_py.contains("f2py")
            || !prod_py.contains("distutils"))
    {
        findings.push(make_finding(
            "AUTO-SANDBOX-005",
            Severity::Critical,
            "prepare.py AST allowlist permits C-API/FFI NumPy/SciPy submodules (ctypeslib, f2py, distutils, odr)",
            file.to_path_buf(),
            1,
        ));
    }
    if prod_py.contains("def _load_or_init_budget(")
        && (!prod_py.contains("epoch")
            || !prod_py.contains("overfit_used")
            || !prod_py.contains("0o600"))
    {
        findings.push(make_finding(
            "AUTO-LEDGER-001",
            Severity::High,
            "Autoresearch prepare.py Thresholdout budget ledger missing monotonic epoch seed rotation, above-threshold resampling/cap, or 0o600 atomic persistence",
            file.to_path_buf(),
            1,
        ));
    }
    if !prod_py.contains("LOCKED_CANDIDATE_SHA256") && !prod_py.contains("LOCKED_EVALUATOR_SHA256")
    {
        findings.push(make_finding(
            "AUTO-EVAL-PIN-001",
            Severity::High,
            "Autoresearch prepare.py missing SHA-256 candidate/harness lock pin (LOCKED_CANDIDATE_SHA256)",
            file.to_path_buf(),
            1,
        ));
    }
    if prod_py.contains("StandardScaler().fit(all_") || prod_py.contains("fit_transform(all_") {
        findings.push(make_finding(
            "AUTO-LEAK-002",
            Severity::High,
            "Global pre-split scaler/normalization detected before train/val holdout split",
            file.to_path_buf(),
            1,
        ));
    }
    if (prod_py.contains("unlock_vault") || prod_py.contains("--unlock-vault"))
        && !(prod_py.contains("vault_unlocked_sha256")
            || prod_py.contains("ALLOW_ONE_SHOT_VAULT_UNLOCK"))
    {
        findings.push(make_finding(
            "AUTO-VAULT-001",
            Severity::Critical,
            "Autoresearch prepare.py --unlock-vault bypasses one-shot HMAC holdout lockout on mutated candidates",
            file.to_path_buf(),
            1,
        ));
    }
    if let Some(pos) = prod_py.find("subprocess.run(") {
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
    if prod_py.contains("def _candidate_sha256(")
        && (prod_py.contains("hashlib.sha256(b\"") || prod_py.contains("hashlib.sha256(b'"))
    {
        findings.push(make_finding(
            "AUTO-CAND-SHA-001",
            Severity::High,
            "prepare.py _candidate_sha256 hashes a static byte literal instead of candidate source bytes",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_xtask_autoresearch_rs(file: &Path, content: &str, findings: &mut Vec<Finding>) {
    if (content.contains("fn run_autoresearch(") || content.contains("pub fn run("))
        && !content.contains("LOCKED_EVALUATOR_SHA256")
    {
        findings.push(make_finding(
            "AUTO-EVAL-PIN-001",
            Severity::High,
            "Autoresearch runner missing LOCKED_EVALUATOR_SHA256 anti-Goodhart verification",
            file.to_path_buf(),
            1,
        ));
    }
    if content.contains("EVALUATOR_REL_PATHS") && !content.contains("read_dir(") {
        findings.push(make_finding(
            "AUTO-EVAL-DIR-PIN-001",
            Severity::High,
            "Multi-file evaluator runner pins EVALUATOR_REL_PATHS without read_dir() completeness check against unpinned .rs side-files",
            file.to_path_buf(),
            1,
        ));
    }
    if (content.contains("EVALUATOR_REL_PATHS")
        && content.contains("probes_round4.rs")
        && !content.contains("probes_round6.rs"))
        || (content.contains("EVALUATOR_REL_PATHS")
            && content.contains("probes_round6.rs")
            && !content.contains("probes_round7.rs"))
        || (content.contains("EVALUATOR_REL_PATHS")
            && content.contains("probes_round7.rs")
            && !content.contains("probes_round8.rs"))
    {
        findings.push(make_finding(
            "AUTORESEARCH-EVALUATOR-PIN-001",
            Severity::High,
            "autoresearch.rs EVALUATOR_REL_PATHS omits latest probes_round6/7.rs from evaluator SHA-256 hash pin",
            file.to_path_buf(),
            1,
        ));
    }
    if content.contains("\"simulated\"")
        && content.contains("save_baseline_with_config")
        && !content.contains("AUTO-SPEND-001")
    {
        findings.push(make_finding(
            "AUTO-CAPACITY-BUDGET-001",
            Severity::High,
            "autoresearch.rs lacks AUTO-SPEND-001 sequential baseline budget enforcement",
            file.to_path_buf(),
            1,
        ));
    }
    if content.contains("sh(&format!(\"sqlite3") || content.contains("sh(&format!(\"k3s") {
        findings.push(make_finding(
            "AUTO-SANDBOX-001",
            Severity::Critical,
            "Autoresearch benchmark interpolates tuning config into `sh -c`; invoke Command::new(\"sqlite3\"/\"k3s\") directly with validated argv",
            file.to_path_buf(),
            1,
        ));
    }
    if content.contains("Command::new(\"sh\")") {
        findings.push(make_finding(
            "AUTO-EVAL-NO-SHELL-002",
            Severity::High,
            "Autoresearch runner invokes `Command::new(\"sh\")`; use direct Command::new(\"git\"/\"k3s\"/\"getconf\") argv execution",
            file.to_path_buf(),
            1,
        ));
    }
    if content.contains("append_tsv(")
        && content.contains("\"measured\"")
        && !content.contains("trials < 3")
        && !content.contains("trials >= 3")
        && !content.contains("check_measured_trial_floor(")
    {
        findings.push(make_finding(
            "AUTO-HONEST-001",
            Severity::High,
            "Autoresearch runner allows logging 'measured' TSV rows with fewer than 3 trials",
            file.to_path_buf(),
            1,
        ));
    }
    if content.contains("append_tsv(")
        && content.contains("\"measured\"")
        && !(content.contains("cv_pct") || content.contains("mad") || content.contains("iqr"))
    {
        findings.push(make_finding(
            "AUTO-STAT-001",
            Severity::High,
            "Autoresearch benchmark logs 'measured' medians without non-parametric dispersion (MAD / robust CV%) gating",
            file.to_path_buf(),
            1,
        ));
    }
    if content.contains("append_tsv(")
        && content.contains("\"measured\"")
        && (!(content.contains("hodges_lehmann") || content.contains("hl_shift"))
            || !(content.contains("mann_whitney_a12")
                || content.contains("autoresearch_baselines.json"))
            || content.contains("evaluate_nonparametric_superiority(&ops_per_sec, &[]"))
    {
        findings.push(make_finding(
            "AUTO-SUPERIORITY-001",
            Severity::High,
            "Autoresearch benchmark lacks persisted baseline Hodges-Lehmann / Mann-Whitney A12 superiority gating (or passes empty `&[]` baseline)",
            file.to_path_buf(),
            1,
        ));
    }
    if (content.contains("fn bench_sqlite_shm") || content.contains("fn bench_postgres"))
        && !(content.contains("warmup") || content.contains("Warmup"))
    {
        findings.push(make_finding(
            "AUTO-WARMUP-001",
            Severity::High,
            "DB autoresearch benchmark lacks untimed warmup pass before timed trials (Trial-0 cold-faulting bias)",
            file.to_path_buf(),
            1,
        ));
    }
    if let Some(w_idx) = content.find("fn bench_whisper_vulkan(") {
        let w_body: String = content[w_idx..].chars().take(1800).collect();
        let loop_pos = w_body.find("for _ in 0..trials");
        let warm_pos = w_body.find("post_whisper_inference(");
        if loop_pos.is_some_and(|lp| warm_pos.is_none_or(|wp| wp > lp)) {
            findings.push(make_finding(
                "AUTO-WARMUP-001",
                Severity::High,
                "bench_whisper_vulkan lacks untimed warmup inference before timed trial loop",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if let Some(b_idx) = content.find("fn bench_burst_vulkan(") {
        let b_body: String = content[b_idx..].chars().take(1800).collect();
        let loop_pos = b_body.find("for _ in 0..trials");
        let warm_pos = b_body.find("query_llama_at(");
        if loop_pos.is_some_and(|lp| warm_pos.is_none_or(|wp| wp > lp)) {
            findings.push(make_finding(
                "AUTO-WARMUP-001",
                Severity::High,
                "bench_burst_vulkan lacks untimed warmup inference before timed trial loop",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if let Some(c_idx) = content.find("fn bench_container_runtime_overhead(") {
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
    for (idx, line) in content.lines().enumerate() {
        let t = line.trim();
        if (t.contains("cand_sha") || t.contains("let cand_sha"))
            && (t.contains("sha256_hex(b\"") || t.contains("sha256_hex(\""))
        {
            findings.push(make_finding(
                "AUTO-CAND-SHA-001",
                Severity::High,
                "Autoresearch benchmark hashes a hardcoded static literal for cand_sha instead of live actuator/file digest",
                file.to_path_buf(),
                idx + 1,
            ));
        }
    }
    if content.contains("fn save_baseline_samples(") && !content.contains("\"_queries\"") {
        findings.push(make_finding(
            "AUTO-STAT-002",
            Severity::High,
            "autoresearch baseline lacks sequential alpha-spending query counter (\"_queries\")",
            file.to_path_buf(),
            1,
        ));
    }
    if content.contains("fn save_baseline_samples(") && content.contains("fs::write(BASELINES_PATH")
    {
        findings.push(make_finding(
            "FS-ATOMIC-002",
            Severity::Medium,
            "save_baseline_samples writes autoresearch_baselines.json non-atomically with fs::write",
            file.to_path_buf(),
            1,
        ));
    }
    check_xtask_autoresearch_gates(file, content, findings);
}

fn check_xtask_autoresearch_gates(file: &Path, content: &str, findings: &mut Vec<Finding>) {
    if (content.contains("fn bench_sqlite_shm") || content.contains("fn bench_postgres"))
        && (!content.contains("/proc/pressure/") || !content.contains("8.0"))
    {
        findings.push(make_finding(
            "AUTO-QUIESCE-001",
            Severity::High,
            "Autoresearch runner lacks Linux PSI (/proc/pressure/) quiescence gate or strict cv_pct <= 8.0 baseline ratification floor",
            file.to_path_buf(),
            1,
        ));
    }
    if (content.contains("fn bench_vulkan(") || content.contains("fn bench_sqlite_shm("))
        && (!content.contains("read_psi_total_us")
            || (!content.contains("d_stats.cv_pct > 8.0")
                && !content.contains("validate_baseline_ratification(")))
    {
        findings.push(make_finding(
            "AUTO-WINDOW-PSI-001",
            Severity::High,
            "Autoresearch runner lacks in-window PSI total_us stall-delta check or cv_pct <= 8.0 baseline floor on Vulkan",
            file.to_path_buf(),
            1,
        ));
    }
    if content.contains("fn load_baseline_and_alpha(")
        && (!content.contains("record_baseline_query(")
            || !content.contains("MAX_BASELINE_QUERIES"))
    {
        findings.push(make_finding(
            "AUTO-SPEND-001",
            Severity::High,
            "autoresearch.rs must decouple query alpha-spending from noisy runs and cap horizon via MAX_BASELINE_QUERIES",
            file.to_path_buf(),
            1,
        ));
    }
    if content.contains("fn bench_sqlite_shm(")
        && (!content.contains("_config_sha256")
            || (!content.contains("unchanged_config_hold")
                && !content.contains("evaluate_negative_control_or_drift"))
            || !content.contains("_config_snapshot"))
    {
        findings.push(make_finding(
            "AUTO-CONTEMP-001",
            Severity::High,
            "autoresearch.rs lacks _config_sha256 negative-control A=A guard, _config_snapshot baseline comparison, or contemporary ABBA confirmation",
            file.to_path_buf(),
            1,
        ));
    }
    if content.contains("fn run_sqlite_abba_pair(") && !content.contains("db_a") {
        findings.push(make_finding(
            "AUTO-CARRYOVER-001",
            Severity::High,
            "run_sqlite_abba_pair shares one SQLite DB across ABBA treatments causing 1,000-page wal_autocheckpoint carryover; isolate twin tmpfs DBs (db_a, db_b)",
            file.to_path_buf(),
            1,
        ));
    }
    if content.contains("fn bench_postgres(") && content.contains("CREATE TEMP TABLE") {
        findings.push(make_finding(
            "AUTO-ACTUATOR-001",
            Severity::High,
            "bench_postgres uses unlogged CREATE TEMP TABLE (bypasses shared_buffers, WAL compression, and synchronous_commit); benchmark permanent logged table in ephemeral container",
            file.to_path_buf(),
            1,
        ));
    }
    if content.contains("fn bench_vulkan(") && !content.contains("verify_live_vulkan_actuator") {
        findings.push(make_finding(
            "AUTO-ACTUATOR-001",
            Severity::High,
            "bench_vulkan hashes llama_vulkan.env without verifying live llama-server /proc/<pid>/cmdline flags (placebo config risk)",
            file.to_path_buf(),
            1,
        ));
    }
    if content.contains("fn bench_sqlite_shm(") && !content.contains("wal_autocheckpoint") {
        findings.push(make_finding(
            "AUTO-ACTUATOR-001",
            Severity::High,
            "bench_sqlite_shm ignores SQLITE_WAL_AUTOCHECKPOINT from sqlite_pragmas.env",
            file.to_path_buf(),
            1,
        ));
    }
    if content.contains("fn bench_sqlite_shm(") && !content.contains("check_pre_peek_budget") {
        findings.push(make_finding(
            "AUTO-SPEND-002",
            Severity::High,
            "autoresearch.rs must record baseline peeks BEFORE candidate execution (`check_pre_peek_budget`) so noisy retries cannot bypass alpha spending",
            file.to_path_buf(),
            1,
        ));
    }
    if content.contains("fn maybe_confirm_sqlite_abba(")
        && !content.contains("STAGE2_GATEKEEPING_ALPHA")
    {
        findings.push(make_finding(
            "AUTO-SPEND-002",
            Severity::High,
            "maybe_confirm_sqlite_abba must use serial gatekeeping STAGE2_GATEKEEPING_ALPHA / STAGE2_ABBA_BLOCKS",
            file.to_path_buf(),
            1,
        ));
    }
    if content.contains("fn query_llama(")
        && (content.contains("Command::new(\"curl\")") || content.contains("sh(\"nvidia-smi"))
    {
        findings.push(make_finding(
            "AUTO-SPEND-002",
            Severity::High,
            "autoresearch.rs Vulkan probe must use native TcpStream/direct nvidia-smi argv (zero curl or sh -c)",
            file.to_path_buf(),
            1,
        ));
    }
    if content.contains("fn verify_live_vulkan_actuator(")
        && !content.contains("GGML_VK_VISIBLE_DEVICES")
    {
        findings.push(make_finding(
            "AUTO-SPEND-002",
            Severity::High,
            "verify_live_vulkan_actuator must verify GGML_VK_VISIBLE_DEVICES/CUDA_VISIBLE_DEVICES in live /proc/<pid>/environ",
            file.to_path_buf(),
            1,
        ));
    }
    if content.contains("fn atomic_write_baselines_json(")
        && content.contains("fs::rename(&tmp, path)")
        && !content.contains("sync_all()")
    {
        findings.push(make_finding(
            "AUTO-EVAL-SYNC-DURABILITY-001",
            Severity::High,
            "autoresearch atomic_write_baselines_json must sync_all() file and parent directory across fs::rename",
            file.to_path_buf(),
            1,
        ));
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
        let prod = crate::ast::strip_cfg_test_blocks(content);
        for (idx, line) in prod.lines().enumerate() {
            let code_only = line.split("//").next().unwrap_or("");
            let compact: String = code_only.chars().filter(|c| !c.is_whitespace()).collect();
            if compact.is_empty() {
                continue;
            }
            for banned in [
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
            ] {
                if compact.contains(banned) {
                    findings.push(make_finding(
                        "AUTO-SANDBOX-001",
                        Severity::Critical,
                        format!("Mutable autoresearch adversary.rs uses forbidden capability '{banned}'"),
                        file.to_path_buf(),
                        idx + 1,
                    ));
                }
            }
        }
    }

    check_python_autoresearch_files(file, fname, rel_str, content, findings);

    if rel_str.ends_with("xtask/src/autoresearch.rs") {
        check_xtask_autoresearch_rs(file, content, findings);
    }

    if rel_str.ends_with("audit/raw/autoresearch_baselines.json") {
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
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(content) {
            if let Some(obj) = val.as_object() {
                for (k, v) in obj {
                    if k.starts_with('_') {
                        continue;
                    }
                    if let Some(arr) = v.as_array() {
                        let all_zero =
                            !arr.is_empty() && arr.iter().all(|x| x.as_f64() == Some(0.0));
                        if all_zero {
                            findings.push(make_finding(
                                "AUTO-HONEST-001",
                                Severity::High,
                                format!("autoresearch_baselines.json target '{k}' contains zero-placeholder samples"),
                                file.to_path_buf(),
                                1,
                            ));
                        }
                    } else if v.get("mean").and_then(|x| x.as_f64()) == Some(0.0)
                        && v.get("status").and_then(|x| x.as_str())
                            != Some("diagnostic_no_baseline")
                    {
                        findings.push(make_finding(
                            "AUTO-HONEST-001",
                            Severity::High,
                            format!("autoresearch_baselines.json target '{k}' has mean=0.0 without status='diagnostic_no_baseline'"),
                            file.to_path_buf(),
                            1,
                        ));
                    }
                }
            }
        }
    }
    if rel_str.ends_with("audit/raw/autoresearch_results.tsv") {
        for (idx, line) in content.lines().enumerate() {
            if line.contains("\tmeasured\t") {
                if line.contains("C0_") || line.contains("C3_") || line.contains("C4_") {
                    findings.push(make_finding(
                        "AUTO-HONEST-001",
                        Severity::Critical,
                        "autoresearch_results.tsv logs analytic Hitachi data-model row as 'measured' instead of 'simulated'",
                        file.to_path_buf(),
                        idx + 1,
                    ));
                } else if !line.contains("cv=")
                    || ((line.contains("hl=") || line.contains("a12="))
                        && !line.contains("verdict="))
                {
                    findings.push(make_finding(
                        "AUTO-TSV-SCHEMA-001",
                        Severity::High,
                        "autoresearch_results.tsv 'measured' row lacks dispersion/verdict provenance (cv=/verdict=)",
                        file.to_path_buf(),
                        idx + 1,
                    ));
                }
            }
        }
    } else if fname == "autoresearch_results.tsv" {
        for (idx, line) in content.lines().enumerate() {
            if line.contains("\tmeasured\t")
                && (line.contains("C0_") || line.contains("C3_") || line.contains("C4_"))
            {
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

    if rel_str.ends_with("xtask/src/autoresearch_eval.rs")
        && content.contains("fn evaluate_two_stage_gate(")
    {
        if !content.contains("candidate.len() >= 4") {
            findings.push(make_finding(
                "AUTO-SUPERIORITY-001",
                Severity::High,
                "evaluate_two_stage_gate allows 'promote' below the Mann-Whitney alpha<=0.05 sample-size floor (candidate.len() >= 4 && baseline.len() >= 4)",
                file.to_path_buf(),
                1,
            ));
        }
        if !content.contains("brunner_munzel") || !content.contains("exact_permutation") {
            findings.push(make_finding(
                "AUTO-STAT-002",
                Severity::High,
                "evaluate_two_stage_gate lacks exact permutation p-value, regularized Brunner-Munzel, or jitter-explosion gating",
                file.to_path_buf(),
                1,
            ));
        }
        if !content.contains("kendall_tau_drift")
            || !content.contains("exact_paired_sign_flip_pvalue")
        {
            findings.push(make_finding(
                "AUTO-DRIFT-001",
                Severity::High,
                "autoresearch_eval.rs lacks Kendall tau serial trial-drift guard or ABBA paired sign-flip permutation test",
                file.to_path_buf(),
                1,
            ));
        }
        if !content.contains("min_two_sided_perm_pvalue") || !content.contains("underpowered_hold")
        {
            findings.push(make_finding(
                "AUTO-SPEND-001",
                Severity::High,
                "autoresearch_eval.rs lacks combinatoric min_two_sided_perm_pvalue reachability check ('underpowered_hold')",
                file.to_path_buf(),
                1,
            ));
        }
    }

    if fname == "hw_ratchet.rs" && content.contains("/tmp/shigaki_hw_bench_wear.json") {
        findings.push(make_finding(
            "AUTO-HONEST-001",
            Severity::High,
            "Hardware flash-wear ledger stored in volatile /tmp; persist under /var/lib/shigaki-srv or .ais/cache",
            file.to_path_buf(),
            1,
        ));
    }

    if rel_str.ends_with("autoresearch.rs")
        && content.contains("fn bench_hitachi_data_models")
        && !content.contains("\"simulated\"")
    {
        findings.push(make_finding(
            "AUTO-HONEST-001",
            Severity::High,
            "Analytic bench_hitachi_data_models() must label model outputs as 'simulated'",
            file.to_path_buf(),
            1,
        ));
    }

    if rel_str.ends_with("gpu_autoresearch.rs")
        && content.contains("fn simulate_24h_kepler_schedule(")
        && (!content.contains("LOCKED_KEPLER_EVALUATOR_SHA256")
            || !content.contains("coffin_manson_stress_multiplier")
            || !content.contains("max_5m_swing_c")
            || !content.contains("\"simulated\""))
    {
        findings.push(make_finding(
            "AUTO-KEPLER-EVAL-001",
            Severity::High,
            "gpu_autoresearch.rs must enforce LOCKED_KEPLER_EVALUATOR_SHA256, 5m slew, Coffin-Manson stress, and 'simulated' provenance",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("autoresearch_scanner.rs")
        && content.contains("fn run_scanner_autoresearch(")
        && !content.contains("worst_hold_tp")
    {
        findings.push(make_finding(
            "AUTORESEARCH-MULTISEED-HOLDOUT-001",
            Severity::High,
            "run_scanner_autoresearch must sweep evaluate_holdout_compositional_suite across multi-seed loop (worst_hold_tp)",
            file.to_path_buf(),
            1,
        ));
    }
}
