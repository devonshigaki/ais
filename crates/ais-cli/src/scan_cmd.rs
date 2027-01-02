use ais_core::{scan_codebase_metrics, Finding};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

pub(crate) fn evaluate_quality_gates(
    manifest: &ais_core::pallets::AisManifest,
    manifest_err: Option<&String>,
    report: &ais_core::metrics::QualityMetricsReport,
) -> bool {
    let qg_mi_ok = manifest
        .quality_gates
        .as_ref()
        .and_then(|q| q.min_maintainability_index)
        .is_none_or(|min_mi| report.avg_mi >= min_mi);
    let qg_ccn_ok = manifest
        .quality_gates
        .as_ref()
        .and_then(|q| q.max_cyclomatic_complexity)
        .is_none_or(|max_ccn| report.avg_ccn <= max_ccn);
    let qg_file_mi_ok = manifest
        .quality_gates
        .as_ref()
        .and_then(|q| q.min_file_maintainability_index)
        .is_none_or(|min_f| report.min_mi >= min_f);
    let qg_file_ccn_ok = manifest
        .quality_gates
        .as_ref()
        .and_then(|q| q.max_file_cyclomatic_complexity)
        .is_none_or(|max_f| report.max_ccn <= max_f);
    manifest_err.is_none() && qg_mi_ok && qg_ccn_ok && qg_file_mi_ok && qg_file_ccn_ok
}

pub(crate) fn collect_bleed_findings(root: &Path) -> Vec<Finding> {
    ais_core::coverage_bleed::evaluate_construct_coverage(root)
        .findings
        .into_iter()
        .map(|f| {
            Finding::new(
                f.rule_code,
                ais_core::Severity::High,
                f.description,
                f.file_path,
                f.line_number,
            )
        })
        .collect()
}

pub(crate) fn check_rustfmt(root: &Path, quiet: bool) -> bool {
    if !root.join("Cargo.toml").exists() {
        return true;
    }
    if !quiet {
        print!("  • Code Formatting (rustfmt)... ");
    }
    let mut cmd = Command::new(super::resolve_cargo_bin());
    cmd.args(["fmt", "--all", "--", "--check"])
        .current_dir(root);
    if quiet {
        cmd.stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
    }
    let ok = cmd.status().map(|s| s.success()).unwrap_or(false);
    if !quiet {
        println!(
            "{}",
            if ok {
                "✅ PASS"
            } else {
                "❌ FAIL (formatting diffs detected, run `cargo fmt --all`)"
            }
        );
    }
    ok
}

fn prebuilt_xtask_is_fresh(root: &Path, bin: &Path) -> bool {
    let Ok(bin_mtime) = std::fs::metadata(bin).and_then(|m| m.modified()) else {
        return false;
    };
    let manifest = root.join("xtask/Cargo.toml");
    if let Ok(m) = std::fs::metadata(&manifest).and_then(|m| m.modified()) {
        if m > bin_mtime {
            return false;
        }
    }
    let src_dir = root.join("xtask/src");
    if let Ok(entries) = std::fs::read_dir(&src_dir) {
        for e in entries.flatten() {
            if let Ok(m) = e.metadata().and_then(|m| m.modified()) {
                if m > bin_mtime {
                    return false;
                }
            }
        }
    }
    true
}

pub(crate) fn run_xtask_cmd(root: &Path, args: &[&str]) -> bool {
    for rel in ["target/release/xtask", "target/debug/xtask"] {
        let bin = root.join(rel);
        if bin.is_file() && prebuilt_xtask_is_fresh(root, &bin) {
            return Command::new(&bin)
                .args(args)
                .current_dir(root)
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
        }
    }
    Command::new(super::resolve_cargo_bin())
        .arg("xtask")
        .args(args)
        .env("CARGO_TARGET_DIR", root.join(".ais/xtask-target"))
        .current_dir(root)
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn print_ast_findings(label: &str, ok: bool, rh: &ais_core::RustHealthReport, afs: &[Finding]) {
    println!(
        "  • {label}... {} (unwraps={}, expects={}, unsafe={}, ast_violations={})",
        if ok { "✅ PASS" } else { "❌ FAIL" },
        rh.production_unwraps,
        rh.production_expects,
        rh.unsafe_blocks,
        afs.len()
    );
    for af in afs {
        eprintln!(
            "    - [{}] {}:{}: {}",
            af.rule_code,
            af.file.display(),
            af.line,
            af.message
        );
    }
}

#[allow(clippy::type_complexity)]
pub(crate) fn run_json_checks(
    root: &Path,
) -> (
    ais_core::metrics::QualityMetricsReport,
    bool,
    ais_core::RustHealthReport,
    Vec<Finding>,
    Vec<Finding>,
    ais_core::structure::StructureScanReport,
    Vec<Finding>,
    Vec<Finding>,
    Vec<Finding>,
) {
    std::thread::scope(|s| {
        let h_m = s.spawn(|| scan_codebase_metrics(root));
        let h_f = s.spawn(|| check_rustfmt(root, true));
        let h_h = s.spawn(|| ais_core::analyze_workspace_rust_health(root, 0));
        let h_a = s.spawn(|| super::collect_standalone_ast_findings(root));
        let h_t = s.spawn(|| ais_core::scan_taint_violations(root));
        let h_s = s.spawn(|| ais_core::scan_codebase_structure(root));
        let h_e = s.spawn(|| ais_core::scan_entity_isolation(root));
        let h_b = s.spawn(|| {
            let mut b = ais_core::scan_workspace_boundaries(root);
            b.extend(ais_core::hw_sense::scan_hardware_alignment(root).findings);
            b.extend(ais_core::tech_stack::scan_vendor_and_tech_stack(root));
            b
        });
        let h_l = s.spawn(|| collect_bleed_findings(root));
        (
            h_m.join().unwrap_or_else(|_| scan_codebase_metrics(root)),
            h_f.join().unwrap_or(false),
            h_h.join()
                .unwrap_or_else(|_| ais_core::analyze_workspace_rust_health(root, 0)),
            h_a.join().unwrap_or_default(),
            h_t.join()
                .unwrap_or_else(|_| ais_core::scan_taint_violations(root))
                .1,
            h_s.join()
                .unwrap_or_else(|_| ais_core::scan_codebase_structure(root)),
            h_e.join().unwrap_or_default(),
            h_b.join().unwrap_or_default(),
            h_l.join().unwrap_or_default(),
        )
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn assemble_json_findings(
    rustfmt_ok: bool,
    manifest_err: Option<String>,
    quality_gates_ok: bool,
    report: &ais_core::metrics::QualityMetricsReport,
    ast_findings: &[Finding],
    taint_findings: &[Finding],
    ent_findings: &[Finding],
    bnd_findings: &[Finding],
    bleed_findings: &[Finding],
    struct_findings: &[Finding],
) -> Vec<Finding> {
    let mut all_findings = Vec::new();
    if !rustfmt_ok {
        all_findings.push(Finding::new(
            "RUST-FMT-001",
            ais_core::Severity::High,
            "Workspace formatting diffs detected; run `cargo fmt --all`",
            PathBuf::from("Cargo.toml"),
            1,
        ));
    }
    if let Some(err) = manifest_err {
        all_findings.push(Finding::new(
            "AIS-MANIFEST-PARSE-001",
            ais_core::Severity::Critical,
            err,
            PathBuf::from("ais.yaml"),
            1,
        ));
    }
    if !quality_gates_ok {
        all_findings.push(Finding::new(
            "METRIC-GATE-001",
            ais_core::Severity::High,
            format!(
                "Quality gate failed (avg_mi={:.1}, avg_ccn={:.1}, min_mi={:.1}, max_ccn={})",
                report.avg_mi, report.avg_ccn, report.min_mi, report.max_ccn
            ),
            PathBuf::from("ais.yaml"),
            1,
        ));
    }
    for slice in [
        ast_findings,
        taint_findings,
        ent_findings,
        bnd_findings,
        bleed_findings,
        struct_findings,
    ] {
        all_findings.extend(slice.iter().cloned());
    }
    all_findings
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn emit_scan_json_result(
    ok: bool,
    report: &ais_core::metrics::QualityMetricsReport,
    rustfmt_ok: bool,
    quality_gates_ok: bool,
    production_unwraps: usize,
    ast_violations: usize,
    taint_findings: usize,
    entity_violations: usize,
    boundary_violations: usize,
    bleed_violations: usize,
    structural_violations: usize,
    findings: &[Finding],
) -> ExitCode {
    println!(
        "{}",
        serde_json::json!({
            "status": if ok { "ok" } else { "fail" },
            "files_scanned": report.files_scanned,
            "total_loc": report.total_loc,
            "avg_ccn": (report.avg_ccn * 10.0).round() / 10.0,
            "max_ccn": report.max_ccn,
            "avg_mi": (report.avg_mi * 10.0).round() / 10.0,
            "min_mi": (report.min_mi * 10.0).round() / 10.0,
            "rustfmt_ok": rustfmt_ok,
            "quality_gates_ok": quality_gates_ok,
            "production_unwraps": production_unwraps,
            "ast_violations": ast_violations,
            "taint_findings": taint_findings,
            "entity_violations": entity_violations,
            "boundary_violations": boundary_violations,
            "bleed_violations": bleed_violations,
            "structural_violations": structural_violations,
            "findings": findings,
        })
    );
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn check_taint_gate(root: &Path) -> bool {
    print!("  • Semantic Callgraph & Taint Flow (TAINT)... ");
    let (_graph, taint_findings) = ais_core::scan_taint_violations(root);
    let ok = taint_findings.is_empty();
    if ok {
        println!("✅ PASS (0 unsafe data flows detected)");
    } else {
        println!(
            "❌ FAIL ({} tainted data flows detected)",
            taint_findings.len()
        );
        for f in &taint_findings {
            eprintln!("    - [{}] {}", f.rule_code, f.message);
        }
    }
    ok
}

fn check_reconcile_gate(root: &Path, has_xtask: bool) -> bool {
    if has_xtask {
        print!("  • Rule Contradiction Reconciler & Harmony Matrix... ");
        return run_xtask_cmd(root, &["reconcile"]);
    }
    let overlaps = ais_core::audit_rule_overlap_matrix();
    println!(
        "  • Rule Overlap Matrix (Standalone)... {}",
        if overlaps.is_empty() {
            "✅ PASS (0 overlapping rule triggers)"
        } else {
            "⚠️  OVERLAP DETECTED"
        }
    );
    overlaps.is_empty()
}

fn print_advisory_gates(root: &Path) {
    print!("  • Semantic Deduplication & MinHash LSH Clones... ");
    let clusters = ais_core::scan_workspace_semantic_duplicates(root, 95.0);
    if clusters.is_empty() {
        println!("✅ PASS (0 high-similarity clone clusters detected)");
    } else {
        println!(
            "ℹ️  SURFACED ({} candidate clone pairs >= 95% similarity)",
            clusters.len()
        );
        for c in clusters.iter().take(2) {
            println!(
                "      - {:.1}% similarity: {} ({}:{}) <-> {} ({}:{})",
                c.similarity_pct,
                c.function_a,
                c.file_a.display(),
                c.line_a,
                c.function_b,
                c.file_b.display(),
                c.line_b
            );
        }
    }
    print!("  • AST Mutation Testing Efficacy Gate... ");
    let m = ais_core::analyze_mutation_coverage(root);
    if m.empirical_outcomes_present {
        println!(
            "✅ PASS ({:.1}% empirical mutant kill rate: {}/{} caught across {} sites)",
            m.mutation_efficacy_score,
            m.mutants_caught,
            m.mutants_caught + m.mutants_missed,
            m.total_mutation_sites
        );
    } else if m.stale_outcomes_present {
        println!(
            "⚠️  STALE EMPIRICAL OUTCOMES -> heuristic fallback ({:.1}% static proxy across {} sites; re-run cargo-mutants)",
            m.mutation_efficacy_score, m.total_mutation_sites
        );
    } else {
        println!(
            "⚠️  HEURISTIC ({:.1}% static site-coverage proxy across {} sites; run cargo-mutants for empirical kill rate)",
            m.mutation_efficacy_score, m.total_mutation_sites
        );
    }
    print!("  • Empirical Code Churn & Hazard Engine... ");
    let churn = ais_core::analyze_workspace_churn(root, 30);
    let crit = churn
        .top_hazard_files
        .iter()
        .take(10)
        .filter(|f| f.hazard_score > 90.0)
        .count();
    println!(
        "✅ PASS ({} files tracked, {} critical hazard files)",
        churn.total_files_tracked, crit
    );
}

fn check_structure_gate(root: &Path) -> ais_core::structure::StructureScanReport {
    print!("  • Codebase Structure & Root Hygiene Guard... ");
    let struct_report = ais_core::scan_codebase_structure(root);
    if struct_report.total_violations == 0 {
        println!("✅ PASS (Workspace root & data isolation clean)");
    } else {
        println!(
            "⚠️  FAIL ({} structural violations detected)",
            struct_report.total_violations
        );
        for f in &struct_report.findings {
            println!(
                "      - [{}] {}: {}",
                f.rule_code,
                f.file.display(),
                f.message
            );
        }
    }
    struct_report
}

fn sync_docs_if_requested(root: &Path) {
    println!("\n📝 Synchronizing Codebase Documentation & Living Backlog...");
    for (label, subcmd) in [
        (
            "Updating docs/BACKLOG.md (RICE & Financial Debt Ledger)",
            "harvest-backlog",
        ),
        (
            "Updating audit/compliance-executive-summary.md & telemetry",
            "report",
        ),
    ] {
        print!("  • {label}... ");
        let ok = Command::new(super::resolve_cargo_bin())
            .args(["xtask", subcmd])
            .current_dir(root)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        println!(
            "{}",
            if ok {
                "✅ SYNCHRONIZED"
            } else {
                "⚠️  WARNING (failed to synchronize)"
            }
        );
    }
}

pub(crate) fn run_scan_human(
    root: &Path,
    manifest: &ais_core::pallets::AisManifest,
    manifest_err: Option<&String>,
    sync_docs: bool,
    fast: bool,
) -> ExitCode {
    let report = scan_codebase_metrics(root);
    let quality_gates_ok = evaluate_quality_gates(manifest, manifest_err, &report);
    println!("╔══════════════════════════════════════════════════════════════════╗");
    println!("║   AIS INCREMENTAL CODEBASE & ARCHITECTURAL SCANNER               ║");
    println!("╚══════════════════════════════════════════════════════════════════╝\n");
    println!("Files Scanned:          {}", report.files_scanned);
    println!("Total Lines of Code:    {}", report.total_loc);
    println!("Average Complexity:     {:.1} CCN", report.avg_ccn);
    println!("Average Maintainability:{:.1} / 100", report.avg_mi);
    println!("\n🔍 Running AIS Code Quality & Compliance Gates...");
    let has_xtask = !fast && root.join("xtask/Cargo.toml").exists();
    let fmt_ok = check_rustfmt(root, false);
    let rust_health = ais_core::analyze_workspace_rust_health(root, 0);
    let ast_findings = super::collect_standalone_ast_findings(root);
    let ast_ok = rust_health.production_unwraps == 0 && ast_findings.is_empty();
    let (comp_ok, audit_ok, pot_ok) = if has_xtask {
        print!("  • Architecture & Frontend Compliance... ");
        let comp = run_xtask_cmd(root, &["compliance", "--tier=all"]);
        print!("  • 14 Comprehensive Quality Dimensions... ");
        let audit = run_xtask_cmd(root, &["audit-proprietary", "--fast"]);
        print!("  • Power of Ten Safety-Critical Invariants (POT)... ");
        let xtask_pot = run_xtask_cmd(root, &["pot"]);
        print_ast_findings(
            "Rust Health & Declarative AST Gate",
            ast_ok,
            &rust_health,
            &ast_findings,
        );
        (comp, audit, xtask_pot && ast_ok)
    } else {
        print_ast_findings(
            "Standalone Rust Health & AST Gate",
            ast_ok,
            &rust_health,
            &ast_findings,
        );
        (true, true, ast_ok)
    };
    let taint_ok = check_taint_gate(root);
    let recon_ok = check_reconcile_gate(root, has_xtask);
    if !fast {
        print_advisory_gates(root);
    }
    let struct_report = check_structure_gate(root);
    if sync_docs && has_xtask {
        sync_docs_if_requested(root);
    }
    let ent_findings = ais_core::scan_entity_isolation(root);
    let mut bnd_findings = ais_core::scan_workspace_boundaries(root);
    bnd_findings.extend(ais_core::hw_sense::scan_hardware_alignment(root).findings);
    bnd_findings.extend(ais_core::tech_stack::scan_vendor_and_tech_stack(root));
    let bleed_findings = collect_bleed_findings(root);
    if !ent_findings.is_empty()
        || !bnd_findings.is_empty()
        || !bleed_findings.is_empty()
        || struct_report.total_violations > 0
    {
        eprintln!(
            "\n🛑 AIS SCAN FAILED: {} entity-isolation, {} boundary, {} bleed, {} structure violation(s):",
            ent_findings.len(), bnd_findings.len(), bleed_findings.len(), struct_report.total_violations
        );
        for f in ent_findings
            .iter()
            .chain(bnd_findings.iter())
            .chain(bleed_findings.iter())
            .chain(struct_report.findings.iter())
        {
            eprintln!(
                "    - [{}] {}: {}",
                f.rule_code,
                f.file.display(),
                f.message
            );
        }
        return ExitCode::FAILURE;
    }
    if fmt_ok && comp_ok && audit_ok && pot_ok && taint_ok && recon_ok && quality_gates_ok {
        println!("\n✅ Incremental AST & compliance scan completed with zero regression blocks.");
        ExitCode::SUCCESS
    } else {
        if !quality_gates_ok {
            eprintln!(
                "  • Quality Gates (ais.yaml)... ❌ FAIL (min_mi={:.1}, max_ccn={})",
                report.min_mi, report.max_ccn
            );
        }
        eprintln!("\n🛑 AIS SCAN FAILED: Violations detected across quality dimensions.");
        ExitCode::FAILURE
    }
}

pub(crate) fn collect_lean_signals<F: Fn(&str) -> bool>(
    root: &Path,
    emitted: &mut Vec<serde_json::Value>,
    has_sorry: F,
) -> bool {
    let lean_dir = root.join("docs/formal_methods");
    let has_lake_pkg =
        lean_dir.join("lakefile.toml").is_file() || lean_dir.join("lakefile.lean").is_file();
    let lake_available = Command::new("lake")
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    let lean_available = Command::new("lean")
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !lean_available || !lean_dir.is_dir() {
        return false;
    }
    let mut any_sorry = false;
    if let Ok(rd) = std::fs::read_dir(&lean_dir) {
        let mut lean_files: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("lean"))
            .collect();
        lean_files.sort();
        for p in &lean_files {
            let rel = p
                .strip_prefix(root)
                .unwrap_or(p)
                .to_string_lossy()
                .into_owned();
            let raw = std::fs::read_to_string(p).unwrap_or_default();
            if has_sorry(&raw) {
                any_sorry = true;
                emitted.push(serde_json::json!({
                    "rule_code": "LEAN-KERNEL-001", "severity": "CRITICAL", "file": rel, "line": 1,
                    "message": "Lean 4 proof file contains unfinished sorry placeholder",
                    "hint": "Replace sorry with verified Lean 4 proof and check #print axioms"
                }));
                continue;
            }
            if !has_lake_pkg || !lake_available {
                check_single_lean_file(root, p, &rel, emitted);
            }
        }
    }
    if has_lake_pkg && lake_available && !any_sorry {
        check_lake_build(&lean_dir, emitted);
    }
    true
}

fn check_single_lean_file(root: &Path, p: &Path, rel: &str, emitted: &mut Vec<serde_json::Value>) {
    if let Ok(out) = Command::new("timeout")
        .args(["-k", "5", "30", "lean"])
        .arg(p)
        .current_dir(root)
        .output()
        .or_else(|_| Command::new("lean").arg(p).current_dir(root).output())
    {
        if !out.status.success() {
            let err: String = String::from_utf8_lossy(&out.stderr)
                .chars()
                .take(240)
                .collect();
            emitted.push(serde_json::json!({
                "rule_code": "LEAN-KERNEL-001", "severity": "CRITICAL", "file": rel, "line": 1,
                "message": format!("Lean 4 kernel typecheck failed: {err}"),
                "hint": "Fix Lean 4 proof or theorem signature to match codebase invariants"
            }));
        }
    }
}

fn check_lake_build(lean_dir: &Path, emitted: &mut Vec<serde_json::Value>) {
    let lake_manifest = if lean_dir.join("lakefile.toml").is_file() {
        "docs/formal_methods/lakefile.toml"
    } else {
        "docs/formal_methods/lakefile.lean"
    };
    if let Ok(out) = Command::new("timeout")
        .args(["-k", "5", "60", "lake", "build"])
        .current_dir(lean_dir)
        .output()
        .or_else(|_| {
            Command::new("lake")
                .arg("build")
                .current_dir(lean_dir)
                .output()
        })
    {
        if !out.status.success() {
            let err_raw = if out.stderr.is_empty() {
                &out.stdout
            } else {
                &out.stderr
            };
            let err: String = String::from_utf8_lossy(err_raw).chars().take(240).collect();
            emitted.push(serde_json::json!({
                "rule_code": "LEAN-KERNEL-001", "severity": "CRITICAL", "file": lake_manifest, "line": 1,
                "message": format!("Lean 4 Lake project build failed: {err}"),
                "hint": "Fix Lean 4 proofs/imports and verify `lake build` in docs/formal_methods"
            }));
        }
    }
}

pub(crate) fn collect_host_and_opp_signals(root: &Path, emitted: &mut Vec<serde_json::Value>) {
    let has_hw = root
        .join("crates/shigaki-srv/src/hw_telemetry.rs")
        .is_file();
    if has_hw {
        if let Ok(hw_raw) =
            std::fs::read_to_string("/var/lib/shigaki-srv/hardware_live_report.json")
        {
            if let Ok(hw) = serde_json::from_str::<serde_json::Value>(&hw_raw) {
                if hw["silicon"]["ups_on_asmedia_xhci"].as_bool() == Some(true) {
                    emitted.push(serde_json::json!({"rule_code":"HOST-TELEMETRY-UPS-XCHI-001","severity":"HIGH","file":"crates/shigaki-srv/src/hw_telemetry.rs","line":329,"message":"USB HID UPS on ASMedia ASM1042 xHCI; move to Intel USB 2.0/3.0","hint":"Move UPS off 05:00.0/09:00.0"}));
                }
                if hw["dram_canary"]["flips_detected"].as_u64().unwrap_or(0) > 0 {
                    emitted.push(serde_json::json!({"rule_code":"HOST-TELEMETRY-DRAM-ECC-001","severity":"CRITICAL","file":"crates/shigaki-srv/src/hw_telemetry.rs","line":88,"message":"Non-ECC DRAM canary bit flip","hint":"Run memtester"}));
                }
            }
        }
    }
    // Static OPP-* findings are derived live from WorkspaceSourceIndex in build_backlog_assessments();
    // never persist them into .ais/telemetry.jsonl where they become unsolvable zombies under --verify-resolved.
    // Rule-candidate escapes are emitted ONLY inside the AIS engine repo itself (never targeting app files like login.html).
    let is_ais_engine_repo = root.join("crates/ais-core/src/rule_triage.rs").is_file();
    if is_ais_engine_repo {
        let ais_dir = root.join(".ais");
        if let Ok(cand_raw) = std::fs::read_to_string(ais_dir.join("rule_candidates.jsonl")) {
            for line in cand_raw.lines().take(5) {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(line.trim()) {
                    if let Some(hint) = v["rule_hint"].as_str().filter(|s| {
                        let t = s.trim();
                        !t.is_empty() && (t.contains("[FALSE-POSITIVE-ESCAPE]") || t.starts_with("`IF "))
                    }) {
                        emitted.push(serde_json::json!({"rule_code":"AIS-RULE-CANDIDATE-001","severity":"MEDIUM","file":v["target_file"].as_str().unwrap_or("ais.yaml"),"line":1,"message":format!("Runtime/visual rule candidate: {hint}"),"hint":"Promote to crates/ais-core/src/boundary_rules with 0 workspace FPs + EVADE/HOLD probes"}));
                    }
                }
            }
        }
    }
    if has_hw {
        if let Ok(ebpf_raw) =
            std::fs::read_to_string("/var/lib/prometheus/node-exporter/shigaki_ebpf.prom")
        {
            for line in ebpf_raw.lines() {
                let t = line.trim();
                let is_evt = t.starts_with("shigaki_ebpf_swap_out_alerts_total ")
                    || t.starts_with("shigaki_systemd_slice_oom_kill_total{");
                if is_evt
                    && t.split_whitespace()
                        .last()
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(0)
                        > 0
                {
                    emitted.push(serde_json::json!({"rule_code":"GRAIL-CGROUP-PRESSURE-001","severity":"HIGH","file":"crates/shigaki-srv/src/ebpf_trace.rs","line":1,"message":format!("Grail/Prometheus eBPF pressure event active: {t}"),"hint":"Inspect cgroup memory limits and VmSwap residency"}));
                    break;
                }
            }
        }
    }
}

pub(crate) fn write_converged_telemetry(root: &Path, emitted: &[serde_json::Value]) -> PathBuf {
    let ais_dir = root.join(".ais");
    let _ = std::fs::create_dir_all(&ais_dir);
    let telemetry_path = ais_dir.join("telemetry.jsonl");
    let prefixes = [
        "LEAN-KERNEL-",
        "DTC-",
        "RATCHET-REGRESSION-",
        "HOST-TELEMETRY-",
        "GRAIL-CGROUP-PRESSURE-",
        "OPP-",
        "AIS-RULE-CANDIDATE-",
    ];
    let now_u = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let cut_7d = now_u.saturating_sub(7 * 86_400);
    let mut preserved = Vec::<String>::new();
    if let Ok(existing) = std::fs::read_to_string(&telemetry_path) {
        let mut seen = std::collections::HashSet::new();
        for line in existing.lines() {
            let t = line.trim();
            if t.is_empty() {
                continue;
            }
            let parsed = serde_json::from_str::<serde_json::Value>(t).ok();
            let expired = parsed
                .as_ref()
                .and_then(|v| v["ts_unix"].as_u64())
                .is_some_and(|ts| ts < cut_7d);
            let conv = parsed
                .as_ref()
                .and_then(|v| {
                    v["rule_code"]
                        .as_str()
                        .map(|c| prefixes.iter().any(|p| c.starts_with(p)))
                })
                .unwrap_or(false);
            if !conv && !expired && seen.insert(t.to_string()) {
                preserved.push(t.to_string());
            }
        }
        if preserved.len() > 256 {
            let drain_n = preserved.len() - 256;
            preserved.drain(..drain_n);
        }
    }
    let mut seen_new = std::collections::HashSet::new();
    for item in emitted {
        let key = (
            item["rule_code"].as_str().unwrap_or("").to_string(),
            item["file"].as_str().unwrap_or("").to_string(),
            item["line"].as_u64().unwrap_or(1),
        );
        if seen_new.insert(key) {
            preserved.push(item.to_string());
        }
    }
    let body = if preserved.is_empty() {
        String::new()
    } else {
        format!("{}\n", preserved.join("\n"))
    };
    let tmp_tel = ais_dir.join(format!("telemetry.jsonl.tmp.{}", std::process::id()));
    if std::fs::write(&tmp_tel, body.as_bytes()).is_ok() {
        let _ = std::fs::rename(&tmp_tel, &telemetry_path);
    }
    telemetry_path
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let n = SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("ais_scan_cmd_{label}_{}_{n}", std::process::id()));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).expect("create temp dir");
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn sample_report() -> ais_core::metrics::QualityMetricsReport {
        ais_core::metrics::QualityMetricsReport {
            max_ccn: 8,
            avg_ccn: 3.5,
            min_mi: 62.0,
            avg_mi: 78.4,
            total_loc: 420,
            files_scanned: 5,
            files_above_ccn_goal: Vec::new(),
            files_below_mi_goal: Vec::new(),
        }
    }

    #[test]
    fn test_evaluate_quality_gates_all_thresholds_and_manifest_err() {
        use ais_core::pallets::{AisManifest, QualityGatesConfig};
        let report = sample_report();
        let passing_cfg = QualityGatesConfig {
            min_maintainability_index: Some(78.4),
            max_cyclomatic_complexity: Some(3.5),
            min_file_maintainability_index: Some(62.0),
            max_file_cyclomatic_complexity: Some(8),
        };
        let mut manifest = AisManifest {
            quality_gates: Some(passing_cfg.clone()),
            ..AisManifest::default()
        };
        assert!(evaluate_quality_gates(
            &AisManifest::default(),
            None,
            &report
        ));
        assert!(evaluate_quality_gates(&manifest, None, &report));
        let err = "invalid yaml".to_string();
        assert!(!evaluate_quality_gates(&manifest, Some(&err), &report));
        for fail_cfg in [
            QualityGatesConfig {
                min_maintainability_index: Some(78.5),
                ..passing_cfg.clone()
            },
            QualityGatesConfig {
                max_cyclomatic_complexity: Some(3.4),
                ..passing_cfg.clone()
            },
            QualityGatesConfig {
                min_file_maintainability_index: Some(62.1),
                ..passing_cfg.clone()
            },
            QualityGatesConfig {
                max_file_cyclomatic_complexity: Some(7),
                ..passing_cfg
            },
        ] {
            manifest.quality_gates = Some(fail_cfg);
            assert!(!evaluate_quality_gates(&manifest, None, &report));
        }
    }

    #[test]
    fn test_check_rustfmt_non_cargo_root_and_collect_bleed_findings() {
        let dir = TempDir::new("non_cargo");
        assert!(check_rustfmt(&dir.0, true));
        assert!(check_rustfmt(&dir.0, false));
        std::fs::create_dir_all(dir.0.join("src")).expect("mkdir src");
        std::fs::write(dir.0.join("src/lib.rs"), "pub fn clean() -> u32 { 1 }\n")
            .expect("write lib.rs");
        assert!(collect_bleed_findings(&dir.0).is_empty());
    }

    #[test]
    fn test_prebuilt_xtask_is_fresh_detects_stale_manifest_and_src() {
        let dir = TempDir::new("xtask_fresh");
        let bin = dir.0.join("target/release/xtask");
        assert!(!prebuilt_xtask_is_fresh(&dir.0, &bin));
        std::fs::create_dir_all(dir.0.join("target/release")).expect("mkdir release");
        std::fs::create_dir_all(dir.0.join("xtask/src")).expect("mkdir xtask/src");
        let base = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let write_at = |p: &Path, secs_offset: u64| {
            let f = std::fs::File::create(p).expect("create file");
            f.set_modified(base + Duration::from_secs(secs_offset))
                .expect("set mtime");
        };
        let manifest = dir.0.join("xtask/Cargo.toml");
        let src = dir.0.join("xtask/src/main.rs");
        write_at(&manifest, 10);
        write_at(&src, 10);
        write_at(&bin, 20);
        assert!(prebuilt_xtask_is_fresh(&dir.0, &bin));
        write_at(&manifest, 30);
        assert!(!prebuilt_xtask_is_fresh(&dir.0, &bin));
        write_at(&manifest, 10);
        write_at(&src, 30);
        assert!(!prebuilt_xtask_is_fresh(&dir.0, &bin));
    }

    #[test]
    fn test_assemble_json_findings_and_emit_exit_codes() {
        let report = sample_report();
        let clean = assemble_json_findings(true, None, true, &report, &[], &[], &[], &[], &[], &[]);
        assert!(clean.is_empty());

        let mk = |code: &str| {
            Finding::new(
                code,
                ais_core::Severity::Medium,
                "m",
                PathBuf::from("a.rs"),
                1,
            )
        };
        let (f_ast, f_taint, f_ent) = ([mk("AST-1")], [mk("TAINT-1")], [mk("ENT-1")]);
        let (f_bnd, f_bleed, f_str) = ([mk("BND-1")], [mk("BLEED-1")], [mk("STR-1")]);
        let assembled = assemble_json_findings(
            false,
            Some("bad manifest".to_string()),
            false,
            &report,
            &f_ast,
            &f_taint,
            &f_ent,
            &f_bnd,
            &f_bleed,
            &f_str,
        );
        let codes: Vec<&str> = assembled.iter().map(|f| f.rule_code.as_str()).collect();
        assert_eq!(
            codes,
            vec![
                "RUST-FMT-001",
                "AIS-MANIFEST-PARSE-001",
                "METRIC-GATE-001",
                "AST-1",
                "TAINT-1",
                "ENT-1",
                "BND-1",
                "BLEED-1",
                "STR-1",
            ]
        );
        assert_eq!(assembled[1].severity, ais_core::Severity::Critical);
        assert!(assembled[2].message.contains("avg_mi=78.4"));
        let ok_code = emit_scan_json_result(true, &report, true, true, 0, 0, 0, 0, 0, 0, 0, &[]);
        let fail_code = emit_scan_json_result(
            false, &report, false, false, 1, 1, 1, 1, 1, 1, 1, &assembled,
        );
        assert_eq!(ok_code, ExitCode::SUCCESS);
        assert_eq!(fail_code, ExitCode::FAILURE);
    }

    #[test]
    fn test_collect_lean_signals_and_rule_candidates() {
        let dir = TempDir::new("signals");
        let mut emitted = Vec::new();
        assert!(!collect_lean_signals(&dir.0, &mut emitted, |s| s.contains("sorry")));
        assert!(emitted.is_empty());

        let lean_dir = dir.0.join("docs/formal_methods");
        std::fs::create_dir_all(&lean_dir).expect("mkdir lean");
        std::fs::write(
            lean_dir.join("Proof.lean"),
            "theorem t : True := by sorry\n",
        )
        .expect("write lean");
        let ran = collect_lean_signals(&dir.0, &mut emitted, |s| s.contains("sorry"));
        if ran {
            assert_eq!(emitted.len(), 1);
            assert_eq!(emitted[0]["rule_code"], "LEAN-KERNEL-001");
            assert_eq!(emitted[0]["severity"], "CRITICAL");
            assert_eq!(emitted[0]["file"], "docs/formal_methods/Proof.lean");
        } else {
            assert!(emitted.is_empty());
        }

        emitted.clear();
        std::fs::create_dir_all(dir.0.join(".ais")).expect("mkdir .ais");
        let cands = concat!(
            "not json\n",
            r#"{"rule_hint":"   ","target_file":"ignored.rs"}"#,
            "\n",
            r#"{"rule_hint":"detect foo","target_file":"src/foo.rs"}"#,
            "\n",
            r#"{"rule_hint":"detect bar"}"#,
            "\n",
        );
        std::fs::write(dir.0.join(".ais/rule_candidates.jsonl"), cands).expect("write cands");
        collect_host_and_opp_signals(&dir.0, &mut emitted);
        assert_eq!(emitted.len(), 2);
        assert_eq!(emitted[0]["rule_code"], "AIS-RULE-CANDIDATE-001");
        assert_eq!(emitted[0]["file"], "src/foo.rs");
        assert_eq!(emitted[1]["file"], "ais.yaml");
    }

    #[test]
    fn test_write_converged_telemetry_expiry_dedup_and_atomic_replace() {
        let dir = TempDir::new("telemetry_conv");
        let ais_dir = dir.0.join(".ais");
        std::fs::create_dir_all(&ais_dir).expect("mkdir .ais");
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let fresh = serde_json::json!({"rule_code":"KEEP-1","file":"a.rs","line":1,"ts_unix":now});
        let stale = serde_json::json!({"rule_code":"OLD-1","file":"a.rs","line":1,"ts_unix":now.saturating_sub(8 * 86_400)});
        let conv = serde_json::json!({"rule_code":"OPP-OLD","file":"a.rs","line":1,"ts_unix":now});
        let existing = format!("{fresh}\n{fresh}\n{stale}\n{conv}\n\n");
        std::fs::write(ais_dir.join("telemetry.jsonl"), existing).expect("write telemetry");

        let emitted = vec![
            serde_json::json!({"rule_code":"LEAN-KERNEL-001","file":"p.lean","line":1}),
            serde_json::json!({"rule_code":"LEAN-KERNEL-001","file":"p.lean","line":1}),
        ];
        let out_path = write_converged_telemetry(&dir.0, &emitted);
        assert_eq!(out_path, ais_dir.join("telemetry.jsonl"));
        assert!(!ais_dir
            .join(format!("telemetry.jsonl.tmp.{}", std::process::id()))
            .exists());
        let raw = std::fs::read_to_string(&out_path).expect("read telemetry");
        let lines: Vec<serde_json::Value> = raw
            .lines()
            .map(|l| serde_json::from_str(l).expect("parse line"))
            .collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["rule_code"], "KEEP-1");
        assert_eq!(lines[1]["rule_code"], "LEAN-KERNEL-001");
    }

    #[test]
    fn test_write_converged_telemetry_caps_preserved_at_256_and_handles_empty() {
        let dir = TempDir::new("telemetry_cap");
        let ais_dir = dir.0.join(".ais");
        std::fs::create_dir_all(&ais_dir).expect("mkdir .ais");
        let mut existing = String::new();
        for idx in 0..270 {
            existing.push_str(&format!(
                r#"{{"rule_code":"KEEP-{idx}","file":"src/lib.rs","line":{}}}"#,
                idx + 1
            ));
            existing.push('\n');
        }
        std::fs::write(ais_dir.join("telemetry.jsonl"), existing).expect("write telemetry");
        let out_path = write_converged_telemetry(&dir.0, &[]);
        let raw = std::fs::read_to_string(&out_path).expect("read telemetry");
        let kept: Vec<&str> = raw.lines().collect();
        assert_eq!(kept.len(), 256);
        assert!(kept[0].contains("\"KEEP-14\""));
        assert!(kept[255].contains("\"KEEP-269\""));

        let empty_dir = TempDir::new("telemetry_empty");
        let empty_out = write_converged_telemetry(&empty_dir.0, &[]);
        assert_eq!(std::fs::read_to_string(empty_out).expect("read empty"), "");
    }
}
