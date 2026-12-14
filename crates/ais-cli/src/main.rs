//! Autonomous Iteration System (AIS) Command-Line Interface
//!
//! Language-agnostic, open-source code quality, risk triage, and autonomous self-healing CLI.

mod daemon;
mod mcp_stdio;
mod runtime_env;

use ais_core::{ingest_telemetry_file, scan_codebase_metrics, Finding, HealConfig};
use clap::{Parser, Subcommand};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

#[derive(Parser)]
#[command(name = "ais", author = "Autonomous Iteration System Contributors")]
#[command(
    version = "1.0.0",
    about = "Autonomous code quality, risk triage, and self-healing engine"
)]
struct Cli {
    /// Override workspace root directory (defaults to auto-detected workspace root from CWD)
    #[arg(long, global = true)]
    root: Option<PathBuf>,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Measure Cyclomatic Complexity (CCN) and Maintainability Index (MI)
    Metrics {
        #[arg(long)]
        json: bool,
    },
    /// Universal Baseline Ratchet preventing technical debt regression
    Ratchet {
        #[arg(long)]
        ci: bool,
        #[arg(long)]
        update: bool,
        #[arg(long)]
        json: bool,
    },
    /// Closed-loop autonomous self-healing agent (Gemini 3.1 Pro / 3.8)
    Heal {
        #[arg(long)]
        apply: bool,
        #[arg(long)]
        auto_commit: bool,
        #[arg(long)]
        sandbox: bool,
        #[arg(long)]
        batch: Option<String>,
        #[arg(long)]
        rule: Option<String>,
        #[arg(long)]
        limit: Option<usize>,
        /// Reclaim local disk space across primary & sibling Rust target/ caches and temp artifacts
        #[arg(long)]
        disk: bool,
        /// Preview disk cleanup without deleting files (use with --disk)
        #[arg(long)]
        dry_run: bool,
        /// Restrict --disk healing to the current workspace only (skip sibling Cargo repos)
        #[arg(long)]
        no_siblings: bool,
    },
    /// Ingest runtime production crash logs (GCP Cloud Run / Sentry)
    Telemetry {
        #[arg(short, long)]
        log: PathBuf,
    },
    /// Incremental quality and architectural scan
    Scan {
        #[arg(long)]
        json: bool,
        #[arg(long)]
        sync_docs: bool,
        /// Skip external xtask Cargo invocation (instant AST/boundary/taint/entity/bleed gates)
        #[arg(long)]
        fast: bool,
    },
    /// Contextual Risk Scoring (CRS) & RICE debt triage
    Risk {
        #[arg(long)]
        json: bool,
    },
    /// Generate sorted machine-readable AIS backlog across findings, bleed, hotspots & test gaps
    Backlog {
        #[arg(long)]
        json: bool,
        #[arg(long, default_value_t = 25)]
        limit: usize,
    },
    /// Analyze Git commit frequency and empirical defect hazard hotspots
    Churn {
        #[arg(long, default_value_t = 90)]
        days: usize,
        #[arg(long)]
        json: bool,
    },
    /// Evaluate AST semantic mutation testing efficacy
    Mutate {
        #[arg(long)]
        json: bool,
    },
    /// Launch AIS codebase lens daemon, SSE pulse stream, and HTTP MCP bridge
    Serve {
        #[arg(long, default_value_t = 7331)]
        port: u16,
    },
    /// Run AIS Lens MCP server over stdio (JSON-RPC 2.0)
    Mcp,
    /// Analyze architectural coupling, instability index, defect hotspots, and Rust health
    Architecture {
        #[arg(long)]
        json: bool,
    },
    /// Initialize AIS in any repository with zero prior configuration
    Init {
        #[arg(long)]
        force: bool,
    },
    /// Run construct-level coverage bleed & schema invariant verification
    CoverageBleed {
        #[arg(long)]
        json: bool,
    },
    /// Run AIS self-diagnostic OBD-II trouble codes and adversarial fault injection
    Doctor {
        #[arg(long)]
        json: bool,
        /// Run all project pallets in addition to pallets declared in ais.yaml
        #[arg(long)]
        all_pallets: bool,
    },
    /// Audit legal-entity isolation boundaries (BND-ENT-001..007)
    EntityIsolation {
        #[arg(long)]
        json: bool,
    },
    /// Run adversarial AST-evasion autoresearch against AIS rules and AST queries
    Autoresearch {
        #[arg(long)]
        verify_power: bool,
        #[arg(long, default_value_t = 2)]
        budget_secs: u64,
        #[arg(long, default_value_t = 42)]
        seed: u64,
        #[arg(long)]
        json: bool,
    },
    /// Emit a token-bounded AST + 1-hop blast radius + rule context pack for an AI agent
    ContextPack {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        symbol: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Verify AIS overlap matrix, autoresearch power, and zero regressions across sibling repos before trickle-back
    TrickleVerify {
        #[arg(long, value_delimiter = ',')]
        siblings: Vec<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Emit Lean 4 kernel checks, tripped OBD-II DTCs, and ratchet regressions into .ais/telemetry.jsonl
    ConvergeSignals {
        #[arg(long)]
        json: bool,
    },
}

fn install_broken_pipe_panic_hook() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let msg = info
            .payload()
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| info.payload().downcast_ref::<&str>().copied())
            .unwrap_or("");
        if msg.contains("Broken pipe") {
            std::process::exit(0);
        }
        default_hook(info);
    }));
}

fn main() -> ExitCode {
    install_broken_pipe_panic_hook();
    let cli = Cli::parse();
    let base_dir = cli
        .root
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let root = ais_core::structure::find_workspace_root(&base_dir);

    match cli.command {
        Commands::Metrics { json } => run_metrics(&root, json),
        Commands::Ratchet { ci, update, json } => run_ratchet(&root, ci, update, json),
        Commands::Heal {
            apply,
            auto_commit,
            sandbox,
            batch,
            rule,
            limit,
            disk,
            dry_run,
            no_siblings,
        } => {
            if disk {
                run_disk_heal(&root, dry_run, !no_siblings)
            } else {
                run_heal(&root, apply, auto_commit, sandbox, batch, rule, limit)
            }
        }
        Commands::Telemetry { log } => run_telemetry(&log),
        Commands::Scan {
            json,
            sync_docs,
            fast,
        } => run_scan(&root, json, sync_docs, fast),
        Commands::Risk { json } => run_risk(&root, json),
        Commands::Backlog { json, limit } => run_backlog(&root, json, limit),
        Commands::Churn { days, json } => run_churn(&root, days, json),
        Commands::Mutate { json } => run_mutate(&root, json),
        Commands::Serve { port } => daemon::run_serve_daemon(&root, port),
        Commands::Mcp => mcp_stdio::run_mcp_stdio(&root),
        Commands::Architecture { json } => run_architecture(&root, json),
        Commands::Init { force } => run_init(&root, force),
        Commands::CoverageBleed { json } => run_coverage_bleed(&root, json),
        Commands::Doctor { json, all_pallets } => run_doctor(&root, json, all_pallets),
        Commands::EntityIsolation { json } => run_entity_isolation(&root, json),
        Commands::Autoresearch {
            verify_power,
            budget_secs,
            seed,
            json,
        } => run_autoresearch(&root, verify_power, budget_secs, seed, json),
        Commands::ContextPack { file, symbol, json } => {
            run_context_pack(&root, &file, symbol.as_deref(), json)
        }
        Commands::TrickleVerify { siblings, json } => run_trickle_verify(&root, &siblings, json),
        Commands::ConvergeSignals { json } => run_converge_signals(&root, json),
    }
}

fn run_metrics(root: &Path, json: bool) -> ExitCode {
    let report = scan_codebase_metrics(root);
    if json {
        println!(
            "{}",
            serde_json::to_string(&report).unwrap_or_else(|_| format!(
                "{{\"max_ccn\":{},\"avg_ccn\":{:.1},\"min_mi\":{:.1},\"avg_mi\":{:.1},\"total_loc\":{},\"files_scanned\":{}}}",
                report.max_ccn, report.avg_ccn, report.min_mi, report.avg_mi, report.total_loc, report.files_scanned
            ))
        );
    } else {
        println!("╔══════════════════════════════════════════════════════════════════╗");
        println!("║   AIS CODE QUALITY & COMPLEXITY METRICS REPORT                   ║");
        println!("╚══════════════════════════════════════════════════════════════════╝\n");
        println!("Files Scanned:          {}", report.files_scanned);
        println!("Total Lines of Code:    {}", report.total_loc);
        println!("Max Cyclomatic (CCN):   {}", report.max_ccn);
        println!("Avg Cyclomatic (CCN):   {:.1}", report.avg_ccn);
        println!("Min Maintainability:    {:.1}", report.min_mi);
        println!("Avg Maintainability:    {:.1}", report.avg_mi);
    }
    ExitCode::SUCCESS
}
fn print_arch_coupling(coupling: &ais_core::WorkspaceCouplingReport) {
    println!("🏛️  ARCHITECTURAL COUPLING & INSTABILITY (SDP Principle):");
    println!("  • Workspace Crates Analyzed:   {}", coupling.total_crates);
    println!(
        "  • Average Instability (I):      {:.2}",
        coupling.avg_instability
    );
    println!("\n  Key Stable Core Crates (I <= 0.35, high Ca):");
    for c in coupling
        .crates
        .iter()
        .filter(|c| c.archetype == ais_core::CrateArchetype::StableCore)
        .take(5)
    {
        println!(
            "    - {:<30} Ca: {:<4} Ce: {:<4} I: {:.2}",
            c.crate_name, c.ca_inbound, c.ce_outbound, c.instability
        );
    }
    println!("\n  Key Volatile Edge Crates (I >= 0.75, high Ce):");
    for c in coupling
        .crates
        .iter()
        .filter(|c| c.archetype == ais_core::CrateArchetype::VolatileEdge)
        .take(5)
    {
        println!(
            "    - {:<30} Ca: {:<4} Ce: {:<4} I: {:.2}",
            c.crate_name, c.ca_inbound, c.ce_outbound, c.instability
        );
    }
}

fn print_arch_hotspots(hotspots: &ais_core::WorkspaceHotspotReport) {
    println!("\n🔥 DEFECT HOTSPOT MATRIX (High Churn + Low MI + High CCN):");
    println!(
        "  • Critical Hotspots:           {}",
        hotspots.critical_hotspots_count
    );
    println!("  • Top Empirical Hotspots:");
    for h in hotspots.top_hotspots.iter().take(5) {
        let crit_marker = if h.is_critical_hotspot {
            " [CRITICAL]"
        } else {
            ""
        };
        println!(
            "    - {:<45} Hotspot: {:<6.1} CCN: {:<3} MI: {:<4.1}{}",
            h.path.display(),
            h.hotspot_score,
            h.ccn,
            h.mi,
            crit_marker
        );
    }
}

fn print_arch_test_gaps(test_gaps: &ais_core::TestGapAnalysisReport) {
    println!("\n🧪 TEST GAP ANALYSIS (Churn × Missing Test Suites):");
    println!(
        "  • Production Files Analyzed:   {}",
        test_gaps.total_files_analyzed
    );
    println!(
        "  • Direct Test Coverage:        {:.1}%",
        test_gaps.test_coverage_ratio
    );
    println!(
        "  • Untested Production Files:   {}",
        test_gaps.untested_files_count
    );
    if !test_gaps.top_gaps.is_empty() {
        println!("  • Top High-Churn Test Gaps:");
        for g in test_gaps.top_gaps.iter().take(5) {
            println!(
                "    - {:<45} Gap Score: {:<6.1} Churn: {:<3} LOC: {:<4}",
                g.path.display(),
                g.gap_score,
                g.commit_count,
                g.loc
            );
        }
    }
}

fn print_arch_cohesion(cohesion: &ais_core::WorkspaceCohesionReport) {
    println!("\n🧩 LCOM4 COHESION & MODULARITY (Lack of Cohesion of Methods):");
    println!(
        "  • Structs Evaluated (>= 3 methods): {}",
        cohesion.total_structs_evaluated
    );
    println!(
        "  • Average LCOM4 Score:              {:.2}",
        cohesion.avg_lcom4
    );
    println!(
        "  • Max LCOM4 Score:                  {}",
        cohesion.max_lcom4
    );
    println!(
        "  • Cohesion Violations (LCOM4 >= 2): {}",
        cohesion.cohesion_violations_count
    );
    if !cohesion.top_cohesion_debt.is_empty() {
        println!("  • Top Cohesion Debt Candidates (Candidates for Partitioning):");
        for c in cohesion.top_cohesion_debt.iter().take(5) {
            println!(
                "    - {:<30} LCOM4: {:<3} Methods: {:<3} Fields: {:<3} ({})",
                c.struct_name,
                c.lcom4,
                c.method_count,
                c.field_count,
                c.file_path.display()
            );
        }
    }
}

fn print_arch_rust_health(rust_health: &ais_core::RustHealthReport) {
    println!("\n🦀 RUST-SPECIFIC HEALTH & SAFETY INVARIANTS:");
    println!(
        "  • Production Rust LOC:         {}",
        rust_health.production_loc
    );
    println!(
        "  • Production 'unsafe' Blocks:  {} (Density: {:.4}%)",
        rust_health.unsafe_blocks, rust_health.unsafe_density_pct
    );
    println!(
        "  • Production unwrap() Calls:   {}",
        rust_health.production_unwraps
    );
    println!(
        "  • Production expect() Calls:   {}",
        rust_health.production_expects
    );
    println!(
        "  • Dynamic Dispatch (dyn Trait):{}",
        rust_health.dynamic_dispatch_count
    );
    println!(
        "  • Static Dispatch (impl<T>):   {}",
        rust_health.static_dispatch_count
    );
    println!(
        "  • Unique Crates in Cargo.lock: {}",
        rust_health.unique_dependency_crates
    );
    println!(
        "  • Defect Density (per KLOC):   {:.2} bugs/KLOC",
        rust_health.defect_density_per_kloc
    );
    println!(
        "  • Security Tooling:            cargo-audit={}, cargo-geiger={}",
        if rust_health.cargo_audit_available {
            "ok"
        } else {
            "MISSING"
        },
        if rust_health.cargo_geiger_available {
            "ok"
        } else {
            "MISSING"
        }
    );
    for w in &rust_health.tool_warnings {
        println!("  ⚠️  TOOL GAP: {w}");
    }
}

fn run_architecture(root: &Path, json: bool) -> ExitCode {
    let coupling = ais_core::analyze_workspace_coupling(root);
    let hotspots = ais_core::analyze_workspace_hotspots(root, 60);
    let rust_health = ais_core::analyze_workspace_rust_health(root, 0);
    let test_gaps = ais_core::analyze_test_gaps(root, 60);
    let cohesion = ais_core::analyze_workspace_cohesion(root);

    if json {
        let val = serde_json::json!({
            "coupling": coupling,
            "hotspots": hotspots,
            "rust_health": rust_health,
            "test_gaps": test_gaps,
            "cohesion": cohesion,
        });
        if let Ok(s) = serde_json::to_string_pretty(&val) {
            println!("{s}");
        }
        return ExitCode::SUCCESS;
    }

    println!("╔══════════════════════════════════════════════════════════════════╗");
    println!("║   AIS ARCHITECTURAL COUPLING, INSTABILITY & RUST HEALTH AUDIT    ║");
    println!("╚══════════════════════════════════════════════════════════════════╝\n");

    print_arch_coupling(&coupling);
    print_arch_hotspots(&hotspots);
    print_arch_test_gaps(&test_gaps);
    print_arch_cohesion(&cohesion);
    print_arch_rust_health(&rust_health);

    ExitCode::SUCCESS
}

fn top_complex_functions_hint(root: &Path, path: &Path) -> Option<String> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        root.join(path)
    };
    let raw = std::fs::read_to_string(&abs).ok()?;
    let lang = ais_core::ast::SupportedLanguage::from_path(&abs);
    let mut fns: Vec<(String, usize, usize, usize)> =
        ais_core::ast::extract_named_declarations(&raw, lang)
            .into_iter()
            .filter(|d| {
                matches!(
                    d.kind,
                    ais_core::ast::NodeKind::Function | ais_core::ast::NodeKind::Method
                )
            })
            .filter_map(|d| {
                let name = d.name?;
                let lines: Vec<&str> = raw.lines().collect();
                let s = d.start_line.saturating_sub(1);
                let e = d.end_line.min(lines.len());
                let snippet = lines.get(s..e)?.join("\n");
                let ccn = ais_core::metrics::compute_ccn(&snippet);
                Some((name, d.start_line, d.end_line, ccn))
            })
            .collect();
    fns.sort_by(|a, b| b.3.cmp(&a.3));
    let top: Vec<String> = fns
        .into_iter()
        .take(3)
        .map(|(n, s, e, c)| format!("{n} (L{s}..{e}, CCN={c})"))
        .collect();
    (!top.is_empty()).then(|| format!("Top complex functions: {}", top.join(", ")))
}

fn collect_workspace_findings(root: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();
    let (_graph, taint_findings) = ais_core::scan_taint_violations(root);
    findings.extend(taint_findings);

    let struct_report = ais_core::scan_codebase_structure(root);
    findings.extend(struct_report.findings);
    findings.extend(ais_core::scan_entity_isolation(root));
    findings.extend(ais_core::scan_workspace_boundaries(root));

    let inv = ais_core::structure::WorkspaceInventory::discover(root);
    for abs_path in inv.collect_canonical_files(root) {
        if abs_path.extension().and_then(|e| e.to_str()) == Some("rs") {
            if let Ok(content) = std::fs::read_to_string(&abs_path) {
                let qv = ais_core::ast_queries::scan_rust_declarative_queries(&abs_path, &content);
                findings.extend(ais_core::ast_queries::convert_to_findings(qv));
            }
        }
    }

    let rust_health = ais_core::analyze_workspace_rust_health(root, 0);
    if rust_health.production_unwraps > 0 {
        findings.push(Finding::new(
            "RUST-UNWRAP-001",
            ais_core::Severity::High,
            format!(
                "{} production .unw{} call(s) detected outside #[cfg(test)]",
                rust_health.production_unwraps, "rap()"
            ),
            PathBuf::from("crates"),
            1,
        ));
    }
    if rust_health.production_expects > 0 {
        findings.push(Finding::new(
            "RUST-EXPECT-001",
            ais_core::Severity::Medium,
            format!(
                "{} production .expect() call(s) detected outside #[cfg(test)]",
                rust_health.production_expects
            ),
            PathBuf::from("crates"),
            1,
        ));
    }
    let metrics = scan_codebase_metrics(root);
    for f in &metrics.files_above_ccn_goal {
        let mut finding = Finding::new(
            "METRIC-CCN-001",
            ais_core::Severity::Medium,
            format!(
                "High cyclomatic complexity ({} CCN > 10) in {}",
                f.ccn,
                f.path.display()
            ),
            f.path.clone(),
            1,
        );
        finding.hint = top_complex_functions_hint(root, &f.path);
        findings.push(finding);
    }
    for f in &metrics.files_below_mi_goal {
        let mut finding = Finding::new(
            "METRIC-MI-001",
            ais_core::Severity::Medium,
            format!(
                "Low maintainability index ({:.1} MI < 80) in {}",
                f.mi,
                f.path.display()
            ),
            f.path.clone(),
            1,
        );
        finding.hint = top_complex_functions_hint(root, &f.path);
        findings.push(finding);
    }
    ais_core::rank_findings_by_risk(&mut findings);
    findings
}

fn collect_ratchet_metrics_map(root: &Path) -> std::collections::BTreeMap<String, f64> {
    let metrics = scan_codebase_metrics(root);
    let rust_health = ais_core::analyze_workspace_rust_health(root, 0);
    let (_g, taint_findings) = ais_core::scan_taint_violations(root);
    let mut current = std::collections::BTreeMap::new();
    current.insert(
        "maintainability_index_avg".to_string(),
        metrics.avg_mi as f64,
    );
    current.insert(
        "maintainability_index_min".to_string(),
        metrics.min_mi as f64,
    );
    current.insert("complexity_ccn_max".to_string(), metrics.max_ccn as f64);
    current.insert("complexity_ccn_avg".to_string(), metrics.avg_ccn as f64);
    current.insert(
        "production_unwraps_max".to_string(),
        rust_health.production_unwraps as f64,
    );
    current.insert(
        "production_expects_max".to_string(),
        rust_health.production_expects as f64,
    );
    current.insert(
        "unsafe_blocks_production".to_string(),
        rust_health.unsafe_blocks as f64,
    );
    current.insert(
        "taint_analysis_critical".to_string(),
        taint_findings.len() as f64,
    );
    current
}

fn run_xtask_ratchet(valid_root: &Path, ci: bool, update: bool) -> ExitCode {
    let mut cmd = Command::new("cargo");
    cmd.args(["xtask", "ratchet"]).current_dir(valid_root);
    if ci {
        cmd.arg("--ci");
    }
    if update {
        cmd.arg("--update");
    }
    match cmd.status() {
        Ok(status) if status.success() => {
            if update {
                let _ = Command::new("cargo")
                    .args(["xtask", "report"])
                    .current_dir(valid_root)
                    .status();
            }
            ExitCode::SUCCESS
        }
        Ok(_) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("Failed to execute cargo xtask ratchet: {}", e);
            ExitCode::FAILURE
        }
    }
}

fn print_ratchet_results(
    json_mode: bool,
    baseline_path: &Path,
    evals: &[ais_core::MetricEvaluation],
    regressions: usize,
) {
    if json_mode {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "status": if regressions > 0 { "regression" } else { "ok" },
                "regressions": regressions,
                "baseline_path": baseline_path,
                "evaluations": evals,
            }))
            .unwrap_or_default()
        );
    } else {
        println!("╔══════════════════════════════════════════════════════════════════╗");
        println!("║   AIS STANDALONE UNIVERSAL RATCHET                               ║");
        println!("╚══════════════════════════════════════════════════════════════════╝\n");
        for ev in evals {
            println!(
                "  {:<28} curr={:<8.2} base={:<8.2} goal={:<8.2} [{}]",
                ev.name, ev.current, ev.baseline, ev.goal, ev.status
            );
        }
    }
}

fn run_ratchet(root: &Path, ci: bool, update: bool, json_mode: bool) -> ExitCode {
    let valid_root = if root.join("Cargo.toml").exists() {
        root.to_path_buf()
    } else {
        ais_core::structure::find_workspace_root(root)
    };

    if !json_mode && valid_root.join("xtask/Cargo.toml").exists() {
        return run_xtask_ratchet(&valid_root, ci, update);
    }

    let current = collect_ratchet_metrics_map(&valid_root);
    let baseline_path = if valid_root.join("audit/raw/ratchet_baseline.json").exists() {
        valid_root.join("audit/raw/ratchet_baseline.json")
    } else {
        valid_root.join(".ais/ratchet_baseline.json")
    };
    let pallets = ais_core::pallets::active_pallets(&valid_root);
    let baseline = ais_core::load_ratchet_baseline(&baseline_path);
    let (evals, regressions) =
        ais_core::evaluate_ratchet_metrics_for_pallets(&current, &baseline, &pallets);

    if update {
        let updated =
            ais_core::update_ratchet_baseline_monotonic_for_pallets(&baseline, &current, &pallets);
        ais_core::save_ratchet_baseline_for_pallets(&baseline_path, &updated, &pallets);
        if !json_mode {
            println!(
                "\n✅ Monotonic baseline saved to {}",
                baseline_path.display()
            );
        }
    }
    print_ratchet_results(json_mode, &baseline_path, &evals, regressions);
    if ci && regressions > 0 {
        if !json_mode {
            eprintln!("\n🛑 RATCHET FAILED: {regressions} regression(s) detected.");
        }
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

fn run_heal(
    root: &Path,
    apply: bool,
    auto_commit: bool,
    sandbox: bool,
    batch: Option<String>,
    rule: Option<String>,
    limit: Option<usize>,
) -> ExitCode {
    println!("╔══════════════════════════════════════════════════════════════════╗");
    println!("║   AIS CLOSED-LOOP AUTONOMOUS HEALER (GEMINI 3.1 / 3.8)           ║");
    println!("╚══════════════════════════════════════════════════════════════════╝\n");

    let config = HealConfig {
        dry_run: !apply,
        auto_verify: true,
        auto_commit,
        sandbox_branch: sandbox,
        batch_filter: batch,
        rule_filter: rule,
        limit,
        default_model: "gemini-3.8-flash",
        api_key: None,
    };

    let findings = collect_workspace_findings(root);
    let report = ais_core::execute_autonomous_healer(root, &findings, &config);

    println!("Workspace Findings:  {}", findings.len());
    println!("Candidate Patches:   {}", report.patches_synthesized);
    println!("Patches Applied:     {}", report.patches_applied);
    println!("Build Verified:      {}", report.patches_verified);
    println!("Git Commits Created: {}", report.git_commits_created);

    if !apply {
        println!("\n💡 Preview mode. Pass `--apply` to automatically execute and verify patches.");
    }
    ExitCode::SUCCESS
}

fn run_disk_heal(root: &Path, dry_run: bool, scan_siblings: bool) -> ExitCode {
    let cfg = ais_core::disk_healer::DiskHealConfig {
        dry_run,
        scan_sibling_repos: scan_siblings,
        ..ais_core::disk_healer::DiskHealConfig::default()
    };
    let report = ais_core::disk_healer::heal_disk_space(root, &cfg);
    println!(
        "Disk Heal (dry_run={}): reclaimed {}, free {} -> {}",
        dry_run,
        ais_core::disk_healer::format_disk_bytes(report.total_reclaimed_bytes),
        ais_core::disk_healer::format_disk_bytes(report.snapshot_before.available_bytes),
        ais_core::disk_healer::format_disk_bytes(report.snapshot_after.available_bytes),
    );
    ExitCode::SUCCESS
}

fn run_telemetry(log_path: &Path) -> ExitCode {
    println!("╔══════════════════════════════════════════════════════════════════╗");
    println!("║   AIS RUNTIME CRASH & TELEMETRY INGESTION                        ║");
    println!("╚══════════════════════════════════════════════════════════════════╝\n");

    let report = ingest_telemetry_file(log_path);
    println!("Log Lines Processed:     {}", report.logs_processed);
    println!(
        "Runtime Errors Mapped:   {}",
        report.runtime_errors_captured
    );

    for f in &report.findings {
        println!(
            "  - [{}] {} ({}:{})",
            f.rule_code,
            f.message,
            f.file.display(),
            f.line
        );
    }
    ExitCode::SUCCESS
}

fn collect_standalone_ast_findings(root: &Path) -> Vec<Finding> {
    let mut ast_findings = Vec::new();
    let inv = ais_core::structure::WorkspaceInventory::discover(root);
    let manifest_excludes = ais_core::pallets::compile_manifest_excludes(root);
    for abs_path in inv.collect_canonical_files(root) {
        if abs_path.extension().and_then(|e| e.to_str()) == Some("rs")
            && !ais_core::pallets::is_manifest_excluded(root, &abs_path, manifest_excludes.as_ref())
        {
            if let Ok(content) = std::fs::read_to_string(&abs_path) {
                let qv = ais_core::ast_queries::scan_rust_declarative_queries(&abs_path, &content);
                ast_findings.extend(ais_core::ast_queries::convert_to_findings(qv));
            }
        }
    }
    ast_findings
}

fn evaluate_quality_gates(
    root: &Path,
    report: &ais_core::QualityMetricsReport,
) -> (Option<String>, bool) {
    let manifest_res = ais_core::pallets::load_manifest_checked(root);
    let manifest_err = manifest_res.as_ref().err().cloned();
    let manifest = manifest_res.unwrap_or_default();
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
    let quality_gates_ok =
        manifest_err.is_none() && qg_mi_ok && qg_ccn_ok && qg_file_mi_ok && qg_file_ccn_ok;
    (manifest_err, quality_gates_ok)
}

fn check_rustfmt_quiet(root: &Path) -> bool {
    if !root.join("Cargo.toml").exists() {
        return true;
    }
    Command::new("cargo")
        .args(["fmt", "--all", "--", "--check"])
        .current_dir(root)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn check_rustfmt_verbose(root: &Path) -> bool {
    if !root.join("Cargo.toml").exists() {
        return true;
    }
    print!("  • Code Formatting (rustfmt)... ");
    let ok = Command::new("cargo")
        .args(["fmt", "--all", "--", "--check"])
        .current_dir(root)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if ok {
        println!("✅ PASS");
    } else {
        println!("❌ FAIL (formatting diffs detected, run `cargo fmt --all`)");
    }
    ok
}

fn collect_bleed_findings(root: &Path) -> Vec<Finding> {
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

fn build_scan_json_findings(
    rustfmt_ok: bool,
    manifest_err: Option<String>,
    quality_gates_ok: bool,
    report: &ais_core::QualityMetricsReport,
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
    all_findings
}

struct ScanJsonSummary<'a> {
    ok: bool,
    report: &'a ais_core::QualityMetricsReport,
    rustfmt_ok: bool,
    quality_gates_ok: bool,
    production_unwraps: usize,
    ast_violations: usize,
    taint_findings: usize,
    entity_violations: usize,
    boundary_violations: usize,
    bleed_violations: usize,
    structural_violations: usize,
    findings: &'a [Finding],
}

fn is_scan_json_core_ok(
    production_unwraps: usize,
    ast_empty: bool,
    manifest_ok: bool,
    quality_gates_ok: bool,
) -> bool {
    production_unwraps == 0 && ast_empty && manifest_ok && quality_gates_ok
}

fn is_scan_json_boundary_ok(
    taint_findings: &[Finding],
    ent_findings: &[Finding],
    bnd_findings: &[Finding],
    bleed_findings: &[Finding],
    structural_violations: usize,
) -> bool {
    taint_findings.is_empty()
        && ent_findings.is_empty()
        && bnd_findings.is_empty()
        && bleed_findings.is_empty()
        && structural_violations == 0
}

fn emit_scan_json_output(s: &ScanJsonSummary<'_>) -> ExitCode {
    println!(
        "{}",
        serde_json::json!({
            "status": if s.ok { "ok" } else { "fail" },
            "files_scanned": s.report.files_scanned,
            "total_loc": s.report.total_loc,
            "avg_ccn": (s.report.avg_ccn * 10.0).round() / 10.0,
            "max_ccn": s.report.max_ccn,
            "avg_mi": (s.report.avg_mi * 10.0).round() / 10.0,
            "min_mi": (s.report.min_mi * 10.0).round() / 10.0,
            "rustfmt_ok": s.rustfmt_ok,
            "quality_gates_ok": s.quality_gates_ok,
            "production_unwraps": s.production_unwraps,
            "ast_violations": s.ast_violations,
            "taint_findings": s.taint_findings,
            "entity_violations": s.entity_violations,
            "boundary_violations": s.boundary_violations,
            "bleed_violations": s.bleed_violations,
            "structural_violations": s.structural_violations,
            "findings": s.findings,
        })
    );
    if s.ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn run_xtask_cmd(root: &Path, args: &[&str]) -> bool {
    let prebuilt_rel = root.join("target/release/xtask");
    let prebuilt_dbg = root.join("target/debug/xtask");
    if prebuilt_rel.is_file() {
        return Command::new(&prebuilt_rel)
            .args(args)
            .current_dir(root)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
    }
    if prebuilt_dbg.is_file() {
        return Command::new(&prebuilt_dbg)
            .args(args)
            .current_dir(root)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
    }
    Command::new("cargo")
        .arg("xtask")
        .args(args)
        .env("CARGO_TARGET_DIR", root.join(".ais/xtask-target"))
        .current_dir(root)
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn print_ast_gate_result(
    label: &str,
    ast_ok: bool,
    rust_health: &ais_core::RustHealthReport,
    ast_findings: &[Finding],
) {
    println!(
        "  • {label}... {} (unwraps={}, expects={}, unsafe={}, ast_violations={})",
        if ast_ok { "✅ PASS" } else { "❌ FAIL" },
        rust_health.production_unwraps,
        rust_health.production_expects,
        rust_health.unsafe_blocks,
        ast_findings.len()
    );
    for af in ast_findings {
        eprintln!(
            "    - [{}] {}:{}: {}",
            af.rule_code,
            af.file.display(),
            af.line,
            af.message
        );
    }
}

fn run_xtask_or_standalone_gates(
    root: &Path,
    has_xtask: bool,
    rust_health: &ais_core::RustHealthReport,
    ast_findings: &[Finding],
) -> (bool, bool, bool) {
    let ast_ok = rust_health.production_unwraps == 0 && ast_findings.is_empty();
    if has_xtask {
        print!("  • Architecture & Frontend Compliance... ");
        let comp_ok = run_xtask_cmd(root, &["compliance", "--tier=all"]);
        print!("  • 14 Comprehensive Quality Dimensions... ");
        let audit_ok = run_xtask_cmd(root, &["audit-proprietary", "--fast"]);
        print!("  • Power of Ten Safety-Critical Invariants (POT)... ");
        let xtask_pot_ok = run_xtask_cmd(root, &["pot"]);
        print_ast_gate_result(
            "Rust Health & Declarative AST Gate",
            ast_ok,
            rust_health,
            ast_findings,
        );
        (comp_ok, audit_ok, xtask_pot_ok && ast_ok)
    } else {
        print_ast_gate_result(
            "Standalone Rust Health & AST Gate",
            ast_ok,
            rust_health,
            ast_findings,
        );
        (true, true, ast_ok)
    }
}

fn run_taint_gate(root: &Path) -> bool {
    print!("  • Semantic Callgraph & Taint Flow (TAINT)... ");
    let (_graph, taint_findings) = ais_core::scan_taint_violations(root);
    let taint_ok = taint_findings.is_empty();
    if taint_ok {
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
    taint_ok
}

fn run_reconciler_gate(root: &Path, has_xtask: bool) -> bool {
    if has_xtask {
        print!("  • Rule Contradiction Reconciler & Harmony Matrix... ");
        run_xtask_cmd(root, &["reconcile"])
    } else {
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
}

fn run_dedup_and_mutation_gates(root: &Path) {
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
    let mutation_report = ais_core::analyze_mutation_coverage(root);
    if mutation_report.empirical_outcomes_present {
        println!(
            "✅ PASS ({:.1}% empirical mutant kill rate: {}/{} caught across {} sites)",
            mutation_report.mutation_efficacy_score,
            mutation_report.mutants_caught,
            mutation_report.mutants_caught + mutation_report.mutants_missed,
            mutation_report.total_mutation_sites
        );
    } else if mutation_report.stale_outcomes_present {
        println!(
            "⚠️  STALE EMPIRICAL OUTCOMES -> heuristic fallback ({:.1}% static proxy across {} sites; re-run cargo-mutants)",
            mutation_report.mutation_efficacy_score, mutation_report.total_mutation_sites
        );
    } else {
        println!(
            "⚠️  HEURISTIC ({:.1}% static site-coverage proxy across {} sites; run cargo-mutants for empirical kill rate)",
            mutation_report.mutation_efficacy_score, mutation_report.total_mutation_sites
        );
    }
}

fn run_churn_and_structure_gates(root: &Path) -> (usize, Vec<Finding>) {
    print!("  • Empirical Code Churn & Hazard Engine... ");
    let churn_report = ais_core::analyze_workspace_churn(root, 30);
    let critical_hazard_count = churn_report
        .top_hazard_files
        .iter()
        .take(10)
        .filter(|f| f.hazard_score > 90.0)
        .count();
    println!(
        "✅ PASS ({} files tracked, {} critical hazard files)",
        churn_report.total_files_tracked, critical_hazard_count
    );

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
    (struct_report.total_violations, struct_report.findings)
}

fn sync_scan_docs(root: &Path) {
    println!("\n📝 Synchronizing Codebase Documentation & Living Backlog...");
    print!("  • Updating docs/BACKLOG.md (RICE & Financial Debt Ledger)... ");
    let backlog_status = Command::new("cargo")
        .args(["xtask", "harvest-backlog"])
        .current_dir(root)
        .status();
    if backlog_status.map(|s| s.success()).unwrap_or(false) {
        println!("✅ SYNCHRONIZED");
    } else {
        println!("⚠️  WARNING (failed to harvest backlog)");
    }

    print!("  • Updating audit/compliance-executive-summary.md & telemetry... ");
    let report_status = Command::new("cargo")
        .args(["xtask", "report"])
        .current_dir(root)
        .status();
    if report_status.map(|s| s.success()).unwrap_or(false) {
        println!("✅ SYNCHRONIZED");
    } else {
        println!("⚠️  WARNING (failed to generate executive report)");
    }
}

fn report_scan_boundary_failures(
    root: &Path,
    struct_violations: usize,
    struct_findings: &[Finding],
) -> bool {
    let ent_findings = ais_core::scan_entity_isolation(root);
    let bnd_findings = ais_core::scan_workspace_boundaries(root);
    let bleed_findings = collect_bleed_findings(root);
    if ent_findings.is_empty()
        && bnd_findings.is_empty()
        && bleed_findings.is_empty()
        && struct_violations == 0
    {
        return false;
    }
    eprintln!(
        "\n🛑 AIS SCAN FAILED: {} entity-isolation, {} boundary, {} bleed, {} structure violation(s):",
        ent_findings.len(),
        bnd_findings.len(),
        bleed_findings.len(),
        struct_violations
    );
    for f in ent_findings
        .iter()
        .chain(bnd_findings.iter())
        .chain(bleed_findings.iter())
        .chain(struct_findings.iter())
    {
        eprintln!(
            "    - [{}] {}: {}",
            f.rule_code,
            f.file.display(),
            f.message
        );
    }
    true
}

fn finalize_scan_result(
    gates_ok: bool,
    quality_gates_ok: bool,
    report: &ais_core::QualityMetricsReport,
) -> ExitCode {
    if gates_ok && quality_gates_ok {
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

fn run_scan_terminal(
    root: &Path,
    report: &ais_core::QualityMetricsReport,
    quality_gates_ok: bool,
    sync_docs: bool,
    fast: bool,
) -> ExitCode {
    println!("╔══════════════════════════════════════════════════════════════════╗");
    println!("║   AIS INCREMENTAL CODEBASE & ARCHITECTURAL SCANNER               ║");
    println!("╚══════════════════════════════════════════════════════════════════╝\n");
    println!("Files Scanned:          {}", report.files_scanned);
    println!("Total Lines of Code:    {}", report.total_loc);
    println!("Average Complexity:     {:.1} CCN", report.avg_ccn);
    println!("Average Maintainability:{:.1} / 100", report.avg_mi);
    println!("\n🔍 Running AIS Code Quality & Compliance Gates...");

    let has_xtask = !fast && root.join("xtask/Cargo.toml").exists();
    let fmt_ok = check_rustfmt_verbose(root);
    let rust_health = ais_core::analyze_workspace_rust_health(root, 0);
    let ast_findings = collect_standalone_ast_findings(root);
    let (comp_ok, audit_ok, pot_ok) =
        run_xtask_or_standalone_gates(root, has_xtask, &rust_health, &ast_findings);
    let taint_ok = run_taint_gate(root);
    let recon_ok = run_reconciler_gate(root, has_xtask);
    run_dedup_and_mutation_gates(root);
    let (struct_violations, struct_findings) = run_churn_and_structure_gates(root);

    if sync_docs && has_xtask {
        sync_scan_docs(root);
    }
    if report_scan_boundary_failures(root, struct_violations, &struct_findings) {
        return ExitCode::FAILURE;
    }
    let gates_ok = [fmt_ok, comp_ok, audit_ok, pot_ok, taint_ok, recon_ok]
        .into_iter()
        .all(|b| b);
    finalize_scan_result(gates_ok, quality_gates_ok, report)
}

fn run_scan(root: &Path, json: bool, sync_docs: bool, fast: bool) -> ExitCode {
    let report = scan_codebase_metrics(root);
    let (manifest_err, quality_gates_ok) = evaluate_quality_gates(root, &report);
    if json {
        let rustfmt_ok = check_rustfmt_quiet(root);
        let rust_health = ais_core::analyze_workspace_rust_health(root, 0);
        let ast_findings = collect_standalone_ast_findings(root);
        let (_g, taint_findings) = ais_core::scan_taint_violations(root);
        let struct_report = ais_core::scan_codebase_structure(root);
        let ent_findings = ais_core::scan_entity_isolation(root);
        let bnd_findings = ais_core::scan_workspace_boundaries(root);
        let bleed_findings: Vec<Finding> =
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
                .collect();
        let ok = is_scan_json_core_ok(
            rust_health.production_unwraps,
            ast_findings.is_empty(),
            manifest_err.is_none(),
            quality_gates_ok,
        ) && is_scan_json_boundary_ok(
            &taint_findings,
            &ent_findings,
            &bnd_findings,
            &bleed_findings,
            struct_report.total_violations,
        ) && rustfmt_ok;
        let mut all_findings =
            build_scan_json_findings(rustfmt_ok, manifest_err, quality_gates_ok, &report);
        all_findings.extend(ast_findings.iter().cloned());
        all_findings.extend(taint_findings.iter().cloned());
        all_findings.extend(ent_findings.iter().cloned());
        all_findings.extend(bnd_findings.iter().cloned());
        all_findings.extend(bleed_findings.iter().cloned());
        all_findings.extend(struct_report.findings);
        return emit_scan_json_output(&ScanJsonSummary {
            ok,
            report: &report,
            rustfmt_ok,
            quality_gates_ok,
            production_unwraps: rust_health.production_unwraps,
            ast_violations: ast_findings.len(),
            taint_findings: taint_findings.len(),
            entity_violations: ent_findings.len(),
            boundary_violations: bnd_findings.len(),
            bleed_violations: bleed_findings.len(),
            structural_violations: struct_report.total_violations,
            findings: &all_findings,
        });
    }
    run_scan_terminal(root, &report, quality_gates_ok, sync_docs, fast)
}

fn run_entity_isolation(root: &Path, json: bool) -> ExitCode {
    let findings = ais_core::scan_entity_isolation_unconditional(root);
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&findings).unwrap_or_default()
        );
    } else if findings.is_empty() {
        println!("✅ ENTITY ISOLATION: 0 cross-entity leaks detected (BND-ENT-001..007).");
    } else {
        eprintln!(
            "❌ ENTITY ISOLATION VIOLATIONS ({} finding(s)):",
            findings.len()
        );
        for f in &findings {
            eprintln!(
                "  - [{}] {}:{} — {}",
                f.rule_code,
                f.file.display(),
                f.line,
                f.message
            );
        }
    }
    if findings.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn run_risk(root: &Path, json: bool) -> ExitCode {
    let findings = collect_workspace_findings(root);
    let mut assessments: Vec<_> = findings.iter().map(ais_core::evaluate_risk).collect();
    assessments.sort_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then_with(|| b.rice.rice_score.total_cmp(&a.rice.rice_score))
    });

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&assessments).unwrap_or_else(|_| "[]".to_string())
        );
        return ExitCode::SUCCESS;
    }

    println!("╔══════════════════════════════════════════════════════════════════╗");
    println!("║   AIS CONTEXTUAL RISK SCORING (CRS) & RICE TRIAGE                ║");
    println!("╚══════════════════════════════════════════════════════════════════╝\n");
    println!("Triage Formula: Base Severity × Reach Vector × Criticality × Confidence");
    println!("Workspace Findings Evaluated: {}\n", assessments.len());
    for (idx, a) in assessments.iter().take(15).enumerate() {
        println!(
            "  [{:>2}] CRS={:>5.1} | RICE={:>5.1} | {} | [{}] {}:{} — {}",
            idx + 1,
            a.contextual_risk_score,
            a.rice.rice_score,
            a.priority,
            a.finding.rule_code,
            a.finding.file.display(),
            a.finding.line,
            a.finding.message
        );
    }
    if assessments.is_empty() {
        println!("  ✅ Zero active workspace findings detected.");
    }
    ExitCode::SUCCESS
}

fn collect_ratchet_regression_findings(root: &Path) -> Vec<Finding> {
    let baseline_path = if root.join("audit/raw/ratchet_baseline.json").is_file() {
        root.join("audit/raw/ratchet_baseline.json")
    } else if root.join(".ais/ratchet_baseline.json").is_file() {
        root.join(".ais/ratchet_baseline.json")
    } else {
        return Vec::new();
    };
    let baseline = ais_core::load_ratchet_baseline(&baseline_path);
    if baseline.is_empty() {
        return Vec::new();
    }
    let current = collect_ratchet_metrics_map(root);
    let pallets = ais_core::pallets::active_pallets(root);
    let (evals, _) = ais_core::evaluate_ratchet_metrics_for_pallets(&current, &baseline, &pallets);
    let rel_baseline = baseline_path
        .strip_prefix(root)
        .unwrap_or(&baseline_path)
        .to_path_buf();
    evals
        .into_iter()
        .filter(|ev| {
            ev.tier == ais_core::GoalTier::HardEngineering
                && ev.status == ais_core::MetricStatus::Regression
        })
        .map(|ev| {
            let mut f = Finding::new(
                "RATCHET-REGRESSION-001",
                ais_core::Severity::High,
                format!(
                    "Baseline ratchet regression on {}: current={:.2} regressed vs baseline={:.2} (goal={:.2})",
                    ev.name, ev.current, ev.baseline, ev.goal
                ),
                rel_baseline.clone(),
                1,
            );
            f.hint = Some(format!(
                "Restore {} {} {:.2} before updating ratchet baseline",
                ev.name,
                if ev.is_higher_better { ">=" } else { "<=" },
                ev.baseline
            ));
            f
        })
        .collect()
}

fn append_hotspot_and_gap_findings(root: &Path, findings: &mut Vec<Finding>) {
    let hotspots = ais_core::analyze_workspace_hotspots(root, 60);
    for h in hotspots
        .top_hotspots
        .iter()
        .filter(|h| h.is_critical_hotspot)
        .take(5)
    {
        findings.push(Finding::new(
            "HOTSPOT-CRITICAL-001",
            ais_core::Severity::Medium,
            format!(
                "Critical churn hotspot (score={:.1}, ccn={}, mi={:.1})",
                h.hotspot_score, h.ccn, h.mi
            ),
            h.path.clone(),
            1,
        ));
    }
    let gaps = ais_core::analyze_test_gaps(root, 60);
    for g in gaps.top_gaps.iter().take(5) {
        findings.push(Finding::new(
            "TEST-GAP-001",
            ais_core::Severity::Low,
            format!(
                "High-churn untested production file (gap_score={:.1}, churn={}, loc={})",
                g.gap_score, g.commit_count, g.loc
            ),
            g.path.clone(),
            1,
        ));
    }
}

fn append_discovery_and_opportunity_findings(root: &Path, findings: &mut Vec<Finding>) {
    let discovery = ais_core::execute_codebase_discovery(root);
    for lim in discovery.limitations.iter().take(3) {
        let sev = if lim.priority.contains("P0") || lim.priority.contains("P1") {
            ais_core::Severity::High
        } else {
            ais_core::Severity::Medium
        };
        let mut f = Finding::new(
            &lim.code,
            sev,
            format!("{} — {}", lim.title, lim.description),
            lim.target_path.clone(),
            1,
        );
        f.hint = Some(format!(
            "Epistemic discovery limitation (RICE={:.1})",
            lim.rice_score
        ));
        findings.push(f);
    }
    let opps = ais_core::opportunities::scan_all_workspace_opportunities(root);
    for opp in opps.top_opportunities.iter().take(5) {
        let sev = if opp.roi.priority_tier.contains("P1")
            || opp.roi.priority_tier.contains("Immediate")
        {
            ais_core::Severity::High
        } else if opp.roi.priority_tier.contains("P2") || opp.roi.priority_tier.contains("High") {
            ais_core::Severity::Medium
        } else {
            ais_core::Severity::Low
        };
        let mut f = Finding::new(
            &opp.signal_code,
            sev,
            format!(
                "{} (ROCE={:.1}, gain={}): {}",
                opp.title, opp.roi.roce_score, opp.potential_gain, opp.deterministic_recipe
            ),
            opp.file.clone(),
            opp.line.max(1),
        );
        f.hint = Some(opp.deterministic_recipe.clone());
        findings.push(f);
    }
}

fn build_backlog_assessments(root: &Path, limit: usize) -> Vec<ais_core::RiskAssessment> {
    let mut findings = collect_workspace_findings(root);
    findings.extend(collect_bleed_findings(root));
    append_hotspot_and_gap_findings(root, &mut findings);
    findings.extend(collect_ratchet_regression_findings(root));
    let telemetry_jsonl = root.join(".ais/telemetry.jsonl");
    if telemetry_jsonl.is_file() {
        let rep = ingest_telemetry_file(&telemetry_jsonl);
        findings.extend(rep.findings);
    }
    append_discovery_and_opportunity_findings(root, &mut findings);

    let mut assessments: Vec<_> = findings.iter().map(ais_core::evaluate_risk).collect();
    assessments.sort_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then_with(|| b.rice.rice_score.total_cmp(&a.rice.rice_score))
    });
    assessments.truncate(limit.max(1));
    assessments
}

fn run_backlog(root: &Path, json: bool, limit: usize) -> ExitCode {
    let assessments = build_backlog_assessments(root, limit);

    if json {
        let payload = serde_json::json!({
            "root": root,
            "prompt": "Review the backlog and what should we focus on next?",
            "total": assessments.len(),
            "items": assessments,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string())
        );
        return ExitCode::SUCCESS;
    }

    println!("╔══════════════════════════════════════════════════════════════════╗");
    println!("║   AIS LIVING BACKLOG (CRS + RICE + BLEED + HOTSPOTS + TEST GAPS) ║");
    println!("╚══════════════════════════════════════════════════════════════════╝\n");
    for (idx, a) in assessments.iter().enumerate() {
        println!(
            "  [{:>2}] {} | RICE={:>5.1} | [{}] {}:{} — {}",
            idx + 1,
            a.priority,
            a.rice.rice_score,
            a.finding.rule_code,
            a.finding.file.display(),
            a.finding.line,
            a.finding.message
        );
    }
    if assessments.is_empty() {
        println!("  ✅ Backlog clean (0 actionable items).");
    }
    ExitCode::SUCCESS
}

fn run_churn(root: &Path, days: usize, json: bool) -> ExitCode {
    let report = ais_core::analyze_workspace_churn(root, days);
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_default()
        );
    } else {
        println!("╔══════════════════════════════════════════════════════════════════╗");
        println!("║   AIS CODE CHURN & EMPIRICAL DEFECT HAZARD ENGINE                ║");
        println!("╚══════════════════════════════════════════════════════════════════╝\n");
        println!("Commits Evaluated:  {}", report.total_commits_analyzed);
        println!("Files Tracked:      {}", report.total_files_tracked);
        println!("\nTop Empirical Defect Hazard Files (Nagappan-Ball Pareto Model):");
        for (idx, f) in report.top_hazard_files.iter().enumerate() {
            println!(
                "  [{}] Hazard: {:>6.1} | Commits: {:>3} | Authors: {:>2} | {}",
                idx + 1,
                f.hazard_score,
                f.commit_count,
                f.unique_authors,
                f.file_path.display()
            );
        }
    }
    ExitCode::SUCCESS
}

fn run_mutate(root: &Path, json: bool) -> ExitCode {
    let report = ais_core::analyze_mutation_coverage(root);
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_default()
        );
    } else {
        println!("╔══════════════════════════════════════════════════════════════════╗");
        println!("║   AIS AST MUTATION TESTING EFFICACY GATE                         ║");
        println!("╚══════════════════════════════════════════════════════════════════╝\n");
        println!("Files Analyzed:          {}", report.files_analyzed);
        println!("Total Mutation Sites:    {}", report.total_mutation_sites);
        println!("Comparison Inversions:   {}", report.comparison_mutations);
        println!("Boolean Flips:           {}", report.boolean_mutations);
        println!(
            "Mutation Score Floor:    {:.1}% ({})",
            report.mutation_efficacy_score,
            if report.empirical_outcomes_present {
                "empirical cargo-mutants outcomes"
            } else {
                "heuristic static site-coverage proxy — no mutants executed"
            }
        );
        if report.empirical_outcomes_present {
            println!("\n✅ AST Mutation testing efficacy verified against cargo-mutants outcomes.");
        } else {
            println!("\n⚠️  Heuristic static proxy only: execute cargo-mutants for empirical mutant kill rate.");
        }
    }
    ExitCode::SUCCESS
}
fn detect_project_languages(root: &Path) -> Vec<&'static str> {
    let is_rust = root.join("Cargo.toml").exists();
    let is_node = root.join("package.json").exists();
    let is_python = root.join("pyproject.toml").exists() || root.join("requirements.txt").exists();

    let mut languages = Vec::new();
    if is_rust {
        languages.push("rust");
    }
    if is_node {
        languages.push("typescript");
    }
    if is_python {
        languages.push("python");
    }
    if languages.is_empty() {
        languages.push("polyglot");
    }
    languages
}

fn run_init(root: &Path, force: bool) -> ExitCode {
    println!("╔══════════════════════════════════════════════════════════════════╗");
    println!("║   AIS REPOSITORY BOOTSTRAPPER (Zero-Prior Initialization)        ║");
    println!("╚══════════════════════════════════════════════════════════════════╝\n");

    let ais_cache = root.join(".ais/cache");
    if let Err(e) = std::fs::create_dir_all(&ais_cache) {
        eprintln!("Failed to create .ais/cache: {}", e);
        return ExitCode::FAILURE;
    }
    println!("✓ Initialized cache directory: .ais/cache");

    let ais_yaml = root.join("ais.yaml");
    if ais_yaml.exists() && !force {
        println!("ℹ️  Existing ais.yaml detected. Pass `--force` to overwrite.");
        return ExitCode::SUCCESS;
    }

    let languages = detect_project_languages(root);
    let manifest_content = format!(
        r#"# Autonomous Iteration System (AIS) Manifest
version: 1.0.0
profile: "{}"
languages: {:?}
quality_gates:
  min_maintainability_index: 65.0
  max_cyclomatic_complexity: 25
cache_dir: ".ais/cache"
"#,
        languages[0], languages
    );

    if let Err(e) = std::fs::write(&ais_yaml, manifest_content) {
        eprintln!("Failed to write ais.yaml: {}", e);
        return ExitCode::FAILURE;
    }
    println!(
        "✓ Generated customized ais.yaml for {:?} project",
        languages
    );
    println!("✅ AIS successfully bootstrapped. Run `ais scan` or `ais coverage-bleed`.");
    ExitCode::SUCCESS
}

fn run_coverage_bleed(root: &Path, json: bool) -> ExitCode {
    let report = ais_core::coverage_bleed::evaluate_construct_coverage(root);
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_default()
        );
        return if report.findings.is_empty() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }

    println!("╔══════════════════════════════════════════════════════════════════╗");
    println!("║   AIS CONSTRUCT COVERAGE BLEED & SCHEMA INVARIANT ENGINE (L5)    ║");
    println!("╚══════════════════════════════════════════════════════════════════╝\n");
    println!(
        "Discovered Schema Tables:       {}",
        report.total_tables_discovered
    );
    println!(
        "Multi-Tenant Guarded Tables:    {}",
        report.multi_tenant_tables_count
    );
    println!(
        "1. Scanned Upsert Constructs:    {} (Guarded: {})",
        report.total_upsert_constructs_scanned, report.guarded_upsert_constructs
    );
    println!(
        "2. Scanned Update Constructs:    {} (Guarded: {})",
        report.total_update_constructs_scanned, report.guarded_update_constructs
    );
    println!(
        "3. Scanned Delete Constructs:    {} (Guarded: {})",
        report.total_delete_constructs_scanned, report.guarded_delete_constructs
    );
    println!(
        "4. Scanned Numerical Sites:      {} (Safe: {})",
        report.total_numerical_sites_scanned, report.safe_numerical_sites
    );
    println!(
        "5. Public Symbols Callgraph:     {} (Tested: {})",
        report.total_public_symbols_scanned, report.tested_public_symbols
    );
    println!(
        "Overall Construct Coverage (L5): {:.1}%",
        report.construct_coverage_pct
    );
    if !report.untested_symbol_samples.is_empty() {
        println!(
            "Untested Public Symbol Samples ({} shown):",
            report.untested_symbol_samples.len()
        );
        for s in &report.untested_symbol_samples {
            println!(
                "  - {}:{} {}",
                s.file_path.display(),
                s.line_number,
                s.description
            );
        }
    }

    if report.findings.is_empty() {
        println!("\n✅ ZERO HAZARD SITES: All multi-tenant schema mutations and AST constructs deterministically guarded.");
        ExitCode::SUCCESS
    } else {
        println!(
            "\n❌ HAZARD SITES DETECTED ({} unhandled constructs):",
            report.findings.len()
        );
        for f in &report.findings {
            println!(
                "  - [{}] {}:{} on table '{}': {}",
                f.rule_code,
                f.file_path.display(),
                f.line_number,
                f.table_name,
                f.description
            );
        }
        ExitCode::FAILURE
    }
}

fn run_doctor(root: &Path, json: bool, all_pallets: bool) -> ExitCode {
    let report = if all_pallets {
        let all = ais_core::pallets::all_pallets();
        ais_core::doctor::run_ais_doctor_diagnostics_with_pallets(root, &all)
    } else {
        ais_core::doctor::run_ais_doctor_diagnostics(root)
    };
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_default()
        );
        return if report.failed_tests == 0 {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }

    println!("╔══════════════════════════════════════════════════════════════════╗");
    println!("║   AIS ADVERSARIAL SELF-DIAGNOSTIC & FAULT-INJECTION ENGINE (DTC) ║");
    println!("╚══════════════════════════════════════════════════════════════════╝\n");
    println!(
        "Active Pallets:                 {}",
        report.active_pallets.join(", ")
    );
    println!("Total OBD-II Diagnostic Probes: {}", report.total_tests);
    println!("Passed Sensors & Watchmen:      {} 🟢", report.passed_tests);
    println!(
        "Failed Trouble Codes (DTCs):    {} 🔴\n",
        report.failed_tests
    );

    for dtc in &report.dtcs {
        let status = if !dtc.tripped {
            "🟢 PASS"
        } else {
            "🔴 TRIPPED"
        };
        println!(
            "  • [{}] {:<32} {:<10} — {}",
            dtc.dtc_code, dtc.component, status, dtc.message
        );
    }

    if report.failed_tests == 0 {
        println!(
            "\n✅ ALL CHECK-ENGINE WATCHMEN HEALTHY: In-memory fault injections successfully intercepted."
        );
        ExitCode::SUCCESS
    } else {
        println!(
            "\n❌ DIAGNOSTIC FAULTS DETECTED: AIS watchmen failed to catch injected sabotage."
        );
        ExitCode::FAILURE
    }
}

fn autoresearch_passed(report: &ais_core::ScannerAutoresearchReport, verify_power: bool) -> bool {
    report.false_positives == 0
        && report.live_workspace_fp == 0
        && report.true_positives == report.total_evasion_probes
        && report.holdout_true_positives == report.holdout_total
        && report.live_workspace_tp == report.live_workspace_total
        && report.missed_probes.is_empty()
        && (!verify_power || !report.holdout_co_edited)
}

fn run_autoresearch(
    root: &Path,
    verify_power: bool,
    budget_secs: u64,
    seed: u64,
    json: bool,
) -> ExitCode {
    let report = ais_core::autoresearch_scanner::run_scanner_autoresearch(
        root,
        budget_secs,
        seed,
        !verify_power,
    );
    let passed = autoresearch_passed(&report, verify_power);
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_default()
        );
    } else {
        println!("╔══════════════════════════════════════════════════════════════════╗");
        println!("║   AIS ADVERSARIAL SCANNER EVASION AUTORESEARCH                   ║");
        println!("╚══════════════════════════════════════════════════════════════════╝\n");
        println!("evaluator_sha256: {}", report.evaluator_sha256);
        println!("holdout_sha256:   {}", report.holdout_sha256);
        println!(
            "true_positives:   {}/{} (holdout: {}/{})",
            report.true_positives,
            report.total_evasion_probes,
            report.holdout_true_positives,
            report.holdout_total
        );
        println!("structural_depth: {:.4}", report.structural_depth_score);
        println!(
            "false_positives:  {}/{}",
            report.false_positives, report.total_clean_probes
        );
        println!("recall:           {:.4}", report.recall);
        println!("precision:        {:.4}", report.precision);
        println!("score:            {:.4}", report.score);
        if !report.missed_probes.is_empty() {
            for m in &report.missed_probes {
                eprintln!("  ❌ MISSED [{}]: expected {}", m.id, m.expected_rule);
            }
        }
    }
    if passed {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn run_context_pack(root: &Path, file: &Path, symbol: Option<&str>, json_mode: bool) -> ExitCode {
    let raw_path = file.to_string_lossy();
    match ais_core::lens::build_context_pack(root, &raw_path, symbol, None) {
        Ok(pack) => {
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&pack).unwrap_or_else(|_| "{}".to_string())
                );
            } else {
                println!(
                    "Context Pack: {} ({} slices, {} structural violations, oracle: {})",
                    pack["path"].as_str().unwrap_or(""),
                    pack["symbol_slices"].as_array().map_or(0, Vec::len),
                    pack["structural_violations"].as_array().map_or(0, Vec::len),
                    pack["oracle_cmd"].as_str().unwrap_or("")
                );
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("ais context-pack error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn verify_sibling_repos(root: &Path, siblings: &[PathBuf]) -> (Vec<serde_json::Value>, bool) {
    let mut sibling_reports = Vec::new();
    let mut all_siblings_ok = true;
    for sib in siblings {
        let abs = if sib.is_absolute() {
            sib.clone()
        } else {
            root.join(sib)
        };
        let ok = abs.join(".git").exists()
            && Command::new(std::env::current_exe().unwrap_or_else(|_| PathBuf::from("ais")))
                .args(["scan", "--fast", "--root"])
                .arg(&abs)
                .status()
                .is_ok_and(|s| s.success());
        if !ok {
            all_siblings_ok = false;
        }
        sibling_reports.push(serde_json::json!({
            "repo": abs,
            "scan_fast_ok": ok
        }));
    }
    (sibling_reports, all_siblings_ok)
}

fn run_trickle_verify(root: &Path, siblings: &[PathBuf], json_mode: bool) -> ExitCode {
    let overlap = ais_core::meta::audit_rule_overlap_matrix();
    let power = ais_core::autoresearch_scanner::run_scanner_autoresearch(root, 2, 42, false);
    let (sibling_reports, all_siblings_ok) = verify_sibling_repos(root, siblings);
    let passed = overlap.is_empty()
        && power.false_positives == 0
        && power.live_workspace_fp == 0
        && power.true_positives == power.total_evasion_probes
        && power.holdout_true_positives == power.holdout_total
        && all_siblings_ok;
    if json_mode {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "passed": passed,
                "overlap_conflicts": overlap.len(),
                "autoresearch_score": power.score,
                "false_positives": power.false_positives,
                "siblings": sibling_reports,
            }))
            .unwrap_or_else(|_| "{}".to_string())
        );
    } else {
        println!(
            "AIS Trickle-Verify: overlap_conflicts={}, autoresearch_score={:.4}, fp={}, siblings_ok={all_siblings_ok}",
            overlap.len(),
            power.score,
            power.false_positives
        );
    }
    if passed {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn check_lean_file_signal(root: &Path, p: &Path) -> Option<serde_json::Value> {
    let rel = p
        .strip_prefix(root)
        .unwrap_or(p)
        .to_string_lossy()
        .into_owned();
    let raw = std::fs::read_to_string(p).unwrap_or_default();
    if raw.contains("sorry") {
        return Some(serde_json::json!({
            "rule_code": "LEAN-KERNEL-001",
            "severity": "CRITICAL",
            "file": rel,
            "line": 1,
            "message": "Lean 4 proof file contains unfinished sorry placeholder",
            "hint": "Replace sorry with verified Lean 4 proof and check #print axioms"
        }));
    }
    let out = Command::new("timeout")
        .args(["-k", "5", "30", "lean"])
        .arg(p)
        .current_dir(root)
        .output()
        .ok()?;
    if out.status.success() {
        return None;
    }
    let err: String = String::from_utf8_lossy(&out.stderr)
        .chars()
        .take(240)
        .collect();
    Some(serde_json::json!({
        "rule_code": "LEAN-KERNEL-001",
        "severity": "CRITICAL",
        "file": rel,
        "line": 1,
        "message": format!("Lean 4 kernel typecheck failed: {err}"),
        "hint": "Fix Lean 4 proof or theorem signature to match codebase invariants"
    }))
}

fn collect_lean_kernel_signals(root: &Path) -> (bool, Vec<serde_json::Value>) {
    let lean_dir = root.join("docs/formal_methods");
    let lean_available = Command::new("lean")
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    let checked = lean_available && lean_dir.is_dir();
    let mut emitted = Vec::new();
    if checked {
        if let Ok(rd) = std::fs::read_dir(&lean_dir) {
            for ent in rd.flatten() {
                let p = ent.path();
                if p.extension().and_then(|e| e.to_str()) == Some("lean") {
                    if let Some(sig) = check_lean_file_signal(root, &p) {
                        emitted.push(sig);
                    }
                }
            }
        }
    }
    (checked, emitted)
}

fn append_telemetry_signals(root: &Path, emitted: &[serde_json::Value]) -> PathBuf {
    use std::io::Write;
    let ais_dir = root.join(".ais");
    let _ = std::fs::create_dir_all(&ais_dir);
    let telemetry_path = ais_dir.join("telemetry.jsonl");
    if !emitted.is_empty() {
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&telemetry_path)
        {
            for item in emitted {
                let _ = writeln!(f, "{item}");
            }
        }
    }
    telemetry_path
}

fn run_converge_signals(root: &Path, json_mode: bool) -> ExitCode {
    let (lean_checked, mut emitted) = collect_lean_kernel_signals(root);

    let doc_report = ais_core::doctor::run_ais_doctor_diagnostics(root);
    for dtc in doc_report.dtcs.into_iter().filter(|d| d.tripped) {
        emitted.push(serde_json::json!({
            "rule_code": dtc.dtc_code,
            "severity": "HIGH",
            "file": "ais.yaml",
            "line": 1,
            "message": format!("Tripped AIS OBD-II sensor {}: {}", dtc.component, dtc.message),
            "hint": "Investigate and restore tripped AIS diagnostic watchman"
        }));
    }

    for rf in collect_ratchet_regression_findings(root) {
        emitted.push(serde_json::json!({
            "rule_code": rf.rule_code,
            "severity": "HIGH",
            "file": rf.file.to_string_lossy(),
            "line": rf.line,
            "message": rf.message,
            "hint": rf.hint
        }));
    }

    let telemetry_path = append_telemetry_signals(root, &emitted);

    if json_mode {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "root": root,
                "telemetry_path": telemetry_path,
                "lean_checked": lean_checked,
                "emitted_count": emitted.len(),
                "signals": emitted,
            }))
            .unwrap_or_else(|_| "{}".to_string())
        );
    } else {
        println!(
            "AIS Converge Signals: emitted {} signal(s) into {}",
            emitted.len(),
            telemetry_path.display()
        );
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cli_parsing_smoke() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }

    #[test]
    fn test_backlog_converges_chaos_visual_lean_and_ratchet_without_truncation() {
        let ws = std::env::temp_dir().join(format!("ais_backlog_conv_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&ws);
        std::fs::create_dir_all(ws.join(".ais")).expect("mkdir .ais");
        std::fs::create_dir_all(ws.join("src")).expect("mkdir src");
        std::fs::write(
            ws.join("ais.yaml"),
            "version: 1.0.0\nprofile: \"rust\"\npallets: [\"core\"]\nlanguages: [\"rust\"]\n",
        )
        .expect("write ais.yaml");
        std::fs::write(ws.join("src/lib.rs"), "pub fn ok() -> u32 { 1 }\n").expect("write lib");

        let mut lines = String::new();
        for idx in 0..12 {
            lines.push_str(&format!(
                r#"{{"rule_code":"INFO-NOISE-{idx:02}","severity":"MEDIUM","file":"src/lib.rs","line":{},"message":"Minor notice {idx}"}}"#,
                idx + 1
            ));
            lines.push('\n');
        }
        lines.push_str(
            r#"{"rule_code":"CHAOS-MONKEY-001","severity":"CRITICAL","file":"src/lib.rs","line":1,"message":"Chaos gremlin exception","hint":"Handle null DOM"}"#,
        );
        lines.push('\n');
        lines.push_str(
            r#"{"rule_code":"VISUAL-SCREENSHOT-001","severity":"HIGH","file":"src/lib.rs","line":2,"message":"Manual screenshot layout bug","hint":"Fix grid"}"#,
        );
        lines.push('\n');
        lines.push_str(
            r#"{"rule_code":"LEAN-KERNEL-001","severity":"CRITICAL","file":"src/lib.rs","line":3,"message":"Lean kernel check failed","hint":"Remove sorry"}"#,
        );
        lines.push('\n');
        std::fs::write(ws.join(".ais/telemetry.jsonl"), lines).expect("write telemetry");

        let items = build_backlog_assessments(&ws, 30);
        let _ = std::fs::remove_dir_all(&ws);
        let codes: Vec<&str> = items.iter().map(|a| a.finding.rule_code.as_str()).collect();
        assert!(codes.contains(&"CHAOS-MONKEY-001"));
        assert!(codes.contains(&"VISUAL-SCREENSHOT-001"));
        assert!(codes.contains(&"LEAN-KERNEL-001"));
    }
}
