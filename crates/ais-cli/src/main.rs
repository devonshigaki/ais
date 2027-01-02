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

fn resolve_cargo_bin() -> PathBuf {
    if let Ok(cargo_env) = std::env::var("CARGO") {
        let p = PathBuf::from(cargo_env.trim());
        if p.is_file() {
            return p;
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let p = PathBuf::from(home).join(".cargo/bin/cargo");
        if p.is_file() {
            return p;
        }
    }
    let srv_cargo = PathBuf::from("/home/shigaki89/.cargo/bin/cargo");
    if srv_cargo.is_file() {
        return srv_cargo;
    }
    PathBuf::from("cargo")
}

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
    /// Closed-loop autonomous self-healing agent (Gemini 4 Carbon / Helium)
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
        /// Optional cap on returned items. Defaults to uncapped for --json/--converge (0 = uncapped) and 25 for terminal preview.
        #[arg(long)]
        limit: Option<usize>,
        #[arg(long)]
        converge: bool,
        /// Verify that a specific deterministic AIS issue_id is absent from the UNTRUNCATED workspace scan (exit 0=resolved, 1=still open)
        #[arg(long)]
        verify_resolved: Option<String>,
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
        #[arg(long)]
        empirical: bool,
        #[arg(long, default_value_t = 2)]
        budget_secs: u64,
        #[arg(long, default_value_t = 42)]
        seed: u64,
        #[arg(long)]
        json: bool,
    },
    /// Generate a clean, human-readable executive brief of repository health and top next actions
    Report {
        #[arg(long)]
        json: bool,
        #[arg(long, default_value_t = 5)]
        limit: usize,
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
    /// Query, stage, promote, or export wire-compatible Unity Ontology domains/pages/snippets
    Ontology {
        #[command(subcommand)]
        action: OntologyCmd,
    },
    /// Run AIS self-monitoring diagnostics (Merkle, DTCs, scan latency, Ontology & counterfactual lift)
    SelfMonitor {
        #[arg(long)]
        json: bool,
    },
    /// Compute AIS counterfactual attribution metrics (With AIS vs. Raw) from .ais/eval_ledger.jsonl
    Attribution {
        #[arg(long)]
        ledger: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Compute per-enclave Operational RICE & Cascade Compliance backlog
    OpsBacklog {
        #[arg(long)]
        enclave: String,
        #[arg(long)]
        input: Option<PathBuf>,
        #[arg(long, default_value_t = 25)]
        limit: usize,
        #[arg(long)]
        converge: bool,
        #[arg(long)]
        json: bool,
    },
    /// Verify enclave operational backlog isolation and cascade stage compliance
    OpsVerify {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Deterministic full-chassis hardware digital twin & roofline/Pareto optimizer
    HwOptimize {
        #[arg(long)]
        verify_calibration: bool,
        #[arg(long)]
        json: bool,
    },
    /// Pallet-agnostic UI CSS class closure, Tailwind freshness & Next.js link reachability audit
    UiAudit {
        #[arg(long)]
        json: bool,
    },
    /// Sense live bare-metal hardware (CPU/RAM/GPU/UPS/cgroups) and detect code/proof/doc misalignments
    HwSense {
        #[arg(long)]
        json: bool,
        #[arg(long)]
        verify: bool,
    },
}

#[derive(Subcommand, Debug)]
enum OntologyCmd {
    Domains {
        #[arg(long)]
        json: bool,
    },
    Search {
        #[arg(long)]
        query: String,
        #[arg(long, default_value_t = 3)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    Asset {
        #[arg(long, default_value = "knowledge_page")]
        asset_type: String,
        #[arg(long)]
        asset_id: String,
        #[arg(long)]
        json: bool,
    },
    CreateDraft {
        #[arg(long, default_value = "eng-ais")]
        domain: String,
        #[arg(long)]
        title: String,
        #[arg(long)]
        content: String,
        #[arg(long, default_value = "")]
        asset: String,
    },
    Promote {
        #[arg(long)]
        page: String,
    },
    Export {
        #[arg(long, default_value = "turtle")]
        format: String,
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
        Commands::Backlog {
            json,
            limit,
            converge,
            verify_resolved,
        } => {
            if converge {
                let _ = run_converge_signals_inner(&root, true, true);
            }
            if let Some(target_id) = verify_resolved {
                return run_verify_resolved(&root, &target_id, json);
            }
            run_backlog(&root, json, limit, converge)
        }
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
            empirical,
            budget_secs,
            seed,
            json,
        } => run_autoresearch(&root, verify_power, empirical, budget_secs, seed, json),
        Commands::Report { json, limit } => run_human_report(&root, json, limit),
        Commands::ContextPack { file, symbol, json } => {
            run_context_pack(&root, &file, symbol.as_deref(), json)
        }
        Commands::TrickleVerify { siblings, json } => run_trickle_verify(&root, &siblings, json),
        Commands::ConvergeSignals { json } => run_converge_signals(&root, json),
        Commands::Ontology { action } => run_ontology_cmd(&root, action),
        Commands::SelfMonitor { json } => run_self_monitor(&root, json),
        Commands::Attribution { ledger, json } => {
            run_attribution_cmd(&root, ledger.as_deref(), json)
        }
        Commands::OpsBacklog {
            enclave,
            input,
            limit,
            converge,
            json,
        } => run_ops_backlog_cmd(&enclave, input.as_deref(), limit, converge, json),
        Commands::OpsVerify { input, json } => run_ops_verify_cmd(&input, json),
        Commands::HwOptimize {
            verify_calibration,
            json,
        } => run_hw_optimize_cmd(verify_calibration, json),
        Commands::UiAudit { json } => run_ui_audit(&root, json),
        Commands::HwSense { json, verify } => run_hw_sense(&root, json, verify),
    }
}

fn run_hw_sense(root: &Path, json: bool, verify: bool) -> ExitCode {
    let rep = ais_core::hw_sense::scan_hardware_alignment(root);
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&rep).unwrap_or_else(|_| "{}".to_string())
        );
    } else {
        println!(
            "HW Sense: os={} cpus={} mem={}MiB gpus={} ups={:?}W cgroups={} misalignments={}",
            rep.sensed.platform,
            rep.sensed.logical_cpus,
            rep.sensed.mem_total_mib,
            rep.sensed.gpus.len(),
            rep.sensed.ups.nominal_power_watts,
            rep.sensed.cgroups.len(),
            rep.findings.len()
        );
        for f in &rep.findings {
            println!("  - [{}] {}: {}", f.rule_code, f.file.display(), f.message);
        }
    }
    if verify && !rep.findings.is_empty() {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

fn run_ui_audit(root: &Path, json: bool) -> ExitCode {
    let report = ais_core::ui_closure::run_ui_closure_audit(root);
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string())
        );
    } else {
        println!(
            "UI Audit: {} templates, {} Next.js sites, {} undefined CSS classes ({} uses), {} stale Tailwind outputs, {} broken Next.js links",
            report.templates_scanned,
            report.nextjs_sites_scanned,
            report.undefined_css_classes.len(),
            report.undefined_css_uses,
            report.stale_tailwind_outputs.len(),
            report.broken_nextjs_links.len(),
        );
        for f in report.findings.iter().take(25) {
            println!("  - [{}] {}: {}", f.rule_code, f.file.display(), f.message);
        }
    }
    if report.findings.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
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

    ExitCode::SUCCESS
}

fn top_complex_prod_functions(abs: &Path, raw: &str) -> (Option<String>, usize, Option<String>) {
    let lang = ais_core::ast::SupportedLanguage::from_path(abs);
    let eval_src = if matches!(lang, ais_core::ast::SupportedLanguage::Rust) {
        ais_core::ast::strip_cfg_test_blocks(raw)
    } else {
        raw.to_string()
    };
    let lines: Vec<&str> = eval_src.lines().collect();
    let mut fns: Vec<(String, usize, usize, usize)> =
        ais_core::ast::extract_named_declarations(&eval_src, lang)
            .into_iter()
            .filter(|d| {
                matches!(
                    d.kind,
                    ais_core::ast::NodeKind::Function | ais_core::ast::NodeKind::Method
                )
            })
            .filter_map(|d| {
                let name = d.name?;
                let s = d.start_line.saturating_sub(1);
                let e = d.end_line.max(d.start_line).min(lines.len());
                let snippet = lines.get(s..e)?.join("\n");
                let ccn = ais_core::metrics::compute_ccn(&snippet);
                Some((name, d.start_line, d.end_line, ccn))
            })
            .collect();
    fns.sort_by(|a, b| b.3.cmp(&a.3));
    let first_line = fns.first().map_or(1, |t| t.1.max(1));
    let first_sym = fns.first().map(|t| t.0.clone());
    let top: Vec<String> = fns
        .into_iter()
        .take(3)
        .map(|(n, s, e, c)| format!("{n} (L{s}..{e}, CCN={c})"))
        .collect();
    let h = (!top.is_empty()).then(|| format!("Top complex functions: {}", top.join(", ")));
    (h, first_line, first_sym)
}

fn collect_rust_ast_cached(root: &Path, include_p10_backlog: bool) -> Vec<Finding> {
    ais_core::ast_queries::scan_workspace_rust_ast_cached(root, include_p10_backlog)
}

struct WorkspaceScanSummary {
    metrics: ais_core::metrics::QualityMetricsReport,
    rust_health: ais_core::RustHealthReport,
    taint_count: usize,
}

fn collect_workspace_findings_with_summary(root: &Path) -> (Vec<Finding>, WorkspaceScanSummary) {
    let mut findings = Vec::new();
    let (_graph, taint_findings) = ais_core::scan_taint_violations(root);
    let taint_count = taint_findings.len();
    findings.extend(taint_findings);

    let struct_report = ais_core::scan_codebase_structure(root);
    findings.extend(struct_report.findings);
    findings.extend(ais_core::scan_entity_isolation(root));
    findings.extend(ais_core::scan_workspace_boundaries(root));
    findings.extend(collect_rust_ast_cached(root, true));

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
    let is_fc_pallet = ais_core::pallets::is_pallet_active(root, ais_core::PalletKind::FreshCredit);
    let is_vendored_ais_metric = |path: &Path| -> bool {
        if !is_fc_pallet {
            return false;
        }
        let rel = path.strip_prefix(root).unwrap_or(path);
        let norm = rel.to_string_lossy().replace('\\', "/");
        norm.starts_with("crates/ais-") || norm.contains("/crates/ais-")
    };
    let metrics = scan_codebase_metrics(root);
    for f in &metrics.files_above_ccn_goal {
        if is_vendored_ais_metric(&f.path) {
            continue;
        }
        let abs = if f.path.is_absolute() {
            f.path.clone()
        } else {
            root.join(&f.path)
        };
        let (hint, top_line, top_sym) = std::fs::read_to_string(&abs)
            .ok()
            .map(|raw| top_complex_prod_functions(&abs, &raw))
            .unwrap_or((None, 1, None));
        let sym_note = top_sym
            .as_deref()
            .map_or_else(String::new, |s| format!(" (fn `{s}`)"));
        // Stratify mild complexity (CCN <= 18) below functional/security/singleton defects.
        let sev = if f.ccn > 18 {
            ais_core::Severity::Medium
        } else {
            ais_core::Severity::Low
        };
        let mut finding = Finding::new(
            "METRIC-CCN-001",
            sev,
            format!(
                "High cyclomatic complexity ({} CCN > 10) in {}{}",
                f.ccn,
                f.path.display(),
                sym_note
            ),
            f.path.clone(),
            top_line,
        );
        finding.hint = hint;
        findings.push(finding);
    }
    for f in &metrics.files_below_mi_goal {
        if is_vendored_ais_metric(&f.path) {
            continue;
        }
        let abs = if f.path.is_absolute() {
            f.path.clone()
        } else {
            root.join(&f.path)
        };
        let (hint, top_line, top_sym) = std::fs::read_to_string(&abs)
            .ok()
            .map(|raw| top_complex_prod_functions(&abs, &raw))
            .unwrap_or((None, 1, None));
        let sym_note = top_sym
            .as_deref()
            .map_or_else(String::new, |s| format!(" (fn `{s}`)"));
        // Stratify mild maintainability dips (65 <= MI < 80) below functional/security/singleton defects.
        let sev = if f.mi < 65.0 {
            ais_core::Severity::Medium
        } else {
            ais_core::Severity::Low
        };
        let mut finding = Finding::new(
            "METRIC-MI-001",
            sev,
            format!(
                "Low maintainability index ({:.1} MI < 80) in {}{}",
                f.mi,
                f.path.display(),
                sym_note
            ),
            f.path.clone(),
            top_line,
        );
        finding.hint = hint;
        findings.push(finding);
    }
    ais_core::rank_findings_by_risk(&mut findings);
    (
        findings,
        WorkspaceScanSummary {
            metrics,
            rust_health,
            taint_count,
        },
    )
}

#[allow(dead_code)]
fn collect_workspace_findings(root: &Path) -> Vec<Finding> {
    collect_workspace_findings_with_summary(root).0
}

fn run_ratchet(root: &Path, ci: bool, update: bool, json_mode: bool) -> ExitCode {
    let valid_root = if root.join("Cargo.toml").exists() {
        root.to_path_buf()
    } else {
        ais_core::structure::find_workspace_root(root)
    };

    if !json_mode && valid_root.join("xtask/Cargo.toml").exists() {
        let mut cmd = Command::new(resolve_cargo_bin());
        cmd.args(["xtask", "ratchet"]).current_dir(&valid_root);
        if ci {
            cmd.arg("--ci");
        }
        if update {
            cmd.arg("--update");
        }
        return match cmd.status() {
            Ok(status) => {
                if status.success() {
                    if update {
                        let _ = Command::new(resolve_cargo_bin())
                            .args(["xtask", "report"])
                            .current_dir(&valid_root)
                            .status();
                    }
                    ExitCode::SUCCESS
                } else {
                    ExitCode::FAILURE
                }
            }
            Err(e) => {
                eprintln!("Failed to execute cargo xtask ratchet: {}", e);
                ExitCode::FAILURE
            }
        };
    }

    let metrics = scan_codebase_metrics(&valid_root);
    let rust_health = ais_core::analyze_workspace_rust_health(&valid_root, 0);
    let (_g, taint_findings) = ais_core::scan_taint_violations(&valid_root);
    let mut current = std::collections::BTreeMap::new();
    current.insert("maintainability_index_avg".to_string(), metrics.avg_mi);
    current.insert("maintainability_index_min".to_string(), metrics.min_mi);
    current.insert("complexity_ccn_max".to_string(), metrics.max_ccn as f64);
    current.insert("complexity_ccn_avg".to_string(), metrics.avg_ccn);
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
        for ev in &evals {
            println!(
                "  {:<28} curr={:<8.2} base={:<8.2} goal={:<8.2} [{}]",
                ev.name, ev.current, ev.baseline, ev.goal, ev.status
            );
        }
    }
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
    println!("║   AIS CLOSED-LOOP AUTONOMOUS HEALER (GEMINI 4 CARBON / HELIUM)   ║");
    println!("╚══════════════════════════════════════════════════════════════════╝\n");

    let config = HealConfig {
        dry_run: !apply,
        auto_verify: true,
        auto_commit,
        sandbox_branch: sandbox,
        batch_filter: batch,
        rule_filter: rule,
        limit,
        default_model: "gemini-4-carbon",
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
    collect_rust_ast_cached(root, false)
}

fn run_scan(root: &Path, json: bool, sync_docs: bool, fast: bool) -> ExitCode {
    let report = scan_codebase_metrics(root);
    let gates = scan_cmd::evaluate_quality_gates(root, &report);
    if json {
        let rustfmt_ok = scan_cmd::check_rustfmt(root, true);
        let struct_report = ais_core::scan_codebase_structure(root);
        let mut scan_data = scan_cmd::collect_json_scan_data(
            root,
            &report,
            &gates,
            rustfmt_ok,
            &struct_report.findings,
            struct_report.total_violations,
        );
        let ok = scan_data.core_ok && rustfmt_ok;
        scan_data.payload["status"] = serde_json::json!(if ok { "ok" } else { "fail" });
        println!("{}", scan_data.payload);
        return if ok {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }
    scan_cmd::run_human_scan(root, sync_docs, fast, &report, &gates)
}

mod scan_cmd {
    use super::{collect_standalone_ast_findings, resolve_cargo_bin};
    use ais_core::{
        analyze_mutation_coverage, analyze_workspace_churn, analyze_workspace_rust_health,
        audit_rule_overlap_matrix, coverage_bleed, pallets, scan_codebase_structure,
        scan_entity_isolation, scan_taint_violations, scan_workspace_boundaries,
        scan_workspace_semantic_duplicates, Finding, QualityMetricsReport, RustHealthReport,
        Severity, StructureScanReport,
    };
    use std::path::{Path, PathBuf};
    use std::process::{Command, ExitCode, Stdio};

    pub(super) struct QualityGateStatus {
        manifest_err: Option<String>,
        quality_gates_ok: bool,
    }

    pub(super) struct JsonScanData {
        pub(super) core_ok: bool,
        pub(super) payload: serde_json::Value,
    }

    fn check_quality_thresholds(
        q: &pallets::QualityGatesConfig,
        report: &QualityMetricsReport,
    ) -> bool {
        let avg_mi_ok = q
            .min_maintainability_index
            .is_none_or(|min_mi| report.avg_mi >= min_mi);
        let avg_ccn_ok = q
            .max_cyclomatic_complexity
            .is_none_or(|max_ccn| report.avg_ccn <= max_ccn);
        let min_mi_ok = q
            .min_file_maintainability_index
            .is_none_or(|min_f| report.min_mi >= min_f);
        let max_ccn_ok = q
            .max_file_cyclomatic_complexity
            .is_none_or(|max_f| report.max_ccn <= max_f);
        [avg_mi_ok, avg_ccn_ok, min_mi_ok, max_ccn_ok]
            .into_iter()
            .all(|ok| ok)
    }

    pub(super) fn evaluate_quality_gates(
        root: &Path,
        report: &QualityMetricsReport,
    ) -> QualityGateStatus {
        let manifest_res = pallets::load_manifest_checked(root);
        let manifest_err = manifest_res.as_ref().err().cloned();
        let manifest = manifest_res.unwrap_or_default();
        let thresholds_ok = manifest
            .quality_gates
            .as_ref()
            .is_none_or(|q| check_quality_thresholds(q, report));
        QualityGateStatus {
            quality_gates_ok: manifest_err.is_none() && thresholds_ok,
            manifest_err,
        }
    }

    pub(super) fn check_rustfmt(root: &Path, quiet: bool) -> bool {
        if !root.join("Cargo.toml").exists() {
            return true;
        }
        if !quiet {
            print!("  • Code Formatting (rustfmt)... ");
        }
        let mut cmd = Command::new(resolve_cargo_bin());
        cmd.args(["fmt", "--all", "--", "--check"])
            .current_dir(root);
        if quiet {
            cmd.stdout(Stdio::null()).stderr(Stdio::null());
        }
        let ok = cmd.status().map(|s| s.success()).unwrap_or(false);
        if !quiet {
            let status = if ok {
                "✅ PASS"
            } else {
                "❌ FAIL (formatting diffs detected, run `cargo fmt --all`)"
            };
            println!("{status}");
        }
        ok
    }

    fn collect_bleed_findings(root: &Path) -> Vec<Finding> {
        coverage_bleed::evaluate_construct_coverage(root)
            .findings
            .into_iter()
            .map(|f| {
                Finding::new(
                    f.rule_code,
                    Severity::High,
                    f.description,
                    f.file_path,
                    f.line_number,
                )
            })
            .collect()
    }
    fn collect_json_findings(
        report: &QualityMetricsReport,
        rustfmt_ok: bool,
        gates: &QualityGateStatus,
        groups: &[&[Finding]],
    ) -> Vec<Finding> {
        let mut all_findings = Vec::new();
        if !rustfmt_ok {
            all_findings.push(Finding::new(
                "RUST-FMT-001",
                Severity::High,
                "Workspace formatting diffs detected; run `cargo fmt --all`",
                PathBuf::from("Cargo.toml"),
                1,
            ));
        }
        if let Some(err) = &gates.manifest_err {
            all_findings.push(Finding::new(
                "AIS-MANIFEST-PARSE-001",
                Severity::Critical,
                err.clone(),
                PathBuf::from("ais.yaml"),
                1,
            ));
        }
        if !gates.quality_gates_ok {
            all_findings.push(Finding::new(
                "METRIC-GATE-001",
                Severity::High,
                format!(
                    "Quality gate failed (avg_mi={:.1}, avg_ccn={:.1}, min_mi={:.1}, max_ccn={})",
                    report.avg_mi, report.avg_ccn, report.min_mi, report.max_ccn
                ),
                PathBuf::from("ais.yaml"),
                1,
            ));
        }
        for group in groups {
            all_findings.extend_from_slice(group);
        }
        all_findings
    }
    pub(super) fn collect_json_scan_data(
        root: &Path,
        report: &QualityMetricsReport,
        gates: &QualityGateStatus,
        rustfmt_ok: bool,
        struct_findings: &[Finding],
        structural_violations: usize,
    ) -> JsonScanData {
        let rust_health = analyze_workspace_rust_health(root, 0);
        let ast_findings = collect_standalone_ast_findings(root);
        let (_g, taint_findings) = scan_taint_violations(root);
        let ent_findings = scan_entity_isolation(root);
        let bnd_findings = scan_workspace_boundaries(root);
        let bleed_findings = collect_bleed_findings(root);
        let groups: [&[Finding]; 6] = [
            &ast_findings,
            &taint_findings,
            &ent_findings,
            &bnd_findings,
            &bleed_findings,
            struct_findings,
        ];
        let all_findings = collect_json_findings(report, rustfmt_ok, gates, &groups);
        let core_ok = [
            rust_health.production_unwraps == 0,
            ast_findings.is_empty(),
            gates.manifest_err.is_none(),
            taint_findings.is_empty(),
            ent_findings.is_empty(),
            bnd_findings.is_empty(),
            bleed_findings.is_empty(),
            structural_violations == 0,
            gates.quality_gates_ok,
        ]
        .into_iter()
        .all(|pass| pass);
        let payload = serde_json::json!({
            "status": "fail",
            "files_scanned": report.files_scanned,
            "total_loc": report.total_loc,
            "avg_ccn": (report.avg_ccn * 10.0).round() / 10.0,
            "max_ccn": report.max_ccn,
            "avg_mi": (report.avg_mi * 10.0).round() / 10.0,
            "min_mi": (report.min_mi * 10.0).round() / 10.0,
            "rustfmt_ok": rustfmt_ok,
            "quality_gates_ok": gates.quality_gates_ok,
            "production_unwraps": rust_health.production_unwraps,
            "ast_violations": ast_findings.len(),
            "taint_findings": taint_findings.len(),
            "entity_violations": ent_findings.len(),
            "boundary_violations": bnd_findings.len(),
            "bleed_violations": bleed_findings.len(),
            "structural_violations": structural_violations,
            "findings": all_findings,
        });
        JsonScanData { core_ok, payload }
    }

    fn print_scan_header(report: &QualityMetricsReport) {
        println!("╔══════════════════════════════════════════════════════════════════╗");
        println!("║   AIS INCREMENTAL CODEBASE & ARCHITECTURAL SCANNER               ║");
        println!("╚══════════════════════════════════════════════════════════════════╝\n");
        println!("Files Scanned:          {}", report.files_scanned);
        println!("Total Lines of Code:    {}", report.total_loc);
        println!("Average Complexity:     {:.1} CCN", report.avg_ccn);
        println!("Average Maintainability:{:.1} / 100", report.avg_mi);
        println!("\n🔍 Running AIS Code Quality & Compliance Gates...");
    }

    fn prebuilt_xtask_is_fresh(root: &Path, bin: &Path) -> bool {
        let Ok(bin_mtime) = std::fs::metadata(bin).and_then(|m| m.modified()) else {
            return false;
        };
        if let Ok(m) = std::fs::metadata(root.join("xtask/Cargo.toml")).and_then(|m| m.modified()) {
            if m > bin_mtime {
                return false;
            }
        }
        if let Ok(entries) = std::fs::read_dir(root.join("xtask/src")) {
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

    fn run_xtask_cmd(root: &Path, args: &[&str]) -> bool {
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
        Command::new(resolve_cargo_bin())
            .arg("xtask")
            .args(args)
            .env("CARGO_TARGET_DIR", root.join(".ais/xtask-target"))
            .current_dir(root)
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
    fn report_ast_gate(
        label: &str,
        ast_ok: bool,
        rust_health: &RustHealthReport,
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

    fn run_xtask_primary_gates(
        root: &Path,
        ast_ok: bool,
        rust_health: &RustHealthReport,
        ast_findings: &[Finding],
    ) -> (bool, bool, bool) {
        // Check 2: Architecture, Security & Design Compliance
        print!("  • Architecture & Frontend Compliance... ");
        let comp_ok = run_xtask_cmd(root, &["compliance", "--tier=all"]);
        // Check 3: 14 Comprehensive Quality Dimensions
        print!("  • 14 Comprehensive Quality Dimensions... ");
        let audit_ok = run_xtask_cmd(root, &["audit-proprietary", "--fast"]);
        // Check 4: Power of Ten Safety-Critical Invariants
        print!("  • Power of Ten Safety-Critical Invariants (POT)... ");
        let xtask_pot_ok = run_xtask_cmd(root, &["pot"]);
        report_ast_gate(
            "Rust Health & Declarative AST Gate",
            ast_ok,
            rust_health,
            ast_findings,
        );
        (comp_ok, audit_ok, xtask_pot_ok && ast_ok)
    }
    fn run_primary_gates(root: &Path, has_xtask: bool) -> (bool, bool, bool) {
        let rust_health = analyze_workspace_rust_health(root, 0);
        let ast_findings = collect_standalone_ast_findings(root);
        let ast_ok = rust_health.production_unwraps == 0 && ast_findings.is_empty();
        if has_xtask {
            return run_xtask_primary_gates(root, ast_ok, &rust_health, &ast_findings);
        }
        report_ast_gate(
            "Standalone Rust Health & AST Gate",
            ast_ok,
            &rust_health,
            &ast_findings,
        );
        (true, true, ast_ok)
    }

    // Check 5: Inter-Procedural Semantic Callgraph & Taint-Flow Analysis
    fn run_taint_gate(root: &Path) -> bool {
        print!("  • Semantic Callgraph & Taint Flow (TAINT)... ");
        let (_graph, taint_findings) = scan_taint_violations(root);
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

    // Check 6: Rule Contradiction Reconciler & Precedence Matrix
    fn run_reconcile_gate(root: &Path, has_xtask: bool) -> bool {
        if has_xtask {
            print!("  • Rule Contradiction Reconciler & Harmony Matrix... ");
            return run_xtask_cmd(root, &["reconcile"]);
        }
        let overlaps = audit_rule_overlap_matrix();
        let status = if overlaps.is_empty() {
            "✅ PASS (0 overlapping rule triggers)"
        } else {
            "⚠️  OVERLAP DETECTED"
        };
        println!("  • Rule Overlap Matrix (Standalone)... {status}");
        overlaps.is_empty()
    }

    // Check 7: Semantic Deduplication & MinHash LSH Clones
    fn run_dedup_check(root: &Path) {
        print!("  • Semantic Deduplication & MinHash LSH Clones... ");
        let clusters = scan_workspace_semantic_duplicates(root, 95.0);
        if clusters.is_empty() {
            println!("✅ PASS (0 high-similarity clone clusters detected)");
            return;
        }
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

    // Check 8: AST Mutation Testing Efficacy
    fn run_mutation_check(root: &Path) {
        print!("  • AST Mutation Testing Efficacy Gate... ");
        let mutation_report = analyze_mutation_coverage(root);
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

    // Check 9: Empirical Code Churn & Hazard Engine
    fn run_churn_check(root: &Path) {
        print!("  • Empirical Code Churn & Hazard Engine... ");
        let churn_report = analyze_workspace_churn(root, 30);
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
    }

    // Check 10: Codebase Structure & Root Hygiene Guard
    fn run_structure_check(root: &Path) -> StructureScanReport {
        print!("  • Codebase Structure & Root Hygiene Guard... ");
        let struct_report = scan_codebase_structure(root);
        if struct_report.total_violations == 0 {
            println!("✅ PASS (Workspace root & data isolation clean)");
            return struct_report;
        }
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
        struct_report
    }

    fn run_doc_sync_step(root: &Path, subcmd: &str, label: &str, warn_msg: &str) {
        print!("  • {label}... ");
        let status = Command::new(resolve_cargo_bin())
            .args(["xtask", subcmd])
            .current_dir(root)
            .status();
        if status.map(|s| s.success()).unwrap_or(false) {
            println!("✅ SYNCHRONIZED");
        } else {
            println!("⚠️  WARNING ({warn_msg})");
        }
    }

    fn sync_workspace_docs(root: &Path) {
        println!("\n📝 Synchronizing Codebase Documentation & Living Backlog...");
        run_doc_sync_step(
            root,
            "harvest-backlog",
            "Updating docs/BACKLOG.md (RICE & Financial Debt Ledger)",
            "failed to harvest backlog",
        );
        run_doc_sync_step(
            root,
            "report",
            "Updating audit/compliance-executive-summary.md & telemetry",
            "failed to generate executive report",
        );
    }

    fn report_violation_blockers(root: &Path, struct_report: &StructureScanReport) -> bool {
        let ent_findings = scan_entity_isolation(root);
        let bnd_findings = scan_workspace_boundaries(root);
        let bleed_findings = collect_bleed_findings(root);
        let has_blockers = [
            !ent_findings.is_empty(),
            !bnd_findings.is_empty(),
            !bleed_findings.is_empty(),
            struct_report.total_violations > 0,
        ]
        .into_iter()
        .any(|flag| flag);
        if !has_blockers {
            return false;
        }
        eprintln!(
            "\n🛑 AIS SCAN FAILED: {} entity-isolation, {} boundary, {} bleed, {} structure violation(s):",
            ent_findings.len(),
            bnd_findings.len(),
            bleed_findings.len(),
            struct_report.total_violations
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
        true
    }
    fn finalize_scan(
        all_ok: bool,
        report: &QualityMetricsReport,
        quality_gates_ok: bool,
    ) -> ExitCode {
        if all_ok {
            println!(
                "\n✅ Incremental AST & compliance scan completed with zero regression blocks."
            );
            return ExitCode::SUCCESS;
        }
        if !quality_gates_ok {
            eprintln!(
                "  • Quality Gates (ais.yaml)... ❌ FAIL (min_mi={:.1}, max_ccn={})",
                report.min_mi, report.max_ccn
            );
        }
        eprintln!("\n🛑 AIS SCAN FAILED: Violations detected across quality dimensions.");
        ExitCode::FAILURE
    }

    pub(super) fn run_human_scan(
        root: &Path,
        sync_docs: bool,
        fast: bool,
        report: &QualityMetricsReport,
        gates: &QualityGateStatus,
    ) -> ExitCode {
        print_scan_header(report);
        let has_xtask = !fast && root.join("xtask/Cargo.toml").exists();
        let fmt_ok = check_rustfmt(root, false);
        let (comp_ok, audit_ok, pot_ok) = run_primary_gates(root, has_xtask);
        let taint_ok = run_taint_gate(root);
        let recon_ok = run_reconcile_gate(root, has_xtask);
        if !fast {
            run_dedup_check(root);
            run_mutation_check(root);
            run_churn_check(root);
        }
        let struct_report = run_structure_check(root);
        if sync_docs && has_xtask {
            sync_workspace_docs(root);
        }
        if report_violation_blockers(root, &struct_report) {
            return ExitCode::FAILURE;
        }
        let all_ok = [
            fmt_ok,
            comp_ok,
            audit_ok,
            pot_ok,
            taint_ok,
            recon_ok,
            gates.quality_gates_ok,
        ]
        .into_iter()
        .all(|ok| ok);
        finalize_scan(all_ok, report, gates.quality_gates_ok)
    }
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

fn collect_ratchet_regression_findings_with_summary(
    root: &Path,
    summary: &WorkspaceScanSummary,
) -> Vec<Finding> {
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
    let metrics = &summary.metrics;
    let rust_health = &summary.rust_health;
    let mut current = std::collections::BTreeMap::new();
    current.insert("maintainability_index_avg".to_string(), metrics.avg_mi);
    current.insert("maintainability_index_min".to_string(), metrics.min_mi);
    current.insert("complexity_ccn_max".to_string(), metrics.max_ccn as f64);
    current.insert("complexity_ccn_avg".to_string(), metrics.avg_ccn);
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
        summary.taint_count as f64,
    );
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

fn collect_ratchet_regression_findings(root: &Path) -> Vec<Finding> {
    let summary = WorkspaceScanSummary {
        metrics: scan_codebase_metrics(root),
        rust_health: ais_core::analyze_workspace_rust_health(root, 0),
        taint_count: ais_core::scan_taint_violations(root).1.len(),
    };
    collect_ratchet_regression_findings_with_summary(root, &summary)
}

fn build_backlog_assessments(root: &Path, limit: usize) -> Vec<ais_core::RiskAssessment> {
    let (mut findings, summary) = collect_workspace_findings_with_summary(root);
    for bf in ais_core::coverage_bleed::evaluate_construct_coverage(root).findings {
        findings.push(Finding::new(
            bf.rule_code,
            ais_core::Severity::High,
            bf.description,
            bf.file_path,
            bf.line_number,
        ));
    }
    let hotspots = ais_core::analyze_workspace_hotspots(root, 60);
    for h in hotspots
        .top_hotspots
        .iter()
        .filter(|h| h.is_critical_hotspot)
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
    for g in &gaps.top_gaps {
        let gp = g.path.to_string_lossy();
        if gp.ends_with(".sh") && g.commit_count == 0 {
            continue;
        }
        let sev = if g.gap_score >= 40.0 {
            ais_core::Severity::Medium
        } else {
            ais_core::Severity::Low
        };
        findings.push(Finding::new(
            "TEST-GAP-001",
            sev,
            format!(
                "High-churn untested production file (gap_score={:.1}, churn={}, loc={})",
                g.gap_score, g.commit_count, g.loc
            ),
            g.path.clone(),
            1,
        ));
    }
    let (_, flame_findings) = ais_core::analyze_repo_flame_profile(root, 3.0, 15);
    findings.extend(flame_findings);
    let telemetry_jsonl = root.join(".ais/telemetry.jsonl");
    if telemetry_jsonl.is_file() {
        let rep = ingest_telemetry_file(&telemetry_jsonl);
        // Never allow stale/static OPP-* or METRIC-* lines persisted in .ais/telemetry.jsonl
        // to shadow live WorkspaceSourceIndex scans or survive sandbox --verify-resolved.
        findings.extend(
            rep.findings.into_iter().filter(|f| {
                !f.rule_code.starts_with("OPP-") && !f.rule_code.starts_with("METRIC-")
            }),
        );
    }
    findings.extend(collect_ratchet_regression_findings_with_summary(
        root, &summary,
    ));
    let hw_rep = ais_core::hw_sense::scan_hardware_alignment(root);
    findings.extend(hw_rep.findings);
    let ui_rep = ais_core::ui_closure::run_ui_closure_audit(root);
    findings.extend(ui_rep.findings);
    findings.extend(ais_core::tech_stack::scan_vendor_and_tech_stack(root));
    let opps = ais_core::opportunities::scan_all_workspace_opportunities(root);
    for opp in &opps.top_opportunities {
        let sev = if opp.signal_code == "OPP-UX-MICROCOPY" {
            ais_core::Severity::Info
        } else if opp.roi.priority_tier.contains("P1")
            || opp.roi.priority_tier.contains("Immediate")
        {
            ais_core::Severity::High
        } else if matches!(
            opp.signal_code.as_str(),
            "OPP-HTTP-CLIENT-SINGLETON"
                | "OPP-LOCK-CONTENTION-CACHE"
                | "OPP-ARCH-CLONE"
                | "OPP-STYLE-CANON"
                | "OPP-SQLITE-PARTIAL-PARAM"
                | "OPP-SHM-UNBOUNDED-STAGE"
                | "OPP-ASYNC-WATERFALL"
                | "OPP-ASYNC-PURE"
                | "OPP-COHESION-SPLIT"
                | "OPP-SCHEMA-DEDUP"
        ) || opp.roi.priority_tier.contains("P2")
            || opp.roi.priority_tier.contains("High")
        {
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

    let is_fc_pallet = ais_core::pallets::is_pallet_active(root, ais_core::PalletKind::FreshCredit);
    let mut seen_backlog_keys = std::collections::HashSet::new();
    findings.retain(|f| {
        let rel = f
            .file
            .strip_prefix(root)
            .unwrap_or(&f.file)
            .to_string_lossy()
            .replace('\\', "/");
        let is_frozen_eval = rel.starts_with("crates/autoresearch-harness/")
            || rel.starts_with("crates/agent-harness/")
            || rel.ends_with("crates/ais-core/src/autoresearch_holdout.rs");
        let is_vendored_ais =
            is_fc_pallet && (rel.starts_with("crates/ais-") || rel.contains("/crates/ais-"));
        let is_refactor_nag = f.rule_code.starts_with("METRIC-")
            || f.rule_code == "P10-FN-SIZE-004"
            || f.rule_code == "TEST-GAP-001"
            || f.rule_code == "HOTSPOT-CRITICAL-001"
            || f.rule_code.starts_with("OPP-");
        if (is_frozen_eval || is_vendored_ais) && is_refactor_nag {
            return false;
        }
        seen_backlog_keys.insert((f.rule_code.clone(), f.file.clone(), f.line))
    });
    let onto_meta = ais_core::ontology::load_published_rice_metadata_index(root);
    let raw_assessments: Vec<_> = findings
        .iter()
        .map(|f| {
            let rel_key = f
                .file
                .strip_prefix(root)
                .unwrap_or(&f.file)
                .to_string_lossy()
                .replace('\\', "/");
            let meta = onto_meta.get(&rel_key).or_else(|| {
                onto_meta
                    .iter()
                    .find(|(k, _)| rel_key.ends_with(k.as_str()))
                    .map(|(_, v)| v)
            });
            ais_core::evaluate_risk_with_ontology(f, meta)
        })
        .collect();
    let mut assessments =
        ais_core::dedup_and_rank_assessments_for_root(Some(root), raw_assessments);
    assessments.truncate(limit.max(1));
    assessments
}

fn run_ontology_cmd(root: &Path, action: OntologyCmd) -> ExitCode {
    match action {
        OntologyCmd::Domains { json } => {
            let domains = ais_core::ontology::list_domains(root);
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({ "domains": domains }))
                        .unwrap_or_else(|_| "{}".into())
                );
            } else {
                for d in domains {
                    println!("{} ({}) — {}", d.id, d.pallet_kind, d.subtitle);
                }
            }
            ExitCode::SUCCESS
        }
        OntologyCmd::Search { query, limit, json } => {
            let hits = ais_core::ontology::search_ontology(root, &query, limit, None);
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(
                        &serde_json::json!({ "results": hits, "count": hits.len() })
                    )
                    .unwrap_or_else(|_| "{}".into())
                );
            } else {
                for h in hits {
                    println!(
                        "[{}|{}] {} ({:.1}): {}",
                        h.kind, h.state, h.title, h.score, h.summary
                    );
                }
            }
            ExitCode::SUCCESS
        }
        OntologyCmd::Asset {
            asset_type,
            asset_id,
            json,
        } => {
            let val = ais_core::ontology::get_asset_info(root, &asset_type, &asset_id);
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&val).unwrap_or_else(|_| "{}".into())
                );
            } else {
                println!("{val}");
            }
            ExitCode::SUCCESS
        }
        OntologyCmd::CreateDraft {
            domain,
            title,
            content,
            asset,
        } => {
            let links = if asset.trim().is_empty() {
                Vec::new()
            } else {
                vec![ais_core::ontology::AssetLink {
                    asset_type: "url".into(),
                    asset_id: format!("file://{}", asset.trim()),
                    category: "SOURCE".into(),
                }]
            };
            match ais_core::ontology::create_draft_page(
                root,
                &domain,
                &title,
                "",
                &content,
                Vec::new(),
                links,
            ) {
                Ok(p) => {
                    println!("Created DRAFT ontology page: {}", p.name);
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        OntologyCmd::Promote { page } => {
            match ais_core::ontology::promote_page_published(root, &page) {
                Ok(p) => {
                    println!("Promoted ontology page to PUBLISHED: {}", p.name);
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        OntologyCmd::Export { format } => {
            let _ = format;
            println!("{}", ais_core::ontology::export_turtle(root));
            ExitCode::SUCCESS
        }
    }
}

fn run_self_monitor(root: &Path, json_mode: bool) -> ExitCode {
    let t0 = std::time::Instant::now();
    let doc = ais_core::doctor::run_ais_doctor_diagnostics(root);
    let failed_dtcs = doc.dtcs.iter().filter(|d| d.tripped).count();
    let scan_fast_ms = t0.elapsed().as_millis() as u64;
    let domains = ais_core::ontology::list_domains(root).len();
    let pages = ais_core::ontology::list_pages(root).len();
    let tel_lines = std::fs::read_to_string(root.join(".ais/telemetry.jsonl"))
        .map(|s| s.lines().filter(|l| !l.trim().is_empty()).count())
        .unwrap_or(0);
    let entries = ais_core::attribution::load_eval_ledger_entries(root);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let attr = ais_core::attribution::compute_ais_attribution_report(root, &entries, now);
    let lift_reg = entries.len() >= 10 && attr.pass_rate_with_ais < attr.pass_rate_raw;
    let rep = ais_core::attribution::AisSelfMonitorReport {
        healthy: failed_dtcs == 0 && !lift_reg,
        engine_merkle_hex: ais_core::AIS_SOURCE_MERKLE_HEX.to_string(),
        failed_dtcs,
        scan_fast_ms,
        ontology_domains: domains,
        ontology_pages: pages,
        telemetry_lines: tel_lines,
        lift_regression_detected: lift_reg,
        notes: vec![
            format!("merkle={}", ais_core::AIS_SOURCE_MERKLE_HEX),
            format!("ontology_published_pages={}", attr.ontology_pages_published),
        ],
    };
    if json_mode {
        println!(
            "{}",
            serde_json::to_string_pretty(&rep).unwrap_or_else(|_| "{}".into())
        );
    } else {
        println!(
            "AIS Self-Monitor: healthy={} failed_dtcs={} check_ms={} domains={} pages={} telemetry_lines={} lift_reg={}",
            rep.healthy,
            rep.failed_dtcs,
            rep.scan_fast_ms,
            rep.ontology_domains,
            rep.ontology_pages,
            rep.telemetry_lines,
            rep.lift_regression_detected
        );
    }
    if rep.healthy {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn run_attribution_cmd(root: &Path, ledger: Option<&Path>, json_mode: bool) -> ExitCode {
    let entries = if let Some(p) = ledger {
        std::fs::read_to_string(p)
            .unwrap_or_default()
            .lines()
            .filter(|l| !l.trim().is_empty())
            .filter_map(|l| {
                serde_json::from_str::<ais_core::attribution::AisEvalLedgerEntry>(l.trim()).ok()
            })
            .collect()
    } else {
        ais_core::attribution::load_eval_ledger_entries(root)
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let rep = ais_core::attribution::compute_ais_attribution_report(root, &entries, now);
    if json_mode {
        println!(
            "{}",
            serde_json::to_string_pretty(&rep).unwrap_or_else(|_| "{}".into())
        );
    } else {
        println!(
            "AIS Attribution (n={}): pass_raw={:.1}% -> pass_with_ais={:.1}% (lift={:+.1}%) | silent_escape={:.1}%->{:.1}% | tok/pass={:.0}->{:.0}",
            rep.sample_size_tasks,
            rep.pass_rate_raw * 100.0,
            rep.pass_rate_with_ais * 100.0,
            rep.relative_lift_pct,
            rep.silent_escape_rate_raw * 100.0,
            rep.silent_escape_rate_with_ais * 100.0,
            rep.tokens_per_pass_raw,
            rep.tokens_per_pass_with_ais
        );
    }
    ExitCode::SUCCESS
}

fn load_ops_input(
    enclave: &str,
    input: Option<&Path>,
) -> Result<ais_core::EnclaveOpsInput, String> {
    if let Some(p) = input {
        let raw = std::fs::read_to_string(p).map_err(|e| format!("read {}: {e}", p.display()))?;
        let mut parsed: ais_core::EnclaveOpsInput =
            serde_json::from_str(&raw).map_err(|e| format!("parse ops input json: {e}"))?;
        if parsed.enclave_id.trim().is_empty() {
            parsed.enclave_id = enclave.to_string();
        }
        return Ok(parsed);
    }
    Ok(ais_core::EnclaveOpsInput {
        enclave_id: enclave.to_string(),
        enclave_kind: ais_core::EnclaveKind::ColdSatellite,
        watermark_sha256: String::new(),
        prev_watermark_sha256: None,
        upstream_cascade_slugs: Default::default(),
        candidates: Vec::new(),
    })
}

fn run_ops_backlog_cmd(
    enclave: &str,
    input: Option<&Path>,
    limit: usize,
    converge: bool,
    json_mode: bool,
) -> ExitCode {
    let eff_limit = if converge { 1 } else { limit.max(1) };
    match load_ops_input(enclave, input) {
        Ok(inp) => {
            let rep = ais_core::evaluate_enclave_ops_backlog(&inp, eff_limit);
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rep).unwrap_or_else(|_| "{}".into())
                );
            } else {
                println!(
                    "AIS OpsBacklog [{}]: status={} wake_satellite={} admitted={} skipped_terminal={} violations={}",
                    rep.enclave_id,
                    rep.status,
                    rep.wake_satellite,
                    rep.admitted_items.len(),
                    rep.skipped_terminal_count,
                    rep.violations.len()
                );
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("ops-backlog error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run_ops_verify_cmd(input: &Path, json_mode: bool) -> ExitCode {
    match load_ops_input("", Some(input)) {
        Ok(inp) => {
            let rep = ais_core::evaluate_enclave_ops_backlog(&inp, 0);
            let ok = rep.violations.is_empty();
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rep).unwrap_or_else(|_| "{}".into())
                );
            } else {
                println!(
                    "AIS OpsVerify [{}]: ok={} violations={} admitted={}",
                    rep.enclave_id,
                    ok,
                    rep.violations.len(),
                    rep.admitted_items.len()
                );
            }
            if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(e) => {
            eprintln!("ops-verify error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run_hw_optimize_cmd(verify_calibration: bool, json_mode: bool) -> ExitCode {
    let cal_res = ais_core::hw_twin::verify_empirical_calibration();
    if verify_calibration {
        match &cal_res {
            Ok(anchors) => {
                if !json_mode {
                    println!("✅ Empirical Calibration Gate PASSED (<=15% error):");
                    for a in anchors {
                        println!(
                            "  • {:<26} measured={:<7.2} sim={:<7.2} err={:.2}%",
                            a.anchor_label, a.measured, a.simulated, a.rel_error_pct
                        );
                    }
                }
            }
            Err(e) => {
                eprintln!("❌ {e}");
                return ExitCode::FAILURE;
            }
        }
    }
    let spec = ais_core::hw_twin::ChassisHardwareSpec::default();
    let matrix: Vec<ais_core::hw_twin::HardwareSimReport> =
        ais_core::hw_twin::default_three_epoch_matrix()
            .iter()
            .map(|c| ais_core::hw_twin::simulate_chassis_config(&spec, c))
            .collect();
    let pareto = ais_core::hw_twin::optimize_pareto_frontier(&spec);
    if json_mode {
        let val = serde_json::json!({
            "calibration": cal_res.ok(),
            "three_epoch_matrix": matrix,
            "pareto_top": pareto.into_iter().take(5).collect::<Vec<_>>(),
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&val).unwrap_or_else(|_| "{}".into())
        );
    } else {
        println!("\n=== AIS DETERMINISTIC CHASSIS DIGITAL TWIN (3-EPOCH ROOFLINE) ===");
        for r in &matrix {
            println!(
                "  • {:<30} | {:<23} | {:>5.1} tok/s | load={:>4.1}s | spill={:>3.0}% | P0_DB={:>4.0}MB/s | sys1={:>6.1}ms | ok={}",
                r.label,
                r.epoch,
                r.steady_decode_tps,
                r.cold_load_secs,
                r.host_spillover_ratio * 100.0,
                r.p0_db_reserved_mbps,
                r.systemone_triage_ms_steady,
                r.feasible
            );
        }
        if let Some(best) = pareto.first() {
            println!(
                "\n🏆 Pareto Winner: {} ({:.2} patches/min, {:.1} tok/s, {:.1}W UPS, {:.1}C)",
                best.label,
                best.verified_patches_per_min,
                best.steady_decode_tps,
                best.peak_ups_watts,
                best.max_gpu_temp_c
            );
        }
    }
    ExitCode::SUCCESS
}

fn read_git_head_short_sha(root: &Path) -> String {
    Command::new("git")
        .args([
            "-C",
            &root.to_string_lossy(),
            "rev-parse",
            "--short=12",
            "HEAD",
        ])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string())
}

fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn update_issue_ledger(root: &Path, full_assessments: &[ais_core::RiskAssessment]) {
    let ais_dir = root.join(".ais");
    if std::fs::create_dir_all(&ais_dir).is_err() {
        return;
    }
    let ledger_path = ais_dir.join("issue_ledger.jsonl");
    let mut last_status = std::collections::BTreeMap::<String, String>::new();
    let mut last_meta = std::collections::BTreeMap::<String, serde_json::Value>::new();
    if let Ok(raw) = std::fs::read_to_string(&ledger_path) {
        for line in raw.lines() {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(line) {
                if let (Some(id), Some(st)) = (v["issue_id"].as_str(), v["status"].as_str()) {
                    last_status.insert(id.to_string(), st.to_string());
                    last_meta.insert(id.to_string(), v);
                }
            }
        }
    }
    let (head_sha, ts) = (read_git_head_short_sha(root), unix_now_secs());
    let mut current_ids = std::collections::BTreeSet::new();
    let mut events = Vec::new();
    for a in full_assessments {
        if a.issue_id.is_empty() {
            continue;
        }
        current_ids.insert(a.issue_id.clone());
        let next_st = match last_status.get(&a.issue_id).map(String::as_str) {
            None => Some("OPEN"),
            Some("RESOLVED") => Some("REGRESSED"),
            _ => None,
        };
        if let Some(st) = next_st {
            let rel = ais_core::canonicalize_issue_rel_path(Some(root), &a.finding.file);
            events.push(
                serde_json::json!({
                    "issue_id": a.issue_id,
                    "status": st,
                    "rule_code": a.finding.rule_code,
                    "severity": a.finding.severity.to_string(),
                    "priority": format!("{:?}", a.priority),
                    "file": rel,
                    "line": a.finding.line,
                    "logical_symbol": a.logical_symbol,
                    "rice_score": a.rice.rice_score,
                    "crs": a.contextual_risk_score,
                    "sha": head_sha,
                    "ts_unix": ts,
                })
                .to_string(),
            );
        }
    }
    for (id, prev_st) in &last_status {
        if matches!(prev_st.as_str(), "OPEN" | "REGRESSED" | "IN_REVIEW_PR")
            && !current_ids.contains(id)
        {
            let m = last_meta.get(id);
            events.push(
                serde_json::json!({
                    "issue_id": id,
                    "status": "RESOLVED",
                    "rule_code": m.and_then(|v| v["rule_code"].as_str()).unwrap_or(""),
                    "severity": m.and_then(|v| v["severity"].as_str()).unwrap_or(""),
                    "file": m.and_then(|v| v["file"].as_str()).unwrap_or(""),
                    "logical_symbol": m.and_then(|v| v["logical_symbol"].as_str()),
                    "resolved_by_sha": head_sha,
                    "ts_unix": ts,
                })
                .to_string(),
            );
        }
    }
    if !events.is_empty() {
        use std::io::Write;
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&ledger_path)
        {
            for ev in events {
                let _ = writeln!(f, "{ev}");
            }
        }
    }
}

fn run_verify_resolved(root: &Path, target_id: &str, json: bool) -> ExitCode {
    let want = target_id.trim();
    let full = build_backlog_assessments(root, usize::MAX);
    let remaining = full.iter().find(|a| a.issue_id == want);
    let resolved = remaining.is_none();
    if json {
        let payload = serde_json::json!({
            "issue_id": want,
            "resolved": resolved,
            "untruncated_total": full.len(),
            "remaining": remaining.map(|a| serde_json::json!({
                "rule_code": a.finding.rule_code,
                "file": ais_core::canonicalize_issue_rel_path(Some(root), &a.finding.file),
                "line": a.finding.line,
                "message": a.finding.message,
            })),
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string())
        );
    } else if resolved {
        println!(
            "RESOLVED: {want} is absent across all {} untruncated backlog findings.",
            full.len()
        );
    } else if let Some(a) = remaining {
        println!(
            "OPEN: {want} still present at {}:{} — {}",
            ais_core::canonicalize_issue_rel_path(Some(root), &a.finding.file),
            a.finding.line,
            a.finding.message
        );
    }
    if resolved {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn run_backlog(root: &Path, json: bool, limit: Option<usize>, converge: bool) -> ExitCode {
    let mut assessments = build_backlog_assessments(root, usize::MAX);
    if converge {
        update_issue_ledger(root, &assessments);
    }
    let untruncated_total = assessments.len();
    let effective_limit = match limit {
        Some(0) => usize::MAX,
        Some(n) => n,
        None if json || converge => usize::MAX,
        None => 25,
    };
    if effective_limit < assessments.len() {
        assessments.truncate(effective_limit);
    }

    if json {
        let payload = serde_json::json!({
            "root": root,
            "prompt": "Review the backlog and what should we focus on next?",
            "total": assessments.len(),
            "untruncated_total": untruncated_total,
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
            "  [{:>2}] {} | {} | RICE={:>5.1} | [{}] {}:{} — {}",
            idx + 1,
            a.issue_id,
            a.priority,
            a.rice.rice_score,
            a.finding.rule_code,
            a.finding.file.display(),
            a.finding.line,
            a.finding.message
        );
    }
    if assessments.len() < untruncated_total {
        println!(
            "\n  ℹ️  Showing {} of {} total items (pass --limit 0 or --json for all).",
            assessments.len(),
            untruncated_total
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

fn run_autoresearch(
    root: &Path,
    verify_power: bool,
    empirical: bool,
    budget_secs: u64,
    seed: u64,
    json: bool,
) -> ExitCode {
    let mut report = ais_core::autoresearch_scanner::run_scanner_autoresearch(
        root,
        budget_secs,
        seed,
        !verify_power,
    );
    if empirical {
        let (tested, _killed, rate) =
            ais_core::autoresearch_scanner::run_empirical_mutation_benchmark(root);
        report.empirical_mutants_tested = tested;
        report.empirical_mutant_kill_rate = rate;
    }
    let passed = report.false_positives == 0
        && report.live_workspace_fp == 0
        && report.true_positives == report.total_evasion_probes
        && report.holdout_true_positives == report.holdout_total
        && report.live_workspace_tp == report.live_workspace_total
        && report.missed_probes.is_empty()
        && (!verify_power || !report.holdout_co_edited);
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
        if let Some(rate) = report.empirical_mutant_kill_rate {
            println!(
                "empirical_kill:   {:.1}% ({} AST mutants)",
                rate * 100.0,
                report.empirical_mutants_tested
            );
        }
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

fn run_human_report(root: &Path, json_mode: bool, limit: usize) -> ExitCode {
    let metrics = scan_codebase_metrics(root);
    let assessments = build_backlog_assessments(root, limit.max(1));
    let doctor = ais_core::doctor::run_ais_doctor_diagnostics(root);
    let overlap = ais_core::meta::audit_rule_overlap_matrix();

    if json_mode {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "root": root,
                "active_pallets": doctor.active_pallets,
                "files_scanned": metrics.files_scanned,
                "avg_maintainability_index": metrics.avg_mi,
                "max_cyclomatic_complexity": metrics.max_ccn,
                "doctor_passed": doctor.passed_tests,
                "doctor_total": doctor.total_tests,
                "overlap_conflicts": overlap.len(),
                "top_backlog": assessments,
            }))
            .unwrap_or_else(|_| "{}".to_string())
        );
        return ExitCode::SUCCESS;
    }

    println!("AIS Executive Health Brief — {}\n", root.display());
    println!("1. Overview");
    println!(
        "   Pallets: {}  |  Files Scanned: {}  |  Avg Maintainability: {:.1}  |  Max CCN: {}",
        doctor.active_pallets.join(", "),
        metrics.files_scanned,
        metrics.avg_mi,
        metrics.max_ccn
    );
    println!(
        "   Watchmen (OBD-II): {}/{} passing  |  Rule Conflicts: {}\n",
        doctor.passed_tests,
        doctor.total_tests,
        overlap.len()
    );
    println!("2. What Needs Attention Next\n");
    if assessments.is_empty() {
        println!("   No open backlog items. Codebase boundaries and metrics are clean.\n");
    } else {
        for (idx, a) in assessments.iter().enumerate() {
            println!(
                "   {}. {} (RICE {:.1})",
                idx + 1,
                a.finding.message,
                a.rice.rice_score
            );
            println!(
                "      Location: {}:{}",
                a.finding.file.display(),
                a.finding.line
            );
            if let Some(ref hint) = a.finding.hint {
                println!("      Guidance: {hint}");
            }
            println!(
                "      Reference: [{}]  Priority: {}\n",
                a.finding.rule_code, a.priority
            );
        }
    }
    if let Ok(raw_l) = std::fs::read_to_string(root.join(".ais/lessons.jsonl")) {
        let rec: Vec<serde_json::Value> = raw_l
            .lines()
            .rev()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l.trim()).ok())
            .take(3)
            .collect();
        if !rec.is_empty() {
            println!("3. Recent Company Brain Lessons (.ais/lessons.jsonl)");
            for l in rec {
                println!(
                    "   - [{}] {}: {}",
                    l["rule_code"].as_str().unwrap_or("LESSON"),
                    l["file"].as_str().unwrap_or("."),
                    l["lesson"].as_str().unwrap_or("")
                );
            }
            println!();
        }
    }
    println!("4. Recommended Next Step");
    println!("   Run `ais context-pack --file <path> --symbol <fn>` before editing, then verify with `ais scan --fast`.\n");
    ExitCode::SUCCESS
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

fn run_trickle_verify(root: &Path, siblings: &[PathBuf], json_mode: bool) -> ExitCode {
    let overlap = ais_core::meta::audit_rule_overlap_matrix();
    let power = ais_core::autoresearch_scanner::run_scanner_autoresearch(root, 2, 42, false);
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

fn lean_has_active_sorry(raw: &str) -> bool {
    let mut blk = 0usize;
    for line in raw.lines() {
        let s = if blk == 0 {
            line.split_once("--").map_or(line, |(a, _)| a)
        } else {
            line
        };
        let b = s.as_bytes();
        let (mut i, mut act) = (0, String::new());
        while i < b.len() {
            if i + 1 < b.len() && b[i] == b'/' && b[i + 1] == b'-' {
                blk += 1;
                i += 2;
            } else if blk > 0 && i + 1 < b.len() && b[i] == b'-' && b[i + 1] == b'/' {
                blk -= 1;
                i += 2;
            } else {
                if blk == 0 {
                    act.push(b[i] as char);
                }
                i += 1;
            }
        }
        if act
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .any(|t| t == "sorry")
        {
            return true;
        }
    }
    false
}

fn run_converge_signals(root: &Path, json_mode: bool) -> ExitCode {
    run_converge_signals_inner(root, json_mode, false)
}

fn collect_host_and_candidate_signals(
    root: &Path,
    ais_dir: &Path,
    emitted: &mut Vec<serde_json::Value>,
) {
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
    if let Ok(cand_raw) = std::fs::read_to_string(ais_dir.join("rule_candidates.jsonl")) {
        for line in cand_raw.lines().take(5) {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(line.trim()) {
                if let Some(hint) = v["rule_hint"].as_str().filter(|s| {
                    let t = s.trim();
                    !t.is_empty() && !t.starts_with("Blocked/oscillating parity failure:")
                }) {
                    emitted.push(serde_json::json!({
                        "rule_code": "AIS-RULE-CANDIDATE-001",
                        "severity": "MEDIUM",
                        "file": v["target_file"].as_str().unwrap_or("ais.yaml"),
                        "line": 1,
                        "message": format!("Runtime/visual rule candidate: {hint}"),
                        "hint": "Promote to crates/ais-core/src/boundary_rules with 0 workspace FPs + EVADE/HOLD probes"
                    }));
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
                let is_alert = t.starts_with("shigaki_ebpf_swap_out_alerts_total ")
                    || t.starts_with("shigaki_systemd_slice_oom_kill_total{");
                if is_alert
                    && t.split_whitespace()
                        .last()
                        .and_then(|s| s.parse::<u64>().ok())
                        .is_some_and(|v| v > 0)
                {
                    emitted.push(serde_json::json!({
                        "rule_code": "GRAIL-CGROUP-PRESSURE-001",
                        "severity": "HIGH",
                        "file": "crates/shigaki-srv/src/ebpf_trace.rs",
                        "line": 1,
                        "message": format!("Grail/Prometheus eBPF pressure event active: {t}"),
                        "hint": "Inspect cgroup memory limits and VmSwap residency"
                    }));
                    break;
                }
            }
        }
    }
}

fn collect_lean_convergence_signals(root: &Path, emitted: &mut Vec<serde_json::Value>) -> bool {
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
            if lean_has_active_sorry(&raw) {
                any_sorry = true;
                emitted.push(serde_json::json!({
                    "rule_code": "LEAN-KERNEL-001",
                    "severity": "CRITICAL",
                    "file": rel,
                    "line": 1,
                    "message": "Lean 4 proof file contains unfinished sorry placeholder",
                    "hint": "Replace sorry with verified Lean 4 proof and check #print axioms"
                }));
                continue;
            }
            if !has_lake_pkg || !lake_available {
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
                            "rule_code": "LEAN-KERNEL-001",
                            "severity": "CRITICAL",
                            "file": rel,
                            "line": 1,
                            "message": format!("Lean 4 kernel typecheck failed: {err}"),
                            "hint": "Fix Lean 4 proof or theorem signature to match codebase invariants"
                        }));
                    }
                }
            }
        }
    }
    if has_lake_pkg && lake_available && !any_sorry {
        let lake_manifest = if lean_dir.join("lakefile.toml").is_file() {
            "docs/formal_methods/lakefile.toml"
        } else {
            "docs/formal_methods/lakefile.lean"
        };
        if let Ok(out) = Command::new("timeout")
            .args(["-k", "5", "60", "lake", "build"])
            .current_dir(&lean_dir)
            .output()
            .or_else(|_| {
                Command::new("lake")
                    .arg("build")
                    .current_dir(&lean_dir)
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
                    "rule_code": "LEAN-KERNEL-001",
                    "severity": "CRITICAL",
                    "file": lake_manifest,
                    "line": 1,
                    "message": format!("Lean 4 Lake project build failed: {err}"),
                    "hint": "Fix Lean 4 proofs/imports and verify `lake build` in docs/formal_methods"
                }));
            }
        }
    }
    true
}

fn run_converge_signals_inner(root: &Path, json_mode: bool, quiet: bool) -> ExitCode {
    use std::io::Write;
    let mut emitted = Vec::<serde_json::Value>::new();
    let lean_checked = collect_lean_convergence_signals(root, &mut emitted);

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

    let ais_dir = root.join(".ais");
    let _ = std::fs::create_dir_all(&ais_dir);
    let opps = ais_core::opportunities::scan_all_workspace_opportunities(root);
    for opp in opps
        .top_opportunities
        .iter()
        .filter(|o| o.roi.roce_score >= 50.0)
        .take(3)
    {
        emitted.push(serde_json::json!({"rule_code":opp.signal_code,"severity":"MEDIUM","file":opp.file,"line":opp.line.max(1),"message":format!("{} (ROCE={:.1}, gain={})", opp.title, opp.roi.roce_score, opp.potential_gain),"hint":opp.deterministic_recipe}));
    }
    collect_host_and_candidate_signals(root, &ais_dir, &mut emitted);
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
    for item in &emitted {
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
    let _ = std::io::stdout().flush();

    if quiet {
        return ExitCode::SUCCESS;
    }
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

    #[test]
    fn metric_ccn_top_functions_excludes_cfg_test() {
        let src = r#"
pub fn prod_ok(x: i32) -> i32 {
    if x > 0 { x + 1 } else { 0 }
}
#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn mega_test(a: i32, b: i32, c: i32) {
        if a > 0 && b > 0 && c > 0 {
            if a == 1 || b == 2 || c == 3 {
                assert!(a + b + c > 0);
            }
        }
    }
}
"#;
        let (hint, line, sym) = top_complex_prod_functions(Path::new("src/sample.rs"), src);
        assert_eq!(sym.as_deref(), Some("prod_ok"));
        assert_eq!(line, 2);
        assert!(hint.as_deref().is_some_and(|h| !h.contains("mega_test")));
    }
}
