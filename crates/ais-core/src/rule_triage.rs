//! Recursive Deterministic Rule-Governance, Conflict Reconciliation & Rule-RICE Triage Engine
//!
//! Treats AIS rules themselves as first-class assets scored by deterministic RICE:
//! `RuleRICE = (Reach * Impact * Confidence) / max(EffortHours, 0.25)`.

use crate::findings::{Confidence, Finding, Severity};
use crate::pallets::PalletKind;
use crate::reconciler::{classify_rule_tier, RulePriorityTier};
use crate::risk::RiskAssessment;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

static RULE_CODE_LITERAL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#""([A-Z][A-Z0-9]+(?:-[A-Z0-9]+){1,8}-\d{3})""#)
        .unwrap_or_else(|e| panic!("invalid rule regex: {e}"))
});

/// Typed rewrite/remediation polarity for deterministic conflict detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RuleActionEffect {
    SplitFunction,
    SplitModule,
    MergeClones,
    AddTests,
    ParallelizeLoop,
    PreserveSequential,
    CacheHtmlMaxAge,
    NoStoreSensitiveHtml,
    VerifyPackageExports,
    GeneralFix,
}

impl RuleActionEffect {
    #[must_use]
    pub const fn conflicts_polar(self, other: Self) -> bool {
        matches!(
            (self, other),
            (Self::ParallelizeLoop, Self::PreserveSequential)
                | (Self::PreserveSequential, Self::ParallelizeLoop)
                | (Self::CacheHtmlMaxAge, Self::NoStoreSensitiveHtml)
                | (Self::NoStoreSensitiveHtml, Self::CacheHtmlMaxAge)
        )
    }
}

#[must_use]
pub fn classify_rule_action_effect(rule_code: &str) -> RuleActionEffect {
    match rule_code {
        "P10-FN-SIZE-004" | "METRIC-CCN-001" | "METRIC-MI-001" => RuleActionEffect::SplitFunction,
        "POT-011" | "OPP-PROACTIVE-DECOMPOSE" => RuleActionEffect::SplitModule,
        "OPP-ARCH-CLONE" => RuleActionEffect::MergeClones,
        "TEST-GAP-001" | "TEST-NO-SOURCE-TREE-WRITE-001" | "TEST-NO-GIT-MTIME-ORDER-ASSERT-001" => {
            RuleActionEffect::AddTests
        }
        "OPP-ASYNC-WATERFALL" => RuleActionEffect::ParallelizeLoop,
        "OPP-PERF-CACHE" => RuleActionEffect::CacheHtmlMaxAge,
        "SEC-SSR-NO-CACHE-AUTH-NONCE-001" => RuleActionEffect::NoStoreSensitiveHtml,
        "PKG-TS-EXPORT-AND-IMPORT-TRACKED-001" => RuleActionEffect::VerifyPackageExports,
        _ => RuleActionEffect::GeneralFix,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RuleGovernanceCategory {
    ProductionEscapeCluster,
    CompliantClosureViolation,
    ActionPolarityConflict,
    MultiFileDuplicateEmitter,
    UnclassifiedTier,
    MissingHoldoutProbe,
    MissingScannerProbe,
    PathPinnedGeneralizationDebt,
}

impl RuleGovernanceCategory {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProductionEscapeCluster => "production_escape_cluster",
            Self::CompliantClosureViolation => "compliant_closure_violation",
            Self::ActionPolarityConflict => "action_polarity_conflict",
            Self::MultiFileDuplicateEmitter => "multi_file_duplicate_emitter",
            Self::UnclassifiedTier => "unclassified_tier",
            Self::MissingHoldoutProbe => "missing_holdout_probe",
            Self::MissingScannerProbe => "missing_scanner_probe",
            Self::PathPinnedGeneralizationDebt => "path_pinned_generalization_debt",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleGovernanceItem {
    pub rule_code: String,
    pub category: RuleGovernanceCategory,
    pub tier: String,
    pub evidence_count: usize,
    pub reach: f32,
    pub impact: f32,
    pub confidence: f32,
    pub effort_hours: f32,
    pub rice_score: f32,
    pub target_files: Vec<String>,
    pub summary: String,
    pub deterministic_recipe: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RuleRegistryAuditReport {
    pub emitted_rules_count: usize,
    pub scanner_probed_rules_count: usize,
    pub holdout_probed_rules_count: usize,
    pub scanner_without_holdout_count: usize,
    pub unprobed_in_scanner_count: usize,
    pub multi_file_emitters_count: usize,
    pub unclassified_tier_count: usize,
    pub total_rule_modules: usize,
    pub path_pinned_modules_count: usize,
    pub closure_cross_fires: Vec<String>,
    pub escape_rows_ingested: usize,
    pub oscillation_rows_ingested: usize,
    pub prioritized_triage_queue: Vec<RuleGovernanceItem>,
}

#[must_use]
pub fn tier_impact_weight(tier: RulePriorityTier) -> f32 {
    match tier {
        RulePriorityTier::ZeroCustodyCryptography => 5.0,
        RulePriorityTier::SecurityAndPrivacy => 4.0,
        RulePriorityTier::DataIntegrityAndDDIA => 3.5,
        RulePriorityTier::UserPsychologyAndUX => 2.5,
        RulePriorityTier::PerformanceLatency => 2.0,
        RulePriorityTier::ArchitecturalPurity => 1.5,
        RulePriorityTier::ErgonomicConvenience => 1.0,
    }
}

#[must_use]
pub fn compute_rule_governance_rice(
    reach: f32,
    impact: f32,
    confidence: f32,
    effort_hours: f32,
) -> f32 {
    let eff = effort_hours.max(0.25);
    ((reach.max(0.1) * impact.max(0.1) * confidence.clamp(0.0, 1.0)) / eff * 10.0).round() / 10.0
}

fn push_rule_finding(
    findings: &mut Vec<Finding>,
    code: &str,
    sev: Severity,
    msg: &str,
    file: &Path,
    line: usize,
) {
    findings.push(
        Finding::new(code, sev, msg, file.to_path_buf(), line)
            .with_confidence(Confidence::new(0.97)),
    );
}

/// Construct-general Round-388 rules mined from live production escapes across all 8 repos.
pub fn scan_r388_general_rules(
    root: &Path,
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    let norm = rel_str.replace('\\', "/");
    if norm.ends_with("package.json") {
        check_pkg_ts_exports_tracked(root, file, &norm, content, findings);
    }
    if norm.ends_with(".rs") {
        check_sec_ssr_no_cache_auth_nonce(file, &norm, content, findings);
        check_test_no_source_tree_write(file, &norm, content, findings);
        check_test_no_git_mtime_order_assert(file, &norm, content, findings);
        if norm.contains("crates/ais-core/src/boundary_rules/")
            && !norm.ends_with("mod.rs")
            && content.contains("Finding::new(")
        {
            check_ais_rule_registration_self_guard(file, content, findings);
        }
    }
}

fn check_pkg_ts_exports_tracked(
    root: &Path,
    file: &Path,
    norm: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(content) else {
        return;
    };
    let Some(obj) = val.as_object() else {
        return;
    };
    let Some(pkg_dir) = root.join(norm).parent().map(Path::to_path_buf) else {
        return;
    };
    let mut targets: Vec<(&str, String)> = Vec::new();
    for key in ["main", "module", "types"] {
        if let Some(s) = obj.get(key).and_then(serde_json::Value::as_str) {
            if s.starts_with("./")
                && (s.contains("/src/") || s.ends_with(".ts") || s.ends_with(".tsx"))
            {
                targets.push((key, s.to_string()));
            }
        }
    }
    if let Some(exports) = obj.get("exports").and_then(serde_json::Value::as_object) {
        for entry in exports.values() {
            collect_export_src_targets(entry, &mut targets);
        }
    }
    for (key, target) in targets {
        let trimmed = target.trim_start_matches("./");
        if trimmed.contains('*') || trimmed.is_empty() {
            continue;
        }
        if !pkg_dir.join(trimmed).exists() && root.join(norm).exists() {
            push_rule_finding(
                findings,
                "PKG-TS-EXPORT-AND-IMPORT-TRACKED-001",
                Severity::High,
                &format!("package.json field '{key}' references missing source target '{target}'"),
                file,
                1,
            );
        }
    }
}

fn collect_export_src_targets(val: &serde_json::Value, out: &mut Vec<(&'static str, String)>) {
    match val {
        serde_json::Value::String(s) => {
            if s.starts_with("./")
                && (s.contains("/src/") || s.ends_with(".ts") || s.ends_with(".tsx"))
            {
                out.push(("exports", s.clone()));
            }
        }
        serde_json::Value::Object(map) => {
            for v in map.values() {
                collect_export_src_targets(v, out);
            }
        }
        _ => {}
    }
}

fn check_sec_ssr_no_cache_auth_nonce(
    file: &Path,
    norm: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if !content.contains("Cache-Control") || !content.contains("max-age=") {
        return;
    }
    let low_norm = norm.to_ascii_lowercase();
    let is_sensitive_path = low_norm.contains("/auth/")
        || low_norm.contains("/oauth/")
        || low_norm.contains("/login")
        || low_norm.contains("/callback")
        || low_norm.contains("/vault/")
        || low_norm.contains("/session/");
    let prod = crate::boundary_rules::strip_rust_line_comments_quote_aware(content);
    let has_nonce_or_auth = is_sensitive_path
        || prod.contains("csp_nonce")
        || prod.contains("AuthExtractor")
        || prod.contains("AuthenticatedUser");
    if !has_nonce_or_auth {
        return;
    }
    for (idx, line) in prod.lines().enumerate() {
        let low = line.to_ascii_lowercase();
        if low.contains("cache-control")
            && low.contains("max-age=")
            && !low.contains("max-age=0")
            && !low.contains("no-store")
        {
            push_rule_finding(
                findings,
                "SEC-SSR-NO-CACHE-AUTH-NONCE-001",
                Severity::High,
                "Authenticated or CSP-nonced SSR handler sets positive Cache-Control max-age instead of no-store (CWE-525)",
                file,
                idx + 1,
            );
            break;
        }
    }
}

fn check_test_no_source_tree_write(
    file: &Path,
    norm: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if !content.contains("CARGO_MANIFEST_DIR")
        || (!content.contains("#[test]") && !content.contains("#[cfg(test)]"))
    {
        return;
    }
    let is_test_scope = norm.contains("/tests/")
        || norm.ends_with("_test.rs")
        || norm.ends_with("_tests.rs")
        || content.contains("#[cfg(test)]");
    if !is_test_scope {
        return;
    }
    let lines: Vec<&str> = content.lines().collect();
    for (idx, line) in lines.iter().enumerate() {
        let has_write = line.contains("fs::write(") || line.contains("File::create(");
        if !has_write {
            continue;
        }
        let ctx_start = idx.saturating_sub(6);
        let ctx = lines[ctx_start..=idx].join("\n");
        let is_idempotent_binding_check =
            ctx.contains("read_to_string(") && ctx.contains("bindings/");
        if ctx.contains("CARGO_MANIFEST_DIR") && !is_idempotent_binding_check {
            push_rule_finding(
                findings,
                "TEST-NO-SOURCE-TREE-WRITE-001",
                Severity::Medium,
                "Test writes directly inside CARGO_MANIFEST_DIR; use std::env::temp_dir() / tempfile to stay hermetic and race-free",
                file,
                idx + 1,
            );
            break;
        }
    }
}

fn check_test_no_git_mtime_order_assert(
    file: &Path,
    _norm: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if !content.contains(".modified()")
        || (!content.contains("#[test]") && !content.contains("#[cfg(test)]"))
    {
        return;
    }
    if let Some(pos) = content.find("#[cfg(test)]").or_else(|| content.find("#[test]")) {
        let tail = &content[pos..];
        if tail.contains("assert!(")
            && tail.matches(".modified()").count() >= 2
            && tail.contains("CARGO_MANIFEST_DIR")
        {
            let line = content[..pos].lines().count() + 1;
            push_rule_finding(
                findings,
                "TEST-NO-GIT-MTIME-ORDER-ASSERT-001",
                Severity::Medium,
                "Test asserts filesystem .modified() ordering across repo files (flaky after git clone/checkout)",
                file,
                line,
            );
        }
    }
}

fn check_ais_rule_registration_self_guard(file: &Path, content: &str, findings: &mut Vec<Finding>) {
    for cap in RULE_CODE_LITERAL_RE.captures_iter(content) {
        if let Some(m) = cap.get(1) {
            let code = m.as_str();
            if classify_rule_tier(code) == RulePriorityTier::ErgonomicConvenience {
                push_rule_finding(
                    findings,
                    "AIS-RULE-BIJECTION-AND-CLOSURE-001",
                    Severity::High,
                    &format!("Rule code '{code}' falls through to ErgonomicConvenience; register explicit RulePriorityTier in reconciler.rs"),
                    file,
                    1,
                );
                break;
            }
        }
    }
}

/// Evaluates compliant remediation fixtures across boundary rules to detect cross-fires.
#[must_use]
pub fn check_compliant_fixture_closure() -> Vec<String> {
    let all_pallets = BTreeSet::from([
        PalletKind::Core,
        PalletKind::SovereignSrv,
        PalletKind::FreshCredit,
        PalletKind::Research,
        PalletKind::Agents,
    ]);
    let fixtures: &[(&str, &str)] = &[
        (
            "apps/web/src/routes/auth/login.rs",
            "pub fn login() -> &'static str { let _ = \"Cache-Control: no-store\"; \"ok\" }\n",
        ),
        (
            "crates/types/src/hermetic_test.rs",
            "#[cfg(test)]\nmod tests {\n  #[test] fn ok() { let d = std::env::temp_dir().join(\"x\"); let _ = std::fs::write(d, \"ok\"); }\n}\n",
        ),
        (
            "crates/types/src/idempotent_binding.rs",
            "#[cfg(test)]\nmod tests {\n  #[test] fn ok() { let p = std::path::Path::new(env!(\"CARGO_MANIFEST_DIR\")).join(\"bindings/Foo.test.ts\"); if std::fs::read_to_string(&p).ok().as_deref() != Some(\"x\") { let _ = std::fs::write(&p, \"x\"); } }\n}\n",
        ),
    ];
    let mut cross_fires = Vec::new();
    for &(rel, src) in fixtures {
        let hits = crate::boundary_rules::scan_file_boundaries(
            Path::new("."),
            Path::new(rel),
            src,
            &all_pallets,
        );
        for h in hits {
            if matches!(
                h.rule_code.as_str(),
                "SEC-SSR-NO-CACHE-AUTH-NONCE-001"
                    | "TEST-NO-SOURCE-TREE-WRITE-001"
                    | "TEST-NO-GIT-MTIME-ORDER-ASSERT-001"
                    | "PKG-TS-EXPORT-AND-IMPORT-TRACKED-001"
            ) {
                cross_fires.push(format!("{} cross-fired on compliant fixture {rel}", h.rule_code));
            }
        }
    }
    cross_fires
}

fn collect_rule_codes_from_file(path: &Path) -> BTreeSet<String> {
    let Ok(raw) = fs::read_to_string(path) else {
        return BTreeSet::new();
    };
    RULE_CODE_LITERAL_RE
        .captures_iter(&raw)
        .filter_map(|c| c.get(1).map(|m| m.as_str().to_string()))
        .filter(|code| {
            !code.starts_with("DTC-")
                && !code.starts_with("EVADE-")
                && !code.starts_with("HOLD-")
                && !code.starts_with("CWE-")
        })
        .collect()
}

fn classify_escape_cluster(hint: &str) -> (&'static str, &'static str, &'static str) {
    let low = hint.to_ascii_lowercase();
    if low.contains("package.json") || low.contains("exports") || low.contains("redis-client") {
        (
            "PKG-TS-EXPORT-AND-IMPORT-TRACKED-001",
            "Missing or untracked TypeScript package.json export/import target",
            "Verify every ./src/* target in package.json exports/main/module/types exists and is tracked in git",
        )
    } else if low.contains("cargo_manifest_dir") || low.contains("writes `crate") {
        (
            "TEST-NO-SOURCE-TREE-WRITE-001",
            "Unit test mutates files inside CARGO_MANIFEST_DIR source tree",
            "Write test outputs into std::env::temp_dir() / tempfile instead of source tree",
        )
    } else if low.contains("tailwind_stylesheet_fresh") || low.contains("mtime") {
        (
            "TEST-NO-GIT-MTIME-ORDER-ASSERT-001",
            "Unit test asserts filesystem mtime ordering across git-tracked files",
            "Replace mtime comparison with content-hash/deterministic build verification",
        )
    } else if low.contains("join_all") || low.contains("inference.rs") || low.contains("verify_cli.rs") {
        (
            "OPP-ASYNC-WATERFALL",
            "OPP-ASYNC-WATERFALL false-prescribes join_all on failover/benchmark loop",
            "Guard OPP-ASYNC-WATERFALL against JoinSet/abort_all, early-return failover, and Instant::now() timing loops",
        )
    } else if low.contains("cache-control") || low.contains("nonce") {
        (
            "SEC-SSR-NO-CACHE-AUTH-NONCE-001",
            "Authenticated/CSP-nonced SSR handler sets positive Cache-Control max-age",
            "Use Cache-Control: no-store on auth/oauth/vault/session/CSP-nonced views",
        )
    } else {
        (
            "AIS-ESCAPE-CLUSTER-GENERAL-001",
            "Uncategorized production escape detected by larger auditor",
            "Cluster by construct signature and promote a generalizable rule + paired EVADE/HOLD probes",
        )
    }
}

fn ingest_escape_clusters(
    roots: &[PathBuf],
    report: &mut RuleRegistryAuditReport,
    items: &mut Vec<RuleGovernanceItem>,
) {
    let mut clusters: BTreeMap<&'static str, (usize, BTreeSet<String>, &'static str, &'static str)> =
        BTreeMap::new();
    for r in roots {
        let p = r.join(".ais/rule_candidates.jsonl");
        let Ok(raw) = fs::read_to_string(&p) else {
            continue;
        };
        for line in raw.lines() {
            let Ok(v) = serde_json::from_str::<serde_json::Value>(line.trim()) else {
                continue;
            };
            let hint = v["rule_hint"].as_str().unwrap_or("");
            if hint.contains("[FALSE-POSITIVE-ESCAPE]") {
                report.escape_rows_ingested += 1;
                let (rule, summary, recipe) = classify_escape_cluster(hint);
                let target = v["target_file"].as_str().unwrap_or("unknown").to_string();
                let entry = clusters
                    .entry(rule)
                    .or_insert((0, BTreeSet::new(), summary, recipe));
                entry.0 += 1;
                entry.1.insert(target);
            } else if hint.contains("Blocked/oscillating parity failure") {
                report.oscillation_rows_ingested += 1;
            }
        }
    }
    for (rule, (count, targets, summary, recipe)) in clusters {
        let tier = classify_rule_tier(rule);
        let impact = tier_impact_weight(tier) * 1.5;
        let reach = (count as f32) * 3.0 + (targets.len() as f32);
        let effort = 1.0_f32;
        items.push(RuleGovernanceItem {
            rule_code: rule.to_string(),
            category: RuleGovernanceCategory::ProductionEscapeCluster,
            tier: format!("{tier:?}"),
            evidence_count: count,
            reach,
            impact,
            confidence: 0.95,
            effort_hours: effort,
            rice_score: compute_rule_governance_rice(reach, impact, 0.95, effort),
            target_files: targets.into_iter().take(12).collect(),
            summary: format!("{summary} ({count} live escape(s))"),
            deterministic_recipe: recipe.to_string(),
        });
    }
}

fn record_emitter_gaps(
    rule_emitters: &BTreeMap<String, BTreeSet<String>>,
    scanner_codes: &BTreeSet<String>,
    holdout_codes: &BTreeSet<String>,
    report: &mut RuleRegistryAuditReport,
    items: &mut Vec<RuleGovernanceItem>,
) {
    for (code, files) in rule_emitters {
        let tier = classify_rule_tier(code);
        let impact = tier_impact_weight(tier);
        if files.len() > 1 {
            report.multi_file_emitters_count += 1;
            let reach = files.len() as f32 * 2.0;
            items.push(RuleGovernanceItem {
                rule_code: code.clone(),
                category: RuleGovernanceCategory::MultiFileDuplicateEmitter,
                tier: format!("{tier:?}"),
                evidence_count: files.len(),
                reach,
                impact,
                confidence: 0.85,
                effort_hours: 1.5,
                rice_score: compute_rule_governance_rice(reach, impact, 0.85, 1.5),
                target_files: files.iter().cloned().collect(),
                summary: format!("Rule '{code}' emitted from {} files", files.len()),
                deterministic_recipe: "Consolidate into one canonical emitter".to_string(),
            });
        }
        if tier == RulePriorityTier::ErgonomicConvenience {
            report.unclassified_tier_count += 1;
            items.push(RuleGovernanceItem {
                rule_code: code.clone(),
                category: RuleGovernanceCategory::UnclassifiedTier,
                tier: format!("{tier:?}"),
                evidence_count: files.len(),
                reach: 2.0,
                impact: 2.5,
                confidence: 0.90,
                effort_hours: 0.5,
                rice_score: compute_rule_governance_rice(2.0, 2.5, 0.90, 0.5),
                target_files: files.iter().cloned().collect(),
                summary: format!("Rule '{code}' lacks explicit RulePriorityTier"),
                deterministic_recipe: "Register prefix in reconciler.rs".to_string(),
            });
        }
        if !scanner_codes.is_empty() && !scanner_codes.contains(code) {
            report.unprobed_in_scanner_count += 1;
        }
    }
    for code in scanner_codes.difference(holdout_codes) {
        report.scanner_without_holdout_count += 1;
        let tier = classify_rule_tier(code);
        let impact = tier_impact_weight(tier);
        items.push(RuleGovernanceItem {
            rule_code: code.clone(),
            category: RuleGovernanceCategory::MissingHoldoutProbe,
            tier: format!("{tier:?}"),
            evidence_count: 1,
            reach: 1.5,
            impact,
            confidence: 0.85,
            effort_hours: 0.5,
            rice_score: compute_rule_governance_rice(1.5, impact, 0.85, 0.5),
            target_files: vec!["crates/ais-core/src/autoresearch_holdout.rs".to_string()],
            summary: format!("Rule '{code}' missing RelocatedPath holdout probe"),
            deterministic_recipe: "Add HOLD-* probe in autoresearch_holdout.rs".to_string(),
        });
    }
}

/// Full-corpus deterministic rule registry auditor + recursive RICE triage ranker.
#[must_use]
pub fn audit_full_rule_registry_health(
    root: &Path,
    extra_roots: &[PathBuf],
) -> RuleRegistryAuditReport {
    let mut report = RuleRegistryAuditReport::default();
    let mut items: Vec<RuleGovernanceItem> = Vec::new();
    let mut rule_emitters: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let src_root = root.join("crates/ais-core/src");
    let bnd_dir = src_root.join("boundary_rules");
    if bnd_dir.is_dir() {
        for entry in walkdir::WalkDir::new(&bnd_dir).into_iter().flatten() {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            let rel = p.strip_prefix(root).unwrap_or(p).to_string_lossy().replace('\\', "/");
            if rel.contains("clean_separation_") {
                report.total_rule_modules += 1;
                if fs::read_to_string(p).is_ok_and(|raw| raw.contains(".ends_with(")) {
                    report.path_pinned_modules_count += 1;
                }
            }
            for code in collect_rule_codes_from_file(p) {
                rule_emitters.entry(code).or_default().insert(rel.clone());
            }
        }
        for extra in ["ast_queries.rs", "opportunities.rs", "structure.rs", "rule_triage.rs"] {
            let p = src_root.join(extra);
            if p.is_file() {
                for code in collect_rule_codes_from_file(&p) {
                    rule_emitters
                        .entry(code)
                        .or_default()
                        .insert(format!("crates/ais-core/src/{extra}"));
                }
            }
        }
    }
    let scanner_codes = collect_rule_codes_from_file(&src_root.join("autoresearch_scanner.rs"));
    let holdout_codes = collect_rule_codes_from_file(&src_root.join("autoresearch_holdout.rs"));
    report.emitted_rules_count = rule_emitters.len();
    report.scanner_probed_rules_count = scanner_codes.len();
    report.holdout_probed_rules_count = holdout_codes.len();
    record_emitter_gaps(&rule_emitters, &scanner_codes, &holdout_codes, &mut report, &mut items);
    let cross_fires = check_compliant_fixture_closure();
    for cf in &cross_fires {
        items.push(RuleGovernanceItem {
            rule_code: cf.split_whitespace().next().unwrap_or("CLOSURE").to_string(),
            category: RuleGovernanceCategory::CompliantClosureViolation,
            tier: "ZeroCustodyCryptography".to_string(),
            evidence_count: 1,
            reach: 10.0,
            impact: 5.0,
            confidence: 0.99,
            effort_hours: 1.0,
            rice_score: compute_rule_governance_rice(10.0, 5.0, 0.99, 1.0),
            target_files: vec!["crates/ais-core/src/rule_triage.rs".to_string()],
            summary: cf.clone(),
            deterministic_recipe: "Fix rule false positive on compliant remediation".to_string(),
        });
    }
    report.closure_cross_fires = cross_fires;
    let mut all_roots = vec![root.to_path_buf()];
    all_roots.extend(extra_roots.iter().cloned());
    ingest_escape_clusters(&all_roots, &mut report, &mut items);
    items.sort_by(|a, b| {
        b.rice_score
            .total_cmp(&a.rice_score)
            .then_with(|| a.category.cmp(&b.category))
            .then_with(|| a.rule_code.cmp(&b.rule_code))
    });
    report.prioritized_triage_queue = items;
    report
}

/// Converts top-RICE rule-governance items into prioritized findings for `autocode` on the AIS repo.
#[must_use]
pub fn rule_triage_items_to_findings(report: &RuleRegistryAuditReport, limit: usize) -> Vec<Finding> {
    report
        .prioritized_triage_queue
        .iter()
        .take(limit)
        .enumerate()
        .map(|(idx, item)| {
            let sev = match item.category {
                RuleGovernanceCategory::CompliantClosureViolation
                | RuleGovernanceCategory::ActionPolarityConflict => Severity::Critical,
                RuleGovernanceCategory::ProductionEscapeCluster
                | RuleGovernanceCategory::UnclassifiedTier => Severity::High,
                _ => Severity::Medium,
            };
            let target = item
                .target_files
                .first()
                .map_or_else(|| PathBuf::from("crates/ais-core/src/rule_triage.rs"), PathBuf::from);
            let mut f = Finding::new(
                format!(
                    "AIS-RULE-TRIAGE-{}",
                    item.category.as_str().to_ascii_uppercase().replace('_', "-")
                ),
                sev,
                format!(
                    "[RuleRICE={:.1}|{}] {}: {}",
                    item.rice_score,
                    item.category.as_str(),
                    item.rule_code,
                    item.summary
                ),
                target,
                idx + 1,
            );
            f.hint = Some(item.deterministic_recipe.clone());
            f
        })
        .collect()
}

fn split_fn_rank(rule_code: &str) -> u8 {
    match rule_code {
        "P10-FN-SIZE-004" => 3,
        "METRIC-CCN-001" => 2,
        "METRIC-MI-001" => 1,
        _ => 0,
    }
}

/// Active backlog reconciliation & coalescing (runs STRICTLY after uncoalesced `--verify-resolved`).
#[must_use]
pub fn coalesce_and_reconcile_backlog_assessments(
    root: &Path,
    assessments: Vec<RiskAssessment>,
) -> Vec<RiskAssessment> {
    let mut no_store_files: BTreeSet<String> = BTreeSet::new();
    let mut split_module_files: BTreeSet<String> = BTreeSet::new();
    for a in &assessments {
        let rel = crate::risk::canonicalize_issue_rel_path(Some(root), &a.finding.file);
        match a.finding.rule_code.as_str() {
            "SEC-SSR-NO-CACHE-AUTH-NONCE-001" => {
                no_store_files.insert(rel);
            }
            "POT-011" | "OPP-PROACTIVE-DECOMPOSE" => {
                split_module_files.insert(rel);
            }
            _ => {}
        }
    }
    let mut best_split_idx: HashMap<(String, usize), usize> = HashMap::new();
    let mut merged_notes: HashMap<usize, Vec<String>> = HashMap::new();
    let mut merged_sym: HashMap<usize, String> = HashMap::new();
    let mut keep = vec![true; assessments.len()];

    for (idx, a) in assessments.iter().enumerate() {
        let rel = crate::risk::canonicalize_issue_rel_path(Some(root), &a.finding.file);
        if a.finding.rule_code == "OPP-PERF-CACHE" && no_store_files.contains(&rel) {
            keep[idx] = false;
            continue;
        }
        let rank = split_fn_rank(&a.finding.rule_code);
        if rank == 0 {
            continue;
        }
        let key = (rel, a.finding.line);
        if let Some(&prev_idx) = best_split_idx.get(&key) {
            let (win, lose) = if rank > split_fn_rank(&assessments[prev_idx].finding.rule_code) {
                (idx, prev_idx)
            } else {
                (prev_idx, idx)
            };
            keep[lose] = false;
            let mut notes = merged_notes.remove(&lose).unwrap_or_default();
            notes.push(format!(
                "{}: {}",
                assessments[lose].finding.rule_code, assessments[lose].finding.message
            ));
            merged_notes.entry(win).or_default().extend(notes);
            if let Some(sym) = assessments[lose].logical_symbol.clone() {
                merged_sym.entry(win).or_insert(sym);
            }
            best_split_idx.insert(key, win);
        } else {
            best_split_idx.insert(key, idx);
        }
    }

    let mut out = Vec::with_capacity(assessments.len());
    for (idx, mut a) in assessments.into_iter().enumerate() {
        if !keep[idx] {
            continue;
        }
        let rel = crate::risk::canonicalize_issue_rel_path(Some(root), &a.finding.file);
        if a.finding.rule_code == "TEST-GAP-001" && split_module_files.contains(&rel) {
            let note = "Place new tests in a sibling tests.rs or tests/ file so this module stays below the decomposition ceiling.";
            a.finding.hint = Some(match a.finding.hint.take() {
                Some(h) if !h.contains("sibling") => format!("{h} | {note}"),
                Some(h) => h,
                None => note.to_string(),
            });
        }
        if a.logical_symbol.is_none() {
            if let Some(sym) = merged_sym.remove(&idx) {
                a.logical_symbol = Some(sym);
            }
        }
        if let Some(notes) = merged_notes.remove(&idx) {
            let extra = format!("Coalesced same-function metrics: {}", notes.join(" | "));
            a.finding.hint = Some(match a.finding.hint.take() {
                Some(h) => format!("{h} | {extra}"),
                None => extra,
            });
        }
        out.push(a);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_action_polarity_and_compliant_closure_clean() {
        assert!(RuleActionEffect::ParallelizeLoop.conflicts_polar(RuleActionEffect::PreserveSequential));
        assert!(RuleActionEffect::CacheHtmlMaxAge.conflicts_polar(RuleActionEffect::NoStoreSensitiveHtml));
        assert!(!RuleActionEffect::SplitFunction.conflicts_polar(RuleActionEffect::AddTests));
        assert!(check_compliant_fixture_closure().is_empty());
    }

    #[test]
    fn test_rule_rice_ranks_security_escape_above_hygiene() {
        let sec = compute_rule_governance_rice(10.0, 6.0, 0.95, 1.0);
        let hyg = compute_rule_governance_rice(2.0, 1.5, 0.85, 1.5);
        assert!(sec > hyg * 10.0);
    }

    #[test]
    fn test_coalesce_collapses_split_function_triplicate_and_vetoes_auth_cache() {
        let root = Path::new(".");
        let make = |code: &str, file: &str, line: usize| {
            crate::risk::evaluate_risk(&Finding::new(
                code,
                Severity::Medium,
                code,
                PathBuf::from(file),
                line,
            ))
        };
        let input = vec![
            make("METRIC-MI-001", "src/a.rs", 10),
            make("METRIC-CCN-001", "src/a.rs", 10),
            make("P10-FN-SIZE-004", "src/a.rs", 10),
            make("OPP-PERF-CACHE", "src/auth/login.rs", 1),
            make("SEC-SSR-NO-CACHE-AUTH-NONCE-001", "src/auth/login.rs", 5),
        ];
        let out = coalesce_and_reconcile_backlog_assessments(root, input);
        assert_eq!(out.len(), 2);
        assert!(out.iter().any(|a| a.finding.rule_code == "P10-FN-SIZE-004"));
        assert!(out
            .iter()
            .any(|a| a.finding.rule_code == "SEC-SSR-NO-CACHE-AUTH-NONCE-001"));
    }
}

