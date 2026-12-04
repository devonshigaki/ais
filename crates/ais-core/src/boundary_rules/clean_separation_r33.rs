use super::{extract_all_rust_fn_spans, make_finding, strip_rust_line_comments_quote_aware};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use std::collections::BTreeSet;
use std::path::Path;

pub(super) fn check_round33_rules(
    file: &Path,
    rel_str: &str,
    content: &str,
    pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    if rel_str.contains("compliance/rules/") || rel_str.contains("autoresearch-harness/") {
        return;
    }
    if rel_str.ends_with(".rs") {
        let prod = strip_rust_line_comments_quote_aware(content);
        check_agents_r33_mcp_and_server(file, rel_str, &prod, pallets, findings);
        check_agents_r33_bandit_and_sbom(file, rel_str, &prod, pallets, findings);
        check_ais_r33(file, rel_str, &prod, findings);
    } else if rel_str.ends_with("Dockerfile.sovereign") {
        if !content.contains("GIT_COMMIT_SHA") {
            findings.push(make_finding(
                "DOCKER-PROVENANCE-SHA-001",
                Severity::Medium,
                "Dockerfile.sovereign must propagate ARG/ENV GIT_COMMIT_SHA for /health provenance",
                file.to_path_buf(),
                1,
            ));
        }
    } else if rel_str.ends_with("11-agent-service.yaml")
        && pallets.contains(&PalletKind::SovereignSrv)
    {
        let bad_grace = content.contains("terminationGracePeriodSeconds: 5")
            || content.contains("terminationGracePeriodSeconds: 10")
            || !content.contains("terminationGracePeriodSeconds:");
        if bad_grace || content.contains("name: SMTP_USER") {
            findings.push(make_finding(
                "K8S-GRACE-PERIOD-001",
                Severity::High,
                "11-agent-service.yaml must set terminationGracePeriodSeconds >= 25 for WAL drain and drop obsolete SMTP_USER",
                file.to_path_buf(),
                1,
            ));
        }
    } else if (rel_str == "lib/posts.ts" || rel_str == "app/api/contact/route.ts")
        && pallets.contains(&PalletKind::Research)
        && content.contains("tisming.com")
    {
        findings.push(make_finding(
            "TISMING-DOMAIN-CONTRACT-001",
            Severity::High,
            "tisming domain references must use canonical tism.ing instead of dead tisming.com",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_agents_r33_mcp_and_server(
    file: &Path,
    rel_str: &str,
    prod: &str,
    pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    let is_agents = pallets.contains(&PalletKind::Agents)
        || rel_str.contains("crates/agent-")
        || rel_str.contains("holdout_r33_");
    if !is_agents {
        return;
    }
    if (rel_str.ends_with("agent-mcp/src/lib.rs") || rel_str.contains("holdout_r33_"))
        && prod.contains("struct McpToolDef")
        && !prod.contains("inputSchema")
    {
        findings.push(make_finding(
            "MCP-2025-SCHEMA-001",
            Severity::High,
            "McpToolDef must serialize MCP 2025-06-18 inputSchema for every tool",
            file.to_path_buf(),
            1,
        ));
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "mcp_rpc_handler") {
        if !fn_body.contains("validate_mcp_protocol_header") || !fn_body.contains("isError") {
            findings.push(make_finding(
                "MCP-2025-SCHEMA-001",
                Severity::High,
                "mcp_rpc_handler must validate MCP-Protocol-Version (400) and return CallToolResult isError semantics",
                file.to_path_buf(),
                1,
            ));
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "run_server") {
        if !fn_body.contains("with_graceful_shutdown") || !fn_body.contains("checkpoint_truncate") {
            findings.push(make_finding(
                "GRACEFUL-SHUTDOWN-WAL-001",
                Severity::Critical,
                "run_server must drain background JoinSet workers via with_graceful_shutdown and run checkpoint_truncate()",
                file.to_path_buf(),
                1,
            ));
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "health") {
        if (rel_str.ends_with("agent-service/src/lib.rs") || rel_str.contains("holdout_r33_"))
            && !fn_body.contains("build_sha")
        {
            findings.push(make_finding(
                "DOCKER-PROVENANCE-SHA-001",
                Severity::Medium,
                "/health endpoint must report GIT_COMMIT_SHA build_sha provenance",
                file.to_path_buf(),
                1,
            ));
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "webhook_forms") {
        if fn_body.contains("emit_support_to_lead_handoff") && !fn_body.contains("&ev.channel") {
            findings.push(make_finding(
                "FORM-CHANNEL-PRESERVE-001",
                Severity::High,
                "webhook_forms must preserve &ev.channel instead of hardcoding website_form",
                file.to_path_buf(),
                1,
            ));
        }
    }
}

fn check_agents_r33_bandit_and_sbom(
    file: &Path,
    rel_str: &str,
    prod: &str,
    pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    let is_agents = pallets.contains(&PalletKind::Agents)
        || rel_str.contains("crates/agent-")
        || rel_str.contains("holdout_r33_");
    if !is_agents {
        return;
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "phipson_smyth_platform_pvals") {
        if !fn_body.contains("build_adaptive_chronological_blocks") {
            findings.push(make_finding(
                "BANDIT-DRIFT-FDR-001",
                Severity::Critical,
                "phipson_smyth_platform_pvals must use adaptive chronological block permutation to control FDR under temporal drift",
                file.to_path_buf(),
                1,
            ));
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "emit_eod_rollups") {
        if fn_body.contains("compute_by_fdr_summary(")
            && !fn_body.contains("compute_by_fdr_summary_gated")
        {
            findings.push(make_finding(
                "BANDIT-WATERMARK-GATE-001",
                Severity::High,
                "emit_eod_rollups must gate sequential FDR testing via compute_by_fdr_summary_gated",
                file.to_path_buf(),
                1,
            ));
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "entity_sbom_repos") {
        if !fn_body.contains("\"zaplit\"") || !fn_body.contains("\"tisming\"") {
            findings.push(make_finding(
                "SBOM-NPM-LOCK-001",
                Severity::High,
                "entity_sbom_repos must map ZaplitInc to zaplit and PersonalTism to tisming",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if (rel_str.ends_with("agent-core/src/outbox.rs") || rel_str.contains("holdout_r33_"))
        && prod.contains("pub struct OutboxStore")
        && (!prod.contains("prune_old_bandit_and_cal") || !prod.contains("checkpoint_truncate"))
    {
        findings.push(make_finding(
            "SQLITE-RETENTION-PRUNE-001",
            Severity::High,
            "OutboxStore must implement bounded retention pruning (prune_old_bandit_and_cal) and checkpoint_truncate",
            file.to_path_buf(),
            1,
        ));
    }
    for fn_name in ["spawn_secretary_mail_loop", "spawn_background_workers"] {
        for fn_body in extract_all_rust_fn_spans(prod, None, fn_name) {
            if fn_body.contains("tokio::spawn(") && !fn_body.contains("tokio::select!") {
                findings.push(make_finding(
                    "ENTITY-CELL-SHUTDOWN-SELECT-001",
                    Severity::High,
                    "Background loops must join a JoinSet and react to watch shutdown via tokio::select!",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
}

fn check_ais_r33(file: &Path, rel_str: &str, prod: &str, findings: &mut Vec<Finding>) {
    if (rel_str.ends_with("ais-core/src/pallets.rs") || rel_str.contains("holdout_r33_"))
        && prod.contains("pub struct QualityGatesConfig")
        && (!prod.contains("load_manifest_checked")
            || prod.contains("pub max_cyclomatic_complexity: Option<usize>"))
    {
        findings.push(make_finding(
            "AIS-MANIFEST-PARSE-001",
            Severity::Critical,
            "pallets.rs must parse max_cyclomatic_complexity as Option<f64> and provide fail-closed load_manifest_checked",
            file.to_path_buf(),
            1,
        ));
    }
}
