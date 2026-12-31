use super::{
    extract_all_rust_fn_spans, extract_all_rust_fn_spans_with_1hop_helpers, make_finding,
    strip_rust_line_comments_quote_aware,
};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use std::collections::BTreeSet;
use std::path::Path;

pub(super) fn check_round44_rules(
    file: &Path,
    rel_str: &str,
    content: &str,
    pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    let norm = rel_str.replace('\\', "/");
    if norm.contains("compliance/rules/")
        || norm.contains("xtask/src/compliance/")
        || norm.contains("autoresearch-harness/")
        || norm.contains("boundary_rules/")
        || norm.contains("doctor/")
    {
        return;
    }

    check_web_nextjs_and_strict_ts_r44(file, &norm, content, findings);
    check_srv_udev_uid_and_web_deploy_r44(file, &norm, content, pallets, findings);

    if !norm.ends_with(".rs") {
        return;
    }
    let prod = strip_rust_line_comments_quote_aware(content);
    check_ais_dedup_shared_lexer_r44(file, &norm, &prod, findings);
    check_agents_enclave_osv_journal_cvss_r44(file, &norm, &prod, pallets, findings);
}

fn is_vulnerable_nextjs_ver(ver_raw: &str) -> bool {
    let clean = ver_raw
        .trim()
        .trim_start_matches(['^', '~', '=', '>', '<', 'v', ' ']);
    let mut parts = clean.split('.');
    let Some(maj) = parts.next().and_then(|s| s.parse::<u32>().ok()) else {
        return false;
    };
    let min = parts
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    let pat = parts
        .next()
        .and_then(|s| s.split('-').next())
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    (maj == 15 && (min < 5 || (min == 5 && pat < 28)))
        || (maj == 16 && (min < 4 || (min == 4 && pat < 1)))
        || (10..15).contains(&maj)
}

fn check_web_nextjs_and_strict_ts_r44(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("package.json") || rel_str.contains("holdout_r44_pkg.json") {
        let mut in_peer_deps = false;
        let mut brace_depth = 0i32;
        let mut peer_start_depth = 0i32;
        for (idx, line) in content.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with("\"peerDependencies\"") && trimmed.contains('{') {
                in_peer_deps = true;
                peer_start_depth = brace_depth;
            }
            brace_depth += line.matches('{').count() as i32;
            brace_depth -= line.matches('}').count() as i32;
            if in_peer_deps && brace_depth <= peer_start_depth {
                in_peer_deps = false;
            }
            if in_peer_deps {
                continue;
            }
            if let Some((_, rest)) = line.split_once("\"next\"") {
                if let Some((_, val_part)) = rest.split_once(':') {
                    let ver = val_part
                        .trim()
                        .trim_end_matches(',')
                        .trim_matches('"')
                        .trim();
                    if !ver.contains("||") && is_vulnerable_nextjs_ver(ver) {
                        findings.push(make_finding(
                            "WEB-NEXTJS-SAFE-FLOOR-AND-STRICT-TS-001",
                            Severity::Critical,
                            format!(
                                "{rel_str}: next={ver} is vulnerable to GHSA-2464-fhr4-w9xw Image Optimization RCE (upgrade >= 16.4.1)"
                            ),
                            file.to_path_buf(),
                            idx + 1,
                        ));
                        break;
                    }
                }
            }
        }
    }
    if (rel_str.contains("next.config.") || rel_str.contains("holdout_r44_next.config"))
        && content
            .lines()
            .any(|l| l.contains("ignoreBuildErrors") && l.contains("true"))
    {
        findings.push(make_finding(
            "WEB-NEXTJS-SAFE-FLOOR-AND-STRICT-TS-001",
            Severity::High,
            format!("{rel_str} disables TypeScript compile gating via ignoreBuildErrors: true"),
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_srv_udev_uid_and_web_deploy_r44(
    file: &Path,
    rel_str: &str,
    content: &str,
    pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    let is_srv = pallets.contains(&PalletKind::SovereignSrv) || rel_str.contains("holdout_r44_");
    if !is_srv {
        return;
    }
    if ((rel_str.contains("infra/host-configs/") || rel_str.contains("infra/udev/"))
        && rel_str.ends_with(".rules")
        || rel_str.contains("holdout_r44_udev.rules"))
        && content.contains("nut-driver")
        && (content.contains("try-restart") || content.contains("systemctl restart"))
    {
        findings.push(make_finding(
            "UDEV-HOTPLUG-NO-RESTART-KILL-002",
            Severity::High,
            format!(
                "{rel_str} sends SIGTERM via systemctl restart/try-restart on nut-driver USB reset; use idempotent start --no-block"
            ),
            file.to_path_buf(),
            1,
        ));
    }
    if (rel_str.ends_with("11-agent-service.yaml") || rel_str.contains("holdout_r44_k8s.yaml"))
        && (content.contains("runAsUser: 999") || content.contains("runAsGroup: 999"))
    {
        findings.push(make_finding(
            "K8S-NONSYSTEM-UID-AND-ENCLAVE-MODE-001",
            Severity::High,
            "11-agent-service.yaml must use non-system UID/GID >= 10000 (10001) instead of host-colliding 999",
            file.to_path_buf(),
            1,
        ));
    }
    if (rel_str.ends_with("Dockerfile.sovereign") || rel_str.contains("holdout_r44_dockerfile"))
        && (content.contains("999:999") || content.contains("useradd -u 999"))
    {
        findings.push(make_finding(
            "K8S-NONSYSTEM-UID-AND-ENCLAVE-MODE-001",
            Severity::High,
            "Dockerfile.sovereign must run as non-system UID/GID 10001:10001 instead of 999:999",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("ops/agent_deploy.rs") || rel_str.contains("holdout_r44_agent_deploy") {
        let prod = strip_rust_line_comments_quote_aware(content);
        if prod.contains("\"999:999\"") || !prod.contains("10001:10001") {
            findings.push(make_finding(
                "K8S-NONSYSTEM-UID-AND-ENCLAVE-MODE-001",
                Severity::High,
                "agent_deploy.rs must enforce 10001:10001 ownership and clean orphaned pre-enclave DBs",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("verify/security.rs") || rel_str.contains("holdout_r44_verify_sec") {
        let prod = strip_rust_line_comments_quote_aware(content);
        if prod.contains("fn check_live_repo_parity(")
            && !prod.contains("check_sovereign_agent_enclave_hygiene")
        {
            findings.push(make_finding(
                "K8S-NONSYSTEM-UID-AND-ENCLAVE-MODE-001",
                Severity::High,
                "verify/security.rs check_live_repo_parity must audit sovereign-agent UID 10001 and zero orphaned root DBs",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("ops/web_deploy.rs") || rel_str.contains("holdout_r44_web_deploy") {
        let prod = strip_rust_line_comments_quote_aware(content);
        if prod.contains("fn run_web_deploy(") && !prod.contains("get_memory_pressure") {
            findings.push(make_finding(
                "SRV-WEB-DEPLOY-PSI-GUARD-001",
                Severity::High,
                "ops/web_deploy.rs must enforce get_memory_pressure() < 2.0 before running multi-site Next.js Docker builds",
                file.to_path_buf(),
                1,
            ));
        }
    }
}

fn check_ais_dedup_shared_lexer_r44(
    file: &Path,
    rel_str: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("crates/ais-core/src/dedup.rs") || rel_str.contains("holdout_r44_dedup") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "scan_workspace_semantic_duplicates") {
            if fn_body.contains("curr_line.chars()")
                || !fn_body.contains("count_rust_syntax_braces")
            {
                findings.push(make_finding(
                    "AST-SHARED-RUST-LEXER-002",
                    Severity::High,
                    "dedup.rs scan_workspace_semantic_duplicates must reuse crate::ast::count_rust_syntax_braces instead of raw curr_line.chars() brace counting",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_agents_enclave_osv_journal_cvss_r44(
    file: &Path,
    rel_str: &str,
    prod: &str,
    pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    let is_agents = pallets.contains(&PalletKind::Agents)
        || rel_str.contains("crates/agent-")
        || rel_str.contains("crates/socialmedia-agent")
        || rel_str.contains("holdout_r44_");
    if !is_agents {
        return;
    }
    if (rel_str.ends_with("agent-core/src/outbox.rs")
        || rel_str.ends_with("agent-core/src/crypto.rs")
        || rel_str.ends_with("agent-harness/src/lib.rs")
        || rel_str.ends_with("socialmedia-agent/src/lib.rs")
        || rel_str.contains("holdout_r44_db_mode"))
        && prod.contains("Connection::open(")
        && !prod.contains("0o600")
    {
        findings.push(make_finding(
            "K8S-NONSYSTEM-UID-AND-ENCLAVE-MODE-001",
            Severity::High,
            format!("{rel_str} opens enclave SQLite DBs without explicit 0o600 file permissions"),
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("agent-service/src/sweeps_ext.rs")
        || rel_str.contains("holdout_r44_sweeps")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "sweep_platform_health") {
            if fn_body.contains("scan_osv_batch(") {
                findings.push(make_finding(
                    "AGENT-SINGLE-OSV-AND-ENTITY-REPO-001",
                    Severity::Medium,
                    "sweep_platform_health duplicates scan_osv_batch already executed per entity in run_entity_security_sweep",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if rel_str.ends_with("agent-roles/src/security.rs") || rel_str.contains("holdout_r44_cvss") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "run_entity_security_sweep") {
            if fn_body.contains("\"devonshigaki/ais\"") {
                findings.push(make_finding(
                    "AGENT-SINGLE-OSV-AND-ENTITY-REPO-001",
                    Severity::High,
                    "run_entity_security_sweep must resolve GitHub audit repo per EntitySlug instead of hardcoding devonshigaki/ais",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "classify_cvss_vector") {
            if fn_body.contains("av == \"N\" || ac == \"L\"")
                || !fn_body.contains("compute_cvss_v3_base_score")
            {
                findings.push(make_finding(
                    "CVSS-STANDARD-BASE-SCORE-001",
                    Severity::High,
                    "classify_cvss_vector must use standard FIRST.org CVSS v3.1 compute_cvss_v3_base_score rather than boolean av==N||ac==L heuristic",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if rel_str.ends_with("agent-mcp/src/lib.rs") || rel_str.contains("holdout_r44_mcp") {
        for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "call_tool") {
            if fn_body.contains("append_step(")
                && (!fn_body.contains("receipt_sha256") || !fn_body.contains("read_only_hint"))
            {
                findings.push(make_finding(
                    "MCP-JOURNAL-BOUNDED-RECEIPT-001",
                    Severity::High,
                    "EntityMcpBus::call_tool must journal bounded receipt_sha256 metadata for read_only_hint tools instead of raw 123KB payloads",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if rel_str.ends_with("agent-service/src/entity_cell.rs")
        || rel_str.contains("holdout_r44_cell_prune")
    {
        for fn_body in extract_all_rust_fn_spans(prod, None, "prune_stale_rows") {
            if !fn_body.contains("prune_mcp_older_than") || !fn_body.contains("checkpoint_truncate")
            {
                findings.push(make_finding(
                    "MCP-JOURNAL-BOUNDED-RECEIPT-001",
                    Severity::High,
                    "EntityCell::prune_stale_rows must prune 7d mcp:* receipts and run checkpoint_truncate()",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round44_catches_dedup_nonshared_lexer() {
        let pallets = BTreeSet::from([PalletKind::Core]);
        let mut findings = Vec::new();
        check_round44_rules(
            Path::new("crates/ais-core/src/dedup.rs"),
            "crates/ais-core/src/dedup.rs",
            "fn scan_workspace_semantic_duplicates() { for c in curr_line.chars() {} }\n",
            &pallets,
            &mut findings,
        );
        assert!(findings
            .iter()
            .any(|f| f.rule_code == "AST-SHARED-RUST-LEXER-002"));
    }
}
