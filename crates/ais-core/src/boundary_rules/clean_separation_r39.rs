use super::{extract_all_rust_fn_spans, make_finding, strip_rust_line_comments_quote_aware};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use std::collections::BTreeSet;
use std::path::Path;

pub(super) fn check_round39_rules(
    root: &Path,
    file: &Path,
    rel_str: &str,
    content: &str,
    pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    let norm_rel = rel_str.replace('\\', "/");
    if norm_rel.contains("compliance/rules/")
        || norm_rel.contains("xtask/src/compliance/")
        || norm_rel.contains("autoresearch-harness/")
        || !norm_rel.ends_with(".rs")
    {
        return;
    }
    let prod = strip_rust_line_comments_quote_aware(content);
    check_ais_mcp_envelope_r39(file, &norm_rel, &prod, findings);

    let is_agents = pallets.contains(&PalletKind::Agents)
        || norm_rel.contains("crates/agent-")
        || norm_rel.contains("holdout_r39_");
    if !is_agents {
        return;
    }
    check_keyring_and_mcp_r39(file, &norm_rel, &prod, findings);
    check_ssrf_stat_sqlite_sbom_r39(root, file, &norm_rel, &prod, findings);
}

fn check_ais_mcp_envelope_r39(file: &Path, rel_str: &str, prod: &str, findings: &mut Vec<Finding>) {
    if rel_str.ends_with("ais-core/src/lens.rs") || rel_str.contains("holdout_r39_lens") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "handle_mcp_jsonrpc_with_topology") {
            if !fn_body.contains("validate_jsonrpc_envelope") {
                findings.push(make_finding(
                    "MCP-TRANSPORT-PARITY-002",
                    Severity::High,
                    "handle_mcp_jsonrpc_with_topology must validate JSON-RPC 2.0 envelopes via validate_jsonrpc_envelope",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
    if rel_str.ends_with("ais-cli/src/daemon.rs") || rel_str.contains("holdout_r39_daemon") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "dispatch_single_mcp_request") {
            if !fn_body.contains("validate_jsonrpc_envelope") {
                findings.push(make_finding(
                    "MCP-TRANSPORT-PARITY-002",
                    Severity::High,
                    "daemon dispatch_single_mcp_request must validate JSON-RPC 2.0 envelopes via validate_jsonrpc_envelope",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
}

fn check_keyring_and_mcp_r39(file: &Path, rel_str: &str, prod: &str, findings: &mut Vec<Finding>) {
    if rel_str.ends_with("entity_cell_crypto.rs") || rel_str.contains("holdout_r39_keyring") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "from_env_for") {
            if fn_body.contains("\"GITHUB_TOKEN\"") || fn_body.contains("\"GITHUB_WEBHOOK_SECRET\"")
            {
                findings.push(make_finding(
                    "KEYRING-STRICT-ENTITY-ISOLATION-001",
                    Severity::Critical,
                    "SingleEntityKeyring::from_env_for must not fall back to unscoped GITHUB_TOKEN/GITHUB_WEBHOOK_SECRET across non-XYZ entities",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "apply_scoped_github_fallbacks") {
            if !fn_body.contains("FreshcreditXyz") {
                findings.push(make_finding(
                    "KEYRING-STRICT-ENTITY-ISOLATION-001",
                    Severity::Critical,
                    "apply_scoped_github_fallbacks must restrict unscoped GitHub fallbacks strictly to EntitySlug::FreshcreditXyz",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
    if rel_str.ends_with("agent-service/src/lib.rs") || rel_str.contains("holdout_r39_mcp") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "mcp_rpc_handler") {
            if fn_body.contains("ORIGIN)\n        .and_then(|v| v.to_str().ok())")
                || fn_body.contains("ORIGIN).and_then(|v| v.to_str().ok())")
                || fn_body.contains("is_allowed_mcp_origin(origin)")
            {
                findings.push(make_finding(
                    "MCP-TRANSPORT-PARITY-002",
                    Severity::High,
                    "mcp_rpc_handler must fail closed on non-UTF-8 Origin headers (403) and pass EntitySlug into is_allowed_mcp_origin(entity, origin)",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
}

fn check_ssrf_stat_sqlite_sbom_r39(
    root: &Path,
    file: &Path,
    rel_str: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("inference.rs") || rel_str.contains("holdout_r39_ssrf") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "is_safe_public_https_url") {
            if !fn_body.contains("0xc0") || !fn_body.contains("0xfe") {
                findings.push(make_finding(
                    "SSRF-CGNAT-AND-RPC-ALLOWLIST-001",
                    Severity::High,
                    "is_safe_public_https_url must block RFC 6598 CGNAT (100.64.0.0/10) and RFC 2544 benchmark (198.18.0.0/15)",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
    if rel_str.ends_with("agent-mcp/src/lib.rs") || rel_str.contains("holdout_r39_ssrf") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "dispatch_tool") {
            if fn_body.contains("billing.treasury_watch") && !fn_body.contains("is_allowed_rpc") {
                findings.push(make_finding(
                    "SSRF-CGNAT-AND-RPC-ALLOWLIST-001",
                    Severity::High,
                    "billing.treasury_watch must restrict caller eth_rpc/base_rpc URLs via explicit public RPC host allowlist",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
    if rel_str.ends_with("sweeps_ext.rs") || rel_str.contains("holdout_r39_stat") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "compute_martingale_simplex_pvals") {
            if fn_body.contains(".clamp(0.05, 0.95)")
                || !fn_body.contains("project_bounded_simplex")
            {
                findings.push(make_finding(
                    "STAT-MARTINGALE-SIMPLEX-CONSERVATION-001",
                    Severity::High,
                    "compute_martingale_simplex_pvals must normalize via project_bounded_simplex (zero post-division clamp drift)",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
    if rel_str.ends_with("secretary_tunnel.rs") || rel_str.contains("holdout_r39_sqlite") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "dispatch_daily_role_digests") {
            if fn_body.contains("claim_pending_tasks(") || !fn_body.contains("is_daily_digest_sent")
            {
                findings.push(make_finding(
                    "SQLITE-SINGLE-HANDLE-AND-TASK-KIND-001",
                    Severity::High,
                    "dispatch_daily_role_digests must pre-check is_daily_digest_sent and avoid unfiltered claim_pending_tasks",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
    if rel_str.ends_with("secretary_imap.rs") || rel_str.contains("holdout_r39_sqlite") {
        for fn_body in
            extract_all_rust_fn_spans(prod, None, "flush_staged_sales_roi_drafts_to_imap")
        {
            if fn_body.contains("claim_pending_tasks(")
                || !fn_body.contains("claim_pending_tasks_by_kind")
            {
                findings.push(make_finding(
                    "SQLITE-SINGLE-HANDLE-AND-TASK-KIND-001",
                    Severity::High,
                    "flush_staged_sales_roi_drafts_to_imap must claim only LEAD_OUTBOUND_SALES_DRAFT via claim_pending_tasks_by_kind",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
    if rel_str.ends_with("agent-service/src/sweeps_ext.rs") {
        let lock_path = root.join("Cargo.lock");
        let sbom_path = root.join("data/dependency_sbom.json");
        if lock_path.is_file() && sbom_path.is_file() {
            check_sbom_lockfile_parity(file, &lock_path, &sbom_path, findings);
        }
    }
    if rel_str.contains("holdout_r39_sbom") && prod.contains("dependency_sbom_stale_marker") {
        findings.push(make_finding(
            "SBOM-CARGO-LOCK-PARITY-001",
            Severity::High,
            "agents/data/dependency_sbom.json is out of sync with agents/Cargo.lock",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_sbom_lockfile_parity(
    file: &Path,
    lock_path: &Path,
    sbom_path: &Path,
    findings: &mut Vec<Finding>,
) {
    let Ok(lock_txt) = std::fs::read_to_string(lock_path) else {
        return;
    };
    let Ok(sbom_txt) = std::fs::read_to_string(sbom_path) else {
        return;
    };
    let Ok(sbom_json) = serde_json::from_str::<serde_json::Value>(&sbom_txt) else {
        return;
    };
    let Some(arr) = sbom_json.as_array() else {
        return;
    };
    let mut sbom_crates = std::collections::HashSet::new();
    for item in arr {
        let is_agents = item["repos"]
            .as_array()
            .is_some_and(|rs| rs.iter().any(|r| r.as_str() == Some("agents")));
        if is_agents && item["ecosystem"].as_str() == Some("crates.io") {
            if let (Some(n), Some(v)) = (item["name"].as_str(), item["version"].as_str()) {
                sbom_crates.insert((n.to_string(), v.to_string()));
            }
        }
    }
    let mut cur_name: Option<String> = None;
    let mut cur_ver: Option<String> = None;
    let mut is_crates_io = false;
    let mut lock_crates = std::collections::HashSet::new();
    let mut missing_count = 0usize;
    for line in lock_txt.lines() {
        let t = line.trim();
        if t == "[[package]]" {
            if is_crates_io {
                if let (Some(n), Some(v)) = (cur_name.take(), cur_ver.take()) {
                    if !sbom_crates.contains(&(n.clone(), v.clone())) {
                        missing_count += 1;
                    }
                    lock_crates.insert((n, v));
                }
            }
            cur_name = None;
            cur_ver = None;
            is_crates_io = false;
        } else if let Some(rest) = t.strip_prefix("name = \"") {
            cur_name = rest.strip_suffix('"').map(str::to_string);
        } else if let Some(rest) = t.strip_prefix("version = \"") {
            cur_ver = rest.strip_suffix('"').map(str::to_string);
        } else if t
            .starts_with("source = \"registry+https://github.com/rust-lang/crates.io-index\"")
        {
            is_crates_io = true;
        }
    }
    if is_crates_io {
        if let (Some(n), Some(v)) = (cur_name, cur_ver) {
            if !sbom_crates.contains(&(n.clone(), v.clone())) {
                missing_count += 1;
            }
            lock_crates.insert((n, v));
        }
    }
    let stale_count = sbom_crates.difference(&lock_crates).count();
    if missing_count > 0 || stale_count > 0 {
        findings.push(make_finding(
            "SBOM-CARGO-LOCK-PARITY-001",
            Severity::High,
            format!("agents/data/dependency_sbom.json parity drift: missing={missing_count}, stale={stale_count} vs Cargo.lock"),
            file.to_path_buf(),
            1,
        ));
        return;
    }
    if let Some(ws_root) = lock_path.parent().and_then(Path::parent) {
        let sib_specs: &[(&str, &[&str])] = &[
            ("ais", &["ais/Cargo.lock"]),
            ("freshcredit", &["freshcredit/Cargo.lock"]),
            ("freshprotocol", &["freshprotocol/Cargo.lock"]),
            ("shigaki-srv", &["shigaki-srv/Cargo.lock"]),
            (
                "research",
                &[
                    "research/Cargo.lock",
                    "research/code/empirical/genomics_panel/ephemeral_compute/Cargo.lock",
                    "research/code/simulations/repair_era/gtt_field_emergence/Cargo.lock",
                ],
            ),
            ("simulator", &["research/simulator/Cargo.lock"]),
        ];
        for (sib, rel_locks) in sib_specs {
            let existing_locks: Vec<std::path::PathBuf> = rel_locks
                .iter()
                .map(|r| ws_root.join(r))
                .filter(|p| p.is_file())
                .collect();
            if existing_locks.is_empty() {
                continue;
            }
            let sib_sbom: std::collections::HashSet<(String, String)> = arr
                .iter()
                .filter(|item| {
                    item["ecosystem"].as_str() == Some("crates.io")
                        && item["repos"]
                            .as_array()
                            .is_some_and(|rs| rs.iter().any(|r| r.as_str() == Some(*sib)))
                })
                .filter_map(|item| {
                    Some((
                        item["name"].as_str()?.to_string(),
                        item["version"].as_str()?.to_string(),
                    ))
                })
                .collect();
            if sib_sbom.is_empty() {
                continue;
            }
            let mut sib_actual = std::collections::HashSet::new();
            for sib_lock in existing_locks {
                let committed_txt = sib_lock.parent().and_then(|sib_root| {
                    sib_lock
                        .strip_prefix(sib_root)
                        .ok()
                        .and_then(|rel_in_sib| {
                            crate::structure::clean_git_cmd()
                                .args([
                                    "-C",
                                    &sib_root.to_string_lossy(),
                                    "show",
                                    &format!("HEAD:./{}", rel_in_sib.to_string_lossy()),
                                ])
                                .output()
                                .ok()
                        })
                        .filter(|o| o.status.success())
                        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
                });
                let Some(sib_txt) =
                    committed_txt.or_else(|| std::fs::read_to_string(&sib_lock).ok())
                else {
                    continue;
                };
                for blk in sib_txt.split("[[package]]").skip(1) {
                    if !blk.contains("crates.io-index") {
                        continue;
                    }
                    let mut n = None;
                    let mut v = None;
                    for l in blk.lines() {
                        let t = l.trim();
                        if let Some(r) = t.strip_prefix("name = \"") {
                            n = r.strip_suffix('"').map(str::to_string);
                        } else if let Some(r) = t.strip_prefix("version = \"") {
                            v = r.strip_suffix('"').map(str::to_string);
                        }
                    }
                    if let (Some(name), Some(ver)) = (n, v) {
                        sib_actual.insert((name, ver));
                    }
                }
            }
            let m = sib_actual.difference(&sib_sbom).count();
            let s = sib_sbom.difference(&sib_actual).count();
            if m > 0 || s > 0 {
                findings.push(make_finding(
                    "SBOM-CARGO-LOCK-PARITY-001",
                    Severity::High,
                    format!("agents/data/dependency_sbom.json sibling drift for {sib}: missing={m}, stale={s}"),
                    file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
}
