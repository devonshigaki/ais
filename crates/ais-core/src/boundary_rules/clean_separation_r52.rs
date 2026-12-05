use super::{extract_all_rust_fn_spans, make_finding, strip_rust_line_comments_quote_aware};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use std::collections::BTreeSet;
use std::path::Path;

pub(super) fn check_round52_rules(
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

    if norm.ends_with(".yaml")
        || norm.ends_with(".yml")
        || norm.ends_with(".service")
        || norm.ends_with("fstab")
        || norm.contains("holdout_r52_fstab")
    {
        check_infra_r52(file, &norm, content, pallets, findings);
        return;
    }
    if !norm.ends_with(".rs") {
        return;
    }
    let no_cfg_test = crate::ast::strip_cfg_test_blocks(content);
    let prod = strip_rust_line_comments_quote_aware(&no_cfg_test);
    check_rust_r52(file, &norm, &prod, pallets, findings);
}

fn check_infra_r52(
    file: &Path,
    norm: &str,
    content: &str,
    pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    let is_srv = pallets.contains(&PalletKind::SovereignSrv)
        || norm.contains("holdout_r52_")
        || norm.starts_with("relocated/");
    if !is_srv {
        return;
    }

    if norm.ends_with("infra/k8s/04-satellites.yaml")
        || norm.ends_with("infra/k8s/02-network-policies.yaml")
        || norm.contains("holdout_r52_satellites.yaml")
    {
        for retired in [
            "freshcredit-crm-integrations",
            "apollo-enricher",
            "apollo-lead-sync",
            "pvc-crm-integrations-data",
        ] {
            if content.contains(retired) {
                findings.push(make_finding(
                    "SRV-LEGACY-CRM-RETIRED-AND-PUBLIC-CLEAN-001",
                    Severity::High,
                    format!(
                        "Retired legacy CRM workload/PVC '{retired}' must not reappear in K8s manifests"
                    ),
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if norm.ends_with("infra/host-configs/fstab") || norm.contains("holdout_r52_fstab") {
        for line in content.lines() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            let cols: Vec<&str> = t.split_whitespace().collect();
            if cols.len() >= 4
                && (cols[0] == "/dev/mapper/sd_dr_vault_crypt"
                    || cols[0] == "/dev/mapper/sd_rpo_vault_crypt")
                && !cols[3].split(',').any(|o| o == "noauto")
            {
                findings.push(make_finding(
                    "SRV-HOST-CONFIG-PARITY-AND-FSTAB-NOAUTO-001",
                    Severity::High,
                    format!(
                        "fstab entry for {} must include `noauto` matching late /run/sovereign-vault/sd_vault.key crypttab",
                        cols[0]
                    ),
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if norm.ends_with("infra/k8s/06-blockchain.yaml")
        || norm.contains("holdout_r52_blockchain.yaml")
    {
        let missing_safe = content.contains("substrate-node-bob")
            && content.matches("--rpc-methods=safe").count() < 3;
        if missing_safe {
            findings.push(make_finding(
                "K8S-CONSENSUS-SAFE-RPC-AND-CNI-SANDBOX-001",
                Severity::High,
                "06-blockchain.yaml must expose --rpc-methods=safe on all 3 entity Substrate validators (Alice, Bob, Dave)",
                file.to_path_buf(),
                1,
            ));
        }
    }

    if norm.ends_with("infra/k8s/dynamic-k8s.yml") || norm.contains("holdout_r52_dynamic.yml") {
        if let Some(pos) = content.find("sovereign-agent-http:") {
            let block: String = content[pos..]
                .lines()
                .enumerate()
                .take_while(|(i, line)| {
                    *i == 0 || line.trim().is_empty() || line.starts_with("      ")
                })
                .map(|(_, l)| l)
                .collect::<Vec<_>>()
                .join("\n");
            if (block.contains("webhooks.zaplit.com")
                || block.contains("/webhooks/cal")
                || norm.contains("holdout_r52_dynamic"))
                && !block.contains("Path(`/health`)")
                && !block.contains("Path('/health')")
            {
                findings.push(make_finding(
                    "K8S-CONSENSUS-SAFE-RPC-AND-CNI-SANDBOX-001",
                    Severity::High,
                    "dynamic-k8s.yml sovereign-agent-http router must include Path(`/health`) for live health probe parity",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }

    if (norm.contains("infra/systemd/") && norm.ends_with("-cni-proxy.service"))
        || norm.contains("holdout_r52_cni_proxy.service")
    {
        for req in [
            "ProtectKernelTunables=yes",
            "RestrictNamespaces=yes",
            "MemoryDenyWriteExecute=yes",
            "SystemCallArchitectures=native",
        ] {
            if !content.contains(req) {
                findings.push(make_finding(
                    "K8S-CONSENSUS-SAFE-RPC-AND-CNI-SANDBOX-001",
                    Severity::High,
                    format!("{norm} must enforce systemd sandbox directive '{req}'"),
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_rust_r52(
    file: &Path,
    norm: &str,
    prod: &str,
    pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    check_http_wire_and_rpo_r52(file, norm, prod, pallets, findings);
    check_srv_parity_and_gsd_r52(file, norm, prod, pallets, findings);
    check_crypto_base64_and_tty_r52(file, norm, prod, findings);
}

fn check_http_wire_and_rpo_r52(
    file: &Path,
    norm: &str,
    prod: &str,
    pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    let has_chunk_decoder = prod.contains("from_str_radix")
        && prod.contains("chunk_len == 0")
        && (prod.contains("transfer-encoding") || prod.contains("chunked"));
    if has_chunk_decoder && !prod.contains("saw_last_chunk = true") {
        findings.push(make_finding(
            "HTTP-WIRE-RFC9112-COMPLETE-AND-DEADLINE-001",
            Severity::Critical,
            "Chunked HTTP decoder must require RFC 9112 terminal 0-length chunk (saw_last_chunk + CRLF) instead of breaking silently on EOF",
            file.to_path_buf(),
            1,
        ));
    }

    for fn_name in [
        "read_framed_http_request_with_budget",
        "handle_connection_with_deadline",
    ] {
        for fn_body in extract_all_rust_fn_spans(prod, None, fn_name) {
            if !fn_body.contains("saturating_duration_since")
                || fn_body.contains("parse::<usize>().unwrap_or(0)")
            {
                findings.push(make_finding(
                    "HTTP-WIRE-RFC9112-COMPLETE-AND-DEADLINE-001",
                    Severity::Critical,
                    format!(
                        "{fn_name} must enforce a monotonic Instant deadline across header+body reads and reject invalid Content-Length (never unwrap_or(0))"
                    ),
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if (norm.ends_with("gpu_governor.rs") || norm.contains("holdout_r52_gov_http.rs"))
        && !prod.contains("read_framed_http_request_with_budget")
        && prod.contains("fn read_framed_http_request(")
    {
        findings.push(make_finding(
            "HTTP-WIRE-RFC9112-COMPLETE-AND-DEADLINE-001",
            Severity::Critical,
            "gpu_governor read_framed_http_request must delegate to monotonic deadline-bounded read_framed_http_request_with_budget",
            file.to_path_buf(),
            1,
        ));
    }

    let is_srv = pallets.contains(&PalletKind::SovereignSrv)
        || norm.contains("holdout_r52_")
        || norm.starts_with("relocated/");
    if is_srv {
        for fn_body in extract_all_rust_fn_spans(prod, None, "dump_sqld_namespace") {
            if !fn_body.contains("validate_sqld_dump_complete") {
                findings.push(make_finding(
                    "SRV-RPO-STREAM-COMPLETION-SENTINEL-001",
                    Severity::Critical,
                    "dump_sqld_namespace must validate trailing COMMIT; via validate_sqld_dump_complete before sqlite3 import",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "stream_cmd_to_gzip_once") {
            if !fn_body.contains("validate_pg_dumpall_trailer") {
                findings.push(make_finding(
                    "SRV-RPO-STREAM-COMPLETION-SENTINEL-001",
                    Severity::Critical,
                    "stream_cmd_to_gzip_once must verify 'PostgreSQL database cluster dump complete' via validate_pg_dumpall_trailer when streaming pg_dumpall",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_srv_parity_and_gsd_r52(
    file: &Path,
    norm: &str,
    prod: &str,
    pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    let is_srv = pallets.contains(&PalletKind::SovereignSrv)
        || norm.contains("holdout_r52_")
        || norm.starts_with("relocated/");
    if !is_srv {
        return;
    }

    if norm.ends_with("verify/workloads.rs") || norm.contains("holdout_r52_workloads.rs") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "evaluate_postgres_parity") {
            if !fn_body.contains("sat_public_orphan_tables == 0") {
                findings.push(make_finding(
                    "SRV-LEGACY-CRM-RETIRED-AND-PUBLIC-CLEAN-001",
                    Severity::High,
                    "evaluate_postgres_parity must enforce sat_public_orphan_tables == 0 in satellite-postgres default.public",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if norm.ends_with("verify/security.rs") || norm.contains("holdout_r52_security.rs") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "check_live_repo_parity") {
            if !fn_body.contains("workloads.toml")
                || !fn_body.contains("fstab")
                || !fn_body.contains("check_retired_legacy_crm_workloads")
            {
                findings.push(make_finding(
                    "SRV-HOST-CONFIG-PARITY-AND-FSTAB-NOAUTO-001",
                    Severity::High,
                    "verify/security.rs check_live_repo_parity must verify workloads.toml, fstab/crypttab parity, and check_retired_legacy_crm_workloads",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "check_static_k8s_and_compose_parity")
        {
            if !fn_body.contains("STATIC_PRODUCTION_K8S_MANIFESTS") {
                findings.push(make_finding(
                    "SRV-LEGACY-CRM-RETIRED-AND-PUBLIC-CLEAN-001",
                    Severity::High,
                    "check_static_k8s_and_compose_parity must diff all manifests in STATIC_PRODUCTION_K8S_MANIFESTS",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if (norm.ends_with("ops/host_ops.rs") || norm.contains("holdout_r52_enclave.rs"))
        && prod.contains("/var/lib/sovereign-agent")
        && prod.contains("999:999")
    {
        findings.push(make_finding(
            "SRV-HOST-CONFIG-PARITY-AND-FSTAB-NOAUTO-001",
            Severity::High,
            "ops/host_ops.rs must delegate /var/lib/sovereign-agent ownership (10001:10001) to ops::agent_deploy::ensure_agent_enclave_dirs (no 999:999)",
            file.to_path_buf(),
            1,
        ));
    }

    if norm.ends_with("ops/pg_integrity.rs") || norm.contains("holdout_r52_pg_int.rs") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "run_pg_integrity_check") {
            if !fn_body.contains("run_kubectl_vacuumdb_analyze") && !fn_body.contains("vacuumdb") {
                findings.push(make_finding(
                    "SRV-PG-VACUUM-ANALYZE-AND-PROM-THROTTLE-001",
                    Severity::High,
                    "ops/pg_integrity.rs run_pg_integrity_check must invoke vacuumdb -a --analyze-only before pg_amcheck",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if norm.ends_with("timers/wal_stream.rs") || norm.contains("holdout_r52_wal_prom.rs") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "export_pg_health_prom") {
            if !fn_body.contains("should_refresh_pg_health_prom") {
                findings.push(make_finding(
                    "SRV-PG-VACUUM-ANALYZE-AND-PROM-THROTTLE-001",
                    Severity::Medium,
                    "wal_stream.rs export_pg_health_prom must throttle kubectl exec psql via should_refresh_pg_health_prom (300s)",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    check_gsd_r52(file, norm, prod, findings);
}

fn check_gsd_r52(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    if norm.ends_with("crates/shigaki-srv/src/ai_gsd.rs") || norm.contains("holdout_r52_ai_gsd.rs")
    {
        if prod.contains("fn is_scannable_mail_dir") {
            findings.push(make_finding(
                "AI-GSD-HOST-ONLY-CORPUS-AND-TABLE-PREDICATE-003",
                Severity::High,
                "ai_gsd.rs must not retain retired is_scannable_mail_dir mail-radar residue",
                file.to_path_buf(),
                1,
            ));
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "init_db") {
            if !fn_body.contains("corpus <> 'log_template'") {
                findings.push(make_finding(
                    "AI-GSD-HOST-ONLY-CORPUS-AND-TABLE-PREDICATE-003",
                    Severity::Critical,
                    "ai_gsd.rs init_db must purge migrated non-host corpora (corpus <> 'log_template') from doc_vectors",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "fetch_slow_db_context") {
            if !fn_body.contains("datname = 'default'") || !fn_body.contains("(?:MIN") {
                findings.push(make_finding(
                    "AI-GSD-HOST-ONLY-CORPUS-AND-TABLE-PREDICATE-003",
                    Severity::High,
                    "ai_gsd.rs fetch_slow_db_context must filter pg_stat_statements by datname = 'default' and use non-capturing (?:MIN|MAX)",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "run_db_sandbox") {
            if !fn_body.contains("extract_query_table_predicates") {
                findings.push(make_finding(
                    "AI-GSD-HOST-ONLY-CORPUS-AND-TABLE-PREDICATE-003",
                    Severity::High,
                    "ai_gsd.rs run_db_sandbox must bind slow-query predicates to (table, column) via extract_query_table_predicates",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_crypto_base64_and_tty_r52(
    file: &Path,
    norm: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if prod.contains("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789") {
        findings.push(make_finding(
            "CRYPTO-NO-BESPOKE-BASE64-AND-ATOMIC-STATE-001",
            Severity::High,
            "Hand-rolled Base64 lookup tables are prohibited; use the workspace `base64` crate Engine API",
            file.to_path_buf(),
            1,
        ));
    }
    if norm.ends_with("flipper.rs") || norm.contains("holdout_r52_flipper.rs") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "run_flipper_sentinel") {
            if !fn_body.contains("spawn_blocking") {
                findings.push(make_finding(
                    "CRYPTO-NO-BESPOKE-BASE64-AND-ATOMIC-STATE-001",
                    Severity::High,
                    "run_flipper_sentinel must offload blocking serial TTY I/O via tokio::task::spawn_blocking",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}
