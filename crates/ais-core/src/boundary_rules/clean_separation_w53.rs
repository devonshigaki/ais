use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w53_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    check_w53_core_mcp_bijection(ctx, findings);
    if !ctx.pallets.contains(&PalletKind::SovereignSrv) {
        return;
    }
    check_w53_srv_configs(ctx, findings);
    check_w53_srv_lean_formal(ctx, findings);
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    check_w53_srv_rust_ops_and_dr(ctx, prod, findings);
    check_w53_srv_rust_cloud_and_parity(ctx, prod, findings);
}

fn emit_w53(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
    rule: &str,
    sev: Severity,
    msg: &str,
) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_w53_core_mcp_bijection(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if ctx.norm.ends_with("crates/ais-core/src/lens.rs") || ctx.norm.ends_with("/w53/lens.rs") {
        for s in extract_all_rust_fn_spans(prod, None, "handle_mcp_jsonrpc_with_topology") {
            if s.contains("\"ais_lens_file\"") && !s.contains("\"ais_context_pack\"") {
                emit_w53(
                    ctx,
                    findings,
                    "AIS-MCP-TOOL-BIJECTION-001",
                    Severity::Critical,
                    "MCP tools/call dispatcher must accept every tool listed in mcp_tools_manifest() including ais_context_pack",
                );
                break;
            }
        }
    } else if ctx.norm.ends_with("crates/ais-cli/src/mcp_stdio.rs")
        || ctx.norm.ends_with("/w53/mcp_stdio.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "ensure_cached_topology") {
            if s.contains("\"ais_blast_radius\"") && !s.contains("\"ais_context_pack\"") {
                emit_w53(
                    ctx,
                    findings,
                    "AIS-MCP-TOOL-BIJECTION-001",
                    Severity::High,
                    "mcp_stdio::ensure_cached_topology must include ais_context_pack in topology cache sharing",
                );
                break;
            }
        }
    }
}

fn parse_systemd_mem_mib(raw: &str, key: &str) -> Option<u64> {
    raw.lines().find_map(|line| {
        let t = line.trim();
        let val = t.strip_prefix(key)?.trim();
        if let Some(g) = val.strip_suffix('G') {
            g.parse::<u64>().ok().map(|n| n * 1024)
        } else if let Some(m) = val.strip_suffix('M') {
            m.parse::<u64>().ok()
        } else {
            None
        }
    })
}

fn check_w53_srv_configs(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with(".slice") || ctx.norm.ends_with("sovereign-llama-burst.service") {
        if ctx.raw.contains("MemorySwapMax=0") {
            if let (Some(hi), Some(mx)) = (
                parse_systemd_mem_mib(ctx.raw, "MemoryHigh="),
                parse_systemd_mem_mib(ctx.raw, "MemoryMax="),
            ) {
                if hi > mx
                    || (hi < mx
                        && !matches!(
                            ctx.file.file_name().and_then(|n| n.to_str()),
                            Some("burstllm.slice" | "docker.slice" | "posthog.slice")
                        ))
                {
                    emit_w53(
                        ctx,
                        findings,
                        "SRV-CGROUP-SWAPLESS-HIERARCHY-008",
                        Severity::High,
                        "Swapless MemorySwapMax=0 unit must keep MemoryHigh <= MemoryMax (MemoryHigh < MemoryMax reserved for async page-cache reclaim slices)",
                    );
                }
            }
        }
        if (ctx.norm.ends_with("aiops.slice") || ctx.norm.ends_with("/w53/aiops.slice"))
            && parse_systemd_mem_mib(ctx.raw, "MemoryMax=").is_some_and(|mx| mx < 10_240)
        {
            emit_w53(
                ctx,
                findings,
                "SRV-CGROUP-SWAPLESS-HIERARCHY-008",
                Severity::Critical,
                "aiops.slice MemoryMax must be >= 10G (10240 MiB) to fit all 6 co-resident AI services without cgroup OOM",
            );
        }
    }

    if ctx.norm.ends_with("sovereign-llama-burst.service") {
        if ctx.raw.contains("EnvironmentFile=/etc/freshcredit/") {
            emit_w53(
                ctx,
                findings,
                "SRV-ETC-SSOT-FALLBACK-001",
                Severity::High,
                "sovereign-llama-burst.service must prefix '-' on legacy /etc/freshcredit EnvironmentFile",
            );
        }
        return;
    }

    if (ctx.norm.ends_with("00-admission-policies.yaml")
        || ctx.norm.ends_with("/w53/00-admission-policies.yaml"))
        && (!ctx.raw.contains("protect-minio")
            || !ctx.raw.contains("protect-sovereign-drive")
            || !ctx.raw.contains("freshcredit-beta-libsql"))
    {
        emit_w53(
            ctx,
            findings,
            "SRV-PORTFOLIO-VERIFY-PARITY-001",
            Severity::High,
            "00-admission-policies.yaml must protect minio, freshcredit-beta-*, and protect-sovereign-drive",
        );
    }
}

fn check_w53_srv_lean_formal(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("SovereignServerMath.lean") {
        if ctx.raw.contains("def aiopsSliceMaxMiB : Nat := 8192")
            || ctx.raw.contains("\naxiom ")
            || ctx.raw.contains("\nopaque ")
        {
            emit_w53(
                ctx,
                findings,
                "FORMAL-LAKE-AXIOM-COUPLING-002",
                Severity::High,
                "SovereignServerMath.lean must encode 10240 MiB aiops.slice budget and forbid axiom/opaque declarations",
            );
        }
    } else if (ctx.norm.ends_with("docs/formal_methods/Check.lean")
        || ctx.norm.ends_with("/w53/Check.lean"))
        && !ctx.raw.contains("Lean.collectAxioms")
    {
        emit_w53(
            ctx,
            findings,
            "FORMAL-LAKE-AXIOM-COUPLING-002",
            Severity::High,
            "docs/formal_methods/Check.lean must verify all theorem axioms via Lean.collectAxioms",
        );
    }
}

fn check_w53_srv_rust_ops_and_dr(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("crates/shigaki-srv/src/cgroups.rs")
        || ctx.norm.ends_with("/w53/cgroups.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "enforce_slices") {
            let compact: String = s.chars().filter(|c| !c.is_whitespace()).collect();
            if compact.contains("(\"aiops.slice\",Some(8*1024*1024*1024))") {
                emit_w53(
                    ctx,
                    findings,
                    "SRV-CGROUP-SWAPLESS-HIERARCHY-008",
                    Severity::Critical,
                    "cgroups::enforce_slices must match aiops.slice 10 GiB budget (not 8 GiB)",
                );
                break;
            }
        }
    } else if ctx.norm.ends_with("crates/shigaki-srv/src/dr/backup.rs")
        || ctx.norm.ends_with("/w53/backup.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "backup_host_configs") {
            if s.contains("req_paths")
                && s.contains("\"etc/freshcredit\"")
                && !s.contains("etc/shigaki-srv")
            {
                emit_w53(
                    ctx,
                    findings,
                    "SRV-ETC-SSOT-FALLBACK-001",
                    Severity::High,
                    "backup_host_configs must treat /etc/freshcredit and /etc/shigaki-srv symmetrically with exists() fallback",
                );
                break;
            }
        }
    } else if ctx
        .norm
        .ends_with("crates/shigaki-srv/src/ops/agent_deploy.rs")
        || ctx.norm.ends_with("/w53/agent_deploy.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "run_agent_deploy") {
            if !s.contains("verify_deploy_repo_provenance") {
                emit_w53(
                    ctx,
                    findings,
                    "SRV-DEPLOY-PROVENANCE-TOTALITY-001",
                    Severity::High,
                    "run_agent_deploy must enforce SEC-GIT-002/003 and manifest attestation via verify_deploy_repo_provenance",
                );
                break;
            }
        }
    } else if ctx
        .norm
        .ends_with("crates/shigaki-srv/src/ops/web_deploy.rs")
        || ctx.norm.ends_with("/w53/web_deploy.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "run_web_deploy") {
            if !s.contains("verify_deploy_repo_provenance") {
                emit_w53(
                    ctx,
                    findings,
                    "SRV-DEPLOY-PROVENANCE-TOTALITY-001",
                    Severity::High,
                    "run_web_deploy must enforce SEC-GIT-002/003 and manifest attestation via verify_deploy_repo_provenance",
                );
                break;
            }
        }
    } else if ctx.norm.ends_with("crates/shigaki-srv/src/ops/host_ops.rs")
        || ctx.norm.ends_with("/w53/host_ops.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "package_and_import_core_images") {
            if s.contains("Dockerfile.nomt-sidecar") && !s.contains("verify_deploy_repo_provenance")
            {
                emit_w53(
                    ctx,
                    findings,
                    "SRV-DEPLOY-PROVENANCE-TOTALITY-001",
                    Severity::High,
                    "freshprotocol nomt-sidecar deploy must enforce verify_deploy_repo_provenance",
                );
                break;
            }
        }
    } else if ctx.norm.ends_with("crates/shigaki-srv/src/ops/pro_ssd.rs")
        || ctx.norm.ends_with("/w53/pro_ssd.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "run_ais_promote") {
            if !s.contains("verify_deploy_repo_provenance") || !s.contains("acquire_named_lock") {
                emit_w53(
                    ctx,
                    findings,
                    "SRV-DEPLOY-PROVENANCE-TOTALITY-001",
                    Severity::High,
                    "run_ais_promote must acquire flock and enforce verify_deploy_repo_provenance",
                );
                break;
            }
        }
        for s in extract_all_rust_fn_spans(prod, None, "run_pro_ssd_provision_luks2") {
            if s.contains("\"cryptsetup\"")
                && (!s.contains("--perf-no_read_workqueue")
                    || !s.contains("--perf-no_write_workqueue"))
            {
                emit_w53(
                    ctx,
                    findings,
                    "SRV-PORTFOLIO-VERIFY-PARITY-001",
                    Severity::High,
                    "pro_ssd LUKS2 open must pass --perf-no_read_workqueue --perf-no_write_workqueue --allow-discards",
                );
                break;
            }
        }
    }
}

fn check_w53_srv_rust_cloud_and_parity(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if ctx
        .norm
        .ends_with("crates/shigaki-gcp-promoter/src/cloud.rs")
        || ctx.norm.ends_with("/w53/cloud.rs")
    {
        let compact_cloud: String = prod.chars().filter(|c| !c.is_whitespace()).collect();
        if compact_cloud.contains("env_or(\"AWS_API_BASE\",\"https://amazonaws.com\")")
            || prod.contains("/s3/{bucket}")
            || prod.contains("\"clientToken\"")
            || !prod.contains("ListBucketResult")
            || !prod.contains("RSAES_OAEP_SHA_256")
            || !prod.contains("Zeroizing::new([0u8; 32])")
        {
            emit_w53(
                ctx,
                findings,
                "SRV-AWS-WIRE-PROTOCOL-001",
                Severity::Critical,
                "AwsAdapter must use regional AWS endpoints, S3 XML ListBucketResult, RSAES_OAEP_SHA_256 KMS Decrypt, valid ECS UpdateService, Query-form EC2/RDS, and Zeroizing SigV4 keys",
            );
        }
    } else if ctx
        .norm
        .ends_with("crates/shigaki-srv/src/verify/parity.rs")
        || ctx.norm.ends_with("/w53/parity.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "check_dr_bare_git_heads") {
            if !s.contains("freshprotocol.git")
                || !s.contains("agents.git")
                || !s.contains("ais.git")
                || !s.contains("research.git")
            {
                emit_w53(
                    ctx,
                    findings,
                    "CLEAN-SEP-PORTFOLIO-8REPO-001",
                    Severity::High,
                    "check_dr_bare_git_heads must enforce all 8 portfolio bare git mirrors including freshprotocol, agents, ais, and research",
                );
                break;
            }
        }
    } else if ctx.norm.ends_with("crates/shigaki-srv/src/hw_telemetry.rs")
        || ctx.norm.ends_with("/w53/hw_telemetry.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "collect_cooler_telemetry") {
            if s.contains("c.thermal_resistance_c_per_w = cold;") {
                emit_w53(
                    ctx,
                    findings,
                    "SRV-PORTFOLIO-VERIFY-PARITY-001",
                    Severity::High,
                    "collect_cooler_telemetry must export total 2-node thermal resistance (cold + rad) in thermal_resistance_c_per_w",
                );
                break;
            }
        }
    } else if ctx.norm.ends_with("xtask/src/autoresearch_eval.rs")
        || ctx.norm.ends_with("/w53/autoresearch_eval.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "compute_frozen_evaluator_sha256") {
            if !s.contains("include_bytes!(\"autoresearch.rs\")") {
                emit_w53(
                    ctx,
                    findings,
                    "AUTO-HARNESS-CLOSURE-003",
                    Severity::High,
                    "compute_frozen_evaluator_sha256 must seal autoresearch.rs alongside autoresearch_eval.rs and hw_ratchet.rs",
                );
                break;
            }
        }
    } else if ctx.norm.ends_with("xtask/src/autoresearch.rs")
        || ctx.norm.ends_with("/w53/autoresearch.rs")
    {
        for s in extract_all_rust_fn_spans(prod, None, "bench_whisper_vulkan") {
            if s.contains("whisper-server-vulkan") && !s.contains("whisper-server-cuda") {
                emit_w53(
                    ctx,
                    findings,
                    "AUTO-HARNESS-CLOSURE-003",
                    Severity::High,
                    "bench_whisper_vulkan must probe whisper-server-cuda with whisper-server-vulkan fallback",
                );
                break;
            }
        }
    }
}
