use super::{extract_all_rust_fn_spans_with_1hop_helpers, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round132_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/ais-cli/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
        || ctx.norm.ends_with(".md")
        || ctx.norm.contains("/docs/")
        || ctx.norm.starts_with("docs/")
    {
        return;
    }

    let is_agents =
        ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core);
    let is_srv =
        ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core);

    if is_agents {
        check_zaplit_assets_and_compose_r132(ctx, findings);
    }
    check_zaplit_cleanup_and_dockerfile_variants_r132(ctx, findings);

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if is_srv {
        check_did_seed_dr_r132(ctx, prod, findings);
    }
    if is_agents {
        check_agents_ui_keyring_crypto_and_sweeps_r132(ctx, prod, findings);
    }
}

fn check_zaplit_assets_and_compose_r132(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("zaplit_app.html") || ctx.norm.contains("relocated/r132/zaplit_app.html")
    {
        let leaks_sibling = ctx.raw.contains("freshcredit-com")
            || ctx.raw.contains("freshcredit-org")
            || ctx.raw.contains("freshcredit-xyz")
            || ctx.raw.contains("personal-tism");
        if leaks_sibling {
            findings.push(make_finding(
                "ZAPLIT-CONTROL-PLANE-TENANT-DOM-NOSTORE-AND-KEYRING-001",
                Severity::Critical,
                "zaplit_app.html must not expose sibling FreshCredit/personal-tism entity slugs in public UI DOM",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }
    if (ctx.norm.ends_with("zaplit_app.js") || ctx.norm.contains("relocated/r132/zaplit_app.js"))
        && ctx.raw.contains("sessionStorage")
        && (!ctx.raw.contains("zaplit_reports_token:") || ctx.raw.contains(".innerHTML"))
    {
        findings.push(make_finding(
            "ZAPLIT-CONTROL-PLANE-TENANT-DOM-NOSTORE-AND-KEYRING-001",
            Severity::Critical,
            "zaplit_app.js must scope sessionStorage token keys per entity (zaplit_reports_token:) and forbid .innerHTML",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm == "infra/selfhost/docker-compose.yml"
        || ctx.norm.contains("relocated/r132/docker-compose.yml"))
        && ctx.raw.contains("SQLD_ENABLE_NAMESPACES")
        && (!ctx.raw.contains("SQLD_MAX_ACTIVE_NAMESPACES:")
            || !ctx.raw.contains("SQLD_MAX_CONCURRENT_CONNECTIONS:"))
    {
        findings.push(make_finding(
            "TELEMETRY-ZAPLIT-FINALITY-AND-SELFHOST-SQLD-BOUNDS-001",
            Severity::High,
            "Self-host docker-compose zaplit-libsql must bound SQLD_MAX_ACTIVE_NAMESPACES and SQLD_MAX_CONCURRENT_CONNECTIONS",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_zaplit_cleanup_and_dockerfile_variants_r132(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
) {
    if ctx.norm.ends_with("sovereign-dlq-relay.ts")
        || ctx.norm.contains("relocated/r132/sovereign-dlq-relay.ts")
    {
        if !ctx.raw.contains("[2002:") || !ctx.raw.contains("[5f00:") {
            findings.push(make_finding(
                "CLEAN-SEP-ZAPLIT-DLQ-IPV6-DOCKERFILE-VARIANT-AND-NO-N8N-MON-001",
                Severity::High,
                "sovereign-dlq-relay.ts must block RFC 4291/6890 IPv6 prefixes ([2002:, [5f00:) in parity with zaplit-com",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        return;
    }

    let fname = ctx.file.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if fname.starts_with("Dockerfile.")
        && !fname.ends_with(".dockerignore")
        && (ctx.norm.starts_with("examples/Dockerfile.") || ctx.norm.contains("zaplit"))
    {
        let unpinned = ctx.raw.lines().any(|l| {
            let t = l.trim();
            t.len() >= 5
                && t[..4].eq_ignore_ascii_case("FROM")
                && t.as_bytes()[4].is_ascii_whitespace()
                && !t.contains("@sha256:")
                && !t.eq_ignore_ascii_case("FROM scratch")
        });
        if unpinned {
            findings.push(make_finding(
                "CLEAN-SEP-ZAPLIT-DLQ-IPV6-DOCKERFILE-VARIANT-AND-NO-N8N-MON-001",
                Severity::High,
                "All Dockerfile.* variants must pin @sha256: immutable image digests",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        return;
    }

    if (ctx.norm.starts_with("monitoring/") || ctx.norm.contains("relocated/r132/monitoring/"))
        && (ctx.norm.ends_with(".yml") || ctx.norm.ends_with(".yaml") || ctx.norm.ends_with(".sh"))
        && (ctx.raw.contains("service=\"n8n\"")
            || ctx.raw.contains("service: n8n")
            || ctx.raw.contains("n8n-containers")
            || ctx.raw.contains("wiki.internal"))
    {
        findings.push(make_finding(
            "CLEAN-SEP-ZAPLIT-DLQ-IPV6-DOCKERFILE-VARIANT-AND-NO-N8N-MON-001",
            Severity::High,
            "zaplit monitoring configs must target sovereign-agent instead of retired n8n or wiki.internal endpoints",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_did_seed_dr_r132(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("dr/helpers.rs") || ctx.norm.contains("relocated/r132/helpers.rs") {
        for b in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "backup_sqlite_stores") {
            if !b.contains("stage_enclave_did_seeds") {
                findings.push(make_finding(
                    "DR-ENCLAVE-DID-SEED-3TIER-BACKUP-001",
                    Severity::Critical,
                    "dr/helpers::backup_sqlite_stores must archive 32-byte did_authority_seed*.bin enclave seeds via stage_enclave_did_seeds",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if ctx.norm.ends_with("dr/rpo.rs") || ctx.norm.contains("relocated/r132/rpo.rs") {
        for b in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "sync_rpo_agent_sqlite") {
            if !b.contains("stage_enclave_did_seeds") {
                findings.push(make_finding(
                    "DR-ENCLAVE-DID-SEED-3TIER-BACKUP-001",
                    Severity::Critical,
                    "dr/rpo::sync_rpo_agent_sqlite must encrypt 32-byte did_authority_seed*.bin files into hourly RPO",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if ctx.norm.ends_with("timers/wal_stream.rs")
        || ctx.norm.contains("relocated/r132/wal_stream.rs")
    {
        for b in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "ship_sqlite_stores") {
            if !b.contains("check_and_ship_did_seed") || !b.contains("collect_enclave_did_seeds") {
                findings.push(make_finding(
                    "DR-ENCLAVE-DID-SEED-3TIER-BACKUP-001",
                    Severity::Critical,
                    "wal_stream::ship_sqlite_stores must stream encrypted did_authority_seed*.bin changes",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if ctx.norm.ends_with("dr/verify.rs") || ctx.norm.contains("relocated/r132/verify.rs") {
        for b in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "verify_sqlite_component")
        {
            if !b.contains("did_authority_seed") {
                findings.push(make_finding(
                    "DR-ENCLAVE-DID-SEED-3TIER-BACKUP-001",
                    Severity::Critical,
                    "dr/verify::verify_sqlite_component must verify 32-byte did_authority_seed*.bin integrity inside sqlite_stores.enc",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_agents_ui_keyring_crypto_and_sweeps_r132(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if ctx.norm.ends_with("zaplit_ui.rs") || ctx.norm.contains("relocated/r132/zaplit_ui.rs") {
        let missing_html_hdr = prod.contains("fn security_html_headers(")
            && (!prod.contains("no-store") || !prod.contains("no-referrer"));
        let bad_overview =
            extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "zaplit_overview_api")
                .iter()
                .any(|b| {
                    !b.contains("enforce_sec_fetch_site")
                        || !b.contains("no_store_api_headers")
                        || !b.contains("redact_endpoint_for_ui(sqld_url)")
                        || !b.contains("redact_endpoint_for_ui(substrate_rpc_url)")
                        || b.contains("std::env::var(format!(\"SQLD_")
                });
        let bad_anchor =
            extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "zaplit_protocol_anchor_check")
                .iter()
                .any(|b| {
                    !b.contains("enforce_sec_fetch_site")
                        || !b.contains("no_store_api_headers")
                        || b.contains("std::env::var(format!(\"SQLD_")
                });
        if missing_html_hdr || bad_overview || bad_anchor {
            findings.push(make_finding(
                "ZAPLIT-CONTROL-PLANE-TENANT-DOM-NOSTORE-AND-KEYRING-001",
                Severity::Critical,
                "zaplit_ui.rs must enforce no-store + no-referrer + Sec-Fetch-Site, redact URLs, and read SQLD_* strictly via SingleEntityKeyring",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }
    if ctx.norm.ends_with("agent-service/src/lib.rs") || ctx.norm.contains("relocated/r132/lib.rs")
    {
        for fn_name in ["get_entity_daily_reports", "get_entity_activity_reports"] {
            for b in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, fn_name) {
                if !b.contains("enforce_sec_fetch_site") || !b.contains("no-store") {
                    findings.push(make_finding(
                        "ZAPLIT-CONTROL-PLANE-TENANT-DOM-NOSTORE-AND-KEYRING-001",
                        Severity::Critical,
                        "Report endpoints must enforce Sec-Fetch-Site and Cache-Control: no-store",
                        ctx.file.to_path_buf(),
                        1,
                    ));
                    return;
                }
            }
        }
    }
    if ctx.norm.ends_with("agent-core/src/crypto.rs")
        || ctx.norm.contains("relocated/r132/crypto.rs")
    {
        for b in
            extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "constant_time_compare_secrets")
        {
            if b.matches(".zeroize()").count() < 2 {
                findings.push(make_finding(
                    "ZAPLIT-CONTROL-PLANE-TENANT-DOM-NOSTORE-AND-KEYRING-001",
                    Severity::Critical,
                    "constant_time_compare_secrets must zeroize both SHA-256 secret digest buffers",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if ctx.norm.ends_with("sweeps_ext.rs") || ctx.norm.contains("relocated/r132/sweeps_ext.rs") {
        for b in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "sweep_platform_health") {
            if !b.contains("SUBSTRATE_RPC_URL_ZAPLIT") || !b.contains("SQLD_URL_ZAPLIT") {
                findings.push(make_finding(
                    "TELEMETRY-ZAPLIT-FINALITY-AND-SELFHOST-SQLD-BOUNDS-001",
                    Severity::High,
                    "sweep_platform_health must monitor ZaplitInc SUBSTRATE_RPC_URL_ZAPLIT finality and SQLD_URL_ZAPLIT health",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}
