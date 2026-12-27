use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w109_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    if ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core) {
        if ctx
            .norm
            .ends_with("crates/shigaki-srv/src/timers/wal_stream.rs")
        {
            if let Some(prod) = ctx.rust_prod.as_deref() {
                if prod.contains("fn dump_sqld_namespace_filtered")
                    && (!prod.contains("canonical_sqld_nonlease_sha256")
                        || !prod.contains("job_leases"))
                {
                    findings.push(make_finding(
                        "WAL-SQLD-EPHEMERAL-LEASE-DIGEST-001",
                        Severity::High,
                        "wal_stream.rs must exclude ephemeral job_leases/sync_leases via canonical_sqld_nonlease_sha256 before spawning sqlite3",
                        ctx.file.to_path_buf(),
                        1,
                    ));
                }
            }
        }
        if ctx.norm.ends_with("infra/cloudflare/failover-worker.js")
            && ctx.raw.contains("class SovereignEpochCoordinator")
            && ctx.raw.contains("async function handleWebSocketUpgrade(")
            && !ctx.raw.contains("prepareStatefulWsUpgrade")
        {
            findings.push(make_finding(
                "EDGE-WS-UPGRADE-LOW-CCN-AND-ORIGIN-VERIFY-001",
                Severity::Medium,
                "handleWebSocketUpgrade must delegate stateful WS prep via prepareStatefulWsUpgrade to stay CCN <= 10",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }
    if (ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core))
        && ctx
            .norm
            .ends_with("crates/agent-mcp/src/billing_security.rs")
    {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            for span in extract_all_rust_fn_spans(prod, None, "fetch_nvd_recent_cves_with_base") {
                if !span.contains("nvd_cache_get") || !span.contains("nvd_cache_put") {
                    findings.push(make_finding(
                        "AGENT-MCP-NVD-SHARED-TTL-CACHE-001",
                        Severity::Medium,
                        "fetch_nvd_recent_cves_with_base must cache public CVE responses via nvd_cache_get/nvd_cache_put",
                        ctx.file.to_path_buf(),
                        1,
                    ));
                    break;
                }
            }
        }
    }
}
