use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round100_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("crates/ais-core/") || ctx.norm.contains("crates/autoresearch-harness/") {
        return;
    }
    let is_agents =
        ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core);
    let is_srv = ctx.pallets.contains(&PalletKind::SovereignSrv);
    let is_fc = ctx.pallets.contains(&PalletKind::FreshCredit);
    let is_proto = is_fc || ctx.pallets.contains(&PalletKind::Core);

    if is_srv && (ctx.norm.ends_with(".yaml") || ctx.norm.ends_with(".yml")) {
        check_srv_yaml_r100(ctx, findings);
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if is_fc
        && (prod.contains("const ANCHOR_TIMEOUT: Duration = Duration::from_secs(5)")
            || prod.contains("const SEALER_ANCHOR_TIMEOUT: Duration = Duration::from_secs(10)"))
    {
        findings.push(make_finding(
            "ANCHOR-FINALITY-TIMEOUT-AND-NOMT-NETPOL-BIJECTION-001",
            Severity::High,
            "Background blockchain anchor timeout must exceed Substrate block + GRANDPA finality (>= 20s) to avoid cancelling in-flight extrinsics",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    if is_proto {
        for fn_body in extract_all_rust_fn_spans(prod, None, "build_anchoring_config") {
            if !fn_body.contains("SUBSTRATE_RPC_URL") {
                findings.push(make_finding(
                    "ANCHOR-FINALITY-TIMEOUT-AND-NOMT-NETPOL-BIJECTION-001",
                    Severity::High,
                    "build_anchoring_config must honor SUBSTRATE_RPC_URL env override rather than hardcoding localhost:9944",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "anchor_hash") {
            if fn_body.contains("create_hash") && !fn_body.contains("tokio::spawn") {
                findings.push(make_finding(
                    "ANCHOR-FINALITY-TIMEOUT-AND-NOMT-NETPOL-BIJECTION-001",
                    Severity::High,
                    "anchor_hash must run create_hash + store_via_nomt inside tokio::spawn so short client HTTP timeouts cannot cancel NOMT persistence",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "trusted_proxy_hops") {
            if !fn_body.contains("TRUSTED_PROXY_CIDRS") {
                findings.push(make_finding(
                    "PROXY-RATELIMIT-CLIENT-IP-ISOLATION-001",
                    Severity::High,
                    "trusted_proxy_hops must support CIDR ranges via TRUSTED_PROXY_CIDRS so K8s CNI ingress pods never collapse into a shared IP bucket",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if is_agents {
        for fn_body in
            extract_all_rust_fn_spans(prod, None, "fetch_and_audit_crm_duplicates_with_store")
        {
            if fn_body.contains("list_crm_index_companies") && !fn_body.contains("pass_number") {
                findings.push(make_finding(
                    "TWENTY-ACTIVE-ROW-PARITY-AND-PASS1-HYGIENE-001",
                    Severity::High,
                    "fetch_and_audit_crm_duplicates_with_store must gate SQLite crm_entity_index scans on twenty:companies pass_number >= 1",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if is_srv {
        for fn_body in extract_all_rust_fn_spans(prod, None, "evaluate_postgres_parity") {
            if fn_body.contains("crm_count") && !fn_body.contains("crm_active_count") {
                findings.push(make_finding(
                    "TWENTY-ACTIVE-ROW-PARITY-AND-PASS1-HYGIENE-001",
                    Severity::High,
                    "evaluate_postgres_parity must assert active non-deleted Twenty CRM companies (crm_active_count) separately from tombstone totals",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "check_postgres_parity") {
            if fn_body.contains(".company") && !fn_body.contains("deletedAt") {
                findings.push(make_finding(
                    "TWENTY-ACTIVE-ROW-PARITY-AND-PASS1-HYGIENE-001",
                    Severity::High,
                    "check_postgres_parity must query active Twenty companies with WHERE \"deletedAt\" IS NULL",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "dispatch_ring_event") {
            if fn_body.contains("MEMORY RECLAIM") && !fn_body.contains("read_kswapd_pgsteal_total")
            {
                findings.push(make_finding(
                    "EBPF-KSWAPD-PGSTEAL-DELTA-AND-WARN-LOG-COOLDOWN-001",
                    Severity::High,
                    "dispatch_ring_event must gate MEMORY RECLAIM [eBPF kswapd0] warnings on positive /proc/vmstat pgsteal_kswapd delta",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "handle_alert_conn") {
            if fn_body.contains("Prometheus alerts received")
                && !fn_body.contains("should_log_alert_payload")
            {
                findings.push(make_finding(
                    "EBPF-KSWAPD-PGSTEAL-DELTA-AND-WARN-LOG-COOLDOWN-001",
                    Severity::High,
                    "handle_alert_conn must apply warning-log deduplication via should_log_alert_payload",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_srv_yaml_r100(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("06-blockchain.yaml") {
        if ctx.raw.contains("freshcredit-blockchain:latest") {
            findings.push(make_finding(
                "ANCHOR-FINALITY-TIMEOUT-AND-NOMT-NETPOL-BIJECTION-001",
                Severity::Critical,
                "06-blockchain.yaml freshcredit-blockchain-explorer image must be pinned by @sha256: digest",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        if ctx.raw.contains("name: nomt-sidecar") && !ctx.raw.contains("BLOCKCHAIN_API_URL") {
            findings.push(make_finding(
                "ANCHOR-FINALITY-TIMEOUT-AND-NOMT-NETPOL-BIJECTION-001",
                Severity::High,
                "06-blockchain.yaml nomt-sidecar must wire in-cluster BLOCKCHAIN_API_URL and BLOCKCHAIN_API_KEY",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }
    if ctx.norm.ends_with("02-network-policies.yaml")
        && ctx.raw.contains("allow-substrate-wg-chain-egress")
        && !ctx.raw.contains("allow-nomt-coredns-and-explorer-egress")
    {
        findings.push(make_finding(
            "ANCHOR-FINALITY-TIMEOUT-AND-NOMT-NETPOL-BIJECTION-001",
            Severity::High,
            "02-network-policies.yaml must define allow-nomt-coredns-and-explorer-egress (CoreDNS :53 + explorer :8080) for nomt-sidecar",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("05-core.yaml") || ctx.norm.ends_with("05-core-beta.yaml"))
        && (ctx.raw.contains("name: freshcredit-api")
            || ctx.raw.contains("name: freshcredit-beta-api"))
        && (!ctx.raw.contains("TRUST_PROXY_HEADERS") || !ctx.raw.contains("TRUSTED_PROXY_CIDRS"))
    {
        findings.push(make_finding(
            "PROXY-RATELIMIT-CLIENT-IP-ISOLATION-001",
            Severity::High,
            "freshcredit-api / freshcredit-beta-api Deployments must set TRUST_PROXY_HEADERS and TRUSTED_PROXY_CIDRS",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn round100_catches_anchor_timeout_nomt_netpol_proxy_ip_twenty_active_and_ebpf_pgsteal() {
        let fc = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        let proto = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        let ag = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
        let srv = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);

        let bad_fc = RoundScanCtx::new(
            Path::new("relocated/blockchain_anchor.rs"),
            "relocated/blockchain_anchor.rs",
            "const ANCHOR_TIMEOUT: Duration = Duration::from_secs(5);\n",
            &fc,
        )
        .unwrap();
        let mut f1 = Vec::new();
        check_round100_rules(&bad_fc, &mut f1);
        assert!(f1
            .iter()
            .any(|x| x.rule_code == "ANCHOR-FINALITY-TIMEOUT-AND-NOMT-NETPOL-BIJECTION-001"));

        let bad_proto = RoundScanCtx::new(
            Path::new("relocated/proto100.rs"),
            "relocated/proto100.rs",
            "fn build_anchoring_config() { let u = \"http://localhost:9944\"; }\nfn trusted_proxy_hops() { let _ = TRUSTED_PROXY_IPS; }\n",
            &proto,
        )
        .unwrap();
        let mut f2 = Vec::new();
        check_round100_rules(&bad_proto, &mut f2);
        assert!(f2
            .iter()
            .any(|x| x.rule_code == "ANCHOR-FINALITY-TIMEOUT-AND-NOMT-NETPOL-BIJECTION-001"));
        assert!(f2
            .iter()
            .any(|x| x.rule_code == "PROXY-RATELIMIT-CLIENT-IP-ISOLATION-001"));

        let bad_ag = RoundScanCtx::new(
            Path::new("relocated/ag100.rs"),
            "relocated/ag100.rs",
            "pub async fn fetch_and_audit_crm_duplicates_with_store() { let _ = st.list_crm_index_companies(); }\n",
            &ag,
        )
        .unwrap();
        let mut f3 = Vec::new();
        check_round100_rules(&bad_ag, &mut f3);
        assert!(f3
            .iter()
            .any(|x| x.rule_code == "TWENTY-ACTIVE-ROW-PARITY-AND-PASS1-HYGIENE-001"));

        let bad_srv = RoundScanCtx::new(
            Path::new("relocated/srv100.rs"),
            "relocated/srv100.rs",
            "pub fn evaluate_postgres_parity(m: &PgParityMetrics) -> bool { m.crm_count >= 5966 }\nfn dispatch_ring_event() { tracing::warn!(\"MEMORY RECLAIM\"); }\nasync fn handle_alert_conn() { tracing::warn!(\"Prometheus alerts received: {:?}\", firing); }\n",
            &srv,
        )
        .unwrap();
        let mut f4 = Vec::new();
        check_round100_rules(&bad_srv, &mut f4);
        assert!(f4
            .iter()
            .any(|x| x.rule_code == "TWENTY-ACTIVE-ROW-PARITY-AND-PASS1-HYGIENE-001"));
        assert_eq!(
            f4.iter()
                .filter(|x| x.rule_code == "EBPF-KSWAPD-PGSTEAL-DELTA-AND-WARN-LOG-COOLDOWN-001")
                .count(),
            2
        );
    }
}
