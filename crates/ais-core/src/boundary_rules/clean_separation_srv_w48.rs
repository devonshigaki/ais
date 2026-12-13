use super::{
    extract_all_rust_fn_spans, extract_all_rust_fn_spans_with_1hop_helpers, make_finding,
    parse_yaml_docs, RoundScanCtx,
};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_srv_w48_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/ais-cli/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
        || ctx.norm.contains("node_modules/")
        || ctx.norm.contains("/target/")
    {
        return;
    }

    let is_srv =
        ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core);
    if !is_srv {
        return;
    }

    if ctx.norm.ends_with("infra/k8s/06-blockchain.yaml")
        || ctx.norm.contains("w48/06-blockchain.yaml")
    {
        check_substrate_eve_persistent_full_w48(ctx, findings);
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    check_substrate_verify_and_wal_and_pitr_w48(ctx, prod, findings);
}

fn check_substrate_eve_persistent_full_w48(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    for doc in parse_yaml_docs(ctx.raw) {
        if doc["kind"].as_str() != Some("Deployment")
            || doc["metadata"]["name"].as_str() != Some("substrate-node-eve")
        {
            continue;
        }
        let Some(containers) = doc["spec"]["template"]["spec"]["containers"].as_sequence() else {
            continue;
        };
        for c in containers {
            if c["name"].as_str() != Some("substrate-node") {
                continue;
            }
            let args: Vec<&str> = c["args"]
                .as_sequence()
                .into_iter()
                .flatten()
                .filter_map(|v| v.as_str())
                .collect();
            let reserved_count = args
                .iter()
                .filter(|a| a.starts_with("--reserved-nodes="))
                .count();
            if !args.contains(&"--state-pruning=256") || reserved_count < 2 {
                findings.push(make_finding(
                    "SUBSTRATE-OBSERVER-FINALITY-AND-PEERS-VERIFY-001",
                    Severity::High,
                    "substrate-node-eve must pin --state-pruning=256 and >= 2 --reserved-nodes peers for full-history sync stability",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
}

fn check_substrate_verify_and_wal_and_pitr_w48(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if ctx.norm.ends_with("verify/workloads.rs") || ctx.norm.contains("w48/workloads.rs") {
        for span in extract_all_rust_fn_spans(prod, None, "check_substrate_sync") {
            let discards_fin = span.contains("(_,")
                || span.contains(", _,")
                || !span.contains("parse_substrate_prom_peers")
                || !span.contains("NonSequentialFinalization");
            if discards_fin {
                findings.push(make_finding(
                    "SUBSTRATE-OBSERVER-FINALITY-AND-PEERS-VERIFY-001",
                    Severity::High,
                    "verify/workloads.rs::check_substrate_sync must enforce Eve finalized block lag, parse_substrate_prom_peers >= 1, and NonSequentialFinalization log rejection",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
        return;
    }

    if ctx.norm.ends_with("timers/wal_stream.rs") || ctx.norm.contains("w48/wal_stream.rs") {
        for span in extract_all_rust_fn_spans(prod, None, "dump_sqld_namespace") {
            if !span.contains("\"x-namespace\"") {
                findings.push(make_finding(
                    "SRV-WAL-STREAM-X-NAMESPACE-AND-PITR-TMPFS-MEMCG-001",
                    Severity::Critical,
                    "timers/wal_stream.rs::dump_sqld_namespace must send x-namespace header alongside Host for multi-tenant sqld /dump",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
        return;
    }

    if ctx.norm.ends_with("dr/pitr.rs") || ctx.norm.contains("w48/pitr.rs") {
        for span in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "run_pitr_sandbox") {
            let tight_mem = span.contains("\"--memory=1g\"") || span.contains("\"--memory=512m\"");
            if tight_mem || !span.contains("max_wal_size") || !span.contains("OOMKilled") {
                findings.push(make_finding(
                    "SRV-WAL-STREAM-X-NAMESPACE-AND-PITR-TMPFS-MEMCG-001",
                    Severity::High,
                    "dr/pitr.rs::run_pitr_sandbox must cap max_wal_size, allocate >= 2g memory for tmpfs WAL recovery, and inspect container OOMKilled state",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
        return;
    }

    if ctx.norm.ends_with("dr/verify.rs") || ctx.norm.contains("w48/dr_verify.rs") {
        for span in extract_all_rust_fn_spans(prod, None, "verify_entity_cluster_restore") {
            if span.contains("\"--memory=512m\"") {
                findings.push(make_finding(
                    "SRV-WAL-STREAM-X-NAMESPACE-AND-PITR-TMPFS-MEMCG-001",
                    Severity::High,
                    "dr/verify.rs::verify_entity_cluster_restore must allocate >= 1g memory for /dev/shm tmpfs pgdata_ram containers",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
        return;
    }

    if ctx.norm.ends_with("chassis_vault.rs") || ctx.norm.contains("w48/chassis_vault.rs") {
        for span in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "unlock_chassis_vault")
        {
            if !span.contains("unlock_and_mount_dr_ssd_if_present")
                || !span.contains("--test-passphrase")
            {
                findings.push(make_finding(
                    "CHASSIS-DR-SSD-BOOT-MOUNT-AND-KEYSLOT-VERIFY-001",
                    Severity::High,
                    "chassis_vault.rs::unlock_chassis_vault must mount L1 DR SSD via unlock_and_mount_dr_ssd_if_present and verify rotated v2 LUKS keys with --test-passphrase",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn srv_w48_smoke() {
        let pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        let mut out = Vec::new();
        for (rel, src) in [
            ("w48/workloads.rs", "pub fn check_substrate_sync() { let Some((a, _, b)) = parse_substrate_prom_heights(&r) else { return; }; }\n"),
            ("w48/06-blockchain.yaml", "kind: Deployment\nmetadata:\n  name: substrate-node-eve\nspec:\n  template:\n    spec:\n      containers:\n        - name: substrate-node\n          args: [\"--sync=full\"]\n"),
        ] {
            let ctx = RoundScanCtx::new(Path::new(rel), rel, src, &pallets).unwrap();
            check_srv_w48_rules(&ctx, &mut out);
        }
        assert_eq!(out.len(), 2);
    }
}
