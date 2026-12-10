use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_srv_w38_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::SovereignSrv) {
        return;
    }
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
    {
        return;
    }

    if ctx.norm.ends_with("06-blockchain.yaml")
        || ctx.norm.contains("relocated/w38/blockchain.yaml")
    {
        check_substrate_bounded_caches_w38(ctx, findings);
        return;
    }

    if ctx.norm.ends_with("failover-worker.js")
        || ctx.norm.contains("relocated/w38/failover_worker.js")
    {
        check_do_watchdog_dlq_retention_w38(ctx, findings);
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    let is_srv_crates = ctx.norm.contains("crates/shigaki-srv/src/")
        || ctx.norm.contains("crates/shigaki-gcp-promoter/src/")
        || ctx.norm.contains("crates/shigaki-srv-common/src/")
        || ctx.norm.contains("relocated/w38/");
    if !is_srv_crates {
        return;
    }

    check_smart_attest_scrub_w38(ctx, prod, findings);
    check_nofollow_append_db_and_recreate_w38(ctx, prod, findings);
}

fn check_substrate_bounded_caches_w38(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.raw.contains("/usr/local/bin/freshcredit-node") {
        return;
    }
    for doc in super::parse_yaml_docs(ctx.raw) {
        if doc["kind"].as_str() != Some("Deployment") {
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
            let has_trie = args.iter().any(|a| a.starts_with("--trie-cache-size="));
            let has_rt = args
                .iter()
                .any(|a| a.starts_with("--max-runtime-instances="));
            let has_arena = c["env"]
                .as_sequence()
                .into_iter()
                .flatten()
                .any(|e| e["name"].as_str() == Some("MALLOC_ARENA_MAX"));
            if !has_trie || !has_rt || !has_arena {
                let dep = doc["metadata"]["name"].as_str().unwrap_or("substrate");
                findings.push(make_finding(
                    "K8S-SUBSTRATE-BOUNDED-TRIE-WASM-AND-ARENA-001",
                    Severity::High,
                    format!(
                        "06-blockchain.yaml {dep} must bound --trie-cache-size=, --max-runtime-instances=, and MALLOC_ARENA_MAX"
                    ),
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
}

fn check_do_watchdog_dlq_retention_w38(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let raw = ctx.js_prod.as_deref().unwrap_or(ctx.raw);
    if !raw.contains("async handleWatchdogTick(") {
        return;
    }
    if let Some(pos) = raw.find("async handleWatchdogTick(") {
        let end = (pos + 1200).min(raw.len());
        let slice = &raw[pos..end];
        if !slice.contains("pruneRetentionTables(") && !slice.contains("DLQ_RETENTION_MS") {
            findings.push(make_finding(
                "EDGE-DO-WATCHDOG-DLQ-RETENTION-NO-ALARM-STARVATION-001",
                Severity::High,
                "failover-worker.js handleWatchdogTick must invoke pruneRetentionTables(now) so heartbeat setAlarm() preemption never starves DLQ/audit retention",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }
}
fn check_smart_attest_scrub_w38(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("dr/verify.rs") || ctx.norm.contains("relocated/w38/dr_verify.rs") {
        for span in extract_all_rust_fn_spans(prod, None, "run_archive_scrub_checked") {
            if !span.contains("verified_files >= 1") || !span.contains("errors == 0") {
                findings.push(make_finding(
                    "DISK-SMART-ATTEST-FAILCLOSED-SCRUB-AND-MONOTONIC-001",
                    Severity::High,
                    "run_archive_scrub_checked must require errors == 0 && verified_files >= 1 (non-vacuous scrub)",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        return;
    }

    if ctx.norm.ends_with("disk_healer.rs") || ctx.norm.contains("relocated/w38/disk_healer.rs") {
        for span in extract_all_rust_fn_spans(prod, None, "validate_smart_attestation_json") {
            if !span.contains("smart_status")
                || !span.contains("allow_primary")
                || !span.contains("187")
                || !span.contains("norm_val <= thresh")
            {
                findings.push(make_finding(
                    "DISK-SMART-ATTEST-FAILCLOSED-SCRUB-AND-MONOTONIC-001",
                    Severity::High,
                    "validate_smart_attestation_json must enforce smart_status.passed, value > thresh, ID 187 == 0, and primary breakglass gating",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for span in extract_all_rust_fn_spans(prod, None, "run_smart_baseline_attest") {
            if !span.contains("run_archive_scrub_checked")
                || !span.contains("ratchet_smart_baseline_monotonic")
            {
                findings.push(make_finding(
                    "DISK-SMART-ATTEST-FAILCLOSED-SCRUB-AND-MONOTONIC-001",
                    Severity::High,
                    "run_smart_baseline_attest must run live run_archive_scrub_checked() for ARCHIVE_HDD_BY_ID and ratchet monotonically",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}
fn check_nofollow_append_db_and_recreate_w38(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if ctx.norm.ends_with("ai_gsd.rs") || ctx.norm.contains("relocated/w38/ai_gsd.rs") {
        for span in extract_all_rust_fn_spans(prod, None, "sqlite_exec") {
            if span.contains("OpenOptions::new()") || !span.contains("open_lock_0600_nofollow") {
                findings.push(make_finding(
                    "FS-NOFOLLOW-APPEND-DB-AND-RECREATE-0600-SSOT-001",
                    Severity::High,
                    "ai_gsd::sqlite_exec must initialize DB_PATH via open_lock_0600_nofollow instead of exists()+OpenOptions TOCTOU",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if ctx.norm.ends_with("flipper.rs") || ctx.norm.contains("relocated/w38/flipper.rs") {
        for span in extract_all_rust_fn_spans(prod, None, "append_log") {
            if span.contains("OpenOptions::new()") || !span.contains("open_append_0600_nofollow") {
                findings.push(make_finding(
                    "FS-NOFOLLOW-APPEND-DB-AND-RECREATE-0600-SSOT-001",
                    Severity::High,
                    "flipper::append_log must append via open_append_0600_nofollow instead of raw OpenOptions",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if ctx.norm.ends_with("chassis_vault.rs") || ctx.norm.contains("relocated/w38/chassis_vault.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "format_chassis_luks_image") {
            if span.contains("OpenOptions::new()") || !span.contains("recreate_new_0600") {
                findings.push(make_finding(
                    "FS-NOFOLLOW-APPEND-DB-AND-RECREATE-0600-SSOT-001",
                    Severity::High,
                    "chassis_vault::format_chassis_luks_image must create tmp_img via recreate_new_0600",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if ctx.norm.ends_with("timers/wal_stream.rs")
        || ctx.norm.contains("relocated/w38/wal_stream.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "gzip_file") {
            if span.contains("OpenOptions::new()") || !span.contains("recreate_new_0600") {
                findings.push(make_finding(
                    "FS-NOFOLLOW-APPEND-DB-AND-RECREATE-0600-SSOT-001",
                    Severity::High,
                    "wal_stream::gzip_file must create destination via recreate_new_0600",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if ctx.norm.ends_with("shigaki-gcp-promoter/src/cloud.rs")
        || ctx.norm.contains("relocated/w38/cloud.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "hydrate_sqld_from_archive") {
            if span.contains("OpenOptions::new()") || !span.contains("recreate_new_0600") {
                findings.push(make_finding(
                    "FS-NOFOLLOW-APPEND-DB-AND-RECREATE-0600-SSOT-001",
                    Severity::High,
                    "cloud::hydrate_sqld_from_archive must create enc_tmp via recreate_new_0600",
                    ctx.file.to_path_buf(),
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
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn w38_rules_catch_substrate_caches_do_dlq_retention_smart_attest_and_recreate_ssot() {
        let pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);

        let mut k8s_hits = Vec::new();
        let k8s_ctx = RoundScanCtx::new(
            Path::new("infra/k8s/06-blockchain.yaml"),
            "infra/k8s/06-blockchain.yaml",
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: substrate-node-eve\nspec:\n  template:\n    spec:\n      containers:\n        - name: substrate-node\n          image: gcr.io/x/node@sha256:1\n          command: [\"/usr/local/bin/freshcredit-node\"]\n          args:\n            - \"--db-cache=128\"\n",
            &pallets,
        )
        .unwrap();
        check_srv_w38_rules(&k8s_ctx, &mut k8s_hits);
        assert!(k8s_hits
            .iter()
            .any(|f| f.rule_code == "K8S-SUBSTRATE-BOUNDED-TRIE-WASM-AND-ARENA-001"));

        let mut do_hits = Vec::new();
        let do_ctx = RoundScanCtx::new(
            Path::new("infra/cloudflare/failover-worker.js"),
            "infra/cloudflare/failover-worker.js",
            "class C { async handleWatchdogTick(req, now) { await this.maybeVerifyCloudUnwrap(now); } }\n",
            &pallets,
        )
        .unwrap();
        check_srv_w38_rules(&do_ctx, &mut do_hits);
        assert!(do_hits
            .iter()
            .any(|f| f.rule_code == "EDGE-DO-WATCHDOG-DLQ-RETENTION-NO-ALARM-STARVATION-001"));

        let mut smart_hits = Vec::new();
        let smart_ctx = RoundScanCtx::new(
            Path::new("crates/shigaki-srv/src/disk_healer.rs"),
            "crates/shigaki-srv/src/disk_healer.rs",
            "pub fn run_smart_baseline_attest(_args: &[String]) -> bool { true }\n",
            &pallets,
        )
        .unwrap();
        check_srv_w38_rules(&smart_ctx, &mut smart_hits);
        assert!(smart_hits
            .iter()
            .any(|f| f.rule_code == "DISK-SMART-ATTEST-FAILCLOSED-SCRUB-AND-MONOTONIC-001"));

        let mut fs_hits = Vec::new();
        let fs_ctx = RoundScanCtx::new(
            Path::new("crates/shigaki-srv/src/flipper.rs"),
            "crates/shigaki-srv/src/flipper.rs",
            "pub fn append_log(p: &str) { let _ = OpenOptions::new().create(true).append(true).open(p); }\n",
            &pallets,
        )
        .unwrap();
        check_srv_w38_rules(&fs_ctx, &mut fs_hits);
        assert!(fs_hits
            .iter()
            .any(|f| f.rule_code == "FS-NOFOLLOW-APPEND-DB-AND-RECREATE-0600-SSOT-001"));
    }
}
