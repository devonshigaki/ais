use super::{
    extract_all_rust_fn_spans, extract_all_rust_fn_spans_with_1hop_helpers, make_finding,
    parse_yaml_docs, RoundScanCtx,
};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_srv_w40_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::SovereignSrv) {
        return;
    }
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
    {
        return;
    }

    if ctx.norm.ends_with("04-libsql.yaml") || ctx.norm.contains("relocated/w40/04-libsql.yaml") {
        check_sqld_scaling_w40(ctx, findings);
        return;
    }
    if ctx.norm.ends_with("08-cloudflared.yaml")
        || ctx.norm.contains("relocated/w40/08-cloudflared.yaml")
    {
        check_cloudflared_gomemlimit_w40(ctx, findings);
        return;
    }
    if ctx.norm.ends_with("06-blockchain.yaml")
        || ctx.norm.contains("relocated/w40/06-blockchain.yaml")
    {
        check_substrate_eve_db_cache_w40(ctx, findings);
        return;
    }
    if ctx.norm.ends_with("99-shigaki-sovereign.conf")
        || ctx.norm.contains("relocated/w40/99-shigaki-sovereign.conf")
    {
        check_sysctl_skmem_default_w40(ctx, findings);
        return;
    }
    if ctx.norm.ends_with("99-apc-ups.rules")
        || ctx.norm.ends_with("99-flipper-presence.rules")
        || ctx.norm.contains("relocated/w40/usb.rules")
    {
        check_usb_udev_no_bind_clobber_w40(ctx, findings);
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    let is_srv_crates = ctx.norm.contains("crates/shigaki-srv/src/")
        || ctx.norm.contains("crates/shigaki-gcp-promoter/src/")
        || ctx.norm.contains("crates/shigaki-srv-common/src/")
        || ctx.norm.contains("relocated/w40/");
    if !is_srv_crates {
        return;
    }

    check_scale_beta_deploy_and_wal_lrf_w40(ctx, prod, findings);
    check_usb_mode_verifier_w40(ctx, prod, findings);
    check_substrate_eve_sync_verify_w40(ctx, prod, findings);
    check_common_time_no_wal_reexport_and_ct_zeroize_w40(ctx, prod, findings);
}

fn check_sqld_scaling_w40(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    for doc in parse_yaml_docs(ctx.raw) {
        if doc["kind"].as_str() != Some("Deployment") {
            continue;
        }
        let dep = doc["metadata"]["name"].as_str().unwrap_or("sqld");
        let envs: Vec<(&str, &str)> = doc["spec"]["template"]["spec"]["containers"]
            .as_sequence()
            .into_iter()
            .flatten()
            .flat_map(|c| c["env"].as_sequence().into_iter().flatten())
            .filter_map(|e| Some((e["name"].as_str()?, e["value"].as_str().unwrap_or(""))))
            .collect();
        let has_ns = envs
            .iter()
            .any(|&(k, v)| k == "SQLD_ENABLE_NAMESPACES" && v == "true");
        if !has_ns {
            continue;
        }
        let max_active = envs
            .iter()
            .find(|&&(k, _)| k == "SQLD_MAX_ACTIVE_NAMESPACES")
            .and_then(|&(_, v)| v.parse::<u32>().ok());
        let max_conns = envs
            .iter()
            .find(|&&(k, _)| k == "SQLD_MAX_CONCURRENT_CONNECTIONS")
            .and_then(|&(_, v)| v.parse::<u32>().ok());
        if max_active.is_none_or(|v| v == 0) || max_conns.is_some_and(|v| v > 8192) {
            findings.push(make_finding(
                "SCALE-SQLD-ACTIVE-NS-CLOUDFLARED-GOMEMLIMIT-AND-SKMEM-001",
                Severity::High,
                format!(
                    "04-libsql.yaml {dep} with SQLD_ENABLE_NAMESPACES=true must set SQLD_MAX_ACTIVE_NAMESPACES and keep SQLD_MAX_CONCURRENT_CONNECTIONS <= 8192"
                ),
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}

fn check_cloudflared_gomemlimit_w40(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    for doc in parse_yaml_docs(ctx.raw) {
        if doc["kind"].as_str() != Some("Deployment")
            || doc["metadata"]["name"].as_str() != Some("cloudflared")
        {
            continue;
        }
        let has_gomemlimit = doc["spec"]["template"]["spec"]["containers"]
            .as_sequence()
            .into_iter()
            .flatten()
            .filter(|c| c["name"].as_str() == Some("cloudflared"))
            .flat_map(|c| c["env"].as_sequence().into_iter().flatten())
            .any(|e| {
                e["name"].as_str() == Some("GOMEMLIMIT")
                    && e["value"].as_str().is_some_and(|v| !v.is_empty())
            });
        if !has_gomemlimit {
            findings.push(make_finding(
                "SCALE-SQLD-ACTIVE-NS-CLOUDFLARED-GOMEMLIMIT-AND-SKMEM-001",
                Severity::High,
                "08-cloudflared.yaml cloudflared container must set GOMEMLIMIT within its 256Mi cgroup limit",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}

fn check_sysctl_skmem_default_w40(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    for key in ["net.core.rmem_default", "net.core.wmem_default"] {
        let bad = ctx.raw.lines().any(|l| {
            let t = l.trim();
            if t.starts_with('#') {
                return false;
            }
            t.split_once('=').is_some_and(|(lhs, rhs)| {
                lhs.trim() == key && rhs.trim().parse::<u64>().is_ok_and(|v| v > 262_144)
            })
        });
        if bad {
            findings.push(make_finding(
                "SCALE-SQLD-ACTIVE-NS-CLOUDFLARED-GOMEMLIMIT-AND-SKMEM-001",
                Severity::High,
                format!("99-shigaki-sovereign.conf {key} must be <= 262144 to prevent per-socket kernel memory bloat"),
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}

fn check_substrate_eve_db_cache_w40(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
            let db_cache = c["args"]
                .as_sequence()
                .into_iter()
                .flatten()
                .filter_map(|v| v.as_str())
                .find_map(|a| a.strip_prefix("--db-cache="))
                .and_then(|v| v.parse::<u32>().ok());
            if db_cache.is_none_or(|v| v < 256) {
                findings.push(make_finding(
                    "K8S-SUBSTRATE-OBSERVER-DB-CACHE-AND-SYNC-VERIFY-001",
                    Severity::High,
                    "substrate-node-eve must set --db-cache=256 (or higher) to avoid fast-sync RocksDB thrashing",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
}

fn check_usb_udev_no_bind_clobber_w40(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let mut saw_flipper_0483_5740 = false;
    let mut has_flipper_0483_5740_dac = false;
    for line in ctx.raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let is_usb_dev =
            t.contains("SUBSYSTEM==\"usb\"") && t.contains("ENV{DEVTYPE}==\"usb_device\"");
        if !is_usb_dev {
            continue;
        }
        let is_apc = t.contains("idVendor") && t.contains("\"051d\"") && t.contains("\"0002\"");
        let is_flipper = t.contains("idVendor")
            && t.contains("\"0483\"")
            && (t.contains("\"5740\"") || t.contains("\"5741\""));
        if (is_apc || is_flipper) && t.contains("ACTION==\"add|change\"") {
            findings.push(make_finding(
                "UDEV-USB-NO-BIND-MODE-CLOBBER-ACTION-NOT-REMOVE-001",
                Severity::High,
                "USB udev DAC/PM rules for 051d:0002 / 0483:574x must use ACTION!=\"remove\" so kernel bind events cannot revert mode 0660 to 0664",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
        if is_flipper && t.contains("\"5740\"") {
            saw_flipper_0483_5740 = true;
            if t.contains("GROUP=\"plugdev\"") && t.contains("MODE=\"0660\"") {
                has_flipper_0483_5740_dac = true;
            }
        }
    }
    if saw_flipper_0483_5740 && !has_flipper_0483_5740_dac {
        findings.push(make_finding(
            "UDEV-USB-NO-BIND-MODE-CLOBBER-ACTION-NOT-REMOVE-001",
            Severity::High,
            "99-flipper-presence.rules must set GROUP=\"plugdev\", MODE=\"0660\" on 0483:5740 usb_device nodes",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}
fn check_scale_beta_deploy_and_wal_lrf_w40(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if ctx.norm.ends_with("ops/beta_deploy.rs") || ctx.norm.contains("relocated/w40/beta_deploy.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "sync_live_systemd_and_traefik") {
            if !span.contains("/etc/sysctl.d/99-shigaki-sovereign.conf")
                || !span.contains("\"sysctl\"")
            {
                findings.push(make_finding(
                    "SCALE-SQLD-ACTIVE-NS-CLOUDFLARED-GOMEMLIMIT-AND-SKMEM-001",
                    Severity::High,
                    "sync_live_systemd_and_traefik must sync 99-shigaki-sovereign.conf to /etc/sysctl.d/ and reload via sysctl",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if ctx.norm.ends_with("timers/wal_stream.rs")
        || ctx.norm.contains("relocated/w40/wal_stream.rs")
    {
        for span in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "ship_sqlite_stores") {
            if !span.contains("MAX_SQLITE_DELTAS_PER_TICK")
                || !span.contains("collect_sqld_delta_candidates")
            {
                findings.push(make_finding(
                    "SCALE-SQLD-ACTIVE-NS-CLOUDFLARED-GOMEMLIMIT-AND-SKMEM-001",
                    Severity::High,
                    "ship_sqlite_stores must bound per-tick SQLite delta shipments via MAX_SQLITE_DELTAS_PER_TICK with LRF sorting",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if ctx.norm.ends_with("dr/rpo.rs") || ctx.norm.contains("relocated/w40/rpo.rs") {
        for span in extract_all_rust_fn_spans(prod, None, "sync_rpo_sqld") {
            if !span.contains("should_dump_sqld_rpo") {
                findings.push(make_finding(
                    "SCALE-SQLD-ACTIVE-NS-CLOUDFLARED-GOMEMLIMIT-AND-SKMEM-001",
                    Severity::High,
                    "sync_rpo_sqld must pre-check should_dump_sqld_rpo (mtime/len stamp) before calling dump_sqld_namespace on idle user namespaces",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_usb_mode_verifier_w40(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("verify/security.rs") || ctx.norm.contains("relocated/w40/security.rs") {
        for span in extract_all_rust_fn_spans(prod, None, "check_udev_rules_perms") {
            if !span.contains("check_usb_device_node_perms") {
                findings.push(make_finding(
                    "UDEV-USB-NO-BIND-MODE-CLOBBER-ACTION-NOT-REMOVE-001",
                    Severity::High,
                    "check_udev_rules_perms must call check_usb_device_node_perms to fail closed on 0664 USB nodes",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}
fn check_substrate_eve_sync_verify_w40(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if ctx.norm.ends_with("verify/workloads.rs") || ctx.norm.contains("relocated/w40/workloads.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "check_substrate_sync") {
            if !span.contains("substrate-node-eve")
                || !span.contains("parse_substrate_prom_heights")
                || !span.contains("Reverting to full sync mode")
            {
                findings.push(make_finding(
                    "K8S-SUBSTRATE-OBSERVER-DB-CACHE-AND-SYNC-VERIFY-001",
                    Severity::High,
                    "check_substrate_sync must verify zaplit substrate-node-eve via :9615/metrics and fail closed on 'Reverting to full sync mode'",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_common_time_no_wal_reexport_and_ct_zeroize_w40(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if !ctx.norm.contains("/timers/") {
        for forbidden in [
            "timers::wal_stream::format_utc_iso8601",
            "timers::wal_stream::unix_now_secs",
            "timers::wal_stream::sha256_file_hex",
        ] {
            if prod.contains(forbidden) {
                findings.push(make_finding(
                    "CLEAN-SEP-COMMON-TIME-NO-WAL-REEXPORT-AND-CT-ZEROIZE-001",
                    Severity::High,
                    format!(
                        "Non-timer module must import time/hash primitives from shigaki_srv_common directly instead of {forbidden}"
                    ),
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
        for rest in prod.split("timers::wal_stream::{").skip(1) {
            let group = rest.split('}').next().unwrap_or("");
            if group.contains("format_utc_iso8601")
                || group.contains("unix_now_secs")
                || group.contains("sha256_file_hex")
            {
                findings.push(make_finding(
                    "CLEAN-SEP-COMMON-TIME-NO-WAL-REEXPORT-AND-CT-ZEROIZE-001",
                    Severity::High,
                    "Non-timer module must import format_utc_iso8601/unix_now_secs/sha256_file_hex from shigaki_srv_common directly",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }

    if ctx.norm.ends_with("shigaki-srv-common/src/security.rs")
        || ctx.norm.contains("relocated/w40/common_security.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "constant_time_eq_bytes") {
            if span.matches("zeroize()").count() < 2 {
                findings.push(make_finding(
                    "CLEAN-SEP-COMMON-TIME-NO-WAL-REEXPORT-AND-CT-ZEROIZE-001",
                    Severity::High,
                    "constant_time_eq_bytes must zeroize its stack SHA-256 digest buffers after comparison",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if ctx.norm.ends_with("timers/ups.rs") || ctx.norm.ends_with("timers/vault_unseal.rs") {
        for span in extract_all_rust_fn_spans(prod, None, "restart_nut_driver_with_cooldown")
            .into_iter()
            .chain(extract_all_rust_fn_spans(
                prod,
                None,
                "ensure_vault_kms_token_fresh",
            ))
        {
            if (span.contains("NUT_DRIVER_RESTART_TS_PATH") || span.contains("STAMP_FILE"))
                && span.contains("0o644")
            {
                findings.push(make_finding(
                    "CLEAN-SEP-COMMON-TIME-NO-WAL-REEXPORT-AND-CT-ZEROIZE-001",
                    Severity::High,
                    "Control-plane state stamp files (NUT_DRIVER_RESTART_TS_PATH / STAMP_FILE) must be written 0o600, not 0o644",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}
