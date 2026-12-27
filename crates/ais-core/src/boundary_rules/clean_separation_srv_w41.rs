use super::{extract_all_rust_fn_spans, make_finding, parse_yaml_docs, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_srv_w41_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::SovereignSrv) {
        return;
    }
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
    {
        return;
    }

    if ctx.norm.ends_with("04-libsql.yaml") || ctx.norm.contains("relocated/w41/04-libsql.yaml") {
        check_sqld_admin_and_85pct_cgroup_w41(ctx, findings);
        return;
    }
    if ctx.norm.ends_with("02-network-policies.yaml")
        || ctx.norm.contains("relocated/w41/02-network-policies.yaml")
    {
        check_libsql_admin_netpol_isolation_w41(ctx, findings);
        return;
    }
    if ctx.norm.ends_with("SovereignServerMath.lean")
        || ctx.norm.contains("relocated/w41/SovereignServerMath.lean")
    {
        check_lean_theorem18_w41(ctx, findings);
        return;
    }
    if ctx.norm.ends_with("99-flipper-presence.rules")
        || ctx.norm.contains("relocated/w41/flipper.rules")
    {
        check_flipper_udev_domain_and_product_remove_w41(ctx, findings);
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    let is_srv_crates = ctx.norm.contains("crates/shigaki-srv/src/")
        || ctx.norm.contains("crates/shigaki-gcp-promoter/src/")
        || ctx.norm.contains("crates/shigaki-srv-common/src/")
        || ctx.norm.contains("relocated/w41/");
    if !is_srv_crates {
        return;
    }

    check_agent_core_sqld_secret_w41(ctx, prod, findings);
    check_universal_time_iso_and_stamp_ssot_w41(ctx, prod, findings);
    check_reliability_l4_flipper_backup_and_dac_w41(ctx, prod, findings);
}

fn parse_k8s_mem_mib(raw: &str) -> Option<u32> {
    let v = raw.trim().trim_matches('"');
    if let Some(gi) = v.strip_suffix("Gi") {
        gi.parse::<u32>().ok().map(|n| n * 1024)
    } else if let Some(mi) = v.strip_suffix("Mi") {
        mi.parse::<u32>().ok()
    } else {
        None
    }
}

fn check_sqld_admin_and_85pct_cgroup_w41(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let mut sqld_deploys = 0usize;
    let mut total_sqld_mib = 0u32;
    for doc in parse_yaml_docs(ctx.raw) {
        if doc["kind"].as_str() != Some("Deployment") {
            continue;
        }
        let dep = doc["metadata"]["name"].as_str().unwrap_or("sqld");
        let Some(containers) = doc["spec"]["template"]["spec"]["containers"].as_sequence() else {
            continue;
        };
        for c in containers {
            let envs: Vec<(&str, &str)> = c["env"]
                .as_sequence()
                .into_iter()
                .flatten()
                .filter_map(|e| Some((e["name"].as_str()?, e["value"].as_str().unwrap_or(""))))
                .collect();
            let has_ns = envs
                .iter()
                .any(|&(k, v)| k == "SQLD_ENABLE_NAMESPACES" && v == "true");
            if !has_ns {
                continue;
            }
            sqld_deploys += 1;
            let has_admin = envs.iter().any(|&(k, _)| k == "SQLD_ADMIN_LISTEN_ADDR");
            let has_adm_key = envs.iter().any(|&(k, _)| k == "LIBSQL_ADMIN_AUTH_KEY");
            let has_jwt = envs.iter().any(|&(k, _)| k == "SQLD_AUTH_JWT_KEY");
            if !has_admin || !has_adm_key || !has_jwt {
                findings.push(make_finding(
                    "SQLD-MULTI-ENTITY-ADMIN-AUTH-AND-NETPOL-ISOLATION-001",
                    Severity::Critical,
                    format!(
                        "04-libsql.yaml {dep} with SQLD_ENABLE_NAMESPACES=true must configure SQLD_ADMIN_LISTEN_ADDR, LIBSQL_ADMIN_AUTH_KEY, and SQLD_AUTH_JWT_KEY"
                    ),
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
            let active_ns = envs
                .iter()
                .find(|&&(k, _)| k == "SQLD_MAX_ACTIVE_NAMESPACES")
                .and_then(|&(_, v)| v.parse::<u32>().ok());
            let mem_mib = c["resources"]["limits"]["memory"]
                .as_str()
                .and_then(parse_k8s_mem_mib);
            if let (Some(ns), Some(mib)) = (active_ns, mem_mib) {
                total_sqld_mib = total_sqld_mib.saturating_add(mib);
                if 2 * ns + 96 > (85 * mib) / 100 {
                    findings.push(make_finding(
                        "SCALE-SQLD-85PCT-CGROUP-ENVELOPE-AND-LEAN-THEOREM18-001",
                        Severity::High,
                        format!(
                            "04-libsql.yaml {dep} exceeds 85% PodNearMemoryOom worst-case envelope (2*{ns}+96 > 85% of {mib} MiB)"
                        ),
                        ctx.file.to_path_buf(),
                        1,
                    ));
                    return;
                }
            }
        }
    }
    if sqld_deploys >= 2 && total_sqld_mib != 2048 {
        findings.push(make_finding(
            "SCALE-SQLD-85PCT-CGROUP-ENVELOPE-AND-LEAN-THEOREM18-001",
            Severity::High,
            format!(
                "04-libsql.yaml combined sqld non-swap cgroup budget ({total_sqld_mib} MiB) must equal Lean 4 sqldCgroupMiB (2048 MiB)"
            ),
            ctx.file.to_path_buf(),
            1,
        ));
    }
}
fn check_libsql_admin_netpol_isolation_w41(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    for doc in parse_yaml_docs(ctx.raw) {
        if doc["kind"].as_str() != Some("NetworkPolicy") {
            continue;
        }
        let name = doc["metadata"]["name"].as_str().unwrap_or("");
        if !matches!(name, "protect-libsql" | "protect-zaplit-libsql") {
            continue;
        }
        for ing in doc["spec"]["ingress"].as_sequence().into_iter().flatten() {
            let allows_traefik = ing["from"]
                .as_sequence()
                .into_iter()
                .flatten()
                .any(|f| f["podSelector"]["matchLabels"]["app"].as_str() == Some("traefik"));
            let exposes_admin = ing["ports"]
                .as_sequence()
                .into_iter()
                .flatten()
                .any(|p| p["port"].as_u64() == Some(8081));
            if allows_traefik && exposes_admin {
                findings.push(make_finding(
                    "SQLD-MULTI-ENTITY-ADMIN-AUTH-AND-NETPOL-ISOLATION-001",
                    Severity::Critical,
                    format!(
                        "02-network-policies.yaml {name} must never expose admin port 8081 to traefik"
                    ),
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
}

fn check_lean_theorem18_w41(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.raw.contains("freshcreditActiveNs")
        && (!ctx
            .raw
            .contains("sqld_multi_entity_active_namespaces_bounded")
            || !ctx.raw.contains("(85 * freshcreditSqldCgroupMiB) / 100")
            || !ctx.raw.contains("(85 * zaplitSqldCgroupMiB) / 100"))
    {
        findings.push(make_finding(
            "SCALE-SQLD-85PCT-CGROUP-ENVELOPE-AND-LEAN-THEOREM18-001",
            Severity::High,
            "SovereignServerMath.lean Theorem 18 must prove 85% PodNearMemoryOom worst-case bound for freshcredit and zaplit sqld cgroups",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_flipper_udev_domain_and_product_remove_w41(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
) {
    let mut has_product_5740 = false;
    let mut has_product_5741 = false;
    for line in ctx.raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if t.contains("\"051d\"") || t.contains("\"0002\"") {
            findings.push(make_finding(
                "RELIABILITY-DUAL-CLOUD-L4-UDEV-DOMAIN-SEP-AND-ETC-DAC-001",
                Severity::High,
                "99-flipper-presence.rules must not duplicate APC UPS 051d:0002 rules owned by 99-apc-ups.rules",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
        if t.contains("ACTION!=\"remove\"")
            && t.contains("SUBSYSTEM==\"usb\"")
            && t.contains("ENV{DEVTYPE}==\"usb_device\"")
            && t.contains("ATTRS{idVendor}")
        {
            findings.push(make_finding(
                "RELIABILITY-DUAL-CLOUD-L4-UDEV-DOMAIN-SEP-AND-ETC-DAC-001",
                Severity::High,
                "99-flipper-presence.rules ACTION!=\"remove\" usb_device rules must use device-exact ATTR{idVendor}, not parent-walking ATTRS{idVendor}",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
        if t.contains("ACTION==\"remove\"")
            && (t.contains("ssh-lock") || t.contains("sovereign-flipper-lockdown@lock.service"))
        {
            if t.contains("ENV{PRODUCT}==\"483/5740/*\"") {
                has_product_5740 = true;
            }
            if t.contains("ENV{PRODUCT}==\"483/5741/*\"") {
                has_product_5741 = true;
            }
        }
    }
    if (ctx.raw.contains("ssh-lock") || ctx.raw.contains("sovereign-flipper-lockdown@lock.service"))
        && (!has_product_5740 || !has_product_5741)
    {
        findings.push(make_finding(
            "RELIABILITY-DUAL-CLOUD-L4-UDEV-DOMAIN-SEP-AND-ETC-DAC-001",
            Severity::High,
            "99-flipper-presence.rules ACTION==\"remove\" ssh-lock must match kernel-uevent ENV{PRODUCT}==\"483/5740/*\" and \"483/5741/*\" because sysfs ATTRS unlink before remove",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}
fn check_agent_core_sqld_secret_w41(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if ctx.norm.ends_with("ops/agent_deploy.rs")
        || ctx.norm.contains("relocated/w41/agent_deploy.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "ensure_zaplit_sqld_auth_secrets") {
            if !span.contains("ensure_core_sqld_admin_secret") {
                findings.push(make_finding(
                    "SQLD-MULTI-ENTITY-ADMIN-AUTH-AND-NETPOL-ISOLATION-001",
                    Severity::Critical,
                    "ops/agent_deploy.rs::ensure_zaplit_sqld_auth_secrets must also bootstrap ensure_core_sqld_admin_secret for freshcredit-libsql",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_universal_time_iso_and_stamp_ssot_w41(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if ctx.norm.contains("crates/shigaki-srv-common/") {
        return;
    }
    let compact: String = prod.chars().filter(|c| !c.is_whitespace()).collect();
    let has_raw_unix = compact
        .contains("SystemTime::now().duration_since(UNIX_EPOCH).map(|d|d.as_secs())")
        || compact.contains(
            "SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d|d.as_secs())",
        );
    let has_dup_hinnant = prod.contains("719_468") && prod.contains("146_097");
    let has_dup_wal_stamp = prod.contains("fn single_file_stamp(")
        || (prod.contains("fn file_meta_stamp(") && !prod.contains("sqlite_file_meta_stamp"));
    if has_raw_unix || has_dup_hinnant || has_dup_wal_stamp {
        findings.push(make_finding(
            "CLEAN-SEP-UNIVERSAL-UNIX-TIME-ISO-AND-SQLITE-STAMP-SSOT-001",
            Severity::High,
            "shigaki-srv / shigaki-gcp-promoter must use shigaki_srv_common::{format_utc_iso8601, shigv2::{unix_now_secs, sqlite_file_meta_stamp}} instead of raw UNIX_EPOCH / Hinnant / -wal stamp duplicates",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_reliability_l4_flipper_backup_and_dac_w41(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if ctx.norm.ends_with("hw_reliability.rs")
        || ctx.norm.contains("relocated/w41/hw_reliability.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "build_live_fault_tree_report") {
            if !span.contains("azure-dr-uploader.json")
                || !span.contains("azure_wal_wrap_pub.pem")
                || !span.contains("evaluate_fault_tree_with_cloud")
            {
                findings.push(make_finding(
                    "RELIABILITY-DUAL-CLOUD-L4-UDEV-DOMAIN-SEP-AND-ETC-DAC-001",
                    Severity::High,
                    "hw_reliability.rs::build_live_fault_tree_report must calibrate dual-cloud L4 from azure-dr-uploader.json + azure_wal_wrap_pub.pem via evaluate_fault_tree_with_cloud",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if ctx.norm.ends_with("flipper.rs") || ctx.norm.contains("relocated/w41/flipper.rs") {
        for span in extract_all_rust_fn_spans(prod, None, "handle_ssh_lockdown_ctl") {
            if !span.contains("prev.as_deref() == Some(body.as_bytes())")
                && !span.contains("prev.as_deref() != Some(body.as_bytes())")
            {
                findings.push(make_finding(
                    "RELIABILITY-DUAL-CLOUD-L4-UDEV-DOMAIN-SEP-AND-ETC-DAC-001",
                    Severity::High,
                    "flipper.rs::handle_ssh_lockdown_ctl must guard SSH_LOCKDOWN_CONF writes/reloads with prev.as_deref() == Some(body.as_bytes())",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if ctx.norm.ends_with("dr/backup.rs") || ctx.norm.contains("relocated/w41/backup.rs") {
        for span in extract_all_rust_fn_spans(prod, None, "backup_host_configs") {
            if !span.contains("\"etc/nut/ups.conf\"") {
                findings.push(make_finding(
                    "RELIABILITY-DUAL-CLOUD-L4-UDEV-DOMAIN-SEP-AND-ETC-DAC-001",
                    Severity::High,
                    "dr/backup.rs::backup_host_configs must archive etc/nut/ups.conf alongside etc/nut/upssched.conf",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if ctx.norm.ends_with("verify/parity.rs") || ctx.norm.contains("relocated/w41/parity.rs") {
        for span in extract_all_rust_fn_spans(prod, None, "audit_secret_dir_permissions") {
            if !span.contains("/mnt/dr_mirror/hourly_rpo/.sqlite_sha256") {
                findings.push(make_finding(
                    "RELIABILITY-DUAL-CLOUD-L4-UDEV-DOMAIN-SEP-AND-ETC-DAC-001",
                    Severity::High,
                    "verify/parity.rs::audit_secret_dir_permissions must also enforce 0600 DAC on /mnt/dr_mirror/hourly_rpo/.sqlite_sha256",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}
