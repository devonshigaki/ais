use super::{
    extract_all_rust_fn_spans, extract_all_rust_fn_spans_with_1hop_helpers, make_finding,
    parse_yaml_docs, RoundScanCtx,
};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_srv_w49_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    let is_fc =
        ctx.pallets.contains(&PalletKind::FreshCredit) || ctx.pallets.contains(&PalletKind::Core);

    if is_srv {
        check_srv_k8s_and_edge_w49(ctx, findings);
    }
    if is_fc {
        check_fc_tf_and_intl_w49(ctx, findings);
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if is_srv {
        check_srv_rust_w49(ctx, prod, findings);
    }
    if is_fc {
        check_fc_rust_w49(ctx, prod, findings);
    }
}

fn check_srv_k8s_and_edge_w49(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("infra/k8s/05-core.yaml")
        || ctx.norm.ends_with("infra/k8s/05-core-beta.yaml")
        || ctx.norm.ends_with("/w49/k8s_core.yaml")
    {
        for line in ctx.raw.lines() {
            let t = line.trim();
            if t.starts_with("value:")
                && (t.contains("://sqld.freshcredit-com.svc.cluster.local")
                    || t.contains("://sqld-beta.freshcredit-com.svc.cluster.local"))
                && !t.contains(":8081")
            {
                let prev_idx = ctx.raw.find(t).unwrap_or(0);
                let ctx_window = &ctx.raw[prev_idx.saturating_sub(120)..prev_idx];
                if ctx_window.contains("TURSO_URL")
                    || ctx_window.contains("DATABASE_URL")
                    || ctx_window.contains("FRESHCREDIT_DATABASE__URL")
                    || ctx_window.contains("STAGING_DATABASE_URL")
                {
                    findings.push(make_finding(
                        "SQLD-CONSUMER-DEFAULT-NS-ROUTING-PARITY-001",
                        Severity::Critical,
                        "K8s sqld consumer DB URLs must target default.<svc>... (or /v1/namespaces/default) when --enable-namespaces is active",
                        ctx.file.to_path_buf(),
                        1,
                    ));
                    return;
                }
            }
        }
        return;
    }

    if ctx.norm.ends_with("infra/k8s/00-coredns-custom.yaml")
        || ctx.norm.ends_with("/w49/coredns.yaml")
    {
        if !ctx.raw.contains("sqld\\.freshcredit-com")
            || !ctx.raw.contains("sqld-beta\\.freshcredit-com")
            || !ctx.raw.contains("zaplit-sqld\\.zaplit")
        {
            findings.push(make_finding(
                "SQLD-CONSUMER-DEFAULT-NS-ROUTING-PARITY-001",
                Severity::Critical,
                "00-coredns-custom.yaml must rewrite *.sqld.freshcredit-com, *.sqld-beta.freshcredit-com, and *.zaplit-sqld.zaplit subdomains",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        return;
    }
    if ctx.norm.ends_with("infra/k8s/02-network-policies.yaml")
        || ctx.norm.ends_with("/w49/netpol.yaml")
    {
        for doc in parse_yaml_docs(ctx.raw) {
            if doc["metadata"]["name"].as_str() == Some("allow-substrate-wg-chain-egress") {
                let s = serde_json::to_string(&doc).unwrap_or_default();
                if !s.contains("substrate-node-eve") {
                    findings.push(make_finding(
                        "K8S-SUBSTRATE-EVE-NETPOL-BLOCKS-PRUNING-AND-FINALITY-001",
                        Severity::High,
                        "allow-substrate-wg-chain-egress must permit TCP 30333 egress from Alice to zaplit/substrate-node-eve",
                        ctx.file.to_path_buf(),
                        1,
                    ));
                    return;
                }
            }
        }
        return;
    }

    if ctx.norm.ends_with("infra/k8s/06-blockchain.yaml")
        || ctx.norm.ends_with("/w49/blockchain.yaml")
    {
        for doc in parse_yaml_docs(ctx.raw) {
            if doc["metadata"]["name"].as_str() == Some("substrate-node-eve") {
                if let Some(c0) = doc["spec"]["template"]["spec"]["containers"]
                    .as_sequence()
                    .and_then(|s| s.first())
                {
                    let args: Vec<&str> = c0["args"]
                        .as_sequence()
                        .into_iter()
                        .flatten()
                        .filter_map(|v| v.as_str())
                        .collect();
                    if !args.iter().any(|a| a.starts_with("--blocks-pruning=")) {
                        findings.push(make_finding(
                            "K8S-SUBSTRATE-EVE-NETPOL-BLOCKS-PRUNING-AND-FINALITY-001",
                            Severity::High,
                            "substrate-node-eve with --sync=warp must pass --blocks-pruning=256 so Phase-2 backfill does not trigger Same-block-request bans",
                            ctx.file.to_path_buf(),
                            1,
                        ));
                        return;
                    }
                }
            }
        }
        return;
    }

    if (ctx.norm.ends_with("infra/cloudflare/failover-worker.js")
        || ctx.norm.contains("w49/failover-worker.js"))
        && ctx.raw.contains("maybeVerifyCloudUnwrap")
        && !ctx.raw.contains("cloud_unwrap_ok === 0 ? 60000")
    {
        findings.push(make_finding(
            "EDGE-UNWRAP-FAST-RETRY-AND-OS-MBR-BOOT-FLAG-001",
            Severity::High,
            "failover-worker.js::maybeVerifyCloudUnwrap must use fast 60s retry when cloud_unwrap_ok === 0 instead of 55m alert stall",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_fc_tf_and_intl_w49(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx
        .norm
        .ends_with("infra/modules/gcp/serverless-service/variables.tf")
        || ctx.norm.ends_with("/w49/tf_vars.tf")
    {
        if let Some(blk) = ctx
            .raw
            .split("variable \"service_account\"")
            .nth(1)
            .and_then(|s| s.split('}').next())
        {
            if blk.contains("default") {
                findings.push(make_finding(
                    "TF-GCP-ZERO-DEFAULT-COMPUTE-SA-PARITY-001",
                    Severity::Critical,
                    "serverless-service/variables.tf service_account must be required (no default = null falling back to compute SA)",
                    ctx.file.to_path_buf(),
                    1,
                ));
            }
        }
        return;
    }

    if ctx.norm.ends_with("infra/terraform/stacks/gcp/main.tf")
        || ctx.norm.ends_with("/w49/tf_main.tf")
    {
        if ctx.raw.contains("-compute@developer.gserviceaccount.com") {
            findings.push(make_finding(
                "TF-GCP-ZERO-DEFAULT-COMPUTE-SA-PARITY-001",
                Severity::Critical,
                "GCP Terraform must not reference the default compute service account",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
        for chunk in ctx.raw.split("module \"service_").skip(1) {
            if let Some(blk) = chunk.split("\n}\n").next() {
                if !blk.contains("service_account") {
                    findings.push(make_finding(
                        "TF-GCP-ZERO-DEFAULT-COMPUTE-SA-PARITY-001",
                        Severity::Critical,
                        "Every Cloud Run module \"service_*\" in stacks/gcp/main.tf must explicitly declare a dedicated service_account",
                        ctx.file.to_path_buf(),
                        1,
                    ));
                    return;
                }
            }
        }
        return;
    }

    if (ctx.norm.contains("freshcredit-com/messages/")
        && ctx.norm.ends_with(".json")
        && !ctx.norm.contains("/messages/ai/")
        && !ctx.norm.contains("/messages/app/"))
        || ctx.norm.ends_with("/w49/messages.json")
    {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(ctx.raw) {
            let missing = v["posts"]["relevanceLabel"].as_str().is_none()
                || v["provider"]["label"].as_str().is_none()
                || v["provider"]["contactSales"].as_str().is_none()
                || v["provider"]["viewPricing"].as_str().is_none()
                || v["consumer"]["launchApp"].as_str().is_none()
                || v["developer"]["title"].as_str().is_none()
                || v["developer"]["requestAccess"].as_str().is_none()
                || v["developer"]["viewDocs"].as_str().is_none();
            if missing {
                findings.push(make_finding(
                    "WEB-NEXT-INTL-POSTS-LOCALE-KEY-PARITY-001",
                    Severity::High,
                    "freshcredit-com locale bundle missing required next-intl SSR keys (posts.relevanceLabel / provider.{label,contactSales,viewPricing} / consumer.launchApp / developer.{title,requestAccess,viewDocs})",
                    ctx.file.to_path_buf(),
                    1,
                ));
            }
        }
    }
}

fn check_srv_rust_w49(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx
        .norm
        .ends_with("crates/shigaki-srv/src/verify/hardware.rs")
        || ctx.norm.ends_with("/w49/verify_hw.rs")
    {
        if prod.contains("evaluate_silicon_boot_readiness(")
            && (!prod.contains("flag != 0x80") || !prod.contains("ups_on_asmedia_xhci"))
        {
            findings.push(make_finding(
                "EDGE-UNWRAP-FAST-RETRY-AND-OS-MBR-BOOT-FLAG-001",
                Severity::High,
                "verify/hardware.rs::evaluate_silicon_boot_readiness must verify OS disk MBR active flag 0x80 and inspect ups_on_asmedia_xhci",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        return;
    }

    if ctx.norm.ends_with("crates/shigaki-srv/src/ops/host_ops.rs")
        || ctx.norm.ends_with("/w49/host_ops.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "run_power_tune") {
            if !span.contains("/sys/bus/usb/devices") || !span.contains("0000:05:00.") {
                findings.push(make_finding(
                    "SRV-USB-ROOTHUB-PM-ON-AND-UPS-XHCI-TELEMETRY-001",
                    Severity::High,
                    "host_ops.rs::run_power_tune must force PCI 0000:05:00./09:00. and /sys/bus/usb/devices root hubs power/control=on",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        return;
    }

    if (ctx.norm.ends_with("crates/shigaki-srv/src/hw_telemetry.rs")
        || ctx.norm.contains("w49/hw_telemetry.rs"))
        && (!prod.contains("shigaki_hw_ups_on_asmedia_xhci")
            || !prod.contains("detect_ups_on_asmedia_xhci"))
    {
        findings.push(make_finding(
            "SRV-USB-ROOTHUB-PM-ON-AND-UPS-XHCI-TELEMETRY-001",
            Severity::High,
            "hw_telemetry.rs must export shigaki_hw_ups_on_asmedia_xhci via detect_ups_on_asmedia_xhci",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_fc_rust_w49(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("crates/shared-wiring/src/lib.rs")
        || ctx.norm.ends_with("/w49/shared_wiring.rs")
    {
        for span in
            extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "split_sqld_namespace_url")
        {
            if !span.contains(".ends_with(\".run.app\")") || !span.contains("\"default\"") {
                findings.push(make_finding(
                    "SQLD-CONSUMER-DEFAULT-NS-ROUTING-PARITY-001",
                    Severity::Critical,
                    "shared_wiring::split_sqld_namespace_url must default bare https://*.run.app sqld URLs to namespace \"default\"",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        return;
    }

    if ctx.norm.ends_with("apps/product/adapters/src/database.rs")
        || ctx.norm.ends_with("/w49/adapters_db.rs")
    {
        for span in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "from_env") {
            if !span.contains("TURSO_URL") || !span.contains("is_hosted") {
                findings.push(make_finding(
                    "SQLD-CONSUMER-DEFAULT-NS-ROUTING-PARITY-001",
                    Severity::Critical,
                    "adapters::DatabaseConfig::from_env must override local file paths with TURSO_URL in hosted production",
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
    fn srv_w49_smoke() {
        let pallets = BTreeSet::from([
            PalletKind::Core,
            PalletKind::SovereignSrv,
            PalletKind::FreshCredit,
        ]);
        let mut out = Vec::new();
        for (rel, src) in [
            (
                "relocated/w49/failover-worker.js",
                "async maybeVerifyCloudUnwrap(now) { return now; }\n",
            ),
            (
                "relocated/w49/tf_vars.tf",
                "variable \"service_account\" {\n  default = null\n}\n",
            ),
            (
                "relocated/w49/hw_telemetry.rs",
                "pub fn format_hw_telemetry_prom() -> String { String::new() }\n",
            ),
            (
                "relocated/w49/adapters_db.rs",
                "pub fn from_env() -> String { String::new() }\n",
            ),
        ] {
            let ctx = RoundScanCtx::new(Path::new(rel), rel, src, &pallets).unwrap();
            check_srv_w49_rules(&ctx, &mut out);
        }
        assert!(out.len() >= 3);
    }
}
