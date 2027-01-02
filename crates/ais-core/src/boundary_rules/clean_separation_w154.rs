use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w154_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/")
        || ctx.norm.contains("node_modules/")
        || ctx.norm.contains("/tests/")
        || ctx.norm.ends_with("_tests.rs")
        || ctx.norm.ends_with("_test.rs")
        || ctx.norm.contains("/fixtures/")
    {
        return;
    }
    let is_srv =
        ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core);
    if !is_srv {
        return;
    }
    check_no_cloud_or_umami_analytics(ctx, findings);
    check_posthog_slice_nvme_and_gc(ctx, findings);
    check_async_memhigh_lt_memmax(ctx, findings);
}

fn check_no_cloud_or_umami_analytics(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("verify/ingress.rs") && ctx.raw.contains("\"/api/heartbeat\"") {
        emit(
            ctx,
            findings,
            "SRV-SELF-HOSTED-POSTHOG-NO-CLOUD-OR-UMAMI-W154-001",
            Severity::High,
            "verify/ingress.rs must probe PostHog /_health (not Umami /api/heartbeat)",
        );
        return;
    }
    if ctx.norm.ends_with("ops/posthog.rs")
        && ctx.rust_prod.as_deref().is_some_and(|p| {
            p.contains("const DEFAULT_POSTHOG_API_BASE: &str = \"https://us.posthog.com\"")
        })
    {
        emit(
            ctx,
            findings,
            "SRV-SELF-HOSTED-POSTHOG-NO-CLOUD-OR-UMAMI-W154-001",
            Severity::High,
            "DEFAULT_POSTHOG_API_BASE must target https://analytics.freshcredit.com",
        );
    }
    let is_k8s = ctx.norm.ends_with("infra/k8s/05-core.yaml")
        || ctx.norm.ends_with("infra/k8s/11-agent-service.yaml")
        || ctx.norm.contains("w154/posthog_k8s");
    if is_k8s
        && (ctx.raw.contains("value: \"https://us.posthog.com\"")
            || ctx.raw.contains("value: \"https://us.i.posthog.com\"")
            || ctx.raw.contains("umami-secrets"))
    {
        emit(
            ctx,
            findings,
            "SRV-SELF-HOSTED-POSTHOG-NO-CLOUD-OR-UMAMI-W154-001",
            Severity::High,
            "K8s manifests must target https://analytics.freshcredit.com (no Cloud/Umami)",
        );
    }
}

fn parse_systemd_mem_mib(raw: &str, key: &str) -> Option<u64> {
    raw.lines().find_map(|line| {
        let rest = line.trim().strip_prefix(key)?;
        let val = rest.trim();
        if let Some(m) = val.strip_suffix('M') {
            m.parse::<u64>().ok()
        } else if let Some(g) = val.strip_suffix('G') {
            g.parse::<u64>().ok().map(|v| v.saturating_mul(1024))
        } else {
            None
        }
    })
}

fn check_posthog_slice_nvme_and_gc(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if (ctx
        .norm
        .ends_with("infra/posthog/docker-compose.sovereign.override.yml")
        || ctx.norm.contains("w154/posthog_override.yml"))
        && (!ctx.raw.contains("cgroup_parent: posthog.slice")
            || !ctx.raw.contains("127.0.0.1:8180:80")
            || !ctx.raw.contains("/srv/nvme_vault/posthog/data/")
            || !ctx.raw.contains("OPT_OUT_CAPTURE: 'true'"))
    {
        emit(
            ctx,
            findings,
            "SRV-POSTHOG-SLICE-NVME-AND-GC-PROTECTION-W154-002",
            Severity::Critical,
            "PostHog override must pin posthog.slice, 127.0.0.1:8180:80, NVMe, and OPT_OUT_CAPTURE",
        );
    }
    if ctx.norm.ends_with("infra/systemd/posthog.slice") || ctx.norm.contains("w154/posthog.slice")
    {
        let hi = parse_systemd_mem_mib(ctx.raw, "MemoryHigh=");
        let mx = parse_systemd_mem_mib(ctx.raw, "MemoryMax=");
        let bounded_cushion = match (hi, mx) {
            (Some(h), Some(m)) => h >= 5888 && h < m && m <= 8192,
            _ => false,
        };
        if !bounded_cushion || !ctx.raw.contains("MemorySwapMax=0") {
            emit(
                ctx,
                findings,
                "SRV-POSTHOG-SLICE-NVME-AND-GC-PROTECTION-W154-002",
                Severity::Critical,
                "posthog.slice must enforce bounded MemoryHigh < MemoryMax (5888M..=8192M) and MemorySwapMax=0",
            );
        }
    }
    if (ctx.norm.ends_with("crates/shigaki-srv/src/disk_healer.rs")
        || ctx.norm.contains("w154/disk_healer.rs"))
        && ctx.rust_prod.as_deref().is_some_and(|p| {
            p.contains("fn collect_live_compose_images")
                && !p.contains("docker-compose.posthog.yml")
        })
    {
        emit(
            ctx,
            findings,
            "SRV-POSTHOG-SLICE-NVME-AND-GC-PROTECTION-W154-002",
            Severity::Critical,
            "disk_healer.rs must register docker-compose.posthog.yml against 7-day GC eviction",
        );
    }
}

fn check_async_memhigh_lt_memmax(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("infra/systemd/sovereign-llama.service")
        || ctx.norm.contains("w154/sovereign-llama.service"))
        && ctx.raw.contains("MemoryHigh=7168M")
        && ctx.raw.contains("MemoryMax=7168M")
    {
        emit(
            ctx,
            findings,
            "SRV-ASYNC-MEMHIGH-LT-MEMMAX-W154-003",
            Severity::High,
            "sovereign-llama.service must keep MemoryHigh < MemoryMax (6144M < 7168M)",
        );
    }
    if (ctx.norm.ends_with("infra/systemd/burstllm.slice")
        || ctx.norm.contains("w154/burstllm.slice"))
        && ctx.raw.contains("MemoryHigh=20G")
        && ctx.raw.contains("MemoryMax=20G")
    {
        emit(
            ctx,
            findings,
            "SRV-ASYNC-MEMHIGH-LT-MEMMAX-W154-003",
            Severity::High,
            "burstllm.slice must keep MemoryHigh < MemoryMax (18G < 20G)",
        );
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, code: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
