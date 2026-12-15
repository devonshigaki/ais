use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w51_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let is_agents = ctx.pallets.contains(&PalletKind::Agents);
    let is_srv = ctx.pallets.contains(&PalletKind::SovereignSrv);
    let is_fc = ctx.pallets.contains(&PalletKind::FreshCredit);

    if ctx
        .norm
        .contains("crates/ais-core/src/boundary_rules/clean_separation_r")
        && (ctx.norm.ends_with("_fc.rs") || ctx.norm.contains("_srv_"))
    {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            if prod.contains("PalletKind::Core")
                && (prod.contains("PalletKind::FreshCredit")
                    || prod.contains("PalletKind::SovereignSrv"))
            {
                findings.push(make_finding(
                    "AIS-CORE-ZERO-DOMAIN-VOCAB-003",
                    Severity::High,
                    "Domain-specific _fc or _srv_ rule modules must not widen scope to PalletKind::Core",
                    ctx.file.to_path_buf(),
                    1,
                ));
            }
        }
        return;
    }

    if super::should_ignore_fc_path(&ctx.norm, false) {
        return;
    }

    if is_srv {
        check_srv_configs_w51(ctx, findings);
    }
    if is_fc
        && ctx
            .norm
            .ends_with("infra/modules/aws/serverless-service/main.tf")
    {
        if ctx.raw.contains("aws_apprunner_service") {
            findings.push(make_finding(
                "SRV-MULTICLOUD-SIGV4-PARITY-001",
                Severity::Critical,
                "AWS serverless-service module must use ECS Fargate (desired_count = 0 standby), not deprecated aws_apprunner_service",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if is_agents {
        check_agents_w51(ctx, prod, findings);
    }
    if is_srv {
        check_srv_rust_w51(ctx, prod, findings);
    }
}

fn check_srv_configs_w51(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("infra/k8s/08-ingress.yaml") || ctx.norm.ends_with("/w51/08-ingress.yaml")
    {
        if ctx.raw.contains("acme.email=hello@") {
            findings.push(make_finding(
                "MAIL-ADMIN-PRIVILEGE-SEPARATION-001",
                Severity::High,
                "Traefik ACME certresolver must use admin@freshcredit.com rather than customer-facing hello@",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        return;
    }

    if (ctx.norm.ends_with("sovereign-drive.yaml")
        || ctx.norm.ends_with("/w51/09-sovereign-drive.yaml"))
        && (ctx.raw.contains("/archive") || ctx.raw.contains("hostPath:"))
    {
        findings.push(make_finding(
            "SRV-DRIVE-STORAGE-HEALTHY-MEDIA-001",
            Severity::Critical,
            "Sovereign Drive (oCIS) must use healthy LUKS2 SSD PVC storage (never /archive ST3000DM001 or hostPath)",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_agents_w51(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("agent-core/src/inference.rs") || ctx.norm.ends_with("/w51/inference.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "chat_json_schema_for") {
            if !span.contains("is_chassis_loopback_url") {
                findings.push(make_finding(
                    "AI-CHASSIS-LOOPBACK-PII-001",
                    Severity::Critical,
                    "Support/Secretary/Lead inference must enforce is_chassis_loopback_url (127.0.0.1/::1), never RFC1918/CGNAT LAN peers",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        return;
    }

    if ctx.norm.ends_with("agent-roles/src/secretary_imap.rs")
        || ctx.norm.ends_with("/w51/secretary_imap.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "poll_secretary_inbox_once") {
            if !span.contains("is_privileged_admin_mailbox") {
                findings.push(make_finding(
                    "MAIL-ADMIN-PRIVILEGE-SEPARATION-001",
                    Severity::Critical,
                    "AI IMAP client must reject privileged admin@* mailboxes via is_privileged_admin_mailbox",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        return;
    }

    if ctx.norm.ends_with("agent-loop/src/autocode.rs") || ctx.norm.ends_with("/w51/autocode.rs") {
        for span in extract_all_rust_fn_spans(prod, None, "run_autocode_cycle") {
            let strike_pos = span.find("inflight_pre_compile_strike");
            let attempt_pos = span.find("for attempt in");
            if strike_pos.zip(attempt_pos).is_some_and(|(s, a)| s < a) {
                findings.push(make_finding(
                    "AI-WATERFALL-LOCAL-FIRST-001",
                    Severity::High,
                    "autocode.rs must not record pre-compile quarantine strikes before attempt/edit loop",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
            if !span.contains("select_initial_waterfall_tier") {
                findings.push(make_finding(
                    "AI-WATERFALL-LOCAL-FIRST-001",
                    Severity::High,
                    "autocode.rs must route via smallest-capable local-first select_initial_waterfall_tier",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
}

fn check_srv_rust_w51(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx
        .norm
        .ends_with("crates/shigaki-gcp-promoter/src/cloud.rs")
        || ctx.norm.ends_with("/w51/cloud.rs")
    {
        if prod.contains("AWS SigV4 signer not configured")
            || !prod.contains("sign_aws_sigv4_headers")
            || prod.contains("AwsAppRunner")
        {
            findings.push(make_finding(
                "SRV-MULTICLOUD-SIGV4-PARITY-001",
                Severity::Critical,
                "shigaki-gcp-promoter AwsAdapter must sign real AWS S3/KMS/ECS requests via pure-Rust sign_aws_sigv4_headers",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        return;
    }

    if ctx.norm.ends_with("crates/shigaki-srv/src/dr/helpers.rs")
        || ctx.norm.ends_with("/w51/dr_helpers.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "sync_sovereign_drive_with_xattrs") {
            if !span.contains("-aAX") {
                findings.push(make_finding(
                    "SRV-DRIVE-STORAGE-HEALTHY-MEDIA-001",
                    Severity::Critical,
                    "sync_sovereign_drive_with_xattrs must pass -aAX to preserve oCIS POSIX extended attributes",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
        if !prod.contains("sync_sovereign_drive_with_xattrs") {
            findings.push(make_finding(
                "SRV-DRIVE-STORAGE-HEALTHY-MEDIA-001",
                Severity::High,
                "dr/helpers.rs must expose sync_sovereign_drive_with_xattrs (-aAX) for oCIS backups",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }

    if ctx.norm.ends_with("crates/shigaki-srv/src/ops/pro_ssd.rs")
        || ctx.norm.ends_with("/w51/pro_ssd.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "run_pro_ssd_forensic_recover") {
            if !span.contains("latch_blockdev_ro") && !span.contains("--setro") {
                findings.push(make_finding(
                    "SRV-PRO-SSD-FORENSIC-RO-GATE-001",
                    Severity::Critical,
                    "840 PRO forensic recovery must latch kernel blockdev --setro before mounting",
                    ctx.file.to_path_buf(),
                    1,
                ));
            }
        }
        for span in extract_all_rust_fn_spans(prod, None, "run_pro_ssd_provision_luks2") {
            if !span.contains("--confirm-dual-forensic-verified")
                || !span.contains("verify_dual_manifests_match")
            {
                findings.push(make_finding(
                    "SRV-PRO-SSD-FORENSIC-RO-GATE-001",
                    Severity::Critical,
                    "840 PRO LUKS2 provisioning must fail closed without --confirm-dual-forensic-verified and dual SHA-256 manifest match",
                    ctx.file.to_path_buf(),
                    1,
                ));
            }
        }
        return;
    }

    if ctx
        .norm
        .ends_with("crates/shigaki-srv/src/verify/security.rs")
        || ctx.norm.ends_with("/w51/security.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "check_usb_device_node_perms") {
            if (span.contains("read_dir") || span.contains("0764"))
                && !span.contains("is_supported_hid_ups_usb")
            {
                findings.push(make_finding(
                    "SRV-USB-VERIFY-PARITY-001",
                    Severity::High,
                    "check_usb_device_node_perms must delegate to is_supported_hid_ups_usb for CyberPower 0764:* wildcard parity",
                    ctx.file.to_path_buf(),
                    1,
                ));
            }
        }
        return;
    }

    if ctx.norm.ends_with("crates/shigaki-srv/src/ops/host_ops.rs")
        || ctx.norm.ends_with("/w51/host_ops.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "run_rtx3060_cutover") {
            if !span.contains("/usr/local/cuda-12.8/lib64")
                || span.contains("LLAMA_EXTRA_ARGS=\"--no-mmap")
            {
                findings.push(make_finding(
                    "SRV-CUDA-MMAP-AND-ISOLATED-LIB-001",
                    Severity::High,
                    "run_rtx3060_cutover must isolate CUDA LD_LIBRARY_PATH from Vulkan /srv/ai/lib and avoid --no-mmap OOM in aiops.slice",
                    ctx.file.to_path_buf(),
                    1,
                ));
            }
        }
    }
}
