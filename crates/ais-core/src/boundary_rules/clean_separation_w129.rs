use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w129_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/")
        || ctx.norm.contains("node_modules/")
        || ctx.norm.contains("/tests/")
        || ctx.norm.ends_with("_tests.rs")
        || ctx.norm.ends_with("_test.rs")
    {
        return;
    }
    if ctx.pallets.contains(&PalletKind::FreshCredit) || ctx.pallets.contains(&PalletKind::Core) {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_w129_media(ctx, prod, findings);
        }
    }
    if ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core) {
        check_w129_srv_configs(ctx, findings);
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_w129_srv_rust(ctx, prod, findings);
        }
    }
    if ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core) {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_w129_agents(ctx, prod, findings);
        }
    }
}

fn check_w129_media(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx
        .norm
        .ends_with("crates/workers/media-processor/src/lib.rs")
        && prod.contains("struct MediaProcessorConfig")
        && (!prod.contains("MEDIA_ASR_URL") || !prod.contains("MEDIA_RECEIPT_HMAC_KEY_HEX"))
    {
        emit(
            ctx,
            findings,
            "MEDIA-GATEWAY-DOC-CONSENSUS-OCR-AND-ENV-PARITY-W129-001",
            Severity::High,
            "MediaProcessorConfig::from_env must accept MEDIA_ASR_URL and MEDIA_RECEIPT_HMAC_KEY_HEX alongside WHISPER_API_URL and MEDIA_RECEIPT_HMAC_SECRET",
        );
    }
    if ctx.norm.ends_with("apps/service/media-gateway/src/lib.rs")
        && prod.contains("fn check_hardware_gate")
        && prod.contains("HOST_ADMISSION_GATE_URL")
    {
        let ok = extract_all_rust_fn_spans(prod, None, "check_hardware_gate")
            .iter()
            .all(|s| s.contains("x-governor-token") && s.contains("active_heavy_owner"));
        if !ok {
            emit(
                ctx,
                findings,
                "MEDIA-GATEWAY-DOC-CONSENSUS-OCR-AND-ENV-PARITY-W129-001",
                Severity::High,
                "media-gateway::check_hardware_gate must send x-governor-token and understand shigaki-srv /v1/gpu/state NOMINAL schema",
            );
        }
    }
}

fn check_w129_srv_configs(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("infra/tuning/models.ini") && ctx.raw.contains("[gemma4-12b-vision]") {
        let vision_ok = ctx
            .raw
            .split_once("[gemma4-12b-vision]")
            .map(|(_, rest)| rest.split("\n[").next().unwrap_or(rest))
            .is_some_and(|sec| sec.contains("load-mode = mmap"));
        if !vision_ok {
            emit(
                ctx,
                findings,
                "SRV-MEDIA-VLM-MMAP-AND-CNI-PORTS-W129-003",
                Severity::High,
                "models.ini [gemma4-12b-vision] must use load-mode = mmap to avoid RTX 3060 / 12G AnonPages OOM",
            );
        }
    }
    if ctx.norm.ends_with("infra/k8s/00-admission-policies.yaml")
        && ctx.raw.contains("protect-media-gateway")
        && ctx.raw.contains("SRV-CNI-001")
        && !ctx.raw.contains("[8091, 8094, 8097]")
    {
        emit(
            ctx,
            findings,
            "SRV-MEDIA-VLM-MMAP-AND-CNI-PORTS-W129-003",
            Severity::High,
            "00-admission-policies.yaml must confine protect-media-gateway CNI egress to [8091, 8094, 8097]",
        );
    }
}

fn check_w129_srv_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("crates/shigaki-srv/src/cf.rs")
        && prod.contains("fn run_cf_deploy_worker_async")
        && prod.contains("parse_wrangler_crons")
        && !prod.contains("sync_wrangler_worker_routes")
    {
        emit(
            ctx,
            findings,
            "CF-DEPLOY-WORKER-ROUTES-SSOT-SYNC-W129-004",
            Severity::High,
            "cf.rs::run_cf_deploy_worker_async must reconcile wrangler.toml routes via sync_wrangler_worker_routes",
        );
    }
}

fn check_w129_agents(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("crates/agent-mcp/src/doc_hygiene.rs")
        && prod.contains("SECRET_FILE_EXTENSIONS")
        && (!prod.contains(".tfstate") || !prod.contains(".sql.gz"))
    {
        emit(
            ctx,
            findings,
            "CUSTODY-PLANE-ZERO-RAG-BLEED-W129-002",
            Severity::Critical,
            "doc_hygiene.rs must quarantine .tfstate and .sql.gz dumps so infrastructure secrets and customer SQL backups never enter RAG",
        );
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, code: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
