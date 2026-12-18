use super::{extract_all_rust_fn_spans_with_1hop_helpers, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w71_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    if ctx.pallets.contains(&PalletKind::SovereignSrv) {
        check_w71_srv(ctx, findings);
    }
    if ctx.pallets.contains(&PalletKind::Agents) {
        check_w71_agents(ctx, findings);
    }
}

fn emit_w71(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
    rule: &str,
    sev: Severity,
    msg: &str,
) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_w71_srv(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("infra/systemd/sovereign-sd.service")
        || ctx.norm.ends_with("/w71/sovereign-sd.service")
    {
        if ctx.raw.contains("--max-vram")
            || !ctx.raw.contains("--diffusion-model")
            || !ctx.raw.contains("--cfg-scale 1.0")
        {
            emit_w71(
                ctx,
                findings,
                "MEDIA-SDAPI-TXT2IMG-EPOCH-CFG1-001",
                Severity::High,
                "sovereign-sd.service must specify --diffusion-model and --cfg-scale 1.0 (without invalid --max-vram)",
            );
        }
        return;
    }
    if ctx.norm.ends_with("infra/k8s/11-agent-service.yaml")
        || ctx.norm.ends_with("/w71/11-agent-service.yaml")
    {
        if ctx.raw.contains(":8096/v1/images/generations")
            || !ctx.raw.contains(":8096/sdapi/v1/txt2img")
        {
            emit_w71(
                ctx,
                findings,
                "MEDIA-SDAPI-TXT2IMG-EPOCH-CFG1-001",
                Severity::High,
                "11-agent-service.yaml AGENT_IMAGE_URL must target /sdapi/v1/txt2img (not /v1/images/generations which ignores width/steps/cfg/seed)",
            );
        }
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if ctx
        .norm
        .ends_with("crates/shigaki-srv/src/ops/cold_vault.rs")
        || ctx.norm.ends_with("/w71/cold_vault.rs")
    {
        if !prod.contains("POSIX_FADV_DONTNEED")
            || !prod.contains("sync_data")
            || !prod.contains("rebuild_cold_vault_manifest_cached")
        {
            emit_w71(
                ctx,
                findings,
                "SRV-COLD-VAULT-INCREMENTAL-FADVISE-001",
                Severity::High,
                "cold_vault.rs must use sync_data + POSIX_FADV_DONTNEED and incremental manifest caching to avoid O(N^2) HDD readback",
            );
        }
        return;
    }
    if ctx.norm.ends_with("crates/shigaki-srv/src/gpu_governor.rs")
        || ctx.norm.ends_with("/w71/gpu_governor.rs")
    {
        for s in
            extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "post_loopback_llama_model_cmd")
        {
            if s.contains("from_secs(8)") {
                emit_w71(
                    ctx,
                    findings,
                    "SRV-COLD-VAULT-INCREMENTAL-FADVISE-001",
                    Severity::High,
                    "gpu_governor.rs::post_loopback_llama_model_cmd timeout must be >= 25s for cold load-mode=none reload",
                );
                return;
            }
        }
    }
}

fn check_w71_agents(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("data/research_simulations_catalog.json")
        || ctx.norm.ends_with("/w71/catalog.json")
    {
        if ctx.raw.contains("\"[derive(")
            || ctx.raw.contains("#[derive(")
            || ctx.raw.contains("\"title\": \"Main\"")
        {
            emit_w71(
                ctx,
                findings,
                "RESEARCH-CATALOG-NO-RUST-ATTR-TITLE-001",
                Severity::High,
                "research_simulations_catalog.json must not contain raw Rust #[derive(...)] attributes or 'Main' as simulation titles",
            );
        }
        return;
    }
    if ctx.norm.ends_with("data/visual_style_manifest.toml")
        || ctx.norm.ends_with("/w71/visual_style_manifest.toml")
    {
        if !ctx.raw.contains("default_cfg_scale = 1.0") {
            emit_w71(
                ctx,
                findings,
                "MEDIA-SDAPI-TXT2IMG-EPOCH-CFG1-001",
                Severity::High,
                "visual_style_manifest.toml must lock default_cfg_scale = 1.0 for FLUX.1-schnell",
            );
        }
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if ctx.norm.ends_with("crates/agent-mcp/src/lib.rs")
        || ctx.norm.ends_with("/w71/agent_mcp_lib.rs")
    {
        for s in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "call_tool") {
            if !s.contains("tracing::warn!") || !s.contains("record_tool_health") {
                emit_w71(
                    ctx,
                    findings,
                    "AGENT-MCP-FAIL-FORWARD-LOG-001",
                    Severity::High,
                    "EntityMcpBus::call_tool must emit tracing::warn! and record_tool_health on fail-forward tool errors",
                );
                return;
            }
        }
        return;
    }
    if ctx.norm.ends_with("crates/agent-core/src/inference.rs")
        || ctx.norm.ends_with("/w71/inference.rs")
    {
        for s in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "generate_image_b64") {
            if !s.contains("tracing::warn!") || !s.contains("acquire_model_epoch") {
                emit_w71(
                    ctx,
                    findings,
                    "AGENT-MCP-FAIL-FORWARD-LOG-001",
                    Severity::High,
                    "HeavyInferenceLease::generate_image_b64 must emit tracing::warn! on fail-forward error and coordinate ModelResidencyEpoch",
                );
                return;
            }
        }
        return;
    }
    check_w71_agents_part2(ctx, prod, findings);
}

fn check_w71_agents_part2(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("crates/agent-roles/src/lead_single.rs")
        || ctx.norm.ends_with("/w71/lead_single.rs")
    {
        if !prod.contains("contains_mislabeled_roi_terms")
            || !prod.contains("Labeled Economics Fact Block")
        {
            emit_w71(
                ctx,
                findings,
                "LEAD-ROI-PROMPT-GROUNDED-UNITS-001",
                Severity::High,
                "lead_single.rs must provide unit-labeled economics facts and reject mislabeled financial hallucinations via contains_mislabeled_roi_terms",
            );
        }
        return;
    }
    if ctx
        .norm
        .ends_with("crates/agent-roles/src/roi_calculator.rs")
        || ctx.norm.ends_with("/w71/roi_calculator.rs")
    {
        if !prod.contains("format_usd_whole") || !prod.contains("format_u64_commas") {
            emit_w71(
                ctx,
                findings,
                "LEAD-ROI-PROMPT-GROUNDED-UNITS-001",
                Severity::High,
                "roi_calculator.rs must format currency and volume figures with thousands separators via format_usd_whole/format_u64_commas",
            );
        }
        return;
    }
    if ctx.norm.ends_with("crates/agent-mcp/src/crm_analytics.rs")
        || ctx.norm.ends_with("/w71/crm_analytics.rs")
    {
        if !prod.contains("frontier.com")
            || !prod.contains("is_internal_domain_typo")
            || !prod.contains("\"no_reply\"")
        {
            emit_w71(
                ctx,
                findings,
                "LEAD-STAGE0-ISP-NOREPLY-FIREWALL-001",
                Severity::High,
                "crm_analytics.rs must quarantine consumer ISPs (frontier.com), no_reply@, and internal domain typos at Stage 0",
            );
        }
        return;
    }
    if ctx.norm.ends_with("crates/agent-roles/src/crm_hygiene.rs")
        || ctx.norm.ends_with("/w71/crm_hygiene.rs")
    {
        if !prod.contains("frontier.com") {
            emit_w71(
                ctx,
                findings,
                "LEAD-STAGE0-ISP-NOREPLY-FIREWALL-001",
                Severity::High,
                "crm_hygiene.rs FREEMAIL_DOMAINS must include consumer ISP domains such as frontier.com",
            );
        }
        return;
    }
    if ctx
        .norm
        .ends_with("crates/agent-roles/src/research_cascade.rs")
        || ctx.norm.ends_with("/w71/research_cascade.rs")
    {
        if !prod.contains("is_corrupted_catalog_title") {
            emit_w71(
                ctx,
                findings,
                "RESEARCH-CATALOG-NO-RUST-ATTR-TITLE-001",
                Severity::High,
                "research_cascade.rs must filter corrupted #[derive(...)] / Main catalog titles via is_corrupted_catalog_title",
            );
        }
        return;
    }
    if ctx.norm.ends_with("crates/agent-roles/src/lead.rs") || ctx.norm.ends_with("/w71/lead.rs") {
        for s in
            extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "synthesize_review_card_png")
        {
            if !s.contains("HeavyInferenceLease") {
                emit_w71(
                    ctx,
                    findings,
                    "MEDIA-SDAPI-TXT2IMG-EPOCH-CFG1-001",
                    Severity::High,
                    "lead.rs::synthesize_review_card_png must accept Option<&HeavyInferenceLease> for FLUX diffusion",
                );
                return;
            }
        }
    }
}
