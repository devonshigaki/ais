use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w87_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/") || ctx.norm.contains("node_modules/") {
        return;
    }
    if ctx.pallets.contains(&PalletKind::SovereignSrv) {
        check_w87_srv_text(ctx, findings);
    }
    if ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core) {
        check_w87_agents_text(ctx, findings);
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if ctx.pallets.contains(&PalletKind::SovereignSrv) {
        check_w87_srv_rust(ctx, prod, findings);
    }
    if ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core) {
        check_w87_agents_rust(ctx, prod, findings);
    }
}

fn check_w87_srv_text(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("infra/k8s/03-databases.yaml")
        || ctx.norm.ends_with("/w87/03-databases.yaml"))
        && ctx.raw.contains("redis-server")
        && ctx.raw.contains("--appendonly yes")
        && !ctx.raw.contains("--aof-load-truncated yes")
    {
        emit_w87(
            ctx,
            findings,
            "SRV-WG-TCPMSS-DAEMON-AND-REDIS-AOF-001",
            Severity::High,
            "03-databases.yaml satellite-redis must set --aof-load-truncated yes",
        );
    }
}

fn check_w87_agents_text(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("data/visual_style_manifest.toml")
        || ctx.norm.ends_with("/w87/visual_style_manifest.toml"))
        && (!ctx.raw.contains("#00FF88")
            || !ctx.raw.contains("#9B8DEC")
            || !ctx.raw.contains("#00F5FF")
            || !ctx.raw.contains("Geist")
            || !ctx.raw.contains("Abril Fatface")
            || !ctx.raw.contains("Apache-2.0"))
    {
        emit_w87(
            ctx,
            findings,
            "MEDIA-BRAND-THEME-PARITY-AND-APACHE2-WEIGHTS-001",
            Severity::High,
            "visual_style_manifest.toml must align entity accents (#00FF88/#9B8DEC/#00F5FF), Geist/Abril Fatface typography, and Apache-2.0 weights",
        );
    }
}

fn emit_w87(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
    code: &'static str,
    sev: Severity,
    msg: &str,
) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_w87_srv_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("crates/shigaki-srv/src/ops/host_ops.rs")
        || ctx.norm.ends_with("/w87/host_ops.rs"))
        && prod.contains("fn clamp_turbo_ratio_msr")
    {
        for span in extract_all_rust_fn_spans(prod, None, "clamp_turbo_ratio_msr") {
            if !span.contains("select_bclk_safe_turbo_ratio") {
                emit_w87(
                    ctx,
                    findings,
                    "SRV-BCLK-COMPENSATED-TURBO-MSR-001",
                    Severity::High,
                    "host_ops.rs::clamp_turbo_ratio_msr must compute BCLK-safe ceiling via select_bclk_safe_turbo_ratio",
                );
                return;
            }
        }
        return;
    }
    if (ctx.norm.ends_with("crates/shigaki-srv/src/daemon.rs")
        || ctx.norm.ends_with("/w87/daemon.rs"))
        && prod.contains("fn run_server_sync")
    {
        for span in extract_all_rust_fn_spans(prod, None, "run_server_sync") {
            if !span.contains("ensure_wg_tcpmss_mangle_rules") {
                emit_w87(
                    ctx,
                    findings,
                    "SRV-WG-TCPMSS-DAEMON-AND-REDIS-AOF-001",
                    Severity::High,
                    "daemon.rs::run_server_sync must periodically enforce ensure_wg_tcpmss_mangle_rules",
                );
                return;
            }
        }
    }
}

fn check_w87_agents_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("crates/agent-core/src/inference.rs")
        || ctx.norm.ends_with("/w87/inference.rs"))
        && prod.contains("fn generate_image_b64")
    {
        for span in extract_all_rust_fn_spans(prod, None, "generate_image_b64") {
            if !span.contains("yield_primary_for_heavy_burst_at") {
                emit_w87(
                    ctx,
                    findings,
                    "AGENT-VRAM-PRIMARY-YIELD-AND-RULE-SYNTH-001",
                    Severity::High,
                    "inference.rs::generate_image_b64 must yield idle :8090 primary VRAM via yield_primary_for_heavy_burst_at",
                );
                return;
            }
        }
        return;
    }
    if (ctx.norm.ends_with("crates/agent-loop/src/autocode.rs")
        || ctx.norm.ends_with("/w87/autocode.rs"))
        && prod.contains("fn run_autocode_cycle")
    {
        for span in extract_all_rust_fn_spans(prod, None, "run_autocode_cycle") {
            if !span.contains("FALSE-POSITIVE-ESCAPE") {
                emit_w87(
                    ctx,
                    findings,
                    "AGENT-VRAM-PRIMARY-YIELD-AND-RULE-SYNTH-001",
                    Severity::High,
                    "autocode.rs::run_autocode_cycle must record [FALSE-POSITIVE-ESCAPE] to append_ais_rule_candidate",
                );
                return;
            }
        }
        return;
    }
    if (ctx.norm.ends_with("crates/agent-media/src/lib.rs")
        || ctx.norm.ends_with("/w87/agent_media.rs"))
        && prod.contains("struct VisualStyleManifest")
        && !prod.contains("validate_media_license_for_entity")
    {
        emit_w87(
            ctx,
            findings,
            "MEDIA-BRAND-THEME-PARITY-AND-APACHE2-WEIGHTS-001",
            Severity::High,
            "agent-media/src/lib.rs must enforce validate_media_license_for_entity",
        );
    }
}
