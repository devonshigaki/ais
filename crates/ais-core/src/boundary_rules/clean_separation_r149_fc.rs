use super::{
    extract_all_rust_fn_spans, extract_all_rust_fn_spans_with_1hop_helpers, make_finding,
    RoundScanCtx,
};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round149_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if should_ignore_path(&ctx.norm) {
        return;
    }

    let is_fc =
        ctx.pallets.contains(&PalletKind::FreshCredit) || ctx.pallets.contains(&PalletKind::Core);
    let is_res = ctx.pallets.contains(&PalletKind::Research)
        || ctx.pallets.contains(&PalletKind::FreshCredit);

    if is_fc
        && (ctx.norm.ends_with("infra/cloudflare/worker/src/index.js")
            || ctx.norm.contains("r149_fc/edge_worker.js"))
    {
        check_edge_worker_r149_fc(ctx, findings);
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if is_fc {
        check_stripe_connect_bola_r149_fc(ctx, prod, findings);
        check_vault_guard_hosted_r149_fc(ctx, prod, findings);
    }
    if is_res {
        check_theft_docas_clamp_r149_fc(ctx, prod, findings);
        check_sim_extractors_r149_fc(ctx, prod, findings);
    }
}

fn should_ignore_path(norm: &str) -> bool {
    norm.contains("crates/ais-core/")
        || norm.contains("crates/ais-cli/")
        || norm.contains("crates/autoresearch-harness/")
        || norm.contains("xtask/")
        || norm.contains("node_modules/")
        || norm.contains("/target/")
        || norm.ends_with(".md")
        || norm.contains("/docs/")
        || norm.starts_with("docs/")
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_stripe_connect_bola_r149_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let is_target = ctx.norm.ends_with("routes/stripe_connect/handlers.rs")
        || ctx.norm.contains("r149_fc/stripe_connect.rs");
    if !is_target {
        return;
    }
    let rule = "STRIPE-CONNECT-BOLA-AND-BFLA-001";
    for span in extract_all_rust_fn_spans(prod, None, "get_marketplace_stats") {
        if !span.contains("is_admin()") {
            emit(
                ctx,
                findings,
                rule,
                Severity::Critical,
                "Stripe Connect get_marketplace_stats must enforce auth.0.is_admin()",
            );
            return;
        }
    }
    for span in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "onboard_provider") {
        if !span.contains("is_provider_or_admin") || !span.contains("bind_provider_stripe_account")
        {
            emit(
                ctx,
                findings,
                rule,
                Severity::Critical,
                "Stripe Connect onboard_provider must enforce provider/admin role and bind ownership",
            );
            return;
        }
    }
    for span in extract_all_rust_fn_spans(prod, None, "get_provider_payout_info") {
        if !span.contains("verify_provider_account_access") {
            emit(
                ctx,
                findings,
                rule,
                Severity::Critical,
                "Stripe Connect get_provider_payout_info must enforce verify_provider_account_access",
            );
            return;
        }
    }
}

fn check_vault_guard_hosted_r149_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let is_target = ctx.norm.ends_with("data_plane/vault_guard.rs")
        || ctx.norm.contains("r149_fc/vault_guard.rs");
    if !is_target {
        return;
    }
    for span in extract_all_rust_fn_spans(prod, None, "open_connection_with_mode") {
        if !span.contains("validate_vault_target_for_env") {
            emit(
                ctx,
                findings,
                "VAULT-GUARD-HOSTED-FAIL-CLOSED-001",
                Severity::Critical,
                "EphemeralVaultGuard::open_connection_with_mode must enforce validate_vault_target_for_env",
            );
            return;
        }
    }
}

fn check_edge_worker_r149_fc(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let src = ctx.js_prod.as_deref().unwrap_or(ctx.raw);
    let has_body_cancel =
        src.contains("cancelUnusedResponseBody") || src.contains("response.body.cancel");
    let strips_failover = src.contains("X-Failover-Engaged")
        && src.contains("headers.delete(\"X-Failover-Engaged\")");
    if !has_body_cancel || !strips_failover {
        emit(
            ctx,
            findings,
            "EDGE-WORKER-FAILOVER-BODY-AND-HEADERS-001",
            Severity::High,
            "Cloudflare edge worker must cancel discarded error bodies and strip X-Failover-* headers",
        );
    }
}

fn check_theft_docas_clamp_r149_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let is_target = ctx.norm.ends_with("identity/theft_engine.rs")
        || ctx.norm.contains("r149_fc/theft_engine.rs");
    if !is_target {
        return;
    }
    if prod.contains("docas.levels[2] +=") || prod.contains("docas.levels[4] -=") {
        emit(
            ctx,
            findings,
            "SIM-THEFT-DOCAS-CLAMP-AND-CCN-001",
            Severity::High,
            "Identity theft DOCAS updates must clamp neurochemical levels to [0.0, 1.0]",
        );
    }
}

fn check_sim_extractors_r149_fc(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    let is_target = ctx.norm.ends_with("experiment/extractors.rs")
        || ctx.norm.ends_with("experiment/extractors_docas.rs")
        || ctx.norm.ends_with("experiment/extractors_social.rs")
        || ctx.norm.ends_with("experiment/extractors_tfp.rs")
        || ctx.norm.contains("r149_fc/sim_extractors.rs");
    if !is_target {
        return;
    }
    let bad = prod.contains("0.53 + (mean_tau - 0.4) * 0.25")
        || prod.contains("map_or(predicted_individualism")
        || prod.contains("(median * 3.0) as f64")
        || prod.contains("(trust + agent.genome.pde4b_level() * 0.1) > 0.5")
        || prod.contains("0.15 + mean_trust * 0.1")
        || prod.contains("mean_trust * 0.5 + 0.35")
        || (prod.contains("fn extract_entropy_reduction_metrics")
            && prod.contains("-t * t.log2()"));
    if bad {
        emit(
            ctx,
            findings,
            "BIOSTAT-NO-SYNTHETIC-EXTRACTOR-FORMULAS-001",
            Severity::Critical,
            "Simulator extractors must not use synthetic formulas, tautologies, or unguarded entropy",
        );
    }
}
