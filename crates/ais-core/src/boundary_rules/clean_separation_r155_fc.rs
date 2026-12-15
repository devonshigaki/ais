use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round155_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if super::should_ignore_fc_path(&ctx.norm, false) {
        return;
    }

    let is_fc = ctx.pallets.contains(&PalletKind::FreshCredit);
    let is_res = ctx.pallets.contains(&PalletKind::Research)
        || ctx.pallets.contains(&PalletKind::FreshCredit);

    if is_fc
        && (ctx.norm.ends_with("app/static/js/pilot-vault-storage.js")
            || ctx.norm.ends_with("app/static/js/vault-backup.js")
            || ctx.norm.contains("r155_fc/car.js")
            || ctx.norm.contains("r155_fc/backup.js"))
    {
        check_client_vault_car_and_backup_r155_fc(ctx, findings);
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if is_fc {
        check_turso_sync_url_resolver_r155_fc(ctx, prod, findings);
        check_nested_auth_router_idempotency_r155_fc(ctx, prod, findings);
        check_payment_fsm_and_3ds_r155_fc(ctx, prod, findings);
    }
    if is_res {
        check_sim_pvalue_and_sem_honesty_r155_fc(ctx, prod, findings);
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_turso_sync_url_resolver_r155_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if !(ctx.norm.ends_with("routes/turso_sync/url_resolver.rs")
        || ctx.norm.contains("r155_fc/turso_url.rs"))
    {
        return;
    }
    let has_loose_seg = prod.contains("segments.iter().any(")
        || prod.contains("position(|&s| s == \"namespaces\")");
    let has_untrusted_assert = prod.contains("debug_assert!(!url.is_empty()")
        || prod.contains("debug_assert!(!path.is_empty()");
    let missing_strip =
        prod.contains("fn validate_client_database_url") && !prod.contains("strip_pipeline_suffix");
    if has_loose_seg || has_untrusted_assert || missing_strip {
        emit(
            ctx,
            findings,
            "TURSO-SYNC-CANONICAL-PIPELINE-PATH-002",
            Severity::Critical,
            "turso_sync url_resolver must anchor [\"v1\", \"namespaces\", ns], strip /v{2,3}/pipeline before appending, and avoid debug_assert! on client URLs",
        );
    }
}

fn check_nested_auth_router_idempotency_r155_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let is_target = ctx.norm.ends_with("api/src/routes/groups/wallets.rs")
        || ctx
            .norm
            .ends_with("app/src/routes/router/protected/internal.rs")
        || ctx.norm.contains("r155_fc/nested_router.rs");
    if !is_target {
        return;
    }
    if !prod.contains("idempotency_middleware") {
        emit(
            ctx,
            findings,
            "NESTED-AUTH-ROUTER-IDEMPOTENCY-002",
            Severity::High,
            "Authenticated nested mutation routers (wallets, internal) must apply idempotency middleware inner to require_auth",
        );
    }
}

fn check_payment_fsm_and_3ds_r155_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let rule = "PAYMENT-STATE-MACHINE-SQL-AND-3DS-002";
    let in_db =
        ctx.norm.contains("adapters/src/db/payments/") || ctx.norm.contains("r155_fc/payments.rs");
    if in_db && prod.contains("UPDATE payments SET") && prod.contains("status = ?") {
        let missing_failed_term = !prod.contains("'Refunded', 'Cancelled', 'Failed'");
        let missing_completed_fwd =
            !prod.contains("'Completed', 'Refunding', 'Refunded', 'Disputed'");
        if missing_failed_term || missing_completed_fwd {
            emit(
                ctx,
                findings,
                rule,
                Severity::Critical,
                "Payment SQL updates must absorb terminal 'Failed'/'Cancelled'/'Refunded' and forbid 'Completed' regression to 'Failed'/'Cancelled'",
            );
            return;
        }
    }
    let in_stripe = ctx.norm.ends_with("usecases/payments/stripe.rs")
        || ctx.norm.contains("r155_fc/payments.rs");
    if in_stripe
        && prod.contains("\"succeeded\"")
        && prod.contains("\"processing\"")
        && !prod.contains("\"requires_action\"")
    {
        emit(
            ctx,
            findings,
            rule,
            Severity::High,
            "Stripe payment execution must handle requires_action (3DS/SCA) as RequiresVerification rather than failing",
        );
    }
}

fn check_client_vault_car_and_backup_r155_fc(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let rule = "CLIENT-VAULT-CAR-NULL-AND-BACKUP-OWNER-002";
    let src = ctx.js_prod.as_deref().unwrap_or(ctx.raw);
    if (ctx.norm.ends_with("pilot-vault-storage.js") || ctx.norm.contains("r155_fc/car.js"))
        && src.contains("Number(car.cortisol_")
    {
        emit(
            ctx,
            findings,
            rule,
            Severity::High,
            "computeSalivaryCarMetrics must use optNonNegNum() instead of Number(car.cortisol_*) so missing samples stay null",
        );
        return;
    }
    if (ctx.norm.ends_with("vault-backup.js") || ctx.norm.contains("r155_fc/backup.js"))
        && src.contains("hasOwnProperty.call(row, 'user_id') && row.user_id !== null")
    {
        emit(
            ctx,
            findings,
            rule,
            Severity::Critical,
            "vault-backup row validation must reject null/undefined row.user_id whenever user_id key is present",
        );
    }
}

fn check_sim_pvalue_and_sem_honesty_r155_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let rule = "SIM-CONTINUOUS-T-PVALUE-AND-EMPIRICAL-SEM-002";
    let in_sim = ctx.norm.contains("crates/sim-core/src/experiments/")
        || ctx.norm.contains("r155_fc/sim_stat.rs");
    if !in_sim {
        return;
    }
    let has_step_p = prod.contains("let p_value = if t_stat > 2.0")
        || (prod.contains("let p_value = if n > 2.0") && prod.contains("{ 0.01 } else { 0.1 }"));
    let has_const_sem =
        prod.contains("chi_square: 15.2") || prod.contains("let common_loading = 0.55;");
    if has_step_p || has_const_sem {
        emit(
            ctx,
            findings,
            rule,
            Severity::High,
            "sim-core experiments must compute continuous Student-t p-values and empirical SEM fit indices from cov_matrix",
        );
        return;
    }
    for span in extract_all_rust_fn_spans(prod, None, "calculate_trust_coherence_correlation") {
        if span.contains("let n = coherences.len() as f64;") {
            emit(
                ctx,
                findings,
                rule,
                Severity::High,
                "Dyadic coherence p-values must use agent-level df (n_agents - 2), not C(N,2) pair counts",
            );
            return;
        }
    }
}
