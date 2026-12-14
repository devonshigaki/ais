use super::{
    extract_all_rust_fn_spans, extract_all_rust_fn_spans_with_1hop_helpers, make_finding,
    RoundScanCtx,
};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round151_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if should_ignore_path(&ctx.norm) {
        return;
    }

    let is_fc =
        ctx.pallets.contains(&PalletKind::FreshCredit) || ctx.pallets.contains(&PalletKind::Core);
    let is_res = ctx.pallets.contains(&PalletKind::Research)
        || ctx.pallets.contains(&PalletKind::FreshCredit);

    if is_fc
        && (ctx.norm.ends_with("infra/cloudflare/worker/src/index.js")
            || ctx.norm.contains("r151_fc/edge_worker.js"))
    {
        check_edge_xff_canonical_r151_fc(ctx, findings);
        return;
    }
    if is_fc
        && (ctx.norm.ends_with("app/static/js/pilot-vault-storage.js")
            || ctx.norm.contains("r151_fc/pilot_vault.js"))
    {
        check_pilot_vault_user_latch_r151_fc(ctx, findings);
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if is_fc {
        check_stripe_settlement_convergence_r151_fc(ctx, prod, findings);
        check_libsql_hardening_and_tx_drawdown_r151_fc(ctx, prod, findings);
        check_btok_no_egress_r151_fc(ctx, prod, findings);
    }
    if is_res {
        check_sim_mode_and_hypothesis_honesty_r151_fc(ctx, prod, findings);
        check_sim_service_empirical_meta_and_docas_r151_fc(ctx, prod, findings);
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

fn check_stripe_settlement_convergence_r151_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let is_target = ctx.norm.ends_with("services/stripe_connect_ownership.rs")
        || ctx.norm.contains("r151_fc/stripe_ownership.rs");
    if !is_target {
        return;
    }
    let rule = "STRIPE-CONNECT-CANONICAL-SETTLEMENT-CONVERGENCE-001";
    for span in
        extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "bind_provider_stripe_account")
    {
        let has_canonical = span.contains("provider_settlement_accounts");
        let has_hijack_guard = span.contains("check_stripe_account_not_claimed_by_other")
            || (span.contains("existing_owner") && span.contains("Forbidden"));
        if !has_canonical || !has_hijack_guard {
            emit(
                ctx,
                findings,
                rule,
                Severity::Critical,
                "bind_provider_stripe_account must converge onto canonical provider_settlement_accounts and reject cross-provider account_id hijacks",
            );
            return;
        }
    }
    for span in extract_all_rust_fn_spans(prod, None, "verify_provider_account_registered") {
        if !span.contains("disconnected") {
            emit(
                ctx,
                findings,
                rule,
                Severity::Critical,
                "verify_provider_account_registered must reject disconnected as well as revoked settlement accounts",
            );
            return;
        }
    }
}

fn check_libsql_hardening_and_tx_drawdown_r151_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let rule = "LIBSQL-HARDENED-CONN-AND-TX-WIDE-DRAWDOWN-IDEMPOTENCY-001";
    if ctx.norm.ends_with("adapters/src/db/report_repo/mod.rs")
        || ctx.norm.contains("r151_fc/report_repo.rs")
    {
        let has_hardened_async = prod.contains("local_connection_hardened");
        let has_busy_timeout = extract_all_rust_fn_spans(prod, None, "local_connection")
            .into_iter()
            .all(|s| s.contains("busy_timeout"));
        if !has_hardened_async || !has_busy_timeout {
            emit(
                ctx,
                findings,
                rule,
                Severity::Critical,
                "LibSqlReportRepo must configure busy_timeout on local_connection and expose local_connection_hardened",
            );
            return;
        }
    }
    if ctx.norm.ends_with("adapters/src/db/credit_ledger/mod.rs")
        || ctx.norm.contains("r151_fc/credit_ledger.rs")
    {
        for span in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "record_drawdown_conn")
        {
            if !span.contains("load_transaction_drawdowns_conn") {
                emit(
                    ctx,
                    findings,
                    rule,
                    Severity::Critical,
                    "record_drawdown_conn must enforce transaction-wide idempotency via load_transaction_drawdowns_conn inside BEGIN IMMEDIATE",
                );
                return;
            }
        }
    }
    if ctx.norm.ends_with("routes/consumer/pay/validation.rs")
        || ctx.norm.contains("r151_fc/pay_validation.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "resolve_or_reuse_deal_settlement") {
            if !span.contains("local_connection_hardened")
                || span.contains("if let Ok(conn) = state.repo.local_connection()")
                || span.contains("if let Ok(existing) =")
            {
                emit(
                    ctx,
                    findings,
                    rule,
                    Severity::Critical,
                    "resolve_or_reuse_deal_settlement must use local_connection_hardened and fail closed on DB lookup errors",
                );
                return;
            }
        }
    }
}

fn check_edge_xff_canonical_r151_fc(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let src = ctx.js_prod.as_deref().unwrap_or(ctx.raw);
    let has_del_true = src.contains("headers.delete(\"True-Client-IP\")")
        || src.contains("headers.delete('True-Client-IP')");
    let has_del_xff = src.contains("headers.delete(\"X-Forwarded-For\")")
        || src.contains("headers.delete('X-Forwarded-For')");
    let has_set_xff = src.contains("headers.set(\"X-Forwarded-For\"")
        || src.contains("headers.set('X-Forwarded-For'");
    if !has_del_true || !has_del_xff || !has_set_xff {
        emit(
            ctx,
            findings,
            "EDGE-WORKER-XFF-TRUECLIENTIP-CANONICAL-001",
            Severity::High,
            "Cloudflare edge worker sanitizeOriginHeaders must delete True-Client-IP and X-Forwarded-For and canonicalize X-Forwarded-For from CF-Connecting-IP",
        );
    }
}

fn check_pilot_vault_user_latch_r151_fc(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let src = ctx.js_prod.as_deref().unwrap_or(ctx.raw);
    if src.contains("let pilotTablesEnsured = false") {
        emit(
            ctx,
            findings,
            "STRIPE-BTOK-NO-EGRESS-AND-VAULT-USER-SCOPED-DDL-001",
            Severity::Critical,
            "pilot-vault-storage.js must scope DDL initialization per vault user/DB rather than module-global pilotTablesEnsured",
        );
    }
}

fn check_btok_no_egress_r151_fc(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    let is_target = ctx.norm.ends_with("app/src/routes/payments/admin.rs")
        || ctx.norm.contains("r151_fc/payments_admin.rs");
    if !is_target {
        return;
    }
    let rule = "STRIPE-BTOK-NO-EGRESS-AND-VAULT-USER-SCOPED-DDL-001";
    for span in extract_all_rust_fn_spans(prod, None, "build_enable_account_success") {
        if span.contains("\"stripe_bank_account_token\"") {
            emit(
                ctx,
                findings,
                rule,
                Severity::Critical,
                "build_enable_account_success must not serialize raw stripe_bank_account_token into browser JSON",
            );
            return;
        }
    }
    for span in extract_all_rust_fn_spans(prod, None, "store_payment_method_record") {
        if !span.contains("INTERNAL_SERVER_ERROR") {
            emit(
                ctx,
                findings,
                rule,
                Severity::Critical,
                "store_payment_method_record must fail closed on DB persistence failures instead of returning Ok(())",
            );
            return;
        }
    }
}

fn check_sim_mode_and_hypothesis_honesty_r151_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let rule = "SIM-VERIFICATION-MODE-PROPAGATION-AND-HYPOTHESIS-HONESTY-001";
    if ctx.norm.ends_with("sim-runner/src/batch.rs") || ctx.norm.contains("r151_fc/sim_batch.rs") {
        for span in extract_all_rust_fn_spans(prod, None, "create_simulation") {
            if !span.contains("verification_mode") {
                emit(
                    ctx,
                    findings,
                    rule,
                    Severity::Critical,
                    "BatchRunner::create_simulation must propagate simulation.verification_mode into SimulationConfig",
                );
                return;
            }
        }
    }
    if ctx.norm.ends_with("sim-runner/src/hypothesis.rs")
        || ctx.norm.contains("r151_fc/sim_hypothesis.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "run_condition") {
            if !span.contains("protocol_enabled = true")
                || !span.contains("avg_trust")
                || span.contains("avg_docas_magnitude")
            {
                emit(
                    ctx,
                    findings,
                    rule,
                    Severity::Critical,
                    "GttHypothesisRunner::run_condition must enable protocol_enabled and measure signed avg_trust instead of unsigned avg_docas_magnitude",
                );
                return;
            }
        }
    }
    if (ctx.norm.ends_with("sim-runner/src/comparison.rs")
        || ctx.norm.contains("r151_fc/sim_comparison.rs"))
        && (prod.contains("agents * 0.73")
            || prod.contains("1.0 - gini")
            || prod.contains("trust_improvement.abs() > 0.1"))
    {
        emit(
            ctx,
            findings,
            rule,
            Severity::Critical,
            "ComparisonRunner must compute empirical trust/cost/latency and Welch t-test significance instead of synthetic proxies",
        );
    }
}

fn check_sim_service_empirical_meta_and_docas_r151_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let rule = "SIM-SERVICE-EMPIRICAL-META-AND-LIVE-DOCAS-STATE-001";
    if (ctx
        .norm
        .ends_with("sim-service/src/meta_analysis/aggregator.rs")
        || ctx.norm.contains("r151_fc/meta_aggregator.rs"))
        && (prod.contains("fn generate_experiment_summaries")
            || prod.contains("fn generate_key_findings")
            || prod.contains("fn generate_effect_sizes")
            || prod.contains("successful_replications: 2,"))
    {
        emit(
            ctx,
            findings,
            rule,
            Severity::High,
            "sim-service MetaAggregator must aggregate real ResultStore records rather than hardcoded synthetic paper summaries",
        );
        return;
    }
    if ctx.norm.ends_with("sim-service/src/api/docas.rs")
        || ctx.norm.contains("r151_fc/docas_api.rs")
    {
        for fn_name in ["get_docas_snapshot", "get_docas_stats"] {
            for span in extract_all_rust_fn_spans(prod, None, fn_name) {
                if !span.contains("LiveSimulationState") || span.contains("trust_index: 0.52") {
                    emit(
                        ctx,
                        findings,
                        rule,
                        Severity::High,
                        "sim-service DOCAS endpoints must query LiveSimulationState rather than returning static stub telemetry",
                    );
                    return;
                }
            }
        }
    }
}
