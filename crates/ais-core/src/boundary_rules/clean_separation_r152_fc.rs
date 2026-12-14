use super::{
    extract_all_rust_fn_spans, extract_all_rust_fn_spans_with_1hop_helpers, make_finding,
    RoundScanCtx,
};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round152_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if should_ignore_path(&ctx.norm) {
        return;
    }

    let is_fc =
        ctx.pallets.contains(&PalletKind::FreshCredit) || ctx.pallets.contains(&PalletKind::Core);
    let is_res = ctx.pallets.contains(&PalletKind::Research)
        || ctx.pallets.contains(&PalletKind::FreshCredit);

    if is_fc
        && (ctx.norm.ends_with("Cargo.toml") || ctx.norm.contains("r152_fc/service_Cargo.toml"))
    {
        check_migration_manifest_closure_r152_fc(ctx, findings);
        return;
    }
    if is_fc
        && (ctx.norm.ends_with("app/static/js/vault-backup.js")
            || ctx.norm.contains("r152_fc/vault_backup.js"))
    {
        check_vault_plaintext_export_r152_fc(ctx, findings);
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if is_fc {
        check_migration_shim_closure_r152_fc(ctx, prod, findings);
        check_settlement_capability_automaton_r152_fc(ctx, prod, findings);
        check_bolt_outbox_failclosed_r152_fc(ctx, prod, findings);
        check_webhook_body_cap_1mib_r152_fc(ctx, prod, findings);
        check_crypto_confirm_ownership_r152_fc(ctx, prod, findings);
    }
    if is_res {
        check_sim_experiment_honesty_r152_fc(ctx, prod, findings);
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

fn check_migration_manifest_closure_r152_fc(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let rule = "CLEAN-SEP-MIGRATION-BOUNDARY-CLOSURE-001";
    let is_isolated_layer = ctx.norm.starts_with("apps/service/")
        || ctx.norm.starts_with("crates/sim-")
        || ctx.norm.starts_with("crates/fl/")
        || ctx.norm.starts_with("packages/")
        || ctx.norm.contains("r152_fc/service_Cargo.toml");
    if is_isolated_layer && ctx.raw.contains("apps/product/") {
        emit(
            ctx,
            findings,
            rule,
            Severity::Critical,
            "Isolated service/simulation/FL/package manifest must not depend on apps/product/*",
        );
        return;
    }
    let is_non_product_manifest = !ctx.norm.starts_with("apps/product/");
    if is_non_product_manifest
        && (ctx.raw.contains("freshcredit-libsql-cloud")
            || ctx.raw.contains("crates/db/libsql/cloud"))
    {
        emit(
            ctx,
            findings,
            rule,
            Severity::High,
            "Retired freshcredit-libsql-cloud must not be re-added to workspace or non-product manifests",
        );
    }
}

fn check_migration_shim_closure_r152_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let rule = "CLEAN-SEP-MIGRATION-BOUNDARY-CLOSURE-001";
    if (ctx.norm.ends_with("apps/product/app/src/lib.rs")
        || ctx.norm.contains("r152_fc/app_lib.rs"))
        && prod.contains("mod libsql_util")
    {
        emit(
            ctx,
            findings,
            rule,
            Severity::High,
            "Deleted legacy shim module libsql_util must not be re-declared in app/src/lib.rs",
        );
        return;
    }
    if (ctx
        .norm
        .ends_with("apps/product/app/src/wiring_legacy/mod.rs")
        || ctx.norm.contains("r152_fc/wiring_legacy_mod.rs"))
        && (prod.contains("mod database") || prod.contains("mod helpers"))
    {
        emit(
            ctx,
            findings,
            rule,
            Severity::High,
            "Deleted legacy wiring_legacy::{database,helpers} modules must not be resurrected",
        );
    }
}

fn check_settlement_capability_automaton_r152_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let rule = "STRIPE-CONNECT-CAPABILITY-STATUS-SYNC-001";
    if ctx.norm.ends_with("services/provider_settlement.rs")
        || ctx.norm.ends_with("jobs/webhook_processor_providers.rs")
        || ctx.norm.contains("r152_fc/provider_settlement.rs")
    {
        for fn_name in [
            "update_settlement_capabilities",
            "update_settlement_capabilities_by_account_id",
            "process_stripe_account_updated",
        ] {
            for span in extract_all_rust_fn_spans(prod, None, fn_name) {
                if span.contains("charges_enabled")
                    && (!span.contains("CASE WHEN")
                        || !span.contains("'pending'")
                        || !span.contains("'connected'"))
                {
                    emit(
                        ctx,
                        findings,
                        rule,
                        Severity::Critical,
                        "Settlement capability updates must promote 'pending' -> 'connected' on charges_enabled=1 without resurrecting 'disconnected'/'revoked'",
                    );
                    return;
                }
            }
        }
    }
    if ctx.norm.ends_with("services/stripe_connect_ownership.rs")
        || ctx.norm.contains("r152_fc/stripe_ownership.rs")
    {
        for span in extract_all_rust_fn_spans_with_1hop_helpers(
            prod,
            None,
            "verify_provider_account_registered",
        ) {
            if !span.contains("charges_enabled") {
                emit(
                    ctx,
                    findings,
                    rule,
                    Severity::Critical,
                    "verify_provider_account_registered must inspect charges_enabled and reject charges_enabled == Some(0)",
                );
                return;
            }
        }
    }
}

fn check_bolt_outbox_failclosed_r152_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let is_target = ctx.norm.ends_with("jobs/webhook_processor_providers.rs")
        || ctx.norm.contains("r152_fc/webhook_providers.rs");
    if !is_target {
        return;
    }
    for span in extract_all_rust_fn_spans(prod, None, "validate_bolt_outbox_payload") {
        if span.contains(".get(\"data\").is_none()") && span.contains("Ok(true)") {
            emit(
                ctx,
                findings,
                "BOLT-OUTBOX-DATA-FAILCLOSED-001",
                Severity::Critical,
                "validate_bolt_outbox_payload must fail closed when 'data' object is missing instead of returning Ok(true)",
            );
            return;
        }
    }
}

fn check_webhook_body_cap_1mib_r152_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let is_webhook_route = (ctx.norm.contains("app/src/routes/webhooks/")
        && !ctx.norm.contains("tests"))
        || ctx.norm.contains("r152_fc/webhook_route.rs");
    if !is_webhook_route {
        return;
    }
    let rule = "WEBHOOK-BODY-CAP-1MIB-001";
    if prod.contains("100_000_000") {
        emit(
            ctx,
            findings,
            rule,
            Severity::High,
            "Webhook handlers must cap raw request bodies at MAX_WEBHOOK_BODY_BYTES (1 MiB) instead of 100 MB before signature/JWT parsing",
        );
        return;
    }
    if ctx.norm.contains("r152_fc/webhook_route.rs") && !prod.contains("MAX_WEBHOOK_BODY_BYTES") {
        emit(
            ctx,
            findings,
            rule,
            Severity::High,
            "Webhook handlers must enforce MAX_WEBHOOK_BODY_BYTES (1 MiB) before signature verification",
        );
    }
}

fn check_vault_plaintext_export_r152_fc(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let src = ctx.js_prod.as_deref().unwrap_or(ctx.raw);
    if !src.contains("runPlaintextExport") {
        return;
    }
    let has_table_excl = src.contains("PLAINTEXT_EXCLUDED_VAULT_TABLES")
        && src.contains("isAllowedPlaintextExportTable")
        && src.contains("'login_sessions'")
        && src.contains("'device_attestation_keys'");
    let has_redaction = src.contains("redactSensitiveExportValue") && src.contains("'[REDACTED]'");
    let has_csv_escape =
        src.contains("escapeCsvCellFormulaSafe") && src.contains("FORMULA_PREFIX_RE");
    let has_revoke = src.contains("URL.revokeObjectURL");
    if !has_table_excl || !has_redaction || !has_csv_escape || !has_revoke {
        emit(
            ctx,
            findings,
            "VAULT-PLAINTEXT-EXPORT-REDACTION-001",
            Severity::Critical,
            "vault-backup.js runPlaintextExport must exclude auth/session/key tables, redact token keys, apply OWASP CSV formula neutralization, and call URL.revokeObjectURL",
        );
    }
}

fn check_crypto_confirm_ownership_r152_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let is_route = ctx.norm.ends_with("routes/payments/handlers/core/api.rs")
        || ctx.norm.contains("r152_fc/payments_core_api.rs");
    let is_svc = ctx.norm.ends_with("api/src/services/crypto_payments.rs")
        || ctx.norm.contains("r152_fc/crypto_payments_svc.rs");
    if !is_route && !is_svc {
        return;
    }
    let rule = "CRYPTO-CONFIRM-OWNERSHIP-BOUND-001";
    if is_svc {
        for span in extract_all_rust_fn_spans_with_1hop_helpers(
            prod,
            None,
            "claim_crypto_payment_intent_for_user",
        ) {
            if !span.contains("crypto_payment_intents") || !span.contains("caller_user_id") {
                emit(
                    ctx,
                    findings,
                    rule,
                    Severity::Critical,
                    "claim_crypto_payment_intent_for_user must enforce caller_user_id ownership and single-use pending status",
                );
                return;
            }
        }
        return;
    }
    for span in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "initiate_crypto_payment") {
        if !span.contains("crypto_payment_intents")
            && !span.contains("persist_crypto_payment_intent")
        {
            emit(
                ctx,
                findings,
                rule,
                Severity::Critical,
                "initiate_crypto_payment must persist caller-bound crypto_payment_intents before returning payment_id",
            );
            return;
        }
    }
    for span in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "confirm_crypto_payment") {
        if !span.contains("MAX_SIGNED_TX_HEX_CHARS")
            || (!span.contains("crypto_payment_intents")
                && !span.contains("claim_crypto_payment_intent_for_user"))
        {
            emit(
                ctx,
                findings,
                rule,
                Severity::Critical,
                "confirm_crypto_payment must enforce hex size bound (MAX_SIGNED_TX_HEX_CHARS) and atomic single-use caller ownership via crypto_payments service",
            );
            return;
        }
    }
}

fn check_sim_experiment_honesty_r152_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let rule = "SIM-EXPERIMENT-NO-TARGET-BLEND-001";
    if ctx.norm.contains("crates/sim-core/src/experiments/") || ctx.norm.contains("r152_fc/sim_exp")
    {
        let has_target_blend =
            prod.contains("empirical_auc * 0.") || prod.contains("target_auc * 0.");
        let has_r2_clamp = prod.contains("r_squared.min(0.95)");
        let has_dz_seed_collision = prod.contains("spawn_dz_twin(parent1, parent2, 0)");
        let has_hardcoded_solow = prod.contains("(EconomicModel::Solow, 0.72)")
            || prod.contains("(EconomicModel::MankiwRomerWeil, 0.78)");
        let has_stub_sim = prod
            .contains("actual implementation would use sim-core simulation loop")
            || prod.contains("would use actual simulation loop");
        if has_target_blend
            || has_r2_clamp
            || has_dz_seed_collision
            || has_hardcoded_solow
            || has_stub_sim
        {
            emit(
                ctx,
                findings,
                rule,
                Severity::Critical,
                "sim-core experiments must not blend empirical AUC with target AUC, clamp R^2, collide DZ twin seeds at 0, hardcode Solow/MRW R^2, or stub simulation loops",
            );
            return;
        }
    }
    if ctx
        .norm
        .ends_with("crates/sim-service/src/live/endpoints.rs")
        || ctx.norm.contains("r152_fc/live_endpoints.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "set_speed") {
            if span.contains("request.factor.clamp") || !span.contains("sanitize_f32") {
                emit(
                    ctx,
                    findings,
                    rule,
                    Severity::High,
                    "sim-service set_speed must sanitize request.factor via sanitize_f32 to prevent NaN busy-spin tick delays",
                );
                return;
            }
        }
    }
}
