use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round166_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let is_fc = ctx.pallets.contains(&PalletKind::FreshCredit);
    let is_res = ctx.pallets.contains(&PalletKind::Research)
        || ctx.pallets.contains(&PalletKind::FreshCredit);

    if (is_res || is_fc) && ctx.norm.ends_with("Cargo.toml") {
        check_manifest_separation_r166_fc(ctx, findings);
    }

    if super::should_ignore_fc_path(&ctx.norm, false) {
        return;
    }

    if is_res {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_foundation_and_sim_r166_fc(ctx, prod, findings);
        }
    }
    if is_fc {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_sqld_and_vote_r166_fc(ctx, prod, findings);
        }
        if let Some(js) = ctx.js_prod.as_deref() {
            check_sse_429_r166_fc(ctx, js, findings);
        }
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn is_foundation_crate_path(norm: &str) -> bool {
    norm.starts_with("crates/ais-core/")
        || norm.starts_with("crates/ais-cli/")
        || norm.starts_with("crates/sim-core/")
        || norm.starts_with("crates/sim-artifacts/")
        || norm.starts_with("crates/sim-report/")
        || norm.starts_with("crates/sim-runner/")
        || norm.starts_with("crates/sim-service/")
        || norm.starts_with("crates/testnet-agent-bridge/")
        || norm.starts_with("crates/fl/types/")
        || norm.starts_with("crates/fl/dp/")
        || norm.starts_with("crates/fl/compression/")
        || norm.starts_with("crates/fl/coordinator/")
        || norm.contains("r166_fc/foundation_")
}

fn check_manifest_separation_r166_fc(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm == "Cargo.toml" || ctx.norm.contains("r166_fc/root_cargo.toml") {
        let extracted_members = [
            "\"crates/auth\"",
            "\"crates/consistency\"",
            "\"crates/blockchain-client\"",
            "\"crates/nomt-client\"",
            "\"crates/libsql-common\"",
            "\"crates/middleware/",
        ];
        if extracted_members.iter().any(|m| ctx.raw.contains(m)) {
            emit(
                ctx,
                findings,
                "BND-FOUNDATION-ZERO-BLEED-AND-CUTOVER-R166-FC-001",
                Severity::Critical,
                "Root Cargo.toml must not re-introduce extracted fresh-protocol crates as local workspace members",
            );
            return;
        }
    }

    if is_foundation_crate_path(&ctx.norm) {
        let forbidden_deps = [
            "http-client-adapter",
            "plaid-adapter",
            "hubspot-adapter",
            "entra-adapter",
            "revery-adapter",
            "shared-wiring",
            "engine-ports",
            "core-config",
        ];
        if forbidden_deps.iter().any(|dep| ctx.raw.contains(dep)) {
            emit(
                ctx,
                findings,
                "BND-FOUNDATION-ZERO-BLEED-AND-CUTOVER-R166-FC-001",
                Severity::Critical,
                "Open-source foundation or pure FL crate Cargo.toml must not depend on commercial FreshCredit adapter/wiring crates",
            );
        }
    }
}

fn check_foundation_and_sim_r166_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if is_foundation_crate_path(&ctx.norm) {
        let http_adapter = ["http_client_", "adapter"].concat();
        let fc_gemini = ["FRESHCREDIT_", "GEMINI"].concat();
        let forbidden_tokens = [
            http_adapter.as_str(),
            "plaid_adapter",
            "hubspot_adapter",
            "entra_adapter",
            "revery_adapter",
            "shared_wiring",
            "engine_ports",
            "core_config",
            fc_gemini.as_str(),
            "FRESHCREDIT_ENV",
        ];
        if forbidden_tokens.iter().any(|tok| prod.contains(tok)) {
            emit(
                ctx,
                findings,
                "BND-FOUNDATION-ZERO-BLEED-AND-CUTOVER-R166-FC-001",
                Severity::Critical,
                "Open-source foundation or pure FL crate must not reference commercial adapter/wiring crates or FRESHCREDIT_* env vars",
            );
            return;
        }
    }

    if (ctx.norm.ends_with("validation/cross_validation/metrics.rs")
        || ctx.norm.contains("r166_fc/cv_metrics2.rs"))
        && (extract_all_rust_fn_spans(prod, Some("RegressionMetrics"), "rmse")
            .into_iter()
            .any(|b| b.contains("Self::mse(predictions).sqrt()"))
            || extract_all_rust_fn_spans(prod, Some("RegressionMetrics"), "r2")
                .into_iter()
                .any(|b| !b.contains("safe_scale_ratio_result")))
    {
        emit(
            ctx,
            findings,
            "SIM-CROSS-SCALE-CV-METRICS-AND-META-EQUIVARIANCE-R166-FC-004",
            Severity::High,
            "RegressionMetrics rmse must be 1-homogeneous L_inf-scaled and r2/explained_variance must decouple target vs residual scales",
        );
        return;
    }

    if (ctx
        .norm
        .ends_with("crates/sim-core/src/meta_analysis/aggregator.rs")
        || ctx.norm.contains("r166_fc/sim_meta_agg.rs"))
        && (prod.contains("(4.0 / eff_n) + (d * d) / (2.0 * eff_n)")
            || !prod.contains("smd_sampling_ses"))
    {
        emit(
            ctx,
            findings,
            "SIM-CROSS-SCALE-CV-METRICS-AND-META-EQUIVARIANCE-R166-FC-004",
            Severity::High,
            "sim-core MetaAggregator must compute SMD sampling SEs via overflow-safe hypot and L_inf-equilibrated deviations",
        );
        return;
    }

    if (ctx.norm.ends_with("validation/meta/funnel.rs") || ctx.norm.contains("r166_fc/funnel.rs"))
        && (prod.contains("if sr.standard_error <= 0.0")
            || !prod.contains("safe_precision_from_se"))
    {
        emit(
            ctx,
            findings,
            "SIM-CROSS-SCALE-CV-METRICS-AND-META-EQUIVARIANCE-R166-FC-004",
            Severity::High,
            "FunnelPlot must guard NaN and subnormal standard_error values via safe_precision_from_se",
        );
    }
}

fn check_sqld_and_vote_r166_fc(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx
        .norm
        .ends_with("crates/adapters/sqld-adapter/src/lib.rs")
        || ctx.norm.contains("r166_fc/sqld_lib.rs")
    {
        let bad_ns = extract_all_rust_fn_spans(prod, None, "namespace_for_user")
            .into_iter()
            .any(|b| !b.contains("is_safe_sqld_namespace_id"));
        let bad_create =
            extract_all_rust_fn_spans(prod, Some("ReqwestTransport"), "create_namespace")
                .into_iter()
                .any(|b| !b.contains("is_safe_sqld_namespace_id"));
        let bad_url =
            extract_all_rust_fn_spans(prod, None, "format_sqld_data_url_for_cluster_base")
                .into_iter()
                .any(|b| !b.contains("contains('@')"));
        if bad_ns || bad_create || bad_url {
            emit(
                ctx,
                findings,
                "SQLD-ADAPTER-SAFE-NAMESPACE-AND-URL-R166-FC-002",
                Severity::Critical,
                "sqld-adapter must validate namespace IDs via is_safe_sqld_namespace_id across namespace_for_user, create_namespace, and URL builders",
            );
            return;
        }
    }

    if ctx
        .norm
        .ends_with("apps/service/vote/src/handlers/integrations.rs")
        || ctx.norm.contains("r166_fc/vote_int.rs")
    {
        let bypasses_state = prod.contains("verify_vote_webhook_auth_with(&headers,");
        let missing_obj_check = extract_all_rust_fn_spans(prod, None, "meet_webhook")
            .into_iter()
            .any(|b| !b.contains("payload.is_object()"));
        if bypasses_state || missing_obj_check {
            emit(
                ctx,
                findings,
                "VOTE-WEBHOOK-STATE-AUTH-BOUNDED-STORE-AND-SSE-NOSTORE-R166-FC-003",
                Severity::High,
                "vote webhook handlers must enforce verify_vote_state_webhook_auth and validate payload.is_object()",
            );
            return;
        }
    }

    if (ctx.norm.ends_with("apps/service/vote/src/state.rs")
        || ctx.norm.contains("r166_fc/vote_state.rs"))
        && (!prod.contains("MAX_CARDS")
            || !prod.contains("MAX_SESSIONS")
            || !prod.contains("MAX_VOTES_PER_SESSION"))
    {
        emit(
            ctx,
            findings,
            "VOTE-WEBHOOK-STATE-AUTH-BOUNDED-STORE-AND-SSE-NOSTORE-R166-FC-003",
            Severity::High,
            "vote AppState must enforce MAX_CARDS, MAX_SESSIONS, and MAX_VOTES_PER_SESSION bounds",
        );
    }
}

fn check_sse_429_r166_fc(ctx: &RoundScanCtx<'_>, js: &str, findings: &mut Vec<Finding>) {
    let is_sse = ctx
        .norm
        .ends_with("freshcredit-org/app/api/blocks/events/route.ts")
        || ctx
            .norm
            .ends_with("freshcredit-xyz/app/api/pulse/stream/route.ts")
        || ctx.norm.contains("r166_fc/sse_route.ts");
    if is_sse
        && js.contains("status: 429")
        && !js.contains("'Cache-Control': 'no-store'")
        && !js.contains("\"Cache-Control\": \"no-store\"")
    {
        emit(
            ctx,
            findings,
            "VOTE-WEBHOOK-STATE-AUTH-BOUNDED-STORE-AND-SSE-NOSTORE-R166-FC-003",
            Severity::Medium,
            "SSE route 429 rate-limit JSON responses must include Cache-Control: no-store",
        );
    }
}
