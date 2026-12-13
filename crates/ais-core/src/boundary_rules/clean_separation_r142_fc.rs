use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round142_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if should_ignore_path(&ctx.norm) {
        return;
    }

    let is_fc =
        ctx.pallets.contains(&PalletKind::FreshCredit) || ctx.pallets.contains(&PalletKind::Core);
    let is_res = ctx.pallets.contains(&PalletKind::Research)
        || ctx.pallets.contains(&PalletKind::FreshCredit);

    if let Some(js) = ctx.js_prod.as_deref() {
        if is_fc {
            check_edge_worker_streaming_r142_fc(ctx, js, findings);
        }
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if is_fc {
        check_platform_and_media_shared_db_r142_fc(ctx, prod, findings);
        check_auth_no_user_agent_ttl_r142_fc(ctx, prod, findings);
    }
    if is_res || is_fc {
        check_biostat_scale_and_dp_r142_fc(ctx, prod, findings);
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

fn check_edge_worker_streaming_r142_fc(
    ctx: &RoundScanCtx<'_>,
    js: &str,
    findings: &mut Vec<Finding>,
) {
    let is_edge = ctx.norm.ends_with("infra/cloudflare/worker/src/index.js")
        || ctx.norm.contains("r142_fc/edge_worker.js");
    if is_edge && js.contains(".arrayBuffer(") {
        emit(
            ctx,
            findings,
            "EDGE-WORKER-STREAMING-PASS-THROUGH-001",
            Severity::Critical,
            "Cloudflare edge worker must stream request.body via ReadableStream without request.arrayBuffer() heap buffering",
        );
    }
}

fn check_platform_and_media_shared_db_r142_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let rule = "PLATFORM-DB-AND-OFFER-MEDIA-SHARED-DB-001";
    if (ctx.norm.ends_with("services/platform_database/impls.rs")
        || ctx
            .norm
            .ends_with("services/platform_database/operations.rs")
        || ctx.norm.contains("r142_fc/platform_db.rs"))
        && (prod.contains("platform-meta.db")
            || prod.contains("FRESHCREDIT_DATA_DIR")
            || prod.contains("\"/app/data\"")
            || prod.contains("open_remote_replica_with_namespace"))
    {
        emit(
            ctx,
            findings,
            rule,
            Severity::Critical,
            "PlatformDatabaseService must persist platform_config/user_registry/user_metadata in pooled shared_db rather than local platform.db or platform-meta.db files",
        );
        return;
    }

    if ctx.norm.ends_with("offers/media.rs")
        || ctx.norm.ends_with("protected/shared/offers.rs")
        || ctx.norm.contains("r142_fc/offer_media.rs")
    {
        let bad_local = prod.contains("get_offer_image_client")
            || prod.contains("offer-images.db")
            || prod.contains("freshcredit-offer-images")
            || prod.contains("LocalClient");
        let missing_sniff = (prod.contains("fn serve_offer_image") && !prod.contains("nosniff"))
            || (prod.contains("fn validate_offer_image")
                && !prod.contains("detect_offer_image_mime"));
        if bad_local || missing_sniff {
            emit(
                ctx,
                findings,
                rule,
                Severity::Critical,
                "Offer media upload/serve must store images in shared_db, verify magic bytes, and emit X-Content-Type-Options: nosniff",
            );
            return;
        }
    }

    if (ctx.norm.ends_with("wiring_legacy/state/session.rs")
        || ctx.norm.contains("r142_fc/session.rs"))
        && extract_all_rust_fn_spans(prod, None, "create_session_storage")
            .into_iter()
            .any(|b| b.contains("_shared_db:") || !b.contains("connect_hardened(&shared_db)"))
    {
        emit(
            ctx,
            findings,
            rule,
            Severity::High,
            "create_session_storage must wire LibSqlSessionStorage onto shared_db via connect_hardened(&shared_db)",
        );
    }
}

fn check_auth_no_user_agent_ttl_r142_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if !(ctx.norm.ends_with("middleware/auth/helpers.rs")
        || ctx.norm.contains("r142_fc/auth_helpers.rs"))
    {
        return;
    }
    let bad_ttl = prod.contains("NATIVE_SESSION_TTL_SECS")
        || prod.contains("is_native_app_request")
        || extract_all_rust_fn_spans(prod, None, "session_ttl_for")
            .into_iter()
            .any(|b| b.contains("USER_AGENT") || b.contains("FreshCreditConnect"));
    if bad_ttl {
        emit(
            ctx,
            findings,
            "AUTH-NO-USER-AGENT-TTL-ESCALATION-001",
            Severity::Critical,
            "Access JWT/session TTL must never be elevated from untrusted User-Agent headers",
        );
    }
}

fn check_biostat_scale_and_dp_r142_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let rule = "BIOSTAT-OLAP-BAYESIAN-STABILITY-SCALE-EQUIV-001";
    if (ctx.norm.ends_with("data_plane/olap_leaf.rs") || ctx.norm.contains("r142_fc/olap_leaf.rs"))
        && extract_all_rust_fn_spans(prod, None, "compute_variance_value")
            .into_iter()
            .any(|b| b.contains(".max(1.0)"))
    {
        emit(
            ctx,
            findings,
            rule,
            Severity::Critical,
            "olap_leaf::compute_variance_value must use scale-equivariant f64::EPSILON * total_sum_sq without .max(1.0)",
        );
        return;
    }

    if ctx.norm.ends_with("research/bayesian.rs") || ctx.norm.contains("r142_fc/bayesian.rs") {
        let bad_rhat = ["raw_split_r_hat_and_ess", "split_r_hat_and_ess"]
            .into_iter()
            .any(|fn_name| {
                extract_all_rust_fn_spans(prod, None, fn_name)
                    .into_iter()
                    .any(|b| b.contains("1e-14"))
            });
        let bad_ess = extract_all_rust_fn_spans(prod, None, "geyer_ips_ess")
            .into_iter()
            .any(|b| b.contains("1e-12"));
        if bad_rhat || bad_ess {
            emit(
                ctx,
                findings,
                rule,
                Severity::Critical,
                "bayesian split-Rhat and Geyer IPS ESS must use scale-relative tolerances instead of fixed 1e-14 / 1e-12 thresholds",
            );
            return;
        }
    }

    if ctx.norm.ends_with("reproducibility/stability.rs")
        || ctx.norm.contains("r142_fc/stability.rs")
    {
        let bad_stab = [
            "compute_metric_statistics",
            "calculate_r_hat",
            "compare_for_equivalence",
            "compute_welch_tost_df",
        ]
        .into_iter()
        .any(|fn_name| {
            extract_all_rust_fn_spans(prod, None, fn_name)
                .into_iter()
                .any(|b| b.contains("1e-12") || b.contains("1e-18"))
        });
        if bad_stab {
            emit(
                ctx,
                findings,
                rule,
                Severity::Critical,
                "StabilityAnalyzer CV, R-hat, Welch df, and TOST must use scale-relative tolerances instead of 1e-12 / 1e-18 floors",
            );
            return;
        }
    }

    if ctx.norm.ends_with("sim-core/src/privacy.rs") || ctx.norm.contains("r142_fc/sim_privacy.rs")
    {
        let bad_nonfinite = ["private_mean", "private_sum"].into_iter().any(|fn_name| {
            extract_all_rust_fn_spans(prod, None, fn_name)
                .into_iter()
                .any(|b| {
                    let first_if = b.split("can_consume_budget").next().unwrap_or("");
                    first_if.contains("is_finite()") && first_if.contains("Ok(0.0)")
                })
        });
        let bad_eps_floor = extract_all_rust_fn_spans(prod, None, "with_mechanism_and_seed")
            .into_iter()
            .any(|b| b.contains("epsilon.max(0.001)"));
        if bad_nonfinite || bad_eps_floor {
            emit(
                ctx,
                findings,
                rule,
                Severity::Critical,
                "sim-core privacy must check budget before non-finite sanitization and must not silently relax small positive epsilon to 0.001",
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn test_r142_fc_rules_positive_and_negative_smoke() {
        let fc = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        let res = BTreeSet::from([PalletKind::Core, PalletKind::Research]);

        let mut f_edge = Vec::new();
        if let Some(ctx) = RoundScanCtx::new(
            Path::new("r142_fc/edge_worker.js"),
            "r142_fc/edge_worker.js",
            "export default { async fetch(r) { const b = await r.arrayBuffer(); return new Response(b); } }\n",
            &fc,
        ) {
            check_round142_fc_rules(&ctx, &mut f_edge);
        }
        assert!(f_edge
            .iter()
            .any(|x| x.rule_code == "EDGE-WORKER-STREAMING-PASS-THROUGH-001"));

        let mut f_auth = Vec::new();
        if let Some(ctx) = RoundScanCtx::new(
            Path::new("r142_fc/auth_helpers.rs"),
            "r142_fc/auth_helpers.rs",
            "pub fn session_ttl_for(h: &HeaderMap) -> i64 { if h.contains_key(USER_AGENT) { 2592000 } else { 3600 } }\n",
            &fc,
        ) {
            check_round142_fc_rules(&ctx, &mut f_auth);
        }
        assert!(f_auth
            .iter()
            .any(|x| x.rule_code == "AUTH-NO-USER-AGENT-TTL-ESCALATION-001"));

        let mut f_bio = Vec::new();
        if let Some(ctx) = RoundScanCtx::new(
            Path::new("r142_fc/olap_leaf.rs"),
            "r142_fc/olap_leaf.rs",
            "fn compute_variance_value(s: f64, sq: f64, c: i64) -> f64 { if sq.max(1.0) > 0.0 { 0.0 } else { 1.0 } }\n",
            &res,
        ) {
            check_round142_fc_rules(&ctx, &mut f_bio);
        }
        assert!(f_bio
            .iter()
            .any(|x| x.rule_code == "BIOSTAT-OLAP-BAYESIAN-STABILITY-SCALE-EQUIV-001"));
    }
}
