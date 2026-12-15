use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round156_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if super::should_ignore_fc_path(&ctx.norm, false) {
        return;
    }

    let is_fc = ctx.pallets.contains(&PalletKind::FreshCredit);
    let is_res = ctx.pallets.contains(&PalletKind::Research)
        || ctx.pallets.contains(&PalletKind::FreshCredit);

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if is_fc {
        check_blockchain_bola_and_rate_limit_r156_fc(ctx, prod, findings);
        check_turso_server_pipeline_r156_fc(ctx, prod, findings);
    }
    if is_res {
        check_sim_ssot_and_adapter_wall_r156_fc(ctx, prod, findings);
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_blockchain_bola_and_rate_limit_r156_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let rule = "BLOCKCHAIN-HASH-BOLA-AND-TRUSTED-PROXY-IP-002";
    let in_bc = ctx.norm.contains("apps/product/blockchain/src/")
        || ctx.norm.contains("r156_fc/blockchain_rl.rs");
    if in_bc
        && (prod.contains("SmartIpKeyExtractor")
            || prod.contains("\"user_id\": result.user_id")
            || prod.contains("user_id: result.user_id,"))
    {
        emit(
            ctx,
            findings,
            rule,
            Severity::Critical,
            "Blockchain explorer must use TrustedProxyIpKeyExtractor (never SmartIpKeyExtractor) and redact user_id from public hash endpoints",
        );
        return;
    }

    let in_api_bc = ctx.norm.ends_with("api/src/routes/blockchain.rs")
        || ctx.norm.contains("r156_fc/api_bc.rs");
    if in_api_bc {
        for span in extract_all_rust_fn_spans(prod, None, "get_hash") {
            if span.contains("_auth: AuthExtractor") || !span.contains("record.user_id !=") {
                emit(
                    ctx,
                    findings,
                    rule,
                    Severity::Critical,
                    "GET /v1/blockchain/hash/:hash must enforce authenticated record.user_id ownership",
                );
                return;
            }
        }
        for span in extract_all_rust_fn_spans(prod, None, "verify_hash") {
            if span.contains("\"user_id\": result.user_id") {
                emit(
                    ctx,
                    findings,
                    rule,
                    Severity::High,
                    "GET /v1/blockchain/verify/:hash must redact owner metadata via project_verified_owner_fields for non-owners",
                );
                return;
            }
        }
    }
}

fn check_turso_server_pipeline_r156_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let in_turso =
        ctx.norm.ends_with("routes/turso_sync.rs") || ctx.norm.contains("r156_fc/turso_srv.rs");
    if !in_turso {
        return;
    }
    for span in extract_all_rust_fn_spans(prod, None, "resolve_proxy_target") {
        if span.contains("/v2/pipeline") && !span.contains("strip_pipeline_suffix") {
            emit(
                ctx,
                findings,
                "CLEAN-SEP-TURSO-SERVER-PIPELINE-AND-SIM-ADAPTER-WALL-002",
                Severity::High,
                "resolve_proxy_target must canonicalize server_url with url_resolver::strip_pipeline_suffix before appending /v2/pipeline",
            );
            return;
        }
    }
}

fn check_sim_ssot_and_adapter_wall_r156_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let in_sim = ctx.norm.contains("crates/sim-core/src/")
        || ctx.norm.contains("crates/sim-runner/src/")
        || ctx.norm.contains("crates/sim-service/src/")
        || ctx.norm.contains("r156_fc/sim_ssot.rs")
        || ctx.norm.contains("r156_fc/sim_bleed.rs");
    if !in_sim {
        return;
    }

    if prod.contains(concat!("http_client_", "adapter"))
        || prod.contains("plaid_adapter")
        || prod.contains("entra_adapter")
        || prod.contains("shared_wiring")
    {
        emit(
            ctx,
            findings,
            "CLEAN-SEP-TURSO-SERVER-PIPELINE-AND-SIM-ADAPTER-WALL-002",
            Severity::Critical,
            "Simulation crates must remain cleanly separated from commercial product adapters and wiring",
        );
        return;
    }

    let has_bucket_t = prod.contains("10..=14 => 2.201")
        || prod.contains("20..=29 => 2.064")
        || (prod.contains("match result.config.confidence_level") && prod.contains("2.576"));
    let has_fake_f = prod.contains("r_squared.iter().sum::<f32>() * 100.0");
    let has_unguarded_hofstede = prod.contains("within_country_variance: within_var / total_var");
    if has_bucket_t || has_fake_f || has_unguarded_hofstede {
        emit(
            ctx,
            findings,
            "SIM-T-CRIT-SSOT-AND-FINITE-ICC-FSTAT-002",
            Severity::High,
            "Simulation quantile CIs, Hofstede variance partition, and neural calibration F-stat must use continuous SSOT math and finite zero-variance guards",
        );
    }
}
