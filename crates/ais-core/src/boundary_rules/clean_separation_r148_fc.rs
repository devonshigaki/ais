use super::{
    extract_all_rust_fn_spans, extract_all_rust_fn_spans_with_1hop_helpers, make_finding,
    RoundScanCtx,
};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round148_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if should_ignore_path(&ctx.norm) {
        return;
    }

    let is_fc =
        ctx.pallets.contains(&PalletKind::FreshCredit) || ctx.pallets.contains(&PalletKind::Core);
    let is_res = ctx.pallets.contains(&PalletKind::Research)
        || ctx.pallets.contains(&PalletKind::FreshCredit);

    if is_fc
        && (ctx.norm.ends_with("infra/gcp/cloudbuild/cloudbuild.yaml")
            || ctx
                .norm
                .ends_with("infra/gcp/cloudbuild/cloudbuild-scheduler.yaml")
            || ctx.norm.contains("r148_fc/cloudbuild_sched.yaml"))
    {
        check_cloudbuild_scheduler_staging_secrets_r148_fc(ctx, findings);
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if is_fc {
        check_staging_and_hosted_db_r148_fc(ctx, prod, findings);
        check_shared_wiring_sqld_ns_r148_fc(ctx, prod, findings);
        check_debug_download_and_plaid_http_r148_fc(ctx, prod, findings);
    }
    if is_fc || is_res {
        check_csv_cwe1236_whitespace_semicolon_r148_fc(ctx, prod, findings);
    }
    if is_res {
        check_biostat_tautology_and_baylor_r148_fc(ctx, prod, findings);
        check_biostat_phipson_smyth_and_bessel_r148_fc(ctx, prod, findings);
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

fn check_cloudbuild_scheduler_staging_secrets_r148_fc(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
) {
    let missing_sched_staging = ctx.raw.contains("deploy-scheduler")
        && (!ctx
            .raw
            .contains("STAGING_DATABASE_URL=STAGING_DATABASE_URL:latest")
            || !ctx
                .raw
                .contains("STAGING_DATABASE_AUTH_TOKEN=STAGING_DATABASE_AUTH_TOKEN:latest"));
    if missing_sched_staging {
        emit(
            ctx,
            findings,
            "STAGING-DB-SHARED-OR-HOSTED-VALIDATED-001",
            Severity::Critical,
            "Scheduler Cloud Build deploy must mount STAGING_DATABASE_URL and STAGING_DATABASE_AUTH_TOKEN secrets",
        );
    }
}

fn check_staging_and_hosted_db_r148_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let rule = "STAGING-DB-SHARED-OR-HOSTED-VALIDATED-001";
    let is_staging_consumer = ctx.norm.ends_with("jobs/staging_retention_sweep.rs")
        || ctx.norm.ends_with("api/src/wiring/payment.rs")
        || ctx.norm.ends_with("wiring_legacy/state/services.rs")
        || ctx.norm.contains("r148_fc/staging_db.rs");
    if is_staging_consumer && prod.contains("file:data/staging_reports.db") {
        emit(
            ctx,
            findings,
            rule,
            Severity::Critical,
            "Hosted staging DB consumers must resolve via StagingClient::from_env_or_shared instead of local file:data/staging_reports.db fallback",
        );
        return;
    }

    if ctx.norm.ends_with("apps/product/adapters/src/database.rs")
        || ctx.norm.contains("r148_fc/adapters_db.rs")
    {
        for span in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "from_env") {
            if !span.contains("validate_hosted_remote_db") {
                emit(
                    ctx,
                    findings,
                    rule,
                    Severity::Critical,
                    "adapters::DatabaseConfig::from_env must enforce validate_hosted_remote_db in hosted runtimes",
                );
                return;
            }
        }
    }

    if ctx.norm.ends_with("schema_manager/core.rs")
        || ctx.norm.ends_with("apps/product/scheduler/src/main.rs")
        || ctx.norm.contains("r148_fc/scheduler_db.rs")
    {
        let missing_validation =
            prod.contains("TURSO_AUTH_TOKEN") && !prod.contains("validate_hosted_remote_db");
        if missing_validation {
            emit(
                ctx,
                findings,
                rule,
                Severity::Critical,
                "Hosted shared DB wiring must enforce shared_wiring::validate_hosted_remote_db",
            );
        }
    }
}

fn check_shared_wiring_sqld_ns_r148_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let is_target = ctx.norm.ends_with("crates/shared-wiring/src/lib.rs")
        || ctx.norm.contains("r148_fc/shared_wiring_ns.rs");
    if !is_target || !prod.contains("fn open_remote_libsql_with_namespace") {
        return;
    }
    let validated = extract_all_rust_fn_spans_with_1hop_helpers(
        prod,
        None,
        "open_remote_libsql_with_namespace",
    )
    .into_iter()
    .all(|span| {
        span.contains("try_split_sqld_namespace_url")
            && span.contains(":8081")
            && span.contains("is_valid_sqld_namespace_slug")
    });
    if !validated {
        emit(
            ctx,
            findings,
            "SHARED-WIRING-SQLD-NAMESPACE-URL-PARITY-001",
            Severity::Critical,
            "shared-wiring open_remote_*_with_namespace must validate URLs via try_split_sqld_namespace_url (rejecting :8081, traversal, and invalid slugs)",
        );
    }
}

fn check_csv_cwe1236_whitespace_semicolon_r148_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let is_csv_mod = ctx.norm.ends_with("shared-wiring/src/hosted_safety.rs")
        || ctx.norm.ends_with("sim-service/src/api/export.rs")
        || ctx.norm.ends_with("sim-runner/src/experiment/export.rs")
        || ctx.norm.contains("r148_fc/csv_cwe1236.rs");
    if is_csv_mod {
        for name in ["escape_csv_cell", "csv_escape", "escape_csv_cell_sim"] {
            for span in extract_all_rust_fn_spans(prod, None, name) {
                let hard_ok = span.contains("trim_start")
                    && span.contains("';'")
                    && span.contains("'\\t'")
                    && span.contains("if formula_trigger");
                if !hard_ok {
                    emit(
                        ctx,
                        findings,
                        "CSV-CWE1236-LOCALE-SEMICOLON-AND-WHITESPACE-001",
                        Severity::High,
                        "CSV cell escapers must inspect trim_start() for formula triggers and double-quote ';', '\\t', and defanged cells",
                    );
                    return;
                }
            }
        }
    }

    if ctx.norm.ends_with("sim-runner/src/experiment/types.rs")
        || ctx.norm.contains("r148_fc/sim_to_csv.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "to_csv") {
            if !span.contains(".sort()") || !span.contains("escape_csv_cell_sim") {
                emit(
                    ctx,
                    findings,
                    "CSV-CWE1236-LOCALE-SEMICOLON-AND-WHITESPACE-001",
                    Severity::High,
                    "ExperimentResult::to_csv must sort metric_keys deterministically and escape CSV header cells",
                );
                return;
            }
        }
    }
}

fn check_debug_download_and_plaid_http_r148_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let rule = "DEBUG-DB-DOWNLOAD-ADMIN-AND-NOSNIFF-001";
    if ctx.norm.ends_with("debug/handlers/database.rs") || ctx.norm.contains("r148_fc/debug_dl.rs")
    {
        for span in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "download_database") {
            if !span.contains("is_admin()")
                || !span.contains("nosniff")
                || !span.contains("no-store")
            {
                emit(
                    ctx,
                    findings,
                    rule,
                    Severity::High,
                    "Debug database download handler must enforce user.is_admin() and emit nosniff + Cache-Control: no-store",
                );
                return;
            }
        }
    }

    if ctx.norm.ends_with("adapters/plaid/src/core/mod.rs")
        || ctx.norm.contains("r148_fc/plaid_url.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "get_base_url") {
            if span.contains("http://")
                && (!span.contains("127.0.0.1") || !span.contains("is_hosted()"))
            {
                emit(
                    ctx,
                    findings,
                    rule,
                    Severity::High,
                    "PlaidCore::get_base_url must restrict cleartext http:// overrides to non-hosted loopback only",
                );
                return;
            }
        }
    }
}

fn check_biostat_tautology_and_baylor_r148_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let is_target = ctx.norm.ends_with("experiment/extractors_baylor.rs")
        || ctx.norm.ends_with("experiment/extractors_bio.rs")
        || ctx.norm.ends_with("experiment/extractors_weather.rs")
        || ctx.norm.contains("r148_fc/bio_tautology.rs");
    if !is_target {
        return;
    }

    let bad_baylor = prod.contains("waking_delta_uptake as f64 - 0.01")
        || (prod.contains("fn extract_baylor_gating") && !prod.contains("paired_block_deltas"));
    let bad_bio = prod.contains("0.8 - 0.3 * p")
        || prod.contains("0.5 / (t + 0.2)")
        || prod.contains("0.7 + 0.3 * a.docas.serotonin()")
        || prod.contains("\"centrality_ratio\".to_string(), 0.85")
        || (prod.contains("fn extract_philosophy_metrics") && prod.contains("250.0"));
    let bad_weather = prod.contains("rr_heatwave = (p_heatwave / (p_base + 1e-5)).max(1.0)")
        || prod.contains("1.0f32 - 0.05f32).powi(30)");

    if bad_baylor || bad_bio || bad_weather {
        emit(
            ctx,
            findings,
            "BIOSTAT-NO-FAKE-BOOTSTRAP-OR-BIO-TAUTOLOGY-001",
            Severity::Critical,
            "Biostatistical extractors must use genuine simulated agent/paired-block observables rather than synthetic jitter, affine/reciprocal tautologies, hardcoded 0.85/250.0 constants, or RR>=1.0 censoring",
        );
    }
}

fn check_biostat_phipson_smyth_and_bessel_r148_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let rule = "BIOSTAT-PHIPSON-SMYTH-AND-BESSEL-SUMMARY-001";
    let is_perm_target = ctx.norm.ends_with("experiment/extractors_cloaking.rs")
        || ctx.norm.ends_with("experiment/extractors_weather.rs")
        || ctx.norm.contains("r148_fc/perm_bessel.rs");
    if is_perm_target
        && (prod.contains("perm_count.max(1)") || prod.contains("perm_count_weather.max(1)"))
    {
        emit(
            ctx,
            findings,
            rule,
            Severity::High,
            "Permutation p-values must use exact Phipson-Smyth (b + 1) / (M + 1) rather than anti-conservative max(b, 1) / M",
        );
        return;
    }

    if ctx.norm.ends_with("sim-runner/src/experiment/export.rs")
        || ctx.norm.contains("r148_fc/perm_bessel.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "compute_single_metric_stats") {
            if !span.contains("(n - 1) as f64")
                || (!span.contains("n % 2 == 0") && !span.contains("is_multiple_of(2)"))
            {
                emit(
                    ctx,
                    findings,
                    rule,
                    Severity::High,
                    "Experiment summary statistics must use Bessel (n - 1) sample variance and exact midpoint even-n median",
                );
                return;
            }
        }
        for span in extract_all_rust_fn_spans(prod, None, "check_criterion") {
            if !span.contains("student_t_975_crit") {
                emit(
                    ctx,
                    findings,
                    rule,
                    Severity::High,
                    "Experiment criterion confidence intervals must use exact Student-t critical quantiles (student_t_975_crit)",
                );
                return;
            }
        }
    }
}
