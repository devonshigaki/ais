use super::{extract_all_rust_fn_spans_with_1hop_helpers, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

const FORBIDDEN_COMMERCIAL_DEPS: &[&str] = &[
    "apps/product/",
    "engine-ports",
    "shared-wiring",
    "freshcredit-api",
    "freshcredit-web",
    "freshcredit-engine",
    "freshcredit-adapters",
    "freshcredit-mcp",
    "freshcredit-scheduler",
];

fn has_all(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().all(|n| haystack.contains(n))
}

fn has_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| haystack.contains(n))
}

fn emit(
    findings: &mut Vec<Finding>,
    rule: &str,
    sev: Severity,
    msg: &str,
    ctx: &RoundScanCtx<'_>,
    line: usize,
) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), line));
}

pub(super) fn check_round122_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    const SKIP_PATHS: &[&str] = &[
        "crates/ais-core/",
        "crates/ais-cli/",
        "crates/autoresearch-harness/",
        "xtask/",
        "/docs/",
    ];
    if has_any(&ctx.norm, SKIP_PATHS) || ctx.norm.ends_with(".md") || ctx.norm.starts_with("docs/")
    {
        return;
    }

    let is_fc = ctx.pallets.contains(&PalletKind::FreshCredit);
    let is_res = ctx.pallets.contains(&PalletKind::Research);
    let is_agents = ctx.pallets.contains(&PalletKind::Agents);
    let is_core = ctx.pallets.contains(&PalletKind::Core);

    if ctx.norm.ends_with("Cargo.toml") {
        check_reverse_dag_cargo_r122(ctx, is_fc, is_res, is_agents, findings);
        return;
    }

    if is_fc || is_core {
        if let Some(js) = ctx.js_prod.as_deref() {
            check_sw_and_logout_cache_isolation_r122(ctx, js, findings);
            return;
        }
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    check_reverse_dag_rust_r122(ctx, prod, is_fc, is_res, is_agents, findings);
    if is_fc || is_core {
        check_gdpr_api_410_and_vault_writer_r122(ctx, prod, findings);
    }
    if is_fc || is_res || is_core {
        check_biostat_cv_meta_and_outliers_r122(ctx, prod, findings);
    }
}

fn check_reverse_dag_cargo_r122(
    ctx: &RoundScanCtx<'_>,
    is_fc: bool,
    is_res: bool,
    is_agents: bool,
    findings: &mut Vec<Finding>,
) {
    const TARGETS: &[&str] = &[
        "crates/sim-",
        "crates/agent-",
        "crates/blockchain-node",
        "crates/libsql-",
        "crates/fresh-protocol-spec",
        "relocated/r122/",
    ];
    let in_scope = (is_res && !is_fc) || is_agents || has_any(&ctx.norm, TARGETS);
    if !in_scope {
        return;
    }
    for (idx, line) in ctx.raw.lines().enumerate() {
        let t = line.trim();
        let hit = !t.starts_with('#')
            && FORBIDDEN_COMMERCIAL_DEPS
                .iter()
                .any(|d| t.starts_with(d) || t.contains(&format!("/{d}")));
        if hit {
            emit(
                findings,
                "CLEAN-SEP-9REPO-REVERSE-DAG-AND-GHOST-DIR-001",
                Severity::Critical,
                "Extracted foundation/simulator/agent Cargo.toml must never introduce a reverse dependency on commercial freshcredit product crates",
                ctx,
                idx + 1,
            );
            return;
        }
    }
}

fn check_reverse_dag_rust_r122(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    is_fc: bool,
    is_res: bool,
    is_agents: bool,
    findings: &mut Vec<Finding>,
) {
    const PREFIXES: &[&str] = &[
        "crates/sim-",
        "crates/agent-",
        "crates/blockchain-node",
        "crates/libsql-",
        "relocated/r122/",
    ];
    let in_scope =
        (is_res && !is_fc) || is_agents || PREFIXES.iter().any(|p| ctx.norm.starts_with(p));
    if !in_scope {
        return;
    }
    const BANNED: &[&str] = &[
        "engine_ports::",
        "shared_wiring::",
        "apps::product::",
        "\"apps/product/",
    ];
    if has_any(prod, BANNED) {
        emit(
            findings,
            "CLEAN-SEP-9REPO-REVERSE-DAG-AND-GHOST-DIR-001",
            Severity::Critical,
            "Extracted foundation/simulator/agent Rust module must never import commercial apps/product, engine_ports, or shared_wiring",
            ctx,
            1,
        );
    }
}

fn check_sw_and_logout_cache_isolation_r122(
    ctx: &RoundScanCtx<'_>,
    js: &str,
    findings: &mut Vec<Finding>,
) {
    let is_sw = ctx.norm.ends_with("service-worker.js")
        || has_all(js, &["AGENT_KNOWLEDGE_CACHE", "addEventListener"]);
    if is_sw {
        let unsafe_api = js
            .find("url.pathname.startsWith('/api/')")
            .is_some_and(|pos| {
                let tail = &js[pos..];
                let block = &tail[..tail.find("\n  }").unwrap_or(tail.len())];
                has_any(block, &["caches.open(CACHE_NAME)", "cache.put("])
            });
        let guards_ok = has_all(
            js,
            &[
                "isCacheablePublicApiResponse",
                "no-store",
                "private",
                "CLEAR_AUTH_CACHES",
            ],
        );
        if unsafe_api || !guards_ok {
            emit(
                findings,
                "SW-NO-AUTHENTICATED-API-CACHE-AND-LOGOUT-PURGE-001",
                Severity::Critical,
                "Service Worker must never cache generic /api/* responses, must honor GET + no-store/private on /api/agent/knowledge, and must clear caches on CLEAR_AUTH_CACHES/activate",
                ctx,
                1,
            );
            return;
        }
    }

    let is_logout =
        ctx.norm.ends_with("logout.js") || has_all(js, &["confirmLogout", "'/auth/logout'"]);
    let logout_ok = has_all(
        js,
        &[
            "freshcredit_db_session",
            "agent-knowledge-v1",
            "CLEAR_AUTH_CACHES",
        ],
    );
    if is_logout && !logout_ok {
        emit(
            findings,
            "SW-NO-AUTHENTICATED-API-CACHE-AND-LOGOUT-PURGE-001",
            Severity::Critical,
            "logout.js must purge sessionStorage freshcredit_db_session, agent-knowledge-v1 CacheStorage, and post CLEAR_AUTH_CACHES to Service Worker on sign-out",
            ctx,
            1,
        );
    }
}

fn missing_fn_guard(prod: &str, fn_name: &str, trigger: &str, guards: &[&str]) -> bool {
    prod.contains(fn_name)
        && extract_all_rust_fn_spans_with_1hop_helpers(prod, None, fn_name)
            .into_iter()
            .any(|body| body.contains(trigger) && !has_any(&body, guards))
}

fn check_gdpr_api_410_and_vault_writer_r122(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    const RULE: &str = "GDPR-API-SHRED-410-AND-VAULT-WRITER-GATE-001";
    const SHRED_GUARDS: &[&str] = &["is_user_vault_shredded", "ensure_vault_not_shredded"];
    if prod.contains("is_web_vault_shredded")
        && has_any(prod, &["handle_valid_claims_auth", "require_auth"])
    {
        let has_410 = has_all(
            prod,
            &[
                "VAULT_SHREDDED",
                "StatusCode::GONE",
                "clear-site-data",
                "StatusCode::SERVICE_UNAVAILABLE",
            ],
        );
        let blind = prod
            .contains("if is_web_vault_shredded(&app_state, &claims.sub).await {\n        warn!")
            && !prod.contains("reject_shredded_or_unavailable_web_request");
        if !has_410 || blind {
            emit(
                findings,
                RULE,
                Severity::Critical,
                "Web auth middleware must propagate HTTP 410 VAULT_SHREDDED + Clear-Site-Data for confirmed shredded /api/* requests while returning 503 without wiping on DB outages",
                ctx,
                1,
            );
            return;
        }
    }

    if missing_fn_guard(
        prod,
        "write_normalized_health",
        "ensure_healthkit_tables",
        SHRED_GUARDS,
    ) {
        emit(
            findings,
            RULE,
            Severity::Critical,
            "UserVaultWriter::write_normalized_health must fail closed on is_user_vault_shredded_cached / ensure_vault_not_shredded",
            ctx,
            1,
        );
        return;
    }

    if missing_fn_guard(
        prod,
        "record_health_approved_metadata",
        "upsert_approved_data_row",
        SHRED_GUARDS,
    ) {
        emit(
            findings,
            RULE,
            Severity::Critical,
            "record_health_approved_metadata must fail closed on is_user_vault_shredded_cached / ensure_vault_not_shredded before inserting approved_data rows",
            ctx,
            1,
        );
        return;
    }

    let missing_alias = prod.contains("fn execute_api_gdpr_erasure")
        && extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "execute_api_gdpr_erasure")
            .into_iter()
            .any(|b| {
                let compact: String = b.chars().filter(|c| !c.is_whitespace()).collect();
                compact.contains("collect_erasure_share_dbs(&conn,user_id)")
            });
    if missing_alias {
        emit(
            findings,
            RULE,
            Severity::Critical,
            "execute_api_gdpr_erasure must collect share DBs across all resolved subject_ids aliases, not user_id alone",
            ctx,
            1,
        );
    }
}

fn check_biostat_cv_meta_and_outliers_r122(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    const RULE: &str = "BIOSTAT-CV-STRATIFIED-BOUNDS-META-R2-AND-FINITE-OUTLIERS-001";
    let bad_strat = prod.contains("StratifiedKFold")
        && extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "split")
            .into_iter()
            .any(|b| has_all(&b, &["class_indices", "stratify.iter()"]));
    if bad_strat {
        emit(
            findings,
            RULE,
            Severity::High,
            "StratifiedKFold::split must iterate stratify[..n].iter() bounded by min(features, target, stratify)",
            ctx,
            1,
        );
        return;
    }

    let bad_group = prod.contains("GroupKFold")
        && extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "split")
            .into_iter()
            .any(|b| {
                b.contains("group_to_fold")
                    && (b.contains("i % effective_splits") || !b.contains("fold_loads"))
            });
    if bad_group {
        emit(
            findings,
            RULE,
            Severity::High,
            "GroupKFold::split must balance fold sample counts greedily via fold_loads rather than round-robin i % effective_splits",
            ctx,
            1,
        );
        return;
    }

    let bad_fit = prod.contains("fn calculate_model_fit")
        && extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "calculate_model_fit")
            .into_iter()
            .any(|b| has_all(&b, &["ModelFitStats", "Some(1.0)"]));
    if bad_fit {
        emit(
            findings,
            RULE,
            Severity::High,
            "Intercept-only calculate_model_fit must return r_squared: None instead of spurious Some(1.0) when tau_squared == 0",
            ctx,
            1,
        );
        return;
    }

    let bad_out = prod.contains("pub fn detect_outliers(")
        && extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "detect_outliers")
            .into_iter()
            .any(|b| {
                b.contains("quantile_type7_f32")
                    && (!has_all(&b, &["is_finite()", "total_cmp"]) || b.contains("partial_cmp"))
            });
    if bad_out {
        emit(
            findings,
            RULE,
            Severity::High,
            "sim_core::stats::detect_outliers must filter non-finite values, sort with f32::total_cmp, and preserve original indices",
            ctx,
            1,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn r122_rules_detect_reverse_dag_sw_cache_gdpr_410_and_biostat_cv_outliers() {
        let fc = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        let res = BTreeSet::from([PalletKind::Core, PalletKind::Research]);

        let bad_toml = "[package]\nname = \"sim-core\"\n[dependencies]\nengine-ports = { path = \"../engine-ports\" }\n";
        let ctx_toml = RoundScanCtx::new(
            Path::new("crates/sim-core/Cargo.toml"),
            "crates/sim-core/Cargo.toml",
            bad_toml,
            &res,
        )
        .unwrap();
        let mut toml_hits = Vec::new();
        check_round122_rules(&ctx_toml, &mut toml_hits);
        assert!(toml_hits
            .iter()
            .any(|f| f.rule_code == "CLEAN-SEP-9REPO-REVERSE-DAG-AND-GHOST-DIR-001"));

        let bad_sw = "const AGENT_KNOWLEDGE_CACHE = 'agent-knowledge-v1'; self.addEventListener('fetch', (e) => { if (url.pathname.startsWith('/api/')) { caches.open(CACHE_NAME); } });\n";
        let ctx_sw = RoundScanCtx::new(
            Path::new("apps/product/app/static/service-worker.js"),
            "apps/product/app/static/service-worker.js",
            bad_sw,
            &fc,
        )
        .unwrap();
        let mut sw_hits = Vec::new();
        check_round122_rules(&ctx_sw, &mut sw_hits);
        assert!(sw_hits
            .iter()
            .any(|f| f.rule_code == "SW-NO-AUTHENTICATED-API-CACHE-AND-LOGOUT-PURGE-001"));

        let bad_auth = "async fn handle_valid_claims_auth() { if is_web_vault_shredded(&app_state, &claims.sub).await { return Err(redirect_to_login()); } }\n";
        let ctx_auth = RoundScanCtx::new(
            Path::new("apps/product/app/src/middleware/auth/impls.rs"),
            "apps/product/app/src/middleware/auth/impls.rs",
            bad_auth,
            &fc,
        )
        .unwrap();
        let mut auth_hits = Vec::new();
        check_round122_rules(&ctx_auth, &mut auth_hits);
        assert!(auth_hits
            .iter()
            .any(|f| f.rule_code == "GDPR-API-SHRED-410-AND-VAULT-WRITER-GATE-001"));

        let bad_out = "pub fn detect_outliers(values: &[f32]) -> Vec<usize> { let mut sorted = values.to_vec(); sorted.sort_by(|a, b| a.partial_cmp(b).unwrap()); let _ = quantile_type7_f32(&sorted, 0.25); vec![] }\n";
        let ctx_out = RoundScanCtx::new(
            Path::new("crates/sim-core/src/stats.rs"),
            "crates/sim-core/src/stats.rs",
            bad_out,
            &res,
        )
        .unwrap();
        let mut out_hits = Vec::new();
        check_round122_rules(&ctx_out, &mut out_hits);
        assert!(
            out_hits
                .iter()
                .any(|f| f.rule_code
                    == "BIOSTAT-CV-STRATIFIED-BOUNDS-META-R2-AND-FINITE-OUTLIERS-001")
        );
    }
}
