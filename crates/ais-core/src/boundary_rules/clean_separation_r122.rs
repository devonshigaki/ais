use super::{extract_all_rust_fn_spans_with_1hop_helpers, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round122_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/ais-cli/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
        || ctx.norm.ends_with(".md")
        || ctx.norm.contains("/docs/")
        || ctx.norm.starts_with("docs/")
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
    let is_foundation_or_sim_manifest = (is_res && !is_fc)
        || is_agents
        || ctx.norm.contains("crates/sim-")
        || ctx.norm.contains("crates/agent-")
        || ctx.norm.contains("crates/blockchain-node")
        || ctx.norm.contains("crates/libsql-")
        || ctx.norm.contains("crates/fresh-protocol-spec")
        || ctx.norm.contains("relocated/r122/");
    if !is_foundation_or_sim_manifest {
        return;
    }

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
    for (idx, line) in ctx.raw.lines().enumerate() {
        let t = line.trim();
        if t.starts_with('#') {
            continue;
        }
        if FORBIDDEN_COMMERCIAL_DEPS
            .iter()
            .any(|dep| t.starts_with(dep) || t.contains(&format!("/{dep}")))
        {
            findings.push(make_finding(
                "CLEAN-SEP-9REPO-REVERSE-DAG-AND-GHOST-DIR-001",
                Severity::Critical,
                "Extracted foundation/simulator/agent Cargo.toml must never introduce a reverse dependency on commercial freshcredit product crates",
                ctx.file.to_path_buf(),
                idx + 1,
            ));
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
    let is_foundation_or_sim_rs = (is_res && !is_fc)
        || is_agents
        || ctx.norm.starts_with("crates/sim-")
        || ctx.norm.starts_with("crates/agent-")
        || ctx.norm.starts_with("crates/blockchain-node")
        || ctx.norm.starts_with("crates/libsql-")
        || ctx.norm.starts_with("relocated/r122/");
    if !is_foundation_or_sim_rs {
        return;
    }

    if prod.contains("engine_ports::")
        || prod.contains("shared_wiring::")
        || prod.contains("apps::product::")
        || prod.contains("\"apps/product/")
    {
        findings.push(make_finding(
            "CLEAN-SEP-9REPO-REVERSE-DAG-AND-GHOST-DIR-001",
            Severity::Critical,
            "Extracted foundation/simulator/agent Rust module must never import commercial apps/product, engine_ports, or shared_wiring",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_sw_and_logout_cache_isolation_r122(
    ctx: &RoundScanCtx<'_>,
    js: &str,
    findings: &mut Vec<Finding>,
) {
    let is_sw = ctx.norm.ends_with("service-worker.js")
        || (js.contains("AGENT_KNOWLEDGE_CACHE") && js.contains("addEventListener"));
    if is_sw {
        let has_unsafe_api_cache = if let Some(pos) = js.find("url.pathname.startsWith('/api/')") {
            let tail = &js[pos..];
            let block_end = tail.find("\n  }").unwrap_or(tail.len());
            let block = &tail[..block_end];
            block.contains("caches.open(CACHE_NAME)") || block.contains("cache.put(")
        } else {
            false
        };
        let has_guards = js.contains("isCacheablePublicApiResponse")
            && js.contains("no-store")
            && js.contains("private")
            && js.contains("CLEAR_AUTH_CACHES");
        if has_unsafe_api_cache || !has_guards {
            findings.push(make_finding(
                "SW-NO-AUTHENTICATED-API-CACHE-AND-LOGOUT-PURGE-001",
                Severity::Critical,
                "Service Worker must never cache generic /api/* responses, must honor GET + no-store/private on /api/agent/knowledge, and must clear caches on CLEAR_AUTH_CACHES/activate",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }

    let is_logout = ctx.norm.ends_with("logout.js")
        || (js.contains("confirmLogout") && js.contains("'/auth/logout'"));
    if is_logout
        && (!js.contains("freshcredit_db_session")
            || !js.contains("agent-knowledge-v1")
            || !js.contains("CLEAR_AUTH_CACHES"))
    {
        findings.push(make_finding(
            "SW-NO-AUTHENTICATED-API-CACHE-AND-LOGOUT-PURGE-001",
            Severity::Critical,
            "logout.js must purge sessionStorage freshcredit_db_session, agent-knowledge-v1 CacheStorage, and post CLEAR_AUTH_CACHES to Service Worker on sign-out",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_gdpr_api_410_and_vault_writer_r122(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if prod.contains("is_web_vault_shredded")
        && (prod.contains("handle_valid_claims_auth") || prod.contains("require_auth"))
    {
        let has_410 = prod.contains("VAULT_SHREDDED")
            && prod.contains("StatusCode::GONE")
            && prod.contains("clear-site-data")
            && prod.contains("StatusCode::SERVICE_UNAVAILABLE");
        let blind_redirect = prod
            .contains("if is_web_vault_shredded(&app_state, &claims.sub).await {\n        warn!")
            && !prod.contains("reject_shredded_or_unavailable_web_request");
        if !has_410 || blind_redirect {
            findings.push(make_finding(
                "GDPR-API-SHRED-410-AND-VAULT-WRITER-GATE-001",
                Severity::Critical,
                "Web auth middleware must propagate HTTP 410 VAULT_SHREDDED + Clear-Site-Data for confirmed shredded /api/* requests while returning 503 without wiping on DB outages",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }

    if prod.contains("fn write_normalized_health") {
        for fn_body in
            extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "write_normalized_health")
        {
            if fn_body.contains("ensure_healthkit_tables")
                && !fn_body.contains("is_user_vault_shredded")
                && !fn_body.contains("ensure_vault_not_shredded")
            {
                findings.push(make_finding(
                    "GDPR-API-SHRED-410-AND-VAULT-WRITER-GATE-001",
                    Severity::Critical,
                    "UserVaultWriter::write_normalized_health must fail closed on is_user_vault_shredded_cached / ensure_vault_not_shredded",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }

    if prod.contains("fn record_health_approved_metadata") {
        for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(
            prod,
            None,
            "record_health_approved_metadata",
        ) {
            if fn_body.contains("upsert_approved_data_row")
                && !fn_body.contains("is_user_vault_shredded")
                && !fn_body.contains("ensure_vault_not_shredded")
            {
                findings.push(make_finding(
                    "GDPR-API-SHRED-410-AND-VAULT-WRITER-GATE-001",
                    Severity::Critical,
                    "record_health_approved_metadata must fail closed on is_user_vault_shredded_cached / ensure_vault_not_shredded before inserting approved_data rows",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }

    if prod.contains("fn execute_api_gdpr_erasure") {
        for fn_body in
            extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "execute_api_gdpr_erasure")
        {
            let compact: String = fn_body.chars().filter(|c| !c.is_whitespace()).collect();
            if compact.contains("collect_erasure_share_dbs(&conn,user_id)") {
                findings.push(make_finding(
                    "GDPR-API-SHRED-410-AND-VAULT-WRITER-GATE-001",
                    Severity::Critical,
                    "execute_api_gdpr_erasure must collect share DBs across all resolved subject_ids aliases, not user_id alone",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
}

fn check_biostat_cv_meta_and_outliers_r122(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if prod.contains("StratifiedKFold") {
        for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "split") {
            if fn_body.contains("class_indices") && fn_body.contains("stratify.iter()") {
                findings.push(make_finding(
                    "BIOSTAT-CV-STRATIFIED-BOUNDS-META-R2-AND-FINITE-OUTLIERS-001",
                    Severity::High,
                    "StratifiedKFold::split must iterate stratify[..n].iter() bounded by min(features, target, stratify)",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }

    if prod.contains("GroupKFold") {
        for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "split") {
            if fn_body.contains("group_to_fold")
                && (fn_body.contains("i % effective_splits") || !fn_body.contains("fold_loads"))
            {
                findings.push(make_finding(
                    "BIOSTAT-CV-STRATIFIED-BOUNDS-META-R2-AND-FINITE-OUTLIERS-001",
                    Severity::High,
                    "GroupKFold::split must balance fold sample counts greedily via fold_loads rather than round-robin i % effective_splits",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }

    if prod.contains("fn calculate_model_fit") {
        for fn_body in
            extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "calculate_model_fit")
        {
            if fn_body.contains("ModelFitStats") && fn_body.contains("Some(1.0)") {
                findings.push(make_finding(
                    "BIOSTAT-CV-STRATIFIED-BOUNDS-META-R2-AND-FINITE-OUTLIERS-001",
                    Severity::High,
                    "Intercept-only calculate_model_fit must return r_squared: None instead of spurious Some(1.0) when tau_squared == 0",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }

    if prod.contains("pub fn detect_outliers(") {
        for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "detect_outliers") {
            if fn_body.contains("quantile_type7_f32")
                && (!fn_body.contains("is_finite()")
                    || !fn_body.contains("total_cmp")
                    || fn_body.contains("partial_cmp"))
            {
                findings.push(make_finding(
                    "BIOSTAT-CV-STRATIFIED-BOUNDS-META-R2-AND-FINITE-OUTLIERS-001",
                    Severity::High,
                    "sim_core::stats::detect_outliers must filter non-finite values, sort with f32::total_cmp, and preserve original indices",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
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
