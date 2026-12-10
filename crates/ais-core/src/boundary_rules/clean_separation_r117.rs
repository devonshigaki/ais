use super::{extract_all_rust_fn_spans_with_1hop_helpers, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

const EXTRACTED_FRESHPROTOCOL_CRATES: &[&str] = &[
    "freshcredit-libsql-local",
    "freshcredit-libsql-cloud",
    "freshcredit-libsql-common",
    "freshcredit-libsql-schema-validator",
    "freshcredit-consistency",
    "freshcredit-db-migrations",
    "fresh-protocol-spec",
    "freshcredit-nomt-core",
    "freshcredit-security",
    "fc-security",
    "freshcredit-timing",
    "freshcredit-core-timing",
    "freshcredit-types",
    "freshcredit-core-types",
    "freshcredit-auth",
    "freshcredit-middleware-session",
    "freshcredit-middleware-consent",
    "freshcredit-middleware-rate-limit",
    "freshcredit-middleware-idempotency",
    "blockchain-client",
    "nomt-client",
    "nomt-server",
    "nomt-sidecar",
    "nomt-wasm",
];

const EXTRACTED_AGENTS_CRATES: &[&str] = &[
    "agent-core",
    "agent-harness",
    "agent-loop",
    "agent-mcp",
    "agent-media",
    "agent-roles",
    "sovereign-agent-service",
    "eventmanager-agent",
    "socialmedia-agent",
];

pub(super) fn check_round117_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
    {
        return;
    }

    let is_fc = ctx.pallets.contains(&PalletKind::FreshCredit);
    let is_res = ctx.pallets.contains(&PalletKind::Research);
    let is_core = ctx.pallets.contains(&PalletKind::Core);

    if is_fc && ctx.norm.ends_with("Cargo.toml") {
        check_no_extracted_crate_reduplication_r117(ctx, findings);
        return;
    }

    if (is_fc || is_core)
        && (ctx.norm.ends_with("libsql-browser-opfs.js")
            || ctx.norm.ends_with("libsql-browser-indexeddb.js")
            || ctx.norm.contains("relocated/r117/js/"))
    {
        if let Some(js) = ctx.js_prod.as_deref() {
            check_local_first_cursors_and_shred_halt_r117(ctx, js, findings);
        }
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if is_fc {
        check_vault_chokepoint_and_async_shred_r117(ctx, prod, findings);
    }
    if is_fc || is_res || is_core {
        check_biostat_meta_dl_and_cochran_qi_r117(ctx, prod, findings);
    }
}

fn check_no_extracted_crate_reduplication_r117(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
) {
    let all_extracted = EXTRACTED_FRESHPROTOCOL_CRATES
        .iter()
        .chain(EXTRACTED_AGENTS_CRATES.iter());
    if !ctx.norm.contains("crates/ais-core/") {
        for crate_name in all_extracted.clone() {
            let decl_dq = format!("name = \"{crate_name}\"");
            let decl_sq = format!("name = '{crate_name}'");
            if ctx.raw.contains(&decl_dq) || ctx.raw.contains(&decl_sq) {
                findings.push(make_finding(
                    "CLEAN-SEP-NO-EXTRACTED-CRATE-REDUPLICATION-001",
                    Severity::High,
                    format!(
                        "Extracted foundation crate '{crate_name}' must not be re-declared locally inside commercial crates/"
                    ),
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }

    for line in ctx.raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') || !trimmed.contains("path") {
            continue;
        }
        for crate_name in all_extracted.clone() {
            if trimmed.starts_with(crate_name)
                && (trimmed.contains("path =") || trimmed.contains("path="))
            {
                findings.push(make_finding(
                    "CLEAN-SEP-NO-EXTRACTED-CRATE-REDUPLICATION-001",
                    Severity::High,
                    format!(
                        "Commercial manifest must consume extracted foundation crate '{crate_name}' via workspace/git rather than local path override"
                    ),
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
}

fn check_vault_chokepoint_and_async_shred_r117(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if prod.contains("resolve_vault_connection_info") {
        for fn_body in
            extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "resolve_vault_connection_info")
        {
            if (fn_body.contains("cached_vault_info") || fn_body.contains("get_user_database_info"))
                && !fn_body.contains("is_user_vault_shredded")
            {
                findings.push(make_finding(
                    "GDPR-VAULT-CHOKEPOINT-AND-ASYNC-SHRED-001",
                    Severity::Critical,
                    "UserDatabaseService::resolve_vault_connection_info must enforce fail-closed is_user_vault_shredded before serving cached vault info or reprovisioning",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }

    if prod.contains("get_user_database_info") {
        for fn_body in
            extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "get_user_database_info")
        {
            if fn_body.contains("provision_user_database")
                && !fn_body.contains("is_user_vault_shredded")
            {
                findings.push(make_finding(
                    "GDPR-VAULT-CHOKEPOINT-AND-ASYNC-SHRED-001",
                    Severity::Critical,
                    "UserDatabaseService::get_user_database_info must enforce fail-closed is_user_vault_shredded before calling provision_user_database",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }

    if prod.contains("execute_full_account_deletion") {
        for fn_body in
            extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "execute_full_account_deletion")
        {
            let compact: String = fn_body.chars().filter(|c| !c.is_whitespace()).collect();
            if fn_body.contains("delete_remote_erasure_databases")
                && (!fn_body.contains("resolve_erasure_subject_ids")
                    || compact.contains("delete_remote_erasure_databases(state,user_id,")
                    || compact.contains("revoke_plaid_items_and_purge(state,user_id,"))
            {
                findings.push(make_finding(
                    "GDPR-VAULT-CHOKEPOINT-AND-ASYNC-SHRED-001",
                    Severity::Critical,
                    "execute_full_account_deletion must expand subject_ids via resolve_erasure_subject_ids for Plaid revocation and delete_remote_erasure_databases",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }

    if prod.contains("sync_item_transactions_leased") {
        for fn_body in
            extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "sync_item_transactions_leased")
        {
            if fn_body.contains("merge_page_into_vault") {
                let has_shred = fn_body.contains("is_user_vault_shredded");
                let primary_body = fn_body
                    .split("\npub(crate) async fn ensure_vault_not_shredded")
                    .next()
                    .unwrap_or(&fn_body);
                let missing_post_fetch_guard = primary_body
                    .find("transactions_sync(")
                    .zip(primary_body.find("merge_page_into_vault("))
                    .is_some_and(|(tx_pos, merge_pos)| {
                        tx_pos < merge_pos
                            && !primary_body[tx_pos..merge_pos]
                                .contains("ensure_vault_not_shredded")
                            && !primary_body[tx_pos..merge_pos].contains("is_user_vault_shredded")
                    });
                if !has_shred || missing_post_fetch_guard {
                    findings.push(make_finding(
                        "GDPR-VAULT-CHOKEPOINT-AND-ASYNC-SHRED-001",
                        Severity::Critical,
                        "sync_item_transactions_leased must fail closed on is_user_vault_shredded before merging Plaid pages into vault/shared_db",
                        ctx.file.to_path_buf(),
                        1,
                    ));
                    return;
                }
            }
        }
    }

    if prod.contains("sync_item_investments") {
        for fn_body in
            extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "sync_item_investments")
        {
            if fn_body.contains("replace_holdings")
                && !fn_body.contains("is_user_vault_shredded")
                && !fn_body.contains("ensure_vault_not_shredded")
            {
                findings.push(make_finding(
                    "GDPR-VAULT-CHOKEPOINT-AND-ASYNC-SHRED-001",
                    Severity::Critical,
                    "sync_item_investments must fail closed on is_user_vault_shredded before mutating vault holdings/liabilities",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }

    for fn_name in [
        "set_status",
        "record_attempt",
        "record_due",
        "ingest_oauth_payload_to_vault",
    ] {
        if prod.contains(fn_name) {
            for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, fn_name) {
                if (fn_body.contains("connection_sync_state")
                    || fn_body.contains("normalize_and_ingest_domain_payload"))
                    && !fn_body.contains("is_user_vault_shredded")
                {
                    findings.push(make_finding(
                        "GDPR-VAULT-CHOKEPOINT-AND-ASYNC-SHRED-001",
                        Severity::Critical,
                        format!(
                            "SyncOrchestrator::{fn_name} must fail closed on is_user_vault_shredded before mutating sync state or ingesting OAuth payloads"
                        ),
                        ctx.file.to_path_buf(),
                        1,
                    ));
                    return;
                }
            }
        }
    }

    if prod.contains("perform_consumer_score_refresh") {
        for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(
            prod,
            None,
            "perform_consumer_score_refresh",
        ) {
            if fn_body.contains("upsert_scores") && !fn_body.contains("is_user_vault_shredded") {
                findings.push(make_finding(
                    "GDPR-VAULT-CHOKEPOINT-AND-ASYNC-SHRED-001",
                    Severity::Critical,
                    "perform_consumer_score_refresh must fail closed on is_user_vault_shredded before writing Revery credit scores",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
}

fn check_local_first_cursors_and_shred_halt_r117(
    ctx: &RoundScanCtx<'_>,
    js: &str,
    findings: &mut Vec<Finding>,
) {
    if !js.contains("executeCloudQueryViaProxy") {
        return;
    }
    let unscoped_cursor = js.contains("localStorage.getItem(SYNC_CURSORS_KEY)")
        || js.contains("localStorage.setItem(SYNC_CURSORS_KEY")
        || js.contains("localStorage.removeItem(SYNC_CURSORS_KEY)")
        || js.contains("localStorage.getItem('freshcredit_sync_cursors')")
        || js.contains("localStorage.setItem('freshcredit_sync_cursors'")
        || js.contains("localStorage.getItem('freshcredit-idb-sync-cursors')")
        || js.contains("localStorage.setItem('freshcredit-idb-sync-cursors'")
        || js.contains("localStorage.getItem('freshcredit_cloud_sync_enabled')")
        || js.contains("localStorage.setItem('freshcredit_cloud_sync_enabled'");
    if unscoped_cursor || !js.contains("scopedSyncStorageKey") {
        findings.push(make_finding(
            "LOCAL-FIRST-USER-SCOPED-CURSORS-AND-SHRED-HALT-001",
            Severity::Critical,
            "Browser sync engines must scope sync cursors and cloud_sync_enabled keys per currentUserId via scopedSyncStorageKey",
            ctx.file.to_path_buf(),
            1,
        ));
        return;
    }

    let compact: String = js.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.contains("response.status===401||response.status===403")
        || !js.contains("VAULT_SHREDDED")
        || !js.contains("stopBackgroundSync")
    {
        findings.push(make_finding(
            "LOCAL-FIRST-USER-SCOPED-CURSORS-AND-SHRED-HALT-001",
            Severity::Critical,
            "Browser sync proxy handler must reject 401/403/410/login redirects without direct-cloud fallback and halt timers + purge local DB on VAULT_SHREDDED",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_biostat_meta_dl_and_cochran_qi_r117(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if prod.contains("aggregate_effect_sizes") {
        for fn_body in
            extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "aggregate_effect_sizes")
        {
            if fn_body.contains("MetaEffectSize") || fn_body.contains("effect_sizes") {
                let compact: String = fn_body.chars().filter(|c| !c.is_whitespace()).collect();
                if compact.contains("ifn>0{(nasf64)/4.0}else{1.0}")
                    || !fn_body.contains("tau_squared")
                    || !fn_body.contains("4.0 /")
                {
                    findings.push(make_finding(
                        "BIOSTAT-META-DL-HEDGES-AND-COCHRAN-QI-001",
                        Severity::High,
                        "MetaAggregator::aggregate_effect_sizes must use Hedges-Olkin SMD variance + DerSimonian-Laird tau_squared and empirical SEM for sample_size == 0",
                        ctx.file.to_path_buf(),
                        1,
                    ));
                    return;
                }
            }
        }
    }

    if prod.contains("build_individual_study_results") {
        for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(
            prod,
            None,
            "build_individual_study_results",
        ) {
            if fn_body.contains("q_contribution")
                && (!fn_body.contains("mean_fe")
                    || fn_body.contains("w * (s.effect_size - pooled_effect)"))
            {
                findings.push(make_finding(
                    "BIOSTAT-META-DL-HEDGES-AND-COCHRAN-QI-001",
                    Severity::High,
                    "MetaAnalyzer::build_individual_study_results must compute fixed-effect Cochran Q_i contributions around mean_fe so sum(Q_i) == Q",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
}
