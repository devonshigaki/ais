use super::{
    extract_all_rust_fn_spans_with_1hop_helpers, iter_rust_fn_spans, make_finding, RoundScanCtx,
};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round114_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
    {
        return;
    }

    let is_fc = ctx.pallets.contains(&PalletKind::FreshCredit);
    let is_core = ctx.pallets.contains(&PalletKind::Core);
    let is_res = ctx.pallets.contains(&PalletKind::Research);
    let is_agents = ctx.pallets.contains(&PalletKind::Agents);
    let is_srv = ctx.pallets.contains(&PalletKind::SovereignSrv);

    if ((ctx.norm == "Cargo.toml" && !is_fc && ctx.raw.contains("crates/ais-core"))
        || ctx.norm.ends_with("simulator/Cargo.toml"))
        && ctx.raw.contains("FreshCredit")
        && (is_fc || is_res || is_core)
    {
        findings.push(make_finding(
            "CLEAN-SEP-SIM-APP-MANIFEST-AND-AIS-PRECOMMIT-001",
            Severity::High,
            "Foundation workspace/app Cargo.toml manifest must not contain commercial branding",
            ctx.file.to_path_buf(),
            1,
        ));
        return;
    }

    if is_fc && ctx.norm.ends_with("scripts/sync-foundations.sh") {
        if ctx.raw.contains("cleanly extracted standalone repository") {
            return;
        }
        let sim_app_manifest = ["apps/", "product/simulator/Cargo.toml"].concat();
        if ctx.raw.contains("verify_ais_source_parity()")
            && (!ctx.raw.contains(&sim_app_manifest) || !ctx.raw.contains("\"$SIM_DIR\""))
        {
            findings.push(make_finding(
                "CLEAN-SEP-SIM-APP-MANIFEST-AND-AIS-PRECOMMIT-001",
                Severity::High,
                "sync-foundations.sh must verify simulator app Cargo.toml parity and install hooks in SIM_DIR",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        return;
    }

    if is_fc && ctx.norm.ends_with(".githooks/pre-commit") {
        if ctx.raw.contains("xtask/Cargo.toml")
            && (!ctx.raw.contains("scan --json") || !ctx.raw.contains("doctor"))
        {
            findings.push(make_finding(
                "CLEAN-SEP-SIM-APP-MANIFEST-AND-AIS-PRECOMMIT-001",
                Severity::High,
                "pre-commit hook must invoke ais scan and ais doctor alongside xtask gates",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if is_fc || is_agents || is_srv || is_core {
        check_fixed_digest_secret_compare_r114(ctx, prod, findings);
    }
    if is_fc || is_res || is_core {
        check_causal_backdoor_and_gcomp_var_r114(ctx, prod, findings);
    }
    if is_fc {
        check_gdpr_profile_equiv_class_r114(ctx, prod, findings);
        check_mcp_shred_and_single_tx_dp_r114(ctx, prod, findings);
    }
}

fn check_gdpr_profile_equiv_class_r114(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if prod.contains("SHARED_USER_ERASE_SQL")
        && prod.contains("resolve_erasure_subject_ids")
        && (!prod.contains("collect_user_profile_aliases_")
            || !prod.contains("LOWER(TRIM(user_email))"))
    {
        findings.push(make_finding(
            "GDPR-PROFILE-EQUIV-CLASS-CLOSURE-001",
            Severity::Critical,
            "gdpr_erasure.rs must resolve user_profile (id, azure_id, platform_user_id, email) equivalence class and delete legacy email-bound api_keys",
            ctx.file.to_path_buf(),
            1,
        ));
        return;
    }
    if prod.contains("list_active_plaid_vault_tokens") {
        for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(
            prod,
            None,
            "list_active_plaid_vault_tokens",
        ) {
            if !fn_body.contains("resolve_erasure_subject_ids") {
                findings.push(make_finding(
                    "GDPR-PROFILE-EQUIV-CLASS-CLOSURE-001",
                    Severity::High,
                    "list_active_plaid_vault_tokens must expand user_id via resolve_erasure_subject_ids before revoking vault_credentials",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
}

fn check_mcp_shred_and_single_tx_dp_r114(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if prod.contains("mcp_auth_middleware") {
        for fn_body in
            extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "mcp_auth_middleware")
        {
            if !fn_body.contains("is_user_vault_shredded")
                || fn_body.contains("if agent_did_header.starts_with(\"did:\")")
            {
                findings.push(make_finding(
                    "MCP-SHREDDED-VAULT-REJECT-AND-SINGLE-TX-DP-001",
                    Severity::Critical,
                    "mcp_auth_middleware must reject shredded vaults via is_user_vault_shredded_cached and validate x-agent-did length/syntax",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
    if prod.contains("authorize_cohort_members") {
        for fn_body in
            extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "authorize_cohort_members")
        {
            if !fn_body.contains("is_user_vault_shredded")
                && !fn_body.contains("batch_check_shredded_vaults")
            {
                findings.push(make_finding(
                    "MCP-SHREDDED-VAULT-REJECT-AND-SINGLE-TX-DP-001",
                    Severity::Critical,
                    "MCP authorize_cohort_members must fail closed on crypto-shredded cohort vaults",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
    if (prod.contains("canonical_cohort_count(")
        || prod.contains("resolve_canonical_subjects(")
        || prod.contains("load_authorized_dp_inputs("))
        && prod.contains("run_dp_aggregate_and_noise")
    {
        for fn_body in
            extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "run_dp_aggregate_and_noise")
        {
            if (fn_body.contains("reserve_privacy_budget_no_query_increment_with_preflight")
                || fn_body.contains("reserve_privacy_budget("))
                && !fn_body.contains("dp_budget_serialization_lock")
                && !fn_body.contains("tokio::sync::Mutex")
            {
                findings.push(make_finding(
                    "MCP-SHREDDED-VAULT-REJECT-AND-SINGLE-TX-DP-001",
                    Severity::High,
                    "MCP dataplane two-stage DP reservation must hold dp_budget_serialization_lock across preflight+threshold+eps_val commit",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
}

fn check_fixed_digest_secret_compare_r114(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if !prod.contains("constant_time_eq(")
        && !prod.contains("constant_time_compare_bytes(")
        && !prod.contains("constant_time_compare_ascii(")
    {
        return;
    }
    for (fn_name, body) in iter_rust_fn_spans(prod) {
        if matches!(
            fn_name,
            "constant_time_compare_secret_digests"
                | "constant_time_compare_ascii"
                | "constant_time_compare_bytes"
        ) {
            continue;
        }
        let has_slice_ct = body.contains("constant_time_eq(")
            || body.contains("constant_time_compare_bytes(")
            || body.contains("constant_time_compare_ascii(");
        if !has_slice_ct {
            continue;
        }
        let touches_varlen_secret = body.contains("expected_key.as_bytes()")
            || body.contains("server_key.as_bytes()")
            || body.contains("master_key.expose_secret()")
            || body.contains("SERVICE_AUTH_SECRET")
            || body.contains("EMBED_PARTNER_API_KEY");
        if touches_varlen_secret && !body.contains("constant_time_compare_secret_digests(") {
            findings.push(make_finding(
                "CRYPTO-FIXED-DIGEST-SECRET-COMPARE-001",
                Severity::Critical,
                format!(
                    "{fn_name} compares variable-length secret bytes with length-branching slice comparison; use constant_time_compare_secret_digests"
                ),
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}

fn check_causal_backdoor_and_gcomp_var_r114(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if !prod.contains("identify_confounders") && !prod.contains("estimate_causal_effect_adjusted") {
        return;
    }
    for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "identify_confounders") {
        if fn_body.contains("is_directed_descendant(x,")
            && (!fn_body.contains("is_directed_descendant(y,") || !fn_body.contains("Bidirected"))
        {
            findings.push(make_finding(
                "BIOSTAT-CAUSAL-BACKDOOR-AND-GCOMP-TOTAL-VAR-001",
                Severity::High,
                "identify_confounders must exclude descendants of Y and Bidirected collider edges in addition to descendants of X",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
    for fn_body in
        extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "estimate_causal_effect_adjusted")
    {
        if fn_body.contains("s2 * quad") && !fn_body.contains("var_z_mean") {
            findings.push(make_finding(
                "BIOSTAT-CAUSAL-BACKDOOR-AND-GCOMP-TOTAL-VAR-001",
                Severity::High,
                "estimate_causal_effect_adjusted must include G-computation covariate mean variance var_z_mean in total_var",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}
