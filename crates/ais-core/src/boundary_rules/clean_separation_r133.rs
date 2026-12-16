use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round133_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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

    let is_agents =
        ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core);
    let is_srv =
        ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core);
    let is_core = ctx.pallets.contains(&PalletKind::Core);

    if is_core {
        check_zaplit_cloudrun_ci_and_forms_r133(ctx, findings);
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if is_agents {
        check_apollo_credit_tx_and_preflight_r133(ctx, prod, findings);
    }
    if is_agents || is_srv {
        check_enclave_bijective_dr_restore_r133(ctx, prod, findings);
    }
}

fn check_apollo_credit_tx_and_preflight_r133(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if ctx.norm.ends_with("cell_store.rs") || ctx.norm.contains("relocated/r133/cell_store.rs") {
        for b in extract_all_rust_fn_spans(prod, None, "try_consume_daily_apollo_person_credit") {
            if !b.contains("TransactionBehavior::Immediate")
                || b.contains("load_daily_apollo_person_credits_used")
                || b.contains("upsert_cursor_watermark")
            {
                findings.push(make_finding(
                    "APOLLO-CREDIT-CAP-IMMEDIATE-TX-FAILCLOSED-001",
                    Severity::Critical,
                    "try_consume_daily_apollo_person_credit must execute atomically in TransactionBehavior::Immediate without unlocked load/upsert fallback",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }

    if ctx.norm.ends_with("crm_hygiene.rs") || ctx.norm.contains("relocated/r133/crm_hygiene.rs") {
        for b in extract_all_rust_fn_spans(prod, None, "audit_person_backlog_record") {
            if let (Some(stage_pos), Some(consume_pos)) = (
                b.find("EligibleForStageC"),
                b.find("try_consume_daily_apollo_person_credit")
                    .or_else(|| b.find("fetch_or_cache_stage_c_apollo_person")),
            ) {
                let slice = &b[stage_pos..consume_pos];
                if !slice.contains("primaryEmail") {
                    findings.push(make_finding(
                        "APOLLO-CREDIT-CAP-IMMEDIATE-TX-FAILCLOSED-001",
                        Severity::Critical,
                        "audit_person_backlog_record must pre-validate primaryEmail before consuming daily Apollo person credits",
                        ctx.file.to_path_buf(),
                        1,
                    ));
                    return;
                }
            }
        }
    }
}

fn check_enclave_bijective_dr_restore_r133(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if ctx.norm.ends_with("freshprotocol_bridge.rs")
        || ctx.norm.contains("relocated/r133/freshprotocol_bridge.rs")
    {
        for b in extract_all_rust_fn_spans(prod, None, "from_enclave_entity_dir") {
            if !b.contains("\"..\"") || !b.contains("\"__\"") {
                findings.push(make_finding(
                    "DR-ENCLAVE-STATE-BIJECTIVE-RESTORE-AND-SAFE-TAG-001",
                    Severity::Critical,
                    "ZaplitDidAuthority::from_enclave_entity_dir must forbid '..' and '__' separators in entity_tag",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }

    if (ctx.norm.ends_with("dr/helpers.rs") || ctx.norm.contains("relocated/r133/dr_helpers.rs"))
        && prod.contains("fn stage_enclave_did_seeds")
    {
        let has_decoder = prod.contains("fn decode_sovereign_agent_archive_entry")
            && prod.contains("Component::Normal")
            && prod.contains("\"..\"");
        let has_restore =
            extract_all_rust_fn_spans(prod, None, "restore_sovereign_agent_state_archive")
                .iter()
                .any(|b| {
                    b.contains("decode_sovereign_agent_archive_entry")
                        && b.contains("read_verified_enclave_did_seed")
                        && b.contains("sqlite_quick_check")
                });
        if !has_decoder || !has_restore {
            findings.push(make_finding(
                "DR-ENCLAVE-STATE-BIJECTIVE-RESTORE-AND-SAFE-TAG-001",
                Severity::Critical,
                "dr/helpers.rs must provide traversal-guarded decode_sovereign_agent_archive_entry and restore_sovereign_agent_state_archive with quick_check and 32B seed validation",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }

    if ctx.norm.ends_with("dr/verify.rs") || ctx.norm.contains("relocated/r133/dr_verify.rs") {
        for b in extract_all_rust_fn_spans(prod, None, "verify_sqlite_component") {
            if !b.contains("restore_sovereign_agent_state_archive") {
                findings.push(make_finding(
                    "DR-ENCLAVE-STATE-BIJECTIVE-RESTORE-AND-SAFE-TAG-001",
                    Severity::Critical,
                    "dr/verify::verify_sqlite_component must verify sovereign_agent__* bijective restore via restore_sovereign_agent_state_archive",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
}

fn check_zaplit_cloudrun_ci_and_forms_r133(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("packages/@zaplit/hooks/") || ctx.norm.contains("relocated/r133/hooks/") {
        if let Some(js) = ctx.js_prod.as_deref() {
            if ctx.norm.ends_with("use-form-submission.ts")
                || js.contains("\"/api/submit-form\"")
                || js.contains("useFormSubmission")
            {
                findings.push(make_finding(
                    "CLEAN-SEP-ZAPLIT-FORMS-SSOT-AND-SAFE-JSON-001",
                    Severity::High,
                    "@zaplit/hooks must not duplicate form submission logic owned by @zaplit/forms",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }

    if ctx
        .norm
        .ends_with("packages/@zaplit/forms/src/submission.ts")
        || ctx.norm.contains("relocated/r133/submission.ts")
    {
        if let Some(js) = ctx.js_prod.as_deref() {
            if js.contains("\"/api/submit-form\"")
                && (!js.contains("safeParseJsonObject")
                    || !js.contains("catch")
                    || js.matches("response.json()").count() > 1)
            {
                findings.push(make_finding(
                    "CLEAN-SEP-ZAPLIT-FORMS-SSOT-AND-SAFE-JSON-001",
                    Severity::High,
                    "@zaplit/forms submission client must parse response.json() via safeParseJsonObject so non-JSON gateway errors never throw SyntaxError",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }

    if ctx.norm == "gcp-deployment/cloudrun/main.tf" || ctx.norm.contains("relocated/r133/main.tf")
    {
        let raw = ctx.raw;
        let project_secret_iam = raw.split("resource \"").any(|blk| {
            blk.starts_with("google_project_iam_member\"")
                && blk.contains("roles/secretmanager.secretAccessor")
        });
        let dup_vars =
            raw.contains("variable \"project_id\"") || raw.contains("variable \"region\"");
        let missing_per_secret_or_env = !raw.contains("google_secret_manager_secret_iam_member")
            || !raw.contains("ip-hash-salt")
            || !raw.contains("SERVICE_NAME")
            || raw.matches("liveness_probe").count() < 2;
        if project_secret_iam || dup_vars || missing_per_secret_or_env {
            findings.push(make_finding(
                "CLOUDRUN-PER-SECRET-IAM-HCL-VALID-AND-CI-SCRIPTS-001",
                Severity::High,
                "Cloud Run Terraform must use per-secret google_secret_manager_secret_iam_member, avoid duplicate variables, wire IP_HASH_SALT + SERVICE_NAME, and define liveness_probe on both services",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }

    if (ctx.norm == ".github/workflows/ci.yml" || ctx.norm.contains("relocated/r133/ci.yml"))
        && ctx.raw.contains("zaplit-com")
        && ctx.raw.contains("zaplit-org")
        && (!ctx.raw.contains("typecheck:scripts")
            || !ctx.raw.contains("lint:scripts")
            || !ctx.raw.contains("test:scripts"))
    {
        findings.push(make_finding(
            "CLOUDRUN-PER-SECRET-IAM-HCL-VALID-AND-CI-SCRIPTS-001",
            Severity::High,
            "zaplit CI workflow must execute typecheck:scripts, lint:scripts, and test:scripts",
            ctx.file.to_path_buf(),
            1,
        ));
        return;
    }

    let is_zaplit_deploy = (ctx.norm.contains(".github/workflows/deploy-zaplit-")
        && (ctx.norm.ends_with(".yml") || ctx.norm.ends_with(".yaml")))
        || ctx.norm.contains("relocated/r133/deploy-zaplit.yml");
    if is_zaplit_deploy
        && ctx.raw.contains("SOVEREIGN_AGENT_FORM_URL")
        && (!ctx.raw.contains("SERVICE_NAME=")
            || !ctx.raw.contains("--update-secrets")
            || !ctx.raw.contains("IP_HASH_SALT=")
            || ctx.raw.contains("echo \"CI verification complete\"")
            || !ctx.raw.contains("/api/health"))
    {
        findings.push(make_finding(
            "CLOUDRUN-PER-SECRET-IAM-HCL-VALID-AND-CI-SCRIPTS-001",
            Severity::High,
            "Cloud Run deploy workflows must run real pre-deploy checks, bind SERVICE_NAME + --update-secrets IP_HASH_SALT, and smoke-test /api/health",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}
