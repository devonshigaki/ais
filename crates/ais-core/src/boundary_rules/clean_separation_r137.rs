use super::{extract_all_rust_fn_spans_with_1hop_helpers, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round137_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/ais-cli/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
        || ctx.norm.contains("node_modules/")
        || ctx.norm.contains("/target/")
        || ctx.norm.ends_with(".md")
        || ctx.norm.contains("/docs/")
        || ctx.norm.starts_with("docs/")
    {
        return;
    }

    let is_agents =
        ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core);
    let is_core = ctx.pallets.contains(&PalletKind::Core);

    if is_core {
        check_zaplit_deploy_ui_and_forms_r137(ctx, findings);
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if is_agents {
        check_enclave_did_seed_and_apollo_cache_r137(ctx, prod, findings);
    }
}

fn check_zaplit_deploy_ui_and_forms_r137(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let is_zaplit_deploy = (ctx.norm.contains(".github/workflows/deploy-zaplit-")
        && (ctx.norm.ends_with(".yml") || ctx.norm.ends_with(".yaml")))
        || ctx.norm.contains("r137/deploy-zaplit.yml");
    if is_zaplit_deploy && ctx.raw.contains("SOVEREIGN_AGENT_FORM_URL") {
        let has_canary = ctx.raw.contains("--service-account")
            && ctx.raw.contains("--tag")
            && ctx.raw.contains("--no-traffic")
            && ctx.raw.contains("update-traffic");
        if !has_canary {
            findings.push(make_finding(
                "ZAPLIT-CLOUDRUN-CANARY-SA-AND-UI-FORMS-SSOT-001",
                Severity::High,
                "Zaplit Cloud Run deploy workflows must pass --service-account, --tag, and --no-traffic with pre-traffic /api/health verification before update-traffic",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }

    if ctx.norm == "packages/@zaplit/ui/scripts/build-css.mjs"
        || ctx.norm.contains("r137/build-css.mjs")
    {
        if let Some(js) = ctx.js_prod.as_deref() {
            if !js.contains("optimize:") || js.contains(".replace(\"@import 'tw-animate-css';\"") {
                findings.push(make_finding(
                    "ZAPLIT-CLOUDRUN-CANARY-SA-AND-UI-FORMS-SSOT-001",
                    Severity::High,
                    "@zaplit/ui build-css.mjs must enable optimize: { minify: true } and quote-agnostic tw-animate-css @import resolution",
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
        || ctx.norm.contains("r137/submission.ts")
    {
        if let Some(js) = ctx.js_prod.as_deref() {
            if js.matches("\"/api/submit-form\"").count() > 1 {
                findings.push(make_finding(
                    "ZAPLIT-CLOUDRUN-CANARY-SA-AND-UI-FORMS-SSOT-001",
                    Severity::High,
                    "@zaplit/forms submission.ts must delegate useFormSubmission to submitFormDirect instead of duplicating /api/submit-form fetch",
                    ctx.file.to_path_buf(),
                    1,
                ));
            }
        }
    }
}

fn check_enclave_did_seed_and_apollo_cache_r137(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if ctx.norm.ends_with("freshprotocol_bridge.rs")
        || ctx.norm.contains("r137/freshprotocol_bridge.rs")
    {
        for b in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "from_enclave_seed_path") {
            let has_atomic_zeroize = b.contains("symlink_metadata")
                && b.contains("Zeroizing::new(")
                && b.contains("sync_all")
                && b.contains("rename(");
            if !has_atomic_zeroize || b.contains("std::fs::write(seed_path") {
                findings.push(make_finding(
                    "ENCLAVE-DID-SEED-ATOMIC-ZEROIZE-AND-APOLLO-CACHE-BEFORE-PATCH-001",
                    Severity::Critical,
                    "ZaplitDidAuthority::from_enclave_seed_path must reject symlinks/corrupt seeds, wrap reads in Zeroizing, and persist via 0o600 .tmp + sync_all + rename",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
        for b in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "mint_namespace_jwt") {
            if b.contains("hex::decode(") {
                findings.push(make_finding(
                    "ENCLAVE-DID-SEED-ATOMIC-ZEROIZE-AND-APOLLO-CACHE-BEFORE-PATCH-001",
                    Severity::Critical,
                    "ZaplitDidAuthority::mint_namespace_jwt must decode Ed25519 seed hex directly into Zeroizing<[u8; 32]> without unzeroized hex::decode Vec",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
        return;
    }

    if ctx.norm.ends_with("crm_hygiene.rs") || ctx.norm.contains("r137/crm_hygiene.rs") {
        check_apollo_cache_r137(ctx, prod, findings);
    }
}

fn check_apollo_cache_r137(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    for b in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "audit_person_backlog_record")
    {
        if let (Some(stage_pos), Some(consume_pos)) = (
            b.find("EligibleForStageC"),
            b.find("try_consume_daily_apollo_person_credit"),
        ) {
            let pre = &b[stage_pos..consume_pos];
            let post = &b[consume_pos..];
            let cache_before_credit = pre.contains("load_apollo_cache");
            let cache_before_patch = match (
                post.find("upsert_apollo_cache"),
                post.find("apply_apollo_person_match_to_crm"),
            ) {
                (Some(u), Some(a)) => u < a,
                _ => false,
            };
            if !cache_before_credit || !cache_before_patch {
                findings.push(make_finding(
                    "ENCLAVE-DID-SEED-ATOMIC-ZEROIZE-AND-APOLLO-CACHE-BEFORE-PATCH-001",
                    Severity::Critical,
                    "audit_person_backlog_record must check crm_apollo_cache before consuming credits and persist Apollo match before patching Twenty CRM",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
    check_apollo_saved_contacts_r137(ctx, prod, findings);
}

fn check_apollo_saved_contacts_r137(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for b in
        extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "sync_apollo_saved_contacts_6h")
    {
        if b.contains("crm.twenty_flagged_enrich_sync")
            && !b.contains("apollo_daily_person_credit_cap")
        {
            findings.push(make_finding(
                "ENCLAVE-DID-SEED-ATOMIC-ZEROIZE-AND-APOLLO-CACHE-BEFORE-PATCH-001",
                Severity::Critical,
                "sync_apollo_saved_contacts_6h must gate crm.twenty_flagged_enrich_sync against apollo_daily_person_credit_cap",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn round137_smoke() {
        let pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
        let mut out = Vec::new();
        for (rel, src) in [
            ("r137/build-css.mjs", "const x = raw.replace(\"@import 'tw-animate-css';\", tw);\n"),
            ("r137/freshprotocol_bridge.rs", "fn from_enclave_seed_path(seed_path: &Path) { let _ = std::fs::write(seed_path, \"x\"); }\n"),
        ] {
            let ctx = RoundScanCtx::new(Path::new(rel), rel, src, &pallets).unwrap();
            check_round137_rules(&ctx, &mut out);
        }
        assert_eq!(out.len(), 2);
    }
}
