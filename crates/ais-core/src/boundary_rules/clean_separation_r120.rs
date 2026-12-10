use super::{extract_all_rust_fn_spans_with_1hop_helpers, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round120_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
    {
        return;
    }

    let is_fc = ctx.pallets.contains(&PalletKind::FreshCredit);
    let is_res = ctx.pallets.contains(&PalletKind::Research);
    let is_core = ctx.pallets.contains(&PalletKind::Core);

    if is_fc || is_core {
        if let Some(js) = ctx.js_prod.as_deref() {
            if js.contains("FCVB1")
                || js.contains("sealVaultBackupPayload")
                || js.contains("unsealVaultBackupEnvelope")
            {
                check_client_vault_backup_r120(ctx, js, findings);
            }
            return;
        }
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if is_fc || is_core {
        check_satellite_auth_and_rfc8725_r120(ctx, prod, findings);
    }
    if is_fc || is_res || is_core {
        check_biostat_ab_and_cv_metrics_r120(ctx, prod, findings);
    }
}

fn check_client_vault_backup_r120(ctx: &RoundScanCtx<'_>, js: &str, findings: &mut Vec<Finding>) {
    if !(js.contains("FCVB1")
        || js.contains("sealVaultBackupPayload")
        || js.contains("unsealVaultBackupEnvelope"))
    {
        return;
    }
    let has_aad = js.contains("additionalData")
        && (js.contains("buildVaultBackupAad") || js.contains("freshcredit:vault-backup"));
    let has_ownership = js.contains("envelope.user_id")
        && js.contains("payload.user_id")
        && js.contains("row.user_id")
        && js.contains("resolveActiveUserId");
    let has_allowlist = js.contains("isAllowedVaultTable")
        && js.contains("SYNCABLE_USER_VAULT_TABLES")
        && js.contains("sync_deletions")
        && js.contains("sync_conflicts")
        && js.contains("integrity_ops");
    let has_zeroize_and_cap = js.contains("keyBytes.fill(0)") && js.contains("MAX_BACKUP_BYTES");

    if !has_aad || !has_ownership || !has_allowlist || !has_zeroize_and_cap {
        findings.push(make_finding(
            "CLIENT-VAULT-BACKUP-AAD-AND-ALLOWLIST-001",
            Severity::Critical,
            "Client vault backup must bind AES-GCM additionalData AAD to user_id, enforce pre/post-decrypt user_id + row ownership, enforce canonical table allowlist excluding sync internals, cap file size, and zeroize keyBytes",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_satellite_auth_and_rfc8725_r120(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if prod.contains("verify_secret_header") {
        for fn_body in
            extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "verify_secret_header")
        {
            if fn_body.contains(".len().min(")
                || (!fn_body.contains("constant_time_secret_eq")
                    && !fn_body.contains("Sha256::digest"))
            {
                findings.push(make_finding(
                    "SATELLITE-AUTH-CT-DIGEST-AND-RFC8725-001",
                    Severity::Critical,
                    "verify_secret_header must use fixed-width SHA-256 constant_time_secret_eq instead of variable-length byte slice loops",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }

    if prod.contains("BLOCKCHAIN_JWT_ISSUER")
        && (prod.contains("panic!(\"JWT_SECRET") || prod.contains("panic!(\"API_KEY"))
    {
        findings.push(make_finding(
            "SATELLITE-AUTH-CT-DIGEST-AND-RFC8725-001",
            Severity::Critical,
            "Blockchain config secret resolvers must return Option<String> instead of panicking in request paths",
            ctx.file.to_path_buf(),
            1,
        ));
        return;
    }

    if prod.contains("validate_jwt") {
        for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "validate_jwt") {
            if fn_body.contains("BLOCKCHAIN_JWT_ISSUER")
                && (!fn_body.contains("validate_nbf = true")
                    || !fn_body.contains("claims.iat >")
                    || !fn_body.contains("Algorithm::HS256"))
            {
                findings.push(make_finding(
                    "SATELLITE-AUTH-CT-DIGEST-AND-RFC8725-001",
                    Severity::Critical,
                    "Blockchain validate_jwt must enforce HS256, validate_nbf = true, and future-iat rejection per RFC 8725",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
}

fn check_biostat_ab_and_cv_metrics_r120(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if prod.contains("evaluate_ab_test_summary") {
        for fn_body in
            extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "evaluate_ab_test_summary")
        {
            if fn_body.contains("active_treatment_arms") {
                let iterates_full_family = fn_body.contains("for arm_name in &active_arms");
                let has_holm_harm = fn_body.contains("adj_harm") || fn_body.contains("p_harm_holm");
                if !iterates_full_family || !has_holm_harm {
                    findings.push(make_finding(
                        "BIOSTAT-AB-MULTIARM-HOLM-AND-CV-METRICS-001",
                        Severity::High,
                        "evaluate_ab_test_summary must apply full active-family K Holm adjustment symmetrically to both superiority and harmful degradation detection",
                        ctx.file.to_path_buf(),
                        1,
                    ));
                    return;
                }
            }
        }
    }

    if prod.contains("explained_variance") {
        for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "explained_variance")
        {
            if fn_body.contains("var_res") && fn_body.contains(".clamp(0.0, 1.0)") {
                findings.push(make_finding(
                    "BIOSTAT-AB-MULTIARM-HOLM-AND-CV-METRICS-001",
                    Severity::High,
                    "RegressionMetrics::explained_variance must preserve negative values instead of clamping to [0.0, 1.0]",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }

    if prod.contains("roc_auc") {
        for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "roc_auc") {
            if fn_body.contains("true_values[i]")
                && (!fn_body.contains("is_finite()")
                    || !fn_body.contains("total_cmp")
                    || fn_body.contains("partial_cmp"))
            {
                findings.push(make_finding(
                    "BIOSTAT-AB-MULTIARM-HOLM-AND-CV-METRICS-001",
                    Severity::High,
                    "ClassificationMetrics::roc_auc must filter non-finite true_values before ranking and sort with total_cmp",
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
    fn r120_rules_detect_backup_aad_satellite_auth_ab_holm_and_cv_metrics() {
        let fc = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        let res = BTreeSet::from([PalletKind::Core, PalletKind::Research]);

        let js_bad = "var MAGIC = 'FCVB1'; function sealVaultBackupPayload() { return crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, pt); }\n";
        let ctx_js = RoundScanCtx::new(
            Path::new("apps/product/app/static/js/vault-backup.js"),
            "apps/product/app/static/js/vault-backup.js",
            js_bad,
            &fc,
        )
        .unwrap();
        let mut js_hits = Vec::new();
        check_round120_rules(&ctx_js, &mut js_hits);
        assert!(js_hits
            .iter()
            .any(|f| f.rule_code == "CLIENT-VAULT-BACKUP-AAD-AND-ALLOWLIST-001"));

        let auth_bad =
            "fn verify_secret_header(a: &[u8], b: &[u8]) { for i in 0..a.len().min(b.len()) {} }\n";
        let ctx_auth = RoundScanCtx::new(
            Path::new("apps/service/vote/src/auth.rs"),
            "apps/service/vote/src/auth.rs",
            auth_bad,
            &fc,
        )
        .unwrap();
        let mut auth_hits = Vec::new();
        check_round120_rules(&ctx_auth, &mut auth_hits);
        assert!(auth_hits
            .iter()
            .any(|f| f.rule_code == "SATELLITE-AUTH-CT-DIGEST-AND-RFC8725-001"));

        let ev_bad = "impl RegressionMetrics { pub fn explained_variance(p: &Predictions) -> f64 { let var_res = 2.0; let var_tot = 1.0; (1.0 - (var_res / var_tot)).clamp(0.0, 1.0) } }\n";
        let ctx_ev = RoundScanCtx::new(
            Path::new("crates/sim-service/src/validation/cross_validation/metrics.rs"),
            "crates/sim-service/src/validation/cross_validation/metrics.rs",
            ev_bad,
            &res,
        )
        .unwrap();
        let mut ev_hits = Vec::new();
        check_round120_rules(&ctx_ev, &mut ev_hits);
        assert!(ev_hits
            .iter()
            .any(|f| f.rule_code == "BIOSTAT-AB-MULTIARM-HOLM-AND-CV-METRICS-001"));
    }
}
