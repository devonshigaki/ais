use super::{extract_all_rust_fn_spans_with_1hop_helpers, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round129_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    let is_fc =
        ctx.pallets.contains(&PalletKind::FreshCredit) || ctx.pallets.contains(&PalletKind::Core);
    let is_res = ctx.pallets.contains(&PalletKind::Research)
        || ctx.pallets.contains(&PalletKind::FreshCredit);

    if is_fc {
        check_sync_discover_shared_db_r129(ctx, prod, findings);
        check_vault_revoke_ciphertext_zeroize_r129(ctx, prod, findings);
        check_oauth_hardcoded_sandbox_url_r129(ctx, prod, findings);
    }

    if is_res {
        check_biostat_r2_and_kendall_r129(ctx, prod, findings);
    }
}

fn check_sync_discover_shared_db_r129(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if prod.contains("fn discover_sources") {
        for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "discover_sources") {
            if fn_body.contains("FROM accounts WHERE user_id = ?1 AND plaid_access_token")
                && !fn_body.contains("plaid_items")
            {
                findings.push(make_finding(
                    "SYNC-DISCOVER-SHARED-DB-BROWSER-TABLE-001",
                    Severity::High,
                    "discover_sources must query plaid_items/plaid_connections/vault_credentials instead of blindly querying browser-oriented accounts.plaid_access_token",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_vault_revoke_ciphertext_zeroize_r129(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let has_revoke_sql =
        prod.contains("UPDATE vault_credentials") && prod.contains("status = 'revoked'");
    if has_revoke_sql {
        for stmt in prod.split("UPDATE vault_credentials").skip(1) {
            let window: String = stmt.chars().take(320).collect();
            if window.contains("status = 'revoked'")
                && window.contains("refresh_token_ciphertext = NULL")
                && !window.contains("secret_payload_ciphertext = NULL")
            {
                findings.push(make_finding(
                    "SECURITY-VAULT-REVOKE-COMPLETE-CIPHERTEXT-ZEROIZE-001",
                    Severity::Critical,
                    "Revoking vault_credentials must NULL access_token_ciphertext, refresh_token_ciphertext, AND secret_payload_ciphertext",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_oauth_hardcoded_sandbox_url_r129(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if prod.contains("LEGACY_OAUTH_REFRESH_TABLE")
        && (prod.contains("demo-api.ramp.com") || prod.contains("api-m.sandbox.paypal.com"))
    {
        findings.push(make_finding(
            "INTEGRATION-OAUTH-HARDCODED-SANDBOX-TOKEN-URL-001",
            Severity::High,
            "LEGACY_OAUTH_REFRESH_TABLE must not hardcode sandbox token endpoints for Ramp or PayPal; resolve production vs sandbox from env",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_biostat_r2_and_kendall_r129(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if prod.contains("pub fn r2(") {
        for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "r2") {
            if fn_body.contains("ss_res / ss_tot") && fn_body.contains(".clamp(-1.0, 1.0)") {
                findings.push(make_finding(
                    "BIOSTAT-OUT-OF-SAMPLE-R2-LOWER-CLAMP-001",
                    Severity::High,
                    "Out-of-sample R^2 has domain (-inf, 1.0]; use .min(1.0) instead of clamping lower bound to -1.0",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if prod.contains("pub fn begg_test(") {
        for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "begg_test") {
            if fn_body.contains("var_tau")
                && fn_body.contains("2.0 * n as f64 + 5.0")
                && !fn_body.contains("kendall_tau_b_with_ties")
            {
                findings.push(make_finding(
                    "BIOSTAT-KENDALL-TAU-UNTIED-VARIANCE-001",
                    Severity::High,
                    "begg_test must use Kendall (1970) tie-adjusted Var(S) rather than untied variance when ties are present",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}
