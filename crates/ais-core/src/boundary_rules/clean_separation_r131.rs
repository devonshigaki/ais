use super::{extract_all_rust_fn_spans_with_1hop_helpers, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

fn emit(findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str, ctx: &RoundScanCtx<'_>) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn any_fn_body(prod: &str, name: &str, pred: impl Fn(&str) -> bool) -> bool {
    prod.contains(&format!("fn {name}"))
        && extract_all_rust_fn_spans_with_1hop_helpers(prod, None, name)
            .into_iter()
            .any(|b| pred(&b))
}

pub(super) fn check_round131_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    let is_fc =
        ctx.pallets.contains(&PalletKind::FreshCredit) || ctx.pallets.contains(&PalletKind::Core);
    let is_res = ctx.pallets.contains(&PalletKind::Research)
        || ctx.pallets.contains(&PalletKind::FreshCredit);

    if is_fc && ctx.norm.ends_with(".kt") {
        let raw = ctx.raw;
        let bad = ((raw.contains("onPermissionRequest(") || raw.contains("class NativeBridge"))
            && raw.contains("AllowedOrigins.isAllowed(")
            && !raw.contains("isFirstPartyAppOrigin("))
            || (raw.contains("addJavascriptInterface(") && !raw.contains("WEB_MESSAGE_LISTENER"));
        if bad {
            emit(
                findings,
                "ANDROID-WEBVIEW-FIRST-PARTY-BRIDGE-AND-FRAME-ORIGIN-001",
                Severity::Critical,
                "Android WebView permissions and native bridge must enforce AllowedOrigins.isFirstPartyAppOrigin and WebViewCompat.addWebMessageListener",
                ctx,
            );
        }
        return;
    }
    if is_fc {
        if let Some(js) = ctx.js_prod.as_deref() {
            let c: String = js.chars().filter(|ch| !ch.is_whitespace()).collect();
            if c.contains("elseif(redirectUrl){window.location.href=redirectUrl")
                || c.contains("catch(e){window.location.href=")
                || c.contains("catch(_){window.location.href=")
            {
                emit(
                    findings,
                    "JS-OPEN-REDIRECT-SAME-ORIGIN-GUARD-001",
                    Severity::Critical,
                    "Client JS redirects must enforce same-origin URL parsing without raw else/catch fallthroughs",
                    ctx,
                );
            }
            return;
        }
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if is_fc {
        check_fc_rust_r131(ctx, prod, findings);
    }
    if is_res {
        check_biostat_r131(ctx, prod, findings);
    }
}

fn check_fc_rust_r131(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    let legacy_mod = ["plaid", "_legacy"].concat();
    if prod.contains(&format!("mod {legacy_mod}"))
        || prod.contains(&format!("staging::{legacy_mod}"))
    {
        emit(
            findings,
            "CLEAN-SEP-NO-LEGACY-TOPLEVEL-STAGING-DIR-001",
            Severity::High,
            "Legacy Plaid staging module must remain under routes::staging::plaid::legacy",
            ctx,
        );
    }
    if any_fn_body(prod, "validate_service_category", |b| {
        b.contains("\"crm\"") && !b.contains("\"analytics\"")
    }) {
        emit(
            findings,
            "MCP-CATEGORY-SCHEMA-VALIDATOR-PARITY-001",
            Severity::High,
            "validate_service_category must accept 'analytics' in parity with MCP schema",
            ctx,
        );
    }
    if [
        "persist_vault_oauth_credentials_from_raw",
        "persist_wearable_vault_credentials",
    ]
    .into_iter()
    .any(|f| {
        any_fn_body(prod, f, |b| {
            b.contains("upsert_vault_oauth_record") && !b.contains("is_user_vault_shredded")
        })
    }) {
        emit(
            findings,
            "GDPR-VAULT-OAUTH-UPSERT-SHRED-GATE-001",
            Severity::Critical,
            "Vault OAuth persistence must check is_user_vault_shredded",
            ctx,
        );
    }
}

fn check_biostat_r131(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if any_fn_body(prod, "generate_from_correlations_with_n", |b| {
        b.find("correlation_threshold")
            .zip(b.find("let m ="))
            .is_some_and(|(t, m)| t < m)
    }) {
        emit(
            findings,
            "BIOSTAT-FDR-PRE-FILTER-FAMILY-SIZE-001",
            Severity::High,
            "BH/BY FDR must use total tested family size before thresholding",
            ctx,
        );
    }
    let bad_bca = any_fn_body(prod, "bca_bootstrap_ci", |b| {
        let c: String = b.chars().filter(|ch| !ch.is_whitespace()).collect();
        c.contains("denom<=0.0{1.0}") || c.contains("ifd<=0.0{1.0}")
    });
    let bad_rank = ["mann_whitney_u", "rank_data_f64"].into_iter().any(|f| {
        any_fn_body(prod, f, |b| {
            b.contains(".abs() <= 1e-12") || b.contains(".abs() < f64::EPSILON")
        })
    });
    if bad_bca || bad_rank {
        emit(
            findings,
            "BIOSTAT-BCA-DENOM-SIGN-AND-EXACT-RANK-TIES-001",
            Severity::High,
            "Ranks and BCa denom must preserve scale-invariant ties and sign",
            ctx,
        );
    }
    let bad_chi2 = any_fn_body(prod, "chi_square_cdf", |b| {
        b.contains("df.round() as usize")
    });
    let bad_tpow = any_fn_body(prod, "t_test_independent_power", |b| {
        b.contains("self.z_critical(")
    });
    if bad_chi2 || bad_tpow {
        emit(
            findings,
            "BIOSTAT-EXACT-GAMMA-CHI2-AND-TTEST-POWER-DF-001",
            Severity::High,
            "chi_square_cdf and t-test power must use continuous gamma and non-central t",
            ctx,
        );
    }
}
