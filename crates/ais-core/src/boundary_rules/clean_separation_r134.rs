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

pub(super) fn check_round134_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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

    if is_fc && ctx.norm.ends_with(".swift") {
        check_ios_webview_r134(ctx, findings);
        return;
    }
    if is_fc
        && (ctx.norm.ends_with("sync-foundations.sh") || ctx.norm.contains("relocated/r134/sync"))
    {
        if ctx.raw.contains("STRICT_FOUNDATION_PARITY:-0") {
            emit(
                findings,
                "CLEAN-SEP-FOUNDATION-STRICT-DEFAULT-PARITY-001",
                Severity::High,
                "Foundation sync parity must default STRICT_FOUNDATION_PARITY:-1",
                ctx,
            );
        }
        return;
    }
    if is_fc {
        if let Some(js) = ctx.js_prod.as_deref() {
            check_js_dom_and_bridge_r134(ctx, js, findings);
            return;
        }
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if is_res {
        check_biostat_ssot_and_meta_r134(ctx, prod, findings);
    }
}

fn check_ios_webview_r134(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let raw = ctx.raw;
    let fed_in_first_party = raw
        .split("firstPartyOrigins")
        .nth(1)
        .and_then(|s| s.split("federatedIdpOrigins").next())
        .is_some_and(|blk| blk.contains("https://auth.freshcredit.com"));
    let regex_allows_auth = raw.contains("(app|app-staging|auth)");
    let unguarded_async_eval = raw.contains("evaluateJavaScript(")
        && raw.contains("_onMessage(")
        && raw.contains("MainActor.run")
        && !raw.contains("isFirstPartyOrigin(currentUrl)");
    let invalid_https_scheme = raw.contains("ASWebAuthenticationSession(")
        && raw.contains("callbackURLScheme: scheme")
        && !raw.contains(".https(host:");
    if fed_in_first_party || regex_allows_auth || unguarded_async_eval || invalid_https_scheme {
        emit(
            findings,
            "IOS-WEBVIEW-FIRST-PARTY-ORIGIN-AND-ASYNC-BRIDGE-001",
            Severity::Critical,
            "iOS WKWebView bridge must exclude federated auth hosts, re-check first-party origin before async _onMessage eval, and use ASWebAuthenticationSession.Callback.https or custom scheme",
            ctx,
        );
    }
}

fn check_js_dom_and_bridge_r134(ctx: &RoundScanCtx<'_>, js: &str, findings: &mut Vec<Finding>) {
    let compact: String = js.chars().filter(|c| !c.is_whitespace()).collect();
    let raw_redirect = compact.contains("window.location.href=data.redirect_url")
        || compact.contains("window.location.href=response.redirect_url")
        || compact.contains("window.location.href=data.universal_link");
    let inner_html_xss =
        js.contains("${response.message") || js.contains("${response.redirect_url");
    let dead_bridge = js.contains("'weather.connect'") || js.contains("'messages.connect'");
    if raw_redirect || inner_html_xss || dead_bridge {
        emit(
            findings,
            "JS-DOM-SINK-AND-REDIRECT-PARITY-001",
            Severity::High,
            "JS handlers must use textContent DOM nodes, validated redirects/universal links, and live native bridge method names",
            ctx,
        );
    }
}

fn check_biostat_ssot_and_meta_r134(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let step_bucket = prod.contains("fn student_t_crit_95(")
        && (prod.contains("10..=14 => 2.201") || prod.contains("_ => 1.96"));
    let dup_erf = prod.contains("struct VarianceEstimator")
        && (prod.contains("fn erf(") || prod.contains("fn normal_quantile("));
    if step_bucket || dup_erf {
        emit(
            findings,
            "CLEAN-SEP-SIM-DIST-SSOT-NO-STEP-BUCKET-OR-DUP-ERF-001",
            Severity::High,
            "Reproducibility validation must reuse meta::dist & PowerCalculator instead of step-bucket t-tables or duplicate erf/normal_quantile helpers",
            ctx,
        );
    }

    let bad_fit = any_fn_body(prod, "calculate_model_fit_with_config", |b| {
        b.contains("if tau_squared > 0.0 { 2.0 } else { 1.0 }")
    }) || any_fn_body(prod, "calculate_model_fit", |b| {
        b.contains("if tau_squared > 0.0 { 2.0 } else { 1.0 }")
    });
    let bad_pi = any_fn_body(prod, "check_prediction_interval", |b| {
        b.contains("1.96 * sim_meta.pooled_se")
    });
    let bad_ty = any_fn_body(prod, "eval_granger_f_test", |b| b.contains("r.rss > 1e-8)"));
    if bad_fit || bad_pi || bad_ty {
        emit(
            findings,
            "BIOSTAT-META-MODELFIT-DF-AND-TY-RELATIVE-RSS-001",
            Severity::High,
            "Meta-analysis fit/PI must avoid discontinuous parameter counts or hardcoded 1.96*SE, and Toda-Yamamoto must use TSS-scaled RSS guards",
            ctx,
        );
    }
}
