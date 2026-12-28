use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round217_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
        || super::should_ignore_fc_path(&ctx.norm, false)
    {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    check_plaid_exchange_r217(ctx, prod, findings);
    check_provider_plaid_failclosed_r217(ctx, prod, findings);
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_plaid_exchange_r217(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    let is_exchange = ctx.norm.ends_with("app/src/routes/plaid/mod.rs")
        || ctx.norm.ends_with("exchange_token/handlers/core.rs")
        || ctx.norm.contains("r217_fc/plaid_exchange.rs");
    if is_exchange
        && (prod.contains("\"access_token\": access_token")
            || prod.contains("\"access_token\":access_token"))
    {
        emit(
            ctx,
            findings,
            "PLAID-NO-ACCESS-TOKEN-RESPONSE-R217-FC-001",
            Severity::Critical,
            "Plaid exchange endpoints must never return server-side access_token in HTTP JSON responses",
        );
    }
    if (ctx.norm.ends_with("exchange_token/handlers/core.rs")
        || ctx.norm.contains("r217_fc/plaid_fanout.rs"))
        && prod.contains("async fn fetch_microservice_products")
        && !prod.contains("tokio::join!")
    {
        emit(
            ctx,
            findings,
            "PLAID-EXCHANGE-BOUNDED-4WAY-WAVES-R217-FC-003",
            Severity::High,
            "Plaid exchange product fetches must use bounded tokio::join! waves instead of 15 sequential calls",
        );
    }
}

fn check_provider_plaid_failclosed_r217(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if (ctx.norm.ends_with("provider/actions/connect.rs")
        || ctx.norm.contains("r217_fc/provider_connect.rs"))
        && prod.contains("async fn handle_real_provider_plaid_link")
        && (prod.contains("Marking connection anyway") || !prod.contains("-> Result<(), String>"))
    {
        emit(
            ctx,
            findings,
            "PLAID-PROVIDER-FAILCLOSED-NO-PROD-SEED-R217-FC-002",
            Severity::Critical,
            "handle_real_provider_plaid_link must fail closed (Result<(), String>) without marking connected or seeding demo data",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    fn run(rel: &str, content: &str) -> Vec<Finding> {
        let pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        let mut out = Vec::new();
        if let Some(ctx) = RoundScanCtx::new(Path::new(rel), rel, content, &pallets) {
            check_round217_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r217_fc_rules() {
        assert!(run(
            "relocated/r217_fc/plaid_exchange.rs",
            "fn f(access_token: &str) { let _ = json!({ \"access_token\": access_token }); }\n"
        )
        .iter()
        .any(|f| f.rule_code == "PLAID-NO-ACCESS-TOKEN-RESPONSE-R217-FC-001"));
        assert!(run(
            "relocated/r217_fc/provider_connect.rs",
            "async fn handle_real_provider_plaid_link() { warn!(\"Marking connection anyway\"); }\n"
        )
        .iter()
        .any(|f| f.rule_code == "PLAID-PROVIDER-FAILCLOSED-NO-PROD-SEED-R217-FC-002"));
        assert!(run(
            "relocated/r217_fc/plaid_fanout.rs",
            "async fn fetch_microservice_products() {}\n"
        )
        .iter()
        .any(|f| f.rule_code == "PLAID-EXCHANGE-BOUNDED-4WAY-WAVES-R217-FC-003"));
    }
}
