use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round303_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
        || ctx.norm.ends_with("_tests.rs")
        || super::should_ignore_fc_path(&ctx.norm, false)
    {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    let is_http_pool_target = ctx.norm.ends_with("entra/src/kms_signer.rs")
        || ctx.norm.ends_with("sso/src/oidc/provider/impls/core.rs")
        || ctx
            .norm
            .ends_with("notifications/unified/src/service/providers.rs")
        || ctx.norm.contains("r303_fc/http_adapter.rs");
    if is_http_pool_target && prod.contains("Client::builder()") && !prod.contains("OnceLock") {
        findings.push(make_finding(
            "HTTP-SINGLETON-AND-CRYPTO-RPC-DECOUPLED-R303-FC-001",
            Severity::High,
            "Outbound HTTP adapter must cache its reqwest::Client in a process-wide OnceLock singleton pool",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    let is_kms =
        ctx.norm.ends_with("entra/src/kms_signer.rs") || ctx.norm.contains("r303_fc/kms_signer.rs");
    if is_kms && prod.contains("\"kty\": \"RSA\"") && !prod.contains("\"kty\": \"EC\"") {
        findings.push(make_finding(
            "HTTP-SINGLETON-AND-CRYPTO-RPC-DECOUPLED-R303-FC-001",
            Severity::High,
            "KmsJwtSigner::jwks must emit RFC 7517 kty='EC' and crv='P-256'/'P-384' for ES256/ES384 keys",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    let is_crypto_svc = ctx.norm.ends_with("api/src/services/crypto_payments.rs")
        || ctx.norm.contains("r303_fc/crypto_payments.rs");
    if is_crypto_svc
        && prod.contains("mark_crypto_payment_intent_submitted")
        && !prod.contains("status = 'submitting'")
    {
        findings.push(make_finding(
            "HTTP-SINGLETON-AND-CRYPTO-RPC-DECOUPLED-R303-FC-001",
            Severity::Critical,
            "mark_crypto_payment_intent_submitted must enforce user_id and status = 'submitting' CAS",
            ctx.file.to_path_buf(),
            1,
        ));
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
            check_round303_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r303_fc_rules() {
        assert!(run(
            "relocated/r303_fc/http_adapter.rs",
            "pub fn mk() { let _ = Client::builder().build(); }\n"
        )
        .iter()
        .any(|f| f.rule_code == "HTTP-SINGLETON-AND-CRYPTO-RPC-DECOUPLED-R303-FC-001"));
    }
}
