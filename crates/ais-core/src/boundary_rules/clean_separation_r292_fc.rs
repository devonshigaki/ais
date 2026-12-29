use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round292_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    let is_pooled_adapter = ctx.norm.ends_with("crates/adapters/entra/src/lib.rs")
        || ctx.norm.ends_with("crates/adapters/entra/src/auth.rs")
        || ctx
            .norm
            .ends_with("crates/adapters/entra/src/did/adapter.rs")
        || ctx
            .norm
            .ends_with("crates/adapters/entra/src/agent_id/impls/core.rs")
        || ctx.norm.ends_with("crates/adapters/plaid/src/core/mod.rs")
        || ctx
            .norm
            .ends_with("crates/adapters/posthog/src/client/impls.rs")
        || ctx
            .norm
            .ends_with("crates/workers/media-processor/src/transcribe.rs")
        || ctx.norm.contains("r292_fc/adapter.rs");
    let adapter_build = ["http_client", "_adapter::build("].concat();
    if is_pooled_adapter
        && (prod.contains(&adapter_build) || prod.contains("_adapter::build("))
        && !prod.contains("OnceLock<reqwest::Client>")
    {
        findings.push(make_finding(
            "HTTP-ADAPTER-SINGLETON-POOL-AND-1RTT-JTI-R292-FC-001",
            Severity::High,
            "Outbound HTTP adapters must reuse a process-wide OnceLock<reqwest::Client> or build_default pool instead of allocating per instance",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("repositories/data_plane_policy.rs")
        || ctx.norm.contains("r292_fc/jti.rs"))
        && prod.contains("fn claim_policy_jti_in_db")
        && prod.contains("transaction_with_behavior")
    {
        findings.push(make_finding(
            "HTTP-ADAPTER-SINGLETON-POOL-AND-1RTT-JTI-R292-FC-001",
            Severity::High,
            "claim_policy_jti_in_db must use 1-RTT atomic ON CONFLICT(jti_key) DO UPDATE ... WHERE expires_at < ?4 instead of a 4-trip BEGIN IMMEDIATE write lock",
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
            check_round292_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r292_fc_rules() {
        assert!(run(
            "relocated/r292_fc/adapter.rs",
            &format!(
                "pub fn new() {{ let c = {}{}; }}\n",
                ["http_client", "_adapter::build"].concat(),
                "(Default::default())"
            )
        )
        .iter()
        .any(|f| f.rule_code == "HTTP-ADAPTER-SINGLETON-POOL-AND-1RTT-JTI-R292-FC-001"));
    }
}
