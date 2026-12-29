use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round252_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    if (ctx.norm.ends_with("services/vault_retrieval.rs")
        || ctx.norm.contains("r252_fc/vault_retrieval.rs"))
        && prod.contains("fn run_vector_leg_with_embedding")
        && (!prod.contains("is_finite()") || !prod.contains("vector32(?1)"))
    {
        findings.push(make_finding(
            "VEC-FINITE-PARAM-AND-SCOPED-FETCH-R252-FC-001",
            Severity::High,
            "run_vector_leg_with_embedding must validate f32::is_finite() and bind vector32(?1) as a static parameter",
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
            check_round252_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r252_fc_rules() {
        assert!(run(
            "relocated/r252_fc/vault_retrieval.rs",
            "pub async fn run_vector_leg_with_embedding(emb: &[f32]) { let _ = format!(\"vector32('[{}]')\", \"\"); }\n"
        )
        .iter()
        .any(|f| f.rule_code == "VEC-FINITE-PARAM-AND-SCOPED-FETCH-R252-FC-001"));
        assert!(run(
            "relocated/r252_fc/vault_retrieval.rs",
            "pub async fn run_vector_leg_with_embedding(emb: &[f32]) { if !emb.iter().all(|v| v.is_finite()) { return vec![]; } let _ = \"vector32(?1)\"; }\n"
        )
        .is_empty());
    }
}
