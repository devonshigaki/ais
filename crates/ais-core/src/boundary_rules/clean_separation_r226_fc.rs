use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round226_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    check_workflow_totality_r226(ctx, prod, findings);
    check_engine_wave_caps_r226(ctx, prod, findings);
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_workflow_totality_r226(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("engine-ports/src/workflow/mod.rs")
        || ctx.norm.contains("r226_fc/workflow_port.rs"))
        && prod.contains("async fn list_all(&self) -> Result<Vec<Workflow>> {")
    {
        emit(
            ctx,
            findings,
            "WORKFLOW-PORT-TOTALITY-AND-MEMOIZED-DDL-R226-FC-001",
            Severity::Critical,
            "WorkflowRepo must not provide silent Ok(vec![]) default bodies on get_active_workflows/list_all",
        );
    }
    if (ctx.norm.ends_with("db/workflows/impls/core.rs")
        || ctx.norm.contains("r226_fc/workflow_repo.rs"))
        && prod.contains("async fn record_run_history")
        && !prod.contains("is_schema_initialized")
    {
        emit(
            ctx,
            findings,
            "WORKFLOW-PORT-TOTALITY-AND-MEMOIZED-DDL-R226-FC-001",
            Severity::High,
            "LibSqlWorkflowRepo::record_run_history must memoize workflow_runs DDL via is_schema_initialized",
        );
    }
}

fn check_engine_wave_caps_r226(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("workflow_trigger/impls/mod.rs")
        || ctx.norm.contains("r226_fc/workflow_trigger.rs"))
        && prod.contains("fn get_active_workflows_with_triggers")
        && (!prod.contains("get_active_workflows().await") || !prod.contains(".chunks(4)"))
    {
        emit(
            ctx,
            findings,
            "ENGINE-BOUNDED-WRITE-FANOUT-R226-FC-002",
            Severity::High,
            "WorkflowTriggerService must call get_active_workflows() and batch trigger queueing via .chunks(4)",
        );
    }
    if (ctx.norm.ends_with("usecases/blockchain/impls.rs")
        || ctx.norm.contains("r226_fc/blockchain_impls.rs"))
        && prod.contains("async fn process_pending_audits")
        && !prod.contains(".chunks(4)")
    {
        emit(
            ctx,
            findings,
            "ENGINE-BOUNDED-WRITE-FANOUT-R226-FC-002",
            Severity::High,
            "BlockchainAuditService::process_pending_audits must write updates in bounded .chunks(4) waves",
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
            check_round226_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r226_fc_rules() {
        assert!(run(
            "relocated/r226_fc/workflow_port.rs",
            "pub trait WorkflowRepo { async fn list_all(&self) -> Result<Vec<Workflow>> { Ok(vec![]) } }\n"
        )
        .iter()
        .any(|f| f.rule_code == "WORKFLOW-PORT-TOTALITY-AND-MEMOIZED-DDL-R226-FC-001"));
        assert!(run(
            "relocated/r226_fc/blockchain_impls.rs",
            "pub async fn process_pending_audits(&self) { futures::future::join_all(u).await; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "ENGINE-BOUNDED-WRITE-FANOUT-R226-FC-002"));
    }
}
