use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round215_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    check_webhooks_r215(ctx, prod, findings);
    check_stripe_and_dag_r215(ctx, prod, findings);
    check_pressure_caps_r215(ctx, prod, findings);
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_webhooks_r215(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    let rule = "WEBHOOK-RETRY-SEED-JITTER-CLAMP-AND-BOUNDS-R215-FC-001";
    if (ctx.norm.ends_with("webhooks/delivery/handlers.rs")
        || ctx.norm.contains("r215_fc/webhook_handlers.rs"))
        && prod.contains("async fn process_delivery")
        && (!prod.contains("RetryPolicy::with_attempt") || !prod.contains("MAX_PROVIDER_CONFIGS"))
    {
        emit(
            ctx,
            findings,
            rule,
            Severity::High,
            "WebhookDeliverer must seed RetryPolicy::with_attempt from prior attempts and bound MAX_PROVIDER_CONFIGS",
        );
    }
    if (ctx.norm.ends_with("webhooks/retry.rs") || ctx.norm.contains("r215_fc/webhook_retry.rs"))
        && prod.contains("pub fn calculate_delay")
        && (!prod.contains("clamp(0.0, self.max_delay_secs as f64)")
            || !prod.contains("pub const fn with_attempt"))
    {
        emit(
            ctx,
            findings,
            rule,
            Severity::High,
            "RetryConfig::calculate_delay must clamp post-jitter delay to max_delay_secs and expose RetryPolicy::with_attempt",
        );
    }
    if (ctx.norm.ends_with("webhooks/storage/impls.rs")
        || ctx.norm.contains("r215_fc/webhook_storage.rs"))
        && prod.contains("pub fn add_attempt")
        && !prod.contains("MAX_ATTEMPTS_HISTORY")
    {
        emit(
            ctx,
            findings,
            rule,
            Severity::Medium,
            "WebhookDelivery::add_attempt must bound attempt history via MAX_ATTEMPTS_HISTORY while keeping retry_count monotonic",
        );
    }
}

fn check_stripe_and_dag_r215(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    let rule = "STRIPE-CONNECT-IMMEDIATE-TX-AND-EXACT-KAHN-DAG-R215-FC-002";
    if (ctx.norm.ends_with("services/stripe_connect_ownership.rs")
        || ctx.norm.contains("r215_fc/stripe_ownership.rs"))
        && prod.contains("pub async fn bind_provider_stripe_account")
        && (!prod.contains("TransactionBehavior::Immediate") || !prod.contains("UNION ALL"))
    {
        emit(
            ctx,
            findings,
            rule,
            Severity::High,
            "bind_provider_stripe_account must execute inside TransactionBehavior::Immediate with single UNION ALL owner check",
        );
    }
    if (ctx.norm.ends_with("routes/provider_models_workflows.rs")
        || ctx.norm.contains("r215_fc/provider_workflows.rs"))
        && prod.contains("fn validate_workflow_dag")
        && (!prod.contains("MAX_WORKFLOW_NODES")
            || !prod.contains("MAX_WORKFLOW_EDGES")
            || !prod.contains("in_degree"))
    {
        emit(
            ctx,
            findings,
            rule,
            Severity::High,
            "validate_workflow_dag must enforce MAX_WORKFLOW_NODES/MAX_WORKFLOW_EDGES with exact Kahn in_degree topological sort",
        );
    }
}

fn check_pressure_caps_r215(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    let rule = "VOTE-OUTER-CAP-GOV-LOCK-CAP-AND-SEC-EVENTS-WINDOW-R215-FC-003";
    if (ctx.norm.ends_with("apps/service/vote/src/state.rs")
        || ctx.norm.contains("r215_fc/vote_state.rs"))
        && prod.contains("pub fn upsert_vote_bounded")
        && !prod.contains("self.data.votes.len() >= MAX_SESSIONS")
    {
        emit(
            ctx,
            findings,
            rule,
            Severity::High,
            "vote AppState::upsert_vote_bounded must enforce outer MAX_SESSIONS capacity on self.data.votes",
        );
    }
    if (ctx.norm.ends_with("usecases/governance/mod.rs")
        || ctx.norm.contains("r215_fc/governance.rs"))
        && prod.contains("fn proposal_mutex")
        && !prod.contains("Governance proposal concurrency cap reached")
    {
        emit(
            ctx,
            findings,
            rule,
            Severity::High,
            "BallotCoordinator::proposal_mutex must prune dead Weak tombstones and fail closed at MAX_TRACKED_PROPOSALS",
        );
    }
    if (ctx.norm.ends_with("services/security_events/handlers.rs")
        || ctx.norm.contains("r215_fc/security_events_handlers.rs"))
        && prod.contains("async fn track_ip_failed_auth")
        && (!prod.contains("MAX_FAILED_AUTH_WINDOW_ATTEMPTS")
            || (!prod.contains("!by_ip.contains_key(ip)") && !prod.contains("security_shard_idx")))
    {
        emit(
            ctx,
            findings,
            rule,
            Severity::High,
            "SecurityEventService failed-auth trackers must guard eviction with !contains_key and cap per-key window attempts",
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
            check_round215_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r215_fc_rules_positive_and_negative() {
        assert!(run(
            "relocated/r215_fc/webhook_handlers.rs",
            "async fn process_delivery() { let _ = RetryPolicy::new(cfg); }\n"
        )
        .iter()
        .any(|f| f.rule_code == "WEBHOOK-RETRY-SEED-JITTER-CLAMP-AND-BOUNDS-R215-FC-001"));
        assert!(run(
            "relocated/r215_fc/provider_workflows.rs",
            "fn validate_workflow_dag() {}\n"
        )
        .iter()
        .any(|f| f.rule_code == "STRIPE-CONNECT-IMMEDIATE-TX-AND-EXACT-KAHN-DAG-R215-FC-002"));
        assert!(run(
            "relocated/r215_fc/vote_state.rs",
            "pub fn upsert_vote_bounded(&mut self) {}\n"
        )
        .iter()
        .any(|f| f.rule_code == "VOTE-OUTER-CAP-GOV-LOCK-CAP-AND-SEC-EVENTS-WINDOW-R215-FC-003"));
        assert!(run(
            "relocated/r215_fc/provider_workflows.rs",
            "fn validate_workflow_dag() { let (MAX_WORKFLOW_NODES, MAX_WORKFLOW_EDGES, in_degree) = (1, 1, 0); }\n"
        )
        .is_empty());
    }
}
