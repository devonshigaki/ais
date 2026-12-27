use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round210_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
    {
        return;
    }
    if check_ios_financekit_r210(ctx, findings) || super::should_ignore_fc_path(&ctx.norm, false) {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if check_retention_and_teams_r210(ctx, prod, findings) {
        return;
    }
    check_text_expiry_lru_and_webhooks_r210(ctx, prod, findings);
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_ios_financekit_r210(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) -> bool {
    if (ctx
        .norm
        .ends_with("Capabilities/Finance/FinanceKitService.swift")
        || ctx.norm.contains("r210_fc/FinanceKitService.swift"))
        && ctx.raw.contains("func getSpendingPatterns")
        && (!ctx.raw.contains("maxLookbackDays")
            || !ctx.raw.contains("async let ")
            || !ctx.raw.contains("amt.isFinite"))
    {
        emit(
            ctx,
            findings,
            "IOS-FINANCEKIT-BOUNDED-WINDOW-AND-ASYNC-LET-R210-FC-005",
            Severity::High,
            "FinanceKitService must clamp maxLookbackDays before #Predicate, fetch via async let, and guard amt.isFinite",
        );
        return true;
    }
    false
}

fn check_retention_and_teams_r210(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) -> bool {
    if (ctx.norm.ends_with("db/data_retention/purge.rs") || ctx.norm.contains("r210_fc/purge.rs"))
        && prod.contains("fn delete_resource_batch")
        && (!prod.contains("json_each(?1)")
            || prod.contains("AND created_at < ?")
            || prod.contains("AND expires_at < ?"))
    {
        emit(
            ctx,
            findings,
            "RETENTION-PURGE-JSON-EACH-AND-DATETIME-CUTOFF-R210-FC-001",
            Severity::Critical,
            "data_retention/purge.rs must batch deletes via json_each(?1) and normalize expires_at/created_at cutoffs with datetime(...)",
        );
        return true;
    }
    if (ctx.norm.ends_with("db/teams/mod.rs") || ctx.norm.contains("r210_fc/teams_mod.rs"))
        && prod.contains("fn get_provider_stats_inner")
        && (!prod.contains("COUNT(DISTINCT m.user_id)") || !prod.contains("datetime(i.expires_at)"))
    {
        emit(
            ctx,
            findings,
            "PROVIDER-TEAM-STATS-SINGLE-QUERY-DISTINCT-R210-FC-003",
            Severity::High,
            "get_provider_stats_inner must use single-query COUNT(DISTINCT m.user_id) and datetime(i.expires_at)",
        );
        return true;
    }
    false
}

const TEXT_EXPIRY_EPOCH_ALLOWLIST: &[&str] = &[
    "webauthn/repository.rs",
    "vault_integrity.rs",
    "turso_session.rs",
    "data_plane_policy.rs",
    "services/sso.rs",
    "kilt_light.rs",
    "confirmation/manager.rs",
];

fn has_raw_text_expiry_inequality(prod: &str) -> bool {
    [
        "expires_at > ?",
        "expires_at < ?",
        "expires_at <= ?",
        "expires_at >= ?",
        "verification_expires_at > ?",
        "token_expires_at > ?",
    ]
    .iter()
    .any(|needle| prod.contains(needle))
}

fn check_text_expiry_lru_and_webhooks_r210(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let is_expiry_surface = ctx.norm.contains("apps/product/adapters/src/")
        || ctx.norm.contains("apps/product/app/src/")
        || ctx.norm.contains("apps/product/api/src/")
        || ctx.norm.contains("r210_fc/text_expiry.rs");
    if is_expiry_surface
        && !TEXT_EXPIRY_EPOCH_ALLOWLIST
            .iter()
            .any(|ok| ctx.norm.ends_with(ok))
        && has_raw_text_expiry_inequality(prod)
    {
        emit(
            ctx,
            findings,
            "WORKSPACE-TEXT-EXPIRES-AT-DATETIME-TOTALITY-R210-FC-002",
            Severity::High,
            "TEXT expires_at/verification_expires_at/token_expires_at filters must use datetime(...) instead of raw ASCII comparison",
        );
        return;
    }
    if (ctx.norm.ends_with("audit_logger/filters.rs")
        || ctx.norm.contains("r210_fc/audit_filters.rs"))
        && prod.contains("struct AccessTracker")
        && (!prod.contains("LruCache") || prod.contains("ips_map.keys().take("))
    {
        emit(
            ctx,
            findings,
            "AUDIT-TRACKER-LRU-AND-WEBHOOK-TERMINAL-EVICT-R210-FC-004",
            Severity::High,
            "AccessTracker must use strict LruCache instead of SipHash keys().take(...) eviction",
        );
        return;
    }
    if (ctx.norm.ends_with("webhooks/storage/memory.rs")
        || ctx.norm.contains("r210_fc/webhooks_memory.rs"))
        && prod.contains("struct InMemoryWebhookStorage")
        && (!prod.contains("evict_terminal_first") || prod.contains("deliveries.keys().take("))
    {
        emit(
            ctx,
            findings,
            "AUDIT-TRACKER-LRU-AND-WEBHOOK-TERMINAL-EVICT-R210-FC-004",
            Severity::High,
            "InMemoryWebhookStorage must enforce evict_terminal_first on create_delivery and update_delivery",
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
            check_round210_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r210_fc_rules_positive_and_negative() {
        assert!(run(
            "relocated/r210_fc/purge.rs",
            "async fn delete_resource_batch() { let s = \"AND created_at < ?2\"; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "RETENTION-PURGE-JSON-EACH-AND-DATETIME-CUTOFF-R210-FC-001"));
        assert!(run(
            "relocated/r210_fc/text_expiry.rs",
            "fn q() { let s = \"WHERE verification_expires_at > ?2\"; }\n"
        )
        .iter()
        .any(|f| f.rule_code == "WORKSPACE-TEXT-EXPIRES-AT-DATETIME-TOTALITY-R210-FC-002"));
        assert!(run(
            "relocated/r210_fc/teams_mod.rs",
            "async fn get_provider_stats_inner() {}\n"
        )
        .iter()
        .any(|f| f.rule_code == "PROVIDER-TEAM-STATS-SINGLE-QUERY-DISTINCT-R210-FC-003"));
        assert!(run(
            "relocated/r210_fc/audit_filters.rs",
            "struct AccessTracker {} fn f() { ips_map.keys().take(10); }\n"
        )
        .iter()
        .any(|f| f.rule_code == "AUDIT-TRACKER-LRU-AND-WEBHOOK-TERMINAL-EVICT-R210-FC-004"));
        assert!(run(
            "relocated/r210_fc/webhooks_memory.rs",
            "struct InMemoryWebhookStorage {} fn f() { deliveries.keys().take(10); }\n"
        )
        .iter()
        .any(|f| f.rule_code == "AUDIT-TRACKER-LRU-AND-WEBHOOK-TERMINAL-EVICT-R210-FC-004"));
        assert!(run(
            "relocated/r210_fc/FinanceKitService.swift",
            "class FinanceKitService { func getSpendingPatterns() {} }\n"
        )
        .iter()
        .any(|f| f.rule_code == "IOS-FINANCEKIT-BOUNDED-WINDOW-AND-ASYNC-LET-R210-FC-005"));
        assert!(run(
            "apps/product/adapters/src/webauthn/repository.rs",
            "fn q() { let s = \"DELETE FROM webauthn_challenges WHERE expires_at < ?1\"; }\n"
        )
        .is_empty());
        assert!(run(
            "relocated/r210_fc/teams_mod.rs",
            "async fn get_provider_stats_inner() { let s = \"COUNT(DISTINCT m.user_id) datetime(i.expires_at)\"; }\n"
        )
        .is_empty());
    }
}
