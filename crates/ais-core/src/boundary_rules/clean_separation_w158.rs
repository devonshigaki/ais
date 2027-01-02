use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w158_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/")
        || ctx.norm.contains("node_modules/")
        || ctx.norm.contains("/tests/")
        || ctx.norm.ends_with("_tests.rs")
        || ctx.norm.ends_with("_test.rs")
        || ctx.norm.contains("/fixtures/")
    {
        return;
    }
    let relevant = ctx.pallets.contains(&PalletKind::SovereignSrv)
        || ctx.pallets.contains(&PalletKind::Agents)
        || ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.pallets.contains(&PalletKind::Core);
    if !relevant {
        return;
    }
    let prod = ctx.rust_prod.as_deref().unwrap_or(ctx.raw);

    // W158-MAIL-001: user-patches.sh registers Dovecot 2.4 sort_mailboxes alongside garbage_to_trash
    // and bounds Valkey maxmemory so expiring replies/history evict before permanent BAYES tokens.
    if (ctx.norm.ends_with("infra/mail/user-patches.sh")
        || ctx.norm.contains("w158/user-patches.sh"))
        && ctx.raw.contains("sieve_script garbage_to_trash")
        && (!ctx.raw.contains("sieve_script sort_mailboxes")
            || !ctx.raw.contains("maxmemory 256mb"))
    {
        emit(
            ctx,
            findings,
            "MAIL-SIEVE-SORT-AND-VALKEY-MAXMEMORY-W158-001",
            Severity::High,
            "user-patches.sh must register Dovecot 2.4 sieve_script sort_mailboxes and Valkey maxmemory 256mb",
        );
    }

    // W158-MAIL-002: Rspamd generic SPF/DKIM/DMARC discounts must stay capped (-0.2 each, not -1.0)
    // so cold-email burner domains cannot cancel ABUSE_SURBL (+5.0) or high-confidence BAYES_SPAM.
    if (ctx.norm.ends_with("rspamd/local.d/policies_group.conf")
        || ctx.norm.contains("w158/policies_group.conf"))
        && (ctx.raw.contains("weight = -1") || ctx.raw.contains("weight = -1.0"))
    {
        emit(
            ctx,
            findings,
            "MAIL-RSPAMD-AUTH-DISCOUNT-CAP-W158-002",
            Severity::High,
            "Rspamd policies_group.conf must cap generic SPF/DKIM/DMARC allow discounts below -0.5 each",
        );
    }

    // W158-LEAD-001: crm_analytics.rs must prevent prefix collisions ("bank" != "bankruptcy")
    // and strip negated clauses before matching ICP keywords.
    if (ctx.norm.ends_with("crates/agent-mcp/src/crm_analytics.rs")
        || ctx.norm.contains("w158/crm_analytics.rs"))
        && prod.contains("fn text_matches_icp_keyword")
        && !prod.contains("strip_negated_icp_clauses")
    {
        emit(
            ctx,
            findings,
            "LEAD-WORD-BOUNDARY-AND-NEGATION-SAFE-SCORING-W158-003",
            Severity::High,
            "crm_analytics.rs must strip negated ICP clauses and avoid blind prefix collisions in text_matches_icp_keyword",
        );
    }

    // W158-PERF-001: agent_store.rs must bound exemplar_vectors linear scans with LIMIT
    // to prevent unbounded heap allocation per hybrid RAG query.
    if (ctx.norm.ends_with("crates/agent-core/src/agent_store.rs")
        || ctx.norm.contains("w158/agent_store.rs"))
        && prod.contains("SELECT exemplar_key, vector_blob FROM exemplar_vectors")
        && !prod.contains("LIMIT 512")
    {
        emit(
            ctx,
            findings,
            "PERF-BOUNDED-VECTOR-SCAN-AND-LRU-CAP-W158-004",
            Severity::High,
            "agent_store.rs must bound exemplar_vectors scans with ORDER BY updated_at DESC LIMIT 512",
        );
    }

    // W158-PERF-002: research_gov.rs must circuit-break CFPB connect/timeout failures via negative cache.
    if (ctx.norm.ends_with("crates/agent-mcp/src/research_gov.rs")
        || ctx.norm.contains("w158/research_gov.rs"))
        && prod.contains("fn fetch_cfpb_complaints_with_base")
        && !prod.contains("__circuit_open__")
    {
        emit(
            ctx,
            findings,
            "PERF-GOV-API-CIRCUIT-BREAKER-W158-005",
            Severity::High,
            "research_gov.rs must circuit-break CFPB timeouts using a negative cache entry",
        );
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, code: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
