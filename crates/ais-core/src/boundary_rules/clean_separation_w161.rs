use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w161_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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

    // W161-001: HTML metadata/JSON-LD extraction must snap byte windows to UTF-8 char boundaries
    // so multi-byte characters (e.g. '…') can never panic background workers in a crash-loop.
    if (ctx.norm.ends_with("crates/agent-roles/src/lead_single.rs")
        || ctx.norm.contains("w161/lead_single.rs"))
        && prod.contains("fn extract_html_meta_and_jsonld")
        && !prod.contains("floor_utf8_slice")
        && !prod.contains("floor_char_boundary")
    {
        emit(
            ctx,
            findings,
            "RUST-UTF8-CHAR-BOUNDARY-SLICE-W161-001",
            Severity::Critical,
            "extract_html_meta_and_jsonld must snap byte offsets to UTF-8 char boundaries via floor_utf8_slice or floor_char_boundary",
        );
    }

    // W161-002: Stage-0 V4 dossier pass must fast-skip freemail-no-company & internal entity domains
    // and keep LLM synthesis max_tokens >= 2000 so JSON never truncates mid-object.
    if (ctx.norm.ends_with("crates/agent-roles/src/lead_single.rs")
        || ctx.norm.contains("w161/lead_single.rs"))
        && prod.contains("fn run_deep_person_company_dossier_pass")
        && (!prod.contains("SKIPPED_NO_COMPANY_OR_FREEMAIL")
            || !prod.contains("SKIPPED_INTERNAL_ENTITY")
            || prod.contains("1100,\n    ).await.ok()"))
    {
        emit(
            ctx,
            findings,
            "LEAD-FREEMAIL-INTERNAL-DISJOINT-AND-TOKEN-FLOOR-W161-002",
            Severity::High,
            "lead_single.rs must fast-skip internal/freemail-no-company leads before OSINT/LLM and keep V4 max_tokens >= 2000",
        );
    }

    // W161-003: Maildir UID/GID 5000:5000 ownership guard, digest Sieve subject coverage,
    // and automated RFC 3834 / X-Sovereign-Digest header emission.
    if (ctx.norm.ends_with("infra/mail/user-patches.sh")
        || ctx.norm.contains("w161/user-patches.sh"))
        && ctx.raw.contains("sieve_script sort_mailboxes")
        && !ctx.raw.contains("chown 5000:5000")
    {
        emit(
            ctx,
            findings,
            "MAIL-DOVECOT-UID5000-AND-DIGEST-SIEVE-PARITY-W161-003",
            Severity::High,
            "user-patches.sh must normalize /var/mail ownership to 5000:5000 so LMTP Sieve fileinto never falls back to INBOX",
        );
    }
    if (ctx
        .norm
        .ends_with("infra/mail/sieve/20-sort-all-mailboxes.sieve")
        || ctx.norm.contains("w161/20-sort-all-mailboxes.sieve"))
        && ctx.raw.contains("X-Sovereign-Digest")
        && (!ctx.raw.contains("Daily Agent Digest") || !ctx.raw.contains("Priority Reminders"))
    {
        emit(
            ctx,
            findings,
            "MAIL-DOVECOT-UID5000-AND-DIGEST-SIEVE-PARITY-W161-003",
            Severity::High,
            "20-sort-all-mailboxes.sieve must cover Daily Agent Digest and Priority Reminders subjects",
        );
    }
    if (ctx
        .norm
        .ends_with("crates/agent-roles/src/secretary_tunnel.rs")
        || ctx.norm.contains("w161/secretary_tunnel.rs"))
        && prod.contains("pub async fn send_entity_email_with_cap")
        && !prod.contains("X-Sovereign-Digest: 1")
    {
        emit(
            ctx,
            findings,
            "MAIL-DOVECOT-UID5000-AND-DIGEST-SIEVE-PARITY-W161-003",
            Severity::High,
            "secretary_tunnel.rs must emit Auto-Submitted and X-Sovereign-Digest: 1 on automated digest emails",
        );
    }

    // W161-004: Twenty CRM noteTarget company link must verify HTTP status (no silent `let _ =`)
    // and DISQUALIFIED patches must keep personTier="D" and leadScore=0.
    if (ctx.norm.ends_with("crates/agent-roles/src/lead_single.rs")
        || ctx.norm.contains("w161/lead_single.rs"))
        && prod.contains("fn attach_deep_dossier_note_to_twenty")
        && prod.contains("targetCompanyId")
        && prod.contains(
            "let _ = client\n                .post(format!(\"{crm_url}/rest/noteTargets\"))",
        )
    {
        emit(
            ctx,
            findings,
            "TWENTY-CRM-CHECKED-MUTATION-AND-DISQUALIFIED-COHERENCE-W161-004",
            Severity::High,
            "attach_deep_dossier_note_to_twenty must inspect HTTP status on targetCompanyId noteTargets POST",
        );
    }

    // W161-005: Timers in shigaki-srv must reuse OnceLock<reqwest::Client> singletons instead
    // of building fresh TLS/connection pools on every tick.
    if (ctx.norm.contains("crates/shigaki-srv/src/timers/") || ctx.norm.contains("w161/timers/"))
        && prod.contains("reqwest::Client::builder()")
        && !prod.contains("OnceLock<")
    {
        emit(
            ctx,
            findings,
            "SRV-TIMER-HTTP-CLIENT-SINGLETON-W161-005",
            Severity::Medium,
            "shigaki-srv timers must cache reqwest::Client inside OnceLock to prevent per-tick TLS pool churn",
        );
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, code: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
