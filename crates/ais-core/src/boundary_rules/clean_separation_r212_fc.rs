use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round212_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
        || ctx.norm.contains("__tests__/")
    {
        return;
    }
    if check_web_sse_and_ui_r212(ctx, findings) || check_mobile_books_r212(ctx, findings) {
        return;
    }
    if super::should_ignore_fc_path(&ctx.norm, false) {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    check_fts5_and_notify_bounds_r212(ctx, prod, findings);
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_web_sse_and_ui_r212(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) -> bool {
    let is_sse_route = ctx.norm.ends_with("api/pulse/stream/route.ts")
        || ctx.norm.ends_with("api/blocks/events/route.ts")
        || ctx.norm.contains("r212_fc/sse_route.ts");
    if is_sse_route
        && ctx.raw.contains("text/event-stream")
        && !ctx.raw.contains("@freshcredit/shared-lib/sse-stream")
        && (ctx.raw.contains("AbortSignal.timeout(")
            || !ctx.raw.contains("clearTimeout(")
            || !ctx.raw.contains("body?.cancel()"))
    {
        emit(
            ctx,
            findings,
            "WEB-SSE-CONNECT-TIMEOUT-DISARM-AND-BODY-CANCEL-R212-FC-002",
            Severity::High,
            "SSE proxy routes must disarm a handshake AbortController via clearTimeout after headers resolve and cancel non-2xx upstream bodies",
        );
        return true;
    }
    if (ctx
        .norm
        .ends_with("calculator-ui/src/components/CalculatorSlider.tsx")
        || ctx.norm.contains("r212_fc/CalculatorSlider.tsx"))
        && ctx.raw.contains("export function CalculatorSlider")
        && (!ctx.raw.contains("const USD_CURRENCY_FORMATTER")
            || ctx.raw.contains("return new Intl.NumberFormat("))
    {
        emit(
            ctx,
            findings,
            "MOBILE-AND-UI-BOUNDED-STREAM-UTF8-AND-CCN-PARITY-R212-FC-003",
            Severity::Medium,
            "CalculatorSlider must hoist USD_CURRENCY_FORMATTER outside render and keep helper complexity low",
        );
        return true;
    }
    false
}

fn check_mobile_books_r212(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) -> bool {
    if (ctx.norm.ends_with("Capabilities/Books/BooksManager.swift")
        || ctx.norm.contains("r212_fc/BooksManager.swift"))
        && ctx.raw.contains("computeReadability")
        && (!ctx.raw.contains("trimIncompleteUtf8Suffix")
            || !ctx.raw.contains("ReadabilityAccumulator"))
    {
        emit(
            ctx,
            findings,
            "MOBILE-AND-UI-BOUNDED-STREAM-UTF8-AND-CCN-PARITY-R212-FC-003",
            Severity::High,
            "iOS BooksManager must trim incomplete trailing UTF-8 bytes at maxBytes and decompose readability via ReadabilityAccumulator",
        );
        return true;
    }
    if (ctx.norm.ends_with("capabilities/books/BooksManager.kt")
        || ctx.norm.contains("r212_fc/BooksManager.kt"))
        && ctx.raw.contains("computeReadabilityStreaming")
        && (!ctx.raw.contains("trimIncompleteUtf8Suffix")
            || !ctx.raw.contains("STREAM_CHUNK_BYTES")
            || !ctx.raw.contains("ReadabilityAccumulator"))
    {
        emit(
            ctx,
            findings,
            "MOBILE-AND-UI-BOUNDED-STREAM-UTF8-AND-CCN-PARITY-R212-FC-003",
            Severity::High,
            "Android BooksManager must read via bounded STREAM_CHUNK_BYTES loop, trim incomplete UTF-8 suffixes, and use ReadabilityAccumulator",
        );
        return true;
    }
    false
}

fn check_fts5_and_notify_bounds_r212(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if (ctx.norm.ends_with("services/vault_retrieval.rs")
        || ctx.norm.contains("r212_fc/vault_retrieval.rs"))
        && prod.contains("USING fts5(")
        && !prod.contains("DELETE FROM vault_chunks_fts WHERE chunk_id = NEW.id")
    {
        emit(
            ctx,
            findings,
            "SQLITE-FTS5-TRIGGER-IDEMPOTENCE-AND-BOUNDED-CACHE-R212-FC-001",
            Severity::High,
            "vault_chunks FTS5 AFTER INSERT trigger must delete prior chunk_id rows before insert for INSERT OR REPLACE idempotence",
        );
        return;
    }
    if (ctx.norm.ends_with("routes/p2p/signaling.rs") || ctx.norm.contains("r212_fc/signaling.rs"))
        && prod.contains("fn session_notify_handle")
        && (!prod.contains("guard.remove(session_id)")
            || !prod.contains("if guard.len() >= MAX_ACTIVE_SIGNALING_NOTIFIERS"))
    {
        emit(
            ctx,
            findings,
            "SQLITE-FTS5-TRIGGER-IDEMPOTENCE-AND-BOUNDED-CACHE-R212-FC-001",
            Severity::High,
            "session_notify_handle must remove dead Weak tombstones on miss and prune before rejecting at MAX_ACTIVE_SIGNALING_NOTIFIERS",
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
            check_round212_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r212_fc_rules_positive_and_negative() {
        assert!(run(
            "relocated/r212_fc/sse_route.ts",
            "export async function GET() { fetch('/x', { headers: { Accept: 'text/event-stream' }, signal: AbortSignal.timeout(5000) }); }\n"
        )
        .iter()
        .any(|f| f.rule_code == "WEB-SSE-CONNECT-TIMEOUT-DISARM-AND-BODY-CANCEL-R212-FC-002"));
        assert!(run(
            "relocated/r212_fc/BooksManager.kt",
            "class BooksManager { fun computeReadabilityStreaming() {} }\n"
        )
        .iter()
        .any(|f| f.rule_code == "MOBILE-AND-UI-BOUNDED-STREAM-UTF8-AND-CCN-PARITY-R212-FC-003"));
        assert!(run(
            "relocated/r212_fc/BooksManager.swift",
            "class BooksManager { func computeReadability() {} }\n"
        )
        .iter()
        .any(|f| f.rule_code == "MOBILE-AND-UI-BOUNDED-STREAM-UTF8-AND-CCN-PARITY-R212-FC-003"));
        assert!(run(
            "relocated/r212_fc/signaling.rs",
            "fn session_notify_handle(session_id: &str) {}\n"
        )
        .iter()
        .any(|f| f.rule_code == "SQLITE-FTS5-TRIGGER-IDEMPOTENCE-AND-BOUNDED-CACHE-R212-FC-001"));
        assert!(run(
            "relocated/r212_fc/sse_route.ts",
            "export async function GET() { const t = setTimeout(()=>{},5000); try { const r = await fetch('/x', { headers: { Accept: 'text/event-stream' } }); if (!r.ok) await r.body?.cancel(); } finally { clearTimeout(t); } }\n"
        )
        .is_empty());
    }
}
