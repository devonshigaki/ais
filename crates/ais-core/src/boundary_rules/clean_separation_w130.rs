use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w130_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/")
        || ctx.norm.contains("node_modules/")
        || ctx.norm.contains("/tests/")
        || ctx.norm.ends_with("_tests.rs")
        || ctx.norm.ends_with("_test.rs")
    {
        return;
    }
    if ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core) {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_w130_agents(ctx, prod, findings);
        }
    }
    if ctx.pallets.contains(&PalletKind::FreshCredit) || ctx.pallets.contains(&PalletKind::Core) {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_w130_fc(ctx, prod, findings);
        }
    }
    if ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core) {
        check_w130_srv(ctx, findings);
    }
}

fn check_w130_agents(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx
        .norm
        .ends_with("crates/agent-service/src/team_portal.rs")
        && prod.contains("portal_docs_sync_api")
    {
        if prod.contains("String::from_utf8_lossy(&bytes)") && prod.contains("\"pdf\"") {
            emit(
                ctx,
                findings,
                "RAG-NO-RAW-BINARY-UTF8-LOSSY-W130-001",
                Severity::Critical,
                "team_portal.rs must never decode raw PDF/binary bytes via String::from_utf8_lossy into RAG",
            );
        }
        if !prod.contains("personal-tism") || !prod.contains("_private_vault") {
            emit(
                ctx,
                findings,
                "RAG-ENTITY-AND-PRIVATE-VAULT-FIREWALL-W130-002",
                Severity::Critical,
                "team_portal.rs must firewall personal-tism and _private_vault paths out of corporate RAG",
            );
        }
        if !prod.contains("tombstone_exemplars_except") {
            emit(
                ctx,
                findings,
                "RAG-VECTOR-PARITY-AND-TOMBSTONE-GC-W130-003",
                Severity::High,
                "team_portal.rs must tombstone stale drive:* chunks on sync to prevent superseded contradictions",
            );
        }
    }
    if ctx.norm.ends_with("crates/agent-core/src/agent_store.rs")
        && prod.contains("fn hybrid_search_context_exemplars")
        && extract_all_rust_fn_spans(prod, None, "hybrid_search_context_exemplars")
            .iter()
            .any(|s| s.contains("LIMIT 200"))
    {
        emit(
            ctx,
            findings,
            "RAG-VECTOR-PARITY-AND-TOMBSTONE-GC-W130-003",
            Severity::High,
            "agent_store.rs::hybrid_search_context_exemplars must not truncate FTS rows with LIMIT 200 before joining vectors",
        );
    }
    if ctx.norm.ends_with("crates/agent-mcp/src/doc_hygiene.rs")
        && prod.contains("SECRET_FILE_EXTENSIONS")
        && (!prod.contains("_private_vault/") || !prod.contains("is_corrupted_pdf_cmap"))
    {
        emit(
            ctx,
            findings,
            "RAG-ENTITY-AND-PRIVATE-VAULT-FIREWALL-W130-002",
            Severity::Critical,
            "doc_hygiene.rs must enforce _private_vault firewall and CMap entropy sanity gate",
        );
    }
}

fn check_w130_fc(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx
        .norm
        .ends_with("crates/workers/media-processor/src/document.rs")
        && prod.contains("fn extract_pdf_bytes")
        && !prod.contains("is_corrupted_pdf_cmap")
    {
        emit(
            ctx,
            findings,
            "RAG-NO-RAW-BINARY-UTF8-LOSSY-W130-001",
            Severity::High,
            "worker-media-processor document.rs must guard digital pdftotext output with is_corrupted_pdf_cmap OCR fallback",
        );
    }
}

fn check_w130_srv(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("infra/cloudflare/failover-worker.js")
        && ctx.raw.contains("isReadOnlyRequest")
        && ctx.raw.contains("WEBDAV_READ_METHODS")
        && (ctx.raw.contains("\"PUT\"")
            && ctx.raw.contains(
                "WEBDAV_READ_METHODS = new Set([\"PROPFIND\", \"REPORT\", \"OPTIONS\", \"PUT\"",
            ))
    {
        emit(
            ctx,
            findings,
            "EDGE-OCIS-WEBDAV-READ-CACHE-AND-FENCE-W130-004",
            Severity::Critical,
            "failover-worker.js must keep mutating WebDAV verbs (PUT/DELETE/MKCOL/MOVE) epoch-fenced",
        );
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, code: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
