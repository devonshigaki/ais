//! Round-184-FC boundary rules:
//!   1. SYMMETRIC-ZK-PULL-AND-PILOT-SCHEMA-PARITY-R184-FC-001
//!   2. BESPOKE-FINALIZER-DID-ZK-BLINDNESS-R184-FC-002
//!   3. DID-ZK-REPORT-TILE-CLASSIFICATION-AND-VECTOR-PRINT-R184-FC-003
//!   4. STRIPED-CAS-CHUNK-MANIFEST-AND-ABANDONED-GC-R184-FC-004
//!   5. BOUNDED-OUTBOX-COMPACTION-AND-CACHED-TOKEN-R184-FC-005

use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round184_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit) {
        return;
    }
    if ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
        || super::should_ignore_fc_path(&ctx.norm, false)
    {
        return;
    }

    if check_js_and_html_r184(ctx, findings) {
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    check_rust_r184(ctx, prod, findings);
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_js_and_html_r184(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) -> bool {
    if (ctx.norm.ends_with("static/js/libsql-browser-opfs.js")
        || ctx.norm.ends_with("static/js/libsql-browser-indexeddb.js")
        || ctx.norm.contains("r184_fc/libsql_browser.js"))
        && ctx.raw.contains("async function pullFromCloudZkEnvelope")
    {
        let start = ctx
            .raw
            .find("async function pullFromCloudZkEnvelope")
            .unwrap_or(0);
        let end = ctx.raw[start..]
            .find("async function pushToCloudZkEnvelope")
            .map_or(ctx.raw.len(), |off| start + off);
        let pull_slice = &ctx.raw[start..end];
        if !pull_slice.contains("forZkEnvelope") || !ctx.raw.contains("metabolic_cgm_stream") {
            emit(
                ctx,
                findings,
                "SYMMETRIC-ZK-PULL-AND-PILOT-SCHEMA-PARITY-R184-FC-001",
                Severity::Critical,
                "pullFromCloudZkEnvelope must pass { forZkEnvelope: true } and sequester metabolic_cgm_stream + medication_supplement_adherence",
            );
            return true;
        }
    }
    if ctx
        .norm
        .ends_with("templates/consumer/reports/generate.html")
        && ctx.raw.contains("new Blob(['FreshCredit Report '")
    {
        emit(
            ctx,
            findings,
            "DID-ZK-REPORT-TILE-CLASSIFICATION-AND-VECTOR-PRINT-R184-FC-003",
            Severity::Medium,
            "generate.html must not ship a corrupt ASCII PDF blob stub; use detail.html @media print",
        );
        return true;
    }
    false
}

fn check_rust_r184(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx
        .norm
        .ends_with("plaid/handlers/finalization/accounts.rs")
        || ctx.norm.ends_with("uspto/handlers/finalize.rs")
        || ctx
            .norm
            .ends_with("publications/handlers/finalization/orcid.rs")
        || ctx.norm.ends_with("consumer/actions/staging.rs")
        || ctx.norm.contains("r184_fc/bespoke_finalize.rs"))
        && (prod.contains("fn record_approved_financial_data")
            || prod.contains("fn commit_orcid_finalize_state")
            || prod.contains("fn handoff_approved_credit_report_to_vault")
            || prod.contains("mirror_approved_claims_to_ip_tables"))
        && !prod.contains("is_user_did_zk_custody")
    {
        emit(
            ctx,
            findings,
            "BESPOKE-FINALIZER-DID-ZK-BLINDNESS-R184-FC-002",
            Severity::Critical,
            "Bespoke staging finalizers and vault handoffs must enforce is_user_did_zk_custody",
        );
        return;
    }
    if (ctx.norm.ends_with("consumer/reports/sources.rs")
        || ctx.norm.contains("r184_fc/report_sources.rs"))
        && prod.contains("fn count_approved_records_by_tile")
        && (!prod.contains("financial_tile_from_record") || !prod.contains("(DID-ZK sealed)"))
    {
        emit(
            ctx,
            findings,
            "DID-ZK-REPORT-TILE-CLASSIFICATION-AND-VECTOR-PRINT-R184-FC-003",
            Severity::High,
            "count_approved_records_by_tile must classify DID-ZK sealed financial and credit_report records without collapsing tiles",
        );
        return;
    }
    if (ctx
        .norm
        .ends_with("apps/product/api/src/routes/archives.rs")
        || ctx.norm.contains("r184_fc/archives.rs"))
        && prod.contains("fn upload_archive_chunk")
        && (!prod.contains("manifest_stripe")
            || !prod.contains("chunk_sizes")
            || !prod.contains("sweep_abandoned_uploads"))
    {
        emit(
            ctx,
            findings,
            "STRIPED-CAS-CHUNK-MANIFEST-AND-ABANDONED-GC-R184-FC-004",
            Severity::High,
            "archives.rs must serialize manifest updates via manifest_stripe, track O(1) chunk_sizes, and sweep abandoned uploads",
        );
        return;
    }
    if (ctx.norm.ends_with("adapters/src/db/outbox/mod.rs")
        || ctx.norm.contains("r184_fc/outbox.rs"))
        && prod.contains("struct LibSqlOutboxRepo")
        && !prod.contains("fn prune_published_older_than")
    {
        emit(
            ctx,
            findings,
            "BOUNDED-OUTBOX-COMPACTION-AND-CACHED-TOKEN-R184-FC-005",
            Severity::High,
            "LibSqlOutboxRepo must expose bounded prune_published_older_than compaction",
        );
        return;
    }
    if (ctx.norm.ends_with("routes/database_token.rs")
        || ctx.norm.contains("r184_fc/database_token.rs"))
        && prod.contains("fn try_provision_turso_user_db")
        && (prod.contains("TursoPlatformClient::new")
            || !prod.contains("provision_browser_database_cached"))
    {
        emit(
            ctx,
            findings,
            "BOUNDED-OUTBOX-COMPACTION-AND-CACHED-TOKEN-R184-FC-005",
            Severity::Medium,
            "database_token.rs must route provisioning through UserDatabaseService::provision_browser_database_cached",
        );
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::Path;

    use crate::pallets::PalletKind;

    fn run_probe(rel: &str, src: &str) -> Vec<crate::findings::Finding> {
        let pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new(rel), src, &pallets)
    }

    #[test]
    fn test_r184_fc_rules_positive_and_negative() {
        let pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        let ctx = super::RoundScanCtx::new(
            Path::new("r184_fc/archives.rs"),
            "r184_fc/archives.rs",
            "pub async fn upload_archive_chunk() { let _ = 1; }\n",
            &pallets,
        )
        .expect("ctx");
        let mut ctx_findings = Vec::new();
        super::check_round184_fc_rules(&ctx, &mut ctx_findings);
        assert!(ctx_findings
            .iter()
            .any(|f| f.rule_code == "STRIPED-CAS-CHUNK-MANIFEST-AND-ABANDONED-GC-R184-FC-004"));

        assert!(run_probe(
            "r184_fc/libsql_browser.js",
            "async function pullFromCloudZkEnvelope() { getTableUserIdColumn(tbl); }\nasync function pushToCloudZkEnvelope() {}\n",
        )
        .iter()
        .any(|f| f.rule_code == "SYMMETRIC-ZK-PULL-AND-PILOT-SCHEMA-PARITY-R184-FC-001"));

        assert!(run_probe(
            "r184_fc/bespoke_finalize.rs",
            "pub(crate) async fn record_approved_financial_data() { let _ = 1; }\n",
        )
        .iter()
        .any(|f| f.rule_code == "BESPOKE-FINALIZER-DID-ZK-BLINDNESS-R184-FC-002"));

        assert!(run_probe(
            "r184_fc/report_sources.rs",
            "pub(crate) fn count_approved_records_by_tile() { let _ = financial_tile_from_label(\"x\"); }\n",
        )
        .iter()
        .any(|f| f.rule_code == "DID-ZK-REPORT-TILE-CLASSIFICATION-AND-VECTOR-PRINT-R184-FC-003"));

        assert!(run_probe(
            "r184_fc/archives.rs",
            "pub async fn upload_archive_chunk() { let _ = 1; }\n",
        )
        .iter()
        .any(|f| f.rule_code == "STRIPED-CAS-CHUNK-MANIFEST-AND-ABANDONED-GC-R184-FC-004"));

        assert!(run_probe(
            "r184_fc/database_token.rs",
            "async fn try_provision_turso_user_db() { let _ = TursoPlatformClient::new(); }\n",
        )
        .iter()
        .any(|f| f.rule_code == "BOUNDED-OUTBOX-COMPACTION-AND-CACHED-TOKEN-R184-FC-005"));

        assert!(run_probe(
            "r184_fc/database_token.rs",
            "async fn try_provision_turso_user_db() { state.user_db_service.provision_browser_database_cached(); }\n",
        )
        .is_empty());
    }
}
