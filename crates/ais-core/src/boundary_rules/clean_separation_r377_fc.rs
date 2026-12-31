use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

fn check_r377_ios(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let is_vault = ctx
        .norm
        .ends_with("Capabilities/Storage/LibSqlVaultActor.swift")
        || ctx.norm.contains("r377_fc/LibSqlVaultActor.swift");
    if is_vault
        && ctx.raw.contains("func insertMediaAnalysisRow")
        && !ctx.raw.contains("raw_transcript")
    {
        findings.push(make_finding(
            "SOVEREIGN-RAW-CUSTODY-AND-EGRESS-PII-FIREWALL-R377-FC-003",
            Severity::Critical,
            "LibSqlVaultActor must preserve lossless raw_transcript alongside redacted_transcript",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if is_vault
        && ctx.raw.contains("func exportUnsyncedStatements")
        && !ctx.raw.contains("provArgs")
    {
        findings.push(make_finding(
            "ZERO-VEC-CHAR-PII-REDACTION-AND-MULTIROW-CDC-R377-FC-006",
            Severity::High,
            "exportUnsyncedStatements must compact rows into multi-row parameterized CDC inserts",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_r377_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("services/user_database.rs") || ctx.norm.contains("r377_fc/user_database.rs"))
        && prod.contains("fn active_platform_client")
        && prod.contains("self.platform_client\n            .as_ref()\n            .or(self.internal_platform_client.as_ref())")
    {
        findings.push(make_finding(
            "SHIGAKI-SRV-DEFAULT-VAULT-AND-ISOLATED-EXT-TURSO-R377-FC-001",
            Severity::Critical,
            "UserDatabaseService must default to internal self-hosted sqld unless external_turso is opted in",
            ctx.file.to_path_buf(), 1,
        ));
    }
    if (ctx.norm.ends_with("adapters/sqld-adapter/src/lib.rs")
        || ctx.norm.contains("r377_fc/sqld_adapter.rs"))
        && prod.contains("fn is_safe_sqld_namespace_id")
        && (prod.contains("ns.len() <= 64") || prod.contains("is_ascii_alphanumeric"))
    {
        findings.push(make_finding(
            "SQLD-NAMESPACE-RFC1123-63-COREDNS-PARITY-R377-FC-002",
            Severity::Critical,
            "sqld namespace IDs must enforce lowercase [a-z0-9_-] and len <= 63 matching self-hosted CoreDNS",
            ctx.file.to_path_buf(), 1,
        ));
    }
    if (ctx.norm.ends_with("ingestion_lego/pii_and_stubs.rs")
        || ctx.norm.contains("r377_fc/pii_and_stubs.rs"))
        && super::extract_all_rust_fn_spans(prod, None, "declared_layer3_stub_adapters")
            .into_iter()
            .any(|b| b.contains("LicenseGatedStub") || b.contains("UnverifiedStubAdapter"))
    {
        findings.push(make_finding(
            "NO-STUB-PILOT-HARDWARE-ADAPTER-R377-FC-004",
            Severity::High,
            "All pilot hardware adapters must be active VerifiedFull transports with zero stubs",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("shared-wiring/src/conn_cache.rs")
        || ctx.norm.contains("r377_fc/conn_cache.rs"))
        && prod.contains("POOLED_HARDENED_CONNS")
        && prod.contains("const MAX_CACHED_DBS: usize = 128;")
    {
        findings.push(make_finding(
            "SHARDED-CONN-CACHE-640-NS-NO-PER-QUERY-RETAIN-R377-FC-005",
            Severity::High,
            "POOLED_HARDENED_CONNS must shard across 16 stripes with >= 640 DB capacity",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("ingestion_lego/pii_and_stubs.rs")
        || ctx.norm.contains("r377_fc/pii_and_stubs.rs"))
        && prod.contains("pub fn redact_pii_for_nlp")
        && prod.contains("let chars: Vec<char>")
    {
        findings.push(make_finding(
            "ZERO-VEC-CHAR-PII-REDACTION-AND-MULTIROW-CDC-R377-FC-006",
            Severity::High,
            "redact_pii_for_nlp must scan UTF-8 byte slices without allocating Vec<char>",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

pub(super) fn check_round377_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
        || ctx.norm.ends_with("_tests.rs")
        || super::should_ignore_fc_path(&ctx.norm, false)
    {
        return;
    }
    check_r377_ios(ctx, findings);
    if let Some(prod) = ctx.rust_prod.as_deref() {
        check_r377_rust(ctx, prod, findings);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn test_r377_fc_rules() {
        let fc = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        let run = |rel: &str, src: &str| {
            let ctx = RoundScanCtx::new(Path::new(rel), rel, src, &fc).unwrap();
            let mut out = Vec::new();
            check_round377_fc_rules(&ctx, &mut out);
            out
        };
        assert!(!run(
            "r377_fc/sqld_adapter.rs",
            "pub fn is_safe_sqld_namespace_id(ns: &str) -> bool { ns.len() <= 64 }"
        )
        .is_empty());
        assert!(run(
            "r377_fc/sqld_adapter.rs",
            "pub fn is_safe_sqld_namespace_id(ns: &str) -> bool { ns.len() <= 63 }"
        )
        .is_empty());
        assert!(!run(
            "r377_fc/conn_cache.rs",
            "static POOLED_HARDENED_CONNS: u8 = 0; const MAX_CACHED_DBS: usize = 128;"
        )
        .is_empty());
        assert!(!run(
            "r377_fc/pii_and_stubs.rs",
            "pub fn redact_pii_for_nlp(s: &str) { let chars: Vec<char> = s.chars().collect(); }"
        )
        .is_empty());
        assert!(!run(
            "r377_fc/LibSqlVaultActor.swift",
            "func insertMediaAnalysisRow() { \"redacted_transcript\" }"
        )
        .is_empty());
        assert!(!run(
            "r377_fc/LibSqlVaultActor.swift",
            "func exportUnsyncedStatements() { return [] }"
        )
        .is_empty());
    }
}
