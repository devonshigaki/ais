use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

fn check_r381_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    let (f, n) = (&ctx.file, &ctx.norm);
    let mut emit = |code, sev, msg| {
        findings.push(make_finding(code, sev, msg, f.to_path_buf(), 1));
    };
    if (n.ends_with("routes/turso_sync.rs") || n.contains("r381_fc/turso_sync.rs"))
        && prod.contains("parse_hrana_http_response_inner")
        && (!prod.contains("HRANA_STATEMENT_ERROR")
            || !prod.contains("integrity_group_commit_sender"))
    {
        emit(
            "HRANA-SUBERROR-FAIL-CLOSED-AND-RESULTS0-BIJECTION-R381-FC-002",
            Severity::Critical,
            "turso_sync must reject Hrana HTTP-200 sub-errors and use group commit",
        );
    }
    if (n.ends_with("services/user_vault.rs") || n.contains("r381_fc/user_vault.rs"))
        && prod.contains("execute_api_gdpr_erasure")
        && (!prod.contains("resolve_external_turso_writer_for_user")
            || !prod.contains("decrypt_pii_from_string_with_explicit_key"))
    {
        emit(
            "THREE-SURFACE-VAULT-ROUTING-GDPR-AND-ISO7812-PAN-R381-FC-004",
            Severity::Critical,
            "UserVaultWriter must honor external Turso BYOK via stateless decrypt",
        );
    }
    if (n.ends_with("mcp/src/db/personal_vault.rs") || n.contains("r381_fc/personal_vault.rs"))
        && prod.contains("resolve_owner_vault_db")
        && (!prod.contains("shared_wiring::pii_redact::redact_ascii_pii_egress")
            || !prod.contains("PROVIDER_TURSO_BYOK_REQUIRED"))
    {
        emit(
            "THREE-SURFACE-VAULT-ROUTING-GDPR-AND-ISO7812-PAN-R381-FC-004",
            Severity::Critical,
            "MCP personal_vault must use ISO-7812 PII scrubber and fail closed",
        );
    }
    if (n.ends_with("middleware/csrf.rs") || n.contains("r381_fc/csrf.rs"))
        && prod.contains("pub struct CsrfManager")
        && (prod.contains("by_remaining.sort_unstable_by_key") || !prod.contains("lru::LruCache"))
    {
        emit(
            "CSRF-SHARDED-LRU-INTEGRITY-GROUP-COMMIT-AND-SHARED-TLS-R381-FC-005",
            Severity::High,
            "CsrfManager must use sharded O(1) LruCache",
        );
    }
    if (n.ends_with("shared-wiring/src/conn_cache.rs")
        || n.contains("r381_fc/shared_wiring_lib.rs"))
        && prod.contains("pub(crate) fn shared_http1_libsql_connector")
        && !prod.contains("OnceLock")
    {
        emit(
            "CSRF-SHARDED-LRU-INTEGRITY-GROUP-COMMIT-AND-SHARED-TLS-R381-FC-005",
            Severity::High,
            "shared-wiring must reuse OnceLock HttpsConnector",
        );
    }
    if (n.ends_with("routes/archives.rs") || n.contains("r381_fc/archives.rs"))
        && prod.contains("async fn finalize_archive_inner")
        && (!prod.contains("MAX_USER_BLINDED_STORAGE_BYTES") || !prod.contains("idempotent_replay"))
    {
        emit(
            "ARCHIVE-FINALIZE-STRIPE-IDEMPOTENCY-AND-BLINDED-QUOTA-R381-FC-006",
            Severity::High,
            "archives.rs must serialize finalize and cap blinded storage",
        );
    }
}

fn check_r381_config_and_mobile(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let (f, n) = (&ctx.file, &ctx.norm);
    let mut emit = |code, sev, msg| {
        findings.push(make_finding(code, sev, msg, f.to_path_buf(), 1));
    };
    if (n.ends_with("cloudbuild/cloudbuild.yaml") || n.contains("r381_fc/cloudbuild.yaml"))
        && ctx.raw.contains("LIBSQL_ADMIN_URL=${_LIBSQL_ADMIN_URL}")
        && (!ctx
            .raw
            .contains("LIBSQL_ADMIN_TOKEN=LIBSQL_ADMIN_TOKEN:latest")
            || !ctx
                .raw
                .contains("LIBSQL_JWT_SIGNING_KEY=LIBSQL_JWT_SIGNING_KEY:latest"))
    {
        emit(
            "CLOUDBUILD-SQLD-JWT-AND-STATELESS-CRED-VAULT-KEY-R381-FC-001",
            Severity::Critical,
            "cloudbuild.yaml must mount sqld admin and JWT signing secrets",
        );
    }
    if (n.ends_with("Storage/LibSqlVaultActor.swift")
        || n.contains("r381_fc/LibSqlVaultActor.swift"))
        && ctx.raw.contains("func exportUnsyncedStatements")
        && !ctx.raw.contains("cloud_cdc_tombstone_ms")
    {
        emit(
            "CDC-TOMBSTONE-CURSOR-AND-ANDROID-CANONICAL-DEDUP-R381-FC-003",
            Severity::High,
            "LibSqlVaultActor must export post-ack tombstones",
        );
    }
    if (n.ends_with("vault/LocalVaultDatabase.kt") || n.contains("r381_fc/LocalVaultDatabase.kt"))
        && ctx.raw.contains("v_canonical_telemetry")
        && (!ctx.raw.contains("cloud_cdc_tombstone_ms") || !ctx.raw.contains("NOT EXISTS"))
    {
        emit(
            "CDC-TOMBSTONE-CURSOR-AND-ANDROID-CANONICAL-DEDUP-R381-FC-003",
            Severity::High,
            "LocalVaultDatabase.kt must export tombstones and dedup view",
        );
    }
}

pub(super) fn check_round381_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
        || ctx.norm.ends_with("_tests.rs")
        || super::should_ignore_fc_path(&ctx.norm, false)
    {
        return;
    }
    check_r381_config_and_mobile(ctx, findings);
    if let Some(prod) = ctx.rust_prod.as_deref() {
        check_r381_rust(ctx, prod, findings);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn test_r381_fc_rules() {
        let fc = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        let run = |rel: &str, src: &str| {
            let ctx = RoundScanCtx::new(Path::new(rel), rel, src, &fc).unwrap();
            let mut out = Vec::new();
            check_round381_fc_rules(&ctx, &mut out);
            out
        };
        assert!(!run(
            "r381_fc/turso_sync.rs",
            "async fn parse_hrana_http_response_inner() {}"
        )
        .is_empty());
        assert!(!run(
            "r381_fc/csrf.rs",
            "pub struct CsrfManager {} fn g() { by_remaining.sort_unstable_by_key(|x| x); }"
        )
        .is_empty());
        assert!(!run(
            "r381_fc/cloudbuild.yaml",
            "env: LIBSQL_ADMIN_URL=${_LIBSQL_ADMIN_URL}"
        )
        .is_empty());
        assert!(!run(
            "r381_fc/LibSqlVaultActor.swift",
            "func exportUnsyncedStatements() {}"
        )
        .is_empty());
        assert!(!run(
            "r381_fc/LocalVaultDatabase.kt",
            "CREATE VIEW v_canonical_telemetry AS SELECT 1"
        )
        .is_empty());
        assert!(run(
            "r381_fc/csrf.rs",
            "pub struct CsrfManager { s: lru::LruCache<String, usize> }"
        )
        .is_empty());
    }
}
