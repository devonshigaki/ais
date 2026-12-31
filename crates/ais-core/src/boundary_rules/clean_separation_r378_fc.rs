use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

fn check_r378_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("credential_services.rs")
        || ctx.norm.contains("r378_fc/credential_services.rs"))
        && prod.contains("pub const VAULT_CREDENTIAL_SERVICES")
        && !prod.contains("\"turso\"")
    {
        findings.push(make_finding(
            "PROVIDER-TURSO-BYOK-BILLING-ISOLATION-R378-FC-001",
            Severity::Critical,
            "Provider Credential Hub must include 'turso' BYOK so providers pay for their own external Turso accounts",
            ctx.file.to_path_buf(), 1,
        ));
    }
    if (ctx.norm.ends_with("migrations/unified_schema.sql")
        || ctx.norm.contains("r378_fc/unified_schema.sql"))
        && ctx
            .raw
            .contains("vault_provider TEXT DEFAULT 'external_turso'")
    {
        findings.push(make_finding(
            "DEFAULT-VAULT-PROVIDER-INTERNAL-SQLD-R378-FC-002",
            Severity::Critical,
            "user_profile.vault_provider must default to 'internal' (self-hosted sqld) in unified_schema.sql",
            ctx.file.to_path_buf(), 1,
        ));
    }
    if (ctx.norm.ends_with("ingestion_lego/compression.rs")
        || ctx.norm.contains("r378_fc/compression.rs"))
        && prod.contains("pub fn encode_delta_zigzag_varint")
        && !prod.contains("decode_delta_zigzag_varint")
    {
        findings.push(make_finding(
            "PRE-AEAD-LOSSLESS-DELTA-ZSTD-COMPRESS-R378-FC-003",
            Severity::High,
            "Pre-AEAD lossless delta codec must provide bijective encode/decode round-trip",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("ingestion_lego/hardware_adapters.rs")
        || ctx.norm.contains("r378_fc/hardware_adapters.rs"))
        && extract_all_rust_fn_spans(prod, None, "muse_init_commands_for_mode")
            .into_iter()
            .any(|b| b.contains("PassiveCoSubscriber => &[\"h\""))
    {
        findings.push(make_finding(
            "BLE-COSTREAM-NO-HALT-ON-SHARED-PERIPHERAL-R378-FC-004",
            Severity::High,
            "BLE PassiveCoSubscriber mode must emit zero halt/reset commands when vendor app holds link",
            ctx.file.to_path_buf(), 1,
        ));
    }
    if (ctx.norm.ends_with("ingestion_lego/hardware_adapters.rs")
        || ctx.norm.contains("r378_fc/hardware_adapters.rs"))
        && extract_all_rust_fn_spans(prod, None, "poll_or_stream")
            .into_iter()
            .any(|b| !b.contains("Ok(PollOrStreamBatch"))
    {
        findings.push(make_finding(
            "NO-UNCONDITIONAL-ERR-DIRECT-INGEST-ADAPTER-R378-FC-005",
            Severity::Critical,
            "DirectPilotSensorAdapter::poll_or_stream must return structured Ok(PollOrStreamBatch) rather than stub Err",
            ctx.file.to_path_buf(), 1,
        ));
    }
    if (ctx.norm.ends_with("services/vault_backup.rs")
        || ctx.norm.contains("r378_fc/vault_backup.rs"))
        && prod.contains("pub async fn export_vault_backup")
        && !prod.contains("VAULT_BACKUP_SEMAPHORE")
    {
        findings.push(make_finding(
            "VAULT-BACKUP-SEMAPHORE-AND-OUTBOX-SCHEMA-R378-FC-006",
            Severity::High,
            "vault_backup::export_vault_backup must bound concurrent 200 MB buffers via VAULT_BACKUP_SEMAPHORE",
            ctx.file.to_path_buf(), 1,
        ));
    }
}

pub(super) fn check_round378_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
        || ctx.norm.ends_with("_tests.rs")
        || super::should_ignore_fc_path(&ctx.norm, false)
    {
        return;
    }
    if let Some(prod) = ctx.rust_prod.as_deref() {
        check_r378_rust(ctx, prod, findings);
    } else if ctx.norm.ends_with("migrations/unified_schema.sql")
        && ctx
            .raw
            .contains("vault_provider TEXT DEFAULT 'external_turso'")
    {
        findings.push(make_finding(
            "DEFAULT-VAULT-PROVIDER-INTERNAL-SQLD-R378-FC-002",
            Severity::Critical,
            "user_profile.vault_provider must default to 'internal' (self-hosted sqld) in unified_schema.sql",
            ctx.file.to_path_buf(), 1,
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn test_r378_fc_rules() {
        let fc = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        let run = |rel: &str, src: &str| {
            let ctx = RoundScanCtx::new(Path::new(rel), rel, src, &fc).unwrap();
            let mut out = Vec::new();
            check_round378_fc_rules(&ctx, &mut out);
            out
        };
        assert!(!run(
            "r378_fc/credential_services.rs",
            "pub const VAULT_CREDENTIAL_SERVICES: &[&str] = &[\"plaid\"];"
        )
        .is_empty());
        assert!(run(
            "r378_fc/credential_services.rs",
            "pub const VAULT_CREDENTIAL_SERVICES: &[&str] = &[\"plaid\", \"turso\"];"
        )
        .is_empty());
        assert!(!run(
            "migrations/unified_schema.sql",
            "vault_provider TEXT DEFAULT 'external_turso'"
        )
        .is_empty());
        assert!(run(
            "migrations/unified_schema.sql",
            "vault_provider TEXT DEFAULT 'internal'"
        )
        .is_empty());
        assert!(!run(
            "r378_fc/vault_backup.rs",
            "pub async fn export_vault_backup() {}"
        )
        .is_empty());
        assert!(!run(
            "r378_fc/hardware_adapters.rs",
            "async fn poll_or_stream() { Err(1) }"
        )
        .is_empty());
    }
}
