use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

fn check_r380_rust(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    let f = ctx.file.to_path_buf();
    let n = &ctx.norm;
    if (n.ends_with("routes/turso_sync.rs") || n.contains("r380_fc/turso_sync.rs"))
        && (prod.contains("record_sync_batch_crud_integrity_ops(&state, &user_id, &statements)")
            || (prod.contains("dispatch_prehashed_batch_integrity_record")
                && !prod.contains("MAX_QUEUED_INTEGRITY_OPS"))
            || extract_all_rust_fn_spans(prod, None, "record_sync_crud_integrity_op")
                .into_iter()
                .any(|b| b.contains("to_jcs_canonical_json")))
    {
        findings.push(make_finding(
            "PREHASHED-32B-SYNC-INTEGRITY-QUEUE-R380-FC-001",
            Severity::Critical,
            "turso_sync must pre-hash sync batches to 32-byte digests with bounded queue before spawning",
            f.clone(), 1,
        ));
    }
    if (n.ends_with("credential_services/validation.rs") || n.contains("r380_fc/validation.rs"))
        && prod.contains("\"turso\" => validate_api_key_with_optional_url")
    {
        findings.push(make_finding(
            "TURSO-BYOK-STRICT-ORG-SLUG-VALIDATION-R380-FC-002",
            Severity::Critical,
            "validation.rs must validate 'turso' via strict validate_turso org-slug checker",
            f.clone(),
            1,
        ));
    }
    if (n.ends_with("routes/consumer/mod.rs") || n.contains("r380_fc/consumer_mod.rs"))
        && prod.contains("/settings/privacy")
        && !prod.contains("/settings/vault-residency")
    {
        findings.push(make_finding(
            "DUAL-ROLE-VAULT-RESIDENCY-SETTINGS-PARITY-R380-FC-004",
            Severity::High,
            "consumer router must expose /settings/vault-residency matching provider parity",
            f.clone(),
            1,
        ));
    }
    if (n.ends_with("routes/provider/mod.rs") || n.contains("r380_fc/provider_mod.rs"))
        && prod.contains("/settings/organization")
        && !prod.contains("/settings/vault-residency")
    {
        findings.push(make_finding(
            "DUAL-ROLE-VAULT-RESIDENCY-SETTINGS-PARITY-R380-FC-004",
            Severity::High,
            "provider router must expose /settings/vault-residency",
            f,
            1,
        ));
    }
}

fn check_r380_android(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let f = ctx.file.to_path_buf();
    let n = &ctx.norm;
    if (n.ends_with("vault/LocalVaultDatabase.kt") || n.contains("r380_fc/LocalVaultDatabase.kt"))
        && (!ctx.raw.contains("v_canonical_telemetry")
            || !ctx.raw.contains("CONFLICT_REPLACE")
            || ctx.raw.contains("connection_sync_state (user_id, source, cursor_token, status, updated_at) VALUES (?, ?, ?, 'synced', datetime('now')) ON CONFLICT"))
    {
        findings.push(make_finding(
            "ANDROID-VAULT-FK-PROVENANCE-AND-CANONICAL-VIEW-R380-FC-003",
            Severity::High,
            "LocalVaultDatabase.kt must define v_canonical_telemetry and use minSdk-26-safe CONFLICT_REPLACE",
            f.clone(), 1,
        ));
    }
    if (n.ends_with("home/BleGattManager.kt") || n.contains("r380_fc/BleGattManager.kt"))
        && ctx.raw.contains("fun decodeExtendedPilotFrame")
        && !ctx.raw.contains("BP_MEASUREMENT_CHAR")
    {
        findings.push(make_finding(
            "ANDROID-VAULT-FK-PROVENANCE-AND-CANONICAL-VIEW-R380-FC-003",
            Severity::High,
            "BleGattManager.kt must hoist static UUID constants instead of per-packet allocation",
            f,
            1,
        ));
    }
}

pub(super) fn check_round380_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
        || ctx.norm.ends_with("_tests.rs")
        || super::should_ignore_fc_path(&ctx.norm, false)
    {
        return;
    }
    check_r380_android(ctx, findings);
    if let Some(prod) = ctx.rust_prod.as_deref() {
        check_r380_rust(ctx, prod, findings);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn test_r380_fc_rules() {
        let fc = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        let run = |rel: &str, src: &str| {
            let ctx = RoundScanCtx::new(Path::new(rel), rel, src, &fc).unwrap();
            let mut out = Vec::new();
            check_round380_fc_rules(&ctx, &mut out);
            out
        };
        assert!(!run(
            "r380_fc/turso_sync.rs",
            "fn x() { record_sync_batch_crud_integrity_ops(&state, &user_id, &statements); }"
        )
        .is_empty());
        assert!(!run(
            "r380_fc/validation.rs",
            "match s { \"turso\" => validate_api_key_with_optional_url(f, s, n) }"
        )
        .is_empty());
        assert!(!run(
            "r380_fc/LocalVaultDatabase.kt",
            "class LocalVaultDatabase {}"
        )
        .is_empty());
        assert!(!run(
            "r380_fc/consumer_mod.rs",
            ".route(\"/settings/privacy\", post(a))"
        )
        .is_empty());
        assert!(run(
            "r380_fc/validation.rs",
            "match s { \"turso\" => validate_turso(f, s, n) }"
        )
        .is_empty());
    }
}
