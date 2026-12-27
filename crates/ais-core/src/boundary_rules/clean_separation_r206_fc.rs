use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round206_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.norm.contains("/fixtures/")
        || ctx.norm.contains("canary_")
        || ctx.norm.contains("/tests/")
    {
        return;
    }
    if check_android_vision_r206(ctx, findings) || super::should_ignore_fc_path(&ctx.norm, false) {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if check_ais_and_staging_r206(ctx, prod, findings) {
        return;
    }
    check_keys_mem_and_apps_r206(ctx, prod, findings);
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_android_vision_r206(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) -> bool {
    let raw = ctx.raw;
    if (ctx.norm.ends_with("capabilities/vision/VisionService.kt")
        || ctx.norm.contains("r206_fc/VisionService.kt"))
        && raw.contains("fun decodeBase64Bitmap")
        && (!raw.contains("inJustDecodeBounds")
            || !raw.contains("inSampleSize")
            || !raw.contains("addOnCompleteListener"))
    {
        emit(
            ctx,
            findings,
            "CONSUMER-APPS-DEDUP-AND-ANDROID-VISION-SAFE-R206-FC-005",
            Severity::High,
            "VisionService.kt must downsample with inJustDecodeBounds/inSampleSize and recycle inside addOnCompleteListener",
        );
        return true;
    }
    false
}

fn check_ais_and_staging_r206(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) -> bool {
    if (ctx.norm.ends_with("crates/ais-core/src/risk.rs") || ctx.norm.contains("r206_fc/risk.rs"))
        && prod.contains("pub struct RiskAssessment")
        && !prod.contains("compute_structural_issue_id")
    {
        emit(
            ctx,
            findings,
            "AIS-WORKSPACE-ROOT-AND-STABLE-ID-R206-FC-001",
            Severity::High,
            "risk.rs must expose deterministic line-shift-invariant compute_structural_issue_id on RiskAssessment",
        );
        return true;
    }
    if (ctx.norm.ends_with("financial/ops/accounts.rs")
        || ctx.norm.contains("r206_fc/plaid_accounts.rs"))
        && prod.contains("fn mark_all_accounts_approved")
        && (!prod.contains("json_each(?1)") || prod.contains("join_all(approve_futs)"))
    {
        emit(
            ctx,
            findings,
            "STAGING-PLAID-ATOMIC-ACCOUNTS-AND-PURGE-R206-FC-002",
            Severity::Critical,
            "mark_all_accounts_approved must use atomic json_each UPDATE without concurrent single-key lost-update join_all",
        );
        return true;
    }
    if (ctx.norm.ends_with("financial/schema.rs") || ctx.norm.contains("r206_fc/plaid_schema.rs"))
        && super::extract_all_rust_fn_spans(prod, None, "get_approved_accounts_data")
            .iter()
            .any(|b| b.contains("get_account_statuses(") && b.contains("try_join_all"))
    {
        emit(
            ctx,
            findings,
            "STAGING-PLAID-ATOMIC-ACCOUNTS-AND-PURGE-R206-FC-002",
            Severity::High,
            "get_approved_accounts_data must reuse preloaded account_statuses instead of N+1 get_account_statuses",
        );
        return true;
    }
    false
}

fn check_keys_mem_and_apps_r206(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("services/staging_records.rs")
        || ctx.norm.contains("r206_fc/staging_records.rs"))
        && prod.contains("fn touch_api_key_last_used")
        && !prod.contains("TOUCH_DEBOUNCE")
    {
        emit(
            ctx,
            findings,
            "APIKEY-TOUCH-DEBOUNCE-AND-DATETIME-R206-FC-003",
            Severity::High,
            "touch_api_key_last_used must debounce per-key SQLite writes via bounded LRU TOUCH_DEBOUNCE",
        );
        return;
    }
    if (ctx.norm.ends_with("usecases/ab_testing.rs") || ctx.norm.contains("r206_fc/ab_testing.rs"))
        && prod.contains("pub struct AbTestingService")
        && !prod.contains("MAX_CACHED_AB_ALLOCATIONS")
    {
        emit(
            ctx,
            findings,
            "MEM-BOUNDED-SSO-SCIM-DP-AND-ABTEST-R206-FC-004",
            Severity::High,
            "AbTestingService::allocations must be bounded by LruCache (MAX_CACHED_AB_ALLOCATIONS)",
        );
        return;
    }
    if (ctx.norm.ends_with("consumer/pages/applications.rs")
        || ctx.norm.contains("r206_fc/applications.rs"))
        && prod.contains("fn load_consumer_applications")
        && !prod.contains("prefetch_application_caches")
    {
        emit(
            ctx,
            findings,
            "CONSUMER-APPS-DEDUP-AND-ANDROID-VISION-SAFE-R206-FC-005",
            Severity::High,
            "load_consumer_applications must deduplicate offer and settlement lookups via prefetch_application_caches",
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
            check_round206_fc_rules(&ctx, &mut out);
        }
        out
    }

    #[test]
    fn test_r206_fc_rules_positive_and_negative() {
        assert!(run(
            "relocated/r206_fc/VisionService.kt",
            "fun decodeBase64Bitmap(s: String) {}\n"
        )
        .iter()
        .any(|f| f.rule_code == "CONSUMER-APPS-DEDUP-AND-ANDROID-VISION-SAFE-R206-FC-005"));
        assert!(run("relocated/r206_fc/VisionService.kt", "fun decodeBase64Bitmap() { inJustDecodeBounds; inSampleSize; addOnCompleteListener }\n")
            .iter().all(|f| !f.rule_code.contains("R206-FC")));

        assert!(run(
            "relocated/r206_fc/risk.rs",
            "pub struct RiskAssessment {}\n"
        )
        .iter()
        .any(|f| f.rule_code == "AIS-WORKSPACE-ROOT-AND-STABLE-ID-R206-FC-001"));
        assert!(run(
            "relocated/r206_fc/risk.rs",
            "pub struct RiskAssessment {} fn compute_structural_issue_id() {}\n"
        )
        .iter()
        .all(|f| !f.rule_code.contains("R206-FC")));

        assert!(run(
            "relocated/r206_fc/plaid_accounts.rs",
            "fn mark_all_accounts_approved() { join_all(approve_futs); }\n"
        )
        .iter()
        .any(|f| f.rule_code == "STAGING-PLAID-ATOMIC-ACCOUNTS-AND-PURGE-R206-FC-002"));
        assert!(run(
            "relocated/r206_fc/plaid_accounts.rs",
            "fn mark_all_accounts_approved() { \"json_each(?1)\" }\n"
        )
        .iter()
        .all(|f| !f.rule_code.contains("R206-FC")));

        assert!(run(
            "relocated/r206_fc/plaid_schema.rs",
            "fn get_approved_accounts_data() { get_account_statuses(); try_join_all(); }\n"
        )
        .iter()
        .any(|f| f.rule_code == "STAGING-PLAID-ATOMIC-ACCOUNTS-AND-PURGE-R206-FC-002"));

        assert!(run(
            "relocated/r206_fc/staging_records.rs",
            "fn touch_api_key_last_used() {}\n"
        )
        .iter()
        .any(|f| f.rule_code == "APIKEY-TOUCH-DEBOUNCE-AND-DATETIME-R206-FC-003"));
        assert!(run(
            "relocated/r206_fc/staging_records.rs",
            "fn touch_api_key_last_used() { TOUCH_DEBOUNCE }\n"
        )
        .iter()
        .all(|f| !f.rule_code.contains("R206-FC")));

        assert!(run(
            "relocated/r206_fc/ab_testing.rs",
            "pub struct AbTestingService {}\n"
        )
        .iter()
        .any(|f| f.rule_code == "MEM-BOUNDED-SSO-SCIM-DP-AND-ABTEST-R206-FC-004"));
        assert!(run(
            "relocated/r206_fc/ab_testing.rs",
            "pub struct AbTestingService {} const MAX_CACHED_AB_ALLOCATIONS: usize = 4096;\n"
        )
        .iter()
        .all(|f| !f.rule_code.contains("R206-FC")));

        assert!(run(
            "relocated/r206_fc/applications.rs",
            "fn load_consumer_applications() {}\n"
        )
        .iter()
        .any(|f| f.rule_code == "CONSUMER-APPS-DEDUP-AND-ANDROID-VISION-SAFE-R206-FC-005"));
        assert!(run(
            "relocated/r206_fc/applications.rs",
            "fn load_consumer_applications() { prefetch_application_caches(); }\n"
        )
        .iter()
        .all(|f| !f.rule_code.contains("R206-FC")));
    }
}
