use super::{
    extract_all_rust_fn_spans, extract_all_rust_fn_spans_with_1hop_helpers, make_finding,
    RoundScanCtx,
};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round138_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/ais-cli/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
        || ctx.norm.contains("node_modules/")
        || ctx.norm.contains("/target/")
        || ctx.norm.ends_with(".md")
        || ctx.norm.contains("/docs/")
        || ctx.norm.starts_with("docs/")
    {
        return;
    }

    let is_agents =
        ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core);
    let is_fc =
        ctx.pallets.contains(&PalletKind::FreshCredit) || ctx.pallets.contains(&PalletKind::Core);
    let is_core = ctx.pallets.contains(&PalletKind::Core);

    if is_core
        && (ctx.norm == "gcp-deployment/cloudrun/main.tf"
            || ctx.norm.contains("r138/zaplit_main.tf"))
    {
        check_zaplit_tf_lifecycle_r138(ctx, findings);
        return;
    }

    if is_fc
        && (ctx.norm.ends_with("scripts/sync-foundations.sh")
            || ctx.norm.contains("r138/sync-foundations.sh"))
    {
        if ctx.raw.contains("verify_proto_lockfile_parity")
            && !ctx.raw.contains("status --porcelain")
        {
            findings.push(make_finding(
                "FOUNDATION-SYNC-CLEAN-WORKTREE-AND-PROTOCOL-NS-URL-001",
                Severity::High,
                "scripts/sync-foundations.sh must inspect git status --porcelain in PROTO_DIR so dirty freshprotocol edits never pass lockfile parity silently",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if is_agents
        && (ctx.norm.ends_with("crm_analytics.rs") || ctx.norm.contains("r138/crm_analytics.rs"))
    {
        check_apollo_split_and_honest_patch_r138(ctx, prod, findings);
        return;
    }

    if (is_fc || is_core)
        && (ctx.norm.ends_with("libsql-common/src/cached_factory.rs")
            || ctx.norm.contains("r138/cached_factory.rs"))
    {
        for span in extract_all_rust_fn_spans(prod, None, "try_split_sqld_namespace_url") {
            let checks_admin_port =
                span.contains("ends_with(\":8081\")") || span.contains("port() == Some(8081)");
            if !checks_admin_port || !span.contains("is_valid_sqld_namespace_slug") {
                findings.push(make_finding(
                    "FOUNDATION-SYNC-CLEAN-WORKTREE-AND-PROTOCOL-NS-URL-001",
                    Severity::Critical,
                    "freshprotocol cached_factory::try_split_sqld_namespace_url must reject :8081 admin port and validate RFC-1123 sqld namespace slugs",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
        if !prod.contains("try_split_sqld_namespace_url") {
            findings.push(make_finding(
                "FOUNDATION-SYNC-CLEAN-WORKTREE-AND-PROTOCOL-NS-URL-001",
                Severity::Critical,
                "freshprotocol cached_factory.rs must expose validated try_split_sqld_namespace_url",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }
}

fn check_zaplit_tf_lifecycle_r138(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.raw.contains(":latest")
        && (!ctx.raw.contains("ignore_changes")
            || !ctx.raw.contains("template[0].spec[0].containers[0].image")
            || !ctx.raw.contains("client.knative.dev/user-image"))
    {
        findings.push(make_finding(
            "APOLLO-SPLIT-FETCH-APPLY-AND-ZAPLIT-TF-LIFECYCLE-001",
            Severity::High,
            "zaplit/gcp-deployment/cloudrun/main.tf :latest Cloud Run resources must declare lifecycle { ignore_changes = [template[0].spec[0].containers[0].image, ...] }",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_apollo_split_and_honest_patch_r138(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for span in extract_all_rust_fn_spans(prod, None, "fetch_apollo_person_match") {
        if span.contains(".patch(") || span.contains("/rest/people/") {
            findings.push(make_finding(
                "APOLLO-SPLIT-FETCH-APPLY-AND-ZAPLIT-TF-LIFECYCLE-001",
                Severity::Critical,
                "crm_analytics::fetch_apollo_person_match must remain a pure Apollo lookup without Twenty CRM PATCH writes",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
    for span in extract_all_rust_fn_spans_with_1hop_helpers(
        prod,
        None,
        "enrich_unscored_twenty_person_via_apollo",
    ) {
        if !span.contains("fetch_apollo_person_match")
            || !span.contains("apply_apollo_person_match_to_crm")
        {
            findings.push(make_finding(
                "APOLLO-SPLIT-FETCH-APPLY-AND-ZAPLIT-TF-LIFECYCLE-001",
                Severity::Critical,
                "enrich_unscored_twenty_person_via_apollo must compose fetch_apollo_person_match + apply_apollo_person_match_to_crm",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
    for span in extract_all_rust_fn_spans(prod, None, "enrich_flagged_twenty_person") {
        if !span.contains("patched_ok") || span.contains("return (true,") {
            findings.push(make_finding(
                "APOLLO-SPLIT-FETCH-APPLY-AND-ZAPLIT-TF-LIFECYCLE-001",
                Severity::Critical,
                "enrich_flagged_twenty_person must distinguish HTTP 2xx CRM PATCH success from Apollo credit expenditure",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn round138_smoke() {
        let pallets = BTreeSet::from([
            PalletKind::Core,
            PalletKind::Agents,
            PalletKind::FreshCredit,
        ]);
        let mut out = Vec::new();
        for (rel, src) in [
            ("r138/crm_analytics.rs", "pub async fn fetch_apollo_person_match() { let _ = client.patch(u).send().await; }\n"),
            ("r138/zaplit_main.tf", "resource \"google_cloud_run_service\" \"z\" { image = \"gcr.io/p/a:latest\" }\n"),
        ] {
            let ctx = RoundScanCtx::new(Path::new(rel), rel, src, &pallets).unwrap();
            check_round138_rules(&ctx, &mut out);
        }
        assert_eq!(out.len(), 2);
    }
}
