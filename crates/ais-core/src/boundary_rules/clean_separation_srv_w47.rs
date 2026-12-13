use super::{
    extract_all_rust_fn_spans, extract_all_rust_fn_spans_with_1hop_helpers, make_finding,
    parse_yaml_docs, RoundScanCtx,
};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_srv_w47_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/ais-cli/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
        || ctx.norm.contains("node_modules/")
        || ctx.norm.contains("/target/")
    {
        return;
    }

    let is_srv =
        ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core);
    let is_agents =
        ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core);
    let is_fc =
        ctx.pallets.contains(&PalletKind::FreshCredit) || ctx.pallets.contains(&PalletKind::Core);

    if is_srv || is_agents || is_fc {
        check_sqld_cli_enable_namespaces_w47(ctx, findings);
    }
    if is_srv {
        check_systemd_vault_unseal_and_unlock_w47(ctx, findings);
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if is_srv {
        check_promoter_manifest_and_pagination_w47(ctx, prod, findings);
    }
}

fn container_lacks_enable_namespaces(c: &serde_yaml::Value) -> bool {
    let img = c["image"].as_str().unwrap_or("");
    let cmd_has_sqld = c["command"]
        .as_sequence()
        .is_some_and(|seq| seq.iter().any(|v| v.as_str() == Some("/bin/sqld")));
    if !img.contains("libsql-server") && !cmd_has_sqld {
        return false;
    }
    let env_enables_ns = c["env"].as_sequence().is_some_and(|env| {
        env.iter().any(|e| {
            e["name"].as_str() == Some("SQLD_ENABLE_NAMESPACES")
                && e["value"].as_str() == Some("true")
        })
    });
    if !env_enables_ns {
        return false;
    }
    let has_cli_flag = c["args"]
        .as_sequence()
        .into_iter()
        .flatten()
        .chain(c["command"].as_sequence().into_iter().flatten())
        .any(|v| {
            v.as_str()
                .is_some_and(|s| s.contains("--enable-namespaces"))
        });
    !has_cli_flag
}

fn check_sqld_cli_enable_namespaces_w47(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("infra/k8s/04-libsql.yaml")
        || ctx.norm.ends_with("infra/k8s/05-core-beta.yaml")
        || ctx.norm.ends_with("cloud-run/libsql-service.yaml")
        || ctx.norm.contains("w47/libsql.yaml")
    {
        for doc in parse_yaml_docs(ctx.raw) {
            let Some(containers) = doc["spec"]["template"]["spec"]["containers"].as_sequence()
            else {
                continue;
            };
            if containers.iter().any(container_lacks_enable_namespaces) {
                findings.push(make_finding(
                    "SQLD-CLI-ENABLE-NAMESPACES-FLAG-PARITY-001",
                    Severity::Critical,
                    "sqld 0.24.33 ignores SQLD_ENABLE_NAMESPACES env; manifests enabling multi-tenancy must pass --enable-namespaces in args/command",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
        return;
    }

    if (ctx.norm == "infra/selfhost/docker-compose.yml"
        || ctx.norm.contains("w47/docker-compose.yml"))
        && ctx.raw.contains("SQLD_ENABLE_NAMESPACES")
        && !ctx.raw.contains("--enable-namespaces")
    {
        findings.push(make_finding(
            "SQLD-CLI-ENABLE-NAMESPACES-FLAG-PARITY-001",
            Severity::Critical,
            "infra/selfhost/docker-compose.yml zaplit-libsql must pass --enable-namespaces in command",
            ctx.file.to_path_buf(),
            1,
        ));
        return;
    }

    if (ctx.norm == "infra/gcp-libsql-standby/Dockerfile"
        || ctx.norm.contains("w47/sqld.Dockerfile"))
        && ctx.raw.contains("libsql-server")
        && !ctx.raw.contains("--enable-namespaces")
    {
        findings.push(make_finding(
            "SQLD-CLI-ENABLE-NAMESPACES-FLAG-PARITY-001",
            Severity::Critical,
            "infra/gcp-libsql-standby/Dockerfile must declare CMD [\"--enable-namespaces\"] so hydrated Cloud Run sqld serves multi-tenant namespaces",
            ctx.file.to_path_buf(),
            1,
        ));
        return;
    }

    if (ctx.norm.ends_with("infra/terraform/stacks/gcp/main.tf")
        || ctx.norm.contains("w47/fc_gcp_main.tf"))
        && ctx.raw.contains("module \"service_libsql\"")
    {
        if let Some(blk) = ctx
            .raw
            .split("module \"service_libsql\"")
            .nth(1)
            .and_then(|s| s.split("\n}\n").next())
        {
            if blk.contains("SQLD_ENABLE_NAMESPACES") && !blk.contains("--enable-namespaces") {
                findings.push(make_finding(
                    "SQLD-CLI-ENABLE-NAMESPACES-FLAG-PARITY-001",
                    Severity::Critical,
                    "infra/terraform/stacks/gcp/main.tf module \"service_libsql\" must pass args = [\"--enable-namespaces\"] when SQLD_ENABLE_NAMESPACES is set",
                    ctx.file.to_path_buf(),
                    1,
                ));
            }
        }
    }
}

fn check_systemd_vault_unseal_and_unlock_w47(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx
        .norm
        .ends_with("infra/systemd/sovereign-vault-unseal.service")
        || ctx.norm.contains("w47/sovereign-vault-unseal.service")
    {
        if ctx.raw.contains("Requires=k3s.service")
            || !ctx.raw.contains("Requisite=k3s.service")
            || !ctx
                .raw
                .contains("ConditionPathIsMountPoint=/srv/samsung_raid0")
        {
            findings.push(make_finding(
                "SRV-SYSTEMD-VAULT-UNSEAL-REQUISITE-AND-NO-SHUTDOWN-CYCLE-001",
                Severity::High,
                "sovereign-vault-unseal.service must use Requisite=k3s.service and ConditionPathIsMountPoint=/srv/samsung_raid0 (never Requires=k3s.service)",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        return;
    }

    if ctx
        .norm
        .ends_with("infra/systemd/sovereign-chassis-unlock.service")
        || ctx.norm.contains("w47/sovereign-chassis-unlock.service")
    {
        let unit_sec = ctx.raw.split("[Service]").next().unwrap_or("");
        let has_cycle = unit_sec.contains("Conflicts=shutdown.target")
            || unit_sec
                .lines()
                .any(|l| l.trim_start().starts_with("Before=") && l.contains("shutdown.target"));
        if has_cycle {
            findings.push(make_finding(
                "SRV-SYSTEMD-VAULT-UNSEAL-REQUISITE-AND-NO-SHUTDOWN-CYCLE-001",
                Severity::High,
                "sovereign-chassis-unlock.service must not declare Conflicts=shutdown.target or Before=shutdown.target alongside Before=k3s.service (causes shutdown ordering cycle)",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }
}

fn check_promoter_manifest_and_pagination_w47(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if ctx.norm.ends_with("shigaki-gcp-promoter/src/gcp.rs")
        || ctx.norm.contains("w47/promoter_gcp.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "gcs_list_keys") {
            if !span.contains("matchGlob") || !span.contains("page_token.is_some()") {
                findings.push(make_finding(
                    "DR-PROMOTER-MANIFEST-BEFORE-HYDRATE-AND-FAILCLOSED-PAGINATION-001",
                    Severity::Critical,
                    "gcp::gcs_list_keys must filter with matchGlob and fail closed when page_token remains Some after pagination bound",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
        for span in extract_all_rust_fn_spans(prod, None, "unwrap_and_decrypt_latest") {
            if span.contains("if let Ok(by_ns)") || span.contains("if let Ok(z_by_ns)") {
                findings.push(make_finding(
                    "DR-PROMOTER-MANIFEST-BEFORE-HYDRATE-AND-FAILCLOSED-PAGINATION-001",
                    Severity::Critical,
                    "gcp::unwrap_and_decrypt_latest must propagate errors on namespace key listing instead of swallowing via if let Ok",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
        for span in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "promote_service") {
            let marker_pos = span.find("PROMOTION_MARKER_BLOB");
            let hydrate_pos = span.find("trigger_libsql_hydration");
            if let (Some(m_pos), Some(h_pos)) = (marker_pos, hydrate_pos) {
                if m_pos > h_pos {
                    findings.push(make_finding(
                        "DR-PROMOTER-MANIFEST-BEFORE-HYDRATE-AND-FAILCLOSED-PAGINATION-001",
                        Severity::Critical,
                        "gcp::promote_service must upload PROMOTION_MARKER_BLOB before calling trigger_libsql_hydration",
                        ctx.file.to_path_buf(),
                        1,
                    ));
                    return;
                }
            }
        }
        return;
    }

    if ctx.norm.ends_with("shigaki-gcp-promoter/src/cloud.rs")
        || ctx.norm.contains("w47/promoter_cloud.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "list_objects") {
            if span.contains("list-type=2")
                && (!span.contains("NextContinuationToken")
                    || !span.contains("cont_token.is_some()"))
            {
                findings.push(make_finding(
                    "DR-PROMOTER-MANIFEST-BEFORE-HYDRATE-AND-FAILCLOSED-PAGINATION-001",
                    Severity::Critical,
                    "AwsAdapter::list_objects must paginate NextContinuationToken and fail closed on overflow",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
        for span in
            extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "promote_provider_standby")
        {
            let swallows = span.contains("LIVE_WAL_ZAPLIT_SQLD_NS_PREFIX")
                && span.contains(".unwrap_or_default()");
            let ignored_marker =
                span.contains("let _ = adapter") && span.contains("PROMOTION_MARKER_BLOB");
            let wrong_order = match (
                span.find("PROMOTION_MARKER_BLOB"),
                span.find("hydrate_epoch"),
            ) {
                (Some(m), Some(h)) => m > h,
                _ => false,
            };
            if swallows || ignored_marker || wrong_order {
                findings.push(make_finding(
                    "DR-PROMOTER-MANIFEST-BEFORE-HYDRATE-AND-FAILCLOSED-PAGINATION-001",
                    Severity::Critical,
                    "cloud::promote_provider_standby must propagate list_objects errors and upload PROMOTION_MARKER_BLOB with ? before hydrate_epoch",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
        return;
    }

    if ctx.norm.ends_with("shigaki-gcp-promoter/src/azure.rs")
        || ctx.norm.contains("w47/promoter_azure.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "az_blob_list") {
            if !span.contains("marker.is_some()") {
                findings.push(make_finding(
                    "DR-PROMOTER-MANIFEST-BEFORE-HYDRATE-AND-FAILCLOSED-PAGINATION-001",
                    Severity::Critical,
                    "azure::az_blob_list must fail closed when NextMarker remains Some after MAX_PAGES",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
        return;
    }

    if ctx
        .norm
        .ends_with("shigaki-gcp-promoter/src/bin/hydrate_sqld.rs")
        || ctx.norm.contains("w47/hydrate_sqld.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "check_remote_promotion_marker") {
            if span.contains("marker_epoch > cfg.epoch")
                || !span.contains("marker_epoch != cfg.epoch")
            {
                findings.push(make_finding(
                    "DR-PROMOTER-MANIFEST-BEFORE-HYDRATE-AND-FAILCLOSED-PAGINATION-001",
                    Severity::Critical,
                    "hydrate_sqld::check_remote_promotion_marker must require exact marker_epoch == cfg.epoch",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
        for span in extract_all_rust_fn_spans(prod, None, "hydrate_standby") {
            if !span.contains("root_epoch_file") {
                findings.push(make_finding(
                    "DR-PROMOTER-MANIFEST-BEFORE-HYDRATE-AND-FAILCLOSED-PAGINATION-001",
                    Severity::Critical,
                    "hydrate_sqld::hydrate_standby must persist root .hydrated_epoch for non-default cluster roles",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn srv_w47_smoke() {
        let pallets = BTreeSet::from([
            PalletKind::Core,
            PalletKind::SovereignSrv,
            PalletKind::FreshCredit,
        ]);
        let mut out = Vec::new();
        for (rel, src) in [
            (
                "w47/sovereign-vault-unseal.service",
                "[Unit]\nRequires=k3s.service\n",
            ),
            (
                "w47/promoter_azure.rs",
                "async fn az_blob_list() { let _ = marker.is_some(); }\n",
            ),
        ] {
            let ctx = RoundScanCtx::new(Path::new(rel), rel, src, &pallets).unwrap();
            check_srv_w47_rules(&ctx, &mut out);
        }
        assert!(!out.is_empty());
    }
}
