use super::{extract_all_rust_fn_spans, make_finding, parse_yaml_docs, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_srv_w42_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
        || ctx.norm.contains("node_modules/")
        || ctx.norm.contains("/target/")
    {
        return;
    }

    if (ctx.pallets.contains(&PalletKind::SovereignSrv)
        || ctx.pallets.contains(&PalletKind::Core)
        || ctx.pallets.contains(&PalletKind::Agents)
        || ctx.pallets.contains(&PalletKind::FreshCredit))
        && ctx.raw.contains("/v1/namespaces/")
    {
        check_sqld_admin_api_basic_auth_w42(ctx, findings);
    }

    if !ctx.pallets.contains(&PalletKind::SovereignSrv) {
        return;
    }

    if ctx.norm.ends_with("03-databases.yaml")
        || ctx.norm.ends_with("03-entity-databases.yaml")
        || ctx.norm.ends_with("04-libsql.yaml")
        || ctx.norm.ends_with("05-core-beta.yaml")
        || ctx.norm.contains("relocated/w42/03-databases.yaml")
        || ctx.norm.contains("relocated/w42/03-entity-databases.yaml")
        || ctx.norm.contains("relocated/w42/04-libsql.yaml")
    {
        check_storage_and_cgroup_yaml_w42(ctx, findings);
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    let is_srv_crates = ctx.norm.contains("crates/shigaki-srv/src/")
        || ctx.norm.contains("crates/shigaki-gcp-promoter/src/")
        || ctx.norm.contains("relocated/w42/");
    if !is_srv_crates {
        return;
    }

    check_crypto_env_secret_zeroizing_workspace_w42(ctx, prod, findings);
    check_cgroups_pg_memory_high_w42(ctx, prod, findings);
    check_promoter_multi_ns_and_pg_offset_w42(ctx, prod, findings);
}

fn check_sqld_admin_api_basic_auth_w42(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let haystack = ctx.rust_prod.as_deref().unwrap_or(ctx.raw);
    if !haystack.contains("/v1/namespaces/") {
        return;
    }
    let lines: Vec<&str> = haystack.lines().collect();
    for (idx, line) in lines.iter().enumerate() {
        if !line.contains("/v1/namespaces/") {
            continue;
        }
        // Skip Hrana user data-plane queries (which require Bearer JWT) and passive URL string checks/builders.
        if line.contains("/v2/pipeline")
            || line.contains("/v3/pipeline")
            || line.contains("/dump")
            || line.contains(".contains(\"/v1/namespaces/\")")
            || line.contains(".split(\"/v1/namespaces/\")")
        {
            continue;
        }
        let win_start = idx.saturating_sub(10);
        let mut win_end = (idx + 22).min(lines.len());
        for (offset, l) in lines[idx..win_end].iter().enumerate() {
            if offset > 0
                && (l.contains("/organizations/")
                    || l.trim_start().starts_with("fn ")
                    || l.trim_start().starts_with("pub fn ")
                    || l.trim_start().starts_with("async fn ")
                    || l.trim_start().starts_with("pub async fn "))
            {
                win_end = idx + offset;
                break;
            }
        }
        let window = lines[win_start..win_end].join("\n");
        if window.contains("/v2/pipeline") || window.contains("/v3/pipeline") {
            continue;
        }
        let is_admin_target = window.contains("/create")
            || window.contains("/stats")
            || window.contains("/config")
            || window.contains("/fork")
            || window.contains("/checkpoint")
            || window.contains(".delete(");
        let is_http_call = window.contains(".post(")
            || window.contains(".delete(")
            || window.contains(".patch(")
            || window.contains(".get(")
            || window.contains("fetch(");
        if !is_admin_target || !is_http_call {
            continue;
        }
        if window.contains(".bearer_auth(")
            || window.contains("Bearer ${")
            || window.contains("Bearer {}")
            || window.contains("\"Bearer ")
            || window.contains("'Bearer ")
        {
            findings.push(make_finding(
                "SQLD-ADMIN-API-BASIC-AUTH-CONTRACT-001",
                Severity::High,
                "Self-hosted sqld admin API (/v1/namespaces/) requires Authorization: Basic <LIBSQL_ADMIN_AUTH_KEY> per upstream libsql-server http/admin/mod.rs (never Bearer)",
                ctx.file.to_path_buf(),
                idx + 1,
            ));
            return;
        }
        if !haystack.contains("Basic ")
            && !haystack.contains("basic ")
            && !haystack.contains("attach_sqld_admin_auth")
            && !haystack.contains("format_sqld_admin_auth_header")
            && !haystack.contains("format_sqld_admin_basic_auth")
        {
            findings.push(make_finding(
                "SQLD-ADMIN-API-BASIC-AUTH-CONTRACT-001",
                Severity::High,
                "Self-hosted sqld admin API (/v1/namespaces/) requires Authorization: Basic <LIBSQL_ADMIN_AUTH_KEY> per upstream libsql-server http/admin/mod.rs",
                ctx.file.to_path_buf(),
                idx + 1,
            ));
            return;
        }
    }
}

fn parse_k8s_mem_mib_w42(raw: &str) -> Option<u32> {
    let v = raw.trim().trim_matches('"');
    if let Some(gi) = v.strip_suffix("Gi") {
        gi.parse::<u32>().ok().map(|n| n * 1024)
    } else if let Some(mi) = v.strip_suffix("Mi") {
        mi.parse::<u32>().ok()
    } else {
        None
    }
}
fn check_storage_and_cgroup_yaml_w42(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("03-databases.yaml")
        || ctx.norm.contains("relocated/w42/03-databases.yaml")
    {
        for line in ctx.raw.lines() {
            let t = line.trim();
            if let Some(val) = t
                .strip_prefix("archive_timeout")
                .and_then(|s| s.split('=').nth(1))
            {
                let secs_ok = val
                    .trim()
                    .strip_suffix('s')
                    .and_then(|n| n.trim().parse::<u32>().ok())
                    .is_some_and(|s| s >= 300)
                    || val
                        .trim()
                        .strip_suffix("min")
                        .and_then(|n| n.trim().parse::<u32>().ok())
                        .is_some_and(|m| m >= 5);
                if !secs_ok {
                    findings.push(make_finding(
                        "STORAGE-ENDURANCE-PG-ARCHIVE-SQLD-LOG-AND-PG-MEMHIGH-001",
                        Severity::High,
                        "03-databases.yaml archive_timeout must be >= 300s to prevent 16 MiB/min WAL segment write amplification on RAID-0 SSDs",
                        ctx.file.to_path_buf(),
                        1,
                    ));
                    return;
                }
            }
        }
    }

    if ctx.norm.ends_with("03-entity-databases.yaml")
        || ctx.norm.contains("relocated/w42/03-entity-databases.yaml")
    {
        for doc in parse_yaml_docs(ctx.raw) {
            if doc["kind"].as_str() != Some("Deployment")
                || doc["metadata"]["name"].as_str() != Some("entity-postgres")
            {
                continue;
            }
            for c in doc["spec"]["template"]["spec"]["containers"]
                .as_sequence()
                .into_iter()
                .flatten()
            {
                let mem_mib = c["resources"]["limits"]["memory"]
                    .as_str()
                    .and_then(parse_k8s_mem_mib_w42);
                if mem_mib.is_some_and(|m| m < 768) {
                    findings.push(make_finding(
                        "STORAGE-ENDURANCE-PG-ARCHIVE-SQLD-LOG-AND-PG-MEMHIGH-001",
                        Severity::High,
                        "03-entity-databases.yaml entity-postgres limits.memory must be >= 768Mi to eliminate cgroup v2 memory.max direct-reclaim stalls",
                        ctx.file.to_path_buf(),
                        1,
                    ));
                    return;
                }
            }
        }
    }

    if ctx.norm.ends_with("04-libsql.yaml")
        || ctx.norm.ends_with("05-core-beta.yaml")
        || ctx.norm.contains("relocated/w42/04-libsql.yaml")
    {
        for doc in parse_yaml_docs(ctx.raw) {
            if doc["kind"].as_str() != Some("Deployment") {
                continue;
            }
            for c in doc["spec"]["template"]["spec"]["containers"]
                .as_sequence()
                .into_iter()
                .flatten()
            {
                let envs: Vec<(&str, &str)> = c["env"]
                    .as_sequence()
                    .into_iter()
                    .flatten()
                    .filter_map(|e| Some((e["name"].as_str()?, e["value"].as_str().unwrap_or(""))))
                    .collect();
                if envs.iter().any(|&(k, _)| k == "SQLD_MAX_LOG_DURATION") {
                    findings.push(make_finding(
                        "STORAGE-ENDURANCE-PG-ARCHIVE-SQLD-LOG-AND-PG-MEMHIGH-001",
                        Severity::High,
                        "sqld deployments without gRPC replicas must omit SQLD_MAX_LOG_DURATION so upstream libsql only compacts at SQLD_MAX_LOG_SIZE",
                        ctx.file.to_path_buf(),
                        1,
                    ));
                    return;
                }
                if let Some((_, iv)) = envs
                    .iter()
                    .find(|&&(k, _)| k == "SQLD_CHECKPOINT_INTERVAL_S")
                {
                    if iv.parse::<u32>().is_ok_and(|s| s < 300) {
                        findings.push(make_finding(
                            "STORAGE-ENDURANCE-PG-ARCHIVE-SQLD-LOG-AND-PG-MEMHIGH-001",
                            Severity::High,
                            "sqld SQLD_CHECKPOINT_INTERVAL_S must be >= 300s to avoid 5s checkpoint SSD wear and log spam",
                            ctx.file.to_path_buf(),
                            1,
                        ));
                        return;
                    }
                }
            }
        }
    }
}
fn is_secret_env_name_w42(var_name: &str) -> bool {
    let upper = var_name.to_ascii_uppercase();
    if upper.ends_with("_FILE")
        || upper.ends_with("_PATH")
        || upper.ends_with("_DIR")
        || upper.ends_with("_FD")
        || upper.ends_with("_URL")
        || upper.ends_with("_URI")
        || upper.ends_with("_HOST")
        || upper.ends_with("_PORT")
        || upper.ends_with("_NAME")
        || upper.ends_with("_HEADER")
    {
        return false;
    }
    upper.contains("_SECRET")
        || upper.contains("_TOKEN")
        || upper.contains("_API_KEY")
        || upper.contains("_PASS")
        || upper.contains("PASSPHRASE")
        || upper.contains("PRIVATE_KEY")
}

fn check_crypto_env_secret_zeroizing_workspace_w42(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let mut rest = prod;
    while let Some(pos) = rest.find("env::var(") {
        let after = rest[pos + "env::var(".len()..].trim_start();
        if let Some(after_q) = after.strip_prefix('"') {
            if let Some(end_q) = after_q.find('"') {
                let var_name = &after_q[..end_q];
                if is_secret_env_name_w42(var_name) {
                    findings.push(make_finding(
                        "CRYPTO-ENV-SECRET-ZEROIZING-WORKSPACE-WIDE-001",
                        Severity::Critical,
                        format!(
                            "Secret env var {var_name} must be read via shigaki_srv_common::shigv2::env_var_secret_trimmed_zeroizing instead of raw std::env::var"
                        ),
                        ctx.file.to_path_buf(),
                        1,
                    ));
                    return;
                }
            }
        }
        rest = &rest[pos + "env::var(".len()..];
    }

    if ctx.norm.ends_with("gpu_governor.rs") || ctx.norm.contains("relocated/w42/governor_dup.rs") {
        for span in extract_all_rust_fn_spans(prod, None, "read_governor_api_token") {
            if span.contains("strip_prefix(\"GOVERNOR_API_TOKEN=\")")
                || !span.contains("parse_dotenv_secret_zeroizing")
            {
                findings.push(make_finding(
                    "CRYPTO-ENV-SECRET-ZEROIZING-WORKSPACE-WIDE-001",
                    Severity::Critical,
                    "gpu_governor.rs::read_governor_api_token must use shigaki_srv_common::shigv2::parse_dotenv_secret_zeroizing",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }

    if (ctx.norm.ends_with("ops/brevo.rs") || ctx.norm.contains("relocated/w42/brevo.rs"))
        && prod.contains("\"BREVO_API_KEY\" =>")
    {
        findings.push(make_finding(
            "CRYPTO-ENV-SECRET-ZEROIZING-WORKSPACE-WIDE-001",
            Severity::Critical,
            "ops/brevo.rs must use shigaki_srv_common::shigv2::parse_dotenv_secret_zeroizing instead of hand-rolled dotenv loops",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}
fn check_cgroups_pg_memory_high_w42(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if !ctx.norm.ends_with("cgroups.rs") && !ctx.norm.contains("relocated/w42/cgroups.rs") {
        return;
    }
    for span in extract_all_rust_fn_spans(prod, None, "should_enforce_pg_memory_high") {
        if span.contains("2 * 1024 * 1024 * 1024") || !span.contains("768 * 1024 * 1024") {
            findings.push(make_finding(
                "STORAGE-ENDURANCE-PG-ARCHIVE-SQLD-LOG-AND-PG-MEMHIGH-001",
                Severity::High,
                "cgroups.rs::should_enforce_pg_memory_high must enforce 83% memory.high at >= 768 MiB so 768 MiB entity-postgres pods avoid memory.max stalls",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
    for span in extract_all_rust_fn_spans(prod, None, "find_pod_cgroup_dirs") {
        if !span.contains("\"satellite-postgres\"")
            || span.contains("app_label == \"protected-all\"")
        {
            findings.push(make_finding(
                "STORAGE-ENDURANCE-PG-ARCHIVE-SQLD-LOG-AND-PG-MEMHIGH-001",
                Severity::High,
                "cgroups.rs::find_pod_cgroup_dirs must include parent pod slices for satellite-postgres/entity-postgres so pod-level memory.high triggers reclaim before pod memory.max",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}

fn check_promoter_multi_ns_and_pg_offset_w42(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if (ctx.norm.ends_with("shigaki-gcp-promoter/src/lib.rs")
        || ctx.norm.contains("relocated/w42/promoter_lib.rs"))
        && (prod.contains("postgres_2\"") || !prod.contains("HOURLY_RPO_SQLD_NS_PREFIX"))
    {
        findings.push(make_finding(
            "DR-PROMOTER-MULTI-NAMESPACE-METASTORE-AND-PG-OFFSET-001",
            Severity::Critical,
            "shigaki-gcp-promoter/src/lib.rs must fix HOURLY_RPO_PG_PREFIX (no postgres_2 double-digit offset) and export multi-namespace sqld prefixes",
            ctx.file.to_path_buf(),
            1,
        ));
        return;
    }
    if ctx.norm.ends_with("shigaki-gcp-promoter/src/cloud.rs")
        || ctx.norm.contains("relocated/w42/cloud.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "promote_provider_standby") {
            if !span.contains("LIVE_WAL_SQLD_NS_PREFIX")
                || !span.contains("select_newest_sqld_key_blobs_by_namespace")
            {
                findings.push(make_finding(
                    "DR-PROMOTER-MULTI-NAMESPACE-METASTORE-AND-PG-OFFSET-001",
                    Severity::Critical,
                    "promote_provider_standby must promote all discovered sqld namespaces via LIVE_WAL_SQLD_NS_PREFIX and select_newest_sqld_key_blobs_by_namespace",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
    if ctx.norm.ends_with("shigaki-gcp-promoter/src/gcp.rs")
        || ctx.norm.contains("relocated/w42/gcp.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "unwrap_and_decrypt_latest") {
            if !span.contains("find_latest_sqld_key_blobs_by_namespace") {
                findings.push(make_finding(
                    "DR-PROMOTER-MULTI-NAMESPACE-METASTORE-AND-PG-OFFSET-001",
                    Severity::Critical,
                    "gcp.rs::unwrap_and_decrypt_latest must promote all discovered sqld namespaces via find_latest_sqld_key_blobs_by_namespace",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
    if ctx.norm.ends_with("hydrate_sqld.rs") || ctx.norm.contains("relocated/w42/hydrate_sqld.rs") {
        for span in extract_all_rust_fn_spans(prod, None, "hydrate_standby") {
            if !span.contains("reset_metastore_for_fs_recovery") || !span.contains("namespaces") {
                findings.push(make_finding(
                    "DR-PROMOTER-MULTI-NAMESPACE-METASTORE-AND-PG-OFFSET-001",
                    Severity::Critical,
                    "hydrate_sqld::hydrate_standby must hydrate multi-namespace sqld blobs and call reset_metastore_for_fs_recovery so libsql maybe_recover_from_fs registers them",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
}
