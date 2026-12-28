use super::{
    extract_all_rust_fn_spans, extract_all_rust_fn_spans_with_1hop_helpers, make_finding,
    RoundScanCtx,
};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_srv_w44_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
        || ctx.norm.contains("node_modules/")
        || ctx.norm.contains("/target/")
    {
        return;
    }

    let is_srv = ctx.pallets.contains(&PalletKind::SovereignSrv);
    let is_fc =
        ctx.pallets.contains(&PalletKind::Core) || ctx.pallets.contains(&PalletKind::FreshCredit);
    let is_agents =
        ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core);

    if is_srv {
        check_srv_infra_w44(ctx, findings);
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if is_srv {
        check_srv_rust_w44(ctx, prod, findings);
    }
    if is_fc {
        check_fc_sqld_and_cache_w44(ctx, prod, findings);
    }
    if is_agents {
        check_agents_systemone_w44(ctx, prod, findings);
    }
}

fn check_srv_infra_w44(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("dynamic-k8s.yml") || ctx.norm.contains("w44/dynamic-k8s.yml") {
        for line in ctx.raw.lines() {
            let t = line.trim();
            if t.starts_with("rule:")
                && t.contains("libsql.freshcredit.com")
                && (!t.contains("Path(`/version`)")
                    || t.contains("/v2/pipeline")
                    || t.contains("/v3/pipeline")
                    || t.contains("/dump"))
            {
                findings.push(make_finding(
                    "INGRESS-LIBSQL-NO-PUBLIC-PIPELINE-AND-COREDNS-001",
                    Severity::Critical,
                    "dynamic-k8s.yml must keep libsql.freshcredit.com restricted to /version and /health so browsers cannot bypass /api/turso-sync/query security gates",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }

    if (ctx.norm.ends_with("00-coredns-custom.yaml")
        || ctx.norm.contains("w44/00-coredns-custom.yaml"))
        && (!ctx.raw.contains("sqld-namespaces.override")
            || !ctx.raw.contains("rewrite stop")
            || !ctx.raw.contains("sqld.freshcredit-com.svc.cluster.local.")
            || !ctx.raw.contains("answer auto"))
    {
        findings.push(make_finding(
            "INGRESS-LIBSQL-NO-PUBLIC-PIPELINE-AND-COREDNS-001",
            Severity::High,
            "00-coredns-custom.yaml must define sqld-namespaces.override rewrite stop + answer auto for *.sqld.freshcredit-com.svc.cluster.local",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    if (ctx.norm.ends_with("sovereign-systemone.service")
        || ctx.norm.contains("w44/sovereign-systemone.service"))
        && (ctx.raw.contains("llama-server-vulkan") || ctx.norm.contains("w44/"))
        && (!ctx.raw.contains("--device none")
            || !ctx.raw.contains("-ngl 0")
            || ctx.raw.contains("-ctk")
            || ctx.raw.contains("-ctv"))
    {
        findings.push(make_finding(
            "SRV-SYSTEMONE-THEOREM8-CPU-001",
            Severity::Critical,
            "legacy Kepler llama-server-vulkan sovereign-systemone.service must stay CPU-only (--device none -ngl 0) and avoid -ctk/-ctv on qwen35",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_srv_rust_w44(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    let is_srv_crate = ctx.norm.contains("crates/shigaki-srv/src/")
        || ctx.norm.contains("crates/shigaki-gcp-promoter/src/")
        || ctx.norm.contains("w44/");
    if !is_srv_crate {
        return;
    }

    if (prod.contains("Ed25519KeyPair::from_seed_unchecked")
        || prod.contains(r#"{"alg":"EdDSA","typ":"JWT"}"#))
        && !ctx.norm.contains("shigaki-srv-common")
    {
        findings.push(make_finding(
            "CLEAN-SEP-COMMON-SQLD-JWT-SSOT-001",
            Severity::High,
            "sqld Ed25519 key derivation and JWT minting must delegate to shigaki_srv_common::sqld_jwt instead of duplicating Ed25519KeyPair::from_seed_unchecked",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    if ctx.norm.ends_with("psi.rs") || ctx.norm.contains("w44/psi.rs") {
        if prod.contains("promoted/latest_sqld_default.db") {
            findings.push(make_finding(
                "DR-FAILBACK-RECONCILE-ATTESTED-001",
                Severity::High,
                "psi.rs must reference promoted/failback_manifest_epoch_<epoch>.json (not stale latest_sqld_default.db)",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        for span in extract_all_rust_fn_spans(prod, None, "run_failback") {
            if !span.contains("reconcile_sqld_from_gcs_manifest")
                || !span.contains("--reconcile-from-gcs")
            {
                findings.push(make_finding(
                    "DR-FAILBACK-RECONCILE-ATTESTED-001",
                    Severity::Critical,
                    "psi.rs::run_failback must support attested --reconcile-from-gcs via reconcile_sqld_from_gcs_manifest",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if ctx.norm.ends_with("dr/helpers.rs") || ctx.norm.contains("w44/dr_helpers.rs") {
        for span in extract_all_rust_fn_spans(prod, None, "stage_verified_sqld_dump") {
            if !span.contains("constant_time_secret_eq")
                || !span.contains("validate_sqld_dump_complete")
                || !span.contains("sqlite_quick_check")
            {
                findings.push(make_finding(
                    "DR-FAILBACK-RECONCILE-ATTESTED-001",
                    Severity::Critical,
                    "dr/helpers.rs::stage_verified_sqld_dump must enforce constant_time_secret_eq, validate_sqld_dump_complete, and sqlite_quick_check",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for span in extract_all_rust_fn_spans(prod, None, "install_reconciled_sqld_namespaces") {
            if !span.contains("reset_sqld_metastore_wal_only")
                && !span.contains("reset_sqld_metastore_for_fs_recovery")
            {
                findings.push(make_finding(
                    "DR-FAILBACK-RECONCILE-ATTESTED-001",
                    Severity::Critical,
                    "dr/helpers.rs::install_reconciled_sqld_namespaces must call reset_sqld_metastore_wal_only",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if ctx.norm.ends_with("ops/pg_integrity.rs")
        || ctx.norm.contains("timers/")
        || ctx.norm.contains("w44/pg_integrity.rs")
    {
        let upper = prod.to_ascii_uppercase();
        if upper.contains("VACUUM FULL")
            || upper.contains("VACUUM (FULL")
            || upper.contains("VACUUM(FULL")
        {
            findings.push(make_finding(
                "PG-NO-AUTO-VACUUM-FULL-001",
                Severity::Critical,
                "Automated PG integrity/timers must never execute VACUUM FULL (ACCESS EXCLUSIVE lock hazard); emit read-only bloat diagnostics only",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }

    if (ctx.norm.ends_with("verify/telemetry.rs") || ctx.norm.contains("w44/verify_telemetry.rs"))
        && prod.contains("fn check_baton_and_node_exporter(")
        && !prod.contains("count_systemone_cancel_tasks")
    {
        findings.push(make_finding(
            "SRV-SYSTEMONE-THEOREM8-CPU-001",
            Severity::High,
            "verify/telemetry.rs must monitor sovereign-systemone.service task cancellation storms via count_systemone_cancel_tasks",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_fc_sqld_and_cache_w44(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("turso_platform.rs") || ctx.norm.contains("w44/turso_platform.rs") {
        for span in extract_all_rust_fn_spans(prod, None, "is_internal_cluster_base") {
            let delegates_ssot = span.contains("sqld_adapter::is_internal_sqld_endpoint");
            if !delegates_ssot && (!span.contains(":8081") || !span.contains(".svc.cluster.local"))
            {
                findings.push(make_finding(
                    "FC-SQLD-SUBDOMAIN-AND-PORT-SPLIT-001",
                    Severity::Critical,
                    "turso_platform.rs::is_internal_cluster_base must recognize :8081 admin URLs and .svc.cluster.local",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for span in
            extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "internal_data_url_for_db_with")
        {
            let delegates_ssot = span.contains("sqld_adapter::format_internal_sqld_data_url")
                || span.contains("sqld_adapter::format_sqld_data_url_for_cluster_base");
            if !delegates_ssot && (!span.contains(".svc.cluster.local") || !span.contains(":8081"))
            {
                findings.push(make_finding(
                    "FC-SQLD-SUBDOMAIN-AND-PORT-SPLIT-001",
                    Severity::Critical,
                    "turso_platform.rs::internal_data_url_for_db_with must rewrite :8081->:8080 and format .svc.cluster.local subdomain URLs",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if ctx.norm.ends_with("routes/turso_sync.rs") || ctx.norm.contains("w44/turso_sync.rs") {
        for span in extract_all_rust_fn_spans(prod, None, "build_hrana_http_request") {
            if span.contains("/v1/namespaces/") && !span.contains("split_once(\"/v1/namespaces/\")")
            {
                findings.push(make_finding(
                    "FC-SQLD-SUBDOMAIN-AND-PORT-SPLIT-001",
                    Severity::Critical,
                    "turso_sync.rs::build_hrana_http_request must strip /v1/namespaces/{ns} from target_url while setting x-namespace",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if ctx.norm.ends_with("services/user_vault.rs") || ctx.norm.contains("w44/user_vault.rs") {
        for span in extract_all_rust_fn_spans(prod, None, "is_internal_sqld_endpoint") {
            let delegates_ssot = span.contains("sqld_adapter::is_internal_sqld_endpoint");
            if !delegates_ssot && (!span.contains(":8081") || !span.contains(".svc.cluster.local"))
            {
                findings.push(make_finding(
                    "FC-SQLD-SUBDOMAIN-AND-PORT-SPLIT-001",
                    Severity::Critical,
                    "user_vault.rs::is_internal_sqld_endpoint must recognize :8081 admin URLs and .svc.cluster.local",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for span in extract_all_rust_fn_spans(prod, None, "connect") {
            if span.contains("url_builder.user_database_url")
                && !span.contains("internal_data_url_for_db")
            {
                findings.push(make_finding(
                    "FC-SQLD-SUBDOMAIN-AND-PORT-SPLIT-001",
                    Severity::Critical,
                    "user_vault.rs::connect must route internal sqld endpoints through internal_data_url_for_db",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if ctx.norm.ends_with("routes/data_plane.rs") || ctx.norm.contains("w44/data_plane.rs") {
        for span in extract_all_rust_fn_spans(prod, None, "init_vault_resolver_for_tenants") {
            if span.contains("LIBSQL_ADMIN_URL") && !span.contains(":8081") {
                findings.push(make_finding(
                    "FC-SQLD-SUBDOMAIN-AND-PORT-SPLIT-001",
                    Severity::Critical,
                    "data_plane.rs::init_vault_resolver_for_tenants must rewrite :8081->:8080 and emit .svc.cluster.local subdomain URLs",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if (ctx.norm.ends_with("services/user_database.rs")
        || ctx.norm.contains("w44/user_database.rs"))
        && (prod.contains("HashMap<String, VaultConnectionInfo>")
            || prod.contains("HashMap<String, (Arc<")
            || prod.contains("ready_keys: StdMutex<std::collections::HashSet<String>>")
            || !prod.contains("LruCache"))
    {
        findings.push(make_finding(
            "FC-USER-DB-CACHE-BOUND-001",
            Severity::High,
            "user_database.rs caches (vault_info_cache, vault_client_cache, SchemaReadinessCache user keys) must use bounded LruCache (<= 1024 entries), never unbounded HashMap/HashSet",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_agents_systemone_w44(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("agent-core/src/inference.rs") || ctx.norm.contains("w44/inference.rs") {
        for span in extract_all_rust_fn_spans(prod, None, "evaluate_systemone_triage") {
            let has_gate = span.contains("systemone_gate") && span.contains(".acquire()");
            let has_short_timeout = span.contains("Duration::from_secs(12)")
                || span.contains("Duration::from_secs(10)")
                || span.contains("Duration::from_secs(15)");
            if !has_gate || has_short_timeout {
                findings.push(make_finding(
                    "AGT-SYSTEMONE-SERIALIZED-TIMEOUT-001",
                    Severity::High,
                    "evaluate_systemone_triage must serialize :8095 calls via systemone_gate semaphore and use timeout >= 25s (avoiding 12s cancellation storm)",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}
