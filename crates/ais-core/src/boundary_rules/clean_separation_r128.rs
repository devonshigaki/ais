use super::{
    extract_all_rust_fn_spans_with_1hop_helpers, make_finding, parse_yaml_docs, RoundScanCtx,
};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round128_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/ais-cli/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
        || ctx.norm.ends_with(".md")
        || ctx.norm.contains("/docs/")
        || ctx.norm.starts_with("docs/")
    {
        return;
    }

    let is_agents =
        ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core);
    let is_srv =
        ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core);

    if is_srv
        && (ctx.norm.ends_with("04-libsql.yaml")
            || ctx.norm.contains("relocated/r128/04-libsql.yaml"))
    {
        check_sqld_yaml_admin_jwt_r128(ctx, findings);
    }
    if is_srv
        && (ctx.norm.ends_with("dynamic-k8s.yml")
            || ctx.norm.contains("relocated/r128/dynamic-k8s.yml"))
    {
        check_traefik_app_zaplit_paths_r128(ctx, findings);
    }
    if is_srv
        && (ctx.norm.ends_with("haproxy-mx.cfg")
            || ctx.norm.contains("relocated/r128/haproxy-mx.cfg"))
        && (ctx.raw.contains("10.101.0.1:15870") || ctx.raw.contains("ft_brevo_wg_relay"))
    {
        findings.push(make_finding(
            "MAIL-NO-DEAD-HAPROXY-SMTP-RELAY-001",
            Severity::Medium,
            "haproxy-mx.cfg must not keep unused ft_brevo_wg_relay :15870 listeners",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if is_srv {
        check_srv_dr_and_cf_secret_r128(ctx, prod, findings);
    }
    if is_agents {
        check_agents_sqld_ui_crm_r128(ctx, prod, findings);
    }
}

fn check_sqld_yaml_admin_jwt_r128(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    for doc in parse_yaml_docs(ctx.raw) {
        if doc["kind"].as_str() != Some("Deployment") {
            continue;
        }
        let dep = doc["metadata"]["name"].as_str().unwrap_or("");
        if dep != "zaplit-libsql" {
            continue;
        }
        let envs: Vec<(&str, &str)> = doc["spec"]["template"]["spec"]["containers"]
            .as_sequence()
            .into_iter()
            .flatten()
            .flat_map(|c| c["env"].as_sequence().into_iter().flatten())
            .filter_map(|e| Some((e["name"].as_str()?, e["value"].as_str().unwrap_or(""))))
            .collect();
        let has_ns = envs
            .iter()
            .any(|&(k, v)| k == "SQLD_ENABLE_NAMESPACES" && v == "true");
        let has_admin = envs.iter().any(|&(k, _)| k == "SQLD_ADMIN_LISTEN_ADDR");
        let has_adm_key = envs.iter().any(|&(k, _)| k == "LIBSQL_ADMIN_AUTH_KEY");
        let has_jwt = envs.iter().any(|&(k, _)| k == "SQLD_AUTH_JWT_KEY");
        if has_ns && (!has_admin || !has_adm_key || !has_jwt) {
            findings.push(make_finding(
                "SQLD-WIRE-HOST-HEADER-AND-ADMIN-PORT-001",
                Severity::Critical,
                "zaplit-libsql with SQLD_ENABLE_NAMESPACES=true must configure SQLD_ADMIN_LISTEN_ADDR, LIBSQL_ADMIN_AUTH_KEY, and SQLD_AUTH_JWT_KEY",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}

fn check_traefik_app_zaplit_paths_r128(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    for line in ctx.raw.lines() {
        let t = line.trim();
        if t.starts_with("rule:")
            && t.contains("Host(`app.zaplit.com`)")
            && !t.contains("Path(")
            && !t.contains("PathPrefix(")
        {
            findings.push(make_finding(
                "INGRESS-APP-ZAPLIT-PATH-ALLOWLIST-AND-TENANT-PIN-001",
                Severity::Critical,
                "dynamic-k8s.yml Host(`app.zaplit.com`) router must enforce an explicit Path/PathPrefix allowlist",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}

fn check_srv_dr_and_cf_secret_r128(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if prod.contains("fn backup_sqlite_stores(") && !prod.contains("ZAPLIT_SQLD_DBS_DIR") {
        findings.push(make_finding(
            "DR-BACKUP-ALL-ENTITY-SQLD-STORES-001",
            Severity::High,
            "dr/helpers::backup_sqlite_stores must archive zaplit-libsql (ZAPLIT_SQLD_DBS_DIR) alongside freshcredit-libsql",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if prod.contains("fn sync_rpo_sqld(") && !prod.contains("ZAPLIT_SQLD_DBS_DIR") {
        findings.push(make_finding(
            "DR-BACKUP-ALL-ENTITY-SQLD-STORES-001",
            Severity::High,
            "dr/rpo::sync_rpo_sqld must include zaplit-libsql (ZAPLIT_SQLD_DBS_DIR)",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if prod.contains("fn ship_sqlite_stores(") && !prod.contains("ZAPLIT_SQLD_DBS_DIR") {
        findings.push(make_finding(
            "DR-BACKUP-ALL-ENTITY-SQLD-STORES-001",
            Severity::High,
            "timers/wal_stream::ship_sqlite_stores must stream zaplit-libsql (ZAPLIT_SQLD_DBS_DIR) deltas",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if prod.contains("fn run_cf_deploy_worker_async(") {
        for body in
            extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "run_cf_deploy_worker_async")
        {
            if body.contains("upload_worker_module_content")
                && !body.contains("ensure_edge_replay_secret_synced")
            {
                findings.push(make_finding(
                    "CF-WORKER-DEPLOY-SYNCS-EDGE-REPLAY-SECRET-001",
                    Severity::Critical,
                    "cf::run_cf_deploy_worker_async must call ensure_edge_replay_secret_synced to keep SOVEREIGN_REPLAY_SECRET and EDGE_REPLAY_SECRET synchronized",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_agents_sqld_ui_crm_r128(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if prod.contains("fn sqld_hrana_pipeline(")
        && !prod.contains(".header(\"Host\"")
        && !prod.contains(".header(\"host\"")
    {
        findings.push(make_finding(
            "SQLD-WIRE-HOST-HEADER-AND-ADMIN-PORT-001",
            Severity::Critical,
            "sqld_hrana_pipeline must pass Host: <namespace>.localhost header for sqld 0.24.33 namespace routing",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if prod.contains("struct ZaplitUserDbAdapter")
        && prod.contains("/v1/namespaces/{ns}/v2/pipeline")
    {
        findings.push(make_finding(
            "SQLD-WIRE-HOST-HEADER-AND-ADMIN-PORT-001",
            Severity::Critical,
            "ZaplitUserDbAdapter must not use nonexistent /v1/namespaces/{ns}/v2/pipeline; use /v2/pipeline with Host: {ns}.localhost",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if prod.contains("fn serve_root_dispatch(") {
        for body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "serve_root_dispatch") {
            if body.contains("accept.contains(\"text/html\")") {
                findings.push(make_finding(
                    "INGRESS-APP-ZAPLIT-PATH-ALLOWLIST-AND-TENANT-PIN-001",
                    Severity::Critical,
                    "serve_root_dispatch must only serve Zaplit UI on Host app.zaplit.com, never via Accept: text/html on sibling entity domains",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if prod.contains("fn zaplit_overview_api(") {
        for body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "zaplit_overview_api") {
            if !body.contains("resolve_zaplit_api_entity") && !body.contains("is_app_zaplit_host") {
                findings.push(make_finding(
                    "INGRESS-APP-ZAPLIT-PATH-ALLOWLIST-AND-TENANT-PIN-001",
                    Severity::Critical,
                    "zaplit_overview_api must enforce resolve_zaplit_api_entity to pin app.zaplit.com strictly to zaplit-inc",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if prod.contains("fn run_lead_cursor_and_outbound_sweep(")
        && (!prod.contains("schema_ready") || !prod.contains("REQUIRED_TWENTY_SCHEMA_CHECKS"))
    {
        findings.push(make_finding(
            "CRM-TIER-PERSISTENT-JOIN-AND-ORPHAN-LINK-001",
            Severity::High,
            "run_lead_cursor_and_outbound_sweep must gate CRM backlog audits on verified schema_ready >= REQUIRED_TWENTY_SCHEMA_CHECKS",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if prod.contains("fn audit_person_backlog_record(")
        && (!prod.contains("tier:dom:") || !prod.contains("lookup_crm_company_id_by_domain"))
    {
        findings.push(make_finding(
            "CRM-TIER-PERSISTENT-JOIN-AND-ORPHAN-LINK-001",
            Severity::High,
            "audit_person_backlog_record must use persistent SQLite tier:dom: cache and lookup_crm_company_id_by_domain orphan linking",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}
