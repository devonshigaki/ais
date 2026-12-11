use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round135_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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
    let is_srv =
        ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core);
    let is_core = ctx.pallets.contains(&PalletKind::Core);

    if is_agents {
        check_selfhost_dockerfile_and_env_r135(ctx, findings);
    }
    if is_core {
        check_zaplit_n8n_monitoring_and_ui_css_r135(ctx, findings);
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if is_agents {
        check_sqld_admin_basic_norm_r135(ctx, prod, findings);
    }
    if is_srv {
        check_promoter_no_lex_offset_and_zaplit_r135(ctx, prod, findings);
    }
}

fn check_selfhost_dockerfile_and_env_r135(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm == "infra/selfhost/Dockerfile"
        || ctx.norm.contains("relocated/r135/selfhost.Dockerfile")
    {
        let raw = ctx.raw;
        let has_floating_from = raw.lines().any(|l| {
            let t = l.trim();
            t.len() >= 5
                && t[..4].eq_ignore_ascii_case("FROM")
                && t.as_bytes()[4].is_ascii_whitespace()
                && !t.contains("@sha256:")
                && !t.eq_ignore_ascii_case("FROM scratch")
        });
        if has_floating_from || !raw.contains("--locked") || !raw.contains("USER 10001:10001") {
            findings.push(make_finding(
                "SELFHOST-DOCKERFILE-LOCKED-NONROOT-AND-ENV-PARITY-001",
                Severity::High,
                "infra/selfhost/Dockerfile must pin @sha256: digests, use cargo build --locked, and run as non-root USER 10001:10001",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        return;
    }

    if ctx.norm == "infra/Dockerfile.sovereign.dockerignore"
        || ctx.norm.contains("relocated/r135/sovereign.dockerignore")
    {
        let has_line = |pat: &str| ctx.raw.lines().any(|l| l.trim() == pat);
        if !has_line("crates") || !has_line("target") || !has_line(".env") || !has_line("*.db") {
            findings.push(make_finding(
                "SELFHOST-DOCKERFILE-LOCKED-NONROOT-AND-ENV-PARITY-001",
                Severity::High,
                "infra/Dockerfile.sovereign.dockerignore must exclude crates, target, .env, and *.db from prebuilt bare-metal context",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        return;
    }

    if ctx.norm == "infra/selfhost/.env.example"
        || ctx.norm.contains("relocated/r135/selfhost.env.example")
    {
        let raw = ctx.raw;
        if !raw.contains("OUTBOUND_EXTERNAL_CONTACT_ENABLED=false")
            || !raw.contains("NURTURE_ENABLED_ZAPLIT=false")
            || !raw.contains("SQLD_ADMIN_KEY_ZAPLIT=")
            || !raw.contains("SQLD_JWT_SEED_ZAPLIT=")
        {
            findings.push(make_finding(
                "SELFHOST-DOCKERFILE-LOCKED-NONROOT-AND-ENV-PARITY-001",
                Severity::High,
                "infra/selfhost/.env.example must keep outbound/nurture fail-closed defaults and document SQLD_ADMIN_KEY_ZAPLIT + SQLD_JWT_SEED_ZAPLIT",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }
}

fn check_zaplit_n8n_monitoring_and_ui_css_r135(
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
) {
    if ctx.norm.starts_with("examples/next.config.optimized")
        || ctx.norm.contains("relocated/r135/next.config.optimized")
        || (ctx.norm.contains("next.config.")
            && (ctx.raw.contains("n8n.zaplit.com")
                || (ctx.raw.contains("'unsafe-eval'") && !ctx.raw.contains("isDev"))))
    {
        findings.push(make_finding(
            "CLEAN-SEP-ZAPLIT-ZERO-N8N-DASHBOARDS-AND-UI-POSTCSS-001",
            Severity::High,
            "Next.js configs must not retain orphaned examples/next.config.optimized.mjs, n8n.zaplit.com CSP origins, or unconditional 'unsafe-eval'",
            ctx.file.to_path_buf(),
            1,
        ));
        return;
    }

    if (ctx.norm.starts_with("monitoring/") || ctx.norm.contains("relocated/r135/monitoring/"))
        && (ctx.norm.ends_with(".yml")
            || ctx.norm.ends_with(".yaml")
            || ctx.norm.ends_with(".json"))
    {
        let raw = ctx.raw;
        if raw.contains("N8nHighErrorRate")
            || raw.contains("N8nWebhookFailures")
            || raw.contains("N8nExecutionTimeouts")
            || raw.contains("N8nMemoryErrors")
            || raw.contains("n8n_execution_")
            || raw.contains("n8n_node_execution_")
            || raw.contains("n8n_workflow_")
            || raw.contains("n8n_http_")
            || raw.contains("service=\"n8n\"")
            || raw.contains("service=\\\"n8n\\\"")
            || raw.contains("job=\"n8n\"")
            || raw.contains("job=\\\"n8n\\\"")
        {
            findings.push(make_finding(
                "CLEAN-SEP-ZAPLIT-ZERO-N8N-DASHBOARDS-AND-UI-POSTCSS-001",
                Severity::High,
                "Zaplit monitoring alerts and Grafana dashboards must use sovereign-agent alert/metric names instead of retired N8n*/n8n_* series",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }

    let compact_raw: String = ctx.raw.chars().filter(|c| !c.is_whitespace()).collect();
    if (ctx.norm == "packages/@zaplit/ui/package.json"
        || ctx.norm.contains("relocated/r135/ui.package.json"))
        && compact_raw.contains("\"tailwindcss\":\"^4.")
        && ctx.raw.contains("npx tailwindcss")
    {
        findings.push(make_finding(
            "CLEAN-SEP-ZAPLIT-ZERO-N8N-DASHBOARDS-AND-UI-POSTCSS-001",
            Severity::High,
            "@zaplit/ui under Tailwind v4 must build styles.css via PostCSS build script instead of broken npx tailwindcss v3 CLI",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_sqld_admin_basic_norm_r135(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if !ctx.norm.ends_with("freshprotocol_bridge.rs")
        && !ctx.norm.contains("relocated/r135/freshprotocol_bridge.rs")
    {
        return;
    }
    if !prod.contains("struct ZaplitUserDbAdapter") {
        return;
    }
    for b in extract_all_rust_fn_spans(prod, None, "provision") {
        if b.contains("namespace_create_url")
            && (!b.contains("format_sqld_admin_basic_auth") || !b.contains("is_loopback_admin_url"))
        {
            findings.push(make_finding(
                "SQLD-ADMIN-BASIC-NORMALIZE-AND-FAILCLOSED-PROVISION-001",
                Severity::Critical,
                "ZaplitUserDbAdapter::provision must normalize Basic/basic: admin tokens via format_sqld_admin_basic_auth and fail closed on non-loopback admin URLs without credentials",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}

fn check_promoter_no_lex_offset_and_zaplit_r135(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if ctx.norm.ends_with("shigaki-srv-common/src/sqld_jwt.rs")
        || ctx.norm.ends_with("shigaki-gcp-promoter/src/lib.rs")
        || ctx.norm.contains("relocated/r135/promoter_lib.rs")
    {
        for b in extract_all_rust_fn_spans(prod, None, "is_valid_sqld_namespace") {
            if b.contains("<= 64") || !b.contains("<= 63") || !b.contains("ends_with('-')") {
                findings.push(make_finding(
                    "PROMOTER-SQLD-NO-LEX-OFFSET-AND-MULTI-ENTITY-NS-001",
                    Severity::Critical,
                    "is_valid_sqld_namespace must enforce RFC 1035 <=63 byte label bounds and reject trailing '-'",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
        if (ctx.norm.ends_with("shigaki-gcp-promoter/src/lib.rs")
            || ctx.norm.contains("relocated/r135/promoter_lib.rs"))
            && prod.contains("LIVE_WAL_SQLD_NS_PREFIX")
            && (!prod.contains("LIVE_WAL_ZAPLIT_SQLD_NS_PREFIX")
                || !prod.contains("parse_zaplit_sqld_rpo_namespace_and_ts"))
        {
            findings.push(make_finding(
                "PROMOTER-SQLD-NO-LEX-OFFSET-AND-MULTI-ENTITY-NS-001",
                Severity::Critical,
                "shigaki-gcp-promoter must expose LIVE_WAL_ZAPLIT_SQLD_NS_PREFIX and parse_zaplit_sqld_rpo_namespace_and_ts",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }

    if ctx.norm.ends_with("shigaki-gcp-promoter/src/gcp.rs")
        || ctx.norm.contains("relocated/r135/promoter_gcp.rs")
    {
        for b in extract_all_rust_fn_spans(prod, None, "find_latest_sqld_key_blobs_by_namespace") {
            if b.contains("HOURLY_RPO_SQLD_NS_PREFIX}{ym}")
                || b.contains("Some(&format!(\"{HOURLY_RPO_SQLD_NS_PREFIX}")
            {
                findings.push(make_finding(
                    "PROMOTER-SQLD-NO-LEX-OFFSET-AND-MULTI-ENTITY-NS-001",
                    Severity::Critical,
                    "find_latest_sqld_key_blobs_by_namespace must pass None startOffset so 0*/1* tenant namespaces are never skipped by GCS lexicographic filtering",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
        for b in extract_all_rust_fn_spans(prod, None, "unwrap_and_decrypt_latest") {
            if !b.contains("find_latest_zaplit_sqld_key_blobs_by_namespace")
                || !b.contains("\"zaplit_namespaces\"")
            {
                findings.push(make_finding(
                    "PROMOTER-SQLD-NO-LEX-OFFSET-AND-MULTI-ENTITY-NS-001",
                    Severity::Critical,
                    "gcp::unwrap_and_decrypt_latest must also promote zaplit_sqld_* namespaces into zaplit_namespaces",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }

    if ctx.norm.ends_with("shigaki-gcp-promoter/src/cloud.rs")
        || ctx.norm.contains("relocated/r135/promoter_cloud.rs")
    {
        for b in extract_all_rust_fn_spans(prod, None, "promote_provider_standby") {
            if !b.contains("LIVE_WAL_ZAPLIT_SQLD_NS_PREFIX") || !b.contains("\"zaplit_namespaces\"")
            {
                findings.push(make_finding(
                    "PROMOTER-SQLD-NO-LEX-OFFSET-AND-MULTI-ENTITY-NS-001",
                    Severity::Critical,
                    "cloud::promote_provider_standby must promote zaplit_sqld_* namespaces into zaplit_namespaces alongside core namespaces",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
}
