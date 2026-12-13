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
    let is_fc =
        ctx.pallets.contains(&PalletKind::FreshCredit) || ctx.pallets.contains(&PalletKind::Core);
    let is_res = ctx.pallets.contains(&PalletKind::Research)
        || ctx.pallets.contains(&PalletKind::FreshCredit);

    if is_agents {
        check_selfhost_dockerfile_and_env_r135(ctx, findings);
    }
    if is_core {
        check_zaplit_n8n_monitoring_and_ui_css_r135(ctx, findings);
    }
    if is_fc {
        if let Some(js) = ctx.js_prod.as_deref() {
            check_js_xss_r135_fc(ctx, js, findings);
        }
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
    if is_fc {
        check_olap_namespace_bijection_r135_fc(ctx, prod, findings);
    }
    if is_res {
        check_biostat_r135_fc(ctx, prod, findings);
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

fn check_js_xss_r135_fc(ctx: &RoundScanCtx<'_>, js: &str, findings: &mut Vec<Finding>) {
    let has_unsafe_escape = js.contains("function escapeHtml(")
        && js.contains("div.innerHTML")
        && (!js.contains("&quot;") || !js.contains("&#39;"));
    let is_ai_chat = ctx.norm.ends_with("ai-chat.js")
        || ctx.norm.contains("relocated/r135_fc/ai-chat.js")
        || js.contains("function renderMarkdown(");
    let has_chat_xss = is_ai_chat
        && (js.contains("${msg.content}")
            || js.contains("${conv.title")
            || js.contains("data-load-conv=\"${conv.id}\"")
            || (js.contains("renderMarkdown") && js.contains("<a href=\"$2\""))
            || (js.contains("<img src=\"${pendingFileData}\"")
                && !js.contains("isSafeDataImageUrl")));
    let is_img_fb = ctx.norm.ends_with("image-fallbacks.js")
        || ctx.norm.contains("relocated/r135_fc/image-fallbacks.js");
    let has_icon_xss = is_img_fb && js.contains("lucide-sprite.svg#${img.dataset.fallbackIcon}");
    if has_unsafe_escape || has_chat_xss || has_icon_xss {
        findings.push(make_finding(
            "JS-ESCAPE-HTML-QUOTE-SAFE-AND-CHAT-MARKDOWN-XSS-001",
            Severity::Critical,
            "JS escapeHtml must quote-escape (&quot;/&#39;) without div.innerHTML, and ai-chat.js/image-fallbacks.js must sanitize markdown links, conversation payloads, and SVG icon IDs",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_olap_namespace_bijection_r135_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if ctx.norm.ends_with("routes/data_plane.rs")
        || ctx.norm.contains("relocated/r135_fc/data_plane.rs")
    {
        let mut bad_ns =
            prod.contains("/v1/namespaces/{}") && !prod.contains("canonical_sqld_user_db_name");
        for span in extract_all_rust_fn_spans(prod, None, "resolve_vault_entry_path") {
            if span.contains("/v1/namespaces/{}") && !span.contains("canonical_sqld_user_db_name") {
                bad_ns = true;
            }
        }
        if bad_ns {
            findings.push(make_finding(
                "DATA-PLANE-SQLD-NAMESPACE-JWT-BIJECTION-001",
                Severity::Critical,
                "data_plane.rs remote sqld namespace routing must use canonical_sqld_user_db_name matching Ed25519 JWT claims.id",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }

    if ctx.norm.ends_with("data_plane/vault_guard.rs")
        || ctx.norm.contains("relocated/r135_fc/vault_guard.rs")
    {
        let missing_target_check = extract_all_rust_fn_spans(prod, None, "open_remote_connection")
            .into_iter()
            .any(|b| !b.contains("try_mint_remote_sqld_token_for_target_with"));
        let bare_unvalidated_mint =
            extract_all_rust_fn_spans(prod, None, "try_mint_remote_sqld_token_with")
                .into_iter()
                .any(|b| {
                    b.contains("namespace_for_user")
                        && !b.contains("resolve_sqld_namespace_for_target")
                });
        if missing_target_check || bare_unvalidated_mint {
            findings.push(make_finding(
                "DATA-PLANE-SQLD-NAMESPACE-JWT-BIJECTION-001",
                Severity::Critical,
                "EphemeralVaultGuard must bind sqld JWT claims.id to the validated target namespace via resolve_sqld_namespace_for_target and fail closed on cross-tenant URL substitution",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }
}

fn check_biostat_r135_fc(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("meta/bias.rs") || ctx.norm.contains("relocated/r135_fc/bias.rs") {
        let non_transitive = extract_all_rust_fn_spans(prod, None, "tie_group_variance_terms")
            .into_iter()
            .chain(extract_all_rust_fn_spans(
                prod,
                None,
                "kendall_tau_b_with_ties",
            ))
            .chain(extract_all_rust_fn_spans(
                prod,
                None,
                "count_wilcoxon_signed_rank_sums",
            ))
            .any(|b| b.contains(".abs() < 1e-12"));
        let bad_begg = extract_all_rust_fn_spans(prod, None, "begg_test")
            .into_iter()
            .any(|b| b.contains(".max(1e-8)"));
        if non_transitive || bad_begg {
            findings.push(make_finding(
                "BIOSTAT-EXACT-HEDGES-G-KENDALL-TRANSITIVE-AND-MICRO-SWEEP-001",
                Severity::High,
                "meta/bias.rs must use transitive total_cmp ties and scale-preserving v_star without 1e-12 buckets or 1e-8 floors",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }

    if ctx.norm.ends_with("power/effect_size.rs")
        || ctx.norm.contains("relocated/r135_fc/effect_size.rs")
    {
        let approx_hedges = prod.contains("struct HedgesG")
            && prod.contains("1.0 - 3.0 / (4.0 * df - 1.0)")
            && !prod.contains("log_gamma");
        if approx_hedges {
            findings.push(make_finding(
                "BIOSTAT-EXACT-HEDGES-G-KENDALL-TRANSITIVE-AND-MICRO-SWEEP-001",
                Severity::High,
                "HedgesG::calculate must use exact log_gamma J(df) bias correction instead of collapsing df=1 to 0.0",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }

    if ctx.norm.ends_with("sweep/monte_carlo.rs")
        || ctx.norm.contains("relocated/r135_fc/monte_carlo.rs")
    {
        let bad_sweep = extract_all_rust_fn_spans(prod, None, "sample_standard")
            .into_iter()
            .chain(extract_all_rust_fn_spans(prod, None, "sample_lhs"))
            .chain(extract_all_rust_fn_spans(prod, None, "sample_parameters"))
            .chain(extract_all_rust_fn_spans(
                prod,
                None,
                "sample_lhs_parameters",
            ))
            .any(|b| {
                b.contains("(max - min).abs() < 1e-6")
                    || b.contains("interval_start + 1e-6")
                    || b.contains("min.max(1e-6)")
            });
        if bad_sweep {
            findings.push(make_finding(
                "BIOSTAT-EXACT-HEDGES-G-KENDALL-TRANSITIVE-AND-MICRO-SWEEP-001",
                Severity::High,
                "sweep/monte_carlo.rs must use scale-relative IEEE-754 bounds instead of hardcoded 1e-6 floors",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }
}
