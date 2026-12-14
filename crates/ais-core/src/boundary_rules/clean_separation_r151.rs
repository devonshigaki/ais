use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round151_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("crates/ais-core/")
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

    if ctx.pallets.contains(&PalletKind::FreshCredit) || ctx.pallets.contains(&PalletKind::Core) {
        check_fc_round151(ctx, findings);
    }
    if ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core) {
        check_srv_round151(ctx, findings);
    }
    if ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core) {
        check_ag_service_round151(ctx, findings);
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_ag_queue_round151(ctx, prod, findings);
            check_ag_probe_round151(ctx, prod, findings);
            check_ag_autocode_round151(ctx, prod, findings);
        }
    }
}

fn check_fc_round151(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if (ctx
        .norm
        .ends_with("shared/packages/site-config/src/next-config-base.mjs")
        || ctx.norm.contains("r151/next-config-base.mjs"))
        && (!ctx.raw.contains("skipTrailingSlashRedirect: true")
            || !ctx.raw.contains("/_fc_t/array/:path*"))
    {
        findings.push(make_finding(
            "FC-POSTHOG-PROXY-PARITY-AND-HOST-ONLY-COOKIE-R151-004",
            Severity::High,
            "next-config-base.mjs must enable skipTrailingSlashRedirect: true and /_fc_t/array/:path* rewrite",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx
        .norm
        .ends_with("apps/product/app/templates/shared/auth/login.html")
        || ctx.norm.contains("r151/login.html"))
        && (!ctx.raw.contains("name=\"posthog-api-key\"")
            || !ctx.raw.contains("name=\"posthog-host\"")
            || !ctx.raw.contains("posthog-init.js"))
    {
        findings.push(make_finding(
            "FC-POSTHOG-PROXY-PARITY-AND-HOST-ONLY-COOKIE-R151-004",
            Severity::High,
            "auth/login.html must include posthog-api-key, posthog-host=/_fc_t, and posthog-init.js",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if ctx
        .norm
        .ends_with("apps/product/app/src/routes/telemetry_proxy.rs")
        || ctx.norm.contains("r151/telemetry_proxy.rs")
    {
        for body in extract_all_rust_fn_spans(prod, None, "create_router") {
            if !body.contains("/array/*asset_path") {
                findings.push(make_finding(
                    "FC-POSTHOG-PROXY-PARITY-AND-HOST-ONLY-COOKIE-R151-004",
                    Severity::High,
                    "Axum telemetry_proxy create_router must expose /array/*asset_path for PostHog remote config parity",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if (ctx.norm.contains("apps/product/app/src/routes/auth/")
        || ctx.norm.contains("r151/auth_cookie.rs"))
        && prod.contains("SET_COOKIE")
        && prod.contains("Domain=.freshcredit.com")
    {
        findings.push(make_finding(
            "FC-POSTHOG-PROXY-PARITY-AND-HOST-ONLY-COOKIE-R151-004",
            Severity::Critical,
            "Auth Set-Cookie headers must remain host-only (never Domain=.freshcredit.com)",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_srv_round151(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("infra/k8s/07-marketing.yaml")
        || ctx.norm.contains("r151/07-marketing.yaml")
    {
        let posthog_key_count = ctx.raw.matches("name: POSTHOG_API_KEY").count();
        let raw_ingest_host = ctx.raw.contains("value: \"https://us.i.posthog.com\"");
        if raw_ingest_host
            || (ctx.raw.contains("freshcredit-website-com")
                && ctx.raw.contains("freshcredit-website-org")
                && ctx.raw.contains("freshcredit-website-xyz")
                && posthog_key_count < 3)
        {
            findings.push(make_finding(
                "SRV-MULTI-ENTITY-POSTHOG-AND-EDGE-CSP-R151-005",
                Severity::High,
                "07-marketing.yaml must wire POSTHOG_API_KEY and NEXT_PUBLIC_POSTHOG_HOST=/_fc_t across freshcredit-website-{com,org,xyz}",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }
    if (ctx.norm.ends_with("infra/cloudflare/failover-worker.js")
        || ctx.norm.contains("r151/failover-worker.js"))
        && (ctx.raw.contains("edge-locale-redirect") || ctx.raw.contains("edge-canonical-redirect"))
    {
        let redirect_markers = ctx.raw.matches("edge-locale-redirect").count()
            + ctx.raw.matches("edge-canonical-redirect").count();
        let edge_csp = ctx
            .raw
            .matches("default-src 'none'; frame-ancestors 'none'")
            .count();
        if edge_csp < redirect_markers {
            findings.push(make_finding(
                "SRV-MULTI-ENTITY-POSTHOG-AND-EDGE-CSP-R151-005",
                Severity::High,
                "Cloudflare failover-worker.js edge-locale-redirect and edge-canonical-redirect responses must include Content-Security-Policy",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }
}

fn check_ag_service_round151(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if (ctx
        .norm
        .ends_with("infra/autocode/sovereign-autocode.service")
        || ctx.norm.contains("r151/sovereign-autocode.service"))
        && (!ctx.raw.contains("ProtectSystem=strict")
            || !ctx.raw.contains("CARGO_PROFILE_DEV_DEBUG=0")
            || ctx.raw.contains("/mnt/dr_mirror"))
    {
        findings.push(make_finding(
            "AUTOCODE-FAIR-CURSOR-UNIFORM-CHECK-AND-BLOB-DEDUP-R151-003",
            Severity::Critical,
            "sovereign-autocode.service must keep ProtectSystem=strict without /mnt/dr_mirror ReadWritePaths and set CARGO_PROFILE_DEV_DEBUG=0",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_ag_queue_round151(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("agent-roles/src/secretary_tunnel.rs")
        || ctx.norm.contains("r151/secretary_tunnel.rs")
    {
        check_tunnel_queues_r151(ctx, prod, findings);
    }
    if ctx.norm.ends_with("agent-core/src/outbox.rs") || ctx.norm.contains("r151/outbox.rs") {
        let mut hitl_bad = false;
        for body in extract_all_rust_fn_spans(prod, None, "list_hitl_reviews") {
            if body.contains("'PENDING', 'NEEDS_APPROVAL'") {
                hitl_bad = true;
            }
        }
        for body in extract_all_rust_fn_spans(prod, None, "apply_hitl_review_decision") {
            if !body.contains("BOARD_30D_UPDATE_DRAFT") || !body.contains("\"APPROVED\"") {
                hitl_bad = true;
            }
        }
        if hitl_bad {
            findings.push(make_finding(
                "AGT-QUEUE-BIJECTION-AND-HITL-DISPATCH-R151-001",
                Severity::High,
                "outbox HITL reviews must exclude internal PENDING machine tasks and transition BOARD_30D_UPDATE_DRAFT to APPROVED",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }
    if ctx.norm.ends_with("agent-roles/src/security.rs") || ctx.norm.contains("r151/security.rs") {
        for body in extract_all_rust_fn_spans(prod, None, "run_entity_security_sweep") {
            if !body.contains("RED_TEAM_FINDING") {
                findings.push(make_finding(
                    "AGT-QUEUE-BIJECTION-AND-HITL-DISPATCH-R151-001",
                    Severity::High,
                    "run_entity_security_sweep must drain queued RED_TEAM_FINDING tasks",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_tunnel_queues_r151(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    for body in extract_all_rust_fn_spans(prod, None, "dispatch_daily_role_digests") {
        if body.contains("claim_pending_tasks_by_kind")
            || body.contains("LEAD_OUTBOUND_SALES_DRAFT")
        {
            findings.push(make_finding(
                "AGT-QUEUE-BIJECTION-AND-HITL-DISPATCH-R151-001",
                Severity::Critical,
                "dispatch_daily_role_digests must not compete with secretary_imap on LEAD_OUTBOUND_SALES_DRAFT queue",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for body in extract_all_rust_fn_spans(prod, None, "dispatch_post_meeting_recaps") {
        if body.contains("\"CRM_STAGE_TASK\"") {
            findings.push(make_finding(
                "AGT-QUEUE-BIJECTION-AND-HITL-DISPATCH-R151-001",
                Severity::High,
                "dispatch_post_meeting_recaps must stage Board action items via stage_board_action_item_task_for_crm, not dead-letter CRM_STAGE_TASK",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for body in extract_all_rust_fn_spans(prod, None, "reconcile_monthly_board_cycle") {
        if body.contains("BOARD_30D_UPDATE_DRAFT")
            && (!body.contains("NEEDS_APPROVAL")
                || !body.contains("claim_tasks_by_status_and_kind"))
        {
            findings.push(make_finding(
                "AGT-QUEUE-BIJECTION-AND-HITL-DISPATCH-R151-001",
                Severity::High,
                "reconcile_monthly_board_cycle must enqueue BOARD_30D_UPDATE_DRAFT with NEEDS_APPROVAL and dispatch APPROVED packets",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_ag_probe_round151(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    let probe_fn = if ctx.norm.ends_with("agent-roles/src/security.rs")
        || ctx.norm.contains("r151/security.rs")
    {
        Some("run_entity_red_team_probe")
    } else if ctx.norm.ends_with("agent-mcp/src/crm_analytics.rs")
        || ctx.norm.contains("r151/crm_analytics.rs")
    {
        Some("probe_origin_web_vitals_https")
    } else {
        None
    };
    if let Some(fn_name) = probe_fn {
        for body in extract_all_rust_fn_spans(prod, None, fn_name) {
            if !body.contains("get_following_single_same_origin_https_redirect") {
                findings.push(make_finding(
                    "AGT-PROBE-SAME-ORIGIN-REDIRECT-R151-002",
                    Severity::High,
                    "Origin posture and vitals probes must use bounded 1-hop same-origin HTTPS redirect resolution",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_ag_autocode_round151(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if !(ctx.norm.ends_with("agent-loop/src/autocode.rs") || ctx.norm.contains("r151/autocode.rs"))
    {
        return;
    }
    let mut bad = false;
    for body in extract_all_rust_fn_spans(prod, None, "run_autocode_cycle") {
        if !body.contains("portfolio_cursor_advance")
            || body.contains("plan.ui_surface_touched || cfg.crawl_ui")
        {
            bad = true;
        }
    }
    for body in extract_all_rust_fn_spans(prod, None, "run_playwright_capture") {
        if body.contains("worktree.join(\"target/debug/web\")") {
            bad = true;
        }
    }
    for body in extract_all_rust_fn_spans(prod, None, "resolve_task_from_ais_backlog") {
        if !body.contains("compute_target_blob_fp") {
            bad = true;
        }
    }
    for body in extract_all_rust_fn_spans(prod, None, "measure_parity_and_capture") {
        if !body.contains("CARGO_PROFILE_DEV_DEBUG") || !body.contains("\"--bins\"") {
            bad = true;
        }
    }
    if bad {
        findings.push(make_finding(
            "AUTOCODE-FAIR-CURSOR-UNIFORM-CHECK-AND-BLOB-DEDUP-R151-003",
            Severity::Critical,
            "autocode.rs must persist portfolio cursor pre-compile, gate UI audit strictly on plan.ui_surface_touched, resolve CARGO_TARGET_DIR/debug/web, deduplicate by file blob SHA, and use uniform cargo check with CARGO_PROFILE_DEV_DEBUG=0",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}
