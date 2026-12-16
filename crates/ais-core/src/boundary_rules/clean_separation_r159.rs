use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round159_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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

    if ctx.pallets.contains(&PalletKind::SovereignSrv) {
        check_srv_ocis_r159(ctx, findings);
    }
    if ctx.pallets.contains(&PalletKind::FreshCredit) {
        check_fc_calc_route_r159(ctx, findings);
    }
    if !ctx.pallets.contains(&PalletKind::Agents) {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    check_agents_chassis_cni_r159(ctx, prod, findings);
    check_agents_embed_and_canary_r159(ctx, prod, findings);
    check_agents_apollo_and_cohort_r159(ctx, prod, findings);
    check_agents_calc_and_draft_dedup_r159(ctx, prod, findings);
    check_agents_arxiv_and_media_r159(ctx, prod, findings);
}

fn check_agents_chassis_cni_r159(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if !(ctx.norm.ends_with("agent-core/src/inference.rs")
        || ctx.norm.contains("r159/inference.rs"))
    {
        return;
    }
    for body in extract_all_rust_fn_spans(prod, None, "is_chassis_loopback_url") {
        if !body.contains("10, 42, 0, 1") {
            findings.push(make_finding(
                "AGT-CHASSIS-CNI-LOOPBACK-AND-SD-PROBE-R159-001",
                Severity::High,
                "is_chassis_loopback_url must allow the chassis K3s CNI bridge (10.42.0.1) while rejecting other RFC1918/CGNAT IPs",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_name in ["chat_raw_openai_for", "chat_raw_openai_stream_for"] {
        for body in extract_all_rust_fn_spans(prod, None, fn_name) {
            if body.contains("is_local_inference_url(")
                || !body.contains("is_chassis_loopback_url(")
            {
                findings.push(make_finding(
                    "AGT-CHASSIS-CNI-LOOPBACK-AND-SD-PROBE-R159-001",
                    Severity::High,
                    "Interactive OpenAI gateway calls must enforce is_chassis_loopback_url (never LAN/WireGuard is_local_inference_url)",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    for body in extract_all_rust_fn_spans(prod, None, "generate_image_b64") {
        if body.contains("\"127.0.0.1\" | \"localhost\"")
            || !body.contains("is_chassis_loopback_url(")
        {
            findings.push(make_finding(
                "AGT-CHASSIS-CNI-LOOPBACK-AND-SD-PROBE-R159-001",
                Severity::High,
                "generate_image_b64 must fast-fail probe via is_chassis_loopback_url so 10.42.0.1:8096 never rents HeavyExclusive while offline",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_agents_embed_and_canary_r159(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if (ctx.norm.ends_with("agent-mcp/src/lib.rs") || ctx.norm.contains("r159/mcp_lib.rs"))
        && prod.contains("EMBEDDING_URL")
        && !prod.contains("AGENT_EMBED_URL")
    {
        findings.push(make_finding(
            "AGT-EMBED-ENDPOINT-IDEMPOTENT-AND-HERMETIC-CANARY-R159-002",
            Severity::High,
            "agent-mcp must resolve AGENT_EMBED_URL (with EMBEDDING_URL fallback) to match Pod env injection",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if ctx.norm.ends_with("agent-mcp/src/satellites.rs") || ctx.norm.contains("r159/satellites.rs")
    {
        for body in extract_all_rust_fn_spans(prod, None, "fetch_embedding_vector") {
            if body.contains("\"model\": \"bge-m3\"")
                || (body.contains("{base}/v1/embeddings")
                    && !body.contains("normalize_embed_endpoint"))
            {
                findings.push(make_finding(
                    "AGT-EMBED-ENDPOINT-IDEMPOTENT-AND-HERMETIC-CANARY-R159-002",
                    Severity::High,
                    "fetch_embedding_vector must normalize /v1/embeddings idempotently and avoid overriding the active embed server model",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for body in extract_all_rust_fn_spans(prod, None, "run_8satellite_integration_canary") {
            if body.contains(".unwrap_or(\"https://meet.") {
                findings.push(make_finding(
                    "AGT-EMBED-ENDPOINT-IDEMPOTENT-AND-HERMETIC-CANARY-R159-002",
                    Severity::High,
                    "run_8satellite_integration_canary must remain hermetic when JITSI_BASE_URL is unset under loopback test keyrings",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_agents_apollo_and_cohort_r159(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if ctx.norm.ends_with("agent-roles/src/crm_hygiene.rs")
        || ctx.norm.contains("r159/crm_hygiene.rs")
    {
        for body in extract_all_rust_fn_spans(prod, None, "audit_person_backlog_record") {
            if body.contains("try_consume_daily_apollo_person_credit(") {
                findings.push(make_finding(
                    "AGT-APOLLO-CREDIT-POST-DEDUCT-AND-COHORT-R159-003",
                    Severity::High,
                    "audit_person_backlog_record must not deduct Apollo credits before match response (deduct only after confirmed hit)",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for body in extract_all_rust_fn_spans(prod, None, "fetch_or_cache_stage_c_apollo_person") {
            if body.contains("try_consume_daily_apollo_person_credit(")
                || !body.contains("\"NOT_FOUND\"")
            {
                findings.push(make_finding(
                    "AGT-APOLLO-CREDIT-POST-DEDUCT-AND-COHORT-R159-003",
                    Severity::High,
                    "fetch_or_cache_stage_c_apollo_person must deduct credits post-match and persist NOT_FOUND tombstones on misses",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if ctx.norm.ends_with("agent-mcp/src/crm_analytics.rs")
        || ctx.norm.contains("r159/crm_analytics.rs")
    {
        for body in extract_all_rust_fn_spans(prod, None, "is_disqualified_vertical_text") {
            if body.contains("\"automotive\"") {
                findings.push(make_finding(
                    "AGT-APOLLO-CREDIT-POST-DEDUCT-AND-COHORT-R159-003",
                    Severity::High,
                    "is_disqualified_vertical_text must target auto repair/dealer noise without quarantining automotive-finance lenders",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for body in extract_all_rust_fn_spans(prod, None, "classify_twenty_company_stage_a") {
            if body.contains("title: \"\"") && !body.contains("score_company_stage_a(") {
                findings.push(make_finding(
                    "AGT-APOLLO-CREDIT-POST-DEDUCT-AND-COHORT-R159-003",
                    Severity::High,
                    "classify_twenty_company_stage_a must score company-level signals via score_company_stage_a instead of blank-title person scoring",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_agents_calc_and_draft_dedup_r159(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if (ctx.norm.ends_with("agent-roles/src/roi_calculator.rs")
        || ctx.norm.contains("r159/roi_calculator.rs"))
        && (!prod.contains("fn parse_submitted_roi_inputs(")
            || !prod.contains("fn build_advisor_cohort_sales_email_draft("))
    {
        findings.push(make_finding(
            "AGT-CALC-CUSTOM-INPUTS-AND-DRAFT-DEDUP-R159-004",
            Severity::High,
            "roi_calculator.rs must expose parse_submitted_roi_inputs and build_advisor_cohort_sales_email_draft",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if ctx.norm.ends_with("agent-roles/src/secretary_imap.rs")
        || ctx.norm.contains("r159/secretary_imap.rs")
    {
        for body in extract_all_rust_fn_spans(prod, None, "flush_single_sales_roi_draft") {
            if !body.contains("parse_submitted_roi_inputs") {
                findings.push(make_finding(
                    "AGT-CALC-CUSTOM-INPUTS-AND-DRAFT-DEDUP-R159-004",
                    Severity::High,
                    "flush_single_sales_roi_draft must parse submitted calculator_inputs before falling back to lead-size defaults",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for body in extract_all_rust_fn_spans(prod, None, "append_sales_draft_to_advisor_imaps") {
            if !body.contains("draft_exists_over_imap_stream") {
                findings.push(make_finding(
                    "AGT-CALC-CUSTOM-INPUTS-AND-DRAFT-DEDUP-R159-004",
                    Severity::High,
                    "append_sales_draft_to_advisor_imaps must deduplicate IMAP Drafts via UID SEARCH before APPEND",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if ctx.norm.ends_with("agent-service/src/lib.rs") || ctx.norm.contains("r159/service_lib.rs") {
        for body in extract_all_rust_fn_spans(prod, None, "webhook_forms") {
            if !body.contains("crm_note_id") {
                findings.push(make_finding(
                    "AGT-CALC-CUSTOM-INPUTS-AND-DRAFT-DEDUP-R159-004",
                    Severity::High,
                    "webhook_forms must honor upstream crm_note_id + crm_person_id to avoid creating duplicate CRM Notes",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_agents_arxiv_and_media_r159(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if ctx.norm.ends_with("agent-roles/src/research.rs") || ctx.norm.contains("r159/research.rs") {
        for body in extract_all_rust_fn_spans(prod, None, "fetch_arxiv_signals") {
            if !body.contains("acquire_arxiv_rate_slot") {
                findings.push(make_finding(
                    "AGT-ARXIV-SINGLE-FLIGHT-3S-AND-MEDIA-PRESET-R159-005",
                    Severity::High,
                    "fetch_arxiv_signals must enforce single-flight >= 3s rate spacing per arXiv API ToU",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if ctx.norm.ends_with("agent-service/src/scheduler.rs")
        || ctx.norm.contains("r159/scheduler.rs")
    {
        for body in extract_all_rust_fn_spans(prod, None, "run_entity_activity_sweep") {
            if let Some(idx) = body.find("sweep_research_and_event_intel_with_keyring(") {
                let tail = &body[idx..body.len().min(idx + 320)];
                if tail.contains("is_live_net,") {
                    findings.push(make_finding(
                        "AGT-ARXIV-SINGLE-FLIGHT-3S-AND-MEDIA-PRESET-R159-005",
                        Severity::High,
                        "scheduler.rs must not pass fetch_arxiv=is_live_net alongside the 6h watermarked arXiv sweep",
                        ctx.file.to_path_buf(),
                        1,
                    ));
                    break;
                }
            }
        }
    }
    if (ctx.norm.ends_with("agent-media/src/lib.rs") || ctx.norm.contains("r159/media_lib.rs"))
        && (!prod.contains("fn synthesize_and_composite_asset_for_preset(")
            || !prod.contains("aspect_presets"))
    {
        findings.push(make_finding(
            "AGT-ARXIV-SINGLE-FLIGHT-3S-AND-MEDIA-PRESET-R159-005",
            Severity::High,
            "agent-media must honor aspect_presets per platform via synthesize_and_composite_asset_for_preset",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_fc_calc_route_r159(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !(ctx.norm.ends_with("/api/calculator-lead/route.ts")
        || ctx.norm.contains("r159/calc_route.ts"))
    {
        return;
    }
    if ctx.raw.contains("Report sent to your email!")
        || !ctx.raw.contains("calculator_inputs")
        || !ctx.raw.contains("crm_note_id")
    {
        findings.push(make_finding(
            "WEB-CALC-ROUTE-FORWARD-AND-HONEST-COPY-R159-006",
            Severity::High,
            "calculator-lead route.ts must forward calculator_inputs + crm_note_id and avoid false 'Report sent to your email!' copy",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_srv_ocis_r159(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if (ctx.norm.ends_with("infra/k8s/10-sovereign-drive.yaml")
        || ctx.norm.contains("r159/10-sovereign-drive.yaml"))
        && (ctx.raw.contains("ocis-config\n          emptyDir:")
            || !ctx.raw.contains("STORAGE_USERS_OCIS_MAX_CONCURRENCY")
            || !ctx.raw.contains("app: sovereign-agent"))
    {
        findings.push(make_finding(
            "SRV-OCIS-PERSISTENT-CONFIG-AND-DUAL-NETPOL-R159-007",
            Severity::High,
            "10-sovereign-drive.yaml must persist /etc/ocis on PVC, set STORAGE_USERS_OCIS_MAX_CONCURRENCY, and allow sovereign-agent on port 9200",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if (ctx.norm.ends_with("infra/k8s/02-network-policies.yaml")
        || ctx.norm.contains("r159/02-network-policies.yaml"))
        && !ctx.raw.contains("app: sovereign-drive")
    {
        findings.push(make_finding(
            "SRV-OCIS-PERSISTENT-CONFIG-AND-DUAL-NETPOL-R159-007",
            Severity::High,
            "02-network-policies.yaml must allow sovereign-agent egress to sovereign-drive port 9200",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}
