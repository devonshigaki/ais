use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round80_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let norm = ctx.norm.as_str();
    let is_agents = ctx.pallets.contains(&PalletKind::Agents);
    let is_srv = ctx.pallets.contains(&PalletKind::SovereignSrv);
    let is_fc = ctx.pallets.contains(&PalletKind::FreshCredit);

    if let Some(prod) = ctx.rust_prod.as_deref() {
        let compact: String = prod.chars().filter(|c| !c.is_whitespace()).collect();
        if is_agents {
            check_agents_rust_r80(ctx, prod, &compact, findings);
        }
        if is_srv {
            check_srv_rust_r80(ctx, prod, &compact, findings);
        }
    } else if let Some(js_clean) = ctx.js_prod.as_deref() {
        if is_fc || is_agents {
            check_ts_r80(ctx, js_clean, findings);
        }
    } else if is_srv
        && norm.ends_with("10-sablier.yaml")
        && !ctx.raw.contains("default-timeout=120s")
    {
        findings.push(make_finding(
            "SABLIER-CPU-WAKE-DECOUPLED-AND-TIMEOUT-001",
            Severity::High,
            "10-sablier.yaml must configure --strategy.blocking.default-timeout=120s for cold CRM+worker boots",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_agents_rust_r80(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    compact: &str,
    findings: &mut Vec<Finding>,
) {
    if prod.contains("fn ai_chat_completions") || prod.contains("fn ai_models_list") {
        for fn_name in ["ai_models_list", "ai_chat_completions", "verify_ai_bearer"] {
            for fn_body in extract_all_rust_fn_spans(prod, None, fn_name) {
                if fn_name == "verify_ai_bearer"
                    && (!fn_body.contains("ai_api_token")
                        || !fn_body.contains("constant_time_compare_secrets"))
                {
                    findings.push(make_finding(
                        "AI-GATEWAY-PER-ENTITY-CONSTANT-TIME-AUTH-001",
                        Severity::Critical,
                        "verify_ai_bearer must validate per-entity ai_api_token() via constant_time_compare_secrets",
                        ctx.file.to_path_buf(),
                        1,
                    ));
                }
                if (fn_name == "ai_models_list" || fn_name == "ai_chat_completions")
                    && (!fn_body.contains("EntitySlug::parse")
                        || !fn_body.contains("verify_ai_bearer"))
                {
                    findings.push(make_finding(
                        "AI-GATEWAY-PER-ENTITY-CONSTANT-TIME-AUTH-001",
                        Severity::Critical,
                        "AI gateway endpoints must parse EntitySlug and enforce verify_ai_bearer",
                        ctx.file.to_path_buf(),
                        1,
                    ));
                }
            }
        }
    }

    for fn_body in extract_all_rust_fn_spans(prod, None, "create_documenso_draft_envelope") {
        if fn_body.contains("/envelope/distribute") || !fn_body.contains("\"distribute\": false") {
            findings.push(make_finding(
                "DOCUMENSO-DRAFT-ONLY-NO-DISTRIBUTE-001",
                Severity::Critical,
                "create_documenso_draft_envelope must hardcode \"distribute\": false and never invoke /envelope/distribute",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    let _ = compact;

    if prod.contains("struct HeavyInferenceLease") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "with_broker") {
            if !fn_body.contains("pool_max_idle_per_host(0)") {
                findings.push(make_finding(
                    "GPU1-P0-RESERVATION-AND-NO-STALE-KEEPALIVE-001",
                    Severity::High,
                    "HeavyInferenceLease::with_broker must set pool_max_idle_per_host(0) against llama-server 5s keep-alive closes",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "compact_openai_messages_for_slot") {
            let fn_compact: String = fn_body.chars().filter(|c| !c.is_whitespace()).collect();
            if !fn_compact.contains("Some(\"tool\")") || !fn_compact.contains("kept_rev.remove(0)")
            {
                findings.push(make_finding(
                    "GPU1-P0-RESERVATION-AND-NO-STALE-KEEPALIVE-001",
                    Severity::High,
                    "compact_openai_messages_for_slot must strip leading orphan role=tool messages after truncation",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    for fn_body in extract_all_rust_fn_spans(prod, None, "fetch_twenty_cursor_page") {
        if fn_body.contains("\"&after=\"") || !fn_body.contains("\"&starting_after=\"") {
            findings.push(make_finding(
                "TWENTY-REST-STARTING-AFTER-AND-BANDIT-IDEMPOTENCY-001",
                Severity::High,
                "fetch_twenty_cursor_page must use &starting_after= on Twenty REST endpoints (never &after=)",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for fn_body in extract_all_rust_fn_spans(prod, None, "record_bandit_decision_from_job") {
        if fn_body.contains("bandit:{}:{}:{}") {
            findings.push(make_finding(
                "TWENTY-REST-STARTING-AFTER-AND-BANDIT-IDEMPOTENCY-001",
                Severity::High,
                "record_bandit_decision_from_job decision_id must be deterministic on idempotency_key without now_unix",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for fn_body in extract_all_rust_fn_spans(prod, None, "fetch_entity_resource_usage") {
        if !fn_body.contains("namespace=\\\"{ns}\\\"")
            || !fn_body.contains("starts_with(&ent_prefix)")
        {
            findings.push(make_finding(
                "PROMETHEUS-AND-GPU-LEDGER-ENTITY-FILTER-001",
                Severity::Critical,
                "fetch_entity_resource_usage must isolate Prometheus queries by namespace and GPU ledger entries by ent_prefix",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for fn_body in extract_all_rust_fn_spans(prod, None, "wake_satellite_blocking") {
        if !fn_body.contains("Duration::from_secs(130)") || !fn_body.contains("WakePermitOutcome") {
            findings.push(make_finding(
                "SABLIER-CPU-WAKE-DECOUPLED-AND-TIMEOUT-001",
                Severity::High,
                "wake_satellite_blocking must wait on WakePermitOutcome::Busy and use 130s timeout (>120s Sablier blocking timeout)",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_srv_rust_r80(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    _compact: &str,
    findings: &mut Vec<Finding>,
) {
    for fn_body in extract_all_rust_fn_spans(prod, None, "try_rent_slot") {
        let fn_compact: String = fn_body.chars().filter(|c| !c.is_whitespace()).collect();
        if !fn_compact.contains("SlotLane::Gpu1Fast&&req.priority>=2&&active_in_lane>=1") {
            findings.push(make_finding(
                "GPU1-P0-RESERVATION-AND-NO-STALE-KEEPALIVE-001",
                Severity::High,
                "try_rent_slot must reserve 1 SlotLane::Gpu1Fast slot for interactive P0 requests",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for fn_body in extract_all_rust_fn_spans(prod, None, "handle_sablier_wake") {
        if !fn_body.contains("current_sablier_host_mode")
            || fn_body.contains("current_thermal_mode")
        {
            findings.push(make_finding(
                "SABLIER-CPU-WAKE-DECOUPLED-AND-TIMEOUT-001",
                Severity::High,
                "handle_sablier_wake must use current_sablier_host_mode() decoupled from GPU delta slew",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_ts_r80(ctx: &RoundScanCtx<'_>, js_clean: &str, findings: &mut Vec<Finding>) {
    if js_clean.contains("/envelope/distribute")
        || js_clean.contains("distribute = true")
        || js_clean.contains("distributeDocument: true")
        || js_clean.contains("process.env.DOCUMENSO_TEAM_KEYS")
        || ((js_clean.contains("name: 'documenso_create_from_template'")
            || js_clean.contains("name: \"documenso_create_from_template\""))
            && !js_clean.contains("distributeDocument: false"))
    {
        findings.push(make_finding(
            "DOCUMENSO-DRAFT-ONLY-NO-DISTRIBUTE-001",
            Severity::Critical,
            "CRM Documenso logic functions must enforce draft-only mode (no /envelope/distribute, distribute=false, no DOCUMENSO_TEAM_KEYS)",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn round80_catches_documenso_distribute() {
        let fc = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        let bad = RoundScanCtx::new(
            Path::new("apps/service/crm/src/logic-functions/src/logic-functions/doc.ts"),
            "apps/service/crm/src/logic-functions/src/logic-functions/doc.ts",
            "export async function run() { return fetch('/envelope/distribute'); }\n",
            &fc,
        )
        .unwrap();
        let mut f = Vec::new();
        check_round80_rules(&bad, &mut f);
        assert!(f
            .iter()
            .any(|x| x.rule_code == "DOCUMENSO-DRAFT-ONLY-NO-DISTRIBUTE-001"));
    }
}
