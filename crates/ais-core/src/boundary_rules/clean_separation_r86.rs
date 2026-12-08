use super::{extract_all_js_fn_spans, extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round86_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let is_agents =
        ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core);
    let is_srv = ctx.pallets.contains(&PalletKind::SovereignSrv);

    if is_srv {
        if let Some(js_clean) = ctx.js_prod.as_deref() {
            check_srv_js_r86(ctx, js_clean, findings);
        } else if let Some(prod) = ctx.rust_prod.as_deref() {
            check_srv_rust_r86(ctx, prod, findings);
        } else if ctx.norm.ends_with(".yml") || ctx.norm.ends_with(".yaml") {
            check_srv_yaml_r86(ctx, ctx.raw, findings);
        }
    }

    if is_agents {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_agents_rust_r86(ctx, prod, findings);
        }
    }
}

fn check_srv_rust_r86(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    for fn_body in extract_all_rust_fn_spans(prod, None, "lane_active_count") {
        if fn_body.contains("HeavyExclusive") && fn_body.contains("active_sablier") {
            findings.push(make_finding(
                "GOVERNOR-SABLIER-NO-HEAVY-LANE-SATURATION-001",
                Severity::High,
                "GovernorInner::lane_active_count must not count CPU-only active_sablier wakes against GPU HeavyExclusive capacity",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_agents_rust_r86(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if prod.contains("build_entity_state_capsule") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "ai_chat_completions") {
            let buffers_fake_sse = fn_body.contains("format_openai_sse(");
            let streams_live = fn_body.contains("Body::from_stream")
                && fn_body.contains("no-transform")
                && fn_body.contains("run_streaming_ai_chat");
            if buffers_fake_sse || !streams_live {
                findings.push(make_finding(
                    "AI-GATEWAY-LIVE-SSE-TOKEN-STREAM-001",
                    Severity::High,
                    "ai_chat_completions must stream live OpenAI SSE chunks via Body::from_stream (no-transform) when stream=true instead of buffering full completions",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_srv_js_r86(ctx: &RoundScanCtx<'_>, js_clean: &str, findings: &mut Vec<Finding>) {
    if js_clean.contains("function resolveOriginTimeoutMs") {
        let has_sse_helper = js_clean.contains("function isSseEventStreamRequest")
            && js_clean.contains("text/event-stream")
            && js_clean.contains("ORIGIN_SSE_HEADER_TIMEOUT_MS");
        let primary_spans = extract_all_js_fn_spans(js_clean, "tryBareMetalPrimaryFetch");
        let primary_ok = !primary_spans.is_empty()
            && primary_spans
                .iter()
                .all(|win| win.contains("isSseEventStreamRequest") && win.contains("no-transform"));
        let entity_spans = extract_all_js_fn_spans(js_clean, "handleIndependentEntityFetch");
        let entity_ok = entity_spans
            .iter()
            .all(|win| win.contains("isSseEventStreamRequest") && win.contains("no-transform"));
        if !has_sse_helper || !primary_ok || !entity_ok {
            findings.push(make_finding(
                "EDGE-WORKER-SSE-STREAM-DEADLINE-001",
                Severity::High,
                "failover-worker.js must classify Accept: text/event-stream SSE requests with ORIGIN_SSE_HEADER_TIMEOUT_MS and Cache-Control: no-cache, no-transform (never 25s mutation abort)",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }
}

fn check_srv_yaml_r86(ctx: &RoundScanCtx<'_>, raw: &str, findings: &mut Vec<Finding>) {
    let crm_routers = [
        "crm-http",
        "crm-https",
        "crm-org-http",
        "crm-org-https",
        "crm-xyz-http",
        "crm-xyz-https",
        "crm-zaplit-http",
        "crm-zaplit-https",
        "crm-tism-http",
        "crm-tism-https",
    ];
    if let Ok(doc) = serde_yaml::from_str::<serde_yaml::Value>(raw) {
        if let Some(routers) = doc
            .get("http")
            .and_then(|h| h.get("routers"))
            .or_else(|| doc.get("routers"))
            .and_then(|r| r.as_mapping())
        {
            for router in crm_routers {
                let key = serde_yaml::Value::String(router.to_string());
                if let Some(mws) = routers
                    .get(&key)
                    .and_then(|cfg| cfg.get("middlewares"))
                    .and_then(|m| m.as_sequence())
                {
                    let has_oxy_buf = mws.iter().any(|v| {
                        matches!(
                            v.as_str(),
                            Some("edge-limits" | "edge-buffering" | "edge-upload-buffering")
                        )
                    });
                    if has_oxy_buf {
                        findings.push(make_finding(
                            "TRAEFIK-SSE-NO-OXY-RESPONSE-BUFFER-001",
                            Severity::Critical,
                            format!("Traefik CRM router `{router}:` must use unbuffered streaming middleware (never oxy/buffer edge-limits/edge-buffering which deadlocks graphql-sse)"),
                            ctx.file.to_path_buf(),
                            1,
                        ));
                        break;
                    }
                }
            }
        }
    }
    if raw.contains("core-web-http:")
        && (!raw.contains("core-web-sse-http:") || !raw.contains("core-web-sse-https:"))
    {
        findings.push(make_finding(
            "TRAEFIK-SSE-NO-OXY-RESPONSE-BUFFER-001",
            Severity::Critical,
            "Traefik core-web routers must expose unbuffered core-web-sse-http/https Accept: text/event-stream routes for /api/security SSE",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    for line in raw.lines() {
        let t = line.trim();
        if t.contains("respondingtimeouts.writetimeout=") && !t.contains("writetimeout=0s") {
            findings.push(make_finding(
                "TRAEFIK-SSE-NO-OXY-RESPONSE-BUFFER-001",
                Severity::Critical,
                "Traefik entrypoint respondingtimeouts.writetimeout must be 0s so Go net/http.Server does not sever live SSE subscriptions",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn round86_catches_sablier_heavy_saturation_sse_buffering_worker_25s_and_fake_sse() {
        let ag = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
        let srv = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);

        let bad_gov = RoundScanCtx::new(
            Path::new("relocated/gov.rs"),
            "relocated/gov.rs",
            "fn lane_active_count(&self, lane: SlotLane, now: u64) -> usize { if lane == SlotLane::HeavyExclusive && self.active_sablier.is_some() { 1 } else { 0 } }\n",
            &srv,
        )
        .unwrap();
        let mut f1 = Vec::new();
        check_round86_rules(&bad_gov, &mut f1);
        assert!(f1
            .iter()
            .any(|x| x.rule_code == "GOVERNOR-SABLIER-NO-HEAVY-LANE-SATURATION-001"));

        let bad_yaml = RoundScanCtx::new(
            Path::new("relocated/dynamic.yml"),
            "relocated/dynamic.yml",
            "  routers:\n    crm-https:\n      rule: \"Host(`crm.freshcredit.com`)\"\n      middlewares:\n        - \"edge-limits\"\n",
            &srv,
        )
        .unwrap();
        let mut f2 = Vec::new();
        check_round86_rules(&bad_yaml, &mut f2);
        assert!(f2
            .iter()
            .any(|x| x.rule_code == "TRAEFIK-SSE-NO-OXY-RESPONSE-BUFFER-001"));

        let bad_ingress = RoundScanCtx::new(
            Path::new("relocated/ingress.yaml"),
            "relocated/ingress.yaml",
            "          args:\n            - \"--entrypoints.websecure.transport.respondingtimeouts.writetimeout=120s\"\n",
            &srv,
        )
        .unwrap();
        let mut f3 = Vec::new();
        check_round86_rules(&bad_ingress, &mut f3);
        assert!(f3
            .iter()
            .any(|x| x.rule_code == "TRAEFIK-SSE-NO-OXY-RESPONSE-BUFFER-001"));

        let bad_worker = RoundScanCtx::new(
            Path::new("relocated/worker.js"),
            "relocated/worker.js",
            "function resolveOriginTimeoutMs(m) { return 25000; } async function tryBareMetalPrimaryFetch() { return fetch(req); }\n",
            &srv,
        )
        .unwrap();
        let mut f4 = Vec::new();
        check_round86_rules(&bad_worker, &mut f4);
        assert!(f4
            .iter()
            .any(|x| x.rule_code == "EDGE-WORKER-SSE-STREAM-DEADLINE-001"));

        let bad_gw = RoundScanCtx::new(
            Path::new("relocated/gw.rs"),
            "relocated/gw.rs",
            "async fn build_entity_state_capsule() {} pub async fn ai_chat_completions() { if stream { return Ok(format_openai_sse(&c, &m)); } }\n",
            &ag,
        )
        .unwrap();
        let mut f5 = Vec::new();
        check_round86_rules(&bad_gw, &mut f5);
        assert!(f5
            .iter()
            .any(|x| x.rule_code == "AI-GATEWAY-LIVE-SSE-TOKEN-STREAM-001"));
    }
}
