use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round95_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("crates/ais-core/") || ctx.norm.contains("crates/autoresearch-harness/") {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    let is_agents =
        ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core);
    let is_srv = ctx.pallets.contains(&PalletKind::SovereignSrv);

    if is_srv && prod.contains("fn evaluate_postgres_parity") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "evaluate_postgres_parity") {
            if !fn_body.contains("stale_chat_streams") {
                findings.push(make_finding(
                    "TWENTY-CHAT-STALE-STREAM-WATCHDOG-001",
                    Severity::High,
                    "evaluate_postgres_parity must enforce stale_chat_streams == 0 on core.agentChatThread.activeStreamId",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if !is_agents {
        return;
    }

    for fn_body in extract_all_rust_fn_spans(prod, None, "run_streaming_ai_chat") {
        if !fn_body.contains("normalize_gateway_usage_for_client") {
            findings.push(make_finding(
                "AI-GATEWAY-USAGE-NO-CACHED-DOUBLECOUNT-001",
                Severity::Critical,
                "run_streaming_ai_chat must normalize upstream usage via normalize_gateway_usage_for_client to prevent cached_tokens double-counting",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for fn_body in extract_all_rust_fn_spans(prod, None, "ai_models_list") {
        let compact: String = fn_body.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.contains("\"context_window\":4096")
            || compact.contains("\"context_window\":8192")
        {
            findings.push(make_finding(
                "AI-GATEWAY-VIRTUAL-SLIDING-CTX-WINDOW-001",
                Severity::High,
                "ai_models_list must advertise sliding-window context_window >= 16384 so Twenty MessagePruningService never deadlocks StreamAgentChatJob",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for fn_name in ["chat_raw_openai_for", "chat_raw_openai_stream_for"] {
        for fn_body in extract_all_rust_fn_spans(prod, None, fn_name) {
            let compact: String = fn_body.chars().filter(|c| !c.is_whitespace()).collect();
            if compact.contains("ifuse_burst{14_000}") || !fn_body.contains("tools_chars") {
                findings.push(make_finding(
                    "AI-GATEWAY-TOOL-BUDGET-AND-BURST-SUBTRACT-001",
                    Severity::High,
                    "chat_raw_openai_* must subtract tools_chars from slot_budget on both burst and fast lanes",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    for fn_body in extract_all_rust_fn_spans(prod, None, "execute_secretary_tool_call") {
        if !fn_body.contains("compact_secretary_tool_output") {
            findings.push(make_finding(
                "AI-GATEWAY-TOOL-BUDGET-AND-BURST-SUBTRACT-001",
                Severity::High,
                "execute_secretary_tool_call must bound serialized tool responses via compact_secretary_tool_output",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        if fn_body.contains("10.42.")
            || fn_body.contains("10.101.")
            || fn_body.contains("/run/sovereign-vault/")
        {
            findings.push(make_finding(
                "AI-GATEWAY-SECURITY-POSTURE-NO-HOST-LEAK-001",
                Severity::Critical,
                "execute_secretary_tool_call must never expose bare-metal CIDRs or vault host paths in secretary_security_posture",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn round95_catches_usage_doublecount_ctx_deadlock_burst_budget_host_leak_and_stale_stream() {
        let ag = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
        let srv = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);

        let bad_srv = RoundScanCtx::new(
            Path::new("relocated/wl95.rs"),
            "relocated/wl95.rs",
            "pub fn evaluate_postgres_parity(m: &PgParityMetrics) -> bool { m.crm_count >= 5966 }\n",
            &srv,
        )
        .unwrap();
        let mut f_srv = Vec::new();
        check_round95_rules(&bad_srv, &mut f_srv);
        assert!(f_srv
            .iter()
            .any(|x| x.rule_code == "TWENTY-CHAT-STALE-STREAM-WATCHDOG-001"));

        let bad_ag = RoundScanCtx::new(
            Path::new("relocated/gw95.rs"),
            "relocated/gw95.rs",
            "pub async fn ai_models_list() { let _ = json!({ \"context_window\": 8192 }); }\nasync fn run_streaming_ai_chat() { done_chunk[\"usage\"] = u; }\npub async fn chat_raw_openai_stream_for() { let slot_budget = if use_burst { 14_000 } else { 4_000 }; }\nasync fn execute_secretary_tool_call() -> Option<String> { Some(\"10.42.0.1\".into()) }\n",
            &ag,
        )
        .unwrap();
        let mut f_ag = Vec::new();
        check_round95_rules(&bad_ag, &mut f_ag);
        for code in [
            "AI-GATEWAY-USAGE-NO-CACHED-DOUBLECOUNT-001",
            "AI-GATEWAY-VIRTUAL-SLIDING-CTX-WINDOW-001",
            "AI-GATEWAY-TOOL-BUDGET-AND-BURST-SUBTRACT-001",
            "AI-GATEWAY-SECURITY-POSTURE-NO-HOST-LEAK-001",
        ] {
            assert!(
                f_ag.iter().any(|x| x.rule_code == code),
                "missing expected rule {code}"
            );
        }
    }
}
