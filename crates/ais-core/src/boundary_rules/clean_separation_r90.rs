use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round90_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    let is_agents =
        ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core);
    let is_srv = ctx.pallets.contains(&PalletKind::SovereignSrv);

    if is_agents && prod.contains("pub async fn ai_chat_completions") {
        let has_passive_sanitizer = prod.contains("sanitize_passive_browsing_context")
            && prod.contains("Use get_view_query_parameters tool")
            && prod.contains("is_short_greeting_or_ack");
        if !has_passive_sanitizer {
            findings.push(make_finding(
                "AI-GATEWAY-PASSIVE-VIEW-CTX-NO-IMPERATIVE-001",
                Severity::High,
                "ai_gateway must sanitize Twenty imperative browsingContext tool directives and skip passive view injection on greeting turns",
                ctx.file.to_path_buf(),
                1,
            ));
        }

        let stream_has_fallback = extract_all_rust_fn_spans(prod, None, "run_streaming_ai_chat")
            .into_iter()
            .any(|b| b.contains("is_burst_preempt_or_queue_err"));
        let sync_has_fallback = extract_all_rust_fn_spans(prod, None, "ai_chat_completions")
            .into_iter()
            .any(|b| b.contains("is_burst_preempt_or_queue_err"));
        if !stream_has_fallback || !sync_has_fallback {
            findings.push(make_finding(
                "AI-GATEWAY-P0-FAST-LANE-FALLBACK-001",
                Severity::High,
                "ai_gateway must fall back automatically from P0 burst (:8094) to fast lane (:8090) on CriticalPreempt or burst queue wait timeout",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }

    if is_agents
        && (prod.contains("pub async fn reconcile_agent_dashboards")
            || prod.contains("pub async fn reconcile_twenty_navigation_and_views"))
        && (prod.contains("HeavyInferenceLease") || prod.contains("chat_json_schema"))
    {
        findings.push(make_finding(
            "BACKGROUND-ORCHESTRATOR-DETERMINISTIC-BOUNDARY-001",
            Severity::High,
            "Twenty dashboard and layout reconcilers must stay 100% deterministic Rust with zero HeavyInferenceLease LLM dependency",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    if is_srv && prod.contains("fn evaluate_kepler_thermal_state") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "evaluate_kepler_thermal_state") {
            let compact: String = fn_body.chars().filter(|c| !c.is_whitespace()).collect();
            if compact.contains("max_temp_c>=70.0") || compact.contains("max_temp_c>=58.0") {
                findings.push(make_finding(
                    "KEPLER-GOVERNOR-TJMAX-HYSTERESIS-PARITY-001",
                    Severity::High,
                    "evaluate_kepler_thermal_state must align DrainAtSavepoint (>=68C) and CriticalPreempt (>=82C) with GTX 670 97C Tjmax (never premature 58C/70C preemption)",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "try_rent_slot") {
            if !fn_body.contains("current_thermal_mode_for_lane") {
                findings.push(make_finding(
                    "KEPLER-GOVERNOR-TJMAX-HYSTERESIS-PARITY-001",
                    Severity::High,
                    "try_rent_slot must evaluate lane-scoped GPU temperature via current_thermal_mode_for_lane so cool GPU1 P0 fallback stays open",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn round90_catches_imperative_ctx_missing_fallback_deterministic_leak_and_premature_thermal() {
        let ag = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
        let srv = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);

        let bad_gw = RoundScanCtx::new(
            Path::new("relocated/gw90.rs"),
            "relocated/gw90.rs",
            "async fn run_streaming_ai_chat() { let _ = 1; }\npub async fn ai_chat_completions() { let _ = 1; }\n",
            &ag,
        )
        .unwrap();
        let mut f1 = Vec::new();
        check_round90_rules(&bad_gw, &mut f1);
        assert!(f1
            .iter()
            .any(|x| x.rule_code == "AI-GATEWAY-PASSIVE-VIEW-CTX-NO-IMPERATIVE-001"));
        assert!(f1
            .iter()
            .any(|x| x.rule_code == "AI-GATEWAY-P0-FAST-LANE-FALLBACK-001"));

        let bad_dash = RoundScanCtx::new(
            Path::new("relocated/dash90.rs"),
            "relocated/dash90.rs",
            "pub async fn reconcile_agent_dashboards() { let _ = HeavyInferenceLease; }\n",
            &ag,
        )
        .unwrap();
        let mut f2 = Vec::new();
        check_round90_rules(&bad_dash, &mut f2);
        assert!(f2
            .iter()
            .any(|x| x.rule_code == "BACKGROUND-ORCHESTRATOR-DETERMINISTIC-BOUNDARY-001"));

        let bad_gov = RoundScanCtx::new(
            Path::new("relocated/gov90.rs"),
            "relocated/gov90.rs",
            "pub fn evaluate_kepler_thermal_state(max_temp_c: f64) { if max_temp_c >= 70.0 { return; } }\nfn try_rent_slot(&mut self) { let m = self.current_thermal_mode(0); }\n",
            &srv,
        )
        .unwrap();
        let mut f3 = Vec::new();
        check_round90_rules(&bad_gov, &mut f3);
        assert!(f3
            .iter()
            .any(|x| x.rule_code == "KEPLER-GOVERNOR-TJMAX-HYSTERESIS-PARITY-001"));
    }
}
