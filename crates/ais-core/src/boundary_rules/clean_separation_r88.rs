use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round88_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !(ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core)) {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if prod.contains("pub async fn ai_chat_completions") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "build_entity_state_capsule") {
            if fn_body.contains("entity_reports") || fn_body.contains("load_latest_bandit_context")
            {
                findings.push(make_finding(
                    "KV-CACHE-STATIC-SYSTEM-AND-CHUNK-COMPACT-001",
                    Severity::Critical,
                    "build_entity_state_capsule must stay deterministic/static in messages[0] (expose volatile reports via secretary_recent_reports tool instead of invalidating KV cache every minute)",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if prod.contains("struct HeavyInferenceLease") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "compact_openai_messages_for_slot") {
            let compact: String = fn_body.chars().filter(|c| !c.is_whitespace()).collect();
            let half_sys_cap = compact.contains("max_chars/2");
            let missing_stride = !compact.contains("constCOMPACTION_STRIDE:usize=")
                || !compact.contains("start+COMPACTION_STRIDE");
            if half_sys_cap || missing_stride {
                findings.push(make_finding(
                    "KV-CACHE-STATIC-SYSTEM-AND-CHUNK-COMPACT-001",
                    Severity::Critical,
                    "compact_openai_messages_for_slot must preserve >= 2/3 system budget and use stride-aligned block compaction (COMPACTION_STRIDE) so consecutive turns reuse KV cache",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "chat_raw_openai_stream_for") {
            if fn_body.contains("compact_openai_messages_for_slot(messages, 10_500)") {
                findings.push(make_finding(
                    "KV-CACHE-STATIC-SYSTEM-AND-CHUNK-COMPACT-001",
                    Severity::Critical,
                    "chat_raw_openai_stream_for must allocate >= 22_000 char slot budget for 8192-ctx burst turns instead of 10_500",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "chat_json_schema_for") {
            if fn_body.contains("use_burst") && !fn_body.contains("p0_burst_active_or_recent") {
                findings.push(make_finding(
                    "BURST-P0-PREEMPTS-BACKGROUND-KV-SLOT-001",
                    Severity::High,
                    "HeavyInferenceLease::chat_json_schema_for must yield :8094 via p0_burst_active_or_recent() when P0 interactive chat is waiting or active",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    for fn_body in extract_all_rust_fn_spans(prod, None, "query_prom_pod_rss_map") {
        if fn_body.contains("container!=") {
            findings.push(make_finding(
                "PROM-CADVISOR-POD-EMPTY-CONTAINER-LABEL-001",
                Severity::High,
                "query_prom_pod_rss_map must filter container=\"\" (K3s Docker cAdvisor pod metric convention), never container!=\"\"",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for fn_body in
        extract_all_rust_fn_spans(prod, None, "process_research_campaign_backlog_and_tasks")
    {
        if !fn_body.contains("try_lock_owned") && !fn_body.contains("try_lock") {
            findings.push(make_finding(
                "RESEARCH-CASCADE-SINGLEFLIGHT-LOCK-001",
                Severity::High,
                "process_research_campaign_backlog_and_tasks must acquire a single-flight try_lock guard so periodic and catch-up ticks never double-stage social posts",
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
    fn round88_catches_kv_eviction_p0_contention_cadvisor_filter_and_cascade_race() {
        let ag = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);

        let bad_gw = RoundScanCtx::new(
            Path::new("relocated/gw.rs"),
            "relocated/gw.rs",
            "pub async fn ai_chat_completions() {} async fn build_entity_state_capsule() { let _ = rep.entity_reports(entity); }\n",
            &ag,
        )
        .unwrap();
        let mut f1 = Vec::new();
        check_round88_rules(&bad_gw, &mut f1);
        assert!(f1
            .iter()
            .any(|x| x.rule_code == "KV-CACHE-STATIC-SYSTEM-AND-CHUNK-COMPACT-001"));

        let bad_inf = RoundScanCtx::new(
            Path::new("relocated/inf.rs"),
            "relocated/inf.rs",
            "pub struct HeavyInferenceLease; impl HeavyInferenceLease { pub fn compact_openai_messages_for_slot(m: &[Value], max_chars: usize) { let sys_cap = max_chars / 2; } pub async fn chat_json_schema_for(&self, use_burst: bool) { let u = if use_burst { 1 } else { 2 }; } }\n",
            &ag,
        )
        .unwrap();
        let mut f2 = Vec::new();
        check_round88_rules(&bad_inf, &mut f2);
        assert!(f2
            .iter()
            .any(|x| x.rule_code == "KV-CACHE-STATIC-SYSTEM-AND-CHUNK-COMPACT-001"));
        assert!(f2
            .iter()
            .any(|x| x.rule_code == "BURST-P0-PREEMPTS-BACKGROUND-KV-SLOT-001"));

        let bad_prom = RoundScanCtx::new(
            Path::new("relocated/sat.rs"),
            "relocated/sat.rs",
            "async fn query_prom_pod_rss_map() { let q = \"container!=\\\"\\\",namespace=\\\"n\\\"\"; }\n",
            &ag,
        )
        .unwrap();
        let mut f3 = Vec::new();
        check_round88_rules(&bad_prom, &mut f3);
        assert!(f3
            .iter()
            .any(|x| x.rule_code == "PROM-CADVISOR-POD-EMPTY-CONTAINER-LABEL-001"));

        let bad_casc = RoundScanCtx::new(
            Path::new("relocated/casc.rs"),
            "relocated/casc.rs",
            "pub async fn process_research_campaign_backlog_and_tasks() { let _ = load_research_simulation_catalog(); }\n",
            &ag,
        )
        .unwrap();
        let mut f4 = Vec::new();
        check_round88_rules(&bad_casc, &mut f4);
        assert!(f4
            .iter()
            .any(|x| x.rule_code == "RESEARCH-CASCADE-SINGLEFLIGHT-LOCK-001"));
    }
}
