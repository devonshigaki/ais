use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round83_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let norm = ctx.norm.as_str();
    let is_agents = ctx.pallets.contains(&PalletKind::Agents);
    let is_srv = ctx.pallets.contains(&PalletKind::SovereignSrv);

    if is_srv && (norm.ends_with(".yaml") || norm.ends_with(".yml")) && norm.contains("infra/k8s/")
    {
        check_k8s_canonical_labels_r83(ctx, findings);
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if is_agents {
        check_agents_rust_r83(ctx, prod, findings);
    }
}

fn check_k8s_canonical_labels_r83(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    const CANONICAL_ENTITY_SLUGS: [&str; 6] = [
        "freshcredit-com",
        "freshcredit-org",
        "freshcredit-xyz",
        "zaplit-inc",
        "personal-tism",
        "sovereign-infra",
    ];
    for (idx, line) in ctx.raw.lines().enumerate() {
        let mut rest = line;
        while let Some(pos) = rest.find("legal-entity:") {
            let after = rest[pos + "legal-entity:".len()..].trim_start();
            let val = after
                .split(|c: char| c.is_whitespace() || matches!(c, ',' | '}' | '"' | '\''))
                .find(|s| !s.is_empty())
                .unwrap_or("");
            if !val.is_empty() && !CANONICAL_ENTITY_SLUGS.contains(&val) {
                findings.push(make_finding(
                    "K8S-CANONICAL-ENTITY-LABEL-001",
                    Severity::High,
                    format!("Non-canonical legal-entity label '{val}' in K8s manifest"),
                    ctx.file.to_path_buf(),
                    idx + 1,
                ));
            }
            rest = after;
        }
    }
}

fn check_agents_rust_r83(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    for fn_body in extract_all_rust_fn_spans(prod, None, "sync_apollo_saved_contacts_6h") {
        if fn_body.contains("crm.apollo_contacts_search")
            && (!fn_body.contains("email_not_unlocked")
                || !fn_body.contains("apollo_saved_contact")
                || !fn_body.contains("no name"))
        {
            findings.push(make_finding(
                "APOLLO-CORPORATE-NAME-AND-CHANNEL-TAG-001",
                Severity::High,
                "sync_apollo_saved_contacts_6h must filter placeholder no-name/locked emails and tag channel=apollo_saved_contact",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for fn_body in extract_all_rust_fn_spans(prod, None, "heal_twenty_crm_cell") {
        let compact: String = fn_body.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.contains("ifletOk(healed)=ensure_twenty_content_schema")
            && !compact.contains("verify_twenty_content_schema")
        {
            findings.push(make_finding(
                "TWENTY-SCHEMA-VERIFY-UNIT-PARITY-001",
                Severity::High,
                "heal_twenty_crm_cell must re-verify field checks via verify_twenty_content_schema instead of comparing object count against 15",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for fn_body in
        extract_all_rust_fn_spans(prod, None, "fetch_and_audit_crm_duplicates_with_store")
    {
        if !fn_body.contains("list_crm_index_companies") {
            findings.push(make_finding(
                "TWENTY-SCHEMA-VERIFY-UNIT-PARITY-001",
                Severity::High,
                "fetch_and_audit_crm_duplicates_with_store must scan full SQLite crm_entity_index via list_crm_index_companies",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    if prod.contains("struct HeavyInferenceLease") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "chat_json_schema_for") {
            if !fn_body.contains("\"id_slot\"") {
                findings.push(make_finding(
                    "LLAMA-BG-SLOT0-AND-TAIL-CAPSULE-001",
                    Severity::High,
                    "HeavyInferenceLease::chat_json_schema_for must pin background sweeps to id_slot 0 to protect interactive chat KV cache",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    for fn_body in extract_all_rust_fn_spans(prod, None, "ai_chat_completions") {
        let compact: String = fn_body.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.contains("vec![json!({\"role\":\"system\",\"content\":capsule})]") {
            findings.push(make_finding(
                "LLAMA-BG-SLOT0-AND-TAIL-CAPSULE-001",
                Severity::High,
                "ai_chat_completions must append volatile state capsule after static caller system prompts for KV prefix reuse",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for fn_body in extract_all_rust_fn_spans(prod, None, "build_router") {
        if fn_body.contains("/ai/v1/chat/completions")
            && !fn_body.contains("MAX_AI_CHAT_BODY_BYTES")
        {
            findings.push(make_finding(
                "AI-GATEWAY-DEDICATED-BODY-LIMIT-001",
                Severity::High,
                "build_router must isolate MAX_AI_CHAT_BODY_BYTES on /ai/v1/chat/completions from MAX_WEBHOOK_BODY_BYTES",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for fn_body in extract_all_rust_fn_spans(prod, None, "is_automated_sender_or_header") {
        if !fn_body.contains("FAKE_REPLY") || !fn_body.contains("HAS_LIST_UNSUB") {
            findings.push(make_finding(
                "MAIL-RSPAMD-FAKE-REPLY-AND-COLON-WS-001",
                Severity::High,
                "is_automated_sender_or_header must demote Rspamd FAKE_REPLY and HAS_LIST_UNSUB bulk cold pitches",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for fn_body in extract_all_rust_fn_spans(prod, None, "normalize_subject") {
        if !fn_body.contains("trim_start") {
            findings.push(make_finding(
                "MAIL-RSPAMD-FAKE-REPLY-AND-COLON-WS-001",
                Severity::High,
                "normalize_subject must strip whitespace before ':' (e.g. 'Re :')",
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
    #[test]
    fn debug_apollo_span_on_live_crm_hygiene() {
        let p = std::path::Path::new(
            "/Users/devonshigaki/Developer/agents/crates/agent-roles/src/crm_hygiene.rs",
        );
        if let Ok(raw) = std::fs::read_to_string(p) {
            let sabotaged = raw.replace("apollo_saved_contact", "legacy_contact");
            let pals = std::collections::BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
            let ctx_opt = super::RoundScanCtx::new(
                std::path::Path::new("crates/agent-roles/src/crm_hygiene.rs"),
                "crates/agent-roles/src/crm_hygiene.rs",
                &sabotaged,
                &pals,
            );
            let mut r83_hits = Vec::new();
            if let Some(ctx) = ctx_opt {
                let prod = ctx.rust_prod.as_deref().unwrap();
                let sp = extract_all_rust_fn_spans(prod, None, "sync_apollo_saved_contacts_6h");
                eprintln!(
                    "sp_len={}, has_search={}, has_tag={}",
                    sp.len(),
                    sp.first()
                        .is_some_and(|s| s.contains("crm.apollo_contacts_search")),
                    sp.first()
                        .is_some_and(|s| s.contains("apollo_saved_contact"))
                );
                check_round83_rules(&ctx, &mut r83_hits);
            } else {
                eprintln!("ctx_opt IS NONE!");
            }
            eprintln!(
                "r83_hits={:?}",
                r83_hits.iter().map(|f| &f.rule_code).collect::<Vec<_>>()
            );
        }
    }
}
