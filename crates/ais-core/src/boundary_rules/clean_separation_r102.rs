use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round102_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("crates/ais-core/") || ctx.norm.contains("crates/autoresearch-harness/") {
        return;
    }
    let is_agents =
        ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core);
    let is_srv = ctx.pallets.contains(&PalletKind::SovereignSrv);
    let is_fc = ctx.pallets.contains(&PalletKind::FreshCredit);
    let is_proto = is_fc || ctx.pallets.contains(&PalletKind::Core);

    if is_fc && ctx.norm.ends_with("Cargo.toml") {
        check_cargo_tag_parity_r102(ctx, findings);
        return;
    }

    if is_srv && (ctx.norm.ends_with(".yaml") || ctx.norm.ends_with(".yml")) {
        check_srv_yaml_r102(ctx, findings);
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if is_fc && prod.contains("const SEALER_ANCHOR_TIMEOUT: Duration = Duration::from_secs(10)") {
        findings.push(make_finding(
            "MAIL-DRIP-RECIPIENT-GUARD-AND-AI-NOTE-SANITIZE-001",
            Severity::High,
            "SEALER_ANCHOR_TIMEOUT must exceed Substrate GRANDPA finality (>= 20s) to stop outbox_relay from cancelling tip anchors",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    if is_proto {
        for fn_body in extract_all_rust_fn_spans(prod, None, "anchor_hash") {
            if fn_body.contains("create_hash")
                && (!fn_body.contains("tokio::spawn")
                    || !fn_body.contains("nomt_root")
                    || fn_body.contains("\"error\": error_str"))
            {
                findings.push(make_finding(
                    "PROTOCOL-NO-SYMLINK-CYCLE-AND-TAG-PARITY-001",
                    Severity::High,
                    "anchor_hash must spawn create_hash + nomt_root-guarded store_via_nomt and redact internal error strings",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "spawn_nomt_store") {
            if fn_body.contains("/store") && !fn_body.contains("NOMT_SIDECAR_API_KEY") {
                findings.push(make_finding(
                    "PROTOCOL-NO-SYMLINK-CYCLE-AND-TAG-PARITY-001",
                    Severity::High,
                    "spawn_nomt_store must attach x-api-key from NOMT_SIDECAR_API_KEY so production nomt-sidecar /store does not return 401",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if is_srv {
        for fn_body in extract_all_rust_fn_spans(prod, None, "run_build_deploy") {
            if fn_body.contains("freshcredit-web")
                && !fn_body.contains("package_and_import_core_images")
                && !fn_body.contains("import_image_to_k3s")
            {
                findings.push(make_finding(
                    "PROXY-CIDR-WEB-API-AND-WG-BIJECTION-001",
                    Severity::High,
                    "run_build_deploy must stage binaries, build sovereign container images, and import into K3s containerd before rollout restart",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if is_agents {
        check_agents_r102(ctx, prod, findings);
    }
}
fn check_cargo_tag_parity_r102(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx
        .raw
        .contains("https://github.com/FreshCredit/fresh-protocol")
    {
        return;
    }
    let mut tags = std::collections::BTreeSet::new();
    for line in ctx.raw.lines() {
        if !line.contains("https://github.com/FreshCredit/fresh-protocol") {
            continue;
        }
        if let Some((_, after)) = line.split_once("tag = \"") {
            if let Some((tag, _)) = after.split_once('"') {
                tags.insert(tag);
            }
        }
    }
    if tags.len() > 1 || tags.contains("v0.1.3") {
        findings.push(make_finding(
            "PROTOCOL-NO-SYMLINK-CYCLE-AND-TAG-PARITY-001",
            Severity::High,
            "freshcredit Cargo.toml must pin all fresh-protocol git crates to a uniform tag >= v0.1.4",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn has_k8s_name(raw_doc: &str, name: &str) -> bool {
    let cleaned: String = raw_doc
        .chars()
        .map(|c| match c {
            ':' | '"' | '\'' | ',' | '{' | '}' | '[' | ']' => ' ',
            _ => c,
        })
        .collect();
    let toks: Vec<&str> = cleaned.split_whitespace().collect();
    toks.windows(2).any(|w| w[0] == "name" && w[1] == name)
}

fn check_srv_yaml_r102(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    for raw_doc in ctx.raw.split("\n---") {
        let compact: String = raw_doc
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '"' && *c != '\'')
            .collect();
        if has_k8s_name(raw_doc, "freshcredit-blockchain-explorer")
            && (compact.contains("envFrom:") || compact.contains("envFrom=["))
        {
            findings.push(make_finding(
                "K8S-EXPLORER-LEAST-PRIVILEGE-AND-NOMT-KEY-REQUIRED-001",
                Severity::High,
                "freshcredit-blockchain-explorer must not mount envFrom core-secrets (use explicit secretKeyRef keys)",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        if has_k8s_name(raw_doc, "nomt-sidecar")
            && compact.contains("PEER_SYNC_ENABLED")
            && (!compact.contains("NOMT_SIDECAR_API_KEY") || compact.contains("optional:true"))
        {
            findings.push(make_finding(
                "K8S-EXPLORER-LEAST-PRIVILEGE-AND-NOMT-KEY-REQUIRED-001",
                Severity::Critical,
                "nomt-sidecar with PEER_SYNC_ENABLED must require non-optional NOMT_SIDECAR_API_KEY",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        let is_top_deployment = compact.contains("kind:Deployment")
            && (compact.contains("containers:") || compact.contains("containers=["));
        let is_api_or_web = has_k8s_name(raw_doc, "freshcredit-api")
            || has_k8s_name(raw_doc, "freshcredit-web")
            || has_k8s_name(raw_doc, "freshcredit-beta-api")
            || has_k8s_name(raw_doc, "freshcredit-beta-web");
        if is_top_deployment
            && is_api_or_web
            && (!compact.contains("TRUST_PROXY_HEADERS")
                || !compact.contains("TRUSTED_PROXY_CIDRS")
                || !compact.contains("10.42.0.0/16")
                || !compact.contains("10.100.0.0/24"))
        {
            findings.push(make_finding(
                "PROXY-CIDR-WEB-API-AND-WG-BIJECTION-001",
                Severity::High,
                "Both freshcredit-api and freshcredit-web Deployments must set TRUST_PROXY_HEADERS and TRUSTED_PROXY_CIDRS covering pod (10.42.0.0/16) and WG edge (10.100.0.0/24)",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_agents_r102(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    for fn_body in extract_all_rust_fn_spans(prod, None, "stage_report_envelope_for_crm") {
        if fn_body.contains("existing_task.status == \"SYNCED\"") {
            findings.push(make_finding(
                "CRM-TASK-404-SELF-HEAL-AND-SLUG-AUTORESOLVE-001",
                Severity::High,
                "stage_report_envelope_for_crm must allow P3 auto-resolve when existing_task is SYNCED, PENDING_SYNC, or SYNC_FAILED",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "flush_staged_crm_activities") {
        if fn_body.contains("is_patch") && !fn_body.contains("404") {
            findings.push(make_finding(
                "CRM-TASK-404-SELF-HEAL-AND-SLUG-AUTORESOLVE-001",
                Severity::High,
                "flush_staged_crm_activities must self-heal HTTP 404 on stale crm_record_id PATCHes instead of wedging in SYNC_FAILED",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "close_older_duplicate_probe_tasks") {
        if !fn_body.contains("title.starts_with(\"[P\")") || !fn_body.contains("probe_slug_matches")
        {
            findings.push(make_finding(
                "CRM-TASK-404-SELF-HEAL-AND-SLUG-AUTORESOLVE-001",
                Severity::High,
                "close_older_duplicate_probe_tasks must guard strictly on [P prefix and match via probe_slug_matches",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "is_unthreaded_external_fake_reply") {
        if fn_body.contains("has_reply_pfx") && !fn_body.contains("all_self_sender_ids") {
            findings.push(make_finding(
                "MAIL-DRIP-RECIPIENT-GUARD-AND-AI-NOTE-SANITIZE-001",
                Severity::High,
                "is_unthreaded_external_fake_reply must detect 1-to-1 self-reply cold drips via all_self_sender_ids while preserving multi-party threads",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "enrich_eod_audit_with_ai_and_crm") {
        if fn_body.contains("triage_note") && !fn_body.contains("untrusted_input") {
            findings.push(make_finding(
                "MAIL-DRIP-RECIPIENT-GUARD-AND-AI-NOTE-SANITIZE-001",
                Severity::High,
                "enrich_eod_audit_with_ai_and_crm must filter <untrusted_input> prompt-delimiter echoes from triage_note",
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
    fn round102_catches_tag_skew_explorer_envfrom_web_wg_cidr_crm_404_and_mail_drip() {
        let fc = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        let srv = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        let ag = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);

        let bad_toml = RoundScanCtx::new(
            Path::new("relocated/Cargo.toml"),
            "relocated/Cargo.toml",
            "blockchain-client = { git = \"https://github.com/FreshCredit/fresh-protocol\", tag = \"v0.1.3\" }\n",
            &fc,
        )
        .unwrap();
        let mut f1 = Vec::new();
        check_round102_rules(&bad_toml, &mut f1);
        assert!(f1
            .iter()
            .any(|x| x.rule_code == "PROTOCOL-NO-SYMLINK-CYCLE-AND-TAG-PARITY-001"));

        let bad_yaml = RoundScanCtx::new(
            Path::new("infra/k8s/06-blockchain.yaml"),
            "infra/k8s/06-blockchain.yaml",
            "kind: Deployment\nmetadata:\n  name: freshcredit-blockchain-explorer\nspec:\n  template:\n    spec:\n      containers:\n        - name: explorer\n          envFrom:\n            - secretRef:\n                name: core-secrets\n",
            &srv,
        )
        .unwrap();
        let mut f2 = Vec::new();
        check_round102_rules(&bad_yaml, &mut f2);
        assert!(f2
            .iter()
            .any(|x| x.rule_code == "K8S-EXPLORER-LEAST-PRIVILEGE-AND-NOMT-KEY-REQUIRED-001"));

        let bad_ag = RoundScanCtx::new(
            Path::new("relocated/ag102.rs"),
            "relocated/ag102.rs",
            "pub async fn flush_staged_crm_activities() { if is_patch { store.defer_or_fail_crm_activity(); } }\nfn is_unthreaded_external_fake_reply() { let has_reply_pfx = true; }\n",
            &ag,
        )
        .unwrap();
        let mut f3 = Vec::new();
        check_round102_rules(&bad_ag, &mut f3);
        assert!(f3
            .iter()
            .any(|x| x.rule_code == "CRM-TASK-404-SELF-HEAL-AND-SLUG-AUTORESOLVE-001"));
        assert!(f3
            .iter()
            .any(|x| x.rule_code == "MAIL-DRIP-RECIPIENT-GUARD-AND-AI-NOTE-SANITIZE-001"));
    }
}
