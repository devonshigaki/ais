use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round99_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("crates/ais-core/") || ctx.norm.contains("crates/autoresearch-harness/") {
        return;
    }
    let is_agents =
        ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core);
    let is_srv = ctx.pallets.contains(&PalletKind::SovereignSrv);

    if is_srv && ctx.norm.ends_with("06-blockchain.yaml") {
        if ctx.raw.contains("--rpc-cors=none")
            && (!ctx.raw.contains("rpc-proxy")
                || !ctx.raw.contains("$http_origin")
                || !ctx.raw.contains("127.0.0.1:9945"))
        {
            findings.push(make_finding(
                "SUBSTRATE-RPC-CORS-NONE-PROXY-AND-HOST-HEADER-001",
                Severity::Critical,
                "06-blockchain.yaml validators with --rpc-cors=none must expose origin-rejecting rpc-proxy sidecar on :9944 -> 127.0.0.1:9945",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if is_srv {
        for fn_body in extract_all_rust_fn_spans(prod, None, "query_substrate_sync_state") {
            if !fn_body.contains("localhost:9944") {
                findings.push(make_finding(
                    "SUBSTRATE-RPC-CORS-NONE-PROXY-AND-HOST-HEADER-001",
                    Severity::High,
                    "query_substrate_sync_state must send Host: localhost:9944 for --rpc-cors=none Substrate RPC nodes",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "warn_on_static_k8s_manifest_drift") {
            if !fn_body.contains("has_meaningful_kubectl_diff") {
                findings.push(make_finding(
                    "SRV-KUBECTL-DIFF-IGNORE-OMITEMPTY-GENERATION-001",
                    Severity::High,
                    "warn_on_static_k8s_manifest_drift must filter omitempty generation/resourceVersion noise via has_meaningful_kubectl_diff",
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

    check_agents_r99(ctx, prod, findings);
    fn check_agents_r99(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
        for fn_body in extract_all_rust_fn_spans(prod, None, "substrate_rpc_call") {
            if !fn_body.contains("localhost:9944") {
                findings.push(make_finding(
                "SUBSTRATE-RPC-CORS-NONE-PROXY-AND-HOST-HEADER-001",
                Severity::High,
                "substrate_rpc_call must send Host: localhost:9944 for --rpc-cors=none Substrate RPC nodes",
                ctx.file.to_path_buf(),
                1,
            ));
                break;
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "classify_entity_mailboxes") {
            if fn_body.contains("!matches!(disp, ThreadDisposition::ColdAliasOutreach)") {
                findings.push(make_finding(
                "MAIL-AUDIT-ACTIVE-CONTACTS-REPLIED-ONLY-001",
                Severity::High,
                "classify_entity_mailboxes must only record active_external_contacts from replied threads, never unreplied inbound breaches",
                ctx.file.to_path_buf(),
                1,
            ));
                break;
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "is_automated_sender_or_header") {
            if fn_body.contains("RBL_") && !fn_body.contains("ABUSE_SURBL") {
                findings.push(make_finding(
                "MAIL-AUDIT-ACTIVE-CONTACTS-REPLIED-ONLY-001",
                Severity::High,
                "is_automated_sender_or_header must check ABUSE_SURBL/URIBL/DBL and high Rspamd scores alongside RBL_",
                ctx.file.to_path_buf(),
                1,
            ));
                break;
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "run_entity_eod_email_audit") {
            if fn_body.contains("read_but_unanswered")
                && (!fn_body.contains("triage_inbound_communication")
                    || !fn_body.contains("rspamd_score"))
            {
                findings.push(make_finding(
                "MAIL-AUDIT-ACTIVE-CONTACTS-REPLIED-ONLY-001",
                Severity::High,
                "run_entity_eod_email_audit must pass rspamd_score into triage_inbound_communication across sla_breaches and read_but_unanswered",
                ctx.file.to_path_buf(),
                1,
            ));
                break;
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "scan_osv_batch_with_store") {
            if fn_body.contains("split_once(']')")
                || (!fn_body.contains("CAPTURE_OSV_IDS")
                    && !fn_body.contains("scan_osv_batch_collect_ids"))
            {
                findings.push(make_finding(
                "OSV-DELTA-DIRECT-ID-SET-AND-SLUG-PARITY-001",
                Severity::High,
                "scan_osv_batch_with_store must track advisory IDs directly via CAPTURE_OSV_IDS without scraping truncated summaries",
                ctx.file.to_path_buf(),
                1,
            ));
                break;
            }
            if fn_body.contains("env.title =") {
                findings.push(make_finding(
                "OSV-DELTA-DIRECT-ID-SET-AND-SLUG-PARITY-001",
                Severity::High,
                "scan_osv_batch_with_store must preserve canonical env.title on P3 baseline demotion so Twenty CRM tasks auto-resolve",
                ctx.file.to_path_buf(),
                1,
            ));
                break;
            }
        }
        for fn_body in extract_all_rust_fn_spans(prod, None, "with_archive_dir") {
            if fn_body.contains("create_dir_all") && !fn_body.contains("set_permissions") {
                findings.push(make_finding(
                "SECRETARY-ARCHIVE-EXISTING-CHMOD-0600-001",
                Severity::High,
                "SecretaryReporter::with_archive_dir must tighten existing report archives and directory via set_permissions(0o600/0o700)",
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
    fn round99_catches_substrate_host_mail_tautology_osv_scrape_archive_chmod_and_kubectl_diff() {
        let ag = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
        let srv = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);

        let bad_srv = RoundScanCtx::new(
            Path::new("relocated/srv99.rs"),
            "relocated/srv99.rs",
            "fn query_substrate_sync_state(e: &str) { let _ = e; }\nfn warn_on_static_k8s_manifest_drift() { let code = 1; }\n",
            &srv,
        )
        .unwrap();
        let mut f_srv = Vec::new();
        check_round99_rules(&bad_srv, &mut f_srv);
        assert!(f_srv
            .iter()
            .any(|x| x.rule_code == "SUBSTRATE-RPC-CORS-NONE-PROXY-AND-HOST-HEADER-001"));
        assert!(f_srv
            .iter()
            .any(|x| x.rule_code == "SRV-KUBECTL-DIFF-IGNORE-OMITEMPTY-GENERATION-001"));

        let bad_ag = RoundScanCtx::new(
            Path::new("relocated/ag99.rs"),
            "relocated/ag99.rs",
            "async fn substrate_rpc_call() {}\nfn classify_entity_mailboxes() { if !matches!(disp, ThreadDisposition::ColdAliasOutreach) { audit.active_external_contacts.push(a); } }\npub async fn scan_osv_batch_with_store() { let _ = env.summary.split_once(']'); env.title = \"x\".into(); }\npub fn with_archive_dir() { let _ = create_dir_all(&dir); }\n",
            &ag,
        )
        .unwrap();
        let mut f_ag = Vec::new();
        check_round99_rules(&bad_ag, &mut f_ag);
        for code in [
            "SUBSTRATE-RPC-CORS-NONE-PROXY-AND-HOST-HEADER-001",
            "MAIL-AUDIT-ACTIVE-CONTACTS-REPLIED-ONLY-001",
            "OSV-DELTA-DIRECT-ID-SET-AND-SLUG-PARITY-001",
            "SECRETARY-ARCHIVE-EXISTING-CHMOD-0600-001",
        ] {
            assert!(
                f_ag.iter().any(|x| x.rule_code == code),
                "missing expected rule {code}"
            );
        }
    }
}
