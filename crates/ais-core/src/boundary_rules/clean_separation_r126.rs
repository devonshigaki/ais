use super::{
    extract_all_rust_fn_spans_with_1hop_helpers, make_finding, parse_yaml_docs, RoundScanCtx,
};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round126_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/ais-cli/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
        || ctx.norm.ends_with(".md")
        || ctx.norm.contains("/docs/")
        || ctx.norm.starts_with("docs/")
    {
        return;
    }

    let is_agents =
        ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core);
    let is_srv =
        ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core);

    if is_srv
        && (ctx.norm.ends_with("06-blockchain.yaml")
            || ctx.norm.contains("relocated/r126/blockchain.yaml"))
    {
        check_substrate_eve_observer_r126(ctx, findings);
    }

    if is_srv
        && (ctx.norm.ends_with("user-patches.sh")
            || ctx.norm.contains("relocated/r126/user-patches.sh"))
    {
        check_postfix_smtp_header_checks_r126(ctx, findings);
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if !is_agents {
        return;
    }

    check_freshprotocol_did_and_hrana_r126(ctx, prod, findings);
    check_crm_tier_tombstone_and_rollup_r126(ctx, prod, findings);
    check_ui_strict_csp_r126(ctx, prod, findings);
}

fn check_substrate_eve_observer_r126(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    for doc in parse_yaml_docs(ctx.raw) {
        if doc["kind"].as_str() != Some("Deployment")
            || doc["metadata"]["name"].as_str() != Some("substrate-node-eve")
        {
            continue;
        }
        let Some(containers) = doc["spec"]["template"]["spec"]["containers"].as_sequence() else {
            continue;
        };
        for c in containers {
            if c["name"].as_str() != Some("substrate-node") {
                continue;
            }
            let args: Vec<&str> = c["args"]
                .as_sequence()
                .into_iter()
                .flatten()
                .filter_map(|v| v.as_str())
                .collect();
            if args.iter().any(|&a| {
                a == "--eve"
                    || a == "--validator"
                    || a == "--sync=warp"
                    || a.starts_with("--sync=fast")
            }) {
                findings.push(make_finding(
                    "K8S-SUBSTRATE-OBSERVER-NO-VALIDATOR-ALIAS-001",
                    Severity::High,
                    "substrate-node-eve persistent-PVC observer must not pass --eve, --validator, --sync=warp, or --sync=fast",
                    ctx.file.to_path_buf(),
                    1,
                ));
                return;
            }
        }
    }
}

fn check_postfix_smtp_header_checks_r126(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let clobbers_inbound = ctx.raw.contains("\"header_checks =")
        || ctx.raw.contains("'header_checks =")
        || ctx.raw.contains("relayhost = [10.101.0.1]:15870");
    if clobbers_inbound {
        findings.push(make_finding(
            "MAIL-POSTFIX-SMTP-HEADER-CHECKS-NO-CLOBBER-001",
            Severity::High,
            "user-patches.sh must use smtp_header_checks (never clobber inbound header_checks or hardcode dead relayhost 10.101.0.1:15870)",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_freshprotocol_did_and_hrana_r126(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if prod.contains("struct ZaplitDidAuthority") {
        let uses_raw_hash_multicodec =
            prod.contains("fn derive_public_multicodec") && !prod.contains("Ed25519KeyPair");
        let symmetric_verify = prod.contains("impl DidVerifier for ZaplitDidAuthority")
            && !prod.contains("UnparsedPublicKey");
        let debug_secret = prod.contains("root_secret")
            && prod.contains("#[derive(Debug")
            && !prod.contains("impl std::fmt::Debug for ZaplitDidAuthority");
        if uses_raw_hash_multicodec || symmetric_verify || debug_secret {
            findings.push(make_finding(
                "CRYPTO-DIDKEY-CURVE-AND-ASYMMETRIC-VERIFY-001",
                Severity::Critical,
                "ZaplitDidAuthority must use Ed25519KeyPair curve points, asymmetric UnparsedPublicKey::verify, and redacted Debug",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }

    if prod.contains("impl UserDbAdapter for ZaplitUserDbAdapter")
        && (!prod.contains("/v1/namespaces/") || !prod.contains("/v2/pipeline"))
    {
        findings.push(make_finding(
            "SQLD-HRANA-NAMESPACE-PROVISION-AND-PIPELINE-001",
            Severity::High,
            "ZaplitUserDbAdapter must provision and query remote sqld via /v1/namespaces/{ns}/create and /v1/namespaces/{ns}/v2/pipeline",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_crm_tier_tombstone_and_rollup_r126(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for fn_name in [
        "audit_company_backlog_record",
        "audit_person_backlog_record",
    ] {
        if prod.contains(&format!("fn {fn_name}")) {
            for body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, fn_name) {
                let bad_company_tier = body.contains("\"companyTier\": \"DISQUALIFIED\"")
                    || body.contains("\"companyTier\": \"ICP_CANDIDATE\"");
                let blind_tombstone =
                    body.contains("\"AUDITED\"") && !body.contains("is_success()");
                if bad_company_tier || blind_tombstone {
                    findings.push(make_finding(
                        "CRM-TIER-SELECT-AND-2XX-TOMBSTONE-GUARD-001",
                        Severity::Critical,
                        "CRM backlog audit must use SELECT letters (A..D) for companyTier/personTier and gate AUDITED tombstones on 2xx PATCH status",
                        ctx.file.to_path_buf(),
                        1,
                    ));
                    break;
                }
            }
        }
    }

    if prod.contains("fn load_daily_hitl_counts") {
        for body in
            extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "load_daily_hitl_counts")
        {
            if body.contains("utc_day * 86_400") || !body.contains("saturating_sub(86_400)") {
                findings.push(make_finding(
                    "REPORT-ROLLUP-TRAILING-24H-NO-MIDNIGHT-ZERO-001",
                    Severity::High,
                    "load_daily_hitl_counts must use trailing 24h (now_unix.saturating_sub(86_400)) to prevent 00:00 UTC metric zeroing",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_ui_strict_csp_r126(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if prod.contains("fn security_html_headers") {
        for body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "security_html_headers")
        {
            if body.contains("'unsafe-inline'") {
                findings.push(make_finding(
                    "UI-STRICT-CSP-NO-UNSAFE-INLINE-001",
                    Severity::High,
                    "Zaplit UI security_html_headers must serve strict script-src 'self'; style-src 'self' CSP without 'unsafe-inline'",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if prod.contains("fn zaplit_protocol_anchor_check") {
        for body in
            extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "zaplit_protocol_anchor_check")
        {
            if !body.contains("sec-fetch-site") {
                findings.push(make_finding(
                    "UI-STRICT-CSP-NO-UNSAFE-INLINE-001",
                    Severity::High,
                    "zaplit_protocol_anchor_check POST handler must enforce sec-fetch-site origin check",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}
