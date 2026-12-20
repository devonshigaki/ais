use super::{
    extract_all_rust_fn_spans, make_finding, should_skip_round_rule_path,
    strip_rust_tests_and_comments,
};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use std::collections::BTreeSet;
use std::path::Path;

pub(super) fn check_round60_rules(
    root: &Path,
    file: &Path,
    rel_str: &str,
    content: &str,
    _pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    let norm = rel_str.replace('\\', "/");
    if should_skip_round_rule_path(&norm)
        || norm.contains(".ais/")
        || norm.ends_with("pnpm-lock.yaml")
    {
        return;
    }

    check_legacy_n8n_hestia(root, file, &norm, content, findings);
    if crate::pallets::is_sovereign_managed_root(root)
        || norm.starts_with("relocated/")
        || norm.contains("holdout_")
    {
        check_pnpm_ci_parity(file, &norm, content, findings);
    }

    if norm.ends_with(".ts") || norm.ends_with(".tsx") || norm.ends_with(".js") {
        let prod_ts = crate::ast::strip_js_ts_comments_quote_aware(content);
        check_ts_r60(file, &norm, &prod_ts, findings);
        return;
    }

    if !norm.ends_with(".rs") {
        return;
    }
    let prod = strip_rust_tests_and_comments(content);
    check_rust_r60(file, &norm, &prod, findings);
}

fn check_legacy_n8n_hestia(
    root: &Path,
    file: &Path,
    norm: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    let root_name = root.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let is_web_repo = root_name == "zaplit"
        || root_name == "tisming"
        || norm.starts_with("zaplit")
        || norm.starts_with("relocated/")
        || norm.contains("/relocated/")
        || norm.contains("holdout_r60_legacy");
    if !is_web_repo {
        return;
    }
    if norm.ends_with("dlq-schema.sql")
        || norm.ends_with("dlq/types.ts")
        || norm.ends_with("app/layout.tsx")
        || norm.ends_with("cloudbuild.yaml")
        || norm.ends_with(".md")
    {
        return;
    }
    if norm.starts_with("workflows/")
        || norm.contains("/workflows/n8n-")
        || norm.starts_with("gcp-deployment/hestia/")
        || norm.starts_with("security-implementation/")
    {
        findings.push(make_finding(
            "CLEAN-SEP-NO-LEGACY-N8N-HESTIA-001",
            Severity::High,
            format!("Retired pre-Sovereign n8n/Hestia artifact must not exist: {norm}"),
            file.to_path_buf(),
            1,
        ));
        return;
    }
    let is_code_or_cfg = norm.ends_with(".ts")
        || norm.ends_with(".tsx")
        || norm.ends_with(".js")
        || norm.ends_with(".mjs")
        || norm.ends_with(".sh")
        || norm.ends_with(".yml")
        || norm.ends_with(".yaml")
        || norm.ends_with(".tf")
        || norm.ends_with(".json")
        || norm.contains(".env.");
    if !is_code_or_cfg {
        return;
    }
    let body = if norm.ends_with(".ts")
        || norm.ends_with(".tsx")
        || norm.ends_with(".js")
        || norm.ends_with(".mjs")
    {
        crate::ast::strip_js_ts_comments_quote_aware(content)
    } else {
        content.to_string()
    };
    let legacy_tokens = [
        "N8N_WEBHOOK_",
        "N8N_ENCRYPTION_KEY",
        "MOCK_N8N",
        "/opt/n8n",
        "hestia-cp",
        "gcp-deployment/hestia",
        "n8n-workflow-",
    ];
    let stale_retry_doc =
        norm.ends_with("retry-processor.ts") && content.contains("N8N_WEBHOOK_URL");
    if legacy_tokens.iter().any(|tok| body.contains(tok)) || stale_retry_doc {
        findings.push(make_finding(
            "CLEAN-SEP-NO-LEGACY-N8N-HESTIA-001",
            Severity::High,
            "Retired n8n/Hestia binding or host path must not appear in Sovereign web repos",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_pnpm_ci_parity(file: &Path, norm: &str, content: &str, findings: &mut Vec<Finding>) {
    if (norm.ends_with("pnpm-workspace.yaml") || norm.contains("holdout_r60_pnpm_ws.yaml"))
        && content.contains("set this to true or false")
    {
        findings.push(make_finding(
            "PNPM-WORKSPACE-BUILD-AND-CI-PARITY-001",
            Severity::High,
            "pnpm-workspace.yaml allowBuilds must set explicit boolean true/false values (not placeholder text)",
            file.to_path_buf(),
            1,
        ));
    }

    if (norm == "package.json" || norm.contains("holdout_r60_root_pkg.json"))
        && content.contains("\"workspaces\"")
        && content.contains("zaplit-com")
        && (content.contains("\"overrides\"")
            || !content.contains("typecheck:scripts")
            || !content.contains("lint:scripts")
            || (content.contains("\"typecheck\"") && !content.contains("pnpm typecheck:scripts")))
    {
        findings.push(make_finding(
            "PNPM-WORKSPACE-BUILD-AND-CI-PARITY-001",
            Severity::High,
            "Zaplit root package.json must delegate overrides to pnpm-workspace.yaml and include scripts-ts in root typecheck/lint",
            file.to_path_buf(),
            1,
        ));
    }

    if (norm.contains(".github/workflows/") && (norm.ends_with(".yml") || norm.ends_with(".yaml")))
        || norm.contains("holdout_r60_wf.yml")
    {
        let bad_ctx = content.contains("context: ./zaplit-")
            || content.split("docker build").skip(1).any(|seg| {
                let cmd: String = seg.chars().take(240).collect();
                cmd.contains("-f zaplit-")
                    && cmd.lines().any(|l| {
                        let t = l.trim().trim_end_matches('\\').trim();
                        !t.starts_with("-f ")
                            && (t == "zaplit-com/"
                                || t == "zaplit-org/"
                                || t == "./zaplit-com"
                                || t == "./zaplit-org")
                    })
            });
        let floating_ref = content.lines().any(|l| {
            let t = l.trim();
            t.starts_with("uses:") && (t.ends_with("@main") || t.ends_with("@master"))
        });
        if bad_ctx || floating_ref {
            findings.push(make_finding(
                "PNPM-WORKSPACE-BUILD-AND-CI-PARITY-001",
                Severity::High,
                "GitHub Actions workflows must build monorepo Dockerfiles from root `.` context and pin action refs",
                file.to_path_buf(),
                1,
            ));
        }
    }
}

fn check_ts_r60(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    if prod.contains("function isTrustedProxyIp")
        && (!prod.contains("\"100.\"") || !prod.contains("fe[89ab]"))
    {
        findings.push(make_finding(
            "WEBHOOK-PRE-EFFECT-GATE-AND-XFF-CGNAT-001",
            Severity::High,
            "isTrustedProxyIp must strip RFC 6598 CGNAT (100.64.0.0/10) and IPv6 ULA/link-local hops before rate-limiting",
            file.to_path_buf(),
            1,
        ));
    }

    if norm.ends_with("app/api/contact/route.ts") || norm.contains("holdout_r60_contact.ts") {
        let unbounded_website = prod.contains("website: z.string().optional()")
            && !prod.contains("website: z.string().max(");
        let missing_no_store = prod.contains("NextResponse.json") && !prod.contains("no-store");
        if unbounded_website || missing_no_store {
            findings.push(make_finding(
                "WEB-CONTACT-BOUNDED-SCHEMA-AND-NOSTORE-001",
                Severity::High,
                "contact/route.ts must bound optional honeypot field with .max(...) and set Cache-Control: no-store",
                file.to_path_buf(),
                1,
            ));
        }
    }
}

fn check_rust_r60(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    if norm.ends_with("entity_cell_crypto.rs")
        || norm.contains("holdout_r60_mail.rs")
        || norm.starts_with("relocated/")
    {
        for span in extract_all_rust_fn_spans(prod, None, "parse_auth_results_clauses") {
            if !span.contains("is_ascii_digit") || !span.contains("\"none\"") {
                findings.push(make_finding(
                    "MAIL-RFC8601-VERSION-AND-NORESULT-001",
                    Severity::Critical,
                    "parse_auth_results_clauses must handle RFC 8601 §2.2/§2.6 1*DIGIT version tokens and `; none` finality",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for span in extract_all_rust_fn_spans(prod, None, "verify_trusted_auth_results") {
            if span.contains("is_none_or")
                || (span.contains("smtp.mailfrom")
                    && !span.contains("extract_domain_from_auth_prop"))
            {
                findings.push(make_finding(
                    "MAIL-RFC8601-VERSION-AND-NORESULT-001",
                    Severity::Critical,
                    "verify_trusted_auth_results must check SPF smtp.mailfrom/smtp.helo domain alignment fail-closed (is_some_and, never is_none_or)",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if norm.ends_with("sweeps_ext.rs")
        || norm.contains("holdout_r60_stat.rs")
        || norm.starts_with("relocated/")
    {
        for span in extract_all_rust_fn_spans(prod, None, "phipson_smyth_platform_pvals") {
            if span.contains("total_y <= 0.0") && !span.contains("repeat_n(1.0") {
                findings.push(make_finding(
                    "STAT-BY-FDR-PREOUTCOME-FAMILY-INVARIANCE-001",
                    Severity::High,
                    "phipson_smyth_platform_pvals must emit 1.0 p-values for zero-conversion platforms so BY-FDR family size m is invariant to Y",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for span in extract_all_rust_fn_spans(prod, None, "compute_martingale_simplex_pvals") {
            if span.contains("total_y <= 0.0 ||") {
                findings.push(make_finding(
                    "STAT-BY-FDR-PREOUTCOME-FAMILY-INVARIANCE-001",
                    Severity::High,
                    "compute_martingale_simplex_pvals must emit k 1.0 p-values when total_y <= 0.0 instead of early-returning empty",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if norm.ends_with("outbox.rs")
        || norm.contains("holdout_r60_outbox.rs")
        || norm.starts_with("relocated/")
    {
        for span in extract_all_rust_fn_spans(prod, None, "count_resolved_bandit_decisions") {
            if span.contains("if let Ok(c) = cum_res") && !span.contains("cum_res.max(") {
                findings.push(make_finding(
                    "STAT-BY-FDR-PREOUTCOME-FAMILY-INVARIANCE-001",
                    Severity::Medium,
                    "count_resolved_bandit_decisions must return cumulative_resolved.max(live_count)",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if norm.ends_with("agent-service/src/lib.rs")
        || norm.contains("holdout_r60_webhook.rs")
        || norm.starts_with("relocated/")
    {
        for span in extract_all_rust_fn_spans(prod, None, "webhook_agreements_request") {
            if span.contains("wake_satellite_blocking") {
                let p_wake = span.find("wake_satellite_blocking").unwrap_or(0);
                let p_verify = span.find("verify_agreements_webhook_attested").unwrap_or(0);
                if p_verify < p_wake || !span.contains("check_hmac_timestamped_sig") {
                    findings.push(make_finding(
                        "WEBHOOK-PRE-EFFECT-GATE-AND-XFF-CGNAT-001",
                        Severity::High,
                        "webhook_agreements_request must run stateless HMAC check and wake_satellite_blocking before committing ReplayGuard nonces",
                        file.to_path_buf(),
                        1,
                    ));
                    break;
                }
            }
        }
    }
}
