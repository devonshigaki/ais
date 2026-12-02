use super::{extract_all_rust_fn_spans, make_finding, strip_rust_line_comments_quote_aware};
use crate::findings::{Finding, Severity};
use std::path::Path;

pub(super) fn check_round28_rules(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.contains("xtask/src/compliance/") || rel_str.contains("crates/autoresearch-harness/")
    {
        return;
    }
    if !rel_str.ends_with(".rs") {
        return;
    }
    let prod = strip_rust_line_comments_quote_aware(content);
    check_osv_v19_severity_classification(file, &prod, findings);
    check_mail_audit_homoglyph_and_role_alias(file, &prod, findings);
}

fn check_osv_v19_severity_classification(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    for fn_body in extract_all_rust_fn_spans(prod, None, "scan_osv_batch") {
        let blind_vuln_p1 =
            fn_body.contains("evaluate_security_signal") && fn_body.contains("vuln_count > 0");
        let misses_classifier =
            !fn_body.contains("classify_osv_advisory") && !fn_body.contains("informational");
        if blind_vuln_p1 || misses_classifier {
            findings.push(make_finding(
                "SEC-OSV-ADVISORY-CLASSIFY-001",
                Severity::High,
                "scan_osv_batch must classify OSV v1.9 advisories by withdrawn/informational/CVSSv3+v4/categories instead of escalating every vuln_count > 0 to P1",
                file.to_path_buf(),
                1,
            ));
            return;
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "classify_osv_advisory") {
        if !fn_body.contains("withdrawn")
            || !fn_body.contains("informational")
            || (!fn_body.contains("CVSS_V4") && !fn_body.contains("CVSS:4.0"))
        {
            findings.push(make_finding(
                "SEC-OSV-ADVISORY-CLASSIFY-001",
                Severity::High,
                "classify_osv_advisory must skip withdrawn entries, separate informational=unmaintained from unsound, and score CVSS v3/v4 + categories",
                file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}

fn check_mail_audit_homoglyph_and_role_alias(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    for fn_body in extract_all_rust_fn_spans(prod, None, "examine_and_peek_folder") {
        if !fn_body.contains("REPLY-TO")
            || !fn_body.contains("AUTHENTICATION-RESULTS")
            || !fn_body.contains(" TO ") && !fn_body.contains(" TO)") && !fn_body.contains("(TO ")
        {
            findings.push(make_finding(
                "MAIL-AUDIT-HOMOGLYPH-ROLE-001",
                Severity::High,
                "examine_and_peek_folder must fetch TO, REPLY-TO, and AUTHENTICATION-RESULTS headers for spoof/alias triage",
                file.to_path_buf(),
                1,
            ));
            return;
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "is_automated_sender_or_header") {
        if fn_body.contains("\"noreply\"")
            && !fn_body.contains("normalize_leetspeak")
            && !fn_body.contains("is_spoofed_brand_or_unaligned")
        {
            findings.push(make_finding(
                "MAIL-AUDIT-HOMOGLYPH-ROLE-001",
                Severity::High,
                "is_automated_sender_or_header must normalize leetspeak local-parts and demote brand-spoofed / unaligned DKIM / Reply-To mismatch spam",
                file.to_path_buf(),
                1,
            ));
            return;
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "classify_entity_mailboxes") {
        if !fn_body.contains("cold_alias") {
            findings.push(make_finding(
                "MAIL-AUDIT-HOMOGLYPH-ROLE-001",
                Severity::High,
                "classify_entity_mailboxes must route non-primary role-alias cold outreach (e.g. press@) out of P1 SLA breaches",
                file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}
