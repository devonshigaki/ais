use super::{
    extract_all_rust_fn_spans, extract_all_rust_fn_spans_containing, make_finding,
    strip_rust_line_comments_quote_aware,
};
use crate::findings::{Finding, Severity};
use std::path::Path;

pub(super) fn check_round23_rules(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.contains("xtask/src/compliance/") || rel_str.contains("crates/autoresearch-harness/")
    {
        return;
    }
    if rel_str.ends_with("dynamic-k8s.yml") {
        check_traefik_webhook_scope_and_priority(file, content, findings);
        return;
    }
    if rel_str.ends_with("failover-worker.js") {
        check_edge_failover_agent_webhook_buffer(file, content, findings);
        return;
    }
    if !rel_str.ends_with(".rs") {
        return;
    }
    let prod = strip_rust_line_comments_quote_aware(content);
    check_twenty_metadata_gql_strict(file, &prod, findings);
    check_mail_rspamd_rfc3834_demote(file, &prod, findings);
    check_cal_jitsi_jwt_and_meet_meta(file, &prod, findings);
    check_telemetry_signal_calibration(file, &prod, findings);
}

fn check_twenty_metadata_gql_strict(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    if prod.contains("createOneField") && prod.contains("\"RICH_TEXT_V2\"") {
        findings.push(make_finding(
            "TWENTY-METADATA-GQL-STRICT-001",
            Severity::Critical,
            "Twenty /metadata createOneField must use FieldMetadataType::RICH_TEXT, not invalid RICH_TEXT_V2",
            file.to_path_buf(),
            1,
        ));
    }
    for fn_body in extract_all_rust_fn_spans_containing(prod, "createOneObject") {
        if !fn_body.contains("\"errors\"") && !fn_body.contains("parse_graphql_json") {
            findings.push(make_finding(
                "TWENTY-METADATA-GQL-STRICT-001",
                Severity::Critical,
                "Twenty /metadata mutations must parse JSON response and fail closed on GraphQL errors[]",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "verify_twenty_content_schema") {
        if fn_body.contains("objects(paging:") && !fn_body.contains("bodyMarkdown") {
            findings.push(make_finding(
                "TWENTY-METADATA-GQL-STRICT-001",
                Severity::High,
                "verify_twenty_content_schema must verify required custom fields (e.g. bodyMarkdown), not object names alone",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in extract_all_rust_fn_spans_containing(prod, "createWebhook") {
        if fn_body.contains("svc.cluster.local") {
            findings.push(make_finding(
                "TWENTY-METADATA-GQL-STRICT-001",
                Severity::Critical,
                "Twenty webhook targetUrl must use public https://webhooks.freshcredit.com (OUTBOUND_HTTP_SAFE_MODE_ENABLED blocks ClusterIPs)",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_mail_rspamd_rfc3834_demote(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    if prod.contains("BODY.PEEK[HEADER.FIELDS")
        && (!prod.contains("LIST-ID")
            || !prod.contains("X-SPAMD-RESULT")
            || !prod.contains("CONTENT-TYPE"))
    {
        findings.push(make_finding(
            "MAIL-RSPAMD-RFC3834-DEMOTE-002",
            Severity::High,
            "IMAP HEADER.FIELDS fetch must request LIST-ID, X-SPAMD-RESULT, and CONTENT-TYPE",
            file.to_path_buf(),
            1,
        ));
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "is_automated_sender_or_header") {
        if fn_body.contains("bounces+") {
            findings.push(make_finding(
                "MAIL-RSPAMD-RFC3834-DEMOTE-002",
                Severity::High,
                "is_automated_sender_or_header must never blanket-filter SendGrid bounces+ 1:1 external senders",
                file.to_path_buf(),
                1,
            ));
        }
        if (fn_body.contains("x_spamd_result") || prod.contains("struct ImapHeaderMessage"))
            && (!fn_body.contains("RBL_") || !fn_body.contains("noreply-"))
        {
            findings.push(make_finding(
                "MAIL-RSPAMD-RFC3834-DEMOTE-002",
                Severity::High,
                "is_automated_sender_or_header must demote noreply-*@ senders and Rspamd RBL_/PHISHING symbols",
                file.to_path_buf(),
                1,
            ));
        }
    }
}

fn check_cal_jitsi_jwt_and_meet_meta(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    for fn_body in extract_all_rust_fn_spans(prod, None, "write_meet_booking_metadata") {
        if !fn_body.contains("is_valid_meet_slug") || !fn_body.contains("\"entity\"") {
            findings.push(make_finding(
                "CAL-JITSI-JWT-AND-MEET-META-001",
                Severity::High,
                "write_meet_booking_metadata must validate room slug (is_valid_meet_slug) and write entity attribution",
                file.to_path_buf(),
                1,
            ));
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "mint_jitsi_moderator_jwt") {
        if !fn_body.contains("30 * 86_400") && !fn_body.contains("2_592_000") {
            findings.push(make_finding(
                "CAL-JITSI-JWT-AND-MEET-META-001",
                Severity::High,
                "mint_jitsi_moderator_jwt must cap JWT exp <= 30d",
                file.to_path_buf(),
                1,
            ));
        }
    }
}

fn check_traefik_webhook_scope_and_priority(
    file: &Path,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if let Some(pos) = content.find("crm-webhooks-https:") {
        let blk: String = content[pos..].chars().take(260).collect();
        if blk.contains("PathPrefix(`/webhooks/`)") {
            findings.push(make_finding(
                "TRAEFIK-PRIORITY-AND-WEBHOOK-SCOPE-001",
                Severity::High,
                "dynamic-k8s.yml crm-webhooks-http[s] must scope strictly to /webhooks/apollo-phone (never broad PathPrefix('/webhooks/'))",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if content.contains("beta-core-web-upload-http:") && content.contains("beta-core-web-api-http:")
    {
        let up: String = content[content.find("beta-core-web-upload-http:").unwrap_or(0)..]
            .chars()
            .take(260)
            .collect();
        let api: String = content[content.find("beta-core-web-api-http:").unwrap_or(0)..]
            .chars()
            .take(1500)
            .collect();
        if up.contains("priority: 100") && api.contains("priority: 100") {
            findings.push(make_finding(
                "TRAEFIK-PRIORITY-AND-WEBHOOK-SCOPE-001",
                Severity::Medium,
                "dynamic-k8s.yml overlapping upload and web-api routers must not tie at equal priority: 100",
                file.to_path_buf(),
                1,
            ));
        }
    }
}

fn check_edge_failover_agent_webhook_buffer(
    file: &Path,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if content.contains("tryDispatchWebhookOrStateless")
        && content.contains("isAgentWebhookPath")
        && content.contains("coord.mode !== \"GCP_PROMOTED\"")
        && !content.contains("canBufferAgentDuringPromoted")
    {
        findings.push(make_finding(
            "EDGE-FAILOVER-AGENT-WEBHOOK-BUFFER-001",
            Severity::Critical,
            "failover-worker.js must buffer agent webhooks in DO SQLite during GCP_PROMOTED when !GCP_AGENT_STANDBY_URL",
            file.to_path_buf(),
            1,
        ));
    }
    if content.contains("replayBufferedWebhookRow")
        && content.contains(
            "if (liveView.leader === \"gcpEdge\" && isAgentWebhookPath && !standbyTarget)",
        )
    {
        let idx = content
            .find("if (liveView.leader === \"gcpEdge\" && isAgentWebhookPath && !standbyTarget)")
            .unwrap_or(0);
        let blk: String = content[idx..].chars().take(180).collect();
        if blk.contains("return \"halt\";") {
            findings.push(make_finding(
                "EDGE-FAILOVER-AGENT-WEBHOOK-BUFFER-001",
                Severity::High,
                "replayBufferedWebhookRow must return \"continue\" (not head-of-line \"halt\") when skipping unconfigured GCP agent standby",
                file.to_path_buf(),
                1,
            ));
        }
    }
}

fn check_telemetry_signal_calibration(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    for fn_body in extract_all_rust_fn_spans(prod, None, "evaluate_security_signal") {
        if fn_body.contains("else {\n            ReportPriority::P2\n        }")
            || fn_body.contains("else { ReportPriority::P2 }")
        {
            findings.push(make_finding(
                "TELEMETRY-SIGNAL-NOISE-CALIBRATION-001",
                Severity::Medium,
                "evaluate_security_signal must emit ReportPriority::P3 when critical == false (vulns_found == 0)",
                file.to_path_buf(),
                1,
            ));
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "fetch_github_engineering_report") {
        if fn_body.contains("workflow_runs") && !fn_body.contains("created_at") {
            findings.push(make_finding(
                "TELEMETRY-SIGNAL-NOISE-CALIBRATION-001",
                Severity::Medium,
                "fetch_github_engineering_report must filter workflow_runs by created_at >= since_iso",
                file.to_path_buf(),
                1,
            ));
        }
    }
}
