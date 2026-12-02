use super::{
    extract_all_rust_fn_spans, extract_all_rust_fn_spans_containing, make_finding,
    strip_rust_line_comments_quote_aware,
};
use crate::findings::{Finding, Severity};
use std::path::Path;

pub(super) fn check_round22_rules(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.contains("xtask/src/compliance/") || rel_str.contains("crates/autoresearch-harness/")
    {
        return;
    }
    if rel_str.ends_with(".ts") || rel_str.ends_with(".tsx") {
        check_web_intracluster_form_url(file, rel_str, content, findings);
        return;
    }
    if rel_str.ends_with("dynamic-k8s.yml") {
        check_sablier_scanner_sink_and_ua(file, content, findings);
        return;
    }
    if rel_str.ends_with(".yaml") || rel_str.ends_with(".yml") || rel_str.ends_with(".sql") {
        check_webhook_namespace_live_parity(file, rel_str, content, findings);
        return;
    }
    if !rel_str.ends_with(".rs") {
        return;
    }
    let prod = strip_rust_line_comments_quote_aware(content);
    check_srv_k3s_rollout_runtime_agnostic(file, rel_str, &prod, findings);
    check_steward_pgstat_dbid_scope(file, rel_str, &prod, findings);
    check_agent_osv_priority_and_sbom(file, rel_str, &prod, findings);
    check_webhook_namespace_live_parity(file, rel_str, &prod, findings);
}

fn check_web_intracluster_form_url(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if !(rel_str.ends_with("/api/contact/route.ts") || content.contains("SOVEREIGN_AGENT_FORM_URL"))
    {
        return;
    }
    let has_https_only_guard = content.contains("!agentFormUrl.startsWith(\"https://\")")
        || content.contains("!agentFormUrl.startsWith('https://')");
    if has_https_only_guard && !content.contains("svc.cluster.local") {
        findings.push(make_finding(
            "WEB-INTRACLUSTER-FORM-URL-002",
            Severity::High,
            "Contact/form forwarder must allow intra-cluster http://sovereign-agent.sovereign-system.svc.cluster.local alongside https://",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_srv_k3s_rollout_runtime_agnostic(
    file: &Path,
    rel_str: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if !(rel_str.ends_with("ops/web_deploy.rs") || rel_str.ends_with("ops/agent_deploy.rs")) {
        return;
    }
    if prod.contains("containerd.sock") && !prod.contains("/etc/rancher/k3s/k3s.yaml") {
        findings.push(make_finding(
            "SRV-K3S-ROLLOUT-RUNTIME-AGNOSTIC-001",
            Severity::High,
            "Deploy orchestrators must check /etc/rancher/k3s/k3s.yaml alongside containerd.sock for Docker-backed K3s",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_steward_pgstat_dbid_scope(
    file: &Path,
    rel_str: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if !rel_str.ends_with("ops/steward.rs") || !prod.contains("FROM pg_stat_statements") {
        return;
    }
    if !prod.contains("current_database()") || !prod.contains("pgbench") {
        findings.push(make_finding(
            "STEWARD-PGSTAT-DBID-SCOPE-001",
            Severity::High,
            "Steward pg_stat_statements query must filter by current_database() dbid and exclude pgbench noise",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_sablier_scanner_sink_and_ua(file: &Path, content: &str, findings: &mut Vec<Finding>) {
    if content.contains("sablier-sign-org:")
        && content.contains("sablierUrl:")
        && (!content.contains("uptimerobot") || !content.contains("curl"))
    {
        findings.push(make_finding(
            "SABLIER-SCANNER-SINK-AND-UA-002",
            Severity::High,
            "dynamic-k8s.yml Sablier ignoreUserAgent must exclude curl/undici/axios/uptimerobot/betterstack probes from waking cold satellites",
            file.to_path_buf(),
            1,
        ));
    }
    if content.contains("sablier-scanner-sink-org")
        && (!content.contains("Method(`HEAD`)")
            || !content.contains("/.well-known/")
            || !content.contains("/sitemap.xml"))
    {
        findings.push(make_finding(
            "SABLIER-SCANNER-SINK-AND-UA-002",
            Severity::High,
            "dynamic-k8s.yml scanner-sink routers must absorb Method(`HEAD`), /.well-known/, and /sitemap.xml probes before Sablier",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_agent_osv_priority_and_sbom(
    file: &Path,
    rel_str: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("agent-roles/src/security.rs") {
        for fn_body in extract_all_rust_fn_spans(prod, None, "scan_osv_batch") {
            if !fn_body.contains("ReportPriority::P3") {
                findings.push(make_finding(
                    "AGENT-OSV-PRIORITY-AND-SBOM-001",
                    Severity::High,
                    "scan_osv_batch must emit ReportPriority::P3 when vuln_count == 0 instead of P2 warning noise",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if rel_str.ends_with("agent-service/src/sweeps_ext.rs") {
        for fn_body in extract_all_rust_fn_spans_containing(prod, "scan_osv_batch") {
            if !fn_body.contains("load_dependency_sbom_packages") {
                findings.push(make_finding(
                    "AGENT-OSV-PRIORITY-AND-SBOM-001",
                    Severity::High,
                    "sweep_platform_health must load SBOM dependencies via load_dependency_sbom_packages instead of a 2-crate literal",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_webhook_namespace_live_parity(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.contains("boundary_rules/")
        || rel_str.contains("autoresearch")
        || rel_str.ends_with(".md")
    {
        return;
    }
    if content.contains("crm-integrations.freshcredit.svc.cluster.local")
        || content.contains(".freshcredit.svc.cluster.local")
    {
        findings.push(make_finding(
            "WEBHOOK-NAMESPACE-LIVE-PARITY-001",
            Severity::Critical,
            "Retired .freshcredit.svc.cluster.local webhook host found; use .freshcredit-com.svc.cluster.local. or sovereign-agent.sovereign-system.svc.cluster.local.",
            file.to_path_buf(),
            1,
        ));
    }
}
