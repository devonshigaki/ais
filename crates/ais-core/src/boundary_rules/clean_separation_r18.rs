use super::{extract_all_rust_fn_spans, make_finding, strip_rust_line_comments_quote_aware};
use crate::findings::{Finding, Severity};
use std::path::Path;

fn collect_ts_fn_spans_in_node(
    node: tree_sitter::Node<'_>,
    bytes: &[u8],
    fn_name: &str,
    out: &mut Vec<String>,
) {
    let kind = node.kind();
    let matched = match kind {
        "function_declaration" | "method_definition" => node
            .child_by_field_name("name")
            .and_then(|n| n.utf8_text(bytes).ok())
            .is_some_and(|n| n == fn_name),
        "variable_declarator" => {
            let name_ok = node
                .child_by_field_name("name")
                .and_then(|n| n.utf8_text(bytes).ok())
                .is_some_and(|n| n == fn_name);
            let val_is_fn = node.child_by_field_name("value").is_some_and(|v| {
                matches!(
                    v.kind(),
                    "arrow_function" | "function_expression" | "function"
                )
            });
            name_ok && val_is_fn
        }
        _ => false,
    };
    if matched {
        if let Ok(txt) = node.utf8_text(bytes) {
            out.push(txt.to_string());
        }
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_ts_fn_spans_in_node(child, bytes, fn_name, out);
    }
}

pub(super) fn extract_all_ts_fn_spans(src: &str, is_tsx: bool, fn_name: &str) -> Vec<String> {
    if !src.contains(fn_name) {
        return Vec::new();
    }
    thread_local! {
        static TS_PARSER: std::cell::RefCell<Option<tree_sitter::Parser>> =
            const { std::cell::RefCell::new(None) };
        static TSX_PARSER: std::cell::RefCell<Option<tree_sitter::Parser>> =
            const { std::cell::RefCell::new(None) };
    }
    let parse_with = |cell: &std::cell::RefCell<Option<tree_sitter::Parser>>,
                      lang: tree_sitter::Language|
     -> Vec<String> {
        let mut slot = cell.borrow_mut();
        if slot.is_none() {
            let mut p = tree_sitter::Parser::new();
            if p.set_language(&lang).is_err() {
                return Vec::new();
            }
            *slot = Some(p);
        }
        let Some(parser) = slot.as_mut() else {
            return Vec::new();
        };
        let Some(tree) = parser.parse(src, None) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        collect_ts_fn_spans_in_node(tree.root_node(), src.as_bytes(), fn_name, &mut out);
        out
    };
    if is_tsx {
        TSX_PARSER.with(|c| parse_with(c, tree_sitter_typescript::language_tsx()))
    } else {
        TS_PARSER.with(|c| parse_with(c, tree_sitter_typescript::language_typescript()))
    }
}

fn ts_node_matches_callee(node: tree_sitter::Node<'_>, bytes: &[u8], callee: &str) -> bool {
    if node.kind() == "call_expression" {
        if let Some(func) = node.child_by_field_name("function") {
            let matched = match func.kind() {
                "identifier" => func.utf8_text(bytes).ok() == Some(callee),
                "member_expression" => {
                    func.child_by_field_name("property")
                        .and_then(|p| p.utf8_text(bytes).ok())
                        == Some(callee)
                }
                _ => false,
            };
            if matched {
                return true;
            }
        }
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if ts_node_matches_callee(child, bytes, callee) {
            return true;
        }
    }
    false
}

fn is_ts_fn_node(kind: &str) -> bool {
    matches!(
        kind,
        "function_declaration" | "arrow_function" | "function_expression" | "method_definition"
    )
}

fn collect_ts_fn_bodies_calling_node(
    node: tree_sitter::Node<'_>,
    bytes: &[u8],
    callee: &str,
    out: &mut Vec<String>,
) -> bool {
    let mut child_matched = false;
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if collect_ts_fn_bodies_calling_node(child, bytes, callee, out) {
            child_matched = true;
        }
    }
    if is_ts_fn_node(node.kind()) {
        if child_matched {
            return true;
        }
        if ts_node_matches_callee(node, bytes, callee) {
            if let Ok(txt) = node.utf8_text(bytes) {
                out.push(txt.to_string());
            }
            return true;
        }
    }
    child_matched
}

fn parse_ts_root<F, R>(src: &str, is_tsx: bool, f: F) -> Option<R>
where
    F: FnOnce(tree_sitter::Node<'_>) -> R,
{
    thread_local! {
        static TS_CALL_PARSER: std::cell::RefCell<Option<tree_sitter::Parser>> =
            const { std::cell::RefCell::new(None) };
        static TSX_CALL_PARSER: std::cell::RefCell<Option<tree_sitter::Parser>> =
            const { std::cell::RefCell::new(None) };
    }
    let run = |cell: &std::cell::RefCell<Option<tree_sitter::Parser>>,
               lang: tree_sitter::Language|
     -> Option<R> {
        let mut slot = cell.borrow_mut();
        if slot.is_none() {
            let mut p = tree_sitter::Parser::new();
            if p.set_language(&lang).is_err() {
                return None;
            }
            *slot = Some(p);
        }
        let parser = slot.as_mut()?;
        let tree = parser.parse(src, None)?;
        Some(f(tree.root_node()))
    };
    if is_tsx {
        TSX_CALL_PARSER.with(|c| run(c, tree_sitter_typescript::language_tsx()))
    } else {
        TS_CALL_PARSER.with(|c| run(c, tree_sitter_typescript::language_typescript()))
    }
}

pub(super) fn ts_fn_bodies_calling(src: &str, is_tsx: bool, callee: &str) -> Vec<String> {
    if !src.contains(callee) {
        return Vec::new();
    }
    parse_ts_root(src, is_tsx, |root| {
        let mut out = Vec::new();
        collect_ts_fn_bodies_calling_node(root, src.as_bytes(), callee, &mut out);
        out
    })
    .unwrap_or_default()
}

pub(super) fn ts_calls_fn(src: &str, is_tsx: bool, callee: &str) -> bool {
    if !src.contains(callee) {
        return false;
    }
    parse_ts_root(src, is_tsx, |root| {
        ts_node_matches_callee(root, src.as_bytes(), callee)
    })
    .unwrap_or(false)
}

pub(super) fn check_round18_rules(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.contains("xtask/src/compliance/") || rel_str.contains("crates/autoresearch-harness/")
    {
        return;
    }
    check_web_form_and_feed_r18(file, rel_str, content, findings);
    check_k8s_and_docker_r18(file, rel_str, content, findings);
    if !rel_str.ends_with(".rs") {
        return;
    }
    let prod = strip_rust_line_comments_quote_aware(content);
    check_rust_cal_stat_beta_r18(file, rel_str, &prod, findings);
}

fn check_web_form_and_feed_r18(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    let is_ts = rel_str.ends_with(".ts") || rel_str.ends_with(".tsx");
    if !is_ts {
        return;
    }
    if content.contains("onSubmit={(e) => e.preventDefault()}")
        || content.contains("onSubmit={e => e.preventDefault()}")
    {
        findings.push(make_finding(
            "WEB-ENTITY-FORM-PARITY-001",
            Severity::Critical,
            "Contact/form handler silently swallows submissions with no-op e.preventDefault()",
            file.to_path_buf(),
            1,
        ));
    }
    let is_tsx = rel_str.ends_with(".tsx");
    for fn_name in ["hashIP", "hashEmail", "resolveAuditHashSalt"] {
        for fn_body in extract_all_ts_fn_spans(content, is_tsx, fn_name) {
            if fn_body.contains("IP_HASH_SALT") && fn_body.contains("throw new Error") {
                findings.push(make_finding(
                    "WEB-ENTITY-FORM-PARITY-001",
                    Severity::Critical,
                    "IP/email GDPR log hashing must not throw uncaught 500s in production when IP_HASH_SALT is unset",
                    file.to_path_buf(),
                    1,
                ));
            }
            if fn_body.contains("createHash(") && !fn_body.contains("createHmac(") {
                findings.push(make_finding(
                    "SEC-GDPR-HMAC-SALT-001",
                    Severity::High,
                    "GDPR IP/email pseudonymization must use keyed createHmac('sha256', ...) instead of unkeyed createHash",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
    for salt_body in extract_all_ts_fn_spans(content, is_tsx, "resolveAuditHashSalt") {
        if salt_body.contains("ephemeral-gdpr-salt-") {
            findings.push(make_finding(
                "SEC-GDPR-HMAC-SALT-001",
                Severity::High,
                "Audit hash fallback salt must use per-process CSPRNG randomBytes(32), never deterministic date string",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if (rel_str.contains("/api/")
        || rel_str.ends_with("route.ts")
        || rel_str.ends_with("route.tsx"))
        && content.contains("SOVEREIGN_AGENT_FORM_URL")
        && content.contains("await request.text()")
    {
        findings.push(make_finding(
            "WEB-STREAM-AND-REDIS-LUA-001",
            Severity::High,
            "Next.js form API route must bound chunked request.body streams incrementally instead of buffering via await request.text()",
            file.to_path_buf(),
            1,
        ));
    }
    if content.contains("slidingWindowScript")
        && (content.contains("key .. ':seq'") || content.contains("key .. \":seq\""))
    {
        findings.push(make_finding(
            "WEB-STREAM-AND-REDIS-LUA-001",
            Severity::High,
            "Redis slidingWindowScript must stay within KEYS[1] (no undeclared ':seq' key causing CROSSSLOT/TTL leaks)",
            file.to_path_buf(),
            1,
        ));
    }
    if (rel_str.contains("/api/")
        || rel_str.ends_with("route.ts")
        || rel_str.ends_with("route.tsx"))
        && content.contains("N8N_WEBHOOK_URL")
        && !content.contains("SOVEREIGN_AGENT_FORM_URL")
    {
        findings.push(make_finding(
            "WEB-ENTITY-FORM-PARITY-001",
            Severity::Critical,
            "Form API route targets legacy N8N_WEBHOOK_URL without HMAC SOVEREIGN_AGENT_FORM_URL forwarding",
            file.to_path_buf(),
            1,
        ));
    }
    if content.contains("SOVEREIGN_AGENT_FEED_URL") {
        let has_no_store =
            content.contains("cache: \"no-store\"") || content.contains("cache: 'no-store'");
        let has_cap = content.contains("MAX_AGENT_FEED_BYTES");
        let has_slug = content.contains("SLUG_RE") || content.contains("sanitizeAgentSlug");
        if has_no_store || !has_cap || !has_slug {
            findings.push(make_finding(
                "WEB-AGENT-FEED-SAFE-002",
                Severity::High,
                "SOVEREIGN_AGENT_FEED_URL feed loader must avoid cache:no-store, bound response bytes (MAX_AGENT_FEED_BYTES), and validate SLUG_RE",
                file.to_path_buf(),
                1,
            ));
        }
    }
}

fn check_k8s_and_docker_r18(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("07-marketing.yaml") {
        for doc in super::parse_yaml_docs(content) {
            let kind = doc.get("kind").and_then(|v| v.as_str()).unwrap_or("");
            let rendered = serde_yaml::to_string(&doc).unwrap_or_default();
            if kind == "Deployment"
                && rendered.contains("SOVEREIGN_AGENT_FEED_URL")
                && !rendered.contains("SOVEREIGN_AGENT_FORM_URL")
            {
                findings.push(make_finding(
                    "WEB-ENTITY-FORM-PARITY-001",
                    Severity::High,
                    "Marketing Deployment in 07-marketing.yaml consuming SOVEREIGN_AGENT_FEED_URL must wire SOVEREIGN_AGENT_FORM_URL + FORMS_WEBHOOK_SECRET",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if rel_str.ends_with("04-satellites.yaml") || rel_str.ends_with("04-entity-satellites.yaml") {
        for doc in super::parse_yaml_docs(content) {
            let kind = doc.get("kind").and_then(|v| v.as_str()).unwrap_or("");
            let is_sablier = doc
                .get("metadata")
                .and_then(|m| m.get("labels"))
                .and_then(|l| l.get("sablierapp.dev/enable"))
                .and_then(|v| v.as_str())
                == Some("true");
            let replicas = doc
                .get("spec")
                .and_then(|s| s.get("replicas"))
                .and_then(|r| r.as_u64());
            if (kind == "Deployment" || kind == "StatefulSet") && is_sablier && replicas == Some(1)
            {
                findings.push(make_finding(
                    "K8S-SABLIER-ZERO-REPLICA-SPEC-001",
                    Severity::Medium,
                    "Sablier-managed satellite Deployment must declare replicas: 0 in manifest so kubectl apply never force-wakes cold pods",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if rel_str.ends_with("dynamic-k8s.yml") && content.contains("sablierUrl:") {
        let bad_sab = content.split("sablierUrl:").skip(1).any(|blk| {
            let head: String = blk.chars().take(480).collect();
            head.contains("sessionDuration: \"15m\"") || !head.contains("\"^$\"")
        });
        if bad_sab {
            findings.push(make_finding(
                "SABLIER-SLIDING-SESSION-AND-EMPTY-UA-001",
                Severity::High,
                "Sablier public middlewares must cap sliding sessionDuration <= 5m and ignore empty User-Agent (\"^$\") probes",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("Dockerfile.sovereign")
        && content.contains("dist/${COMPONENT}")
        && (!content.contains("ARG GIT_COMMIT_SHA") || !content.contains("ENV GIT_COMMIT_SHA"))
    {
        findings.push(make_finding(
            "SRV-BETA-CANARY-SHA-VERIFY-002",
            Severity::High,
            "Dockerfile.sovereign must propagate ARG/ENV GIT_COMMIT_SHA into build_sha health provenance",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_rust_cal_stat_beta_r18(
    file: &Path,
    rel_str: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let cal_bad = extract_all_rust_fn_spans(prod, None, "audit_cal_bookings_and_slots")
        .iter()
        .any(|b| {
            let api_mode = b.contains("extract_cal_bookings_and_total");
            let webhook_mode = b.contains("/api/auth/csrf") && b.contains("webhook_fallback");
            let v2_flow_bad = b.contains("/api/v2/bookings")
                && !b.contains("sortCreatedAt=desc")
                && !b.contains("created_at_unix")
                && !webhook_mode;
            (!api_mode && !webhook_mode)
                || b.contains("wake_satellite_blocking(entity.as_str(), \"cal\", grp, \"15m\")")
                || v2_flow_bad
        });
    if cal_bad {
        findings.push(make_finding(
            "CAL-V2-ENVELOPE-AND-MONOTONIC-LIFT-002",
            Severity::High,
            "audit_cal_bookings_and_slots must parse nested Cal.com v2 data.bookings/items + createdAt flow (or /api/auth/csrf webhook mode), and use 5m Sablier wake",
            file.to_path_buf(),
            1,
        ));
    }
    if prod.contains("fn upsert_cal_snapshot(")
        && prod.contains("MAX(entity_cal_snapshots.confirmed_bookings")
        && !prod.contains("attributed_cal_bookings")
    {
        findings.push(make_finding(
            "CAL-V2-ENVELOPE-AND-MONOTONIC-LIFT-002",
            Severity::High,
            "OutboxStore must attribute bookings via deduplicated attributed_cal_bookings flow instead of peak upcoming stock MAX(...)",
            file.to_path_buf(),
            1,
        ));
    }
    let fdr_span_bad = extract_all_rust_fn_spans(prod, None, "compute_by_fdr_summary")
        .iter()
        .any(|b| {
            !b.contains("compute_snips_arm_estimates")
                || (b.contains(".floor() as u64") && b.contains(", 0.10)"))
        });
    if (rel_str.ends_with("sweeps_ext.rs") || prod.contains("benjamini_yekutieli_discoveries("))
        && (prod.contains("(-0.5 * z") || prod.contains("* z.max(0.0)).exp()") || fdr_span_bad)
    {
        findings.push(make_finding(
            "STAT-EXACT-BINOMIAL-TAIL-001",
            Severity::High,
            "Bandit FDR rollup must consume compute_snips_arm_estimates against empirical pooled baseline with calibrated binomial_upper_tail_p (never exp(-z^2/2) or hardcoded 0.10 null)",
            file.to_path_buf(),
            1,
        ));
    }
    let beta_span_bad = extract_all_rust_fn_spans(prod, None, "probe_beta_canary")
        .iter()
        .any(|b| !b.contains("verify_beta_health_payload"));
    if (rel_str.ends_with("beta_deploy.rs") && !prod.contains("GIT_COMMIT_SHA=")) || beta_span_bad {
        findings.push(make_finding(
            "SRV-BETA-CANARY-SHA-VERIFY-002",
            Severity::High,
            "beta_deploy probe_beta_canary must verify JSON status=='healthy', build_sha prefix, and X-Robots-Tag noindex",
            file.to_path_buf(),
            1,
        ));
    }
    check_ais_perf_boot_github_and_sablier_r19(file, rel_str, "", prod, findings);
}

fn check_ais_perf_boot_github_and_sablier_r19(
    file: &Path,
    rel_str: &str,
    _content: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if (rel_str.ends_with("boundary_rules/clean_separation.rs")
        && prod.contains("fn extract_all_rust_fn_spans(")
        && !prod.contains("!prod.contains(fn_name)"))
        || (rel_str.ends_with("ais-core/src/discovery.rs")
            && prod.contains("pub fn discover_manifests(")
            && !prod.contains("compile_manifest_excludes"))
    {
        findings.push(make_finding(
            "AIS-WALKDIR-SUBTREE-PRUNE-001",
            Severity::High,
            "ais-core discovery/CST extractors must prune manifest excludes inside WalkDir filter_entry and fast-reject on !prod.contains(fn_name)",
            file.to_path_buf(),
            1,
        ));
    }
    if prod.contains("fn spawn_background_workers(")
        && prod.contains("tokio::time::interval(")
        && !prod.contains("interval_at(")
    {
        findings.push(make_finding(
            "AGENT-BOOT-JITTER-AND-CADENCE-001",
            Severity::High,
            "spawn_background_workers must stagger startup via tokio::time::interval_at instead of simultaneous t=0 interval ticks",
            file.to_path_buf(),
            1,
        ));
    }
    if prod.contains("fn emit_eod_rollups(")
        && (!prod.contains("86_400") || prod.contains("for entity in EntitySlug::all()"))
    {
        findings.push(make_finding(
            "AGENT-BOOT-JITTER-AND-CADENCE-001",
            Severity::Medium,
            "emit_eod_rollups must gate on 86_400s UTC-day cadence and iterate only over swept entities",
            file.to_path_buf(),
            1,
        ));
    }
    if prod.contains("fetch_github_engineering_report(")
        && (prod.contains("\"devonshigaki/shigaki-srv\"")
            || prod.contains("\"devonshigaki/freshcredit\"")
            || prod.contains("\"devonshigaki/agents\""))
    {
        findings.push(make_finding(
            "AGENT-GITHUB-REMOTE-GROUNDED-001",
            Severity::High,
            "GitHub probe must never query air-gapped shigaki-srv or non-existent devonshigaki/freshcredit|agents repo slugs",
            file.to_path_buf(),
            1,
        ));
    }
}
