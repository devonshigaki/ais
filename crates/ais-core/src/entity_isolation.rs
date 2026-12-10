//! Legal-Entity Isolation Boundary Scanner (BND-ENT-001..007)
//!
//! Statically audits webmail, Postfix alias routing, Documenso K8s deployments,
//! Traefik routers, Cloudflare edge workers, and entity ServiceAccount / fencing isolation.

use crate::findings::{Confidence, Finding, Severity};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use walkdir::WalkDir;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LegalEntity {
    FreshCreditInc,
    FreshCreditOrg,
    FreshCreditXyz,
    FreshProtocolDao,
    ZaplitInc,
    DevonPersonal,
}

pub fn domain_legal_entity(domain: &str) -> Option<LegalEntity> {
    let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    match d.as_str() {
        "freshcredit.com" | "freshcredit.ai" | "freshcredit.app" => {
            Some(LegalEntity::FreshCreditInc)
        }
        "freshcredit.org" => Some(LegalEntity::FreshCreditOrg),
        "freshcredit.xyz" => Some(LegalEntity::FreshCreditXyz),
        "freshprotocol.org" => Some(LegalEntity::FreshProtocolDao),
        "zaplit.com" | "zaplit.org" => Some(LegalEntity::ZaplitInc),
        "tism.ing" | "devonshigaki.com" => Some(LegalEntity::DevonPersonal),
        _ => None,
    }
}

pub fn host_legal_entity(host: &str) -> Option<LegalEntity> {
    let mut current = host
        .trim()
        .trim_matches(|c| matches!(c, '`' | '"' | '\''))
        .trim_end_matches('.')
        .to_ascii_lowercase();
    while !current.is_empty() {
        if let Some(ent) = domain_legal_entity(&current) {
            return Some(ent);
        }
        let Some((_, rest)) = current.split_once('.') else {
            break;
        };
        current = rest.to_string();
    }
    None
}

fn yaml_has_exact_kv(doc: &str, key: &str, expected: &str) -> bool {
    doc.lines().any(|line| {
        let code = line.split('#').next().unwrap_or("").trim();
        let Some(rest) = code.strip_prefix(key) else {
            return false;
        };
        let Some(val) = rest.trim_start().strip_prefix(':') else {
            return false;
        };
        val.trim().trim_matches(['"', '\'']) == expected
    })
}

fn service_namespace_legal_entity(url: &str) -> Option<LegalEntity> {
    let before_svc = url.split(".svc.cluster.local").next()?;
    let ns = before_svc.rsplit('.').next()?.trim();
    match ns {
        "freshcredit" | "freshcredit-com" => Some(LegalEntity::FreshCreditInc),
        "freshcredit-org" => Some(LegalEntity::FreshCreditOrg),
        "freshcredit-xyz" => Some(LegalEntity::FreshCreditXyz),
        "freshprotocol" | "freshprotocol-dao" => Some(LegalEntity::FreshProtocolDao),
        "zaplit" => Some(LegalEntity::ZaplitInc),
        "personal-tism" => Some(LegalEntity::DevonPersonal),
        _ => None,
    }
}

fn extract_traefik_rule_hosts(rule: &str) -> Vec<String> {
    let mut hosts = Vec::new();
    let mut rest = rule;
    while let Some(pos) = rest.find("Host(") {
        let after = &rest[pos + 5..];
        let Some(end) = after.find(')') else {
            break;
        };
        let inner = &after[..end];
        for raw in inner.split(',') {
            let cleaned = raw
                .trim()
                .trim_matches(|c| matches!(c, '`' | '"' | '\'' | ' '))
                .to_ascii_lowercase();
            if !cleaned.is_empty() {
                hosts.push(cleaned);
            }
        }
        rest = &after[end + 1..];
    }
    hosts
}

pub fn check_roundcube_config_content(path: &Path, content: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    if content.contains("$config['skin']") && !content.contains("$config['use_https'] = true") {
        findings.push(
            Finding::new(
                "BND-ENT-001",
                Severity::High,
                "Roundcube config missing `$config['use_https'] = true;` (session cookie_secure=false)",
                path.to_path_buf(),
                1,
            )
            .with_confidence(Confidence::new(0.98)),
        );
    }
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with("//") || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.contains("$config['username_domain']") {
            if let Some(rhs) = trimmed.split('=').nth(1) {
                if rhs.contains("=>") || rhs.contains('[') || rhs.contains("array(") {
                    findings.push(
                        Finding::new(
                            "BND-ENT-001",
                            Severity::Critical,
                            "Roundcube `username_domain` uses multi-domain array dropdown across entities",
                            path.to_path_buf(),
                            idx + 1,
                        )
                        .with_confidence(Confidence::new(0.99)),
                    );
                }
            }
        }
    }
    findings
}

pub fn check_roundcube_skin_content(skin: &str, path: &Path, content: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let lower = content.to_ascii_lowercase();
    let forbidden: &[&str] = match skin {
        "freshcredit" => &["zaplit", "tism.ing"],
        "freshcredit-org" | "freshcredit-xyz" => &["zaplit", "freshcredit c corp", "tism.ing"],
        "zaplit" => &["freshcredit", "tism.ing"],
        "tism" => &["freshcredit", "zaplit"],
        _ => &[],
    };
    for kw in forbidden {
        if lower.contains(kw) {
            findings.push(
                Finding::new(
                    "BND-ENT-001",
                    Severity::Critical,
                    format!("Roundcube skin `{skin}` leaks cross-entity branding keyword `{kw}`"),
                    path.to_path_buf(),
                    1,
                )
                .with_confidence(Confidence::new(0.97)),
            );
        }
    }
    findings
}

pub fn check_postfix_virtual_content(path: &Path, content: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut cols = trimmed.split_whitespace();
        let Some(lhs) = cols.next() else {
            continue;
        };
        if lhs.starts_with('@') {
            findings.push(
                Finding::new(
                    "BND-ENT-002",
                    Severity::Critical,
                    format!("Wildcard catch-all `{lhs}` forbidden in Postfix virtual map"),
                    path.to_path_buf(),
                    idx + 1,
                )
                .with_confidence(Confidence::new(0.99)),
            );
            continue;
        }
        let Some(rhs) = cols.next() else {
            continue;
        };
        let Some(lhs_dom) = lhs.split('@').nth(1) else {
            continue;
        };
        let Some(rhs_dom) = rhs.split('@').nth(1) else {
            continue;
        };
        if let (Some(e1), Some(e2)) = (host_legal_entity(lhs_dom), host_legal_entity(rhs_dom)) {
            if e1 != e2 {
                findings.push(
                    Finding::new(
                        "BND-ENT-002",
                        Severity::Critical,
                        format!(
                            "Postfix alias `{lhs} -> {rhs}` crosses legal-entity boundary ({e1:?} -> {e2:?})"
                        ),
                        path.to_path_buf(),
                        idx + 1,
                    )
                    .with_confidence(Confidence::new(0.99)),
                );
            }
        }
    }
    findings
}

fn check_documenso_k8s_isolation(path: &Path, content: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut seen_secrets: HashSet<String> = HashSet::new();
    let mut current_ns = String::new();
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        if let Some(ns) = trimmed.strip_prefix("namespace:") {
            current_ns = ns.trim().trim_matches(['"', '\'']).to_string();
        }
        if trimmed.contains("secretKeyRef:") && line.contains("SIGN_DATABASE_URL") {
            if let Some(name_start) = line.find("name:") {
                let rest = &line[name_start + 5..];
                let sec_name = rest
                    .split([',', '}'])
                    .next()
                    .unwrap_or("")
                    .trim()
                    .trim_matches('"');
                if !sec_name.is_empty() {
                    let prefix = format!("SIGN_DB:{sec_name}:");
                    if seen_secrets
                        .iter()
                        .any(|s| s.starts_with(&prefix) && !s.ends_with(&format!(":{current_ns}")))
                    {
                        findings.push(
                            Finding::new(
                                "BND-ENT-003",
                                Severity::Critical,
                                format!(
                                    "Documenso DB secret `{sec_name}` shared across namespaces"
                                ),
                                path.to_path_buf(),
                                idx + 1,
                            )
                            .with_confidence(Confidence::new(0.95)),
                        );
                    }
                    seen_secrets.insert(format!("{prefix}{current_ns}"));
                }
            }
        }
    }
    findings
}

fn parse_traefik_service_entities(content: &str) -> HashMap<String, LegalEntity> {
    let mut service_entities = HashMap::new();
    let mut in_services = false;
    let mut cur_svc: Option<String> = None;

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if line.starts_with("  services:") {
            in_services = true;
            cur_svc = None;
            continue;
        } else if line.starts_with("  routers:") || !line.starts_with(' ') {
            in_services = false;
            cur_svc = None;
            continue;
        }
        if !in_services {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        if indent == 4 && trimmed.ends_with(':') {
            cur_svc = Some(trimmed.trim_end_matches(':').to_string());
        } else if let (Some(ref svc), Some(url_raw)) = (&cur_svc, trimmed.strip_prefix("- url:")) {
            let url = url_raw.trim().trim_matches('"').trim_matches('\'');
            if let Some(ent) = service_namespace_legal_entity(url) {
                service_entities.insert(svc.clone(), ent);
            }
        }
    }
    service_entities
}

#[derive(Default)]
struct TraefikRouterInfo {
    name: String,
    line_num: usize,
    hosts: Vec<String>,
    service: Option<String>,
}

fn parse_traefik_routers(content: &str) -> Vec<TraefikRouterInfo> {
    let mut routers = Vec::new();
    let mut in_routers = false;
    let mut in_tls_domains = false;
    let mut in_sans = false;
    let mut current: Option<TraefikRouterInfo> = None;

    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if line.starts_with("  routers:") {
            in_routers = true;
            in_tls_domains = false;
            in_sans = false;
            continue;
        } else if line.starts_with("  services:") || !line.starts_with(' ') {
            if let Some(r) = current.take() {
                routers.push(r);
            }
            in_routers = false;
            in_tls_domains = false;
            in_sans = false;
            continue;
        }
        if !in_routers {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        if indent == 4 && trimmed.ends_with(':') {
            if let Some(r) = current.take() {
                routers.push(r);
            }
            current = Some(TraefikRouterInfo {
                name: trimmed.trim_end_matches(':').to_string(),
                line_num: idx + 1,
                ..Default::default()
            });
            in_tls_domains = false;
            in_sans = false;
            continue;
        }
        let Some(ref mut r) = current else {
            continue;
        };
        if let Some(rule_val) = trimmed.strip_prefix("rule:") {
            r.hosts.extend(extract_traefik_rule_hosts(rule_val));
        } else if let Some(svc_val) = trimmed.strip_prefix("service:") {
            r.service = Some(
                svc_val
                    .trim()
                    .trim_matches('"')
                    .trim_matches('\'')
                    .to_string(),
            );
        } else if trimmed == "domains:" {
            in_tls_domains = true;
            in_sans = false;
        } else if in_tls_domains {
            if let Some(main_val) = trimmed.strip_prefix("- main:") {
                in_sans = false;
                let dom = main_val.trim().trim_matches('"').trim_matches('\'');
                if !dom.is_empty() {
                    r.hosts.push(dom.to_string());
                }
            } else if trimmed == "sans:" {
                in_sans = true;
            } else if in_sans && trimmed.starts_with("- ") {
                let dom = trimmed
                    .trim_start_matches("- ")
                    .trim()
                    .trim_matches('"')
                    .trim_matches('\'');
                if !dom.is_empty() {
                    r.hosts.push(dom.to_string());
                }
            } else if indent <= 6 {
                in_tls_domains = false;
                in_sans = false;
            }
        }
    }
    if let Some(r) = current.take() {
        routers.push(r);
    }
    routers
}
pub fn check_traefik_and_worker(path: &Path, content: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if fname == "dynamic-k8s.yml" {
        let service_entities = parse_traefik_service_entities(content);
        let routers = parse_traefik_routers(content);
        for r in &routers {
            let mut router_entities: HashSet<LegalEntity> = HashSet::new();
            for h in &r.hosts {
                if let Some(ent) = host_legal_entity(h) {
                    router_entities.insert(ent);
                }
            }
            if router_entities.len() > 1 {
                findings.push(
                    Finding::new(
                        "BND-ENT-004",
                        Severity::Critical,
                        format!(
                            "Traefik router `{}` mixes hosts from multiple legal entities ({:?})",
                            r.name, router_entities
                        ),
                        path.to_path_buf(),
                        r.line_num,
                    )
                    .with_confidence(Confidence::new(0.98)),
                );
            } else if let (Some(&host_ent), Some(ref svc_name)) =
                (router_entities.iter().next(), &r.service)
            {
                if let Some(&svc_ent) = service_entities.get(svc_name) {
                    if svc_ent != host_ent {
                        findings.push(
                            Finding::new(
                                "BND-ENT-004",
                                Severity::Critical,
                                format!(
                                    "Traefik router `{}` routes {:?} host(s) to `{svc_name}` in {:?} namespace",
                                    r.name, host_ent, svc_ent
                                ),
                                path.to_path_buf(),
                                r.line_num,
                            )
                            .with_confidence(Confidence::new(0.98)),
                        );
                    }
                }
            }
            let has_beta = r
                .hosts
                .iter()
                .any(|h| h == "beta.freshcredit.com" || h == "beta-api.freshcredit.com");
            if has_beta {
                let aliases_prod = r
                    .hosts
                    .iter()
                    .any(|h| h == "app.freshcredit.com" || h == "api.freshcredit.com");
                let routes_prod_svc = matches!(r.service.as_deref(), Some("core-web" | "core-api"));
                if aliases_prod || routes_prod_svc {
                    findings.push(
                        Finding::new(
                            "BND-BETA-ISOLATION-001",
                            Severity::Critical,
                            format!(
                                "Traefik router `{}` aliases beta.freshcredit.com onto live production hosts or services (`{}`)",
                                r.name,
                                r.service.as_deref().unwrap_or("unknown")
                            ),
                            path.to_path_buf(),
                            r.line_num,
                        )
                        .with_confidence(Confidence::new(0.99)),
                    );
                }
            }
        }
    } else if fname == "failover-worker.js"
        && content.contains("\"X-FreshCredit-Origin\": \"split-brain-fence\"")
    {
        findings.push(
            Finding::new(
                "BND-ENT-004",
                Severity::High,
                "Cloudflare failover-worker hardcodes `X-FreshCredit-Origin` on all entity 503 fences",
                path.to_path_buf(),
                1,
            )
            .with_confidence(Confidence::new(0.95)),
        );
    }
    findings
}

/// Audits Prometheus config (`09-prometheus.yaml`) for legal_entity chargeback labeling (`BND-ENT-005`).
pub fn check_prometheus_entity_attribution(path: &Path, content: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    if content.contains("entity:memory_rss_bytes:sum") {
        if !content.contains("target_label: legal_entity") {
            findings.push(
                Finding::new(
                    "BND-ENT-005",
                    Severity::High,
                    "Prometheus k3s-cadvisor scrape lacks `target_label: legal_entity` mapping for namespace chargeback",
                    path.to_path_buf(),
                    1,
                )
                .with_confidence(Confidence::new(0.95)),
            );
        }
        if content.contains("sum by (namespace) (") {
            findings.push(
                Finding::new(
                    "BND-ENT-005",
                    Severity::High,
                    "Prometheus `entity:*` recording rule aggregates `by (namespace)` without `legal_entity` label",
                    path.to_path_buf(),
                    1,
                )
                .with_confidence(Confidence::new(0.95)),
            );
        }
    }
    findings
}

/// Audits multi-entity DR backup, RPO/WAL streaming, and restore modules (`BND-ENT-006`).
pub fn check_multi_entity_dr_parity(root: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();
    let dr_dir = root.join("crates/shigaki-srv/src/dr");
    if !dr_dir.is_dir() {
        return findings;
    }
    for (file_name, required) in [
        (
            "backup.rs",
            &[
                "freshcredit-org",
                "freshcredit-xyz",
                "personal-tism",
                "zaplit",
            ][..],
        ),
        (
            "rpo.rs",
            &[
                "freshcredit-org",
                "freshcredit-xyz",
                "personal-tism",
                "zaplit",
            ][..],
        ),
        (
            "verify.rs",
            &[
                "postgres_freshcredit-org",
                "postgres_freshcredit-xyz",
                "postgres_personal-tism",
                "postgres_zaplit",
            ][..],
        ),
    ] {
        let p = dr_dir.join(file_name);
        if let Ok(raw) = fs::read_to_string(&p) {
            let prod = crate::ast::strip_cfg_test_blocks(&raw);
            for token in required {
                if !prod.contains(token) {
                    findings.push(
                        Finding::new(
                            "BND-ENT-006",
                            Severity::High,
                            format!(
                                "DR module `{file_name}` omits entity coverage token `{token}`"
                            ),
                            p.clone(),
                            1,
                        )
                        .with_confidence(Confidence::new(0.95)),
                    );
                }
            }
        }
    }
    findings
}

/// Scans `root` for legal-entity isolation violations across mail, K8s, and edge configs
/// when the `sovereign-srv` pallet is active in `ais.yaml`.
#[must_use]
pub fn scan_entity_isolation(root: &Path) -> Vec<Finding> {
    if !crate::pallets::is_pallet_active(root, crate::pallets::PalletKind::SovereignSrv) {
        return Vec::new();
    }
    scan_entity_isolation_unconditional(root)
}

/// Unconditional legal-entity isolation scan (used by `ais entity-isolation` and `SovereignSrv` pallet).
#[must_use]
pub fn scan_entity_isolation_unconditional(root: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();
    let infra_dir = root.join("infra");
    if !infra_dir.is_dir() {
        return findings;
    }

    for entry in WalkDir::new(&infra_dir)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_file())
    {
        let p = entry.path();
        let s = p.to_string_lossy();
        let Ok(content) = fs::read_to_string(p) else {
            continue;
        };
        if s.contains("/roundcube/config/") && s.ends_with(".php") {
            findings.extend(check_roundcube_config_content(p, &content));
        } else if s.contains("/roundcube/skins/")
            && matches!(
                p.extension().and_then(|e| e.to_str()),
                Some("html" | "css" | "json")
            )
        {
            if let Some(skin) = s
                .split("/roundcube/skins/")
                .nth(1)
                .and_then(|rest| rest.split('/').next())
            {
                findings.extend(check_roundcube_skin_content(skin, p, &content));
            }
        } else if p.file_name().and_then(|n| n.to_str()) == Some("postfix-virtual.cf") {
            findings.extend(check_postfix_virtual_content(p, &content));
        } else if s.contains("/infra/k8s/") && s.ends_with(".yaml") {
            findings.extend(check_documenso_k8s_isolation(p, &content));
            if p.file_name().and_then(|n| n.to_str()) == Some("09-prometheus.yaml") {
                findings.extend(check_prometheus_entity_attribution(p, &content));
            } else if p.file_name().and_then(|n| n.to_str()) == Some("02-network-policies.yaml") {
                findings.extend(check_netpol_entity_symmetry(p, &content));
            }
        } else if p.file_name().and_then(|n| n.to_str()) == Some("dynamic-k8s.yml")
            || p.file_name().and_then(|n| n.to_str()) == Some("failover-worker.js")
        {
            findings.extend(check_traefik_and_worker(p, &content));
            findings.extend(check_sablier_coldstart_and_scanner_sink(p, &content));
        } else if p.file_name().and_then(|n| n.to_str()) == Some("04-entity-satellites.yaml") {
            findings.extend(check_sablier_coldstart_and_scanner_sink(p, &content));
        } else if p.file_name().and_then(|n| n.to_str()) == Some("07-marketing.yaml") {
            findings.extend(check_marketing_form_secret_pairing(p, &content));
        }
    }

    findings.extend(check_multi_entity_dr_parity(root));
    findings.extend(check_entity_sa_and_fence_isolation(root));
    findings.extend(check_manifest_entity_cohesion(root));
    findings
}

/// BND-ENT-008: Audits Cargo.toml / pyproject.toml / package.json / wrangler.toml
/// metadata (`authors`, `repository`, `vars`) for cross-legal-entity domain mixing.
pub fn check_manifest_entity_file(path: &Path, content: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let lower = content.to_ascii_lowercase();
    let is_org_501c3 = lower.contains("freshcredit org")
        || lower.contains("docas-research-org")
        || lower.contains("org_501c3_non_commercial")
        || lower.contains("devonshigaki/trust-stack");
    if is_org_501c3 {
        for (idx, line) in content.lines().enumerate() {
            let l = line.trim().to_ascii_lowercase();
            if l.starts_with('#') {
                continue;
            }
            let is_metadata_line = l.starts_with("authors")
                || l.starts_with("repository")
                || l.starts_with("\"author\"")
                || l.starts_with("\"repository\"")
                || l.contains("gcp_project")
                || l.contains("freshcredit.com")
                || l.contains("freshcredit.ai")
                || l.contains("zaplit.com")
                || l.contains("tism.ing");
            if !is_metadata_line {
                continue;
            }
            for bad in [
                "freshcredit.com",
                "freshcredit.ai",
                "zaplit.com",
                "tism.ing",
            ] {
                if l.contains(bad) {
                    findings.push(
                        Finding::new(
                            "BND-ENT-008",
                            Severity::High,
                            format!(
                                "Manifest pairs 501(c)(3)/Research org identity with cross-entity domain `{bad}`"
                            ),
                            path.to_path_buf(),
                            idx + 1,
                        )
                        .with_confidence(Confidence::new(0.96)),
                    );
                }
            }
        }
    }
    findings
}

pub fn check_manifest_entity_cohesion(root: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();
    let manifest_excludes = crate::pallets::compile_manifest_excludes(root);
    for entry in WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            let allow_dir = !e.file_type().is_dir()
                || !crate::structure::is_ignored_directory_name(&e.file_name().to_string_lossy());
            allow_dir
                && !crate::pallets::is_manifest_excluded(root, e.path(), manifest_excludes.as_ref())
        })
        .filter_map(Result::ok)
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy();
        if !matches!(
            name.as_ref(),
            "Cargo.toml" | "pyproject.toml" | "package.json" | "wrangler.toml"
        ) {
            continue;
        }
        if crate::pallets::is_manifest_excluded(root, entry.path(), manifest_excludes.as_ref()) {
            continue;
        }
        if let Ok(content) = fs::read_to_string(entry.path()) {
            findings.extend(check_manifest_entity_file(entry.path(), &content));
        }
    }
    findings
}

/// BND-ENT-007: Verifies entity namespaces disable default SA token automount and
/// split-brain write fencing scales stateful workloads across all entity namespaces.
pub fn check_entity_sa_and_fence_isolation(root: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();
    let ns_yaml = root.join("infra/k8s/00-namespace.yaml");
    if let Ok(content) = fs::read_to_string(&ns_yaml) {
        findings.extend(check_namespace_sa_automount_content(&ns_yaml, &content));
    }
    let workloads_rs = root.join("crates/shigaki-srv/src/workloads_cfg.rs");
    if let Ok(content) = fs::read_to_string(&workloads_rs) {
        findings.extend(check_multi_entity_fence_coverage(&workloads_rs, &content));
    }
    let psi_rs = root.join("crates/shigaki-srv/src/psi.rs");
    if let Ok(content) = fs::read_to_string(&psi_rs) {
        findings.extend(check_multi_entity_fence_coverage(&psi_rs, &content));
    }
    findings
}

pub fn check_namespace_sa_automount_content(path: &Path, content: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let entity_namespaces = [
        "sovereign-system",
        "freshcredit-com",
        "zaplit",
        "freshcredit-org",
        "freshcredit-xyz",
        "personal-tism",
    ];
    let docs: Vec<&str> = content.split("\n---").collect();
    if docs.len() == 1 {
        if let Some(doc) = docs.first() {
            if yaml_has_exact_kv(doc, "kind", "ServiceAccount")
                && yaml_has_exact_kv(doc, "name", "default")
                && !yaml_has_exact_kv(doc, "automountServiceAccountToken", "false")
            {
                findings.push(
                    Finding::new(
                        "BND-ENT-007",
                        Severity::High,
                        "Default ServiceAccount missing `automountServiceAccountToken: false`",
                        path.to_path_buf(),
                        1,
                    )
                    .with_confidence(Confidence::new(0.95)),
                );
            }
        }
        return findings;
    }
    for ns in entity_namespaces {
        let has_disabled_default = docs.iter().any(|doc| {
            yaml_has_exact_kv(doc, "kind", "ServiceAccount")
                && yaml_has_exact_kv(doc, "name", "default")
                && yaml_has_exact_kv(doc, "namespace", ns)
                && yaml_has_exact_kv(doc, "automountServiceAccountToken", "false")
        });
        if !has_disabled_default {
            findings.push(
                Finding::new(
                    "BND-ENT-007",
                    Severity::High,
                    format!(
                        "Namespace `{ns}` default ServiceAccount missing `automountServiceAccountToken: false`"
                    ),
                    path.to_path_buf(),
                    1,
                )
                .with_confidence(Confidence::new(0.95)),
            );
        }
    }
    findings
}

pub fn check_multi_entity_fence_coverage(path: &Path, content: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let prod = crate::ast::strip_cfg_test_blocks(content);
    let is_workloads_cfg = path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n == "workloads_cfg.rs");
    if !is_workloads_cfg
        && (!prod.contains("fn k8s_fence_deployments") || prod.contains("load_workloads_config"))
    {
        return findings;
    }
    let required: &[(&str, &str)] = if is_workloads_cfg {
        &[
            ("freshcredit-com", "freshcredit-media-gateway"),
            ("freshcredit-xyz", "freshcredit-vote"),
            ("freshcredit-org", "freshcredit-sign-org"),
            ("freshcredit-xyz", "freshcredit-sign-xyz"),
            ("zaplit", "zaplit-sign"),
            ("personal-tism", "tism-sign"),
        ]
    } else {
        &[
            ("freshcredit", "freshcredit-media-gateway"),
            ("freshcredit-xyz", "freshcredit-vote"),
            ("freshcredit-org", "freshcredit-sign-org"),
            ("freshcredit-xyz", "freshcredit-sign-xyz"),
            ("personal-tism", "tism-sign"),
        ]
    };
    for (ns, dep) in required {
        let quoted_ns = format!("\"{ns}\"");
        let quoted_dep = format!("\"{dep}\"");
        if !prod.contains(&quoted_ns) || !prod.contains(&quoted_dep) {
            findings.push(
                Finding::new(
                    "BND-ENT-007",
                    Severity::Critical,
                    format!("Split-brain write fence omits stateful/media deployment `{ns}/{dep}`"),
                    path.to_path_buf(),
                    1,
                )
                .with_confidence(Confidence::new(0.96)),
            );
        }
    }
    findings
}

/// BND-ENT-009: Verifies Sablier cold-wake `pg-netpol-wait` initContainers on entity CRM deployments,
/// bot/scanner `ignoreUserAgent` + `scanner-sink` routers in Traefik, and edge scanner probe filtering.
pub fn check_sablier_coldstart_and_scanner_sink(path: &Path, content: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if fname == "04-entity-satellites.yaml" {
        for doc in content.split("\n---") {
            let is_crm = ["crm-org", "crm-xyz", "crm-zaplit", "crm-tism"]
                .iter()
                .find(|name| {
                    yaml_has_exact_kv(doc, "kind", "Deployment")
                        && yaml_has_exact_kv(doc, "name", name)
                });
            if let Some(crm_name) = is_crm {
                let has_wait_init = doc.contains("initContainers:")
                    && doc.contains("pg-netpol-wait")
                    && doc.contains("pg_isready")
                    && doc.contains("runAsNonRoot: true")
                    && doc.contains("allowPrivilegeEscalation: false")
                    && doc.contains("drop: [\"ALL\"]");
                if !has_wait_init {
                    findings.push(
                        Finding::new(
                            "BND-ENT-009",
                            Severity::High,
                            format!(
                                "Sablier-woken CRM deployment `{crm_name}` missing restricted pg-netpol-wait initContainer (kube-router ipset race risk)"
                            ),
                            path.to_path_buf(),
                            1,
                        )
                        .with_confidence(Confidence::new(0.96)),
                    );
                }
            }
        }
    } else if fname == "dynamic-k8s.yml" && content.contains("sablier-") {
        for ent in ["org", "xyz", "zaplit", "tism"] {
            for svc in ["sign", "crm", "cal"] {
                let mw = format!("sablier-{svc}-{ent}:");
                if let Some(pos) = content.find(&mw) {
                    let window: String = content[pos..].chars().take(700).collect();
                    if !window.contains("ignoreUserAgent:") {
                        findings.push(
                            Finding::new(
                                "BND-ENT-009",
                                Severity::High,
                                format!("Sablier middleware `sablier-{svc}-{ent}` missing bot ignoreUserAgent filter (or blocks curl)"),
                                path.to_path_buf(),
                                1,
                            )
                            .with_confidence(Confidence::new(0.95)),
                        );
                    }
                }
            }
            for proto in ["http", "https"] {
                let sink = format!("sablier-scanner-sink-{ent}-{proto}:");
                if !content.contains(&sink) {
                    findings.push(
                        Finding::new(
                            "BND-ENT-009",
                            Severity::High,
                            format!(
                                "Traefik config missing priority-200 `{sink}` scanner sink router"
                            ),
                            path.to_path_buf(),
                            1,
                        )
                        .with_confidence(Confidence::new(0.95)),
                    );
                }
            }
        }
    } else if fname == "failover-worker.js"
        && content.contains("async fetch(request, env, ctx)")
        && (!content.contains("isSablierScannerProbe") || !content.contains("SABLIER_ENTITY_HOSTS"))
    {
        findings.push(
            Finding::new(
                "BND-ENT-009",
                Severity::High,
                "Cloudflare failover-worker fetch() omits isSablierScannerProbe edge 404 filter for Sablier cold-wake hosts",
                path.to_path_buf(),
                1,
            )
            .with_confidence(Confidence::new(0.95)),
        );
    }
    findings
}

/// K8S-NETPOL-ENTITY-002: Enforces symmetric default-deny-all, entity-strict-isolation,
/// and egress-empty DB/Redis isolation across sovereign-system and all 4 independent entity namespaces.
pub fn check_netpol_entity_symmetry(path: &Path, content: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let docs: Vec<&str> = content.split("\n---").collect();
    for ns in [
        "sovereign-system",
        "zaplit",
        "freshcredit-org",
        "freshcredit-xyz",
        "personal-tism",
    ] {
        let has_default_deny = docs.iter().any(|d| {
            yaml_has_exact_kv(d, "kind", "NetworkPolicy")
                && yaml_has_exact_kv(d, "name", "default-deny-all")
                && yaml_has_exact_kv(d, "namespace", ns)
                && d.contains("ingress: []")
                && d.contains("egress: []")
        });
        if !has_default_deny {
            findings.push(
                Finding::new(
                    "K8S-NETPOL-ENTITY-002",
                    Severity::Critical,
                    format!("Namespace `{ns}` missing default-deny-all NetworkPolicy (ingress: [], egress: [])"),
                    path.to_path_buf(),
                    1,
                )
                .with_confidence(Confidence::new(0.98)),
            );
        }
    }
    for ns in [
        "zaplit",
        "freshcredit-org",
        "freshcredit-xyz",
        "personal-tism",
    ] {
        for req_pol in [
            "entity-strict-isolation",
            "protect-entity-postgres",
            "protect-entity-redis",
        ] {
            let ok = docs.iter().any(|d| {
                yaml_has_exact_kv(d, "kind", "NetworkPolicy")
                    && yaml_has_exact_kv(d, "name", req_pol)
                    && yaml_has_exact_kv(d, "namespace", ns)
                    && (req_pol == "entity-strict-isolation" || d.contains("egress: []"))
            });
            if !ok {
                findings.push(
                    Finding::new(
                        "K8S-NETPOL-ENTITY-002",
                        Severity::Critical,
                        format!(
                            "Entity namespace `{ns}` missing `{req_pol}` NetworkPolicy isolation"
                        ),
                        path.to_path_buf(),
                        1,
                    )
                    .with_confidence(Confidence::new(0.98)),
                );
            }
        }
    }
    if content.contains("name: protect-sovereign-agent") && content.contains("substrate-node-bob") {
        let bob_allows_agent = docs.iter().any(|d| {
            yaml_has_exact_kv(d, "kind", "NetworkPolicy")
                && yaml_has_exact_kv(d, "name", "protect-substrate-bob")
                && d.contains("sovereign-agent")
                && d.contains("9944")
        });
        if !bob_allows_agent {
            findings.push(
                Finding::new(
                    "K8S-NETPOL-EGRESS-BIJECTION-001",
                    Severity::High,
                    "protect-sovereign-agent permits egress to freshcredit-org/substrate-node-bob:9944 without reciprocal ingress in protect-substrate-bob",
                    path.to_path_buf(),
                    1,
                )
                .with_confidence(Confidence::new(0.97)),
            );
        }
    }
    if content.contains("name: protect-sovereign-agent")
        && content.contains("entity-strict-isolation")
    {
        if let Some(agent_pol) = docs.iter().find(|d| {
            yaml_has_exact_kv(d, "kind", "NetworkPolicy")
                && yaml_has_exact_kv(d, "name", "protect-sovereign-agent")
        }) {
            let ingress_sec = agent_pol
                .split("ingress:")
                .nth(1)
                .and_then(|s| s.split("egress:").next())
                .unwrap_or("");
            for (ns, req_app) in [
                ("freshcredit-org", "crm-org"),
                ("freshcredit-xyz", "crm-xyz"),
                ("zaplit", "crm-zaplit"),
                ("personal-tism", "crm-tism"),
            ] {
                let ns_egresses = docs.iter().any(|d| {
                    yaml_has_exact_kv(d, "name", "entity-strict-isolation")
                        && yaml_has_exact_kv(d, "namespace", ns)
                        && d.contains("sovereign-agent")
                        && d.contains("8080")
                });
                if ns_egresses && !ingress_sec.contains(req_app) {
                    findings.push(
                        Finding::new(
                            "K8S-NETPOL-EGRESS-BIJECTION-001",
                            Severity::Critical,
                            format!(
                                "Namespace `{ns}` egresses to sovereign-agent:8080 without reciprocal `{req_app}` ingress in protect-sovereign-agent"
                            ),
                            path.to_path_buf(),
                            1,
                        )
                        .with_confidence(Confidence::new(0.98)),
                    );
                }
            }
        }
    }
    findings
}

/// Checks `07-marketing.yaml` for `SOVEREIGN_AGENT_FORM_URL` <-> `FORMS_WEBHOOK_SECRET` pairing.
pub fn check_marketing_form_secret_pairing(path: &Path, content: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    for doc in content.split("\n---") {
        if doc.contains("SOVEREIGN_AGENT_FORM_URL") && !doc.contains("FORMS_WEBHOOK_SECRET") {
            findings.push(
                Finding::new(
                    "K8S-NETPOL-EGRESS-BIJECTION-001",
                    Severity::High,
                    "Deployment configures SOVEREIGN_AGENT_FORM_URL without FORMS_WEBHOOK_SECRET (webhook forwarder stays disabled)",
                    path.to_path_buf(),
                    1,
                )
                .with_confidence(Confidence::new(0.97)),
            );
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_roundcube_cross_entity_dropdown_and_missing_https() {
        let bad = "<?php\n$config['skin'] = 'freshcredit';\n$config['username_domain'] = ['freshcredit.com' => 'FC', 'zaplit.com' => 'Zaplit'];\n";
        let f = check_roundcube_config_content(Path::new("zz.php"), bad);
        assert_eq!(f.len(), 2);
        assert!(f.iter().all(|x| x.rule_code == "BND-ENT-001"));

        let good = "<?php\n$config['use_https'] = true;\n$config['skin'] = 'zaplit';\n$config['username_domain'] = 'zaplit.com';\n";
        assert!(check_roundcube_config_content(Path::new("zz.php"), good).is_empty());
    }

    #[test]
    fn detects_postfix_cross_entity_alias() {
        let bad = "hudson@freshcredit.xyz hudson.schenck@freshcredit.com\n";
        let f = check_postfix_virtual_content(Path::new("postfix-virtual.cf"), bad);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_code, "BND-ENT-002");

        let bad_sub = "nurture@updates.freshcredit.xyz hello@freshcredit.com\n";
        let f_sub = check_postfix_virtual_content(Path::new("postfix-virtual.cf"), bad_sub);
        assert_eq!(f_sub.len(), 1);
        assert_eq!(f_sub[0].rule_code, "BND-ENT-002");

        let bad_dao = "sec@freshprotocol.org hello@freshcredit.com\n";
        let f_dao = check_postfix_virtual_content(Path::new("postfix-virtual.cf"), bad_dao);
        assert_eq!(f_dao.len(), 1);
        assert_eq!(f_dao[0].rule_code, "BND-ENT-002");

        let good =
            "hudson@freshcredit.xyz hello@freshcredit.xyz\npostmaster@tism.ing admin@tism.ing\nnurture@updates.freshcredit.xyz hello@freshcredit.xyz\n";
        assert!(check_postfix_virtual_content(Path::new("postfix-virtual.cf"), good).is_empty());
    }

    #[test]
    fn detects_roundcube_skin_branding_leak() {
        let f = check_roundcube_skin_content(
            "zaplit",
            Path::new("login.html"),
            "<span>&copy; FreshCredit C Corp.</span>",
        );
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_code, "BND-ENT-001");
    }

    #[test]
    fn detects_prometheus_missing_legal_entity_attribution() {
        let bad = "- record: entity:memory_rss_bytes:sum\n  expr: sum by (namespace) (container_memory_rss{})\n";
        let f = check_prometheus_entity_attribution(Path::new("09-prometheus.yaml"), bad);
        assert_eq!(f.len(), 2);
        assert!(f.iter().all(|x| x.rule_code == "BND-ENT-005"));

        let good = "target_label: legal_entity\n- record: entity:memory_rss_bytes:sum\n  expr: sum by (namespace, legal_entity) (container_memory_rss{})\n";
        assert!(
            check_prometheus_entity_attribution(Path::new("09-prometheus.yaml"), good).is_empty()
        );
    }

    #[test]
    fn detects_manifest_entity_domain_mixing() {
        let bad = "authors = [\"The FreshCredit Org <dev@freshcredit.com>\"]\n";
        let f = check_manifest_entity_file(Path::new("Cargo.toml"), bad);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_code, "BND-ENT-008");

        let good = "authors = [\"The FreshCredit Org <dev@freshcredit.org>\"]\n";
        assert!(check_manifest_entity_file(Path::new("Cargo.toml"), good).is_empty());
    }
}
