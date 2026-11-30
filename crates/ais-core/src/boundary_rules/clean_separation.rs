use super::{is_test_or_vendor, make_finding};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use regex::Regex;
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::LazyLock;

static BROKEN_COOKIE_DELIM_RE: LazyLock<Regex> = LazyLock::new(|| {
    match Regex::new(
        r#"(?i)(?:Max-Age\s*=\s*\{?[A-Za-z0-9_]+\}?\s+Secure|HttpOnly\s+SameSite|Path=/\s+Secure|SameSite=(?:Strict|Lax|None)\s+Secure)"#,
    ) {
        Ok(r) => r,
        Err(_) => unreachable!(),
    }
});

pub(super) fn check_all(
    file: &Path,
    rel_str: &str,
    content: &str,
    pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    if is_test_or_vendor(rel_str) {
        return;
    }
    check_ais_foundation_self_purity(file, rel_str, content, findings);
    check_ais_core_zero_commercial(file, rel_str, content, findings);
    check_ais_core_total_agnostic(file, rel_str, content, findings);
    check_ais_topo_cap(file, rel_str, content, findings);
    check_host_iso_002(file, rel_str, content, pallets, findings);
    check_host_iso_003(file, rel_str, content, pallets, findings);
    check_cookie_rfc6265_grammar(file, rel_str, content, findings);
    check_hex_ports_and_foundation_dag(file, rel_str, content, findings);
    check_sim_gina_purge(file, rel_str, pallets, findings);
    check_hpke_and_service_auth_replay(file, rel_str, content, findings);
    check_round7_clean_separation_rules(file, rel_str, content, findings);
    check_round8_clean_separation_rules(file, rel_str, content, findings);
    if pallets.contains(&PalletKind::FreshCredit) {
        check_commercial_cargo_dag(file, rel_str, content, findings);
        check_foundation_sync_parity(file, rel_str, content, findings);
    }
}

fn check_ais_core_zero_commercial(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    let is_cli = rel_str.ends_with(".rs") && rel_str.contains("crates/ais-cli/src/");
    if !rel_str.contains("crates/ais-core/src/") && !is_cli {
        return;
    }
    let prod = crate::ast::strip_cfg_test_blocks(content);
    let fc_cache = [".fresh", "credit/cache"].concat();
    let app_prod = ["apps/", "product/"].concat();
    let app_svc = ["apps/", "service/"].concat();
    let fc_env = ["FRESH", "CREDIT_"].concat();
    if prod.contains(&fc_cache)
        || (is_cli
            && (prod.contains(&app_prod) || prod.contains(&app_svc) || prod.contains(&fc_env)))
    {
        findings.push(make_finding(
            "AIS-CORE-ZERO-COMMERCIAL-001",
            Severity::High,
            "ais-cli or legacy cache literal references commercial repository path",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_ais_core_total_agnostic(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if !rel_str.ends_with(".rs") || !rel_str.contains("crates/ais-core/src/") {
        return;
    }
    let prod = crate::ast::strip_cfg_test_blocks(content);
    let app_prod = ["apps/", "product/"].concat();
    let app_svc = ["apps/", "service/"].concat();
    let pkg_nc = ["packages/", "native-core/"].concat();
    let fc_env = ["FRESH", "CREDIT_"].concat();
    if prod.contains(&app_prod)
        || prod.contains(&app_svc)
        || prod.contains(&pkg_nc)
        || prod.contains(&fc_env)
    {
        findings.push(make_finding(
            "AIS-CORE-TOTAL-AGNOSTIC-002",
            Severity::Critical,
            "ais-core production code must remain 100% repo-agnostic without commercial product/service/env tokens",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_ais_topo_cap(file: &Path, rel_str: &str, content: &str, findings: &mut Vec<Finding>) {
    if !rel_str.ends_with("ais-cli/src/mcp_stdio.rs") && !rel_str.ends_with("ais-cli/src/daemon.rs")
    {
        return;
    }
    let prod = crate::ast::strip_cfg_test_blocks(content);
    if prod.contains("build_workspace_topology_graph") && !prod.contains("usize::MAX") {
        findings.push(make_finding(
            "AIS-TOPO-CAP-001",
            Severity::Critical,
            "ais-cli MCP/daemon truncates build_workspace_topology_graph instead of passing usize::MAX",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_ais_foundation_self_purity(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if !rel_str.starts_with("crates/ais-") || !rel_str.ends_with(".rs") {
        return;
    }
    let prod = crate::ast::strip_cfg_test_blocks(content);
    let banned_tokens = [
        ["freshcredit", "-terraform"].concat(),
        ["freshcredit", "-api-sa"].concat(),
        ["devon.shigaki@", "freshcredit.com"].concat(),
        ["FRESH", "CREDIT_GEMINI"].concat(),
        ["http_client", "_adapter"].concat(),
    ];
    for (idx, line) in prod.lines().enumerate() {
        let t = line.trim();
        if t.starts_with("//") {
            continue;
        }
        if let Some(tok) = banned_tokens.iter().find(|tok| t.contains(tok.as_str())) {
            findings.push(make_finding(
                "BND-AIS-BLEED-001",
                Severity::Critical,
                format!("Canonical ais crate references commercial/tenant token '{tok}'"),
                file.to_path_buf(),
                idx + 1,
            ));
        }
    }
}

fn check_host_iso_002(
    file: &Path,
    rel_str: &str,
    content: &str,
    pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    if pallets.contains(&PalletKind::SovereignSrv)
        || rel_str.starts_with("crates/ais-")
        || rel_str.starts_with("xtask/")
        || rel_str.starts_with("crates/autoresearch-harness/")
    {
        return;
    }
    let is_overlay_contract = rel_str.contains("infra/k8s/overlays/sovereign-bare-metal/")
        && (rel_str.ends_with(".toml")
            || rel_str.ends_with(".yaml")
            || rel_str.ends_with(".yml")
            || rel_str.ends_with(".md"));
    let is_code = matches!(
        file.extension().and_then(|e| e.to_str()),
        Some("rs" | "py" | "js" | "mjs" | "ts" | "tsx" | "sh")
    );
    if !is_code || is_overlay_contract {
        return;
    }
    let prod = if rel_str.ends_with(".rs") {
        crate::ast::strip_cfg_test_blocks(content)
    } else if rel_str.ends_with(".py") {
        super::py_lexer::strip_py_comments(content)
    } else {
        content.to_string()
    };
    const INFRA_NET_MARKERS: &[&str] = &["10.42.", "10.43.", "10.101.", "10.102.", "/proc/vmstat"];
    for (idx, line) in prod.lines().enumerate() {
        let t = line.trim();
        if t.starts_with("//") || t.starts_with('#') {
            continue;
        }
        if let Some(m) = INFRA_NET_MARKERS.iter().find(|m| t.contains(**m)) {
            findings.push(make_finding(
                "HOST-ISO-002",
                Severity::High,
                format!("Portable code hardcodes bare-metal K3s/WireGuard CIDR or /proc/vmstat token '{m}'"),
                file.to_path_buf(),
                idx + 1,
            ));
            break;
        }
    }
}

fn check_host_iso_003(
    file: &Path,
    rel_str: &str,
    content: &str,
    pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    if pallets.contains(&PalletKind::SovereignSrv) || rel_str.starts_with("crates/ais-") {
        return;
    }
    let is_overlay_contract = rel_str.contains("infra/k8s/overlays/sovereign-bare-metal/")
        && (rel_str.ends_with(".toml")
            || rel_str.ends_with(".yaml")
            || rel_str.ends_with(".yml")
            || rel_str.ends_with(".md"));
    let is_code = matches!(
        file.extension().and_then(|e| e.to_str()),
        Some("rs" | "py" | "js" | "mjs" | "ts" | "tsx" | "sh" | "toml" | "yaml" | "yml")
    );
    if !is_code || is_overlay_contract {
        return;
    }
    let prod = if rel_str.ends_with(".rs") {
        crate::ast::strip_cfg_test_blocks(content)
    } else if rel_str.ends_with(".py") {
        super::py_lexer::strip_py_comments(content)
    } else {
        content.to_string()
    };
    const BARE_METAL_MARKERS: &[&str] = &[
        "/run/sovereign-vault/",
        "/run/shigaki-srv/",
        "/var/lib/shigaki-srv/",
        "/mnt/dr_mirror",
        "/mnt/dr_spare",
        "/mnt/sd_dr_vault",
        "/archive/backup_mirror",
        "unified-dr.service",
        "sovereign-llama-burst.service",
        "/usr/local/bin/shigaki-srv",
    ];
    for (idx, line) in prod.lines().enumerate() {
        let t = line.trim();
        if t.starts_with("//") || t.starts_with('#') {
            continue;
        }
        if let Some(m) = BARE_METAL_MARKERS.iter().find(|m| t.contains(**m)) {
            findings.push(make_finding(
                "HOST-ISO-003",
                Severity::High,
                format!("Non-sovereign-srv repository couples directly to bare-metal control-plane path/unit '{m}'"),
                file.to_path_buf(),
                idx + 1,
            ));
            break;
        }
    }
}

fn check_commercial_cargo_dag(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    let app_p = ["apps/", "product/"].concat();
    let sw_toml = ["crates/shared", "-wiring/Cargo.toml"].concat();
    let is_strict_comm = rel_str.ends_with(&format!("{app_p}api/Cargo.toml"))
        || rel_str.ends_with(&format!("{app_p}engine/Cargo.toml"))
        || rel_str.ends_with(&format!("{app_p}mcp/Cargo.toml"))
        || rel_str.ends_with(&format!("{app_p}scheduler/Cargo.toml"))
        || rel_str.ends_with(&format!("{app_p}adapters/Cargo.toml"))
        || rel_str.ends_with("crates/engine-ports/Cargo.toml")
        || rel_str.ends_with(&sw_toml)
        || rel_str.ends_with("crates/openapi/Cargo.toml");
    let is_app = rel_str.ends_with(&format!("{app_p}app/Cargo.toml"));
    if !is_strict_comm && !is_app {
        return;
    }
    const BANNED_SIM: &[&str] = &[
        "sim-core",
        "sim-service",
        "sim-artifacts",
        "sim-report",
        "sim-runner",
        "simulator",
    ];
    for (idx, line) in content.lines().enumerate() {
        let t = line.trim();
        if t.starts_with('#') {
            continue;
        }
        let has_sim = BANNED_SIM
            .iter()
            .any(|k| t.starts_with(k) || t.contains(&format!("crates/{k}")));
        let has_native =
            is_strict_comm && (t.starts_with("native-core") || t.contains("packages/native-core"));
        if has_sim || has_native {
            findings.push(make_finding(
                "COMMERCIAL-CARGO-DAG-001",
                Severity::Critical,
                "Commercial crate Cargo.toml introduces forbidden dependency edge on simulator or native-core",
                file.to_path_buf(),
                idx + 1,
            ));
        }
    }
}

fn check_foundation_sync_parity(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("scripts/sync-foundations.sh") {
        let fails_open =
            content.contains("if [ ! -d \"$up_p\" ]; then") && content.contains("return 0");
        let stale_proto = content.contains("crates/fl/types");
        if fails_open || stale_proto {
            findings.push(make_finding(
                "FOUNDATION-SYNC-PARITY-001",
                Severity::High,
                "sync-foundations.sh must fail closed on missing upstream directories and avoid stale freshprotocol/crates/fl paths",
                file.to_path_buf(),
                1,
            ));
        }
        for sync_fn in ["sync_ais_repo()", "sync_sim_repo()"] {
            if let Some(pos) = content.find(sync_fn) {
                let body: String = content[pos..].chars().take(750).collect();
                if body.contains("--delete") && !body.contains("status --porcelain") {
                    findings.push(make_finding(
                        "FOUNDATION-SYNC-GUARD-002",
                        Severity::High,
                        format!("{sync_fn} executes destructive rsync --delete without checking target git status --porcelain"),
                        file.to_path_buf(),
                        1,
                    ));
                    break;
                }
            }
        }
    }
    if rel_str.contains("infra/k8s/overlays/sovereign-bare-metal/")
        && !rel_str.ends_with(".toml")
        && !rel_str.ends_with(".yaml")
        && !rel_str.ends_with(".yml")
        && !rel_str.ends_with(".md")
    {
        findings.push(make_finding(
            "FOUNDATION-SYNC-PARITY-001",
            Severity::High,
            "sovereign-bare-metal overlay must contain only declarative .toml/.yaml contracts",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_cookie_rfc6265_grammar(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if !rel_str.ends_with(".rs")
        || rel_str.starts_with("xtask/")
        || rel_str.contains("/xtask/")
        || rel_str.contains("autoresearch-harness/")
        || !(content.contains("Set-Cookie")
            || content.contains("SET_COOKIE")
            || content.contains("SameSite=")
            || content.contains("Max-Age="))
    {
        return;
    }
    let prod = crate::ast::strip_cfg_test_blocks(content);
    let line_prod_secure = prod.lines().any(|l| {
        let t = l.trim();
        !t.starts_with("//")
            && t.contains("is_production()")
            && (t.contains("Secure") || t.contains("secure_flag") || t.contains("is_secure"))
    });
    if BROKEN_COOKIE_DELIM_RE.is_match(&prod) || line_prod_secure {
        findings.push(make_finding(
            "COOKIE-RFC6265-GRAMMAR-001",
            Severity::High,
            "Set-Cookie builder has malformed RFC 6265 attribute delimiter or uses .is_production() instead of .is_hosted()",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_hex_ports_and_foundation_dag(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("crates/engine-ports/Cargo.toml")
        && (content.contains("crates/adapters/") || content.contains("-adapter"))
    {
        findings.push(make_finding(
            "HEX-PORTS-PURITY-001",
            Severity::High,
            "crates/engine-ports/Cargo.toml must not depend on concrete adapter crates",
            file.to_path_buf(),
            1,
        ));
    }
    let is_foundation_manifest = (rel_str.starts_with("crates/ais-")
        || rel_str.starts_with("crates/sim-")
        || rel_str.starts_with("crates/fl/"))
        && rel_str.ends_with("Cargo.toml");
    if is_foundation_manifest {
        let banned = [
            ["apps/", "product/"].concat(),
            ["shared", "-wiring"].concat(),
            ["plaid", "-adapter"].concat(),
            ["entra", "-adapter"].concat(),
            ["hubspot", "-adapter"].concat(),
            ["http-client", "-adapter"].concat(),
        ];
        if banned.iter().any(|b| content.contains(b.as_str())) {
            findings.push(make_finding(
                "FOUNDATION-DAG-001",
                Severity::Critical,
                "Standalone foundation Cargo.toml depends on commercial product crate or concrete adapter",
                file.to_path_buf(),
                1,
            ));
        }
    }
}

fn check_sim_gina_purge(
    file: &Path,
    rel_str: &str,
    pallets: &BTreeSet<PalletKind>,
    findings: &mut Vec<Finding>,
) {
    if !pallets.contains(&PalletKind::SovereignSrv) && rel_str.contains("crates/shigaki-srv-ebpf/")
    {
        findings.push(make_finding(
            "CLEAN-SEP-4REPO-TOTALITY-001",
            Severity::High,
            format!("Stray bare-metal eBPF crate artifact '{rel_str}' in non-sovereign-srv repo"),
            file.to_path_buf(),
            1,
        ));
    }
    if !rel_str.contains("crates/sim-core/research/") {
        return;
    }
    let banned_research_artifact = rel_str.contains("crates/sim-core/research/genomics/")
        || rel_str.contains("crates/sim-core/research/wetlab/")
        || rel_str.ends_with("/genome_loader.py")
        || rel_str.ends_with("/genome_docas_mapper.py")
        || rel_str.ends_with("/docas_loader.py")
        || rel_str.ends_with("/emergence_metrics.py")
        || rel_str.ends_with("/run_analysis.py");
    if banned_research_artifact {
        findings.push(make_finding(
            "SIM-GINA-PURGE-001",
            Severity::Critical,
            format!(
                "Simulator crate retains isolated genomics/wetlab research artifact '{rel_str}'; migrate to research repo"
            ),
            file.to_path_buf(),
            1,
        ));
    } else {
        findings.push(make_finding(
            "CLEAN-SEP-4REPO-TOTALITY-001",
            Severity::High,
            format!(
                "Simulator crate retains residual crates/sim-core/research/ artifact '{rel_str}'; keep research separated"
            ),
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_hpke_and_service_auth_replay(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if !rel_str.ends_with(".rs") {
        return;
    }
    let prod = crate::ast::strip_cfg_test_blocks(content);
    if rel_str.ends_with("/hpke.rs")
        && (prod.contains("dh.iter()")
            || prod.contains("MAX_HKDF_EXPAND_BYTES")
            || prod.contains("X25519"))
    {
        let short_circuit_dh = prod.contains("dh.iter().all(|&b| b == 0)");
        let missing_strict = !prod.contains("ct_eq(&[0u8; 32])")
            || !prod.contains("MAX_HKDF_EXPAND_BYTES")
            || !prod.contains("AES_256_GCM")
            || !prod.contains("finalized");
        if short_circuit_dh || missing_strict {
            findings.push(make_finding(
                "HPKE-RFC9180-STRICT-001",
                Severity::Critical,
                "hpke.rs must use constant-time ct_eq(&[0u8; 32]), bound HKDF <= 8160, and verify AES_256_GCM + stream finality",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("media-gateway/src/main.rs")
        && (prod.contains("if let Some(ts_str) = ts_opt")
            || prod.contains("if let Some(_ts) = ts_opt")
            || !prod.contains("ReplayGuard"))
    {
        findings.push(make_finding(
            "SERVICE-AUTH-REPLAY-001",
            Severity::Critical,
            "media-gateway must enforce x-sovereign-timestamp, ReplayGuard, and entity_id binding",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("meet/auth-rs/src/main.rs")
        && (prod.contains("ipad")
            || prod.contains("opad")
            || prod.contains("map.clear()")
            || !prod.contains("signed_at > now.saturating_add"))
    {
        findings.push(make_finding(
            "SERVICE-AUTH-REPLAY-001",
            Severity::Critical,
            "meet/auth-rs must use hmac crate, reject future signed_at, and avoid rate-limit map.clear()",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_round7_clean_separation_rules(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if !rel_str.ends_with(".rs") {
        return;
    }
    let prod = crate::ast::strip_cfg_test_blocks(content);
    check_round7_auth_and_env(file, rel_str, content, &prod, findings);
    check_round7_math_dp_and_ais(file, rel_str, &prod, findings);
}

fn check_round7_auth_and_env(
    file: &Path,
    rel_str: &str,
    content: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("vote/src/lib.rs")
        && prod.contains("apply_standard_security_headers(")
        && prod.contains(", false)")
    {
        findings.push(make_finding(
            "VOTE-SERVICE-SECURITY-001",
            Severity::Critical,
            "vote service disables HSTS with hardcoded false; use auth::is_hosted_env()",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("vote/src/auth.rs")
        && prod.contains("get_env(\"VOTE_ADMIN_TOKEN\")")
        && prod.contains(".or_else(|| get_env(\"VOTE_WEBHOOK_SECRET\"))")
    {
        findings.push(make_finding(
            "VOTE-SERVICE-SECURITY-001",
            Severity::Critical,
            "vote admin auth must not fall back to VOTE_WEBHOOK_SECRET",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("vote/src/state.rs")
        && (!prod.contains("MAX_DOTS") || !prod.contains("MAX_EMAIL_DISPATCHES"))
    {
        findings.push(make_finding(
            "VOTE-SERVICE-SECURITY-001",
            Severity::High,
            "vote AppState must enforce MAX_DOTS and MAX_EMAIL_DISPATCHES bounds",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("routes/staging/oauth_state.rs")
        && (prod.contains("{oauth_state}##{code_verifier}")
            || !prod.contains("claim_single_use_oauth_state"))
    {
        findings.push(make_finding(
            "OAUTH-STATE-SINGLE-USE-001",
            Severity::Critical,
            "OAuth state cookies must use base64url framing and post-MAC single-use nonce consumption",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("packages/encryption/src/lib.rs")
        && prod.contains("pub fn encrypt_pii(")
        && !prod.contains("#[deprecated(")
    {
        findings.push(make_finding(
            "PII-ENTITY-AAD-V2-001",
            Severity::High,
            "Unbound v1 encrypt_pii* APIs must be #[deprecated] in favor of entity-bound v2 AAD APIs",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("app/src/lib.rs")
        || (rel_str.contains("/app/src/")
            && !rel_str.ends_with("/main.rs")
            && !rel_str.ends_with("test_env_lock.rs"))
    {
        if let Some(pos) = content.find("#[cfg(test)]") {
            let tslice = &content[pos..];
            if (tslice.contains("std::env::set_var") || tslice.contains("std::env::remove_var"))
                && !tslice.contains("ENV_LOCK")
                && !tslice.contains("serial_test")
            {
                findings.push(make_finding(
                    "TEST-ENV-MUTATION-SAFE-001",
                    Severity::High,
                    "Tests calling std::env::{set_var,remove_var} must hold ENV_LOCK or #[serial_test::serial]",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
}

fn check_round7_math_dp_and_ais(
    file: &Path,
    rel_str: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("shap_recourse/recourse.rs")
        && (!prod.contains("round_up_hundredths")
            || !prod.contains("intercept_logit")
            || prod.contains("state_space_score(x_rec)"))
    {
        findings.push(make_finding(
            "RECOURSE-ROUNDING-SUFFICIENCY-001",
            Severity::Critical,
            "shap_recourse/recourse.rs must round disclosed deltas up via round_up_hundredths, include intercept_logit, and score x_disclosed",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("data_plane/olap_budget.rs")
        && (!prod.contains("eps_to_nanos_ceil") || prod.contains("let clean_did = did.trim()"))
    {
        findings.push(make_finding(
            "DP-BUDGET-CANONICAL-REFUND-001",
            Severity::Critical,
            "olap_budget.rs must use eps_to_nanos_ceil and Self::canonicalize_did across commit and hydration",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("mcp/src/tools/dataplane.rs")
        && (!prod.contains("reserve_privacy_budget(subject_id, dedup_cohort, eps_val")
            || prod.contains("reserve_and_query_cohort"))
    {
        findings.push(make_finding(
            "DP-BUDGET-CANONICAL-REFUND-001",
            Severity::Critical,
            "mcp/tools/dataplane.rs must not debit eps_val before compute_cohort_aggregate and noisy k-anon check succeed",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("evaluator/probes_core.rs")
        && prod.contains("record_margin(ledger.total_remaining_credits_micros as f64)")
    {
        findings.push(make_finding(
            "AUTORESEARCH-GRADIENT-HEALTH-002",
            Severity::High,
            "probes_core must not call record_margin(0.0) on valid zero-remaining credit states",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("evaluator/mod.rs") && !prod.contains("if start.elapsed() < deadline") {
        findings.push(make_finding(
            "AUTORESEARCH-GRADIENT-HEALTH-002",
            Severity::High,
            "autoresearch evaluator/mod.rs must check wall-clock deadline between periodic runners",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("xtask/src/ratchet.rs")
        && (!prod.contains("heuristic_file_coverage_pct")
            || !prod.contains("heuristic_mutation_site_pct"))
    {
        findings.push(make_finding(
            "AIS-EMPIRICAL-PROVENANCE-001",
            Severity::High,
            "ratchet.rs must separate heuristic_file_coverage_pct / heuristic_mutation_site_pct from empirical llvm-cov / cargo-mutants metrics",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_round8_clean_separation_rules(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    let prod = if rel_str.ends_with(".rs") {
        crate::ast::strip_cfg_test_blocks(content)
    } else {
        content.to_string()
    };
    check_round8_fees_and_stripe(file, rel_str, &prod, findings);
    check_round8_sec_and_dp(file, rel_str, &prod, findings);
}

fn check_round8_fees_and_stripe(
    file: &Path,
    rel_str: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if (rel_str.ends_with("cost_attribution/deal.rs")
        || rel_str.ends_with("cost_attribution/credits.rs")
        || rel_str.ends_with("provider/pages/billing.rs"))
        && (prod.contains("txn_amount_cents.max(prepaid_volume_cents)")
            || prod.contains("cumulative_volume_cents.max(effective_prepaid_vol)")
            || prod.contains("initial_credits_micros.max(0) as u64) / 50")
            || (prod.contains("pub const fn prepaid_fee_bps")
                && prod.contains("self.enterprise_pool_prepaid_fee_bps()")))
    {
        findings.push(make_finding(
            "FEE-SCALE-001",
            Severity::Critical,
            "Fee math must preserve smooth ppm scaling, axis independence from prepay, and conservative /150 deposit inference",
            file.to_path_buf(),
            1,
        ));
    }
    if (rel_str.ends_with("provider/billing/index.html")
        || rel_str.ends_with("calculators/fees.html"))
        && (prod.contains("term === 'prepaid_annual'")
            || prod.contains("Math.floor(fraction * 49)"))
    {
        findings.push(make_finding(
            "FEE-SCALE-001",
            Severity::Critical,
            "Calculator JS must use smooth linear scaling without prepaid_annual flat 0.50% overrides",
            file.to_path_buf(),
            1,
        ));
    }
    if (rel_str.ends_with("cost_attribution/deal.rs")
        || rel_str.ends_with("cost_attribution/deal_presets.rs")
        || rel_str.ends_with("app/src/services/fee_model.rs")
        || rel_str.ends_with("provider/actions/settings.rs"))
        && (prod.contains("Tier1mTo10m => 50")
            || prod.contains("Tier500kTo1m => 75")
            || prod.contains("VOLUME_TIER_1M_TO_10M_BPS: u32 = 50")
            || prod.contains("byom_take_rate_bps = 75")
            || (prod.contains("DealArchetype::StandardPayg")
                && prod.contains("byom_take_rate_bps: 100")))
    {
        findings.push(make_finding(
            "FEE-TIER-002",
            Severity::Critical,
            "Volume-only PAYG fee schedules must cap at 100 bps (1.00%) without prepayment",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("stripe/client/processor/impls.rs")
        && (prod.contains("amount: Some(payment_data.amount_cents - application_fee_cents)")
            || !prod.contains("refund_application_fee"))
    {
        findings.push(make_finding(
            "STRIPE-CONNECT-001",
            Severity::Critical,
            "Stripe Connect PaymentIntents must omit transfer_data.amount when application_fee_amount is set and support refund_application_fee=true",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("usecases/stripe_connect/mod.rs")
        && !prod.contains("create_connect_refund")
    {
        findings.push(make_finding(
            "STRIPE-CONNECT-001",
            Severity::Critical,
            "Stripe Connect refunds must invoke create_connect_refund(..., true) to refund application fees",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_round8_sec_and_dp(file: &Path, rel_str: &str, prod: &str, findings: &mut Vec<Finding>) {
    if (rel_str.ends_with("routes/webhooks/handlers.rs")
        || rel_str.ends_with("routes/webhooks/entra.rs")
        || rel_str.ends_with("routes/verified_id/handlers/callbacks.rs")
        || rel_str.ends_with("routes/p2p/signaling.rs")
        || rel_str.ends_with("routes/session/did_keys.rs"))
        && (prod.contains("secret.as_bytes()).unwrap_u8")
            || prod.contains(".as_bytes().ct_eq(secret")
            || prod.contains("expected.as_bytes()).into")
            || prod.contains("callback.state.as_bytes().ct_eq(")
            || prod.contains("supplied_did.as_bytes())"))
    {
        findings.push(make_finding(
            "SEC-CT-LEN-001",
            Severity::Critical,
            "Variable-length secret comparisons must use constant_time_compare_secret_digests instead of raw slice ct_eq",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.contains("crm/cloud-functions/")
        && (rel_str.ends_with(".js") || rel_str.ends_with(".ts"))
        && prod.contains("a.length !== b.length")
        && prod.contains("timingSafeEqual")
    {
        findings.push(make_finding(
            "SEC-CT-LEN-001",
            Severity::Critical,
            "JS/TS secret verification must hash inputs to 32-byte SHA-256 digests before crypto.timingSafeEqual",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("crm/cloud-functions/server.js")
        && prod.contains("req.on(\"data\"")
        && !prod.contains("MAX_WEBHOOK_BODY_BYTES")
    {
        findings.push(make_finding(
            "SEC-WEBHOOK-CAP-001",
            Severity::Critical,
            "CRM webhook HTTP server must enforce MAX_WEBHOOK_BODY_BYTES streaming cap",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("cal-webhook/index.js")
        && (!prod.contains("escapeHtml") || !prod.contains("safeHttpsUrl"))
    {
        findings.push(make_finding(
            "SEC-WEBHOOK-CAP-001",
            Severity::High,
            "cal-webhook HTML emails must escape attendee/booking fields and enforce safeHttpsUrl",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("media-gateway/src/lib.rs")
        && prod.contains("gpu_burst_allowed: true")
        && !prod.contains("host_gate_unreachable")
    {
        findings.push(make_finding(
            "SEC-WEBHOOK-CAP-001",
            Severity::High,
            "media-gateway hardware admission gate must fail closed when HOST_ADMISSION_GATE_URL is unreachable",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("crates/fl/dp/src/ledger.rs")
        && (!prod.contains("ODOMETER_ALPHAS_SUB2")
            || !prod.contains("ODOMETER_ALPHAS_HI")
            || !prod.contains("rdp_sub2")
            || !prod.contains("rdp_hi"))
    {
        findings.push(make_finding(
            "DP-ODOMETER-PARITY-001",
            Severity::Critical,
            "RenyiOdometerState must track fractional sub-2 and extended high Rényi orders with backward-compatible serde defaults",
            file.to_path_buf(),
            1,
        ));
    }
}
