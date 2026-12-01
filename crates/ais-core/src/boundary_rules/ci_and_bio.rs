use super::py_lexer::strip_py_comments;
use super::{is_test_or_vendor, make_finding};
use crate::findings::{Finding, Severity};
use std::collections::HashSet;
use std::path::Path;

pub(super) fn check_all(file: &Path, rel_str: &str, content: &str, findings: &mut Vec<Finding>) {
    if is_test_or_vendor(rel_str) {
        return;
    }
    if rel_str.contains(".github/workflows/")
        && (rel_str.ends_with(".yml") || rel_str.ends_with(".yaml"))
    {
        if (content.contains("run_all_formal_verifications.py")
            || content.contains("verify_discovered_estimator"))
            && !content.contains("run_tier1_tier2_suite.py")
        {
            findings.push(make_finding(
                "AUTO-CI-WIRE-001",
                Severity::High,
                "CI workflow verifies formal/research stack without running run_tier1_tier2_suite.py (autoresearch & parity suite)",
                file.to_path_buf(),
                1,
            ));
        }
        if content.contains("rust_trust_suite")
            && !content.contains("rust-first-check")
            && !content.contains("ais scan")
        {
            findings.push(make_finding(
                "CI-ENFORCER-WIRE-001",
                Severity::High,
                "CI workflow tests rust_trust_suite without invoking `rust-first-check` or `ais scan`",
                file.to_path_buf(),
                1,
            ));
        }
    }
    check_ci_yaml_dup_keys(file, rel_str, content, findings);
    check_portable_mcp_config(file, rel_str, content, findings);
    check_edge_worker_security(file, rel_str, content, findings);
    if rel_str.ends_with(".sh") {
        check_vm_bootstrap_security(file, content, findings);
    }
    if rel_str.ends_with(".py") {
        check_vault_bio_and_yaml_specs(file, rel_str, content, findings);
        check_http_range_streaming(file, content, findings);
    }
}

fn check_portable_mcp_config(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    let norm = rel_str.replace('\\', "/");
    let fname = file.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let is_mcp_or_ide_json =
        fname == ".mcp.json" || (norm.contains(".vscode/") && norm.ends_with(".json"));
    if !is_mcp_or_ide_json {
        return;
    }
    for (idx, line) in content.lines().enumerate() {
        let t = line.trim();
        if t.starts_with("//") {
            continue;
        }
        if t.contains("\"/Users/")
            || t.contains("\"/home/")
            || t.contains("\"C:\\\\Users\\\\")
            || t.contains("\"C:/Users/")
        {
            findings.push(make_finding(
                "BND-PORTABLE-MCP-001",
                Severity::High,
                "MCP/IDE JSON config hardcodes machine-local user home path; use PATH-resolved command (e.g. \"ais\")",
                file.to_path_buf(),
                idx + 1,
            ));
        }
    }
}

fn check_vm_bootstrap_security(file: &Path, content: &str, findings: &mut Vec<Finding>) {
    let sh_code: String = content
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n");
    if sh_code.contains("cryptsetup open")
        && sh_code.contains("--cipher aes-xts")
        && sh_code.contains("--key-size 512")
        && sh_code.contains("bs=32")
    {
        findings.push(make_finding(
            "SEC-BOOT-CRYPT-001",
            Severity::Critical,
            "dm-crypt AES-XTS 512-bit plain mapping paired with 32-byte (256-bit) keyfile fails open/aborts VM boot; generate bs=64 count=1",
            file.to_path_buf(),
            1,
        ));
    }
    let overwrites_daemon_json = sh_code.contains(">\"${docker_cfg_dir}/daemon.json\"")
        || sh_code.contains("> \"${docker_cfg_dir}/daemon.json\"")
        || sh_code.contains(">/etc/docker/daemon.json")
        || sh_code.contains("> /etc/docker/daemon.json");
    if overwrites_daemon_json && !sh_code.contains("json.dump") && !sh_code.contains("jq ") {
        findings.push(make_finding(
            "SEC-BOOT-CRYPT-001",
            Severity::Critical,
            "VM bootstrap truncates /etc/docker/daemon.json directly, wiping NVIDIA container runtimes; merge JSON non-destructively",
            file.to_path_buf(),
            1,
        ));
    }
    if sh_code.contains("systemctl daemon-reload") {
        if let Some(st_idx) = sh_code.find("startup|*)") {
            let st_body = &sh_code[st_idx..];
            if let (Some(hook_pos), Some(dock_pos)) = (
                st_body.find("install_shutdown_shred_hook"),
                st_body.find("configure_nvme_env_and_docker"),
            ) {
                if dock_pos < hook_pos {
                    findings.push(make_finding(
                        "SEC-BOOT-CRYPT-001",
                        Severity::High,
                        "systemd daemon-reload (install_shutdown_shred_hook) runs after docker restart, risking NVIDIA cgroup GPU loss; install systemd hook first",
                        file.to_path_buf(),
                        1,
                    ));
                }
            }
        }
    }
}

fn check_http_range_streaming(file: &Path, content: &str, findings: &mut Vec<Finding>) {
    let prod_py = strip_py_comments(content);
    let sends_range = prod_py.contains("\"Range\"") || prod_py.contains("'Range'");
    let uses_http = prod_py.contains("urlopen(") || prod_py.contains("requests.get(");
    if !sends_range || !uses_http {
        return;
    }
    let checks_206 = prod_py.contains("status != 206")
        || prod_py.contains("status == 206")
        || prod_py.contains("status_code != 206")
        || prod_py.contains("status_code == 206");
    let unbounded_read = prod_py.contains(".read()");
    if !checks_206 || unbounded_read {
        findings.push(make_finding(
            "SEC-HTTP-RANGE-001",
            Severity::High,
            "Python HTTP Range client lacks explicit HTTP 206 Partial Content check or bounded .read(max_bytes) cap (RFC 9110 OOM DoS)",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_ci_yaml_dup_keys(file: &Path, rel_str: &str, content: &str, findings: &mut Vec<Finding>) {
    if !rel_str.contains(".github/workflows/")
        || !(rel_str.ends_with(".yml") || rel_str.ends_with(".yaml"))
    {
        return;
    }

    let mut scopes: Vec<(usize, HashSet<String>)> = vec![(0, HashSet::new())];
    let mut block_scalar_indent: Option<usize> = None;

    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed == "---" || trimmed == "..." {
            continue;
        }
        let indent = line.chars().take_while(|c| *c == ' ').count();
        if let Some(bs_indent) = block_scalar_indent {
            if indent > bs_indent {
                continue;
            }
            block_scalar_indent = None;
        }

        while scopes.len() > 1 && scopes.last().is_some_and(|(ind, _)| indent < *ind) {
            scopes.pop();
        }

        let mut check_indent = indent;
        let mut rest = trimmed;
        if let Some(after_dash) = trimmed.strip_prefix("- ") {
            while scopes.len() > 1 && scopes.last().is_some_and(|(ind, _)| *ind >= indent + 2) {
                scopes.pop();
            }
            scopes.push((indent + 2, HashSet::new()));
            check_indent = indent + 2;
            rest = after_dash.trim_start();
        } else if trimmed == "-" {
            while scopes.len() > 1 && scopes.last().is_some_and(|(ind, _)| *ind >= indent + 2) {
                scopes.pop();
            }
            scopes.push((indent + 2, HashSet::new()));
            continue;
        }

        if rest.starts_with('"') || rest.starts_with('\'') {
            continue;
        }
        let Some((key_raw, val_raw)) = rest.split_once(':') else {
            continue;
        };
        let key = key_raw.trim();
        if key.is_empty()
            || !key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        {
            continue;
        }
        let val_trim = val_raw.trim();
        if val_raw.starts_with(' ') || val_raw.is_empty() || val_raw.starts_with('#') {
            if scopes.last().is_none_or(|(ind, _)| *ind != check_indent) {
                scopes.push((check_indent, HashSet::new()));
            }
            if let Some((_, ref mut keys)) = scopes.last_mut() {
                if !keys.insert(key.to_string()) {
                    findings.push(make_finding(
                        "CI-YAML-DUPKEY-001",
                        Severity::High,
                        format!(
                            "Duplicate YAML mapping key `{key}` in GitHub Actions workflow (silently overwritten in PyYAML, rejected by GitHub Actions)"
                        ),
                        file.to_path_buf(),
                        idx + 1,
                    ));
                }
            }
            let val_code = val_trim.split('#').next().unwrap_or("").trim();
            if matches!(val_code, "|" | "|-" | "|+" | ">" | ">-" | ">+") {
                block_scalar_indent = Some(check_indent);
            }
        }
    }
}

fn check_edge_worker_security(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    let fname = file.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let lower_name = fname.to_ascii_lowercase();
    if !lower_name.contains("worker")
        || !(rel_str.ends_with(".js") || rel_str.ends_with(".mjs") || rel_str.ends_with(".ts"))
    {
        return;
    }

    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with("//") {
            continue;
        }
        if (trimmed.contains("!== env.") || trimmed.contains("=== env."))
            && trimmed.contains("SECRET")
            && !content.contains("timingSafeEqual")
            && !content.contains("constantTimeSecretMatch")
        {
            findings.push(make_finding(
                "SEC-EDGE-CT-001",
                Severity::High,
                "Edge worker compares secret header using timing-unsafe ===/!==; hash with SHA-256 and compare in constant time",
                file.to_path_buf(),
                idx + 1,
            ));
        }
    }

    if lower_name.contains("genomics-standby-worker") {
        if let Some(hc_idx) = content.find("async function handleHealthCheck(") {
            let hc_body: String = content[hc_idx..].chars().take(1600).collect();
            if hc_body.contains("fetch(probeUrl") && !hc_body.contains("redirect: \"manual\"") {
                findings.push(make_finding(
                    "SEC-EDGE-CT-001",
                    Severity::High,
                    "Edge standby handleHealthCheck upstream probe omits `redirect: \"manual\"`",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
}

fn check_vault_bio_and_yaml_specs(
    file: &Path,
    _rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    let prod_py = strip_py_comments(content);

    if (prod_py.contains("def seal_daily_payload(")
        || prod_py.contains("def verify_sealed_ledger("))
        && prod_py.contains("seal_filename")
        && (!prod_py.contains("_resolve_confined_vault_file")
            && (!prod_py.contains("realpath") || !prod_py.contains("S_ISLNK")))
    {
        findings.push(make_finding(
            "SEC-VAULT-PATH-001",
            Severity::Critical,
            "Sealed vault ledger/seal path handling lacks canonical directory confinement and symlink (S_ISLNK) rejection",
            file.to_path_buf(),
            1,
        ));
    }

    if prod_py.contains("def build_boltz2_docking_spec(") {
        let has_seq_guard = prod_py.contains("_validate_protein_sequence")
            || prod_py.contains("_IUPAC_AA_RE")
            || prod_py.contains("yaml.safe_dump");
        let has_slug_guard =
            prod_py.contains("_validate_spec_slug") || prod_py.contains("_SAFE_SPEC_SLUG_RE");
        if !has_seq_guard || !has_slug_guard {
            findings.push(make_finding(
                "SEC-YAML-SPEC-001",
                Severity::High,
                "Boltz-2 YAML builder interpolates protein sequence, MSA path, or spec filename without IUPAC/slug/control-char validation",
                file.to_path_buf(),
                1,
            ));
        }
    }

    if prod_py.contains("def normalize_variant(") && prod_py.contains("_fetch_ref_base") {
        let body_compact: String = prod_py.chars().filter(|c| !c.is_whitespace()).collect();
        if !body_compact.contains("r==a") && !body_compact.contains("ref==alt") {
            findings.push(make_finding(
                "BIO-VCF-NORM-001",
                Severity::High,
                "VCF normalize_variant with reference FASTA lacks `r == a` / symbolic-allele short-circuit before backward chromosome walk (O(pos) DoS)",
                file.to_path_buf(),
                1,
            ));
        }
    }
}
