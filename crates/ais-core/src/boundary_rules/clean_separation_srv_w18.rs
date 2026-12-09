use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use serde::Deserialize;

pub(super) fn check_srv_w18_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::SovereignSrv) {
        return;
    }
    if ctx.norm.contains("crates/ais-core/") || ctx.norm.contains("crates/autoresearch-harness/") {
        return;
    }
    if let Some(prod) = ctx.rust_prod.as_deref() {
        check_rust_w18(ctx, prod, findings);
    } else if ctx.norm.ends_with(".yaml") || ctx.norm.ends_with(".yml") {
        check_yaml_w18(ctx, ctx.raw, findings);
    } else if ctx.norm.ends_with("Cargo.toml") || ctx.norm.ends_with(".clippy.toml") {
        check_clippy_workspace_w18(ctx, ctx.raw, findings);
    }
}

fn check_rust_w18(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    check_vault_http_zeroize_w18(ctx, prod, findings);
    check_secret_file_reads_w18(ctx, prod, findings);
    check_promoter_topology_zeroize_w18(ctx, prod, findings);
    check_ebpf_probe_elf_w18(ctx, prod, findings);
}

fn check_vault_http_zeroize_w18(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    for span in extract_all_rust_fn_spans(prod, None, "http_exchange_on_addr") {
        if span.contains("stream") && !span.contains("Zeroizing::new(Vec") {
            findings.push(make_finding(
                "SECRET-FILE-PREALLOC-ZEROIZING-AND-TRANSIT-TAKE-001",
                Severity::High,
                "http_exchange_on_addr must scrub socket wire buffers inside Zeroizing::new",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for span in extract_all_rust_fn_spans(prod, None, "vault_request_target") {
        if span.contains("VaultTarget::Pod")
            && (!span.contains("http_request_in_pod_netns_zeroizing")
                || !span.contains("http_exchange_on_addr_zeroizing"))
        {
            findings.push(make_finding(
                "SECRET-FILE-PREALLOC-ZEROIZING-AND-TRANSIT-TAKE-001",
                Severity::High,
                "vault_request_target must use zeroizing netns/TCP response helpers before parsing Vault JSON",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_name in [
        "vault_transit_generate_datakey_target",
        "vault_transit_decrypt_target",
    ] {
        for span in extract_all_rust_fn_spans(prod, None, fn_name) {
            if !span.contains("take_zeroizing_json_str") {
                findings.push(make_finding(
                    "SECRET-FILE-PREALLOC-ZEROIZING-AND-TRANSIT-TAKE-001",
                    Severity::High,
                    format!("{fn_name} must extract /data/plaintext via take_zeroizing_json_str (pointer_mut + mem::take) instead of leaving DEKs in serde_json::Value"),
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    for span in extract_all_rust_fn_spans(prod, None, "vault_decrypt_file") {
        if span.contains("/v1/transit/decrypt/") && !span.contains("vault_transit_decrypt") {
            findings.push(make_finding(
                "SECRET-FILE-PREALLOC-ZEROIZING-AND-TRANSIT-TAKE-001",
                Severity::High,
                "vault_decrypt_file must call vault_http::vault_transit_decrypt so plaintext DEKs never linger in serde_json::Value",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_secret_file_reads_w18(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    for fn_name in [
        "vault_ensure_ready",
        "try_hybrid_unseal",
        "renew_kms_token_and_metrics",
        "ensure_vault_ready",
        "run_vault_remote_unseal",
        "read_hue_token",
        "load_alert_bridge_token",
        "read_coord_env",
        "run_cf_check_tokens",
        "run_cf_deploy_worker_async",
        "upload_live_wal_if_configured",
        "unwrap_k_edge_via_gate",
    ] {
        for span in extract_all_rust_fn_spans(prod, None, fn_name) {
            if span.contains("read_to_string(") && !span.contains("read_secret_file_zeroizing") {
                findings.push(make_finding(
                    "SECRET-FILE-PREALLOC-ZEROIZING-AND-TRANSIT-TAKE-001",
                    Severity::High,
                    format!("{fn_name} must read secret files via read_secret_file_zeroizing (pre-allocated Zeroizing<String> + in-place trim) without unzeroized intermediate Strings"),
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    let compact: String = prod.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.contains("Zeroizing::new(fs::read_to_string(")
        || compact.contains("Zeroizing::new(std::fs::read_to_string(")
    {
        findings.push(make_finding(
            "SECRET-FILE-PREALLOC-ZEROIZING-AND-TRANSIT-TAKE-001",
            Severity::High,
            "Secret files must be read via read_secret_file_zeroizing (pre-allocated Zeroizing<String>) instead of wrapping an unzeroized fs::read_to_string intermediate",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    for secret_needle in [
        "VAULT_TOKEN_FILE",
        "SCOPED_ENV_PATH",
        "vault_kms_token",
        "unseal_gate.env",
        "edge_coordinator.env",
        "cf_dns_jvb_token.env",
        "acme.json",
        "/run/sovereign-vault/",
    ] {
        let leaked_stmt = prod.split(';').any(|stmt| {
            stmt.contains(secret_needle)
                && stmt.contains("read_to_string(")
                && !stmt.contains("read_secret_file_zeroizing")
        });
        if leaked_stmt {
            findings.push(make_finding(
                "SECRET-FILE-PREALLOC-ZEROIZING-AND-TRANSIT-TAKE-001",
                Severity::High,
                format!(
                    "Secret path `{secret_needle}` must be read via read_secret_file_zeroizing"
                ),
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for span in extract_all_rust_fn_spans(prod, None, "run_apply_sqld_migrations") {
        if span.contains("TURSO_AUTH_TOKEN") && !span.contains("Zeroizing") {
            findings.push(make_finding(
                "SECRET-FILE-PREALLOC-ZEROIZING-AND-TRANSIT-TAKE-001",
                Severity::High,
                "run_apply_sqld_migrations must wrap TURSO_AUTH_TOKEN buffers inside zeroize::Zeroizing",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    let reader_spans = extract_all_rust_fn_spans(prod, None, "read_secret_reader_zeroizing");
    for span in extract_all_rust_fn_spans(prod, None, "read_secret_file_zeroizing") {
        let mut combined = span.clone();
        for rs in &reader_spans {
            combined.push('\n');
            combined.push_str(rs);
        }
        if !combined.contains("with_capacity") || !combined.contains("trim_zeroizing_in_place") {
            findings.push(make_finding(
                "SECRET-FILE-PREALLOC-ZEROIZING-AND-TRANSIT-TAKE-001",
                Severity::High,
                "read_secret_file_zeroizing must pre-allocate capacity and trim in-place via trim_zeroizing_in_place",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_promoter_topology_zeroize_w18(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if prod.contains("struct MultiCloudTopology")
        && (prod.contains("azure_client_secret: Option<String>")
            || prod.contains("azure_static_token: Option<String>"))
    {
        findings.push(make_finding(
            "SECRET-FILE-PREALLOC-ZEROIZING-AND-TRANSIT-TAKE-001",
            Severity::High,
            "MultiCloudTopology::{azure_client_secret, azure_static_token} must be Option<Zeroizing<String>>",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_ebpf_probe_elf_w18(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    for span in extract_all_rust_fn_spans(prod, None, "build_and_install_ebpf_probe") {
        if !span.contains("verify_ebpf_probe_elf") {
            findings.push(make_finding(
                "EBPF-PROBE-ELF64-EM-BPF-VERIFIED-INSTALL-001",
                Severity::High,
                "build_and_install_ebpf_probe must verify ELF64 EM_BPF headers and probe symbols via verify_ebpf_probe_elf before atomic install",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for span in extract_all_rust_fn_spans(prod, None, "verify_ebpf_probe_elf") {
        if !span.contains("247") || !span.contains("TELEMETRY_EVENTS") {
            findings.push(make_finding(
                "EBPF-PROBE-ELF64-EM-BPF-VERIFIED-INSTALL-001",
                Severity::High,
                "verify_ebpf_probe_elf must assert EM_BPF (247) machine type and TELEMETRY_EVENTS symbol",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_yaml_w18(ctx: &RoundScanCtx<'_>, raw: &str, findings: &mut Vec<Finding>) {
    if !raw.contains("Probe")
        && !raw.contains("sablierapp.dev/enable")
        && !raw.contains("rpc-proxy")
        && !raw.contains("nomt-sidecar")
        && !raw.contains("substrate-rpc-proxy-cfg")
    {
        return;
    }
    for doc_de in serde_yaml::Deserializer::from_str(raw) {
        let Ok(doc) = serde_yaml::Value::deserialize(doc_de) else {
            break;
        };
        let kind = doc.get("kind").and_then(|k| k.as_str()).unwrap_or("");
        let meta_name = doc
            .get("metadata")
            .and_then(|m| m.get("name"))
            .and_then(|n| n.as_str())
            .unwrap_or("");
        if kind == "ConfigMap" && meta_name == "substrate-rpc-proxy-cfg" {
            let conf = doc
                .get("data")
                .and_then(|d| d.get("nginx.conf"))
                .and_then(|c| c.as_str())
                .unwrap_or("");
            if !conf.contains("server_tokens off") {
                findings.push(make_finding(
                    "K8S-BLOCKCHAIN-AND-SABLIER-PROBE-READINESS-001",
                    Severity::Medium,
                    "substrate-rpc-proxy-cfg nginx.conf must set server_tokens off;",
                    ctx.file.to_path_buf(),
                    1,
                ));
            }
            continue;
        }
        if kind != "Deployment" && kind != "StatefulSet" {
            continue;
        }
        let is_sablier = doc
            .get("metadata")
            .and_then(|m| m.get("labels"))
            .and_then(|l| l.get("sablierapp.dev/enable"))
            .and_then(|v| v.as_str())
            == Some("true");
        let Some(containers) = doc
            .get("spec")
            .and_then(|s| s.get("template"))
            .and_then(|t| t.get("spec"))
            .and_then(|s| s.get("containers"))
            .and_then(|c| c.as_sequence())
        else {
            continue;
        };
        let is_blockchain_doc = containers.iter().any(|c| {
            matches!(
                c.get("name").and_then(|n| n.as_str()),
                Some("substrate-node" | "rpc-proxy" | "nomt-sidecar" | "explorer")
            )
        });
        if !is_sablier && !is_blockchain_doc {
            continue;
        }
        for ctr in containers {
            let cname = ctr
                .get("name")
                .and_then(|n| n.as_str())
                .unwrap_or("container");
            let has_ports = ctr
                .get("ports")
                .and_then(|p| p.as_sequence())
                .is_some_and(|p| !p.is_empty());
            if is_blockchain_doc && has_ports && ctr.get("readinessProbe").is_none() {
                findings.push(make_finding(
                    "K8S-BLOCKCHAIN-AND-SABLIER-PROBE-READINESS-001",
                    Severity::High,
                    format!(
                        "Blockchain container `{cname}` exposing ports must define readinessProbe"
                    ),
                    ctx.file.to_path_buf(),
                    1,
                ));
            }
            for pk in ["startupProbe", "readinessProbe", "livenessProbe"] {
                if let Some(probe) = ctr.get(pk) {
                    let timeout = probe
                        .get("timeoutSeconds")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0);
                    if timeout < 3 {
                        findings.push(make_finding(
                            "K8S-BLOCKCHAIN-AND-SABLIER-PROBE-READINESS-001",
                            Severity::High,
                            format!("Container `{cname}` {pk} must explicitly set timeoutSeconds >= 3 (never implicit 1s Kubernetes default)"),
                            ctx.file.to_path_buf(),
                            1,
                        ));
                    }
                }
            }
        }
    }
}

fn check_clippy_workspace_w18(ctx: &RoundScanCtx<'_>, raw: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("Cargo.toml")
        && raw.contains("[workspace.lints.clippy]")
        && !raw.contains("disallowed_methods = \"deny\"")
    {
        findings.push(make_finding(
            "WORKSPACE-CLIPPY-DISALLOWED-METHODS-DENY-001",
            Severity::Medium,
            "[workspace.lints.clippy] must set disallowed_methods = \"deny\"",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    if ctx.norm.ends_with(".clippy.toml")
        && raw.contains("disallowed-methods")
        && !raw.contains("std::mem::forget")
    {
        findings.push(make_finding(
            "WORKSPACE-CLIPPY-DISALLOWED-METHODS-DENY-001",
            Severity::Medium,
            ".clippy.toml disallowed-methods must ban std::mem::forget on RAII/Zeroizing guards",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn srv_w18_catches_raw_secret_reads_unverified_ebpf_probe_implicit_k8s_timeout_and_clippy() {
        let srv = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);

        let bad_sec = RoundScanCtx::new(
            Path::new("relocated/w18_sec.rs"),
            "relocated/w18_sec.rs",
            "fn vault_ensure_ready() { let raw = fs::read_to_string(VAULT_TOKEN_FILE); }\n",
            &srv,
        )
        .unwrap();
        let mut f1 = Vec::new();
        check_srv_w18_rules(&bad_sec, &mut f1);
        assert!(f1
            .iter()
            .any(|x| x.rule_code == "SECRET-FILE-PREALLOC-ZEROIZING-AND-TRANSIT-TAKE-001"));

        let bad_ebpf = RoundScanCtx::new(
            Path::new("relocated/w18_ops.rs"),
            "relocated/w18_ops.rs",
            "fn build_and_install_ebpf_probe(r: &str) { let b = fs::read(r).unwrap(); atomic_write_file(dst, &b, 0o644); }\n",
            &srv,
        )
        .unwrap();
        let mut f2 = Vec::new();
        check_srv_w18_rules(&bad_ebpf, &mut f2);
        assert!(f2
            .iter()
            .any(|x| x.rule_code == "EBPF-PROBE-ELF64-EM-BPF-VERIFIED-INSTALL-001"));

        let bad_k8s = RoundScanCtx::new(
            Path::new("relocated/w18_k8s.yaml"),
            "relocated/w18_k8s.yaml",
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: substrate-node\nspec:\n  template:\n    spec:\n      containers:\n        - name: rpc-proxy\n          ports:\n            - containerPort: 9944\n",
            &srv,
        )
        .unwrap();
        let mut f3 = Vec::new();
        check_srv_w18_rules(&bad_k8s, &mut f3);
        assert!(f3
            .iter()
            .any(|x| x.rule_code == "K8S-BLOCKCHAIN-AND-SABLIER-PROBE-READINESS-001"));

        let bad_toml = RoundScanCtx::new(
            Path::new("relocated/Cargo.toml"),
            "relocated/Cargo.toml",
            "[workspace.lints.clippy]\ndisallowed_methods = \"warn\"\n",
            &srv,
        )
        .unwrap();
        let mut f4 = Vec::new();
        check_srv_w18_rules(&bad_toml, &mut f4);
        assert!(f4
            .iter()
            .any(|x| x.rule_code == "WORKSPACE-CLIPPY-DISALLOWED-METHODS-DENY-001"));
    }
}
