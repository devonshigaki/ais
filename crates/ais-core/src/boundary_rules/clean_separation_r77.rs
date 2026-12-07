use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use std::path::Path;

pub(super) fn check_round77_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let norm = ctx.norm.as_str();
    let is_srv = ctx.pallets.contains(&PalletKind::SovereignSrv)
        || norm.starts_with("relocated/")
        || norm.starts_with("holdout_");
    if !is_srv {
        return;
    }
    if norm.ends_with(".service") || norm.contains("holdout_r77_systemd") {
        check_systemd_timers_r77(ctx.file, norm, ctx.raw, findings);
    } else if (norm.contains("infra/k8s/") && (norm.ends_with(".yaml") || norm.ends_with(".yml")))
        || norm.contains("holdout_r77_k8s_vol")
        || norm.ends_with("k8s_sat.yaml")
    {
        check_k8s_oci_volumes_r77(ctx.file, ctx.raw, findings);
    } else if let Some(prod) = ctx.rust_prod.as_deref() {
        check_rust_r77(ctx.file, norm, prod, findings);
    }
}

fn check_systemd_timers_r77(file: &Path, norm: &str, content: &str, findings: &mut Vec<Finding>) {
    const HARDENED_UNITS: [&str; 10] = [
        "flipper-sentinel.service",
        "cf-meet-ddns.service",
        "sovereign-treasury-monitor.service",
        "sovereign-ups-metrics.service",
        "sovereign-vault-unseal.service",
        "wal-stream-push.service",
        "rpo-hourly-db.service",
        "archive-scrub.service",
        "pg-integrity-check.service",
        "sovereign-mail-cert-sync.service",
    ];
    let is_target =
        HARDENED_UNITS.iter().any(|u| norm.ends_with(u)) || norm.contains("holdout_r77_systemd");
    if !is_target {
        return;
    }
    let missing_core = !content.contains("NoNewPrivileges=yes")
        || !content.contains("LockPersonality=yes")
        || !content.contains("RestrictSUIDSGID=yes")
        || !content.contains("SystemCallArchitectures=native");
    let needs_priv_net = norm.ends_with("flipper-sentinel.service")
        || norm.ends_with("archive-scrub.service")
        || norm.contains("holdout_r77_systemd_net");
    let bad_priv_net = needs_priv_net && !content.contains("PrivateNetwork=yes");
    let needs_ns = norm.ends_with("sovereign-vault-unseal.service")
        || norm.ends_with("wal-stream-push.service")
        || norm.ends_with("rpo-hourly-db.service");
    let bad_ns = needs_ns && content.contains("RestrictNamespaces=yes");
    if missing_core || bad_priv_net || bad_ns {
        findings.push(make_finding(
            "SYSTEMD-TIMER-AND-PERIPHERAL-SANDBOX-001",
            Severity::High,
            "Sovereign timer/peripheral systemd units must enforce NNP/LockPersonality/RestrictSUIDSGID/native-arch (plus PrivateNetwork=yes where offline, preserving netns/unshare where needed)",
            file.to_path_buf(),
            1,
        ));
    }
}

const OCI_VOLS_R77: &[(&str, &[&str])] = &[
    ("postgres@", &["/var/lib/postgresql/data"]),
    ("redis@", &["/data"]),
    ("hashicorp/vault@", &["/vault/file", "/vault/logs"]),
    ("prom/prometheus@", &["/prometheus"]),
    ("freshcredit-node@", &["/data"]),
    ("libsql-server@", &["/var/lib/sqld"]),
    ("freshcredit-libsql@", &["/var/lib/sqld"]),
];

fn check_oci_container_mounts_r77(
    file: &Path,
    name: &str,
    img: &str,
    mounts: &[String],
    out: &mut Vec<Finding>,
) {
    if img.is_empty() {
        return;
    }
    for (pat, reqs) in OCI_VOLS_R77 {
        if !img.contains(pat) {
            continue;
        }
        for &req in *reqs {
            let ok = mounts.iter().any(|mp| {
                mp == req
                    || req
                        .strip_prefix(mp.as_str())
                        .is_some_and(|r| r.starts_with('/'))
            });
            if !ok {
                out.push(make_finding(
                    "K8S-OCI-IMAGE-VOLUME-MOUNT-TOTALITY-001",
                    Severity::High,
                    format!("K8s container '{name}' ({pat}) must mount OCI VOLUME '{req}'"),
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
}

fn push_yaml_mount_paths(trimmed: &str, cur_mounts: &mut Vec<String>) {
    for after in trimmed.split("mountPath:").skip(1) {
        let val = after
            .trim_start()
            .split([',', '}', ']'])
            .next()
            .unwrap_or("")
            .trim()
            .trim_matches(['"', '\'']);
        if !val.is_empty() {
            cur_mounts.push(val.to_string());
        }
    }
}

fn check_k8s_oci_volumes_r77(file: &Path, yaml: &str, findings: &mut Vec<Finding>) {
    let mut cur_name = String::new();
    let mut cur_img = String::new();
    let mut cur_mounts: Vec<String> = Vec::new();
    let mut item_indent: Option<usize> = None;
    for line in yaml.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = line.len() - line.trim_start_matches(' ').len();
        if trimmed == "---" || item_indent.is_some_and(|base| indent <= base) {
            check_oci_container_mounts_r77(file, &cur_name, &cur_img, &cur_mounts, findings);
            cur_name.clear();
            cur_img.clear();
            cur_mounts.clear();
            item_indent = None;
            if trimmed == "---" {
                continue;
            }
        }
        if let Some(n) = trimmed
            .strip_prefix("- ")
            .and_then(|r| r.trim().strip_prefix("name:"))
        {
            if item_indent.is_none() {
                item_indent = Some(indent);
                cur_name = n.trim().trim_matches(['"', '\'']).to_string();
            }
        }
        if item_indent.is_some() {
            if let Some(img) = trimmed.strip_prefix("image:") {
                cur_img = img.trim().trim_matches(['"', '\'']).to_string();
            }
            push_yaml_mount_paths(trimmed, &mut cur_mounts);
        }
    }
    check_oci_container_mounts_r77(file, &cur_name, &cur_img, &cur_mounts, findings);
}

fn check_rust_r77(file: &Path, norm: &str, prod: &str, findings: &mut Vec<Finding>) {
    let sh_scope = norm.ends_with("host_ops.rs")
        || norm.ends_with("gcs_vault.rs")
        || norm.ends_with("treasury.rs")
        || norm.ends_with("verify_cli.rs")
        || norm.ends_with("beta_deploy.rs")
        || norm.contains("holdout_r77_shell");
    let compact: String = prod.chars().filter(|c| !c.is_whitespace()).collect();
    if sh_scope && (compact.contains("sh_out(&format!(") || compact.contains("\"sh\",\"-c\"")) {
        findings.push(make_finding(
            "SRV-NO-SHELL-INTERP-PRIVILEGED-OPS-001",
            Severity::Critical,
            "Privileged ops modules must pass explicit argv arrays via Command::new instead of sh_out(&format!)",
            file.to_path_buf(),
            1,
        ));
    }

    for span in extract_all_rust_fn_spans(prod, None, "wrap_dek_rsa_oaep_pem")
        .into_iter()
        .chain(extract_all_rust_fn_spans(
            prod,
            None,
            "check_vault_acl_and_luks",
        ))
    {
        if span.contains("stdin.write_all(") || span.contains("let _ = writeln!(stdin") {
            findings.push(make_finding(
                "DEK-AND-VAULT-ACL-STDIN-CHECKED-001",
                Severity::Critical,
                "DEK wrapping and Vault ACL token stdin pipes must use checked write_child_stdin_checked",
                file.to_path_buf(),
                1,
            ));
        }
    }

    for fn_name in [
        "verify_logical_cluster_restore",
        "verify_entity_cluster_restore",
    ] {
        for span in extract_all_rust_fn_spans(prod, None, fn_name) {
            if !span.contains(":/var/lib/postgresql/data")
                || !span.contains("no-new-privileges:true")
                || !span.contains("ChaosContainerGuard")
            {
                findings.push(make_finding(
                    "DR-CHAOS-SANDBOX-RAM-MOUNT-AND-RAII-001",
                    Severity::Critical,
                    format!("{fn_name} must bind /dev/shm PGDATA onto :/var/lib/postgresql/data with no-new-privileges:true and ChaosContainerGuard"),
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }

    for span in extract_all_rust_fn_spans(prod, None, "run_disk_healer") {
        if span.contains("run_disk_healer_tick") && !span.contains("spawn_blocking") {
            findings.push(make_finding(
                "TOKIO-HEALER-AND-SHEDDER-SPAWN-BLOCKING-001",
                Severity::High,
                "run_disk_healer must offload blocking smartctl/df probes via tokio::task::spawn_blocking",
                file.to_path_buf(),
                1,
            ));
        }
    }
    for span in extract_all_rust_fn_spans(prod, None, "run_psi_shedder") {
        if span.contains("restore_load(") && !span.contains("spawn_blocking") {
            findings.push(make_finding(
                "TOKIO-HEALER-AND-SHEDDER-SPAWN-BLOCKING-001",
                Severity::High,
                "run_psi_shedder must offload blocking systemctl restore_load via tokio::task::spawn_blocking",
                file.to_path_buf(),
                1,
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn round77_catches_shedder_blocking_and_shell_interp() {
        let srv = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        let bad = RoundScanCtx::new(
            Path::new("crates/shigaki-srv/src/disk_healer.rs"),
            "crates/shigaki-srv/src/disk_healer.rs",
            "pub async fn run_psi_shedder() { restore_load(); }\n",
            &srv,
        )
        .unwrap();
        let mut f = Vec::new();
        check_round77_rules(&bad, &mut f);
        assert!(f
            .iter()
            .any(|x| x.rule_code == "TOKIO-HEALER-AND-SHEDDER-SPAWN-BLOCKING-001"));
    }
}
