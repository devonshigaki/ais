use super::super::make_finding;
use super::prod_has_entity_pg_backup_gap;
use crate::findings::{Finding, Severity};
use std::path::Path;

pub(super) fn check_srv_ebpf_and_host(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    check_srv_ai_gsd_and_flipper(file, rel_str, content, findings);
    check_srv_ebpf_exec(file, rel_str, content, findings);
    check_srv_host_hw_and_dr(file, rel_str, content, findings);
    check_srv_host_cgroups_and_deploy(file, rel_str, content, findings);
    check_srv_k8s_beta_and_storage(file, rel_str, content, findings);
    check_srv_k8s_netpol_and_edge(file, rel_str, content, findings);
    check_srv_ratchet_and_cf(file, rel_str, content, findings);
}

fn check_srv_ai_gsd_and_flipper(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("crates/shigaki-srv/src/ai_gsd.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if let Some(p_idx) = prod.find("fn build_probe_db_sql(") {
            let snippet: String = prod[p_idx..].chars().take(600).collect();
            if snippet.contains("CREATE INDEX") {
                findings.push(make_finding(
                    "SRV-SQL-CLI-001",
                    Severity::High,
                    "ai_gsd::build_probe_db_sql executes CREATE INDEX DDL on production tables instead of read-only EXPLAIN",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
        for chunk in prod.split("fn ").skip(1) {
            let end = chunk.find("\npub fn ").unwrap_or(chunk.len());
            let body = &chunk[..end];
            if body.contains("sqlite_exec(") && body.contains("sql_escape(") {
                findings.push(make_finding(
                    "SRV-SQL-CLI-001",
                    Severity::Critical,
                    "sqlite3 CLI invocation in ai_gsd.rs uses sql_escape() instead of CAST(X'<hex>' AS TEXT) (sql_text_hex)",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        if prod.contains("fn sqlite_exec(") && !prod.contains("acquire_named_lock") {
            findings.push(make_finding(
                "SRV-SQLITE-LOCK-001",
                Severity::High,
                "ai_gsd::sqlite_exec runs concurrent host sqlite3 3.45.1 writers without acquire_named_lock (SQLite WAL-Reset race)",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/flipper.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if let Some(idx) = prod.find("fn verify_build_authorization(") {
            let body: String = prod[idx..].chars().take(2400).collect();
            if body.contains("var(\"SSH_CLIENT\")") || body.contains("\"/dev/flipper\"") {
                findings.push(make_finding(
                    "SRV-AUTH-ENV-001",
                    Severity::Critical,
                    "flipper::verify_build_authorization relies on sudo-stripped SSH_CLIENT env var or unpinned /dev/flipper; use resolve_root_attested_ssh_session + /dev/flipper_present ID_PATH",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
}

fn check_srv_ebpf_exec(file: &Path, rel_str: &str, content: &str, findings: &mut Vec<Finding>) {
    if rel_str.ends_with("crates/shigaki-srv-ebpf/src/main.rs") {
        if !content.contains("sys_enter_execveat") {
            findings.push(make_finding(
                "SRV-EBPF-EXEC-001",
                Severity::High,
                "shigaki-srv-ebpf lacks syscalls:sys_enter_execveat tracepoint for fileless AT_EMPTY_PATH execution auditing",
                file.to_path_buf(),
                1,
            ));
        }
        if content.contains("is_noisy_exec_path(path_slice)")
            && !content.contains("is_protected_comm")
            && !content.contains("vault")
        {
            findings.push(make_finding(
                "SRV-EBPF-EXEC-001",
                Severity::High,
                "eBPF execve filter suppresses /bin/sh and /bin/bash globally without exempting protected workload comms",
                file.to_path_buf(),
                1,
            ));
        }
        if !content.contains("sched_process_exec") || !content.contains("RING_DROPS") {
            findings.push(make_finding(
                "SRV-EBPF-EXEC-002",
                Severity::High,
                "shigaki-srv-ebpf lacks post-exec sched_process_exec kernel-path verification (TOCTOU closure) or RING_DROPS overflow counter",
                file.to_path_buf(),
                1,
            ));
        }
        if let Some(si) = content.find("fn try_sched_process_exec(") {
            let body: String = content[si..].chars().take(1500).collect();
            if body.contains("TelemetryEventType::Execve as u32")
                || !body.contains("ExecveCommit")
                || !content.contains("PROTECTED_EXEC_PIDS")
            {
                findings.push(make_finding(
                    "SRV-EBPF-EXEC-003",
                    Severity::High,
                    "shigaki-srv-ebpf try_sched_process_exec must emit distinct ExecveCommit and propagate PROTECTED_EXEC_PIDS across fs/exec comm overwrite",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/ebpf_trace.rs") {
        if !content.contains("sys_enter_execveat") {
            findings.push(make_finding(
                "SRV-EBPF-EXEC-001",
                Severity::High,
                "ebpf_trace::init_tracing does not attach sys_enter_execveat tracepoint from probe.o",
                file.to_path_buf(),
                1,
            ));
        }
        if !content.contains("sched_process_exec") {
            findings.push(make_finding(
                "SRV-EBPF-EXEC-002",
                Severity::High,
                "ebpf_trace::init_tracing does not attach sched_process_exec tracepoint",
                file.to_path_buf(),
                1,
            ));
        }
        if !content.contains("RING_DROPS") {
            findings.push(make_finding(
                "SRV-EBPF-DROP-001",
                Severity::Medium,
                "ebpf_trace.rs does not read kernel RING_DROPS PerCpuArray into shigaki_ebpf_ring_dropped_total",
                file.to_path_buf(),
                1,
            ));
        }
        if content.contains("std::fs::write(&tmp_path") && !content.contains("atomic_write_file") {
            findings.push(make_finding(
                "FS-ATOMIC-002",
                Severity::Medium,
                "ebpf_trace::write_ebpf_prom_metrics uses unsynced std::fs::write(&tmp_path) instead of atomic_write_file",
                file.to_path_buf(),
                1,
            ));
        }
    }
}

fn check_srv_host_hw_and_dr(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("crates/shigaki-srv/src/ops/host_ops.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("ST3000") && prod.contains("\"-B\", \"127\"") {
            findings.push(make_finding(
                "HW-BOOT-001",
                Severity::Critical,
                "ops/host_ops::run_power_tune sets hdparm -B 127 on mounted ST3000 /archive spindle (conflicts with 60-storage-optimization.rules APM=254)",
                file.to_path_buf(),
                1,
            ));
        }
        if prod.contains("ubuntu--vg-state_lv") && prod.contains("queue/rq_affinity") {
            findings.push(make_finding(
                "HW-BOOT-001",
                Severity::Medium,
                "ops/host_ops::run_power_tune writes non-existent queue/rq_affinity on BIO dm-* mapper devices",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/dr/crypto_io.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("ciphertext_sha256\"].as_str().unwrap_or(\"\")")
            || prod.contains("fs::write(key_file")
        {
            findings.push(make_finding(
                "CRYPTO-SHIGV2-001",
                Severity::High,
                "dr/crypto_io.rs accepts empty ciphertext_sha256 or writes .key.json non-atomically before chmod 0600",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/dr/pitr.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("fn gunzip_to_file(") && !prod.contains("MAX_GUNZIP_BYTES") {
            findings.push(make_finding(
                "DR-SANDBOX-001",
                Severity::Medium,
                "dr/pitr::gunzip_to_file lacks decompression byte cap and sync_all()",
                file.to_path_buf(),
                1,
            ));
        }
        if prod.contains("\"postgres:15-alpine\"") && !prod.contains("@sha256:") {
            findings.push(make_finding(
                "DR-SANDBOX-001",
                Severity::High,
                "dr/pitr.rs DR chaos container uses mutable postgres:15-alpine tag without @sha256: or memory/swap bounds",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/dr/verify.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("\"postgres:15-alpine\"") && !prod.contains("@sha256:") {
            findings.push(make_finding(
                "DR-SANDBOX-001",
                Severity::High,
                "dr/verify.rs DR chaos container uses mutable postgres:15-alpine tag without @sha256: or memory/swap bounds",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("infra/udev/60-storage-optimization.rules") {
        if content
            .lines()
            .any(|l| l.contains("KERNEL==\"dm-*\"") && l.contains("rq_affinity"))
        {
            findings.push(make_finding(
                "HW-RAT-001",
                Severity::Medium,
                "60-storage-optimization.rules sets non-existent ATTR{queue/rq_affinity} on BIO dm-* mapper devices",
                file.to_path_buf(),
                1,
            ));
        }
        if !content.contains("ST9500420ASG") || !content.contains("HTS5450") {
            findings.push(make_finding(
                "HW-RAT-001",
                Severity::High,
                "60-storage-optimization.rules must lock active rotational HDDs (ST9500420ASG, HTS5450) to hdparm -B 254",
                file.to_path_buf(),
                1,
            ));
        }
    }
}

fn check_srv_host_cgroups_and_deploy(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("crates/shigaki-srv/src/cgroups.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("fn enforce_slices(") && !prod.contains("memory.swap.max") {
            findings.push(make_finding(
                "HW-CGROUP-PSI-001",
                Severity::High,
                "cgroups::enforce_slices omits slice-level memory.swap.max == 0 verification/enforcement for dr.slice/aiops.slice",
                file.to_path_buf(),
                1,
            ));
        }
        if prod.contains("/sys/fs/cgroup/kubepods.slice/memory.max")
            && prod.contains("std::fs::write")
        {
            findings.push(make_finding(
                "SRV-KUBELET-RESERVE-001",
                Severity::High,
                "cgroups.rs must not write kubepods.slice/memory.max directly (owned by Kubelet --kube-reserved/--system-reserved)",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("infra/systemd/k3s-kubelet-reserve.yaml")
        && (!content.contains("system-reserved=") || !content.contains("kube-reserved="))
    {
        findings.push(make_finding(
            "SRV-KUBELET-RESERVE-001",
            Severity::High,
            "k3s-kubelet-reserve.yaml must declare both system-reserved= and kube-reserved= kubelet-args",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("crates/shigaki-srv/src/ops/host_ops.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("fn run_self_deploy(")
            && (!prod.contains("sovereign-epoch-heartbeat") || !prod.contains("try-restart"))
        {
            findings.push(make_finding(
                "SRV-SELF-DEPLOY-RESTART-001",
                Severity::High,
                "run_self_deploy must systemctl try-restart all 6 shigaki-srv-backed daemons (including sovereign-epoch-heartbeat)",
                file.to_path_buf(),
                1,
            ));
        }
        if (prod.contains("fn run_self_deploy(") || prod.contains("fn run_build_deploy("))
            && !prod.contains("validate_approved_live_branch")
        {
            findings.push(make_finding(
                "SEC-GIT-003",
                Severity::High,
                "ops/host_ops.rs live deploy lacks SEC-GIT-003 validate_approved_live_branch (main/master) branch provenance gate",
                file.to_path_buf(),
                1,
            ));
        }
    }
}

fn check_srv_k8s_beta_and_storage(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("infra/k8s/05-core-beta.yaml")
        && (content.contains("name: core-secrets")
            || content.contains("name: sqld-auth-secret")
            || content.contains("value: \"freshcredit.com\"")
            || content.contains("pvc-sqld-data")
            || content.contains("pvc-postgres-data")
            || content.contains("sqld.freshcredit-com"))
    {
        findings.push(make_finding(
            "BND-BETA-ISOLATION-001",
            Severity::Critical,
            "05-core-beta.yaml shares production core-secrets, sqld-auth-secret, freshcredit.com WebAuthn rpId, or live PVC with beta.freshcredit.com",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("infra/k8s/05-core-beta.yaml")
        && content.contains("kind: Deployment")
        && !content.contains("automountServiceAccountToken: false")
    {
        findings.push(make_finding(
            "BND-BETA-ISOLATION-002",
            Severity::High,
            "05-core-beta.yaml beta deployments omit `automountServiceAccountToken: false`",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("infra/k8s/02-network-policies.yaml") {
        for val in crate::boundary_rules::clean_separation::parse_yaml_docs(content) {
            let doc = serde_yaml::to_string(&val).unwrap_or_default();
            if doc.contains("name: restrict-lan-egress")
                && doc.contains("freshcredit-beta-api")
                && !doc.contains("freshcredit-beta-web")
            {
                findings.push(make_finding(
                    "BND-BETA-ISOLATION-002",
                    Severity::High,
                    "02-network-policies.yaml restrict-lan-egress NotIn excludes freshcredit-beta-api but omits freshcredit-beta-web",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
    if rel_str.ends_with("infra/k8s/01-storage.yaml")
        && (content.contains("/var/lib/docker/volumes/freshcredit-beta-data")
            || content.contains("/var/lib/docker/volumes/shigaki89_sqld-beta-data"))
    {
        findings.push(make_finding(
            "BND-BETA-ISOLATION-001",
            Severity::High,
            "01-storage.yaml couples beta PVs to /var/lib/docker/volumes/*; place beta PVs under /srv/samsung_raid0/k8s-volumes/",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_srv_k8s_netpol_and_edge(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    for val in crate::boundary_rules::clean_separation::parse_yaml_docs(content) {
        let doc = serde_yaml::to_string(&val).unwrap_or_default();
        check_srv_k8s_doc_isolation(file, &doc, findings);
    }
    check_srv_workloads_edge_and_beta(file, rel_str, content, findings);
}

fn check_srv_k8s_doc_isolation(file: &Path, doc: &str, findings: &mut Vec<Finding>) {
    if (doc.contains("name: pv-sovereign-agent-data")
        || doc.contains("name: pv-freshcredit-beta")
        || doc.contains("name: pv-sqld-beta"))
        && doc.contains("/var/lib/docker/volumes/")
    {
        findings.push(make_finding(
                "K8S-PV-PATH-001",
                Severity::High,
                "Stateful sovereign-agent/beta PV uses unbacked /var/lib/docker/volumes/*; move to /srv/samsung_raid0/k8s-volumes/",
                file.to_path_buf(),
                1,
            ));
    }
    if doc.contains("kind: Deployment")
        && (doc.contains("pvc-sovereign-agent-data") || doc.contains("name: sovereign-agent"))
        && (doc.contains("RollingUpdate") || !doc.contains("automountServiceAccountToken: false"))
    {
        findings.push(make_finding(
                "K8S-STATEFUL-RWO-001",
                Severity::Critical,
                "RWO SQLite sovereign-agent Deployment uses RollingUpdate or omits automountServiceAccountToken: false; use strategy.type: Recreate",
                file.to_path_buf(),
                1,
            ));
    }
    if doc.contains("kind: Deployment")
        && (doc.contains("name: freshcredit-website-org")
            || doc.contains("name: freshcredit-website-xyz")
            || doc.contains("name: zaplit-com")
            || doc.contains("name: zaplit-org")
            || doc.contains("name: tism-web"))
        && doc.contains("https://webhooks.freshcredit.com")
    {
        findings.push(make_finding(
                "BND-ENT-011",
                Severity::Critical,
                "Non-commercial entity Deployment leaks SOVEREIGN_AGENT_FEED_URL via https://webhooks.freshcredit.com; use internal cluster DNS",
                file.to_path_buf(),
                1,
            ));
    }
    if doc.contains("name: protect-sovereign-agent") && doc.contains("kind: NetworkPolicy") {
        let has_bare_tenant_ns = doc.lines().any(|l| {
            let t = l.trim();
            t.starts_with("- namespaceSelector:")
                && (t.contains("freshcredit-")
                    || t.contains("zaplit")
                    || t.contains("personal-tism"))
        }) && !doc.contains("freshcredit-website-org");
        if has_bare_tenant_ns {
            findings.push(make_finding(
                    "BND-ENT-011",
                    Severity::High,
                    "protect-sovereign-agent NetworkPolicy grants whole-namespace ingress without podSelector pinning",
                    file.to_path_buf(),
                    1,
                ));
        }
    }
    if doc.contains("name: entity-strict-isolation")
        && doc.contains("kind: NetworkPolicy")
        && !doc.contains("app: sovereign-agent")
    {
        findings.push(make_finding(
            "BND-ENT-011",
            Severity::High,
            "entity-strict-isolation NetworkPolicy blocks internal egress to sovereign-agent",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_srv_workloads_edge_and_beta(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("crates/shigaki-srv/src/workloads_cfg.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("\"sovereign-agent\"")
            && !prod.contains("dep(\"sovereign-system\", \"sovereign-agent\", 1, true, true)")
        {
            findings.push(make_finding(
                "K8S-STATEFUL-RWO-001",
                Severity::High,
                "workloads_cfg.rs sovereign-agent must be fenced with wait_first=true and restart_on_unfence=true",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("infra/k8s/dynamic-k8s.yml") {
        if let Some(pos) = content.find("sovereign-agent-http:") {
            let block: String = content[pos..]
                .lines()
                .enumerate()
                .take_while(|(i, line)| {
                    *i == 0 || line.trim().is_empty() || line.starts_with("      ")
                })
                .map(|(_, l)| l)
                .collect::<Vec<_>>()
                .join("\n");
            if !block.contains("edge-limits") && !block.contains("edge-core-limits") {
                findings.push(make_finding(
                    "BND-ENT-011",
                    Severity::High,
                    "dynamic-k8s.yml sovereign-agent-http router must enforce edge-limits (never redirect-to-https behind cloudflared)",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
    if rel_str.ends_with("infra/cloudflare/failover-worker.js")
        && content.contains("beta-libsql.freshcredit.com")
        && content.contains("GCP_LIBSQL_STANDBY_URL")
    {
        findings.push(make_finding(
            "BND-BETA-ISOLATION-001",
            Severity::Critical,
            "failover-worker.js routes beta-libsql.freshcredit.com onto production GCP_LIBSQL_STANDBY_URL",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("crates/shigaki-srv/src/ops/beta_deploy.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if !prod.contains("validate_beta_branch_name")
            || prod.contains("\"core-secrets\"")
            || prod.contains("\"freshcredit-libsql\"")
            || prod.contains("Command::new(\"curl\")")
            || (prod.contains("k3s")
                && prod.contains("\"ctr\"")
                && !prod.contains("containerd.sock"))
            || !prod.contains("acquire_named_lock")
        {
            findings.push(make_finding(
                "BND-BETA-ISOLATION-001",
                Severity::Critical,
                "ops/beta_deploy.rs lacks validate_beta_branch_name/flock/containerd.sock guard, invokes curl, or targets live core-secrets / freshcredit-libsql",
                file.to_path_buf(),
                1,
            ));
        }
    }
}

fn check_srv_ratchet_and_cf(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("crates/shigaki-srv/src/dr/helpers.rs")
        && prod_has_entity_pg_backup_gap(content)
    {
        findings.push(make_finding(
            "SRV-ENTITY-PITR-BASEBACKUP-001",
            Severity::High,
            "dr/helpers.rs missing physical pg_basebackup helper for the 4 legal-entity PostgreSQL clusters",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("crates/shigaki-srv/src/dr/backup.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if !prod.contains("backup_entity_postgres_physical_basebackups")
            || !prod.contains("postgres_entity_freshcredit-org_basebackup.enc")
        {
            findings.push(make_finding(
                "SRV-ENTITY-PITR-BASEBACKUP-001",
                Severity::High,
                "dr/backup.rs must capture physical pg_basebackup for all 4 entity PostgreSQL clusters whose WALs are streamed",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if (rel_str.starts_with("crates/shigaki-srv/") || rel_str.starts_with("infra/"))
        && (content.contains("docker volume prune")
            || content.contains("docker system prune --volumes"))
    {
        findings.push(make_finding(
            "SRV-PV-DOCKER-COUPLE-001",
            Severity::Critical,
            "Destructive docker volume prune risks deleting K8s hostPath PVs under /var/lib/docker/volumes/",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("crates/shigaki-srv/src/verify/hardware.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("fn check_hardware_alignment(") && !prod.contains("memory.pressure") {
            findings.push(make_finding(
                "HW-CGROUP-PSI-001",
                Severity::High,
                "verify/hardware.rs check_hardware_alignment lacks per-slice cgroup v2 memory.pressure PSI ceiling check",
                file.to_path_buf(),
                1,
            ));
        }
        if prod.contains("fn check_systemd_daemons(") && !prod.contains("sovereign-epoch-heartbeat")
        {
            findings.push(make_finding(
                "SRV-SELF-DEPLOY-RESTART-001",
                Severity::High,
                "verify/hardware.rs check_systemd_daemons must audit sovereign-epoch-heartbeat for active status & (deleted) binary drift",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/verify/security.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("fn read_vault_cgroup_swap_max(")
            && (!prod.contains("cri-containerd-")
                || !prod.contains("kubepods-pod")
                || !prod.contains("kubepods-burstable-pod")
                || !prod.contains("kubepods-besteffort-pod"))
        {
            findings.push(make_finding(
                "SRV-CRI-CGROUP-002",
                Severity::High,
                "verify/security.rs read_vault_cgroup_swap_max must probe Guaranteed/Burstable/BestEffort slices for both docker- and cri-containerd- scopes",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("xtask/src/hw_ratchet.rs") {
        if content.contains("fn bench_cpu_and_dram()") && !content.contains("a.fill(") {
            findings.push(make_finding(
                "HW-RAT-001",
                Severity::High,
                "bench_cpu_and_dram measures cold demand-zero page faults in STREAM triad without pre-faulting + warmup",
                file.to_path_buf(),
                1,
            ));
        }
        if content.contains("fn evaluate_ratchet_against_baseline(")
            && !content.contains("missing cooler_pump_rpm")
        {
            findings.push(make_finding(
                "HW-RAT-001",
                Severity::High,
                "evaluate_ratchet_against_baseline passes silently when cooler_pump_rpm or thermal_resistance is null",
                file.to_path_buf(),
                1,
            ));
        }
        if content.contains("fs::write(\n            HW_BASELINE_PATH")
            || content.contains("fs::write(HW_BASELINE_PATH")
        {
            findings.push(make_finding(
                "FS-ATOMIC-002",
                Severity::Medium,
                "hw_ratchet writes baseline/wear JSON non-atomically with fs::write",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("audit/raw/hardware_ratchet_baseline.json")
        && (content.contains("\"cooler_pump_rpm\": null")
            || content.contains("\"thermal_resistance_c_per_w\": null"))
    {
        findings.push(make_finding(
            "HW-RAT-001",
            Severity::High,
            "hardware_ratchet_baseline.json ratified null cooler/thermal sensor fields",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("crates/shigaki-srv/src/psi.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("Command::new(\"curl\")") {
            findings.push(make_finding(
                "REPO-SEP-007",
                Severity::High,
                "psi.rs shells out to `curl` on Nice=-15 heartbeat/PSI hot path instead of bounded native reqwest",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/cf.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if let Some(idx) = prod.find("fn run_cf_deploy_worker_async(") {
            let body: String = prod[idx..].chars().take(1200).collect();
            if body.contains("SCOPED_ENV_PATH") && body.contains("CF_DNS_API_TOKEN") {
                findings.push(make_finding(
                    "CF-TOKEN-SEP-001",
                    Severity::High,
                    "cf.rs run_cf_deploy_worker_async must fail closed when Workers token is missing instead of falling back to DNS-only SCOPED_ENV_PATH",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
        if !prod.contains("check_token_workers_only_blast_radius") {
            findings.push(make_finding(
                "CF-TOKEN-SEP-001",
                Severity::High,
                "cf.rs must enforce bidirectional least-privilege blast-radius checks on Workers deploy tokens",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("infra/k8s/00-admission-policies.yaml")
        && (!content.contains("replicasets")
            || !content.contains("replicationcontrollers")
            || !content.contains("'ALL' in c.securityContext.capabilities.drop")
            || !content.contains("protect-media-gateway")
            || !content.contains("initContainers.exists(c, c.image.contains('docas-genomics')"))
    {
        findings.push(make_finding(
            "K8S-VAP-001",
            Severity::High,
            "00-admission-policies.yaml lacks replicasets/replicationcontrollers coverage, capabilities.drop=['ALL'] totality, initContainers genomics check, or protect-media-gateway NetPol guard",
            file.to_path_buf(),
            1,
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn srv_host_catches_missing_ebpf_execveat() {
        let mut findings = Vec::new();
        check_srv_ebpf_and_host(
            Path::new("crates/shigaki-srv/src/ebpf_trace.rs"),
            "crates/shigaki-srv/src/ebpf_trace.rs",
            "fn init_tracing() {}\n",
            &mut findings,
        );
        assert!(findings.iter().any(|f| f.rule_code == "SRV-EBPF-EXEC-001"));
    }
}
