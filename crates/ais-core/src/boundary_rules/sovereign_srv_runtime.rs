use super::super::make_finding;
use crate::findings::{Finding, Severity};
use std::path::Path;

pub(super) fn check_srv_docker_systemd_and_atomic(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("infra/gcp-libsql-standby/Dockerfile")
        && (!content.contains("@sha256:") || content.contains("USER root"))
    {
        findings.push(make_finding(
            "REPO-SEP-004",
            Severity::High,
            "infra/gcp-libsql-standby/Dockerfile must pin immutable @sha256: runtime digest and drop USER root",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("infra/systemd/docker.slice") && !content.contains("MemorySwapMax=0") {
        findings.push(make_finding(
            "DOCKER-SEC-001",
            Severity::High,
            "infra/systemd/docker.slice lacks MemorySwapMax=0, allowing mail/webmail/meet secrets to swap into zram",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("infra/systemd/sovereign-meet-transcriber.service")
        && !content.contains("MemorySwapMax=0")
    {
        findings.push(make_finding(
            "REPO-SEP-002",
            Severity::High,
            "sovereign-meet-transcriber.service bridges audio transcripts without MemorySwapMax=0",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("infra/mail/docker-compose.mail.yml")
        || rel_str.ends_with("infra/meet/docker-compose.meet.yml")
    {
        if content.contains("ENABLE_FAIL2BAN=0")
            && (content.contains("NET_ADMIN") || content.contains("SYS_PTRACE"))
        {
            findings.push(make_finding(
                "DOCKER-SEC-001",
                Severity::High,
                "docker-compose.mail.yml grants NET_ADMIN/SYS_PTRACE while ENABLE_FAIL2BAN=0",
                file.to_path_buf(),
                1,
            ));
        }
        let mem_count = content.matches("mem_limit:").count();
        let swap_count = content.matches("memswap_limit:").count();
        if mem_count > swap_count {
            findings.push(make_finding(
                if rel_str.ends_with("docker-compose.mail.yml") {
                    "DOCKER-SEC-001"
                } else {
                    "DOCKER-SEC-002"
                },
                Severity::High,
                format!(
                    "{rel_str} sets mem_limit ({mem_count} services) without matching memswap_limit ({swap_count} services)"
                ),
                file.to_path_buf(),
                1,
            ));
        }
        if rel_str.ends_with("docker-compose.meet.yml")
            && content.matches("no-new-privileges:true").count() < 3
        {
            findings.push(make_finding(
                "DOCKER-SEC-002",
                Severity::High,
                "docker-compose.meet.yml lacks no-new-privileges:true on rootless auth/nginx services",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("/Dockerfile") || rel_str == "Dockerfile" {
        let last_stage = content.rsplit("FROM ").next().unwrap_or(content);
        let first_line = last_stage.lines().next().unwrap_or("");
        if !first_line.contains("@sha256:")
            || !last_stage.contains("USER ")
            || last_stage.contains("USER root")
        {
            findings.push(make_finding(
                "DOCKER-DIGEST-001",
                Severity::High,
                format!("{rel_str} runtime stage must pin immutable @sha256: base digest and enforce non-root USER"),
                file.to_path_buf(),
                1,
            ));
        }
    }
    check_srv_atomic_and_mem(file, rel_str, content, findings);
}

fn check_srv_atomic_and_mem(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    check_srv_atomic_and_wal(file, rel_str, content, findings);
    check_srv_systemd_and_shm(file, rel_str, content, findings);
}

fn check_srv_atomic_and_wal(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("crates/shigaki-srv/src/timers/wal_stream.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("fn backup_sqlite_as_owner(")
            && (prod.contains("/dev/shm/sqlite_owner_") || prod.contains("umask 022"))
        {
            findings.push(make_finding(
                "SEC-SHM-STAGE-001",
                Severity::High,
                "wal_stream::backup_sqlite_as_owner stages plaintext SQLite copies in world-writable /dev/shm with umask 022; use root-owned 0700 /run/shigaki-sqlite-stage with umask 077",
                file.to_path_buf(),
                1,
            ));
        }
        if prod.contains("fn encrypt_and_upload_gz(")
            && (!prod.contains("upload_live_wal_if_configured")
                || prod.contains("let _ = mirror_wal_artifacts(")
                || !prod.contains("sync_data()"))
        {
            findings.push(make_finding(
                "SRV-WAL-MULTICLOUD-ISOLATION-001",
                Severity::High,
                "wal_stream.rs must mirror live-wal to Azure Blob when configured, fail closed on local /mnt/dr_mirror failure, and sync_data() shipped logs",
                file.to_path_buf(),
                1,
            ));
        }
        if prod.contains("fn backup_sqlite_as_owner(")
            && (prod.contains("fs::rename(&tmp_out, out_db)")
                || !prod.contains("commit_staged_sqlite_backup"))
        {
            findings.push(make_finding(
                "FS-RENAME-SIBLING-007",
                Severity::Critical,
                "wal_stream.rs backup_sqlite_as_owner must commit staged SQLite backups via commit_staged_sqlite_backup (no cross-mount EXDEV rename)",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/dr/pitr.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if !prod.contains("verify_wal_chain_contiguity") || !prod.contains("segment_start_lsn") {
            findings.push(make_finding(
                "SRV-PITR-CONTIGUITY-001",
                Severity::High,
                "dr/pitr.rs must verify gap-free 24-hex WAL segment contiguity and final segment LSN floor before certifying PITR",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/verify/security.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("fn check_dr_status_and_mirrors(")
            && (!prod.contains("\"wal-stream-push.service\"")
                || !prod.contains("\"rpo-hourly-db.service\"")
                || !prod.contains("pg_wal_shipped.list"))
        {
            findings.push(make_finding(
                "SRV-ONESHOT-VERIFY-001",
                Severity::High,
                "verify/security.rs must validate Result=success on timer-driven oneshot .service units and check unshipped PG WAL lag",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/verify/telemetry.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("fn check_mail_wg_and_epoch(")
            && !prod.contains("\"wal-stream-push.service\"")
        {
            findings.push(make_finding(
                "SRV-ONESHOT-VERIFY-001",
                Severity::High,
                "verify/telemetry.rs must validate wal-stream-push.service Result=success alongside wal-stream-push.timer",
                file.to_path_buf(),
                1,
            ));
        }
    }
}

fn check_srv_systemd_and_shm(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("infra/systemd/archive-scrub.service")
        && (content.contains("/bin/bash")
            || !content.contains("shigaki-srv archive-scrub")
            || !content.contains("MemorySwapMax=0"))
    {
        findings.push(make_finding(
            "SRV-FIXED-HW-CONTAINMENT-001",
            Severity::High,
            "archive-scrub.service must run native `shigaki-srv archive-scrub` with MemorySwapMax=0 (zero inline bash)",
            file.to_path_buf(),
            1,
        ));
    }
    if (rel_str.ends_with("infra/systemd/verify-dr.service")
        || rel_str.ends_with("infra/systemd/rpo-hourly-db.service")
        || rel_str.ends_with("infra/systemd/unified-dr.service"))
        && !content.contains("MemorySwapMax=0")
    {
        findings.push(make_finding(
            "SRV-FIXED-HW-CONTAINMENT-001",
            Severity::High,
            format!(
                "{rel_str} must declare MemorySwapMax=0 for fixed-hardware DR/verify isolation"
            ),
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("crates/shigaki-srv/src/verify/hardware.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        let has_dynamic_timeout_check = prod.contains("ARCHIVE_HDD_BY_ID")
            && prod.contains("device/timeout")
            && prod.contains("secs < 30");
        if prod.contains("fn check_ebpf_and_storage_alignment(") && !has_dynamic_timeout_check {
            findings.push(make_finding(
                "SRV-FIXED-HW-CONTAINMENT-001",
                Severity::High,
                "verify/hardware.rs must verify ARCHIVE_HDD_BY_ID device/timeout >= 30s dynamically to prevent premature COMRESET on non-SCT-ERC ST3000DM001",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.starts_with("crates/shigaki-srv/src/") && rel_str.ends_with(".rs") {
        check_srv_shm_and_atomic_writes(file, rel_str, content, findings);
    }
    check_ebpf_and_storage_alignment_tail(file, rel_str, content, findings);
}

fn check_srv_shm_and_atomic_writes(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    let prod = crate::ast::strip_cfg_test_blocks(content);
    for bad_shm in [
        "/dev/shm/freshcredit_",
        "/dev/shm/shigaki_k8s_fence.lock",
        "/dev/shm/rc_backup_",
    ] {
        if prod.contains(bad_shm) {
            findings.push(make_finding(
                "SEC-RUN-STATE-001",
                Severity::Critical,
                format!("{rel_str} stores root control-plane state or predictable backup in world-writable 1777 /dev/shm ({bad_shm}); use /run/shigaki-srv or mktemp"),
                file.to_path_buf(),
                1,
            ));
        }
    }
    if prod.contains(".prom.tmp") && prod.contains("fs::write(") {
        findings.push(make_finding(
            "PROM-ATOMIC-001",
            Severity::Medium,
            format!("{rel_str} writes .prom.tmp via raw fs::write instead of atomic_write_file(..., 0o644) (UMask=0077 hazard)"),
            file.to_path_buf(),
            1,
        ));
    }
    let has_raw_dr_write = (prod.contains("DR_STATUS.json.tmp")
        || prod.contains("MANIFEST.json.tmp")
        || prod.contains(".gcs_pushed.tmp")
        || prod.contains(".azure_pushed.tmp")
        || prod.contains("with_extension(\"list.tmp\")")
        || prod.contains("snap_dir.join(\"MANIFEST.json\")") && prod.contains("fs::write(")
        || prod.contains("write_cached_ssh_session") && prod.contains("fs::write(&tmp"))
        || (rel_str.ends_with("dr/helpers.rs") && prod.contains("fs::write(out_db"))
        || (rel_str.ends_with("dr/crypto_io.rs") && prod.contains("fs::write(dest"));
    if has_raw_dr_write {
        findings.push(make_finding(
            "FS-ATOMIC-005",
            Severity::High,
            format!("{rel_str} writes DR manifest/ledger/decrypted artifact via unsynced fs::write instead of timers::atomic_write_file"),
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_ebpf_and_storage_alignment_tail(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if (rel_str.ends_with("infra/systemd/psi-load-shedder.service")
        || rel_str.ends_with("infra/systemd/sovereign-epoch-heartbeat.service"))
        && (content.contains("ReadWritePaths=/dev/shm")
            || !content.contains("RuntimeDirectory=shigaki-srv")
            || !content.contains("RuntimeDirectoryPreserve=yes"))
    {
        findings.push(make_finding(
            "SEC-RUN-STATE-001",
            Severity::High,
            format!("{rel_str} must use RuntimeDirectory=shigaki-srv + RuntimeDirectoryPreserve=yes instead of /dev/shm"),
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("crates/shigaki-srv/src/main.rs")
        && (!content.contains("PR_SET_DUMPABLE") || !content.contains("RLIMIT_CORE"))
    {
        findings.push(make_finding(
            "SEC-MEM-001",
            Severity::High,
            "shigaki-srv/src/main.rs must disable PR_SET_DUMPABLE and set RLIMIT_CORE=0 at startup",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("infra/host-configs/99-shigaki-sovereign.conf")
        && (!content.contains("fs.suid_dumpable = 0")
            || !content.contains("kernel.core_pattern = |/bin/false"))
    {
        findings.push(make_finding(
            "SEC-MEM-001",
            Severity::High,
            "99-shigaki-sovereign.conf must enforce fs.suid_dumpable = 0 and kernel.core_pattern = |/bin/false",
            file.to_path_buf(),
            1,
        ));
    }
    if (rel_str.ends_with("infra/systemd/dr.slice")
        || rel_str.ends_with("infra/systemd/sovereign-vault-unseal.service")
        || rel_str.ends_with("infra/systemd/sovereign-chassis-unlock.service")
        || rel_str.ends_with("infra/systemd/wal-stream-push.service"))
        && !content.contains("MemorySwapMax=0")
    {
        findings.push(make_finding(
            "SYSTEMD-SWAP-001",
            Severity::High,
            format!("{rel_str} handles KMS/LUKS/DR secrets without MemorySwapMax=0"),
            file.to_path_buf(),
            1,
        ));
    }
    check_srv_capsule_and_closed_world(file, rel_str, content, findings);
}

fn check_srv_capsule_fs_rules(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("crates/shigaki-srv/src/cold_capsule.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if !prod.contains("MAX_CAPSULE_ENTRIES")
            || !prod.contains("ConstantTimeEq")
            || prod.contains("fs::write(&dst")
        {
            findings.push(make_finding(
                "FS-ATOMIC-004",
                Severity::High,
                "cold_capsule.rs lacks MAX_CAPSULE_ENTRIES cap, ConstantTimeEq digest check, or atomic_write_file in cli_open",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/ops/gcs_vault.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("fs::write(&crt_dest") || prod.contains("/dev/shm/sqld_mig_") {
            findings.push(make_finding(
                if prod.contains("/dev/shm/sqld_mig_") {
                    "REPO-SEP-006"
                } else {
                    "FS-ATOMIC-004"
                },
                Severity::High,
                "ops/gcs_vault.rs writes mail TLS keys via non-atomic fs::write or stages sqld migrations in /dev/shm",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/chassis_vault.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("fs::write(&pw0_path") {
            findings.push(make_finding(
                "FS-ATOMIC-004",
                Severity::High,
                "chassis_vault.rs writes LUKS passphrases via non-atomic fs::write(&pw0_path)",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/chassis_vault.rs")
        || rel_str.ends_with("crates/shigaki-srv/src/ai_gsd.rs")
        || rel_str.ends_with("crates/shigaki-srv/src/dr/backup.rs")
    {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if (prod.contains("fs::write(") && prod.contains("from_mode(0o600)"))
            || prod.contains("fs::write(&snap_path")
        {
            findings.push(make_finding(
                "FS-ATOMIC-003",
                Severity::High,
                format!("{rel_str} writes sensitive key/state/snapshot via fs::write before chmod 0600; use atomic_write_file(..., 0o600)"),
                file.to_path_buf(),
                1,
            ));
        }
    }
    if (rel_str.ends_with("crates/shigaki-srv/src/timers/mod.rs")
        || rel_str.ends_with("crates/shigaki-gcp-promoter/src/bin/hydrate_sqld.rs"))
        && !content.contains("sync_parent_dir")
    {
        findings.push(make_finding(
            "FS-ATOMIC-003",
            Severity::Medium,
            format!("{rel_str} omits Linux parent-directory fsync (sync_parent_dir) after atomic fs::rename"),
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_srv_closed_world_non_rust(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    let is_non_rust_code = matches!(
        file.extension().and_then(|e| e.to_str()),
        Some("sh" | "py" | "go" | "js" | "mjs" | "ts" | "tsx" | "jsx" | "php")
    ) || (file.extension().is_none()
        && content.trim_start().starts_with("#!"))
        || rel_str.starts_with("infra/scripts/");
    let allowed_non_rust = matches!(
        rel_str,
        "infra/cloudflare/failover-worker.js"
            | "infra/cloudflare/failover-worker.test.mjs"
            | "infra/gcp-libsql-standby/entrypoint.sh"
            | "infra/meet/jibri/finalize.sh"
            | "infra/mail/user-patches.sh"
            | "infra/mail/roundcube/mta-sts.php"
            | "infra/mail/roundcube/config/zz-freshcredit.inc.php"
    );
    let in_srv_tree = rel_str.starts_with("crates/")
        || rel_str.starts_with("infra/")
        || rel_str.starts_with("xtask/")
        || !rel_str.contains('/');
    if is_non_rust_code && in_srv_tree && !allowed_non_rust {
        findings.push(make_finding(
            "REPO-SEP-006",
            Severity::High,
            format!("Non-Rust file or host script outside closed-world edge/container allowlist: {rel_str}"),
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_srv_capsule_and_closed_world(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    check_srv_capsule_fs_rules(file, rel_str, content, findings);
    if rel_str.ends_with("crates/shigaki-srv/src/ops/brevo.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("\"--api-key\"") || !prod.contains("Zeroizing") {
            findings.push(make_finding(
                "SEC-ARGV-001",
                Severity::High,
                "ops/brevo.rs accepts plaintext secret flags (--api-key/--smtp-pass) in CLI argv or omits Zeroizing<String>",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/telemetry_sink.rs")
        || rel_str.ends_with("crates/shigaki-srv/src/daemon.rs")
        || rel_str.ends_with("crates/shigaki-srv/src/ops/steward.rs")
        || rel_str.ends_with("crates/shigaki-srv/src/ops/treasury.rs")
        || rel_str.ends_with("crates/shigaki-srv/src/ai_gsd.rs")
    {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        let danger_tls = ["danger_accept_", "invalid_certs(true)"].concat();
        if prod.contains("Command::new(\"curl\")")
            || prod.contains("\"-sk\"")
            || prod.contains(&danger_tls)
        {
            findings.push(make_finding(
                "REPO-SEP-009",
                Severity::High,
                format!("{rel_str} shells out to curl or disables TLS verification (-sk); use bounded native reqwest with pinned CA"),
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/telemetry_sink.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("fs::write(dedup_path") {
            findings.push(make_finding(
                "FS-ATOMIC-006",
                Severity::High,
                "telemetry_sink::should_emit_dedup writes /run/shigaki-srv dedup hash non-atomically via fs::write",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("xtask/src/main.rs")
        && content.contains("std::fs::write(\n                    baseline_path")
    {
        findings.push(make_finding(
            "FS-ATOMIC-006",
            Severity::High,
            "xtask/src/main.rs writes ratchet_baseline.json non-atomically via std::fs::write",
            file.to_path_buf(),
            1,
        ));
    }
    check_srv_closed_world_non_rust(file, rel_str, content, findings);
    if rel_str.ends_with("crates/shigaki-srv/src/psi.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if (prod.contains("fn run_epoch_grace(") && !prod.contains("EPOCH_GRACE_PATH"))
            || (prod.contains("fn epoch_heartbeat_tick(")
                && !prod.contains("is_attested_grace_active"))
        {
            findings.push(make_finding(
                "SRV-MAINT-GRACE-FENCE-001",
                Severity::High,
                "psi.rs must persist attested grace_until_ms to EPOCH_GRACE_PATH and enforce is_attested_grace_active (self-fencing before grace expiry) without stopping epoch-heartbeat",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("infra/cloudflare/failover-worker.js")
        && content.contains("async handleEpochGrace(")
        && !content.contains("planned_maintenance")
    {
        findings.push(make_finding(
            "SRV-MAINT-GRACE-FENCE-001",
            Severity::High,
            "failover-worker.js handleEpochGrace must support bounded planned_maintenance grace while upholding bareMetal-only authorization",
            file.to_path_buf(),
            1,
        ));
    }
    check_srv_boot_swap_and_cron(file, rel_str, content, findings);
    check_srv_cgroup_vap_consensus_weibull(file, rel_str, content, findings);
}

fn check_srv_boot_swap_and_cron(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("crates/shigaki-srv/src/cgroups.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if (prod.contains("fn enforce_slices(") || prod.contains("fn enforce_slice_swap_zero("))
            && !prod.contains("kubepods.slice")
        {
            findings.push(make_finding(
                "SRV-SWAP-BOOT-001",
                Severity::Critical,
                "cgroups.rs must enforce memory.swap.max=0 on kubepods.slice alongside aiops/dr/docker slices",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/ebpf_trace.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("fn collect_protected_vmswap_bytes(") && !prod.contains("SwapPss") {
            findings.push(make_finding(
                "SRV-SWAP-BOOT-001",
                Severity::Critical,
                "ebpf_trace.rs must prefer SwapPss over raw VmSwap to avoid fork() CoW PTE double-counting false alerts",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/verify/security.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("fn check_live_repo_parity(") && !prod.contains("audit_legacy_cron_entry")
        {
            findings.push(make_finding(
                "SRV-CRON-002",
                Severity::High,
                "verify/security.rs must audit /etc/cron* for dangling symlinks, sudo+kubectl scripts, and tombstoned `-n freshcredit`",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/main.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("fn main()") && !prod.contains("pg-integrity-check") {
            findings.push(make_finding(
                "SRV-CRON-002",
                Severity::High,
                "shigaki-srv/src/main.rs must expose native `pg-integrity-check` command replacing legacy cron script",
                file.to_path_buf(),
                1,
            ));
        }
    }
}

fn check_srv_cgroup_vap_consensus_weibull(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("crates/shigaki-srv/src/ops/agent_deploy.rs")
        || rel_str.ends_with("crates/shigaki-srv/src/ops/beta_deploy.rs")
    {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("MemorySwapMax=0")
            && ((prod.contains("MemoryHigh=6G") && prod.contains("MemoryMax=8G"))
                || (prod.contains("MemoryHigh=10G") && prod.contains("MemoryMax=12G")))
        {
            findings.push(make_finding(
                "HW-CGROUP-007",
                Severity::High,
                format!("{rel_str} sets MemoryHigh < MemoryMax on a swapless MemorySwapMax=0 build scope"),
                file.to_path_buf(),
                1,
            ));
        }
        if prod.contains("\"docker\"") && prod.contains("\"build\"") && !prod.contains("--memory=")
        {
            findings.push(make_finding(
                "HW-CGROUP-007",
                Severity::High,
                format!(
                    "{rel_str} must pass --memory= and --memory-swap= directly to `docker build`"
                ),
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/ops/web_deploy.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("\"docker\"") && prod.contains("\"build\"") && !prod.contains("--memory=")
        {
            findings.push(make_finding(
                "HW-CGROUP-007",
                Severity::High,
                "ops/web_deploy.rs must pass --memory= and --memory-swap= directly to `docker build`",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/ops/host_ops.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("\"cargo\"")
            && prod.contains("\"build\"")
            && !prod.contains("\"--locked\"")
        {
            findings.push(make_finding(
                "HW-CGROUP-007",
                Severity::High,
                "ops/host_ops.rs cargo build invocations must pass --locked for supply-chain determinism",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("infra/k8s/00-admission-policies.yaml")
        && content.contains("kind: ValidatingAdmissionPolicy")
        && content.contains("traefik")
        && (!content.contains("request.userInfo.username") || !content.contains("runAsNonRoot"))
    {
        findings.push(make_finding(
            "K8S-VAP-AUTH-002",
            Severity::Critical,
            "00-admission-policies.yaml Traefik exemptions must bind request.userInfo.username and enforce runAsNonRoot=true",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("infra/cloudflare/failover-worker.js")
        && content.contains("replayBufferedWebhookRow(")
        && !content.contains("if (!targetGcp && !replaySecret)")
    {
        findings.push(make_finding(
            "SRV-CONSENSUS-005",
            Severity::Critical,
            "failover-worker.js replayBufferedWebhookRow must fail closed when !targetGcp && !replaySecret to prevent 202 re-buffer loops",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("crates/shigaki-srv/src/psi.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("fn run_k3s_checked(") && !prod.contains("\"timeout\"") {
            findings.push(make_finding(
                "SRV-CONSENSUS-005",
                Severity::Critical,
                "psi.rs run_k3s_checked must execute k3s under bounded `timeout` inside the failover fence window",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/hw_reliability.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if (prod.contains("fn compute_component_risk(") && !prod.contains("cum_hazard_delta"))
            || (prod.contains("fn evaluate_fault_tree(") && !prod.contains("kepler_gpu0"))
        {
            findings.push(make_finding(
                "HW-SLA-WEIBULL-001",
                Severity::High,
                "hw_reliability.rs must integrate exact conditional Weibull hazard over [t, t+dt] and wire kepler_gpu0/1 into fault tree",
                file.to_path_buf(),
                1,
            ));
        }
    }
    check_srv_provenance_amcheck_dynamic_user_sudo(file, rel_str, content, findings);
}

fn check_srv_provenance_amcheck_dynamic_user_sudo(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("crates/shigaki-srv/src/verify/telemetry.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("fn evaluate_epoch_coordinator_json(")
            && !prod.contains("evaluate_epoch_coordinator_json_strict(v, true)")
        {
            findings.push(make_finding(
                "EDGE-PROVENANCE-STRICT-002",
                Severity::Critical,
                "verify/telemetry.rs evaluate_epoch_coordinator_json must unconditionally pass require_provenance=true (no conditional skip)",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/ops/pg_integrity.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("fn run_pg_integrity_check(")
            && (!prod.contains("pg_amcheck")
                || !prod.contains("--heapallindexed")
                || !prod.contains("maintenance_work_mem"))
        {
            findings.push(make_finding(
                "SRV-PG-AMCHECK-001",
                Severity::High,
                "ops/pg_integrity.rs must invoke pg_amcheck --heapallindexed under bounded maintenance_work_mem",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.contains("infra/systemd/")
        && rel_str.ends_with(".service")
        && (content.contains("User=nobody") || content.contains("Group=nogroup"))
    {
        findings.push(make_finding(
            "SYSTEMD-DYNAMIC-USER-001",
            Severity::High,
            format!("{rel_str} configures shared User=nobody/Group=nogroup; use DynamicUser=yes"),
            file.to_path_buf(),
            1,
        ));
    }
    if (rel_str.starts_with("crates/shigaki-srv") || rel_str.starts_with("xtask/src/"))
        && rel_str.ends_with(".rs")
    {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("Command::new(\"sudo\")") {
            findings.push(make_finding(
                "SRV-PAM-NO-SUDO-001",
                Severity::High,
                format!("{rel_str} invokes Command::new(\"sudo\") despite PAM hardware gatekeeper"),
                file.to_path_buf(),
                1,
            ));
        }
    }
    check_srv_stonith_edge_verify_policy_diff(file, rel_str, content, findings);
}

fn check_srv_stonith_edge_verify_policy_diff(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("crates/shigaki-srv/src/workloads_cfg.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("fn default(")
            && prod.split("pg(").skip(1).any(|seg| {
                seg.split(')')
                    .next()
                    .is_some_and(|args| args.trim_end().ends_with("false"))
            })
        {
            findings.push(make_finding(
                "SRV-STONITH-FENCE-001",
                Severity::Critical,
                "workloads_cfg.rs must set terminate_writers=true across all Postgres clusters to prevent post-reload split-brain writers",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/psi.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if (prod.contains("fn wait_for_fence_pods_terminated(")
            && !prod.contains("--grace-period=1"))
            || (prod.contains("fn apply_k8s_write_fence(")
                && prod.contains(".filter(|p| p.terminate_writers)"))
        {
            findings.push(make_finding(
                "SRV-STONITH-FENCE-001",
                Severity::Critical,
                "psi.rs must preempt lingering fenced pods (--grace-period=1) inside [22s,35s] and terminate active Postgres writers unconditionally during emergency fence",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("infra/cloudflare/failover-worker.js")
        && content.contains("workerScriptSha256:")
        && content.contains("workerScriptSha256: (this.env")
    {
        findings.push(make_finding(
            "EDGE-DEPLOY-VERIFY-003",
            Severity::Critical,
            "failover-worker.js must prioritize stamped BUILTIN_WORKER_SCRIPT_SHA256 before env.WORKER_SCRIPT_SHA256",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("crates/shigaki-srv/src/cf.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        let deploy_spans =
            crate::boundary_rules::clean_separation::extract_all_rust_fn_spans_with_1hop_helpers(
                &prod,
                None,
                "run_cf_deploy_worker_async",
            );
        let prov_spans =
            crate::boundary_rules::clean_separation::extract_all_rust_fn_spans_with_1hop_helpers(
                &prod,
                None,
                "verify_live_worker_provenance",
            );
        let deploy_ok = !deploy_spans.is_empty()
            && deploy_spans
                .iter()
                .all(|s| s.contains("verify_live_worker_provenance"));
        let prov_ok = !prov_spans.is_empty() && prov_spans.iter().all(|s| s.contains("0..30"));
        if (prod.contains("fn run_cf_deploy_worker_async(") && !deploy_ok)
            || (prod.contains("fn verify_live_worker_provenance(") && !prov_ok)
        {
            findings.push(make_finding(
                "EDGE-DEPLOY-VERIFY-003",
                Severity::Critical,
                "cf.rs run_cf_deploy_worker_async must call verify_live_worker_provenance and poll /_sovereign/status across >=60s rollover (0..30) before writing cf_worker_deployed.sha256",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/verify/security.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("fn check_live_repo_parity(")
            && (!prod.contains("check_static_k8s_and_compose_parity")
                || !prod.contains("has_meaningful_k8s_diff")
                || !prod.contains("docker-compose.mail.yml"))
        {
            findings.push(make_finding(
                "SRV-POLICY-LIVE-DIFF-001",
                Severity::High,
                "verify/security.rs check_live_repo_parity must verify static K8s security policy diff and mail/meet docker-compose parity",
                file.to_path_buf(),
                1,
            ));
        }
    }
    check_srv_nonroot_build_udev_and_probes(file, rel_str, content, findings);
}

fn check_srv_k8s_satellites_probes(file: &Path, content: &str, findings: &mut Vec<Finding>) {
    for val in crate::boundary_rules::clean_separation::parse_yaml_docs(content) {
        if val.get("kind").and_then(|v| v.as_str()) != Some("Deployment") {
            continue;
        }
        let name = val
            .get("metadata")
            .and_then(|m| m.get("name"))
            .and_then(|n| n.as_str())
            .unwrap_or("");
        let containers = val
            .get("spec")
            .and_then(|s| s.get("template"))
            .and_then(|t| t.get("spec"))
            .and_then(|s| s.get("containers"))
            .and_then(|c| c.as_sequence())
            .or_else(|| val.get("containers").and_then(|c| c.as_sequence()));
        let Some(containers) = containers else {
            continue;
        };
        if !check_srv_k8s_container_probes(file, name, containers, findings) {
            return;
        }
    }
}

fn check_srv_k8s_container_probes(
    file: &Path,
    name: &str,
    containers: &[serde_yaml::Value],
    findings: &mut Vec<Finding>,
) -> bool {
    for ctr in containers {
        if name.starts_with("cal-")
            && ctr
                .get("startupProbe")
                .and_then(|p| p.get("httpGet"))
                .and_then(|h| h.get("path"))
                .and_then(|p| p.as_str())
                == Some("/")
        {
            findings.push(make_finding(
                "K8S-PROBE-TIMEOUT-EXPLICIT-001",
                Severity::High,
                "04-entity-satellites.yaml cal-* startupProbe must target /api/auth/csrf instead of multi-hop redirect /",
                file.to_path_buf(),
                1,
            ));
            break;
        }
        for probe in ["startupProbe", "readinessProbe"] {
            if ctr
                .get(probe)
                .is_some_and(|p| p.get("timeoutSeconds").is_none())
            {
                findings.push(make_finding(
                    "K8S-PROBE-TIMEOUT-EXPLICIT-001",
                    Severity::High,
                    format!(
                        "04-entity-satellites.yaml {probe}: omits explicit timeoutSeconds (defaults to 1s under Kubelet)"
                    ),
                    file.to_path_buf(),
                    1,
                ));
                return false;
            }
        }
    }
    true
}

fn check_srv_nonroot_build_udev_and_probes(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("crates/shigaki-srv/src/ops/host_ops.rs")
        || rel_str.ends_with("crates/shigaki-srv/src/ops/agent_deploy.rs")
        || rel_str.ends_with("crates/shigaki-srv/src/ops/beta_deploy.rs")
    {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        let invokes_cargo_build = prod.contains("\"cargo\"")
            && prod.contains("\"build\"")
            && prod.contains("\"--release\"");
        if invokes_cargo_build && (!prod.contains("setpriv") || !prod.contains("--reuid=shigaki89"))
        {
            findings.push(make_finding(
                "SRV-BUILD-NONROOT-001",
                Severity::Critical,
                format!(
                    "{rel_str} must drop root privileges via setpriv --reuid=shigaki89 --clear-groups when running cargo build"
                ),
                file.to_path_buf(),
                1,
            ));
        }
    }
    if (rel_str.contains("infra/host-configs/") || rel_str.contains("infra/udev/"))
        && rel_str.ends_with(".rules")
        && content.contains("RUN+=")
        && content.contains("systemctl")
        && !content.contains("--no-block")
    {
        findings.push(make_finding(
            "UDEV-NONBLOCK-SYSTEMCTL-001",
            Severity::High,
            format!("{rel_str} invokes synchronous systemctl in udev RUN+= without --no-block"),
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("infra/k8s/04-entity-satellites.yaml") {
        check_srv_k8s_satellites_probes(file, content, findings);
    }
    check_srv_deploy_and_dr(file, rel_str, content, findings);
    check_srv_ai_gsd_and_mail(file, rel_str, content, findings);
}

fn check_srv_deploy_and_dr(file: &Path, rel_str: &str, content: &str, findings: &mut Vec<Finding>) {
    if rel_str.ends_with("crates/shigaki-srv/src/ops/agent_deploy.rs")
        || rel_str.ends_with("crates/shigaki-srv/src/ops/beta_deploy.rs")
    {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        let root_dist_copy = prod.contains("fs::create_dir_all(&dist_dir)")
            || prod.contains("fs::copy(&src, &dst)")
            || prod.contains("fs::copy(&bin_src, &bin_dst)");
        let missing_git_locks =
            prod.contains("Command::new(\"git\")") && !prod.contains("GIT_OPTIONAL_LOCKS");
        if root_dist_copy || missing_git_locks {
            findings.push(make_finding(
                "SRV-DEPLOY-DIST-NONROOT-002",
                Severity::High,
                format!(
                    "{rel_str} must stage dist/ binaries and run git operations via non-root setpriv with GIT_OPTIONAL_LOCKS=0"
                ),
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/verify/security.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("fn check_live_repo_parity(")
            && !prod.contains("check_dr_bare_git_heads")
            && !prod.contains("rev-parse --verify HEAD")
        {
            findings.push(make_finding(
                "SRV-DR-GIT-HEAD-VALID-001",
                Severity::High,
                "verify/security.rs check_live_repo_parity must validate HEAD commit resolution on every bare mirror under /mnt/dr_mirror/git/*.git",
                file.to_path_buf(),
                1,
            ));
        }
    }
}

fn check_srv_ai_gsd_and_mail(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("crates/shigaki-srv/src/ai_gsd.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if let Some(idx) = prod.find("fn run_db_sandbox(") {
            let body: String = prod[idx..].chars().take(6500).collect();
            let unconstrained_llm = body.contains("\"schema_name\": {\"type\": \"string\"")
                && body.contains("\"table_name\": {\"type\": \"string\"");
            if unconstrained_llm || !body.contains("probe_db_candidate(") {
                findings.push(make_finding(
                    "AI-GSD-SQL-FIRST-NO-HALLUCINATION-001",
                    Severity::High,
                    "ai_gsd.rs run_db_sandbox must evaluate deterministic SQL probe_db_candidate before GPU LLM rationale and use enum-grounded schema",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
        if let Some(idx) = prod.find("fn fetch_slow_db_context(") {
            let body: String = prod[idx..].chars().take(2600).collect();
            if !body.contains("pg_stat_user_tables") || !body.contains("n_live_tup") {
                findings.push(make_finding(
                    "AI-GSD-LIVE-TUPLE-SQL-FILTER-002",
                    Severity::Medium,
                    "ai_gsd.rs fetch_slow_db_context must filter candidate tables by pg_stat_user_tables.n_live_tup >= 200 to skip empty tables",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
    if rel_str.ends_with("infra/mail/user-patches.sh")
        && (content.contains("10587/inet") || content.contains("10465/inet"))
        && (!content.contains("smtpd_client_auth_rate_limit=")
            || !content.contains("smtpd_hard_error_limit="))
    {
        findings.push(make_finding(
            "MAIL-POSTFIX-ANVIL-PROXY-001",
            Severity::High,
            "user-patches.sh must configure Postfix anvil per-service -o smtpd_client_auth_rate_limit and smtpd_hard_error_limit on public proxy listeners (10587/10465)",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("crates/shigaki-srv/src/verify/mail.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("fn check_postscreen_and_dovecot(")
            && !prod.contains("smtpd_client_auth_rate_limit")
        {
            findings.push(make_finding(
                "MAIL-POSTFIX-ANVIL-PROXY-001",
                Severity::High,
                "verify/mail.rs must verify live Postfix anvil smtpd_client_auth_rate_limit on 10587/inet and 10465/inet",
                file.to_path_buf(),
                1,
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn srv_runtime_catches_unpinned_standby_dockerfile() {
        let mut findings = Vec::new();
        check_srv_docker_systemd_and_atomic(
            Path::new("infra/gcp-libsql-standby/Dockerfile"),
            "infra/gcp-libsql-standby/Dockerfile",
            "FROM debian:bookworm\nUSER root\n",
            &mut findings,
        );
        assert!(findings.iter().any(|f| f.rule_code == "REPO-SEP-004"));
    }
}
