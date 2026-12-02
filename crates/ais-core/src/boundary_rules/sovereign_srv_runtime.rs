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
        if prod.contains("fn check_ebpf_and_storage_alignment(")
            && !prod.contains("/sys/block/sde/device/timeout")
        {
            findings.push(make_finding(
                "SRV-FIXED-HW-CONTAINMENT-001",
                Severity::High,
                "verify/hardware.rs must verify /sys/block/sde/device/timeout >= 30s to prevent premature COMRESET on non-SCT-ERC ST3000DM001",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.starts_with("crates/shigaki-srv/src/") && rel_str.ends_with(".rs") {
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

fn check_srv_capsule_and_closed_world(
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
}
