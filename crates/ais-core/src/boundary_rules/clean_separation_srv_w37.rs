use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_srv_w37_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::SovereignSrv) {
        return;
    }
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
    {
        return;
    }

    if ctx.norm.ends_with("ups.conf")
        || ctx.norm.ends_with("ups.conf.example")
        || ctx.norm.contains("relocated/w37/ups_conf")
    {
        check_ups_conf_nyquist_w37(ctx, findings);
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    let is_srv_crates = ctx.norm.contains("crates/shigaki-srv/src/")
        || ctx.norm.contains("crates/shigaki-gcp-promoter/src/")
        || ctx.norm.contains("crates/shigaki-srv-common/src/")
        || ctx.norm.contains("relocated/w37/");
    if !is_srv_crates {
        return;
    }

    check_universal_common_ssot_closure_w37(ctx, prod, findings);
    check_shm_reap_and_spsc_ring_w37(ctx, prod, findings);
    check_ups_reconnect_and_conf_parity_w37(ctx, prod, findings);
}

fn check_ups_conf_nyquist_w37(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let mut pollinterval: Option<u64> = None;
    let mut pollfreq: Option<u64> = None;
    for raw_line in ctx.raw.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.split('#').next().unwrap_or("").trim();
            if key == "pollinterval" {
                pollinterval = val.parse::<u64>().ok();
            } else if key == "pollfreq" {
                pollfreq = val.parse::<u64>().ok();
            }
        }
    }
    if !pollinterval.is_some_and(|p| (1..=5).contains(&p)) || pollfreq.is_some_and(|f| f < 60) {
        findings.push(make_finding(
            "UPS-NUT-NYQUIST-POLLINTERVAL-AND-CONF-PARITY-001",
            Severity::High,
            "ups.conf must set 1 <= pollinterval <= 5 (so 2*pollinterval < MAXAGE/DEADTIME 15s) and pollfreq >= 60",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_universal_common_ssot_closure_w37(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let is_consumer = ctx.norm.contains("crates/shigaki-srv/src/")
        || ctx.norm.contains("crates/shigaki-gcp-promoter/src/")
        || ctx.norm.contains("relocated/w37/");
    if !is_consumer {
        return;
    }

    let compact: String = prod.chars().filter(|c| !c.is_whitespace()).collect();
    let has_sha_hex_dup = compact.contains("format!(\"{:x}\",Sha256::digest");
    let has_raw_fd_dup = prod.contains("File::from_raw_fd(");
    let has_raw_flock = prod.contains("libc::flock(");
    let has_local_trunc_0600 = prod.contains("fn open_trunc_0600(");
    let has_manual_hydrated_epoch = (ctx.norm.ends_with("hydrate_sqld.rs")
        || ctx.norm.contains("relocated/w37/hydrate"))
        && prod.contains(".hydrated_epoch.{}.tmp");
    let has_dup_env_or = (ctx.norm.contains("crates/shigaki-gcp-promoter/src/")
        || ctx.norm.contains("relocated/w37/promoter"))
        && !ctx.norm.ends_with("shigaki-gcp-promoter/src/lib.rs")
        && prod.contains("fn env_or(");
    let has_shm_create_dir_all = prod.lines().any(|l| {
        l.contains("create_dir_all(") && (l.contains("/dev/shm") || l.contains("temp_dir()"))
    });

    if has_sha_hex_dup
        || has_raw_fd_dup
        || has_raw_flock
        || has_local_trunc_0600
        || has_manual_hydrated_epoch
        || has_dup_env_or
        || has_shm_create_dir_all
    {
        findings.push(make_finding(
            "CLEAN-SEP-UNIVERSAL-COMMON-SSOT-CLOSURE-001",
            Severity::High,
            format!(
                "{} duplicates sha256_hex / File::from_raw_fd / libc::flock / open_trunc_0600_nofollow / ScopedStageDir / env_or outside shigaki-srv-common SSOT",
                ctx.norm
            ),
            ctx.file.to_path_buf(),
            1,
        ));
    }
}
fn check_shm_reap_and_spsc_ring_w37(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if ctx.norm.ends_with("shigaki-srv-common/src/lib.rs")
        || ctx.norm.contains("relocated/w37/common_lib.rs")
    {
        if prod.contains("struct CacheAlignedSpscRing") {
            let compact: String = prod.chars().filter(|c| !c.is_whitespace()).collect();
            if !compact.contains("assert!(N>=2") {
                findings.push(make_finding(
                    "FS-SHM-DEAD-PID-REAP-AND-SPSC-RING-INVARIANT-001",
                    Severity::High,
                    "CacheAlignedSpscRing::new must enforce compile-time const { assert!(N >= 2) }",
                    ctx.file.to_path_buf(),
                    1,
                ));
            }
        }
        return;
    }

    if (ctx.norm.ends_with("shigaki-srv-common/src/shigv2.rs")
        || ctx.norm.contains("relocated/w37/shigv2.rs"))
        && prod.contains("struct ScopedStageDir")
    {
        let has_reap = prod.contains("reap_dead_pid_stage_dirs_in")
            && prod.contains("libc::ESRCH")
            && prod.contains("symlink_metadata")
            && prod.contains("parse::<i32>()");
        let has_owner_atomic =
            prod.contains("atomic_write_file_owner_mode") && prod.contains("fchown");
        if !has_reap || !has_owner_atomic {
            findings.push(make_finding(
                "FS-SHM-DEAD-PID-REAP-AND-SPSC-RING-INVARIANT-001",
                Severity::High,
                "shigv2.rs must provide ESRCH/symlink-safe reap_dead_pid_stage_dirs_in (i32 pid > 1) and pre-rename fchown atomic_write_file_owner_mode",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }
}

fn check_ups_reconnect_and_conf_parity_w37(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if ctx.norm.ends_with("timers/ups.rs") || ctx.norm.contains("relocated/w37/ups.rs") {
        for span in extract_all_rust_fn_spans(prod, None, "ensure_nut_driver_usb_fd_live") {
            let compact: String = span.chars().filter(|c| !c.is_whitespace()).collect();
            let low_attempts =
                (1u32..30).any(|n| compact.contains(&format!(",{n},Duration::from_millis(500)")));
            if !compact.contains("wait_for_in_process_usb_reconnect") || low_attempts {
                findings.push(make_finding(
                    "UPS-NUT-NYQUIST-POLLINTERVAL-AND-CONF-PARITY-001",
                    Severity::High,
                    "ensure_nut_driver_usb_fd_live must wait >= 30 * 500ms (>= 15s >= DEADTIME) for in-process usbhid-ups USB reconnect",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if (ctx.norm.ends_with("ops/beta_deploy.rs")
        || ctx.norm.contains("relocated/w37/beta_deploy.rs"))
        && (!prod.contains("sync_live_nut_ups_conf")
            || !prod.contains("atomic_write_file_owner_mode"))
    {
        findings.push(make_finding(
            "UPS-NUT-NYQUIST-POLLINTERVAL-AND-CONF-PARITY-001",
            Severity::High,
            "ops/beta_deploy.rs must sync infra/host-configs/ups.conf -> /etc/nut/ups.conf via atomic_write_file_owner_mode (0640 root:nut)",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    if ctx.norm.ends_with("verify/security.rs") || ctx.norm.contains("relocated/w37/security.rs") {
        for span in extract_all_rust_fn_spans(prod, None, "check_live_repo_parity") {
            if !span.contains("\"/etc/nut\"") || !span.contains("\"ups.conf\"") {
                findings.push(make_finding(
                    "UPS-NUT-NYQUIST-POLLINTERVAL-AND-CONF-PARITY-001",
                    Severity::High,
                    "verify/security.rs::check_live_repo_parity must verify /etc/nut/ups.conf parity against repo infra/host-configs/ups.conf",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn w37_rules_catch_ssot_closure_shm_reap_spsc_and_ups_nyquist_drifts() {
        let pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);

        let mut dup_hits = Vec::new();
        let dup_ctx = RoundScanCtx::new(
            Path::new("crates/shigaki-srv/src/flipper.rs"),
            "crates/shigaki-srv/src/flipper.rs",
            "fn f(b: &[u8]) -> String { format!(\"{:x}\", Sha256::digest(b)) }\n",
            &pallets,
        )
        .unwrap();
        check_srv_w37_rules(&dup_ctx, &mut dup_hits);
        assert!(dup_hits
            .iter()
            .any(|f| f.rule_code == "CLEAN-SEP-UNIVERSAL-COMMON-SSOT-CLOSURE-001"));

        let mut ring_hits = Vec::new();
        let ring_ctx = RoundScanCtx::new(
            Path::new("crates/shigaki-srv-common/src/lib.rs"),
            "crates/shigaki-srv-common/src/lib.rs",
            "pub struct CacheAlignedSpscRing<T, const N: usize> { a: [T; N] }\nimpl<T: Default, const N: usize> CacheAlignedSpscRing<T, N> { pub fn new() -> Self { todo!() } }\n",
            &pallets,
        )
        .unwrap();
        check_srv_w37_rules(&ring_ctx, &mut ring_hits);
        assert!(ring_hits
            .iter()
            .any(|f| f.rule_code == "FS-SHM-DEAD-PID-REAP-AND-SPSC-RING-INVARIANT-001"));

        let mut ups_hits = Vec::new();
        let ups_ctx = RoundScanCtx::new(
            Path::new("infra/host-configs/ups.conf"),
            "infra/host-configs/ups.conf",
            "[apc]\n    driver = usbhid-ups\n    pollinterval = 10\n    pollfreq = 60\n",
            &pallets,
        )
        .unwrap();
        check_srv_w37_rules(&ups_ctx, &mut ups_hits);
        assert!(ups_hits
            .iter()
            .any(|f| f.rule_code == "UPS-NUT-NYQUIST-POLLINTERVAL-AND-CONF-PARITY-001"));
    }
}
