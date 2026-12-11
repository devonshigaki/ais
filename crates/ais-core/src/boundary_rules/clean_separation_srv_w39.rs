use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_srv_w39_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::SovereignSrv) {
        return;
    }
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
    {
        return;
    }

    if ctx.norm.ends_with(".service") || ctx.norm.contains("relocated/w39/unit.service") {
        check_systemd_dual_env_file_w39(ctx, findings);
        return;
    }

    if ctx.norm.ends_with("99-flipper-presence.rules")
        || ctx.norm.contains("relocated/w39/flipper.rules")
    {
        check_flipper_udev_usb_device_scope_w39(ctx, findings);
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    let is_srv_crates = ctx.norm.contains("crates/shigaki-srv/src/")
        || ctx.norm.contains("crates/shigaki-gcp-promoter/src/")
        || ctx.norm.contains("crates/shigaki-srv-common/src/")
        || ctx.norm.contains("relocated/w39/");
    if !is_srv_crates {
        return;
    }

    check_host_etc_resolver_and_governor_dac_w39(ctx, prod, findings);
    check_zeroize_provenance_w39(ctx, prod, findings);
    check_dotenv_and_bin_ssot_w39(ctx, prod, findings);
    check_nut_try_restart_and_flipper_flock_w39(ctx, prod, findings);
}

fn check_systemd_dual_env_file_w39(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    for line in ctx.raw.lines() {
        let t = line.trim();
        let Some(rest) = t.strip_prefix("EnvironmentFile=-/etc/freshcredit/") else {
            continue;
        };
        let fname = rest.trim();
        let paired = format!("EnvironmentFile=-/etc/shigaki-srv/{fname}");
        if !ctx.raw.contains(&paired) {
            findings.push(make_finding(
                "CLEAN-SEP-HOST-ETC-RESOLVER-AND-SYSTEMD-DUAL-ENV-001",
                Severity::High,
                format!(
                    "Systemd unit mounting EnvironmentFile=-/etc/freshcredit/{fname} must pair {paired}"
                ),
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}

fn check_flipper_udev_usb_device_scope_w39(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    for line in ctx.raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if t.contains("SUBSYSTEM==\"usb\"") && !t.contains("ENV{DEVTYPE}==\"usb_device\"") {
            findings.push(make_finding(
                "UPS-NUT-TRY-RESTART-AND-FLIPPER-GATEKEEPER-FLOCK-001",
                Severity::High,
                "99-flipper-presence.rules SUBSYSTEM==\"usb\" rules must scope ENV{DEVTYPE}==\"usb_device\" to prevent duplicate interface lock/unlock races",
                ctx.file.to_path_buf(),
                1,
            ));
            return;
        }
    }
}

fn check_host_etc_resolver_and_governor_dac_w39(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let is_srv_src =
        ctx.norm.contains("crates/shigaki-srv/src/") || ctx.norm.contains("relocated/w39/srv_etc");
    let exempt_etc = ctx.norm.ends_with("ops/mod.rs")
        || ctx.norm.ends_with("verify/security.rs")
        || ctx.norm.ends_with("verify/parity.rs")
        || ctx.norm.ends_with("ai_gsd.rs")
        || ctx.norm.ends_with("ops/alerts.rs")
        || ctx.norm.ends_with("ops/steward.rs")
        || ctx.norm.ends_with("dr/backup.rs")
        || ctx.norm.ends_with("timers/vault_unseal.rs");

    if is_srv_src && !exempt_etc {
        let has_disallowed_literal = prod.lines().any(|line| {
            line.contains("\"/etc/freshcredit")
                && !line.contains("docker-compose.")
                && !line.contains("governor.env")
        });
        if has_disallowed_literal {
            findings.push(make_finding(
                "CLEAN-SEP-HOST-ETC-RESOLVER-AND-SYSTEMD-DUAL-ENV-001",
                Severity::High,
                "shigaki-srv must resolve host config files via ops::resolve_host_etc_path instead of hardcoded /etc/freshcredit/ literals",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        for c in [
            "SA_KEY",
            "SA_KEY_PATH",
            "VAULT_TOKEN_FILE",
            "TOKEN_FILE",
            "GATE_ENV_PATH",
            "SCOPED_ENV_PATH",
            "COORD_ENV_PATH",
            "CHASSIS_K_LOCAL_PATH",
            "CHASSIS_K_EDGE_KMS_PATH",
            "KMS_WRAP_PUB_PATH",
            "GCP_WRAP_PUB",
            "AZURE_WRAP_PUB",
            "STATE_PATH",
            "AZURE_CREDS_PATH",
        ] {
            if prod.contains(&format!("Path::new({c})"))
                || prod.contains(&format!("fs::metadata({c})"))
                || prod.contains(&format!("fs::read_to_string({c})"))
            {
                findings.push(make_finding(
                    "CLEAN-SEP-HOST-ETC-RESOLVER-AND-SYSTEMD-DUAL-ENV-001",
                    Severity::High,
                    format!(
                        "Relative host-etc constant {c} must be passed to ops::resolve_host_etc_path({c}) rather than Path::new({c}) or fs::metadata({c})"
                    ),
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if ctx.norm.ends_with("gpu_governor.rs") || ctx.norm.contains("relocated/w39/gpu_governor.rs") {
        for span in extract_all_rust_fn_spans(prod, None, "ensure_governor_token_env_file") {
            if span.contains("chown_nofollow(&env_path, uid")
                || !span.contains("atomic_write_file_owner_mode")
                || !span.contains("Some(0)")
            {
                findings.push(make_finding(
                    "CLEAN-SEP-HOST-ETC-RESOLVER-AND-SYSTEMD-DUAL-ENV-001",
                    Severity::Critical,
                    "ensure_governor_token_env_file must write governor.env via atomic_write_file_owner_mode(..., Some(0), gid, 0o640) so non-root cannot overwrite root EnvironmentFile",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}
fn check_zeroize_provenance_w39(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("chassis_vault.rs") || ctx.norm.contains("relocated/w39/chassis_vault.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "derive_chassis_boot_key") {
            if !span.contains("Zeroize::zeroize") || span.contains("Zeroizing::new(hex)") {
                findings.push(make_finding(
                    "CRYPTO-ZEROIZE-PROVENANCE-NO-UNZEROIZED-INTERMEDIATE-001",
                    Severity::Critical,
                    "derive_chassis_boot_key must zeroize SHA-256 digest slice and write hex directly into Zeroizing<String>",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for span in extract_all_rust_fn_spans(prod, None, "read_recovery_passphrase") {
            if span.contains("std::env::var(\"CHASSIS_RECOVERY_PASSPHRASE\")") {
                findings.push(make_finding(
                    "CRYPTO-ZEROIZE-PROVENANCE-NO-UNZEROIZED-INTERMEDIATE-001",
                    Severity::Critical,
                    "read_recovery_passphrase must use env_var_secret_trimmed_zeroizing instead of unzeroized std::env::var intermediate",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if ctx.norm.ends_with("cf.rs") || ctx.norm.contains("relocated/w39/cf.rs") {
        for span in extract_all_rust_fn_spans(prod, None, "run_cf_deploy_worker_async") {
            if span.contains("std::env::var(\"CLOUDFLARE_API_TOKEN\")") {
                findings.push(make_finding(
                    "CRYPTO-ZEROIZE-PROVENANCE-NO-UNZEROIZED-INTERMEDIATE-001",
                    Severity::Critical,
                    "run_cf_deploy_worker_async must use env_var_secret_trimmed_zeroizing instead of unzeroized std::env::var intermediate",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if ctx.norm.ends_with("timers/wal_stream.rs")
        || ctx.norm.contains("relocated/w39/wal_stream.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "fetch_turso_auth_token") {
            if span.contains("String::from_utf8(decoded.to_vec())") {
                findings.push(make_finding(
                    "CRYPTO-ZEROIZE-PROVENANCE-NO-UNZEROIZED-INTERMEDIATE-001",
                    Severity::High,
                    "fetch_turso_auth_token must validate UTF-8 via std::str::from_utf8(&decoded) instead of cloning into an unzeroized Vec<u8>",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_dotenv_and_bin_ssot_w39(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("verify/telemetry.rs")
        || ctx.norm.contains("relocated/w39/verify_telemetry.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "check_epoch_coordinator") {
            if span.contains("strip_prefix(\"COORDINATOR_SECRET=\")")
                || !span.contains("parse_dotenv_secret_zeroizing")
            {
                findings.push(make_finding(
                    "CLEAN-SEP-DOTENV-AND-BIN-RECREATE-COMMON-SSOT-001",
                    Severity::High,
                    "check_epoch_coordinator must parse edge_coordinator.env via shigv2::parse_dotenv_secret_zeroizing",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if (ctx.norm.ends_with("bin/hydrate_sqld.rs")
        || ctx.norm.contains("relocated/w39/hydrate_sqld.rs"))
        && (prod.contains("OpenOptions::new()")
            || !prod.contains("recreate_new_0600")
            || !prod.contains("constant_time_secret_eq"))
    {
        findings.push(make_finding(
            "CLEAN-SEP-DOTENV-AND-BIN-RECREATE-COMMON-SSOT-001",
            Severity::High,
            "bin/hydrate_sqld.rs must use shigaki_srv_common::shigv2::{recreate_new_0600, constant_time_secret_eq}",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_nut_try_restart_and_flipper_flock_w39(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if (ctx.norm.ends_with("ops/beta_deploy.rs")
        || ctx.norm.contains("relocated/w39/beta_deploy.rs"))
        && (prod.contains("reload-or-restart\", \"nut-driver@")
            || prod.contains("\"reload\", \"nut-driver@"))
    {
        findings.push(make_finding(
            "UPS-NUT-TRY-RESTART-AND-FLIPPER-GATEKEEPER-FLOCK-001",
            Severity::High,
            "ops/beta_deploy.rs must use systemctl try-restart nut-driver@apc.service (NUT SIGUSR1 reload-or-exit fails on non-reloadable keys)",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    if ctx.norm.ends_with("flipper.rs") || ctx.norm.contains("relocated/w39/flipper.rs") {
        for span in extract_all_rust_fn_spans(prod, None, "handle_ssh_lockdown_ctl") {
            if !span.contains("acquire_flock_exclusive") || !span.contains("/dev/flipper_present") {
                findings.push(make_finding(
                    "UPS-NUT-TRY-RESTART-AND-FLIPPER-GATEKEEPER-FLOCK-001",
                    Severity::High,
                    "flipper::handle_ssh_lockdown_ctl must serialize udev ssh-lock/unlock via acquire_flock_exclusive and re-check /dev/flipper_present",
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
    fn w39_rules_catch_etc_systemd_zeroize_provenance_bin_ssot_and_nut_flipper() {
        let pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);

        let mut etc_hits = Vec::new();
        let etc_ctx = RoundScanCtx::new(
            Path::new("infra/systemd/shigaki-srv.service"),
            "infra/systemd/shigaki-srv.service",
            "[Service]\nEnvironmentFile=-/etc/freshcredit/governor.env\nExecStart=/usr/local/bin/shigaki-srv\n",
            &pallets,
        )
        .unwrap();
        check_srv_w39_rules(&etc_ctx, &mut etc_hits);
        assert!(etc_hits
            .iter()
            .any(|f| f.rule_code == "CLEAN-SEP-HOST-ETC-RESOLVER-AND-SYSTEMD-DUAL-ENV-001"));

        let mut zero_hits = Vec::new();
        let zero_ctx = RoundScanCtx::new(
            Path::new("crates/shigaki-srv/src/chassis_vault.rs"),
            "crates/shigaki-srv/src/chassis_vault.rs",
            "pub fn derive_chassis_boot_key(k: &[u8]) -> Zeroizing<String> { let d = hasher.finalize(); let mut hex = String::new(); Zeroizing::new(hex) }\n",
            &pallets,
        )
        .unwrap();
        check_srv_w39_rules(&zero_ctx, &mut zero_hits);
        assert!(zero_hits
            .iter()
            .any(|f| f.rule_code == "CRYPTO-ZEROIZE-PROVENANCE-NO-UNZEROIZED-INTERMEDIATE-001"));

        let mut bin_hits = Vec::new();
        let bin_ctx = RoundScanCtx::new(
            Path::new("crates/shigaki-gcp-promoter/src/bin/hydrate_sqld.rs"),
            "crates/shigaki-gcp-promoter/src/bin/hydrate_sqld.rs",
            "fn dl() { let _ = OpenOptions::new().write(true).create_new(true).open(p); }\n",
            &pallets,
        )
        .unwrap();
        check_srv_w39_rules(&bin_ctx, &mut bin_hits);
        assert!(bin_hits
            .iter()
            .any(|f| f.rule_code == "CLEAN-SEP-DOTENV-AND-BIN-RECREATE-COMMON-SSOT-001"));

        let mut nut_hits = Vec::new();
        let nut_ctx = RoundScanCtx::new(
            Path::new("crates/shigaki-srv/src/ops/beta_deploy.rs"),
            "crates/shigaki-srv/src/ops/beta_deploy.rs",
            "fn sync() { run_cmd_bounded(\"systemctl\", &[\"reload-or-restart\", \"nut-driver@apc.service\"], 15); }\n",
            &pallets,
        )
        .unwrap();
        check_srv_w39_rules(&nut_ctx, &mut nut_hits);
        assert!(nut_hits
            .iter()
            .any(|f| f.rule_code == "UPS-NUT-TRY-RESTART-AND-FLIPPER-GATEKEEPER-FLOCK-001"));
    }
}
