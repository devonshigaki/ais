use super::{extract_all_rust_fn_spans, iter_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_srv_w30_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::SovereignSrv) {
        return;
    }
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
    {
        return;
    }

    if ctx.norm.ends_with(".rules") {
        check_udev_no_world_writable_w30(ctx, findings);
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    check_udev_sync_trigger_w30(ctx, prod, findings);
    check_crypto_http_wire_and_capsule_w30(ctx, prod, findings);
    check_subproc_ops_and_dr_bounded_w30(ctx, prod, findings);
    check_pitr_wal_stage_and_guard_w30(ctx, prod, findings);
}

fn check_udev_no_world_writable_w30(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let active_lines: String = ctx
        .raw
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n");
    if active_lines.contains("MODE=\"0666\"")
        || active_lines.contains("MODE=\"0777\"")
        || active_lines.contains("MODE=\"666\"")
        || active_lines.contains("MODE=\"777\"")
    {
        findings.push(make_finding(
            "UDEV-ZERO-WORLD-WRITABLE-DEVICE-MODE-001",
            Severity::Critical,
            format!(
                "{} configures world-writable MODE=\"0666\"/\"0777\" device node; use GROUP=\"plugdev\", MODE=\"0660\"",
                ctx.norm
            ),
            ctx.file.to_path_buf(),
            1,
        ));
    }
    let has_world_read_usb_hid = ctx
        .raw
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .any(|line| {
            (line.contains("hidraw") || line.contains("usb_device"))
                && (line.contains("MODE=\"0664\"") || line.contains("MODE=\"664\""))
        });
    if has_world_read_usb_hid {
        findings.push(make_finding(
            "UDEV-ZERO-WORLD-WRITABLE-DEVICE-MODE-001",
            Severity::High,
            format!(
                "{} configures world-readable MODE=\"0664\" on raw USB/HID device; tighten to MODE=\"0660\"",
                ctx.norm
            ),
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_udev_sync_trigger_w30(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    for span in extract_all_rust_fn_spans(prod, None, "sync_live_udev_rules") {
        if !span.contains("\"trigger\"") || !span.contains("\"--action=change\"") {
            findings.push(make_finding(
                "UDEV-ZERO-WORLD-WRITABLE-DEVICE-MODE-001",
                Severity::High,
                "sync_live_udev_rules must run bounded `udevadm trigger --action=change` after reloading rules so existing device node permissions converge",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_crypto_http_wire_and_capsule_w30(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for (fn_name, body) in iter_rust_fn_spans(prod) {
        let extracts_secret_json = body.contains("\"access_token\"")
            || body.contains("\"accessToken\"")
            || body.contains("\"plaintext\"")
            || body.contains("\"Plaintext\"")
            || body.contains("\"share\"")
            || (body.contains("\"value\"")
                && (fn_name.contains("kv")
                    || fn_name.contains("dek")
                    || fn_name.contains("unwrap")
                    || body.contains("Zeroizing<Vec<u8>>")
                    || body.contains("secret")));
        let parses_json_from_text = body.contains("serde_json::from_str");
        let unzeroized_secret_json = body.contains("read_bounded_json(")
            || (body.contains("read_bounded_text(") && parses_json_from_text);
        if extracts_secret_json && unzeroized_secret_json {
            findings.push(make_finding(
                "CRYPTO-HTTP-SECRET-WIRE-ZEROIZE-001",
                Severity::High,
                format!(
                    "{fn_name} parses HTTP secret/token/DEK JSON via non-zeroizing read_bounded_json/read_bounded_text; migrate to read_secret_bounded_json_zeroizing"
                ),
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    if prod.contains("struct CapsuleEntry")
        && (!prod.contains("impl Drop for CapsuleEntry") || !prod.contains(".zeroize()"))
    {
        findings.push(make_finding(
            "CRYPTO-HTTP-SECRET-WIRE-ZEROIZE-001",
            Severity::High,
            "CapsuleEntry must implement Drop with data_b64.zeroize() so Base64 cold-capsule secrets are scrubbed",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    for span in extract_all_rust_fn_spans(prod, None, "collect_entries_from_specs") {
        if span.contains("fs::read(") {
            findings.push(make_finding(
                "CRYPTO-HTTP-SECRET-WIRE-ZEROIZE-001",
                Severity::High,
                "collect_entries_from_specs must read secret files via ops::read_secret_bytes_zeroizing rather than fs::read",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_subproc_ops_and_dr_bounded_w30(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for (fn_name, body) in iter_rust_fn_spans(prod) {
        let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect();
        if (compact.contains("Command::new(\"udevadm\")")
            || compact.contains("Command::new(\"lsusb\")"))
            && !compact.contains("\"timeout\"")
        {
            findings.push(make_finding(
                "SUBPROC-CRITICAL-OPS-AND-DR-BOUNDED-001",
                Severity::High,
                format!(
                    "{fn_name} invokes udevadm/lsusb via untimed Command::new instead of daemon::run_cmd_bounded"
                ),
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    if ctx.norm.ends_with("dr/helpers.rs") || ctx.norm.contains("relocated/w30/dr_helpers") {
        for fn_name in [
            "run_cmd_checked",
            "run_tar_allow_changed",
            "backup_roundcube_sqlite",
            "backup_entity_postgres_physical_basebackups",
        ] {
            for span in extract_all_rust_fn_spans(prod, None, fn_name) {
                let compact: String = span.chars().filter(|c| !c.is_whitespace()).collect();
                if compact.contains("Command::new(program)")
                    || compact.contains("Command::new(\"tar\")")
                    || compact.contains("Command::new(\"docker\")")
                    || compact.contains("Command::new(\"k3s\")")
                {
                    findings.push(make_finding(
                        "SUBPROC-CRITICAL-OPS-AND-DR-BOUNDED-001",
                        Severity::High,
                        format!(
                            "dr/helpers::{fn_name} must execute subprocesses with explicit timeout bounds"
                        ),
                        ctx.file.to_path_buf(),
                        1,
                    ));
                    break;
                }
            }
        }
    }

    if ctx.norm.ends_with("ops/verify_cli.rs") || ctx.norm.contains("relocated/w30/verify_cli") {
        for (fn_name, body) in iter_rust_fn_spans(prod) {
            let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect();
            if compact.contains("Command::new(") {
                findings.push(make_finding(
                    "SUBPROC-CRITICAL-OPS-AND-DR-BOUNDED-001",
                    Severity::High,
                    format!(
                        "{fn_name} in ops/verify_cli.rs must use daemon::run_cmd_bounded rather than untimed Command::new"
                    ),
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_pitr_wal_stage_and_guard_w30(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for span in extract_all_rust_fn_spans(prod, None, "run_pitr_sandbox") {
        let has_wal_0700 = span.contains("pitr_wal")
            && span.contains("wal_dec_tmp")
            && span.contains("0o700")
            && (span.contains("[&pitr_data, &pitr_wal, &wal_dec_tmp]")
                || span.contains("set_permissions(&pitr_wal"));
        let has_raii_guard =
            span.contains("PitrContainerGuard") || span.contains("ChaosContainerGuard");
        let compact: String = span.chars().filter(|c| !c.is_whitespace()).collect();
        let raw_docker = compact.contains("Command::new(\"docker\")");
        if !has_wal_0700 || !has_raii_guard || raw_docker {
            findings.push(make_finding(
                "DR-PITR-WAL-STAGE-0700-AND-RAII-GUARD-001",
                Severity::High,
                "run_pitr_sandbox must enforce explicit 0o700 on pitr_wal/wal_dec_tmp, use RAII PitrContainerGuard, and bound docker rm via run_cmd_bounded",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for span in extract_all_rust_fn_spans(prod, None, "verify_pitr_container") {
        let compact: String = span.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.contains("Command::new(\"docker\")") {
            findings.push(make_finding(
                "DR-PITR-WAL-STAGE-0700-AND-RAII-GUARD-001",
                Severity::High,
                "verify_pitr_container must bound docker exec probes via daemon::run_cmd_bounded",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn w30_rules_detect_udev_0666_http_wire_unzeroized_untimed_subproc_and_pitr_stage() {
        let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        let bad_udev = crate::boundary_rules::scan_file_boundaries(
            Path::new("."),
            Path::new("infra/udev/99-flipper-presence.rules"),
            "KERNEL==\"hidraw*\", MODE=\"0666\"\n",
            &srv_pallets,
        );
        assert!(bad_udev
            .iter()
            .any(|f| f.rule_code == "UDEV-ZERO-WORLD-WRITABLE-DEVICE-MODE-001"));

        let bad_wire = crate::boundary_rules::scan_file_boundaries(
            Path::new("."),
            Path::new("relocated/w30/vault_unseal.rs"),
            "async fn try_hybrid_unseal() { let s = read_bounded_text(r, 1024).await.unwrap(); let v: Value = serde_json::from_str(&s).unwrap(); let _ = v[\"share\"].as_str(); }\n",
            &srv_pallets,
        );
        assert!(bad_wire
            .iter()
            .any(|f| f.rule_code == "CRYPTO-HTTP-SECRET-WIRE-ZEROIZE-001"));

        let bad_subproc = crate::boundary_rules::scan_file_boundaries(
            Path::new("."),
            Path::new("relocated/w30/flipper.rs"),
            "fn read_id() { let _ = Command::new(\"udevadm\").arg(\"info\").output(); }\n",
            &srv_pallets,
        );
        assert!(bad_subproc
            .iter()
            .any(|f| f.rule_code == "SUBPROC-CRITICAL-OPS-AND-DR-BOUNDED-001"));

        let bad_pitr = crate::boundary_rules::scan_file_boundaries(
            Path::new("."),
            Path::new("relocated/w30/pitr.rs"),
            "pub fn run_pitr_sandbox() { let pitr_wal = s.join(\"pitr_wal\"); let _ = Command::new(\"docker\").arg(\"rm\").output(); }\n",
            &srv_pallets,
        );
        assert!(bad_pitr
            .iter()
            .any(|f| f.rule_code == "DR-PITR-WAL-STAGE-0700-AND-RAII-GUARD-001"));

        if let Some(ctx) = RoundScanCtx::new(
            Path::new("relocated/w30/dr_helpers.rs"),
            "relocated/w30/dr_helpers.rs",
            "pub fn run_cmd_checked(program: &str, args: &[&str], label: &str) { let _ = Command::new(program).args(args).output(); }\n",
            &srv_pallets,
        ) {
            let mut out = Vec::new();
            check_srv_w30_rules(&ctx, &mut out);
            assert!(out
                .iter()
                .any(|f| f.rule_code == "SUBPROC-CRITICAL-OPS-AND-DR-BOUNDED-001"));
        }
    }
}
