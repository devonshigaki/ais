use super::{extract_all_rust_fn_spans, iter_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_srv_w25_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::SovereignSrv) {
        return;
    }
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
    {
        return;
    }
    if ctx.norm.ends_with("99-apc-ups.rules") && !ctx.raw.contains("ENV{DEVTYPE}==\"usb_device\"") {
        findings.push(make_finding(
            "SRV-UDEV-PARITY-AND-NUT-RESTART-001",
            Severity::High,
            "99-apc-ups.rules must scope USB add/change rules to ENV{DEVTYPE}==\"usb_device\" to avoid redundant per-interface triggers",
            ctx.file.to_path_buf(),
            1,
        ));
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if prod.contains("fs::write(") {
        findings.push(make_finding(
            "FS-PROD-ZERO-RAW-FS-WRITE-001",
            Severity::High,
            "Production Rust must use atomic_write_file or explicit-mode OpenOptions instead of raw fs::write(",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    let compact: String = prod.chars().filter(|c| !c.is_whitespace()).collect();
    let ignored_timeout = compact.contains("let_=stream.set_read_timeout(")
        || compact.contains("let_=stream.set_write_timeout(")
        || compact.contains("let_=sock.set_read_timeout(")
        || compact.contains("let_=sock.set_write_timeout(");
    let uncapped_readline = (compact.contains("BufReader::new(stream)")
        || compact.contains("BufReader::new(&stream)"))
        && compact.contains(".read_line(")
        && !compact.contains(".take(");
    if ignored_timeout || uncapped_readline {
        findings.push(make_finding(
            "NET-TCP-SYNC-CHECKED-TIMEOUT-AND-CAP-001",
            Severity::High,
            "Sync TcpStream clients must check set_read_timeout/set_write_timeout Results and bound BufReader with .take(cap)",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    for span in extract_all_rust_fn_spans(prod, None, "shed_load") {
        let pos_k8s = span.find("\"freshcredit-beta-web\"");
        let pos_llm = span.find("unload_burst_models");
        let direct_cmd = span.contains("std::process::Command::new");
        if direct_cmd || matches!((pos_k8s, pos_llm), (Some(k), Some(l)) if k < l) {
            findings.push(make_finding(
                "PSI-ASYNC-SHEDDER-NO-BLOCKING-CMD-INVERSION-001",
                Severity::High,
                "psi::shed_load must unload/stop burst LLM consumers before K8s scaling and offload blocking commands via spawn_blocking + run_cmd_bounded",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for span in extract_all_rust_fn_spans(prod, None, "check_systemd_and_udev_parity") {
        if span.contains("infra/udev") && !span.contains("read_dir") {
            findings.push(make_finding(
                "SRV-UDEV-PARITY-AND-NUT-RESTART-001",
                Severity::Medium,
                "check_systemd_and_udev_parity must dynamically scan all .rules files in infra/udev via read_dir",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for span in extract_all_rust_fn_spans(prod, None, "check_baton_and_node_exporter") {
        if span.contains("/var/lib/prometheus/node-exporter")
            && !span.contains("validate_openmetrics_exposition")
        {
            findings.push(make_finding(
                "PROM-COMMON-VALIDATOR-WIRED-001",
                Severity::Medium,
                "check_baton_and_node_exporter must validate all node-exporter .prom textfiles via validate_openmetrics_exposition",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    let _ = iter_rust_fn_spans;
}
