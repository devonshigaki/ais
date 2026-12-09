use super::{extract_all_rust_fn_spans, iter_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_srv_w24_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::SovereignSrv) {
        return;
    }
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
    {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if prod.contains("File::create(") {
        findings.push(make_finding(
            "FS-ZERO-FILE-CREATE-MODE-EXPLICIT-001",
            Severity::High,
            "Production Rust must use OpenOptions with explicit mode(0o600/0o644) or atomic_write_file instead of File::create(",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    for (fn_name, body) in iter_rust_fn_spans(prod) {
        if body.contains("File::from_raw_fd(") {
            let ok = body.contains("fd < 3")
                && body.contains("libc::fstat")
                && body.contains("F_GETFL")
                && body.contains("ManuallyDrop")
                && (body.contains("with_capacity")
                    || body.contains("read_secret_reader_zeroizing"));
            if !ok {
                findings.push(make_finding(
                    "CRYPTO-FD-ATTEST-AND-NETNS-ZEROIZE-001",
                    Severity::Critical,
                    format!("{fn_name} uses File::from_raw_fd without fd>=3, fstat, F_GETFL, ManuallyDrop, and pre-allocated Zeroizing buffer"),
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        if (fn_name == "http_request_in_pod_netns"
            || fn_name == "http_request_in_pod_netns_zeroizing")
            && body.contains("std::thread::spawn")
            && body.contains("b.to_vec()")
            && !body.contains("Zeroizing::new(b.to_vec())")
        {
            findings.push(make_finding(
                "CRYPTO-FD-ATTEST-AND-NETNS-ZEROIZE-001",
                Severity::High,
                "Pod netns HTTP worker must wrap cross-thread request body inside Zeroizing::new(b.to_vec())",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for span in extract_all_rust_fn_spans(prod, None, "write_ebpf_prom_metrics") {
        if span.contains("shigaki_systemd_slice_oom_kill_total")
            && !(span.contains("# TYPE {metric} counter")
                || span.contains("# TYPE shigaki_systemd_slice_oom_kill_total counter"))
        {
            findings.push(make_finding(
                "PROM-OPENMETRICS-NO-INTERLEAVED-FAMILIES-001",
                Severity::Medium,
                "write_ebpf_prom_metrics must emit non-interleaved # HELP and # TYPE ... counter headers for slice *_total families",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for span in extract_all_rust_fn_spans(prod, None, "export_ai_prom_and_state") {
        if span.contains("shigaki_ai_gpu_vram_mib") && span.contains("shigaki_ai_gpu_temp_c") {
            let v_pos = span.find("shigaki_ai_gpu_vram_mib{{");
            let t_pos = span.find("shigaki_ai_gpu_temp_c{{");
            let t_hdr = span.find("# TYPE shigaki_ai_gpu_temp_c");
            if matches!((v_pos, t_hdr, t_pos), (Some(v), Some(th), Some(t)) if !(v < th && th < t))
            {
                findings.push(make_finding(
                    "PROM-OPENMETRICS-NO-INTERLEAVED-FAMILIES-001",
                    Severity::Medium,
                    "export_ai_prom_and_state must group shigaki_ai_gpu_vram_mib and shigaki_ai_gpu_temp_c contiguously without interleaving",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    for fn_name in ["export_pg_health_prom", "backup_postgres"] {
        for span in extract_all_rust_fn_spans(prod, None, fn_name) {
            if span.contains("Command::new(\"k3s\")") && span.contains("\"exec\"") {
                findings.push(make_finding(
                    "SRV-WAL-DR-KUBECTL-EXEC-TIMEOUT-001",
                    Severity::High,
                    format!("{fn_name} must wrap k3s kubectl exec in timeout -k to prevent hung SPDY streams"),
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    for span in extract_all_rust_fn_spans(prod, None, "gzip_file") {
        if span.contains("for _ in 0..") {
            findings.push(make_finding(
                "FS-GZIP-NO-SILENT-TRUNCATION-001",
                Severity::High,
                "gzip_file must stream to n == 0 EOF with explicit Err cap instead of fixed-iteration truncation",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}
