use super::{extract_all_rust_fn_spans, iter_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_srv_w36_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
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

    let is_srv_crates = ctx.norm.contains("crates/shigaki-srv/src/")
        || ctx.norm.contains("crates/shigaki-gcp-promoter/src/")
        || ctx.norm.contains("crates/shigaki-srv-common/src/")
        || ctx.norm.contains("relocated/w36/");
    if !is_srv_crates {
        return;
    }

    check_stage_dir_atomic_0700_w36(ctx, prod, findings);
    check_fd_attest_and_sha256_ssot_w36(ctx, prod, findings);
    check_steward_canonical_dedup_and_short_iso_w36(ctx, prod, findings);
    check_reqwest_universal_without_url_w36(ctx, prod, findings);
}

fn check_stage_dir_atomic_0700_w36(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if ctx.norm.ends_with("shigv2.rs") && prod.contains("struct ScopedStageDir") {
        if !prod.contains("builder.mode(0o700)") || !prod.contains("symlink_metadata") {
            findings.push(make_finding(
                "FS-STAGE-DIR-ATOMIC-0700-NO-CREATE-DIR-ALL-001",
                Severity::High,
                "ScopedStageDir must create 0o700 staging directories atomically via DirBuilderExt::mode(0o700) + symlink_metadata check",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        return;
    }

    if ctx.norm.ends_with("timers/wal_stream.rs")
        || ctx.norm.contains("relocated/w36/wal_stream.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "run_wal_stream") {
            if span.contains("/dev/shm/wal_stream_") || !span.contains("ScopedStageDir::create_shm")
            {
                findings.push(make_finding(
                    "FS-STAGE-DIR-ATOMIC-0700-NO-CREATE-DIR-ALL-001",
                    Severity::High,
                    "run_wal_stream must stage plaintext DBs inside exclusive CSPRNG 0700 ScopedStageDir::create_shm rather than predictable /dev/shm/wal_stream_<pid>",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if ctx.norm.ends_with("dr/mod.rs") || ctx.norm.contains("relocated/w36/dr_mod.rs") {
        if prod.contains("struct RamStageGuard") && !prod.contains("ScopedStageDir") {
            findings.push(make_finding(
                "FS-STAGE-DIR-ATOMIC-0700-NO-CREATE-DIR-ALL-001",
                Severity::High,
                "RamStageGuard must wrap shigaki_srv_common::shigv2::ScopedStageDir instead of create_dir_all",
                ctx.file.to_path_buf(),
                1,
            ));
        } else {
            for span in extract_all_rust_fn_spans(prod, Some("RamStageGuard"), "create") {
                if span.contains("create_dir_all(") || !span.contains("ScopedStageDir") {
                    findings.push(make_finding(
                        "FS-STAGE-DIR-ATOMIC-0700-NO-CREATE-DIR-ALL-001",
                        Severity::High,
                        "RamStageGuard::create must delegate to ScopedStageDir rather than create_dir_all",
                        ctx.file.to_path_buf(),
                        1,
                    ));
                    break;
                }
            }
        }
    }

    if (ctx.norm.ends_with("shigaki-gcp-promoter/src/lib.rs")
        || ctx.norm.contains("relocated/w36/promoter_lib.rs"))
        && prod.contains("struct ScopedTempDir")
        && prod.contains("create_dir_all(")
    {
        findings.push(make_finding(
            "FS-STAGE-DIR-ATOMIC-0700-NO-CREATE-DIR-ALL-001",
            Severity::High,
            "shigaki-gcp-promoter must re-export ScopedStageDir as ScopedTempDir instead of duplicating create_dir_all",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}
fn check_fd_attest_and_sha256_ssot_w36(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if (ctx.norm.ends_with("ops/mod.rs") || ctx.norm.contains("relocated/w36/ops_mod.rs"))
        && (prod.contains("fn read_secret_fd_zeroizing(")
            || !prod.contains("shigaki_srv_common::shigv2::read_secret_fd_zeroizing"))
    {
        findings.push(make_finding(
            "CLEAN-SEP-FD-ATTEST-AND-SHA256-COMMON-SSOT-001",
            Severity::High,
            "ops/mod.rs must re-export shigaki_srv_common::shigv2::read_secret_fd_zeroizing instead of duplicating unsafe File::from_raw_fd attestation",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    if (ctx.norm.ends_with("telemetry_sink.rs") || ctx.norm.ends_with("verify/parity.rs"))
        && prod.contains("Sha256::digest")
    {
        findings.push(make_finding(
            "CLEAN-SEP-FD-ATTEST-AND-SHA256-COMMON-SSOT-001",
            Severity::High,
            format!(
                "{} must call shigaki_srv_common::shigv2::sha256_hex instead of duplicating Sha256::digest hex formatting",
                ctx.norm
            ),
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_steward_canonical_dedup_and_short_iso_w36(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if ctx.norm.ends_with("ops/alerts.rs") || ctx.norm.contains("relocated/w36/alerts.rs") {
        for fn_name in ["handle_alert_conn", "collect_steward_triage_payload"] {
            for span in extract_all_rust_fn_spans(prod, None, fn_name) {
                let compact: String = span.chars().filter(|c| !c.is_whitespace()).collect();
                if compact.contains("\"-o\",\"cat\"")
                    || (compact.contains("\"journalctl\"")
                        && !compact.contains("summarize_journal_errors"))
                {
                    findings.push(make_finding(
                        "STEWARD-ALERT-CANONICAL-DEDUP-AND-SHORT-ISO-001",
                        Severity::High,
                        "ops/alerts.rs must run journalctl -o short-iso and deduplicate via steward::summarize_journal_errors",
                        ctx.file.to_path_buf(),
                        1,
                    ));
                    return;
                }
            }
        }
    }

    if ctx.norm.ends_with("ops/steward.rs") || ctx.norm.contains("relocated/w36/steward.rs") {
        for span in extract_all_rust_fn_spans(prod, None, "record_steward_event") {
            if !span.contains("canonicalize_steward_event_fingerprint")
                || !span.contains("check_and_mark_steward_event_dedup")
                || !span.contains(".steward_event.lock")
                || !span.contains("acquire_steward_event_lock(")
            {
                findings.push(make_finding(
                    "STEWARD-ALERT-CANONICAL-DEDUP-AND-SHORT-ISO-001",
                    Severity::High,
                    "record_steward_event must lock .steward_event.lock and deduplicate via canonicalize_steward_event_fingerprint + check_and_mark_steward_event_dedup",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if ctx.norm.ends_with("daemon.rs") || ctx.norm.contains("relocated/w36/daemon.rs") {
        for span in extract_all_rust_fn_spans(prod, None, "run_server_sync") {
            if !span.contains("load_persisted_active_incidents")
                || !span.contains("save_persisted_active_incidents")
            {
                findings.push(make_finding(
                    "STEWARD-ALERT-CANONICAL-DEDUP-AND-SHORT-ISO-001",
                    Severity::High,
                    "run_server_sync must persist active_incidents across restarts via load_persisted_active_incidents / save_persisted_active_incidents",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_reqwest_universal_without_url_w36(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for (fn_name, body) in iter_rust_fn_spans(prod) {
        let mut pos = 0usize;
        while let Some(rel) = body[pos..].find(".send()") {
            let start = pos + rel;
            let next_send = body[start + 7..]
                .find(".send()")
                .map(|o| start + 7 + o)
                .unwrap_or(body.len());
            let seg = &body[start..next_send];
            if !seg.contains("without_url()") {
                let short = &seg[..seg.len().min(320)];
                let has_wildcard_err = seg.contains("Err(_) =>") || seg.contains("Err(_)=>");
                let formats_send_err = short.contains("map_err(|e|")
                    || (!has_wildcard_err
                        && (seg.contains("Err(e) =>") || seg.contains("Err(e)=>")));
                if formats_send_err && (seg.contains("{e}") || seg.contains("e.to_string()")) {
                    findings.push(make_finding(
                        "REQWEST-UNIVERSAL-SRV-WITHOUT-URL-001",
                        Severity::High,
                        format!(
                            "{fn_name} in {} formats reqwest::Error without stripping URL/query secrets via e.without_url()",
                            ctx.norm
                        ),
                        ctx.file.to_path_buf(),
                        1,
                    ));
                    return;
                }
            }
            pos = start + 7;
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn w36_rules_catch_stage_dir_fd_sha256_steward_dedup_and_reqwest_url_leaks() {
        let pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);

        let mut stage_bad = Vec::new();
        let stage_ctx = RoundScanCtx::new(
            Path::new("crates/shigaki-srv/src/dr/mod.rs"),
            "crates/shigaki-srv/src/dr/mod.rs",
            "pub struct RamStageGuard(pub PathBuf);\nimpl RamStageGuard { pub fn create(p: &str) { let _ = fs::create_dir_all(\"/dev/shm/x\"); } }\n",
            &pallets,
        )
        .unwrap();
        check_srv_w36_rules(&stage_ctx, &mut stage_bad);
        assert!(stage_bad
            .iter()
            .any(|f| f.rule_code == "FS-STAGE-DIR-ATOMIC-0700-NO-CREATE-DIR-ALL-001"));

        let mut fd_bad = Vec::new();
        let fd_ctx = RoundScanCtx::new(
            Path::new("crates/shigaki-srv/src/ops/mod.rs"),
            "crates/shigaki-srv/src/ops/mod.rs",
            "pub(crate) fn read_secret_fd_zeroizing(fd: i32, _m: usize) -> Result<String, String> { Ok(fd.to_string()) }\n",
            &pallets,
        )
        .unwrap();
        check_srv_w36_rules(&fd_ctx, &mut fd_bad);
        assert!(fd_bad
            .iter()
            .any(|f| f.rule_code == "CLEAN-SEP-FD-ATTEST-AND-SHA256-COMMON-SSOT-001"));

        let mut steward_bad = Vec::new();
        let steward_ctx = RoundScanCtx::new(
            Path::new("crates/shigaki-srv/src/ops/alerts.rs"),
            "crates/shigaki-srv/src/ops/alerts.rs",
            "async fn handle_alert_conn() { let _ = run_cmd_bounded(\"journalctl\", &[\"-o\", \"cat\"], 10); }\n",
            &pallets,
        )
        .unwrap();
        check_srv_w36_rules(&steward_ctx, &mut steward_bad);
        assert!(steward_bad
            .iter()
            .any(|f| f.rule_code == "STEWARD-ALERT-CANONICAL-DEDUP-AND-SHORT-ISO-001"));

        let mut url_bad = Vec::new();
        let url_ctx = RoundScanCtx::new(
            Path::new("crates/shigaki-srv/src/timers/wal_stream.rs"),
            "crates/shigaki-srv/src/timers/wal_stream.rs",
            "async fn up(c: &reqwest::Client) -> Result<(), String> {\n let _ = c.post(\"https://x\").send().await.map_err(|e| format!(\"err: {e}\"))?;\n Ok(())\n}\n",
            &pallets,
        )
        .unwrap();
        check_srv_w36_rules(&url_ctx, &mut url_bad);
        assert!(url_bad
            .iter()
            .any(|f| f.rule_code == "REQWEST-UNIVERSAL-SRV-WITHOUT-URL-001"));
    }
}
