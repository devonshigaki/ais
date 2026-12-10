use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_srv_w34_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::SovereignSrv) {
        return;
    }
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
    {
        return;
    }

    if ctx.norm.ends_with(".yaml") || ctx.norm.ends_with(".yml") {
        check_gov_prom_rule_w34(ctx, findings);
        return;
    }
    if ctx.norm.ends_with(".timer") {
        check_gsd_timer_phase_w34(ctx, findings);
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    let is_srv_crates = ctx.norm.contains("crates/shigaki-srv/src/")
        || ctx.norm.contains("crates/shigaki-gcp-promoter/src/")
        || ctx.norm.contains("crates/shigaki-srv-common/src/")
        || ctx.norm.contains("relocated/w34/");
    if !is_srv_crates {
        return;
    }

    check_gov_state_contract_and_per_lane_slew_w34(ctx, prod, findings);
    check_common_primitives_ssot_w34(ctx, prod, findings);
    check_no_derive_debug_on_zeroizing_struct_w34(ctx, prod, findings);
    check_dr_bearer_total_cmp_w34(ctx, prod, findings);
}

fn check_gov_prom_rule_w34(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.norm.ends_with("09-prometheus.yaml") && !ctx.norm.contains("relocated/w34/") {
        return;
    }
    if !ctx.raw.contains("VaultSealed") && !ctx.raw.contains("GpuGovernorSmiWatchdogDegraded") {
        return;
    }
    if !ctx.raw.contains("GpuGovernorSmiWatchdogDegraded")
        || !ctx.raw.contains("shigaki_gpu_governor_up == 0")
        || !ctx
            .raw
            .contains("shigaki_gpu_governor_smi_consecutive_timeouts >= 3")
    {
        findings.push(make_finding(
            "GOV-STATE-JSON-CONTRACT-AND-PER-LANE-SLEW-001",
            Severity::High,
            "09-prometheus.yaml must alert via GpuGovernorSmiWatchdogDegraded on shigaki_gpu_governor_up == 0 or shigaki_gpu_governor_smi_consecutive_timeouts >= 3",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_gsd_timer_phase_w34(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.norm.contains("sovereign-ai-gsd.timer") {
        return;
    }
    if ctx.raw.contains("OnCalendar=*:00,30:00") {
        findings.push(make_finding(
            "CRYPTO-DR-CREDS-BEARER-TOTAL-CMP-AND-GSD-PHASE-001",
            Severity::High,
            "sovereign-ai-gsd.timer must not align with the *:00,30:00 half-hour CPU PSI herd; shift phase (e.g., *:12,42:00)",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}
fn strip_rust_comments_and_ws(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        let ch = src[i..].chars().next().unwrap_or('\0');
        if !ch.is_whitespace() {
            out.push(ch);
        }
        i += ch.len_utf8();
    }
    out
}

fn check_gov_state_contract_and_per_lane_slew_w34(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    for span in extract_all_rust_fn_spans(prod, None, "is_host_governor_or_slots_busy") {
        if !span.contains("governor_state_json_is_busy")
            || span.contains("g_val[\"active_tickets\"].as_array()")
        {
            findings.push(make_finding(
                "GOV-STATE-JSON-CONTRACT-AND-PER-LANE-SLEW-001",
                Severity::High,
                "is_host_governor_or_slots_busy must inspect numeric active_tickets + active_heavy_owner via governor_state_json_is_busy",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for span in extract_all_rust_fn_spans(prod, None, "governor_state_json_is_busy") {
        if !span.contains(".as_u64()") || !span.contains("active_heavy_owner") {
            findings.push(make_finding(
                "GOV-STATE-JSON-CONTRACT-AND-PER-LANE-SLEW-001",
                Severity::High,
                "governor_state_json_is_busy must decode numeric active_tickets via .as_u64() and check active_heavy_owner",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for span in extract_all_rust_fn_spans(prod, None, "current_thermal_mode_for_lane") {
        if !span.contains("max_delta_5m_c_for_lane") {
            findings.push(make_finding(
                "GOV-STATE-JSON-CONTRACT-AND-PER-LANE-SLEW-001",
                Severity::High,
                "current_thermal_mode_for_lane must compute per-lane slew via max_delta_5m_c_for_lane rather than cross-GPU max",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for span in extract_all_rust_fn_spans(prod, None, "evaluate_kepler_thermal_state") {
        let compact = strip_rust_comments_and_ws(&span);
        if compact.contains("max_delta_5m_c>=8.0")
            && !compact.contains("max_temp_c>=48.0&&max_delta_5m_c>=8.0")
        {
            findings.push(make_finding(
                "GOV-STATE-JSON-CONTRACT-AND-PER-LANE-SLEW-001",
                Severity::High,
                "evaluate_kepler_thermal_state must gate max_delta_5m_c >= 8.0 on warm-die floor (max_temp_c >= 48.0) so cold P8->P0 wakeups stay Nominal",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for span in extract_all_rust_fn_spans(prod, None, "try_rent_slot") {
        if span.contains("DrainAtSavepoint") && !span.contains("denials_count += 1;") {
            findings.push(make_finding(
                "GOV-STATE-JSON-CONTRACT-AND-PER-LANE-SLEW-001",
                Severity::High,
                "try_rent_slot must increment ledger denials_count on thermal/PSI DrainAtSavepoint/CriticalPreempt rejections",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for span in extract_all_rust_fn_spans(prod, None, "run_gpu_governor") {
        if !span.contains("MissedTickBehavior::Delay") {
            findings.push(make_finding(
                "GOV-STATE-JSON-CONTRACT-AND-PER-LANE-SLEW-001",
                Severity::High,
                "run_gpu_governor watchdog interval must set MissedTickBehavior::Delay",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for span in extract_all_rust_fn_spans(prod, None, "format_gpu_governor_prom") {
        if !span.contains("shigaki_gpu_governor_up")
            || !span.contains("shigaki_gpu_governor_smi_consecutive_timeouts")
            || !span.contains("shigaki_gpu_governor_rentals_total")
            || !span.contains("shigaki_gpu_governor_denials_total")
        {
            findings.push(make_finding(
                "GOV-STATE-JSON-CONTRACT-AND-PER-LANE-SLEW-001",
                Severity::High,
                "format_gpu_governor_prom must emit up, smi_consecutive_timeouts, rentals_total, and denials_total",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for span in extract_all_rust_fn_spans(prod, None, "evaluate_prom_textfile_freshness") {
        if !span.contains("shigaki_gpu_governor.prom") {
            findings.push(make_finding(
                "GOV-STATE-JSON-CONTRACT-AND-PER-LANE-SLEW-001",
                Severity::High,
                "evaluate_prom_textfile_freshness must track shigaki_gpu_governor.prom freshness (<= 900s)",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}
fn check_common_primitives_ssot_w34(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if ctx.norm.contains("crates/shigaki-srv-common/src/") {
        if ctx.norm.ends_with("security.rs")
            && (prod.contains("fn constant_time_eq_bytes")
                || prod.contains("fn constant_time_secret_eq"))
        {
            let compact: String = prod.chars().filter(|c| !c.is_whitespace()).collect();
            if !compact
                .contains("#[cfg(all(not(target_arch=\"bpf\"),feature=\"shigv2\"))]pubfnconstant_time_eq_bytes")
                || !compact
                    .contains("#[cfg(all(not(target_arch=\"bpf\"),feature=\"shigv2\"))]pubfnconstant_time_secret_eq")
            {
                findings.push(make_finding(
                    "CLEAN-SEP-COMMON-PRIMITIVES-SSOT-001",
                    Severity::High,
                    "shigaki-srv-common::security constant-time helpers must carry #[cfg(all(not(target_arch = \"bpf\"), feature = \"shigv2\"))]",
                    ctx.file.to_path_buf(),
                    1,
                ));
            }
        }
        if ctx.norm.ends_with("lib.rs") && prod.contains("fn validate_sqlite_pages") {
            let compact: String = prod.chars().filter(|c| !c.is_whitespace()).collect();
            if !compact.contains("#[cfg(not(target_arch=\"bpf\"))]pubfnvalidate_sqlite_pages") {
                findings.push(make_finding(
                    "CLEAN-SEP-COMMON-PRIMITIVES-SSOT-001",
                    Severity::High,
                    "shigaki-srv-common::validate_sqlite_pages must be gated with #[cfg(not(target_arch = \"bpf\"))]",
                    ctx.file.to_path_buf(),
                    1,
                ));
            }
        }
        return;
    }

    if ctx.norm.ends_with("timers/mod.rs") && prod.contains("fn sync_parent_dir(") {
        findings.push(make_finding(
            "CLEAN-SEP-COMMON-PRIMITIVES-SSOT-001",
            Severity::High,
            "timers/mod.rs must re-export shigaki_srv_common::shigv2::sync_parent_dir instead of duplicating it",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    if ctx.norm.ends_with("hydrate_sqld.rs") {
        for span in extract_all_rust_fn_spans(prod, None, "sync_parent_dir") {
            if !span.contains("shigaki_srv_common::shigv2::sync_parent_dir") {
                findings.push(make_finding(
                    "CLEAN-SEP-COMMON-PRIMITIVES-SSOT-001",
                    Severity::High,
                    "hydrate_sqld::sync_parent_dir must delegate to shigaki_srv_common::shigv2::sync_parent_dir",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if ctx.norm.contains("crates/shigaki-gcp-promoter/src/lib.rs")
        || ctx.norm.contains("relocated/w34/")
    {
        for span in extract_all_rust_fn_spans(prod, None, "constant_time_secret_eq") {
            if span.contains("Sha256::digest") {
                findings.push(make_finding(
                    "CLEAN-SEP-COMMON-PRIMITIVES-SSOT-001",
                    Severity::High,
                    "shigaki-gcp-promoter must re-export shigaki_srv_common::security::constant_time_secret_eq instead of duplicating it",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for span in extract_all_rust_fn_spans(prod, None, "validate_sqlite_pages") {
            if span.contains("SQLite format 3") {
                findings.push(make_finding(
                    "CLEAN-SEP-COMMON-PRIMITIVES-SSOT-001",
                    Severity::High,
                    "shigaki-gcp-promoter must re-export shigaki_srv_common::validate_sqlite_pages instead of duplicating it",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    for span in extract_all_rust_fn_spans(prod, None, "handle_http_conn") {
        if span.contains("ct_eq(") && !span.contains("constant_time_secret_eq(") {
            findings.push(make_finding(
                "CLEAN-SEP-COMMON-PRIMITIVES-SSOT-001",
                Severity::High,
                "gpu_governor::handle_http_conn must verify tokens via shigaki_srv_common::security::constant_time_secret_eq",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    if ctx.norm.ends_with("ops/alerts.rs") || ctx.norm.contains("relocated/w34/") {
        for span in extract_all_rust_fn_spans(prod, None, "constant_time_eq") {
            if span.contains("Sha256::digest")
                && !span.contains("shigaki_srv_common::security::constant_time_eq_bytes")
            {
                findings.push(make_finding(
                    "CLEAN-SEP-COMMON-PRIMITIVES-SSOT-001",
                    Severity::High,
                    "ops/alerts.rs::constant_time_eq must delegate to shigaki_srv_common::security::constant_time_eq_bytes",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}
fn check_no_derive_debug_on_zeroizing_struct_w34(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let lines: Vec<&str> = prod.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let trimmed = lines[i].trim();
        if trimmed.starts_with("#[derive(") && trimmed.contains("Debug") {
            let mut j = i + 1;
            while j < lines.len() && lines[j].trim().starts_with("#[") {
                j += 1;
            }
            if j < lines.len() {
                let decl = lines[j].trim();
                if (decl.starts_with("pub struct ") || decl.starts_with("struct "))
                    && decl.contains('{')
                {
                    let mut depth = 0i32;
                    let mut body = String::new();
                    let mut k = j;
                    while k < lines.len() {
                        body.push_str(lines[k]);
                        body.push('\n');
                        for ch in lines[k].chars() {
                            if ch == '{' {
                                depth += 1;
                            } else if ch == '}' {
                                depth -= 1;
                            }
                        }
                        if depth <= 0 {
                            break;
                        }
                        k += 1;
                    }
                    if body.contains("Zeroizing<") {
                        findings.push(make_finding(
                            "CRYPTO-NO-DERIVE-DEBUG-ON-ZEROIZING-STRUCT-001",
                            Severity::High,
                            format!(
                                "Struct in {} derives Debug while holding Zeroizing<T>; implement redacted fmt::Debug manually",
                                ctx.norm
                            ),
                            ctx.file.to_path_buf(),
                            j + 1,
                        ));
                        return;
                    }
                }
            }
        }
        i += 1;
    }

    for span in extract_all_rust_fn_spans(prod, Some("AzureDrConfig"), "from_json") {
        if !span.contains("ZeroizingJson") {
            findings.push(make_finding(
                "CRYPTO-NO-DERIVE-DEBUG-ON-ZEROIZING-STRUCT-001",
                Severity::High,
                "AzureDrConfig::from_json must parse client_secret inside ZeroizingJson",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_dr_bearer_total_cmp_w34(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    for span in extract_all_rust_fn_spans(prod, None, "upload_bytes_to_url") {
        if span.contains("gcs_token().await?.to_string()") && !span.contains("Zeroizing::new(") {
            findings.push(make_finding(
                "CRYPTO-DR-CREDS-BEARER-TOTAL-CMP-AND-GSD-PHASE-001",
                Severity::High,
                "upload_bytes_to_url must wrap the owned GCS bearer token clone in Zeroizing::new",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    if prod.contains(".partial_cmp(") {
        findings.push(make_finding(
            "CRYPTO-DR-CREDS-BEARER-TOTAL-CMP-AND-GSD-PHASE-001",
            Severity::High,
            format!(
                "{} uses partial_cmp() on float keys; use f64::total_cmp for deterministic NaN-free ordering",
                ctx.norm
            ),
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn w34_rules_catch_governor_ssot_zeroizing_debug_bearer_total_cmp_and_gsd_phase() {
        let pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);

        let mut gov_bad = Vec::new();
        let gov_ctx = RoundScanCtx::new(
            Path::new("crates/shigaki-srv/src/gpu_governor.rs"),
            "crates/shigaki-srv/src/gpu_governor.rs",
            "pub(crate) async fn is_host_governor_or_slots_busy() -> bool { if g_val[\"active_tickets\"].as_array().is_none_or(|a| !a.is_empty()) { return true; } false }\n",
            &pallets,
        )
        .unwrap();
        check_srv_w34_rules(&gov_ctx, &mut gov_bad);
        assert!(gov_bad
            .iter()
            .any(|f| f.rule_code == "GOV-STATE-JSON-CONTRACT-AND-PER-LANE-SLEW-001"));

        let mut ssot_bad = Vec::new();
        let ssot_ctx = RoundScanCtx::new(
            Path::new("crates/shigaki-srv/src/timers/mod.rs"),
            "crates/shigaki-srv/src/timers/mod.rs",
            "pub(crate) fn sync_parent_dir(p: &Path) -> std::io::Result<()> { Ok(()) }\n",
            &pallets,
        )
        .unwrap();
        check_srv_w34_rules(&ssot_ctx, &mut ssot_bad);
        assert!(ssot_bad
            .iter()
            .any(|f| f.rule_code == "CLEAN-SEP-COMMON-PRIMITIVES-SSOT-001"));

        let mut dbg_bad = Vec::new();
        let dbg_ctx = RoundScanCtx::new(
            Path::new("crates/shigaki-srv/src/dr/azure_push.rs"),
            "crates/shigaki-srv/src/dr/azure_push.rs",
            "#[derive(Clone, Debug)]\npub struct AzureDrConfig { pub client_secret: Zeroizing<String> }\n",
            &pallets,
        )
        .unwrap();
        check_srv_w34_rules(&dbg_ctx, &mut dbg_bad);
        assert!(dbg_bad
            .iter()
            .any(|f| f.rule_code == "CRYPTO-NO-DERIVE-DEBUG-ON-ZEROIZING-STRUCT-001"));

        let mut timer_bad = Vec::new();
        let timer_ctx = RoundScanCtx::new(
            Path::new("infra/systemd/sovereign-ai-gsd.timer"),
            "infra/systemd/sovereign-ai-gsd.timer",
            "[Timer]\nOnCalendar=*:00,30:00\n",
            &pallets,
        )
        .unwrap();
        check_srv_w34_rules(&timer_ctx, &mut timer_bad);
        assert!(timer_bad
            .iter()
            .any(|f| f.rule_code == "CRYPTO-DR-CREDS-BEARER-TOTAL-CMP-AND-GSD-PHASE-001"));
    }
}
