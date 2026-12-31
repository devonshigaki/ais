use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w148_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/")
        || ctx.norm.contains("node_modules/")
        || ctx.norm.contains("/tests/")
        || ctx.norm.ends_with("_tests.rs")
        || ctx.norm.ends_with("_test.rs")
        || ctx.norm.contains("/fixtures/")
    {
        return;
    }
    if ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core) {
        check_w148_srv(ctx, findings);
    }
    if ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core) {
        if let Some(prod) = ctx.rust_prod.as_deref() {
            check_w148_agents(ctx, prod, findings);
        }
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, code: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_w148_srv(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if (ctx
        .norm
        .ends_with("infra/udev/60-storage-optimization.rules")
        || ctx.norm.contains("w148/60-storage-optimization.rules"))
        && ctx.raw.lines().any(|l| {
            let t = l.trim();
            !t.starts_with('#') && t.contains("ST3000DM001")
        })
    {
        emit(
            ctx,
            findings,
            "SRV-NO-RETIRED-ST3000DM001-REFS-W148-006",
            Severity::High,
            "60-storage-optimization.rules must not reference retired pulled ST3000DM001",
        );
    }
    if (ctx.norm.ends_with("infra/systemd/sovereign-autocode.timer")
        || ctx.norm.contains("w148/sovereign-autocode.timer"))
        && ctx.raw.contains("OnUnitInactiveSec=90s")
    {
        emit(
            ctx,
            findings,
            "AUTOCODE-FAST-TIMER-W148-001",
            Severity::Medium,
            "sovereign-autocode.timer must use <=15s OnUnitInactiveSec instead of 90s idle sleep",
        );
    }
}

fn check_w148_agents(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("crates/agent-loop/src/sensors.rs")
        || ctx.norm.contains("w148/sensors.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "evaluate_codebase_inactivity") {
            if !span.contains("is_autocode_commit") {
                emit(
                    ctx,
                    findings,
                    "AUTOCODE-NO-SELF-COMMIT-INACTIVITY-LOCKOUT-W148-001",
                    Severity::High,
                    "evaluate_codebase_inactivity must exclude autocode commits via is_autocode_commit",
                );
                break;
            }
        }
    }
    if ctx.norm.ends_with("crates/agent-loop/src/main.rs")
        || ctx.norm.contains("w148/agent_loop_main.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "collect_mac_idle_snapshot") {
            if span.contains("is_repo_dirty_or_recent_fast(&p, 1800") {
                emit(
                    ctx,
                    findings,
                    "MAC-PRESENCE-PER-REPO-CODING-GATE-W148-002",
                    Severity::High,
                    "collect_mac_idle_snapshot must not freeze clean repos for 1800s post-commit",
                );
                break;
            }
        }
    }
    if ctx.norm.ends_with("crates/agent-loop/src/autocode.rs")
        || ctx.norm.contains("w148/autocode.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "measure_parity_and_capture") {
            if !span.contains("COMPILE_SEMAPHORE") {
                emit(
                    ctx,
                    findings,
                    "AUTOCODE-COMPILE-SEMAPHORE-W148-003",
                    Severity::High,
                    "measure_parity_and_capture must serialize cargo/ais checks via COMPILE_SEMAPHORE",
                );
                break;
            }
        }
    }
    check_w148_agents_crm_and_media(ctx, prod, findings);
}

fn check_w148_agents_crm_and_media(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if ctx.norm.ends_with("crates/agent-mcp/src/crm_analytics.rs")
        || ctx.norm.contains("w148/crm_analytics.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "score_company_stage_a") {
            if span.contains("FreshcreditCom") {
                if let Some((_, tail)) = span.split_once("FreshcreditCom") {
                    let fc_arm = tail.split("FreshcreditOrg").next().unwrap_or(tail);
                    if fc_arm.contains("\"software\"") {
                        emit(
                            ctx,
                            findings,
                            "CRM-STRICT-ICP-AND-COUNSEL-FIREWALL-W148-004",
                            Severity::High,
                            "score_company_stage_a must not qualify FreshcreditCom lending ICP on generic 'software'",
                        );
                        break;
                    }
                }
            }
        }
        for span in extract_all_rust_fn_spans(prod, None, "classify_lead_cohort") {
            if !span.contains("NonIcp") || !span.contains("is_protected_counsel_or_vendor_domain") {
                emit(
                    ctx,
                    findings,
                    "CRM-STRICT-ICP-AND-COUNSEL-FIREWALL-W148-004",
                    Severity::High,
                    "classify_lead_cohort must isolate NonIcp and protected counsel/vendor domains",
                );
                break;
            }
        }
    }
    if ctx.norm.ends_with("crates/agent-mcp/src/satellites.rs")
        || ctx.norm.contains("w148/satellites.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "fetch_existing_crm_task_keys") {
            if span.contains("for _page in 0..40") || !span.contains("title%5Blike%5D") {
                emit(
                    ctx,
                    findings,
                    "CRM-TASKS-FILTERED-NO-UNBOUNDED-SCAN-W148-005",
                    Severity::High,
                    "fetch_existing_crm_task_keys must filter /rest/tasks server-side instead of 40-page table scans",
                );
                break;
            }
        }
    }
    if ctx.norm.ends_with("crates/agent-service/src/scheduler.rs")
        || ctx.norm.contains("w148/scheduler.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "run_always_on_entity_maintenance") {
            if !span.contains("run_media_orphan_gc_if_due") {
                emit(
                    ctx,
                    findings,
                    "AGENT-MEDIA-ORPHAN-RETENTION-GC-W148-007",
                    Severity::Medium,
                    "run_always_on_entity_maintenance must invoke run_media_orphan_gc_if_due",
                );
                break;
            }
        }
    }
}
