use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w164_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/")
        || ctx.norm.contains("node_modules/")
        || ctx.norm.contains("/tests/")
        || ctx.norm.ends_with("_tests.rs")
        || ctx.norm.ends_with("_test.rs")
        || ctx.norm.contains("/fixtures/")
    {
        return;
    }
    let relevant = ctx.pallets.contains(&PalletKind::SovereignSrv)
        || ctx.pallets.contains(&PalletKind::Agents)
        || ctx.pallets.contains(&PalletKind::FreshCredit)
        || ctx.pallets.contains(&PalletKind::Core);
    if !relevant {
        return;
    }
    let prod = ctx.rust_prod.as_deref().unwrap_or(ctx.raw);
    check_w164_cowork_and_fencing(ctx, prod, findings);
    check_w164_converge_cargo_and_perf(ctx, prod, findings);
}

fn check_w164_cowork_and_fencing(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("crates/agent-loop/src/main.rs")
        || ctx.norm.contains("w164/agent_loop_main.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "collect_dirty_files_for_repo") {
            if !span.contains("parse_porcelain_z_paths") || !span.contains("\"-z\"") {
                emit(
                    ctx,
                    findings,
                    "AUTOCODE-THREE-POINT-FILE-DISJOINT-MAC-FENCE-W164-001",
                    Severity::High,
                    "collect_dirty_files_for_repo must use git status --porcelain -z -uall + parse_porcelain_z_paths",
                );
                break;
            }
        }
        for span in extract_all_rust_fn_spans(prod, None, "collect_mac_idle_snapshot") {
            if span.contains("l.contains(\"git push\") && l.contains(name)")
                || !span.contains("parse_ps_etime_secs")
            {
                emit(
                    ctx,
                    findings,
                    "MAC-PRESENCE-BOUNDED-GIT-PUSH-TTL-AND-EXACT-REPO-MATCH-W164-002",
                    Severity::High,
                    "collect_mac_idle_snapshot must bound git push detection via parse_ps_etime_secs (<=120s) and exact repo token matching",
                );
                break;
            }
        }
    }
    if ctx.norm.ends_with("crates/agent-loop/src/sandbox.rs")
        || ctx.norm.contains("w164/sandbox.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "commit_and_persist") {
            if !span.contains("read_complete_mac_fence_set") {
                emit(
                    ctx,
                    findings,
                    "AUTOCODE-THREE-POINT-FILE-DISJOINT-MAC-FENCE-W164-001",
                    Severity::High,
                    "WorktreeSandbox::commit_and_persist must re-check read_complete_mac_fence_set before committing (TOCTOU gate #3)",
                );
                break;
            }
        }
    }
    if ctx.norm.ends_with("crates/agent-loop/src/autocode.rs")
        || ctx.norm.contains("w164/autocode.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "run_autocode_cycle") {
            if span.contains("is_repo_actively_coded_on_mac(")
                && !span.contains("is_repo_git_transport_active_on_mac(")
            {
                emit(
                    ctx,
                    findings,
                    "AUTOCODE-MAC-COWORK-NO-WHOLE-REPO-FREEZE-W164-003",
                    Severity::High,
                    "run_autocode_cycle must use is_repo_git_transport_active_on_mac + file-disjoint fencing instead of whole-repo edit freeze",
                );
                break;
            }
        }
    }
}

fn check_w164_converge_cargo_and_perf(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if (ctx
        .norm
        .ends_with("infra/systemd/sovereign-mac-converge.service")
        || ctx.norm.contains("w164/sovereign-mac-converge.service"))
        && (!ctx.raw.contains("SOVEREIGN_MAC_PRESENCE_PATH")
            || !ctx.raw.contains("AUTOCODE_CONVERGE_SURFACES"))
    {
        emit(
            ctx,
            findings,
            "CONVERGE-MAC-UNIT-ENV-AND-ORIGIN-CAS-SINGLE-TRUNK-W164-004",
            Severity::High,
            "sovereign-mac-converge.service must set SOVEREIGN_MAC_PRESENCE_PATH and AUTOCODE_CONVERGE_SURFACES",
        );
    }
    if ctx.norm.ends_with("crates/agent-loop/src/converge.rs")
        || ctx.norm.contains("w164/converge.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "auto_converge_single_repo") {
            if !span.contains("push_origin_cas_ff_only") {
                emit(
                    ctx,
                    findings,
                    "CONVERGE-MAC-UNIT-ENV-AND-ORIGIN-CAS-SINGLE-TRUNK-W164-004",
                    Severity::High,
                    "auto_converge_single_repo must push origin-first via push_origin_cas_ff_only before advancing local/dr-mirror",
                );
                break;
            }
        }
    }
    if ctx.norm.ends_with("crates/agent-loop/src/autocode.rs")
        || ctx.norm.contains("w164/autocode.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "apply_fast_cargo_env") {
            if !span.contains("CARGO_GC_AUTO") {
                emit(
                    ctx,
                    findings,
                    "CARGO-SANDBOX-NO-GLOBAL-GC-AUTO-AND-DECOUPLED-TEST-LOCK-W164-005",
                    Severity::High,
                    "apply_fast_cargo_env must set CARGO_GC_AUTO=false to avoid read-only registry os error 13",
                );
                break;
            }
        }
        for span in extract_all_rust_fn_spans(prod, None, "measure_parity_and_capture") {
            if !span.contains("drop(compile_permit.take())") {
                emit(
                    ctx,
                    findings,
                    "CARGO-SANDBOX-NO-GLOBAL-GC-AUTO-AND-DECOUPLED-TEST-LOCK-W164-005",
                    Severity::High,
                    "measure_parity_and_capture must release COMPILE_SEMAPHORE after --no-run compilation",
                );
                break;
            }
        }
        for span in extract_all_rust_fn_spans(prod, None, "exec_tool") {
            if span.contains("reqwest::Client::builder()") {
                emit(
                    ctx,
                    findings,
                    "HTTP-CLIENT-ONCELOCK-POOL-REUSE-NO-HOT-BUILDER-W164-006",
                    Severity::Medium,
                    "exec_tool must reuse a OnceLock reqwest::Client singleton instead of rebuilding per call",
                );
                break;
            }
        }
    }
    check_w164_pools_celery_and_ops(ctx, prod, findings);
}

fn check_w164_pools_celery_and_ops(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if ctx
        .norm
        .ends_with("crates/shigaki-srv/src/dr/azure_push.rs")
        || ctx.norm.contains("w164/azure_push.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "push_hourly_azure") {
            if span.contains("reqwest::Client::builder()") {
                emit(
                    ctx,
                    findings,
                    "HTTP-CLIENT-ONCELOCK-POOL-REUSE-NO-HOT-BUILDER-W164-006",
                    Severity::Medium,
                    "push_hourly_azure must reuse shared_azure_http_client() OnceLock singleton",
                );
                break;
            }
        }
    }
    if ctx.norm.ends_with("crates/shigaki-srv/src/dr/gcs_push.rs")
        || ctx.norm.contains("w164/gcs_push.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "run_gcs_push_mode") {
            if span.contains("reqwest::Client::builder()") {
                emit(
                    ctx,
                    findings,
                    "HTTP-CLIENT-ONCELOCK-POOL-REUSE-NO-HOT-BUILDER-W164-006",
                    Severity::Medium,
                    "run_gcs_push_mode must reuse shared_gcs_http_client() OnceLock singleton",
                );
                break;
            }
        }
    }
    if (ctx
        .norm
        .ends_with("infra/posthog/docker-compose.sovereign.override.yml")
        || ctx
            .norm
            .contains("w164/docker-compose.sovereign.override.yml"))
        && (ctx.raw.contains("CELERY_MAX_MEMORY_PER_CHILD: '900000'")
            || ctx.raw.contains("CELERY_MAX_MEMORY_PER_CHILD: '600000'"))
    {
        emit(
            ctx,
            findings,
            "VERIFY-ZOMBIE-TWO-SAMPLE-AND-POSTHOG-MEMORY-FLOOR-W164-007",
            Severity::High,
            "PostHog CELERY_MAX_MEMORY_PER_CHILD must stay >= 1500000 KiB (above 1.30 GiB Django boot RSS)",
        );
    }
    if ctx
        .norm
        .ends_with("crates/agent-roles/src/secretary_tunnel.rs")
        || ctx.norm.contains("w164/secretary_tunnel.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "synthesize_secretary_reply") {
            if !span.contains("format_kv_safe_context_pack_suffix") {
                emit(
                    ctx,
                    findings,
                    "OPS-CONTEXT-KV-SAFE-USER-SUFFIX-NO-SYSTEM-PROMPT-MUTATION-W164-008",
                    Severity::High,
                    "synthesize_secretary_reply must append KV-safe <ops_context_pack> to the user prompt tail",
                );
                break;
            }
        }
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, code: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
