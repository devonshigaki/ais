use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

const ABLITERATED_MARKERS: &[&str] = &[
    "abliterated",
    "heretic",
    "refusal-direction",
    "--cvec",
    "-uncensored",
    "uncensored-gguf",
    "uncensored.gguf",
];

pub(super) fn check_w136_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/")
        || ctx.norm.contains("node_modules/")
        || ctx.norm.contains("/tests/")
        || ctx.norm.ends_with("_tests.rs")
        || ctx.norm.ends_with("_test.rs")
    {
        return;
    }
    if ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core) {
        check_w136_srv(ctx, findings);
    }
    if ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core) {
        check_w136_agents(ctx, findings);
    }
}

fn check_w136_srv(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("infra/tuning/models.ini") {
        let lower = ctx.raw.to_ascii_lowercase();
        if ABLITERATED_MARKERS.iter().any(|m| lower.contains(m)) {
            emit(
                ctx,
                findings,
                "MODEL-PROVENANCE-NO-ABLITERATED-AGENT-W136-001",
                Severity::Critical,
                "models.ini must never configure abliterated/uncensored/heretic/--cvec weights",
            );
        }
        if let Some((_, rest)) = ctx.raw.split_once("[qwen4-35b-a3b]") {
            let sec = rest.split("\n[").next().unwrap_or(rest);
            if !sec.contains("reasoning-budget =") {
                emit(
                    ctx,
                    findings,
                    "SRV-MODELS-INI-EXPLICIT-REASONING-BUDGET-W136-006",
                    Severity::Medium,
                    "models.ini [qwen4-35b-a3b] must explicitly declare reasoning-budget",
                );
            }
        }
    }
    if let Some(prod) = ctx.rust_prod.as_deref() {
        if ctx
            .norm
            .ends_with("crates/shigaki-srv/src/ops/whisper_proxy.rs")
        {
            let locked_spawn = extract_all_rust_fn_spans(prod, None, "acquire_running_whisper")
                .iter()
                .any(|s| !s.contains("drop(st);"));
            if !prod.contains("MAX_CONCURRENT_CONNS")
                || !prod.contains("force_upstream_connection_close")
                || !prod.contains("bytes_sent == 0")
                || !prod.contains("is_park_authorized")
                || locked_spawn
            {
                emit(ctx, findings, "SRV-WHISPER-PROXY-HTTP-FRAMING-AND-LOCKFREE-SPAWN-W136-002", Severity::High,
                    "whisper_proxy.rs must bound conns, send Connection: close, guard bytes_sent==0, auth /internal/park, and spawn lock-free");
            }
        }
    }
    if (ctx.norm.ends_with("sovereign-llama-burst.service")
        || ctx.norm.ends_with("sovereign-systemone.service"))
        && ctx.raw.contains("IOSchedulingClass=idle")
    {
        emit(
            ctx,
            findings,
            "SRV-BURST-AND-DR-IOPRIO-SEPARATION-W136-003",
            Severity::High,
            "Burst/interactive inference units must not use IOSchedulingClass=idle",
        );
    }
    if (ctx.norm.ends_with("wal-stream-push.service")
        || ctx.norm.ends_with("rpo-hourly-db.service")
        || ctx.norm.ends_with("unified-dr.service"))
        && (!ctx.raw.contains("Slice=dr.slice") || !ctx.raw.contains("IOSchedulingClass=idle"))
    {
        emit(
            ctx,
            findings,
            "SRV-BURST-AND-DR-IOPRIO-SEPARATION-W136-003",
            Severity::High,
            "Background DR units must set Slice=dr.slice and IOSchedulingClass=idle",
        );
    }
}

fn check_w136_agents(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    let in_agent = ctx.norm.contains("crates/agent-harness/")
        || ctx.norm.contains("crates/agent-loop/")
        || ctx.norm.contains("crates/agent-service/")
        || ctx.norm.contains("crates/agent-mcp/");
    if in_agent {
        let lower = prod.to_ascii_lowercase();
        if ABLITERATED_MARKERS.iter().any(|m| lower.contains(m)) {
            emit(ctx, findings, "MODEL-PROVENANCE-NO-ABLITERATED-AGENT-W136-001", Severity::Critical,
                "Autonomous agent crates must never reference abliterated/uncensored/heretic/--cvec weights");
        }
    }
    if ctx.norm.ends_with("crates/agent-loop/src/bench.rs") {
        if prod.contains("models/unload") && !prod.contains("acquire_model_epoch") {
            emit(
                ctx,
                findings,
                "AGENT-BENCH-GOVERNOR-EPOCH-LEASE-W136-004",
                Severity::High,
                "bench.rs must acquire/release :8097 Governor model epoch lease around :8094 runs",
            );
        }
        let fail_open = extract_all_rust_fn_spans(prod, None, "run_rustc_lib_check")
            .iter()
            .any(|s| s.contains("Err(_) => (true,"));
        if !prod.contains("scrub_untrusted_build_env")
            || !prod.contains("run_command_bounded")
            || fail_open
        {
            emit(ctx, findings, "AGENT-ORACLE-FAILCLOSED-TIMEOUT-AND-ENV-SCRUB-W136-005", Severity::Critical,
                "bench.rs must scrub secrets, bound oracle_bin with kill timeout, and fail closed on rustc spawn errors");
        }
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, code: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
