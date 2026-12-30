use super::{make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w143_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/")
        || ctx.norm.contains("node_modules/")
        || ctx.norm.contains("/tests/")
        || ctx.norm.ends_with("_tests.rs")
        || ctx.norm.ends_with("_test.rs")
    {
        return;
    }
    let agt_or_core =
        ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core);
    let fc_or_core =
        ctx.pallets.contains(&PalletKind::FreshCredit) || ctx.pallets.contains(&PalletKind::Core);

    if (fc_or_core || ctx.norm.contains("website/"))
        && ctx.norm.ends_with("/app/not-found.tsx")
        && (ctx.raw.contains("@/lib/navigation") || ctx.raw.contains("next-intl"))
    {
        emit(
            ctx,
            findings,
            "WEB-ROOT-NOTFOUND-NO-NEXT-INTL-CONTEXT-W143-005",
            Severity::High,
            "Root app/not-found.tsx renders outside [locale] NextIntlClientProvider; use next/link",
        );
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if agt_or_core && ctx.norm.ends_with("crates/agent-loop/src/autocode.rs") {
        if let Some(idx) = prod.find("FAIL-CLOSED BEFORE CARBON AUDIT") {
            let tail = &prod[idx..prod.len().min(idx + 600)];
            if !tail.contains("record_failure(") {
                emit(
                    ctx,
                    findings,
                    "AGT-AUTOCODE-TERMINAL-QUARANTINE-CLOSURE-W143-001",
                    Severity::Critical,
                    "autocode.rs STILL_OPEN exit must record BacklogQuarantine failure before Err",
                );
            }
        }
    }

    if ctx.norm.ends_with("crates/ais-cli/src/scan_cmd.rs") {
        for span in super::extract_all_rust_fn_spans(prod, None, "collect_host_and_opp_signals") {
            if span.contains("scan_all_workspace_opportunities")
                && span.contains("emitted.push")
                && span.contains("opp.signal_code")
            {
                emit(
                    ctx,
                    findings,
                    "AIS-TELEMETRY-NO-STATIC-OPP-ZOMBIE-W143-002",
                    Severity::High,
                    "scan_cmd.rs must not persist static OPP-* signals into .ais/telemetry.jsonl",
                );
            }
        }
    }

    check_w143_fc_and_agent_rules(ctx, prod, agt_or_core, fc_or_core, findings);
}

fn check_w143_fc_and_agent_rules(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    agt_or_core: bool,
    fc_or_core: bool,
    findings: &mut Vec<Finding>,
) {
    if fc_or_core
        && ctx
            .norm
            .ends_with("crates/adapters/sqld-adapter/src/lib.rs")
    {
        for span in super::extract_all_rust_fn_spans(prod, None, "is_internal_sqld_endpoint") {
            if span.contains("org == \"default\"") {
                emit(
                    ctx,
                    findings,
                    "FC-SQLD-INTERNAL-HOST-AUTH-BOUNDARY-W143-003",
                    Severity::Critical,
                    "is_internal_sqld_endpoint must not classify external hosts as internal via org == \"default\"",
                );
            }
        }
    }
    if fc_or_core
        && ctx
            .norm
            .ends_with("apps/product/app/src/services/turso_platform.rs")
    {
        for span in super::extract_all_rust_fn_spans(prod, None, "turso_api_base") {
            if !span.contains("LIBSQL_ADMIN_URL") {
                emit(
                    ctx,
                    findings,
                    "FC-SQLD-INTERNAL-HOST-AUTH-BOUNDARY-W143-003",
                    Severity::Critical,
                    "turso_api_base must fall back from TURSO_API_BASE to LIBSQL_ADMIN_URL",
                );
            }
        }
        for span in super::extract_all_rust_fn_spans(prod, None, "attach_sqld_admin_auth") {
            if !span.contains("is_internal_sqld_endpoint") {
                emit(
                    ctx,
                    findings,
                    "FC-SQLD-INTERNAL-HOST-AUTH-BOUNDARY-W143-003",
                    Severity::Critical,
                    "attach_sqld_admin_auth must gate Basic auth headers on is_internal_sqld_endpoint",
                );
            }
        }
    }
    if fc_or_core
        && ctx
            .norm
            .ends_with("apps/product/adapters/src/db/pool/mod.rs")
        && prod.contains("DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(25)")
    {
        emit(
            ctx,
            findings,
            "FC-HRANA-IDLE-TTL-LT-SQLD-10S-W143-004",
            Severity::High,
            "DEFAULT_IDLE_TIMEOUT must stay <= 8s (below sqld 10s Hrana EXPIRATION)",
        );
    }
    if fc_or_core
        && ctx
            .norm
            .ends_with("crates/libsql-common/src/connections/reconnecting.rs")
        && prod.contains("STREAM_IDLE_REFRESH_MS: u64 = 20_000")
    {
        emit(
            ctx,
            findings,
            "FC-HRANA-IDLE-TTL-LT-SQLD-10S-W143-004",
            Severity::High,
            "STREAM_IDLE_REFRESH_MS must stay <= 8_000ms (below sqld 10s Hrana EXPIRATION)",
        );
    }
    if agt_or_core && ctx.norm.ends_with("crates/agent-roles/src/lead.rs") {
        for span in super::extract_all_rust_fn_spans(prod, None, "fetch_cal_upcoming_bookings") {
            if !span.contains("is_cal_webhook_mode_memoized") {
                emit(
                    ctx,
                    findings,
                    "AGT-CAL-SINGLE-CONTAINER-MEMO-W143-006",
                    Severity::Medium,
                    "fetch_cal_upcoming_bookings must memoize single-container webhook mode",
                );
            }
        }
    }
    if agt_or_core && ctx.norm.ends_with("crates/agent-core/src/inference.rs") {
        for span in super::extract_all_rust_fn_spans(prod, None, "acquire_fast_slot") {
            if prod.contains("WARM_BURST_IDLE_TTL_SECS")
                && !span.contains("evict_warm_burst_locked")
            {
                emit(
                    ctx,
                    findings,
                    "AGT-BURST-PREEMPTIBLE-WARM-LEASE-W143-007",
                    Severity::Critical,
                    "acquire_fast_slot must evict parked warm-burst model before returning a read guard",
                );
            }
        }
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, code: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}
