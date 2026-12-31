use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_w146_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("/target/")
        || ctx.norm.contains("node_modules/")
        || ctx.norm.contains("/tests/")
        || ctx.norm.ends_with("_tests.rs")
        || ctx.norm.ends_with("_test.rs")
        || ctx.norm.contains("/fixtures/")
    {
        return;
    }
    if ctx.pallets.contains(&PalletKind::FreshCredit) || ctx.pallets.contains(&PalletKind::Core) {
        check_w146_fc_and_core(ctx, findings);
    }
    if ctx.pallets.contains(&PalletKind::Agents) {
        check_w146_agents(ctx, findings);
    }
    if ctx.pallets.contains(&PalletKind::SovereignSrv) {
        check_w146_srv(ctx, findings);
    }
}

fn check_w146_fc_and_core(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let is_layout = ctx
        .norm
        .ends_with("website/freshcredit-com/app/[locale]/layout.tsx")
        || ctx
            .norm
            .ends_with("website/freshcredit-org/app/[locale]/layout.tsx")
        || ctx
            .norm
            .ends_with("website/freshcredit-xyz/app/[locale]/layout.tsx")
        || ctx.norm.contains("w146/layout.tsx");
    if is_layout
        && ctx.raw.contains("setRequestLocale(")
        && ctx.raw.contains("await headers()")
        && ctx.raw.contains("x-nonce")
    {
        emit(
            ctx,
            findings,
            "NEXT-STATIC-LOCALE-NO-HEADERS-NONCE-001",
            Severity::High,
            "Static [locale]/layout.tsx must not call await headers() for x-nonce",
        );
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if ctx
        .norm
        .ends_with("crates/libsql-common/src/connections/reconnecting.rs")
        || ctx.norm.contains("w146/reconnecting.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "run_with_reconnect") {
            if span.contains("self.last_used_ms.store(now_epoch_ms()") && !span.contains("swap(") {
                emit(
                    ctx,
                    findings,
                    "HRANA-PROACTIVE-REFRESH-AND-POOL-DRAIN-001",
                    Severity::High,
                    "run_with_reconnect must check STREAM_IDLE_REFRESH_MS via swap() before storing now",
                );
                break;
            }
        }
    }
    if (ctx
        .norm
        .ends_with("apps/product/adapters/src/db/pool/mod.rs")
        || ctx.norm.contains("w146/pool_mod.rs"))
        && (prod.contains("DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(8)")
            || prod.contains("DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(25)"))
    {
        emit(
            ctx,
            findings,
            "HRANA-PROACTIVE-REFRESH-AND-POOL-DRAIN-001",
            Severity::High,
            "DEFAULT_IDLE_TIMEOUT must stay <= 6s so hold_time + idle_time < sqld 10s TTL",
        );
    }
    if (ctx
        .norm
        .ends_with("apps/product/app/src/services/vault_backup.rs")
        || ctx.norm.contains("w146/vault_backup.rs"))
        && (prod.contains("let cipher_name = \"aes-256-gcm+dek\"")
            || prod.contains("tokio::runtime::Builder::new_current_thread()")
            || !prod.contains("MAX_DECOMPRESSED_VAULT_BYTES"))
    {
        emit(
            ctx,
            findings,
            "PRE-AEAD-BOUNDED-PADDED-ZSTD-001",
            Severity::Critical,
            "vault_backup.rs must use padded pre-AEAD zstd with bounded decompression and no nested runtime",
        );
    }
}

fn check_w146_agents(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if ctx.norm.ends_with("crates/agent-loop/src/sensors.rs")
        || ctx.norm.contains("w146/sensors.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "is_surface_safe_for_server_autocode") {
            if !span.contains("dirty_files_by_repo") {
                emit(
                    ctx,
                    findings,
                    "AUTOCODE-FILE-DISJOINT-MAC-FENCE-001",
                    Severity::High,
                    "is_surface_safe_for_server_autocode must allow file-disjoint autocode with dirty_files_by_repo",
                );
                break;
            }
        }
    }
    if ctx
        .norm
        .ends_with("crates/agent-roles/src/secretary_imap.rs")
        || ctx.norm.contains("w146/secretary_imap.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "append_draft_over_imap_stream_if_absent")
        {
            if !span.contains("X-FreshCredit-Data-Sha256") || !span.contains("$Superseded") {
                emit(
                    ctx,
                    findings,
                    "AGENT-OATH-NO-PAPER-GATE-001",
                    Severity::High,
                    "secretary_imap.rs must enforce X-FreshCredit-Data-Sha256 and $Superseded Trash rotation",
                );
                break;
            }
        }
    }
    if ctx.norm.ends_with("crates/agent-service/src/lib.rs")
        || ctx.norm.contains("w146/agent_service_lib.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "preview_draft_post_signed") {
            if !span.contains("wake_satellite_blocking") {
                emit(
                    ctx,
                    findings,
                    "AGENT-OATH-NO-PAPER-GATE-001",
                    Severity::High,
                    "preview_draft_post_signed must wake cold Sablier CRM pods via wake_satellite_blocking",
                );
                break;
            }
        }
    }
}

fn check_w146_srv(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    if ctx.norm.ends_with("crates/shigaki-srv/src/cf.rs") || ctx.norm.contains("w146/cf.rs") {
        for span in extract_all_rust_fn_spans(prod, None, "sync_wrangler_worker_routes") {
            if !span.contains("dns_records") && !span.contains("ensure_worker_route_dns") {
                emit(
                    ctx,
                    findings,
                    "CF-WORKER-ROUTE-DNS-BIJECTION-001",
                    Severity::High,
                    "sync_wrangler_worker_routes must upsert proxied DNS records (AAAA 100::)",
                );
                break;
            }
        }
    }
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, code: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(code, sev, msg, ctx.file.to_path_buf(), 1));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn w146_catches_hrana_and_static_nonce() {
        let core = BTreeSet::from([PalletKind::Core]);
        let bad_hrana = RoundScanCtx::new(
            Path::new("relocated/w146/reconnecting.rs"),
            "relocated/w146/reconnecting.rs",
            "pub async fn run_with_reconnect() { self.last_used_ms.store(now_epoch_ms(), Ordering::Release); }\n",
            &core,
        )
        .unwrap();
        let mut out = Vec::new();
        check_w146_rules(&bad_hrana, &mut out);
        assert!(out
            .iter()
            .any(|f| f.rule_code == "HRANA-PROACTIVE-REFRESH-AND-POOL-DRAIN-001"));

        let fc = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        let bad_layout = RoundScanCtx::new(
            Path::new("relocated/w146/layout.tsx"),
            "relocated/w146/layout.tsx",
            "export default async function L() { setRequestLocale('en'); const n = (await headers()).get('x-nonce'); return n; }\n",
            &fc,
        )
        .unwrap();
        let mut out2 = Vec::new();
        check_w146_rules(&bad_layout, &mut out2);
        assert!(out2
            .iter()
            .any(|f| f.rule_code == "NEXT-STATIC-LOCALE-NO-HEADERS-NONCE-001"));
    }
}
