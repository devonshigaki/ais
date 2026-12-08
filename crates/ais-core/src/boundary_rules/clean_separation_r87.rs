use super::{extract_all_js_fn_spans, extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use std::path::Path;

pub(super) fn check_round87_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::FreshCredit) {
        return;
    }

    if let Some(prod) = ctx.rust_prod.as_deref() {
        check_zero_legacy_pool_and_disallowed_types_r87(
            ctx.file,
            ctx.norm.as_str(),
            prod,
            findings,
        );
        check_web_routes_no_raw_shared_db_r87(ctx.file, prod, findings);
        check_plaid_sync_sentinel_r87(ctx.file, prod, findings);
        check_mcp_transport_and_url_ssrf_r87(ctx.file, prod, findings);
    } else if let Some(js_clean) = ctx.js_prod.as_deref() {
        check_browser_sync_and_crm_http_safety_r87(ctx.file, js_clean, findings);
    }
}

fn check_zero_legacy_pool_and_disallowed_types_r87(
    file: &Path,
    norm: &str,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if norm.contains("crates/ais-core/")
        || norm.contains("crates/autoresearch-harness/")
        || norm.contains("xtask/")
    {
        return;
    }
    let has_dead_pool = (prod.contains("struct ConnectionPool") && prod.contains("local_client:"))
        || (prod.contains("struct ConnectionWrapper") && prod.contains("local_client:"));
    if has_dead_pool || prod.contains("clippy::disallowed_types") {
        findings.push(make_finding(
            "ZERO-DISALLOWED-TYPES-AND-LEGACY-DB-POOL-001",
            Severity::Critical,
            "Legacy adapters::database::ConnectionPool/ConnectionWrapper and clippy::disallowed_types exemptions are permanently banned",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_web_routes_no_raw_shared_db_r87(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    if prod.contains("struct UserDatabaseService")
        && (prod.contains("fn shared_db(")
            || prod.contains("shared_wiring::connect_hardened(&self.shared_db)")
            || !prod.contains("fn shared_pool("))
    {
        findings.push(make_finding(
            "WEB-ROUTES-NO-RAW-SHARED-DB-BYPASS-001",
            Severity::Critical,
            "UserDatabaseService must expose shared_pool() + shared_db_for_daemons() (never raw shared_db()) and use connect_shared_hardened() internally",
            file.to_path_buf(),
            1,
        ));
    }
    let compact: String = prod.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.contains("user_db_service.shared_db()") {
        findings.push(make_finding(
            "WEB-ROUTES-NO-RAW-SHARED-DB-BYPASS-001",
            Severity::Critical,
            "HTTP routes and services must acquire pooled connections via connect_shared_hardened() instead of user_db_service.shared_db()",
            file.to_path_buf(),
            1,
        ));
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "acquire_durable_x402_lease") {
        if !fn_body.contains("ConnectionPool")
            || fn_body.contains("shared_wiring::connect_hardened")
        {
            findings.push(make_finding(
                "WEB-ROUTES-NO-RAW-SHARED-DB-BYPASS-001",
                Severity::Critical,
                "acquire_durable_x402_lease must acquire pooled connections from ConnectionPool and drop them before downstream middleware",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_plaid_sync_sentinel_r87(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    for fn_body in extract_all_rust_fn_spans(prod, None, "save_sync_state") {
        if fn_body.contains("encrypt_token") || !fn_body.contains("upsert_sync_state_conn") {
            findings.push(make_finding(
                "PLAID-SYNC-SENTINEL-AND-NO-BROWSER-SYNC-001",
                Severity::Critical,
                "plaid_sync::save_sync_state must not duplicate encrypted tokens into transactions_sync; PlaidTokenRepo is sole token custodian",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "upsert_sync_state_conn") {
        if !fn_body.contains("SYNC_TOKEN_SENTINEL") {
            findings.push(make_finding(
                "PLAID-SYNC-SENTINEL-AND-NO-BROWSER-SYNC-001",
                Severity::Critical,
                "upsert_sync_state_conn must write SYNC_TOKEN_SENTINEL instead of raw or duplicate access_token ciphertext",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_mcp_transport_and_url_ssrf_r87(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    for fn_body in extract_all_rust_fn_spans(prod, None, "validate_byok_endpoint_url") {
        if !fn_body.contains("Url::parse")
            || fn_body.contains("strip_prefix(\"https://\")")
            || !fn_body.contains("Host::Ipv4")
        {
            findings.push(make_finding(
                "MCP-HOSTED-HOSTS-CORS-AND-URL-HOST-SSRF-001",
                Severity::Critical,
                "validate_byok_endpoint_url must parse via url::Url::parse + Host::Ipv4/Ipv6 (closing octal/hex/integer IPv4 SSRF bypasses)",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "validate_mcp_origin_middleware") {
        if !fn_body.contains("get_all") {
            findings.push(make_finding(
                "MCP-HOSTED-HOSTS-CORS-AND-URL-HOST-SSRF-001",
                Severity::Critical,
                "validate_mcp_origin_middleware must inspect headers().get_all(ORIGIN) to reject duplicate-Origin header smuggling",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "build_router") {
        if prod.contains("StreamableHttpService")
            && (!fn_body.contains("mcp-protocol-version")
                || !fn_body.contains("AllowOrigin::predicate"))
        {
            findings.push(make_finding(
                "MCP-HOSTED-HOSTS-CORS-AND-URL-HOST-SSRF-001",
                Severity::High,
                "MCP CorsLayer must use AllowOrigin::predicate(is_allowed_mcp_origin) and allow mcp-protocol-version/mcp-session-id headers",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "default_allowed_hosts") {
        if !fn_body.contains("if is_hosted") {
            findings.push(make_finding(
                "MCP-HOSTED-HOSTS-CORS-AND-URL-HOST-SSRF-001",
                Severity::High,
                "MCP Config::default_allowed_hosts must omit localhost/127.0.0.1 in hosted environments",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_browser_sync_and_crm_http_safety_r87(
    file: &Path,
    js_clean: &str,
    findings: &mut Vec<Finding>,
) {
    let mut pos = 0usize;
    let needle = "const tablesToSync = [";
    while let Some(rel) = js_clean[pos..].find(needle) {
        let start = pos + rel;
        let end = js_clean[start..]
            .find("];")
            .map_or(js_clean.len(), |off| start + off + 2);
        let arr = &js_clean[start..end];
        if arr.contains("'transactions_sync'") || arr.contains("'plaid_items'") {
            findings.push(make_finding(
                "PLAID-SYNC-SENTINEL-AND-NO-BROWSER-SYNC-001",
                Severity::Critical,
                "Browser cloud sync allowlist (tablesToSync) must never sync server operational Plaid tables (transactions_sync / plaid_items)",
                file.to_path_buf(),
                1,
            ));
            break;
        }
        pos = end;
    }

    for head in extract_all_js_fn_spans(js_clean, "resolvePinnedOriginUrl") {
        let has_boundary = head.contains("/`") && head.contains("!==");
        let has_encoded_guard =
            head.contains("%2f") && head.contains("%5c") && head.contains("decodeURIComponent");
        if !has_boundary || !has_encoded_guard {
            findings.push(make_finding(
                "CRM-HTTP-SAFETY-BOUNDARY-AND-STREAM-CAP-001",
                Severity::Critical,
                "resolvePinnedOriginUrl must enforce '/' segment prefix boundary and pre/post-decode %2f/%5c/%2e traversal rejection",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for span in extract_all_js_fn_spans(js_clean, "pinnedFetch") {
        let mut combined = span.clone();
        for helper in extract_all_js_fn_spans(js_clean, "readBoundedResponse") {
            combined.push('\n');
            combined.push_str(&helper);
        }
        if !span.contains("maxResponseBytes")
            || !combined.contains("getReader()")
            || (!combined.contains("NULL_BODY_STATUS_CODES")
                && !js_clean.contains("NULL_BODY_STATUS_CODES"))
        {
            findings.push(make_finding(
                "CRM-HTTP-SAFETY-BOUNDARY-AND-STREAM-CAP-001",
                Severity::High,
                "CRM cloud-functions pinnedFetch must enforce streaming maxResponseBytes via getReader() and preserve null-body status codes",
                file.to_path_buf(),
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
    fn round87_catches_all_five_hardening_regressions_with_zero_fp() {
        let fc = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        let bad_pool = RoundScanCtx::new(
            Path::new("relocated/db.rs"),
            "relocated/db.rs",
            "pub struct ConnectionPool { local_client: Arc<LocalClient> }\n",
            &fc,
        )
        .unwrap();
        let mut f1 = Vec::new();
        check_round87_rules(&bad_pool, &mut f1);
        assert!(f1
            .iter()
            .any(|x| x.rule_code == "ZERO-DISALLOWED-TYPES-AND-LEGACY-DB-POOL-001"));

        let bad_ssrf = RoundScanCtx::new(
            Path::new("relocated/integrations.rs"),
            "relocated/integrations.rs",
            "pub fn validate_byok_endpoint_url(u: &str) { let _ = u.strip_prefix(\"https://\"); }\n",
            &fc,
        )
        .unwrap();
        let mut f2 = Vec::new();
        check_round87_rules(&bad_ssrf, &mut f2);
        assert!(f2
            .iter()
            .any(|x| x.rule_code == "MCP-HOSTED-HOSTS-CORS-AND-URL-HOST-SSRF-001"));

        let bad_opfs = RoundScanCtx::new(
            Path::new("relocated/opfs.js"),
            "relocated/opfs.js",
            "const tablesToSync = ['user_profile', 'transactions', 'transactions_sync'];\n",
            &fc,
        )
        .unwrap();
        let mut f3 = Vec::new();
        check_round87_rules(&bad_opfs, &mut f3);
        assert!(f3
            .iter()
            .any(|x| x.rule_code == "PLAID-SYNC-SENTINEL-AND-NO-BROWSER-SYNC-001"));

        let bad_cf = RoundScanCtx::new(
            Path::new("relocated/safety.js"),
            "relocated/safety.js",
            "function resolvePinnedOriginUrl(b, p) { return b + p; } async function pinnedFetch(b, p) { return fetch(b + p); }\n",
            &fc,
        )
        .unwrap();
        let mut f4 = Vec::new();
        check_round87_rules(&bad_cf, &mut f4);
        assert!(f4
            .iter()
            .any(|x| x.rule_code == "CRM-HTTP-SAFETY-BOUNDARY-AND-STREAM-CAP-001"));

        let clean_cf = RoundScanCtx::new(
            Path::new("relocated/safety_ok.js"),
            "relocated/safety_ok.js",
            "const DEFAULT_MAX_RESPONSE_BYTES = 10485760; const NULL_BODY_STATUS_CODES = new Set([204]); function resolvePinnedOriginUrl(b, p) { const u = decodeURIComponent(p); if (/%2f|%5c|%2e/i.test(p)) throw 1; if (r.pathname !== basePath && !r.pathname.startsWith(`${basePath}/`)) throw 2; return u; } async function pinnedFetch(b, p, o) { const { maxResponseBytes = DEFAULT_MAX_RESPONSE_BYTES } = o; const r = await fetch(b); if (NULL_BODY_STATUS_CODES.has(r.status)) return r; return r.body.getReader(); }\n",
            &fc,
        )
        .unwrap();
        let mut f5 = Vec::new();
        check_round87_rules(&clean_cf, &mut f5);
        assert!(f5.is_empty(), "clean cf unexpected findings: {f5:?}");

        let clean_route = RoundScanCtx::new(
            Path::new("relocated/route_ok.rs"),
            "relocated/route_ok.rs",
            "pub async fn h(State(state): State<AppState>) { let _ = state.user_db_service.connect_shared_hardened().await; }\n",
            &fc,
        )
        .unwrap();
        let mut f6 = Vec::new();
        check_round87_rules(&clean_route, &mut f6);
        assert!(f6.is_empty(), "clean route unexpected findings: {f6:?}");

        let bad_x402 = RoundScanCtx::new(
            Path::new("relocated/x402.rs"),
            "relocated/x402.rs",
            "async fn acquire_durable_x402_lease(db: &Database) { let _ = shared_wiring::connect_hardened(db).await; }\n",
            &fc,
        )
        .unwrap();
        let mut f7 = Vec::new();
        check_round87_rules(&bad_x402, &mut f7);
        assert!(f7
            .iter()
            .any(|x| x.rule_code == "WEB-ROUTES-NO-RAW-SHARED-DB-BYPASS-001"));
    }
}
