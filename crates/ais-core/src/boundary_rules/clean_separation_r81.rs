use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;
use std::path::Path;

pub(super) fn check_round81_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let is_fc = ctx.pallets.contains(&PalletKind::FreshCredit);
    let is_agents = ctx.pallets.contains(&PalletKind::Agents);
    if !is_fc && !is_agents {
        return;
    }

    if let Some(prod) = ctx.rust_prod.as_deref() {
        check_mcp_origin_r81(ctx.file, prod, findings);
        if is_fc {
            check_plaid_token_and_pool_r81(ctx.file, prod, findings);
            check_web_user_db_pool_r81(ctx.file, prod, findings);
        }
    } else if let Some(js_clean) = ctx.js_prod.as_deref() {
        check_crm_outbound_and_stream_r81(ctx.file, js_clean, findings);
    }
}

fn check_plaid_token_and_pool_r81(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    if prod.contains("struct PlaidClient") && prod.contains("api_client: PlaidApiClient") {
        let has_repo = prod.contains("plaid_token_repo:") && prod.contains("PlaidTokenRepo");
        let uses_pooled =
            prod.contains("db::pool::ConnectionPool") && !prod.contains("database::ConnectionPool");
        if !has_repo || !uses_pooled {
            findings.push(make_finding(
                "PLAID-ENCRYPTED-TOKEN-REPO-AND-POOL-001",
                Severity::Critical,
                "PlaidClient must wire PlaidTokenRepo (AES-256-GCM) and pooled db::pool::ConnectionPool instead of legacy database::ConnectionPool",
                file.to_path_buf(),
                1,
            ));
        }
    }

    for fn_body in extract_all_rust_fn_spans(prod, None, "store_access_token_in_database") {
        if fn_body.contains("transactions_sync") || !fn_body.contains("plaid_token_repo") {
            findings.push(make_finding(
                "PLAID-ENCRYPTED-TOKEN-REPO-AND-POOL-001",
                Severity::Critical,
                "store_access_token_in_database must encrypt via plaid_token_repo instead of writing plaintext tokens to transactions_sync",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for fn_body in extract_all_rust_fn_spans(prod, None, "get_user_access_tokens") {
        let delegates_to_repo = fn_body.contains("collect_tokens_for_candidate")
            && prod.contains("self.plaid_token_repo");
        if fn_body.contains("transactions_sync")
            || fn_body.contains("plaid_access_token")
            || (!fn_body.contains("plaid_token_repo") && !delegates_to_repo)
        {
            findings.push(make_finding(
                "PLAID-ENCRYPTED-TOKEN-REPO-AND-POOL-001",
                Severity::Critical,
                "get_user_access_tokens must decrypt via plaid_token_repo instead of querying plaintext transactions_sync or accounts columns",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for fn_body in extract_all_rust_fn_spans(prod, None, "build_plaid_client") {
        if fn_body.contains("ConnectionPool::new(") || !fn_body.contains("shared_for_database") {
            findings.push(make_finding(
                "PLAID-ENCRYPTED-TOKEN-REPO-AND-POOL-001",
                Severity::Critical,
                "build_plaid_client must use ConnectionPool::shared_for_database instead of legacy ConnectionPool::new",
                file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn mcp_origin_fn_bad(fn_body: &str, require_delegate: bool) -> bool {
    if require_delegate && fn_body.contains("is_allowed_mcp_origin_for_env") {
        return false;
    }
    fn_body.contains("starts_with(\"http://localhost:")
        || fn_body.contains("starts_with(\"http://127.0.0.1:")
        || !fn_body.contains("Url::parse")
        || !fn_body.contains("username()")
        || !fn_body.contains("is_hosted")
}

fn check_mcp_origin_r81(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    let bad_entry = extract_all_rust_fn_spans(prod, None, "is_allowed_mcp_origin")
        .iter()
        .any(|b| mcp_origin_fn_bad(b, true));
    let bad_env = extract_all_rust_fn_spans(prod, None, "is_allowed_mcp_origin_for_env")
        .iter()
        .any(|b| mcp_origin_fn_bad(b, false));
    if bad_entry || bad_env {
        findings.push(make_finding(
            "MCP-ORIGIN-URL-AUTHORITY-AND-ENV-001",
            Severity::Critical,
            "is_allowed_mcp_origin must parse Origins with Url::parse, reject userinfo/path/port smuggling, and disable localhost origins in hosted environments",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_web_user_db_pool_r81(file: &Path, prod: &str, findings: &mut Vec<Finding>) {
    if prod.contains("struct UserDatabaseService") {
        let has_pool = prod.contains("shared_pool:") && prod.contains("ConnectionPool");
        let fns = extract_all_rust_fn_spans(prod, None, "connect_shared_hardened");
        let pooled_fn = !fns.is_empty()
            && fns.iter().all(|b| {
                let compact: String = b.chars().filter(|c| !c.is_whitespace()).collect();
                compact.contains("self.shared_pool.get_connection()")
                    && !compact.contains("shared_wiring::connect_hardened")
            });
        if !has_pool || !pooled_fn {
            findings.push(make_finding(
                "WEB-USER-DB-SHARED-POOL-001",
                Severity::High,
                "UserDatabaseService::connect_shared_hardened must acquire connections from a shared ConnectionPool rather than running 6 PRAGMAs per call",
                file.to_path_buf(),
                1,
            ));
        }
    }

    let compact: String = prod.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.contains("connect_hardened(&state.user_db_service.shared_db())")
        || compact.contains("connect_hardened(&user_db_service.shared_db())")
    {
        findings.push(make_finding(
            "WEB-USER-DB-SHARED-POOL-001",
            Severity::High,
            "Web handlers and services must call user_db_service.connect_shared_hardened() instead of bypassing the pool via shared_db() + connect_hardened()",
            file.to_path_buf(),
            1,
        ));
        return;
    }

    let needle = "user_db_service.shared_db()";
    let mut pos = 0usize;
    while let Some(rel) = prod[pos..].find(needle) {
        let start = pos + rel;
        let end = (start + 220).min(prod.len());
        let win = &prod[start..end];
        if win.contains("connect_hardened(") {
            findings.push(make_finding(
                "WEB-USER-DB-SHARED-POOL-001",
                Severity::High,
                "Web handlers and services must call user_db_service.connect_shared_hardened() instead of bypassing the pool via shared_db() + connect_hardened()",
                file.to_path_buf(),
                1,
            ));
            break;
        }
        pos = start + needle.len();
    }
}

fn check_crm_gcp_r81(file: &Path, js_clean: &str, findings: &mut Vec<Finding>) {
    if !js_clean.contains("ALLOWED_GCP_ENDPOINTS") {
        return;
    }
    let ok = js_clean.contains("decodeURIComponent")
        && js_clean.contains("%2f")
        && js_clean.contains("matchAll")
        && (js_clean.contains("isScopedBucketList")
            || js_clean.contains("searchParams.get('project')"));
    if !ok {
        findings.push(make_finding(
            "CRM-OUTBOUND-TENANT-HOGQL-AND-STREAM-CAP-001",
            Severity::Critical,
            "GCP universal proxy must reject encoded slashes, enforce projectId on every /projects/ segment, and scope /storage/v1/b to ?project=",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_crm_hogql_r81(file: &Path, js_clean: &str, findings: &mut Vec<Finding>) {
    if !js_clean.contains("HogQLQuery") || !js_clean.contains("queryPayload") {
        return;
    }
    let called_in_case = js_clean
        .split("case 'HogQLQuery'")
        .nth(1)
        .and_then(|s| s.split("break;").next())
        .is_some_and(|arm| arm.contains("isReadonlyHogql(") && !arm.contains("if (false)"));
    let ok = called_in_case && js_clean.contains("URLCLUSTER") && js_clean.contains("POSTGRESQL");
    if !ok {
        findings.push(make_finding(
            "CRM-OUTBOUND-TENANT-HOGQL-AND-STREAM-CAP-001",
            Severity::Critical,
            "PostHog HogQLQuery handler must validate SQL via quote/comment-aware isReadonlyHogql blocking ClickHouse external table functions",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_crm_github_r81(file: &Path, js_clean: &str, findings: &mut Vec<Finding>) {
    if !js_clean.contains("ALLOWED_GITHUB_ENDPOINTS") {
        return;
    }
    let ok = (js_clean.contains("normalizeGithubUrl(")
        || js_clean.contains("resolvePinnedOriginUrl("))
        && js_clean.contains("decodeURIComponent")
        && !js_clean.contains("`https://api.github.com${endpoint}`");
    if !ok {
        findings.push(make_finding(
            "CRM-OUTBOUND-TENANT-HOGQL-AND-STREAM-CAP-001",
            Severity::Critical,
            "GitHub universal proxy must normalize/pin outbound URLs and reject encoded path traversal",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_crm_stream_caps_r81(file: &Path, js_clean: &str, findings: &mut Vec<Finding>) {
    if js_clean.contains("export async function fetchWithRetry(") {
        let ok = js_clean.contains("maxResponseBytes")
            && js_clean.contains("getReader()")
            && js_clean.contains("content-encoding")
            && (js_clean.contains("NULL_BODY_STATUS_CODES") || js_clean.contains("204"));
        if !ok {
            findings.push(make_finding(
                "CRM-OUTBOUND-TENANT-HOGQL-AND-STREAM-CAP-001",
                Severity::High,
                "fetchWithRetry must stream-cap responses via maxResponseBytes/getReader(), preserve 204 null-body, and strip stale transport headers",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if js_clean.contains("export function parseGraphqlVariables(")
        && !js_clean.contains("MAX_GRAPHQL_VARIABLES_BYTES")
        && !js_clean.contains("byteLength")
    {
        findings.push(make_finding(
            "CRM-OUTBOUND-TENANT-HOGQL-AND-STREAM-CAP-001",
            Severity::High,
            "parseGraphqlVariables must enforce a strict byte-size ceiling",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_crm_outbound_and_stream_r81(file: &Path, js_clean: &str, findings: &mut Vec<Finding>) {
    check_crm_gcp_r81(file, js_clean, findings);
    check_crm_hogql_r81(file, js_clean, findings);
    check_crm_github_r81(file, js_clean, findings);
    check_crm_stream_caps_r81(file, js_clean, findings);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn round81_rules_catch_regressions_without_false_positives() {
        let fc = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        let ctx_bad = RoundScanCtx::new(
            Path::new("apps/product/mcp/src/unseen.rs"),
            "apps/product/mcp/src/unseen.rs",
            "fn is_allowed_mcp_origin(o: &str) -> bool { o.starts_with(\"http://localhost:\") }\n",
            &fc,
        )
        .unwrap();
        let mut findings = Vec::new();
        check_round81_rules(&ctx_bad, &mut findings);
        assert!(findings
            .iter()
            .any(|f| f.rule_code == "MCP-ORIGIN-URL-AUTHORITY-AND-ENV-001"));

        let ctx_ok = RoundScanCtx::new(
            Path::new("apps/product/mcp/src/unseen.rs"),
            "apps/product/mcp/src/unseen.rs",
            "fn is_allowed_mcp_origin(o: &str) -> bool { is_allowed_mcp_origin_for_env(o, false) }\nfn is_allowed_mcp_origin_for_env(o: &str, is_hosted: bool) -> bool { let Ok(u) = url::Url::parse(o) else { return false; }; u.username().is_empty() && !is_hosted }\n",
            &fc,
        )
        .unwrap();
        let mut clean = Vec::new();
        check_round81_rules(&ctx_ok, &mut clean);
        assert!(clean.is_empty());
    }
}
