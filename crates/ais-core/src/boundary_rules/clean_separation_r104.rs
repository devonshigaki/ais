use super::{
    extract_all_rust_fn_spans, extract_all_rust_fn_spans_with_1hop_helpers, make_finding,
    RoundScanCtx,
};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round104_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
    {
        return;
    }
    let is_srv = ctx.pallets.contains(&PalletKind::SovereignSrv);
    let is_fc = ctx.pallets.contains(&PalletKind::FreshCredit);
    let is_proto = is_fc || ctx.pallets.contains(&PalletKind::Core);

    if is_fc
        && (ctx.norm == "Cargo.toml"
            || ctx.norm == "workspace-hack/Cargo.toml"
            || ctx.norm.ends_with("/Cargo.toml"))
    {
        check_protocol_tag_r104(ctx, findings);
        return;
    }

    if is_srv && (ctx.norm.ends_with(".yaml") || ctx.norm.ends_with(".yml")) {
        check_srv_yaml_r104(ctx, findings);
        return;
    }

    if is_proto {
        if let Some(js) = ctx.js_prod.as_deref() {
            if js.contains("const formattedArgs = args.map(")
                && js.contains("return { type: 'text', value: String(arg) }")
                && !js.contains("typeof arg === 'object'")
            {
                findings.push(make_finding(
                    "HRANA-NO-EXECUTE-BATCH-AND-TRIGGER-SAFE-DDL-001",
                    Severity::High,
                    "Browser Hrana arg formatter must handle object/envelope args instead of coercing them to '[object Object]'",
                    ctx.file.to_path_buf(),
                    1,
                ));
            }
            return;
        }
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if is_proto {
        check_proto_and_fc_rust_r104(ctx, prod, findings);
    }
    if is_srv {
        check_srv_rust_r104(ctx, prod, findings);
    }
}

fn check_protocol_tag_r104(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx
        .raw
        .contains("https://github.com/FreshCredit/fresh-protocol")
    {
        return;
    }
    for line in ctx.raw.lines() {
        if !line.contains("https://github.com/FreshCredit/fresh-protocol") {
            continue;
        }
        if let Some((_, after)) = line.split_once("tag = \"") {
            if let Some((tag, _)) = after.split_once('"') {
                if matches!(tag, "v0.1.3" | "v0.1.4" | "v0.1.5" | "v0.1.6") {
                    findings.push(make_finding(
                        "CLEAN-SEP-PROTOCOL-LOCK-AND-NO-BARE-BATCH-001",
                        Severity::High,
                        "freshcredit Cargo.toml / workspace-hack must pin fresh-protocol tags >= v0.1.7",
                        ctx.file.to_path_buf(),
                        1,
                    ));
                    return;
                }
            }
        }
    }
}

fn check_proto_and_fc_rust_r104(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    let remote_db_surface = ctx.norm.contains("api/src/services/")
        || ctx.norm.contains("app/src/services/")
        || ctx.norm.contains("engine/src/repositories/")
        || ctx.norm.contains("adapters/sso/")
        || ctx.norm.contains("crates/consistency/")
        || ctx.norm.contains("crates/middleware/idempotency/")
        || ctx.norm.contains("connections/remote.rs");
    if remote_db_surface && prod.contains(".execute_batch(") {
        findings.push(make_finding(
            "HRANA-NO-EXECUTE-BATCH-AND-TRIGGER-SAFE-DDL-001",
            Severity::Critical,
            "Shared/remote Hrana Rust paths must execute single DDL/PRAGMA statements via conn.execute(...) rather than .execute_batch(",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    for fn_body in
        extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "enable_query_only_pragma")
    {
        if fn_body.contains("PRAGMA query_only") && !fn_body.contains("unsupported statement") {
            findings.push(make_finding(
                "HRANA-NO-EXECUTE-BATCH-AND-TRIGGER-SAFE-DDL-001",
                Severity::High,
                "enable_query_only_pragma must tolerate remote Hrana 'unsupported statement' errors",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for fn_name in ["apply_migration", "split_sql_statements"] {
        for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, fn_name) {
            if fn_body.contains(".split(';')") && !fn_body.contains("TRIGGER") {
                findings.push(make_finding(
                    "HRANA-NO-EXECUTE-BATCH-AND-TRIGGER-SAFE-DDL-001",
                    Severity::High,
                    "SQL migration splitters must track CREATE TRIGGER BEGIN..END blocks rather than naive .split(';')",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "format_hrana_args") {
        if fn_body.contains("arg.to_string()") && !fn_body.contains("[object Object]") {
            findings.push(make_finding(
                "HRANA-NO-EXECUTE-BATCH-AND-TRIGGER-SAFE-DDL-001",
                Severity::High,
                "format_hrana_args must normalize '[object Object]' / typed Hrana envelopes instead of raw to_string()",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "create_hash") {
        if fn_body.contains("anchor_report_hash") && !fn_body.contains("ReportAlreadyAnchored") {
            findings.push(make_finding(
                "ANCHOR-IDEMPOTENT-ALREADY-ANCHORED-AND-HTTP-SEMANTICS-001",
                Severity::High,
                "BlockchainClient::create_hash must handle ReportAlreadyAnchored / existing report_hashes idempotently",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for fn_body in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "anchor_hash") {
        if fn_body.contains("create_hash")
            && (!fn_body.contains("StatusCode::SERVICE_UNAVAILABLE")
                || !fn_body.contains("StatusCode::BAD_REQUEST"))
        {
            findings.push(make_finding(
                "ANCHOR-IDEMPOTENT-ALREADY-ANCHORED-AND-HTTP-SEMANTICS-001",
                Severity::High,
                "anchor_hash must return 400 BAD_REQUEST on validation error, 503 SERVICE_UNAVAILABLE when uninitialized, and 409 CONFLICT on hash mismatch",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    for fn_body in
        extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "get_user_hashes_secured")
    {
        if fn_body.contains("Forbidden")
            && (!fn_body.contains("StatusCode::FORBIDDEN") || fn_body.contains("e.to_string()"))
        {
            findings.push(make_finding(
                "ANCHOR-IDEMPOTENT-ALREADY-ANCHORED-AND-HTTP-SEMANTICS-001",
                Severity::High,
                "get_user_hashes_secured must return StatusCode::FORBIDDEN and redact internal error strings",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_srv_rust_r104(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    for fn_body in
        extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "apply_sqld_migrations_to")
    {
        if fn_body.contains("migrations/versioned")
            && (!fn_body.contains("schema_migrations") || !fn_body.contains("pragma_table_info"))
        {
            findings.push(make_finding(
                "SQLD-MIGRATION-LEDGER-AND-IDEMPOTENT-ALTER-001",
                Severity::Critical,
                "apply_sqld_migrations_to must track applied versions in schema_migrations and guard ALTER TABLE ADD COLUMN via pragma_table_info",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_body in extract_all_rust_fn_spans(prod, None, "split_sql_statements") {
        if !fn_body.contains("TRIGGER") || !fn_body.contains("BEGIN") {
            findings.push(make_finding(
                "SQLD-MIGRATION-LEDGER-AND-IDEMPOTENT-ALTER-001",
                Severity::High,
                "shigaki-srv split_sql_statements must track CREATE TRIGGER BEGIN..END depth",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
}

fn check_srv_yaml_r104(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    use serde::Deserialize;
    let is_05_core = ctx.norm.ends_with("05-core.yaml");
    let is_ingress = ctx.norm.ends_with("08-ingress.yaml");
    let is_traefik_dyn = ctx.norm.ends_with("dynamic-k8s.yml");

    if is_ingress && ctx.raw.contains("--providers.file.filename=") {
        findings.push(make_finding(
            "TRAEFIK-V3-DIRECTORY-WATCH-HEADERREGEXP-SAN-AND-ENDPOINTSLICE-001",
            Severity::High,
            "Traefik 08-ingress.yaml must use --providers.file.directory= instead of inode-fragile --providers.file.filename=",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    for doc_de in serde_yaml::Deserializer::from_str(ctx.raw) {
        let Ok(doc) = serde_yaml::Value::deserialize(doc_de) else {
            break;
        };
        let api_ver = doc.get("apiVersion").and_then(|v| v.as_str()).unwrap_or("");
        let kind = doc.get("kind").and_then(|v| v.as_str()).unwrap_or("");
        let name = doc
            .get("metadata")
            .and_then(|m| m.get("name"))
            .and_then(|n| n.as_str())
            .unwrap_or("");

        if api_ver == "v1" && kind == "Endpoints" {
            findings.push(make_finding(
                "TRAEFIK-V3-DIRECTORY-WATCH-HEADERREGEXP-SAN-AND-ENDPOINTSLICE-001",
                Severity::High,
                "Replace deprecated v1 Endpoints with discovery.k8s.io/v1 EndpointSlice",
                ctx.file.to_path_buf(),
                1,
            ));
        }

        if is_05_core
            && kind == "Deployment"
            && matches!(
                name,
                "freshcredit-api" | "freshcredit-web" | "freshcredit-scheduler"
            )
        {
            check_blockchain_env_parity_r104(ctx, &doc, findings);
        }

        if is_traefik_dyn {
            check_traefik_dyn_r104(ctx, &doc, findings);
        }
    }
}

fn check_blockchain_env_parity_r104(
    ctx: &RoundScanCtx<'_>,
    doc: &serde_yaml::Value,
    findings: &mut Vec<Finding>,
) {
    let mut has_http_url = false;
    let mut has_svc_url = false;
    if let Some(ctrs) = doc
        .get("spec")
        .and_then(|s| s.get("template"))
        .and_then(|t| t.get("spec"))
        .and_then(|s| s.get("containers"))
        .and_then(|c| c.as_sequence())
    {
        for ctr in ctrs {
            if let Some(envs) = ctr.get("env").and_then(|e| e.as_sequence()) {
                for ev in envs {
                    let ename = ev.get("name").and_then(|n| n.as_str()).unwrap_or("");
                    if ename == "BLOCKCHAIN_HTTP_URL" {
                        has_http_url = true;
                    }
                    if ename == "BLOCKCHAIN_SERVICE_URL" {
                        has_svc_url = true;
                    }
                }
            }
        }
    }
    if has_http_url && !has_svc_url {
        findings.push(make_finding(
            "ANCHOR-IDEMPOTENT-ALREADY-ANCHORED-AND-HTTP-SEMANTICS-001",
            Severity::High,
            "05-core.yaml workloads with BLOCKCHAIN_HTTP_URL must also wire BLOCKCHAIN_SERVICE_URL",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_traefik_dyn_r104(
    ctx: &RoundScanCtx<'_>,
    doc: &serde_yaml::Value,
    findings: &mut Vec<Finding>,
) {
    let Some(routers) = doc
        .get("http")
        .and_then(|h| h.get("routers"))
        .and_then(|r| r.as_mapping())
    else {
        return;
    };
    for (_rname, rval) in routers {
        let rule = rval.get("rule").and_then(|v| v.as_str()).unwrap_or("");
        let syntax = rval
            .get("ruleSyntax")
            .and_then(|v| v.as_str())
            .unwrap_or("v3");
        if syntax != "v2"
            && (rule.contains("HeadersRegexp(")
                || rule.contains("Headers(")
                || rule.contains("HostHeader("))
        {
            findings.push(make_finding(
                "TRAEFIK-V3-DIRECTORY-WATCH-HEADERREGEXP-SAN-AND-ENDPOINTSLICE-001",
                Severity::Critical,
                "Traefik v3 dynamic-k8s.yml must use HeaderRegexp()/Header()/Host() instead of removed v2 HeadersRegexp()/Headers()/HostHeader()",
                ctx.file.to_path_buf(),
                1,
            ));
        }
        if let Some(domains) = rval
            .get("tls")
            .and_then(|t| t.get("domains"))
            .and_then(|d| d.as_sequence())
        {
            let mut covered = std::collections::BTreeSet::new();
            for d in domains {
                if let Some(m) = d.get("main").and_then(|v| v.as_str()) {
                    covered.insert(m);
                }
                if let Some(sans) = d.get("sans").and_then(|v| v.as_sequence()) {
                    for s in sans {
                        if let Some(sv) = s.as_str() {
                            covered.insert(sv);
                        }
                    }
                }
            }
            for part in rule.split("Host(`").skip(1) {
                if let Some((host, _)) = part.split_once('`') {
                    if !covered.contains(host) {
                        findings.push(make_finding(
                            "TRAEFIK-V3-DIRECTORY-WATCH-HEADERREGEXP-SAN-AND-ENDPOINTSLICE-001",
                            Severity::High,
                            format!("Traefik TLS router Host(`{host}`) must be covered by tls.domains main or sans"),
                            ctx.file.to_path_buf(),
                            1,
                        ));
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::pallets::PalletKind;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn round104_catches_all_six_holdouts() {
        let fc = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        let srv = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        for (rel, src, pal, code) in [
            (
                "holdout_7/apps/product/api/src/services/unseen_r104.rs",
                "async fn consume_sso_link_nonce(c: &Connection) { init_tbl(c).await; }\nasync fn init_tbl(c: &Connection) { let _ = c.execute_batch(\"CREATE TABLE t (id TEXT);\").await; }\n",
                &fc,
                "HRANA-NO-EXECUTE-BATCH-AND-TRIGGER-SAFE-DDL-001",
            ),
            (
                "holdout_7/relocated/unseen_mig_r104.rs",
                "async fn apply_migration(&self) { split_it(&sql); }\nfn split_it(s: &str) -> Vec<&str> { s.split(';').collect() }\n",
                &fc,
                "HRANA-NO-EXECUTE-BATCH-AND-TRIGGER-SAFE-DDL-001",
            ),
            (
                "holdout_7/relocated/unseen_rpc_r104.rs",
                "async fn anchor_hash() -> impl IntoResponse { err_resp() }\nfn err_resp() -> Response { let _ = create_hash(); (StatusCode::OK, Json(json!({\"success\":false}))).into_response() }\n",
                &fc,
                "ANCHOR-IDEMPOTENT-ALREADY-ANCHORED-AND-HTTP-SEMANTICS-001",
            ),
            (
                "holdout_7/crates/shigaki-srv/src/ops/unseen_mig_r104.rs",
                "pub fn apply_sqld_migrations_to() { let _ = \"migrations/versioned\"; }\n",
                &srv,
                "SQLD-MIGRATION-LEDGER-AND-IDEMPOTENT-ALTER-001",
            ),
            (
                "holdout_7/infra/k8s/dynamic-k8s.yml",
                "http:\n  routers:\n    sse:\n      rule: \"Host(`blockchain.freshcredit.com`) && HeadersRegexp(`Accept`, `(?i)text/event-stream`)\"\n      tls:\n        domains:\n          - main: \"beta-blockchain.freshcredit.com\"\n",
                &srv,
                "TRAEFIK-V3-DIRECTORY-WATCH-HEADERREGEXP-SAN-AND-ENDPOINTSLICE-001",
            ),
            (
                "holdout_7/infra/k8s/06-blockchain.yaml",
                "apiVersion: v1\nkind: Endpoints\nmetadata:\n  name: nomt-gcp-peer\n",
                &srv,
                "TRAEFIK-V3-DIRECTORY-WATCH-HEADERREGEXP-SAN-AND-ENDPOINTSLICE-001",
            ),
        ] {
            let hits = crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new(rel), src, pal);
            assert!(
                hits.iter().any(|f| f.rule_code == code),
                "missing {code} on {rel}, got: {:?}",
                hits.iter().map(|f| &f.rule_code).collect::<Vec<_>>()
            );
        }
    }
}
