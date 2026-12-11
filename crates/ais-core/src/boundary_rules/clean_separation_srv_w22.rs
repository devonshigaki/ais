use super::{
    extract_all_rust_fn_spans, extract_all_rust_fn_spans_with_1hop_helpers, iter_rust_fn_spans,
    make_finding, parse_yaml_docs, RoundScanCtx,
};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_srv_w22_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::SovereignSrv) {
        return;
    }
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
    {
        return;
    }
    if let Some(prod) = ctx.rust_prod.as_deref() {
        check_rust_w22(ctx, prod, findings);
    } else if ctx.norm.ends_with(".yaml") || ctx.norm.ends_with(".yml") {
        check_yaml_w22(ctx, ctx.raw, findings);
    }
}

fn is_secret_path_literal(val: &str) -> bool {
    let is_public_or_cfg = val.ends_with("_pub.pem")
        || val.ends_with("_cert.pem")
        || val.ends_with("_ca.pem")
        || val.ends_with(".yml")
        || val.ends_with(".yaml")
        || val.ends_with("mail-relay-entities.json")
        || val.ends_with(".kms")
        || val.ends_with(".key.json")
        || val.ends_with("models.ini")
        || val.ends_with("models_manifest.sha256")
        || val.ends_with("cold_treasury.toml")
        || val.ends_with("trusted_network.conf");
    !is_public_or_cfg
        && (val.starts_with("/etc/freshcredit/")
            || val.starts_with("/run/sovereign-vault/")
            || val.starts_with("/root/.sovereign_vault_escrow/")
            || val.starts_with("/etc/hue_token")
            || [
                "_token",
                "_secret",
                "_wif_key",
                "sasl_passwd",
                "sasl-password",
                "mail-secrets.env",
                "k_local",
                "uploader.json",
            ]
            .iter()
            .any(|p| val.contains(p)))
}

fn collect_const_secret_idents(prod: &str) -> Vec<String> {
    let mut idents = Vec::new();
    for line in prod.lines() {
        let t = line.trim();
        let Some(after_const) = t
            .strip_prefix("pub const ")
            .or_else(|| t.strip_prefix("pub(crate) const "))
            .or_else(|| t.strip_prefix("const "))
        else {
            continue;
        };
        let Some((lhs, rhs)) = after_const.split_once('=') else {
            continue;
        };
        let Some(ident) = lhs
            .split(':')
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let val = rhs.trim().trim_end_matches(';').trim().trim_matches('"');
        if is_secret_path_literal(val) {
            idents.push(ident.to_string());
        }
    }
    idents
}

fn collect_local_secret_idents(body: &str, const_idents: &[String]) -> Vec<String> {
    let mut idents = Vec::new();
    for line in body.lines() {
        let t = line.trim();
        if let Some(after_let) = t.strip_prefix("let ") {
            if let Some((lhs, rhs)) = after_let.split_once('=') {
                let val = rhs.trim().trim_end_matches(';').trim().trim_matches('"');
                if is_secret_path_literal(val)
                    || const_idents.iter().any(|c| val.contains(c.as_str()))
                {
                    if let Some(id) = lhs
                        .trim_start_matches("mut ")
                        .split(':')
                        .next()
                        .map(str::trim)
                        .filter(|s| {
                            !s.is_empty()
                                && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                        })
                    {
                        idents.push(id.to_string());
                    }
                }
            }
        }
    }
    for seg in body.split("for ").skip(1) {
        if let Some((var_part, rest)) = seg.split_once(" in ") {
            let rest_t = rest.trim_start();
            if let Some(after_open) = rest_t.strip_prefix('[') {
                if let Some((arr_inner, _)) = after_open.split_once(']') {
                    let has_secret_elem = arr_inner
                        .split('"')
                        .skip(1)
                        .step_by(2)
                        .any(is_secret_path_literal);
                    if has_secret_elem {
                        let var = var_part.trim();
                        if !var.is_empty()
                            && var.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                        {
                            idents.push(var.to_string());
                        }
                    }
                }
            }
        }
    }
    idents
}

fn check_rust_w22(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    let const_secret_idents = collect_const_secret_idents(prod);
    for (fn_name, body) in iter_rust_fn_spans(prod) {
        if !matches!(
            fn_name,
            "read_k8s_secret_data_zeroizing"
                | "read_secret_file_zeroizing"
                | "read_secret_bytes_zeroizing"
                | "read_secret_reader_zeroizing"
                | "open_secret_regular_file"
        ) {
            if body.contains("kubectl")
                && body.contains("\"get\"")
                && body.contains("\"secret\"")
                && ((body.contains("jsonpath={.data.")
                    && !body.contains("read_k8s_secret_data_zeroizing"))
                    || body.contains("jsonpath={.data}")
                    || ((body.contains("\"-o\"")
                        || body.contains("\"-o=json\"")
                        || body.contains("\"-o=yaml\""))
                        && (body.contains("\"json\"")
                            || body.contains("\"yaml\"")
                            || body.contains("\"-o=json\"")
                            || body.contains("\"-o=yaml\""))))
            {
                findings.push(make_finding(
                    "SRV-SECRET-SINK-ZEROIZING-TOTALITY-001",
                    Severity::High,
                    format!("{fn_name} must read K8s secret .data.* fields via ops::read_k8s_secret_data_zeroizing (never -o json/yaml or unzeroized jsonpath)"),
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
            let literal_secret_read = body.contains("read_to_string(")
                && !body.contains("read_secret_file_zeroizing")
                && !body.contains("Zeroizing")
                && [
                    "_token\"",
                    "_secret\"",
                    "_wif_key",
                    "sasl_passwd",
                    "acme.json",
                    "/run/sovereign-vault/",
                ]
                .iter()
                .any(|p| body.contains(p));
            let compact_body: String = body.chars().filter(|c| !c.is_whitespace()).collect();
            let local_secret_idents = collect_local_secret_idents(body, &const_secret_idents);
            let taint_secret_read = !body.contains("read_secret_file_zeroizing")
                && !body.contains("read_secret_bytes_zeroizing")
                && !body.contains("Zeroizing")
                && const_secret_idents
                    .iter()
                    .chain(local_secret_idents.iter())
                    .any(|ident| {
                        compact_body.contains(&format!("read_to_string({ident})"))
                            || compact_body.contains(&format!("read_to_string(&{ident})"))
                            || compact_body.contains(&format!("fs::read({ident})"))
                            || compact_body.contains(&format!("fs::read(&{ident})"))
                    });
            if literal_secret_read || taint_secret_read {
                findings.push(make_finding(
                    "SRV-SECRET-SINK-ZEROIZING-TOTALITY-001",
                    Severity::High,
                    format!("{fn_name} must read secret paths via ops::read_secret_file_zeroizing / read_secret_bytes_zeroizing"),
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        if !matches!(
            fn_name,
            "write_stdin_and_wait_checked" | "stream_reader_into_child_stdin_checked"
        ) && ((body.contains("write_child_stdin_checked(")
            && body.contains("wait_with_output(")
            && !body.contains("write_stdin_and_wait_checked("))
            || (body.contains("child.stdin.take()")
                && (body.contains("write_all(") || body.contains("std::io::copy("))
                && body.contains("wait_with_output(")
                && !body.contains("thread::scope")
                && !body.contains("thread::spawn")))
        {
            findings.push(make_finding(
                "SRV-PIPE-PER-FN-NO-SIBLING-MASK-001",
                Severity::High,
                format!("{fn_name} uses sequential piped stdin + wait_with_output(); migrate to write_stdin_and_wait_checked"),
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    let tmp_bad = prod.split(';').any(|stmt| {
        (stmt.contains(".tmp") || stmt.contains("tmp_epoch") || stmt.contains("tmp_file"))
            && (stmt.contains("File::create(") || stmt.contains("fs::write("))
    });
    if tmp_bad {
        findings.push(make_finding(
            "FS-ATOMIC-TMP-NO-FILE-CREATE-OR-FS-WRITE-001",
            Severity::High,
            "Temp files (.tmp / tmp_epoch) must use OpenOptions::create_new(true) + 0600 mode or timers::atomic_write_file instead of File::create / fs::write",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    for span in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "check_documenso_readiness")
    {
        if !span.contains("deploy_has_ready_replicas") && !span.contains("readyReplicas") {
            findings.push(make_finding(
                "K8S-SABLIER-LABEL-AND-NETPOL-EXPLICIT-PORTS-001",
                Severity::Medium,
                "check_documenso_readiness must skip Sablier wake probes when sleeping satellites have readyReplicas == 0",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }

    check_ai_gsd_and_ccn_w22(ctx, prod, findings);
}
fn check_ai_gsd_and_ccn_w22(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    for span in extract_all_rust_fn_spans(prod, None, "parse_explain_total_cost") {
        if span.contains("_gsd_probe_idx") {
            findings.push(make_finding(
                "AI-GSD-NO-TAUTOLOGICAL-DB-VERIFY-001",
                Severity::High,
                "parse_explain_total_cost must detect real Postgres Index/Seq Scan nodes rather than uncreated _gsd_probe_idx",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for span in extract_all_rust_fn_spans(prod, None, "probe_db_candidate") {
        if span.contains("n_distinct == 0.0") || !span.contains("seq_scan >=") {
            findings.push(make_finding(
                "AI-GSD-NO-TAUTOLOGICAL-DB-VERIFY-001",
                Severity::High,
                "probe_db_candidate must reject unanalyzed n_distinct == 0.0 and require seq_scan pressure",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for span in extract_all_rust_fn_spans(prod, None, "extract_query_table_predicates") {
        if span.contains("collect_quoted(tail,") {
            findings.push(make_finding(
                "AI-GSD-NO-TAUTOLOGICAL-DB-VERIFY-001",
                Severity::High,
                "extract_query_table_predicates must not scrape raw SELECT lists lacking FROM/WHERE/ORDER BY anchors",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    if ctx.norm.ends_with("ops/gcs_vault.rs") {
        for span in extract_all_rust_fn_spans(prod, None, "split_sql_statements") {
            if !span.contains("try_consume_sql_trivia") {
                findings.push(make_finding(
                    "CLEAN-SEP-SRV-MAX-CCN-CAP-001",
                    Severity::Medium,
                    "ops/gcs_vault.rs::split_sql_statements must keep trivia helpers decomposed (CCN <= 25)",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        for span in extract_all_rust_fn_spans(prod, None, "apply_sqld_migrations_to") {
            if !span.contains("apply_single_sqld_migration") {
                findings.push(make_finding(
                    "CLEAN-SEP-SRV-MAX-CCN-CAP-001",
                    Severity::Medium,
                    "ops/gcs_vault.rs::apply_sqld_migrations_to must delegate per-file execution to apply_single_sqld_migration",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn check_yaml_w22(ctx: &RoundScanCtx<'_>, raw: &str, findings: &mut Vec<Finding>) {
    if !raw.contains("sablierapp.dev/enable") && !raw.contains("sovereign-netpol-union-policy") {
        return;
    }
    for doc in parse_yaml_docs(raw) {
        let kind = doc.get("kind").and_then(|v| v.as_str()).unwrap_or("");
        let name = doc
            .get("metadata")
            .and_then(|m| m.get("name"))
            .and_then(|n| n.as_str())
            .unwrap_or("");
        if kind == "Deployment" {
            let sablier_on = doc
                .get("metadata")
                .and_then(|m| m.get("labels"))
                .and_then(|l| l.get("sablierapp.dev/enable"))
                .and_then(|v| v.as_str())
                == Some("true");
            let replicas = doc
                .get("spec")
                .and_then(|s| s.get("replicas"))
                .and_then(|r| r.as_i64())
                .unwrap_or(1);
            if sablier_on && replicas != 0 {
                findings.push(make_finding(
                    "K8S-SABLIER-LABEL-AND-NETPOL-EXPLICIT-PORTS-001",
                    Severity::High,
                    format!("Sablier-managed Deployment {name} (label sablierapp.dev/enable=true) must declare spec.replicas: 0"),
                    ctx.file.to_path_buf(),
                    1,
                ));
            }
        }
        if kind == "ValidatingAdmissionPolicy" && name == "sovereign-netpol-union-policy" {
            let joined = doc
                .get("spec")
                .and_then(|s| s.get("validations"))
                .and_then(|v| v.as_sequence())
                .map(|seq| {
                    seq.iter()
                        .filter_map(|v| v.get("expression").and_then(|e| e.as_str()))
                        .collect::<Vec<_>>()
                        .join("\n")
                })
                .unwrap_or_default();
            if !joined.contains("e.ports.size() > 0") {
                findings.push(make_finding(
                    "K8S-SABLIER-LABEL-AND-NETPOL-EXPLICIT-PORTS-001",
                    Severity::High,
                    "sovereign-netpol-union-policy must reject omitted e.ports (require e.ports.size() > 0) on host-LAN 192.168.0.3/32 egress rules",
                    ctx.file.to_path_buf(),
                    1,
                ));
            }
        }
    }
}
