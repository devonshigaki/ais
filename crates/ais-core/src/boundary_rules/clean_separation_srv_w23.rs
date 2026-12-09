use super::{
    extract_all_rust_fn_spans, extract_all_rust_fn_spans_with_1hop_helpers, make_finding,
    RoundScanCtx,
};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_srv_w23_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if !ctx.pallets.contains(&PalletKind::SovereignSrv) {
        return;
    }
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
    {
        return;
    }
    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    for span in extract_all_rust_fn_spans(prod, None, "parse_content_length_strict") {
        if !span.contains("is_ascii_digit") {
            findings.push(make_finding(
                "HTTP-WIRE-RFC9112-NO-CL-TE-SMUGGLING-001",
                Severity::Critical,
                "parse_content_length_strict must enforce RFC 9112 1*DIGIT via is_ascii_digit() (reject signed +N)",
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
    }
    for fn_name in [
        "handle_connection_with_deadline",
        "read_framed_http_request",
        "parse_alert_headers",
    ] {
        for span in extract_all_rust_fn_spans(prod, None, fn_name) {
            let parses_cl =
                span.contains("content-length") || span.contains("parse_content_length_strict");
            if parses_cl && !span.contains("validate_http_request_framing_strict") {
                findings.push(make_finding(
                    "HTTP-WIRE-RFC9112-NO-CL-TE-SMUGGLING-001",
                    Severity::Critical,
                    format!("{fn_name} must use validate_http_request_framing_strict to block CL.TE, obs-fold, and colon-space smuggling"),
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if prod.contains("kubectl")
        && (prod.contains("--from-literal=") || prod.contains("--from-env-file="))
    {
        findings.push(make_finding(
            "SEC-K8S-NO-FROM-LITERAL-SECRET-ARGV-001",
            Severity::Critical,
            "K8s secrets must be applied via Zeroizing JSON stdin (`kubectl apply -f -`), never `--from-literal=` CLI argv",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    let compact: String = prod.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.contains("let_=super::gcs_vault::apply_sqld_migrations")
        || compact.contains("let_=crate::ops::apply_sqld_migrations")
        || compact.contains("let_=crate::ops::gcs_vault::apply_sqld_migrations")
        || compact.contains("let_=Command::new(\"k3s\").args([\"kubectl\",\"rollout\",\"status\"")
    {
        findings.push(make_finding(
            "SRV-DEPLOY-SHARED-CTR-IMPORT-AND-FAIL-CLOSED-MIGRATE-001",
            Severity::High,
            "Deploy orchestrators must fail closed on sqld migrations and `kubectl rollout status`",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    check_srv_w23_fn_bodies(ctx, prod, findings);
}

fn check_srv_w23_fn_bodies(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    for (fn_name, body) in iter_fn_spans(prod) {
        if body.contains("Stdio::piped()")
            && body.contains(".stdout(")
            && body.contains(".stderr(")
            && (body.contains("stdout.read(") || body.contains("io::copy("))
            && (body.contains(".wait(") || body.contains(".wait_with_output("))
            && !body.contains("thread::scope")
            && !body.contains("thread::spawn")
        {
            findings.push(make_finding(
                "SRV-PIPE-DUAL-STDOUT-STDERR-CONCURRENT-001",
                Severity::High,
                format!("{fn_name} reads piped stdout while stderr is piped; drain stderr concurrently via std::thread::scope"),
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
        if fn_name != "import_image_to_k3s"
            && body.contains("\"save\"")
            && body.contains("\"ctr\"")
            && body.contains("\"import\"")
        {
            findings.push(make_finding(
                "SRV-DEPLOY-SHARED-CTR-IMPORT-AND-FAIL-CLOSED-MIGRATE-001",
                Severity::High,
                format!("{fn_name} duplicates docker save | k3s ctr import; delegate to ops::web_deploy::import_image_to_k3s"),
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
        if body.contains("File::create(")
            && (body.contains("set_mode_0600(") || body.contains("from_mode(0o600)"))
        {
            findings.push(make_finding(
                "FS-SECRET-ARCHIVE-MODE0600-AT-OPEN-001",
                Severity::High,
                format!("{fn_name} opens file with File::create before chmod 0600; set OpenOptionsExt::mode(0o600) at open(2)"),
                ctx.file.to_path_buf(),
                1,
            ));
            break;
        }
        if body.contains("/var/lib/prometheus/node-exporter")
            && body.contains(".prom")
            && body.contains("atomic_write_file(")
        {
            let expanded = extract_all_rust_fn_spans_with_1hop_helpers(prod, None, fn_name)
                .into_iter()
                .collect::<Vec<_>>()
                .join("\n");
            let hay = if expanded.is_empty() {
                body
            } else {
                expanded.as_str()
            };
            if !hay.contains("# HELP ") || !hay.contains("# TYPE ") {
                findings.push(make_finding(
                    "PROM-TEXTFILE-HELP-TYPE-COMPLETENESS-001",
                    Severity::Medium,
                    format!(
                        "{fn_name} writes Prometheus .prom textfile without # HELP and # TYPE metadata"
                    ),
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn iter_fn_spans(prod: &str) -> Vec<(&str, &str)> {
    let mut out = Vec::new();
    let mut from = 0usize;
    while let Some(rel) = prod[from..].find("fn ") {
        let abs = from + rel;
        let ok = abs == 0
            || prod.as_bytes()[abs - 1].is_ascii_whitespace()
            || prod.as_bytes()[abs - 1] == b';';
        if !ok {
            from = abs + 3;
            continue;
        }
        let rest = &prod[abs + 3..];
        let nend = rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(0);
        let name = &rest[..nend];
        let Some(brel) = prod[abs..].find('{') else {
            from = abs + 3;
            continue;
        };
        let (mut depth, mut end) = (0usize, prod.len());
        for (off, ch) in prod[abs + brel..].char_indices() {
            if ch == '{' {
                depth += 1;
            } else if ch == '}' {
                depth -= 1;
                if depth == 0 {
                    end = abs + brel + off + 1;
                    break;
                }
            }
        }
        if !name.is_empty() {
            out.push((name, &prod[abs..end]));
        }
        from = abs + brel + 1;
    }
    out
}
