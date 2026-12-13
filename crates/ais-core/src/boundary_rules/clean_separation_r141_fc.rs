use super::{extract_all_rust_fn_spans, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_round141_fc_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if should_ignore_path(&ctx.norm) {
        return;
    }

    let is_fc =
        ctx.pallets.contains(&PalletKind::FreshCredit) || ctx.pallets.contains(&PalletKind::Core);
    let is_res = ctx.pallets.contains(&PalletKind::Research)
        || ctx.pallets.contains(&PalletKind::FreshCredit);

    if is_fc && (ctx.norm == "Cargo.toml" || ctx.norm.ends_with("r141_fc/root_Cargo.toml")) {
        check_root_manifest_r141_fc(ctx, findings);
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if is_fc {
        check_local_client_boundary_r141_fc(ctx, prod, findings);
        check_vault_backup_replica_and_sidecar_r141_fc(ctx, prod, findings);
        check_ai_metrics_lcom_and_switcher_r141_fc(ctx, prod, findings);
        check_http_path_header_body_no_debug_assert_r141_fc(ctx, prod, findings);
    }
    if is_fc || is_res {
        check_no_embedded_tag_in_rust_string_literal_r141_fc(ctx, prod, findings);
    }
    if is_res || is_fc {
        check_biostat_nist_scale_and_fl_slice_r141_fc(ctx, prod, findings);
    }
}

fn should_ignore_path(norm: &str) -> bool {
    norm.contains("crates/ais-core/")
        || norm.contains("crates/ais-cli/")
        || norm.contains("crates/autoresearch-harness/")
        || norm.contains("xtask/")
        || norm.contains("node_modules/")
        || norm.contains("/target/")
        || norm.ends_with(".md")
        || norm.contains("/docs/")
        || norm.starts_with("docs/")
}

fn emit(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>, rule: &str, sev: Severity, msg: &str) {
    findings.push(make_finding(rule, sev, msg, ctx.file.to_path_buf(), 1));
}

fn check_root_manifest_r141_fc(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.raw.contains("freshcredit-libsql-cloud") {
        emit(
            ctx,
            findings,
            "CLEAN-SEP-LOCALCLIENT-ROOT-MANIFEST-AND-TRAVERSAL-001",
            Severity::High,
            "Workspace root Cargo.toml must not retain unused freshcredit-libsql-cloud dependency",
        );
    }
}

fn check_local_client_boundary_r141_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if !(ctx.norm.ends_with("services/user_database.rs")
        || ctx.norm.contains("r141_fc/user_database.rs"))
    {
        return;
    }
    let has_dead_local =
        prod.contains("get_user_staging_client") || prod.contains("get_shared_local_client");
    let unguarded_local = extract_all_rust_fn_spans(prod, None, "get_user_local_client")
        .into_iter()
        .any(|b| !b.contains("validate_local_db_user_key"));
    if has_dead_local || unguarded_local {
        emit(
            ctx,
            findings,
            "CLEAN-SEP-LOCALCLIENT-ROOT-MANIFEST-AND-TRAVERSAL-001",
            Severity::Critical,
            "UserDatabaseService must remove dead get_user_staging_client/get_shared_local_client and enforce validate_local_db_user_key in get_user_local_client",
        );
    }
}

fn check_vault_backup_replica_and_sidecar_r141_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if !(ctx.norm.ends_with("services/vault_backup.rs")
        || ctx.norm.contains("r141_fc/vault_backup.rs"))
    {
        return;
    }
    let bad_drop = extract_all_rust_fn_spans(prod, None, "drop")
        .into_iter()
        .any(|b| !b.contains("read_dir"));
    let bad_conn = extract_all_rust_fn_spans(prod, None, "local_vault_conn")
        .into_iter()
        .any(|b| {
            b.contains("freshcredit-data") || !b.contains("open_remote_replica_with_namespace")
        });
    if bad_drop || bad_conn {
        emit(
            ctx,
            findings,
            "VAULT-BACKUP-REMOTE-REPLICA-AND-SIDECAR-ZEROIZE-001",
            Severity::Critical,
            "vault_backup must zeroize all WAL/SHM/journal sidecar files in Drop, align DATA_DIR to ./data, and sync remote replicas on stateless hosts",
        );
    }
}

fn check_no_embedded_tag_in_rust_string_literal_r141_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let needle = ["// ", "TAG:"].concat();
    if !prod.contains(&needle) {
        return;
    }
    let language = tree_sitter_rust::language();
    let mut parser = tree_sitter::Parser::new();
    if parser.set_language(&language).is_err() {
        return;
    }
    let Some(tree) = parser.parse(prod, None) else {
        return;
    };
    let mut stack = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        if matches!(node.kind(), "string_literal" | "raw_string_literal") {
            let txt = node.utf8_text(prod.as_bytes()).unwrap_or("");
            if txt.contains(&needle) {
                emit(
                    ctx,
                    findings,
                    "AI-METRICS-LCOM-COHESION-TAG-AND-SLA-BOUND-001",
                    Severity::High,
                    "Rust string literals must never embed compliance TAG comments inside runtime output/prompts",
                );
                return;
            }
        }
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            stack.push(child);
        }
    }
}

fn check_ai_metrics_lcom_and_switcher_r141_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let rule = "AI-METRICS-LCOM-COHESION-TAG-AND-SLA-BOUND-001";
    if ctx.norm.ends_with("adapters/ai/src/metrics.rs")
        || ctx.norm.contains("r141_fc/ai_metrics.rs")
    {
        let bad_prom = extract_all_rust_fn_spans(prod, None, "to_prometheus")
            .into_iter()
            .any(|b| {
                !b.contains("local_hits")
                    || !b.contains("external_hits")
                    || !b.contains("sla_failovers")
            });
        let bad_snap = extract_all_rust_fn_spans(prod, None, "snapshot")
            .into_iter()
            .any(|b| {
                !b.contains("local_hits")
                    || !b.contains("external_hits")
                    || !b.contains("sla_failovers")
            });
        if bad_prom || bad_snap {
            emit(
                ctx,
                findings,
                rule,
                Severity::High,
                "AiMetrics must export local_hits, external_hits, and sla_failovers in to_prometheus and snapshot to maintain LCOM4=1 cohesion",
            );
            return;
        }
    }

    if (ctx.norm.ends_with("adapters/ai/src/switcher.rs")
        || ctx.norm.contains("r141_fc/ai_switcher.rs"))
        && extract_all_rust_fn_spans(prod, None, "chat")
            .into_iter()
            .any(|b| {
                b.contains("prefer_local || force_local")
                    && b.contains("Ok(None) => self.local.chat(")
            })
    {
        emit(
            ctx,
            findings,
            rule,
            Severity::High,
            "SlaSwitchingAiService::chat must not re-invoke self.local.chat unbounded when external fallback is unconfigured",
        );
    }
}

fn extract_path_header_body_bindings(sig: &str) -> Vec<String> {
    let mut bindings = Vec::new();
    let mut rest = sig;
    while let Some(idx) = rest.find("Path(") {
        let after = &rest[idx + "Path(".len()..];
        let inner = after.split(')').next().unwrap_or("").trim();
        for part in inner.trim_start_matches('(').split(',') {
            let ident = part
                .trim()
                .trim_start_matches("mut ")
                .split(':')
                .next()
                .unwrap_or("")
                .trim();
            if !ident.is_empty()
                && ident
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                bindings.push(ident.to_string());
            }
        }
        rest = after;
    }
    let param_block = sig
        .split_once('(')
        .map_or(sig, |(_, r)| r)
        .rsplit_once(')')
        .map_or(sig, |(l, _)| l);
    for param in param_block.split(',') {
        let trimmed = param.trim();
        if trimmed.contains("HeaderMap") || trimmed.contains("Bytes") {
            if let Some(name) = trimmed.split(':').next() {
                let ident = name
                    .trim()
                    .trim_start_matches('(')
                    .trim()
                    .trim_start_matches("mut ")
                    .trim();
                if !ident.is_empty()
                    && ident
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                {
                    bindings.push(ident.to_string());
                }
            }
        }
    }
    bindings
}

fn has_ident_bound_check(arg_span: &str, ident: &str) -> bool {
    let bytes = arg_span.as_bytes();
    for suffix in [".len()", ".is_empty()", ".trim()", ".contains(", " >", " <"] {
        let pat = format!("{ident}{suffix}");
        let mut start = 0usize;
        while let Some(pos) = arg_span[start..].find(&pat) {
            let abs = start + pos;
            let prev_ok = abs == 0
                || (!bytes[abs - 1].is_ascii_alphanumeric()
                    && bytes[abs - 1] != b'_'
                    && bytes[abs - 1] != b'.');
            if prev_ok {
                return true;
            }
            start = abs + 1;
        }
    }
    false
}

fn check_http_path_header_body_no_debug_assert_r141_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if !(ctx.norm.contains("/routes/")
        || ctx.norm.contains("/handlers/")
        || ctx.norm.contains("r141_fc/http_path"))
        || !prod.contains("debug_assert")
    {
        return;
    }
    let language = tree_sitter_rust::language();
    let mut parser = tree_sitter::Parser::new();
    if parser.set_language(&language).is_err() {
        return;
    }
    let Some(tree) = parser.parse(prod, None) else {
        return;
    };
    let mut stack = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        if node.kind() == "function_item" {
            let fn_txt = node.utf8_text(prod.as_bytes()).unwrap_or("");
            let sig = fn_txt.split('{').next().unwrap_or("");
            let bindings = extract_path_header_body_bindings(sig);
            if !bindings.is_empty() && fn_txt.contains("debug_assert") {
                for seg in fn_txt.split("debug_assert").skip(1) {
                    let arg_span = seg.split(';').next().unwrap_or(seg);
                    if bindings.iter().any(|b| has_ident_bound_check(arg_span, b)) {
                        emit(
                            ctx,
                            findings,
                            "HTTP-PATH-HEADER-BODY-NO-DEBUG-ASSERT-001",
                            Severity::Critical,
                            "HTTP handlers must validate Path/HeaderMap/Bytes bounds at runtime (400/413/431), never via debug_assert!",
                        );
                        return;
                    }
                }
            }
        }
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            stack.push(child);
        }
    }
}
fn check_biostat_nist_scale_and_fl_slice_r141_fc(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let rule = "BIOSTAT-NIST-MOMENTS-SCALE-EQUIV-AND-FL-NORM-SLICE-001";
    if ctx.norm.ends_with("sim-core/src/stats.rs") || ctx.norm.contains("r141_fc/sim_stats.rs") {
        let bad_moments = ["calculate_skewness", "calculate_kurtosis"]
            .into_iter()
            .any(|fn_name| {
                extract_all_rust_fn_spans(prod, None, fn_name)
                    .into_iter()
                    .any(|b| b.contains("/ (n - 1.0)"))
            });
        let bad_scale = prod.contains("mean.abs().max(1.0)")
            || prod.contains("mean2.abs()).max(1.0)")
            || prod.contains("mean2.abs().max(1.0)");
        let bad_ci = extract_all_rust_fn_spans(prod, None, "mean_ci")
            .into_iter()
            .any(|b| b.contains("n > 30.0"));
        if bad_moments || bad_scale || bad_ci {
            emit(
                ctx,
                findings,
                rule,
                Severity::Critical,
                "sim-core stats must use NIST §1.3.5.11 N-denominator m2, scale-equivariant tolerances without .max(1.0), and smooth Student-t mean_ci",
            );
            return;
        }
    }

    if (ctx.norm.ends_with("sim-core/src/stats/metrics.rs")
        || ctx.norm.contains("r141_fc/sim_metrics.rs"))
        && extract_all_rust_fn_spans(prod, None, "shannon_entropy_mm")
            .into_iter()
            .any(|b| b.contains("let n: u32 = counts.iter().sum()"))
    {
        emit(
            ctx,
            findings,
            rule,
            Severity::High,
            "shannon_entropy_mm must sum u32 counts into u64/f64 to prevent u32 overflow",
        );
        return;
    }

    if (ctx.norm.ends_with("meta_analysis/aggregator.rs")
        || ctx.norm.contains("r141_fc/meta_aggregator.rs"))
        && (extract_all_rust_fn_spans(prod, None, "pooled_dl_statistics")
            .into_iter()
            .any(|b| b.contains("v.max(1e-12)"))
            || extract_all_rust_fn_spans(prod, None, "compare_papers")
                .into_iter()
                .any(|b| b.contains("x.abs() <= 1e-12")))
    {
        emit(
            ctx,
            findings,
            rule,
            Severity::Critical,
            "sim-core MetaAggregator must equilibrate variances by median scale and remove fixed 1e-12 sign_of deadzone",
        );
        return;
    }

    if (ctx.norm.ends_with("fl/coordinator/src/pipeline.rs")
        || ctx.norm.contains("r141_fc/fl_pipeline.rs"))
        && extract_all_rust_fn_spans(prod, None, "flag_directional_anomalies")
            .into_iter()
            .any(|b| !b.contains("[..expected_len]"))
    {
        emit(
            ctx,
            findings,
            rule,
            Severity::Critical,
            "FL flag_directional_anomalies must slice &dense[idx][..expected_len] before l2_norm to prevent trailing-element cosine dilution",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn test_r141_fc_rules_positive_and_negative_smoke() {
        let fc = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        let res = BTreeSet::from([PalletKind::Core, PalletKind::Research]);
        let mut f = Vec::new();
        let bad_http = "pub async fn h(Path(id): Path<i64>) -> Result<(), ()> { debug_assert!(id > 0); Ok(()) }\n";
        if let Some(ctx) = RoundScanCtx::new(
            Path::new("r141_fc/http_path.rs"),
            "r141_fc/http_path.rs",
            bad_http,
            &fc,
        ) {
            check_round141_fc_rules(&ctx, &mut f);
        }
        assert!(f
            .iter()
            .any(|x| x.rule_code == "HTTP-PATH-HEADER-BODY-NO-DEBUG-ASSERT-001"));

        let mut f_ok = Vec::new();
        let ok_http = "pub async fn h(Path(id): Path<i64>) -> Result<(), ()> { if id <= 0 { return Err(()); } Ok(()) }\n";
        if let Some(ctx) = RoundScanCtx::new(
            Path::new("r141_fc/http_path.rs"),
            "r141_fc/http_path.rs",
            ok_http,
            &fc,
        ) {
            check_round141_fc_rules(&ctx, &mut f_ok);
        }
        assert!(f_ok.is_empty());

        let mut f_bio = Vec::new();
        let bad_bio =
            "fn calculate_skewness(v: &[f32]) -> f32 { let var = 1.0 / (n - 1.0); var }\n";
        if let Some(ctx) = RoundScanCtx::new(
            Path::new("r141_fc/sim_stats.rs"),
            "r141_fc/sim_stats.rs",
            bad_bio,
            &res,
        ) {
            check_round141_fc_rules(&ctx, &mut f_bio);
        }
        assert!(f_bio
            .iter()
            .any(|x| x.rule_code == "BIOSTAT-NIST-MOMENTS-SCALE-EQUIV-AND-FL-NORM-SLICE-001"));
    }
}
