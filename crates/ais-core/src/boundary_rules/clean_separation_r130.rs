use super::{extract_all_rust_fn_spans_with_1hop_helpers, make_finding, RoundScanCtx};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

use std::path::Path;

pub(super) fn check_round130_rules(
    root: &Path,
    ctx: &RoundScanCtx<'_>,
    findings: &mut Vec<Finding>,
) {
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/ais-cli/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
        || ctx.norm.ends_with(".md")
        || ctx.norm.contains("/docs/")
        || ctx.norm.starts_with("docs/")
    {
        return;
    }

    let is_agents =
        ctx.pallets.contains(&PalletKind::Agents) || ctx.pallets.contains(&PalletKind::Core);
    if !is_agents {
        return;
    }

    if ctx.norm == "infra/selfhost/docker-compose.yml"
        || ctx.norm.contains("relocated/r130/docker-compose.yml")
    {
        check_selfhost_compose_r130(ctx, findings);
        return;
    }

    let has_selfhost_dockerfile = root.join("infra/selfhost/Dockerfile").is_file();
    if ((ctx.norm == ".dockerignore" && has_selfhost_dockerfile)
        || ctx.norm.contains("relocated/r130/.dockerignore"))
        && ctx.raw.lines().any(|l| l.trim() == "crates")
    {
        findings.push(make_finding(
            "SELFHOST-COMPOSE-MULTISTAGE-AND-SQLD-AUTH-001",
            Severity::High,
            "Root .dockerignore must not exclude crates/ when infra/selfhost/Dockerfile builds from source",
            ctx.file.to_path_buf(),
            1,
        ));
        return;
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };
    check_freshprotocol_userdb_r130(ctx, prod, findings);
}

fn check_selfhost_compose_r130(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    let uses_sovereign_prebuilt = ctx.raw.contains("infra/Dockerfile.sovereign");
    let uses_selfhost = ctx.raw.contains("infra/selfhost/Dockerfile");
    let no_new_priv_count = ctx.raw.matches("no-new-privileges:true").count();
    let has_sqld_auth = ctx.raw.contains("SQLD_ADMIN_LISTEN_ADDR")
        && ctx.raw.contains("LIBSQL_ADMIN_AUTH_KEY")
        && ctx.raw.contains("SQLD_AUTH_JWT_KEY")
        && ctx.raw.contains("SQLD_ADMIN_KEY_ZAPLIT")
        && ctx.raw.contains("SQLD_JWT_SEED_ZAPLIT");
    if uses_sovereign_prebuilt || !uses_selfhost || no_new_priv_count < 2 || !has_sqld_auth {
        findings.push(make_finding(
            "SELFHOST-COMPOSE-MULTISTAGE-AND-SQLD-AUTH-001",
            Severity::High,
            "infra/selfhost/docker-compose.yml must build via infra/selfhost/Dockerfile, set no-new-privileges:true on all services, and configure sqld admin/JWT auth",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_freshprotocol_userdb_r130(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    if !prod.contains("struct ZaplitUserDbAdapter") {
        return;
    }

    let ns_spans = extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "namespace_name");
    let has_collision_prone_ns = ns_spans.iter().any(|b| {
        b.contains("replace(['.', '_'], \"-\")")
            || (!b.contains("Sha256::digest") && !b.contains("canonical_user_slug"))
    });
    let missing_dotdot_guard = prod.contains("fn sanitize_user_id(") && !prod.contains("\"..\"");

    let backup_spans = extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "backup_export");
    let raw_or_unchecked_backup = backup_spans.iter().any(|b| {
        b.contains("std::fs::read(&path)")
            || !b.contains("VACUUM INTO")
            || (!b.contains("COMMIT;") && !b.contains("validate_sqld_dump_complete"))
    });

    let reconcile_spans = extract_all_rust_fn_spans_with_1hop_helpers(
        prod,
        None,
        "reconcile_pending_anchors_with_substrate",
    );
    let silent_remote_reconcile = reconcile_spans
        .iter()
        .any(|b| b.contains("let _ = sqld_hrana_pipeline"));

    let ci_spans = extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "connection_info");
    let empty_remote_ci = ci_spans
        .iter()
        .any(|b| !b.contains("root_pipeline_url") && prod.contains("fn root_pipeline_url("));

    if has_collision_prone_ns
        || missing_dotdot_guard
        || raw_or_unchecked_backup
        || silent_remote_reconcile
        || empty_remote_ci
    {
        findings.push(make_finding(
            "FRESHPROTOCOL-USERDB-NAMESPACE-COLLISION-AND-BACKUP-001",
            Severity::Critical,
            "ZaplitUserDbAdapter must enforce SHA-256 collision-resistant <=63B namespaces, VACUUM INTO + COMMIT;-verified /dump backups, remote-first anchor reconcile, and JWT connection_info",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}
