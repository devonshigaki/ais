use super::{
    extract_all_rust_fn_spans, extract_all_rust_fn_spans_with_1hop_helpers, make_finding,
    RoundScanCtx,
};
use crate::findings::{Finding, Severity};
use crate::pallets::PalletKind;

pub(super) fn check_srv_w45_rules(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx.norm.contains("crates/ais-core/")
        || ctx.norm.contains("crates/ais-cli/")
        || ctx.norm.contains("crates/autoresearch-harness/")
        || ctx.norm.contains("xtask/")
        || ctx.norm.contains("node_modules/")
        || ctx.norm.contains("/target/")
    {
        return;
    }

    let is_srv =
        ctx.pallets.contains(&PalletKind::SovereignSrv) || ctx.pallets.contains(&PalletKind::Core);
    let is_fc =
        ctx.pallets.contains(&PalletKind::FreshCredit) || ctx.pallets.contains(&PalletKind::Core);

    if is_srv {
        check_srv_infra_w45(ctx, findings);
        if let Some(js) = ctx.js_prod.as_deref() {
            check_srv_js_w45(ctx, js, findings);
        }
    }

    let Some(prod) = ctx.rust_prod.as_deref() else {
        return;
    };

    if is_srv {
        check_srv_rust_w45(ctx, prod, findings);
    }
    if is_fc {
        check_fc_secret_debug_and_sqld_ssot_w45(ctx, prod, findings);
    }
}

fn check_srv_infra_w45(ctx: &RoundScanCtx<'_>, findings: &mut Vec<Finding>) {
    if ctx
        .norm
        .ends_with("infra/systemd/sovereign-chassis-unlock.service")
        || ctx.norm.contains("w45/sovereign-chassis-unlock.service")
    {
        let unit_sec = ctx.raw.split("[Service]").next().unwrap_or("");
        if !unit_sec.contains("StartLimitIntervalSec=") || !unit_sec.contains("StartLimitBurst=") {
            findings.push(make_finding(
                "SRV-CHASSIS-KDF-MIGRATION-AND-UNLOCK-STAMP-001",
                Severity::High,
                "sovereign-chassis-unlock.service must declare StartLimitIntervalSec= and StartLimitBurst= in [Unit] to prevent Cloudflare KMS unwrap quota exhaustion",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }

    if (ctx.norm.ends_with("infra/host-configs/smartd.conf")
        || ctx.norm.contains("w45/smartd.conf"))
        && ctx.raw.contains("S0WGNYAC200595")
        && !ctx.raw.contains("S0Z5NEAC810961")
    {
        findings.push(make_finding(
            "SRV-STORAGE-DR-SSD-L1-ISOLATION-AND-PARITY-001",
            Severity::High,
            "infra/host-configs/smartd.conf must register L1 DR SSD S0Z5NEAC810961 alongside S0WGNYAC200595/S0WGNYAC201185",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    if (ctx.norm.ends_with("infra/hardware/stock_specs.json")
        || ctx.norm.contains("w45/stock_specs.json"))
        && ctx.raw.contains("S0WGNYAC200595")
        && (!ctx.raw.contains("S0Z5NEAC810961") || !ctx.raw.contains("\"dr_ssd\""))
    {
        findings.push(make_finding(
            "SRV-STORAGE-DR-SSD-L1-ISOLATION-AND-PARITY-001",
            Severity::High,
            "infra/hardware/stock_specs.json must register L1 dr_ssd S0Z5NEAC810961 spec",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

fn check_srv_js_w45(ctx: &RoundScanCtx<'_>, js: &str, findings: &mut Vec<Finding>) {
    if ctx.norm.ends_with("infra/cloudflare/failover-worker.js")
        || ctx.norm.contains("w45/failover-worker.js")
    {
        let is_full_worker = js.contains("/_sovereign/") || js.contains("export default");
        let has_prep = js.contains("/_sovereign/prepare-failback")
            && js.contains("/_sovereign/fetch-failback-dump")
            && js.contains("failbackQuiescing");
        if is_full_worker && !has_prep {
            findings.push(make_finding(
                "SRV-FAILBACK-WORM-ISOLATED-PROMOTER-EXPORT-001",
                Severity::Critical,
                "failover-worker.js must expose fenced /_sovereign/prepare-failback and /_sovereign/fetch-failback-dump with failbackQuiescing write-fence",
                ctx.file.to_path_buf(),
                1,
            ));
        }
    }
}

fn has_hardcoded_sdx_block_path(prod: &str) -> bool {
    let deconcatted = prod
        .replace("\", \"", "")
        .replace("\",\"", "")
        .replace("\" + \"", "");
    for prefix in ["/sys/block/sd", "/dev/sd"] {
        let mut start = 0;
        while let Some(pos) = deconcatted[start..].find(prefix) {
            let abs = start + pos;
            let after_idx = abs + prefix.len();
            if let Some(ch) = deconcatted[after_idx..].chars().next() {
                if ch.is_ascii_lowercase() {
                    let line_start = deconcatted[..abs].rfind('\n').map_or(0, |i| i + 1);
                    let line = &deconcatted[line_start..abs];
                    if !line.contains(".remove(") {
                        return true;
                    }
                }
            }
            start = after_idx;
        }
    }
    for line in prod.lines() {
        let t = line.trim();
        if t.contains(".remove(") {
            continue;
        }
        let bytes = t.as_bytes();
        let mut i = 0;
        while i + 5 <= bytes.len() {
            if bytes[i] == b'"'
                && bytes[i + 1] == b's'
                && bytes[i + 2] == b'd'
                && bytes[i + 3].is_ascii_lowercase()
                && bytes[i + 4] == b'"'
                && (t.contains("==") || t.contains("!=") || t.contains("matches!"))
            {
                return true;
            }
            i += 1;
        }
    }
    false
}

fn check_srv_rust_w45(ctx: &RoundScanCtx<'_>, prod: &str, findings: &mut Vec<Finding>) {
    let is_srv_crate = ctx.norm.contains("crates/shigaki-srv/src/")
        || ctx.norm.contains("crates/shigaki-gcp-promoter/src/")
        || ctx.norm.contains("w45/");
    if !is_srv_crate {
        return;
    }

    if has_hardcoded_sdx_block_path(prod) {
        findings.push(make_finding(
            "SRV-NO-HARDCODED-SDX-BLOCK-PATH-001",
            Severity::High,
            "Production Rust must not hardcode /sys/block/sdX or /dev/sdX paths (use /dev/disk/by-id or mountinfo resolution)",
            ctx.file.to_path_buf(),
            1,
        ));
    }

    if ctx.norm.ends_with("chassis_vault.rs") || ctx.norm.contains("w45/chassis_vault.rs") {
        for span in extract_all_rust_fn_spans_with_1hop_helpers(prod, None, "unlock_chassis_vault")
        {
            if !span.contains("derive_chassis_boot_key_v1")
                || !span.contains("migrate_chassis_keyslot_to_v2")
                || !span.contains("CHASSIS_KEY_MISMATCH_STAMP")
            {
                findings.push(make_finding(
                    "SRV-CHASSIS-KDF-MIGRATION-AND-UNLOCK-STAMP-001",
                    Severity::Critical,
                    "chassis_vault.rs::unlock_chassis_vault must support v1->v2 keyslot migration and CHASSIS_KEY_MISMATCH_STAMP pre-KMS circuit breaker",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if ctx.norm.ends_with("psi.rs") || ctx.norm.contains("w45/psi.rs") {
        for span in extract_all_rust_fn_spans_with_1hop_helpers(
            prod,
            None,
            "reconcile_sqld_from_gcs_manifest",
        ) {
            if span.contains("storage.googleapis.com")
                || span.contains("mint_gcs_access_token_native")
                || !span.contains("prepare-failback")
                || !span.contains("fetch-failback-dump")
            {
                findings.push(make_finding(
                    "SRV-FAILBACK-WORM-ISOLATED-PROMOTER-EXPORT-001",
                    Severity::Critical,
                    "psi.rs::reconcile_sqld_from_gcs_manifest must fetch dumps via coordinator-proxied prepare-failback/fetch-failback-dump without bypassing WORM IAM",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if ctx.norm.ends_with("shigaki-gcp-promoter/src/http.rs")
        || ctx.norm.contains("w45/promoter_http.rs")
    {
        for span in extract_all_rust_fn_spans(prod, None, "route_post") {
            if span.contains("\"/export-standby\"")
                && (!span.contains("load_active_promotion_marker")
                    || !span.contains("\"/fetch-failback-dump\"")
                    || !span.contains("fetch_failback_blob_bytes"))
            {
                findings.push(make_finding(
                    "SRV-FAILBACK-WORM-ISOLATED-PROMOTER-EXPORT-001",
                    Severity::Critical,
                    "shigaki-gcp-promoter/src/http.rs must load active_promotion.json in /export-standby and expose regex-validated /fetch-failback-dump",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }

    if ctx.norm.ends_with("disk_healer.rs") || ctx.norm.contains("w45/disk_healer.rs") {
        if let Some(ssd_arr) = prod
            .split("SSD_BY_IDS")
            .nth(1)
            .and_then(|s| s.split(';').next())
        {
            if ssd_arr.contains("S0Z5NEAC810961") || !prod.contains("DR_SSD_BY_ID") {
                findings.push(make_finding(
                    "SRV-STORAGE-DR-SSD-L1-ISOLATION-AND-PARITY-001",
                    Severity::High,
                    "disk_healer.rs must track S0Z5NEAC810961 as L1 DR_SSD_BY_ID outside L2-fencing SSD_BY_IDS",
                    ctx.file.to_path_buf(),
                    1,
                ));
            }
        }
    }

    if ctx.norm.ends_with("hw_reliability.rs") || ctx.norm.contains("w45/hw_reliability.rs") {
        for span in extract_all_rust_fn_spans(prod, None, "default_drive_specs") {
            if !span.contains("DR_SSD_BY_ID") || !span.contains("\"dr_ssd\"") {
                findings.push(make_finding(
                    "SRV-STORAGE-DR-SSD-L1-ISOLATION-AND-PARITY-001",
                    Severity::High,
                    "hw_reliability.rs::default_drive_specs must register DR_SSD_BY_ID as dr_ssd",
                    ctx.file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
}

fn has_derive_debug_on_secret_struct(prod: &str) -> bool {
    let secret_fields = [
        "api_token",
        "sqld_admin_key",
        "admin_token",
        "bearer_token",
        "auth_token",
        "read_only_token",
    ];
    let lines: Vec<&str> = prod.lines().collect();
    for (idx, line) in lines.iter().enumerate() {
        let t = line.trim();
        if !(t.starts_with("pub struct ") || t.starts_with("struct ")) {
            continue;
        }
        let attr_start = idx.saturating_sub(6);
        let attrs = lines[attr_start..idx].join(" ");
        let compact_attrs: String = attrs.chars().filter(|c| !c.is_whitespace()).collect();
        let has_derive_debug = compact_attrs.contains("#[derive(")
            && (compact_attrs.contains("(Debug,")
                || compact_attrs.contains("(Debug)")
                || compact_attrs.contains(",Debug,")
                || compact_attrs.contains(",Debug)"));
        if !has_derive_debug {
            continue;
        }
        let body_end = (idx + 18).min(lines.len());
        let body = lines[idx..body_end].join("\n");
        let is_secret_struct = secret_fields.iter().any(|sf| body.contains(sf))
            || (t.contains("VaultConnectionInfo") && body.contains("token:"));
        if is_secret_struct {
            return true;
        }
    }
    false
}

fn has_unsanitized_reqwest_send_err(prod: &str) -> bool {
    let lines: Vec<&str> = prod.lines().collect();
    for (idx, line) in lines.iter().enumerate() {
        if !line.contains(".send()") {
            continue;
        }
        let win_end = (idx + 10).min(lines.len());
        let win = lines[idx..win_end].join(" ");
        if win.contains(".map_err(")
            && !win.contains(".without_url()")
            && (win.contains("RequestFailed")
                || win.contains("TransportError::Http(")
                || win.contains("anyhow::anyhow!")
                || win.contains("format!(\"Failed to reach"))
        {
            return true;
        }
    }
    false
}

fn check_fc_secret_debug_and_sqld_ssot_w45(
    ctx: &RoundScanCtx<'_>,
    prod: &str,
    findings: &mut Vec<Finding>,
) {
    let is_target = ctx.norm.ends_with("sqld-adapter/src/lib.rs")
        || ctx.norm.ends_with("services/turso_platform.rs")
        || ctx.norm.ends_with("services/user_database.rs")
        || ctx.norm.ends_with("services/user_vault.rs")
        || ctx.norm.ends_with("routes/data_plane.rs")
        || ctx.norm.contains("w45/fc_");
    if !is_target {
        return;
    }

    if has_derive_debug_on_secret_struct(prod) || has_unsanitized_reqwest_send_err(prod) {
        findings.push(make_finding(
            "FC-SECRET-STRUCT-REDACTED-DEBUG-AND-SQLD-SSOT-001",
            Severity::High,
            "FreshCredit sqld/vault structs holding tokens must implement redacted fmt::Debug (never #[derive(Debug)]) and strip URLs via .without_url() on reqwest errors",
            ctx.file.to_path_buf(),
            1,
        ));
        return;
    }

    let is_consumer = ctx.norm.ends_with("services/turso_platform.rs")
        || ctx.norm.ends_with("services/user_vault.rs")
        || ctx.norm.ends_with("routes/data_plane.rs")
        || ctx.norm.contains("w45/fc_consumer");
    if is_consumer
        && (prod.contains(".ends_with(\".svc.cluster.local\")")
            || prod.contains("api_base.contains(\".svc.cluster.local\")")
            || prod.contains("base.contains(\".svc.cluster.local\")"))
    {
        findings.push(make_finding(
            "FC-SECRET-STRUCT-REDACTED-DEBUG-AND-SQLD-SSOT-001",
            Severity::High,
            "apps/product/{app,api} must delegate internal sqld endpoint detection and :8081->:8080 .svc.cluster.local URL formatting to sqld_adapter SSOT",
            ctx.file.to_path_buf(),
            1,
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn w45_smoke_covers_all_paths() {
        let pallets = BTreeSet::from([
            PalletKind::Core,
            PalletKind::FreshCredit,
            PalletKind::SovereignSrv,
        ]);
        let mut out = Vec::new();
        for (rel, src) in [
            ("w45/verify.rs", "fn f() { let _ = \"/dev/sda\"; }"),
            (
                "w45/fc_vault.rs",
                "#[derive(Debug)]\npub struct S { api_token: String }",
            ),
            (
                "w45/failover-worker.js",
                "export default { async fetch() { return new Response('ok'); } }",
            ),
        ] {
            if let Some(ctx) = RoundScanCtx::new(Path::new(rel), rel, src, &pallets) {
                check_srv_w45_rules(&ctx, &mut out);
            }
        }
        assert_eq!(out.len(), 3);
    }
}
