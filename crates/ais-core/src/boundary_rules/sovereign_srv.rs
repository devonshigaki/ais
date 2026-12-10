use super::{is_test_or_vendor, make_finding};
use crate::findings::{Finding, Severity};
use std::fs;
use std::path::Path;

#[path = "sovereign_srv_host.rs"]
mod sovereign_srv_host;
#[path = "sovereign_srv_runtime.rs"]
mod sovereign_srv_runtime;

pub(super) fn check_sovereign_srv_file(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if is_test_or_vendor(rel_str) {
        return;
    }
    check_srv_app_and_repo_sep(file, rel_str, content, findings);
    check_k8s_ns_tombstone(file, rel_str, content, findings);
    check_srv_cloudflare_and_dr(file, rel_str, content, findings);
    sovereign_srv_host::check_srv_ebpf_and_host(file, rel_str, content, findings);
    sovereign_srv_runtime::check_srv_docker_systemd_and_atomic(file, rel_str, content, findings);
    check_srv_agent_and_gpu_governor(file, rel_str, content, findings);
    check_round10_cni_vap(file, rel_str, content, findings);
    check_round10_ups_promoter(file, rel_str, content, findings);
    check_v14_srv_mail_gpu_sablier_deploy(file, rel_str, content, findings);
}

fn check_k8s_ns_tombstone(file: &Path, rel_str: &str, content: &str, findings: &mut Vec<Finding>) {
    let is_relevant_ext = matches!(
        file.extension().and_then(|e| e.to_str()),
        Some("rs" | "yaml" | "yml" | "sh")
    );
    if !is_relevant_ext {
        return;
    }
    let scan = if rel_str.ends_with(".rs") {
        crate::ast::strip_cfg_test_blocks(content)
    } else {
        content.to_string()
    };
    for (idx, line) in scan.lines().enumerate() {
        let t = line.trim();
        if t.starts_with("//") || t.starts_with('#') {
            continue;
        }
        let has_ns_flag = t.contains("-n freshcredit ")
            || t.contains("-n freshcredit\"")
            || t.contains("-n freshcredit'")
            || t.ends_with("-n freshcredit")
            || t.contains("--namespace=freshcredit ")
            || t.contains("--namespace freshcredit ")
            || t.contains(".freshcredit.svc.cluster.local");
        let is_exact_yaml_ns = (rel_str.ends_with(".yaml") || rel_str.ends_with(".yml"))
            && t.split('#')
                .next()
                .unwrap_or("")
                .trim()
                .strip_prefix("namespace:")
                .is_some_and(|v| v.trim().trim_matches(['"', '\'']) == "freshcredit");
        if has_ns_flag || is_exact_yaml_ns {
            findings.push(make_finding(
                "K8S-NS-TOMBSTONE-001",
                Severity::Critical,
                "References deleted pre-migration K8s namespace `freshcredit`; target `freshcredit-com`",
                file.to_path_buf(),
                idx + 1,
            ));
            break;
        }
    }
}

fn check_srv_app_and_repo_sep(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.starts_with("crates/") && rel_str.ends_with(".rs") {
        for kw in ["AlphaGenome::", "Boltz2", "docas_genomics"] {
            if content.contains(kw) {
                findings.push(make_finding(
                    "SRV-APP-001",
                    Severity::Critical,
                    format!(
                        "Bare-metal shigaki-srv crate contains application/genomics symbol '{kw}'"
                    ),
                    file.to_path_buf(),
                    1,
                ));
            }
        }
        for kw in ["rppg_bpm", "fnirs_", "muse_lsl"] {
            if content.contains(kw) {
                findings.push(make_finding(
                    "REPO-SEP-003",
                    Severity::Critical,
                    format!(
                        "Bare-metal shigaki-srv crate contains migrated biometric symbol '{kw}'"
                    ),
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
    if (rel_str.contains("infra/scripts/") || rel_str.contains("infra/systemd/"))
        && content.contains("docker system prune -a")
    {
        findings.push(make_finding(
            "SRV-CRON-001",
            Severity::High,
            "Host maintenance job executes `docker system prune -a`, risking eviction of local :sovereign K3s images",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("crates/shigaki-srv/src/dr/mod.rs")
        && content.contains("SPARE_COLD_MEDIA_DIR")
    {
        findings.push(make_finding(
            "REPO-SEP-001",
            Severity::Medium,
            "Migrated cold_media constant SPARE_COLD_MEDIA_DIR still defined in shigaki-srv/src/dr/mod.rs",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("crates/shigaki-srv/src/verify/security.rs") {
        if !content.contains("media_models.toml") {
            findings.push(make_finding(
                "REPO-SEP-001",
                Severity::Medium,
                "verify/security.rs does not audit host disk for orphaned /etc/freshcredit/media_models.toml & media_* secrets after K8s migration",
                file.to_path_buf(),
                1,
            ));
        }
        if !content.contains("sovereign-media-gateway.service")
            || !content.contains("99-sovereign-av.rules")
        {
            findings.push(make_finding(
                "REPO-SEP-003",
                Severity::Medium,
                "verify/security.rs does not audit host /etc/systemd/system & /etc/udev/rules.d for orphaned migrated media/av units",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.contains("crates/shigaki-srv/src/media_ai/")
        || rel_str.ends_with("sovereign-media-gateway.service")
        || rel_str.ends_with("media_models.toml")
        || rel_str.ends_with("99-sovereign-av.rules")
        || rel_str.ends_with(".go")
        || rel_str.ends_with(".py")
    {
        findings.push(make_finding(
            "REPO-SEP-005",
            Severity::High,
            format!(
                "Migrated/forbidden non-Rust or media_ai artifact present in shigaki-srv: {rel_str}"
            ),
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("infra/scripts/sovereign-update") {
        let code_lines = content
            .lines()
            .filter(|l| {
                let t = l.trim();
                !t.is_empty() && !t.starts_with('#')
            })
            .count();
        if code_lines > 5 {
            findings.push(make_finding(
                "REPO-SEP-005",
                Severity::Medium,
                "infra/scripts/sovereign-update still contains inline bash logic; delegate to native `shigaki-srv system-update`",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/ops/gcs_vault.rs")
        && content.contains("fn curl_post_json_bearer(")
    {
        findings.push(make_finding(
            "REPO-SEP-005",
            Severity::Medium,
            "ops/gcs_vault.rs retains dead curl_post_json_bearer writing JSON payloads to /dev/shm",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.contains("crates/docas-genomics-promoter/")
        || rel_str.ends_with("infra/cloud-burst/ephemeral_vm_bootstrap.sh")
        || rel_str.contains("infra/cloudflare/genomics-standby/")
    {
        findings.push(make_finding(
            "REPO-SEP-008",
            Severity::Critical,
            format!(
                "Migrated genomics/application artifact must not reside in shigaki-srv: {rel_str}"
            ),
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.starts_with("crates/shigaki-srv") && rel_str.ends_with(".rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        for bad in [
            "AlphaGenomeAdapter",
            "boltz2",
            "muse_fnirs",
            "Library/Messages/chat.db",
            "knowledgeC.db",
        ] {
            if prod.contains(bad) {
                findings.push(make_finding(
                    "REPO-SEP-008",
                    Severity::Critical,
                    format!("{rel_str} references migrated genomics/research marker '{bad}'"),
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
}

fn check_srv_cloudflare_and_dr(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("infra/cloudflare/failover-worker.js") {
        let has_plain_http_standby = content.lines().any(|l| {
            let t = l.trim();
            !t.starts_with("//")
                && t.contains("\"http://")
                && (t.contains("standby") || t.contains(".freshcredit.com"))
        });
        let has_async_dirty_fire = content.contains("ctx.waitUntil(markP)")
            || (content.contains("waitUntil(")
                && content.split("waitUntil(").skip(1).any(|chunk| {
                    let window: String = chunk.chars().take(160).collect();
                    window.contains("mark-gcp-dirty")
                }));
        if has_plain_http_standby || has_async_dirty_fire {
            findings.push(make_finding(
                "SRV-CONSENSUS-001",
                Severity::Critical,
                "failover-worker.js uses cleartext http:// standby URL or unawaited waitUntil() for /mark-gcp-dirty",
                file.to_path_buf(),
                1,
            ));
        }
        if let Some(idx) = content.find("async handleUnsealUnwrap(") {
            let body: String = content[idx..].chars().take(3200).collect();
            let fetch_pos = body.find("await fetch(");
            let update_pos = body.find("unwrap_count = ?");
            if let Some(fp) = fetch_pos {
                if update_pos.is_none_or(|up| up >= fp) {
                    findings.push(make_finding(
                        "SRV-DO-GATE-001",
                        Severity::Critical,
                        "Durable Object handleUnsealUnwrap awaits external fetch() before atomically incrementing unwrap_count in SQLite (input-gate rate-limit bypass)",
                        file.to_path_buf(),
                        1,
                    ));
                }
            }
        }
        if let Some(ws_idx) = content.find("async function handleWebSocketUpgrade(") {
            let ws_body: String = content[ws_idx..].chars().take(1200).collect();
            if !ws_body.contains("mark-gcp-dirty") {
                findings.push(make_finding(
                    "SRV-CONSENSUS-002",
                    Severity::Critical,
                    "handleWebSocketUpgrade proxies stateful WebSockets without marking /mark-gcp-dirty (Hrana SQL split-brain)",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
        if let Some(al_idx) = content.find("async alarm(") {
            let al_body: String = content[al_idx..].chars().take(2400).collect();
            if al_body.contains("STATEFUL_GCP_STANDBY[row.host]")
                && !al_body.contains("resolveStatefulStandbyTarget(")
            {
                findings.push(make_finding(
                    "SRV-CONSENSUS-002",
                    Severity::High,
                    "Durable Object alarm() hardcodes STATEFUL_GCP_STANDBY[row.host] instead of resolveStatefulStandbyTarget",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
        if let Some(bw_idx) = content.find("\"/buffer-webhook\"") {
            let bw_body: String = content[bw_idx..].chars().take(1400).collect();
            if !bw_body.contains("startsWith(\"//\")") && !bw_body.contains("isValidWebhookTarget")
            {
                findings.push(make_finding(
                    "SRV-CONSENSUS-002",
                    Severity::High,
                    "/buffer-webhook persists item.host/item.path without validating domain and path prefix (SSRF / authority injection)",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
        if let Some(gc_idx) = content.find("async function getCoordinatorState(") {
            let gc_body: String = content[gc_idx..].chars().take(480).collect();
            if gc_body.contains("if (age < 2000)") && !gc_body.contains("isReadOnly && age < 2000")
            {
                findings.push(make_finding(
                    "SRV-CONSENSUS-003",
                    Severity::Critical,
                    "getCoordinatorState returns 2s cachedCoord even for mutating (!isReadOnly) requests (split-brain race)",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
        if content
            .contains("const target = STATELESS_GCP_FALLBACK[host] || STATEFUL_GCP_STANDBY[host];")
        {
            findings.push(make_finding(
                "SRV-CONSENSUS-003",
                Severity::High,
                "OVERLOAD_BURST routes reads to unhydrated STATEFUL_GCP_STANDBY while bareMetal is active",
                file.to_path_buf(),
                1,
            ));
        }
        if let Some(ind_idx) = content.find("handleIndependentEntityFetch(") {
            let fetch_idx = content.find("async fetch(request, env, ctx)").unwrap_or(0);
            let ws_idx = content
                .find("handleWebSocketUpgrade(")
                .unwrap_or(usize::MAX);
            if fetch_idx < ind_idx && ind_idx < ws_idx {
                findings.push(make_finding(
                    "SRV-CONSENSUS-003",
                    Severity::Medium,
                    "fetch() calls handleIndependentEntityFetch before WebSocket upgrade check (short AbortController kills entity WS)",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
        if content.contains("async tryPromoteGcp(")
            && (!content.contains("promotingEpochInFlight")
                || !content.contains("const fenceEpoch = request.headers.get(\"X-Fencing-Epoch\")"))
        {
            findings.push(make_finding(
                "SRV-CONSENSUS-004",
                Severity::High,
                "failover-worker.js lacks single-flight promotingEpochInFlight guard or X-Fencing-Epoch stale-epoch check on /fence and /mark-gcp-dirty",
                file.to_path_buf(),
                1,
            ));
        }
    }
    check_srv_dr_and_promoter(file, rel_str, content, findings);
}

fn check_srv_dr_and_promoter(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    check_srv_dr_verify_and_systemd(file, rel_str, content, findings);
    check_srv_cgroups_ebpf_and_cf(file, rel_str, content, findings);
    check_srv_gcp_promoter_and_hydrate(file, rel_str, content, findings);
}

fn check_srv_dr_verify_and_systemd(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("crates/shigaki-srv/src/dr/mod.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if let Some(idx) = prod.find("PRIMARY_MIRROR_TARGETS") {
            let decl: String = prod[idx..].chars().take(320).collect();
            let stmt = decl.split("];").next().unwrap_or(&decl);
            if stmt.contains("/archive") {
                findings.push(make_finding(
                    "DR-DEGRADED-MIRROR-001",
                    Severity::Critical,
                    "PRIMARY_MIRROR_TARGETS includes degraded /archive spindle; isolate /archive to post-cloud ARCHIVE_MIRROR_TARGET",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/dr/verify.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("\"postgres_\"")
            && (prod.contains("latest_matching_file") || prod.contains("has_recent_artifact("))
        {
            findings.push(make_finding(
                "DR-PREFIX-001",
                Severity::Critical,
                "DR RPO lookup uses unanchored \"postgres_\" prefix (collides with postgres_zaplit_* and skips primary satellite-postgres)",
                file.to_path_buf(),
                1,
            ));
        }
        if (prod.contains("fn run_dr_archive_sync(") || prod.contains("ARCHIVE_MIRROR_TARGET"))
            && (!prod.contains("check_archive_spindle_ready") || !prod.contains("--kill-after"))
        {
            findings.push(make_finding(
                "DR-DEGRADED-MIRROR-001",
                Severity::High,
                "dr/verify.rs archive mirror sync omits check_archive_spindle_ready or timeout --kill-after guard",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("infra/systemd/unified-dr.service") {
        let gcs_pos = content.find("dr-gcs-push");
        let az_pos = content.find("dr-azure-push");
        let arch_pos = content.find("ExecStartPost=-/usr/local/bin/shigaki-srv dr-archive-sync");
        let sync_ordered =
            matches!((gcs_pos, az_pos, arch_pos), (Some(g), Some(a), Some(ar)) if ar > g && ar > a);
        if !sync_ordered {
            findings.push(make_finding(
                "DR-DEGRADED-MIRROR-001",
                Severity::High,
                "unified-dr.service must invoke dr-archive-sync solely via non-fatal ExecStartPost=- AFTER dr-gcs-push and dr-azure-push",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/dr/rpo.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("\"postgres_\"")
            && (prod.contains("latest_matching_file") || prod.contains("has_recent_artifact("))
        {
            findings.push(make_finding(
                "DR-PREFIX-001",
                Severity::Critical,
                "DR RPO lookup uses unanchored \"postgres_\" prefix (collides with postgres_zaplit_* and skips primary satellite-postgres)",
                file.to_path_buf(),
                1,
            ));
        }
    }
}

fn check_srv_cgroups_ebpf_and_cf(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("crates/shigaki-srv/src/cgroups.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("fn enforce_vault_no_swap(")
            && (!prod.contains("include_parent_pod_slice")
                || !prod.contains("\"traefik\"")
                || !prod.contains("\"cloudflared\""))
        {
            findings.push(make_finding(
                "SRV-CGROUP-001",
                Severity::High,
                "cgroups.rs enforce_vault_no_swap must include parent pod slices and protect traefik + cloudflared",
                file.to_path_buf(),
                1,
            ));
        }
        if prod.contains("fn enforce_postgres_memory_high(") && !prod.contains("O_NONBLOCK") {
            findings.push(make_finding(
                "SRV-CGROUP-001",
                Severity::High,
                "cgroups.rs enforce_postgres_memory_high must write memory.high using O_NONBLOCK",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/ebpf_trace.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("fn spawn_ring_consumer(")
            && !prod.contains("maybe_enforce_protected_cgroups")
        {
            findings.push(make_finding(
                "SRV-CGROUP-001",
                Severity::High,
                "ebpf_trace.rs spawn_ring_consumer must periodically re-enforce protected cgroups via maybe_enforce_protected_cgroups",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/cf.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        for banned_cmd in [
            "Command::new(\"npx\")",
            "Command::new(\"npm\")",
            "Command::new(\"pnpm\")",
            "Command::new(\"wrangler\")",
        ] {
            if prod.contains(banned_cmd) {
                findings.push(make_finding(
                    "EDGE-PROVENANCE-001",
                    Severity::Critical,
                    format!("cf.rs invokes unpinned Node/npm subprocess ({banned_cmd}) instead of native Cloudflare /content API"),
                    file.to_path_buf(),
                    1,
                ));
            }
        }
        if prod.contains("fn run_cf_deploy_worker_async(")
            && !prod.contains("SCOPED_ENV_PATH")
            && (!prod.contains("/content")
                || !prod.contains("main_module")
                || !prod.contains("BUILTIN_WORKER_SCRIPT_SHA256")
                || !prod.contains("cf_worker_deployed.sha256"))
        {
            findings.push(make_finding(
                "EDGE-PROVENANCE-001",
                Severity::High,
                "cf.rs run_cf_deploy_worker_async must upload via /content with main_module, BUILTIN_WORKER_SCRIPT_SHA256, and cf_worker_deployed.sha256",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/verify/telemetry.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("fn evaluate_epoch_coordinator_json(")
            && (!prod.contains("evaluate_epoch_coordinator_json_strict")
                || !prod.contains("workerScriptSha256"))
        {
            findings.push(make_finding(
                "EDGE-PROVENANCE-001",
                Severity::High,
                "verify/telemetry.rs must enforce workerScriptSha256 provenance via evaluate_epoch_coordinator_json_strict",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/psi.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("fn format_edge_coordinator_prom(")
            && !prod.contains("shigaki_edge_worker_provenance_attested")
        {
            findings.push(make_finding(
                "EDGE-PROVENANCE-001",
                Severity::High,
                "psi.rs format_edge_coordinator_prom must export shigaki_edge_worker_provenance_attested",
                file.to_path_buf(),
                1,
            ));
        }
    }
}

fn check_srv_gcp_promoter_and_hydrate(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("infra/gcp-libsql-standby/hydrate.go") {
        findings.push(make_finding(
            "REPO-SEP-004",
            Severity::High,
            "Legacy Go standby hydrator violates Pure-Rust LANG-RUST-001; migrate to crates/shigaki-gcp-promoter/src/bin/hydrate_sqld.rs",
            file.to_path_buf(),
            1,
        ));
        if content.contains("validateSQLiteBytes(")
            && (!content.contains("hdr[28:32]")
                || !content.contains("io.LimitReader")
                || !content.contains(".Sync()"))
        {
            findings.push(make_finding(
                "DR-HYDRATE-001",
                Severity::High,
                "hydrate.go lacks SQLite header [28:32] page-count verification, io.LimitReader stream bounds, or f.Sync() before Rename",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-gcp-promoter/src/bin/hydrate_sqld.rs")
        && (!content.contains("28..32")
            || !content.contains("PROMOTED_SQLD_SHA256")
            || !content.contains("sync_all"))
    {
        findings.push(make_finding(
            "DR-HYDRATE-002",
            Severity::High,
            "hydrate_sqld.rs lacks SQLite header [28..32] page-count verification, PROMOTED_SQLD_SHA256 digest binding, or sync_all()",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("crates/shigaki-gcp-promoter/src/gcp.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("fn trigger_libsql_hydration(") && !prod.contains("PROMOTED_SQLD_SHA256") {
            findings.push(make_finding(
                "DR-HYDRATE-002",
                Severity::High,
                "trigger_libsql_hydration does not bind PROMOTED_SQLD_SHA256 into Cloud Run standby hydration",
                file.to_path_buf(),
                1,
            ));
        }
        if prod.contains("key_meta[\"ciphertext_sha256\"].as_str().unwrap_or(\"\")") {
            findings.push(make_finding(
                "CRYPTO-SHIGV2-001",
                Severity::High,
                "hydrate_latest_postgres_snapshot defaults missing ciphertext_sha256 to empty string",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-gcp-promoter/src/cloud.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("fn promote_provider_standby(")
            && (!prod.contains("ciphertext_sha256")
                || (!prod.contains("ConstantTimeEq") && !prod.contains("constant_time_secret_eq"))
                || !prod.contains("SHIGV2"))
        {
            findings.push(make_finding(
                "CRYPTO-MULTICLOUD-001",
                Severity::Critical,
                "cloud::promote_provider_standby unwraps multi-cloud DEK without downloading .enc and verifying SHIGV2 header + ConstantTimeEq ciphertext_sha256",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-gcp-promoter/src/http.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("fn resolve_request_epoch(") && prod.contains("(None, None) => Ok(1)") {
            findings.push(make_finding(
                "SRV-CONSENSUS-002",
                Severity::High,
                "Promoter resolve_request_epoch defaults omitted epoch to Ok(1) instead of rejecting with 400 Bad Request",
                file.to_path_buf(),
                1,
            ));
        }
        if prod.contains("TcpListener::bind") && !prod.contains("Semaphore") {
            findings.push(make_finding(
                "SRV-CONSENSUS-002",
                Severity::Medium,
                "Promoter http::serve spawns unbounded connections without tokio::sync::Semaphore cap",
                file.to_path_buf(),
                1,
            ));
        }
    }
}

pub(super) fn check_sovereign_cgroup_5way_parity(root: &Path, findings: &mut Vec<Finding>) {
    let cgroups_path = root.join("crates/shigaki-srv/src/cgroups.rs");
    if !cgroups_path.is_file() {
        return;
    }
    let cgroups = fs::read_to_string(&cgroups_path).unwrap_or_default();
    let ebpf_sec = fs::read_to_string(root.join("crates/shigaki-srv-ebpf/src/security_audit.rs"))
        .unwrap_or_default();
    let ebpf_trace =
        fs::read_to_string(root.join("crates/shigaki-srv/src/ebpf_trace.rs")).unwrap_or_default();
    let verify_sec = fs::read_to_string(root.join("crates/shigaki-srv/src/verify/security.rs"))
        .unwrap_or_default();
    for needle in ["vault", "postgres", "pgbouncer", "sqld", "freshcredit-med"] {
        if !cgroups.contains(needle)
            || (!ebpf_sec.is_empty() && !ebpf_sec.contains(&needle[..needle.len().min(8)]))
            || (!ebpf_trace.is_empty() && !ebpf_trace.contains(needle))
        {
            findings.push(make_finding(
                "SRV-CGROUP-001",
                Severity::Critical,
                format!("Protected workload '{needle}' missing from 5-way non-swap parity (cgroups.rs / security_audit.rs / ebpf_trace.rs)"),
                cgroups_path.clone(),
                1,
            ));
        }
    }
    if cgroups.contains("fn enforce_vault_no_swap(")
        && (!cgroups.contains("include_parent_pod_slice")
            || !cgroups.contains("\"traefik\"")
            || !cgroups.contains("\"cloudflared\""))
    {
        findings.push(make_finding(
            "SRV-CGROUP-001",
            Severity::High,
            "cgroups.rs missing hierarchical include_parent_pod_slice or traefik/cloudflared swap protection",
            cgroups_path.clone(),
            1,
        ));
    }
    if !ebpf_trace.is_empty() && !ebpf_trace.contains("maybe_enforce_protected_cgroups") {
        findings.push(make_finding(
            "SRV-CGROUP-001",
            Severity::High,
            "ebpf_trace.rs missing periodic maybe_enforce_protected_cgroups enforcement",
            root.join("crates/shigaki-srv/src/ebpf_trace.rs"),
            1,
        ));
    }
    if !verify_sec.is_empty() && !verify_sec.contains("freshcredit-med") {
        findings.push(make_finding(
            "SRV-CGROUP-001",
            Severity::High,
            "verify/security.rs missing earlyoom --avoid check for freshcredit-med",
            root.join("crates/shigaki-srv/src/verify/security.rs"),
            1,
        ));
    }
}

pub(super) fn check_sovereign_cni_pairing(root: &Path, findings: &mut Vec<Finding>) {
    let sock_path = root.join("infra/systemd/sovereign-whisper-cni-proxy.socket");
    let Ok(sock) = fs::read_to_string(&sock_path) else {
        return;
    };
    if sock.contains("10.42.0.1:8091") {
        let net_path = root.join("infra/k8s/02-network-policies.yaml");
        let net = fs::read_to_string(&net_path).unwrap_or_default();
        if !net.contains("protect-media-gateway") || !net.contains("10.42.0.1/32") {
            findings.push(make_finding(
                "SRV-CNI-001",
                Severity::Critical,
                "sovereign-whisper-cni-proxy.socket exposes 10.42.0.1:8091 without matching protect-media-gateway NetworkPolicy",
                sock_path,
                1,
            ));
        }
    }
}

pub(super) fn prod_has_entity_pg_backup_gap(content: &str) -> bool {
    let prod = crate::ast::strip_cfg_test_blocks(content);
    prod.contains("fn backup_fc_sqlite_dir(")
        && !prod.contains("backup_entity_postgres_physical_basebackups")
}

fn check_srv_agent_and_gpu_governor(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("crates/shigaki-srv/src/ai_gsd.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("fn run_mail_radar(") || prod.contains("fn run_crm_dedup(") {
            findings.push(make_finding(
                "SRV-AGENT-BOUNDARY-001",
                Severity::Critical,
                "shigaki-srv ai_gsd.rs must remain pure server-agent; migrate mail_radar and crm_dedup to agents repo",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("infra/systemd/sovereign-meet-transcriber.service")
        && (content.contains("User=root") || content.contains("CAP_DAC_OVERRIDE"))
    {
        findings.push(make_finding(
            "MEET-NONROOT-ISOLATION-001",
            Severity::Critical,
            "sovereign-meet-transcriber.service must run non-root without CAP_DAC_OVERRIDE",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("crates/shigaki-srv/src/gpu_governor.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if !prod.contains("DrainAtSavepoint")
            || !prod.contains("CriticalPreempt")
            || !prod.contains("coffin_manson_stress_multiplier")
        {
            findings.push(make_finding(
                "GPU-THERMAL-SAVEPOINT-001",
                Severity::Critical,
                "gpu_governor.rs must enforce DrainAtSavepoint, CriticalPreempt, and coffin_manson_stress_multiplier",
                file.to_path_buf(),
                1,
            ));
        }
    }
}

fn check_round10_cni_vap(file: &Path, rel_str: &str, content: &str, findings: &mut Vec<Finding>) {
    if rel_str.ends_with("infra/k8s/00-admission-policies.yaml")
        && content.contains("sovereign-netpol-union-policy")
        && (!content.contains("protect-sovereign-agent")
            || !content.contains("t.ipBlock.cidr != '10.42.0.1/32'"))
    {
        findings.push(make_finding(
            "SRV-CNI-VAP-TOTALITY-001",
            Severity::Critical,
            "00-admission-policies.yaml must protect protect-sovereign-agent and deny unauthorized 10.42.0.1/32 CNI egress globally",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("infra/k8s/02-network-policies.yaml") {
        for val in super::clean_separation::parse_yaml_docs(content) {
            let kind = val.get("kind").and_then(|v| v.as_str()).unwrap_or("");
            let name = val
                .get("metadata")
                .and_then(|m| m.get("name"))
                .and_then(|n| n.as_str())
                .unwrap_or("");
            let doc = serde_yaml::to_string(&val).unwrap_or_default();
            if name == "protect-sovereign-agent"
                && kind == "NetworkPolicy"
                && (!doc.contains("10.42.0.1/32")
                    || doc.contains("10.42.0.0/16")
                    || doc.contains("10.43.0.0/16"))
            {
                findings.push(make_finding(
                    "SRV-CNI-VAP-TOTALITY-001",
                    Severity::Critical,
                    "protect-sovereign-agent must allow hostNetwork Traefik (10.42.0.1/32 ingress) and forbid wildcard 10.42.0.0/16 or 10.43.0.0/16 egress",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/ops/beta_deploy.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("fn sync_live_systemd_and_traefik(") && !prod.contains(".socket") {
            findings.push(make_finding(
                "SRV-CNI-VAP-TOTALITY-001",
                Severity::High,
                "sync_live_systemd_and_traefik must sync .socket units alongside .service/.timer/.slice",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/verify/security.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("fn check_ufw_and_ssh(") && !prod.contains("10.42.0.1 {port}/tcp") {
            findings.push(make_finding(
                "SRV-CNI-VAP-TOTALITY-001",
                Severity::High,
                "verify/security.rs check_ufw_and_ssh must audit cni0 UFW rules for all active 10.42.0.1 AI CNI ports",
                file.to_path_buf(),
                1,
            ));
        }
    }
}

fn check_round10_ups_promoter(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("crates/shigaki-srv/src/timers/ups.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("fn run_ups_metrics(")
            && (!prod.contains("evaluate_ups_transition")
                || !prod.contains("OnlineRestore")
                || !prod.contains("UPS_OB_STREAK_PATH"))
        {
            findings.push(make_finding(
                "SRV-UPS-PSI-SYMMETRY-001",
                Severity::Critical,
                "timers/ups.rs must debounce OB polls and restore enabled AI services on OL when PSI/self_fenced are clear",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/ops/host_ops.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("fn run_ups_notify(")
            && (!prod.contains("sovereign-sd.service") || !prod.contains("load_shedding"))
        {
            findings.push(make_finding(
                "SRV-UPS-PSI-SYMMETRY-001",
                Severity::High,
                "run_ups_notify must include sovereign-sd.service and gate online_restore on !load_shedding && !self_fenced",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/psi.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("fn shed_load(")
            && prod.contains("HARD_STOP_AVAIL_RAM_MIB")
            && !prod.contains("sovereign-sd.service")
        {
            findings.push(make_finding(
                "SRV-UPS-PSI-SYMMETRY-001",
                Severity::High,
                "psi.rs shed_load must stop sovereign-sd.service alongside sovereign-llama-burst.service on critical RAM floor",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("infra/systemd/sovereign-sd.service")
        && (!content.contains("ConditionPathExists=/srv/ai/bin/sd-server")
            || !content.contains("ReadOnlyPaths=-"))
    {
        findings.push(make_finding(
            "SRV-SYSTEMD-COND-001",
            Severity::High,
            "sovereign-sd.service must guard optional sd-server binary/models with ConditionPathExists and ReadOnlyPaths=-",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("infra/systemd/sovereign-llama.service")
        && content.contains("/srv/samsung_raid0/ai/kv-slots")
        && !content.contains("-/srv/samsung_raid0/ai/kv-slots")
    {
        findings.push(make_finding(
            "SRV-SYSTEMD-COND-001",
            Severity::High,
            "sovereign-llama.service ReadWritePaths must prefix optional kv-slots path with '-' to prevent 226/NAMESPACE",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("crates/shigaki-gcp-promoter/src/cloud.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("fn promote_provider_standby(")
            && (!prod.contains("LIVE_WAL_SQLD_PREFIX")
                || prod.contains("promoter_standby_{pid}")
                || !prod.contains("validate_sqlite_pages"))
        {
            findings.push(make_finding(
                "SRV-PROMOTER-MULTICLOUD-RPO-001",
                Severity::Critical,
                "cloud.rs promote_provider_standby must query LIVE_WAL_SQLD_PREFIX + HOURLY_RPO_SQLD_PREFIX, use CSPRNG TempDir, and validate SQLite pages",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-gcp-promoter/src/gcp.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("fn unwrap_and_decrypt_latest(") && !prod.contains("validate_sqlite_pages")
        {
            findings.push(make_finding(
                "SRV-PROMOTER-MULTICLOUD-RPO-001",
                Severity::High,
                "gcp.rs unwrap_and_decrypt_latest must validate SQLite page count header via validate_sqlite_pages",
                file.to_path_buf(),
                1,
            ));
        }
    }
}

fn check_v14_srv_mail_gpu_sablier_deploy(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("infra/mail/user-patches.sh") {
        let uses_v23_acl =
            content.contains("plugin {") || content.contains("mail_plugins = $mail_plugins acl");
        let missing_v24_acl = !content.contains("acl_global_path")
            || !content.contains("acl_globals_only = yes")
            || !content.contains("user=audit-com lr");
        let wrong_master_domain = content.contains("passwd_file_path")
            && (!content.contains("%{login_user | domain}")
                || content.contains("%{user | domain}"));
        if uses_v23_acl || missing_v24_acl || wrong_master_domain {
            findings.push(make_finding(
                "DOVECOT-MASTER-DOMAIN-ACL-001",
                Severity::Critical,
                "Dovecot 2.4 user-patches.sh must use Dovecot 2.4 acl_global_path/acl_globals_only=yes, scope master passwd_file_path by %{login_user | domain}, and restrict global ACL to lr",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/gpu_governor.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if !prod.contains("read_framed_http_request")
            || !prod.contains("max_delta_5m_c")
            || !prod.contains("vruntime_ms")
            || prod.contains("max_delta_5m_c: 0.0")
        {
            findings.push(make_finding(
                "GPU-SLOT-RENTAL-FAIRNESS-001",
                Severity::Critical,
                "gpu_governor.rs must enforce Content-Length TCP framing, live 5m delta-T ring buffer, and vruntime_ms multi-lane rental",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("infra/k8s/11-agent-service.yaml")
        && (content.contains("https://crm.freshcredit.org")
            || content.contains("https://crm.freshcredit.xyz")
            || !content.contains("SABLIER_URL"))
    {
        findings.push(make_finding(
            "SABLIER-BLOCKING-WAKE-001",
            Severity::Critical,
            "11-agent-service.yaml must route cold entity CRMs via internal ClusterIPs + SABLIER_URL instead of Sablier dynamic HTML URLs",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("crates/shigaki-srv/src/verify/hardware.rs")
        && (!content.contains("sovereign-gpu-governor")
            || !content.contains("sovereign-gpu-governor-cni-proxy.socket"))
    {
        findings.push(make_finding(
            "SRV-AGENT-DEPLOY-PARITY-001",
            Severity::High,
            "verify/hardware.rs must monitor sovereign-gpu-governor and all CNI proxy .socket units",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.contains("crates/shigaki-srv/src/")
        && (content.contains("EXAMINE ") || content.contains("BODY.PEEK"))
    {
        findings.push(make_finding(
            "AGENT-EMAIL-ISOLATION-READONLY-001",
            Severity::Critical,
            "Pure server-agent shigaki-srv must never perform IMAP mailbox audits (belongs solely in agents)",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("crates/shigaki-srv/src/gpu_governor.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("self.ledger\n            .values()")
            || prod.contains("self.ledger.values()")
            || !prod.contains("active_lane_min_vruntime")
        {
            findings.push(make_finding(
                "GPU-SFQ-WORK-CONSERVING-001",
                Severity::Critical,
                "gpu_governor.rs must compute SFQ min_vruntime strictly over active_tickets peers so idle tenants cannot starve active lanes",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("infra/systemd/sovereign-meet-transcriber.service")
        && (!content.contains("AGENT_GOVERNOR_URL")
            || !content.contains("sovereign-gpu-governor.service"))
    {
        findings.push(make_finding(
            "GPU-TRANSCRIBER-BROKER-001",
            Severity::High,
            "sovereign-meet-transcriber.service must wire AGENT_GOVERNOR_URL and order After=sovereign-gpu-governor.service",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.contains("crates/shigaki-srv/src/ops/") && rel_str.ends_with("_deploy.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("cargo") && prod.contains("--release") {
            let missing_cgroup = !prod.contains("systemd-run")
                || !prod.contains("MemoryMax")
                || !prod.contains("get_available_ram_mib");
            let decls =
                crate::ast::extract_named_declarations(&prod, crate::ast::SupportedLanguage::Rust);
            let prod_lines: Vec<&str> = prod.lines().collect();
            let mut containerd_gated_rollout = false;
            for d in &decls {
                if matches!(d.kind, crate::ast::NodeKind::Function) {
                    let s_idx = d.start_line.saturating_sub(1);
                    let e_idx = d.end_line.min(prod_lines.len());
                    let span = prod_lines[s_idx..e_idx].join("\n");
                    if let Some(after) = span.split("containerd.sock").nth(1) {
                        if after.contains("rollout") && after.contains("restart") {
                            containerd_gated_rollout = true;
                        }
                    }
                }
            }
            if missing_cgroup || containerd_gated_rollout {
                findings.push(make_finding(
                    "SRV-DEPLOY-CGROUP-CRI-001",
                    Severity::High,
                    "ops/*_deploy.rs host cargo builds must enforce RAM/PSI headroom + systemd-run MemoryMax cgroup and decouple kubectl rollout restart from containerd.sock",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/gpu_governor.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if (prod.contains("TcpListener::bind") && !prod.contains("Semaphore"))
            || (!prod.contains("MAX_LEDGER_TENANTS") && !prod.contains("is_valid_tenant"))
        {
            findings.push(make_finding(
                "SRV-GOV-BOUNDED-001",
                Severity::High,
                "gpu_governor.rs must enforce Semaphore accept cap and bounded tenant ledger cardinality",
                file.to_path_buf(),
                1,
            ));
        }
        if !prod.contains("current_thermal_mode")
            || !prod.contains("Option<[f64; 2]>")
            || !prod.contains("is_valid_governor_tenant")
        {
            findings.push(make_finding(
                "GOV-THERMAL-CLOSEDLOOP-001",
                Severity::Critical,
                "gpu_governor.rs must gate rent/lease/wake on current_thermal_mode, initialize Option<[f64; 2]> temps, and allowlist tenants",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("infra/k8s/dynamic-k8s.yml") {
        if let Some(pos) = content.find("sovereign-agent-https:") {
            let slice: String = content[pos..].chars().take(480).collect();
            if !slice.contains("/webhooks/agreements/request/") {
                findings.push(make_finding(
                    "INGRESS-ROUTE-BIJECTION-001",
                    Severity::High,
                    "dynamic-k8s.yml sovereign-agent-https router missing /webhooks/agreements/request/",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
    if rel_str.ends_with("infra/k8s/02-network-policies.yaml") {
        for val in super::clean_separation::parse_yaml_docs(content) {
            let kind = val.get("kind").and_then(|v| v.as_str()).unwrap_or("");
            let name = val
                .get("metadata")
                .and_then(|m| m.get("name"))
                .and_then(|n| n.as_str())
                .unwrap_or("");
            let doc = serde_yaml::to_string(&val).unwrap_or_default();
            if name == "protect-sovereign-agent"
                && kind == "NetworkPolicy"
                && (doc.contains("freshcredit-beta-api")
                    || doc.contains("freshcredit-beta-web")
                    || doc.contains("freshcredit-beta-libsql"))
            {
                findings.push(make_finding(
                    "BND-PROD-BETA-NETPOL-001",
                    Severity::Critical,
                    "Production protect-sovereign-agent NetworkPolicy must never grant egress to freshcredit-beta-* canary pods",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
    check_round14_srv_rules(file, rel_str, content, findings);
}

fn check_round14_srv_rules(file: &Path, rel_str: &str, content: &str, findings: &mut Vec<Finding>) {
    if rel_str.ends_with("crates/shigaki-srv/src/main.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("fn main(")
            && !prod.contains("#![deny(dead_code)]")
            && !prod.contains("#![deny(warnings)]")
        {
            findings.push(make_finding(
                "MIGRATION-ZERO-DEAD-RESIDUE-001",
                Severity::High,
                "shigaki-srv/src/main.rs must enforce #![deny(dead_code)] or #![deny(warnings)] to prevent dead migration residue",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/ai_gsd.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        for migrated in [
            "fn extract_crm_domain(",
            "fn is_plausible_crm_duplicate(",
            "fn decode_rfc2047(",
            "fn extract_mail_snippet(",
            "fn mail_entity_from_path(",
        ] {
            if prod.contains(migrated) {
                findings.push(make_finding(
                    "MIGRATION-ZERO-DEAD-RESIDUE-001",
                    Severity::High,
                    format!(
                        "ai_gsd.rs retains migrated dead CRM/mail symbol '{migrated}' (belongs in agents)"
                    ),
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/hw_reliability.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("fn compute_kepler_gpu_risk(")
            && prod
                .split("fn query_live_smart_inputs(")
                .nth(1)
                .is_some_and(|s| !s.contains("compute_kepler_gpu_risk("))
        {
            findings.push(make_finding(
                "MIGRATION-ZERO-DEAD-RESIDUE-001",
                Severity::High,
                "hw_reliability.rs defines compute_kepler_gpu_risk without wiring it into query_live_smart_inputs",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if (rel_str.ends_with("infra/systemd/sovereign-gpu-governor.service")
        || rel_str.ends_with("infra/systemd/sovereign-meet-transcriber.service"))
        && content.contains("[Service]")
        && content.contains("ExecStart=")
        && !content.contains("EnvironmentFile=-/etc/freshcredit/governor.env")
    {
        findings.push(make_finding(
            "SRV-GOV-WIRE-HEADER-002",
            Severity::Critical,
            "GPU governor and transcriber systemd units must mount EnvironmentFile=-/etc/freshcredit/governor.env",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("infra/k8s/dynamic-k8s.yml") && content.contains("sovereign-agent-media-")
    {
        let bad_media = content.split("sovereign-agent-media-").skip(1).any(|blk| {
            let head: String = blk.chars().take(240).collect();
            head.contains("PathPrefix(`/media/`)")
                || !head.contains("PathRegexp(`^/media/[0-9a-f]{64}\\\\.png$`)")
        });
        if bad_media {
            findings.push(make_finding(
                "TRAEFIK-MEDIA-HASH-REGEX-001",
                Severity::High,
                "Traefik sovereign-agent-media-* routers must match strict PathRegexp(`^/media/[0-9a-f]{64}\\\\.png$`) instead of open PathPrefix(`/media/`)",
                file.to_path_buf(),
                1,
            ));
        }
    }
}
