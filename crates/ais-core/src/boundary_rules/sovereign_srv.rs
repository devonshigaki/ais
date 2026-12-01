use super::{is_test_or_vendor, make_finding};
use crate::findings::{Finding, Severity};
use std::fs;
use std::path::Path;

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
    check_srv_ebpf_and_host(file, rel_str, content, findings);
    check_srv_docker_systemd_and_atomic(file, rel_str, content, findings);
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
                || !prod.contains("ConstantTimeEq")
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

fn check_srv_ebpf_and_host(file: &Path, rel_str: &str, content: &str, findings: &mut Vec<Finding>) {
    if rel_str.ends_with("crates/shigaki-srv/src/ai_gsd.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if let Some(p_idx) = prod.find("fn build_probe_db_sql(") {
            let snippet: String = prod[p_idx..].chars().take(600).collect();
            if snippet.contains("CREATE INDEX") {
                findings.push(make_finding(
                    "SRV-SQL-CLI-001",
                    Severity::High,
                    "ai_gsd::build_probe_db_sql executes CREATE INDEX DDL on production tables instead of read-only EXPLAIN",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
        for chunk in prod.split("fn ").skip(1) {
            let end = chunk.find("\npub fn ").unwrap_or(chunk.len());
            let body = &chunk[..end];
            if body.contains("sqlite_exec(") && body.contains("sql_escape(") {
                findings.push(make_finding(
                    "SRV-SQL-CLI-001",
                    Severity::Critical,
                    "sqlite3 CLI invocation in ai_gsd.rs uses sql_escape() instead of CAST(X'<hex>' AS TEXT) (sql_text_hex)",
                    file.to_path_buf(),
                    1,
                ));
                break;
            }
        }
        if prod.contains("fn sqlite_exec(") && !prod.contains("acquire_named_lock") {
            findings.push(make_finding(
                "SRV-SQLITE-LOCK-001",
                Severity::High,
                "ai_gsd::sqlite_exec runs concurrent host sqlite3 3.45.1 writers without acquire_named_lock (SQLite WAL-Reset race)",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/flipper.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if let Some(idx) = prod.find("fn verify_build_authorization(") {
            let body: String = prod[idx..].chars().take(2400).collect();
            if body.contains("var(\"SSH_CLIENT\")") || body.contains("\"/dev/flipper\"") {
                findings.push(make_finding(
                    "SRV-AUTH-ENV-001",
                    Severity::Critical,
                    "flipper::verify_build_authorization relies on sudo-stripped SSH_CLIENT env var or unpinned /dev/flipper; use resolve_root_attested_ssh_session + /dev/flipper_present ID_PATH",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
    if rel_str.ends_with("crates/shigaki-srv-ebpf/src/main.rs") {
        if !content.contains("sys_enter_execveat") {
            findings.push(make_finding(
                "SRV-EBPF-EXEC-001",
                Severity::High,
                "shigaki-srv-ebpf lacks syscalls:sys_enter_execveat tracepoint for fileless AT_EMPTY_PATH execution auditing",
                file.to_path_buf(),
                1,
            ));
        }
        if content.contains("is_noisy_exec_path(path_slice)")
            && !content.contains("is_protected_comm")
            && !content.contains("vault")
        {
            findings.push(make_finding(
                "SRV-EBPF-EXEC-001",
                Severity::High,
                "eBPF execve filter suppresses /bin/sh and /bin/bash globally without exempting protected workload comms",
                file.to_path_buf(),
                1,
            ));
        }
        if !content.contains("sched_process_exec") || !content.contains("RING_DROPS") {
            findings.push(make_finding(
                "SRV-EBPF-EXEC-002",
                Severity::High,
                "shigaki-srv-ebpf lacks post-exec sched_process_exec kernel-path verification (TOCTOU closure) or RING_DROPS overflow counter",
                file.to_path_buf(),
                1,
            ));
        }
        if let Some(si) = content.find("fn try_sched_process_exec(") {
            let body: String = content[si..].chars().take(1500).collect();
            if body.contains("TelemetryEventType::Execve as u32")
                || !body.contains("ExecveCommit")
                || !content.contains("PROTECTED_EXEC_PIDS")
            {
                findings.push(make_finding(
                    "SRV-EBPF-EXEC-003",
                    Severity::High,
                    "shigaki-srv-ebpf try_sched_process_exec must emit distinct ExecveCommit and propagate PROTECTED_EXEC_PIDS across fs/exec comm overwrite",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/ebpf_trace.rs") {
        if !content.contains("sys_enter_execveat") {
            findings.push(make_finding(
                "SRV-EBPF-EXEC-001",
                Severity::High,
                "ebpf_trace::init_tracing does not attach sys_enter_execveat tracepoint from probe.o",
                file.to_path_buf(),
                1,
            ));
        }
        if !content.contains("sched_process_exec") {
            findings.push(make_finding(
                "SRV-EBPF-EXEC-002",
                Severity::High,
                "ebpf_trace::init_tracing does not attach sched_process_exec tracepoint",
                file.to_path_buf(),
                1,
            ));
        }
        if !content.contains("RING_DROPS") {
            findings.push(make_finding(
                "SRV-EBPF-DROP-001",
                Severity::Medium,
                "ebpf_trace.rs does not read kernel RING_DROPS PerCpuArray into shigaki_ebpf_ring_dropped_total",
                file.to_path_buf(),
                1,
            ));
        }
        if content.contains("std::fs::write(&tmp_path") && !content.contains("atomic_write_file") {
            findings.push(make_finding(
                "FS-ATOMIC-002",
                Severity::Medium,
                "ebpf_trace::write_ebpf_prom_metrics uses unsynced std::fs::write(&tmp_path) instead of atomic_write_file",
                file.to_path_buf(),
                1,
            ));
        }
    }
    check_srv_host_hw_and_cf(file, rel_str, content, findings);
}

fn check_srv_host_hw_and_cf(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("crates/shigaki-srv/src/ops/host_ops.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("ST3000") && prod.contains("\"-B\", \"127\"") {
            findings.push(make_finding(
                "HW-BOOT-001",
                Severity::Critical,
                "ops/host_ops::run_power_tune sets hdparm -B 127 on mounted ST3000 /archive spindle (conflicts with 60-storage-optimization.rules APM=254)",
                file.to_path_buf(),
                1,
            ));
        }
        if prod.contains("ubuntu--vg-state_lv") && prod.contains("queue/rq_affinity") {
            findings.push(make_finding(
                "HW-BOOT-001",
                Severity::Medium,
                "ops/host_ops::run_power_tune writes non-existent queue/rq_affinity on BIO dm-* mapper devices",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/dr/crypto_io.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("ciphertext_sha256\"].as_str().unwrap_or(\"\")")
            || prod.contains("fs::write(key_file")
        {
            findings.push(make_finding(
                "CRYPTO-SHIGV2-001",
                Severity::High,
                "dr/crypto_io.rs accepts empty ciphertext_sha256 or writes .key.json non-atomically before chmod 0600",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/dr/pitr.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("fn gunzip_to_file(") && !prod.contains("MAX_GUNZIP_BYTES") {
            findings.push(make_finding(
                "DR-SANDBOX-001",
                Severity::Medium,
                "dr/pitr::gunzip_to_file lacks decompression byte cap and sync_all()",
                file.to_path_buf(),
                1,
            ));
        }
        if prod.contains("\"postgres:15-alpine\"") && !prod.contains("@sha256:") {
            findings.push(make_finding(
                "DR-SANDBOX-001",
                Severity::High,
                "dr/pitr.rs DR chaos container uses mutable postgres:15-alpine tag without @sha256: or memory/swap bounds",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/dr/verify.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("\"postgres:15-alpine\"") && !prod.contains("@sha256:") {
            findings.push(make_finding(
                "DR-SANDBOX-001",
                Severity::High,
                "dr/verify.rs DR chaos container uses mutable postgres:15-alpine tag without @sha256: or memory/swap bounds",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("infra/udev/60-storage-optimization.rules") {
        if content
            .lines()
            .any(|l| l.contains("KERNEL==\"dm-*\"") && l.contains("rq_affinity"))
        {
            findings.push(make_finding(
                "HW-RAT-001",
                Severity::Medium,
                "60-storage-optimization.rules sets non-existent ATTR{queue/rq_affinity} on BIO dm-* mapper devices",
                file.to_path_buf(),
                1,
            ));
        }
        if !content.contains("ST3000DM001") {
            findings.push(make_finding(
                "HW-RAT-001",
                Severity::High,
                "60-storage-optimization.rules omits ST3000DM001 /archive HDD from hdparm -B 254 APM parking lock",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/cgroups.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("fn enforce_slices(") && !prod.contains("memory.swap.max") {
            findings.push(make_finding(
                "HW-CGROUP-PSI-001",
                Severity::High,
                "cgroups::enforce_slices omits slice-level memory.swap.max == 0 verification/enforcement for dr.slice/aiops.slice",
                file.to_path_buf(),
                1,
            ));
        }
        if prod.contains("/sys/fs/cgroup/kubepods.slice/memory.max")
            && prod.contains("std::fs::write")
        {
            findings.push(make_finding(
                "SRV-KUBELET-RESERVE-001",
                Severity::High,
                "cgroups.rs must not write kubepods.slice/memory.max directly (owned by Kubelet --kube-reserved/--system-reserved)",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("infra/systemd/k3s-kubelet-reserve.yaml")
        && (!content.contains("system-reserved=") || !content.contains("kube-reserved="))
    {
        findings.push(make_finding(
            "SRV-KUBELET-RESERVE-001",
            Severity::High,
            "k3s-kubelet-reserve.yaml must declare both system-reserved= and kube-reserved= kubelet-args",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("crates/shigaki-srv/src/ops/host_ops.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("fn run_self_deploy(")
            && (!prod.contains("sovereign-epoch-heartbeat") || !prod.contains("try-restart"))
        {
            findings.push(make_finding(
                "SRV-SELF-DEPLOY-RESTART-001",
                Severity::High,
                "run_self_deploy must systemctl try-restart all 6 shigaki-srv-backed daemons (including sovereign-epoch-heartbeat)",
                file.to_path_buf(),
                1,
            ));
        }
        if (prod.contains("fn run_self_deploy(") || prod.contains("fn run_build_deploy("))
            && !prod.contains("validate_approved_live_branch")
        {
            findings.push(make_finding(
                "SEC-GIT-003",
                Severity::High,
                "ops/host_ops.rs live deploy lacks SEC-GIT-003 validate_approved_live_branch (main/master) branch provenance gate",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("infra/k8s/05-core-beta.yaml")
        && (content.contains("name: core-secrets")
            || content.contains("name: sqld-auth-secret")
            || content.contains("value: \"freshcredit.com\"")
            || content.contains("pvc-sqld-data")
            || content.contains("pvc-postgres-data")
            || content.contains("sqld.freshcredit-com"))
    {
        findings.push(make_finding(
            "BND-BETA-ISOLATION-001",
            Severity::Critical,
            "05-core-beta.yaml shares production core-secrets, sqld-auth-secret, freshcredit.com WebAuthn rpId, or live PVC with beta.freshcredit.com",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("infra/k8s/05-core-beta.yaml")
        && content.contains("kind: Deployment")
        && !content.contains("automountServiceAccountToken: false")
    {
        findings.push(make_finding(
            "BND-BETA-ISOLATION-002",
            Severity::High,
            "05-core-beta.yaml beta deployments omit `automountServiceAccountToken: false`",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("infra/k8s/02-network-policies.yaml") {
        for doc in content.split("\n---") {
            if doc.contains("name: restrict-lan-egress")
                && doc.contains("freshcredit-beta-api")
                && !doc.contains("freshcredit-beta-web")
            {
                findings.push(make_finding(
                    "BND-BETA-ISOLATION-002",
                    Severity::High,
                    "02-network-policies.yaml restrict-lan-egress NotIn excludes freshcredit-beta-api but omits freshcredit-beta-web",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
    if rel_str.ends_with("infra/k8s/01-storage.yaml")
        && (content.contains("/var/lib/docker/volumes/freshcredit-beta-data")
            || content.contains("/var/lib/docker/volumes/shigaki89_sqld-beta-data"))
    {
        findings.push(make_finding(
            "BND-BETA-ISOLATION-001",
            Severity::High,
            "01-storage.yaml couples beta PVs to /var/lib/docker/volumes/*; place beta PVs under /srv/samsung_raid0/k8s-volumes/",
            file.to_path_buf(),
            1,
        ));
    }
    for doc in content.split("\n---") {
        if (doc.contains("name: pv-sovereign-agent-data")
            || doc.contains("name: pv-freshcredit-beta")
            || doc.contains("name: pv-sqld-beta"))
            && doc.contains("/var/lib/docker/volumes/")
        {
            findings.push(make_finding(
                "K8S-PV-PATH-001",
                Severity::High,
                "Stateful sovereign-agent/beta PV uses unbacked /var/lib/docker/volumes/*; move to /srv/samsung_raid0/k8s-volumes/",
                file.to_path_buf(),
                1,
            ));
        }
        if doc.contains("kind: Deployment")
            && (doc.contains("pvc-sovereign-agent-data") || doc.contains("name: sovereign-agent"))
            && (doc.contains("RollingUpdate")
                || !doc.contains("automountServiceAccountToken: false"))
        {
            findings.push(make_finding(
                "K8S-STATEFUL-RWO-001",
                Severity::Critical,
                "RWO SQLite sovereign-agent Deployment uses RollingUpdate or omits automountServiceAccountToken: false; use strategy.type: Recreate",
                file.to_path_buf(),
                1,
            ));
        }
        if doc.contains("kind: Deployment")
            && (doc.contains("name: freshcredit-website-org")
                || doc.contains("name: freshcredit-website-xyz")
                || doc.contains("name: zaplit-com")
                || doc.contains("name: zaplit-org")
                || doc.contains("name: tism-web"))
            && doc.contains("https://webhooks.freshcredit.com")
        {
            findings.push(make_finding(
                "BND-ENT-011",
                Severity::Critical,
                "Non-commercial entity Deployment leaks SOVEREIGN_AGENT_FEED_URL via https://webhooks.freshcredit.com; use internal cluster DNS",
                file.to_path_buf(),
                1,
            ));
        }
        if doc.contains("name: protect-sovereign-agent") && doc.contains("kind: NetworkPolicy") {
            let has_bare_tenant_ns = doc.lines().any(|l| {
                let t = l.trim();
                t.starts_with("- namespaceSelector:")
                    && (t.contains("freshcredit-")
                        || t.contains("zaplit")
                        || t.contains("personal-tism"))
            }) && !doc.contains("freshcredit-website-org");
            if has_bare_tenant_ns {
                findings.push(make_finding(
                    "BND-ENT-011",
                    Severity::High,
                    "protect-sovereign-agent NetworkPolicy grants whole-namespace ingress without podSelector pinning",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
        if doc.contains("name: entity-strict-isolation")
            && doc.contains("kind: NetworkPolicy")
            && !doc.contains("app: sovereign-agent")
        {
            findings.push(make_finding(
                "BND-ENT-011",
                Severity::High,
                "entity-strict-isolation NetworkPolicy blocks internal egress to sovereign-agent",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/workloads_cfg.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("\"sovereign-agent\"")
            && !prod.contains("dep(\"sovereign-system\", \"sovereign-agent\", 1, true, true)")
        {
            findings.push(make_finding(
                "K8S-STATEFUL-RWO-001",
                Severity::High,
                "workloads_cfg.rs sovereign-agent must be fenced with wait_first=true and restart_on_unfence=true",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("infra/k8s/dynamic-k8s.yml") {
        if let Some(pos) = content.find("sovereign-agent-http:") {
            let slice: String = content[pos..].chars().take(480).collect();
            if !slice.contains("edge-limits") && !slice.contains("edge-core-limits") {
                findings.push(make_finding(
                    "BND-ENT-011",
                    Severity::High,
                    "dynamic-k8s.yml sovereign-agent-http router must enforce edge-limits (never redirect-to-https behind cloudflared)",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
    }
    if rel_str.ends_with("infra/cloudflare/failover-worker.js")
        && content.contains("beta-libsql.freshcredit.com")
        && content.contains("GCP_LIBSQL_STANDBY_URL")
    {
        findings.push(make_finding(
            "BND-BETA-ISOLATION-001",
            Severity::Critical,
            "failover-worker.js routes beta-libsql.freshcredit.com onto production GCP_LIBSQL_STANDBY_URL",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("crates/shigaki-srv/src/ops/beta_deploy.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if !prod.contains("validate_beta_branch_name")
            || prod.contains("\"core-secrets\"")
            || prod.contains("\"freshcredit-libsql\"")
            || prod.contains("Command::new(\"curl\")")
            || (prod.contains("k3s")
                && prod.contains("\"ctr\"")
                && !prod.contains("containerd.sock"))
            || !prod.contains("acquire_named_lock")
        {
            findings.push(make_finding(
                "BND-BETA-ISOLATION-001",
                Severity::Critical,
                "ops/beta_deploy.rs lacks validate_beta_branch_name/flock/containerd.sock guard, invokes curl, or targets live core-secrets / freshcredit-libsql",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/dr/helpers.rs")
        && prod_has_entity_pg_backup_gap(content)
    {
        findings.push(make_finding(
            "SRV-ENTITY-PITR-BASEBACKUP-001",
            Severity::High,
            "dr/helpers.rs missing physical pg_basebackup helper for the 4 legal-entity PostgreSQL clusters",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("crates/shigaki-srv/src/dr/backup.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if !prod.contains("backup_entity_postgres_physical_basebackups")
            || !prod.contains("postgres_entity_freshcredit-org_basebackup.enc")
        {
            findings.push(make_finding(
                "SRV-ENTITY-PITR-BASEBACKUP-001",
                Severity::High,
                "dr/backup.rs must capture physical pg_basebackup for all 4 entity PostgreSQL clusters whose WALs are streamed",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if (rel_str.starts_with("crates/shigaki-srv/") || rel_str.starts_with("infra/"))
        && (content.contains("docker volume prune")
            || content.contains("docker system prune --volumes"))
    {
        findings.push(make_finding(
            "SRV-PV-DOCKER-COUPLE-001",
            Severity::Critical,
            "Destructive docker volume prune risks deleting K8s hostPath PVs under /var/lib/docker/volumes/",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("crates/shigaki-srv/src/verify/hardware.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("fn check_hardware_alignment(") && !prod.contains("memory.pressure") {
            findings.push(make_finding(
                "HW-CGROUP-PSI-001",
                Severity::High,
                "verify/hardware.rs check_hardware_alignment lacks per-slice cgroup v2 memory.pressure PSI ceiling check",
                file.to_path_buf(),
                1,
            ));
        }
        if prod.contains("fn check_systemd_daemons(") && !prod.contains("sovereign-epoch-heartbeat")
        {
            findings.push(make_finding(
                "SRV-SELF-DEPLOY-RESTART-001",
                Severity::High,
                "verify/hardware.rs check_systemd_daemons must audit sovereign-epoch-heartbeat for active status & (deleted) binary drift",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/verify/security.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("fn read_vault_cgroup_swap_max(")
            && (!prod.contains("cri-containerd-")
                || !prod.contains("kubepods-pod")
                || !prod.contains("kubepods-burstable-pod")
                || !prod.contains("kubepods-besteffort-pod"))
        {
            findings.push(make_finding(
                "SRV-CRI-CGROUP-002",
                Severity::High,
                "verify/security.rs read_vault_cgroup_swap_max must probe Guaranteed/Burstable/BestEffort slices for both docker- and cri-containerd- scopes",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("xtask/src/hw_ratchet.rs") {
        if content.contains("fn bench_cpu_and_dram()") && !content.contains("a.fill(") {
            findings.push(make_finding(
                "HW-RAT-001",
                Severity::High,
                "bench_cpu_and_dram measures cold demand-zero page faults in STREAM triad without pre-faulting + warmup",
                file.to_path_buf(),
                1,
            ));
        }
        if content.contains("fn evaluate_ratchet_against_baseline(")
            && !content.contains("missing cooler_pump_rpm")
        {
            findings.push(make_finding(
                "HW-RAT-001",
                Severity::High,
                "evaluate_ratchet_against_baseline passes silently when cooler_pump_rpm or thermal_resistance is null",
                file.to_path_buf(),
                1,
            ));
        }
        if content.contains("fs::write(\n            HW_BASELINE_PATH")
            || content.contains("fs::write(HW_BASELINE_PATH")
        {
            findings.push(make_finding(
                "FS-ATOMIC-002",
                Severity::Medium,
                "hw_ratchet writes baseline/wear JSON non-atomically with fs::write",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("audit/raw/hardware_ratchet_baseline.json")
        && (content.contains("\"cooler_pump_rpm\": null")
            || content.contains("\"thermal_resistance_c_per_w\": null"))
    {
        findings.push(make_finding(
            "HW-RAT-001",
            Severity::High,
            "hardware_ratchet_baseline.json ratified null cooler/thermal sensor fields",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("crates/shigaki-srv/src/psi.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("Command::new(\"curl\")") {
            findings.push(make_finding(
                "REPO-SEP-007",
                Severity::High,
                "psi.rs shells out to `curl` on Nice=-15 heartbeat/PSI hot path instead of bounded native reqwest",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/cf.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if let Some(idx) = prod.find("fn run_cf_deploy_worker_async(") {
            let body: String = prod[idx..].chars().take(1200).collect();
            if body.contains("SCOPED_ENV_PATH") && body.contains("CF_DNS_API_TOKEN") {
                findings.push(make_finding(
                    "CF-TOKEN-SEP-001",
                    Severity::High,
                    "cf.rs run_cf_deploy_worker_async must fail closed when Workers token is missing instead of falling back to DNS-only SCOPED_ENV_PATH",
                    file.to_path_buf(),
                    1,
                ));
            }
        }
        if !prod.contains("check_token_workers_only_blast_radius") {
            findings.push(make_finding(
                "CF-TOKEN-SEP-001",
                Severity::High,
                "cf.rs must enforce bidirectional least-privilege blast-radius checks on Workers deploy tokens",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("infra/k8s/00-admission-policies.yaml")
        && (!content.contains("replicasets")
            || !content.contains("replicationcontrollers")
            || !content.contains("'ALL' in c.securityContext.capabilities.drop")
            || !content.contains("protect-media-gateway")
            || !content.contains("initContainers.exists(c, c.image.contains('docas-genomics')"))
    {
        findings.push(make_finding(
            "K8S-VAP-001",
            Severity::High,
            "00-admission-policies.yaml lacks replicasets/replicationcontrollers coverage, capabilities.drop=['ALL'] totality, initContainers genomics check, or protect-media-gateway NetPol guard",
            file.to_path_buf(),
            1,
        ));
    }
}

fn check_srv_docker_systemd_and_atomic(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("infra/gcp-libsql-standby/Dockerfile")
        && (!content.contains("@sha256:") || content.contains("USER root"))
    {
        findings.push(make_finding(
            "REPO-SEP-004",
            Severity::High,
            "infra/gcp-libsql-standby/Dockerfile must pin immutable @sha256: runtime digest and drop USER root",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("infra/systemd/docker.slice") && !content.contains("MemorySwapMax=0") {
        findings.push(make_finding(
            "DOCKER-SEC-001",
            Severity::High,
            "infra/systemd/docker.slice lacks MemorySwapMax=0, allowing mail/webmail/meet secrets to swap into zram",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("infra/systemd/sovereign-meet-transcriber.service")
        && !content.contains("MemorySwapMax=0")
    {
        findings.push(make_finding(
            "REPO-SEP-002",
            Severity::High,
            "sovereign-meet-transcriber.service bridges audio transcripts without MemorySwapMax=0",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("infra/mail/docker-compose.mail.yml")
        || rel_str.ends_with("infra/meet/docker-compose.meet.yml")
    {
        if content.contains("ENABLE_FAIL2BAN=0")
            && (content.contains("NET_ADMIN") || content.contains("SYS_PTRACE"))
        {
            findings.push(make_finding(
                "DOCKER-SEC-001",
                Severity::High,
                "docker-compose.mail.yml grants NET_ADMIN/SYS_PTRACE while ENABLE_FAIL2BAN=0",
                file.to_path_buf(),
                1,
            ));
        }
        let mem_count = content.matches("mem_limit:").count();
        let swap_count = content.matches("memswap_limit:").count();
        if mem_count > swap_count {
            findings.push(make_finding(
                if rel_str.ends_with("docker-compose.mail.yml") {
                    "DOCKER-SEC-001"
                } else {
                    "DOCKER-SEC-002"
                },
                Severity::High,
                format!(
                    "{rel_str} sets mem_limit ({mem_count} services) without matching memswap_limit ({swap_count} services)"
                ),
                file.to_path_buf(),
                1,
            ));
        }
        if rel_str.ends_with("docker-compose.meet.yml")
            && content.matches("no-new-privileges:true").count() < 3
        {
            findings.push(make_finding(
                "DOCKER-SEC-002",
                Severity::High,
                "docker-compose.meet.yml lacks no-new-privileges:true on rootless auth/nginx services",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("/Dockerfile") || rel_str == "Dockerfile" {
        let last_stage = content.rsplit("FROM ").next().unwrap_or(content);
        let first_line = last_stage.lines().next().unwrap_or("");
        if !first_line.contains("@sha256:")
            || !last_stage.contains("USER ")
            || last_stage.contains("USER root")
        {
            findings.push(make_finding(
                "DOCKER-DIGEST-001",
                Severity::High,
                format!("{rel_str} runtime stage must pin immutable @sha256: base digest and enforce non-root USER"),
                file.to_path_buf(),
                1,
            ));
        }
    }
    check_srv_atomic_and_mem(file, rel_str, content, findings);
}

fn check_srv_atomic_and_mem(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("crates/shigaki-srv/src/timers/wal_stream.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("fn backup_sqlite_as_owner(")
            && (prod.contains("/dev/shm/sqlite_owner_") || prod.contains("umask 022"))
        {
            findings.push(make_finding(
                "SEC-SHM-STAGE-001",
                Severity::High,
                "wal_stream::backup_sqlite_as_owner stages plaintext SQLite copies in world-writable /dev/shm with umask 022; use root-owned 0700 /run/shigaki-sqlite-stage with umask 077",
                file.to_path_buf(),
                1,
            ));
        }
        if prod.contains("fn encrypt_and_upload_gz(")
            && (!prod.contains("upload_live_wal_if_configured")
                || prod.contains("let _ = mirror_wal_artifacts(")
                || !prod.contains("sync_data()"))
        {
            findings.push(make_finding(
                "SRV-WAL-MULTICLOUD-ISOLATION-001",
                Severity::High,
                "wal_stream.rs must mirror live-wal to Azure Blob when configured, fail closed on local /mnt/dr_mirror failure, and sync_data() shipped logs",
                file.to_path_buf(),
                1,
            ));
        }
        if prod.contains("fn backup_sqlite_as_owner(")
            && (prod.contains("fs::rename(&tmp_out, out_db)")
                || !prod.contains("commit_staged_sqlite_backup"))
        {
            findings.push(make_finding(
                "FS-RENAME-SIBLING-007",
                Severity::Critical,
                "wal_stream.rs backup_sqlite_as_owner must commit staged SQLite backups via commit_staged_sqlite_backup (no cross-mount EXDEV rename)",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/dr/pitr.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if !prod.contains("verify_wal_chain_contiguity") || !prod.contains("segment_start_lsn") {
            findings.push(make_finding(
                "SRV-PITR-CONTIGUITY-001",
                Severity::High,
                "dr/pitr.rs must verify gap-free 24-hex WAL segment contiguity and final segment LSN floor before certifying PITR",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/verify/security.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("fn check_dr_status_and_mirrors(")
            && (!prod.contains("\"wal-stream-push.service\"")
                || !prod.contains("\"rpo-hourly-db.service\"")
                || !prod.contains("pg_wal_shipped.list"))
        {
            findings.push(make_finding(
                "SRV-ONESHOT-VERIFY-001",
                Severity::High,
                "verify/security.rs must validate Result=success on timer-driven oneshot .service units and check unshipped PG WAL lag",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/verify/telemetry.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("fn check_mail_wg_and_epoch(")
            && !prod.contains("\"wal-stream-push.service\"")
        {
            findings.push(make_finding(
                "SRV-ONESHOT-VERIFY-001",
                Severity::High,
                "verify/telemetry.rs must validate wal-stream-push.service Result=success alongside wal-stream-push.timer",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("infra/systemd/archive-scrub.service")
        && (content.contains("/bin/bash")
            || !content.contains("shigaki-srv archive-scrub")
            || !content.contains("MemorySwapMax=0"))
    {
        findings.push(make_finding(
            "SRV-FIXED-HW-CONTAINMENT-001",
            Severity::High,
            "archive-scrub.service must run native `shigaki-srv archive-scrub` with MemorySwapMax=0 (zero inline bash)",
            file.to_path_buf(),
            1,
        ));
    }
    if (rel_str.ends_with("infra/systemd/verify-dr.service")
        || rel_str.ends_with("infra/systemd/rpo-hourly-db.service")
        || rel_str.ends_with("infra/systemd/unified-dr.service"))
        && !content.contains("MemorySwapMax=0")
    {
        findings.push(make_finding(
            "SRV-FIXED-HW-CONTAINMENT-001",
            Severity::High,
            format!(
                "{rel_str} must declare MemorySwapMax=0 for fixed-hardware DR/verify isolation"
            ),
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("crates/shigaki-srv/src/verify/hardware.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("fn check_ebpf_and_storage_alignment(")
            && !prod.contains("/sys/block/sde/device/timeout")
        {
            findings.push(make_finding(
                "SRV-FIXED-HW-CONTAINMENT-001",
                Severity::High,
                "verify/hardware.rs must verify /sys/block/sde/device/timeout >= 30s to prevent premature COMRESET on non-SCT-ERC ST3000DM001",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.starts_with("crates/shigaki-srv/src/") && rel_str.ends_with(".rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        for bad_shm in [
            "/dev/shm/freshcredit_",
            "/dev/shm/shigaki_k8s_fence.lock",
            "/dev/shm/rc_backup_",
        ] {
            if prod.contains(bad_shm) {
                findings.push(make_finding(
                    "SEC-RUN-STATE-001",
                    Severity::Critical,
                    format!("{rel_str} stores root control-plane state or predictable backup in world-writable 1777 /dev/shm ({bad_shm}); use /run/shigaki-srv or mktemp"),
                    file.to_path_buf(),
                    1,
                ));
            }
        }
        if prod.contains(".prom.tmp") && prod.contains("fs::write(") {
            findings.push(make_finding(
                "PROM-ATOMIC-001",
                Severity::Medium,
                format!("{rel_str} writes .prom.tmp via raw fs::write instead of atomic_write_file(..., 0o644) (UMask=0077 hazard)"),
                file.to_path_buf(),
                1,
            ));
        }
        let has_raw_dr_write = (prod.contains("DR_STATUS.json.tmp")
            || prod.contains("MANIFEST.json.tmp")
            || prod.contains(".gcs_pushed.tmp")
            || prod.contains(".azure_pushed.tmp")
            || prod.contains("with_extension(\"list.tmp\")")
            || prod.contains("snap_dir.join(\"MANIFEST.json\")") && prod.contains("fs::write(")
            || prod.contains("write_cached_ssh_session") && prod.contains("fs::write(&tmp"))
            || (rel_str.ends_with("dr/helpers.rs") && prod.contains("fs::write(out_db"))
            || (rel_str.ends_with("dr/crypto_io.rs") && prod.contains("fs::write(dest"));
        if has_raw_dr_write {
            findings.push(make_finding(
                "FS-ATOMIC-005",
                Severity::High,
                format!("{rel_str} writes DR manifest/ledger/decrypted artifact via unsynced fs::write instead of timers::atomic_write_file"),
                file.to_path_buf(),
                1,
            ));
        }
    }
    if (rel_str.ends_with("infra/systemd/psi-load-shedder.service")
        || rel_str.ends_with("infra/systemd/sovereign-epoch-heartbeat.service"))
        && (content.contains("ReadWritePaths=/dev/shm")
            || !content.contains("RuntimeDirectory=shigaki-srv")
            || !content.contains("RuntimeDirectoryPreserve=yes"))
    {
        findings.push(make_finding(
            "SEC-RUN-STATE-001",
            Severity::High,
            format!("{rel_str} must use RuntimeDirectory=shigaki-srv + RuntimeDirectoryPreserve=yes instead of /dev/shm"),
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("crates/shigaki-srv/src/main.rs")
        && (!content.contains("PR_SET_DUMPABLE") || !content.contains("RLIMIT_CORE"))
    {
        findings.push(make_finding(
            "SEC-MEM-001",
            Severity::High,
            "shigaki-srv/src/main.rs must disable PR_SET_DUMPABLE and set RLIMIT_CORE=0 at startup",
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("infra/host-configs/99-shigaki-sovereign.conf")
        && (!content.contains("fs.suid_dumpable = 0")
            || !content.contains("kernel.core_pattern = |/bin/false"))
    {
        findings.push(make_finding(
            "SEC-MEM-001",
            Severity::High,
            "99-shigaki-sovereign.conf must enforce fs.suid_dumpable = 0 and kernel.core_pattern = |/bin/false",
            file.to_path_buf(),
            1,
        ));
    }
    if (rel_str.ends_with("infra/systemd/dr.slice")
        || rel_str.ends_with("infra/systemd/sovereign-vault-unseal.service")
        || rel_str.ends_with("infra/systemd/sovereign-chassis-unlock.service")
        || rel_str.ends_with("infra/systemd/wal-stream-push.service"))
        && !content.contains("MemorySwapMax=0")
    {
        findings.push(make_finding(
            "SYSTEMD-SWAP-001",
            Severity::High,
            format!("{rel_str} handles KMS/LUKS/DR secrets without MemorySwapMax=0"),
            file.to_path_buf(),
            1,
        ));
    }
    check_srv_capsule_and_closed_world(file, rel_str, content, findings);
}

fn check_srv_capsule_and_closed_world(
    file: &Path,
    rel_str: &str,
    content: &str,
    findings: &mut Vec<Finding>,
) {
    if rel_str.ends_with("crates/shigaki-srv/src/cold_capsule.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if !prod.contains("MAX_CAPSULE_ENTRIES")
            || !prod.contains("ConstantTimeEq")
            || prod.contains("fs::write(&dst")
        {
            findings.push(make_finding(
                "FS-ATOMIC-004",
                Severity::High,
                "cold_capsule.rs lacks MAX_CAPSULE_ENTRIES cap, ConstantTimeEq digest check, or atomic_write_file in cli_open",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/ops/gcs_vault.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("fs::write(&crt_dest") || prod.contains("/dev/shm/sqld_mig_") {
            findings.push(make_finding(
                if prod.contains("/dev/shm/sqld_mig_") {
                    "REPO-SEP-006"
                } else {
                    "FS-ATOMIC-004"
                },
                Severity::High,
                "ops/gcs_vault.rs writes mail TLS keys via non-atomic fs::write or stages sqld migrations in /dev/shm",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/chassis_vault.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("fs::write(&pw0_path") {
            findings.push(make_finding(
                "FS-ATOMIC-004",
                Severity::High,
                "chassis_vault.rs writes LUKS passphrases via non-atomic fs::write(&pw0_path)",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/chassis_vault.rs")
        || rel_str.ends_with("crates/shigaki-srv/src/ai_gsd.rs")
        || rel_str.ends_with("crates/shigaki-srv/src/dr/backup.rs")
    {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if (prod.contains("fs::write(") && prod.contains("from_mode(0o600)"))
            || prod.contains("fs::write(&snap_path")
        {
            findings.push(make_finding(
                "FS-ATOMIC-003",
                Severity::High,
                format!("{rel_str} writes sensitive key/state/snapshot via fs::write before chmod 0600; use atomic_write_file(..., 0o600)"),
                file.to_path_buf(),
                1,
            ));
        }
    }
    if (rel_str.ends_with("crates/shigaki-srv/src/timers/mod.rs")
        || rel_str.ends_with("crates/shigaki-gcp-promoter/src/bin/hydrate_sqld.rs"))
        && !content.contains("sync_parent_dir")
    {
        findings.push(make_finding(
            "FS-ATOMIC-003",
            Severity::Medium,
            format!("{rel_str} omits Linux parent-directory fsync (sync_parent_dir) after atomic fs::rename"),
            file.to_path_buf(),
            1,
        ));
    }
    if rel_str.ends_with("crates/shigaki-srv/src/ops/brevo.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("\"--api-key\"") || !prod.contains("Zeroizing") {
            findings.push(make_finding(
                "SEC-ARGV-001",
                Severity::High,
                "ops/brevo.rs accepts plaintext secret flags (--api-key/--smtp-pass) in CLI argv or omits Zeroizing<String>",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/telemetry_sink.rs")
        || rel_str.ends_with("crates/shigaki-srv/src/daemon.rs")
        || rel_str.ends_with("crates/shigaki-srv/src/ops/steward.rs")
        || rel_str.ends_with("crates/shigaki-srv/src/ops/treasury.rs")
        || rel_str.ends_with("crates/shigaki-srv/src/ai_gsd.rs")
    {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        let danger_tls = ["danger_accept_", "invalid_certs(true)"].concat();
        if prod.contains("Command::new(\"curl\")")
            || prod.contains("\"-sk\"")
            || prod.contains(&danger_tls)
        {
            findings.push(make_finding(
                "REPO-SEP-009",
                Severity::High,
                format!("{rel_str} shells out to curl or disables TLS verification (-sk); use bounded native reqwest with pinned CA"),
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("crates/shigaki-srv/src/telemetry_sink.rs") {
        let prod = crate::ast::strip_cfg_test_blocks(content);
        if prod.contains("fs::write(dedup_path") {
            findings.push(make_finding(
                "FS-ATOMIC-006",
                Severity::High,
                "telemetry_sink::should_emit_dedup writes /run/shigaki-srv dedup hash non-atomically via fs::write",
                file.to_path_buf(),
                1,
            ));
        }
    }
    if rel_str.ends_with("xtask/src/main.rs")
        && content.contains("std::fs::write(\n                    baseline_path")
    {
        findings.push(make_finding(
            "FS-ATOMIC-006",
            Severity::High,
            "xtask/src/main.rs writes ratchet_baseline.json non-atomically via std::fs::write",
            file.to_path_buf(),
            1,
        ));
    }
    let is_non_rust_code = matches!(
        file.extension().and_then(|e| e.to_str()),
        Some("sh" | "py" | "go" | "js" | "mjs" | "ts" | "tsx" | "jsx" | "php")
    ) || (file.extension().is_none()
        && content.trim_start().starts_with("#!"))
        || rel_str.starts_with("infra/scripts/");
    let allowed_non_rust = matches!(
        rel_str,
        "infra/cloudflare/failover-worker.js"
            | "infra/cloudflare/failover-worker.test.mjs"
            | "infra/gcp-libsql-standby/entrypoint.sh"
            | "infra/mail/user-patches.sh"
            | "infra/mail/roundcube/mta-sts.php"
            | "infra/mail/roundcube/config/zz-freshcredit.inc.php"
    );
    let in_srv_tree = rel_str.starts_with("crates/")
        || rel_str.starts_with("infra/")
        || rel_str.starts_with("xtask/")
        || !rel_str.contains('/');
    if is_non_rust_code && in_srv_tree && !allowed_non_rust {
        findings.push(make_finding(
            "REPO-SEP-006",
            Severity::High,
            format!("Non-Rust file or host script outside closed-world edge/container allowlist: {rel_str}"),
            file.to_path_buf(),
            1,
        ));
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

fn prod_has_entity_pg_backup_gap(content: &str) -> bool {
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
        for doc in content.split("\n---") {
            if doc.contains("name: protect-sovereign-agent")
                && doc.contains("kind: NetworkPolicy")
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
        for doc in content.split("\n---") {
            if doc.contains("name: protect-sovereign-agent")
                && doc.contains("kind: NetworkPolicy")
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
