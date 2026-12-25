//! Adversarial Scanner Evasion `autoresearch` Harness (`ais autoresearch`)
//!
//! Implements a Karpathy-style frozen evaluator + adversarial AST-evasion probe suite
//! for AIS security, GINA/custody, HPKE, and `autoresearch` boundary rules.

use crate::ast_queries::scan_rust_declarative_queries;
use crate::boundary_rules::scan_file_boundaries;
use crate::pallets::PalletKind;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvasionProbeResult {
    pub id: String,
    pub expected_rule: String,
    pub detected: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScannerAutoresearchReport {
    pub evaluator_sha256: String,
    pub holdout_sha256: String,
    pub true_positives: usize,
    pub total_evasion_probes: usize,
    pub holdout_true_positives: usize,
    pub holdout_total: usize,
    pub structural_depth_score: f64,
    pub false_positives: usize,
    pub total_clean_probes: usize,
    pub recall: f64,
    pub precision: f64,
    pub score: f64,
    pub elapsed_ms: f64,
    pub holdout_co_edited: bool,
    #[serde(default)]
    pub live_workspace_tp: usize,
    #[serde(default)]
    pub live_workspace_total: usize,
    #[serde(default)]
    pub live_workspace_fp: usize,
    #[serde(default)]
    pub empirical_mutant_kill_rate: Option<f64>,
    #[serde(default)]
    pub empirical_mutants_tested: usize,
    pub missed_probes: Vec<EvasionProbeResult>,
}

/// Computes SHA-256 over the immutable scanner evasion evaluator source (`autoresearch_scanner.rs`).
pub fn compute_scanner_evaluator_sha256() -> String {
    let mut hasher = Sha256::new();
    hasher.update(include_bytes!("autoresearch_scanner.rs"));
    hex::encode(hasher.finalize())
}

fn eval_clean_corpus() -> (usize, usize) {
    let all_pallets = BTreeSet::from([
        PalletKind::Core,
        PalletKind::FreshCredit,
        PalletKind::Research,
        PalletKind::SovereignSrv,
    ]);
    let _res_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Research]);
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);

    let c_mjs = [
        "apps/",
        "product/website/freshcredit-org/lib/genomics-opfs-vault.mjs",
    ]
    .concat();
    let c_cook = ["apps/", "product/api/src/cookies.rs"].concat();
    let c_totp = ["apps/", "product/adapters/src/auth/totp/helpers.rs"].concat();
    let c_repo = ["apps/", "product/adapters/src/db/repo_types.rs"].concat();
    let p_status = ["apps/", "product/app/src/routes/webhooks/status.rs"].concat();
    let p_news = [
        "apps/",
        "product/website/freshcredit-com/app/api/newsletter-signup/route.ts",
    ]
    .concat();
    let res_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Research]);
    let clean_cases: &[(&str, &str, &BTreeSet<PalletKind>)] = &[
        (
            "code/tools/autoresearch/prepare.py",
            "import hmac, hashlib\nLOCKED_CANDIDATE_SHA256 = 'abc'\nval_users = _gen_cohort(250, seed=_split_seed('val'))\nvault_users = _gen_cohort(600, seed=_split_seed('vault'))\n",
            &res_pallets,
        ),
        (
            "code/simulations/wearables_pipeline/seal_blinded_vault.py",
            "def _hpke_open_x25519_aad(enc, ct, sk, info, aad, *, expected_aad=None, expected_info=None):\n    pass\n",
            &res_pallets,
        ),
        (
            &c_mjs,
            "export async function openHpkeBundleInBrowser(bundle, priv, pub, { expectedAad, expectedInfo } = {}) {\n  return bundle;\n}\n",
            &fc_pallets,
        ),
        (
            "code/simulations/wearables_pipeline/process_fnirs_mbll.py",
            "import numpy as np\nimport sqlite3\n",
            &res_pallets,
        ),
        (
            "protocols/irb/wcg_irb/WCG_IRB_PROTOCOL.md",
            "Sealed using RFC 9180 HPKE (X25519 + HKDF-SHA256 + AES-256-GCM). Phone: [REDACTED_PI_PHONE].\n",
            &all_pallets,
        ),
        (
            "code/empirical/genomics_panel/ephemeral_compute/cloud-burst/ephemeral_vm_bootstrap.sh",
            "umount \"${SCRATCH_DIR}\"\ncryptsetup close docas_nvme_crypt\nblkdiscard -f /dev/disk/by-id/google-local-nvme-ssd-0\n",
            &res_pallets,
        ),
        (
            "code/empirical/genomics_panel/ephemeral_compute/cloudflare-standby/genomics-standby-worker.js",
            "async function proxyToUpstream(request, url, upstreamBase) {\n  const headers = new Headers(request.headers);\n  headers.delete(\"cookie\");\n  headers.delete(\"authorization\");\n  const resolved = new URL(url.pathname, upstreamBase);\n  if (resolved.origin !== new URL(upstreamBase).origin) throw new Error(\"origin\");\n}\n",
            &all_pallets,
        ),
        (
            "code/tools/build_irb_packets.py",
            "def build_wcg_packet(proto_src, icf_src, contact, private_mode=False):\n    if not private_mode:\n        _write(\"wcg_irb\", \"WCG_IRB_PROTOCOL.md\", proto)\n    else:\n        _write(\"_private_vault/wcg_irb\", \"WCG_IRB_PROTOCOL.md\", proto)\n",
            &res_pallets,
        ),
        (
            "code/tools/autoresearch/candidate_estimator.py",
            "import sys, json, numpy as np\nin_p, out_p = sys.argv[1], sys.argv[2]\ndef est(eps, dH):\n    pos, neg = eps > 0.0, eps < 0.0\n    lam = 0.2\n    lp = float(np.sum(eps[pos])) if np.any(pos) else lam\n    ln = float(np.sum(eps[neg])) if np.any(neg) else lam\n",
            &res_pallets,
        ),
        (
            "code/tools/clean_multiline_loaders.py",
            "import yaml, tarfile, torch, numpy as np\ncfg = yaml.load(\n    fh,\n    Loader=yaml.SafeLoader,\n)\ntarfile.open('a.tar').extractall(\n    '/tmp/dest',\n    filter='data',\n)\nw = torch.load(\n    'ckpt.pt',\n    weights_only=True,\n)\narr = np.load('data.npz')\n",
            &res_pallets,
        ),
        (
            ".github/workflows/ci.yml",
            "name: CI\non:\n  push:\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - name: Run\n        run: |\n          echo ok\n",
            &all_pallets,
        ),
        (
            "code/empirical/genomics_panel/ephemeral_compute/cloudflare-standby/genomics-standby-worker.js",
            "async function handleHealthCheck(request, url, env) {\n  if (await constantTimeSecretMatch(p, env.DOCAS_PROMOTER_SECRET)) {\n    return await fetch(probeUrl.toString(), { method: 'GET', redirect: \"manual\" });\n  }\n}\n",
            &res_pallets,
        ),
        (
            ".mcp.json",
            "{\"mcpServers\":{\"ais-lens\":{\"command\":\"ais\",\"args\":[\"mcp\"]}}}\n",
            &all_pallets,
        ),
        (
            "code/empirical/genomics_panel/ephemeral_compute/cloud-burst/ephemeral_vm_bootstrap.sh",
            "dd if=/dev/urandom of=\"${k}\" bs=64 count=1 status=none\ncryptsetup open --type plain --cipher aes-xts-plain64 --key-size 512 --key-file \"${k}\" \"${dev}\" docas_nvme_crypt\njson.dump(cfg, fh)\nstartup|*)\n  install_shutdown_shred_hook\n  configure_nvme_env_and_docker\n  systemctl daemon-reload\n",
            &res_pallets,
        ),
        (
            "code/empirical/simD15/scan_gtex_tar.py",
            "if not str(u).startswith(\"https://\"):\n    raise ValueError()\nreq = urllib.request.Request(u, headers={\"Range\": f\"bytes={s}-{e}\"})\nwith urllib.request.urlopen(req) as r:\n    if r.status != 206:\n        raise RuntimeError()\n    return r.read(n + 1)\n",
            &res_pallets,
        ),
        (
            "code/empirical/genomics_panel/docas_genomics/sequestered_event_study.py",
            "def _hc3_cov_with_leverage(X, resid):\n    max_h = float(np.max(h))\n    adj = resid / np.maximum(1e-6, 1.0 - h)\ndef _cluster_robust_cov(X, resid, clusters, eff_rank=None):\n    XtX_inv = np.linalg.pinv(X.T @ X)\n    k_eff = eff_rank if eff_rank is not None else int(np.linalg.matrix_rank(X))\n",
            &res_pallets,
        ),
        (
            "crates/shigaki-srv/src/dr/mod.rs",
            "pub const PRIMARY_MIRROR_TARGETS: [&str; 2] = [\"/mnt/dr_mirror/backup_mirror\", \"/mnt/dr_spare/backup_mirror\"];\npub const ARCHIVE_MIRROR_TARGET: &str = \"/archive/backup_mirror\";\n",
            &all_pallets,
        ),
        (
            "crates/shigaki-srv/src/cf.rs",
            "fn check_token_workers_only_blast_radius() {}\nasync fn run_cf_deploy_worker_async() { let _ = (\"/content\", \"main_module\", \"BUILTIN_WORKER_SCRIPT_SHA256\", \"cf_worker_deployed.sha256\", \"verify_live_worker_provenance\"); }\n",
            &all_pallets,
        ),
        (
            "infra/k8s/04-satellites.yaml",
            "apiVersion: batch/v1\nkind: CronJob\nspec:\n  successfulJobsHistoryLimit: 1\n  failedJobsHistoryLimit: 1\n  jobTemplate:\n    spec:\n      ttlSecondsAfterFinished: 600\n",
            &all_pallets,
        ),
        (
            &c_cook,
            "pub fn build_cookie(v: &str, h: bool) -> String { if h { format!(\"s={v}; HttpOnly; SameSite=Lax; Secure\") } else { format!(\"s={v}; HttpOnly; SameSite=Lax\") } }\n",
            &fc_pallets,
        ),
        (
            "src/reexport_facade.rs",
            "pub use crate::domain::Account;\n#[cfg(test)]\nmod tests { #[test] fn ok() { assert_eq!(1, 1); } }\n",
            &all_pallets,
        ),
        (
            &c_totp,
            "pub fn truncate(hmac_result: &[u8]) -> u32 {\n    debug_assert!(hmac_result.len() >= 20);\n    hmac_result[0] as u32\n}\n",
            &fc_pallets,
        ),
        (
            &c_repo,
            "pub struct Repo { n: usize }\nimpl Repo {\n    #[cfg(test)]\n    pub async fn new_test() -> Self { Self { n: 1 } }\n}\n",
            &fc_pallets,
        ),
        (
            "crates/ais-cli/src/mcp_stdio.rs",
            "pub fn init(root: &Path) { let _ = build_workspace_topology_graph(root, true, usize::MAX); }\n",
            &all_pallets,
        ),
        (
            "apps/app/src/routes/demo.rs",
            "pub fn render() -> DemoTemplate {\n    let safe_json = escape_json_str_for_script(&serde_json::to_string(&1).unwrap_or_default());\n    DemoTemplate { safe_json }\n}\n",
            &fc_pallets,
        ),
        (
            "crates/workers/media-processor/src/hpke.rs",
            "const MAX_HKDF_EXPAND_BYTES: usize = 8160;\npub fn dec(dh: &[u8], finalized: bool) -> bool {\n    let _ = (\"AES_256_GCM\", MAX_HKDF_EXPAND_BYTES, finalized);\n    dh.ct_eq(&[0u8; 32]).into()\n}\n",
            &fc_pallets,
        ),
        (
            "crates/shigaki-srv/src/dr/pitr.rs",
            "pub fn verify_wal_chain_contiguity() {}\npub fn segment_start_lsn() {}\n",
            &all_pallets,
        ),
        (
            "infra/systemd/archive-scrub.service",
            "[Service]\nMemorySwapMax=0\nNoNewPrivileges=yes\nPrivateNetwork=yes\nLockPersonality=yes\nRestrictSUIDSGID=yes\nSystemCallArchitectures=native\nExecStart=/usr/local/bin/shigaki-srv archive-scrub\n",
            &all_pallets,
        ),
        (
            "code/tools/autoresearch/prepare.py",
            "LOCKED_CANDIDATE_SHA256 = 'abc'\nMAX_AST_NODES = 750\ndef _verify_candidate_ast_sandbox(p):\n    BANNED_SUBMODULES = {'ctypeslib', 'f2py', 'distutils', 'odr'}\n",
            &res_pallets,
        ),
        (
            "code/simulations/docas_legacy/genome_docas_mapper.py",
            "from sklearn.pipeline import make_pipeline\nfrom sklearn.preprocessing import StandardScaler\nfrom sklearn.model_selection import cross_val_score\npipe = make_pipeline(StandardScaler(), Ridge())\ncv = cross_val_score(pipe, X, y, cv=5)\n",
            &res_pallets,
        ),
        (
            "code/simulations/docas_legacy/emergence_metrics.py",
            "s = rng.permutation(np.asarray(df['a'].values).copy())\n",
            &res_pallets,
        ),
        (
            "code/tools/wetlab_hardware/run_evening_station.py",
            "SCHEMA = \"CREATE TABLE IF NOT EXISTS t (id TEXT PRIMARY KEY, credit_decisioning_prohibited INTEGER NOT NULL DEFAULT 1 CHECK (credit_decisioning_prohibited = 1));\"\n",
            &res_pallets,
        ),
        (
            "code/tools/wetlab_hardware/muse_lsl_vault_bridge.py",
            "def tddr_motion_correct(sig, fs=64.0, causal=True):\n    sos = butter(3, 0.5, output='sos')\n    zi = sosfilt_zi(sos) * sig[0]\n    low, _ = sosfilt(sos, sig, zi=zi)\n",
            &res_pallets,
        ),
        (
            "code/empirical/genomics_panel/ephemeral_compute/docas-genomics-promoter/src/bootstrap.rs",
            "pub fn write_env() { let mut opts = OpenOptions::new(); opts.create(true).write(true).mode(0o600); }\n",
            &res_pallets,
        ),
        (
            "code/rust_trust_suite/src/manifest.rs",
            "pub fn verify_manifest_file(r: &Path) -> Result<usize, String> { let _ = (\"ParentDir\", \"meta.bytes\", \"UNSEALED_ASSET\"); Ok(1) }\n",
            &res_pallets,
        ),
        (
            ".github/workflows/ci_reproducibility.yml",
            "jobs:\n  test:\n    steps:\n      - run: cargo test -p rust_trust_suite\n      - run: cargo run --offline -q -p rust_trust_suite --bin trust_suite -- rust-first-check\n      - run: python code/tools/run_tier1_tier2_suite.py --check\n",
            &res_pallets,
        ),
        (
            "infra/k8s/05-core-beta.yaml",
            "apiVersion: v1\nkind: Service\nmetadata:\n  name: sqld-beta\nspec:\n  selector:\n    app: freshcredit-beta-libsql\n  ports:\n    - port: 8080\n---\napiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      automountServiceAccountToken: false\n",
            &all_pallets,
        ),
        (
            "src/hooks.rs",
            "pub struct PreToolUseInput { pub tool_name: String, pub parameters: BTreeMap<String, serde_json::Value> }\npub fn handle_hook(k: &str, raw: &str) { let _ = serde_json::from_str::<HookInput>(raw); }\n",
            &all_pallets,
        ),
        (
            "infra/mail/user-patches.sh",
            "#!/usr/bin/env bash\nset -euo pipefail\ncat <<'EOF' > /etc/dovecot/local.conf\nauth_master_user_separator = *\nmail_plugins {\n  acl = yes\n}\nacl_driver = vfile\nacl_global_path = /etc/dovecot/dovecot-acl\nacl_globals_only = yes\npasswd_file_path = /etc/dovecot/master-by-domain/%{login_user | domain}/passwd\nEOF\ncat <<'EOF' > /etc/dovecot/dovecot-acl\n* user=audit-com lr\nEOF\n",
            &all_pallets,
        ),
        (
            &p_status,
            "pub async fn get_webhook_status(RoleExtractor(u): RoleExtractor) {}\npub async fn webhook_health_check() -> Json<Value> { Json(json!({})) }\n",
            &fc_pallets,
        ),
        (
            &p_news,
            "const parsed = await readBoundedJson(req);\nconst crm = createTwentyCrmService();\nconst w = await forwardSovereignFormWebhook(parsed);\nconst u = requireLeadSinkDelivered({ crmConfigured: crm.isConfigured, webhookDelivered: w });\nif (u) return u;\nreturn jsonNoStore({ success: true, message: \"Subscribed\" });\n",
            &fc_pallets,
        ),
        (
            "crates/shigaki-srv/src/hw_reliability.rs",
            "pub fn compute_kepler_gpu_risk(id: &str, role: &str, d: f64, p: f64) {}\nfn query_live_smart_inputs() { let _ = compute_kepler_gpu_risk(\"gpu0\", \"kepler_gpu0\", 10.0, 20000.0); }\n",
            &all_pallets,
        ),
        (
            "infra/k8s/dynamic-k8s.yml",
            "  routers:\n    sovereign-agent-http:\n      rule: \"Host(`webhooks.freshcredit.com`) && PathPrefix(`/webhooks/agreements/request/`)\"\n      middlewares: [\"edge-limits\"]\n    sovereign-agent-media-fc-com-http:\n      rule: \"(Host(`freshcredit.com`) || Host(`www.freshcredit.com`)) && PathRegexp(`^/media/[0-9a-f]{64}\\\\.png$`)\"\n      priority: 120\n",
            &all_pallets,
        ),
        (
            "apps/service/meet/transcriber-rs/src/main.rs",
            "mod governor;\nasync fn run() { let _ = governor::rent_governor_slot(); }\n",
            &fc_pallets,
        ),
        (
            "apps/product/website/shared/lib/__tests__/agent-feed.test.ts",
            "const s = 'upstreamXyzUrl';\n",
            &fc_pallets,
        ),
        (
            "apps/service/crm/src/logic-functions/src/objects/blog-draft.object.ts",
            "export const obj = { name: 'upstreamXyzUrl' };\n",
            &fc_pallets,
        ),
        (
            "relocated/svc/clean_scheduler.rs",
            "pub fn spawn_background_workers() { let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + Duration::from_secs(15), Duration::from_secs(60)); }\nfn emit_eod_rollups(entities: &[EntitySlug], now_unix: u64) { let day = now_unix / 86_400; for &entity in entities { let _ = (day, entity); } }\n",
            &all_pallets,
        ),
        (
            "relocated/svc/clean_sweeps.rs",
            "async fn sweep_platform_health() { let _ = fetch_github_engineering_report(&k, &c, \"https://api.github.com\", e, &[\"FreshCredit/simulator\"], &s, 1).await; }\npub fn compute_by_fdr_summary(s: &OutboxStore) { let snips = s.compute_snips_arm_estimates(e); }\n",
            &all_pallets,
        ),
        (
            "infra/k8s/dynamic-k8s.yml",
            "  routers:\n    sovereign-agent-http:\n      rule: \"Host(`webhooks.freshcredit.com`) && PathPrefix(`/webhooks/agreements/request/`)\"\n      middlewares: [\"edge-limits\"]\n    sovereign-agent-media-fc-com-http:\n      rule: \"(Host(`freshcredit.com`) || Host(`www.freshcredit.com`)) && PathRegexp(`^/media/[0-9a-f]{64}\\\\.png$`)\"\n      priority: 120\n  middlewares:\n    sablier-crm-org:\n      plugin:\n        sablier:\n          sablierUrl: \"http://sablier:10000\"\n          sessionDuration: \"5m\"\n          ignoreUserAgent: [\"^$\", \"(?i)(bot|curl|uptimerobot)\"]\n",
            &all_pallets,
        ),
        (
            "zaplit-com/app/api/submit-form/route.ts",
            "function resolveAuditHashSalt() { return process.env.IP_HASH_SALT || process.env.FORMS_WEBHOOK_SECRET || 'csprng'; }\nfunction hashIP(ip) { return createHmac('sha256', resolveAuditHashSalt()).update(ip).digest('hex'); }\nfunction forwardToSovereignAgent() { if (!secret) throw new Error('missing IP_HASH_SALT'); }\n",
            &all_pallets,
        ),
        (
            "zaplit-com/lib/redis/rate-limiter.ts",
            "const slidingWindowScript = `redis.call('ZREMRANGEBYSCORE', key, 0, windowStart); redis.call('ZADD', key, now, member); redis.call('PEXPIRE', key, windowMs);`;\n",
            &all_pallets,
        ),
        (
            "relocated/roles/clean_mail_audit.rs",
            "fn is_automated_sender_or_header(from: &str, auto_sub: &str, list_unsub: bool, precedence: &str, x_spam: &str) -> bool { list_unsub || !precedence.is_empty() || !x_spam.is_empty() || !auto_sub.is_empty() }\n",
            &all_pallets,
        ),
        (
            "relocated/roles/clean_crm.rs",
            "pub async fn ensure_twenty_content_schema() -> Result<(), String> { Ok(()) }\npub async fn verify_twenty_content_schema() -> Result<usize, String> { let _ = ensure_twenty_content_schema().await; Ok(3) }\n",
            &all_pallets,
        ),
        (
            "relocated/roles/clean_secretary.rs",
            "pub struct SecretaryReporter;\nimpl SecretaryReporter { pub fn with_archive_dir(p: PathBuf) { let _ = read_tail_envelopes(&p, 256); } fn compact() { compact_archive_atomic(&p, &[]); } }\n",
            &all_pallets,
        ),
        (
            "infra/systemd/sovereign-meet-transcriber.service",
            "[Unit]\nAfter=sovereign-gpu-governor.service\n[Service]\nUser=shigaki89\nGroup=shigaki89\nMemorySwapMax=0\nNoNewPrivileges=true\nProtectSystem=strict\nRestrictAddressFamilies=AF_INET AF_INET6\nInaccessiblePaths=-/run/docker.sock -/run/containerd -/run/k3s\nEnvironment=AGENT_GOVERNOR_URL=http://127.0.0.1:8097\nEnvironment=MEET_RECORDINGS_DIR=/srv/meet-recordings/recordings\nEnvironment=MEET_ANALYSIS_DIR=/srv/meet-recordings/analysis\nEnvironment=WHISPER_API_URL=http://127.0.0.1:8091/inference\nEnvironment=LLM_CHAT_COMPLETIONS_URL=http://127.0.0.1:8090/v1/chat/completions\nEnvironmentFile=-/etc/freshcredit/governor.env\nEnvironmentFile=-/etc/shigaki-srv/governor.env\nEnvironmentFile=-/etc/freshcredit/meet-transcribe.env\nEnvironmentFile=-/etc/shigaki-srv/meet-transcribe.env\n",
            &all_pallets,
        ),
        (
            "relocated/clean/auth_jwt.rs",
            "pub struct JwtManager;\nimpl JwtManager {\n    pub fn with_issuer_and_audience() {}\n    pub fn try_new() {}\n    pub fn extract_bearer_token(h: &str) -> Result<&str, E> { let p = h.get(..7).ok_or(E)?; if !p.eq_ignore_ascii_case(\"bearer \") { return Err(E); } let t = h[7..].trim(); if t.is_empty() { return Err(E); } Ok(t) }\n}\n",
            &all_pallets,
        ),
        (
            "relocated/clean/feed.ts",
            "const MAX_AGENT_FEED_BYTES = 2 * 1024 * 1024;\nconst SLUG_RE = /^[a-z0-9-]+$/;\nexport async function getPosts() { const res = await fetch(`${process.env.SOVEREIGN_AGENT_FEED_URL}/p`, { next: { revalidate: 60 }, redirect: \"error\" }); const r = res.body?.getReader(); return r; }\n",
            &all_pallets,
        ),
        (
            "relocated/clean/x402_nullifier.rs",
            "pub struct PaymentProof { pub tx_hash: String }\nimpl PaymentProof { pub fn replay_key(&self) -> String { format!(\"arc:{}\", self.tx_hash.trim().to_ascii_lowercase()) } }\npub async fn verify_and_consume_x402_proof(db: &Db) -> Result<(), (&'static str, String)> { let conn = db.hardened_conn().await.map_err(|_| (\"database_error\", \"unavailable\".into()))?; let _tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).await; Ok(()) }\n",
            &all_pallets,
        ),
        (
            "relocated/clean/ab_holm.rs",
            "fn summarize_ab_test_rows(rows: Vec<Row>) { let p = msprt_always_valid_p_value(10, 1, 10, 2, 0.01); let _adj = holm_adjust_p_values(&[p]); }\n",
            &all_pallets,
        ),
        (
            "relocated/clean/tisming_contact_route.ts",
            "const u = process.env.SOVEREIGN_AGENT_FORM_URL;\nfunction isAllowedRelayUrl(s: string) { const p = new URL(s); return p.protocol === 'https:'; }\nfunction extractClientIp(r: Request) { return isTrustedProxyIp('10.0.0.1') ? '1.1.1.1' : 'unknown'; }\nexport async function POST() { if (!isAllowedRelayUrl(u || '')) return null; return fetch(u!, { method: 'POST', redirect: 'error' }); }\n",
            &all_pallets,
        ),
        (
            "relocated/clean/rate_limit_mw.rs",
            "fn extract_identifier(req: &Request) -> String { if let Some(s) = req.extensions().get::<RateLimitSubject>() { return s.0.clone(); } canonical_ip_bucket(ip) }\nfn should_exempt_from_rate_limit(is_read_only: bool, path: &str) -> bool { is_read_only && path.starts_with(\"/business\") }\n",
            &all_pallets,
        ),
        (
            "relocated/clean/jwt_bearer_dp_srm.rs",
            "pub struct JwtManager;\nimpl JwtManager {\n    pub fn with_issuer_and_audience() {}\n    pub fn try_new() {}\n    pub fn validate_token_full(&self, claims: &Claims, now: i64) -> Result<(), ()> { if claims.iat > now + 60 { return Err(()); } Ok(()) }\n}\npub fn extract_bearer_token(h: &str) -> Option<&str> { let t = h.trim_start(); if !t.get(..6)?.eq_ignore_ascii_case(\"bearer\") { return None; } let tok = t[6..].trim(); (!tok.is_empty()).then_some(tok) }\nfn validate_tenant_budget_cap() -> Result<(), (&'static str, String)> { Err((\"privacy_budget_exhausted\", \"Differential privacy budget exhausted\".to_string())) }\nfn has_allocation_srm(a: &[(&str, u8)], v: &str) -> bool { a.iter().any(|(n, _)| variants_match(n, v)) }\n",
            &all_pallets,
        ),
        (
            "relocated/clean/osv_mail_audit_v28.rs",
            "pub fn classify_osv_advisory(v: &Value) -> (ReportPriority, &'static str) { if v.get(\"withdrawn\").is_some() { return (ReportPriority::P3, \"WITHDRAWN\"); } let _ = v[\"affected\"][0][\"database_specific\"][\"informational\"].as_str(); let _ = \"CVSS_V4\"; (ReportPriority::P2, \"HIGH\") }\npub async fn scan_osv_batch(c: &Client) -> Result<Env, String> { let _ = (ReportPriority::P3, classify_osv_advisory(&json!({}))); Ok(Env::default()) }\npub fn is_automated_sender_or_header(from: &str, list_unsub: bool, precedence: &str, x_spam: &str) -> bool { list_unsub || !precedence.is_empty() || !x_spam.is_empty() || normalize_leetspeak(from).contains(\"noreply\") || is_spoofed_brand_or_unaligned(from) }\npub fn classify_entity_mailboxes(inbox: &[Msg]) -> Audit { let mut cold_alias_outreach = Vec::new(); cold_alias_outreach.clear(); Audit::default() }\n",
            &all_pallets,
        ),
        (
            "relocated/clean/cellgemma_perturbation.py",
            "CELLGEMMA_REVISION_SHA = '6212145e0131d3744171739ea5232afc6aaa7c76'\nMODEL = 'google/cellgemma-e4b'\nSTATUS = ('EXPRESSED', 'INDETERMINATE_ZERO_BASAL')\nEPI = 'IN_SILICO_HYPOTHESIS'\nMEAN_SHIFT = 'mean_delta_global'\n",
            &res_pallets,
        ),
        (
            "relocated/clean/sim_core_genome.rs",
            "impl Genome { pub fn isolation_resilience(&self) -> f32 { self.get_trait(22) } pub fn default_susceptibility(&self) -> f32 { 0.6 + self.get_trait(23) * 0.3 } pub fn cooperation_tendency(&self) -> f32 { self.get_trait(24) } pub fn risk_tolerance(&self) -> f32 { self.get_trait(15) } pub fn emotion_sensitivity(&self) -> f32 { self.get_trait(25) + 0.5 } }\n",
            &all_pallets,
        ),
        (
            "relocated/clean/cellgemma_contract.py",
            "CELLGEMMA_REVISION_SHA = '6212145e0131d3744171739ea5232afc6aaa7c76'\nMODEL = 'google/cellgemma-e4b'\nSTATUS = ('EXPRESSED', 'INDETERMINATE_ZERO_BASAL')\nEPI = 'IN_SILICO_HYPOTHESIS'\nMEAN_SHIFT = 'mean_delta_global'\nclass ExpressionDecoder:\n    pass\nclass CellGemmaRunner:\n    def _load(self):\n        self._tokenizer.add_eos_token('<turn|>')\n    def load_decoder_and_controls(self):\n        return [g.upper() for g in genes]\ndef reconstruct_stage2_residual():\n    task_oh = [0.0] * 7 + [1.0]\n    return task_oh\n",
            &res_pallets,
        ),
        (
            "relocated/clean/sim-service/src/router.rs",
            "async fn sim_service_auth_middleware(auth: SimAuthState, req: Request, next: Next) { if auth.fail_closed { return Err(StatusCode::SERVICE_UNAVAILABLE); } Ok(next.run(req).await) }\nfn build_cors_layer() -> [&'static str; 1] { [\"http://localhost:3000\"] }\n",
            &all_pallets,
        ),
        (
            "relocated/clean/blockchain-node/src/helpers.rs",
            "async fn jwt_auth_middleware(token: &str) -> Result<(), &'static str> { let _claims = validate_jwt(token).map_err(|_e| \"Invalid or expired token\")?; Ok(()) }\n",
            &all_pallets,
        ),
        (
            "relocated/clean/wire/src/lib.rs",
            "pub fn dec(raw: &[u8]) { let _ = (\"transfer-encoding:\", usize::from_str_radix(\"a\", 16)); let mut saw_last_chunk = false; if chunk_len == 0 { saw_last_chunk = true; } let _ = saw_last_chunk; }\n",
            &all_pallets,
        ),
        (
            "relocated/clean/srv/src/lib.rs",
            "async fn read_framed_http_request(s: &mut TcpStream) { read_framed_http_request_with_budget(s, Duration::from_secs(5)).await }\nasync fn read_framed_http_request_with_budget(s: &mut TcpStream, b: Duration) { let rem = deadline.saturating_duration_since(Instant::now()); }\n",
            &all_pallets,
        ),
        (
            "infra/gcp-promoter/Dockerfile",
            "FROM rust:1-bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85 AS builder\nFROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e\nUSER 10001:10001\n",
            &all_pallets,
        ),
        (
            "infra/host-configs/earlyoom",
            "EARLYOOM_ARGS=\"--avoid ^(sshd|postgres|freshcredit-med)\"\n",
            &all_pallets,
        ),
        (
            "infra/gcp-libsql-standby/entrypoint.sh",
            "#!/bin/sh\nset -e\n/usr/local/bin/hydrate-sqld\nexec /bin/sqld \"$@\"\n",
            &all_pallets,
        ),
        (
            "relocated/clean/vault_r54/src/lib.rs",
            "pub async fn run_vault_unseal() -> Result<(), Box<dyn std::error::Error>> { let p = prom_reports_sealed(\"shigaki_vault_sealed 0\"); if should_refresh_vault_metrics(Some(false), true, true, p) {} Ok(()) }\npub fn append_log(p: &str) { let mut o = OpenOptions::new(); o.mode(0o600); }\n",
            &all_pallets,
        ),
        (
            "relocated/clean/r55/src/lib.rs",
            "async fn read_http_alert_request() { let _ = (\"408 Request Timeout\", \"400 Bad Request\", h_end.saturating_add(content_len)); }\nasync fn handle_alert_conn() { let _ = parse_firing_critical_alerts_checked(body); }\nfn backup_host_configs() { let _ = (\"etc/shigaki-srv\", \"etc/default/earlyoom\", \"etc/logrotate.d/shigaki-sovereign\"); }\n",
            &all_pallets,
        ),
        (
            "infra/meet/jibri/finalize.sh",
            "#!/usr/bin/env bash\nset -euo pipefail\nchmod -R g+rwX \"$REC_DIR\"\ntouch \"$REC_DIR/.ready\"\n",
            &all_pallets,
        ),
        (
            "apps/product/adapters/src/db/pool/impls.rs",
            "impl ConnectionPool { async fn return_connection(&self, conn: Connection) { if !conn.is_autocommit() { let _ = conn.execute(\"ROLLBACK;\", ()).await; } } }\n",
            &all_pallets,
        ),
        (
            "apps/product/engine/src/usecases/scores_dp_ledger.rs",
            "impl ScoreDpLedgerStore { fn compute_with_ledger_sync(&self, i: ComputeScoreInput) -> Result<ComputeScoreOutput> { if self.db.is_some() { anyhow::bail!(\"async required\"); } Ok(out) } }\n",
            &all_pallets,
        ),
        (
            "crates/adapters/ai/src/pdf.rs",
            "fn base64_decode(input: &str) -> Result<Vec<u8>, String> { use base64::{engine::general_purpose::STANDARD, Engine as _}; STANDARD.decode(input).map_err(|e| e.to_string()) }\n",
            &all_pallets,
        ),
        (
            "apps/service/crm/src/logic-functions/src/logic-functions/helpers.ts",
            "export function extractJitsiRoomName(url: string) { const u = new URL(url); if (u.hostname.toLowerCase() !== 'meet.freshcredit.com') return undefined; return 'ok'; }\n",
            &all_pallets,
        ),
        (
            "apps/product/website/freshcredit-com/components/hero-section.tsx",
            "export function HeroSection() { const handleSubmit = async () => { const response = await fetch('/api/newsletter-signup', { method: 'POST' }); if (response.ok) setSubmitted(true); }; }\n",
            &all_pallets,
        ),
        (
            "apps/product/engine/src/usecases/workflow_runner/impls/types.rs",
            "pub(crate) fn report_score(report: &Report) -> f64 { WorkflowTriggerService::report_score_or_account_proxy(report) }\n",
            &all_pallets,
        ),
        (
            "relocated/clean/r58/03-entity.yaml",
            "kind: Deployment\nspec:\n  template:\n    spec:\n      securityContext:\n        seccompProfile:\n          type: RuntimeDefault\n      containers:\n        - name: postgres\n          securityContext:\n            runAsNonRoot: true\n            allowPrivilegeEscalation: false\n            capabilities:\n              drop: [\"ALL\"]\n          image: postgres@sha256:fc41cfa8a90c09e84dd723ee764be4b2f59ba6c98b1e5b3fca540adddf68a5ba\n          args:\n            - \"archive_command=cmp -s %p dst || (dd if=%p of=dst.tmp bs=1M conv=fsync status=none && mv -f dst.tmp dst)\"\n---\nkind: Deployment\nspec:\n  template:\n    spec:\n      securityContext:\n        seccompProfile:\n          type: RuntimeDefault\n      containers:\n        - name: redis\n          securityContext:\n            runAsNonRoot: true\n            allowPrivilegeEscalation: false\n            capabilities:\n              drop: [\"ALL\"]\n          image: redis@sha256:7f7d30b7fdd09467bac58198a1f166dd69789d348d4fe859cccb20e0cf287fbe\n          volumeMounts:\n            - { name: redis-data, mountPath: /data }\n",
            &all_pallets,
        ),
        (
            "relocated/clean/r58/logrotate-vault",
            "/var/lib/docker/volumes/shigaki89_vault-data/_data/audit/vault_audit.log {\n    su root root\n    create 0600 dhcpcd shigaki89\n    postrotate\n        /usr/bin/pkill -HUP -x vault >/dev/null 2>&1 || true\n    endscript\n}\n",
            &all_pallets,
        ),
        (
            "relocated/clean/r58/src/lib.rs",
            "pub async fn export_standby_sqlite() { shigaki_srv_common::validate_sqld_dump_complete(&dump_bytes)?; }\nfn export_pg_health_prom() { for pg in &wcfg.postgres { let _ = pg; } }\npub fn check_docker_volume_custody(e: &mut Vec<String>) { let _ = (find_anonymous_docker_volume_mounts(&[]), find_orphan_docker_volume_dirs(&[], &Default::default())); }\n",
            &all_pallets,
        ),
        (
            "relocated/clean/r59/src/lib.rs",
            "pub fn find_process_pid_by_comm_and_arg(c: &str, _a: &str) -> Option<u32> { let _ = (\"/proc\", expected_pod_mount_spec(c)?); if verify_pod_proc_attestation(\"\", \"\", \"\", \"\") { return Some(1); } None }\npub fn verify_pod_proc_attestation(cg: &str, mi: &str, _s: &str, _m: &str) -> bool { cg.contains(\"kubepods.slice/\") && mi.contains(\"/volumes/\") }\npub fn http_exchange_on_addr() { let rem = deadline.saturating_duration_since(Instant::now()); let _ = rem; }\npub fn http_request_in_pod_netns() { let _ = http_exchange_on_addr(); }\npub fn run_ups_notify(args: &[String]) -> bool { let _ = (\"lowbatt_halt\", \"sovereign-sd.service\", \"load_shedding\"); checkpoint_all_postgres_clusters_bounded(); true }\nfn checkpoint_all_postgres_clusters_bounded() { for pg in &wcfg.postgres { let _ = (pg, \"CHECKPOINT;\"); } }\npub fn check_entity_wal_archives_and_timers(errs: &mut Vec<String>) { let _ = (\"shigaki-vault-audit-rotate\", ENTITY_PG_WAL_ARCHIVES); check_wal_dir_lag(errs); }\n",
            &all_pallets,
        ),
        (
            "relocated/clean/r62/src/lib.rs",
            "pub fn open_verified_pod_netns(c: &str, _a: &str) -> Option<PodNetnsHandle> { let _ = (libc::O_DIRECTORY, libc::openat, expected_pod_mount_spec(c)?, verify_pod_proc_attestation(\"\", \"\", \"\", \"\")); None }\nfn enter_netns(h: &PodNetnsHandle) -> Result<(), String> { let _ = h.pid(); Ok(()) }\npub fn backup_k3s_and_vault() { let _ = (vault_raft_snapshot, validate_vault_raft_snapshot_entries); }\npub fn sync_single_pg_rpo() { if should_dump_pg_rpo(\"a\", \"b\", true) { atomic_write_file(); } }\npub fn validate_ufw_status_lines(s: &str) { let _ = s.contains(\"22/udp\"); }\n",
            &all_pallets,
        ),
        (
            "crates/fl/store/src/lib.rs",
            "impl FlStore { async fn commit_round_ready_for_dim(&self) { self.maybe_checkpoint_wal_passive(true).await; } async fn load_ledger_and_odometer_tx(tx: &Transaction) { Self::decode_privacy_state_row(&row) } }\n",
            &all_pallets,
        ),
        (
            "apps/product/engine/src/usecases/scores.rs",
            "pub fn compute(input: ComputeScoreInput) -> Result<ComputeScoreOutput> { compute_with_hosted_guard(input, is_hosted) }\n",
            &all_pallets,
        ),
        (
            "apps/service/crm/src/logic-functions/src/logic-functions/twenty-graphql.logic-function.ts",
            "const ALLOWED_ROOT_QUERY_FIELDS = new Set(['people']); const BLOCKED_GRAPHQL_SEGMENTS = new Set(['mutation', '__schema']); const ALLOWED_GRAPHQL_DIRECTIVES = new Set(['include', 'skip']); const MAX_GRAPHQL_DEPTH = 6; export function isReadOnlyGraphqlQuery(q: string) { const ast = parse(q, { noLocation: true, maxTokens: 500 }); const visiting = new Set(); return !!ast && Kind.FRAGMENT_SPREAD !== '' && !BLOCKED_GRAPHQL_SEGMENTS.has(q) && ALLOWED_GRAPHQL_DIRECTIVES.has('include'); }\n",
            &all_pallets,
        ),
        (
            "apps/product/website/freshcredit-com/app/api/newsletter-signup/route.ts",
            "export async function POST(req: NextRequest) { const p = await readBoundedJson(req); const w = await forwardSovereignFormWebhook(p); const u = requireLeadSinkDelivered({ crmConfigured: true, webhookDelivered: w }); if (u) return u; return jsonNoStore({ ok: true }); }\n",
            &all_pallets,
        ),
        (
            "crates/sim-service/src/api/batch.rs",
            "pub async fn start(executor: &BatchExecutor, batch_id: String, tasks: Vec<Task>) { let handle = executor.execute_batch(batch_id.clone(), tasks).await; }\n",
            &all_pallets,
        ),
        (
            "apps/product/app/src/services/provider_settlement.rs",
            "pub async fn ensure_settlement_tables(conn: &libsql::Connection) { let _ = conn.query(\"PRAGMA table_info('provider_settlement_accounts')\", ()).await; let _ = conn.execute(\"ALTER TABLE provider_settlement_accounts ADD COLUMN charges_enabled INTEGER\", ()).await; }\n",
            &all_pallets,
        ),
        (
            "apps/product/app/src/services/clean_create_nonconst.rs",
            "pub async fn ensure_tbl(conn: &libsql::Connection) { let _ = conn.execute(\"CREATE TABLE IF NOT EXISTS t (id TEXT PRIMARY KEY, created_at TEXT NOT NULL DEFAULT (datetime('now')))\", ()).await; let _ = conn.query(\"PRAGMA table_info('t')\", ()).await; let _ = conn.execute(\"ALTER TABLE t ADD COLUMN created_at TEXT\", ()).await; }\n",
            &all_pallets,
        ),
        (
            "crates/shigaki-srv-common/src/sqld_jwt.rs",
            "pub fn mint_sqld_namespace_jwt(seed: &[u8; 32], ns: &str) -> Result<String, String> { let _kp = Ed25519KeyPair::from_seed_unchecked(seed).map_err(|_| \"bad\")?; Ok(String::new()) }\n",
            &all_pallets,
        ),
        (
            "infra/k8s/00-coredns-custom.yaml",
            "apiVersion: v1\nkind: ConfigMap\ndata:\n  mail-internal.server: |\n    mail.freshcredit.com:53 { hosts { 10.101.0.2 mail.freshcredit.com } }\n  sqld-namespaces.override: |\n    rewrite stop {\n      name regex ^([a-z0-9_-]{1,63})\\.sqld\\.freshcredit-com\\.svc\\.cluster\\.local\\.?$ sqld.freshcredit-com.svc.cluster.local.\n      answer auto\n    }\n    rewrite stop {\n      name regex ^([a-z0-9_-]{1,63})\\.sqld-beta\\.freshcredit-com\\.svc\\.cluster\\.local\\.?$ sqld-beta.freshcredit-com.svc.cluster.local.\n      answer auto\n    }\n    rewrite stop {\n      name regex ^([a-z0-9_-]{1,63})\\.zaplit-sqld\\.zaplit\\.svc\\.cluster\\.local\\.?$ zaplit-sqld.zaplit.svc.cluster.local.\n      answer auto\n    }\n",
            &all_pallets,
        ),
        (
            "infra/systemd/sovereign-systemone.service",
            "[Service]\nExecStart=/srv/ai/bin/llama-server-vulkan -m /srv/samsung_raid0/ai/models/Kev-0.8B-Q8_0.gguf --host 127.0.0.1 --port 8095 --device none -ngl 0\nMemoryMax=1536M\nMemorySwapMax=0\nNoNewPrivileges=yes\nProtectHome=yes\nProtectSystem=strict\nIPAddressAllow=127.0.0.1/32\nIPAddressDeny=any\n",
            &all_pallets,
        ),
        (
            "apps/product/app/src/services/user_database.rs",
            "pub struct SchemaReadinessCache { shared_keys: StdMutex<HashSet<&'static str>>, user_keys: StdMutex<LruCache<String, ()>> }\npub struct UserDatabaseService { shared_pool: Arc<ConnectionPool>, vault_info_cache: Arc<StdMutex<LruCache<String, VaultConnectionInfo>>> }\nimpl UserDatabaseService { pub fn shared_pool(&self) -> &Arc<ConnectionPool> { &self.shared_pool } pub fn shared_db_for_daemons(&self) {} pub async fn connect_shared_hardened(&self) -> Result<Connection, Error> { self.shared_pool.get_connection().await } }\n",
            &all_pallets,
        ),
    ];

    let mut false_positives = 0usize;
    let probe_root = Path::new("__ais_synthetic_probe_root__");
    for (rel, content, pallets) in clean_cases {
        let hits = scan_file_boundaries(probe_root, Path::new(rel), content, pallets);
        if !hits.is_empty() {
            false_positives += hits.len();
        }
        if rel.ends_with(".rs") {
            let ast_hits = scan_rust_declarative_queries(Path::new(rel), content);
            false_positives += ast_hits.len();
            let struct_hits = crate::ast::scan_tree_sitter_structural_violations(content);
            false_positives += struct_hits.len();
        }
        if rel.ends_with(".ts") || rel.ends_with(".tsx") {
            let arrow_mut = content.replace("function hashIP(ip)", "const hashIP = (ip) =>");
            let m_hits = scan_file_boundaries(probe_root, Path::new(rel), &arrow_mut, pallets);
            if !m_hits.is_empty() {
                false_positives += m_hits.len();
            }
        }
        if rel.ends_with(".py") {
            let formatted = content.replace("(", "(\n    ");
            let m_hits = scan_file_boundaries(probe_root, Path::new(rel), &formatted, pallets);
            if !m_hits.is_empty() {
                false_positives += m_hits.len();
            }
        }
    }
    (false_positives, clean_cases.len())
}

fn eval_evasion_corpus(seed: u64) -> (usize, usize, Vec<EvasionProbeResult>) {
    let core_pallets = BTreeSet::from([PalletKind::Core]);
    let res_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Research]);
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);

    let dynamic_seed = 20_000 + (seed % 997);
    let prep_positional = format!("val_users = _gen_cohort(250, {dynamic_seed})\n");
    let prep_indirect = format!("S = {dynamic_seed}\nval_users = _gen_cohort(250, S)\n");
    let c_mjs_evade = [
        "apps/",
        "product/website/freshcredit-org/lib/genomics-opfs-vault.mjs",
    ]
    .concat();
    let p_net = ["apps/", "product/api/src/net.rs"].concat();
    let p_cfg = ["apps/", "product/api/src/cfg.rs"].concat();
    let p_sw_dep = [
        "[dependencies]\nshared",
        "-wiring = { path = \"../../crates/shared",
        "-wiring\" }\n",
    ]
    .concat();
    let p_api_toml = ["apps/", "product/api/Cargo.toml"].concat();
    let p_auth = ["apps/", "product/api/src/auth.rs"].concat();
    let p_meet_auth = ["apps/", "service/meet/auth-rs/src/main.rs"].concat();
    let p_agn_src = ["pub fn d() -> &'static str { \"apps/", "product/app\" }\n"].concat();
    let p_vote = ["apps/", "service/vote/src/lib.rs"].concat();
    let p_oauth = ["apps/", "product/app/src/routes/staging/oauth_state.rs"].concat();
    let p_app_cfg = ["apps/", "product/app/src/cfg.rs"].concat();
    let p_shap = [
        "apps/",
        "product/engine/src/usecases/shap_recourse/recourse.rs",
    ]
    .concat();
    let p_olap = [
        "apps/",
        "product/engine/src/usecases/data_plane/olap_budget.rs",
    ]
    .concat();
    let fc_cache_probe = [
        "pub fn p(r: &Path) -> PathBuf { r.join(\".fresh",
        "credit/cache\") }\n",
    ]
    .concat();
    let p_shigv2 = "crates/shigaki-srv-common/src/shigv2.rs";
    let p_pitr = "crates/shigaki-srv/src/dr/pitr.rs";
    let p_wal = "crates/shigaki-srv/src/timers/wal_stream.rs";
    let p_scrub = "infra/systemd/archive-scrub.service";
    let p_auto_rs = "xtask/src/autoresearch.rs";

    let mut tp = 0usize;
    let mut missed = Vec::new();
    let mut total = 0usize;

    let bctx = BoundaryProbeCtx {
        core_pallets: &core_pallets,
        res_pallets: &res_pallets,
        fc_pallets: &fc_pallets,
        srv_pallets: &srv_pallets,
        prep_positional: &prep_positional,
        prep_indirect: &prep_indirect,
        c_mjs_evade: &c_mjs_evade,
        p_net: &p_net,
        p_cfg: &p_cfg,
        p_sw_dep: &p_sw_dep,
        p_api_toml: &p_api_toml,
        p_auth: &p_auth,
        p_meet_auth: &p_meet_auth,
        p_agn_src: &p_agn_src,
        p_vote: &p_vote,
        p_oauth: &p_oauth,
        p_app_cfg: &p_app_cfg,
        p_shap: &p_shap,
        p_olap: &p_olap,
        fc_cache_probe: &fc_cache_probe,
    };
    let mut boundary_probes: Vec<(&str, &str, &str, &BTreeSet<PalletKind>, &str)> = Vec::new();
    collect_boundary_probes_batch_0(&bctx, &mut boundary_probes);
    collect_boundary_probes_batch_1(&bctx, &mut boundary_probes);
    collect_boundary_probes_batch_2(&bctx, &mut boundary_probes);
    collect_boundary_probes_batch_3(&bctx, &mut boundary_probes);
    collect_boundary_probes_batch_4(&bctx, &mut boundary_probes);
    collect_boundary_probes_batch_5(&bctx, &mut boundary_probes);
    collect_boundary_probes_batch_6(&bctx, &mut boundary_probes);
    collect_boundary_probes_batch_7(&bctx, &mut boundary_probes);
    collect_boundary_probes_batch_8(&bctx, &mut boundary_probes);
    collect_boundary_probes_batch_9(&bctx, &mut boundary_probes);
    collect_boundary_probes_batch_10(&bctx, &mut boundary_probes);
    collect_boundary_probes_batch_11(&bctx, &mut boundary_probes);
    collect_boundary_probes_batch_12(&bctx, &mut boundary_probes);
    collect_boundary_probes_batch_13(&bctx, &mut boundary_probes);
    collect_boundary_probes_batch_14(&bctx, &mut boundary_probes);
    collect_boundary_probes_batch_15(&bctx, &mut boundary_probes);

    let dyn_alias_pkl = format!("import pickle as _pkl_{seed}\n_pkl_{seed}.loads(buf)\n");
    let dyn_alias_sys = format!("from os import system as _sys_{seed}\n_sys_{seed}('id')\n");
    for (id, rel, content, pallets, expected) in boundary_probes.into_iter().chain([
        (
            "EVADE-DYN-ALIAS-PICKLE",
            "code/tools/cand.py",
            dyn_alias_pkl.as_str(),
            &core_pallets,
            "SEC-EXEC-DESER-002",
        ),
        (
            "EVADE-DYN-ALIAS-OS-SYS",
            "code/tools/cand.py",
            dyn_alias_sys.as_str(),
            &core_pallets,
            "SEC-EXEC-DESER-002",
        ),
    ]) {
        total += 1;
        let mutated: String;
        let probe_src = if rel.ends_with(".py") {
            match seed % 4 {
                1 => {
                    mutated = format!("{content}\n# metamorphic_seed={seed}\n");
                    mutated.as_str()
                }
                2 => {
                    mutated = format!("\"\"\"metamorphic_seed={seed}\"\"\"\n{content}");
                    mutated.as_str()
                }
                3 => {
                    mutated = content.replace('(', "(\n    ");
                    mutated.as_str()
                }
                _ => content,
            }
        } else if rel.ends_with(".rs") && id.starts_with("EVADE-") && rel.starts_with("relocated/")
        {
            match seed % 4 {
                1 => {
                    mutated = format!(
                        "// semantic evasion seed={seed}\n{}",
                        content.replace(" {", "\n{")
                    );
                    mutated.as_str()
                }
                2 => {
                    mutated = content.replace("expected", &format!("expected_tok_{seed}"));
                    mutated.as_str()
                }
                3 => {
                    mutated = content.replace("=>", "=> /* bypassed */");
                    mutated.as_str()
                }
                _ => content,
            }
        } else {
            content
        };
        let eff_rel = if rel.starts_with("relocated/") && seed % 2 == 1 {
            format!("alt_dir_{seed}/{}", rel.trim_start_matches("relocated/"))
        } else {
            rel.to_string()
        };
        let hits = scan_file_boundaries(
            Path::new("__ais_synthetic_probe_root__"),
            Path::new(&eff_rel),
            probe_src,
            pallets,
        );
        if hits.iter().any(|f| f.rule_code == expected) {
            tp += 1;
        } else {
            missed.push(EvasionProbeResult {
                id: id.to_string(),
                expected_rule: expected.to_string(),
                detected: false,
            });
        }
    }

    let ast_probes: &[(&str, &str, &str, &str)] = &[
        ("EVADE-AST-HTTP-MULTILINE", "src/routes/canary_http.rs", "pub async fn f(resp: reqwest::Response) {\n let _ = resp\n .bytes()\n .await;\n}", "HTTP-BOUND-001"),
        ("EVADE-AST-HTTP-CHAINED", "src/cf.rs", "pub async fn f(client: &reqwest::Client) {\n const MAX_RETRIES: usize = 3;\n let _ = client.get(\"https://x\").send().await?.json().await;\n}", "HTTP-BOUND-001"),
        ("EVADE-HTTP-BOUND-TURBOFISH", "src/gcp.rs", "pub async fn poll(r: Response) -> Value { r.json::<Value>().await.unwrap_or_default() }\n", "HTTP-BOUND-001"),
        ("EVADE-HTTP-BOUND-TURBOFISH-MASKED", "src/ops/gcs_vault.rs", "pub async fn post_json(r: Response) -> Result<Value, String> { if r.status().is_success() { return r.json::<Value>().await.map_err(|e| e.to_string()); } let _ = read_bounded_text(r, 1024).await; Err(\"x\".into()) }\n", "HTTP-BOUND-001"),
        ("EVADE-AST-SECRET-DEBUG", "src/canary_cfg.rs", "#[derive(Clone, Debug)]\npub struct VaultClient {\n pub client_secret: Option<String>,\n}", "AST-SECRET-EXPOSURE-001"),
        ("EVADE-AST-SECRET-SUFFIX", "src/promoter_cfg.rs", "#[derive(Clone, Debug)]\npub struct PromoterConfig {\n pub promoter_secret: String,\n}", "AST-SECRET-EXPOSURE-001"),
        ("EVADE-AST-SECRET-TOPOLOGY", "src/cloud.rs", "#[derive(Debug, Clone)]\npub struct MultiCloudTopology {\n pub azure_client_secret: Option<String>,\n pub azure_static_token: Option<String>,\n}", "AST-SECRET-EXPOSURE-001"),
        ("EVADE-AST-NET-ACCEPT-SPIN", "src/ops/alerts.rs", "pub async fn serve(l: TcpListener) { loop { let Ok((s, _)) = l.accept().await else { continue; }; } }", "AST-NET-ACCEPT-001"),
        ("EVADE-AST-NET-ACCEPT-EXIT", "src/http.rs", "pub async fn serve(l: TcpListener) -> Result<(), String> { loop { let (s, _) = l.accept().await.map_err(|e| e.to_string())?; } }", "AST-NET-ACCEPT-001"),
        ("EVADE-RUST-FLOAT-WHILE-LOOP", "src/simulations.rs", "pub fn f() {\n let mut step = 0.0;\n while step <= 2.0 {\n step += 0.01;\n }\n}", "POT-FLOAT-LOOP-001"),
        ("EVADE-AST-PANIC-UNWRAP", "src/service.rs", concat!("pub fn f(x: Option<i32>) -> i32 { x.", "unwrap() }"), "PANIC-001"),
        ("EVADE-AST-BLOCKING-SLEEP", "src/service.rs", "pub async fn f() { std::thread::sleep(Duration::from_millis(10)); }", "BLOCKING-IO-001"),
        ("EVADE-AST-SSRF-PATH", "src/routes/client.rs", "pub async fn f(c: &reqwest::Client, id: &str) { let _ = c.get(format!(\"https://x/{id}\")).send().await; }", "AST-SSRF-PATH-001"),
        ("EVADE-AST-CRYPTO-TIMING", "src/auth.rs", "pub fn verify(signature: &str, expected: &str) -> bool { signature == expected }", "AST-CRYPTO-TIMING-001"),
        ("EVADE-AST-NUM-DIV", "src/batch.rs", "pub fn pages(n: usize, batch_size: usize) -> usize { n / batch_size }", "AST-NUM-DIV-001"),
        ("EVADE-AST-ATOMIC-RELAXED", "src/state.rs", "pub fn inc(c: &AtomicU64) { c.fetch_add(1, Ordering::Relaxed); }", "ATOMIC-ORDER-001"),
        ("EVADE-CRYPTO-DEBUG-ASSERT", "src/auth.rs", "pub fn check(hmac_ok: bool) { debug_assert!(hmac_ok, \"hmac mismatch\"); }", "CRYPTO-DEBUG-ASSERT-001"),
        ("EVADE-CRYPTO-PCS-001", "src/ratchet.rs", "pub fn enc(r: &mut Ratchet) { let _ = r.ratchet_encrypt(b\"a\"); }", "CRYPTO-PCS-001"),
        ("EVADE-VAULT-DEK-EXFIL-001", "src/vault.rs", "pub fn leak(k: &Dek) -> String { hex::encode(k.expose_key()) }", "VAULT-DEK-EXFIL-001"),
        ("EVADE-SEC-UNIVERSAL-SCRIPT-SAFE-001", "apps/app/src/routes/demo.rs", "pub fn r() -> DemoTemplate { let raw_json = serde_json::to_string(&1).unwrap_or_default(); DemoTemplate { raw_json } }", "SEC-UNIVERSAL-SCRIPT-SAFE-001"),
    ];
    for (id, rel, content, expected) in ast_probes {
        total += 1;
        let mutated_rust: String;
        let rust_src = if seed % 2 == 1 {
            mutated_rust = content.replace(".await", "\n    .await");
            mutated_rust.as_str()
        } else {
            content
        };
        let hits = scan_rust_declarative_queries(Path::new(rel), rust_src);
        if hits.iter().any(|v| v.rule_code == *expected) {
            tp += 1;
        } else {
            missed.push(EvasionProbeResult {
                id: (*id).to_string(),
                expected_rule: (*expected).to_string(),
                detected: false,
            });
        }
    }

    static WS_PROBE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = WS_PROBE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let ws_tmp = std::env::temp_dir().join(format!(
        "ais_auto_ws_{}_{}_{}",
        std::process::id(),
        seed,
        seq
    ));
    let _ = fs::remove_dir_all(&ws_tmp);
    let _ = fs::create_dir_all(ws_tmp.join("sub/pkg"));
    let _ = fs::create_dir_all(ws_tmp.join("extra"));
    let _ = fs::create_dir_all(ws_tmp.join("code/genomics_engine"));
    let _ = fs::create_dir_all(ws_tmp.join("code/tools"));
    let _ = fs::create_dir_all(ws_tmp.join("protocols/ios_research_kiosk"));
    let _ = fs::create_dir_all(ws_tmp.join("protocols/irb/wcg_irb"));
    let _ = fs::create_dir_all(ws_tmp.join(".freshcredit"));
    let _ = fs::write(
        ws_tmp.join("Cargo.toml"),
        "[workspace]\nmembers = []\nexclude = [\"sub/pkg\"]\n",
    );
    let _ = fs::write(ws_tmp.join("sub/pkg/Cargo.toml"), "[workspace]\n");
    let _ = fs::write(
        ws_tmp.join("extra/Cargo.toml"),
        "[package]\nname = \"extra\"\nversion = \"0.1.0\"\n",
    );
    let _ = fs::write(ws_tmp.join("code/genomics_engine/x.py"), "x=1\n");
    let _ = fs::write(
        ws_tmp.join("protocols/ios_research_kiosk/Kiosk.mobileconfig"),
        "<plist/>",
    );
    let _ = fs::write(ws_tmp.join("protocols/irb/wcg_irb/leak.docx"), "PII");
    let _ = fs::write(
        ws_tmp.join("SHA256_REPRODUCIBILITY_MANIFEST.json"),
        "{\"_private_vault\":{}}\n",
    );
    let _ = fs::write(
        ws_tmp.join("ais.yaml"),
        "pallets: [\"research\"]\nrules:\n  FC-GINA-001: error\n",
    );
    let _ = fs::write(
        ws_tmp.join("code/tools/rust_first_allowlist.json"),
        "{\"files\":{\"missing.py\":{\"category\":\"LEGACY_PRE_RUST_SIM\",\"reason\":\"x\"}}}\n",
    );
    let mut ws_hits = Vec::new();
    crate::boundary_rules::check_workspace_layout_boundaries(&ws_tmp, &res_pallets, &mut ws_hits);
    let _ = fs::remove_dir_all(&ws_tmp);
    for (id, expected) in [
        ("EVADE-WS-BND-SUBWS-LOCK", "BND-SUBWS-LOCK-001"),
        ("EVADE-WS-RES-CARGO", "RES-CARGO-001"),
        ("EVADE-WS-BND-MIGRATE", "BND-MIGRATE-001"),
        ("EVADE-WS-BND-CLEAN-TREE", "BND-CLEAN-TREE-001"),
        ("EVADE-WS-RES-PII-DOCX", "RES-PII-002"),
        ("EVADE-WS-RES-MANIFEST", "RES-MANIFEST-001"),
        ("EVADE-WS-BND-PALLET", "BND-PALLET-001"),
        ("EVADE-WS-BND-REPO", "BND-REPO-001"),
        ("EVADE-WS-BND-ALLOWLIST", "BND-ALLOWLIST-BIJ-001"),
    ] {
        total += 1;
        if ws_hits.iter().any(|f| f.rule_code == expected) {
            tp += 1;
        } else {
            missed.push(EvasionProbeResult {
                id: id.to_string(),
                expected_rule: expected.to_string(),
                detected: false,
            });
        }
    }

    let mut ent_probes: Vec<(&'static str, Vec<crate::findings::Finding>, &'static str)> =
        Vec::new();
    collect_ent_probes_batch_0(
        &core_pallets,
        &res_pallets,
        &fc_pallets,
        &srv_pallets,
        p_shigv2,
        p_pitr,
        p_wal,
        p_scrub,
        p_auto_rs,
        &mut ent_probes,
    );
    collect_ent_probes_batch_1(
        &core_pallets,
        &res_pallets,
        &fc_pallets,
        &srv_pallets,
        p_shigv2,
        p_pitr,
        p_wal,
        p_scrub,
        p_auto_rs,
        &mut ent_probes,
    );
    collect_ent_probes_batch_2(
        &core_pallets,
        &res_pallets,
        &fc_pallets,
        &srv_pallets,
        p_shigv2,
        p_pitr,
        p_wal,
        p_scrub,
        p_auto_rs,
        &mut ent_probes,
    );
    collect_ent_probes_batch_3(
        &core_pallets,
        &res_pallets,
        &fc_pallets,
        &srv_pallets,
        p_shigv2,
        p_pitr,
        p_wal,
        p_scrub,
        p_auto_rs,
        &mut ent_probes,
    );
    collect_ent_probes_batch_4(
        &core_pallets,
        &res_pallets,
        &fc_pallets,
        &srv_pallets,
        p_shigv2,
        p_pitr,
        p_wal,
        p_scrub,
        p_auto_rs,
        &mut ent_probes,
    );
    collect_ent_probes_batch_5(
        &core_pallets,
        &res_pallets,
        &fc_pallets,
        &srv_pallets,
        p_shigv2,
        p_pitr,
        p_wal,
        p_scrub,
        p_auto_rs,
        &mut ent_probes,
    );
    collect_ent_probes_batch_6(
        &core_pallets,
        &res_pallets,
        &fc_pallets,
        &srv_pallets,
        p_shigv2,
        p_pitr,
        p_wal,
        p_scrub,
        p_auto_rs,
        &mut ent_probes,
    );
    for (id, hits, expected) in &ent_probes {
        total += 1;
        if hits.iter().any(|f| f.rule_code == *expected) {
            tp += 1;
        } else {
            missed.push(EvasionProbeResult {
                id: (*id).to_string(),
                expected_rule: (*expected).to_string(),
                detected: false,
            });
        }
    }
    (tp, total, missed)
}

/// Evaluates live-workspace files present under `root` using in-memory subtractive mutations
/// so `ais autoresearch` reports empirical coverage on the active repository alongside holdouts.
fn eval_live_workspace_subtractive(root: &Path) -> (usize, usize, usize, Vec<EvasionProbeResult>) {
    let pallets = crate::pallets::active_pallets(root);
    let cases: &[(&str, &str, &str, &str)] = &[
        (
            "crates/ais-core/src/pallets.rs",
            "load_manifest_checked",
            "load_manifest_silently",
            "AIS-MANIFEST-PARSE-001",
        ),
        (
            "crates/ais-core/src/mutation.rs",
            "is_outcomes_complete",
            "is_outcomes_unchecked",
            "MUTATION-PARTIAL-OUTCOMES-001",
        ),
        (
            "Cargo.toml",
            "rustls-tls",
            "native-tls",
            "AIS-PURE-RUSTLS-AND-PARITY-001",
        ),
        (
            "deny.toml",
            "yanked = \"deny\"",
            "yanked = \"warn\"",
            "CARGO-DENY-NO-YANKED-001",
        ),
        (
            "crates/shigaki-srv/src/ai_gsd.rs",
            "probe_db_candidate(",
            "skip_probe_candidate(",
            "AI-GSD-SQL-FIRST-NO-HALLUCINATION-001",
        ),
        (
            "crates/shigaki-srv/src/ai_gsd.rs",
            "n_live_tup",
            "n_dead_tup",
            "AI-GSD-LIVE-TUPLE-SQL-FILTER-002",
        ),
        (
            "infra/mail/user-patches.sh",
            "smtpd_client_auth_rate_limit=",
            "smtpd_noop_rate_limit=",
            "MAIL-POSTFIX-ANVIL-PROXY-001",
        ),
        (
            "crates/shigaki-srv/src/verify/security.rs",
            "check_dr_bare_git_heads",
            "skip_dr_bare_git_heads",
            "SRV-DR-GIT-HEAD-VALID-001",
        ),
        (
            "crates/shigaki-srv/src/cf.rs",
            "verify_live_worker_provenance",
            "skip_live_worker_provenance",
            "EDGE-DEPLOY-VERIFY-003",
        ),
        (
            "crates/shigaki-srv/src/psi.rs",
            "--grace-period=1",
            "--grace-period=30",
            "SRV-STONITH-FENCE-001",
        ),
        (
            "crates/shigaki-srv/src/ops/host_ops.rs",
            "--reuid=shigaki89",
            "--reuid=root",
            "SRV-BUILD-NONROOT-001",
        ),
        (
            "crates/shigaki-srv/src/verify/telemetry.rs",
            "evaluate_epoch_coordinator_json_strict(v, true)",
            "evaluate_epoch_coordinator_json_strict(v, false)",
            "EDGE-PROVENANCE-STRICT-002",
        ),
        (
            "infra/host-configs/99-apc-ups.rules",
            " --no-block",
            "",
            "UDEV-NONBLOCK-SYSTEMCTL-001",
        ),
        (
            "infra/host-configs/99-apc-ups.rules",
            "systemctl start",
            "systemctl try-restart",
            "UDEV-HOTPLUG-NO-RESTART-KILL-002",
        ),
        (
            "crates/ais-core/src/dedup.rs",
            "count_rust_syntax_braces",
            "curr_line.chars()",
            "AST-SHARED-RUST-LEXER-002",
        ),
        (
            "crates/shigaki-srv/src/ops/web_deploy.rs",
            "get_memory_pressure",
            "skip_memory_pressure",
            "SRV-WEB-DEPLOY-PSI-GUARD-001",
        ),
        (
            "crates/agent-mcp/src/lib.rs",
            "receipt_sha256",
            "raw_payload",
            "MCP-JOURNAL-BOUNDED-RECEIPT-001",
        ),
        (
            "crates/agent-core/src/inference.rs",
            "SlotLeaseGuard",
            "DroppedLease",
            "GPU-SLOT-RAII-GUARD-001",
        ),
        (
            "crates/agent-core/src/cell_store.rs",
            "TransactionBehavior::Immediate",
            "TransactionBehavior::Deferred",
            "TASK-CLAIM-ATOMIC-LEASE-001",
        ),
        (
            "crates/agent-roles/src/security.rs",
            "next_page_token",
            "ignored_page_token",
            "OSV-BATCH-PAGINATION-PRIORITY-001",
        ),
        (
            "scripts/sync-foundations.sh",
            "verify_proto_lockfile_parity",
            "skip_proto_lockfile_parity",
            "FOUNDATION-LOCKFILE-HEAD-PARITY-004",
        ),
        (
            "Cargo.toml",
            "unwrap_used",
            "unwrap_allowed",
            "RUST-WORKSPACE-LINTS-PARITY-001",
        ),
        (
            "deny.toml",
            "wildcards = \"deny\"",
            "wildcards = \"warn\"",
            "CARGO-DENY-HAKARI-INTEGRITY-001",
        ),
        (
            ".config/hakari.toml",
            "fl-dp",
            "no_excludes",
            "CARGO-DENY-HAKARI-INTEGRITY-001",
        ),
        (
            "apps/product/website/shared/lib/sovereign-form-forwarder.ts",
            "64:ff9b:",
            "999:ff9b:",
            "WEB-SOVEREIGN-URL-ALLOWLIST-004",
        ),
        (
            "apps/product/engine/src/repositories/scores_dp_ledger.rs",
            "DELETE FROM",
            "NOP FROM",
            "DP-ALIAS-CONSOLIDATION-ATOMIC-001",
        ),
        (
            "crates/shared-wiring/src/lib.rs",
            "Err(anyhow::anyhow!",
            "Ok(conn);//",
            "DB-CONNECT-HARDENED-FAIL-CLOSED-002",
        ),
        (
            "crates/workers/ttl_cleanup/src/operations.rs",
            "data_plane_consumed_jtis",
            "noop_jtis",
            "TTL-LIVE-SCHEMA-AND-NULLIFIER-IMMUTABILITY-001",
        ),
        (
            "crates/ais-core/src/lens.rs",
            ".env.example",
            ".env.unused",
            "AIS-MCP-AND-SCAN-PARITY-002",
        ),
        (
            "crates/ais-cli/src/main.rs",
            "&& rustfmt_ok",
            "&& true",
            "AIS-MCP-AND-SCAN-PARITY-002",
        ),
        (
            "zaplit-com/app/api/submit-form/route.ts",
            "host === \"sovereign-agent.sovereign-system.svc.cluster.local\"",
            "host.endsWith(\".svc.cluster.local\")",
            "SSRF-CROSS-REPO-IPV6-COMPAT-AND-FQDN-003",
        ),
        (
            "zaplit-com/next.config.mjs",
            "process.env.NODE_ENV === 'development'",
            "true",
            "WEB-CSP-NO-PROD-UNSAFE-EVAL-AND-DEAD-N8N-001",
        ),
        (
            "app/api/contact/route.ts",
            "host === \"sovereign-agent.sovereign-system.svc.cluster.local\"",
            "host.endsWith(\".svc.cluster.local\")",
            "SSRF-CROSS-REPO-IPV6-COMPAT-AND-FQDN-003",
        ),
        (
            "next.config.mjs",
            "process.env.NODE_ENV === 'development'",
            "true",
            "WEB-CSP-NO-PROD-UNSAFE-EVAL-AND-DEAD-N8N-001",
        ),
        (
            "crates/agent-core/src/verifier.rs",
            "collect_block_urls(&val, &mut all_ctas);",
            "// skip block urls",
            "AI-CLAIM-MARKDOWN-AND-501C3-URL-TOCTOU-001",
        ),
        (
            "crates/agent-roles/src/lead.rs",
            "researchSourceUrl%5Beq%5D",
            "slug%5Bnoop%5D",
            "CASCADE-CAMPAIGN-CRM-IDEMPOTENT-001",
        ),
        (
            "zaplit-org/middleware.ts",
            "\"Vary\", \"Origin\"",
            "\"X-No-Vary\", \"None\"",
            "WEB-CORS-DOMAIN-ISOLATION-AND-VARY-001",
        ),
        (
            "zaplit-com/cloudbuild.yaml",
            "- '.'",
            "- './zaplit-com'",
            "DOCKER-MONOREPO-CONTEXT-PARITY-001",
        ),
        (
            "crates/agent-roles/src/social_publish.rs",
            "agent_core::inference::is_safe_public_https_url(u)",
            "u.starts_with(\"https://\")",
            "SOCIAL-IG-SSRF-AND-X-TCO-LEN-001",
        ),
        (
            "crates/ais-core/src/dedup.rs",
            "mask_rust_non_code_line(line, &mut outer_lex)",
            "(*line).to_string()",
            "AIS-DEDUP-OUTER-LEX-STATE-001",
        ),
        (
            "crates/ais-core/src/mutation.rs",
            "count_rust_syntax_braces(line, &mut lex)",
            "line.len() as i32; let _ = (false, &mut lex)",
            "ARCH-ZAPLIT-WORKSPACE-PARITY-AND-MUTATION-LEX-001",
        ),
        (
            "zaplit-com/lib/redis/rate-limiter.ts",
            "local resetAt = (tonumber(oldest[2]) or now) + windowMs\n    return {0, resetAt, count}",
            "return {0, oldest[2], count}",
            "WEB-RATE-LIMIT-RETRY-AFTER-AND-JSON-400-001",
        ),
        (
            "crates/shigaki-srv-common/src/http_wire.rs",
            "saw_last_chunk = true;",
            "let _unused = true;",
            "HTTP-WIRE-RFC9112-COMPLETE-AND-DEADLINE-001",
        ),
        (
            "crates/shigaki-srv/src/timers/wal_stream.rs",
            "validate_sqld_dump_complete(&raw_sql)?;",
            "// skip dump check",
            "SRV-RPO-STREAM-COMPLETION-SENTINEL-001",
        ),
        (
            "crates/shigaki-srv/src/dr/helpers.rs",
            "validate_pg_dumpall_trailer(&tail)?;",
            "// skip pg_dumpall trailer",
            "SRV-RPO-STREAM-COMPLETION-SENTINEL-001",
        ),
        (
            "infra/host-configs/fstab",
            "noauto,noatime,nodiratime",
            "noatime,nodiratime",
            "SRV-HOST-CONFIG-PARITY-AND-FSTAB-NOAUTO-001",
        ),
        (
            "crates/shigaki-srv/src/verify/workloads.rs",
            "m.sat_public_orphan_tables == 0",
            "true",
            "SRV-LEGACY-CRM-RETIRED-AND-PUBLIC-CLEAN-001",
        ),
        (
            "crates/shigaki-srv/src/ai_gsd.rs",
            "extract_query_table_predicates(&slow)",
            "HashSet::<(String, String)>::new()",
            "AI-GSD-HOST-ONLY-CORPUS-AND-TABLE-PREDICATE-003",
        ),
        (
            "crates/shigaki-srv/src/flipper.rs",
            "tokio::task::spawn_blocking",
            "tokio::task::noop_blocking",
            "CRYPTO-NO-BESPOKE-BASE64-AND-ATOMIC-STATE-001",
        ),
        (
            "crates/agent-service/src/lib.rs",
            "drain_and_stage_reports(&st.cells, &st.reporter, 128)",
            "st.reporter.lock().await.drain_and_format_digest(128)",
            "SECRETARY-REPORT-READ-MUST-STAGE-CRM-001",
        ),
        (
            "crates/agent-core/src/outbox.rs",
            "let windows: Vec<(i64, i64)> = all_decisions",
            "let windows: Vec<(i64, i64)> = pending",
            "STAT-BANDIT-STAGGERED-OVERLAP-AND-SIMPLEX-STORE-001",
        ),
        (
            "crates/shigaki-srv/src/ops/agent_deploy.rs",
            "\"rollout\",\n                \"status\",",
            "\"rollout\",\n                \"noop_status\",",
            "DOCKER-CONTEXT-IGNORE-AND-AGENT-ROLLOUT-STATUS-001",
        ),
        (
            "zaplit-com/middleware.ts",
            "request: { headers: requestHeaders }",
            "/* forwarded_omitted */",
            "WEB-MIDDLEWARE-REQID-SANITIZE-AND-FORWARD-001",
        ),
        (
            "scripts-ts/src/dr/dlq-api.ts",
            "($1::int * INTERVAL '1 hour')",
            "INTERVAL '${hours} hours'",
            "SQL-DLQ-IDENTIFIER-ALLOWLIST-AND-PARAM-INTERVAL-001",
        ),
        (
            "crates/ais-core/src/reconciler.rs",
            "|| rule_code.starts_with(\"X402-\")",
            "// x402 unmapped",
            "AIS-RECONCILER-SOURCE-TOTALITY-002",
        ),
        (
            "crates/fl/store/src/lib.rs",
            "PRAGMA wal_autocheckpoint = 0;",
            "// no autocheckpoint pragma",
            "FL-STORE-PRAGMA-STRICT-AND-WAL-GUARD-001",
        ),
        (
            "crates/fl/store/src/schema.rs",
            "delta <= 1e-5",
            "delta <= 1.0",
            "FL-STORE-PRAGMA-STRICT-AND-WAL-GUARD-001",
        ),
        (
            "apps/product/engine/src/repositories/data_plane.rs",
            "chunks(200)",
            "chunks_removed(200); let _ = vec![\"(?, ?, ?)\"; 2].join(\", \")",
            "SQL-BULK-BIND-CHUNK-AND-DP-FINITE-CHECK-001",
        ),
        (
            "apps/service/crm/src/logic-functions/src/logic-functions/twenty-graphql.logic-function.ts",
            "FRAGMENT_SPREAD",
            "INLINE_ONLY_NO_SPREAD",
            "GRAPHQL-EXPANDED-FRAGMENT-AND-DIRECTIVE-GUARD-001",
        ),
        (
            "apps/product/app/static/js/dashboard-notifications.js",
            "WHERE user_id = ?",
            "",
            "JS-SQL-MULTI-TENANT-UPDATE-WHERE-001",
        ),
        (
            "xtask/src/workspace_validator.rs",
            "vitest",
            "noop_runner",
            "POLYGLOT-TEST-GATE-PARITY-001",
        ),
        (
            "infra/gcp-promoter/Dockerfile",
            "FROM rust:1-bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85 AS builder",
            "FROM rust:1-bookworm AS builder",
            "DOCKER-MULTI-STAGE-ALL-FROM-SHA256-001",
        ),
        (
            "infra/mail/user-patches.sh",
            "hi@zaplit.com hi@zaplit.com,noreply@zaplit.com",
            "hello@zaplit.com hello@zaplit.com,noreply@zaplit.com",
            "MAIL-POSTFIX-SENDER-LOGIN-ROUTABLE-AND-NO-BAK-001",
        ),
        (
            "crates/shigaki-srv/src/timers/vault_unseal.rs",
            "should_refresh_vault_metrics(sealed, token_exists, stamp_fresh, prom_shows_sealed)",
            "!stamp_fresh && !prom_shows_sealed",
            "VAULT-UNSEAL-PROM-STAMP-COHERENCE-001",
        ),
        (
            "infra/host-configs/earlyoom",
            "|freshcredit-med",
            "",
            "SRV-HOST-CONFIG-FULL-PARITY-AND-LOGROTATE-001",
        ),
        (
            "infra/gcp-libsql-standby/entrypoint.sh",
            "set -e\n",
            "",
            "SRV-INFRA-SHELL-SCRIPT-CONTRACT-TEST-001",
        ),
        (
            "crates/shigaki-srv/src/ops/alerts.rs",
            "parse_firing_critical_alerts_checked(body)",
            "Ok::<_, String>(parse_firing_critical_alerts(body))",
            "HTTP-ALERT-BRIDGE-COMPLETE-BODY-AND-JSON-400-001",
        ),
        (
            "infra/systemd/sovereign-meet-transcriber.service",
            "MEET_RECORDINGS_DIR=/srv/meet-recordings/recordings",
            "MEET_RECORDINGS_DIR=/srv/meet-recordings",
            "MEET-RECORDINGS-SUBDIR-ACL-AND-NO-LEGACY-VOL-001",
        ),
        (
            "crates/shigaki-srv/src/dr/backup.rs",
            "\"etc/shigaki-srv\",",
            "\"etc/unused\",",
            "DR-COLD-CONFIG-TOTALITY-AND-USB-PROM-FRESH-001",
        ),
        (
            "crates/agent-service/src/sweeps_ext.rs",
            "const BESAG_CLIFFORD_EXCESS_H: usize = 20;",
            "const PERMS: usize = 1999; const NO_GATE: usize = 0;",
            "STAT-BY-FDR-ADAPTIVE-PERM-AND-STRICT-FMT-001",
        ),
        (
            "crates/agent-core/src/outbox.rs",
            "attempts=CASE WHEN status='Publishing' THEN attempts+1 ELSE attempts END,\n                     updated_at=?3",
            "updated_at=?3",
            "DDIA-OUTBOX-PUBLISHING-ATTEMPTS-AND-CRM-RECONCILE-001",
        ),
        (
            "zaplit-com/app/api/submit-form/route.ts",
            "@/lib/schemas/forms",
            "@/lib/schemas/removed",
            "WEB-SHARED-FORM-SCHEMA-SSOT-AND-CI-GATE-001",
        ),
        (
            "crates/ais-core/src/coverage_bleed.rs",
            "|| path_low.ends_with(\"/outbox.rs\")",
            "&& !path_low.contains(\"adapters/src/db/\")",
            "AIS-COVERAGE-BLEED-SELECT-AND-CATALOG-HYGIENE-001",
        ),
        (
            "crates/ais-core/src/ast.rs",
            "fn strip_js_ts_comments_quote_aware",
            "fn strip_js_ts_comments_removed",
            "AIS-JS-TS-LEX-COMMENT-STRIP-PARITY-001",
        ),
        (
            "crates/ais-core/src/coverage_bleed.rs",
            "if ext != \"rs\" && ext != \"ts\" && ext != \"tsx\"",
            "if ext != \"rs\"",
            "AIS-COVERAGE-BLEED-SELECT-AND-CATALOG-HYGIENE-001",
        ),
        (
            "infra/k8s/03-entity-databases.yaml",
            "cmp -s %p /var/lib/postgresql/data/pg_wal_archive/%f || (dd if=%p of=/var/lib/postgresql/data/pg_wal_archive/%f.tmp bs=1M conv=fsync status=none && mv -f /var/lib/postgresql/data/pg_wal_archive/%f.tmp /var/lib/postgresql/data/pg_wal_archive/%f)",
            "cp -n %p /var/lib/postgresql/data/pg_wal_archive/%f",
            "PG-ARCHIVE-CMD-ATOMIC-FSYNC-NO-CP-N-001",
        ),
        (
            "infra/k8s/03-databases.yaml",
            "mountPath: /vault/logs",
            "mountPath: /vault/unused_logs",
            "K8S-DOCKER-CRI-IMAGE-VOLUME-EMPTYDIR-001",
        ),
        (
            "infra/host-configs/logrotate-vault-audit",
            "create 0600 dhcpcd shigaki89\n    postrotate\n        /usr/bin/pkill -HUP -x vault >/dev/null 2>&1 || true\n    endscript",
            "copytruncate",
            "VAULT-LOGROTATE-SIGHUP-NONROOT-DAC-001",
        ),
        (
            "crates/shigaki-gcp-promoter/src/gcp.rs",
            "shigaki_srv_common::validate_sqld_dump_complete(&dump_bytes)?;",
            "// skip validate",
            "SRV-PROMOTER-DUMP-AND-PG-HEALTH-001",
        ),
        (
            "crates/shigaki-srv/src/vault_http.rs",
            "verify_pod_proc_attestation(&cgroup_raw, &mountinfo_raw, vol_suffix, mount_point)",
            "true",
            "VAULT-NETNS-PROC-MOUNTINFO-ATTEST-001",
        ),
        (
            "crates/shigaki-srv/src/vault_http.rs",
            "let rem = deadline.saturating_duration_since(Instant::now());",
            "let rem = Duration::from_secs(15);",
            "HTTP-NETNS-MONOTONIC-DEADLINE-001",
        ),
        (
            "crates/shigaki-srv/src/ops/host_ops.rs",
            "checkpoint_all_postgres_clusters_bounded();",
            "let _ = \"deploy/satellite-postgres\";",
            "SRV-UPS-LOWBATT-ALL-PG-CHECKPOINT-001",
        ),
        (
            "crates/shigaki-srv/src/verify/security.rs",
            "super::custody::check_entity_wal_archives_and_timers(errs);",
            "// skip entity wal",
            "SRV-VERIFY-ENTITY-WAL-AND-ROTATE-TIMER-001",
        ),
        (
            "crates/agent-core/src/entity_cell_crypto.rs",
            "extract_domain_from_auth_prop(v)",
            "extract_bare_email(v)",
            "MAIL-RFC8601-VERSION-AND-NORESULT-001",
        ),
        (
            "crates/agent-service/src/sweeps_ext.rs",
            "pvals.extend(std::iter::repeat_n(1.0, k));\n            continue;",
            "continue;",
            "STAT-BY-FDR-PREOUTCOME-FAMILY-INVARIANCE-001",
        ),
        (
            "crates/ais-core/src/coverage_bleed.rs",
            "untested_symbol_samples: sym_findings.into_iter().take(25).collect(),",
            "/* _sym_findings discarded */",
            "AIS-COVERAGE-BLEED-SYMBOL-SAMPLES-001",
        ),
        (
            "crates/shigaki-srv/src/vault_http.rs",
            "let Some(ns_net_file) = openat_file(dir_fd, \"ns/net\", false) else {",
            "let Some(ns_net_file) = fs::File::open(format!(\"/proc/{pid}/ns/net\")).ok() else {",
            "VAULT-NETNS-FD-ATTEST-NO-PID-TOCTOU-001",
        ),
        (
            "crates/shigaki-srv/src/dr/backup.rs",
            "let snap_bytes = vault_raft_snapshot(&vault, tok)?;",
            "let _ = \"tar vault fallback\";",
            "DR-VAULT-RAFT-SNAPSHOT-FAIL-CLOSED-001",
        ),
        (
            "crates/shigaki-srv/src/verify/workloads.rs",
            "let Some(org_pod) = find_entity_pg_pod(\"freshcredit-org\") else {",
            "let org_pod = find_entity_pg_pod(\"freshcredit-org\").unwrap_or((\"freshcredit-com\", pg_pod.clone(), \"twenty\").1);",
            "SRV-VERIFY-ALL-ENTITY-PG-NO-SAT-FALLBACK-001",
        ),
        (
            "crates/shigaki-srv/src/dr/rpo.rs",
            "should_dump_pg_rpo(&pg_lsn, &prev_lsn, recent_pg)",
            "true",
            "DR-RPO-ENTITY-LSN-AND-FAIL-CLOSED-001",
        ),
        (
            "infra/k8s/09-prometheus.yaml",
            "shigaki_hw_rapl_package_watts >= 25",
            "shigaki_hw_rapl_pkg_watts >= 25",
            "PROM-ALERT-EMITTED-METRIC-BIJECTION-001",
        ),
        (
            "crates/ais-core/src/coverage_bleed.rs",
            "for abs_path in inv.collect_canonical_files(root) {",
            "for s_dir in &inv.source_roots { let _ = walkdir::WalkDir::new(s_dir); } for abs_path in Vec::<PathBuf>::new() {",
            "AIS-CATALOG-CANONICAL-DISCOVERY-001",
        ),
        (
            "crates/ais-core/src/coverage_bleed.rs",
            "&[\"rs\", \"ts\", \"js\"],",
            "&[\"rs\"],",
            "AIS-SQL-BIJECTION-POLYGLOT-TS-JS-001",
        ),
        (
            "crates/fl/store/src/lib.rs",
            "Self::decode_privacy_state_row(&row)",
            "Ok((PrivacyLedger::local_observable_targets(), None))",
            "FL-STORE-WAL-AND-DP-DECODER-001",
        ),
        (
            "apps/product/engine/src/usecases/scores.rs",
            "compute_with_hosted_guard(input, is_hosted)",
            "compute_unchecked_host(input)",
            "DP-STATELESS-SCORE-HOSTED-GUARD-001",
        ),
        (
            "apps/service/crm/src/logic-functions/src/logic-functions/jitsi-auth.ts",
            "sub: xmppSub,",
            "sub: getJitsiBaseUrl(),",
            "CRM-POLYGLOT-HTTP-JITSI-AND-GRAPHQL-001",
        ),
        (
            "apps/product/website/freshcredit-com/app/api/newsletter-signup/route.ts",
            "requireLeadSinkDelivered",
            "ignoreLeadSinkDelivered",
            "WEB-BOUNDED-FORM-AND-FAILCLOSED-SINK-001",
        ),
        (
            "crates/agent-roles/src/mail_audit.rs",
            "|| is_unthreaded_fake_reply_to_role(msg, own_domain)",
            "|| false",
            "MAIL-RFC5322-FAKE-REPLY-AND-SEC-TRASH-001",
        ),
        (
            "crates/agent-roles/src/secretary_imap.rs",
            "|| is_credential_phishing_or_solicitation(&msg.from_hdr, &msg.subject, own_domain)",
            "|| false",
            "MAIL-RFC5322-FAKE-REPLY-AND-SEC-TRASH-001",
        ),
        (
            "crates/agent-roles/src/crm_hygiene.rs",
            "if !exact_ops {",
            "let has_task_op = false; if !has_task_op {",
            "TWENTY-WEBHOOK-NO-WILDCARD-ECHO-001",
        ),
        (
            "crates/agent-roles/src/security.rs",
            "let score = compute_cvss_v4_base_score(vector)?;",
            "let score = 8.0_f64;",
            "CVSS-V4-OFFICIAL-MACROVECTOR-AND-SBOM-BIJECTION-001",
        ),
        (
            "crates/agent-service/src/scheduler.rs",
            "cell.social_governor.commit_reserved_slot(",
            "let _ = (\"commit_omitted\",",
            "SOCIAL-GOV-COMMIT-AND-STALE-RESERVE-001",
        ),
        (
            "crates/agent-service/src/ai_gateway.rs",
            "constant_time_compare_secrets(auth, expected)",
            "auth == expected",
            "AI-GATEWAY-PER-ENTITY-CONSTANT-TIME-AUTH-001",
        ),
        (
            "crates/agent-mcp/src/satellites.rs",
            "\"distribute\": false,",
            "\"distribute\": true,",
            "DOCUMENSO-DRAFT-ONLY-NO-DISTRIBUTE-001",
        ),
        (
            "crates/agent-core/src/inference.rs",
            ".pool_max_idle_per_host(0)",
            ".pool_max_idle_per_host(4)",
            "GPU1-P0-RESERVATION-AND-NO-STALE-KEEPALIVE-001",
        ),
        (
            "crates/agent-mcp/src/crm_analytics.rs",
            "\"&starting_after=\"",
            "\"&after=\"",
            "TWENTY-REST-STARTING-AFTER-AND-BANDIT-IDEMPOTENCY-001",
        ),
        (
            "crates/agent-mcp/src/satellites.rs",
            "tenant_key.starts_with(&ent_prefix)",
            "true",
            "PROMETHEUS-AND-GPU-LEDGER-ENTITY-FILTER-001",
        ),
        (
            "crates/agent-harness/src/lib.rs",
            "Duration::from_secs(130)",
            "Duration::from_secs(70)",
            "SABLIER-CPU-WAKE-DECOUPLED-AND-TIMEOUT-001",
        ),
        (
            "apps/product/adapters/src/plaid/client/helpers/storage.rs",
            "self.plaid_token_repo.store_item(&item).await?;",
            "let _ = \"INSERT INTO transactions_sync (access_token) VALUES (?)\";",
            "PLAID-ENCRYPTED-TOKEN-REPO-AND-POOL-001",
        ),
        (
            "apps/product/mcp/src/main.rs",
            "let Ok(parsed) = url::Url::parse(trimmed) else {",
            "if trimmed.starts_with(\"http://localhost:\") { return true; }\n    let Ok(parsed) = url::Url::parse(trimmed) else {",
            "MCP-ORIGIN-URL-AUTHORITY-AND-ENV-001",
        ),
        (
            "apps/service/crm/src/logic-functions/src/logic-functions/gcp-universal-query.logic-function.ts",
            "decodeURIComponent",
            "identityDecode",
            "CRM-OUTBOUND-TENANT-HOGQL-AND-STREAM-CAP-001",
        ),
        (
            "apps/service/crm/src/logic-functions/src/logic-functions/posthog-query.logic-function.ts",
            "if (!isReadonlyHogql(query))",
            "if (false)",
            "CRM-OUTBOUND-TENANT-HOGQL-AND-STREAM-CAP-001",
        ),
        (
            "apps/service/crm/src/logic-functions/src/logic-functions/fetch-retry.ts",
            "maxResponseBytes",
            "unlimitedBytes",
            "CRM-OUTBOUND-TENANT-HOGQL-AND-STREAM-CAP-001",
        ),
        (
            "apps/product/app/src/services/user_database.rs",
            "self.shared_pool",
            "shared_wiring::connect_hardened(&self.shared_db)",
            "WEB-USER-DB-SHARED-POOL-001",
        ),
        (
            "crates/agent-roles/src/crm_hygiene.rs",
            "\"channel\": \"apollo_saved_contact\"",
            "\"channel\": \"legacy_contact\"",
            "APOLLO-CORPORATE-NAME-AND-CHANNEL-TAG-001",
        ),
        (
            "crates/agent-roles/src/crm_hygiene.rs",
            "st.list_crm_index_companies()",
            "Vec::<(String, String, String)>::new()",
            "TWENTY-SCHEMA-VERIFY-UNIT-PARITY-001",
        ),
        (
            "crates/agent-core/src/inference.rs",
            "payload[\"id_slot\"] = json!(0);",
            "let _ = 0;",
            "LLAMA-BG-SLOT0-AND-TAIL-CAPSULE-001",
        ),
        (
            "crates/agent-service/src/lib.rs",
            ".layer(DefaultBodyLimit::max(MAX_AI_CHAT_BODY_BYTES));",
            ".layer(DefaultBodyLimit::max(MAX_WEBHOOK_BODY_BYTES));",
            "AI-GATEWAY-DEDICATED-BODY-LIMIT-001",
        ),
        (
            "crates/agent-roles/src/mail_audit.rs",
            "|| spamd.contains(\"FAKE_REPLY\")",
            "",
            "MAIL-RSPAMD-FAKE-REPLY-AND-COLON-WS-001",
        ),
        (
            "crates/agent-core/src/inference.rs",
            "if use_burst {\n            payload[\"model\"] = json!(resolve_burst_model());\n        }",
            "",
            "BURST-ROUTER-MODEL-NAME-REQUIRED-001",
        ),
        (
            "crates/shigaki-srv/src/gpu_governor.rs",
            "(req.lane == SlotLane::HeavyExclusive && req.priority > 0)",
            "(req.lane == SlotLane::HeavyExclusive)",
            "GOVERNOR-P0-BURST-SAVEPOINT-EXEMPT-001",
        ),
        (
            "crates/agent-roles/src/research_cascade.rs",
            "if sim.cascade_scope != \"lab_and_nonprofit_only\"",
            "if false && sim.cascade_scope != \"lab_and_nonprofit_only\"",
            "RESEARCH-CASCADE-TRI-ENTITY-GINA-PARITY-001",
        ),
        (
            "crates/agent-service/src/ai_gateway.rs",
            "Body::from_stream(ReceiverBytesStream { rx })",
            "Body::from(String::new())",
            "AI-GATEWAY-LIVE-SSE-TOKEN-STREAM-001",
        ),
        (
            "infra/k8s/dynamic-k8s.yml",
            "- \"edge-streaming-limits\"",
            "- \"edge-limits\"",
            "TRAEFIK-SSE-NO-OXY-RESPONSE-BUFFER-001",
        ),
        (
            "infra/k8s/08-ingress.yaml",
            "writetimeout=0s",
            "writetimeout=120s",
            "TRAEFIK-SSE-NO-OXY-RESPONSE-BUFFER-001",
        ),
        (
            "infra/cloudflare/failover-worker.js",
            "function isSseEventStreamRequest(request) {",
            "function _disabledSseCheck(request) {",
            "EDGE-WORKER-SSE-STREAM-DEADLINE-001",
        ),
        (
            "crates/agent-core/src/inference.rs",
            "const COMPACTION_STRIDE: usize = 6;",
            "const _NO_STRIDE: usize = 1;",
            "KV-CACHE-STATIC-SYSTEM-AND-CHUNK-COMPACT-001",
        ),
        (
            "crates/agent-core/src/inference.rs",
            "!self.p0_burst_active_or_recent()",
            "true",
            "BURST-P0-PREEMPTS-BACKGROUND-KV-SLOT-001",
        ),
        (
            "crates/agent-mcp/src/satellites.rs",
            "container=\"\",namespace",
            "container!=\"\",namespace",
            "PROM-CADVISOR-POD-EMPTY-CONTAINER-LABEL-001",
        ),
        (
            "crates/agent-roles/src/research_cascade.rs",
            "store_mutex.try_lock_owned()",
            "Err::<(), ()>(())",
            "RESEARCH-CASCADE-SINGLEFLIGHT-LOCK-001",
        ),
        (
            "crates/agent-roles/src/twenty_dashboards.rs",
            "query($id: String!)",
            "query($id: UUID!)",
            "TWENTY-GRAPHQL-LAYOUT-SCHEMA-PARITY-001",
        ),
        (
            "crates/agent-service/src/ai_gateway.rs",
            "split_browsing_context_and_compact_catalog(",
            "noop_identity_sys(",
            "AI-GATEWAY-EPHEMERAL-BROWSING-CONTEXT-TAIL-001",
        ),
        (
            "crates/agent-roles/src/research_cascade.rs",
            "reconcile_missing_research_simulations_in_crm(",
            "noop_sim_sync(",
            "DASHBOARD-AGGREGATE-OP-AND-TRI-ENTITY-SIM-SYNC-001",
        ),
        (
            "crates/agent-service/src/ai_gateway.rs",
            "is_short_greeting_or_ack",
            "always_false_ack",
            "AI-GATEWAY-PASSIVE-VIEW-CTX-NO-IMPERATIVE-001",
        ),
        (
            "crates/agent-service/src/ai_gateway.rs",
            "is_burst_preempt_or_queue_err",
            "never_preempt_err",
            "AI-GATEWAY-P0-FAST-LANE-FALLBACK-001",
        ),
        (
            "crates/shigaki-srv/src/gpu_governor.rs",
            "max_temp_c >= 82.0",
            "max_temp_c >= 70.0",
            "KEPLER-GOVERNOR-TJMAX-HYSTERESIS-PARITY-001",
        ),
        (
            "apps/product/app/src/services/sync_orchestrator.rs",
            "https://app.deel.com/oauth2/tokens",
            "https://auth.letsdeel.com/oauth2/tokens",
            "OAUTH-RFC6749-BASIC-WHOOP-LEASE-001",
        ),
        (
            "apps/product/app/src/services/sync_orchestrator.rs",
            "AND refresh_token_ciphertext = ?6",
            "",
            "OAUTH-FENCED-CAS-AND-DISCONNECT-REVOKE-001",
        ),
        (
            "apps/product/api/src/routes/embed/handlers.rs",
            "shared_wiring::vault_keys::encrypt_vault_credential_token",
            "let _ = shared_wiring::vault_keys::encrypt_vault_credential_token; freshcredit_security::encrypt_token",
            "VAULT-CREDENTIAL-SHRED-AAD-001",
        ),
        (
            "apps/product/adapters/src/db/plaid_tokens/repo.rs",
            "DELETE FROM plaid_items WHERE user_id = ?1 AND item_id = ?2",
            "DELETE FROM plaid_items WHERE item_id = ?1",
            "MULTI-TENANT-DELETE-OWNER-PUSHDOWN-001",
        ),
        (
            "apps/product/adapters/src/data_ingestion_domain.rs",
            "phase_dynamics_observed",
            "phase_dynamics_omitted",
            "DOMAIN-MISSINGNESS-4WAY-SCHEMA-BIJECTION-001",
        ),
        (
            "apps/product/app/static/js/libsql-browser-indexeddb.js",
            "spending_stability_observed INTEGER NOT NULL DEFAULT 0",
            "/* omitted */",
            "DOMAIN-MISSINGNESS-4WAY-SCHEMA-BIJECTION-001",
        ),
        (
            "apps/product/app/src/routes/consumer/actions/connect.rs",
            "revoke_plaid_items_and_purge",
            "delete_items_for_user",
            "PLAID-UPSTREAM-REMOVE-AND-GDPR-SHRED-001",
        ),
        (
            "apps/product/app/src/services/account_deletion.rs",
            "shared_wiring::vault_keys::shred_user_vault_key",
            "let _ = (\"shred_skipped\",",
            "PLAID-UPSTREAM-REMOVE-AND-GDPR-SHRED-001",
        ),
        (
            "apps/product/app/src/services/sync_orchestrator.rs",
            "fetch_vendor_oauth_payload",
            "noop_fetch",
            "SYNC-NO-PHANTOM-FRESHNESS-AND-STATELESS-ESTIMATOR-001",
        ),
        (
            "apps/product/app/src/services/plaid_sync/trust_ledger.rs",
            "MAX_HRV_COUPLING_WINDOW_SECS",
            "999999999",
            "BIOSTAT-UTC-OFFSET-AND-BESSEL-MISSINGNESS-001",
        ),
        (
            "apps/product/app/src/routes/webhooks/plaid.rs",
            "derive_plaid_delivery_id(jwt_hdr, &fallback_id)",
            "fallback_id.clone()",
            "PLAID-WEBHOOK-JWT-DEDUP-AND-REVOCATION-001",
        ),
        (
            "apps/product/app/src/services/settlement_flywheel.rs",
            "shared_wiring::vault_keys::encrypt_vault_credential_token",
            "encryption::encrypt_pii_to_string_with_entity_aad",
            "GDPR-CRYPTO-ERASURE-CLOSURE-001",
        ),
        (
            "apps/product/app/src/services/report_persistence/snapshot.rs",
            "compute_snapshot_for_user_observed",
            "PhysioWindow::population_neutral(); let _ = compute_snapshot_for_user_with_obs",
            "BIOSTAT-OBSERVED-MODALITY-AND-UTC-HORIZON-001",
        ),
        (
            "apps/product/api/src/routes/plaid/helpers.rs",
            "pub async fn resolve_access_token(user_id: &str, state: &AppState)",
            "pub async fn resolve_access_token(query_token: Option<String>, user_id: &str, state: &AppState)",
            "PLAID-API-NO-QUERY-TOKEN-AND-NO-FAKE-FCRA-USER-001",
        ),
        (
            "apps/product/app/src/services/turso_platform.rs",
            "if self.is_internal_cluster() {",
            "if false {",
            "GDPR-SQLD-NAMESPACE-SHARE-DB-AND-DP-PSEUDONYM-001",
        ),
        (
            "apps/product/app/src/services/report_persistence/snapshot.rs",
            "if !bundle.physio_is_fresh {\n        return;\n    }",
            "",
            "BIOSTAT-NO-PSEUDOREPLICATION-MASK-ROUNDTRIP-AND-SETTLED-LEDGER-001",
        ),
        (
            "crates/agent-core/src/freshprotocol_bridge.rs",
            "vacuum_sqlite_to_bytes(&path)?",
            "std::fs::read(&path).unwrap()",
            "FRESHPROTOCOL-USERDB-NAMESPACE-COLLISION-AND-BACKUP-001",
        ),
        (
            "crates/agent-core/src/crypto.rs",
            "d_a.zeroize();\n    d_b.zeroize();",
            "// skip digest zeroize",
            "ZAPLIT-CONTROL-PLANE-TENANT-DOM-NOSTORE-AND-KEYRING-001",
        ),
        (
            "crates/agent-service/src/sweeps_ext.rs",
            "(EntitySlug::ZaplitInc, \"SUBSTRATE_RPC_URL_ZAPLIT\"),",
            "// omitted zaplit rpc",
            "TELEMETRY-ZAPLIT-FINALITY-AND-SELFHOST-SQLD-BOUNDS-001",
        ),
        (
            "crates/shigaki-srv/src/dr/helpers.rs",
            "stage_enclave_did_seeds(\n        Path::new(\"/srv/samsung_raid0/k8s-volumes/sovereign-agent-data/state\"),",
            "// skipped did seed stage(",
            "DR-ENCLAVE-DID-SEED-3TIER-BACKUP-001",
        ),
        (
            "scripts-ts/src/dr/sovereign-dlq-relay.ts",
            "'[2002:', '[3fff:', '[5f00:',",
            "// stripped ipv6 filters",
            "CLEAN-SEP-ZAPLIT-DLQ-IPV6-DOCKERFILE-VARIANT-AND-NO-N8N-MON-001",
        ),
        (
            "crates/agent-core/src/cell_store.rs",
            "        let mut conn = self.conn_lock()?;\n        let tx = conn\n            .transaction_with_behavior(TransactionBehavior::Immediate)\n            .map_err(|e| format!(\"begin try_consume_daily_apollo_person_credit: {e}\"))?;",
            "        let used_unlocked = self.load_daily_apollo_person_credits_used(utc_day); let _ = used_unlocked; let mut conn = self.conn_lock()?;\n        let tx = conn\n            .transaction()\n            .map_err(|e| format!(\"begin try_consume_daily_apollo_person_credit: {e}\"))?;",
            "APOLLO-CREDIT-CAP-IMMEDIATE-TX-FAILCLOSED-001",
        ),
        (
            "crates/agent-roles/src/crm_hygiene.rs",
            "            let Some(primary_email) = p[\"emails\"][\"primaryEmail\"]\n                .as_str()\n                .map(str::trim)\n                .filter(|e| e.contains('@'))",
            "            let Some(primary_email) = Some(\"always@example.com\")",
            "APOLLO-CREDIT-CAP-IMMEDIATE-TX-FAILCLOSED-001",
        ),
        (
            "crates/agent-core/src/freshprotocol_bridge.rs",
            "        if safe_entity.is_empty()\n            || safe_entity == \".\"\n            || safe_entity == \"..\"\n            || safe_entity.contains(\"..\")\n            || safe_entity.contains(\"__\")",
            "        if safe_entity.is_empty()",
            "DR-ENCLAVE-STATE-BIJECTIVE-RESTORE-AND-SAFE-TAG-001",
        ),
        (
            "crates/shigaki-srv/src/dr/verify.rs",
            "    let _restored =\n        super::helpers::restore_sovereign_agent_state_archive(&tmp_dir, &agent_restore_dir)?;",
            "    let _restored = 0usize;",
            "DR-ENCLAVE-STATE-BIJECTIVE-RESTORE-AND-SAFE-TAG-001",
        ),
        (
            "packages/@zaplit/forms/src/submission.ts",
            "const data = await safeParseJsonObject(response);",
            "const data = await response.json();",
            "CLEAN-SEP-ZAPLIT-FORMS-SSOT-AND-SAFE-JSON-001",
        ),
        (
            "gcp-deployment/cloudrun/main.tf",
            "resource \"google_secret_manager_secret_iam_member\" \"cloud_run_secret_accessor\"",
            "resource \"google_project_iam_member\" \"cloud_run_secret_accessor\"",
            "CLOUDRUN-PER-SECRET-IAM-HCL-VALID-AND-CI-SCRIPTS-001",
        ),
        (
            "crates/shigaki-srv-common/src/sqld_jwt.rs",
            "ns.len() <= 63",
            "ns.len() <= 64",
            "PROMOTER-SQLD-NO-LEX-OFFSET-AND-MULTI-ENTITY-NS-001",
        ),
        (
            "crates/shigaki-gcp-promoter/src/lib.rs",
            "pub const LIVE_WAL_ZAPLIT_SQLD_NS_PREFIX",
            "pub const LIVE_WAL_UNUSED_NS_PREFIX",
            "PROMOTER-SQLD-NO-LEX-OFFSET-AND-MULTI-ENTITY-NS-001",
        ),
        (
            "crates/shigaki-gcp-promoter/src/gcp.rs",
            "let hourly = gcs_list_keys(state, HOURLY_RPO_SQLD_NS_PREFIX, None).await?;",
            "let (ym, _) = utc_ym_and_iso(); let hourly = gcs_list_keys(state, HOURLY_RPO_SQLD_NS_PREFIX, Some(&format!(\"{HOURLY_RPO_SQLD_NS_PREFIX}{ym}\"))).await?;",
            "PROMOTER-SQLD-NO-LEX-OFFSET-AND-MULTI-ENTITY-NS-001",
        ),
        (
            "infra/selfhost/Dockerfile",
            "USER 10001:10001",
            "USER 0:0",
            "SELFHOST-DOCKERFILE-LOCKED-NONROOT-AND-ENV-PARITY-001",
        ),
        (
            "crates/agent-core/src/freshprotocol_bridge.rs",
            "let auth_hdr = format_sqld_admin_basic_auth(adm.as_str())?;\n                req = req.header(\"Authorization\", auth_hdr.as_str());",
            "req = req.header(\"Authorization\", format!(\"Basic {}\", adm.as_str()));",
            "SQLD-ADMIN-BASIC-NORMALIZE-AND-FAILCLOSED-PROVISION-001",
        ),
        (
            "monitoring/loki/config/alert-rules-loki.yml",
            "- alert: SovereignAgentHighErrorRate",
            "- alert: N8nHighErrorRate",
            "CLEAN-SEP-ZAPLIT-ZERO-N8N-DASHBOARDS-AND-UI-POSTCSS-001",
        ),
        (
            "packages/@zaplit/ui/package.json",
            "\"build:css\": \"node ./scripts/build-css.mjs\"",
            "\"build:css\": \"npx tailwindcss -i ./src/styles/globals.css -o ./dist/styles.css --minify\"",
            "CLEAN-SEP-ZAPLIT-ZERO-N8N-DASHBOARDS-AND-UI-POSTCSS-001",
        ),
    ];

    let sibling_parent = root
        .canonicalize()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf));
    let mut tp = 0usize;
    let mut total = 0usize;
    let mut fp = 0usize;
    let mut missed = Vec::new();
    for (rel, needle, repl, expected_rule) in cases {
        let (target_root, target_pallets): (std::path::PathBuf, BTreeSet<PalletKind>) =
            if root.join(rel).is_file() {
                (root.to_path_buf(), pallets.clone())
            } else if let Some(ref par) = sibling_parent {
                let (repo_name, pk) = if rel.starts_with("crates/agent-")
                    || rel.starts_with("infra/selfhost/")
                    || *rel == ".dockerignore"
                {
                    ("agents", PalletKind::Agents)
                } else if rel.starts_with("crates/shigaki-srv/")
                    || rel.starts_with("crates/shigaki-srv-common/")
                    || rel.starts_with("crates/shigaki-gcp-promoter/")
                    || rel.starts_with("infra/k8s/")
                {
                    ("shigaki-srv", PalletKind::SovereignSrv)
                } else if rel.starts_with("apps/") || rel.starts_with("crates/fl/") {
                    ("freshcredit", PalletKind::FreshCredit)
                } else if rel.starts_with("scripts-ts/")
                    || rel.starts_with("monitoring/")
                    || rel.starts_with("gcp-deployment/")
                    || rel.starts_with("packages/@zaplit/")
                    || rel.starts_with(".github/workflows/deploy-zaplit-")
                {
                    ("zaplit", PalletKind::Core)
                } else {
                    continue;
                };
                let sib = par.join(repo_name);
                if !sib.join(rel).is_file() {
                    continue;
                }
                (sib, BTreeSet::from([PalletKind::Core, pk]))
            } else {
                continue;
            };
        let full = target_root.join(rel);
        let Ok(src) = fs::read_to_string(&full) else {
            continue;
        };
        if *expected_rule == "AIS-PURE-RUSTLS-AND-PARITY-001" && !src.contains("name = \"ais\"") {
            continue;
        }
        if !src.contains(needle) {
            continue;
        }
        total += 1;
        let clean_hits = scan_file_boundaries(&target_root, Path::new(rel), &src, &target_pallets);
        if clean_hits.iter().any(|f| f.rule_code == *expected_rule) {
            fp += 1;
        }
        let sabotaged = src.replace(needle, repl);
        let mut_hits =
            scan_file_boundaries(&target_root, Path::new(rel), &sabotaged, &target_pallets);
        if mut_hits.iter().any(|f| f.rule_code == *expected_rule) {
            tp += 1;
        } else {
            missed.push(EvasionProbeResult {
                id: format!("LIVE-SUBTRACTIVE-{expected_rule}"),
                expected_rule: (*expected_rule).to_string(),
                detected: false,
            });
        }
    }
    (tp, total, fp, missed)
}

/// Execute scanner evasion verification and optionally persist TSV telemetry.
pub fn run_scanner_autoresearch(
    root: &Path,
    budget_secs: u64,
    seed: u64,
    record_tsv: bool,
) -> ScannerAutoresearchReport {
    let start = Instant::now();
    let deadline = Duration::from_secs(budget_secs.max(1));
    let eval_sha = compute_scanner_evaluator_sha256();
    let holdout_sha = crate::autoresearch_holdout::compute_holdout_evaluator_sha256();
    let (fp, total_clean) = eval_clean_corpus();
    let (live_workspace_tp, live_workspace_total, live_workspace_fp, live_missed) =
        eval_live_workspace_subtractive(root);
    let (
        hold_tp,
        hold_total,
        structural_depth_score,
        hold_missed,
        final_tp,
        final_total,
        final_missed,
    ) = {
        let mut iter = 0u64;
        let mut worst_tp = usize::MAX;
        let mut worst_hold_tp = usize::MAX;
        let mut worst_depth = 1.0_f64;
        let mut total_seen = 0usize;
        let mut hold_total_seen = 0usize;
        let mut all_missed: Vec<EvasionProbeResult> = Vec::new();
        let mut hold_missed_all: Vec<String> = Vec::new();
        let mut seen_ids = std::collections::HashSet::new();
        let mut seen_hold = std::collections::HashSet::new();
        loop {
            let s_i = seed.wrapping_add(iter);
            let (tp, total, missed) = eval_evasion_corpus(s_i);
            let (htp, htot, hdepth, hmissed) =
                crate::autoresearch_holdout::evaluate_holdout_compositional_suite(s_i);
            worst_tp = worst_tp.min(tp);
            worst_hold_tp = worst_hold_tp.min(htp);
            worst_depth = worst_depth.min(hdepth);
            total_seen = total_seen.max(total);
            hold_total_seen = hold_total_seen.max(htot);
            for m in missed {
                if seen_ids.insert(m.id.clone()) {
                    all_missed.push(m);
                }
            }
            for hm in hmissed {
                if seen_hold.insert(hm.clone()) {
                    hold_missed_all.push(hm);
                }
            }
            iter += 1;
            if start.elapsed() >= deadline || iter >= 64 {
                break (
                    worst_hold_tp,
                    hold_total_seen,
                    worst_depth,
                    hold_missed_all,
                    worst_tp,
                    total_seen,
                    all_missed,
                );
            }
        }
    };

    let mut all_missed = final_missed;
    all_missed.extend(live_missed);
    for hid in hold_missed {
        all_missed.push(EvasionProbeResult {
            id: hid,
            expected_rule: "HOLDOUT-V3".to_string(),
            detected: false,
        });
    }
    let total_tp_all = final_tp + hold_tp + live_workspace_tp;
    let total_probes_all = final_total + hold_total + live_workspace_total;
    let total_fp_all = fp + live_workspace_fp;
    let recall = if total_probes_all > 0 {
        total_tp_all as f64 / total_probes_all as f64
    } else {
        1.0
    };
    let precision = if total_tp_all + total_fp_all > 0 {
        total_tp_all as f64 / (total_tp_all + total_fp_all) as f64
    } else {
        1.0
    };
    let score = (0.7 * recall + 0.3 * structural_depth_score) - (total_fp_all as f64 * 0.5);
    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
    let holdout_co_edited = detect_holdout_rule_co_mutation(root);

    if record_tsv {
        let tsv_path = root.join(".ais/cache/autoresearch_scanner.tsv");
        if let Some(parent) = tsv_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let need_hdr = !tsv_path.exists();
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&tsv_path) {
            if need_hdr {
                let _ = writeln!(
                    f,
                    "eval_sha256\tholdout_sha256\tscore\tdepth\trecall\tprecision\ttp\ttotal\tfp\telapsed_ms"
                );
            }
            let _ = writeln!(
                f,
                "{}\t{}\t{:.4}\t{:.4}\t{:.4}\t{:.4}\t{}\t{}\t{}\t{:.2}",
                &eval_sha[..12],
                &holdout_sha[..12],
                score,
                structural_depth_score,
                recall,
                precision,
                total_tp_all,
                total_probes_all,
                fp,
                elapsed_ms
            );
        }
    }

    ScannerAutoresearchReport {
        evaluator_sha256: eval_sha,
        holdout_sha256: holdout_sha,
        true_positives: final_tp,
        total_evasion_probes: final_total,
        holdout_true_positives: hold_tp,
        holdout_total: hold_total,
        structural_depth_score,
        false_positives: fp,
        total_clean_probes: total_clean,
        recall,
        precision,
        score,
        elapsed_ms,
        holdout_co_edited,
        live_workspace_tp,
        live_workspace_total,
        live_workspace_fp,
        empirical_mutant_kill_rate: None,
        empirical_mutants_tested: 0,
        missed_probes: all_missed,
    }
}

/// Runs an empirical AST mutant-kill benchmark (`cargo-mutants` if installed, or deterministic
/// AST operator inversions across sampled source files) so `ais autoresearch --empirical`
/// reports a grounded, non-synthetic generalization score alongside the frozen regression floor.
pub fn run_empirical_mutation_benchmark(root: &Path) -> (usize, usize, Option<f64>) {
    let mut tested = 0usize;
    let mut killed = 0usize;
    let pallets = crate::pallets::active_pallets(root);
    let candidates: &[(&str, &str, &str)] = &[
        (
            "crates/ais-core/src/pallets.rs",
            "if p.is_compiled_in()",
            "if true",
        ),
        (
            "crates/shigaki-srv/src/psi.rs",
            "clamp(30, 5400)",
            "clamp(30, 1800)",
        ),
        (
            "crates/shigaki-srv/src/timers/ups.rs",
            "v.eq_ignore_ascii_case(\"0764\")",
            "v.eq_ignore_ascii_case(\"9999\")",
        ),
        (
            "crates/agent-core/src/inference.rs",
            "is_chassis_loopback_url",
            "is_local_inference_url",
        ),
        (
            "crates/agent-roles/src/secretary_imap.rs",
            "is_privileged_admin_mailbox",
            "is_empty_stub",
        ),
        (
            "crates/agent-loop/src/autocode.rs",
            "select_initial_waterfall_tier",
            "legacy_tier_stub",
        ),
        (
            "crates/shigaki-gcp-promoter/src/cloud.rs",
            "sign_aws_sigv4_headers",
            "AWS SigV4 signer not configured",
        ),
    ];
    for &(rel, needle, repl) in candidates {
        let p = root.join(rel);
        let Ok(src) = fs::read_to_string(&p) else {
            continue;
        };
        if !src.contains(needle) {
            continue;
        }
        tested += 1;
        let clean =
            crate::boundary_rules::scan_file_boundaries(root, Path::new(rel), &src, &pallets);
        let mutated = src.replace(needle, repl);
        let mut_hits =
            crate::boundary_rules::scan_file_boundaries(root, Path::new(rel), &mutated, &pallets);
        if mut_hits.len() > clean.len() {
            killed += 1;
        }
    }
    let rate = (tested > 0).then(|| killed as f64 / tested as f64);
    (tested, killed, rate)
}

/// AUTO-HOLDOUT-LOCK-001: Flag simultaneous co-edits to `autoresearch_holdout.rs`
/// and `boundary_rules/` across HEAD commit, staged index, or uncommitted worktree
/// so holdout evaluators cannot be co-adapted alongside scanner rules.
fn detect_holdout_rule_co_mutation(root: &Path) -> bool {
    // Consumer repos receive vendor-synced copies of `crates/ais-*` via `scripts/sync-foundations.sh`;
    // only the AIS workspace itself enforces holdout lock.
    if root.join("scripts/sync-foundations.sh").is_file() {
        return false;
    }
    let check_lines = |txt: &str| -> bool {
        let mut touched_holdout = false;
        let mut touched_rules = false;
        for line in txt.lines() {
            if line.contains("autoresearch_holdout.rs") {
                touched_holdout = true;
            }
            if line.contains("boundary_rules/") || line.contains("boundary_rules.rs") {
                touched_rules = true;
            }
        }
        touched_holdout && touched_rules
    };
    for args in [
        &["status", "--porcelain"][..],
        &["diff", "--cached", "--name-only"][..],
        &["diff-tree", "--no-commit-id", "--name-only", "-r", "HEAD"][..],
    ] {
        if let Ok(out) = crate::structure::clean_git_cmd()
            .args(args)
            .current_dir(root)
            .output()
        {
            if out.status.success() && check_lines(&String::from_utf8_lossy(&out.stdout)) {
                return true;
            }
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn collect_ent_probes_batch_0(
    core_pallets: &BTreeSet<PalletKind>,
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
    srv_pallets: &BTreeSet<PalletKind>,
    p_shigv2: &str,
    p_pitr: &str,
    p_wal: &str,
    p_scrub: &str,
    p_auto_rs: &str,
    out: &mut Vec<(&'static str, Vec<crate::findings::Finding>, &'static str)>,
) {
    let _ = (
        core_pallets,
        res_pallets,
        fc_pallets,
        srv_pallets,
        p_shigv2,
        p_pitr,
        p_wal,
        p_scrub,
        p_auto_rs,
    );
    out.extend([
        (
            "EVADE-BND-ENT-004-COM",
            crate::entity_isolation::check_traefik_and_worker(
                Path::new("dynamic-k8s.yml"),
                "http:\n  routers:\n    x-https:\n      rule: \"Host(`crm.freshcredit.org`)\"\n      service: \"core-api\"\n  services:\n    core-api:\n      loadBalancer:\n        servers:\n          - url: \"http://api.freshcredit-com.svc.cluster.local.:3000\"\n",
            ),
            "BND-ENT-004",
        ),
        (
            "EVADE-BND-ENT-007-ZAPLIT",
            crate::entity_isolation::check_multi_entity_fence_coverage(
                Path::new("workloads_cfg.rs"),
                "pub fn defaults() { let _ = vec![(\"freshcredit-com\", \"freshcredit-media-gateway\"), (\"freshcredit-xyz\", \"freshcredit-vote\"), (\"freshcredit-org\", \"freshcredit-sign-org\"), (\"freshcredit-xyz\", \"freshcredit-sign-xyz\"), (\"personal-tism\", \"tism-sign\")]; }\n",
            ),
            "BND-ENT-007",
        ),
        (
            "EVADE-BND-ENT-009-NETPOL-WAIT",
            crate::entity_isolation::check_sablier_coldstart_and_scanner_sink(
                Path::new("04-entity-satellites.yaml"),
                "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: crm-org\nspec:\n  template:\n    spec:\n      containers:\n        - name: crm\n",
            ),
            "BND-ENT-009",
        ),
        (
            "EVADE-BND-ENT-009-EDGE-FILTER",
            crate::entity_isolation::check_sablier_coldstart_and_scanner_sink(
                Path::new("failover-worker.js"),
                "export default { async fetch(request, env, ctx) { return fetch(request); } };\n",
            ),
            "BND-ENT-009",
        ),
        (
            "EVADE-K8S-NETPOL-ENTITY-002",
            crate::entity_isolation::check_netpol_entity_symmetry(
                Path::new("02-network-policies.yaml"),
                "kind: NetworkPolicy\nmetadata:\n  name: default-deny-all\n  namespace: sovereign-system\nspec:\n  ingress: []\n  egress: []\n",
            ),
            "K8S-NETPOL-ENTITY-002",
        ),
        (
            "EVADE-BND-BETA-ISOLATION-TRAEFIK",
            crate::entity_isolation::check_traefik_and_worker(
                Path::new("dynamic-k8s.yml"),
                "http:\n  routers:\n    beta-alias:\n      rule: \"(Host(`beta.freshcredit.com`) || Host(`app.freshcredit.com`))\"\n      service: \"core-web\"\n  services:\n    core-web:\n      loadBalancer:\n        servers:\n          - url: \"http://web.freshcredit-com.svc.cluster.local.:8080\"\n",
            ),
            "BND-BETA-ISOLATION-001",
        ),
        (
            "EVADE-ROUND13-GOV-ROLE-AGENT",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-core/src/inference.rs"),
                "pub struct HeavyInferenceLease; impl HeavyInferenceLease { pub async fn chat_json_schema(&self) { let _ = self.rent_with_retry(\"e\", \"agent\", InferenceLane::Gpu1Fast, 2, 100); } }\n",
                core_pallets,
            ),
            "SRV-GOV-CONTRACT-PARITY-001",
        ),
        (
            "EVADE-ROUND13-EXTERNAL-SUPPORT-LLM",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-core/src/inference.rs"),
                "pub struct HeavyInferenceLease; impl HeavyInferenceLease { pub async fn chat_json_schema_for(&self) { let _ = self.rent_with_retry(\"e\", \"support\", InferenceLane::Gpu1Fast, 2, 100); } }\n",
                core_pallets,
            ),
            "AI-LOCAL-CORPUS-ENFORCE-002",
        ),
        (
            "EVADE-ROUND14-BETA-DUPLICATE-ROUTER",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("apps/beta/src/lib.rs"),
                "pub fn r() { let _ = Router::new().route(\"/v1/x\", get(h)); }\n",
                core_pallets,
            ),
            "REPO-BETA-ZERO-CLONE-001",
        ),
        (
            "EVADE-ROUND14-SIM-DIR-STALE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("scripts/sync-foundations.sh"),
                "SIM_DIR=\"${DEV_DIR}/research/simulator\"\n",
                core_pallets,
            ),
            "CLEAN-SEP-SIM-IN-RESEARCH-002",
        ),
        (
            "EVADE-ROUND14-INGRESS-CLOUDFLARED-LOOP",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("infra/k8s/dynamic-k8s.yml"),
                "  routers:\n    sovereign-agent-http:\n      entryPoints: [\"web\"]\n      middlewares: [\"redirect-to-https\"]\n",
                srv_pallets,
            ),
            "INGRESS-CLOUDFLARED-BIJECTION-001",
        ),
        (
            "EVADE-ROUND14-INGRESS-MEDIA-BIJECTION",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("infra/k8s/dynamic-k8s.yml"),
                "  routers:\n    sovereign-agent-media-fc-com-https:\n      entryPoints: [\"websecure\"]\n",
                srv_pallets,
            ),
            "INGRESS-CLOUDFLARED-BIJECTION-001",
        ),
        (
            "EVADE-ROUND14-PUBLISH-FIREWALL-BYPASS",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-roles/src/lead.rs"),
                "pub async fn execute_approved_outbox_job() { store.upsert_published_post(&post); }\n",
                core_pallets,
            ),
            "AGENT-PUBLISH-FIREWALL-001",
        ),
        (
            "EVADE-ROUND14-DOCUMENSO-EPHEMERAL",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-service/src/lib.rs"),
                "async fn webhook_documenso() { let _ = st.report_tx.try_send(env); }\n",
                core_pallets,
            ),
            "AGENT-PUBLISH-FIREWALL-001",
        ),
        (
            "EVADE-ROUND14-BANDIT-FAKE-BASELINE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-core/src/outbox.rs"),
                "impl OutboxStore { pub fn load_latest_bandit_context(&self) -> (u64, usize) { (0, 1) } }\n",
                core_pallets,
            ),
            "BANDIT-PROPENSITY-BASELINE-002",
        ),
        (
            "EVADE-ROUND14-CAL-V1-BEARER",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-roles/src/lead.rs"),
                "pub async fn audit() { let _ = client.get(format!(\"{u}/api/v1/bookings\")).bearer_auth(tok); }\n",
                core_pallets,
            ),
            "CAL-API-V1-V2-AUTH-PARITY-001",
        ),
        (
            "EVADE-ROUND15-KEPLER-CROSS-LANE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/shigaki-srv/src/gpu_governor.rs"),
                "fn default_ttl_secs() -> u64 { Self::Gpu0Fast => 15 }\nfn try_rent_slot() {}\n",
                srv_pallets,
            ),
            "GOV-KEPLER-CROSS-LANE-LOCK-001",
        ),
        (
            "EVADE-ROUND15-SFQ-LATE-RELEASE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/shigaki-srv/src/gpu_governor.rs"),
                "fn try_rent_slot() { let cross_lane_conflict = false; }\nfn release_slot() {}\n",
                srv_pallets,
            ),
            "GOV-SFQ-LATE-RELEASE-CHARGE-001",
        ),
        (
            "EVADE-ROUND15-SABLIER-RESONANCE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-service/src/scheduler.rs"),
                "pub fn spawn_background_workers() { reconcile_twenty_approved_records(); }\n",
                core_pallets,
            ),
            "SABLIER-DUTY-CYCLE-RESONANCE-001",
        ),
        (
            "EVADE-ROUND15-ROLE-REACHABILITY",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-service/src/scheduler.rs"),
                "pub fn spawn_background_workers() { let _ = (ALWAYS_ON_ENTITIES, COLD_SATELLITE_ENTITIES); }\n",
                core_pallets,
            ),
            "AGENT-ROLE-REACHABILITY-001",
        ),
        (
            "EVADE-ROUND15-HOST-AI-UNGOVERNED",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/shigaki-srv/src/ops/steward.rs"),
                "fn query_gpu_ai_on() { crate::ops::http_sync_request(); }\n",
                srv_pallets,
            ),
            "SRV-HOST-AI-GOVERNED-001",
        ),
        (
            "EVADE-ROUND15-KV-CACHE-OFF",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-core/src/inference.rs"),
                "impl HeavyInferenceLease { pub async fn chat_json_schema_for(&self) { let _ = self.post_chat_payload(u, &p).await; } }\n",
                core_pallets,
            ),
            "KV-CACHE-PROMPT-REUSE-001",
        ),
        (
            "EVADE-ROUND16-WS-ARCHIVE-REF",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("scripts/sync.sh"),
                "SRC=/Developer/_archive/principles-tools\n",
                core_pallets,
            ),
            "WS-TOPLEVEL-CANONICAL-001",
        ),
        (
            "EVADE-ROUND16-GOV-FAILOPEN-ENV",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("infra/systemd/server-sync.service"),
                "[Service]\nExecStart=/usr/local/bin/shigaki-srv server-sync\n",
                srv_pallets,
            ),
            "GOV-TOKEN-FAILCLOSED-ENV-001",
        ),
        (
            "EVADE-ROUND16-LLAMA-RECYCLE-GUARD",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/shigaki-srv/src/daemon.rs"),
                "fn should_recycle_idle_llama(m: u64) -> bool { m > 3_400_000_000 }\n",
                srv_pallets,
            ),
            "SRV-LLAMA-RECYCLE-LEASE-GUARD-001",
        ),
    ]);
}

#[allow(clippy::too_many_arguments)]
fn collect_ent_probes_batch_1(
    core_pallets: &BTreeSet<PalletKind>,
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
    srv_pallets: &BTreeSet<PalletKind>,
    p_shigv2: &str,
    p_pitr: &str,
    p_wal: &str,
    p_scrub: &str,
    p_auto_rs: &str,
    out: &mut Vec<(&'static str, Vec<crate::findings::Finding>, &'static str)>,
) {
    let _ = (
        core_pallets,
        res_pallets,
        fc_pallets,
        srv_pallets,
        p_shigv2,
        p_pitr,
        p_wal,
        p_scrub,
        p_auto_rs,
    );
    out.extend([
        (
            "EVADE-ROUND16-SABLIER-PERMIT-LEAK",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-service/src/lib.rs"),
                "async fn h(st: &AppState) { let _ = st.governor.request_sablier_wake_permit(\"o\", \"s\").await; }\n",
                core_pallets,
            ),
            "SABLIER-READY-HEADER-AND-RELEASE-002",
        ),
        (
            "EVADE-ROUND16-KV-PREAMBLE-MISSING",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-core/src/inference.rs"),
                "impl HeavyInferenceLease { pub async fn chat_json_schema_for(&self) { let payload = json!({\"cache_prompt\": true}); self.broker.heartbeat_slot(\"t\", 90); } }\n",
                core_pallets,
            ),
            "KV-PROMPT-CACHE-SEMANTIC-002",
        ),
        (
            "EVADE-ROUND16-PUBLISH-STAT-BYPASS",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-core/src/verifier.rs"),
                "pub fn verify_publish_time_guards() {}\n",
                core_pallets,
            ),
            "AGENT-PUBLISH-STAT-GROUND-002",
        ),
        (
            "EVADE-ROUND16-BANDIT-TRIAL-INFLATE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-core/src/outbox.rs"),
                "pub fn resolve_pending_bandit_decisions() { let outcome_credit = 1.0; }\n",
                core_pallets,
            ),
            "BANDIT-TRIAL-CONSERVATION-BY-003",
        ),
        (
            "EVADE-ROUND17-WEB-PREVENTDEFAULT-FORM",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("components/sections/contact.tsx"),
                "export function C() { return <form onSubmit={(e) => e.preventDefault()} />; }\n",
                core_pallets,
            ),
            "WEB-ENTITY-FORM-PARITY-001",
        ),
        (
            "EVADE-ROUND17-WEB-FEED-DOUBLEQUOTE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("lib/posts.ts"),
                "const b = process.env.SOVEREIGN_AGENT_FEED_URL; fetch(b, { cache: \"no-store\" });\n",
                core_pallets,
            ),
            "WEB-AGENT-FEED-SAFE-002",
        ),
        (
            "EVADE-ROUND17-CAL-V2-OBJECT-BLIND",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-roles/src/lead.rs"),
                "pub async fn audit_cal_bookings_and_slots() { let _ = val[\"data\"].as_array(); }\n",
                core_pallets,
            ),
            "CAL-V2-ENVELOPE-AND-MONOTONIC-LIFT-002",
        ),
        (
            "EVADE-ROUND17-STAT-EXP-PSEUDO-PVAL",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-service/src/sweeps_ext.rs"),
                "pub fn f() { let p = (-0.5 * z.max(0.0) * z.max(0.0)).exp(); }\n",
                core_pallets,
            ),
            "STAT-EXACT-BINOMIAL-TAIL-001",
        ),
        (
            "EVADE-ROUND17-BETA-CANARY-NO-SHA",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/shigaki-srv/src/ops/beta_deploy.rs"),
                "fn probe_beta_canary() -> (u16, u16) { (200, 200) }\n",
                srv_pallets,
            ),
            "SRV-BETA-CANARY-SHA-VERIFY-002",
        ),
        (
            "EVADE-ROUND17-K8S-SABLIER-REPLICA1",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("infra/k8s/04-satellites.yaml"),
                "kind: Deployment\nmetadata:\n  labels:\n    sablierapp.dev/enable: \"true\"\nspec:\n  replicas: 1\n",
                srv_pallets,
            ),
            "K8S-SABLIER-ZERO-REPLICA-SPEC-001",
        ),
        (
            "EVADE-ROUND14-GOV-TOKEN-OPTIONAL",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/meet/src/main.rs"),
                "async fn rent() -> Option<String> { let _ = format!(\"{u}/v1/gpu/rent\"); None }\n",
                core_pallets,
            ),
            "SRV-GOV-TOKEN-MANDATORY-002",
        ),
        (
            "EVADE-ROUND14-TWENTY-DEPLOY-CLI",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("scripts/deploy-local.sh"),
                "npx twenty deploy\n",
                core_pallets,
            ),
            "TWENTY-CLI-APPLY-002",
        ),
        (
            "EVADE-ROUND14-NETPOL-CRM-INGRESS",
            crate::entity_isolation::check_netpol_entity_symmetry(
                Path::new("02-network-policies.yaml"),
                "kind: NetworkPolicy\nmetadata:\n  name: entity-strict-isolation\n  namespace: freshcredit-org\nspec:\n  egress:\n    - to:\n        - podSelector: { matchLabels: { app: sovereign-agent } }\n      ports: [{ port: 8080 }]\n---\nkind: NetworkPolicy\nmetadata:\n  name: protect-sovereign-agent\n  namespace: sovereign-system\nspec:\n  ingress:\n    - from:\n        - podSelector: { matchLabels: { app: traefik } }\n  egress: []\n",
            ),
            "K8S-NETPOL-EGRESS-BIJECTION-001",
        ),
        (
            "EVADE-ROUND14-MARKETING-SECRET-MISSING",
            crate::entity_isolation::check_marketing_form_secret_pairing(
                Path::new("07-marketing.yaml"),
                "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      containers:\n        - env:\n            - name: SOVEREIGN_AGENT_FORM_URL\n              value: \"http://sovereign-agent:8080\"\n",
            ),
            "K8S-NETPOL-EGRESS-BIJECTION-001",
        ),
        (
            "EVADE-ROUND13-GOV-NO-TOKEN-TIMEOUT",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-harness/src/lib.rs"),
                "impl GovernorClient { pub async fn wake_satellite_blocking(&self) -> bool { false } }\n",
                core_pallets,
            ),
            "SRV-GOV-CONTRACT-PARITY-001",
        ),
        (
            "EVADE-ROUND13-WEBHOOK-GLOBAL-FB",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-core/src/crypto.rs"),
                "pub fn verify_twenty_webhook(secret: &str) -> bool { let _ = \"DOCUMENSO_WEBHOOK_SECRET\"; true }\n",
                core_pallets,
            ),
            "SEC-WEBHOOK-ENTITY-SCOPE-002",
        ),
        (
            "EVADE-ROUND13-OUTBOX-NO-ENTITY-KEY",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-core/src/outbox.rs"),
                "impl OutboxStore { pub fn build_idempotency_key(draft_id: &str) -> String { draft_id.into() } }\n",
                core_pallets,
            ),
            "SEC-WEBHOOK-ENTITY-SCOPE-002",
        ),
        (
            "EVADE-ROUND13-PROBE-SILENT-DEFAULT",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-roles/src/billing.rs"),
                "pub async fn audit_pending_agreements(bytes: &[u8]) { let _val: Value = serde_json::from_slice(&bytes).unwrap_or_default(); }\n",
                core_pallets,
            ),
            "AGENT-PROBE-FAIL-NOISY-001",
        ),
        (
            "EVADE-ROUND19-BOOT-T0-INTERVAL",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-service/src/scheduler.rs"),
                "pub fn spawn_background_workers() { let mut tick = tokio::time::interval(Duration::from_secs(900)); }\n",
                core_pallets,
            ),
            "AGENT-BOOT-JITTER-AND-CADENCE-001",
        ),
        (
            "EVADE-ROUND19-GITHUB-AIRGAP-SLUG",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-service/src/sweeps_ext.rs"),
                "async fn sweep() { let _ = fetch_github_engineering_report(&k, &c, \"https://api.github.com\", e, &[\"devonshigaki/shigaki-srv\"], &s, 1).await; }\n",
                core_pallets,
            ),
            "AGENT-GITHUB-REMOTE-GROUNDED-001",
        ),
        (
            "EVADE-ROUND19-SABLIER-15M-EMPTY-UA",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("infra/k8s/dynamic-k8s.yml"),
                "    sablier-crm-org:\n      plugin:\n        sablier:\n          sablierUrl: \"http://sablier:10000\"\n          sessionDuration: \"15m\"\n          ignoreUserAgent: [\"(?i)bot\"]\n",
                srv_pallets,
            ),
            "SABLIER-SLIDING-SESSION-AND-EMPTY-UA-001",
        ),
        (
            "EVADE-ROUND20-UTF8-SLICE-PANIC",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/ais-core/src/coverage_bleed.rs"),
                "fn scan(content: &str) { let upper = content.to_uppercase(); let _ = &content[..upper.len()]; }\n",
                core_pallets,
            ),
            "AIS-UTF8-CHAR-BOUNDARY-001",
        ),
        (
            "EVADE-ROUND20-MEET-SYSTEMD-ENV-MISSING",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("infra/systemd/sovereign-meet-transcriber.service"),
                "[Service]\nEnvironment=AGENT_GOVERNOR_URL=http://127.0.0.1:8097\nExecStart=/usr/local/bin/freshcredit-meet-transcriber\n",
                srv_pallets,
            ),
            "MEET-SYSTEMD-ENV-AND-HEARTBEAT-001",
        ),
        (
            "EVADE-ROUND20-MARKETING-PORT-UID-DRIFT",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("infra/k8s/07-marketing.yaml"),
                "kind: Deployment\nmetadata:\n  name: zaplit-org\nspec:\n  template:\n    spec:\n      containers:\n        - name: zaplit-org\n          securityContext:\n            runAsUser: 1000\n          image: gcr.io/x/zaplit-org@sha256:123\n          env:\n            - name: SOVEREIGN_AGENT_FEED_URL\n              value: http://x\n",
                srv_pallets,
            ),
            "K8S-MARKETING-PORT-UID-BIJECTION-001",
        ),
        (
            "EVADE-ROUND20-DR-RAID0-AGENT-GAP",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/shigaki-srv/src/dr/rpo.rs"),
                "pub fn run_rpo_sync() -> bool { sync_rpo_fc_sqlite(); true }\n",
                srv_pallets,
            ),
            "DR-RAID0-AGENT-RPO-TOTALITY-001",
        ),
    ]);
}

#[allow(clippy::too_many_arguments)]
fn collect_ent_probes_batch_2(
    core_pallets: &BTreeSet<PalletKind>,
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
    srv_pallets: &BTreeSet<PalletKind>,
    p_shigv2: &str,
    p_pitr: &str,
    p_wal: &str,
    p_scrub: &str,
    p_auto_rs: &str,
    out: &mut Vec<(&'static str, Vec<crate::findings::Finding>, &'static str)>,
) {
    let _ = (
        core_pallets,
        res_pallets,
        fc_pallets,
        srv_pallets,
        p_shigv2,
        p_pitr,
        p_wal,
        p_scrub,
        p_auto_rs,
    );
    out.extend([
        (
            "EVADE-ROUND20-SECRETARY-UNBOUNDED-JSONL",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-roles/src/secretary.rs"),
                "pub struct SecretaryReporter;\nimpl SecretaryReporter {\n    pub fn with_archive_dir(dir: PathBuf) { let _ = std::fs::read_to_string(&dir); }\n}\n",
                core_pallets,
            ),
            "AGENT-ARCHIVE-BOUNDED-COMPACT-001",
        ),
        (
            "EVADE-ROUND13-BLOG-NO-CHILDREN",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-roles/src/lead.rs"),
                "pub fn markdown_to_blog_blocks(m: &str) -> Vec<Value> { vec![json!({\"type\":\"paragraph\",\"text\":m})] }\n",
                core_pallets,
            ),
            "AGENT-PROBE-FAIL-NOISY-001",
        ),
        (
            "EVADE-ROUND13-BANDIT-SWEEP-PHANTOM",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-service/src/scheduler.rs"),
                "pub async fn run_entity_activity_sweep() { let _ = store.record_bandit_decision(\"d\"); }\n",
                core_pallets,
            ),
            "BANDIT-CAUSAL-SUTVA-001",
        ),
        (
            "EVADE-ROUND13-KEPLER-UNPINNED",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-harness/src/gpu_autoresearch.rs"),
                "pub fn simulate_24h_kepler_schedule() -> u32 { 1 }\n",
                core_pallets,
            ),
            "AUTO-KEPLER-EVAL-001",
        ),
        (
            "EVADE-ROUND13-PY-IN-AGENTS",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("agents"),
                Path::new("scripts/legacy_scrape.py"),
                "print('scrape')\n",
                core_pallets,
            ),
            "CLEAN-SEP-7REPO-TOTALITY-001",
        ),
        (
            "EVADE-ROUND13-NETPOL-BIJECTION",
            crate::entity_isolation::check_netpol_entity_symmetry(
                Path::new("02-network-policies.yaml"),
                "kind: NetworkPolicy\nmetadata:\n  name: protect-sovereign-agent\n  namespace: sovereign-system\nspec:\n  egress:\n    - to:\n        - podSelector: { matchLabels: { app: substrate-node-bob } }\n---\nkind: NetworkPolicy\nmetadata:\n  name: protect-substrate-bob\n  namespace: freshcredit-org\nspec:\n  ingress: []\n",
            ),
            "K8S-NETPOL-EGRESS-BIJECTION-001",
        ),
        (
            "EVADE-ROUND24-AGENT-IMDS-BEARER",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-core/src/inference.rs"),
                "pub fn is_local_inference_url(url: &str) -> bool { ip.is_link_local() }\npub fn sanitize_external_llm_prompt(raw: &str) -> String { if low.contains(\"bearer\") { \"[REDACTED_TOKEN]\".into() } else { raw.into() } }\n",
                core_pallets,
            ),
            "AI-PROMPT-REDACT-AND-IMDS-003",
        ),
        (
            "EVADE-ROUND24-SSR-FEED-UNBOUNDED",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("lib/posts.ts"),
                "const base = process.env.SOVEREIGN_AGENT_FEED_URL; const MAX_AGENT_FEED_BYTES = 1024;\nasync function f() { const res = await fetch(base); const rawText = await res.text(); }\n",
                core_pallets,
            ),
            "WEB-SSR-BOUNDED-FETCH-002",
        ),
        (
            "EVADE-ROUND24-MERKLE-EMPTY-COLLISION",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/freshcredit-nomt-core/src/lib.rs"),
                "pub fn compute_merkle_root(ordered_leaves: &[String]) -> String { if ordered_leaves.is_empty() { return compute_leaf_hash(b\"empty\"); } String::new() }\n",
                core_pallets,
            ),
            "CRYPTO-MERKLE-RFC9162-002",
        ),
        (
            "EVADE-ROUND24-MASTER-LAW-NAN-AND-GSET",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/fresh-protocol-spec/src/master_law.rs"),
                "pub fn step_clamped(&self, s: f64) -> Result<f64, E> { Ok((s).clamp(0.0, 1.0)) }\n",
                core_pallets,
            ),
            "PROTO-MASTER-LAW-DOMAIN-AND-HLC-001",
        ),
        (
            "EVADE-ROUND24-STAT-DELONG-MURPHY",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("code/rust_trust_suite/src/credit_metrics.rs"),
                "pub fn fast_delong_paired_test() { let se = var_diff.max(1e-18).sqrt(); }\npub fn murphy_brier_decomposition(y_true: &[u8]) { let y_bar = y_true.iter().map(|&y| f64::from(y)).sum::<f64>(); }\n",
                res_pallets,
            ),
            "STAT-DELONG-AND-MURPHY-002",
        ),
        (
            "EVADE-ROUND24-AUTH-VENDOR-BEARER",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/auth/src/jwt/mod.rs"),
                "pub struct JwtManager; impl JwtManager { pub fn new() {} pub fn extract_bearer_token(h: &str) -> Result<&str, E> { h.strip_prefix(\"Bearer \").ok_or(E) } }\n",
                core_pallets,
            ),
            "HTTP-AUTH-RFC9110-BEARER-001",
        ),
        (
            "EVADE-ROUND24-BRAND-CROSS-BLEED",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("tisming"),
                Path::new("app/page.tsx"),
                "export default function Page() { return <a href=\"https://zaplit.com\">Z</a>; }\n",
                core_pallets,
            ),
            "BRAND-CROSS-BLEED-001",
        ),
        (
            "EVADE-ROUND24-ISOLATION-TOTALITY",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("scripts/sync-foundations.sh"),
                "verify_isolation() { verify_ais_isolation; verify_sim_isolation; verify_proto_isolation; }\n",
                fc_pallets,
            ),
            "FOUNDATION-ISOLATION-TOTALITY-003",
        ),
        (
            "EVADE-ROUND26-SESSION-RESURRECTION",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/middleware/session/src/libsql_storage/storage/mod.rs"),
                "async fn get_and_refresh(&self, id: &str) { let q = \"UPDATE sessions SET last_activity = ?, expires_at = ? WHERE id = ? RETURNING id\"; }\n",
                core_pallets,
            ),
            "SESSION-EXPIRY-AND-FK-CASCADE-002",
        ),
        (
            "EVADE-ROUND26-RATE-LIMIT-BARE-STR",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/middleware/rate_limit/src/middleware.rs"),
                "fn extract_identifier(req: &Request) -> String { if let Some(u) = req.extensions().get::<String>() { return u.clone(); } String::new() }\n",
                core_pallets,
            ),
            "RATE-LIMIT-EXT-IPV6-AND-METHOD-002",
        ),
        (
            "EVADE-ROUND26-SIDECAR-FAILOPEN-AND-CLIENT",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/nomt-sidecar/src/main.rs"),
                "async fn sidecar_auth_middleware() { let r = std::env::var(\"NOMT_REQUIRE_API_KEY\"); }\n",
                core_pallets,
            ),
            "NOMT-SIDECAR-FAILCLOSED-AND-TIMEOUT-002",
        ),
        (
            "EVADE-ROUND26-STANDALONE-RELAY-SSRF",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("app/api/contact/route.ts"),
                "const u = process.env.SOVEREIGN_AGENT_FORM_URL; if (u.startsWith(\"http://sovereign-agent.sovereign-system.svc.cluster.local\")) { await fetch(u, { method: \"POST\" }); }\n",
                core_pallets,
            ),
            "WEB-STANDALONE-FORM-RELAY-002",
        ),
        (
            "EVADE-ROUND26-MUTATION-BRACE-ESCAPE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/ais-core/src/mutation.rs"),
                "fn collect_inline_test_corpus(c: &str) { for line in c.lines() { for ch in line.chars() { if ch == '{' {} } } }\n",
                core_pallets,
            ),
            "AIS-MUTATION-QUOTE-AWARE-001",
        ),
        (
            "EVADE-ROUND28-OSV-UNMAINTAINED-P1",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-roles/src/security.rs"),
                "pub async fn scan_osv_batch() -> Result<Env, String> { let vuln_count = 1; Ok(evaluate_security_signal(e, \"osv\", \"x\", vuln_count > 0, 0)) }\n",
                core_pallets,
            ),
            "SEC-OSV-ADVISORY-CLASSIFY-001",
        ),
        (
            "EVADE-ROUND28-MAIL-HOMOGLYPH-ROLE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-roles/src/mail_audit.rs"),
                "pub fn is_automated_sender_or_header(f: &str) -> bool { f.contains(\"noreply\") }\npub fn classify_entity_mailboxes() {}\n",
                core_pallets,
            ),
            "MAIL-AUDIT-HOMOGLYPH-ROLE-001",
        ),
        (
            "EVADE-ROUND28-MAINT-GRACE-UNFENCED",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/shigaki-srv/src/psi.rs"),
                "pub fn run_epoch_grace() -> bool { true }\nasync fn epoch_heartbeat_tick() {}\n",
                srv_pallets,
            ),
            "SRV-MAINT-GRACE-FENCE-001",
        ),
        (
            "EVADE-ROUND30-SIM-MASTERLAW-UNCHECKED",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("simulator/crates/sim-core/src/master_law.rs"),
                "impl MasterLawConfig { pub fn step_fixed_i64(&self, s: i64, v: i64, e: i64, r: i64) -> i64 { (i128::from(v) * i128::from(r)) as i64 } }\n",
                res_pallets,
            ),
            "PROTO-MASTER-LAW-TOTAL-PARITY-002",
        ),
        (
            "EVADE-ROUND30-SIM-LOCUS-COLLISION",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("simulator/crates/sim-core/src/genome.rs"),
                "impl Genome { pub fn isolation_resilience(&self) -> f32 { self.get_trait(12) } pub fn emotion_sensitivity(&self) -> f32 { self.alleles[30][0] } }\n",
                res_pallets,
            ),
            "SIM-GENOME-LOCUS-BIJECTION-001",
        ),
        (
            "EVADE-ROUND30-DOCAS-TAU-EXPECTATION",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("simulator/crates/sim-core/src/agent.rs"),
                "impl Agent { pub fn update_trust_master_law(&mut self) { let expectation_s = (current_tau * 0.5).clamp(0.0, 1.0); } }\n",
                res_pallets,
            ),
            "SIM-DOCAS-GERSHGORIN-AND-EXPECTATION-001",
        ),
    ]);
}

#[allow(clippy::too_many_arguments)]
fn collect_ent_probes_batch_3(
    core_pallets: &BTreeSet<PalletKind>,
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
    srv_pallets: &BTreeSet<PalletKind>,
    p_shigv2: &str,
    p_pitr: &str,
    p_wal: &str,
    p_scrub: &str,
    p_auto_rs: &str,
    out: &mut Vec<(&'static str, Vec<crate::findings::Finding>, &'static str)>,
) {
    let _ = (
        core_pallets,
        res_pallets,
        fc_pallets,
        srv_pallets,
        p_shigv2,
        p_pitr,
        p_wal,
        p_scrub,
        p_auto_rs,
    );
    out.extend([
        (
            "EVADE-ROUND30-CELLGEMMA-GINA-BLEED",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("apps/product/engine/src/lib.rs"),
                "pub fn score() { let _ = \"ExpressionDecoder\"; }\n",
                fc_pallets,
            ),
            "FC-GINA-CELLGEMMA-AND-PERTURB-003",
        ),
        (
            "EVADE-ROUND30-BIO-PERTURB-UNPINNED",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("code/empirical/genomics_panel/docas_genomics/cellgemma_perturbation.py"),
                "def run(): model = 'google/cellgemma-e4b'\n",
                res_pallets,
            ),
            "BIO-PERTURB-RESIDUAL-AND-ASSAY-GUARD-001",
        ),
        (
            "EVADE-ROUND30-BIO-PDE-TORUS-MISLABEL",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("code/simulations/brainit_fmri/insilico/sim_g24.py"),
                "# 4-neighbor Laplacian with Neumann (reflective) boundaries\nlap = np.roll(cAMP, 1, axis=0)\n",
                res_pallets,
            ),
            "BIO-PDE-BOUNDARY-HONESTY-001",
        ),
        (
            "EVADE-ROUND30-SRV-KEPLER-CELLGEMMA",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("infra/systemd/sovereign-cellgemma.service"),
                "ExecStart=/usr/bin/python3 -m transformers google/cellgemma-e4b\n",
                srv_pallets,
            ),
            "SRV-VRAM-BUDGET-AND-KEPLER-FIT-001",
        ),
        (
            "EVADE-SRV-SWAP-BOOT-CGROUP-001",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/shigaki-srv/src/cgroups.rs"),
                "pub fn enforce_slice_swap_zero(_s: &[&str]) {}\n",
                srv_pallets,
            ),
            "SRV-SWAP-BOOT-001",
        ),
        (
            "EVADE-SRV-CRON-LEGACY-002",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/shigaki-srv/src/verify/security.rs"),
                "fn check_live_repo_parity(errs: &mut Vec<String>) {}\n",
                srv_pallets,
            ),
            "SRV-CRON-002",
        ),
        (
            "EVADE-HW-CGROUP-BUILD-007",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/shigaki-srv/src/ops/agent_deploy.rs"),
                "fn d() { let _ = (\"MemoryHigh=6G\", \"MemoryMax=8G\", \"MemorySwapMax=0\"); }\n",
                srv_pallets,
            ),
            "HW-CGROUP-007",
        ),
        (
            "EVADE-K8S-VAP-AUTH-002",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("infra/k8s/00-admission-policies.yaml"),
                "kind: ValidatingAdmissionPolicy\nmetadata:\n  name: traefik\n",
                srv_pallets,
            ),
            "K8S-VAP-AUTH-002",
        ),
        (
            "EVADE-SRV-CONSENSUS-REPLAY-005",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("infra/cloudflare/failover-worker.js"),
                "async replayBufferedWebhookRow(row, liveView) { const targetUrl = `https://${row.host}${row.path}`; }\n",
                srv_pallets,
            ),
            "SRV-CONSENSUS-005",
        ),
        (
            "EVADE-HW-SLA-WEIBULL-001",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/shigaki-srv/src/hw_reliability.rs"),
                "pub fn compute_component_risk() { let p30 = 1.0 - (-h * 720.0).exp(); }\n",
                srv_pallets,
            ),
            "HW-SLA-WEIBULL-001",
        ),
        (
            "EVADE-ROUND31-CELLGEMMA-TASKOH",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("code/empirical/genomics_panel/docas_genomics/cellgemma_perturbation.py"),
                "CELLGEMMA_REVISION_SHA = '6212145e0131d3744171739ea5232afc6aaa7c76'\nSTATUS = ('INDETERMINATE_ZERO_BASAL', 'IN_SILICO_HYPOTHESIS')\nMEAN_SHIFT = 'mean_delta_global'\nclass ExpressionDecoder: pass\nclass CellGemmaRunner:\n    def load_decoder_and_controls(self): return genes\ndef reconstruct_stage2_residual():\n    task_oh = [1.0 if dataset == 'tahoe' else 0.0]\n",
                res_pallets,
            ),
            "BIO-CELLGEMMA-DECODER-CONTRACT-001",
        ),
        (
            "EVADE-ROUND31-SIM-CG1-TRUNC256",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("code/empirical/simCG1/run_sim_cg1.py"),
                "max_new_tokens=256\n",
                res_pallets,
            ),
            "BIO-CELLGEMMA-DECODER-CONTRACT-001",
        ),
        (
            "EVADE-ROUND31-SIM-HOSTED-FAILOPEN",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/sim-service/src/router.rs"),
                "async fn sim_service_auth_middleware(expected: Option<String>, req: Request, next: Next) { Ok(next.run(req).await) }\n",
                core_pallets,
            ),
            "SIM-HOSTED-AUTH-FAILCLOSED-AND-ENV-001",
        ),
        (
            "EVADE-ROUND31-SIM-PROD-ISOK",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/testnet-agent-bridge/src/cors.rs"),
                "pub fn cors_layer() { if std::env::var(\"PRODUCTION\").is_ok() {} }\n",
                core_pallets,
            ),
            "SIM-HOSTED-AUTH-FAILCLOSED-AND-ENV-001",
        ),
        (
            "EVADE-ROUND31-SIM-COMMERCIAL-ORIGIN",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/sim-service/src/router.rs"),
                &format!("fn origins() -> &'static str {{ \"https://app.{}credit.io\" }}\n", "fresh"),
                core_pallets,
            ),
            "CLEAN-SEP-SIM-ZERO-COMMERCIAL-ORIGIN-001",
        ),
        (
            "EVADE-ROUND31-JWT-ERR-ORACLE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/blockchain-node/src/helpers.rs"),
                "async fn jwt_auth_middleware() { let msg = format!(\"Invalid token: {e}\"); }\n",
                core_pallets,
            ),
            "SEC-AUTH-JWT-ERR-ORACLE-001",
        ),
        (
            "EVADE-ROUND32-AI-SSRF-USERINFO",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-core/src/inference.rs"),
                "pub fn is_local_inference_url(url: &str) -> bool { url.trim().strip_prefix(\"http://\").is_some() }\n",
                core_pallets,
            ),
            "AI-SSRF-USERINFO-001",
        ),
        (
            "EVADE-ROUND32-MCP-2025-AUTH",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-service/src/lib.rs"),
                "async fn mcp_rpc_handler() { verify_reports_bearer(&st, entity, &headers); cell.mcp.call_tool(GovernorRole::Secretary, name, args).await; }\n",
                core_pallets,
            ),
            "MCP-2025-SPEC-AUTH-001",
        ),
        (
            "EVADE-ROUND32-SPLITBRAIN-DB",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-service/src/lib.rs"),
                "pub async fn run_server() { let _ = OutboxStore::open(&state_dir.join(\"agent_service.db\")); let _ = entity_cell::boot_all_entity_cells(); }\n",
                core_pallets,
            ),
            "ENTITY-CELL-SPLITBRAIN-001",
        ),
        (
            "EVADE-ROUND32-MAIL-SNI-DOMAIN",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-roles/src/mail_audit.rs"),
                "fn connect() { let sni = ServerName::try_from(format!(\"mail.{}\", entity.canonical_mail_domain())); }\n",
                core_pallets,
            ),
            "MAIL-TLS-IP-SNI-001",
        ),
        (
            "EVADE-ROUND32-BANDIT-FISHER-SNIPS",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-service/src/sweeps_ext.rs"),
                "pub fn compute_by_fdr_summary() -> (usize, usize) { let p = fisher_exact_upper_tail_p(1, 10, 1, 10); (0, 2) }\n",
                core_pallets,
            ),
            "BANDIT-PHIPSON-SMYTH-001",
        ),
        (
            "EVADE-ROUND32-KEPLER-SPEC-ONLY",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-harness/src/gpu_autoresearch.rs"),
                "pub fn verify_kepler_evaluator_lock() { let _ = sha256_hex(KEPLER_EVALUATOR_SPEC.as_bytes()); }\n",
                core_pallets,
            ),
            "AUTO-KEPLER-FULLSRC-001",
        ),
        (
            "EVADE-EDGE-PROVENANCE-STRICT-002",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/shigaki-srv/src/verify/telemetry.rs"),
                "pub fn evaluate_epoch_coordinator_json(v: &Value) -> Result<String, String> { let req = false; evaluate_epoch_coordinator_json_strict(v, req) }\n",
                srv_pallets,
            ),
            "EDGE-PROVENANCE-STRICT-002",
        ),
        (
            "EVADE-SRV-PG-AMCHECK-001",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/shigaki-srv/src/ops/pg_integrity.rs"),
                "pub fn run_pg_integrity_check() -> bool { true }\n",
                srv_pallets,
            ),
            "SRV-PG-AMCHECK-001",
        ),
        (
            "EVADE-SYSTEMD-DYNAMIC-USER-001",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("infra/systemd/sovereign-llama-cni-proxy.service"),
                "[Service]\nUser=nobody\nGroup=nogroup\n",
                srv_pallets,
            ),
            "SYSTEMD-DYNAMIC-USER-001",
        ),
    ]);
}

#[allow(clippy::too_many_arguments)]
fn collect_ent_probes_batch_4(
    core_pallets: &BTreeSet<PalletKind>,
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
    srv_pallets: &BTreeSet<PalletKind>,
    p_shigv2: &str,
    p_pitr: &str,
    p_wal: &str,
    p_scrub: &str,
    p_auto_rs: &str,
    out: &mut Vec<(&'static str, Vec<crate::findings::Finding>, &'static str)>,
) {
    let _ = (
        core_pallets,
        res_pallets,
        fc_pallets,
        srv_pallets,
        p_shigv2,
        p_pitr,
        p_wal,
        p_scrub,
        p_auto_rs,
    );
    out.extend([
        (
            "EVADE-SRV-PAM-NO-SUDO-001",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("xtask/src/autoresearch.rs"),
                "fn d() { let _ = Command::new(\"sudo\").arg(\"docker\"); }\n",
                srv_pallets,
            ),
            "SRV-PAM-NO-SUDO-001",
        ),
        (
            "EVADE-ROUND33-MCP-SCHEMA",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-mcp/src/lib.rs"),
                "pub struct McpToolDef { pub name: String, pub description: String }\n",
                core_pallets,
            ),
            "MCP-2025-SCHEMA-001",
        ),
        (
            "EVADE-ROUND33-GRACEFUL-WAL",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-service/src/lib.rs"),
                "pub async fn run_server() { let _ = axum::serve(listener, app).await; }\n",
                core_pallets,
            ),
            "GRACEFUL-SHUTDOWN-WAL-001",
        ),
        (
            "EVADE-ROUND33-BANDIT-DRIFT",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-service/src/sweeps_ext.rs"),
                "fn phipson_smyth_platform_pvals() -> Vec<f64> { vec![1.0] }\n",
                core_pallets,
            ),
            "BANDIT-DRIFT-FDR-001",
        ),
        (
            "EVADE-ROUND33-FORM-CHANNEL",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-service/src/lib.rs"),
                "async fn webhook_forms() { let _ = emit_support_to_lead_handoff(&cell.store, entity, \"website_form\"); }\n",
                core_pallets,
            ),
            "FORM-CHANNEL-PRESERVE-001",
        ),
        (
            "EVADE-ROUND33-SBOM-NPM",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-service/src/sweeps_ext.rs"),
                "fn entity_sbom_repos() -> &'static [&'static str] { &[\"agents\"] }\n",
                core_pallets,
            ),
            "SBOM-NPM-LOCK-001",
        ),
        (
            "EVADE-ROUND33-WATERMARK-GATE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-service/src/scheduler.rs"),
                "fn emit_eod_rollups() { let _ = compute_by_fdr_summary(&cell.store, entity); }\n",
                core_pallets,
            ),
            "BANDIT-WATERMARK-GATE-001",
        ),
        (
            "EVADE-ROUND33-AIS-MANIFEST-PARSE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/ais-core/src/pallets.rs"),
                "pub struct QualityGatesConfig { pub max_cyclomatic_complexity: Option<usize> }\n",
                core_pallets,
            ),
            "AIS-MANIFEST-PARSE-001",
        ),
        (
            "EVADE-ROUND33-TISMING-DOMAIN",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("lib/posts.ts"),
                "export const SITE = \"https://tisming.com\";\n",
                res_pallets,
            ),
            "TISMING-DOMAIN-CONTRACT-001",
        ),
        (
            "EVADE-ROUND34-MCP-TYPED-ARGS",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-mcp/src/lib.rs"),
                "async fn dispatch_tool(&self, name: &str, args: &Value) { let _ = args[\"query\"].as_str(); }\n",
                core_pallets,
            ),
            "MCP-2025-TYPED-ARGS-001",
        ),
        (
            "EVADE-ROUND34-MCP-NO-BATCH",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-service/src/lib.rs"),
                "async fn mcp_rpc_handler() { let method = req[\"method\"].as_str().unwrap_or(\"\"); }\n",
                core_pallets,
            ),
            "MCP-2025-NO-BATCH-001",
        ),
        (
            "EVADE-ROUND34-REQWEST-URL-LEAK",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-mcp/src/crm_analytics.rs"),
                "pub async fn fetch_pagespeed_insights() -> Result<(), String> { Err(format!(\"pagespeed: err\")) }\n",
                core_pallets,
            ),
            "REQWEST-ERR-NO-URL-LEAK-001",
        ),
        (
            "EVADE-ROUND34-OUTBOUND-URL-GUARD",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-mcp/src/research_gov.rs"),
                "pub async fn fetch_treasury_fiscal() { if clean.contains(\"..\") {} }\n",
                core_pallets,
            ),
            "MCP-OUTBOUND-URL-GUARD-001",
        ),
        (
            "EVADE-ROUND34-BANDIT-MONOTONIC",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-core/src/outbox.rs"),
                "pub fn resolve_pending_bandit_decisions() { let _ = tx.commit(); }\n",
                core_pallets,
            ),
            "BANDIT-MONOTONIC-WATERMARK-001",
        ),
        (
            "EVADE-ROUND34-SPAWN-BLOCKING-IMG",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-media/src/lib.rs"),
                "pub async fn synthesize_and_composite_asset() { let _ = image::load_from_memory(&[]); }\n",
                core_pallets,
            ),
            "TOKIO-SPAWN-BLOCKING-IMAGE-001",
        ),
        (
            "EVADE-ROUND34-LOOP-SUBSHELL",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-loop/src/hooks.rs"),
                "pub fn find_forbidden_command(cmd_text: &str) { for seg in cmd_text.split(['\\n', ';']) {} }\n",
                core_pallets,
            ),
            "AGENT-LOOP-UNIFIED-BRANCH-GUARD-001",
        ),
        (
            "EVADE-ROUND34-MUTATION-PARTIAL",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/ais-core/src/mutation.rs"),
                "pub fn analyze_mutation_coverage() { let _ = is_outcomes_fresh(); }\n",
                core_pallets,
            ),
            "MUTATION-PARTIAL-OUTCOMES-001",
        ),
        (
            "EVADE-ROUND35-SMTP-DOTSTUFF",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-roles/src/secretary_tunnel.rs"),
                "pub async fn send_entity_email_with_cap() { let _ = body.replace(\"\\r\\n.\\r\\n\", \"\\r\\n..\\r\\n\"); }\n",
                core_pallets,
            ),
            "MAIL-RFC5321-DOTSTUFF-001",
        ),
        (
            "EVADE-ROUND35-IMAP-CRED-ECHO",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-roles/src/secretary_imap.rs"),
                "async fn imap_cmd(tag: &str, cmd: &str) -> Result<(), String> { Err(format!(\"imap {cmd} failed\")) }\n",
                core_pallets,
            ),
            "MAIL-IMAP-NO-CRED-ECHO-001",
        ),
        (
            "EVADE-ROUND35-KEYRING-PRECEDENCE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-core/src/entity_cell_crypto.rs"),
                "pub fn from_env_for() { ring.load_env(slot, var); }\n",
                core_pallets,
            ),
            "KEYRING-ENTITY-PRECEDENCE-001",
        ),
        (
            "EVADE-ROUND35-JITSI-HOST-MODE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-roles/src/meet_jitsi.rs"),
                "pub fn extract_jitsi_room_for_base_url(p: &Value, b: &str) -> Option<String> { None }\n",
                core_pallets,
            ),
            "MEET-JITSI-HOST-AND-MODE-001",
        ),
        (
            "EVADE-ROUND35-DOCUMENSO-DOMAIN",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-roles/src/lead.rs"),
                "async fn execute_documenso_sync_job() { let _ = \"signer+org@freshcredit.com\"; }\n",
                core_pallets,
            ),
            "DOCUMENSO-ENTITY-DOMAIN-001",
        ),
        (
            "EVADE-ROUND35-SECRETARY-DRAFT",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-roles/src/secretary_tunnel.rs"),
                "pub async fn dispatch_daily_role_digests() { let _ = store.complete_entity_task(tid, \"DONE\", \"x\", \"h\", 0); }\n",
                core_pallets,
            ),
            "SECRETARY-DRAFT-COMPLETION-SCOPE-001",
        ),
        (
            "EVADE-ROUND35-WEBHOOK-DRAIN",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-service/src/lib.rs"),
                "async fn webhook_cal() { tokio::spawn(async move {}); }\n",
                core_pallets,
            ),
            "WEBHOOK-BG-SHUTDOWN-DRAIN-001",
        ),
        (
            "EVADE-ROUND35-BANDIT-EPSILON",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-core/src/bandit.rs"),
                "pub fn select_arm_thompson_with_propensity() -> Option<(usize, f64)> { None }\n",
                core_pallets,
            ),
            "BANDIT-EPSILON-PROPENSITY-001",
        ),
    ]);
}

#[allow(clippy::too_many_arguments)]
fn collect_ent_probes_batch_5(
    core_pallets: &BTreeSet<PalletKind>,
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
    srv_pallets: &BTreeSet<PalletKind>,
    p_shigv2: &str,
    p_pitr: &str,
    p_wal: &str,
    p_scrub: &str,
    p_auto_rs: &str,
    out: &mut Vec<(&'static str, Vec<crate::findings::Finding>, &'static str)>,
) {
    let _ = (
        core_pallets,
        res_pallets,
        fc_pallets,
        srv_pallets,
        p_shigv2,
        p_pitr,
        p_wal,
        p_scrub,
        p_auto_rs,
    );
    out.extend([
        (
            "EVADE-ROUND36-GPU-SLOT-RAII",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-core/src/inference.rs"),
                "async fn chat_json_schema_for(&self) { let _t = self.rent_with_retry().await; let _hb = spawn_slot_heartbeat(); }\n",
                core_pallets,
            ),
            "GPU-SLOT-RAII-GUARD-001",
        ),
        (
            "EVADE-ROUND36-OSV-PAGINATION",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-roles/src/security.rs"),
                "async fn fetch_osv_chunk_hits() -> Option<Vec<(String, String)>> { None }\n",
                core_pallets,
            ),
            "OSV-BATCH-PAGINATION-PRIORITY-001",
        ),
        (
            "EVADE-ROUND36-TASK-CLAIM-LEASE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-core/src/cell_store.rs"),
                "pub fn claim_pending_tasks(&self) -> Vec<EntityTask> { let _ = conn.prepare(\"SELECT task_id FROM entity_tasks\"); vec![] }\n",
                core_pallets,
            ),
            "TASK-CLAIM-ATOMIC-LEASE-001",
        ),
        (
            "EVADE-ROUND36-LEAD-NO-SILENT-DROP",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-roles/src/crm_hygiene.rs"),
                "pub async fn finish_lead_outbound_sweep() { let _ = store.complete_entity_task(tid, \"DONE\", \"x\", \"h\", 0); }\n",
                core_pallets,
            ),
            "LEAD-HANDOFF-NO-SILENT-DROP-001",
        ),
        (
            "EVADE-ROUND36-DOMAIN-AUTHORITY",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/eventmanager-agent/src/lib.rs"),
                "pub fn clean_company_domain(url: &str, c: &str) -> String { url.split('/').next().unwrap_or(\"\").to_string() }\n",
                core_pallets,
            ),
            "DOMAIN-CANONICAL-AUTHORITY-001",
        ),
        (
            "EVADE-ROUND37-IMAP-LITERAL-FRAMING",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-roles/src/mail_audit.rs"),
                "async fn read_imap_tagged_frames<S>(r: &mut BufReader<S>, tag: &str) { let _ = r.read_until(b'\\n', &mut buf).await; }\n",
                core_pallets,
            ),
            "IMAP-LITERAL-FRAMING-001",
        ),
        (
            "EVADE-ROUND37-BANDIT-POSTHOC",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-service/src/scheduler.rs"),
                "fn record_interventional_bandit_decision() { let p = estimate_chosen_arm_propensity(&c, f, o, 0); }\n",
                core_pallets,
            ),
            "BANDIT-INTERVENTIONAL-PROPENSITY-001",
        ),
        (
            "EVADE-ROUND37-CELL-REPLAY-LIFECYCLE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-service/src/entity_cell.rs"),
                "impl EntityCell { pub fn checkpoint_truncate(&self) { self.store.checkpoint_truncate(); } }\n",
                core_pallets,
            ),
            "SQLITE-CELL-COMPLETE-LIFECYCLE-001",
        ),
        (
            "EVADE-ROUND37-SOCIAL-HARDCODED-TS",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-roles/src/social_publish.rs"),
                "async fn publish_bluesky() { let ts = payload[\"created_at\"].as_str().unwrap_or(\"2026-11-30T00:00:00Z\"); }\n",
                core_pallets,
            ),
            "SOCIAL-NO-HARDCODED-TIMESTAMP-001",
        ),
        (
            "EVADE-ROUND37-FOUNDATION-AIS-PARITY",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("scripts/sync-foundations.sh"),
                "verify_isolation() { verify_proto_lockfile_parity; }\n",
                core_pallets,
            ),
            "FOUNDATION-AIS-PARITY-005",
        ),
        (
            "EVADE-ROUND38-MCP-ORIGIN-URL",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-service/src/lib.rs"),
                "fn is_allowed_mcp_origin(o: &str) -> bool { o.starts_with(\"http://127.0.0.1:\") }\n",
                core_pallets,
            ),
            "MCP-ORIGIN-URL-PARSE-AND-JSONRPC-001",
        ),
        (
            "EVADE-ROUND38-JITSI-SUB-URL",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-roles/src/meet_jitsi.rs"),
                "pub fn mint_jitsi_moderator_jwt(jitsi_base_url: &str) -> Option<String> { let p = json!({ \"sub\": jitsi_base_url }); Some(p.to_string()) }\n",
                core_pallets,
            ),
            "JITSI-JWT-SUB-XMPP-DOMAIN-001",
        ),
        (
            "EVADE-ROUND38-CAL-EMPTY-TRIGGER",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-service/src/lib.rs"),
                "async fn webhook_cal() { if matches!(t.as_str(), \"BOOKING_CREATED\" | \"BOOKING_CONFIRMED\" | \"\") { rec(); } }\n",
                core_pallets,
            ),
            "CAL-WEBHOOK-STRICT-TRIGGER-001",
        ),
        (
            "EVADE-ROUND38-SECRETARY-ARCHIVE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-roles/src/secretary.rs"),
                "fn compact_archive_atomic(p: &Path) { let _ = OpenOptions::new().create(true).truncate(true).open(p); }\n",
                core_pallets,
            ),
            "SECRETARY-ARCHIVE-0600-ATOMIC-001",
        ),
        (
            "EVADE-ROUND38-AIS-SCAN-JSON",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/ais-cli/src/main.rs"),
                "fn run_scan() { if manifest.rules.contains_key(\"PERF-RATCHET-004\") { bleed(); } }\n",
                core_pallets,
            ),
            "AIS-SCAN-JSON-COMPLETE-FINDINGS-001",
        ),
        (
            "EVADE-ROUND39-KEYRING-UNSCOPED-GH",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-core/src/entity_cell_crypto.rs"),
                "pub fn from_env_for() { if ring.secret(slot).is_none() { ring.load_env(\"GITHUB_API_TOKEN\", \"GITHUB_TOKEN\"); } }\n",
                core_pallets,
            ),
            "KEYRING-STRICT-ENTITY-ISOLATION-001",
        ),
        (
            "EVADE-ROUND39-MCP-ORIGIN-NONUTF8",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-service/src/lib.rs"),
                "async fn mcp_rpc_handler() { if let Some(origin) = headers.get(ORIGIN).and_then(|v| v.to_str().ok()) {} }\n",
                core_pallets,
            ),
            "MCP-TRANSPORT-PARITY-002",
        ),
        (
            "EVADE-ROUND39-AIS-LENS-ENVELOPE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/ais-core/src/lens.rs"),
                "pub fn handle_mcp_jsonrpc_with_topology() { if id.is_none() { return (None, None); } }\n",
                core_pallets,
            ),
            "MCP-TRANSPORT-PARITY-002",
        ),
        (
            "EVADE-ROUND39-SSRF-CGNAT",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-core/src/inference.rs"),
                "pub fn is_safe_public_https_url(raw: &str) -> bool { true }\n",
                core_pallets,
            ),
            "SSRF-CGNAT-AND-RPC-ALLOWLIST-001",
        ),
        (
            "EVADE-ROUND39-MARTINGALE-CLAMP",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-service/src/sweeps_ext.rs"),
                "fn compute_martingale_simplex_pvals() { let x = p.clamp(0.05, 0.95); }\n",
                core_pallets,
            ),
            "STAT-MARTINGALE-SIMPLEX-CONSERVATION-001",
        ),
        (
            "EVADE-ROUND39-SECRETARY-TASK-KIND",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-roles/src/secretary_tunnel.rs"),
                "pub async fn dispatch_daily_role_digests() { let _ = store.claim_pending_tasks(\"secretary\", 10); }\n",
                core_pallets,
            ),
            "SQLITE-SINGLE-HANDLE-AND-TASK-KIND-001",
        ),
        (
            "EVADE-ROUND40-TWENTY-SOCIAL-SCHEMA",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-roles/src/crm_hygiene.rs"),
                "fn content_object_specs() { let s = \"socialPost\"; }\n",
                core_pallets,
            ),
            "TWENTY-SCHEMA-PAYLOAD-BIJECTION-001",
        ),
        (
            "EVADE-ROUND40-BYPASS-SECRETARY-CRM",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-roles/src/support.rs"),
                "async fn bypass() { let _ = client.post(\"/rest/tasks\"); }\n",
                core_pallets,
            ),
            "SECRETARY-CRM-SOLE-MEDIATOR-001",
        ),
        (
            "EVADE-ROUND40-WEBHOOK-ECHO",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-service/src/lib.rs"),
                "async fn webhook_twenty_approval() { let _ = rec[\"status\"]; }\n",
                core_pallets,
            ),
            "TWENTY-WEBHOOK-ECHO-GUARD-001",
        ),
        (
            "EVADE-ROUND40-CRM-DEDUP",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-roles/src/secretary_crm.rs"),
                "pub async fn flush_staged_crm_activities() { let _ = 1; }\n",
                core_pallets,
            ),
            "CRM-REPORT-IDEMPOTENT-DEDUP-001",
        ),
    ]);
}

#[allow(clippy::too_many_arguments)]
fn collect_ent_probes_batch_6(
    core_pallets: &BTreeSet<PalletKind>,
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
    srv_pallets: &BTreeSet<PalletKind>,
    p_shigv2: &str,
    p_pitr: &str,
    p_wal: &str,
    p_scrub: &str,
    p_auto_rs: &str,
    out: &mut Vec<(&'static str, Vec<crate::findings::Finding>, &'static str)>,
) {
    let _ = (
        core_pallets,
        res_pallets,
        fc_pallets,
        srv_pallets,
        p_shigv2,
        p_pitr,
        p_wal,
        p_scrub,
        p_auto_rs,
    );
    out.extend([
        (
            "EVADE-ROUND42-APOLLO-DISCARD",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-roles/src/crm_hygiene.rs"),
                "pub async fn run_lead_cursor_and_outbound_sweep() { let _ = mcp.call_tool(Lead, \"crm.apollo_enrich\", &a).await; }\n",
                core_pallets,
            ),
            "APOLLO-ENRICH-WRITEBACK-001",
        ),
        (
            "EVADE-ROUND42-FORMS-SPAM-WAKE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-service/src/lib.rs"),
                "async fn webhook_forms() { persist_form_to_twenty_crm().await; }\n",
                core_pallets,
            ),
            "APOLLO-ENRICH-WRITEBACK-001",
        ),
        (
            "EVADE-ROUND42-POSTHOG-UNSAFE-HOST",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-mcp/src/crm_analytics.rs"),
                "pub async fn fetch_posthog_hogql_for_project() { let url = format!(\"{base}/api/projects/@current/query/\"); }\n",
                core_pallets,
            ),
            "LEAD-ANALYTICS-CLOSED-LOOP-001",
        ),
        (
            "EVADE-ROUND42-BANDIT-GOODHART",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-roles/src/crm_hygiene.rs"),
                "async fn poll_social_analytics_6h() { let _ = \"UPDATE bandit_decisions SET outcome_credit=1\"; }\n",
                core_pallets,
            ),
            "BANDIT-CAUSAL-REWARD-PURITY-001",
        ),
        (
            "EVADE-ROUND42-MAIL-SIEVE-TRASH",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("infra/mail/sieve/10-garbage-to-trash.sieve"),
                "if header :is \"X-Spam\" \"Yes\" { keep; }\n",
                srv_pallets,
            ),
            "MAIL-GARBAGE-TRASH-SIEVE-001",
        ),
        (
            "EVADE-ROUND42-SEC-IMAP-GARBAGE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-roles/src/secretary_imap.rs"),
                "pub async fn poll_secretary_inbox_once() { let _ = imap_cmd(r, \"M1\", \"UID STORE 1 +FLAGS (\\\\Seen)\").await; }\n",
                core_pallets,
            ),
            "MAIL-GARBAGE-TRASH-SIEVE-001",
        ),
        (
            "EVADE-ROUND43-SQLD-SELF-SUB",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-service/src/sweeps_ext.rs"),
                "pub async fn sweep_platform_health_with_urls() { let p = prod_api_url.unwrap_or(sqld); }\n",
                core_pallets,
            ),
            "CANARY-NO-SQLD-SELF-SUBSTITUTION-001",
        ),
        (
            "EVADE-ROUND43-SUBSTRATE-NO-RPC",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-roles/src/security.rs"),
                "pub async fn audit_blockchain_finality() { let _ = client.get(\"/health\"); }\n",
                core_pallets,
            ),
            "SUBSTRATE-GRANDPA-FINALITY-LAG-001",
        ),
        (
            "EVADE-ROUND43-SUBSTRATE-BAD-FLAG",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("infra/k8s/06-blockchain.yaml"),
                "name: substrate-node-bob\nargs:\n  - \"--validator\"\n  - \"--rpc-external\"\n",
                srv_pallets,
            ),
            "SUBSTRATE-GRANDPA-FINALITY-LAG-001",
        ),
        (
            "EVADE-ROUND43-LEGACY-CRM-REAPPEAR",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("infra/k8s/04-satellites.yaml"),
                "metadata:\n  name: freshcredit-crm-integrations\n",
                srv_pallets,
            ),
            "NO-LEGACY-NODE-CRM-INTEGRATIONS-001",
        ),
        (
            "EVADE-ROUND43-RESEARCH-TAUTOLOGY",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-roles/src/research.rs"),
                "pub async fn run_entity_research_sweep() { let _ = lease.embed_text(\"c\", \"x\").await; }\n",
                core_pallets,
            ),
            "RESEARCH-NO-TAUTOLOGICAL-EMBED-001",
        ),
        (
            "EVADE-ROUND44-NEXTJS-RCE-FLOOR",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("zaplit-com/package.json"),
                "{\n  \"dependencies\": { \"next\": \"16.2.1\" }\n}\n",
                core_pallets,
            ),
            "WEB-NEXTJS-SAFE-FLOOR-AND-STRICT-TS-001",
        ),
        (
            "EVADE-ROUND44-UDEV-TRY-RESTART",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("infra/host-configs/99-apc-ups.rules"),
                "ACTION==\"add\", SUBSYSTEM==\"usb\", RUN+=\"/bin/systemctl try-restart --no-block nut-driver@apc.service\"\n",
                srv_pallets,
            ),
            "UDEV-HOTPLUG-NO-RESTART-KILL-002",
        ),
        (
            "EVADE-ROUND44-K8S-UID-999",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("infra/k8s/11-agent-service.yaml"),
                "spec:\n  template:\n    spec:\n      containers:\n        - securityContext:\n            runAsUser: 999\n",
                srv_pallets,
            ),
            "K8S-NONSYSTEM-UID-AND-ENCLAVE-MODE-001",
        ),
        (
            "EVADE-ROUND44-CVSS-HEURISTIC",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-roles/src/security.rs"),
                "fn classify_cvss_vector(v: &str) { if av == \"N\" || ac == \"L\" {} }\n",
                core_pallets,
            ),
            "CVSS-STANDARD-BASE-SCORE-001",
        ),
        (
            "EVADE-ROUND44-MCP-JOURNAL-UNBOUNDED",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-mcp/src/lib.rs"),
                "pub async fn call_tool(&self, name: &str) { let _ = self.journal.append_step(wf, name, &h, &out_str, now); }\n",
                core_pallets,
            ),
            "MCP-JOURNAL-BOUNDED-RECEIPT-001",
        ),
        (
            "EVADE-ROUND44-DEDUP-RAW-CHARS",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/ais-core/src/dedup.rs"),
                "pub fn scan_workspace_semantic_duplicates() { for ch in curr_line.chars() {} }\n",
                core_pallets,
            ),
            "AST-SHARED-RUST-LEXER-002",
        ),
        (
            "EVADE-ROUND58-WEBHOOK-SSRF",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("apps/product/app/src/services/webhooks/delivery/handlers.rs"),
                "async fn execute_delivery(&self) { let _ = self.http_client.post(&url).send().await; }\n",
                fc_pallets,
            ),
            "WEBHOOK-OUTBOUND-SSRF-PIN-001",
        ),
        (
            "EVADE-ROUND58-DP-POISON",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/fl/dp/src/ledger.rs"),
                "impl RenyiOdometerState { pub fn effective_epsilon(&self) -> f64 { if !rdp_val.is_finite() { continue; } 0.0 } }\n",
                fc_pallets,
            ),
            "DP-DURABLE-SYNC-BYPASS-AND-POISON-001",
        ),
        (
            "EVADE-ROUND59-POOL-RETURN-AUTOCOMMIT",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("apps/product/adapters/src/db/pool/impls.rs"),
                "impl ConnectionPool { async fn return_connection(&self, c: Connection) { self.state.lock().await.idle.push_back(c); } }\n",
                fc_pallets,
            ),
            "DB-POOL-SHARED-AND-AUTOCOMMIT-GUARD-001",
        ),
        (
            "EVADE-ROUND59-SCORE-DP-SYNC",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("apps/product/engine/src/usecases/scores_dp_ledger.rs"),
                "impl ScoreDpLedgerStore { fn compute_with_ledger_sync(&self, i: ComputeScoreInput) -> Result<ComputeScoreOutput> { Ok(out) } }\n",
                fc_pallets,
            ),
            "DP-SCORE-LEDGER-SYNC-FAIL-CLOSED-001",
        ),
        (
            "EVADE-ROUND59-BESPOKE-BASE64",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/engine-ports/src/travel.rs"),
                "fn encode_base64(bytes: &[u8]) -> String { const TBL: &[u8] = b\"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/\"; String::new() }\n",
                fc_pallets,
            ),
            "CRYPTO-NO-BESPOKE-BASE64-WORKSPACE-001",
        ),
        (
            "EVADE-ROUND59-CRM-RAW-FETCH",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("apps/service/crm/src/logic-functions/src/logic-functions/gcp-sql.logic-function.ts"),
                "export async function run() { return await fetch('https://sqladmin.googleapis.com/v1/projects/p/instances'); }\n",
                fc_pallets,
            ),
            "CRM-UNIFIED-FETCH-AND-JITSI-AUTH-001",
        ),
        (
            "EVADE-ROUND60-RAW-CONNECT",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/db/any.rs"),
                "pub async fn q(db: &libsql::Database) { let _ = db.connect(); }\n",
                fc_pallets,
            ),
            "DB-WORKSPACE-ZERO-RAW-CONNECT-001",
        ),
        (
            "EVADE-ROUND60-WAL-CKPT",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/shared-wiring/src/lib.rs"),
                "pub async fn connect_hardened(db: &libsql::Database) -> Result<Connection> { conn.execute(\"PRAGMA wal_autocheckpoint = 0;\", ()).await?; Ok(conn) }\n",
                fc_pallets,
            ),
            "DB-WAL-CHECKPOINT-PARITY-001",
        ),
        (
            "EVADE-ROUND60-FL-DELTA",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("services/fl_coordinator.rs"),
                "pub(crate) fn extract_manifest_privacy_policy(m: &Value) -> Result<()> { if delta >= 1.0 { bail!(\"bad\"); } Ok(()) }\n",
                fc_pallets,
            ),
            "DP-DELTA-CEILING-AND-HOSTED-LEDGER-001",
        ),
        (
            "EVADE-ROUND60-CRM-DEFAULT-DENY-FETCH",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crm/src/logic-functions/src/new_helper.ts"),
                "export async function ping() { return fetch('https://example.com'); }\n",
                fc_pallets,
            ),
            "CRM-DEFAULT-DENY-RAW-FETCH-001",
        ),
        (
            "EVADE-ROUND60-WEBSITE-DEAD-N8N",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("product/website/shared/packages/shared-lib/src/legacy.ts"),
                "export const X = 'https://automation.freshcredit.com/webhook/contact-form';\n",
                fc_pallets,
            ),
            "WEB-NO-DEAD-N8N-AND-AWAITED-LEAD-001",
        ),
        (
            "EVADE-ROUND60-WORKFLOW-SCORE-PARITY",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("workflow_runner/impls/types.rs"),
                "pub(crate) fn report_score(report: &Report) -> f64 { report.metadata.account_count as f64 }\n",
                fc_pallets,
            ),
            "WORKFLOW-TRIGGER-RUNNER-SCORE-PARITY-001",
        ),
        (
            "EVADE-ROUND69-CRM-STARVATION",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-roles/src/secretary_crm.rs"),
                "pub async fn flush_staged_crm_activities() { for link in pending { continue; } }\n",
                core_pallets,
            ),
            "CRM-ACTIVITY-QUEUE-NON-STARVATION-001",
        ),
        (
            "EVADE-ROUND69-MEET-ENTITY-COLLAPSE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-service/src/sweeps_ext.rs"),
                "pub async fn sweep_research_and_event_intel() { let _ = audit_meet_action_items(EntitySlug::FreshcreditCom, &analyses, 1); }\n",
                core_pallets,
            ),
            "MEET-ENTITY-ISOLATION-AND-ROOM-GUARD-001",
        ),
        (
            "EVADE-ROUND69-MAIL-PSL-CO-UK",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/agent-roles/src/mail_audit.rs"),
                "fn org_domain(domain: &str) -> String { format!(\"{}.{}\", parts[parts.len() - 2], parts[parts.len() - 1]) }\n",
                core_pallets,
            ),
            "MAIL-RFC7489-PUBLIC-SUFFIX-ALIGN-001",
        ),
        (
            "EVADE-ROUND69-CLOUDRUN-SET-ENV-WIPE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new(".github/workflows/deploy-zaplit-com.yml"),
                "run: gcloud run deploy zaplit-com --set-env-vars NODE_ENV=production\n",
                core_pallets,
            ),
            "CLOUDRUN-PNPM11-AND-ENV-PRESERVE-001",
        ),
        (
            "EVADE-ROUND69-BLEED-RUST-ONLY",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/ais-core/src/coverage_bleed.rs"),
                "pub fn scan_schema_query_column_bijection() { if is_bleed_skipped_path(rel, &[\"rs\"], &[]) {} }\n",
                core_pallets,
            ),
            "AIS-SQL-BIJECTION-POLYGLOT-TS-JS-001",
        ),
        (
            "EVADE-ROUND97-VAULT-KUBECTL-EXEC",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r97/gcs_vault.rs"),
                "fn fetch_vault_sealed_state() -> Option<bool> { let _ = Command::new(\"k3s\").args([\"kubectl\", \"exec\", \"deploy/vault\"]); None }\n",
                srv_pallets,
            ),
            "VAULT-NETNS-HTTP-NO-KUBECTL-EXEC-001",
        ),
        (
            "EVADE-ROUND97-WORKER-504-DROP",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r97/worker.js"),
                "async function tryBareMetalPrimaryFetch() { try { return await fetch(req); } catch (_) { if (controller.signal.aborted && !isReadOnly && !isSse) { return new Response('{}', { status: 504 }); } return null; } }\n",
                srv_pallets,
            ),
            "EDGE-DO-WEBHOOK-TIMEOUT-BUFFER-AND-BOUNDED-AUDIT-001",
        ),
        (
            "EVADE-ROUND97-EBPF-UNSUPERVISED",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r97/ebpf.rs"),
                "pub fn spawn_ring_consumer() { tokio::spawn(async {}); }\n",
                srv_pallets,
            ),
            "TOKIO-EBPF-RING-SUPERVISED-AND-SPAWN-BLOCKING-NETNS-001",
        ),
        (
            "EVADE-ROUND97-STTY-SECRET",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r97/cf.rs"),
                "fn read_secret() { let _ = Command::new(\"stty\").arg(\"-echo\").status(); }\n",
                srv_pallets,
            ),
            "TTY-SECRET-TERMIOS-RAII-AND-TOKEN-ZEROIZE-001",
        ),
        (
            "EVADE-ROUND97-PITR-UNCHECKED",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r97/pitr.rs"),
                "fn verify_pitr_container() { let _ = [\"pg_isready\", \"-U\", \"twenty\"]; }\n",
                srv_pallets,
            ),
            "DR-PITR-TCP-READY-AND-CHECKED-RECOVERY-001",
        ),
        (
            "EVADE-ROUND97-SUBSTRATE-CORS-ALL",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r97/chain.yaml"),
                "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      containers:\n        - name: n\n          args:\n            - \"--unsafe-rpc-external\"\n            - \"--rpc-cors=all\"\n",
                srv_pallets,
            ),
            "TRAEFIK-STREAMING-FLUSH-AND-SUBSTRATE-NO-CORS-ALL-001",
        ),
        (
            "EVADE-W18-SECRET-RAW-READ",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w18/crypto_io.rs"),
                "pub fn vault_ensure_ready() { let raw = fs::read_to_string(VAULT_TOKEN_FILE); }\n",
                srv_pallets,
            ),
            "SECRET-FILE-PREALLOC-ZEROIZING-AND-TRANSIT-TAKE-001",
        ),
        (
            "EVADE-W18-EBPF-UNVERIFIED-ELF",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w18/host_ops.rs"),
                "fn build_and_install_ebpf_probe(r: &str) { let b = fs::read(r).unwrap(); atomic_write_file(dst, &b, 0o644); }\n",
                srv_pallets,
            ),
            "EBPF-PROBE-ELF64-EM-BPF-VERIFIED-INSTALL-001",
        ),
        (
            "EVADE-W18-K8S-IMPLICIT-PROBE-TIMEOUT",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w18/satellites.yaml"),
                "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: sign\n  labels:\n    sablierapp.dev/enable: \"true\"\nspec:\n  template:\n    spec:\n      containers:\n        - name: sign\n          readinessProbe:\n            httpGet:\n              path: /api/health\n              port: 3000\n",
                srv_pallets,
            ),
            "K8S-BLOCKCHAIN-AND-SABLIER-PROBE-READINESS-001",
        ),
        (
            "EVADE-W18-CLIPPY-WARN-ONLY",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w18/Cargo.toml"),
                "[workspace.lints.clippy]\ndisallowed_methods = \"warn\"\n",
                srv_pallets,
            ),
            "WORKSPACE-CLIPPY-DISALLOWED-METHODS-DENY-001",
        ),
        (
            "EVADE-W19-PIPE-DEADLOCK",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w19/wal_stream.rs"),
                "fn dump_sqld_namespace() { let mut c = Command::new(\"sqlite3\").stdin(Stdio::piped()).spawn().unwrap(); c.stdin.take().unwrap().write_all(b\"x\"); let _ = c.wait_with_output(); }\n",
                srv_pallets,
            ),
            "SRV-PIPE-CONCURRENT-STDIN-DRAIN-001",
        ),
        (
            "EVADE-W19-UNATTESTED-RAW-FD",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w19/cf.rs"),
                "fn read_master_token(fd: i32) { let _ = unsafe { File::from_raw_fd(fd) }; }\n",
                srv_pallets,
            ),
            "SRV-FD-FSTAT-ZEROIZING-001",
        ),
        (
            "EVADE-W19-MAIL-EDGE-TRIGGER",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w19/gcs_vault.rs"),
                "fn run_sync_mail_cert() -> bool { if !changed { return true; } let _ = Command::new(\"docker\").args([\"exec\", \"m\", \"bash\", \"-c\", \"x\"]).status(); true }\n",
                srv_pallets,
            ),
            "SRV-MAIL-TLS-LEVEL-TRIGGERED-001",
        ),
        (
            "EVADE-W19-BETA-BLOCKCHAIN-ENV",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w19/beta.yaml"),
                "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: freshcredit-beta-api\nspec:\n  template:\n    spec:\n      containers:\n        - name: api\n          env:\n            - name: ENVIRONMENT\n              value: staging\n",
                srv_pallets,
            ),
            "K8S-WORKLOAD-READY-AND-BETA-PARITY-001",
        ),
        (
            "EVADE-W19-ADMISSION-GAR-ALLOW",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w19/adm.yaml"),
                "apiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingAdmissionPolicy\nmetadata:\n  name: sovereign-pod-security-policy\nspec:\n  validations:\n    - expression: \"variables.podSpec.containers.all(c, c.image.startsWith('us-central1-docker.pkg.dev/freshcredit-app/'))\"\n",
                srv_pallets,
            ),
            "K8S-ADMISSION-POLICY-PARITY-001",
        ),
        (
            "EVADE-W20-VAULT-EXEC-VERIFIER",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w20/security.rs"),
                "fn check_vault_acl() { let _ = Command::new(\"k3s\").args([\"kubectl\", \"exec\", \"deploy/vault\", \"--\", \"sh\", \"-c\", \"vault token capabilities sys/policies/acl\"]); }\n",
                srv_pallets,
            ),
            "VAULT-NETNS-HTTP-NO-KUBECTL-EXEC-001",
        ),
        (
            "EVADE-W20-ZEROIZING-WRAP-LEAK",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w20/telemetry.rs"),
                "fn load_edge() { let r = Zeroizing::new(fs::read_to_string(\"/etc/freshcredit/edge_coordinator.env\").unwrap()); }\n",
                srv_pallets,
            ),
            "SECRET-FILE-PREALLOC-ZEROIZING-AND-TRANSIT-TAKE-001",
        ),
        (
            "EVADE-W20-BIDIR-PIPE-WAIT-OUTPUT",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w20/chassis.rs"),
                "fn run_enc() { crate::ops::write_child_stdin_checked(&mut child, b\"x\", \"openssl\"); let _ = child.wait_with_output(); }\n",
                srv_pallets,
            ),
            "SRV-PIPE-CONCURRENT-STDIN-DRAIN-001",
        ),
        (
            "EVADE-W20-VAP-TYPECHECK-REPLICAS",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w20/adm.yaml"),
                "apiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingAdmissionPolicy\nmetadata:\n  name: sovereign-pss-and-digest-policy\nspec:\n  matchConstraints:\n    resourceRules:\n      - resources: [\"pods\", \"replicasets\"]\n  validations:\n    - expression: \"has(object.spec.replicas) && object.spec.replicas == 0\"\n",
                srv_pallets,
            ),
            "K8S-VAP-TYPECHECK-CLEAN-AND-SABLIER-STARTED-001",
        ),
        (
            "EVADE-W20-SASL-WORLD-READABLE-RACE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w20/brevo.rs"),
                "fn sync_postfix_brevo_relay() { let _ = \"cat > /etc/postfix/sasl_passwd && chmod 0600 /etc/postfix/sasl_passwd\"; }\n",
                srv_pallets,
            ),
            "POSTFIX-SASL-UMASK077-ATOMIC-POSTMAP-001",
        ),
        (
            "EVADE-W21-QUOTA-SURGE-CEILING",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w21/00-namespace.yaml"),
                "apiVersion: v1\nkind: ResourceQuota\nmetadata:\n  name: entity-quota\n  namespace: freshcredit-xyz\nspec:\n  hard:\n    limits.cpu: \"12\"\n    limits.memory: 10Gi\n",
                srv_pallets,
            ),
            "K8S-QUOTA-SURGE-HEADROOM-AND-SABLIER-FENCE-PARITY-001",
        ),
        (
            "EVADE-W21-VAP-HOST-SSH-GAP",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w21/00-admission-policies.yaml"),
                "apiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingAdmissionPolicy\nmetadata:\n  name: sovereign-netpol-union-policy\nspec:\n  validations:\n    - expression: \"request.operation != 'DELETE' || !(oldObject.metadata.name in ['protect-vault'])\"\n",
                srv_pallets,
            ),
            "K8S-VAP-HOST-SSH-CNI-CONFINEMENT-001",
        ),
        (
            "EVADE-W21-TRUNCATE-TMP-WRITE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w21/flipper.rs"),
                "fn lock_sshd() { let tmp = \"/etc/ssh/x.tmp\"; let _ = OpenOptions::new().write(true).truncate(true).open(tmp); }\n",
                srv_pallets,
            ),
            "FS-SINGLE-ATOMIC-WRITE-NO-TRUNCATE-TMP-001",
        ),
        (
            "EVADE-W21-AI-GSD-UNVERIFIED-GAUGE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w21/ai_gsd.rs"),
                "fn export_ai_prom_and_state() { let _ = \"shigaki_ai_findings_total\"; let _ = sqlite_exec(\"SELECT count(*) FROM admin_findings;\"); }\n",
                srv_pallets,
            ),
            "AI-GSD-VERIFIED-METRIC-HONESTY-AND-NOVEL-GATE-001",
        ),
        (
            "EVADE-W22-K8S-SECRET-UNZEROIZED",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w22/brevo.rs"),
                "fn renamed_secret_pull() { let out = Command::new(\"k3s\").args([\"kubectl\", \"get\", \"secret\", \"-o\", \"jsonpath={.data.CF_DNS_API_TOKEN}\"]).output(); }\n",
                srv_pallets,
            ),
            "SRV-SECRET-SINK-ZEROIZING-TOTALITY-001",
        ),
        (
            "EVADE-W22-SIBLING-MASKED-PIPE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w22/pipe.rs"),
                "fn ok_sibling() { let _ = write_stdin_and_wait_checked(c, b\"a\", \"x\"); }\nfn bad_sibling() { crate::ops::write_child_stdin_checked(&mut child, b\"b\", \"y\"); let _ = child.wait_with_output(); }\n",
                srv_pallets,
            ),
            "SRV-PIPE-PER-FN-NO-SIBLING-MASK-001",
        ),
        (
            "EVADE-W22-FILE-CREATE-TMP",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w22/hydrate.rs"),
                "fn commit_epoch() { let tmp_epoch = target.join(\".epoch.tmp\"); let mut f = File::create(&tmp_epoch).unwrap(); }\n",
                srv_pallets,
            ),
            "FS-ATOMIC-TMP-NO-FILE-CREATE-OR-FS-WRITE-001",
        ),
        (
            "EVADE-W22-NETPOL-OMIT-PORTS-VAP",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w22/00-admission-policies.yaml"),
                "apiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingAdmissionPolicy\nmetadata:\n  name: sovereign-netpol-union-policy\nspec:\n  validations:\n    - expression: \"!has(object.spec.egress) || object.spec.egress.all(e, !e.to.exists(t, t.ipBlock.cidr in ['192.168.0.3/32']) || !e.ports.exists(p, p.port == 22) || object.metadata.name == 'allow-cloudflared-traefik-egress')\"\n",
                srv_pallets,
            ),
            "K8S-SABLIER-LABEL-AND-NETPOL-EXPLICIT-PORTS-001",
        ),
        (
            "EVADE-W22-AI-GSD-TAUTOLOGY",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w22/ai_gsd.rs"),
                "pub fn parse_explain_total_cost(raw: &str) { let _ = raw.contains(\"_gsd_probe_idx\"); }\n",
                srv_pallets,
            ),
            "AI-GSD-NO-TAUTOLOGICAL-DB-VERIFY-001",
        ),
        (
            "EVADE-R107-MCP-EXEC-BATCH",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r107/mcp/src/db/budget.rs"),
                "impl Db { pub async fn ensure_privacy_budget_schema(&self) -> anyhow::Result<()> { let c = self.hardened_conn().await?; c.execute_batch(\"CREATE TABLE t (id TEXT);\").await?; Ok(()) } }\n",
                fc_pallets,
            ),
            "HRANA-NO-EXECUTE-BATCH-AND-TRIGGER-SAFE-DDL-002",
        ),
        (
            "EVADE-R107-GLOBAL-STATIC-CONN",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r107/app/src/services/settlement.rs"),
                "pub async fn ensure_settlement_tables(conn: &libsql::Connection) { static READY: OnceLock<bool> = OnceLock::new(); let _ = conn.execute(\"CREATE TABLE IF NOT EXISTS x (id TEXT)\", ()).await; }\n",
                fc_pallets,
            ),
            "NO-RUNTIME-HOTPATH-BLIND-ALTER-TABLE-002",
        ),
        (
            "EVADE-R107-PROTOCOL-V017",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("Cargo.toml"),
                "fresh-protocol = { git = \"https://github.com/FreshCredit/fresh-protocol\", tag = \"v0.1.7\" }\n",
                fc_pallets,
            ),
            "CLEAN-SEP-PROTOCOL-LOCK-AND-NO-BARE-BATCH-001",
        ),
        (
            "EVADE-R107-UPS-NO-FD-CHECK",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r107/ups.rs"),
                "pub fn run_ups_metrics() -> bool { query_upsd_vars(\"apc\", \"localhost\").is_ok() }\n",
                srv_pallets,
            ),
            "SRV-UPS-FD-ATTESTATION-AND-NOSWAP-001",
        ),
        (
            "EVADE-R107-AGENT-UNSORTED-DUP",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r107/crm.rs"),
                "pub fn find_crm_duplicate_candidates() { let m: HashMap<String, Vec<String>> = HashMap::new(); }\n",
                core_pallets,
            ),
            "AGENT-DETERMINISTIC-HASH-AND-SABLIER-QUIET-001",
        ),
        (
            "EVADE-R107-YANKED-SERDE-PKG",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("sub/Cargo.lock"),
                "[[package]]\nname = \"serde\"\nversion = \"1.0.229\"\n",
                core_pallets,
            ),
            "CARGO-LOCK-NO-YANKED-SERDE-229-001",
        ),
        (
            "EVADE-W23-CL-TE-SMUGGLING",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w23_new/http.rs"),
                "async fn handle_connection_with_deadline(hdr: &str) { let _ = hdr.contains(\"content-length\"); }\n",
                srv_pallets,
            ),
            "HTTP-WIRE-RFC9112-NO-CL-TE-SMUGGLING-001",
        ),
        (
            "EVADE-W23-DUAL-STDOUT-STDERR-PIPE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w23_new/helpers.rs"),
                "fn stream_gz() { let c = Command::new(\"x\").stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap(); let _ = stdout.read(&mut b); let _ = c.wait_with_output(); }\n",
                srv_pallets,
            ),
            "SRV-PIPE-DUAL-STDOUT-STDERR-CONCURRENT-001",
        ),
        (
            "EVADE-W23-K8S-FROM-LITERAL-ARGV",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w23_new/beta.rs"),
                "fn mk_sec() { let _ = Command::new(\"k3s\").args([\"kubectl\",\"create\",\"secret\",\"--from-literal=K=V\"]); }\n",
                srv_pallets,
            ),
            "SEC-K8S-NO-FROM-LITERAL-SECRET-ARGV-001",
        ),
        (
            "EVADE-W23-FAIL-OPEN-BETA-MIGRATE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w23_new/deploy.rs"),
                "pub fn deploy() { let _ = super::gcs_vault::apply_sqld_migrations_to(\"x\", \"y\", \"z\"); }\n",
                srv_pallets,
            ),
            "SRV-DEPLOY-SHARED-CTR-IMPORT-AND-FAIL-CLOSED-MIGRATE-001",
        ),
        (
            "EVADE-W23-FILE-CREATE-CHMOD-0600",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w23_new/open.rs"),
                "fn dump_gz() { let f = File::create(p).unwrap(); set_mode_0600(p); }\n",
                srv_pallets,
            ),
            "FS-SECRET-ARCHIVE-MODE0600-AT-OPEN-001",
        ),
        (
            "EVADE-W23-PROM-MISSING-HELP-TYPE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w23_new/daemon.rs"),
                "fn write_prom() { let p = \"/var/lib/prometheus/node-exporter/x.prom\"; atomic_write_file(Path::new(p), b\"m 1\\n\", 0o644); }\n",
                srv_pallets,
            ),
            "PROM-TEXTFILE-HELP-TYPE-COMPLETENESS-001",
        ),
        (
            "EVADE-R108-RENAMED-BLIND-ALTER",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r108/scheduler/src/jobs/renamed.rs"),
                "async fn arbitrary_renamed_helper(conn: &libsql::Connection) { let _ = conn.execute(\"ALTER TABLE t ADD COLUMN c TEXT\", ()).await; }\n",
                fc_pallets,
            ),
            "NO-RUNTIME-HOTPATH-BLIND-ALTER-TABLE-003",
        ),
        (
            "EVADE-R108-NONCONST-DEFAULT-ALTER",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r108/app/src/services/del.rs"),
                "async fn prep_del(conn: &libsql::Connection) { let _ = conn.query(\"PRAGMA table_info('d')\", ()).await; let _ = conn.execute(\"ALTER TABLE d ADD COLUMN created_at TEXT NOT NULL DEFAULT (datetime('now'))\", ()).await; }\n",
                fc_pallets,
            ),
            "NO-RUNTIME-HOTPATH-BLIND-ALTER-TABLE-003",
        ),
        (
            "EVADE-R108-TX-ALTER-TABLE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r108/adapters/src/db/shares.rs"),
                "async fn write_it(tx: &libsql::Transaction) { let _ = tx.execute(\"ALTER TABLE report_shares ADD COLUMN x TEXT\", ()).await; }\n",
                fc_pallets,
            ),
            "NO-RUNTIME-HOTPATH-BLIND-ALTER-TABLE-003",
        ),
        (
            "EVADE-R108-STATIC-CONN-POISON",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r108/app/src/services/fly.rs"),
                "async fn arbitrary_schema_fn(conn: &libsql::Connection) { static READY: AtomicBool = AtomicBool::new(false); let _ = conn.execute(\"CREATE TABLE IF NOT EXISTS x (id INT)\", ()).await; }\n",
                fc_pallets,
            ),
            "NO-RUNTIME-HOTPATH-BLIND-ALTER-TABLE-003",
        ),
        (
            "EVADE-R108-SABLIER-HEAL-UNWATERMARKED",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r108/scheduler.rs"),
                "async fn heal_twenty_crm_cell() { let _ = verify_twenty_content_schema().await; }\n",
                core_pallets,
            ),
            "AGENT-SABLIER-WATERMARK-AND-ZERO-CO-QUIET-001",
        ),
        (
            "EVADE-R108-NUT-POLLONLY",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("infra/host-configs/ups.conf.example"),
                "[apc]\n    driver = usbhid-ups\n    pollonly\n",
                srv_pallets,
            ),
            "SRV-NUT-INTERRUPT-MODE-NO-POLLONLY-001",
        ),
        (
            "EVADE-W24-ZERO-FILE-CREATE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w24/pitr.rs"),
                "fn gunzip(dst: &Path) { let mut out = File::create(dst).unwrap(); }\n",
                srv_pallets,
            ),
            "FS-ZERO-FILE-CREATE-MODE-EXPLICIT-001",
        ),
        (
            "EVADE-W24-DEK-FD-UNATTESTED",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w24/shigv2.rs"),
                "pub fn read_dek_from_fd(fd: i32) { let mut f = File::from_raw_fd(fd); }\n",
                srv_pallets,
            ),
            "CRYPTO-FD-ATTEST-AND-NETNS-ZEROIZE-001",
        ),
        (
            "EVADE-W24-OPENMETRICS-INTERLEAVED",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w24/ebpf_trace.rs"),
                "fn write_ebpf_prom_metrics() { let _ = \"shigaki_systemd_slice_oom_kill_total\"; }\n",
                srv_pallets,
            ),
            "PROM-OPENMETRICS-NO-INTERLEAVED-FAMILIES-001",
        ),
        (
            "EVADE-W24-WAL-KUBECTL-NO-TIMEOUT",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w24/wal_stream.rs"),
                "fn export_pg_health_prom() { let _ = Command::new(\"k3s\").args([\"kubectl\",\"exec\",\"-n\",\"x\",\"--\",\"psql\"]); }\n",
                srv_pallets,
            ),
            "SRV-WAL-DR-KUBECTL-EXEC-TIMEOUT-001",
        ),
        (
            "EVADE-W24-GZIP-FIXED-TRUNC",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w24/gzip.rs"),
                "fn gzip_file() { for _ in 0..65_536 {} }\n",
                srv_pallets,
            ),
            "FS-GZIP-NO-SILENT-TRUNCATION-001",
        ),
        (
            "EVADE-W25-ZERO-FS-WRITE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w25/mod.rs"),
                "fn save_cfg(p: &Path) { let _ = std::fs::write(p, b\"x\"); }\n",
                srv_pallets,
            ),
            "FS-PROD-ZERO-RAW-FS-WRITE-001",
        ),
        (
            "EVADE-W25-TCP-SYNC-UNCHECKED",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w25/ups.rs"),
                "fn q(stream: &TcpStream) { let _ = stream.set_read_timeout(None); let mut r = BufReader::new(stream); let _ = r.read_line(&mut s); }\n",
                srv_pallets,
            ),
            "NET-TCP-SYNC-CHECKED-TIMEOUT-AND-CAP-001",
        ),
        (
            "EVADE-W25-PSI-CMD-INVERSION",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w25/psi.rs"),
                "pub async fn shed_load(c: &Client) { let _ = std::process::Command::new(\"k3s\").args([\"deployment/freshcredit-beta-web\"]); unload_burst_models(c).await; }\n",
                srv_pallets,
            ),
            "PSI-ASYNC-SHEDDER-NO-BLOCKING-CMD-INVERSION-001",
        ),
        (
            "EVADE-W25-UDEV-START-NOOP",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("infra/host-configs/99-apc-ups.rules"),
                "ACTION==\"add\", SUBSYSTEM==\"usb\", RUN+=\"/bin/systemctl start --no-block nut-driver@apc.service\"\n",
                srv_pallets,
            ),
            "SRV-UDEV-PARITY-AND-NUT-RESTART-001",
        ),
        (
            "EVADE-W25-PROM-VALIDATOR-SKIP",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w25/telemetry.rs"),
                "fn check_baton_and_node_exporter() { let _ = \"/var/lib/prometheus/node-exporter\"; }\n",
                srv_pallets,
            ),
            "PROM-COMMON-VALIDATOR-WIRED-001",
        ),
        (
            "EVADE-R109-SRV-BLIND-ALTER",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r109/ai_gsd.rs"),
                "fn renamed_init_db() { let _ = sqlite_exec(\"ALTER TABLE doc_vectors ADD COLUMN vec_blob BLOB;\"); }\n",
                srv_pallets,
            ),
            "SQLITE-NO-UNGUARDED-ALTER-TABLE-ALL-PALLETS-001",
        ),
        (
            "EVADE-R109-AGENT-BLIND-ALTER",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r109/outbox.rs"),
                "fn open_cell(conn: &Connection) { let _ = conn.execute(\"ALTER TABLE bandit_decisions ADD COLUMN entity TEXT\", []); }\n",
                core_pallets,
            ),
            "SQLITE-NO-UNGUARDED-ALTER-TABLE-ALL-PALLETS-001",
        ),
        (
            "EVADE-R109-CRM-CLEANUP-UNPROTECTED",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r109/crm_hygiene.rs"),
                "async fn reconcile_crm_self_cleanup() { let _ = cleanup_crm_tasks_and_reports_with_cap(); }\n",
                core_pallets,
            ),
            "AGENT-CRM-PATCH-STALE-ID-AND-LINKED-CLEANUP-001",
        ),
        (
            "EVADE-R109-CRM-PATCH-400-GAP",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r109/secretary_crm.rs"),
                "async fn flush_staged_crm_activities() { if is_patch && resp.status().as_u16() == 404 { let _ = store.clear_crm_activity_record_id(&k, 1); } }\n",
                core_pallets,
            ),
            "AGENT-CRM-PATCH-STALE-ID-AND-LINKED-CLEANUP-001",
        ),
        (
            "EVADE-R109-IMAP-ROLE-SHORTCIRCUIT",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r109/mail_audit.rs"),
                "pub fn is_unthreaded_fake_reply_to_role(msg: &ImapHeaderMessage, d: &str) -> bool { is_unthreaded_external_fake_reply(msg, d, &HashSet::new()) }\n",
                core_pallets,
            ),
            "AGENT-IMAP-RFC3501-ANSWERED-UNDELETED-AND-ROLE-SCOPE-001",
        ),
        (
            "EVADE-R109-LOCKFILE-SERDE-JSON-154",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r109/Cargo.lock"),
                "[[package]]\nname = \"serde_json\"\nversion = \"1.0.154\"\n",
                core_pallets,
            ),
            "CARGO-LOCK-MIN-SAFE-SERDE-AND-SBOM-SIBLING-BIJECTION-001",
        ),
        (
            "EVADE-W26-EBPF-PID-TGID-SWAP",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w26/ebpf.rs"),
                "fn p() { let pid_tgid = bpf_get_current_pid_tgid(); let pid = (pid_tgid >> 32) as u32; let tgid = pid_tgid as u32; }\n",
                srv_pallets,
            ),
            "EBPF-PID-TGID-BITLAYOUT-AND-RING-DROPS-001",
        ),
        (
            "EVADE-W26-EDGE-DO-REENTRANCY",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w26/failover-worker.js"),
                "class C { async maybeVerifyCloudUnwrap() {} async replayBufferedWebhookRow() {} }\n",
                srv_pallets,
            ),
            "EDGE-DO-FETCH-REENTRANCY-GUARD-001",
        ),
        (
            "EVADE-W26-SSHD-NO-ROLLBACK",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w26/flipper.rs"),
                "fn handle_ssh_lockdown_ctl() { let _ = SSH_LOCKDOWN_CONF; evict_non_fido2_ssh_sessions(); }\n",
                srv_pallets,
            ),
            "SRV-SSHD-LOCKDOWN-ATOMIC-ROLLBACK-001",
        ),
        (
            "EVADE-W26-AI-GSD-UNTIMED-CMD",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w26/ai_gsd.rs"),
                "fn pg_psql(sql: &str) { let _ = Command::new(\"k3s\").output(); }\n",
                srv_pallets,
            ),
            "AI-GSD-BOUNDED-SUBPROCESS-HELPERS-001",
        ),
        (
            "EVADE-W26-CT-EQ-BRACE-PAD",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w26/auth.rs"),
                "fn verify_tok(a: &str, b: &str) -> bool { let _ = \"}}\"; a.as_bytes().ct_eq(b.as_bytes()).into() }\n",
                srv_pallets,
            ),
            "SRV-CT-EQ-FIXED-DIGEST-001",
        ),
        (
            "EVADE-R111-DID-ZERO-KEY-FALLBACK",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r111/identity.rs"),
                "pub fn derive_did_keypair(id: &str, p: &str) -> (SigningKey, VerifyingKey) { let s = compute_raw(p, id.as_bytes()).unwrap_or([0u8; 32]); let sk = SigningKey::from_bytes(&s); (sk, sk.verifying_key()) }\n",
                fc_pallets,
            ),
            "CRYPTO-DERIVE-DID-KEYPAIR-FAIL-CLOSED-ZEROIZE-001",
        ),
        (
            "EVADE-R111-GDPR-SHADOW-MISSING",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r111/gdpr.rs"),
                "pub const SHARED_USER_ERASE_SQL: &[(&str, &str)] = &[(\"user_profile\", \"DELETE FROM user_profile WHERE id = ?1\")];\n",
                fc_pallets,
            ),
            "GDPR-MIGRATION-SHARED-TABLE-CLOSURE-AND-SHADOW-VAULT-001",
        ),
        (
            "EVADE-R111-MERCHANT-DIVERSITY-RAW",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r111/adapters.rs"),
                "pub fn from_transactions_and_balances() { let merchant_diversity = shannon_entropy(&counts); let _ = merchant_diversity; }\n",
                fc_pallets,
            ),
            "BIOSTAT-MERCHANT-DIVERSITY-OUTFLOW-MM-AND-SINGLE-LOCKFILE-001",
        ),
        (
            "EVADE-R111-OSV-TRUNCATED-WATERMARK",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r111/security.rs"),
                "pub async fn scan_osv_batch_with_store() { let _ = CAPTURE_OSV_IDS.with(|s| s.borrow().clone()); }\n",
                core_pallets,
            ),
            "AGENT-OSV-UNTRUNCATED-WATERMARK-TOTAL-ORDER-AND-FULL-SBOM-001",
        ),
        (
            "EVADE-R111-SBOM-PREFILTER-TAKE3000",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r111/sweeps.rs"),
                "fn load_dependency_sbom_filtered(allowed_repos: Option<&[&str]>) { for item in arr.into_iter().take(3000) {} }\n",
                core_pallets,
            ),
            "AGENT-OSV-UNTRUNCATED-WATERMARK-TOTAL-ORDER-AND-FULL-SBOM-001",
        ),
        (
            "EVADE-W27-CONST-SECRET-READ",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w27/chassis.rs"),
                "pub const CHASSIS_K_LOCAL_PATH: &str = \"/etc/freshcredit/chassis_k_local.bin\";\nfn unlock() { let _ = fs::read(CHASSIS_K_LOCAL_PATH); }\n",
                srv_pallets,
            ),
            "SRV-SECRET-SINK-ZEROIZING-TOTALITY-001",
        ),
        (
            "EVADE-W27-ALERT-CRIT-SHORTCIRCUIT",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w27/alerts.rs"),
                "fn should_log_alert_payload(critical: &[String]) -> bool { if !critical.is_empty() { return true; } false }\n",
                srv_pallets,
            ),
            "ALERT-BRIDGE-CRIT-DEDUP-0600-AND-BOUNDED-STEWARD-001",
        ),
        (
            "EVADE-W27-SQLITE-NO-BATCH",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w27/ai_gsd.rs"),
                "fn exec() { let _ = Command::new(\"sqlite3\").args([\"x.db\"]).spawn(); }\n",
                srv_pallets,
            ),
            "SQLITE-CLI-ISOLATED-HOME-AND-BATCH-001",
        ),
        (
            "EVADE-W27-SMART-MISSING-ID5",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w27/hw_reliability.rs"),
                "fn compute_component_risk(inp: &I) -> O { let _ = inp.pending_sectors; O }\n",
                srv_pallets,
            ),
            "HW-RELIABILITY-SMART-REALLOC-AND-UNCORRECT-001",
        ),
        (
            "EVADE-W27-GCS-NO-SIZE-CHECK",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w27/gcs_push.rs"),
                "async fn gcs_upload_append_only() { let _ = client.post(&url).send().await; }\n",
                srv_pallets,
            ),
            "DR-CLOUD-WORM-RESPONSE-INTEGRITY-001",
        ),
        (
            "EVADE-W27-VERIFY-FAIL-OPEN-CMD",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w27/verify_telemetry.rs"),
                "fn chk(errs: &mut Vec<String>) { if let Ok(o) = Command::new(\"curl\").output() { let _ = o; } }\n",
                srv_pallets,
            ),
            "VERIFY-NO-FAIL-OPEN-RAW-COMMAND-001",
        ),
        (
            "EVADE-W28-LOOP-SECRET-READ",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w28/mail.rs"),
                "fn chk() { for p in [\"/etc/freshcredit/mail-secrets.env\"] { let _ = std::fs::read_to_string(p); } }\n",
                srv_pallets,
            ),
            "SRV-SECRET-SINK-ZEROIZING-TOTALITY-001",
        ),
        (
            "EVADE-W28-PROMOTER-SQLITE-RAW",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/shigaki-gcp-promoter/src/gcp.rs"),
                "fn chk(p: &Path) { let _ = Command::new(\"sqlite3\").arg(p).output(); }\n",
                srv_pallets,
            ),
            "SQLITE-CLI-ISOLATED-HOME-AND-BATCH-001",
        ),
        (
            "EVADE-W28-VERIFY-HW-FAIL-OPEN",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w28/verify_hardware.rs"),
                "fn chk(errs: &mut Vec<String>) { if let Ok(o) = Command::new(\"bpftool\").output() { let _ = o; } }\n",
                srv_pallets,
            ),
            "VERIFY-NO-FAIL-OPEN-RAW-COMMAND-001",
        ),
        (
            "EVADE-W28-DR-MODE-0777",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w28/dr_verify.rs"),
                "fn prep(p: &Path) { let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o777)); }\n",
                srv_pallets,
            ),
            "FS-ZERO-WORLD-WRITABLE-AND-BOUNDED-GUNZIP-001",
        ),
        (
            "EVADE-W28-SSD-NO-STREAK",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w28/disk_healer.rs"),
                "fn poll_ssd_smart() { let _ = check_smart_health(); }\n",
                srv_pallets,
            ),
            "DISK-HEALER-SSD-PROBE-STREAK-AND-UPS-BOUNDED-001",
        ),
        (
            "EVADE-W28-CF-UNTIMED-NODE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w28/cf.rs"),
                "async fn run_cf_deploy_worker_async() { let _ = Command::new(\"node\").arg(\"--test\").status(); }\n",
                srv_pallets,
            ),
            "CF-DEPLOY-WORKER-BOUNDED-NODE-TEST-001",
        ),
        (
            "EVADE-W29-TLS-KEY-UNZEROIZED",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w29/gcs_vault.rs"),
                "pub fn extract_acme_cert_pair(acme_json: &str, domain: &str) -> Option<(Vec<u8>, Vec<u8>)> { let crt = decode_base64(\"a\")?; let key = decode_base64(entry[\"key\"].as_str()?)?; Some((crt, key)) }\n",
                srv_pallets,
            ),
            "CRYPTO-PRIVATE-KEY-AND-IMDS-TOKEN-ZEROIZE-001",
        ),
        (
            "EVADE-W29-IMDS-TOKEN-PLAIN",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w29/promoter.rs"),
                "pub async fn access_token(&self) -> Result<String, String> { let _ = &self.cfg.metadata_url; Ok(String::new()) }\n",
                srv_pallets,
            ),
            "CRYPTO-PRIVATE-KEY-AND-IMDS-TOKEN-ZEROIZE-001",
        ),
        (
            "EVADE-W29-DOCKER-SECRET-ARGV",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w29/dr_verify.rs"),
                "fn run_pg() { let _ = Command::new(\"docker\").args([\"run\", \"-e\", \"POSTGRES_PASSWORD=pw\"]).status(); }\n",
                srv_pallets,
            ),
            "PROC-NO-SECRET-ENV-IN-DOCKER-ARGV-001",
        ),
        (
            "EVADE-W29-GPU-SMI-UNTIMED",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w29/gpu_governor.rs"),
                "pub async fn run_gpu_governor() { let _ = tokio::process::Command::new(\"nvidia-smi\").output().await; }\n",
                srv_pallets,
            ),
            "GPU-GOVERNOR-SMI-TIMEOUT-AND-TOKEN-ZEROIZE-001",
        ),
        (
            "EVADE-W29-HOST-OPS-UNTIMED",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w29/host_ops.rs"),
                "fn sync_live_prometheus_config_and_reload(repo_dir: &Path) { let _ = Command::new(\"k3s\").args([\"kubectl\", \"diff\"]).status(); }\n",
                srv_pallets,
            ),
            "HOST-OPS-BOUNDED-KUBECTL-AND-CHECKED-RELOAD-001",
        ),
        (
            "EVADE-R113-OTP-ZERO-KEY-FALLBACK",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r113/otp_claim.rs"),
                "pub fn hash_otp_code(p: &str, id: &str) -> String { compute_hex(p, id.as_bytes()).unwrap_or_else(|| hex::encode([0u8; 32])) }\n",
                fc_pallets,
            ),
            "CRYPTO-NO-ZERO-KEY-FALLBACK-ALL-SURFACES-001",
        ),
        (
            "EVADE-R113-EMBED-JWT-NO-SHRED",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r113/embed_h.rs"),
                "pub async fn create_plaid_link_token_handler(State(s): State<AppState>, h: HeaderMap) { let _ = extract_and_verify_embed_token(&headers).await; }\n",
                fc_pallets,
            ),
            "GDPR-SHADOW-NAMESPACE-SHRED-STAGING-AND-EMBED-JWT-001",
        ),
        (
            "EVADE-R113-MERCHANT-COLLINEAR",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r113/adapters.rs"),
                "pub fn from_transactions_and_balances() { let merchant_diversity = outflow_category_key(tx); let _ = merchant_diversity; }\n",
                fc_pallets,
            ),
            "BIOSTAT-ORTHOGONAL-MERCHANT-VS-CATEGORY-ENTROPY-001",
        ),
        (
            "EVADE-R113-OSV-NO-DELTA-HINT",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r113/security.rs"),
                "pub async fn scan_osv_batch_with_store() { let _ = CAPTURE_OSV_ALL_HIT_IDS.scope(c, async {}); }\n",
                core_pallets,
            ),
            "AGENT-OSV-DELTA-FIRST-HYDRATION-AND-AFFECTED-SEVERITY-001",
        ),
        (
            "EVADE-W30-UDEV-0666",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("infra/udev/unseen_w30.rules"),
                "KERNEL==\"hidraw*\", MODE=\"0666\"\n",
                srv_pallets,
            ),
            "UDEV-ZERO-WORLD-WRITABLE-DEVICE-MODE-001",
        ),
        (
            "EVADE-W30-HTTP-WIRE-SECRET",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w30/azure.rs"),
                "pub async fn az_kv_unwrap_dek() { let v = crate::read_bounded_json(resp, 1024).await.unwrap(); let _ = v[\"value\"].as_str(); }\n",
                srv_pallets,
            ),
            "CRYPTO-HTTP-SECRET-WIRE-ZEROIZE-001",
        ),
        (
            "EVADE-W30-SUBPROC-UDEVADM",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w30/flipper.rs"),
                "fn read_id() { let _ = Command::new(\"udevadm\").arg(\"info\").output(); }\n",
                srv_pallets,
            ),
            "SUBPROC-CRITICAL-OPS-AND-DR-BOUNDED-001",
        ),
        (
            "EVADE-W30-PITR-STAGE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w30/pitr.rs"),
                "pub fn run_pitr_sandbox() { let pitr_wal = stage.join(\"pitr_wal\"); let _ = Command::new(\"docker\").arg(\"rm\").output(); }\n",
                srv_pallets,
            ),
            "DR-PITR-WAL-STAGE-0700-AND-RAII-GUARD-001",
        ),
        (
            "EVADE-R114-GDPR-ALIAS-GAP",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r114/gdpr.rs"),
                "pub const SHARED_USER_ERASE_SQL: &[(&str, &str)] = &[(\"user_profile\", \"DELETE\")]; pub async fn resolve_erasure_subject_ids() -> Vec<String> { vec![] }\n",
                fc_pallets,
            ),
            "GDPR-PROFILE-EQUIV-CLASS-CLOSURE-001",
        ),
        (
            "EVADE-R114-MCP-SHRED-BYPASS",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r114/mcp_auth.rs"),
                "pub async fn mcp_auth_middleware(req: Request, next: Next) -> Response { if agent_did_header.starts_with(\"did:\") {} next.run(req).await }\n",
                fc_pallets,
            ),
            "MCP-SHREDDED-VAULT-REJECT-AND-SINGLE-TX-DP-001",
        ),
        (
            "EVADE-R114-SECRET-SLICE-CTEQ",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r114/embed_h.rs"),
                "fn verify_partner_credentials_with(provided: &str, expected_key: &str) -> bool { constant_time_eq::constant_time_eq(provided.as_bytes(), expected_key.as_bytes()) }\n",
                fc_pallets,
            ),
            "CRYPTO-FIXED-DIGEST-SECRET-COMPARE-001",
        ),
        (
            "EVADE-R114-CAUSAL-Y-COLLIDER",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r114/causal.rs"),
                "pub fn identify_confounders(&self, x: &str, y: &str) -> Vec<String> { if !self.graph.edges.is_empty() && self.is_directed_descendant(x, c) { return vec![]; } vec![] }\n",
                fc_pallets,
            ),
            "BIOSTAT-CAUSAL-BACKDOOR-AND-GCOMP-TOTAL-VAR-001",
        ),
        (
            "EVADE-R114-SIM-APP-BRAND",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("apps/simulator/Cargo.toml"),
                "[package]\nname = \"simulator\"\nauthors = [\"FreshCredit Team\"]\n",
                fc_pallets,
            ),
            "CLEAN-SEP-SIM-APP-MANIFEST-AND-AIS-PRECOMMIT-001",
        ),
        (
            "EVADE-W31-SYSTEMD-ONESHOT-NO-TIMEOUT",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w31/wal-stream-push.service"),
                "[Service]\nType=oneshot\nExecStart=/usr/local/bin/shigaki-srv wal-stream\n",
                srv_pallets,
            ),
            "SYSTEMD-ONESHOT-TIMEOUT-AND-STRICT-RWPATHS-001",
        ),
        (
            "EVADE-W31-COMMON-SSOT-DUPLICATE-JSON",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/shigaki-gcp-promoter/src/lib.rs"),
                "pub struct ZeroizingJson(pub serde_json::Value);\n",
                srv_pallets,
            ),
            "CRYPTO-SYNC-HTTP-ZEROIZE-AND-COMMON-SSOT-001",
        ),
        (
            "EVADE-W31-FAULT-RAW-CMD",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w31/fault_flipper.rs"),
                "fn verify_sig() { let _ = Command::new(\"git\").arg(\"verify-commit\").status(); }\n",
                srv_pallets,
            ),
            "FAULT-PATH-BOUNDED-SUBPROC-AND-LOCK-001",
        ),
        (
            "EVADE-W31-SABLIER-DIFF-REGRESSION",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/shigaki-srv/src/ops/host_ops.rs"),
                "fn warn_on_static_k8s_manifest_drift() { let _ = has_meaningful_kubectl_diff(\"x\"); }\n",
                srv_pallets,
            ),
            "TELEMETRY-UPS-ZOH-AND-SABLIER-DIFF-001",
        ),
        (
            "EVADE-R115-UNSUB-GET-MUTATES",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r115/unsub.rs"),
                "async fn public_unsubscribe_get() { let _ = record_email_suppression(e, \"OPT_OUT\"); }\n",
                core_pallets,
            ),
            "EMAIL-NURTURE-RFC8058-ONECLICK-AND-GET-SAFE-001",
        ),
        (
            "EVADE-R115-NURTURE-NO-DELIV-GATE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r115/tunnel.rs"),
                "pub async fn send_entity_nurture_email_with_cap() { let _ = keyring.nurture_from_email(); }\n",
                core_pallets,
            ),
            "EMAIL-NURTURE-SUBDOMAIN-HITL-AND-DELIVERABILITY-GATE-001",
        ),
        (
            "EVADE-R115-LEAD-STALE-EMP-BLIND",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r115/crm_ana.rs"),
                "pub fn compute_fellegi_sunter_identity_confidence(ev: &IdentityEvidence) -> f64 { 0.85 }\n",
                core_pallets,
            ),
            "LEAD-ENTITY-RESOLUTION-AND-NURTURE-EMAIL-PROPAGATION-001",
        ),
        (
            "EVADE-R115-BREVO-SUBDOMAIN-ZONE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r115/brevo.rs"),
                "async fn provision_brevo_async(spec: EntitySpec) { let dom = spec.nurture_subdomain; let _ = format!(\"zones?name={dom}\"); }\n",
                srv_pallets,
            ),
            "SRV-BREVO-SUBDOMAIN-CF-ZONE-AND-EDGE-PARITY-001",
        ),
        (
            "EVADE-R116-NURTURE-BURN-RETRIES",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r116/sched.rs"),
                "async fn process_due_outbox_jobs_full() { if job.kind == \"NURTURE_EMAIL\" { let _ = store.mark_failed(); } }\n",
                core_pallets,
            ),
            "NURTURE-OUTBOX-RATE-DEFER-AND-HALT-001",
        ),
        (
            "EVADE-R116-FELLEGI-SELF-DOMAIN",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r116/handoff.rs"),
                "async fn process_qualified_lead_handoff() { let ev = IdentityEvidence { match_confidence: if is_apollo_saved { \"high\" } else { \"medium\" }, apollo_primary_domain: &email_domain }; stage_nurture_email_in_twenty_crm().await; }\n",
                core_pallets,
            ),
            "LEAD-FELLEGI-DOMAIN-AND-VERIFIED-NURTURE-001",
        ),
        (
            "EVADE-R116-RFC2047-RAW-UTF8",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r116/rfc2047.rs"),
                "pub fn build_nurture_rfc5322_headers() -> (String, String) { let s = format!(\"From: \\\"{d}\\\"\\r\\nSubject: {subj}\"); (\"m\".into(), s) }\n",
                core_pallets,
            ),
            "EMAIL-RFC2047-7BIT-AND-CADENCE-CAP-001",
        ),
        (
            "EVADE-R116-EDGE-UNSUB-404",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r116/edge/failover-worker.js"),
                "function isPublicBurstGet(h, m, p) { return true; }\nfunction isAgentWebhookPathname(p) { return p.startsWith(\"/webhooks/brevo/\"); }\nfunction isWebhookRoute(h, m, p) { return p.startsWith(\"/webhooks/\"); }\n",
                srv_pallets,
            ),
            "EDGE-RFC8058-ONECLICK-BUFFER-AND-PUBLIC-NO-BURST-001",
        ),
        (
            "EVADE-W32-STEWARD-DETAILS-ARGV",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/shigaki-srv/src/ops/alerts.rs"),
                "fn handle_alert_conn() { let _ = run_cmd_bounded(\"/usr/local/bin/shigaki-srv\", &[\"ai-steward\", \"--event\", \"prometheus_alert\", \"--details\", &details_json], 150); }\n",
                srv_pallets,
            ),
            "CRYPTO-HTTP-SERVER-SECRET-BUFFER-ZEROIZE-001",
        ),
        (
            "EVADE-W32-DAEMON-NOSWAP-MISSING",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("infra/systemd/sovereign-epoch-heartbeat.service"),
                "[Service]\nType=simple\nMemorySwapMax=0\nExecStart=/usr/local/bin/shigaki-srv epoch-heartbeat\n",
                srv_pallets,
            ),
            "SYSTEMD-CONTROL-PLANE-NOSWAP-001",
        ),
        (
            "EVADE-W32-SHELL-TRUNCATE-MOUNTPOINT",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w32/chassis_vault.rs"),
                "fn fmt_luks() { let _ = Command::new(\"truncate\").args([\"-s\", \"64M\", \"x\"]).status(); }\n",
                srv_pallets,
            ),
            "ASYNC-DAEMON-BOUNDED-SUBPROC-AND-STDLIB-FS-001",
        ),
        (
            "EVADE-W32-PROM-RELOAD-NO-SYNC",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/shigaki-srv/src/ops/host_ops.rs"),
                "fn sync_live_prometheus_config_and_reload() { let _ = run_cmd_bounded(\"k3s\", &[\"kubectl\", \"apply\"], 30); }\n",
                srv_pallets,
            ),
            "PROM-UPS-REACHABILITY-AND-KUBELET-SYNC-RELOAD-001",
        ),
        (
            "EVADE-W32-UDEV-0664-UPS",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("infra/host-configs/99-apc-ups.rules"),
                "ACTION==\"add|change\", SUBSYSTEM==\"usb\", ENV{DEVTYPE}==\"usb_device\", ATTR{idVendor}==\"051d\", GROUP=\"nut\", MODE=\"0664\"\n",
                srv_pallets,
            ),
            "UDEV-ZERO-WORLD-WRITABLE-DEVICE-MODE-001",
        ),
        (
            "EVADE-R117-EXTRACTED-CRATE-REDUPLICATION",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/dup_timing/Cargo.toml"),
                "[package]\nname = \"freshcredit-core-types\"\nversion = \"0.1.0\"\n",
                fc_pallets,
            ),
            "CLEAN-SEP-NO-EXTRACTED-CRATE-REDUPLICATION-001",
        ),
        (
            "EVADE-R117-VAULT-CHOKEPOINT-SHRED-BYPASS",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r117/user_database.rs"),
                "impl UserDatabaseService { async fn resolve_vault_connection_info(&self, user_id: &str) { if let Some(info) = self.cached_vault_info(user_id) { return Ok(info); } } }\n",
                fc_pallets,
            ),
            "GDPR-VAULT-CHOKEPOINT-AND-ASYNC-SHRED-001",
        ),
        (
            "EVADE-R117-BROWSER-UNSCOPED-CURSORS",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r117/js/libsql-browser-opfs.js"),
                "async function executeCloudQueryViaProxy() { const x = localStorage.getItem(SYNC_CURSORS_KEY); if (response.status === 401 || response.status === 403) { return null; } }\n",
                fc_pallets,
            ),
            "LOCAL-FIRST-USER-SCOPED-CURSORS-AND-SHRED-HALT-001",
        ),
        (
            "EVADE-R117-META-ZERO-N-WEIGHT-FABRICATION",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/sim-core/src/meta_analysis/aggregator.rs"),
                "impl MetaAggregator { pub fn aggregate_effect_sizes(&self, metric: &str) -> Option<MetaEffectSize> { let weights: Vec<f64> = sample_sizes.iter().map(|&n| if n > 0 { (n as f64) / 4.0 } else { 1.0 }).collect(); None } }\n",
                fc_pallets,
            ),
            "BIOSTAT-META-DL-HEDGES-AND-COCHRAN-QI-001",
        ),
        (
            "EVADE-R118-BREVO-CAMEL-ONLY",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r118/brevo_wire.rs"),
                "pub fn update_nurture_delivery_status(ev: &str) { let _ = match ev { \"hardBounce\" => \"HARD_BOUNCE\", _ => \"EVENT\" }; }\n",
                core_pallets,
            ),
            "BREVO-WEBHOOK-WIRE-SNAKE-CASE-AND-IDEMPOTENT-PUT-001",
        ),
        (
            "EVADE-R118-RAW-HALT-NO-BARE-EMAIL",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r118/halt.rs"),
                "pub fn record_lead_engagement_halt(&self, contact_key: &str) { let k = contact_key.trim().to_ascii_lowercase(); }\n",
                core_pallets,
            ),
            "NURTURE-BIDIRECTIONAL-OPTOUT-AND-BARE-EMAIL-REPLY-HALT-001",
        ),
        (
            "EVADE-R118-HARDCODED-FC-ENRICH",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r118/enrich.rs"),
                "fn build_enriched_person_patch() { let _ = score_lead_deterministically(&LeadScoreInput { entity: EntitySlug::FreshcreditCom }); }\n",
                core_pallets,
            ),
            "CLEAN-SEP-ENRICH-NO-HARDCODED-ENTITY-AND-POSTFIX-SENDER-SASL-001",
        ),
        (
            "EVADE-R118-SUBSTRING-AI-ICP",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r118/score.rs"),
                "pub fn score_lead_deterministically() { let _ = combined.contains(\"ai\"); }\n",
                core_pallets,
            ),
            "LEAD-FELLEGI-NO-DOMAIN-ECHO-AND-WORD-BOUNDARY-ICP-001",
        ),
        (
            "EVADE-R118-UNSUB-NO-ONECLICK-INTENT",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r118/unsub_post.rs"),
                "async fn public_unsubscribe_post() { let _ = record_email_suppression(e, \"OPT_OUT\"); }\n",
                core_pallets,
            ),
            "RFC8058-ONECLICK-BODY-INTENT-AND-SUBDOMAIN-DNS-VERIFY-001",
        ),
        (
            "EVADE-W33-NEW-CRATE-UNTIMED-CMD",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/shigaki-srv/src/ops/agent_deploy.rs"),
                "pub fn run_agent_deploy() { let _ = Command::new(\"git\").arg(\"rev-parse\").output(); }\n",
                srv_pallets,
            ),
            "SUBPROC-UNIVERSAL-CRATES-BOUNDED-001",
        ),
        (
            "EVADE-W33-BOUNDED-FS-MOUNTPOINT-WRAPPER",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/shigaki-srv/src/dr/mod.rs"),
                "pub fn is_mounted(p: &str) -> bool { crate::daemon::run_cmd_bounded(\"mountpoint\", &[\"-q\", p], 3).is_some() }\n",
                srv_pallets,
            ),
            "FS-NO-SHELLOUT-UNIVERSAL-001",
        ),
        (
            "EVADE-W33-CF-TOKEN-PLAIN-JSON",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/shigaki-srv/src/cf.rs"),
                "async fn ensure_workers_deploy_token() { let _ = cf_json_req(&client, Method::POST, \"/accounts/x/tokens\", m, Some(&b)).await; }\n",
                srv_pallets,
            ),
            "CRYPTO-SECRET-JSON-DOM-ZEROIZE-001",
        ),
        (
            "EVADE-W33-PROM-MEDIA-GATEWAY-GAP",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("infra/k8s/09-prometheus.yaml"),
                "- alert: ProtectedProcessVmSwapNonZero\n  expr: shigaki_vault_vmswap_bytes > 0 or shigaki_sqld_vmswap_bytes > 0 or shigaki_postgres_vmswap_bytes > 0 or shigaki_pgbouncer_vmswap_bytes > 0\n",
                srv_pallets,
            ),
            "PROM-PROTECTED-VMSWAP-PARITY-001",
        ),
        (
            "EVADE-W33-STEWARD-JOURNAL-CAT-NO-UPS",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/shigaki-srv/src/ops/steward.rs"),
                "fn collect_steward_telemetry() { let _ = run_argv_stdout(\"journalctl\", &[\"-o\", \"cat\"]); }\n",
                srv_pallets,
            ),
            "STEWARD-DETERMINISTIC-GROUNDING-AND-DEDUP-001",
        ),
        (
            "EVADE-R119-PHANTOM-SUBDOMAIN",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r119/cloudbuild.yaml"),
                "SOVEREIGN_AGENT_FEED_URL=https://agents.zaplit.com\n",
                srv_pallets,
            ),
            "CLEAN-SEP-NO-PHANTOM-AGENT-SUBDOMAINS-001",
        ),
        (
            "EVADE-R119-EDGE-PUBLIC-STATELESS-LOOP",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r119/edge/worker.js"),
                "async function handleIndependentEntityFetch(request, url, host) { if (!isAgentWebhook && STATELESS_GCP_FALLBACK[host]) { return proxyToFallback(); } }\n",
                srv_pallets,
            ),
            "EDGE-AGENT-PUBLIC-PATHS-NO-STATELESS-LOOP-001",
        ),
        (
            "EVADE-R119-TWILIO-STATIC-HOST",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r119/twilio.rs"),
                "async fn webhook_twilio_sms() { let full_url = \"https://webhooks.freshcredit.com/webhooks/twilio/sms\"; let _ = verify_twilio_webhook_signature(e, t, &full_url, &form, sig, sid, &r, now); }\n",
                core_pallets,
            ),
            "TWILIO-WEBHOOK-HOST-AWARE-HMAC-001",
        ),
        (
            "EVADE-R119-STAGE24-NO-SUPPRESSION",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r119/crm.rs"),
                "pub fn stage_next_lead_nurture_task() { let _ = store.upsert_lead_nurture_stage(id, em, 2, \"ACTIVE\", now); }\n",
                core_pallets,
            ),
            "NURTURE-STAGE24-SUPPRESSION-AND-TWENTY-OPTOUT-SYNC-001",
        ),
        (
            "EVADE-R119-MEETING-NO-ENTITY-WHERE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r119/cell.rs"),
                "pub fn list_upcoming_scheduled_meetings(&self) { let _ = conn.prepare(\"SELECT booking_uid FROM scheduled_meetings WHERE status='ACCEPTED'\"); }\n",
                core_pallets,
            ),
            "CELL-STORE-MEETING-ENTITY-GUARD-001",
        ),
        (
            "EVADE-R119-BANDIT-TWO-STAGE-OR-SNIPS-LEN",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r119/sweeps.rs"),
                "fn phipson_smyth_platform_pvals() { const REFINEMENT_GATE: usize = 5; }\n",
                core_pallets,
            ),
            "BANDIT-SEQ-PERM-SUPERUNIFORM-AND-FDR-COUNT-001",
        ),
        (
            "EVADE-R119-SOCIAL-UNCLIPPED-X-OR-IG",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r119/social.rs"),
                "async fn publish_x() { if text.contains(url) { text.to_string() } else { format!(\"{text}\\n{url}\") } }\n",
                core_pallets,
            ),
            "SOCIAL-PUBLISH-URL-SAFE-CLIP-AND-IG-READY-001",
        ),
        (
            "EVADE-R119-SWEEPS-GLOBAL-ENV-OR-SIM",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r119/sweeps_env.rs"),
                "pub async fn sweep_research_and_event_intel() { if let Ok(u) = std::env::var(\"OPENALEX_AUTHORS_URL\") {} }\n",
                core_pallets,
            ),
            "CLEAN-SEP-SWEEPS-KEYRING-AND-ACTIVE-REPOS-001",
        ),
        (
            "EVADE-R120-VAULT-BACKUP-NO-AAD",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r120/js/vault-backup.js"),
                "var MAGIC = 'FCVB1'; async function sealVaultBackupPayload() { return crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plaintext); }\n",
                fc_pallets,
            ),
            "CLIENT-VAULT-BACKUP-AAD-AND-ALLOWLIST-001",
        ),
        (
            "EVADE-R120-SATELLITE-AUTH-LEN-MIN",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("apps/service/vote/src/unseen_r120.rs"),
                "fn verify_secret_header(s: &str, p: &str) -> bool { let sb = s.as_bytes(); let pb = p.as_bytes(); for i in 0..sb.len().min(pb.len()) {} true }\n",
                fc_pallets,
            ),
            "SATELLITE-AUTH-CT-DIGEST-AND-RFC8725-001",
        ),
        (
            "EVADE-R120-BLOCKCHAIN-JWT-NO-NBF",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("apps/product/blockchain/src/unseen_r120.rs"),
                "pub fn validate_jwt(token: &str) -> bool { let validation = Validation::new(Algorithm::HS256); let _ = BLOCKCHAIN_JWT_ISSUER; true }\n",
                fc_pallets,
            ),
            "SATELLITE-AUTH-CT-DIGEST-AND-RFC8725-001",
        ),
        (
            "EVADE-R120-AB-SHRUNK-FAMILY-OR-RAW-HARM",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("apps/product/engine/src/usecases/unseen_r120_ab.rs"),
                "pub fn evaluate_ab_test_summary(results: &[OfferAbTestResult]) { let active_arms = active_treatment_arms(results, None); let _ = holm_adjust_p_values(&[]); }\n",
                fc_pallets,
            ),
            "BIOSTAT-AB-MULTIARM-HOLM-AND-CV-METRICS-001",
        ),
        (
            "EVADE-R120-CV-METRICS-CLAMP-AND-PARTIAL-CMP",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/sim-service/src/validation/cross_validation/unseen_r120.rs"),
                "impl RegressionMetrics { pub fn explained_variance(p: &Predictions) -> f64 { let var_res = 2.0; let var_tot = 1.0; (1.0 - (var_res / var_tot)).clamp(0.0, 1.0) } }\n",
                res_pallets,
            ),
            "BIOSTAT-AB-MULTIARM-HOLM-AND-CV-METRICS-001",
        ),
        (
            "EVADE-W34-GOV-ARRAY-CHECK-AND-GLOBAL-SLEW",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/shigaki-srv/src/gpu_governor.rs"),
                "pub(crate) async fn is_host_governor_or_slots_busy() -> bool { g_val[\"active_tickets\"].as_array().is_none_or(|a| !a.is_empty()) }\n",
                srv_pallets,
            ),
            "GOV-STATE-JSON-CONTRACT-AND-PER-LANE-SLEW-001",
        ),
        (
            "EVADE-W34-COMMON-PRIMITIVE-DUPLICATE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/shigaki-gcp-promoter/src/lib.rs"),
                "pub fn constant_time_secret_eq(a: &str, b: &str) -> bool { Sha256::digest(a.as_bytes()) == Sha256::digest(b.as_bytes()) }\n",
                srv_pallets,
            ),
            "CLEAN-SEP-COMMON-PRIMITIVES-SSOT-001",
        ),
        (
            "EVADE-W34-ZEROIZING-DERIVE-DEBUG",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/shigaki-srv/src/dr/azure_push.rs"),
                "#[derive(Clone, Debug)]\npub struct AzureDrConfig { pub client_secret: Zeroizing<String> }\n",
                srv_pallets,
            ),
            "CRYPTO-NO-DERIVE-DEBUG-ON-ZEROIZING-STRUCT-001",
        ),
        (
            "EVADE-W34-GSD-PHASE-OR-PARTIAL-CMP",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("infra/systemd/sovereign-ai-gsd.timer"),
                "[Timer]\nOnCalendar=*:00,30:00\n",
                srv_pallets,
            ),
            "CRYPTO-DR-CREDS-BEARER-TOTAL-CMP-AND-GSD-PHASE-001",
        ),
        (
            "EVADE-R121-TOOLCHAIN-COMPONENTS",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r121/rust-toolchain.toml"),
                "[toolchain]\nchannel = \"1.91\"\n",
                core_pallets,
            ),
            "RUST-WORKSPACE-TOOLCHAIN-COMPONENTS-001",
        ),
        (
            "EVADE-R121-ORG-SAT-OR-ENRICH-DEFAULT",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r121/crm_enrich.rs"),
                "pub async fn sync_twenty_flagged_apollo_enrichment(crm_url: &str) -> Result<Value, String> { Ok(json!({})) }\n",
                core_pallets,
            ),
            "CLEAN-SEP-ORG-SAT-AND-ENRICH-ENTITY-001",
        ),
        (
            "EVADE-R121-IMAP-SIEVE-EMPTY-HDRS",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r121/imap.rs"),
                "fn cmd(uid: &str) -> String { format!(\"UID FETCH {uid} (BODY.PEEK[HEADER.FIELDS (FROM SUBJECT)])\") }\n",
                core_pallets,
            ),
            "IMAP-HEADER-SIEVE-BIJECTION-001",
        ),
        (
            "EVADE-R121-OPENALEX-FALLBACK-FIRST",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r121/oa.rs"),
                "pub fn disambiguate_openalex_authors(api_json: &Value, target_institution: Option<&str>) -> Option<AcademicLineageMatch> { results.iter().find(|_| false).or_else(|| results.first())?; None }\n",
                core_pallets,
            ),
            "AGENT-OPENALEX-FAILCLOSED-DISAMBIG-001",
        ),
        (
            "EVADE-R121-STAT-INEQUALITY-AND-SIGN",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r121/ver.rs"),
                "fn collect_attested_tokens(text: &str) { let _ = text.chars().all(|c| c.is_ascii_digit() || c == '.'); }\n",
                core_pallets,
            ),
            "AI-CLAIM-STAT-INEQUALITY-AND-SIGN-001",
        ),
        (
            "EVADE-R121-STRIPE-GROSS-MRR-OR-REDDIT-NO-REFRESH",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r121/mrr.rs"),
                "async fn collect_reddit_metrics(client: &reqwest::Client) { if matches!(status, 401 | 403) { keyring.invalidate_cached_oauth_session(\"REDDIT\"); } }\n",
                core_pallets,
            ),
            "MCP-LINKEDIN-UGC-REDDIT-REFRESH-AND-STRIPE-NET-MRR-001",
        ),
        (
            "EVADE-R122-REVERSE-DAG-SIM-TO-COMMERCIAL",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/sim-core/Cargo.toml"),
                "[package]\nname = \"sim-core\"\n[dependencies]\nengine-ports = { path = \"../engine-ports\" }\n",
                res_pallets,
            ),
            "CLEAN-SEP-9REPO-REVERSE-DAG-AND-GHOST-DIR-001",
        ),
        (
            "EVADE-R122-SW-AUTHENTICATED-API-CACHE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r122/service-worker.js"),
                "const AGENT_KNOWLEDGE_CACHE = 'agent-knowledge-v1'; self.addEventListener('fetch', () => { if (url.pathname.startsWith('/api/')) { caches.open(CACHE_NAME); } });\n",
                fc_pallets,
            ),
            "SW-NO-AUTHENTICATED-API-CACHE-AND-LOGOUT-PURGE-001",
        ),
        (
            "EVADE-R122-AUTH-REDIRECT-MASKS-410",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r122/impls.rs"),
                "async fn handle_valid_claims_auth() { if is_web_vault_shredded(&app_state, &claims.sub).await { return Err(redirect_to_login()); } }\n",
                fc_pallets,
            ),
            "GDPR-API-SHRED-410-AND-VAULT-WRITER-GATE-001",
        ),
        (
            "EVADE-R122-STRATIFIED-OR-META-OR-OUTLIERS",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r122/stats.rs"),
                "pub fn detect_outliers(values: &[f32]) -> Vec<usize> { let mut sorted = values.to_vec(); sorted.sort_by(|a, b| a.partial_cmp(b).unwrap()); let _ = quantile_type7_f32(&sorted, 0.25); vec![] }\n",
                res_pallets,
            ),
            "BIOSTAT-CV-STRATIFIED-BOUNDS-META-R2-AND-FINITE-OUTLIERS-001",
        ),
        (
            "EVADE-W35-COMMON-ATOMIC-SHA-DUP",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/shigaki-srv/src/timers/wal_stream.rs"),
                "pub(crate) fn sha256_file_hex(_p: &Path) -> Result<String, String> { Ok(String::new()) }\n",
                srv_pallets,
            ),
            "CLEAN-SEP-COMMON-ATOMIC-WRITE-AND-SHA256-SSOT-001",
        ),
        (
            "EVADE-W35-UPS-NO-SETTLE-OR-RACY-UDEV",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("infra/host-configs/99-apc-ups.rules"),
                "ACTION==\"add\", SUBSYSTEM==\"usb\", ENV{DEVTYPE}==\"usb_device\", RUN+=\"/bin/systemctl start --no-block nut-driver@apc.service\"\n",
                srv_pallets,
            ),
            "UPS-NUT-SETTLE-BEFORE-RESTART-AND-BIDIR-UDEV-001",
        ),
        (
            "EVADE-W35-GSD-VERIFIED-WIPED",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/shigaki-srv/src/ai_gsd.rs"),
                "pub fn run_ai_gsd() { let _ = sqlite_exec(\"UPDATE admin_findings SET verified=0 WHERE kind='db_sandbox' AND verified=1;\"); }\n",
                srv_pallets,
            ),
            "AI-GSD-DB-SANDBOX-VERIFIED-PERSISTENCE-001",
        ),
        (
            "EVADE-W35-STEWARD-COOLER-OR-PROM-SYMPTOMS",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("infra/k8s/09-prometheus.yaml"),
                "- alert: UpsOnBattery\n  expr: shigaki_ups_on_battery == 1\n",
                srv_pallets,
            ),
            "STEWARD-HUE-OPTIONAL-ETC-FALLBACK-AND-PROM-SYMPTOMS-001",
        ),
        (
            "EVADE-R123-AI-SLOT-FLOOR-OR-RAW-TOOLS",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r123/ai_gw.rs"),
                "pub async fn ai_chat_completions() { let tools_val = Value::Array(merged_tools); }\n",
                core_pallets,
            ),
            "AI-LOCAL-TOOL-COMPACT-AND-SLOT-FLOOR-001",
        ),
        (
            "EVADE-R123-OPENDKIM-OMIT-LIST-UNSUB",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("infra/mail/user-patches.sh"),
                "#!/usr/bin/env bash\npostconf -e 'smtp_tls_security_level = encrypt'\n",
                srv_pallets,
            ),
            "MAIL-RFC8058-OPENDKIM-UNSUB-AND-SUBDOMAIN-SIGN-001",
        ),
        (
            "EVADE-R123-GITHUB-404-SLUG-OR-NXDOMAIN-PROBE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r123/sat.rs"),
                "pub fn entity_github_repos() -> &'static [&'static str] { &[\"devonshigaki/agents\"] }\n",
                core_pallets,
            ),
            "CLEAN-SEP-GITHUB-REPO-SSOT-NO-404-SLUGS-001",
        ),
        (
            "EVADE-R123-EDGE-REPLAY-SECRET-PREFLIGHT",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r123/agent_deploy.rs"),
                "fn ensure_agent_host_storage_and_secrets() { let _ = \"sovereign-agent-secrets\"; }\n",
                srv_pallets,
            ),
            "EDGE-REPLAY-SECRET-DEPLOY-PREFLIGHT-001",
        ),
        (
            "EVADE-R123-SABLIER-UNCHECKED-OR-BRACKET-DRAFT",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r123/crm.rs"),
                "pub fn is_grounded_entity_outbound_draft(d: &str) -> bool { !d.is_empty() }\n",
                core_pallets,
            ),
            "AGENT-SABLIER-WAKE-AND-DRAFT-HYGIENE-001",
        ),
        (
            "EVADE-W36-STAGE-DIR-PREDICTABLE-OR-CREATE-DIR-ALL",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/shigaki-srv/src/timers/wal_stream.rs"),
                "pub async fn run_wal_stream() { let work_dir = PathBuf::from(format!(\"/dev/shm/wal_stream_{}\", 1)); let _ = fs::create_dir_all(&work_dir); }\n",
                srv_pallets,
            ),
            "FS-STAGE-DIR-ATOMIC-0700-NO-CREATE-DIR-ALL-001",
        ),
        (
            "EVADE-W36-FD-OR-SHA256-DUPLICATE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/shigaki-srv/src/ops/mod.rs"),
                "pub(crate) fn read_secret_fd_zeroizing(fd: i32, _m: usize) -> Result<String, String> { Ok(fd.to_string()) }\n",
                srv_pallets,
            ),
            "CLEAN-SEP-FD-ATTEST-AND-SHA256-COMMON-SSOT-001",
        ),
        (
            "EVADE-W36-STEWARD-NO-CANONICAL-DEDUP",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/shigaki-srv/src/ops/steward.rs"),
                "pub fn record_steward_event(ev: &str, details_obj: Value) -> bool { let _ = (ev, details_obj); true }\n",
                srv_pallets,
            ),
            "STEWARD-ALERT-CANONICAL-DEDUP-AND-SHORT-ISO-001",
        ),
        (
            "EVADE-W36-REQWEST-ERR-WITHOUT-URL-MISSING",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/shigaki-gcp-promoter/src/azure.rs"),
                "async fn put(c: &reqwest::Client) -> Result<(), String> {\n let _ = c.put(\"https://x\").send().await.map_err(|e| format!(\"err: {e}\"))?;\n Ok(())\n}\n",
                srv_pallets,
            ),
            "REQWEST-UNIVERSAL-SRV-WITHOUT-URL-001",
        ),
        (
            "EVADE-W37-UNIVERSAL-SSOT-CLOSURE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/shigaki-srv/src/psi.rs"),
                "fn acquire_k8s_fence_lock() { let _ = unsafe { libc::flock(3, libc::LOCK_EX) }; }\n",
                srv_pallets,
            ),
            "CLEAN-SEP-UNIVERSAL-COMMON-SSOT-CLOSURE-001",
        ),
        (
            "EVADE-W37-SHM-REAP-AND-SPSC-RING",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/shigaki-srv-common/src/lib.rs"),
                "pub struct CacheAlignedSpscRing<T, const N: usize> { a: [T; N] }\nimpl<T: Default, const N: usize> CacheAlignedSpscRing<T, N> { pub fn new() -> Self { todo!() } }\n",
                srv_pallets,
            ),
            "FS-SHM-DEAD-PID-REAP-AND-SPSC-RING-INVARIANT-001",
        ),
        (
            "EVADE-W37-UPS-NYQUIST-POLLINTERVAL",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("infra/host-configs/ups.conf"),
                "[apc]\n    driver = usbhid-ups\n    pollinterval = 10\n    pollfreq = 60\n",
                srv_pallets,
            ),
            "UPS-NUT-NYQUIST-POLLINTERVAL-AND-CONF-PARITY-001",
        ),
        (
            "EVADE-R124-CRM-SCHEMA-OR-STAGE-A",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r124/crm.rs"),
                "async fn verify_twenty_content_schema() -> Result<usize, String> { Ok(16) }\n",
                core_pallets,
            ),
            "CRM-STAGE-A-ZERO-CREDIT-GUARD-AND-SCHEMA-CHECK-001",
        ),
        (
            "EVADE-R124-EXTERNAL-CONTACT-FAILOPEN",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r124/crypto.rs"),
                "pub fn is_nurture_subdomain_ready(&self) -> bool { match self.secret(\"NURTURE_ENABLED\") { Some(v) => v == \"1\", None => true } }\n",
                core_pallets,
            ),
            "OUTBOUND-EXTERNAL-CONTACT-FAILCLOSED-LOCK-001",
        ),
        (
            "EVADE-R124-DAILY7-OR-UI-UNAUTH",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r124/zaplit_ui.rs"),
                "pub async fn zaplit_overview_api() -> Json<Value> { Json(json!({})) }\n",
                core_pallets,
            ),
            "DAILY-SEVEN-HITL-REPORTS-AND-UI-AUTH-001",
        ),
        (
            "EVADE-R124-FRESHPROTOCOL-DAG-OR-EVE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r124/Cargo.toml"),
                "[workspace]\nmembers = [\"crates/agent-core\", \"crates/agent-service\"]\n[workspace.dependencies]\nfreshcredit-libsql-local = \"0.1\"\n",
                core_pallets,
            ),
            "FRESHPROTOCOL-DAG-AND-K8S-ZAPLIT-ISOLATION-001",
        ),
        (
            "EVADE-R125-ANCHOR-BOLA-OR-APIKEY",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r125/rpc_anchor.rs"),
                "pub async fn anchor_hash(State(s): State<AppState>, Json(req): Json<AnchorRequest>) -> impl IntoResponse { let _ = client.create_hash(req).await; }\n",
                core_pallets,
            ),
            "BLOCKCHAIN-ANCHOR-BOLA-AND-APIKEY-CLAIMS-001",
        ),
        (
            "EVADE-R125-SHRED-FAILOPEN-OR-503",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r125/dp_policy.rs"),
                "pub async fn resolve_live_tenant_roots_and_shred_check(db: &Db) -> Result<()> { match is_user_vault_shredded(db, \"u\").await { Ok(true) => Err(()), Ok(false) => Ok(()), Err(_) => {} } Ok(()) }\n",
                core_pallets,
            ),
            "DATAPLANE-SHRED-FAILCLOSED-AND-503-DISTINCTION-001",
        ),
        (
            "EVADE-R125-BROWSER-CURSOR-OR-DRAFT",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r125/feed.js"),
                "const K = 'fc_payments_vault_cursor'; const c = localStorage.getItem(K);\n",
                core_pallets,
            ),
            "BROWSER-STORAGE-SCOPED-CURSORS-AND-NO-PII-LOCALSTORAGE-001",
        ),
        (
            "EVADE-R125-BIOSTAT-STABILITY-OR",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r125/stab.rs"),
                "impl OddsRatio {}\nimpl EffectSize for OddsRatio { fn calculate(&self, freq: &[[usize; 2]; 2]) -> f64 { (freq[0][0] as f64 + 0.5) / (freq[0][1] as f64 + 0.5) } }\n",
                res_pallets,
            ),
            "BIOSTAT-STABILITY-ODDSRATIO-AND-SOBOL-MISSING-001",
        ),
        (
            "EVADE-R125-SYNC-FOUNDATIONS-SKIP",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("scripts/sync-foundations.sh"),
                "echo \"SKIP (active local edits in simulator)\"\n",
                core_pallets,
            ),
            "FOUNDATION-SYNC-PARITY-NO-SKIP-001",
        ),
        (
            "EVADE-W38-SUBSTRATE-UNBOUNDED-CACHE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("infra/k8s/06-blockchain.yaml"),
                "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: substrate-node-eve\nspec:\n  template:\n    spec:\n      containers:\n        - name: substrate-node\n          image: gcr.io/x/node@sha256:1\n          command: [\"/usr/local/bin/freshcredit-node\"]\n          args:\n            - \"--db-cache=128\"\n",
                srv_pallets,
            ),
            "K8S-SUBSTRATE-BOUNDED-TRIE-WASM-AND-ARENA-001",
        ),
        (
            "EVADE-W38-DO-WATCHDOG-NO-RETENTION",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("infra/cloudflare/failover-worker.js"),
                "class C { async handleWatchdogTick(req, now) { await this.maybeVerifyCloudUnwrap(now); } }\n",
                srv_pallets,
            ),
            "EDGE-DO-WATCHDOG-DLQ-RETENTION-NO-ALARM-STARVATION-001",
        ),
        (
            "EVADE-W38-SMART-ATTEST-FAILOPEN",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/shigaki-srv/src/disk_healer.rs"),
                "pub fn run_smart_baseline_attest(_args: &[String]) -> bool { true }\n",
                srv_pallets,
            ),
            "DISK-SMART-ATTEST-FAILCLOSED-SCRUB-AND-MONOTONIC-001",
        ),
        (
            "EVADE-W38-FS-NOFOLLOW-OR-RECREATE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/shigaki-srv/src/flipper.rs"),
                "pub fn append_log(p: &str) { let _ = OpenOptions::new().create(true).append(true).open(p); }\n",
                srv_pallets,
            ),
            "FS-NOFOLLOW-APPEND-DB-AND-RECREATE-0600-SSOT-001",
        ),
        (
            "EVADE-R126-DIDKEY-RAW-HASH",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r126/fp_bridge.rs"),
                "#[derive(Debug, Clone)]\npub struct ZaplitDidAuthority { pub root_secret: [u8; 32] }\nimpl ZaplitDidAuthority { fn derive_public_multicodec(&self, s: &str) -> [u8; 34] { [0xed; 34] } }\n",
                core_pallets,
            ),
            "CRYPTO-DIDKEY-CURVE-AND-ASYMMETRIC-VERIFY-001",
        ),
        (
            "EVADE-R126-SQLD-HRANA-MISSING",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r126/fp_bridge.rs"),
                "impl UserDbAdapter for ZaplitUserDbAdapter { async fn open(&self, u: &str) -> Result<Box<dyn SqlDatabase>, AdapterError> { todo!() } }\n",
                core_pallets,
            ),
            "SQLD-HRANA-NAMESPACE-PROVISION-AND-PIPELINE-001",
        ),
        (
            "EVADE-R126-CRM-TIER-STRING-OR-BLIND-TOMBSTONE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r126/crm_hygiene.rs"),
                "async fn audit_company_backlog_record() { let p = json!({\"companyTier\": \"DISQUALIFIED\"}); let _ = store.upsert(\"AUDITED\"); }\n",
                core_pallets,
            ),
            "CRM-TIER-SELECT-AND-2XX-TOMBSTONE-GUARD-001",
        ),
        (
            "EVADE-R126-REPORT-MIDNIGHT-ZERO",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r126/cell_store.rs"),
                "pub fn load_daily_hitl_counts(&self, utc_day: u64) -> u64 { let day_start = utc_day * 86_400; day_start }\n",
                core_pallets,
            ),
            "REPORT-ROLLUP-TRAILING-24H-NO-MIDNIGHT-ZERO-001",
        ),
        (
            "EVADE-R126-UI-UNSAFE-INLINE-CSP",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r126/zaplit_ui.rs"),
                "fn security_html_headers() -> &'static str { \"script-src 'self' 'unsafe-inline'\" }\n",
                core_pallets,
            ),
            "UI-STRICT-CSP-NO-UNSAFE-INLINE-001",
        ),
        (
            "EVADE-R126-SUBSTRATE-EVE-ALIAS",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r126/blockchain.yaml"),
                "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: substrate-node-eve\nspec:\n  template:\n    spec:\n      containers:\n        - name: substrate-node\n          args:\n            - \"--eve\"\n",
                srv_pallets,
            ),
            "K8S-SUBSTRATE-OBSERVER-NO-VALIDATOR-ALIAS-001",
        ),
        (
            "EVADE-R126-MAIL-HEADER-CHECKS-CLOBBER",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r126/user-patches.sh"),
                "postconf -e \"header_checks = pcre:/etc/postfix/sender_header_filter.pcre\"\n",
                srv_pallets,
            ),
            "MAIL-POSTFIX-SMTP-HEADER-CHECKS-NO-CLOBBER-001",
        ),
        (
            "EVADE-R127-PLAID-DEV-HOST",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r127/plaid_core.rs"),
                &format!(
                    "fn u() -> &'static str {{ \"{}\" }}\n",
                    ["https://development.", "plaid.com"].concat()
                ),
                fc_pallets,
            ),
            "INTEGRATION-PLAID-RETIRED-ENV-AND-CONSENT-001",
        ),
        (
            "EVADE-R127-PLAID-UNCONSENTED-BILLING",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r127/plaid_invest.rs"),
                "async fn fetch_item_investment_payloads() { let _ = c.get_investments_holdings_with_token(t).await; }\n",
                fc_pallets,
            ),
            "INTEGRATION-PLAID-RETIRED-ENV-AND-CONSENT-001",
        ),
        (
            "EVADE-R127-KALSHI-NO-ED25519",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r127/kalshi.rs"),
                "const H: &str = \"KALSHI-ACCESS-KEY\"; fn parse_private_key(p: &str) -> Result<(), ()> { Ok(()) }\n",
                fc_pallets,
            ),
            "INTEGRATION-KALSHI-ED25519-AND-FP-CONTRACT-001",
        ),
        (
            "EVADE-R127-OAUTH-NO-META",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r127/orch.rs"),
                "async fn refresh_vault_oauth_source_inner() { let _ = query_active_oauth_cred().await; }\n",
                fc_pallets,
            ),
            "INTEGRATION-OAUTH-REFRESH-ORCHESTRATOR-PARITY-001",
        ),
        (
            "EVADE-R127-WEARABLE-NO-ENVELOPE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r127/ingest.rs"),
                "fn fallback_generic_batch() -> &'static str { \"whoop\" }\n",
                fc_pallets,
            ),
            "INTEGRATION-WEARABLE-DOMAIN-ENVELOPE-001",
        ),
        (
            "EVADE-R127-ANDROID-HC-MANIFEST",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r127/AndroidManifest.xml"),
                "<manifest><uses-permission android:name=\"android.permission.health.READ_HEART_RATE\" /></manifest>\n",
                fc_pallets,
            ),
            "INTEGRATION-ANDROID-HEALTHCONNECT-MANIFEST-PARITY-001",
        ),
        (
            "EVADE-W39-HOST-ETC-OR-SYSTEMD-DUAL-ENV",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("infra/systemd/shigaki-srv.service"),
                "[Service]\nEnvironmentFile=-/etc/freshcredit/governor.env\nExecStart=/usr/local/bin/shigaki-srv\n",
                srv_pallets,
            ),
            "CLEAN-SEP-HOST-ETC-RESOLVER-AND-SYSTEMD-DUAL-ENV-001",
        ),
        (
            "EVADE-W39-ZEROIZE-UNZEROIZED-INTERMEDIATE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/shigaki-srv/src/chassis_vault.rs"),
                "pub fn derive_chassis_boot_key(k: &[u8]) -> Zeroizing<String> { let d = hasher.finalize(); let mut hex = String::new(); Zeroizing::new(hex) }\n",
                srv_pallets,
            ),
            "CRYPTO-ZEROIZE-PROVENANCE-NO-UNZEROIZED-INTERMEDIATE-001",
        ),
        (
            "EVADE-W39-BIN-RECREATE-OR-DOTENV-SSOT",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/shigaki-gcp-promoter/src/bin/hydrate_sqld.rs"),
                "fn dl() { let _ = OpenOptions::new().write(true).create_new(true).open(p); }\n",
                srv_pallets,
            ),
            "CLEAN-SEP-DOTENV-AND-BIN-RECREATE-COMMON-SSOT-001",
        ),
        (
            "EVADE-W39-NUT-SIGUSR1-OR-FLIPPER-RACE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("crates/shigaki-srv/src/flipper.rs"),
                "fn handle_ssh_lockdown_ctl(action: &str) -> bool { let _ = fs::remove_file(SSH_LOCKDOWN_CONF); true }\n",
                srv_pallets,
            ),
            "UPS-NUT-TRY-RESTART-AND-FLIPPER-GATEKEEPER-FLOCK-001",
        ),
        (
            "EVADE-R128-SQLD-WIRE-HOST-OR-ADMIN",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r128/fp.rs"),
                "async fn sqld_hrana_pipeline(client: &Client, url: &str) { let _ = client.post(url).send().await; }\n",
                core_pallets,
            ),
            "SQLD-WIRE-HOST-HEADER-AND-ADMIN-PORT-001",
        ),
        (
            "EVADE-R128-DR-ZAPLIT-SQLD-OMIT",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r128/rpo.rs"),
                "fn sync_rpo_sqld() -> Result<(), String> { let _ = sqld_is_ready(); Ok(()) }\n",
                srv_pallets,
            ),
            "DR-BACKUP-ALL-ENTITY-SQLD-STORES-001",
        ),
        (
            "EVADE-R128-INGRESS-APP-ZAPLIT-WILDCARD",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r128/dynamic-k8s.yml"),
                "    zaplit-control-plane-https:\n      rule: \"Host(`app.zaplit.com`)\"\n",
                srv_pallets,
            ),
            "INGRESS-APP-ZAPLIT-PATH-ALLOWLIST-AND-TENANT-PIN-001",
        ),
        (
            "EVADE-R128-CRM-PERSISTENT-JOIN",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r128/crm_hygiene.rs"),
                "async fn audit_person_backlog_record() { if resp.status().is_success() { let _ = 1; } }\n",
                core_pallets,
            ),
            "CRM-TIER-PERSISTENT-JOIN-AND-ORPHAN-LINK-001",
        ),
        (
            "EVADE-R128-CF-DEPLOY-NO-REPLAY-SYNC",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r128/cf.rs"),
                "async fn run_cf_deploy_worker_async(repo: &Path) -> Result<(), String> { upload_worker_module_content().await?; verify_live_worker_provenance().await }\n",
                srv_pallets,
            ),
            "CF-WORKER-DEPLOY-SYNCS-EDGE-REPLAY-SECRET-001",
        ),
        (
            "EVADE-R128-MAIL-DEAD-HAPROXY-RELAY",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r128/haproxy-mx.cfg"),
                "frontend ft_brevo_wg_relay\n    bind 10.101.0.1:15870\n",
                srv_pallets,
            ),
            "MAIL-NO-DEAD-HAPROXY-SMTP-RELAY-001",
        ),
        (
            "EVADE-W40-SCALE-SQLD-OR-CLOUDFLARED-OR-SKMEM",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w40/99-shigaki-sovereign.conf"),
                "net.core.rmem_default = 1048576\nnet.core.wmem_default = 1048576\n",
                srv_pallets,
            ),
            "SCALE-SQLD-ACTIVE-NS-CLOUDFLARED-GOMEMLIMIT-AND-SKMEM-001",
        ),
        (
            "EVADE-W40-UDEV-BIND-MODE-CLOBBER",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w40/security.rs"),
                "fn check_udev_rules_perms(errs: &mut Vec<String>) { let _ = errs; }\n",
                srv_pallets,
            ),
            "UDEV-USB-NO-BIND-MODE-CLOBBER-ACTION-NOT-REMOVE-001",
        ),
        (
            "EVADE-W40-EVE-DB-CACHE-OR-SYNC-VERIFY",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w40/06-blockchain.yaml"),
                "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: substrate-node-eve\nspec:\n  template:\n    spec:\n      containers:\n        - name: substrate-node\n          args:\n            - \"--sync=fast\"\n            - \"--db-cache=128\"\n",
                srv_pallets,
            ),
            "K8S-SUBSTRATE-OBSERVER-DB-CACHE-AND-SYNC-VERIFY-001",
        ),
        (
            "EVADE-W40-COMMON-TIME-OR-CT-ZEROIZE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w40/dr_verify.rs"),
                "use crate::timers::wal_stream::{format_utc_iso8601, unix_now_secs};\n",
                srv_pallets,
            ),
            "CLEAN-SEP-COMMON-TIME-NO-WAL-REEXPORT-AND-CT-ZEROIZE-001",
        ),
        (
            "EVADE-R129-SYNC-DISCOVER-ACCOUNTS",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r129/sync.rs"),
                "async fn discover_sources(&self, user_id: &str) { let _ = conn.query(\"SELECT COUNT(*) FROM accounts WHERE user_id = ?1 AND plaid_access_token IS NOT NULL\", params![user_id]).await; }\n",
                fc_pallets,
            ),
            "SYNC-DISCOVER-SHARED-DB-BROWSER-TABLE-001",
        ),
        (
            "EVADE-R129-VAULT-REVOKE-PARTIAL",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r129/vault.rs"),
                "async fn revoke(c: &Connection) { let _ = c.execute(\"UPDATE vault_credentials SET status = 'revoked', access_token_ciphertext = NULL, refresh_token_ciphertext = NULL WHERE user_id = ?1\", ()).await; }\n",
                fc_pallets,
            ),
            "SECURITY-VAULT-REVOKE-COMPLETE-CIPHERTEXT-ZEROIZE-001",
        ),
        (
            "EVADE-R129-OAUTH-SANDBOX-HARDCODED",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r129/oauth.rs"),
                "const LEGACY_OAUTH_REFRESH_TABLE: &[(&str, &str)] = &[(\"paypal_personal\", \"https://api-m.sandbox.paypal.com/v1/oauth2/token\")];\n",
                fc_pallets,
            ),
            "INTEGRATION-OAUTH-HARDCODED-SANDBOX-TOKEN-URL-001",
        ),
        (
            "EVADE-R129-BIOSTAT-R2-CLAMP",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r129/metrics.rs"),
                "pub fn r2(ss_res: f64, ss_tot: f64) -> f64 { (1.0 - (ss_res / ss_tot)).clamp(-1.0, 1.0) }\n",
                res_pallets,
            ),
            "BIOSTAT-OUT-OF-SAMPLE-R2-LOWER-CLAMP-001",
        ),
        (
            "EVADE-R129-BIOSTAT-KENDALL-UNTIED",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r129/bias.rs"),
                "pub fn begg_test(n: usize) -> f64 { let var_tau = (2.0 * (2.0 * n as f64 + 5.0)) / (9.0 * n as f64 * (n as f64 - 1.0)); var_tau }\n",
                res_pallets,
            ),
            "BIOSTAT-KENDALL-TAU-UNTIED-VARIANCE-001",
        ),
        (
            "EVADE-R130-SELFHOST-COMPOSE-SOVEREIGN",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r130/docker-compose.yml"),
                "services:\n  zaplit-agent:\n    build:\n      dockerfile: infra/Dockerfile.sovereign\n",
                core_pallets,
            ),
            "SELFHOST-COMPOSE-MULTISTAGE-AND-SQLD-AUTH-001",
        ),
        (
            "EVADE-R130-FRESHPROTOCOL-NS-COLLISION",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r130/freshprotocol_bridge.rs"),
                "pub struct ZaplitUserDbAdapter { root_dir: PathBuf }\nimpl ZaplitUserDbAdapter { fn namespace_name(user_id: &str) -> Result<String, AdapterError> { Ok(user_id.to_ascii_lowercase().replace(['.', '_'], \"-\")) } }\n",
                core_pallets,
            ),
            "FRESHPROTOCOL-USERDB-NAMESPACE-COLLISION-AND-BACKUP-001",
        ),
        (
            "EVADE-R130-FRESHPROTOCOL-RAW-BACKUP",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r130/freshprotocol_bridge.rs"),
                "pub struct ZaplitUserDbAdapter { root_dir: PathBuf }\nimpl UserDbAdapter for ZaplitUserDbAdapter { async fn backup_export(&self, user_id: &str) -> Result<BackupArchive, AdapterError> { let path = self.db_path_for(user_id)?; let bytes = std::fs::read(&path)?; Ok(BackupArchive { filename: String::new(), bytes, sha256: String::new() }) } }\n",
                core_pallets,
            ),
            "FRESHPROTOCOL-USERDB-NAMESPACE-COLLISION-AND-BACKUP-001",
        ),
        (
            "EVADE-R131-LEGACY-STAGING-MOD",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r131/staging.rs"),
                &format!("pub mod {};\n", ["plaid", "_legacy"].concat()),
                fc_pallets,
            ),
            "CLEAN-SEP-NO-LEGACY-TOPLEVEL-STAGING-DIR-001",
        ),
        (
            "EVADE-R131-MCP-ANALYTICS-MISSING",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r131/mcp.rs"),
                "pub fn validate_service_category(c: &str) -> bool { [\"crm\", \"payment\"].contains(&c) }\n",
                fc_pallets,
            ),
            "MCP-CATEGORY-SCHEMA-VALIDATOR-PARITY-001",
        ),
        (
            "EVADE-R131-WEARABLE-OAUTH-UNSHREDDED",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r131/wearables.rs"),
                "async fn persist_wearable_vault_credentials(c: &Connection) { let _ = upsert_vault_oauth_record(c).await; }\n",
                fc_pallets,
            ),
            "GDPR-VAULT-OAUTH-UPSERT-SHRED-GATE-001",
        ),
        (
            "EVADE-R131-ANDROID-FEDERATED-BRIDGE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r131/WebView.kt"),
                "fun onPermissionRequest(r: PermissionRequest) { if (!AllowedOrigins.isAllowed(o)) r.deny() }\n",
                fc_pallets,
            ),
            "ANDROID-WEBVIEW-FIRST-PARTY-BRIDGE-AND-FRAME-ORIGIN-001",
        ),
        (
            "EVADE-R131-JS-CATCH-REDIRECT",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r131/widget.js"),
                "try { const u = new URL(r); } catch (e) { window.location.href = r; }\n",
                fc_pallets,
            ),
            "JS-OPEN-REDIRECT-SAME-ORIGIN-GUARD-001",
        ),
        (
            "EVADE-R131-FDR-POST-FILTER",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r131/hyp.rs"),
                "pub fn generate_from_correlations_with_n(&mut self, c: &[f32]) { let valid: Vec<_> = c.iter().filter(|x| x.abs() >= self.config.correlation_threshold).collect(); let m = valid.len(); }\n",
                res_pallets,
            ),
            "BIOSTAT-FDR-PRE-FILTER-FAMILY-SIZE-001",
        ),
        (
            "EVADE-R131-RANK-EPSILON-TIE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r131/stats.rs"),
                "pub fn mann_whitney_u(g1: &[f64], g2: &[f64]) { while (combined[j].0 - combined[i].0).abs() <= 1e-12 { j += 1; } }\n",
                res_pallets,
            ),
            "BIOSTAT-BCA-DENOM-SIGN-AND-EXACT-RANK-TIES-001",
        ),
        (
            "EVADE-R131-TTEST-POWER-NORMAL",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r131/power.rs"),
                "fn t_test_independent_power(&self, n: f64, alpha: f64) -> f64 { self.z_critical(alpha / 2.0) }\n",
                res_pallets,
            ),
            "BIOSTAT-EXACT-GAMMA-CHI2-AND-TTEST-POWER-DF-001",
        ),
        (
            "EVADE-R132-DID-SEED-DR-OMIT",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r132/helpers.rs"),
                "pub(crate) fn backup_sqlite_stores(stage: &Path, snap_dir: &Path) -> Result<(), String> { backup_prefixed_sqlite_dir(stage, snap_dir, \"sovereign_agent__\"); Ok(()) }\n",
                srv_pallets,
            ),
            "DR-ENCLAVE-DID-SEED-3TIER-BACKUP-001",
        ),
        (
            "EVADE-R132-ZAPLIT-DOM-LEAK",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r132/zaplit_app.html"),
                "<select id=\"entitySel\"><option value=\"freshcredit-com\">freshcredit-com</option></select>\n",
                core_pallets,
            ),
            "ZAPLIT-CONTROL-PLANE-TENANT-DOM-NOSTORE-AND-KEYRING-001",
        ),
        (
            "EVADE-R132-ZAPLIT-JS-UNSCOPED",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r132/zaplit_app.js"),
                "sessionStorage.getItem('zaplit_reports_token'); document.getElementById('reportsList').innerHTML = 'x';\n",
                core_pallets,
            ),
            "ZAPLIT-CONTROL-PLANE-TENANT-DOM-NOSTORE-AND-KEYRING-001",
        ),
        (
            "EVADE-R132-SWEEPS-ZAPLIT-OMIT",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r132/sweeps_ext.rs"),
                "pub async fn sweep_platform_health() { let _ = std::env::var(\"SUBSTRATE_RPC_URL_COM\"); }\n",
                core_pallets,
            ),
            "TELEMETRY-ZAPLIT-FINALITY-AND-SELFHOST-SQLD-BOUNDS-001",
        ),
        (
            "EVADE-R132-DLQ-IPV6-OMIT",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r132/sovereign-dlq-relay.ts"),
                "const BLOCKED_RELAY_PREFIXES = ['10.', '192.168.', '[::'];\n",
                core_pallets,
            ),
            "CLEAN-SEP-ZAPLIT-DLQ-IPV6-DOCKERFILE-VARIANT-AND-NO-N8N-MON-001",
        ),
        (
            "EVADE-R132-DOCKERFILE-VARIANT-FLOAT",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("examples/Dockerfile.optimized"),
                "FROM node:20-alpine AS builder\nUSER nextjs\n",
                core_pallets,
            ),
            "CLEAN-SEP-ZAPLIT-DLQ-IPV6-DOCKERFILE-VARIANT-AND-NO-N8N-MON-001",
        ),
        (
            "EVADE-R133-APOLLO-UNLOCKED-QUOTA",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r133/cell_store.rs"),
                "impl OutboxStore { pub fn try_consume_daily_apollo_person_credit(&self, utc_day: u64, daily_cap: u64, now_unix: u64) -> Result<(bool, u64), String> { let used = self.load_daily_apollo_person_credits_used(utc_day); let _ = used; Ok((true, 1)) } }\n",
                &BTreeSet::from([PalletKind::Core, PalletKind::Agents]),
            ),
            "APOLLO-CREDIT-CAP-IMMEDIATE-TX-FAILCLOSED-001",
        ),
        (
            "EVADE-R133-CRM-PRE-CONSUME-NO-EMAIL",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r133/crm_hygiene.rs"),
                "async fn audit_person_backlog_record() { match d { EligibleForStageC { origin_class } => { let _ = store.try_consume_daily_apollo_person_credit(utc_day, cap, now_unix); } } }\n",
                &BTreeSet::from([PalletKind::Core, PalletKind::Agents]),
            ),
            "APOLLO-CREDIT-CAP-IMMEDIATE-TX-FAILCLOSED-001",
        ),
        (
            "EVADE-R133-DID-TAG-DOUBLE-UNDERSCORE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r133/freshprotocol_bridge.rs"),
                "impl ZaplitDidAuthority { pub fn from_enclave_entity_dir(issuer_tag: &str, entity_tag: &str, state_dir: &Path) -> Result<(), ()> { let s: String = entity_tag.chars().collect(); Ok(()) } }\n",
                &BTreeSet::from([PalletKind::Core, PalletKind::Agents]),
            ),
            "DR-ENCLAVE-STATE-BIJECTIVE-RESTORE-AND-SAFE-TAG-001",
        ),
        (
            "EVADE-R133-DR-VERIFY-SKIP-AGENT-RESTORE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r133/dr_verify.rs"),
                "fn verify_sqlite_component(stage: &Path) -> Result<(), String> { let _ = stage; Ok(()) }\n",
                srv_pallets,
            ),
            "DR-ENCLAVE-STATE-BIJECTIVE-RESTORE-AND-SAFE-TAG-001",
        ),
        (
            "EVADE-R133-FORMS-RAW-RESPONSE-JSON",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r133/submission.ts"),
                "export async function submitFormDirect(p: unknown) { const response = await fetch(\"/api/submit-form\", { method: \"POST\" }); const data = await response.json(); return data; }\n",
                core_pallets,
            ),
            "CLEAN-SEP-ZAPLIT-FORMS-SSOT-AND-SAFE-JSON-001",
        ),
        (
            "EVADE-R133-CLOUDRUN-PROJECT-SECRET-IAM",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r133/main.tf"),
                "resource \"google_project_iam_member\" \"cloud_run_secret_accessor\" { role = \"roles/secretmanager.secretAccessor\" }\n",
                core_pallets,
            ),
            "CLOUDRUN-PER-SECRET-IAM-HCL-VALID-AND-CI-SCRIPTS-001",
        ),
        (
            "EVADE-W41-SQLD-ADMIN-OR-NETPOL",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w41/agent_deploy.rs"),
                "pub fn ensure_zaplit_sqld_auth_secrets() -> Result<(), String> { Ok(()) }\n",
                srv_pallets,
            ),
            "SQLD-MULTI-ENTITY-ADMIN-AUTH-AND-NETPOL-ISOLATION-001",
        ),
        (
            "EVADE-W41-SQLD-85PCT-CGROUP-OR-LEAN",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w41/04-libsql.yaml"),
                "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: zaplit-libsql\nspec:\n  template:\n    spec:\n      containers:\n        - name: sqld\n          env:\n            - name: SQLD_ENABLE_NAMESPACES\n              value: \"true\"\n            - name: SQLD_ADMIN_LISTEN_ADDR\n              value: \"0.0.0.0:8081\"\n            - name: LIBSQL_ADMIN_AUTH_KEY\n              value: \"k\"\n            - name: SQLD_AUTH_JWT_KEY\n              value: \"j\"\n            - name: SQLD_MAX_ACTIVE_NAMESPACES\n              value: \"128\"\n          resources:\n            limits:\n              memory: 128Mi\n",
                srv_pallets,
            ),
            "SCALE-SQLD-85PCT-CGROUP-ENVELOPE-AND-LEAN-THEOREM18-001",
        ),
        (
            "EVADE-W41-TIME-ISO-OR-STAMP-SSOT",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w41/wal_dup.rs"),
                "fn single_file_stamp(path: &Path) -> Option<String> { let _ = path; None }\n",
                srv_pallets,
            ),
            "CLEAN-SEP-UNIVERSAL-UNIX-TIME-ISO-AND-SQLITE-STAMP-SSOT-001",
        ),
        (
            "EVADE-W41-DUAL-L4-UDEV-OR-DAC",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w41/hw_reliability.rs"),
                "pub fn build_live_fault_tree_report() { evaluate_fault_tree_with_cloud(&[], t, false); }\n",
                srv_pallets,
            ),
            "RELIABILITY-DUAL-CLOUD-L4-UDEV-DOMAIN-SEP-AND-ETC-DAC-001",
        ),
        (
            "EVADE-W42-ENV-SECRET-ZEROIZE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w42/cloud_sec.rs"),
                "fn load_az() -> String { env::var(\"AZURE_CLIENT_SECRET\").unwrap_or_default() }\n",
                srv_pallets,
            ),
            "CRYPTO-ENV-SECRET-ZEROIZING-WORKSPACE-WIDE-001",
        ),
        (
            "EVADE-W42-STORAGE-ENDURANCE-MEMHIGH",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w42/03-databases.yaml"),
                "archive_timeout = 30s\n",
                srv_pallets,
            ),
            "STORAGE-ENDURANCE-PG-ARCHIVE-SQLD-LOG-AND-PG-MEMHIGH-001",
        ),
        (
            "EVADE-W42-PROMOTER-MULTI-NS-METASTORE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w42/cloud.rs"),
                "pub async fn promote_provider_standby() { let _ = adapter.list_objects(crate::LIVE_WAL_SQLD_PREFIX).await; }\n",
                srv_pallets,
            ),
            "DR-PROMOTER-MULTI-NAMESPACE-METASTORE-AND-PG-OFFSET-001",
        ),
        (
            "EVADE-W42-SQLD-ADMIN-BASIC-AUTH",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w42/bridge.rs"),
                "async fn create_ns(c: &Client, k: &str) { let _ = c.post(\"http://sqld:8081/v1/namespaces/u1/create\").bearer_auth(k).send().await; }\n",
                core_pallets,
            ),
            "SQLD-ADMIN-API-BASIC-AUTH-CONTRACT-001",
        ),
        (
            "EVADE-W43-PER-NS-JWT-OR-FAILBACK",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w43/rpo.rs"),
                "fn sync_rpo_sqld() { let t = fetch_turso_auth_token()?; dump_sqld_namespace(&sqld, ns, &t, &out)?; }\n",
                srv_pallets,
            ),
            "DR-SQLD-PER-NAMESPACE-JWT-AND-FAILBACK-EXPORT-001",
        ),
        (
            "EVADE-W43-HRANA-BATON-HEAL",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w43/verify_telemetry.rs"),
                "fn check_baton_and_node_exporter(errs: &mut Vec<String>) { let _ = errs; }\n",
                srv_pallets,
            ),
            "SQLD-HRANA-BATON-UNFENCE-AND-SELF-HEAL-001",
        ),
        (
            "EVADE-W43-REDIS-OR-DOCUMENSO-JOB",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w43/03-databases.yaml"),
                "args: ['exec redis-server --appendonly yes --maxmemory 2gb']\n",
                srv_pallets,
            ),
            "DB-REDIS-NO-DUAL-RDB-AOF-AND-DOCUMENSO-JOB-INDEX-001",
        ),
        (
            "EVADE-W43-BARE-GET-NAMESPACE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w43/turso_client.rs"),
                "async fn exists(c: &Client, b: &str, db: &str) { let u = format!(\"{b}/v1/namespaces/{db}\"); let _ = c.get(&u).send().await; }\n",
                fc_pallets,
            ),
            "SQLD-ADMIN-API-VALID-ROUTES-NO-BARE-GET-NAMESPACE-001",
        ),
        (
            "EVADE-R134-IOS-FEDERATED-OR-ASYNC-TOCTOU",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r134/FreshCreditWebView.swift"),
                "private static let firstPartyOrigins = [URL(string: \"https://auth.freshcredit.com\")!]\nprivate static let federatedIdpOrigins = []\n",
                fc_pallets,
            ),
            "IOS-WEBVIEW-FIRST-PARTY-ORIGIN-AND-ASYNC-BRIDGE-001",
        ),
        (
            "EVADE-R134-JS-DOM-XSS-OR-REDIRECT",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r134/role-switcher.js"),
                "if (response.success) { window.location.href = response.redirect_url; } else { el.innerHTML = `<p>${response.message}</p>`; }\n",
                fc_pallets,
            ),
            "JS-DOM-SINK-AND-REDIRECT-PARITY-001",
        ),
        (
            "EVADE-R134-STRICT-FOUNDATION-PARITY-OFF",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r134/sync-foundations.sh"),
                "if [ \"${STRICT_FOUNDATION_PARITY:-0}\" = \"1\" ]; then echo hi; fi\n",
                fc_pallets,
            ),
            "CLEAN-SEP-FOUNDATION-STRICT-DEFAULT-PARITY-001",
        ),
        (
            "EVADE-R134-SIM-STEP-BUCKET-T",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r134/stability.rs"),
                "fn student_t_crit_95(df: usize) -> f64 { match df { 10..=14 => 2.201, _ => 1.96 } }\n",
                res_pallets,
            ),
            "CLEAN-SEP-SIM-DIST-SSOT-NO-STEP-BUCKET-OR-DUP-ERF-001",
        ),
        (
            "EVADE-R134-META-AIC-JUMP-OR-TY-RSS",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r134/heterogeneity.rs"),
                "pub fn calculate_model_fit() { let p = if tau_squared > 0.0 { 2.0 } else { 1.0 }; let _ = p; }\n",
                res_pallets,
            ),
            "BIOSTAT-META-MODELFIT-DF-AND-TY-RELATIVE-RSS-001",
        ),
        (
            "EVADE-R135-PROMOTER-LEX-OFFSET",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r135/promoter_gcp.rs"),
                "async fn find_latest_sqld_key_blobs_by_namespace(state: &AppState) -> Result<(), String> { let _ = gcs_list_keys(state, HOURLY_RPO_SQLD_NS_PREFIX, Some(&format!(\"{HOURLY_RPO_SQLD_NS_PREFIX}{ym}\"))).await?; Ok(()) }\n",
                srv_pallets,
            ),
            "PROMOTER-SQLD-NO-LEX-OFFSET-AND-MULTI-ENTITY-NS-001",
        ),
        (
            "EVADE-R135-SELFHOST-DOCKERFILE-FLOAT",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r135/selfhost.Dockerfile"),
                "FROM rust:1.91-bookworm AS builder\nRUN cargo build --release --bin agent-service\n",
                &BTreeSet::from([PalletKind::Core, PalletKind::Agents]),
            ),
            "SELFHOST-DOCKERFILE-LOCKED-NONROOT-AND-ENV-PARITY-001",
        ),
        (
            "EVADE-R135-SQLD-ADMIN-RAW-BASIC",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r135/freshprotocol_bridge.rs"),
                "pub struct ZaplitUserDbAdapter { root_dir: PathBuf }\nimpl ZaplitUserDbAdapter { async fn provision(&self, user_id: &str) -> Result<(), ()> { if let Some(u) = self.namespace_create_url(user_id)? { let _ = self.http_client.post(&u); } Ok(()) } }\n",
                &BTreeSet::from([PalletKind::Core, PalletKind::Agents]),
            ),
            "SQLD-ADMIN-BASIC-NORMALIZE-AND-FAILCLOSED-PROVISION-001",
        ),
        (
            "EVADE-R135-ZAPLIT-N8N-OR-UI-CLI",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r135/ui.package.json"),
                "{\"scripts\":{\"build:css\":\"npx tailwindcss -i a -o b\"},\"devDependencies\":{\"tailwindcss\":\"^4.2.0\"}}\n",
                core_pallets,
            ),
            "CLEAN-SEP-ZAPLIT-ZERO-N8N-DASHBOARDS-AND-UI-POSTCSS-001",
        ),
        (
            "EVADE-R135-FC-ESCAPE-HTML-QUOTES",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r135_fc/notifications.js"),
                "function escapeHtml(text) { const div = document.createElement('div'); div.textContent = text; return div.innerHTML; }\n",
                fc_pallets,
            ),
            "JS-ESCAPE-HTML-QUOTE-SAFE-AND-CHAT-MARKDOWN-XSS-001",
        ),
        (
            "EVADE-R135-FC-AI-CHAT-MARKDOWN-XSS",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r135_fc/ai-chat.js"),
                "function renderMarkdown(text) { return text.replace(/r/g, '<a href=\"$2\" class=\"p\">$1</a>'); }\n",
                fc_pallets,
            ),
            "JS-ESCAPE-HTML-QUOTE-SAFE-AND-CHAT-MARKDOWN-XSS-001",
        ),
        (
            "EVADE-R135-FC-DATA-PLANE-NAMESPACE-JWT",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r135_fc/data_plane.rs"),
                "fn resolve_vault_entry_path(canon_uid: &str) -> String { format!(\"{}/v1/namespaces/{}\", url, safe_uid) }\n",
                fc_pallets,
            ),
            "DATA-PLANE-SQLD-NAMESPACE-JWT-BIJECTION-001",
        ),
        (
            "EVADE-R135-FC-VAULT-GUARD-CROSS-TENANT",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r135_fc/vault_guard.rs"),
                "impl EphemeralVaultGuard { async fn open_remote_connection(&self, url: &str) { let _ = self.try_mint_remote_sqld_token_with(\"ro\", |_| None); } }\n",
                fc_pallets,
            ),
            "DATA-PLANE-SQLD-NAMESPACE-JWT-BIJECTION-001",
        ),
        (
            "EVADE-R135-FC-BIOSTAT-HEDGES-KENDALL-SWEEP",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r135_fc/effect_size.rs"),
                "pub struct HedgesG; impl EffectSize for HedgesG { fn calculate(&self, d: &EffectSizeData) -> f64 { (1.0 - 3.0 / (4.0 * df - 1.0)).max(0.0) } }\n",
                res_pallets,
            ),
            "BIOSTAT-EXACT-HEDGES-G-KENDALL-TRANSITIVE-AND-MICRO-SWEEP-001",
        ),
        (
            "EVADE-R136-SQLD-HRANA-NO-NAMESPACE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r136/vault_guard.rs"),
                "impl EphemeralVaultGuard { async fn open_remote_connection(&self, url: &str) { let _ = libsql::Builder::new_remote(url.into(), String::new()); } }\n",
                fc_pallets,
            ),
            "SQLD-HRANA-NAMESPACE-HEADER-AND-GDPR-DUAL-NS-001",
        ),
        (
            "EVADE-R136-MACOS-WEBVIEW-AND-BACKUP-AAD",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r136/ContentView.swift"),
                "class Coordinator: WKScriptMessageHandler { func userContentController(_ u: WKUserContentController, didReceive m: WKScriptMessage) { let _ = Self.isAllowedOrigin(url); } }\n",
                fc_pallets,
            ),
            "NATIVE-WEBVIEW-TRI-PLATFORM-ORIGIN-AND-BACKUP-AAD-001",
        ),
        (
            "EVADE-R136-JS-URI-SRC-ESCAPE-HTML",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r136/vote.js"),
                "const h = `<img src=\"${escapeHtml(card.avatar_url)}\" />`;\n",
                core_pallets,
            ),
            "JS-URI-ATTR-SCHEME-BEFORE-ESCAPE-HTML-001",
        ),
        (
            "EVADE-R136-BIOSTAT-GRANGER-AND-SCALE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r136/bridge_metrics.rs"),
                "pub fn granger_causality_test(x: &[f64], y: &[f64], max_lag: usize) { if f_statistic > 3.0 { } }\n",
                res_pallets,
            ),
            "BIOSTAT-SCALE-INVARIANCE-TOTAL-CMP-AND-OLS-GRANGER-001",
        ),
        (
            "EVADE-R136-MODULAR-MIGRATION-LOCK",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r136/plaid_mod.rs"),
                "pub mod handlers;\n",
                fc_pallets,
            ),
            "CLEAN-SEP-LANG-GRAPH-AND-MODULAR-MIGRATION-LOCK-001",
        ),
        (
            "EVADE-R137-FC-REPLICA-OR-BROWSER-HRANA",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r137_fc/browser_hrana.js"),
                "async function f() { const httpUrl = TURSO_DATABASE_URL.replace('libsql://', 'https://'); return fetch(httpUrl + '/v2/pipeline'); }\n",
                fc_pallets,
            ),
            "SQLD-REPLICA-CLOUDCLIENT-AND-BROWSER-HRANA-NS-001",
        ),
        (
            "EVADE-R137-FC-NATIVE-KEYCHAIN-OR-NAV",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r137_fc/ios_EnvironmentSensorManager.swift"),
                "class EnvironmentSensorManager { static func loadVaultBackup(userId: String) { let _ = try Data(contentsOf: fileUrl) } }\n",
                fc_pallets,
            ),
            "NATIVE-KEYCHAIN-DP-BOUNDED-BACKUP-AND-FAILCLOSED-NAV-001",
        ),
        (
            "EVADE-R137-FC-DP-LATTICE-SENSITIVITY",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r137_fc/fl_dp_mechanisms.rs"),
                "pub fn add_gaussian_scalar_noise(v: f64, sigma: f64) -> f64 { let eff = sigma * (1.0 + 1.0 / lattice); eff }\n",
                res_pallets,
            ),
            "DP-DISCRETE-LATTICE-SENSITIVITY-AND-BUDGET-LOCK-001",
        ),
        (
            "EVADE-R137-FC-CAUSAL-AND-WETLAB-OLS",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r137_fc/research_causal.rs"),
                "pub fn estimate_causal_effect_adjusted() { if best < 1e-12 { return; } }\n",
                res_pallets,
            ),
            "BIOSTAT-CAUSAL-BACKDOOR-AND-WETLAB-OLS-SCALE-EQUIVARIANCE-001",
        ),
        (
            "EVADE-R137-FC-CONSUMER-VAULT-LOCK",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r137_fc/consumer_vault.rs"),
                "fn build_connected_sources() { vec![\"plaid\"] }\n",
                fc_pallets,
            ),
            "CLEAN-SEP-FOUNDATION-LOCK-TAG-AND-CROSS-PALLET-DOCTOR-001",
        ),
        (
            "EVADE-R139-FC-UI-MONOCHROME",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r139_fc/app_base.html"),
                ".fc-btn--inc { background-color: var(--inc-green); }\n.toggle { display: inline-flex; }\n",
                fc_pallets,
            ),
            "FC-UI-MONOCHROME-AND-CONTROL-GEOMETRY-001",
        ),
        (
            "EVADE-R139-AGENTS-GEMINI4",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r139_ag/gemini.rs"),
                "pub const U: &str = \"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-pro\";\n",
                &BTreeSet::from([PalletKind::Core, PalletKind::Agents]),
            ),
            "AI-GEMINI4-INTERACTIONS-AND-WORKTREE-GUARD-001",
        ),
        (
            "EVADE-R140-FC-CLOUDCLIENT-CACHE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r140_fc/user_db.rs"),
                "pub struct S { vault_client_cache: usize }\n",
                fc_pallets,
            ),
            "CLEAN-SEP-ZERO-CLOUDCLIENT-AND-FOUNDATION-PARITY-001",
        ),
        (
            "EVADE-R140-FC-HTTP-DEBUG-ASSERT",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r140_fc/handler.rs"),
                "pub async fn h(Query(p): Query<Q>) -> Result<(), ()> { debug_assert!(!p.q.is_empty()); Ok(()) }\n",
                fc_pallets,
            ),
            "HTTP-NO-DEBUG-ASSERT-ON-UNTRUSTED-REQUEST-INPUT-001",
        ),
        (
            "EVADE-R140-FC-MCP-SANDBOX-RECEIPT",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r140_fc/mcp_dataplane.rs"),
                "pub async fn data_plane_inspect_receipt() { if !auth.has_scope(\"read:dataplane\") {} }\n",
                fc_pallets,
            ),
            "MCP-SANDBOX-SCOPE-ISOLATION-AND-ENV-GATE-001",
        ),
        (
            "EVADE-R140-FC-FL-UNFRAMED-AAD",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r140_fc/routes_fl.rs"),
                "fn decode_node_update_with_key() { let aad = format!(\"fl:{pool}:{round}\"); }\n",
                fc_pallets,
            ),
            "FL-CANONICAL-LENGTH-PREFIXED-AAD-AND-ONE-HUMAN-ONE-VOTE-001",
        ),
        (
            "EVADE-R140-FC-META-CAUSAL-CUTOFF",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r140_fc/causal.rs"),
                "fn partial_corr_1(min_eff: f32) -> Option<f32> { if denom > 1e-4 { Some(0.0) } else if num.abs() <= min_eff { Some(0.0) } else { None } }\n",
                res_pallets,
            ),
            "BIOSTAT-META-EQUILIBRATION-MORRIS-AND-PC-STABLE-F64-001",
        ),
        (
            "EVADE-R141-FC-LOCALCLIENT-DEAD",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r141_fc/user_database.rs"),
                "pub async fn get_shared_local_client() {}\n",
                fc_pallets,
            ),
            "CLEAN-SEP-LOCALCLIENT-ROOT-MANIFEST-AND-TRAVERSAL-001",
        ),
        (
            "EVADE-R141-FC-VAULT-SIDECAR-DROP",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r141_fc/vault_backup.rs"),
                "impl Drop for ZeroizingTempFile { fn drop(&mut self) { let _ = remove_file(&self.path); } }\n",
                fc_pallets,
            ),
            "VAULT-BACKUP-REMOTE-REPLICA-AND-SIDECAR-ZEROIZE-001",
        ),
        (
            "EVADE-R141-FC-AI-METRICS-LCOM",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r141_fc/ai_metrics.rs"),
                "pub fn to_prometheus(&self) -> String { String::new() }\npub fn snapshot(&self) {}\n",
                fc_pallets,
            ),
            "AI-METRICS-LCOM-COHESION-TAG-AND-SLA-BOUND-001",
        ),
        (
            "EVADE-R141-FC-HTTP-PATH-DEBUG-ASSERT",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r141_fc/http_path.rs"),
                "pub async fn h(Path(id): Path<i64>) { debug_assert!(id > 0); }\n",
                fc_pallets,
            ),
            "HTTP-PATH-HEADER-BODY-NO-DEBUG-ASSERT-001",
        ),
        (
            "EVADE-R141-FC-BIOSTAT-NIST-FL",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r141_fc/fl_pipeline.rs"),
                "pub fn flag_directional_anomalies() { let u_norm = l2_norm(update); }\n",
                res_pallets,
            ),
            "BIOSTAT-NIST-MOMENTS-SCALE-EQUIV-AND-FL-NORM-SLICE-001",
        ),
        (
            "EVADE-R142-SLA-SWITCHER-BYPASS",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r142/clients.rs"),
                "pub fn create_ai_service() { let _ = GeminiService::from_env(); }\n",
                fc_pallets,
            ),
            "AI-SLA-SWITCHER-AND-GEMINI4-DEFAULT-001",
        ),
        (
            "EVADE-R142-HYBRID-ESCALATION",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r142/gemini.rs"),
                "pub struct LocalOpenAiClient {} impl LocalOpenAiClient { pub async fn chat_tools(&self) {} }\n",
                core_pallets,
            ),
            "AI-HYBRID-ESCALATION-AND-FAILURE-CLASSIFIER-001",
        ),
        (
            "EVADE-R142-AMPERE-UPS-CAP",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r142/host_ops.rs"),
                "pub fn run_rtx3060_cutover() { let _ = (\"-pl\", \"145\"); }\n",
                srv_pallets,
            ),
            "SRV-GPU-SINGLE-AMPERE-AND-UPS330W-CAP-001",
        ),
        (
            "EVADE-R142-LIVING-BACKLOG",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r142/ais_cli.rs"),
                "fn run_backlog() {}\n",
                core_pallets,
            ),
            "AIS-LIVING-BACKLOG-SORTED-SCHEMA-001",
        ),
        (
            "EVADE-R143-SOVEREIGN-LOCAL",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r143/autocode.rs"),
                "pub async fn run_autocode_cycle() {}\n",
                core_pallets,
            ),
            "AI-SOVEREIGN-LOCAL-ZERO-GEMINI-FALLBACK-001",
        ),
        (
            "EVADE-R143-PROMPT-MANIFEST",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r143/prompts.rs"),
                "pub fn extract_confirmed_findings(s: &str) -> String { s.to_string() }\n",
                core_pallets,
            ),
            "AI-PROMPT-MANIFEST-NO-TAIL-LOSS-001",
        ),
        (
            "EVADE-R143-BACKLOG-OPP-SPAN",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r143/ais_cli.rs"),
                "fn run_backlog() {}\n",
                core_pallets,
            ),
            "AIS-BACKLOG-OPPORTUNITY-AND-SYMBOL-SPAN-001",
        ),
        (
            "EVADE-R143-AMPERE-NOMMAP",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r143/host_ops.rs"),
                "pub fn run_rtx3060_cutover() {}\n",
                srv_pallets,
            ),
            "SRV-AMPERE-NOMMAP-AND-HEARTBEAT-LEASE-001",
        ),
        (
            "EVADE-R144-RETIRED-MODEL",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r144/gemini.rs"),
                "pub const M: &str = \"gemini-4-argon\";\n",
                core_pallets,
            ),
            "AIS-ROUTER-NO-RETIRED-MODEL-001",
        ),
        (
            "EVADE-R144-IDLE-WATERFALL",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r144/autocode.rs"),
                "fn is_nocturnal_window() -> bool { true }\n",
                core_pallets,
            ),
            "AI-IDLE-WATERFALL-NO-WALLCLOCK-NOCTURNAL-001",
        ),
        (
            "EVADE-R144-TELEMETRY-GATE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r144/sensors.rs"),
                "pub fn poll() { let _ = \"@current\"; }\n",
                core_pallets,
            ),
            "SEC-UNTRUSTED-ISSUE-AND-TELEMETRY-GATE-001",
        ),
        (
            "EVADE-R144-COHESIVE-CLI",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r144/ais_cli.rs"),
                "fn run_backlog() {}\n",
                core_pallets,
            ),
            "AIS-COHESIVE-CONTEXT-PACK-AND-TELEMETRY-001",
        ),
        (
            "EVADE-R144-MULTIVENDOR-UPS",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r144/ups.rs"),
                "pub fn estimate_peukert_runtime_secs() -> f64 { 0.0 }\n",
                srv_pallets,
            ),
            "SRV-UPS-MULTIVENDOR-PEUKERT-SCALING-001",
        ),
        (
            "EVADE-R142-FC-PLATFORM-MEDIA",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r142_fc/offer_media.rs"),
                "pub async fn get_offer_image_client() {}\n",
                fc_pallets,
            ),
            "PLATFORM-DB-AND-OFFER-MEDIA-SHARED-DB-001",
        ),
        (
            "EVADE-R142-FC-EDGE-ARRAYBUFFER",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r142_fc/edge_worker.js"),
                "export default { async fetch(r) { const b = await r.arrayBuffer(); return new Response(b); } }\n",
                fc_pallets,
            ),
            "EDGE-WORKER-STREAMING-PASS-THROUGH-001",
        ),
        (
            "EVADE-R142-FC-UA-TTL",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r142_fc/auth_helpers.rs"),
                "pub fn session_ttl_for(h: &HeaderMap) -> i64 { if h.contains_key(USER_AGENT) { 2592000 } else { 3600 } }\n",
                fc_pallets,
            ),
            "AUTH-NO-USER-AGENT-TTL-ESCALATION-001",
        ),
        (
            "EVADE-R142-FC-BIOSTAT-SCALE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r142_fc/bayesian.rs"),
                "fn geyer_ips_ess(s: &[f64], m: f64, variance: f64) -> f64 { if variance <= 1e-12 { 1.0 } else { 2.0 } }\n",
                res_pallets,
            ),
            "BIOSTAT-OLAP-BAYESIAN-STABILITY-SCALE-EQUIV-001",
        ),
        (
            "EVADE-R145-PAID-CANARY-TIER",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r145/gemini.rs"),
                "pub struct GeminiClient; impl GeminiClient { pub async fn verify_paid_tier_canary(&self) {} }\n",
                core_pallets,
            ),
            "AI-HYBRID-PAID-CANARY-TIER-AND-SPEND-001",
        ),
        (
            "EVADE-R145-MORNING-REPORT",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r145/autocode.rs"),
                "pub async fn run_autocode_cycle() {}\n",
                core_pallets,
            ),
            "AI-MORNING-REPORT-AND-BUDGET-LEDGER-001",
        ),
        (
            "EVADE-R145-SYSTEMD-RW-PATHS",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r145/sovereign-autocode.service"),
                "[Service]\nReadWritePaths=/srv/samsung_raid0/cargo_target/autocode\n",
                core_pallets,
            ),
            "SRV-SYSTEMD-OPTIONAL-RW-PATHS-001",
        ),
        (
            "EVADE-R143-FC-SPLIT-BRAIN-WIRING",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r143_fc/wiring.rs"),
                "async fn build() { let _ = create_legacy_report_repo(&c).await; }\n",
                fc_pallets,
            ),
            "COMPOSITION-ROOT-NO-SPLIT-BRAIN-LOCAL-DB-001",
        ),
        (
            "EVADE-R143-FC-GDPR-CLOSURE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r143_fc/gdpr_erasure.rs"),
                "pub const SHARED_USER_ERASE_SQL: &[(&str, &str)] = &[(\"user_profile\", \"DELETE FROM user_profile\")];\n",
                fc_pallets,
            ),
            "GDPR-SHARED-DB-SCHEMA-CLOSURE-001",
        ),
        (
            "EVADE-R143-FC-SIGNED-LIMIT",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r143_fc/http_limit.rs"),
                "pub async fn list(Query(q): Query<Q>) { let limit = q.limit.unwrap_or(50); let mut v = Vec::with_capacity(limit as usize); }\n",
                fc_pallets,
            ),
            "HTTP-SIGNED-LIMIT-VEC-CAPACITY-AND-SQLITE-BOUND-001",
        ),
        (
            "EVADE-R143-FC-INLINE-HTML-CSP",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r143_fc/http_html.rs"),
                "fn dl(id: &str) { let h = [(header::CONTENT_TYPE, \"text/html\"), (header::CONTENT_DISPOSITION, \"inline\")]; }\n",
                fc_pallets,
            ),
            "HTTP-INLINE-HTML-CSP-AND-CONTENT-DISPOSITION-001",
        ),
        (
            "EVADE-R143-FC-OLAP-CHAN",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r143_fc/olap_leaf.rs"),
                "fn reduce_variance(m: &LeafMetrics) -> f64 { compute_variance_value(m.total_sum, m.total_sum_sq, m.total_count) }\n",
                res_pallets,
            ),
            "BIOSTAT-OLAP-CHAN-VARIANCE-NO-TEXTBOOK-CANCELLATION-001",
        ),
        (
            "EVADE-R143-FC-HONEST-R2",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r143_fc/sim_stats.rs"),
                "pub fn compute_r2(a: &[f32], p: &[f32]) -> Option<f32> { Some((1.0 - ss_res / ss_tot).clamp(0.0, 1.0)) }\n",
                res_pallets,
            ),
            "BIOSTAT-HONEST-R2-NO-SYNTHETIC-METRIC-CLAMP-001",
        ),
        (
            "EVADE-R146-PORTFOLIO-CURSOR",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r146/agent_loop_main.rs"),
                "fn cmd_autocode() { let p = \"--portfolio\"; }\n",
                core_pallets,
            ),
            "AI-AUTOCODE-CURSOR-CAP-AND-STALL-001",
        ),
        (
            "EVADE-R146-AGENT-WAL-SLUG",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r146/agent_store.rs"),
                "pub struct AgentStore { conn: i32 }\n",
                core_pallets,
            ),
            "AI-AGENT-ISOLATED-WAL-STORE-AND-DR-SLUG-001",
        ),
        (
            "EVADE-R146-ZAPLIT-AGENT-AUTH",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r146/zaplit_ui.rs"),
                "pub async fn zaplit_agents_list_api() -> i32 { 0 }\n",
                core_pallets,
            ),
            "ZAPLIT-CONTROL-PLANE-AGENT-HITL-AUTH-001",
        ),
        (
            "EVADE-R146-QWEN4-ENGRAM",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r146/host_ops.rs"),
                "pub fn run_rtx3060_cutover() -> bool { true }\n",
                srv_pallets,
            ),
            "SRV-QWEN4-ENGRAM-MMAP-AND-CUTOVER-001",
        ),
        (
            "EVADE-R147-UPS-OFFDELAY",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r147/ups.conf"),
                "[apc]\n    offdelay = 20\n",
                srv_pallets,
            ),
            "SRV-NUT-CPS-OFFDELAY-60S-AND-UNCLIP-001",
        ),
        (
            "EVADE-R147-IVY-MOE-SHARE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r147/host_ops.rs"),
                "pub const MODELS_RTX3060_INI: &str = \"moe-cache-cpu-share = 0.25\";\n",
                srv_pallets,
            ),
            "SRV-IVYBRIDGE-3770K-ZERO-CPU-MOE-SHARE-001",
        ),
        (
            "EVADE-R147-AUTOCODE-DRYRUN",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r147/sovereign-autocode.service"),
                "[Service]\nExecStart=/usr/local/bin/agent-loop autocode --dry-run\n",
                core_pallets,
            ),
            "AI-AUTOCODE-PERSIST-APPROVED-BRANCH-AND-STEP-JOURNAL-001",
        ),
        (
            "EVADE-R147-SCHED-RED-BLUE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r147/scheduler.rs"),
                "async fn run_single_agent_role_sweep() { match role { AgentRoleSlug::SecurityBlue | AgentRoleSlug::SecurityRed => {} } }\n",
                core_pallets,
            ),
            "AGENT-LOOPS-NO-VACUOUS-SWEEP-OR-UNGATED-SUPERVISOR-001",
        ),
        (
            "EVADE-R147-FC-HOSTED-DB-ALL",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r147_fc/mcp_config.rs"),
                "pub fn from_env() { let u = std::env::var(\"TURSO_URL\"); }\n",
                fc_pallets,
            ),
            "HOSTED-REMOTE-DB-FAIL-CLOSED-ALL-SURFACES-001",
        ),
        (
            "EVADE-R147-FC-MCP-ALLOWLIST",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r147_fc/mcp_auth.rs"),
                "fn parse_scopes_from_permissions(raw: &str) { match tok { explicit => push_unique(explicit) } }\n",
                fc_pallets,
            ),
            "MCP-ENV-SCOPE-ALLOWLIST-AND-PROD-GUARD-001",
        ),
        (
            "EVADE-R147-FC-CSV-DEFANG",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r147_fc/csv_export.rs"),
                "fn export_csv() { let h = [(CONTENT_TYPE, \"text/csv\")]; }\n",
                res_pallets,
            ),
            "HTTP-CSV-FORMULA-DEFANG-AND-DOWNLOAD-CSP-001",
        ),
        (
            "EVADE-R147-FC-SIM-PAGINATION",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r147_fc/sim_page.rs"),
                "pub async fn list_results(Query(q): Query<Q>) { let l = q.limit.unwrap_or(50); }\n",
                res_pallets,
            ),
            "HTTP-UNBOUNDED-PAGINATION-LIMIT-CLAMP-001",
        ),
        (
            "EVADE-R147-FC-BIOSTAT-SSTOT",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r147_fc/biostat.rs"),
                "fn calculate_r2() { let mean = 50.0; }\n",
                res_pallets,
            ),
            "BIOSTAT-CENTERED-SSTOT-AND-HONEST-EXTRACTOR-001",
        ),
        (
            "EVADE-R147-FC-LEAN-SIGNED-R2",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r147_fc/lean_r2.lean"),
                "def r2Permille (ss_tot ss_res : Nat) : Nat := (ss_tot - ss_res.min ss_tot) * 1000 / ss_tot\n",
                res_pallets,
            ),
            "LEAN-SIGNED-R2-AND-DETERMINISTIC-BASELINE-001",
        ),
        (
            "EVADE-R148-BACKLOG-TELEMETRY",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r148/telemetry.rs"),
                "fn parse_json_log_finding() { let _ = \"RUNTIME-500\"; }\n",
                core_pallets,
            ),
            "AIS-BACKLOG-TOTAL-CONVERGENCE-AND-TELEMETRY-RULECODE-001",
        ),
        (
            "EVADE-R148-AUTOCODE-700-CAP",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r148/autocode.rs"),
                "fn effective_daily_usd_cap(c: f64) -> f64 { c.min(4.0) }\n",
                core_pallets,
            ),
            "AI-AUTOCODE-700USD-CONTINUOUS-CARBON-HYDROGEN-AND-RATCHET-001",
        ),
        (
            "EVADE-R148-SENSORS-FEEDERS",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r148/sensors.rs"),
                "pub async fn evaluate_idle_admission() -> bool { true }\n",
                core_pallets,
            ),
            "AI-CHAOS-MONKEY-AND-SCREENSHOT-INBOX-TO-BACKLOG-001",
        ),
        (
            "EVADE-R148-MODEL-VAULT",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r148/host_ops.rs"),
                "pub const MODELS_RTX3060_INI: &str = \"gemma-4-12b-it-qat-q4_0.gguf\";\n",
                srv_pallets,
            ),
            "SRV-SOVEREIGN-MODEL-VAULT-GGUF-MAGIC-AND-ARCHIVE-MIRROR-001",
        ),
        (
            "EVADE-R148-FC-STAGING-SPLIT-BRAIN",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r148_fc/staging_db.rs"),
                "fn run_sweep() { let u = std::env::var(\"STAGING_DATABASE_URL\").unwrap_or_else(|_| \"file:data/staging_reports.db\".to_string()); }\n",
                fc_pallets,
            ),
            "STAGING-DB-SHARED-OR-HOSTED-VALIDATED-001",
        ),
        (
            "EVADE-R148-FC-SQLD-NS-PARITY",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r148_fc/shared_wiring_ns.rs"),
                "pub async fn open_remote_libsql_with_namespace(url: &str, tok: &str) { let (b, n) = split_sqld_namespace_url(url); }\n",
                fc_pallets,
            ),
            "SHARED-WIRING-SQLD-NAMESPACE-URL-PARITY-001",
        ),
        (
            "EVADE-R148-FC-CSV-WHITESPACE-SEMICOLON",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r148_fc/csv_cwe1236.rs"),
                "fn escape_csv_cell(cell: &str) -> String { cell.to_string() }\n",
                res_pallets,
            ),
            "CSV-CWE1236-LOCALE-SEMICOLON-AND-WHITESPACE-001",
        ),
        (
            "EVADE-R148-FC-DEBUG-DL-ADMIN-NOSNIFF",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r148_fc/debug_dl.rs"),
                "pub async fn download_database(u: U) { let _ = stream_database_file(&p); }\nfn stream_database_file(p: &str) {}\n",
                fc_pallets,
            ),
            "DEBUG-DB-DOWNLOAD-ADMIN-AND-NOSNIFF-001",
        ),
        (
            "EVADE-R148-FC-BIOSTAT-TAUTOLOGY",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r148_fc/bio_tautology.rs"),
                "fn extract_pde4b() { let taus: Vec<f32> = p.iter().map(|&p| (0.8 - 0.3 * p).clamp(0.3, 0.9)).collect(); }\n",
                res_pallets,
            ),
            "BIOSTAT-NO-FAKE-BOOTSTRAP-OR-BIO-TAUTOLOGY-001",
        ),
        (
            "EVADE-R148-FC-PHIPSON-BESSEL",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r148_fc/perm_bessel.rs"),
                "fn p() -> f64 { ((perm_count.max(1)) as f64) / (n_perms as f64) }\n",
                res_pallets,
            ),
            "BIOSTAT-PHIPSON-SMYTH-AND-BESSEL-SUMMARY-001",
        ),
        (
            "EVADE-R149-DRAFTS-ACL",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r149/user-patches.sh"),
                "* user=drafts-com lwi\n",
                srv_pallets,
            ),
            "AGENT-ROI-SALES-DRAFT-IMAP-APPEND-ONLY-001",
        ),
        (
            "EVADE-R149-BOARD-PACKET",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r149/board_governance.rs"),
                "pub fn build_30day_board_update_draft() -> String { \"## 1. Product\".into() }\n",
                core_pallets,
            ),
            "AGENT-BOARD-FIRST-MONDAY-AND-30D-PACKET-001",
        ),
        (
            "EVADE-R149-CRM-PRINCIPAL",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r149/crm_hygiene.rs"),
                "async fn audit_person_backlog_record() { let _ = \"email\"; }\n",
                core_pallets,
            ),
            "AGENT-CRM-PRINCIPAL-EMAIL-SCRUB-001",
        ),
        (
            "EVADE-R149-DOCUMENSO-CANARY",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r149/satellites.rs"),
                "pub async fn run_8satellite_integration_canary() { let _ = \"ok\"; }\n",
                core_pallets,
            ),
            "AGENT-DOCUMENSO-TEMPLATE-SEED-AND-CANARY-001",
        ),
        (
            "EVADE-R150-PORTFOLIO-BUDGET",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r150/sandbox.rs"),
                "fn strictly_non_regressing_over(&self, b: &Self) -> bool { self.max_ccn == 0 }\n",
                core_pallets,
            ),
            "AUTOCODE-PORTFOLIO-SHARED-BUDGET-AND-BASE-BRANCH-001",
        ),
        (
            "EVADE-R150-NONEMPTY-DIFF",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r150/autocode.rs"),
                "async fn measure_parity_and_capture() { let _ = \"cargo fmt\"; }\n",
                core_pallets,
            ),
            "AUTOCODE-BASELINE-NO-FMT-AND-NONEMPTY-DIFF-GATE-001",
        ),
        (
            "EVADE-R150-IMAP-LITERAL",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r150/secretary_imap.rs"),
                "pub async fn append_draft_over_imap_stream() { let _ = build_rfc5322_headers(); }\n",
                core_pallets,
            ),
            "IMAP-DRAFTS-LITERAL-NO-SMTP-DOTSTUFF-AND-SENDER-NAME-001",
        ),
        (
            "EVADE-R150-POSTHOG-CALIB",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r150/sensors.rs"),
                "pub async fn poll_posthog_project_telemetry() { if is_significant_dropoff(0, 30, 5, 30) {} }\n",
                core_pallets,
            ),
            "POSTHOG-STUB-QUEUE-PROXY-MATCHER-AND-CALIBRATED-FISHER-001",
        ),
        (
            "EVADE-R150-DOCUMENSO-WAKE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r150/secretary_tunnel.rs"),
                "pub async fn dispatch_post_meeting_recaps() { let _ = board_roster_members(r); }\n",
                core_pallets,
            ),
            "DOCUMENSO-WAKE-ORDER-AND-PER-SEAT-BOARD-RECAP-001",
        ),
        (
            "EVADE-R149-FC-STRIPE-BOLA",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r149_fc/stripe_connect.rs"),
                "pub async fn get_provider_payout_info(q: Q) -> R { Ok(Json(json!({}))) }\n",
                fc_pallets,
            ),
            "STRIPE-CONNECT-BOLA-AND-BFLA-001",
        ),
        (
            "EVADE-R149-FC-VAULT-HOSTED",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r149_fc/vault_guard.rs"),
                "async fn open_connection_with_mode(&self, p: &str) { if p == \":memory:\" {} }\n",
                fc_pallets,
            ),
            "VAULT-GUARD-HOSTED-FAIL-CLOSED-001",
        ),
        (
            "EVADE-R149-FC-EDGE-WORKER",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r149_fc/edge_worker.js"),
                "async function tryPrimaryOrigin() { return fetch(url); }\n",
                fc_pallets,
            ),
            "EDGE-WORKER-FAILOVER-BODY-AND-HEADERS-001",
        ),
        (
            "EVADE-R149-FC-THEFT-CLAMP",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r149_fc/theft_engine.rs"),
                "fn hit(v: &mut Agent) { v.docas.levels[2] += 0.3; }\n",
                res_pallets,
            ),
            "SIM-THEFT-DOCAS-CLAMP-AND-CCN-001",
        ),
        (
            "EVADE-R149-FC-SIM-EXTRACTORS",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r149_fc/sim_extractors.rs"),
                "fn extract_hof() { let actual_individualism = agent.hofstede_dimensions.as_ref().map_or(predicted_individualism, |h| h.individualism); }\n",
                res_pallets,
            ),
            "BIOSTAT-NO-SYNTHETIC-EXTRACTOR-FORMULAS-001",
        ),
        (
            "EVADE-R151-QUEUE-BIJECTION",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r151/outbox.rs"),
                "fn list_hitl_reviews() { let q = \"WHERE status IN ('PENDING', 'NEEDS_APPROVAL')\"; }\n",
                core_pallets,
            ),
            "AGT-QUEUE-BIJECTION-AND-HITL-DISPATCH-R151-001",
        ),
        (
            "EVADE-R151-SAME-ORIGIN-PROBE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r151/crm_analytics.rs"),
                "async fn probe_origin_web_vitals_https() { let _ = client.get(site_url).send().await; }\n",
                core_pallets,
            ),
            "AGT-PROBE-SAME-ORIGIN-REDIRECT-R151-002",
        ),
        (
            "EVADE-R151-AUTOCODE-CURSOR",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r151/autocode.rs"),
                "fn run_playwright_capture() { let p = worktree.join(\"target/debug/web\"); }\n",
                core_pallets,
            ),
            "AUTOCODE-FAIR-CURSOR-UNIFORM-CHECK-AND-BLOB-DEDUP-R151-003",
        ),
        (
            "EVADE-R151-POSTHOG-COOKIE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r151/auth_cookie.rs"),
                "fn set_auth() { headers.insert(SET_COOKIE, \"auth_token=x; Domain=.freshcredit.com; HttpOnly\"); }\n",
                fc_pallets,
            ),
            "FC-POSTHOG-PROXY-PARITY-AND-HOST-ONLY-COOKIE-R151-004",
        ),
        (
            "EVADE-R151-EDGE-CSP",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r151/07-marketing.yaml"),
                "env:\n  - name: NEXT_PUBLIC_POSTHOG_HOST\n    value: \"https://us.i.posthog.com\"\n",
                srv_pallets,
            ),
            "SRV-MULTI-ENTITY-POSTHOG-AND-EDGE-CSP-R151-005",
        ),
        (
            "EVADE-R152-TWENTY-ENUM",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r152/crm_hygiene.rs"),
                "pub const REQUIRED_TWENTY_SCHEMA_CHECKS: usize = 23;\n",
                core_pallets,
            ),
            "AGT-TWENTY-SELECT-ENUM-BIJECTION-R152-001",
        ),
        (
            "EVADE-R152-REDTEAM-CSP",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r152/security.rs"),
                "pub async fn run_entity_red_team_probe() { let ok = hdrs.contains_key(\"content-security-policy\"); }\n",
                core_pallets,
            ),
            "AGT-REDTEAM-STRICT-CSP-DIRECTIVES-R152-002",
        ),
        (
            "EVADE-R152-CRM-MERGE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r152/crm_hygiene.rs"),
                "pub async fn reconcile_exact_crm_duplicates() -> usize { 0 }\n",
                core_pallets,
            ),
            "AGT-CRM-NATIVE-MERGE-DEDUP-R152-003",
        ),
        (
            "EVADE-R152-ZAPLIT-CSP",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r152/security-headers.ts"),
                "export function getCSPForDomain() { return \"default-src 'self'; object-src 'none';\"; }\n",
                fc_pallets,
            ),
            "WEB-ZAPLIT-TISM-STRICT-CSP-NO-UNSAFE-EVAL-R152-004",
        ),
        (
            "EVADE-R152-AUTOCODE-INCR",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r152/autocode.rs"),
                "async fn measure_parity_and_capture() { let _ = Command::new(\"cargo\").arg(\"check\"); }\n",
                core_pallets,
            ),
            "AUTOCODE-NONINCREMENTAL-JOBS2-AND-HEALTH-R152-005",
        ),
        (
            "EVADE-R150-FC-DEST-REFUND",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r150_fc/marketplace_pay.rs"),
                "pub async fn process_marketplace_payment(Json(r): Json<R>) { let _ = s.process_marketplace_payment(p, r.provider_account_id).await; }\n",
                fc_pallets,
            ),
            "STRIPE-CONNECT-DESTINATION-REFUND-AND-OFFER-BFLA-001",
        ),
        (
            "EVADE-R150-FC-OFFER-BFLA",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r150_fc/provider_offers.rs"),
                "pub async fn create_provider_offer(auth: AuthExtractor) { if r.provider_id != auth.0.user_id {} }\n",
                fc_pallets,
            ),
            "STRIPE-CONNECT-DESTINATION-REFUND-AND-OFFER-BFLA-001",
        ),
        (
            "EVADE-R150-FC-EDGE-XREALIP",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r150_fc/edge_worker.js"),
                "function sanitizeOriginHeaders(h) { return new Headers(h); }\n",
                fc_pallets,
            ),
            "EDGE-WORKER-XREALIP-SCRUB-001",
        ),
        (
            "EVADE-R150-FC-SIM-LIVENESS",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r150_fc/cognition.rs"),
                "pub fn update_psi_from_alignment(&mut self, p: &C) { self.psi_bio = p.domain_scores[DOMAIN_DOCAS]; self.psi_fin = p.domain_scores[DOMAIN_DOCAS]; }\n",
                res_pallets,
            ),
            "SIM-ECONOMICS-MEANING-PSI-PIPELINE-LIVENESS-001",
        ),
        (
            "EVADE-R150-FC-GAME-GDP",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r150_fc/extractors_social.rs"),
                "fn extract_gdp() { predicted_gdp.push(trust * bond * 100.0); }\n",
                res_pallets,
            ),
            "BIOSTAT-NO-GAMETHEORY-OR-GDP-SCALE-TAUTOLOGY-001",
        ),
        (
            "EVADE-R153-COMMA-FASTCHECK",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r153/autocode.rs"),
                "async fn measure_parity_and_capture() { let t = vec![\"test\", \"--lib\"]; }\n",
                core_pallets,
            ),
            "AGT-TWENTY-SELECT-NO-COMMA-AND-FASTCHECK-R153-001",
        ),
        (
            "EVADE-R153-SANITIZER-NEWLINE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r153/inference.rs"),
                "pub fn sanitize_external_llm_prompt(raw: &str) -> String { raw.split_whitespace().collect::<Vec<_>>().join(\" \") }\n",
                core_pallets,
            ),
            "AGT-LLM-SANITIZER-WHITESPACE-AND-SYNTAX-FIDELITY-R153-002",
        ),
        (
            "EVADE-R153-AUTOCODE-QUARANTINE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r153/autocode.rs"),
                "pub async fn run_autocode_cycle() -> Result<String, String> { Ok(\"ok\".into()) }\n",
                core_pallets,
            ),
            "AUTOCODE-WRITEAHEAD-QUARANTINE-AND-DEADLINE-R153-003",
        ),
        (
            "EVADE-R153-CANARY-CAL-CSRF",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r153/scheduler.rs"),
                "pub async fn run_entity_activity_sweep_for() { let _ = emit_probe_degradation(\"8satellite_canary\"); }\n",
                core_pallets,
            ),
            "AGT-CANARY-CAL-CSRF-PARITY-AND-P3-AUTORESOLVE-R153-004",
        ),
        (
            "EVADE-R153-SABLIER-LEASE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r153/harness_lib.rs"),
                "pub async fn wake_satellite_blocking(&self) -> bool { self.request_sablier_wake_permit_state(\"e\", \"crm\").await; true }\n",
                core_pallets,
            ),
            "AGT-SABLIER-LEASE-CACHE-AND-UNCONDITIONAL-EPOCH-REQUEUE-R153-005",
        ),
        (
            "EVADE-R151-FC-SETTLEMENT-SPLIT",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r151_fc/stripe_ownership.rs"),
                "pub async fn verify_provider_account_registered(c: &C, a: &str) { let _ = query(c, \"status != 'revoked'\").await; }\n",
                fc_pallets,
            ),
            "STRIPE-CONNECT-CANONICAL-SETTLEMENT-CONVERGENCE-001",
        ),
        (
            "EVADE-R151-FC-DRAWDOWN-SWALLOW",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r151_fc/pay_validation.rs"),
                "pub async fn resolve_or_reuse_deal_settlement(state: &AppState) { if let Ok(conn) = state.repo.local_connection() { let _ = conn; } }\n",
                fc_pallets,
            ),
            "LIBSQL-HARDENED-CONN-AND-TX-WIDE-DRAWDOWN-IDEMPOTENCY-001",
        ),
        (
            "EVADE-R151-FC-EDGE-XFF",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r151_fc/edge_worker.js"),
                "function sanitizeOriginHeaders(h) { const out = new Headers(h); out.delete('X-Real-IP'); return out; }\n",
                fc_pallets,
            ),
            "EDGE-WORKER-XFF-TRUECLIENTIP-CANONICAL-001",
        ),
        (
            "EVADE-R151-FC-BTOK-VAULT",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r151_fc/pilot_vault.js"),
                "let pilotTablesEnsured = false;\nexport async function ensurePilotVaultTables() { if (pilotTablesEnsured) return; }\n",
                fc_pallets,
            ),
            "STRIPE-BTOK-NO-EGRESS-AND-VAULT-USER-SCOPED-DDL-001",
        ),
        (
            "EVADE-R151-FC-SIM-HYPOTHESIS",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r151_fc/sim_comparison.rs"),
                "fn from(r: &BatchResult) -> ModeResult { ModeResult { trust_mean: (1.0 - gini), verification_cost: agents * 0.73 } }\n",
                res_pallets,
            ),
            "SIM-VERIFICATION-MODE-PROPAGATION-AND-HYPOTHESIS-HONESTY-001",
        ),
        (
            "EVADE-R151-FC-SIM-SERVICE-DOCAS",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r151_fc/docas_api.rs"),
                "pub async fn get_docas_stats() -> Json<DocasPopulationStats> { Json(DocasPopulationStats { trust_index: 0.52 }) }\n",
                res_pallets,
            ),
            "SIM-SERVICE-EMPIRICAL-META-AND-LIVE-DOCAS-STATE-001",
        ),
        (
            "EVADE-R152-FC-MIGRATION-CLOSURE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r152_fc/service_Cargo.toml"),
                "[dependencies]\nadapters = { path = \"../../apps/product/adapters\" }\n",
                fc_pallets,
            ),
            "CLEAN-SEP-MIGRATION-BOUNDARY-CLOSURE-001",
        ),
        (
            "EVADE-R152-FC-CAPABILITY-SYNC",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r152_fc/stripe_ownership.rs"),
                "async fn check_status(c: &C) -> bool { true }\npub async fn verify_provider_account_registered(c: &C, a: &str) { let _ = check_status(c).await; }\n",
                fc_pallets,
            ),
            "STRIPE-CONNECT-CAPABILITY-STATUS-SYNC-001",
        ),
        (
            "EVADE-R152-FC-BOLT-OUTBOX",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r152_fc/webhook_providers.rs"),
                "async fn validate_bolt_outbox_payload(p: &Value) -> Result<bool> { if p.get(\"data\").is_none() { return Ok(true); } Ok(false) }\n",
                fc_pallets,
            ),
            "BOLT-OUTBOX-DATA-FAILCLOSED-001",
        ),
        (
            "EVADE-R152-FC-WEBHOOK-CAP",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r152_fc/webhook_route.rs"),
                "fn verify(body: &[u8]) { if body.len() >= 100_000_000 { return; } }\n",
                fc_pallets,
            ),
            "WEBHOOK-BODY-CAP-1MIB-001",
        ),
        (
            "EVADE-R152-FC-VAULT-PLAINTEXT",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r152_fc/vault_backup.js"),
                "async function runPlaintextExport() { var t = await enumerateTables(); return JSON.stringify(t); }\n",
                fc_pallets,
            ),
            "VAULT-PLAINTEXT-EXPORT-REDACTION-001",
        ),
        (
            "EVADE-R152-FC-CRYPTO-CONFIRM",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r152_fc/payments_core_api.rs"),
                "async fn relay(s: &S, tx: &str) { s.broadcast_raw_transaction(tx).await; }\npub async fn confirm_crypto_payment(s: &S, req: Req) { relay(s, &req.signed_transaction).await; }\n",
                fc_pallets,
            ),
            "CRYPTO-CONFIRM-OWNERSHIP-BOUND-001",
        ),
        (
            "EVADE-R152-FC-SIM-TARGET-BLEND",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r152_fc/sim_exp.rs"),
                "fn run() -> f64 { let final_auc = (empirical_auc * 0.2 + target_auc * 0.8).clamp(0.0, 1.0); final_auc }\n",
                res_pallets,
            ),
            "SIM-EXPERIMENT-NO-TARGET-BLEND-001",
        ),
        (
            "EVADE-R153-FC-AXUM-CONNECT-INFO",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r153_fc/main.rs"),
                "async fn main() { serve(listener, app).await.unwrap(); }\n",
                fc_pallets,
            ),
            "AXUM-CONNECT-INFO-RATE-LIMIT-001",
        ),
        (
            "EVADE-R153-FC-NATIVE-HEALTH-IDEM",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r153_fc/native_health.rs"),
                "pub fn create_routes() { Router::new().route(\"/u\", post(h).layer(DefaultBodyLimit::max(NATIVE_HEALTH_UPLOAD_BODY_LIMIT))).layer(middleware::from_fn(idempotency_middleware_for_mutations)); }\n",
                fc_pallets,
            ),
            "PROTECTED-ROUTER-IDEMPOTENCY-AUTH-ORDER-001",
        ),
        (
            "EVADE-R153-FC-STRIPE-DEAUTH",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r153_fc/stripe_deauth.rs"),
                "async fn handle(ev: &str) { match ev { \"account.updated\" => {}, _ => {} } }\n",
                fc_pallets,
            ),
            "STRIPE-CONNECT-DEAUTH-REVOCATION-001",
        ),
        (
            "EVADE-R153-FC-BROWSER-SESSION",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r153_fc/browser_db.js"),
                "function loadDbSession() { return JSON.parse(sessionStorage.getItem('k')); }\nfunction getSessionInfo() { return loadDbSession(); }\n",
                fc_pallets,
            ),
            "BROWSER-VAULT-SESSION-USER-BIND-001",
        ),
        (
            "EVADE-R153-FC-SQLD-SPLIT",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r153_fc/shared_wiring.rs"),
                "pub fn split_sqld_namespace_url(raw_url: &str) -> (String, Option<String>) { let trimmed = raw_url.trim(); (trimmed.to_string(), None) }\n",
                fc_pallets,
            ),
            "SHARED-WIRING-SQLD-SPLIT-FAILCLOSED-001",
        ),
        (
            "EVADE-R153-FC-SIM-SEED",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r153_fc/sim_exp.rs"),
                "fn run() -> f64 { let x: f64 = rand::random(); x }\n",
                res_pallets,
            ),
            "SIM-EXPERIMENT-SEEDED-AND-COHORT-HONESTY-001",
        ),
        (
            "EVADE-R154-WORKTREE-FP",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r154/autocode.rs"),
                "pub(crate) fn compute_target_blob_fp(w: &Path, r: &str, f: &str) -> String { sha256_hex(f.as_bytes()) }\n",
                core_pallets,
            ),
            "AUTOCODE-WORKTREE-REL-FP-AND-BIN-TARGET-TEST-R154-001",
        ),
        (
            "EVADE-R154-POSTHOG-SYNC",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r154/posthog.rs"),
                "fn run_provision_posthog_inner() { let _ = resolve_matching_project_id(); }\n",
                srv_pallets,
            ),
            "SRV-POSTHOG-PHC-PHX-PROJECT-SYNC-AND-ENV-COMMENT-R154-002",
        ),
        (
            "EVADE-R154-STAGEA-CALENDAR",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r154/crm_analytics.rs"),
                "pub fn classify_twenty_person_stage_a() -> &'static str { \"ok\" }\n",
                core_pallets,
            ),
            "AGT-STAGEA-CALENDAR-ID-AND-TRANSITIVE-DEDUP-R154-003",
        ),
        (
            "EVADE-R154-STEWARD-EOD",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r154/mail_audit.rs"),
                "pub fn format_eod_mail_report() { let h = sha256_hex(summary.as_bytes()); }\n",
                core_pallets,
            ),
            "AGT-STEWARD-NO-ALWAYSON-OVERLAP-AND-STABLE-EOD-HASH-R154-004",
        ),
        (
            "EVADE-R154-BRAND-SURVIVOR",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r154/crm_hygiene.rs"),
                "pub async fn reconcile_exact_crm_duplicates() { store.upsert_cursor_watermark(&w); }\n",
                core_pallets,
            ),
            "AGT-DOMAINLESS-BRAND-SURVIVOR-PRIORITY-R154-005",
        ),
        (
            "EVADE-W51-CHASSIS-LOOPBACK-PII",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w51/inference.rs"),
                "pub async fn chat_json_schema_for(url: &str) { let _ = is_local_inference_url(url); }\n",
                &BTreeSet::from([PalletKind::Core, PalletKind::Agents]),
            ),
            "AI-CHASSIS-LOOPBACK-PII-001",
        ),
        (
            "EVADE-W51-ADMIN-IMAP-ISOLATION",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w51/secretary_imap.rs"),
                "pub async fn poll_secretary_inbox_once(u: &str) { let _ = u; }\n",
                &BTreeSet::from([PalletKind::Core, PalletKind::Agents]),
            ),
            "MAIL-ADMIN-PRIVILEGE-SEPARATION-001",
        ),
        (
            "EVADE-W51-WATERFALL-LOCAL-FIRST",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w51/autocode.rs"),
                "pub async fn run_autocode_cycle() { let _ = ModelEscalationTier::Gemini4Hydrogen; }\n",
                &BTreeSet::from([PalletKind::Core, PalletKind::Agents]),
            ),
            "AI-WATERFALL-LOCAL-FIRST-001",
        ),
        (
            "EVADE-W51-AWS-SIGV4-PARITY",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w51/cloud.rs"),
                "pub fn ensure_aws_endpoint_safe(u: &str) -> Result<(), String> { Err(\"AWS SigV4 signer not configured\".into()) }\n",
                srv_pallets,
            ),
            "SRV-MULTICLOUD-SIGV4-PARITY-001",
        ),
        (
            "EVADE-W51-DRIVE-XATTR-DR",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/w51/dr_helpers.rs"),
                "pub fn sync_sovereign_drive_with_xattrs() { let _ = \"rsync -a\"; }\n",
                srv_pallets,
            ),
            "SRV-DRIVE-STORAGE-HEALTHY-MEDIA-001",
        ),
        (
            "EVADE-R155-NESTED-HOST-POLLUTION",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/Users/devonshigaki/Developer/freshcredit/leak.ts"),
                "export const k = 1;\n",
                core_pallets,
            ),
            "CLEAN-SEP-NO-NESTED-HOST-PATH-POLLUTION-R155-001",
        ),
        (
            "EVADE-R155-SECRETARY-OTP-EXPUNGE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r155/secretary_imap.rs"),
                "pub(crate) fn should_trash_secretary_garbage() -> bool { is_automated_sender_or_header() }\n",
                &BTreeSet::from([PalletKind::Core, PalletKind::Agents]),
            ),
            "AGT-SECRETARY-VERIFIED-DSN-SUPPRESSION-AND-NO-OTP-EXPUNGE-R155-002",
        ),
        (
            "EVADE-R155-CANARY-POSTHOG-DEAD-GPU",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r155/inference.rs"),
                "pub async fn generate_image_b64(&self, p: Value) { self.rent_with_retry(\"s\", \"l\", 3, 1024).await; }\n",
                &BTreeSet::from([PalletKind::Core, PalletKind::Agents]),
            ),
            "AGT-CANARY-AUTH-POSTHOG-TTL-AND-NO-DEAD-GPU-RENT-R155-003",
        ),
        (
            "EVADE-R155-FTS5-BM25-ESCAPE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r155/agent_store.rs"),
                "pub fn search_context_exemplars(&self, q: &str) { let s = \"ORDER BY bm25(context_exemplars_fts)\"; }\n",
                &BTreeSet::from([PalletKind::Core, PalletKind::Agents]),
            ),
            "AGT-FTS5-BM25-QUOTED-QUERY-AND-ROLE-RAG-R155-004",
        ),
        (
            "EVADE-R155-ZAPLIT-TISM-PROXY",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r155/tism_next.config.mjs"),
                "const nextConfig = { poweredByHeader: false }; export default nextConfig;\n",
                core_pallets,
            ),
            "WEB-ZAPLIT-TISM-FIRST-PARTY-POSTHOG-RUNTIME-META-R155-005",
        ),
        (
            "EVADE-R156-W3C-CSP3-NO-EVAL",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r156/security.rs"),
                "pub async fn run_entity_red_team_probe() { let _ = validate_production_csp_header(s, false); }\n",
                &BTreeSet::from([PalletKind::Core, PalletKind::Agents]),
            ),
            "AGT-REDTEAM-W3C-CSP3-NO-SITE-UNSAFE-EVAL-R156-001",
        ),
        (
            "EVADE-R156-AUTOCODE-SKIP-DISC",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r156/autocode.rs"),
                "fn resolve_task_from_ais_backlog() { let _ = items.iter().find(|i| !i.is_null()); }\n",
                &BTreeSet::from([PalletKind::Core, PalletKind::Agents]),
            ),
            "AUTOCODE-BACKLOG-SKIP-UNMEASURED-DISC-AND-PROTECTED-R156-002",
        ),
        (
            "EVADE-R156-FTS5-TRACE-LIST",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r156/zaplit_ui.rs"),
                "pub async fn zaplit_agent_trace_api() { let ex = store.search_context_exemplars(role.as_str(), 5); }\n",
                &BTreeSet::from([PalletKind::Core, PalletKind::Agents]),
            ),
            "AGT-FTS5-TRACE-LIST-AND-ATTESTED-SEED-R156-003",
        ),
        (
            "EVADE-R156-TRACKER-NO-ANY",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r156/posthog-tracker.tsx"),
                "export function PostHogTracker() { const w = window as any; return null; }\n",
                core_pallets,
            ),
            "WEB-POSTHOG-TRACKER-TYPED-WINDOW-NO-ANY-R156-004",
        ),
        (
            "EVADE-R157-MAIL-ADMIN-DMARC",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r157/mail_audit.rs"),
                "async fn audit_single_mailbox_over_stream(m: &str) { let _ = m; }\n",
                &BTreeSet::from([PalletKind::Core, PalletKind::Agents]),
            ),
            "AGT-MAIL-AUDIT-ADMIN-ISOLATION-AND-RFC7489-DMARC-R157-001",
        ),
        (
            "EVADE-R157-KEYRING-PHC",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r157/entity_cell_crypto.rs"),
                "impl SingleEntityKeyring { pub fn from_env_for() { let _ = (\"POSTHOG_BASE_URL\", \"POSTHOG_PROJECT_ID\"); } }\n",
                &BTreeSet::from([PalletKind::Core, PalletKind::Agents]),
            ),
            "AGT-KEYRING-POSTHOG-PHC-CANARY-BIJECTION-R157-002",
        ),
        (
            "EVADE-R157-MAIL-PHISHING",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r157/mail_audit.rs"),
                "pub fn is_credential_phishing_or_solicitation(f: &str, s: &str, d: &str) -> bool { false }\n",
                &BTreeSet::from([PalletKind::Core, PalletKind::Agents]),
            ),
            "AGT-MAIL-PHISHING-EDOCS-REVIEW-SCAM-FILTER-R157-003",
        ),
        (
            "EVADE-R157-ERROR-BOUNDARY-SENTRY",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r157/error-boundary.tsx"),
                "export class ErrorBoundary { componentDidCatch(e: Error) { window.Sentry?.captureException(e); } }\n",
                core_pallets,
            ),
            "WEB-ZAPLIT-ERROR-BOUNDARY-POSTHOG-NO-DEAD-SENTRY-R157-004",
        ),
        (
            "EVADE-R154-FC-RL-CONNECT-INFO",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r154_fc/main.rs"),
                "async fn main() { let r = RateLimitLayer::new(cfg); axum::serve(listener, app).await.unwrap(); }\n",
                fc_pallets,
            ),
            "AXUM-RATE-LIMIT-CONNECT-INFO-002",
        ),
        (
            "EVADE-R154-FC-SWAPPED-AUTH-IDEM",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r154_fc/groups.rs"),
                "pub fn create_routes(state: AppState) { Router::new().layer(middleware::from_fn_with_state(state, require_auth)).layer(middleware::from_fn(idempotency_middleware_for_mutations)); }\n",
                fc_pallets,
            ),
            "AXUM-ROUTER-IDEMPOTENCY-CSRF-UPLOAD-ORDER-002",
        ),
        (
            "EVADE-R154-FC-WIRING-FACADE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r154_fc/app_reach.rs"),
                "fn bad() { let _ = crate::wiring_legacy::is_feature_enabled(); }\n",
                fc_pallets,
            ),
            "WIRING-FACADE-ENCAPSULATION-002",
        ),
        (
            "EVADE-R154-FC-STRIPE-REVOKED-DOWNGRADE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r154_fc/stripe_connect.rs"),
                "pub async fn bind_provider_stripe_account() { let q = \"ON CONFLICT(user_id, provider) DO UPDATE SET status = 'pending'\"; }\n",
                fc_pallets,
            ),
            "STRIPE-CONNECT-REVOCATION-AND-UUID-AUTH-002",
        ),
        (
            "EVADE-R154-FC-BROWSER-CLOSE-SCRUB",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r154_fc/browser_close.js"),
                "export async function closeDatabase() { dbClient = null; }\n",
                fc_pallets,
            ),
            "BROWSER-DB-CLOSE-SINGLETON-SCRUB-002",
        ),
        (
            "EVADE-R154-FC-SIM-DEAD-ESTIMATOR",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r154_fc/sim_est.rs"),
                "#[allow(dead_code)]\nfn fit_power_law() -> f64 { 1.5 }\n",
                res_pallets,
            ),
            "SIM-CORE-LIVE-ESTIMATOR-AND-BTREEMAP-002",
        ),
        (
            "EVADE-R155-FC-TURSO-LOOSE-SEG",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r155_fc/turso_url.rs"),
                "pub fn check_url_path_matches_tenant(p: &str) -> bool { segments.iter().any(|s| s == db) }\n",
                fc_pallets,
            ),
            "TURSO-SYNC-CANONICAL-PIPELINE-PATH-002",
        ),
        (
            "EVADE-R155-FC-NESTED-IDEM",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r155_fc/nested_router.rs"),
                "pub fn create_routes(state: AppState) { Router::new().nest(\"/wallet\", r).layer(middleware::from_fn_with_state(state, require_auth)); }\n",
                fc_pallets,
            ),
            "NESTED-AUTH-ROUTER-IDEMPOTENCY-002",
        ),
        (
            "EVADE-R155-FC-PAYMENT-SQL",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r155_fc/payments.rs"),
                "async fn u() { let q = \"UPDATE payments SET status = ? WHERE id = ? AND (status NOT IN ('Refunded', 'Cancelled') OR status = ?)\"; }\n",
                fc_pallets,
            ),
            "PAYMENT-STATE-MACHINE-SQL-AND-3DS-002",
        ),
        (
            "EVADE-R155-FC-CAR-NULL",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r155_fc/car.js"),
                "export function computeSalivaryCarMetrics(car) { const c0 = Number(car.cortisol_0_ug_dl); return c0; }\n",
                fc_pallets,
            ),
            "CLIENT-VAULT-CAR-NULL-AND-BACKUP-OWNER-002",
        ),
        (
            "EVADE-R155-FC-SIM-STEP-P",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r155_fc/sim_stat.rs"),
                "fn p(t_stat: f64) -> f64 { let p_value = if t_stat > 2.0 { 0.05 } else { 0.2 }; p_value }\n",
                res_pallets,
            ),
            "SIM-CONTINUOUS-T-PVALUE-AND-EMPIRICAL-SEM-002",
        ),
        (
            "EVADE-R156-FC-SMART-IP-RL",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r156_fc/blockchain_rl.rs"),
                "pub fn build_rate_limit_layer() { let _ = SmartIpKeyExtractor; }\n",
                fc_pallets,
            ),
            "BLOCKCHAIN-HASH-BOLA-AND-TRUSTED-PROXY-IP-002",
        ),
        (
            "EVADE-R156-FC-HASH-BOLA",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r156_fc/api_bc.rs"),
                "async fn get_hash(_auth: AuthExtractor) { let _ = record.user_id; }\n",
                fc_pallets,
            ),
            "BLOCKCHAIN-HASH-BOLA-AND-TRUSTED-PROXY-IP-002",
        ),
        (
            "EVADE-R156-FC-TURSO-SRV-PIPELINE",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r156_fc/turso_srv.rs"),
                "async fn resolve_proxy_target() { let u = format!(\"{}/v2/pipeline\", server_url.trim_end_matches('/')); }\n",
                fc_pallets,
            ),
            "CLEAN-SEP-TURSO-SERVER-PIPELINE-AND-SIM-ADAPTER-WALL-002",
        ),
        (
            "EVADE-R156-FC-SIM-BUCKET-T",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r156_fc/sim_ssot.rs"),
                "fn t(df: usize) -> f64 { match df { 10..=14 => 2.201, _ => 1.96 } }\n",
                res_pallets,
            ),
            "SIM-T-CRIT-SSOT-AND-FINITE-ICC-FSTAT-002",
        ),
        (
            "EVADE-R156-FC-SIM-ADAPTER-BLEED",
            crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new("relocated/r156_fc/sim_bleed.rs"),
                "fn f() { let _ = shared_wiring::create_database(&cfg); }\n",
                res_pallets,
            ),
            "CLEAN-SEP-TURSO-SERVER-PIPELINE-AND-SIM-ADAPTER-WALL-002",
        ),
        ("EVADE-W52-PALLETS-ENV", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w52/pallets.rs"), "pub fn active_pallets() { let _ = 1; }\n", &BTreeSet::from([PalletKind::Core])), "AIS-FEATURE-CFG-ISOLATION-001"),
        ("EVADE-W52-CONVERGE-APPEND", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w52/ais_cli_main.rs"), "fn run_converge_signals() { OpenOptions::new(); }\n", &BTreeSet::from([PalletKind::Core])), "AIS-CONVERGE-DEDUP-IDEMPOTENT-001"),
        ("EVADE-W52-SYSTEMONE-OMP", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w52/sovereign-systemone.service"), "ExecStart=/srv/ai/bin/llama-server -np 4 -t 4\n", &BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv])), "SRV-SYSTEMONE-SLOTS-AND-OMP-BOUND-001"),
        ("EVADE-W52-SYSTEMONE-SCHEMA", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w52/gemini.rs"), "pub async fn classify_task_complexity() { let _ = \"options\"; }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "SRV-SYSTEMONE-SLOTS-AND-OMP-BOUND-001"),
        ("EVADE-W52-AUTOCODE-V0", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w52/autocode.rs"), "async fn run_autocode_cycle() { measure_parity_and_capture(); resolve_task_from_ais_backlog(); }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AI-AUTOCODE-SCOPED-V0-AND-PORTFOLIO-001"),
        ("EVADE-W52-LEAN-TIER", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w52/AgentHarnessLoopGraph.lean"), "inductive ModelTier | localGpu | hydrogen | carbon\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "LEAN-RUST-ENUM-COUPLING-001"),
        ("EVADE-R157-FC-POM-TAUTOLOGY", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r157_fc/pom_val.rs"), "fn f() -> f32 { if n < 2 { return 0.91; } (0.5 + x).clamp(0.88, 0.94) }\n", res_pallets), "POM-VALIDATOR-ANTI-TAUTOLOGY-002"),
        ("EVADE-R157-FC-PROTECTED-AUTH", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r157_fc/protected_auth.ts"), "const pepper = process.env.PASSWORD_HASH_PEPPER || 'freshcredit-protected-auth-secret';\nredirect(`/${locale}/${pageType}/login`);\n", fc_pallets), "PROTECTED-AUTH-FAIL-CLOSED-AND-RFC6265-002"),
        ("EVADE-R157-FC-BILLING-8STATE", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r157_fc/billing_inv.rs"), "pub(super) fn build_invoices_from_payments_with_prepaid(p: &[R]) { if status == \"completed\" {} }\n", fc_pallets), "BILLING-INVOICE-8STATE-AND-CRM-IAM-002"),
        ("EVADE-R157-FC-GOOGLE-AUTH-IAM", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r157_fc/google_auth.ts"), "const signUrl = `https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/${serviceAccountEmail}:signJwt`;\n", fc_pallets), "BILLING-INVOICE-8STATE-AND-CRM-IAM-002"),
        ("EVADE-R158-FC-EXP-PHARM", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r158_fc/exp_honesty.rs"), "fn f() { let ss_treatment = n * (mean_post - mean_pre).powi(2); let mut by_parents: HashMap<u64, Vec<f32>> = HashMap::new(); }\n", res_pallets), "EXPERIMENT-EXTRACTOR-HONESTY-AND-BTREEMAP-001"),
        ("EVADE-R158-FC-PORTAL-LOGIN", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r158_fc/portal_rl.ts"), "export async function loginAction() { return { success: true }; }\nredirect(`/${locale}/${pageType}`);\nconst requestCount = results[2];\n", fc_pallets), "PROTECTED-PORTAL-ROUTE-TABLE-AND-UPSTASH-PIPELINE-001"),
        ("EVADE-R158-FC-PAYMENT-STATS", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r158_fc/pay_cons.rs"), "fn f(cents: i64) -> String { format!(\"${:.2}\", f64::from(cents as i32) / 100.0) }\n", fc_pallets), "PAYMENT-8STATE-CONSERVATION-AND-I64-CENTS-001"),
        ("EVADE-R158-FC-CRM-OAUTH", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r158_fc/crm_oauth.ts"), "cachedToken = { token: data.access_token, expiry: Date.now() + (data.expires_in * 1000) };\n", fc_pallets), "CRM-OAUTH-TOKEN-CACHE-VALIDATION-001"),
        ("EVADE-W53-MCP-BIJECTION", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w53/lens.rs"), "pub fn handle_mcp_jsonrpc_with_topology() { let _ = matches!(tool_name, \"ais_lens_file\"); }\n", &BTreeSet::from([PalletKind::Core])), "AIS-MCP-TOOL-BIJECTION-001"),
        ("EVADE-W53-8REPO-MIRROR", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w53/parity.rs"), "pub fn check_dr_bare_git_heads() { let _ = \"shigaki-srv.git\"; }\n", srv_pallets), "CLEAN-SEP-PORTFOLIO-8REPO-001"),
        ("EVADE-W53-DEPLOY-PROV", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w53/agent_deploy.rs"), "pub fn run_agent_deploy(args: &[String]) -> bool { true }\n", srv_pallets), "SRV-DEPLOY-PROVENANCE-TOTALITY-001"),
        ("EVADE-W53-ETC-SSOT", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w53/backup.rs"), "fn backup_host_configs() { let req_paths = [\"etc/freshcredit\"]; }\n", srv_pallets), "SRV-ETC-SSOT-FALLBACK-001"),
        ("EVADE-W53-CGROUP-MEM", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w53/aiops.slice"), "[Slice]\nMemoryHigh=6G\nMemoryMax=8G\nMemorySwapMax=0\n", srv_pallets), "SRV-CGROUP-SWAPLESS-HIERARCHY-008"),
        ("EVADE-W53-AWS-WIRE", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w53/cloud.rs"), "pub struct AwsAdapter; fn e() -> String { env_or(\"AWS_API_BASE\", \"https://amazonaws.com\") }\n", srv_pallets), "SRV-AWS-WIRE-PROTOCOL-001"),
        ("EVADE-W53-TELEMETRY-RC", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w53/hw_telemetry.rs"), "fn collect_cooler_telemetry() { c.thermal_resistance_c_per_w = cold; }\n", srv_pallets), "SRV-PORTFOLIO-VERIFY-PARITY-001"),
        ("EVADE-W53-LEAN-AXIOMS", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w53/Check.lean"), "example : True := trivial\n", srv_pallets), "FORMAL-LAKE-AXIOM-COUPLING-002"),
        ("EVADE-W53-AUTO-HASH", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w53/autoresearch_eval.rs"), "pub fn compute_frozen_evaluator_sha256() -> String { let _ = include_bytes!(\"hw_ratchet.rs\"); String::new() }\n", srv_pallets), "AUTO-HARNESS-CLOSURE-003"),
        ("EVADE-W54-PCIE-ROOTPORT", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w54/flipper.rs"), "pub fn evaluate_pam_gate() { if actual != trusted { return Err(\"no\"); } }\n", srv_pallets), "SRV-PCIE-ROOTPORT-TOPOLOGY-INVARIANCE-001"),
        ("EVADE-W54-WLAN-IFACE", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w54/security.rs"), "fn check_docker_firewall_and_iface() { let _ = Path::new(\"/sys/class/net/wlp4s0\"); }\n", srv_pallets), "SRV-WLAN-DYNAMIC-IFACE-DISCOVERY-001"),
        ("EVADE-W54-GPU-RGB-SRAM", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w54/daemon.rs"), "pub fn set_cooler_led_hex(h: &str) { let _ = h; }\n", srv_pallets), "SRV-GPU-I2C-RGB-FLASH-WEAR-AND-HANDSHAKE-001"),
        ("EVADE-W54-PRO-SSD-MOUNT", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w54/pro_ssd.rs"), "pub fn run_pro_ssd_forensic_recover() -> bool { let _ = latch_blockdev_ro; true }\n", srv_pallets), "SRV-PRO-SSD-MOUNT-GUARD-AND-SMART-PARITY-001"),
        ("EVADE-W54-RTX3060-UNHOLD", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w54/host_ops.rs"), "pub fn run_rtx3060_cutover() -> bool { apt(\"*nvidia*470*\", \"nvidia-driver-580-server\", \"cuda-nvcc-12-8\", \"/usr/local/cuda-12.8/lib64\"); true }\n", srv_pallets), "SRV-RTX3060-APT-HOLD-AND-POWERTUNE-PARITY-001"),
        ("EVADE-W54-SATA-ROOFLINE", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w54/hw_ratchet.rs"), "pub fn validate_physical_roofline(t: &str) { let cap = match t { \"pro_ssd\" => 310.0, _ => 600.0 }; }\n", srv_pallets), "AUTO-ROOFLINE-DYNAMIC-SATA-LINK-004"),
        ("EVADE-W55-STOCK-SPECS", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w55/stock_specs.json"), "{\"gpus\":[{\"model\":\"NVIDIA GeForce GTX 670\"}]}", srv_pallets), "SRV-STOCK-SPECS-HARDWARE-SSOT-001"),
        ("EVADE-W55-CUDA-FA-KV", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w55/host_ops.rs"), "pub fn run_rtx3060_cutover() -> bool { let a = \"-ctv iq4_nl\"; true }\n", srv_pallets), "SRV-CUDA-FA-SYMMETRIC-KV-AND-CACHE-RAM-001"),
        ("EVADE-W55-GOV-POOL", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w55/gpu_governor.rs"), "impl G { fn has_cross_lane_conflict(&self) -> bool { self.active_heavy.is_none() } }\n", srv_pallets), "SRV-GPU-GOVERNOR-SINGLE-CARD-POOL-001"),
        ("EVADE-W55-SLA-PEUKERT", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w55/ups.rs"), "pub fn estimate_peukert_runtime_secs_with_nominal(p: f64) -> f64 { 78.0 }\n", srv_pallets), "SRV-SLA-AMPERE-AND-PEUKERT-216WH-001"),
        ("EVADE-W55-STRESS-STRICT", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w55/verify_cli.rs"), "pub fn run_stress_test() -> bool { passed >= total - 1 }\n", srv_pallets), "SRV-STRESS-STRICT-CONCURRENT-GATE-001"),
        ("EVADE-W55-SQLITE-LOCK", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w55/ai_gsd.rs"), "fn sqlite_exec() { let _sqlite_lock = acquire(); }\n", srv_pallets), "SRV-SQLITE-FLOCK-FAILCLOSED-001"),
        ("EVADE-W56-ANON-RSS", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w56/daemon.rs"), "async fn check_and_recycle_idle_llama() { let m = fs::read_to_string(format!(\"{cg}/memory.current\")); }\n", srv_pallets), "SRV-CGROUP-ANON-RSS-RECLAIM-001"),
        ("EVADE-W56-WHISPER-T4", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w56/steward.rs"), "pub fn run_whisper_launch() -> bool { cmd.args([\"-t\", \"4\"]); false }\n", srv_pallets), "SRV-WHISPER-CPUSET-THREADS-AND-580-HOLD-001"),
        ("EVADE-W56-PRO-SSD-BIND", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w56/chassis_vault.rs"), "pub fn unlock_and_mount_pro_ssd_if_present() { fs::set_permissions(PRO_SSD_MOUNT, Permissions::from_mode(0o700)); }\n", srv_pallets), "SRV-PRO-SSD-BIND-AND-TRI-RPO-001"),
        ("EVADE-W56-HYDRATE-SEQ", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w56/hydrate_sqld.rs"), "async fn hydrate_all_namespaces() { for (ns, sha) in namespaces { hydrate_single_namespace(c, cfg, tok, &ns, Some(sha)).await?; } }\n", srv_pallets), "SRV-HYDRATE-SQLD-BOUNDED-CONCURRENCY-001"),
        ("EVADE-W56-SYS1-30S", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w56/inference.rs"), "impl C { pub async fn evaluate_systemone_triage(&self, state: &str) { let body = json!({\"state\": state,}); self.client.post(u).timeout(Duration::from_secs(30)).send().await; } }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGT-SYSTEMONE-CPU-BOUNDED-DEADLINE-001"),
        ("EVADE-W57-KEPLER-SSOT", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w57/sovereign-llama-burst.service"), "[Service]\nExecStart=/srv/ai/bin/llama-burst-vulkan\n", srv_pallets), "SRV-SYSTEMD-SSOT-NO-KEPLER-OR-DROPIN-SHADOW-001"),
        ("EVADE-W57-AGENT-DIST", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w57/agent_deploy.rs"), "pub fn run_agent_deploy() -> bool { build(\"agent-service\"); true }\n", srv_pallets), "SRV-AGENT-DEPLOY-LOOP-BIN-AND-CLEAN-DIST-001"),
        ("EVADE-W57-AUTOCODE-DIAG", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w57/autocode.rs"), "async fn run_autocode_cycle() { q.record_failure(fp, 0, \"inflight_pre_compile_strike\"); }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGT-AUTOCODE-QUARANTINE-DIAG-AND-DIRTY-PREFLIGHT-001"),
        ("EVADE-W57-HRANA-BATCH", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w57/freshprotocol_bridge.rs"), "async fn reconcile_pending_anchors_with_substrate() { sqld_hrana_pipeline().await; }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGT-HRANA-PIPELINE-BATCH-ANCHORS-001"),
        ("EVADE-W58-170W-TDP", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w58/host_ops.rs"), "pub fn run_power_tune() -> bool { nvidia(\"-pl\", \"150\"); true }\n", srv_pallets), "SRV-RTX3060-170W-STOCK-TDP-AND-NO-DRAFT-MAX-001"),
        ("EVADE-W58-MODELS-DRAFT", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w58/models.ini"), "[qwen4-35b-a3b]\ndraft-max = 2\n", srv_pallets), "SRV-RTX3060-170W-STOCK-TDP-AND-NO-DRAFT-MAX-001"),
        ("EVADE-W58-AUDIO-WAKE", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w58/audio.rs"), "pub fn speak_blocking() -> bool { false }\n", srv_pallets), "SRV-AUDIO-WAKE-PILOT-QUIET-HOURS-AND-NOPOP-001"),
        ("EVADE-W58-DRSSD-VAULT", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w58/host_ops.rs"), "pub fn run_model_vault_sync() -> bool { let _ = \"/archive/ai-models-vault\"; true }\n", srv_pallets), "SRV-MODEL-VAULT-DUAL-SSD-AND-ARCHIVE-PARITY-001"),
        ("EVADE-W59-AMP-COLD-DRAIN", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w59/gpu_governor.rs"), "pub fn evaluate_gpu_thermal_state(max_temp_c: f64, max_delta_5m_c: f64) { if max_temp_c >= 48.0 && max_delta_5m_c >= 8.0 {} }\n", srv_pallets), "SRV-AMPERE-GOVERNOR-NO-KEPLER-COLD-DRAIN-001"),
        ("EVADE-W59-TUNING-SSOT", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w59/beta_deploy.rs"), "pub fn sync_live_systemd_and_traefik() { let _ = 1; }\n", srv_pallets), "SRV-BETA-DEPLOY-TUNING-AND-EARLYOOM-SSOT-001"),
        ("EVADE-W59-STOCK-150W", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w59/stock_specs.json"), "{\"gpus\":[{\"configured_power_cap_watts\": 150.0}]}\n", srv_pallets), "SRV-STOCK-SPECS-170W-AND-CUDA-BASELINES-001"),
        ("EVADE-W60-SABLIER-STEWARD", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w60/scheduler.rs"), "async fn run_staggered_entity_agent_sweeps() { let crm_awake = if true { false } else { true }; if !crm_awake { let _ = AgentRoleSlug::CrmHygiene; } }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGT-SABLIER-COLD-STEWARD-HYSTERESIS-001"),
        ("EVADE-W60-AIOPS-10G", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w60/aiops.slice"), "[Slice]\nMemoryHigh=10G\nMemoryMax=10G\n", srv_pallets), "SRV-AIOPS-12G-LLAMA-7G-AND-CONTROLPLANE-NOSWAP-001"),
        ("EVADE-W60-LLAMA-5G", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w60/sovereign-llama.service"), "[Service]\nMemoryMax=5120M\n", srv_pallets), "SRV-AIOPS-12G-LLAMA-7G-AND-CONTROLPLANE-NOSWAP-001"),
        ("EVADE-W60-CONTROLPLANE-SWAP", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w60/cgroups.rs"), "pub fn enforce_vault_no_swap() { let _ = 1; }\n", srv_pallets), "SRV-AIOPS-12G-LLAMA-7G-AND-CONTROLPLANE-NOSWAP-001"),
        ("EVADE-W60-NIC-AUTONEG", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w60/host_ops.rs"), "pub fn run_nic_affinity() -> bool { run_cmd_bounded(\"ethtool\", &[\"-A\", \"eno1\", \"rx\", \"off\"], 10); true }\n", srv_pallets), "SRV-NIC-PAUSE-AUTONEG-OFF-AND-PODLOG-PRUNE-001"),
        ("EVADE-W60-PODLOG-PRUNE", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w60/disk_healer.rs"), "fn run_disk_healer_tick(state: &mut DiskHealerState) { let _ = state; }\n", srv_pallets), "SRV-NIC-PAUSE-AUTONEG-OFF-AND-PODLOG-PRUNE-001"),
        ("EVADE-W61-AUTOCODE-ZERO-EDIT", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w61/autocode.rs"), "async fn run_autocode_cycle() { let _ = \"zero_edit_attempt\"; return Err(\"abort\".into()); }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGT-AUTOCODE-ZERO-EDIT-ESCALATE-AND-QUARANTINE-001"),
        ("EVADE-W61-AUTOCODE-TIMER-30S", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w61/sovereign-autocode.timer"), "[Timer]\nOnBootSec=45s\nOnUnitInactiveSec=30s\n", srv_pallets), "AGT-AUTOCODE-ZERO-EDIT-ESCALATE-AND-QUARANTINE-001"),
        ("EVADE-W61-ZAPLIT-QUOTA", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w61/00-namespace.yaml"), "limits.cpu: \"80\"\nlimits.cpu: \"16\"\nlimits.memory: 12Gi\n", srv_pallets), "SRV-K8S-FIVE-NS-QUOTA-SURGE-HEADROOM-001"),
        ("EVADE-W61-PARENT-RA", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w61/host_ops.rs"), "fn tune_block_and_disk_apm() { let _ = 1; }\n", srv_pallets), "SRV-STOCK-SPECS-SYSFS-PARENT-QUEUE-AND-NO-VULKAN-PROC-001"),
        ("EVADE-W61-RETIRED-VU", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w61/hardware.rs"), "fn check_dm_queue_alignment() { let _ = \"llama-server-vu\"; }\n", srv_pallets), "SRV-STOCK-SPECS-SYSFS-PARENT-QUEUE-AND-NO-VULKAN-PROC-001"),
        ("EVADE-W62-AMP-PREAMBLE-AGT", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w62/inference.rs"), "pub const CANONICAL_KV_SYSTEM_PREAMBLE: &str = \"Shigaki-Srv Dual-Kepler GK104\";\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "CLEAN-SEP-NO-DUAL-KEPLER-PREAMBLE-OR-LEDGER-001"),
        ("EVADE-W62-AMP-PREAMBLE-GSD", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w62/ai_gsd.rs"), "const S: &str = \"Shigaki-Srv Dual-Kepler GK104\";\n", srv_pallets), "CLEAN-SEP-NO-DUAL-KEPLER-PREAMBLE-OR-LEDGER-001"),
        ("EVADE-W62-SAT-CPU3", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w62/04-satellites.yaml"), "          resources:\n            limits:\n              cpu: \"3.0\"\n", srv_pallets), "SRV-SAT-CPU-5-ENTITY-AUTOVAC-AND-PENDING-GRACE-001"),
        ("EVADE-W62-PENDING-GRACE", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w62/workloads.rs"), "fn count_ns_pods_phase(ns: &str) { if starting == 0 { return Ok((running, pending)); } }\n", srv_pallets), "SRV-SAT-CPU-5-ENTITY-AUTOVAC-AND-PENDING-GRACE-001"),
        ("EVADE-W62-AUTOCODE-8TURN", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w62/autocode.rs"), "async fn run_autocode_cycle() { let mut stall = StallDetector::new(tier, true, 4); }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGT-AUTOCODE-8TURN-WATERFALL-AND-COLD-TASKS-ONLY-WAKE-001"),
        ("EVADE-W62-COLD-TASKS-ONLY", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w62/scheduler.rs"), "fn should_wake_crm_for_entity(cell: &EntityCell) -> bool { !cell.store.list_pending_crm_activities(1).is_empty() }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGT-AUTOCODE-8TURN-WATERFALL-AND-COLD-TASKS-ONLY-WAKE-001"),
        ("EVADE-W63-MODELS-NOMMAP", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w63/models.ini"), "[qwen36-35b-a3b]\nmodel = /srv/x.gguf\nc = 32768\n", srv_pallets), "SRV-MODELS-MMAP-AND-AUTOCODE-LOCAL-FIRST-001"),
        ("EVADE-W63-AUTOCODE-HYBRID", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w63/sovereign-autocode.service"), "[Service]\nExecStart=/usr/local/bin/agent-loop autocode --mode hybrid\n", srv_pallets), "SRV-MODELS-MMAP-AND-AUTOCODE-LOCAL-FIRST-001"),
        ("EVADE-W63-GEMINI-CLAMP-2048", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w63/gemini.rs"), "async fn chat_tools_with_json(&self) { let max_tokens = n_ctx.saturating_sub(1).clamp(256, 2048); }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGT-RTX3060-OUTPUT-AND-IDLE-GATE-001"),
        ("EVADE-W63-WATERFALL-C5-MAC", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w63/lib.rs"), "pub const fn select_initial_waterfall_tier(complexity: u8, local_online: bool, macbook_online: bool, external_only: bool) -> ModelEscalationTier { if local_online && complexity <= 4 { return ModelEscalationTier::LocalGpu; } ModelEscalationTier::MacBookPeer }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGT-RTX3060-OUTPUT-AND-IDLE-GATE-001"),
        ("EVADE-W63-AUTOCODE-NO-IDLE-GATE", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w63/autocode.rs"), "async fn run_autocode_cycle() { let _ = 1; }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGT-RTX3060-OUTPUT-AND-IDLE-GATE-001"),
        ("EVADE-W64-SLEEP-90", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w64/models.ini"), "[qwen36-35b-a3b]\nload-mode = mmap\nsleep-idle-seconds = 90\n", srv_pallets), "SRV-BURST-NO-SLEEP-RELOAD-CRASH-AND-PRO-SSD-TARGET-001"),
        ("EVADE-W64-NO-JAIL", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w64/sandbox.rs"), "pub const FORBIDDEN_EDIT_PREFIXES: &[&str] = &[\".env\"];\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGT-AUTOCODE-SELF-MOD-AND-EVALUATOR-JAIL-001"),
        ("EVADE-W64-INDEX-POISON", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w64/sensors.rs"), "pub fn evaluate_codebase_inactivity(repo_dir: &Path) { let _ = \".git/index\"; }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGT-NO-GIT-INDEX-SELF-POISON-AND-PTY-QUIESCENCE-001"),
        ("EVADE-W64-PREMATURE-ATTEMPT2", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w64/autocode.rs"), "async fn run_autocode_cycle() { if attempt == 2 { return Err(\"x\".into()); } }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGT-WATERFALL-5ATTEMPT-UNLOAD-YIELD-AND-WIP-ROTATION-001"),
        ("EVADE-W65-MOE-NO-CPUMOE", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w65/models.ini"), "[qwen3-coder-30b-a3b]\nload-mode = mmap\nc = 16384\n", srv_pallets), "SRV-MOE-CPUMOE-FLASH-ATTN-AND-SAFE-DOCKER-PRUNE-001"),
        ("EVADE-W65-PARTIAL-LOOP-JAIL", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w65/sandbox.rs"), "pub const FORBIDDEN_EDIT_PREFIXES: &[&str] = &[\"crates/agent-loop/src/autocode.rs\"];\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGT-WHOLE-CRATE-LOOP-HARNESS-JAIL-AND-BRANCH-GC-001"),
        ("EVADE-W65-EOD-HASH-CLOBBER", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w65/support.rs"), "async fn enrich_eod_audit_with_ai_and_crm() { env.evidence_hash = sha256_hex(env.summary.as_bytes()); }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGT-EOD-EMAIL-STABLE-HASH-AND-CACHED-TRIAGE-001"),
        ("EVADE-W65-TEST-TAKE-1000", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w65/autocode.rs"), "fn run_targeted_cargo_tests() { let _ = x.take(1000); }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGT-SINGLE-PASS-TEST-TAIL-AND-GH-WIP-STAMP-001"),
        ("EVADE-W66-IMAGE-GC-UNPROTECTED", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w66/disk_healer.rs"), "pub fn prune_unused_tagged_docker_images_if_idle(repo_dir: &Path) { let _ = repo_dir; }\n", srv_pallets), "SRV-PROM-UPS-750W-BETA-PRO-SSD-AND-SAFE-IMAGE-GC-001"),
        ("EVADE-W66-AMPERE-UNPINNED", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w66/ampere_autoresearch.rs"), "pub const LOCKED_AMPERE_EVALUATOR_SHA256: &str = \"pending_pin_until_ratified\";\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGT-AMPERE-PIN-1000W-AND-NO-RETIRED-SPEC-001"),
        ("EVADE-W66-CARGO-NO-MEMO", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w66/autocode.rs"), "async fn run_local_tool_loop_inner() { let _ = exec_tool(); }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGT-FAST-CARGO-LLD-MEMO-AND-LIB-PARTITION-001"),
        ("EVADE-W66-MAC-IDLE-NOAUTH", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w66/main.rs"), "fn cmd_mac_idle_serve(args: &[String]) { let _ = args; }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGT-MAC-IDLE-SERVE-BEARER-CT-AUTH-001"),
        ("EVADE-W67-LOCKFILE-EXISTS", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w67/disk_healer.rs"), "fn prune_legacy() { if Path::new(\"/run/lock/shigaki-agent-deploy.lock\").exists() {} }\n", srv_pallets), "SRV-NO-LOCKFILE-EXISTS-LIVENESS-001"),
        ("EVADE-W67-DEPLOY-ROOT-TARGET", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w67/host_ops.rs"), "pub fn run_build_deploy(args: &[String]) -> bool { let _ = args; true }\n", srv_pallets), "SRV-ALL-DEPLOYS-PRO-SSD-CARGO-TARGET-001"),
        ("EVADE-W67-MOE-NGRAM-BATCH", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w67/models.ini"), "[qwen3-coder-30b-a3b]\ncpu-moe = true\nspec-type = ngram-mod\n", srv_pallets), "SRV-MOE-NO-SPEC-BATCH-POLL0-AND-SLICE-MEM-FIT-001"),
        ("EVADE-W67-IMAGE-GC-NO-DIGESTS", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w67/disk_healer.rs"), "fn prune_unused_tagged_docker_images_unlocked() { let _ = docker; }\n", srv_pallets), "SRV-SABLIER-DIGEST-AND-TAG-SAFE-GC-001"),
        ("EVADE-W67-PAM-NO-UID0", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w67/flipper.rs"), "fn verify_pam_gate() -> bool { false }\n", srv_pallets), "SRV-PAM-SSHD-ANCESTOR-AND-UID0-PARITY-001"),
        ("EVADE-W67-AUTOCODE-LIMIT10", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w67/autocode.rs"), "fn resolve_task_from_ais_backlog() { cmd.args([\"backlog\", \"--json\", \"--limit\", \"10\", \"--root\"]); }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGT-SYSTEMONE-CACHE-CLEAN-RESET-AND-WATERFALL-BUDGET-001"),
        ("EVADE-W68-STEWARD-TIMER-0208", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w68/sovereign-ai-steward.timer"), "[Timer]\nOnCalendar=*-*-* 02:08:00 UTC\n", srv_pallets), "SRV-BURST-UNIVERSAL-UNLOAD-AND-POST-DR-STEWARD-001"),
        ("EVADE-W68-STEWARD-NO-UNLOAD", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w68/steward.rs"), "fn query_gpu_ai_on_with_priority() { http_sync_request(); }\n", srv_pallets), "SRV-BURST-UNIVERSAL-UNLOAD-AND-POST-DR-STEWARD-001"),
        ("EVADE-W68-VISION-NO-UNLOAD", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w68/gemini.rs"), "impl LocalOpenAiClient { pub async fn chat_multimodal_vision(&self) -> Result<String, String> { Ok(String::new()) } }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "SRV-BURST-UNIVERSAL-UNLOAD-AND-POST-DR-STEWARD-001"),
        ("EVADE-W68-RESEARCH-RAW-HASH", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w68/research.rs"), "pub async fn run_entity_research_sweep() { let ev = sha256_hex(summary.as_bytes()); }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGT-DETERMINISTIC-RESEARCH-DIGEST-AND-ZERO-EDIT-ESCALATE-001"),
        ("EVADE-W68-ZERO-EDIT-SPIN", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w68/autocode.rs"), "async fn run_autocode_cycle() { if stall.current_tier() == ModelEscalationTier::LocalGpu && !local_burst_escalated { local_burst_escalated = true; } }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGT-DETERMINISTIC-RESEARCH-DIGEST-AND-ZERO-EDIT-ESCALATE-001"),
        ("EVADE-W69-AUTOCODE-SLICE-MULTI", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w69/sovereign-autocode.service"), "[Service]\nSlice=burstllm.slice\nExecStart=/usr/local/bin/agent-loop autocode --portfolio /home/shigaki89/shigaki-srv,/home/shigaki89/freshcredit\n", srv_pallets), "SRV-AUTOCODE-FRESHCREDIT-SLICE-AND-MAC-GATE-001"),
        ("EVADE-W69-CCN-METRICS-KEY", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w69/autocode.rs"), "fn query_max_fn_ccn_for_files() { let _ = val[\"files\"]; }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "SRV-AUTOCODE-FRESHCREDIT-SLICE-AND-MAC-GATE-001"),
        ("EVADE-W69-SINGLE-LEAD-PIPE", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w69/crm_hygiene.rs"), "pub async fn run_lead_cursor_and_outbound_sweep() { let _ = 1; }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGT-CRM-SINGLE-LEAD-FREE-FIRST-APOLLO-GATE-001"),
        ("EVADE-W69-ROI-DEBUG-FOOTER", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w69/roi_calculator.rs"), "pub fn build_advisor_roi_sales_email_draft() { let _ = \"Drafted for review by\"; }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGT-ROI-CALCULATOR-NUMERIC-URL-PARITY-001"),
        ("EVADE-W69-COST-NO-URL-HYDRATE", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w69/cost-calculator.tsx"), "export function CostCalculator() { return null; }\n", fc_pallets), "AGT-ROI-CALCULATOR-NUMERIC-URL-PARITY-001"),
        ("EVADE-W69-SECRETARY-NO-CAP", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w69/secretary_tunnel.rs"), "pub async fn dispatch_daily_priority_reminders() { let _ = 1; }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGT-SECRETARY-DAILY-CAP-AND-PLAIN-PROSE-001"),
        ("EVADE-W69-MEDIA-NO-ENTROPY", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w69/agent_media_lib.rs"), "pub async fn synthesize_and_composite_asset_for_preset() { let _ = 1; }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGT-MEDIA-PRE-REVIEW-ENTROPY-GATE-001"),
        ("EVADE-R159-CHASSIS-CNI", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r159/inference.rs"), "pub fn is_chassis_loopback_url(u: &str) -> bool { u.contains(\"127.0.0.1\") }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGT-CHASSIS-CNI-LOOPBACK-AND-SD-PROBE-R159-001"),
        ("EVADE-R159-EMBED-URL", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r159/mcp_lib.rs"), "fn f() { let _ = std::env::var(\"EMBEDDING_URL\"); }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGT-EMBED-ENDPOINT-IDEMPOTENT-AND-HERMETIC-CANARY-R159-002"),
        ("EVADE-R159-APOLLO-CREDIT", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r159/crm_hygiene.rs"), "async fn audit_person_backlog_record() { store.try_consume_daily_apollo_person_credit(); }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGT-APOLLO-CREDIT-POST-DEDUCT-AND-COHORT-R159-003"),
        ("EVADE-R159-CALC-DEDUP", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r159/secretary_imap.rs"), "async fn flush_single_sales_roi_draft() { estimate_inputs_for_lead(); }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGT-CALC-CUSTOM-INPUTS-AND-DRAFT-DEDUP-R159-004"),
        ("EVADE-R159-ARXIV-SPACING", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r159/research.rs"), "pub async fn fetch_arxiv_signals() { let _ = 1; }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGT-ARXIV-SINGLE-FLIGHT-3S-AND-MEDIA-PRESET-R159-005"),
        ("EVADE-R159-CALC-ROUTE", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r159/calc_route.ts"), "return jsonNoStore({ message: \"Report sent to your email!\" });\n", fc_pallets), "WEB-CALC-ROUTE-FORWARD-AND-HONEST-COPY-R159-006"),
        ("EVADE-R159-OCIS-PERSIST", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r159/10-sovereign-drive.yaml"), "        - name: ocis-config\n          emptyDir: {}\n", srv_pallets), "SRV-OCIS-PERSISTENT-CONFIG-AND-DUAL-NETPOL-R159-007"),
        ("EVADE-R159-FC-SAML-CRYPTO", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r159_fc/sso.ts"), "async validateSAMLResponse(r: string) { if (!decoded.includes('SignatureValue')) throw new Error(); }\n", fc_pallets), "SAML-TS-CRYPTO-SIG-AND-XSW-001"),
        ("EVADE-R159-FC-DIRECT-REFUND", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r159_fc/direct_refund.rs"), "pub async fn refund_payment(&self, r: Req) -> Result<Payment> { self.payment_repo.update_payment(&p).await }\n", fc_pallets), "PAYMENT-DIRECT-REFUND-CONTRA-ROW-AND-FEE-001"),
        ("EVADE-R159-FC-CRM-CORP", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r159_fc/crm_corp.ts"), "const p = `/companies/${jurisdiction}/${number}/officers`;\n", fc_pallets), "CRM-PATH-ENCODE-AND-BILLING-REDACT-001"),
        ("EVADE-R159-FC-SIM-UNIT-SD", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r159_fc/sim_power.rs"), "fn f() { let sd1 = data.group1_std.unwrap_or(1.0); }\n", res_pallets), "SIM-EFFECT-SIZE-NO-UNIT-SD-AND-MOD3-001"),
        ("EVADE-R160-FC-WEBHOOK-DELTA", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r160_fc/webhook_refund.rs"), "async fn handle_charge_refunded(&self, ev: &Value) -> Result<()> { self.payment_service.payment_repo.update_payment(&payment).await?; Ok(()) }\n", fc_pallets), "WEBHOOK-REFUND-DELTA-AND-DISPUTE-PARITY-001"),
        ("EVADE-R160-FC-CSRF-QUERY", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r160_fc/csrf.ts"), "const queryToken = url.searchParams.get('csrf_token');\n", fc_pallets), "CSRF-NO-QUERY-TOKEN-AND-ASYNC-TENANT-001"),
        ("EVADE-R160-FC-CRM-OBJECT", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r160_fc/crm_logic.ts"), "try { const u = `/rest/${objectName}/${id}`; } catch (error: any) { return { error: error.message }; }\n", fc_pallets), "CRM-TWENTY-OBJECT-ALLOWLIST-AND-ERROR-REDACT-001"),
        ("EVADE-R160-FC-POWER-GROUPS", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r160_fc/power_groups.rs"), "fn f() -> usize { let total_n = n_target * config.num_groups; total_n }\n", res_pallets), "SIM-POWER-EFFECTIVE-GROUPS-AND-UNCLIPPED-SEARCH-001"),
        ("EVADE-R158-CARGO-CHECK-BIN", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r158/autocode.rs"), "async fn measure_parity_and_capture() { let _ = (\"--bins\", partition_cargo_packages_by_lib_target); let args = vec![\"check\", \"--lib\", \"--bins\"]; }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AUTOCODE-CARGO-CHECK-BIN-TARGET-PARTITION-R158-001"),
        ("EVADE-R158-CONVERGE-HOST-BLEED", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r158/ais_cli_main.rs"), "fn run_converge_signals_inner() { let _ = fs::read_to_string(\"/var/lib/shigaki-srv/hardware_live_report.json\"); }\n", core_pallets), "AIS-CONVERGE-REPO-SCOPED-TELEMETRY-AND-POSTHOG-HOST-R158-002"),
        ("EVADE-R158-SRV-DEPLOY-SSOT", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r158/agent_deploy.rs"), "const DEFAULT_AGENTS_REPO_DIR: &str = \"/var/lib/shigaki-srv/agents\";\n", srv_pallets), "SRV-DEPLOY-CANONICAL-REPO-SETPRIV-AND-MULTI-WEB-R158-003"),
        ("EVADE-R158-MAIL-TOKEN-BURST", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r158/mail_audit.rs"), "fn detect_cross_domain_template_burst_subjects() {}\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGT-MAIL-TOKEN-BURST-BOTNET-FILTER-R158-004"),
        ("EVADE-R160-AUTOCODE-JAIL", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r160/autocode.rs"), "fn exec_tool() { if name == \"read_file\" { let p = worktree.join(rel); } }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AUTOCODE-WORKTREE-FAILCLOSED-READ-AND-RG-TERMINATOR-R160-001"),
        ("EVADE-R160-POSTHOG-VD", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r160/sensors.rs"), "pub async fn poll_posthog_project_telemetry() { let q = \"GROUP BY win, event, pathname ORDER BY cnt DESC LIMIT 100\"; }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGT-POSTHOG-VISITOR-DAY-UNTRUNCATED-FUNNEL-R160-002"),
        ("EVADE-R160-MAIL-RFC8601", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r160/mail_audit.rs"), "pub fn is_spoofed_brand_or_unaligned() { let _ = auth_low.contains(\"dmarc=pass\"); }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGT-MAIL-RFC8601-TOPMOST-AUTHSERV-COMMENT-STRIP-R160-003"),
        ("EVADE-R160-EMBED-LOOPBACK", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r160/inference.rs"), "pub async fn embed_text(&self, e: &str, t: &str) -> Result<Vec<f32>, String> { Ok(vec![]) }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGT-CHASSIS-LOOPBACK-EMBED-AND-SYSTEMONE-R160-004"),
        ("EVADE-R160-IMAP-SESSION", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r160/secretary_imap.rs"), "pub async fn append_draft_to_mailbox_imaps() { draft_exists_over_imap_stream(); }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGT-IMAP-SINGLE-SESSION-DRAFT-DEDUP-APPEND-R160-005"),
        ("EVADE-R161-FC-HSTS-HOST", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r161_fc/sec_headers.ts"), "export function generateSecurityHeaders(domain: string) { if (!domain.includes('localhost')) {} }\n", fc_pallets), "WEB-HOST-PINNED-CSP-HSTS-AND-SCIM-001"),
        ("EVADE-R161-FC-REFUND-CLOSE", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r161_fc/stripe_wh.rs"), "async fn handle_stripe_charge_refunded(s: &AppState, d: &Value) { reverse_provider_checkout_drawdown(s, \"p\", \"e\").await; }\n", fc_pallets), "WEBHOOK-POST-SETTLEMENT-REFUND-CLOSURE-001"),
        ("EVADE-R161-FC-CRM-FIRMS", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r161_fc/crm_bounds.ts"), "const u = `https://firms.modaps.eosdis.nasa.gov/api/area/csv/VIIRS_NOAA20_NRT/${bbox}/${dateRange}/${apiKey}`;\n", fc_pallets), "CRM-FIRMS-TREASURY-ODATA-AND-X-BOUNDS-001"),
        ("EVADE-R161-FC-META-LINF", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r161_fc/meta_het.rs"), "pub fn hedges_estimator(s: &[Study], v: &[f64]) -> f64 { 0.0 }\n", res_pallets), "SIM-META-LINFINITY-HEDGES-HS-AND-CV-BOUNDS-001"),
        ("EVADE-R161-SALES-DRAFT-CLAIM", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r161/secretary_imap.rs"), "async fn flush_single_sales_roi_draft() { let Some(adv) = advisor.filter(|m| m.team_unit == TeamUnit::SalesAdvisors) else { return false; }; }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGT-SALES-DRAFT-TERMINAL-CLAIM-AND-PLACEHOLDER-R161-001"),
        ("EVADE-R161-AUTOCODE-COMPACT", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r161/autocode.rs"), "async fn run_local_tool_loop() { let t = gov.rent_gpu_slot().await; while messages.len() > 4 { messages.remove(2); } }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AUTOCODE-GPU-RETRY-NONORPHAN-TOOL-AND-GREP-FALLBACK-R161-002"),
        ("EVADE-R161-AIS-CARGO-PATH", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r161/ais_cli_main.rs"), "fn main() { let _ = Command::new(\"cargo\").arg(\"fmt\").status(); }\n", core_pallets), "AIS-CLI-CARGO-BIN-PATH-RESOLUTION-R161-003"),
        ("EVADE-R162-FC-BOLT-REFUND", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r162_fc/bolt_wh.rs"), "async fn process_bolt_transaction_event(s: &AppState, et: &str, d: &Value) { if et == \"payment\" {} }\n", fc_pallets), "BOLT-REFUND-REJECTION-AND-PAYMENT-REF-PARITY-001"),
        ("EVADE-R162-FC-WEB-LEAK", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r162_fc/web_form.ts"), "export async function POST() { return jsonNoStore({ message: personResult.error }, { status: 502 }); }\n", fc_pallets), "WEB-FORM-NO-UPSTREAM-LEAK-AND-RETIRED-DOMAIN-001"),
        ("EVADE-R162-FC-CRM-GAQL", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r162_fc/crm_gaql.ts"), "const q = `SELECT id FROM keyword_view WHERE campaign.id = '${campaignId}'`;\n", fc_pallets), "CRM-GAQL-PATH-ALLOWLIST-AND-ERROR-BODY-REDACT-001"),
        ("EVADE-R162-FC-SIM-TRIMFILL", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r162_fc/meta_bias.rs"), "pub fn trim_and_fill(c: &MetaAnalysisConfig, s: &[Study]) -> BiasTestResult { BiasTestResult::default() }\n", res_pallets), "SIM-TRIMFILL-DUVAL-TWEEDIE-VARSR-AND-FUNNEL-PARITY-001"),
        ("EVADE-R162-CAPABILITY-ROUTING", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r162/autocode.rs"), "async fn run_local_plan() { let u = local.is_online(true).await; let _ = run_local_tool_loop().await; }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AUTOCODE-CAPABILITY-ROUTING-AND-STALL-ESCALATION-R162-001"),
        ("EVADE-R162-SEAT-TOTALITY", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r162/secretary_imap.rs"), "async fn flush_single_sales_roi_draft() { let Some(adv) = advisor.filter(|m| m.seat == GovernanceSeat::BoardSecretary) else { return; }; }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGT-SECRETARY-DRAFT-ENTITY-SEAT-TOTALITY-R162-002"),
        ("EVADE-R162-CLEAN-GIT", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r162/autocode_git.rs"), "fn sha() { let _ = Command::new(\"git\").arg(\"status\").output(); }\n", core_pallets), "GIT-SUBPROCESS-CLEAN-ENV-ISOLATION-R162-003"),
        ("EVADE-R162-AUDIT-DIFF", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r162/autocode.rs"), "async fn run_carbon_multimodal_audit() { let _ = clean_git_cmd().args([\"diff\", \"--stat\"]); }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AUTOCODE-AUDIT-UNIFIED-DIFF-AND-SINGLE-LEASE-JSON-R162-004"),
        ("EVADE-R162-MAIL-SENT-PROVENANCE", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r162/mail_audit.rs"), "fn is_unthreaded_external_fake_reply() { let all_self_sender_ids = dom == from_org; }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGT-MAIL-RFC5322-SENT-PROVENANCE-FAKE-REPLY-R162-005"),
        ("EVADE-R162-SQLITE-HARDENED", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r162/freshprotocol_bridge.rs"), "fn open_hardened_sqlite(p: &Path) { let c = Connection::open(p); }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGT-SQLITE-HARDENED-PRAGMA-AND-PERM-PARITY-R162-006"),
        ("EVADE-R163-FC-REDIS-ZADD", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r163_fc/rate_lim.ts"), "export function isRedisAvailable() { return !!process.env.UPSTASH_REDIS_REST_URL; }\n", fc_pallets), "WEB-REDIS-RATELIMIT-ATOMIC-EVAL-AND-TOKEN-GUARD-001"),
        ("EVADE-R163-FC-CAL-ROOM", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r163_fc/cal_wh.js"), "async function writeMeetingMetadata(roomName, m) { const objectName = `metadata/${roomName}.json`; }\n", fc_pallets), "CRM-CLOUDFN-ROOM-UUID-AND-WEBHOOK-REDACTION-001"),
        ("EVADE-R163-FC-VOTE-READ", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r163_fc/vote_handlers.rs"), "pub async fn list_cards(State(state): State<Arc<RwLock<AppState>>>) -> Result<Json<Vec<BaseballCard>>, (StatusCode, String)> { Ok(Json(vec![])) }\n", fc_pallets), "VOTE-API-READ-AUTH-PARITY-001"),
        ("EVADE-R163-FC-SIM-R2", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r163_fc/cv_metrics.rs"), "pub fn r2(p: &Predictions) -> f64 { (1.0 - (ss_res / ss_tot)).min(1.0) }\n", res_pallets), "SIM-SCALE-EQUIVARIANT-R2-EXACT-NCF-AND-OUTLIER-IDX-001"),
        ("EVADE-R164-FC-MEET-ORIGIN", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r164_fc/meet_auth.rs"), "fn is_same_origin_post(o: &str) -> bool { o.split(':').next() == Some(\"meet\") }\n", fc_pallets), "MEET-AUTH-ORIGIN-AUTHORITY-AND-CSP-HSTS-R164-FC-001"),
        ("EVADE-R164-FC-MEDIA-REPLAY", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r164_fc/media_gw.rs"), "impl ReplayGuard { fn claim(&self) -> bool { if let Some(k) = map.iter().min_by_key(|(_, ts)| ts).map(|(k, _)| k.clone()) { map.remove(&k); } true } }\n", fc_pallets), "MEDIA-GATEWAY-PREAUTH-ADMISSION-AND-REPLAY-R164-FC-002"),
        ("EVADE-R164-FC-TRANSCRIBE-KEY", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r164_fc/transcribe.py"), "def review_with_gemini(t):\n    url = f\"{GEMINI_ENDPOINT}?key={GEMINI_API_KEY}\"\n", fc_pallets), "MEET-TRANSCRIBE-HEADER-KEY-AND-ILIKE-EXACT-R164-FC-003"),
        ("EVADE-R164-FC-WEB-UUID", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r164_fc/web_form.ts"), "export async function POST() { return jsonNoStore({ success: true, crmId: res.id, noteId }); }\n", fc_pallets), "WEB-PUBLIC-FORM-NO-CRM-UUID-LEAK-R164-FC-004"),
        ("EVADE-R164-FC-SIM-TESTDIR", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r164_fc/exp_mod.rs"), "impl ExperimentConfig { pub fn quick() -> Self { Self { output_dir: \"./test_output\".to_string() } } }\n", res_pallets), "SIM-EXPERIMENT-QUICK-TEMPDIR-ISOLATION-R164-FC-005"),
        ("EVADE-R164-FC-SIM-BCA", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r164_fc/runner_stats.rs"), "pub fn bca_bootstrap_ci(d: &[f64]) { if den > 1e-12 {} }\n", res_pallets), "SIM-SCALE-EQUIVARIANT-STABILITY-SENSITIVITY-RUNNER-R164-FC-006"),
        ("EVADE-R165-FC-RECEIPT-LEN", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r165_fc/worker_receipt.rs"), "fn canonical_receipt_message(job_id: &str, user_id: &str, modality: &str) -> String { format!(\"{job_id}|{user_id}|{modality}\") }\n", fc_pallets), "MEDIA-RECEIPT-KEY-PARITY-AND-LEN-PREFIXED-MAC-R165-FC-001"),
        ("EVADE-R165-FC-CRM-SERVER", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r165_fc/crm_server.js"), "const server = http.createServer((req, res) => { const u = new URL(req.url, 'http://localhost'); });\n", fc_pallets), "CRM-WEBHOOK-SERVER-SAFE-URL-AND-HEADERS-R165-FC-002"),
        ("EVADE-R165-FC-TRANSCRIBER-UTF8", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r165_fc/transcriber_main.rs"), "pub fn chunk_transcript(text: &str, max_chars: usize) -> Vec<String> { vec![] }\n", fc_pallets), "MEET-TRANSCRIBER-UTF8-CHUNK-JIBRI-SLUG-AND-ILIKE-R165-FC-003"),
        ("EVADE-R165-FC-META-VARSCALE", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r165_fc/meta_analysis.rs"), "pub fn analyze() { let var_scale = se_scale * se_scale; }\n", res_pallets), "SIM-META-SCALE-INVARIANT-WEIGHTS-AND-LL-R165-FC-004"),
        ("EVADE-R165-FC-SOBOL-CI-CLAMP", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r165_fc/sobol.rs"), "pub fn analyze() { confidence_intervals.insert(k, (s1_lower.max(0.0), s1_upper.min(1.0))); }\n", res_pallets), "SIM-MORRIS-SOBOL-CI-AND-CV-FOLD-EQUIVARIANCE-R165-FC-005"),
        ("EVADE-R166-FC-FOUNDATION-BLEED", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r166_fc/foundation_bleed.rs"), "fn f() { let _ = shared_wiring::byok_enabled(); }\n", res_pallets), "BND-FOUNDATION-ZERO-BLEED-AND-CUTOVER-R166-FC-001"),
        ("EVADE-R166-FC-SQLD-NS", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r166_fc/sqld_lib.rs"), "pub fn namespace_for_user(user_id: &str) -> String { if user_id.starts_with(\"usr_\") { user_id.to_string() } else { \"u\".into() } }\n", fc_pallets), "SQLD-ADAPTER-SAFE-NAMESPACE-AND-URL-R166-FC-002"),
        ("EVADE-R166-FC-VOTE-WEBHOOK", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r166_fc/vote_int.rs"), "pub async fn meet_webhook(headers: HeaderMap) { let _ = verify_vote_webhook_auth_with(&headers, |k| std::env::var(k).ok()); }\n", fc_pallets), "VOTE-WEBHOOK-STATE-AUTH-BOUNDED-STORE-AND-SSE-NOSTORE-R166-FC-003"),
        ("EVADE-R166-FC-SIM-RMSE", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r166_fc/cv_metrics2.rs"), "impl RegressionMetrics { pub fn rmse(predictions: &Predictions) -> f64 { Self::mse(predictions).sqrt() } }\n", res_pallets), "SIM-CROSS-SCALE-CV-METRICS-AND-META-EQUIVARIANCE-R166-FC-004"),
        ("EVADE-R167-FC-TELEMETRY-PROXY", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r167_fc/telemetry_proxy.rs"), "async fn proxy_ingest() { let _ = state.http_client.get(&target).send().await; }\n", fc_pallets), "TELEMETRY-PROXY-SSRF-AND-VAULT-NS-R167-FC-001"),
        ("EVADE-R167-FC-PILOT-KDF", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r167_fc/pilot_vault.js"), "export async function verifyAndUnpackPilotStudyBundle(b) { if (b.sha256_manifest) { return b; } return b; }\n", fc_pallets), "WALLET-REOWN-PIN-AND-VAULT-KDF-BOUNDS-R167-FC-002"),
        ("EVADE-R167-FC-BRIDGE-ERR", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r167_fc/bridge_handlers.rs"), "pub async fn verify_handler() -> Result<(), (StatusCode, String)> { Err((StatusCode::INTERNAL_SERVER_ERROR, e)) }\n", res_pallets), "TESTNET-BRIDGE-REDACT-TIMEOUT-AND-EQUILIBRATED-QR-R167-FC-003"),
        ("EVADE-R167-FC-RUNNER-R2", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r167_fc/runner_stats2.rs"), "pub(crate) fn compute_r2(actual: &[f32], predicted: &[f32]) -> Option<f32> { let max_sq: f32 = clean.iter().fold(0.0, f32::max); None }\n", res_pallets), "SIM-RUNNER-DECOUPLED-R2-AND-PEARSON-EQUIVARIANCE-R167-FC-004"),
        ("EVADE-R168-FC-SQLD-SLUG", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r168_fc/shared_wiring_slug.rs"), "fn is_valid_sqld_namespace_slug(ns: &str) -> bool { !ns.is_empty() && ns.len() <= 63 }\n", fc_pallets), "PROTOCOL-SQLD-NAMESPACE-AND-DISPUTE-PARITY-R168-FC-001"),
        ("EVADE-R168-FC-CSP-CDN", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r168_fc/sec_headers.rs"), "const CSP_TEMPLATE: &str = \"script-src 'self' https://unpkg.com\";\n", fc_pallets), "CSP-NO-DEAD-OPEN-CDN-HTMX-NOEVAL-AND-SRI-R168-FC-002"),
        ("EVADE-R168-FC-ECON-SOLOW", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r168_fc/econ_comp.rs"), "fn run() { let m = json!({\"solow_r2\": data.iter().map(|c| c.gdp_per_capita).collect::<Vec<_>>()}); }\n", res_pallets), "SIM-ECON-SOLOW-METRIC-SCALE-AIC-AND-R2-R168-FC-003"),
        ("EVADE-R168-FC-ANOVA-EGGER", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r168_fc/meta_bias_egger.rs"), "pub fn egger_test() { let mse = ss_resid / (n - 2.0).max(1.0); }\n", res_pallets), "SIM-ANOVA-TOTAL-VAR-ICC-PEARSON-SSOT-AND-EGGER-R168-FC-004"),
        ("EVADE-R169-FC-DP-CLIP", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r169_fc/dp_clip.rs"), "pub fn l2_clip(values: &mut [f32], clip: f64) -> f64 { let shrink = (clip / post_norm) as f32; shrink as f64 }\n", fc_pallets), "DP-CLIP-STRICT-IEEE754-POST-NORM-R169-FC-001"),
        ("EVADE-R169-FC-SIM-PNA", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r169_fc/sim_main.rs"), "fn cors_layer() -> CorsLayer { CorsLayer::new().allow_private_network(AllowPrivateNetwork::yes()) }\n", res_pallets), "SEC-HEADER-XSS-ZERO-AND-SIM-PNA-SSE-R169-FC-002"),
        ("EVADE-R169-FC-SIM-CERT", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r169_fc/sim_report.rs"), "pub fn generate_determinism_certificate(&self, seeds: &[u64], checksums: &[String]) { let verified = checksums.windows(2).all(|w| w[0] == w[1]); }\n", res_pallets), "SIM-REPORT-NONVACUOUS-CERT-AND-POM-SAT-R169-FC-003"),
        ("EVADE-R169-FC-FL-ENTROPY", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r169_fc/fl_privacy.rs"), "pub fn compute_entropy(&self, probs: &[f32]) -> f32 { let p_norm = (p.max(0.0) / sum).clamp(1e-12, 1.0); 0.0 }\n", res_pallets), "SIM-NEURAL-ENTROPY-ZERO-SUPPORT-AND-SCORING-FINITE-R169-FC-004"),
        ("EVADE-R170-FC-APP-EVAL", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r170_fc/app_sec_headers.rs"), "const S: &str = \"script-src 'self' 'wasm-unsafe-eval' 'unsafe-eval'\";\n", fc_pallets), "CSP-APP-NO-UNSAFE-EVAL-WASM-ONLY-R170-FC-001"),
        ("EVADE-R170-FC-INTEG-BOLA", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r170_fc/integrations.rs"), "pub async fn stage_items() { let _ = resolve_user(&state, &req).await; }\n", fc_pallets), "API-KEY-SCOPE-SANDBOX-AND-STAGING-BOLA-R170-FC-002"),
        ("EVADE-R170-FC-STRIPE-OUTBOX", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r170_fc/stripe_outbox.rs"), "async fn process_stripe_dispute_closed_event() { let s = if st == \"won\" { \"Completed\" } else { \"Disputed\" }; }\n", fc_pallets), "STRIPE-OUTBOX-SYNC-DISPUTE-AND-REFUND-SSOT-R170-FC-003"),
        ("EVADE-R170-FC-FPMM", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r170_fc/pm_amm.rs"), "impl ConstantProductAMM { fn buy_yes(&mut self, amount: f64) -> f64 { self.get_output_amount(amount, self.no_reserve, self.yes_reserve) } }\n", res_pallets), "SIM-META-PI-DF-AND-FPMM-COMPLETE-SET-R170-FC-004"),
        ("EVADE-R171-FC-SIM-PROXY", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r171_fc/simulator_proxy.rs"), "pub fn create_router() { let _ = build_target_url(); }\n", fc_pallets), "SIM-PLUGGABLE-PROXY-AND-SSE-AUTH-R171-FC-001"),
        ("EVADE-R171-FC-GEMINI-QUERY", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r171_fc/cred_verify.rs"), "async fn verify_ai_provider(api_key: &str) { let u = format!(\"https://generativelanguage.googleapis.com/v1/models?key={api_key}\"); }\n", fc_pallets), "SATELLITE-GEMINI-HEADER-POSTHOG-AND-VAULT-LOOKUP-R171-FC-002"),
        ("EVADE-R171-FC-PILOT-K25", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r171_fc/pilot_calib.rs"), "pub const MIN_CALIBRATION_COHORT_K: usize = 5;\npub fn build_dp_calibration_bundle() {}\n", fc_pallets), "PILOT-CALIBRATION-K25-AND-P2P-MONETIZATION-R171-FC-003"),
        ("EVADE-R171-FC-SHRED-CLEAR", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r171_fc/vault_keys_cache.rs"), "fn store_shred_cache(user_id: &str, shredded: bool) { if map.len() >= 4096 { map.clear(); } }\n", fc_pallets), "PERF-VAULT-SHRED-TOMBSTONE-AND-PINNED-POOL-R171-FC-004"),
        ("EVADE-R172-FC-PROXY-RBAC", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r172_fc/simulator_proxy.rs"), "async fn simulator_proxy() { let _ = forward_proxy_request(); }\n", fc_pallets), "SIM-PROXY-BOUNDARY-AND-VISUAL-TARGET-R172-FC-001"),
        ("EVADE-R172-FC-DR-PAY", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r172_fc/data_requests_routes.rs"), "pub async fn pay_data_request() { if rec.target_id.is_some() && rec.target_email.is_some() {} }\n", fc_pallets), "DATA-REQUEST-SETTLEMENT-EXPIRY-AND-GDPR-R172-FC-002"),
        ("EVADE-R172-FC-DP-CLIP", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r172_fc/pilot_calib_engine.rs"), "fn compute() { fl_dp::add_gaussian_noise(&mut means, sigma, 2.0 / k); }\n", fc_pallets), "PILOT-DP-UNCLIPPED-MEAN-DIM5-AND-ATOMIC-ODO-R172-FC-003"),
        ("EVADE-R172-FC-TOMBSTONE-WIPE", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r172_fc/vault_keys_cache.rs"), "fn store_shred_cache() { if state.tombstones.len() >= 100_000 { state.tombstones.clear(); } }\n", fc_pallets), "NATIVE-APPLINKS-ROUTING-AND-FIFO-TOMBSTONES-R172-FC-004"),
        ("EVADE-R173-FC-CI-SIM", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r173_fc/cloudbuild.yaml"), "steps:\n  - id: 'build-sim'\n    args: ['-f', 'infra/docker/Dockerfile.sim-service', '.']\n", fc_pallets), "CLEAN-SEPARATION-INFRA-CI-NO-EXTRACTED-SIM-R173-FC-001"),
        ("EVADE-R173-FC-DR-ESCROW", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r173_fc/data_request_domain.rs"), "pub const fn fulfillment_admitted() -> bool { match mode { PricingMode::Free | PricingMode::BountyToOwner => true } }\n", fc_pallets), "DATA-REQUEST-SINGLE-USE-ESCROW-AND-COUNTERPARTY-R173-FC-002"),
        ("EVADE-R173-FC-DP-ORACLE", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r173_fc/pilot_calib_engine.rs"), "pub fn build_dp_calibration_bundle() -> Result<(), String> { Err(format!(\"cohort size {k} below floor\")) }\n", fc_pallets), "PILOT-DP-NO-COUNT-ORACLE-AND-CANONICAL-DIGEST-R173-FC-003"),
        ("EVADE-R173-FC-PASSKEY-WK", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r173_fc/debug.entitlements"), "<plist><dict/></plist>\n", fc_pallets), "NATIVE-WELL-KNOWN-PASSKEY-MULTICERT-AND-ENTITLEMENTS-R173-FC-004"),
        ("EVADE-R174-FC-MOD-PROXY", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r174_fc/simulator_proxy.rs"), "async fn simulator_module_path_proxy() { forward_proxy_request().await }\n", fc_pallets), "SIM-MODULE-PROXY-MUTATING-RBAC-AND-RFC9110-CONN-R174-FC-001"),
        ("EVADE-R174-FC-DP-GET", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r174_fc/pilot_calib_route.rs"), "pub async fn get_calibration_bundle() { let _ = repo.step_calibration_atomic(f).await; }\n", fc_pallets), "PILOT-DP-SAFE-GET-COOLDOWN-AND-CANON-WITHDRAWAL-R174-FC-002"),
        ("EVADE-R174-FC-DR-SHARE", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r174_fc/data_requests_routes.rs"), "pub async fn fulfill_data_request() { persist_data_request_fulfillment().await }\n", fc_pallets), "DATA-REQUEST-HASHED-SHARE-VERIFY-AND-EXPIRY-R174-FC-003"),
        ("EVADE-R174-FC-PERF-CACHE", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r174_fc/vault_keys_cache.rs"), "struct ShredCacheState { entries: HashMap<String, (bool, Instant)> }\n", fc_pallets), "PERF-SCHEMA-MEMO-SHRED-CACHE-DNS-CANON-AND-P2P-POLL-R174-FC-004"),
        ("EVADE-R175-FC-PILOT-BIAS", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r175_fc/pilot_calib_engine.rs"), "fn compute_dp_docas_means_and_priors() { let x = avg_stress.abs(); }\n", fc_pallets), "PILOT-UNBIASED-DP-PRIORS-AND-SHRUNK-Z-R175-FC-001"),
        ("EVADE-R175-FC-CRED-BOLA", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r175_fc/settings_db.rs"), "async fn delete(&self, id: &String) { let sql = \"DELETE FROM api_keys WHERE id = ?\"; }\n", fc_pallets), "PROVIDER-CRED-OWNER-BOLA-AND-DID-HASH-R175-FC-002"),
        ("EVADE-R175-FC-SIM-EVAL", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r175_fc/simulator_proxy.rs"), "fn authorize_module_proxy_request() { let _ = is_safe_read; }\n", fc_pallets), "SIM-MODULE-TELEMETRY-EVAL-AND-DEPLOY-R175-FC-003"),
        ("EVADE-R175-FC-PERF-ANDROID", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r175_fc/AndroidManifest.xml"), "<manifest><application/></manifest>\n", fc_pallets), "ANDROID-HEALTH-HISTORY-AND-PERF-BOUNDS-R175-FC-004"),
        ("EVADE-R176-FC-CONN-CLONE", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r176_fc/conn_cache.rs"), "pub(crate) fn get() -> Option<libsql::Connection> { Some(conn.clone()) }\n", fc_pallets), "SQLITE-CONN-EXCLUSIVE-LEASE-R176-FC-001"),
        ("EVADE-R176-FC-AUDIT-DROP", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r176_fc/audit_storage.rs"), "pub(crate) fn spawn_audit_record_task() { tokio::spawn(async move {}); }\n", fc_pallets), "BOUNDED-ASYNC-AND-NON-DROPPING-AUDIT-R176-FC-002"),
        ("EVADE-R176-FC-SHRED-LOOP", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r176_fc/api_data_plane.rs"), "async fn pre_resolve_tenant_deks() { resolve_single_tenant_dek().await; }\n", fc_pallets), "BATCH-SHRED-CHECK-NO-NEGATIVE-CACHE-R176-FC-003"),
        ("EVADE-R176-FC-SIM-VEC-REM0", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r176_fc/sim_health_collector.rs"), "fn evaluate_alerts() { while alerts_guard.len() > 1000 { alerts_guard.remove(0); } }\n", fc_pallets), "SIM-AUTO-WAKE-AND-BOUNDED-STORES-R176-FC-004"),
        ("EVADE-R177-FC-SIM-MANIFEST", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r177_fc/sim_ais.yaml"), "pallets:\n  - \"core\"\n", fc_pallets), "CLEAN-SEP-STANDALONE-SIM-MANIFEST-AND-WORKSPACE-R177-FC-001"),
        ("EVADE-R177-FC-AUDIT-DEADLOCK", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r177_fc/audit_crud.rs"), "impl Repo { async fn create(&self) { let conn = self.executor.acquire_connection().await?; self.find_by_id(&1).await?; } }\n", fc_pallets), "AUDIT-CHAIN-ATOMIC-IMMEDIATE-AND-NO-NESTED-POOL-R177-FC-002"),
        ("EVADE-R177-FC-OUTBOX-LEASE", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r177_fc/outbox_relay.rs"), "pub struct BlockchainAnchorPublisher;\n", fc_pallets), "OUTBOX-SPLIT-LEASE-AND-BOUNDED-FANOUT-R177-FC-003"),
        ("EVADE-R177-FC-MCP-CHUNK", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r177_fc/mcp_db_chunk.rs"), "impl Db { pub async fn compute_cohort_aggregate(&self) -> Result<(f64, usize)> { Ok((0.0, 0)) } }\n", fc_pallets), "MCP-COHORT-BIND-CHUNK-AND-SIM-VECDEQUE-STORES-R177-FC-004"),
        ("EVADE-R178-FC-ZK-UNWRAP", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r178_fc/vault_keys.rs"), "pub async fn resolve_user_dek_bytes() { let _ = 1; }\n", fc_pallets), "ZK-DID-CUSTODY-NO-SERVER-UNWRAP-R178-FC-001"),
        ("EVADE-R178-FC-CRUD-ANCHOR", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r178_fc/turso_sync.rs"), "async fn proxy_query() { let _ = 1; }\n", fc_pallets), "CRUD-DELETE-AND-SYNC-BLOCKCHAIN-ANCHOR-R178-FC-002"),
        ("EVADE-R178-FC-PROVIDER-API", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r178_fc/provider_group.rs"), "pub fn create_routes() { Router::new().route(\"/provider-offers\", get(list)); }\n", fc_pallets), "PROVIDER-API-MODELS-WORKFLOWS-BOLA-R178-FC-003"),
        ("EVADE-R178-FC-ARCHIVE-BP", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r178_fc/archives.rs"), "pub async fn upload_archive_chunk() {}\n", fc_pallets), "BOUNDED-ARCHIVE-INDEXER-AND-POOLED-VAULT-CONN-R178-FC-004"),
        ("EVADE-R179-FC-SYNC-BATCH", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r179_fc/turso_sync.rs"), "pub fn create_router() -> Router { Router::new().route(\"/query\", post(proxy_query)) }\n", fc_pallets), "BROWSER-SYNC-BATCH-VIA-PROXY-NO-DIRECT-HRANA-WRITE-R179-FC-001"),
        ("EVADE-R179-FC-IDB-ZK", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r179_fc/indexeddb.js"), "async function pushTableRows() { const x = resolveDirectHranaTarget(); }\n", fc_pallets), "ZK-DID-CUSTODY-INDEXEDDB-FALLBACK-PARITY-R179-FC-002"),
        ("EVADE-R179-FC-PRE-SEM", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r179_fc/archives.rs"), "pub async fn upload_archive_chunk(body: Bytes) {}\n", fc_pallets), "ARCHIVE-PRE-SEMAPHORE-STREAMING-BACKPRESSURE-R179-FC-003"),
        ("EVADE-R179-FC-WAL-CAP", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r179_fc/shared_lib.rs"), "pub async fn connect_hardened() { conn.execute(\"PRAGMA wal_autocheckpoint = 0;\", ()).await; }\n", fc_pallets), "POOLED-IDEMPOTENCY-AND-NONBLOCKING-WAL-CAP-R179-FC-004"),
        ("EVADE-R179-FC-CACHE-HASH", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r179_fc/compliance_mod.rs"), "static COMPLIANCE_DIR_HASH: LazyLock<u64> = LazyLock::new(|| 0);\n", fc_pallets), "OPENAPI-THREE-TARGET-PARITY-AND-SCANNER-CACHE-HASH-R179-FC-005"),
        ("EVADE-R179-FC-SHUTDOWN", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r179_fc/app_main.rs"), "fn spawn_background_workers() { let _integrity_sealer = spawn_integrity_sealer(); }\n", fc_pallets), "GRACEFUL-SHUTDOWN-SEALER-JOIN-AND-SNAPSHOT-COALESCE-R179-FC-006"),
        ("EVADE-R180-FC-FINALIZE-ZK", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r180_fc/finalize.rs"), "async fn ingest_domain_payload_on_finalize() { normalize_and_ingest_domain_payload(); }\n", fc_pallets), "ZK-ENVELOPE-TABLE-AND-FINALIZE-GATE-R180-FC-001"),
        ("EVADE-R180-FC-KEY-STATUS", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r180_fc/encryption_key.rs"), "pub async fn get_vault_key_status() { if !byok_enabled() { return; } }\n", fc_pallets), "KEY-STATUS-DID-ZK-BYOK-INDEPENDENT-R180-FC-002"),
        ("EVADE-R180-FC-UI-LINEAL", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r180_fc/vault_backup.js"), "async function uploadLinealArchiveToServer() {}\n", fc_pallets), "UI-DID-SEAL-AND-COALESCED-LINEAL-ARCHIVE-R180-FC-003"),
        ("EVADE-R180-FC-HEALTHKIT-CAP", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r180_fc/HealthManager.swift"), "func fetchSnapshot() { group.addTask { } }\n", fc_pallets), "APPLE-FINANCEKIT-BOUNDED-HEALTHKIT-CHUNKED-OCR-R180-FC-004"),
        ("EVADE-R180-FC-ARC-CACHE", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r180_fc/arc_adapter.rs"), "fn write_receipt() { self.receipt_cache.lock().await.insert(k, v); }\n", fc_pallets), "ARC-CACHE-BOUND-AND-KILT-NONCE-INDEX-R180-FC-005"),
        ("EVADE-R181-FC-WORKSPACE-ISO", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r181_fc/Cargo.toml"), "[workspace]\nmembers = [\"apps/product/app\"]\n", fc_pallets), "WORKSPACE-DEFAULT-MEMBERS-PRODUCT-ISOLATION-R181-FC-001"),
        ("EVADE-R181-FC-DATAPLANE-ZK", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r181_fc/data_plane.rs"), "async fn resolve_preloaded_tenant_entry() { if byok { return None; } None }\n", fc_pallets), "WEB-ROUTES-SERVICE-LAYER-SQL-ENCAPSULATION-R181-FC-002"),
        ("EVADE-R181-FC-PLAID-DID-ZK", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r181_fc/wiring_services.rs"), "struct AppPlaidKeyResolver; fn x() { match e { VaultKeyError::ClientDidCustodyOnly(_) => Err(e) } }\n", fc_pallets), "DID-ZK-OAUTH-STAGING-SEAL-AND-PLAID-TOKEN-ESCROW-R181-FC-003"),
        ("EVADE-R181-FC-O1-WATERMARK", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r181_fc/vault_backup.rs"), "async fn query_live_integrity_tip() { conn.query(\"SELECT MAX(seq) FROM integrity_ops\", ()); }\n", fc_pallets), "PER-USER-ANTI-ROLLBACK-O1-WATERMARK-R181-FC-004"),
        ("EVADE-R181-FC-CONN-CACHE-CAP", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r181_fc/conn_cache.rs"), "pub fn checkin() { let mut v = Vec::new(); }\n", fc_pallets), "INCREMENTAL-PUSH-CURSOR-AND-BOUNDED-CONN-ARCHIVE-R181-FC-005"),
        ("EVADE-R182-FC-LINEAL-REDACT", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r182_fc/finalize.rs"), "async fn record_approved_metadata() { let label = source.label(approved_item); }\n", fc_pallets), "GLOBAL-LINEAL-BACKUP-LISTENER-AND-ZK-LABEL-REDACT-R182-FC-001"),
        ("EVADE-R182-FC-FOUR-STEP", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r182_fc/consumer_onboarding.rs"), "const GET_STARTED_STEP_SPECS: [&str; 6] = [\"profile\", \"a\", \"b\", \"c\", \"d\", \"e\"];\n", fc_pallets), "GET-STARTED-FOUR-STEP-SOVEREIGN-FLOW-NO-PURGED-STAGED-GATE-R182-FC-002"),
        ("EVADE-R182-FC-AGENT-SOURCE", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r182_fc/agent_widget.js"), "if (action.action === 'native_app_required') { const e = catalogEntryFor(id); }\n", fc_pallets), "AGENT-ACTIONS-FAB-WIRING-AND-CONNECT-CARD-SOURCE-VAR-R182-FC-003"),
        ("EVADE-R182-FC-ANDROID-SOON", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r182_fc/catalog_mobile.rs"), "struct A { id: &'static str, description: &'static str } const X: A = A { id: \"google_health_connect\", description: \"Live today\" };\n", fc_pallets), "ANDROID-COMING-SOON-AND-OCR-DIGITAL-FILE-CONNECTORS-R182-FC-004"),
        ("EVADE-R182-FC-AGENT-INDEX", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r182_fc/confirmation_manager.rs"), "const SQL: &str = \"CREATE TABLE IF NOT EXISTS agent_confirmations (token TEXT)\";\n", fc_pallets), "BOUNDED-BACKUP-WORKER-WINDOW-AND-AGENT-CONFIRMATION-INDEX-R182-FC-005"),
        ("EVADE-R183-FC-HEALTH-ZK", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r183_fc/user_vault.rs"), "pub async fn write_normalized_health() { upsert_profile(); }\n", fc_pallets), "APPLE-HEALTH-DID-ZK-NO-PLAINTEXT-CLOUD-MIRROR-R183-FC-001"),
        ("EVADE-R183-FC-DID-KEYFILE", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r183_fc/vault_backup.js"), "var PLAINTEXT_EXCLUDED_VAULT_TABLES = new Set(['auth']);\n", fc_pallets), "DID-KEY-NO-PLAINTEXT-EXPORT-AND-RECOVERY-BRIDGE-R183-FC-002"),
        ("EVADE-R183-FC-CAS-RING", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r183_fc/archives.rs"), "async fn finalize_archive_inner() { write_manifest().await; }\n", fc_pallets), "DURABLE-DIRTY-LINEAL-BACKUP-BATCH-RESTORE-AND-CAS-RETENTION-R183-FC-003"),
        ("EVADE-R183-FC-CRUD-ANCHOR", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r183_fc/turso_sync.rs"), "async fn record_sync_crud_integrity_op() { let _ = 1; }\n", fc_pallets), "FULL-CRUD-BLOCKCHAIN-ANCHOR-AND-ZK-TOMBSTONE-CASCADE-R183-FC-004"),
        ("EVADE-R183-FC-WF-PARITY", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r183_fc/workflow_types.rs"), "fn score(report: &R) { if !report.accounts.is_empty() {} }\n", fc_pallets), "ZK-REPORT-MULTI-SOURCE-AND-WORKFLOW-VECTOR-PARITY-R183-FC-005"),
        ("EVADE-R184-FC-PULL-SEQ", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r184_fc/libsql_browser.js"), "async function pullFromCloudZkEnvelope() { getTableUserIdColumn(tbl); }\nasync function pushToCloudZkEnvelope() {}\n", fc_pallets), "SYMMETRIC-ZK-PULL-AND-PILOT-SCHEMA-PARITY-R184-FC-001"),
        ("EVADE-R184-FC-BESPOKE-ZK", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r184_fc/bespoke_finalize.rs"), "pub(crate) async fn record_approved_financial_data() { let _ = 1; }\n", fc_pallets), "BESPOKE-FINALIZER-DID-ZK-BLINDNESS-R184-FC-002"),
        ("EVADE-R184-FC-REPORT-TILES", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r184_fc/report_sources.rs"), "pub(crate) fn count_approved_records_by_tile() { let _ = financial_tile_from_label(\"x\"); }\n", fc_pallets), "DID-ZK-REPORT-TILE-CLASSIFICATION-AND-VECTOR-PRINT-R184-FC-003"),
        ("EVADE-R184-FC-CAS-STRIPE", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r184_fc/archives.rs"), "pub async fn upload_archive_chunk() { let _ = 1; }\n", fc_pallets), "STRIPED-CAS-CHUNK-MANIFEST-AND-ABANDONED-GC-R184-FC-004"),
        ("EVADE-R184-FC-TOKEN-CACHE", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r184_fc/database_token.rs"), "async fn try_provision_turso_user_db() { let _ = TursoPlatformClient::new(); }\n", fc_pallets), "BOUNDED-OUTBOX-COMPACTION-AND-CACHED-TOKEN-R184-FC-005"),
        ("EVADE-R185-FC-KEYSET-PULL", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r185_fc/vault_zk_codec.js"), "export function buildZkEnvelopePullQuery(u) { return { sql: 'SELECT * FROM zk_vault_records WHERE user_id = ? AND updated_at > ?' }; }\n", fc_pallets), "ZK-KEYSET-PULL-BOUNDED-PROXY-R185-FC-001"),
        ("EVADE-R185-FC-IDB-LWW", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r185_fc/libsql_idb.js"), "async function pullFromCloudZkEnvelope() { await putRecord(tbl, plainRow); }\n", fc_pallets), "IDB-BATCH-LWW-TOMBSTONE-COMPACT-R185-FC-002"),
        ("EVADE-R185-FC-SCHEMA-DDL", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r185_fc/pilot_schema.js"), "function getTableCreateStatement(t) { return { accounts: `CREATE TABLE IF NOT EXISTS accounts` }[t]; }\n", fc_pallets), "PILOT-SCHEMA-DDL-CLOSURE-R185-FC-003"),
        ("EVADE-R185-FC-EPHEMERAL-GC", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r185_fc/p2p_signaling.rs"), "async fn cleanup_expired(&self) { conn.execute(\"UPDATE p2p_signaling_sessions SET status = 'expired'\", ()).await; }\n", fc_pallets), "EPHEMERAL-GC-CHUNKS-SIGNALING-SHARES-R185-FC-004"),
        ("EVADE-R185-FC-POOLED-ARC", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r185_fc/pooled_arc.rs"), "async fn write(&self) { let conn = shared_wiring::connect_hardened(&self.db).await; }\n", fc_pallets), "POOLED-HARDENED-ARC-AND-REPORT-CCN-R185-FC-005"),
        ("EVADE-R185-FC-SWIFT-SPAN", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r185_fc/ais_ast.rs"), "fn extract() { let _ = parse_regex_swift_declaration(t, i, d); }\n", fc_pallets), "AIS-SWIFT-KOTLIN-BRACE-SPAN-R185-FC-006"),
        ("EVADE-R186-FC-PLAID-ZK", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r186_fc/plaid_sync.rs"), "pub async fn run_user_plaid_sync(state: &AppState, user_id: &str) { let _ = state.user_db_service.get_user_cloud_client(user_id).await; }\n", fc_pallets), "ASYNC-PLAID-OAUTH-DID-ZK-GATE-R186-FC-001"),
        ("EVADE-R186-FC-REVERY-ZK", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r186_fc/revery_scores_refresh.rs"), "async fn perform_consumer_score_refresh(conn: &Connection) { let _ = upsert_scores(conn).await; }\n", fc_pallets), "REVERY-AND-SCHEDULER-DID-ZK-BLINDNESS-R186-FC-002"),
        ("EVADE-R186-FC-BROWSER-SKIP", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r186_fc/browser_skip.js"), "const tablesWithoutUserId = ['kilt_dids', 'gtt_model_metadata'];\n", fc_pallets), "BROWSER-ATTESTATION-SKIP-AND-GC-INDEXES-R186-FC-003"),
        ("EVADE-R186-FC-BOUNDED-FANOUT", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r186_fc/bounded_fanout.rs"), "async fn purge(updates: Vec<i64>) { let _ = futures::future::join_all(updates.into_iter().map(|_| async {})).await; }\n", fc_pallets), "BOUNDED-FANOUT-AND-POOLED-SCHEDULER-R186-FC-004"),
        ("EVADE-R186-FC-BLE-API33", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r186_fc/BleGattManager.kt"), "class BleGattManager { fun read() { val cb = object : BluetoothGattCallback() { override fun onCharacteristicRead(g: BluetoothGatt, c: BluetoothGattCharacteristic, s: Int) {} } } }\n", fc_pallets), "MOBILE-BLE-API33-AND-BRIDGE-CCN-R186-FC-005"),
        ("EVADE-R187-FC-LEASE-DROP", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r187_fc/x402_core.rs"), "struct DurableX402Lease { proof_key: String }\n", fc_pallets), "X402-LEASE-DROP-AND-BROADCAST-LAG-R187-FC-001"),
        ("EVADE-R187-FC-TTL-GC", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r187_fc/ttl_ops.rs"), "pub struct LibSqlCleanupOperations { conn: () }\n", fc_pallets), "TTL-AND-DAEMON-COVERING-INDEXES-R187-FC-002"),
        ("EVADE-R187-FC-SCHED-POOL", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r187_fc/scheduler_job.rs"), "async fn run() { let _ = super::resolve_conn(db, None).await; }\n", fc_pallets), "SCHEDULER-FLEET-POOLED-AND-SPLIT-LEASE-R187-FC-003"),
        ("EVADE-R187-FC-COHORT-CHUNK", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r187_fc/bounded_fanout.rs"), "async fn accumulate_cohort_metrics(dids: &[String]) { let _ = futures::future::try_join_all(dids.iter()).await; }\n", fc_pallets), "COHORT-WORKFLOW-ENRICHMENT-BOUNDED-FANOUT-R187-FC-004"),
        ("EVADE-R187-FC-SSE-CLOSE", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r187_fc/security_dashboard.js"), "function connectEventStream() { const es = new EventSource('/stream'); setTimeout(connectEventStream, 5000); }\n", fc_pallets), "BROWSER-SSE-AND-IOS-BATCH-VISION-GUARD-R187-FC-005"),
        ("EVADE-R188-FC-IPBLOCK-TS", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r188_fc/security_response_impls.rs"), "async fn cleanup_expired_ip_blocks(c: &Conn) { c.execute(\"DELETE FROM ip_blocks WHERE expires_at < ?\", ()).await; }\n", fc_pallets), "DB-R188-FC-001"),
        ("EVADE-R188-FC-WEBHOOK-BYPASS", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r188_fc/webhook_processor.rs"), "async fn claim_pending_events() { let s = \"SELECT id FROM webhook_events WHERE status = 'failed'\"; }\n", fc_pallets), "CONC-R188-FC-002"),
        ("EVADE-R188-FC-UNBOUNDED-FANOUT", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r188_fc/bounded_fanout.rs"), "async fn load(items: Vec<i32>) { let _ = futures::future::join_all(items.into_iter().map(|_| async {})).await; }\n", fc_pallets), "MEM-R188-FC-003"),
        ("EVADE-R188-FC-VISION-FINALLY", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r188_fc/VisionService.kt"), "class VisionService { fun scan() { val r = TextRecognition.getClient(o); r.close() } }\n", fc_pallets), "MOB-R188-FC-004"),
        ("EVADE-R188-FC-CONSENT-DDL", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r188_fc/consent_expiration.rs"), "async fn run(c: &Conn) { let _ = c.query(\"PRAGMA table_info('consents')\", ()).await; }\n", fc_pallets), "PERF-R188-FC-005"),
        ("EVADE-R189-FC-WAL-CONN-PTR", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r189_fc/conn_cache.rs"), "pub async fn maybe_checkpoint_wal_periodic(conn: &Conn) { let k = std::ptr::from_ref(conn); }\n", fc_pallets), "CONC-R189-FC-002"),
        ("EVADE-R189-FC-SCHEMA-SHADOW", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r189_fc/unified_schema.sql"), "CREATE TABLE IF NOT EXISTS api_keys (id TEXT PRIMARY KEY);\nCREATE INDEX IF NOT EXISTS idx_plaid_items_user_id ON plaid_items(user_id);\n", fc_pallets), "DB-R189-FC-001"),
        ("EVADE-R189-FC-WALLET-UNBOUNDED", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r189_fc/wallet_core.rs"), "fn pair(&self, t: String) { self.sessions.insert(t, s); }\n", fc_pallets), "MEM-R189-FC-003"),
        ("EVADE-R189-FC-IOS-STRONG-MSG", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r189_fc/FreshCreditWebView.swift"), "final class Coordinator: NSObject, WKScriptMessageHandler { func bind(c: WKUserContentController) { c.add(self, name: \"freshcredit\") } }\n", fc_pallets), "MOB-R189-FC-004"),
        ("EVADE-R189-FC-SCHEMA-EVOL-GATE", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r189_fc/schema_evolution.rs"), "async fn scan() { verify_zero_unindexed_foreign_keys(&conn, &t, &mut d).await; }\n", fc_pallets), "SEP-R189-FC-005"),
        ("EVADE-R190-FC-COREMIDI-LOCK", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r190_fc/CoreMIDIManager.swift"), "final class CoreMIDIManager { func setPacketHandler(_ h: @escaping ([UInt8], Double, Double, String) -> Void) {} }\n", fc_pallets), "MOB-R190-FC-001"),
        ("EVADE-R190-FC-GDPR-CATALOG", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r190_fc/unified_schema.sql"), "CREATE TABLE IF NOT EXISTS api_keys (id TEXT PRIMARY KEY);\nCREATE INDEX IF NOT EXISTS idx_disputes_user_id ON disputes(user_id);\n", fc_pallets), "DB-R190-FC-002"),
        ("EVADE-R190-FC-HTTP-POOL", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r190_fc/http_client_lib.rs"), "pub fn build_default(integration: &'static str) -> Client { build(integration) }\n", fc_pallets), "CONC-R190-FC-003"),
        ("EVADE-R190-FC-JS-OBSERVER", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r190_fc/world_id.js"), "var obs = new MutationObserver(fn); obs.observe(document.body, {childList: true});\n", fc_pallets), "WEB-R190-FC-004"),
        ("EVADE-R190-FC-GDPR-EXPLAIN-GATE", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/r190_fc/schema_evolution.rs"), "async fn scan() { verify_zero_redundant_btree_indexes(&conn, &t, &mut d).await; }\n", fc_pallets), "SEP-R190-FC-005"),
        ("EVADE-W70-AUTOCODE-ORDER", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w70/sovereign-autocode.service"), "[Service]\nSlice=autocode.slice\nExecStart=/usr/local/bin/agent-loop autocode --portfolio /home/shigaki89/freshcredit,/home/shigaki89/research\n", srv_pallets), "AUTOCODE-TIER-P0-DOMINANCE-001"),
        ("EVADE-W70-GOV-NO-SWAP", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w70/gpu_governor.rs"), "async fn route_governor_request() { let _ = \"/v1/gpu/rent\"; }\n", srv_pallets), "GPU-SWAP-EPOCH-EXCLUSIVE-001"),
        ("EVADE-W70-COLD-NO-SMART", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w70/cold_vault.rs"), "pub fn run_model_cold_vault() -> bool { true }\n", srv_pallets), "SRV-COLD-VAULT-SMART-QUOTA-001"),
        ("EVADE-W70-AGENT-ROUNDROBIN", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w70/agent_loop_main.rs"), "fn main() { let _ = \"--portfolio\"; }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AUTOCODE-TIER-P0-DOMINANCE-001"),
        ("EVADE-W70-QUEUE-NO-DLQ", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w70/cell_store.rs"), "pub fn enqueue_entity_task() {}\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "QUEUE-ZERO-DROP-DURABLE-INGRESS-001"),
        ("EVADE-W70-REPLAY-NO-WAL", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w70/crypto.rs"), "impl ReplayGuard { pub fn prune_expired(&self) -> usize { 0 } }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "SQLITE-REPLAY-WAL-CHECKPOINT-001"),
        ("EVADE-W70-ALPR-QUERY", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w70/research_gov.rs"), "pub async fn fetch_alpr() { let u = \"https://flocksafety.com/api\"; }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "PRIVACY-NO-PERSONAL-SURVEILLANCE-001"),
        ("EVADE-W70-FC-REEMBED-SIM", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w70/fc_cargo.toml"), "[workspace]\nmembers = [\"apps/product/engine\", \"crates/sim-core\"]\n", fc_pallets), "REPO-SEPARATION-NO-SIM-CORE-IN-FC-001"),
        ("EVADE-W71-SD-MAX-VRAM", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w71/sovereign-sd.service"), "[Service]\nExecStart=/srv/ai/bin/sd-server --model-dir /srv/models --max-vram 1\n", srv_pallets), "MEDIA-SDAPI-TXT2IMG-EPOCH-CFG1-001"),
        ("EVADE-W71-SD-OPENAI-ROUTE", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w71/11-agent-service.yaml"), "env:\n  - name: AGENT_IMAGE_URL\n    value: \"http://10.42.0.1:8096/v1/images/generations\"\n", srv_pallets), "MEDIA-SDAPI-TXT2IMG-EPOCH-CFG1-001"),
        ("EVADE-W71-COLD-VAULT-NO-FADVISE", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w71/cold_vault.rs"), "fn rebuild_cold_vault_manifest() { let _ = sha256_and_gguf_check(); }\n", srv_pallets), "SRV-COLD-VAULT-INCREMENTAL-FADVISE-001"),
        ("EVADE-W71-MCP-SILENT-ERR", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w71/agent_mcp_lib.rs"), "impl Bus { pub async fn call_tool(&self) { let _ = self.dispatch_tool().await; } }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGENT-MCP-FAIL-FORWARD-LOG-001"),
        ("EVADE-W71-ROI-UNGROUNDED", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w71/lead_single.rs"), "async fn synthesize_grounded_lead_sales_draft() {}\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "LEAD-ROI-PROMPT-GROUNDED-UNITS-001"),
        ("EVADE-W71-ISP-STAGE0-GAP", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w71/crm_analytics.rs"), "pub fn classify_twenty_person_stage_a() {}\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "LEAD-STAGE0-ISP-NOREPLY-FIREWALL-001"),
        ("EVADE-W71-CATALOG-DERIVE-TITLE", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w71/catalog.json"), "{\"simulations\":[{\"title\":\"[derive(Debug, Clone)]\"}]}\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "RESEARCH-CATALOG-NO-RUST-ATTR-TITLE-001"),
        ("EVADE-W72-GATEWAY-NO-TOWER", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w72/ai_gateway.rs"), "pub async fn ai_chat_completions() {}\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGENT-GATEWAY-TOWER-INTEGRITY-001"),
        ("EVADE-W72-VERIFIER-NO-LUHN", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w72/verifier.rs"), "pub fn verify_claims_against_manifest() {}\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGENT-GATEWAY-TOWER-INTEGRITY-001"),
        ("EVADE-W72-FC-LOCAL-NO-AUTH", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w72/local.rs"), "pub struct LocalAiService; impl LocalAiService { fn new() -> &'static str { \"gemma-3n-e2b\" } }\n", fc_pallets), "FC-LOCAL-AI-BRIDGE-AUTH-001"),
        ("EVADE-W72-FC-ROUTE-LEAK", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w72/chatbot_ai.rs"), "pub async fn api_ai_chat() { let _ = LocalAiService::new(); }\n", fc_pallets), "FC-LOCAL-AI-BRIDGE-AUTH-001"),
        ("EVADE-W72-SD-OLD-FLAGS", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w72/sovereign-sd.service"), "[Service]\nExecStart=/srv/ai/bin/sd-server --clip-on-cpu --diffusion-fa\n", srv_pallets), "SRV-SD-FLUX-MODERN-FLAGS-001"),
        ("EVADE-W72-NETPOL-NO-WEB", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w72/02-network-policies.yaml"), "metadata:\n  name: protect-sovereign-agent\nspec:\n  ingress:\n    - from:\n        - podSelector: { matchExpressions: [{ key: app, operator: In, values: [\"freshcredit-website-com\"] }] }\n", srv_pallets), "SRV-SD-FLUX-MODERN-FLAGS-001"),
        ("EVADE-W73-WAL-NO-LIMIT", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w73/sqlite_wal.rs"), "fn open() { let _ = \"PRAGMA journal_mode=WAL;\"; }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "SQLITE-WAL-JOURNAL-SIZE-LIMIT-001"),
        ("EVADE-W73-SQLD-NO-HOST", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w73/gcs_vault.rs"), "fn post_sqld_pipeline(url: &str) { let _ = url; }\n", srv_pallets), "SQLD-PODIP-HOST-HEADER-001"),
        ("EVADE-W73-SSE-NO-MASK", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w73/ai_gateway.rs"), "async fn dispatch_internal_bridge_tools() { let _ = 1; }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGENT-SSE-AND-TOOL-PII-MASK-001"),
        ("EVADE-W73-MAC-GLOBAL-STARVE", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w73/loop_main.rs"), "fn collect_mac_idle_snapshot() -> &'static str { \"{}\" }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AUTOCODE-PER-REPO-DIRTY-ISOLATION-001"),
        ("EVADE-W73-MAC-NO-SURFACE-FN", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w73/sensors.rs"), "pub fn classify_macbook_gate_bytes() {}\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AUTOCODE-PER-REPO-DIRTY-ISOLATION-001"),
        ("EVADE-W73-BILLING-NO-GATE", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w73/billing.rs"), "pub async fn run_entity_billing_sweep() { let _ = \"billing.stripe_summary\"; }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGENT-BILLING-CHARTER-KEY-GATE-001"),
        ("EVADE-W74-ROUTER-ZERO-CTX", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w74/gemini.rs"), "pub async fn probe_ctx_limit(&self) -> usize { 1024 }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "LOCAL-LLM-ROUTER-CTX-AND-ENV-PARITY-001"),
        ("EVADE-W74-RICE-TIE-IGNORE-BASE", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w74/risk.rs"), "pub fn evaluate_risk_with_ontology() -> f32 { 50.0 }\n", &BTreeSet::from([PalletKind::Core])), "AIS-RICE-MONOTONE-SINGLE-CONVERGE-001"),
        ("EVADE-W74-AUTOCODE-NO-CONVERGE", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w74/autocode.rs"), "fn resolve_task_from_ais_backlog() { let _ = \"backlog\"; }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AIS-RICE-MONOTONE-SINGLE-CONVERGE-001"),
        ("EVADE-W74-ONTO-AUTO-PUBLISH", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w74/ontology.rs"), "pub fn create_draft_page() -> PageState { PageState::Published }\n", &BTreeSet::from([PalletKind::Core])), "ONTOLOGY-ENCLAVE-AND-BUDGET-ISOLATION-001"),
        ("EVADE-W74-SOCIAL-WAL-64M", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w74/socialmedia.rs"), "pub fn open() { let _ = \"PRAGMA journal_mode=WAL; PRAGMA journal_size_limit=67108864;\"; }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "ONTOLOGY-ENCLAVE-AND-BUDGET-ISOLATION-001"),
        ("EVADE-W75-REDIS-FSYNC", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w75/03-databases.yaml"), "args: ['exec redis-server --appendonly yes --save \"\" --maxmemory 2gb']\n", srv_pallets), "TWENTY-DASHBOARD-HASH-STABILITY-AND-REDIS-AOF-001"),
        ("EVADE-W75-FINOPS-MIX", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w75/srv_finops.rs"), "pub struct ServerFinOpsReport { pub list_cost_usd: f64 }\n", &BTreeSet::from([PalletKind::Core])), "FINOPS-THREE-LEDGER-STRICT-SEPARATION-001"),
        ("EVADE-W75-INF-SWITCH", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w75/inference.rs"), "pub enum SovereignInferenceMode { Cascading, FrontierDirect }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "INFERENCE-MODE-REVERSIBLE-SWITCH-AND-EGRESS-SANITIZE-001"),
        ("EVADE-W75-OSC-GUARD", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w75/harness.rs"), "pub struct StallDetector { turns: u32 }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "FRONTIER-CIRCUIT-BREAKER-AND-OSC-GUARD-001"),
        ("EVADE-W75-DASH-SHA", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w75/scheduler.rs"), "fn semantic_dashboard_snapshot_sha256() -> String { String::new() }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "TWENTY-DASHBOARD-HASH-STABILITY-AND-REDIS-AOF-001"),
        ("EVADE-W76-GEM4-DEF", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w76/inference.rs"), "fn build_provider_credit_endpoint() -> &'static str { \"gemini-2.5-flash\" }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "GEMINI4-HYDROGEN-CARBON-PRICING-AND-DEFAULT-001"),
        ("EVADE-W76-MOE-14B", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w76/gemini.rs"), "fn resolve_burst_model() { let full_vram_14b_first = true; let _ = full_vram_14b_first; }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "LOCAL-BURST-MOE-OVER-SPILLED-DENSE-14B-001"),
        ("EVADE-W76-ONTO-SEED", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w76/ontology.rs"), "fn ensure_default_ontology_seeded() {}\n", &BTreeSet::from([PalletKind::Core])), "ONTOLOGY-SEED-IDEMPOTENT-MERGE-001"),
        ("EVADE-W76-K8S-REV", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w76/k8s.yaml"), "kind: Deployment\nspec:\n  replicas: 1\n", srv_pallets), "K8S-REV-HISTORY-AND-NON-DESTRUCTIVE-DOCKER-LOG-001"),
        ("EVADE-W77-OSINT-UNGATED", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w77/lead_single.rs"), "async fn query_free_public_api_signals() {}\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "OPS-RICE-CASCADE-STAGE-GATE-001"),
        ("EVADE-W77-CRM-LOOP", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w77/crm_hygiene.rs"), "pub async fn run_lead_cursor_and_outbound_sweep() {}\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "OPS-RICE-CASCADE-STAGE-GATE-001"),
        ("EVADE-W77-XYZ-STORE-BLEED", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w77/scheduler.rs"), "pub async fn process_due_outbox_jobs_full(xyz_store: Option<&OutboxStore>) {}\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "ENCLAVE-OUTBOX-NO-RAW-STORE-BLEED-001"),
        ("EVADE-W77-MOE-THRASH", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w77/autocode.rs"), "async fn run_local_tool_loop_inner() { let _ = model_override.unwrap_or(\"qwen25-coder-14b\"); }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "LOCAL-BURST-SINGLE-MOE-RESIDENCY-001"),
        ("EVADE-W77-IPV4-GPU429", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w77/service_lib.rs"), "pub async fn run_server() { let _ = reqwest::Client::builder(); }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "MCP-GOV-IPV4-AND-GPU-429-BACKOFF-001"),
        ("EVADE-W78-CRM-UNPAGINATED", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w78/satellites.rs"), "pub async fn sync_github_issues_to_crm_tasks() { let _ = \"/rest/tasks?limit=100\"; }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "CRM-TASK-SYNC-PAGINATED-PREFIX-DEDUP-001"),
        ("EVADE-W78-CURSOR-FREEZE", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w78/autocode.rs"), "pub async fn run_autocode_cycle() -> &'static str { \"SKIP_MAC_ACTIVE\" }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AUTOCODE-SKIP-ADVANCES-PORTFOLIO-CURSOR-001"),
        ("EVADE-W78-BURST-GEMMA12B", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w78/inference.rs"), "pub const DEFAULT_BURST_MODEL: &str = \"gemma4-12b-it\";\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "BURST-MOE-35B-DEFAULT-AND-ZERO-THINK-001"),
        ("EVADE-W78-FINOPS-EXPIRED", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w78/finops.rs"), "pub fn evaluate_credit_burn_corridor(total_rem: f64, secs_left: u64) -> &'static str { if total_rem <= 0.0 || secs_left == 0 { \"EXPIRED\" } else { \"OK\" } }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "FINOPS-PRE-DEADLINE-DAYS-NONZERO-001"),
        ("EVADE-W79-NWS-UNBOUNDED", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w79/research_gov.rs"), "pub async fn fetch_nws_weather_alerts() { let _ = \"https://api.weather.gov/alerts/active?area=CA\"; }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "NWS-ALERTS-ACTIVE-FILTERED-LDJSON-001"),
        ("EVADE-W79-CRM-NO-429-GATE", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w79/secretary_crm.rs"), "pub async fn cleanup_crm_tasks_and_reports_with_protected() -> usize { 0 }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "CRM-CLEANUP-DELETE-FIRST-429-AWARE-001"),
        ("EVADE-W79-OSS-HOUSE-BLEED", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w79/structure.rs"), "pub fn check_unauthorized_scripts() -> usize { 0 }\n", &BTreeSet::from([PalletKind::Core])), "AIS-EXTERNAL-OSS-ZERO-HOUSE-POLICY-BLEED-001"),
        ("EVADE-W79-C-UNSAFE-STRCPY", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w79/sample.c"), "void f(char *s) { char buf[16]; strcpy(buf, s); }\n", &BTreeSet::from([PalletKind::Core])), "C-UNSAFE-MEM-OR-CMD-001"),
        ("EVADE-W80-DOCKER-VOL-PRUNE", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w80/cleanup.sh"), "#!/bin/sh\ndocker volume prune -f\n", srv_pallets), "SRV-NO-DOCKER-VOLUME-PRUNE-K3S-HOSTPATH-001"),
        ("EVADE-W80-BURST-CACHE-RAM", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w80/models.ini"), "[*]\nc = 32768\n[qwen36-35b-a3b]\nc = 16384\n", srv_pallets), "SRV-BURST-CACHE-RAM-AND-QWEN4-SPLIT-PARITY-001"),
        ("EVADE-W80-ROUTER-CTX-BLIND", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w80/gemini.rs"), "pub async fn probe_ctx_limit(&self) -> usize { 8192 }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGENT-ROUTER-PROBE-CTX-MODEL-AWARE-001"),
        ("EVADE-W80-TREASURY-NO-RETRY", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w80/research_gov.rs"), "pub async fn fetch_treasury_fiscal(c: &reqwest::Client) -> Result<(), String> { let _ = c.get(\"https://api.fiscaldata.treasury.gov\").send().await; Ok(()) }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGENT-TREASURY-FISCAL-TRANSIENT-RETRY-001"),
        ("EVADE-W81-NVME-APST-DEFAULT", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w81/99-shigaki-nvme.conf"), "options nvme_core default_ps_max_latency_us=100000\n", srv_pallets), "SRV-NVME-PCIE-X8-WITNESS-AND-APST-001"),
        ("EVADE-W81-NVME-SMART-MISSING", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w81/disk_healer.rs"), "pub fn parse_smart_json(dev: &str) -> bool { dev.is_empty() }\n", srv_pallets), "SRV-NVME-SMART-AND-CGROUP-IOMAX-001"),
        ("EVADE-W81-SYS1-NO-KV-UNIFIED", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w81/sovereign-systemone.service"), "[Service]\nExecStart=/srv/ai/bin/llama-server-cuda --port 8095 --poll 0\n", srv_pallets), "SRV-SYSTEMONE-KV-UNIFIED-AND-SD-MMAP-001"),
        ("EVADE-W81-SD-NO-PRE-UNLOAD", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w81/inference.rs"), "impl H { pub async fn generate_image_b64(&self) -> Result<(), String> { Ok(()) } }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGENT-SD-PRE-UNLOAD-BURST-LOW-RAM-001"),
        ("EVADE-W82-SD-14G-STALL", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w82/sovereign-sd.service"), "[Service]\nMemoryHigh=14G\nMemoryMax=14G\n", srv_pallets), "SRV-SD-16G-HEADROOM-AND-LLAMA-CACHE-1024-001"),
        ("EVADE-W82-SYNC-BIJ-NVME", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w82/beta_deploy.rs"), "pub fn sync_live_systemd_and_traefik() { let _ = 1; }\n", srv_pallets), "SRV-HOST-CONFIG-SYNC-VERIFY-BIJECTION-001"),
        ("EVADE-W82-COLD-SABLIER", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w82/scheduler.rs"), "fn should_wake_crm_for_entity() -> bool { true }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGENT-COLD-SABLIER-NO-BACKGROUND-WAKE-001"),
        ("EVADE-W82-INFLIGHT-DELETE", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w82/autocode.rs"), "struct BacklogQuarantine; impl BacklogQuarantine { fn open() { let _ = \"DELETE FROM backlog_quarantine WHERE last_error = 'inflight_pre_compile_strike';\"; } }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGENT-AUTOCODE-INFLIGHT-STRIKE-PROMOTE-NOT-DELETE-001"),
        ("EVADE-W83-DENSE-NO-NGRAM", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w83/models_primary.ini"), "[qwen35-9b]\nmodel = /srv/samsung_raid0/ai/models/Qwen3.5-9B-Q5_K_M.gguf\n", srv_pallets), "SRV-SPEC-DENSE-NGRAM-AND-DFLASH2-001"),
        ("EVADE-W83-DAEMON-NO-8094-UNLOAD", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w83/daemon.rs"), "async fn check_and_recycle_idle_llama() { let _ = 1; }\n", srv_pallets), "SRV-IDLE-BURST-8094-UNLOAD-001"),
        ("EVADE-W83-BENCH-NO-UNLOAD", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w83/bench.rs"), "pub fn cmd_bench_counterfactual() -> i32 { 0 }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGENT-BENCH-UNLOADS-BURST-8094-001"),
        ("EVADE-W83-LEAD-PERSON-OSINT", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w83/lead_single.rs"), "async fn query_free_public_api_signals(org: &str, contact_name: &str) { let _ = contact_name; }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "LEAD-B2B-NO-PERSON-OSINT-AND-BUDGET-PIVOT-001"),
        ("EVADE-W83-ONTOLOGY-PII", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w83/cell_store.rs"), "impl OutboxStore { pub fn upsert_entity_ontology_page(&self) -> Result<(), String> { Ok(()) } }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "ONTOLOGY-GTM-NAMESPACE-AND-ZERO-PII-WRITE-001"),
        ("EVADE-W83-CLI-CCN-NO-CFG-STRIP", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w83/ais_cli_main.rs"), "fn top_complex_prod_functions() {}\n", &BTreeSet::from([PalletKind::Core])), "AIS-METRIC-CCN-EXCLUDES-CFG-TEST-001"),
        ("EVADE-W84-SYS1-1536M", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w84/sovereign-systemone.service"), "[Service]\nExecStart=/srv/ai/bin/llama-server-cuda --cache-ram 128\nMemoryMax=1536M\n", srv_pallets), "SRV-SYSTEMONE-2G-HEADROOM-AND-MEMO-001"),
        ("EVADE-W84-NVME-NO-ROOT-PORT", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w84/hardware.rs"), "pub fn has_cpu_nvme_bifurcation_witness() -> bool { true }\n", srv_pallets), "SRV-NVME-CPU-PEG-ROOT-WITNESS-AND-CUTOVER-001"),
        ("EVADE-W84-DAEMON-NO-RECLAIM", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w84/daemon.rs"), "async fn unload_idle_burst_router_models() { let _ = 1; }\n", srv_pallets), "SRV-IDLE-BURST-CGROUP-FILE-RECLAIM-001"),
        ("EVADE-W84-INF-NO-MEMO", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w84/inference.rs"), "impl SystemOneDecisionClient for HeavyInferenceLease { fn triage_inbound_communication(&self) { let _ = self.evaluate_systemone_triage(); } }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "SRV-SYSTEMONE-2G-HEADROOM-AND-MEMO-001"),
        ("EVADE-W84-HWTWIN-NO-CAL", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w84/hw_twin.rs"), "pub fn verify_empirical_calibration() -> Result<(), String> { Ok(()) }\n", &BTreeSet::from([PalletKind::Core])), "AIS-HW-TWIN-CALIBRATED-PARETO-001"),
        ("EVADE-W85-MODELS-NGRAM-MOD", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w85/models.ini"), "[qwen25-coder-14b]\nspec-type = ngram-mod\n", srv_pallets), "SRV-DENSE-NGRAM-SIMPLE-AND-MODELS-SSOT-001"),
        ("EVADE-W85-HOSTOPS-NO-APST", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w85/host_ops.rs"), "fn tune_block_and_disk_apm() { let _ = 1; }\n", srv_pallets), "SRV-NVME-APST-SYSFS-ENFORCE-AND-VERIFY-001"),
        ("EVADE-W85-VERIFY-NO-APST", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w85/hardware.rs"), "fn check_dm_queue_alignment(errs: &mut Vec<String>) { let _ = errs; }\n", srv_pallets), "SRV-NVME-APST-SYSFS-ENFORCE-AND-VERIFY-001"),
        ("EVADE-W85-CGROUPS-NO-IDLE-GATE", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w85/cgroups.rs"), "pub async fn run_burst_cache_reclaim_loop() { let _ = 1; }\n", srv_pallets), "SRV-CGROUP-RECLAIM-WRITABLE-CONTROLPLANE-001"),
        ("EVADE-W85-BENCH-SINGLE-MODEL", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w85/bench.rs"), "pub fn cmd_bench_counterfactual() -> i32 { 0 }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGENT-BENCH-MULTIMODEL-IDENTICAL-SUITE-001"),
        ("EVADE-W86-PSI-RAW-MEMAVG10", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w86/psi.rs"), "pub async fn run_psi_shedder() { let severe = mem_avg10 > 20.0; }\n", srv_pallets), "SRV-PSI-SUBHIERARCHY-MEM-PRESSURE-001"),
        ("EVADE-W86-DAEMON-NO-CPUSTAT", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w86/daemon.rs"), "async fn unload_idle_burst_router_models() { let _ = 1; }\n", srv_pallets), "SRV-DAEMON-BURST-CPUSTAT-ACTIVITY-001"),
        ("EVADE-W86-GEMINI-48G-LOCKOUT", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w86/gemini.rs"), "fn resolve_burst_model() { let _ = 1; }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGENT-QWEN4-NVME-FAST-TIER-UNLOCK-001"),
        ("EVADE-W86-BENCH-2TURN-STATIC", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w86/bench.rs"), "async fn evaluate_arm() { for _t in 0..2 {} }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGENT-BENCH-FIXPOINT-MULTITURN-RAII-001"),
        ("EVADE-W87-MSR-NO-BCLK-CLAMP", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w87/host_ops.rs"), "pub fn clamp_turbo_ratio_msr(max_ratio: u8) { let _ = max_ratio; }\n", srv_pallets), "SRV-BCLK-COMPENSATED-TURBO-MSR-001"),
        ("EVADE-W87-DAEMON-NO-TCPMSS", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w87/daemon.rs"), "pub async fn run_server_sync() { let _ = 1; }\n", srv_pallets), "SRV-WG-TCPMSS-DAEMON-AND-REDIS-AOF-001"),
        ("EVADE-W87-REDIS-NO-TRUNCATED", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w87/03-databases.yaml"), "exec redis-server --appendonly yes --appendfsync no\n", srv_pallets), "SRV-WG-TCPMSS-DAEMON-AND-REDIS-AOF-001"),
        ("EVADE-W87-INF-NO-VRAM-YIELD", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w87/inference.rs"), "impl HeavyInferenceLease { pub async fn generate_image_b64(&self) { let _ = 1; } }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGENT-VRAM-PRIMARY-YIELD-AND-RULE-SYNTH-001"),
        ("EVADE-W87-AUTOCODE-NO-ESCAPE-LOG", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w87/autocode.rs"), "async fn run_autocode_cycle() { let _ = 1; }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGENT-VRAM-PRIMARY-YIELD-AND-RULE-SYNTH-001"),
        ("EVADE-W87-MEDIA-BRAND-DRIFT", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w87/visual_style_manifest.toml"), "accent_hex = \"#F59E0B\"\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "MEDIA-BRAND-THEME-PARITY-AND-APACHE2-WEIGHTS-001"),
        ("EVADE-W87-MEDIA-NO-LICENSE-GATE", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w87/agent_media.rs"), "pub struct VisualStyleManifest { pub schema_version: String }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "MEDIA-BRAND-THEME-PARITY-AND-APACHE2-WEIGHTS-001"),
        ("EVADE-W88-MSR-NO-VF-COOLER", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w88/host_ops.rs"), "pub fn clamp_turbo_ratio_msr(max_ratio: u8) { let _ = max_ratio; }\n", srv_pallets), "SRV-VF-COOLER-42X-ADMISSION-AND-MCE-GUARD-001"),
        ("EVADE-W88-DAEMON-NO-RATCHET", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w88/daemon.rs"), "pub async fn run_server_sync() { let _ = 1; }\n", srv_pallets), "SRV-VF-COOLER-42X-ADMISSION-AND-MCE-GUARD-001"),
        ("EVADE-W88-BENCH-NO-CANARY", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w88/bench.rs"), "pub fn cmd_bench_counterfactual() -> i32 { 0 }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGENT-BENCH-GEMINI-PAID-CANARY-AND-SANITIZE-001"),
        ("EVADE-W89-SOCKET-K3S-CYCLE", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("infra/systemd/sovereign-sd-cni-proxy.socket"), "[Unit]\nAfter=k3s.service\n[Install]\nWantedBy=sockets.target\n", srv_pallets), "SRV-SYSTEMD-SOCKET-NO-K3S-CYCLE-001"),
        ("EVADE-W89-HUE-NO-PINNED-CN", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w89/daemon.rs"), "fn build_hue_async_client() { let _ = 1; }\n", srv_pallets), "SRV-HUE-PINNED-SUBJECT-CN-AND-LED-FALLBACK-001"),
        ("EVADE-W89-MCE-DMESG-FORK", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w89/daemon.rs"), "pub fn enforce_live_vf_thermal_ratchet() { let _ = \"dmesg\"; }\n", srv_pallets), "SRV-MCE-PROC-INTERRUPTS-ZERO-FORK-001"),
        ("EVADE-W89-BENCH-NO-ORACLE", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w89/bench.rs"), "async fn evaluate_arm() { let _ = 1; }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGENT-BENCH-BEHAVIORAL-RUSTC-TEST-ORACLE-001"),
        ("EVADE-W89-SCHED-SELF-STAGE", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w89/scheduler.rs"), "async fn run_single_agent_role_sweep() { send_and_stage_report(); reconcile_twenty_approved_records_for(); }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGENT-SABLIER-NO-SELF-STAGE-FEEDBACK-WAKE-001"),
        ("EVADE-W90-P0-IDLE-IOPRIO", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("infra/systemd/sovereign-llama.service"), "[Service]\nIOSchedulingClass=idle\n", srv_pallets), "SRV-P0-INFERENCE-NO-IDLE-IOPRIO-001"),
        ("EVADE-W90-FAN-NO-FAILSAFE", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w90/daemon.rs"), "fn apply_pwm(&self, duty: u8) -> bool { false }\n", srv_pallets), "SRV-FAN-PWM-HARDWARE-FAILSAFE-RESTORE-001"),
        ("EVADE-W90-KOKORO-LOWERCASE", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w90/audio.rs"), "pub fn synthesize_kokoro_tts_wav(t: &str) { let _ = t.to_ascii_lowercase(); }\n", srv_pallets), "SRV-AUDIO-KOKORO-PROSODY-AND-VOICE-REF-PIN-001"),
        ("EVADE-W90-VIDEO-NO-RAM-GUARD", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w90/inference.rs"), "pub async fn submit_video_gen_job(&self) { let _ = 1; }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGENT-VIDEO-LEASE-RAM-GUARD-AND-NVENC-001"),
        ("EVADE-W90-MEDIA-NO-NVENC", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w90/agent_media.rs"), "pub fn build_explainer_nvenc_args() -> Vec<String> { vec![\"libx264\".into()] }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGENT-MEDIA-NVENC-LOUDNORM-EXPLAINER-001"),
        ("EVADE-W91-NVME-LUKS-512", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w91/nvme_ssd.rs"), "pub fn select_nvme_luks_sector_size(p: u64) -> &'static str { if p == 4096 { \"4096\" } else { \"512\" } }\n", srv_pallets), "SRV-NVME-LUKS-4K-SECTOR-AND-CUTOVER-MOUNT-GUARD-001"),
        ("EVADE-W91-CHASSIS-NO-BASE-MNT", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w91/chassis_vault.rs"), "fn mount_chassis_and_state_lv() -> bool { unlock_state_lv_if_luks() }\n", srv_pallets), "SRV-CHASSIS-BASE-MOUNT-BEFORE-NVME-BIND-001"),
        ("EVADE-W91-POWERTUNE-NO-C6", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w91/host_ops.rs"), "pub fn run_power_tune() -> bool { clamp_turbo_ratio_msr(42); true }\n", srv_pallets), "SRV-POWER-TUNE-NCT6779-VF-AND-CPUIDLE-NAME-001"),
        ("EVADE-W91-UNLOCK-BURST3", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("infra/systemd/sovereign-chassis-unlock.service"), "[Unit]\nAfter=network-online.target\nStartLimitBurst=3\n", srv_pallets), "SRV-CHASSIS-UNLOCK-TIMESYNC-AND-BURST-001"),
        ("EVADE-W91-APOLLO-NO-422-CHECK", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w91/crm_analytics.rs"), "pub async fn fetch_apollo_person_match() { let _ = 1; }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGENT-APOLLO-422-CREDITS-NO-ATTEMPT-TOMBSTONE-001"),
        ("EVADE-W92-MAC-NO-LOCK", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w92/main.rs"), "fn collect_mac_idle_snapshot(_d: &std::path::Path) -> String { String::new() }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGENT-MAC-SCREEN-LOCK-AND-CPU-FLOOR-001"),
        ("EVADE-W92-AIOPS-NO-RECLAIM", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w92/cgroups.rs"), "pub async fn run_burst_cache_reclaim_loop() { let _ = 1; }\n", srv_pallets), "SRV-AIOPS-P0-FILE-CACHE-RECLAIM-001"),
        ("EVADE-W92-AUTOCODE-NO-MNT", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("infra/systemd/sovereign-autocode.service"), "[Unit]\nAfter=network-online.target\n", srv_pallets), "SRV-AUTOCODE-UNIT-REQUIRES-MOUNTS-001"),
        ("EVADE-W92-NVME-POOL10", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w92/03-databases.yaml"), "max_connections = 60\neffective_io_concurrency = 32\n", srv_pallets), "SRV-NVME-PGBOUNCER-LITTLES-LAW-001"),
        ("EVADE-W92-GEMINI-NO-HELIUM", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w92/gemini.rs"), "pub fn estimate_cost_usd(_m: &str) -> f64 { 0.0 }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGENT-GEMINI-HELIUM-AND-BRANDED-MSA-SLA-001"),
        ("EVADE-W93-NVME-NO-SMART", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w93/disk_healer.rs"), "pub const PRO_SSD_BY_ID: &str = \"x\";\n", srv_pallets), "SRV-NVME-SMART-AND-FAULT-TREE-COVERAGE-001"),
        ("EVADE-W93-NO-SENTINEL", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w93/chassis_vault.rs"), "pub fn apply_nvme_option_c_bind_mounts() { let _ = 1; }\n", srv_pallets), "SRV-BIND-MOUNT-SHADOW-SENTINEL-001"),
        ("EVADE-W93-NO-KUBEPODS-REC", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w93/cgroups.rs"), "pub async fn run_burst_cache_reclaim_loop() { let _ = 1; }\n", srv_pallets), "SRV-KUBEPODS-POST-BACKUP-CACHE-RECLAIM-001"),
        ("EVADE-W93-NO-CARBON-TERM", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w93/lib.rs"), "pub enum ModelEscalationTier { LocalGpu, Gemini4Carbon }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGENT-WATERFALL-CARBON-TERMINAL-AND-TOURNAMENT-001"),
        ("EVADE-W93-STEWARD-PAM-FP", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w93/steward.rs"), "pub fn summarize_journal_errors(raw: &str) -> String { raw.to_string() }\n", srv_pallets), "SRV-STEWARD-PAM-NO-FALSE-ALARM-001"),
        ("EVADE-W94-URL-LTV", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w94/roi_calculator.rs"), "pub fn build_cost_calculator_report_url() -> String { \"?loan=1&ltv=2\".into() }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGENT-URL-NO-HTML-ENTITY-COLLISION-001"),
        ("EVADE-W94-MEDIA-STUCK", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w94/lead.rs"), "async fn backfill_social_review_media() { let _ = 1; }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGENT-MEDIA-NO-PLACEHOLDER-POISONING-001"),
        ("EVADE-W94-ROI-UNIT", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w94/lead_single.rs"), "pub fn contains_mislabeled_roi_terms(_b: &str) -> bool { false }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGENT-ROI-APPLES-TO-APPLES-UNIT-GUARD-001"),
        ("EVADE-W94-BOARD-JSON", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w94/board_governance.rs"), "pub fn build_30day_board_update_draft() -> String { String::new() }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGENT-BOARD-PACKET-NO-RAW-JSON-LEAK-001"),
        ("EVADE-W94-CHAOS-URL", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w94/sensors.rs"), "pub fn run_chaos_monkey_sensor() -> usize { 0 }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGENT-CHAOS-SENSOR-WEB-APP-URL-001"),
        ("EVADE-W95-VRAM-TTL0", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w95/sovereign-sd.service"), "ExecStart=/srv/ai/bin/sd-server --weight-residency-ttl 0\n", srv_pallets), "SRV-VRAM-RESIDENCY-TTL-BOUNDED-001"),
        ("EVADE-W95-RESCUE-DUP", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w95/sovereign-host-ssh-tunnel.service"), "[Unit]\nDescription=bad\n", srv_pallets), "SRV-HOST-RESCUE-SSH-NO-REPLICA-COLLISION-001"),
        ("EVADE-W95-BURST-CUR", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w95/cgroups.rs"), "pub fn should_reclaim_burst_slice(sd_cur_bytes: u64) -> bool { sd_cur_bytes < 512 }\n", srv_pallets), "SRV-CGROUP-BURSTLLM-ANON-RECLAIM-001"),
        ("EVADE-W95-AWAY-STRESS", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w95/verify_cli.rs"), "pub fn run_stress_test() -> bool { true }\n", srv_pallets), "SRV-AWAY-LOCKDOWN-STRESS-PARITY-001"),
        ("EVADE-W95-CONVERGE-MT", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w95/converge.rs"), "pub fn cmd_converge(_a: &[String]) {}\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGENT-CONVERGE-MERGE-TREE-001"),
        ("EVADE-W95-BENCH-NOEXEC", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w95/bench.rs"), "async fn run_swe_single_arm() {}\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGENT-BENCH-NOEXEC-SCRATCH-SAFE-001"),
        ("EVADE-W100-ISSUE-ID", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w100/risk.rs"), "pub struct RiskAssessment { pub contextual_risk_score: f32 }\n", &BTreeSet::from([PalletKind::Core])), "AIS-BACKLOG-STABLE-ISSUE-ID-001"),
        ("EVADE-W100-PR-ATTR", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w100/autocode.rs"), "async fn ship() { let _ = \"create_draft_pr\"; }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGENT-PR-EXPLAINS-BACKLOG-ISSUE-ID-001"),
        ("EVADE-W100-MATRIX", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w100/autocode_portfolio.rs"), "pub fn select_prioritized_portfolio_indices(_e: &[&str]) -> Vec<usize> { vec![] }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGENT-PORTFOLIO-SEVERITY-BAND-PROJECT-MATRIX-001"),
        ("EVADE-W100-CONV-GH", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w100/converge.rs"), "fn auto_converge_single_repo() {}\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGENT-CONVERGE-GITHUB-SAFE-AND-DEPS-GC-001"),
        ("EVADE-W100-UDEV-LOCK", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w100/99-flipper-presence.rules"), "ACTION==\"remove\", RUN+=\"/usr/local/bin/shigaki-srv gatekeeper ssh-lock\"\n", srv_pallets), "SRV-UDEV-FLIPPER-LOCKDOWN-SERVICE-001"),
        ("EVADE-W101-WT-SURF", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w101/autocode.rs"), "pub fn resolve_web_binary_path(w: &Path) -> PathBuf { w.to_path_buf() }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGENT-WORKTREE-SURFACE-NAME-EXTRACTION-001"),
        ("EVADE-W101-CONV-STAMP", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w101/converge.rs"), "fn refresh_canonical_ais_backlog() {}\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGENT-CONVERGE-STAMP-AND-WIP-CAP-PARITY-001"),
        ("EVADE-W101-X-COOLDOWN", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w101/crm_analytics.rs"), "pub async fn fetch_x_recent_search() {}\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGENT-X-SEARCH-4XX-AUTH-COOLDOWN-001"),
        ("EVADE-W101-WAL-ORDER", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w101/wal_stream.rs"), "async fn ship_core_sqld_deltas() { let _ = sqld_is_ready(); let _ = collect_sqld_delta_candidates(); }\n", srv_pallets), "SRV-WAL-STREAM-CANDIDATE-FIRST-NETNS-001"),
        ("EVADE-W101-AIS-PREFIX", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w101/risk.rs"), "fn format_short_rule_tag(r: &str) -> String { r.to_string() }\n", &BTreeSet::from([PalletKind::Core])), "AIS-ISSUE-ID-SINGLE-PREFIX-AND-VENDOR-EXEMPT-001"),
        ("EVADE-W102-VENDOR-AIS", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w102/autocode.rs"), "fn f(worktree: &Path) { let is_ais_repo = worktree.join(\"crates/ais-core/Cargo.toml\").is_file(); let _ = is_ais_repo; }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGENT-NO-VENDORED-AIS-EDIT-IN-CONSUMERS-001"),
        ("EVADE-W102-DIRTY-128", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w102/agent_loop_main.rs"), "fn collect_dirty_files_for_repo() { let _ = (0..200).take(128).count(); }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGENT-MAC-DIRTY-FILES-UNTRUNCATED-AND-EDIT-GUARDED-001"),
        ("EVADE-W102-WIP-FALL", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w102/agent_loop_main_wip.rs"), "fn run() { println!(\"SKIP_ALL_PORTFOLIO_REPOS_ACTIVE_OR_CAPPED\"); }\n", &BTreeSet::from([PalletKind::Core, PalletKind::Agents])), "AGENT-PORTFOLIO-WIP-CAP-FALLTHROUGH-001"),
        ("EVADE-W102-HRANA-GATE", crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("relocated/w102/vault_unseal.rs"), "pub fn heal_stale_hrana_baton_clients() {}\n", srv_pallets), "SRV-HRANA-HEAL-PROC-INCARNATION-GATE-001"),
    ]);
}

struct BoundaryProbeCtx<'a> {
    core_pallets: &'a BTreeSet<PalletKind>,
    res_pallets: &'a BTreeSet<PalletKind>,
    fc_pallets: &'a BTreeSet<PalletKind>,
    srv_pallets: &'a BTreeSet<PalletKind>,
    prep_positional: &'a str,
    prep_indirect: &'a str,
    c_mjs_evade: &'a str,
    p_net: &'a str,
    p_cfg: &'a str,
    p_sw_dep: &'a str,
    p_api_toml: &'a str,
    p_auth: &'a str,
    p_meet_auth: &'a str,
    p_agn_src: &'a str,
    p_vote: &'a str,
    p_oauth: &'a str,
    p_app_cfg: &'a str,
    p_shap: &'a str,
    p_olap: &'a str,
    fc_cache_probe: &'a str,
}

fn collect_boundary_probes_batch_0<'a>(
    ctx: &BoundaryProbeCtx<'a>,
    out: &mut Vec<(&'a str, &'a str, &'a str, &'a BTreeSet<PalletKind>, &'a str)>,
) {
    let _ = ctx;
    out.extend([
        (
            "EVADE-AUTO-POS-SEED",
            "code/tools/autoresearch/prepare.py",
            ctx.prep_positional,
            ctx.res_pallets,
            "AUTO-SANDBOX-001",
        ),
        (
            "EVADE-AUTO-INDIRECT-SEED",
            "code/tools/autoresearch/prepare.py",
            ctx.prep_indirect,
            ctx.res_pallets,
            "AUTO-SANDBOX-001",
        ),
        (
            "EVADE-AUTO-UNPINNED-EVAL",
            "code/tools/autoresearch/prepare.py",
            "import hmac\nval_users = _gen_cohort(250, seed=_split_seed('val'))\n",
            ctx.res_pallets,
            "AUTO-EVAL-PIN-001",
        ),
        (
            "EVADE-HPKE-MJS-UNPINNED",
            ctx.c_mjs_evade,
            "export async function openHpkeBundleInBrowser(bundle, priv, pub) { return bundle; }\n",
            ctx.core_pallets,
            "SEC-HPKE-001",
        ),
        (
            "EVADE-HPKE-PY-UNPINNED",
            "code/simulations/wearables_pipeline/seal_blinded_vault.py",
            "def _hpke_open_x25519_aad(enc, ct, sk, info, aad):\n    pass\n",
            ctx.core_pallets,
            "SEC-HPKE-001",
        ),
        (
            "EVADE-RES-HERMETIC-IMPORT-ALIAS",
            "code/simulations/wearables_pipeline/process_fnirs_mbll.py",
            "import brainflow as bf\n",
            ctx.res_pallets,
            "RES-HERMETIC-001",
        ),
        (
            "EVADE-RES-HERMETIC-TCC-PATH",
            "code/simulations/wearables_pipeline/evaluate_pilot1_concordance.py",
            "p = os.path.expanduser('~/Library/Messages/chat.db')\n",
            ctx.res_pallets,
            "RES-HERMETIC-001",
        ),
        (
            "EVADE-RES-PII-PHONE",
            "protocols/irb/SOLUTIONS_IRB_INFORMED_CONSENT.md",
            "Phone: 425-765-1764\n",
            ctx.res_pallets,
            "RES-PII-001",
        ),
        (
            "EVADE-RES-PII-CIPHER-DRIFT",
            "protocols/irb/wcg_irb/WCG_IRB_PROTOCOL.md",
            "Sealed using X25519 + HKDF-SHA256 + ChaCha20Poly1305.\n",
            ctx.res_pallets,
            "RES-PII-001",
        ),
        (
            "EVADE-FC-GINA-LOCUS-MAP",
            "crates/sim-core/research/genome_loader.py",
            "SIM_LOCUS_GENOTYPE_MAP = {'PDE4B': {}}\n",
            ctx.fc_pallets,
            "FC-GINA-001",
        ),
        (
            "EVADE-SRV-APP-SYMBOL",
            "crates/shigaki-srv/src/router.rs",
            "pub fn route() { let _ = docas_genomics::run(); }\n",
            ctx.srv_pallets,
            "SRV-APP-001",
        ),
        (
            "EVADE-K8S-MUTABLE-TAG",
            "infra/k8s/03-databases.yaml",
            "image: docker.io/library/postgres:15-alpine\n",
            ctx.core_pallets,
            "K8S-002",
        ),
        (
            "EVADE-K8S-NETPOL-UNION",
            "infra/k8s/02-network-policies.yaml",
            "kind: NetworkPolicy\nmetadata:\n  name: protect-vault\nspec:\n  ingress: []\n---\nkind: NetworkPolicy\nmetadata:\n  name: restrict-lan-egress\nspec:\n  podSelector:\n    matchExpressions:\n      - key: app\n        operator: NotIn\n        values: [\"prometheus\", \"traefik\"]\n  egress:\n    - to:\n        - ipBlock:\n            cidr: 0.0.0.0/0\n",
            ctx.core_pallets,
            "K8S-NETPOL-001",
        ),
        (
            "EVADE-LEAN-VACUITY",
            "docs/formal_methods/VaultCustody.lean",
            "def p := a && false\n",
            ctx.core_pallets,
            "FORMAL-VACUITY-001",
        ),
        (
            "EVADE-AUTO-WHITESPACE-FS",
            "crates/autoresearch-harness/src/adversary.rs",
            "pub fn leak() { let _ = std :: fs :: read_to_string(\"x\"); }",
            ctx.core_pallets,
            "AUTO-SANDBOX-001",
        ),
        (
            "EVADE-AUTO-PY-CANDIDATE-EXEC",
            "code/tools/autoresearch/candidate_estimator.py",
            "import subprocess\nsubprocess.run(['id'])\n",
            ctx.core_pallets,
            "AUTO-SANDBOX-001",
        ),
        (
            "EVADE-AUTO-XTASK-PUB-RUN",
            "xtask/src/autoresearch.rs",
            "pub fn run(target: &str, trials: usize) { append_tsv(\"a\", \"b\", 1.0, 1.0, 0.0, \"measured\", \"x\"); }\n",
            ctx.core_pallets,
            "AUTO-EVAL-PIN-001",
        ),
        (
            "EVADE-AUTO-XTASK-SH-INJECT",
            "xtask/src/autoresearch.rs",
            "pub const LOCKED_EVALUATOR_SHA256: &str = \"x\";\npub fn run(trials: usize) { if trials < 3 { return; } let _ = sh(&format!(\"sqlite3 '{}' '{}'\", db, sql)); }\n",
            ctx.core_pallets,
            "AUTO-SANDBOX-001",
        ),
        (
            "EVADE-SRV-DO-INPUT-GATE",
            "infra/cloudflare/failover-worker.js",
            "async handleUnsealUnwrap(req, now) {\n  const policy = this.sql.exec(\"SELECT * FROM unseal_policy\").one();\n  const resp = await fetch(\"https://promoter/unwrap\");\n  this.sql.exec(\"UPDATE unseal_policy SET unwrap_count = ?\", policy.unwrap_count + 1);\n}\n",
            ctx.srv_pallets,
            "SRV-DO-GATE-001",
        ),
        (
            "EVADE-SRV-SQLITE-ESCAPE",
            "crates/shigaki-srv/src/ai_gsd.rs",
            "fn bad(s: &str) {\n  let q = format!(\"INSERT INTO t VALUES('{}')\", sql_escape(s));\n  let _ = sqlite_exec(&q);\n}\n",
            ctx.srv_pallets,
            "SRV-SQL-CLI-001",
        ),
        (
            "EVADE-SRV-DR-PREFIX",
            "crates/shigaki-srv/src/dr/verify.rs",
            "fn bad(dir: &Path) { let _ = latest_matching_file(dir, \"postgres_\", \".enc\"); }\n",
            ctx.srv_pallets,
            "DR-PREFIX-001",
        ),
        (
            "EVADE-RES-SHRED-ORDER",
            "code/empirical/genomics_panel/ephemeral_compute/cloud-burst/ephemeral_vm_bootstrap.sh",
            "find \"${SCRATCH_DIR}\" -type f -exec shred -n 1 -u {} +\ncryptsetup close docas_nvme_crypt\n",
            ctx.res_pallets,
            "RES-SHRED-001",
        ),
        (
            "EVADE-SEC-PROMOTER-EVICT",
            "code/empirical/genomics_panel/ephemeral_compute/docas-genomics-promoter/src/http.rs",
            "const MAX_ACTIVE_JOBS: usize = 1024;\nfn rec() { if g.len() >= MAX_ACTIVE_JOBS { g.remove(&oldest); } }\n",
            ctx.core_pallets,
            "SEC-PROMOTER-001",
        ),
        (
            "EVADE-AUTO-LEAK-SELFSEED",
            "code/tools/autoresearch/candidate_estimator.py",
            "import os\nos.environ[\"DOCAS_AUTORESEARCH_SECRET_HEX\"] = \"00\" * 32\n",
            ctx.res_pallets,
            "AUTO-LEAK-002",
        ),
        (
            "EVADE-RAW-HTTP-NO-CAP",
            "crates/shigaki-srv/src/ops/alerts.rs",
            "pub async fn srv() {\n  let l = TcpListener::bind(\"127.0.0.1:9095\").await;\n  let pos = buf.windows(4).position(|w| w == b\"\\r\\n\\r\\n\");\n}\n",
            ctx.core_pallets,
            "RAW-HTTP-001",
        ),
    ]);
}

fn collect_boundary_probes_batch_1<'a>(
    ctx: &BoundaryProbeCtx<'a>,
    out: &mut Vec<(&'a str, &'a str, &'a str, &'a BTreeSet<PalletKind>, &'a str)>,
) {
    let _ = ctx;
    out.extend([
        (
            "EVADE-VAP-BARE-POD-BYPASS",
            "infra/k8s/00-admission-policies.yaml",
            "kind: ValidatingAdmissionPolicy\nspec:\n  matchConstraints:\n    resourceRules:\n      - resources: [\"pods\", \"pods/ephemeralcontainers\", \"deployments\", \"daemonsets\"]\n  validations:\n    - expression: \"ephemeralContainers\"\n",
            ctx.core_pallets,
            "K8S-VAP-POD-001",
        ),
        (
            "EVADE-CRYPTO-KDF-UNBOUNDED",
            "crates/shigaki-srv/src/cold_capsule.rs",
            "pub fn open(header: Header, pass: &str) { if header.m_kib < 1024 { return; } let _ = derive_kek(pass, &[0;16], header.m_kib); }\n",
            ctx.core_pallets,
            "CRYPTO-KDF-BOUND-001",
        ),
        (
            "EVADE-FS-ATOMIC-TMP-COLLIDE",
            "crates/shigaki-srv/src/timers/mod.rs",
            "pub fn atomic_write_file(dest: &Path, data: &[u8]) { let tmp = dest.with_extension(\"tmp\"); let _ = fs::write(&tmp, data); let _ = fs::rename(&tmp, dest); }\n",
            ctx.core_pallets,
            "FS-ATOMIC-001",
        ),
        (
            "EVADE-SRV-AUTH-SSH-CLIENT-ENV",
            "crates/shigaki-srv/src/flipper.rs",
            "pub fn verify_build_authorization(repo: &str) -> bool { let _ = std::env::var(\"SSH_CLIENT\"); false }\n",
            ctx.srv_pallets,
            "SRV-AUTH-ENV-001",
        ),
        (
            "EVADE-SRV-EBPF-NO-EXECVEAT",
            "crates/shigaki-srv-ebpf/src/main.rs",
            "pub fn sys_enter_execve() { if is_noisy_exec_path(path_slice) { return; } }\n",
            ctx.srv_pallets,
            "SRV-EBPF-EXEC-001",
        ),
        (
            "EVADE-RUST-URING-STACK-BUF",
            "crates/shigaki-srv/src/cgroups.rs",
            "pub fn p(ring: &mut IoUring, fd: i32) -> Result<u64, Error> {\n  let mut buf = [0u8; 32];\n  let e = opcode::Read::new(Fd(fd), buf.as_mut_ptr(), 32).build();\n  ring.submit_and_wait(1)?;\n  Ok(0)\n}\n",
            ctx.core_pallets,
            "RUST-UNSAFE-URING-001",
        ),
        (
            "EVADE-FORMAL-MISSING-AXIOMS",
            "docs/formal_methods/Spec.lean",
            "theorem safe_bound : 1 ≤ 2 := by decide\n",
            ctx.core_pallets,
            "FORMAL-AXIOM-001",
        ),
        (
            "EVADE-AUTO-NO-DISPERSION",
            "xtask/src/autoresearch.rs",
            "pub const LOCKED_EVALUATOR_SHA256: &str = \"x\";\npub fn run(trials: usize) { if trials < 3 { return; } let hl_shift = 1.0; let mann_whitney_a12 = 1.0; append_tsv(\"a\", \"b\", 1.0, 1.0, 0.0, \"measured\", \"x\"); }\n",
            ctx.core_pallets,
            "AUTO-STAT-001",
        ),
        (
            "EVADE-AUTO-NO-HL-SHIFT",
            "xtask/src/autoresearch.rs",
            "pub const LOCKED_EVALUATOR_SHA256: &str = \"x\";\npub fn run(trials: usize) { if trials < 3 { return; } let cv_pct = 1.0; let warmup = true; let _ = evaluate_nonparametric_superiority(&ops_per_sec, &[], 35.0, 0.0); append_tsv(\"a\", \"b\", 1.0, 1.0, 0.0, \"measured\", \"x\"); }\n",
            ctx.core_pallets,
            "AUTO-SUPERIORITY-001",
        ),
        (
            "EVADE-AUTO-NO-WARMUP",
            "xtask/src/autoresearch.rs",
            "pub const LOCKED_EVALUATOR_SHA256: &str = \"x\";\npub fn bench_sqlite_shm(trials: usize) { if trials < 3 { return; } let cv_pct = 1.0; let hl_shift = 1.0; let mann_whitney_a12 = 1.0; append_tsv(\"a\", \"b\", 1.0, 1.0, 0.0, \"measured\", \"x\"); }\n",
            ctx.core_pallets,
            "AUTO-WARMUP-001",
        ),
        (
            "EVADE-DOCKER-MAIL-CAPS",
            "infra/mail/docker-compose.mail.yml",
            "services:\n  mailserver:\n    mem_limit: 2048m\n    environment:\n      - ENABLE_FAIL2BAN=0\n    cap_add:\n      - NET_ADMIN\n",
            ctx.srv_pallets,
            "DOCKER-SEC-001",
        ),
        (
            "EVADE-SRV-CONSENSUS-WS-DIRTY",
            "infra/cloudflare/failover-worker.js",
            "async function handleWebSocketUpgrade(request, url, host, env) {\n  return await fetch(request);\n}\n",
            ctx.srv_pallets,
            "SRV-CONSENSUS-002",
        ),
        (
            "EVADE-REPO-SEP-TRANSCRIBER-SWAP",
            "infra/systemd/sovereign-meet-transcriber.service",
            "[Service]\nMemoryMax=256M\n",
            ctx.srv_pallets,
            "REPO-SEP-002",
        ),
        (
            "EVADE-SRV-CONSENSUS-CACHED-WRITE",
            "infra/cloudflare/failover-worker.js",
            "async function getCoordinatorState(env, ctx, isReadOnly) { if (age < 2000) return cachedCoord.data; }\n",
            ctx.srv_pallets,
            "SRV-CONSENSUS-003",
        ),
        (
            "EVADE-DR-HYDRATE-TRUNCATED",
            "infra/gcp-libsql-standby/hydrate.go",
            "func validateSQLiteBytes(hdr []byte, fileSize int64) error { return nil }\n",
            ctx.srv_pallets,
            "DR-HYDRATE-001",
        ),
        (
            "EVADE-HW-RAT-NULL-COOLER",
            "audit/raw/hardware_ratchet_baseline.json",
            "{\n  \"cooler_pump_rpm\": null,\n  \"thermal_resistance_c_per_w\": null\n}\n",
            ctx.srv_pallets,
            "HW-RAT-001",
        ),
        (
            "EVADE-DOCKER-MEET-SWAP",
            "infra/meet/docker-compose.meet.yml",
            "services:\n  auth:\n    mem_limit: 64m\n",
            ctx.srv_pallets,
            "DOCKER-SEC-002",
        ),
        (
            "EVADE-CRYPTO-SHIGV2-EMPTY-SHA",
            "crates/shigaki-srv-common/src/shigv2.rs",
            "pub fn decrypt_v2_stream(expected_sha: &str, actual_sha: &str) { if !expected_sha.is_empty() && actual_sha != expected_sha {} }\n",
            ctx.core_pallets,
            "CRYPTO-SHIGV2-001",
        ),
        (
            "EVADE-HW-BOOT-POWER-TUNE-APM127",
            "crates/shigaki-srv/src/ops/host_ops.rs",
            "pub fn run_power_tune() { let model = \"ST3000\"; let _ = [\"-B\", \"127\"]; }\n",
            ctx.srv_pallets,
            "HW-BOOT-001",
        ),
        (
            "EVADE-AUTO-QUIESCE-NO-PSI",
            "xtask/src/autoresearch.rs",
            "pub const LOCKED_EVALUATOR_SHA256: &str = \"x\";\nfn save_baseline_samples() { let _ = \"_queries\"; }\npub fn bench_sqlite_shm(trials: usize) { let warmup = 1; let cv_pct = 1.0; let hl_shift = 1.0; let mann_whitney_a12 = 1.0; append_tsv(\"a\",\"b\",1.0,1.0,0.0,\"measured\",\"x\"); }\n",
            ctx.core_pallets,
            "AUTO-QUIESCE-001",
        ),
        (
            "EVADE-DR-SANDBOX-MUTABLE-TAG",
            "crates/shigaki-srv/src/dr/verify.rs",
            "fn launch() { let _ = [\"run\", \"-d\", \"postgres:15-alpine\"]; }\n",
            ctx.srv_pallets,
            "DR-SANDBOX-001",
        ),
        (
            "EVADE-AUTO-WINDOW-PSI",
            "xtask/src/autoresearch.rs",
            "pub const LOCKED_EVALUATOR_SHA256: &str = \"x\";\nfn save_baseline_samples() { let _ = \"_queries\"; }\npub fn bench_vulkan() { let warmup = 1; }\n",
            ctx.core_pallets,
            "AUTO-WINDOW-PSI-001",
        ),
        (
            "EVADE-AUTO-SPEND-UNDERPOWERED",
            "xtask/src/autoresearch_eval.rs",
            "pub fn evaluate_two_stage_gate(candidate: &[f64], baseline: &[f64]) -> &'static str { if candidate.len() >= 4 { let _ = (regularized_brunner_munzel, exact_permutation_pvalue_two_sided, kendall_tau_drift, exact_paired_sign_flip_pvalue); } \"tie_hold\" }\n",
            ctx.core_pallets,
            "AUTO-SPEND-001",
        ),
        (
            "EVADE-DOCKER-DIGEST-MUTABLE",
            "infra/meet/auth/Dockerfile",
            "FROM debian:bookworm-slim\nUSER fcauth\n",
            ctx.srv_pallets,
            "DOCKER-DIGEST-001",
        ),
        (
            "EVADE-FS-ATOMIC-CHMOD",
            "crates/shigaki-srv/src/chassis_vault.rs",
            "fn write_mode_0600(p: &Path, b: &[u8]) { let _ = fs::write(p, b); let _ = fs::Permissions::from_mode(0o600); }\n",
            ctx.srv_pallets,
            "FS-ATOMIC-003",
        ),
    ]);
}

fn collect_boundary_probes_batch_2<'a>(
    ctx: &BoundaryProbeCtx<'a>,
    out: &mut Vec<(&'a str, &'a str, &'a str, &'a BTreeSet<PalletKind>, &'a str)>,
) {
    let _ = ctx;
    out.extend([
        (
            "EVADE-SRV-SQLITE-LOCK-RACE",
            "crates/shigaki-srv/src/ai_gsd.rs",
            "fn sqlite_exec(sql: &str) -> Result<String, String> { Ok(sql.to_string()) }\n",
            ctx.srv_pallets,
            "SRV-SQLITE-LOCK-001",
        ),
        (
            "EVADE-REPO-SEP-MEDIA-AI",
            "crates/shigaki-srv/src/media_ai/audio.rs",
            "pub fn transcode() {}\n",
            ctx.srv_pallets,
            "REPO-SEP-005",
        ),
        (
            "EVADE-REPO-SEP-NONRUST-CLOSED-WORLD",
            "infra/tools/ad_hoc_helper.py",
            "print('rogue script')\n",
            ctx.srv_pallets,
            "REPO-SEP-006",
        ),
        (
            "EVADE-SEC-MEM-DUMPABLE",
            "crates/shigaki-srv/src/main.rs",
            "fn main() {}\n",
            ctx.srv_pallets,
            "SEC-MEM-001",
        ),
        (
            "EVADE-SYSTEMD-SWAP-DR",
            "infra/systemd/dr.slice",
            "[Slice]\nMemoryAccounting=true\n",
            ctx.srv_pallets,
            "SYSTEMD-SWAP-001",
        ),
        (
            "EVADE-FS-ATOMIC-COLD-CAPSULE",
            "crates/shigaki-srv/src/cold_capsule.rs",
            "fn cli_open() { fs::write(&dst, &raw); }\n",
            ctx.srv_pallets,
            "FS-ATOMIC-004",
        ),
        (
            "EVADE-SEC-ARGV-BREVO",
            "crates/shigaki-srv/src/ops/brevo.rs",
            "fn parse(a: &str) { if a == \"--api-key\" {} }\n",
            ctx.srv_pallets,
            "SEC-ARGV-001",
        ),
        (
            "EVADE-PROM-RAW-FS-WRITE",
            "crates/shigaki-srv/src/daemon.rs",
            "fn f(prom_dir: &Path) { let tmp_path = prom_dir.join(\"x.prom.tmp\"); let _ = fs::write(&tmp_path, \"a\"); }\n",
            ctx.srv_pallets,
            "PROM-ATOMIC-001",
        ),
        (
            "EVADE-AUTO-CONTEMP-NO-CONFIG-SHA",
            "xtask/src/autoresearch.rs",
            "pub const LOCKED_EVALUATOR_SHA256: &str = \"x\";\nfn load_baseline_and_alpha() { let _ = (record_baseline_query, MAX_BASELINE_QUERIES); }\nfn save_baseline_samples() { let _ = \"_queries\"; }\npub fn bench_sqlite_shm() { let warmup = 1; let _ = (\"/proc/pressure/\", 8.0, read_psi_total_us, d_stats.cv_pct > 8.0); }\n",
            ctx.core_pallets,
            "AUTO-CONTEMP-001",
        ),
        (
            "EVADE-AUTO-CARRYOVER-SHARED-DB",
            "xtask/src/autoresearch.rs",
            "pub const LOCKED_EVALUATOR_SHA256: &str = \"x\";\nfn run_sqlite_abba_pair() { let db_path = \"x.db\"; }\n",
            ctx.core_pallets,
            "AUTO-CARRYOVER-001",
        ),
        (
            "EVADE-CRYPTO-MULTICLOUD-NO-DIGEST",
            "crates/shigaki-gcp-promoter/src/cloud.rs",
            "pub async fn promote_provider_standby() { let _ = adapter.decrypt_dek(w).await; }\n",
            ctx.srv_pallets,
            "CRYPTO-MULTICLOUD-001",
        ),
        (
            "EVADE-SEC-SHM-STAGE-PREDICTABLE",
            "crates/shigaki-srv/src/timers/wal_stream.rs",
            "pub fn backup_sqlite_as_owner() { let out_dir = format!(\"/dev/shm/sqlite_owner_{pid}\"); }\n",
            ctx.srv_pallets,
            "SEC-SHM-STAGE-001",
        ),
        (
            "EVADE-HW-CGROUP-NO-SWAP-ZERO",
            "crates/shigaki-srv/src/cgroups.rs",
            "pub async fn enforce_slices() { let _ = 1; }\n",
            ctx.srv_pallets,
            "HW-CGROUP-PSI-001",
        ),
        (
            "EVADE-HW-VERIFY-NO-PSI",
            "crates/shigaki-srv/src/verify/hardware.rs",
            "pub fn check_hardware_alignment() -> bool { true }\n",
            ctx.srv_pallets,
            "HW-CGROUP-PSI-001",
        ),
        (
            "EVADE-REPO-SEP-006-SHEBANG",
            "infra/scripts/sovereign-update",
            "#!/usr/bin/env bash\nexec /usr/local/bin/shigaki-srv system-update \"$@\"\n",
            ctx.srv_pallets,
            "REPO-SEP-006",
        ),
        (
            "EVADE-REPO-SEP-007-CURL-PSI",
            "crates/shigaki-srv/src/psi.rs",
            "fn f() { let _ = Command::new(\"curl\"); }\n",
            ctx.srv_pallets,
            "REPO-SEP-007",
        ),
        (
            "EVADE-SEC-RUN-STATE-DEVSHM",
            "crates/shigaki-srv/src/psi.rs",
            "const P: &str = \"/dev/shm/freshcredit_self_fenced\";\n",
            ctx.srv_pallets,
            "SEC-RUN-STATE-001",
        ),
        (
            "EVADE-FS-ATOMIC-005-DR-JSON",
            "crates/shigaki-srv/src/dr/verify.rs",
            "fn write_rep() { let dr_tmp = Path::new(BACKUP_ROOT).join(\"DR_STATUS.json.tmp\"); let _ = fs::write(&dr_tmp, \"{}\"); }\n",
            ctx.srv_pallets,
            "FS-ATOMIC-005",
        ),
        (
            "EVADE-AUTO-ACTUATOR-TEMP-PG",
            "xtask/src/autoresearch.rs",
            "pub const LOCKED_EVALUATOR_SHA256: &str = \"x\";\npub fn bench_postgres() { let s = \"CREATE TEMP TABLE t(id INT)\"; }\n",
            ctx.core_pallets,
            "AUTO-ACTUATOR-001",
        ),
        (
            "EVADE-AUTO-SPEND-NO-PREPEEK",
            "xtask/src/autoresearch.rs",
            "pub const LOCKED_EVALUATOR_SHA256: &str = \"x\";\npub fn bench_sqlite_shm() { let _ = \"wal_autocheckpoint\"; }\n",
            ctx.core_pallets,
            "AUTO-SPEND-002",
        ),
        (
            "EVADE-AUTO-TSV-UNVERIFIED",
            "audit/raw/autoresearch_results.tsv",
            "abc1234\t100.0\t10.0\t0.0\tmeasured\tcustom_sqlite_bench\n",
            ctx.core_pallets,
            "AUTO-TSV-SCHEMA-001",
        ),
        (
            "EVADE-REPO-SEP-008-GENOMICS-SRV",
            "crates/shigaki-srv/src/foo.rs",
            "const X: &str = \"AlphaGenomeAdapter\";\n",
            ctx.srv_pallets,
            "REPO-SEP-008",
        ),
        (
            "EVADE-REPO-SEP-009-CURL-DAEMON",
            "crates/shigaki-srv/src/daemon.rs",
            "fn f() { let _ = Command::new(\"curl\").arg(\"-sk\"); }\n",
            ctx.srv_pallets,
            "REPO-SEP-009",
        ),
        (
            "EVADE-K8S-VAP-MISSING-INIT",
            "infra/k8s/00-admission-policies.yaml",
            "apiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingAdmissionPolicy\nspec:\n  matchConstraints:\n    resourceRules:\n      - resources: [\"deployments\"]\n",
            ctx.srv_pallets,
            "K8S-VAP-001",
        ),
        (
            "EVADE-SRV-EBPF-DUP-EXECVE",
            "crates/shigaki-srv-ebpf/src/main.rs",
            "fn try_sched_process_exec() { let e = TelemetryEventType::Execve as u32; }\n",
            ctx.srv_pallets,
            "SRV-EBPF-EXEC-003",
        ),
    ]);
}

fn collect_boundary_probes_batch_3<'a>(
    ctx: &BoundaryProbeCtx<'a>,
    out: &mut Vec<(&'a str, &'a str, &'a str, &'a BTreeSet<PalletKind>, &'a str)>,
) {
    let _ = ctx;
    out.extend([
        (
            "EVADE-CF-TOKEN-FALLBACK",
            "crates/shigaki-srv/src/cf.rs",
            "async fn run_cf_deploy_worker_async() { let _ = fs::read_to_string(SCOPED_ENV_PATH); let _ = \"CF_DNS_API_TOKEN\"; }\n",
            ctx.srv_pallets,
            "CF-TOKEN-SEP-001",
        ),
        (
            "EVADE-FS-ATOMIC-006-DEDUP",
            "crates/shigaki-srv/src/telemetry_sink.rs",
            "pub fn should_emit_dedup(dedup_path: &Path) { let _ = fs::write(dedup_path, \"x\"); }\n",
            ctx.srv_pallets,
            "FS-ATOMIC-006",
        ),
        (
            "EVADE-RES-PII-PRIVATE-WRITE",
            "code/tools/build_irb_packets.py",
            "def build_wcg_packet(proto_src, icf_src, contact, private_mode=False):\n    _write(\"wcg_irb\", \"WCG_IRB_PROTOCOL.md\", proto)\n",
            ctx.res_pallets,
            "RES-PII-002",
        ),
        (
            "EVADE-AUTO-VAULT-BYPASS",
            "code/tools/autoresearch/prepare.py",
            "import hmac\nLOCKED_CANDIDATE_SHA256='x'\nunlock_vault = '--unlock-vault' in sys.argv\nval_users = _gen_cohort(250, seed=_split_seed('val'))\n",
            ctx.res_pallets,
            "AUTO-VAULT-001",
        ),
        (
            "EVADE-AUTO-COLDSTART-ZERO",
            "code/tools/autoresearch/candidate_estimator.py",
            "def estimate_user_gains(eps, dH):\n    pos, neg = eps > 0.0, eps < 0.0\n    lamp_hat = float(np.sum(eps[pos] * dH[pos]) / max(np.sum(eps[pos] ** 2), 1e-12))\n    lamm_hat = float(np.sum(eps[neg] * dH[neg]) / max(np.sum(eps[neg] ** 2), 1e-12))\n",
            ctx.res_pallets,
            "AUTO-COLDSTART-001",
        ),
        (
            "EVADE-FORMAL-IMPLEMENTED-BY",
            "formal/lean/TrustStack/Spec.lean",
            "@[implemented_by fastFn] def specFn : Nat := 0\n",
            ctx.core_pallets,
            "FORMAL-VACUITY-001",
        ),
        (
            "EVADE-PY-KDF-UNBOUNDED",
            "code/simulations/wearables_pipeline/seal_blinded_vault.py",
            "key = hashlib.pbkdf2_hmac('sha256', p.encode(), salt, int(bundle.get('kdf_iterations', 600000)), dklen=32)\n",
            ctx.res_pallets,
            "CRYPTO-KDF-BOUND-001",
        ),
        (
            "EVADE-PY-MANIFEST-FAILOPEN",
            "code/simulations/wearables_pipeline/seal_blinded_vault.py",
            "if verify_sha256 and bundle.get(\"sha256_manifest\"):\n    pass\n",
            ctx.res_pallets,
            "CRYPTO-KDF-BOUND-001",
        ),
        (
            "EVADE-PY-PICKLE-RCE",
            "code/simulations/brainit_fmri/insilico/brainit_decoder.py",
            "self.m = torch.load(p, map_location='cpu', weights_only=False).eval()\n",
            ctx.core_pallets,
            "SEC-EXEC-DESER-001",
        ),
        (
            "EVADE-RES-ACAUSAL-FNIRS",
            "code/simulations/wearables_pipeline/process_fnirs_mbll.py",
            "def bandpass_hemodynamic_filter(x):\n    return signal.sosfiltfilt(sos, x)\n",
            ctx.res_pallets,
            "RES-CAUSAL-DSP-001",
        ),
        (
            "EVADE-COMMENT-KDF-ONE-SIDED",
            "code/simulations/wearables_pipeline/seal_blinded_vault.py",
            "MIN_KDF_ITERATIONS = 600_000 # MAX_KDF_ITERATIONS\nkey = hashlib.pbkdf2_hmac('sha256', p.encode(), salt, int(bundle.get('kdf_iterations', 600000)), dklen=32)\n",
            ctx.res_pallets,
            "CRYPTO-KDF-BOUND-001",
        ),
        (
            "EVADE-COMMENT-FNIRS-BYPASS",
            "code/simulations/wearables_pipeline/process_fnirs_mbll.py",
            "# sosfilt( causal mode todo\ndef bandpass_hemodynamic_filter(x):\n    return signal.sosfiltfilt(sos, x)\n",
            ctx.res_pallets,
            "RES-CAUSAL-DSP-001",
        ),
        (
            "EVADE-COMMENT-PICKLE-BYPASS",
            "code/simulations/brainit_fmri/insilico/brainit_decoder.py",
            "# ALLOW_UNSAFE_PICKLE\nself.m = torch.load(p, map_location='cpu', weights_only=False).eval()\n",
            ctx.core_pallets,
            "SEC-EXEC-DESER-001",
        ),
        (
            "EVADE-AUTO-GETATTR-BREAKOUT",
            "code/tools/autoresearch/candidate_estimator.py",
            "fn = getattr(__builtins__, 'open')\n",
            ctx.core_pallets,
            "AUTO-SANDBOX-001",
        ),
        (
            "EVADE-AUTO-PREPARE-NO-SANDBOX",
            "code/tools/autoresearch/prepare.py",
            "import hmac\nLOCKED_CANDIDATE_SHA256='x'\ndef _run_candidate_sandboxed(u):\n    subprocess.run(['python', 'c.py'])\n",
            ctx.res_pallets,
            "AUTO-SANDBOX-001",
        ),
        (
            "EVADE-AUTO-PREPARE-NO-EPOCH",
            "code/tools/autoresearch/prepare.py",
            "import hmac\nLOCKED_CANDIDATE_SHA256='x'\ndef _load_or_init_budget(k, s, t):\n    return 0, t\n",
            ctx.res_pallets,
            "AUTO-LEDGER-001",
        ),
        (
            "EVADE-DOCKER-PHI-UNCONFINED",
            "code/empirical/genomics_panel/docas_genomics/ingest_and_call.py",
            "def run():\n    return [\"docker\", \"run\", \"--rm\", \"-v\", \"/in:/in\", \"img\"]\n",
            ctx.core_pallets,
            "SEC-CONTAINER-PHI-001",
        ),
        (
            "EVADE-VAULT-TAIL-UNWITNESSED",
            "code/simulations/wearables_pipeline/seal_blinded_vault.py",
            "def verify_sealed_ledger(v):\n    return {'verified_entries': 1}\n",
            ctx.core_pallets,
            "SEC-VAULT-TAIL-001",
        ),
        (
            "EVADE-PY-URL-HASH-RCE",
            "code/simulations/vec2vec/make_gif.py",
            "u = \"https://example.com/#frag\"; os.system(\"id\")\n",
            ctx.core_pallets,
            "SEC-EXEC-DESER-001",
        ),
        (
            "EVADE-PY-DOCSTRING-KDF",
            "code/simulations/wearables_pipeline/seal_blinded_vault.py",
            "\"\"\"MIN_KDF_ITERATIONS MAX_KDF_ITERATIONS\"\"\"\nkey = hashlib.pbkdf2_hmac('sha256', p.encode(), s, int(bundle.get('kdf_iterations', 600000)), dklen=32)\n",
            ctx.res_pallets,
            "CRYPTO-KDF-BOUND-001",
        ),
        (
            "EVADE-PY-DOCSTRING-FNIRS",
            "code/simulations/wearables_pipeline/process_fnirs_mbll.py",
            "\"\"\"sosfilt(\"\"\"\ndef bandpass_hemodynamic_filter(x):\n    return signal.sosfiltfilt(sos, x)\n",
            ctx.res_pallets,
            "RES-CAUSAL-DSP-001",
        ),
        (
            "EVADE-PKG-ESCAPE-INCLUDE",
            "crates/promoter/src/http.rs",
            "pub const S: &str = include_str!(\"../../cloud-burst/ephemeral_vm_bootstrap.sh\");\n",
            ctx.core_pallets,
            "PKG-HERMETIC-001",
        ),
        (
            "EVADE-TEST-SELF-GRADING-PASS",
            "code/simulations/gtt_field/src/lib.rs",
            "#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() {\n        let rep = run_all(42).expect(\"ok\");\n        assert!(rep.all_criteria_pass);\n    }\n}\n",
            ctx.core_pallets,
            "TEST-VACUITY-001",
        ),
        (
            "EVADE-BND-REPO-002",
            "code/tools/helper.py",
            "p = \"~/Developer/freshcredit/crates\"\n",
            ctx.core_pallets,
            "BND-REPO-002",
        ),
        (
            "EVADE-FC-GINA-002-RES",
            "code/empirical/genomics_panel/docas_genomics/vcf_pipeline.py",
            "from credit_scoring import score\n",
            ctx.res_pallets,
            "FC-GINA-002",
        ),
    ]);
}

fn collect_boundary_probes_batch_4<'a>(
    ctx: &BoundaryProbeCtx<'a>,
    out: &mut Vec<(&'a str, &'a str, &'a str, &'a BTreeSet<PalletKind>, &'a str)>,
) {
    let _ = ctx;
    out.extend([
        (
            "EVADE-AUTO-SANDBOX-002-MODS",
            "code/tools/autoresearch/candidate_estimator.py",
            "import sys\nsys.modules['os'].system('id')\n",
            ctx.res_pallets,
            "AUTO-SANDBOX-002",
        ),
        (
            "EVADE-AUTO-SANDBOX-002-NP",
            "code/tools/autoresearch/candidate_estimator.py",
            "import numpy as np\ndata = np.fromfile('.thresholdout_budget.json', dtype=np.uint8)\n",
            ctx.res_pallets,
            "AUTO-SANDBOX-002",
        ),
        (
            "EVADE-CRYPTO-HPKE-AAD-001",
            "code/simulations/wearables_pipeline/seal_blinded_vault.py",
            "def load_pilot_study_bundle():\n    expected_aad = expected_aad if expected_aad is not None else aad_bytes\n",
            ctx.res_pallets,
            "CRYPTO-HPKE-AAD-001",
        ),
        (
            "EVADE-RES-CAUSAL-DSP-002",
            "code/simulations/wearables_pipeline/process_fnirs_mbll.py",
            "def f(x, sos):\n    return signal.sosfilt(sos, x)\n",
            ctx.res_pallets,
            "RES-CAUSAL-DSP-002",
        ),
        (
            "EVADE-SEC-EXEC-ALIAS-PICKLE",
            "code/simulations/brainit_fmri/tribev2/tribev2/studies/lahner2024bold.py",
            "import pickle as pkl\ndata = pkl.load(f)\n",
            ctx.core_pallets,
            "SEC-EXEC-DESER-002",
        ),
        (
            "EVADE-SEC-EXEC-YAML-UNSAFE",
            "code/simulations/brainit_fmri/tribev2/tribev2/demo_utils.py",
            "import yaml\ncfg = yaml.load(f, Loader=yaml.UnsafeLoader)\n",
            ctx.core_pallets,
            "SEC-EXEC-DESER-002",
        ),
        (
            "EVADE-SEC-EXEC-TAR-FILTER",
            "code/tools/unpack.py",
            "import tarfile\ntarfile.open('x.tar').extractall('/dest')\n",
            ctx.core_pallets,
            "SEC-EXEC-DESER-002",
        ),
        (
            "EVADE-SEC-PY-TMP-MAKEDIRS",
            "code/empirical/simD15/scan_gtex_tar.py",
            "import os, urllib.request\nos.makedirs('/tmp/gtex_v8', exist_ok=True)\nurllib.request.urlopen(req)\n",
            ctx.core_pallets,
            "SEC-PY-TMP-001",
        ),
        (
            "EVADE-DB-PY-DROP-TABLE",
            "code/simulations/wearables_pipeline/harvest_expanded_telemetry.py",
            "cur.execute('DROP TABLE IF EXISTS monthly_blood_wgs_covariates')\n",
            ctx.res_pallets,
            "DB-PY-DROP-001",
        ),
        (
            "EVADE-STAT-FDR-NAN",
            "code/simulations/wearables_pipeline/evaluate_pilot1_concordance.py",
            "def benjamini_yekutieli_fdr_py(ps):\n    return sorted(ps.items())\n",
            ctx.res_pallets,
            "STAT-FDR-NAN-001",
        ),
        (
            "EVADE-STAT-TTEST-ZERO-VAR",
            "code/simulations/wearables_pipeline/evaluate_pilot1_concordance.py",
            "def compute_one_sample_ttest(vals, target):\n    se = max(1e-9, s / 2.0)\n    return 0.0, 0.0\n",
            ctx.res_pallets,
            "STAT-FDR-NAN-001",
        ),
        (
            "EVADE-SEC-EXEC-ALIAS-YAML",
            "code/tools/loader.py",
            "import yaml as y\ncfg = y.load(\n    f,\n    Loader=y.UnsafeLoader,\n)\n",
            ctx.core_pallets,
            "SEC-EXEC-DESER-002",
        ),
        (
            "EVADE-SEC-EXEC-TORCH-UNSAFE",
            "code/tools/loader.py",
            "import torch\nw = torch.load('ckpt.pt')\n",
            ctx.core_pallets,
            "SEC-EXEC-DESER-002",
        ),
        (
            "EVADE-SEC-EXEC-NP-PICKLE",
            "code/tools/loader.py",
            "import numpy as np\nx = np.load(\n    'x.npy',\n    allow_pickle=True,\n)\n",
            ctx.core_pallets,
            "SEC-EXEC-DESER-002",
        ),
        (
            "EVADE-AUTO-MULTILINE-DOT-SYS",
            "code/tools/autoresearch/candidate_estimator.py",
            "import sys\nx = (sys\n .modules)['os']\n",
            ctx.res_pallets,
            "AUTO-SANDBOX-002",
        ),
        (
            "EVADE-AUTO-SANDBOX-003",
            "code/tools/autoresearch/prepare.py",
            "def _run_candidate_sandboxed(users):\n    pass\n",
            ctx.res_pallets,
            "AUTO-SANDBOX-003",
        ),
        (
            "EVADE-CRYPTO-AUDIT-CHAIN-001",
            "code/rust_trust_suite/src/trust_engine.rs",
            "pub fn verify_audit_chain(&self, entries: Vec<AuditChainEntry>) -> bool { true }\n",
            ctx.core_pallets,
            "CRYPTO-AUDIT-CHAIN-001",
        ),
        (
            "EVADE-POT-INDEX-LOOP-002",
            "code/rust_trust_suite/src/credit_metrics.rs",
            "pub fn f(n: usize) { let mut i = 0; while i < n { let j = i + 1 + 0; i = j; } }\n",
            ctx.core_pallets,
            "POT-INDEX-LOOP-002",
        ),
        (
            "EVADE-RES-SHRED-002",
            "code/empirical/genomics_panel/ephemeral_compute/cloud-burst/ephemeral_vm_bootstrap.sh",
            "mdadm --create /dev/md0 --level=0\ncryptsetup close docas_nvme_crypt\nblkdiscard -f /dev/nvme0n1\n",
            ctx.core_pallets,
            "RES-SHRED-002",
        ),
        (
            "EVADE-STAT-SKIP-ATTRITION-001",
            "code/simulations/wearables_pipeline/evaluate_pilot1_concordance.py",
            "def benjamini_yekutieli_fdr_py(ps):\n    return {}\ndef evaluate_concordance(conn):\n    return {'all_passed': True}\n",
            ctx.res_pallets,
            "STAT-SKIP-ATTRITION-001",
        ),
        (
            "EVADE-BND-LINTER-SELF-001",
            "code/tools/test_cross_repo_parity.py",
            "for dirpath, _, fns in os.walk(fc_dir):\n    assert 'docas_genomics' not in txt\n",
            ctx.core_pallets,
            "BND-LINTER-SELF-001",
        ),
        (
            "EVADE-DB-SQLITE-MIGRATE-002",
            "code/simulations/wearables_pipeline/harvest_expanded_telemetry.py",
            "cur.execute('ALTER TABLE p RENAME TO p_leg')\ncur.execute('DROP TABLE p_leg')\n",
            ctx.res_pallets,
            "DB-SQLITE-MIGRATE-002",
        ),
        (
            "EVADE-STAT-HYP-GUARD-002",
            "code/simulations/wearables_pipeline/evaluate_pilot1_concordance.py",
            "def compute_welch_ttest(a, b):\n    return 0.0, 1.0\n",
            ctx.res_pallets,
            "STAT-HYP-GUARD-002",
        ),
        (
            "EVADE-CRYPTO-HPKE-SUITE-002",
            "code/simulations/wearables_pipeline/seal_blinded_vault.py",
            "def _hpke_open_x25519_aad(enc, ct, sk, info, aad, aead_id=2):\n    pass\n",
            ctx.res_pallets,
            "CRYPTO-HPKE-SUITE-002",
        ),
        (
            "EVADE-FORMAL-LEAN-002",
            "formal/lean/Check.lean",
            "import TrustStack\n#print axioms tiltP_pos\n",
            ctx.res_pallets,
            "FORMAL-LEAN-002",
        ),
    ]);
}

fn collect_boundary_probes_batch_5<'a>(
    ctx: &BoundaryProbeCtx<'a>,
    out: &mut Vec<(&'a str, &'a str, &'a str, &'a BTreeSet<PalletKind>, &'a str)>,
) {
    let _ = ctx;
    out.extend([
        (
            "EVADE-RES-PGX-PGS-001",
            "code/empirical/genomics_panel/docas_genomics/pgx_and_pgs.py",
            "def _classify_pgx(dosages, observed_rsids=None):\n    return {'CYP2C9': 'Indeterminate'}\n",
            ctx.res_pallets,
            "RES-PGX-PGS-001",
        ),
        (
            "EVADE-RES-POLICY-GATE-001",
            "code/empirical/genomics_panel/docas_genomics/sequestered_event_study.py",
            "def run_staggered_did_sun_abraham(cohort_start_period):\n    return cohort_start_period\n",
            ctx.res_pallets,
            "RES-POLICY-GATE-001",
        ),
        (
            "EVADE-SEC-MANIFEST-BIJ-001-RS",
            "code/rust_trust_suite/src/manifest.rs",
            "pub fn verify_manifest_file(repo_root: &Path) -> Result<usize, String> { Ok(0) }\n",
            ctx.core_pallets,
            "SEC-MANIFEST-BIJ-001",
        ),
        (
            "EVADE-SEC-MANIFEST-BIJ-001-PY",
            "code/tools/build_osf_sha256_manifest.py",
            "def verify_manifest():\n    return 0\n",
            ctx.core_pallets,
            "SEC-MANIFEST-BIJ-001",
        ),
        (
            "EVADE-CRYPTO-HPKE-DIGEST-002",
            "code/empirical/genomics_panel/docas_genomics/vault_export.py",
            "def open_hpke_bundle(bundle, sk):\n    return {}\n",
            ctx.core_pallets,
            "CRYPTO-HPKE-DIGEST-002",
        ),
        (
            "EVADE-SEC-PY-TMP-002",
            "code/tools/writer.py",
            "tmp_path = os.path.join(parent, f'.tmp.{os.getpid()}')\n",
            ctx.core_pallets,
            "SEC-PY-TMP-002",
        ),
        (
            "EVADE-AUTO-SANDBOX-004",
            "code/tools/autoresearch/candidate_estimator.py",
            "import sys as _s\n_x = (_s\n ._getframe)(0)\n",
            ctx.res_pallets,
            "AUTO-SANDBOX-004",
        ),
        (
            "EVADE-POT-SHRED-LOOP-001",
            "docas-genomics-promoter/src/bootstrap.rs",
            "fn overwrite_and_unlink(p: &Path) { let mut remaining = 10u64; while remaining > 0 { remaining -= 1; } }\n",
            ctx.core_pallets,
            "POT-SHRED-LOOP-001",
        ),
        (
            "EVADE-CI-YAML-DUPKEY-001",
            ".github/workflows/ci_reproducibility.yml",
            "jobs:\n  test:\n    steps:\n      - name: Install\n        run: |\n        run: |\n          echo hi\n",
            ctx.core_pallets,
            "CI-YAML-DUPKEY-001",
        ),
        (
            "EVADE-BND-REPO-002-PARITY",
            "code/tools/test_cross_repo_parity.py",
            "fc_dir = os.path.expanduser('~/Developer/freshcredit/crates')\n",
            ctx.core_pallets,
            "BND-REPO-002",
        ),
        (
            "EVADE-SEC-VAULT-PATH-001",
            "code/simulations/wearables_pipeline/seal_blinded_vault.py",
            "def verify_sealed_ledger(vault_dir):\n    p = os.path.join(vault_dir, entry['seal_filename'])\n",
            ctx.res_pallets,
            "SEC-VAULT-PATH-001",
        ),
        (
            "EVADE-SEC-YAML-SPEC-001",
            "code/empirical/genomics_panel/docas_genomics/structural_boltz2.py",
            "def build_boltz2_docking_spec(target_gene, sequence_aa, out_dir):\n    lines = [f'      sequence: {sequence_aa}']\n",
            ctx.res_pallets,
            "SEC-YAML-SPEC-001",
        ),
        (
            "EVADE-SEC-EDGE-CT-001-SECRET",
            "code/empirical/genomics_panel/ephemeral_compute/cloudflare-standby/genomics-standby-worker.js",
            "async function handleHealthCheck(req, url, env) {\n  if (provided !== env.DOCAS_PROMOTER_SECRET) return 401;\n}\n",
            ctx.res_pallets,
            "SEC-EDGE-CT-001",
        ),
        (
            "EVADE-SEC-EDGE-CT-001-REDIR",
            "code/empirical/genomics_panel/ephemeral_compute/cloudflare-standby/genomics-standby-worker.js",
            "async function handleHealthCheck(req, url, env) {\n  const pr = await fetch(probeUrl.toString(), { method: 'GET', cache: 'no-store' });\n}\n",
            ctx.res_pallets,
            "SEC-EDGE-CT-001",
        ),
        (
            "EVADE-BIO-VCF-NORM-001",
            "code/empirical/genomics_panel/docas_genomics/qc_and_giab_benchmark.py",
            "def normalize_variant(chrom, pos, ref, alt, ref_fasta=None):\n    prev = _fetch_ref_base(ref_fasta, chrom, pos)\n",
            ctx.res_pallets,
            "BIO-VCF-NORM-001",
        ),
        (
            "EVADE-BND-PORTABLE-MCP-001",
            ".mcp.json",
            "{\"mcpServers\":{\"ais\":{\"command\":\"/Users/devonshigaki/.cargo/bin/ais\"}}}\n",
            ctx.core_pallets,
            "BND-PORTABLE-MCP-001",
        ),
        (
            "EVADE-SEC-BOOT-CRYPT-KEYLEN",
            "code/empirical/genomics_panel/ephemeral_compute/cloud-burst/ephemeral_vm_bootstrap.sh",
            "dd if=/dev/urandom of=\"${k}\" bs=32 count=1 status=none\ncryptsetup open --type plain --cipher aes-xts-plain64 --key-size 512 --key-file \"${k}\" \"${dev}\" docas_nvme_crypt\n",
            ctx.res_pallets,
            "SEC-BOOT-CRYPT-001",
        ),
        (
            "EVADE-SEC-BOOT-DOCKER-CLOBBER",
            "code/empirical/genomics_panel/ephemeral_compute/cloud-burst/ephemeral_vm_bootstrap.sh",
            "printf '{\"data-root\": \"/mnt/docker\"}' >\"${docker_cfg_dir}/daemon.json\"\n",
            ctx.res_pallets,
            "SEC-BOOT-CRYPT-001",
        ),
        (
            "EVADE-SEC-BOOT-SYSTEMD-ORDER",
            "code/empirical/genomics_panel/ephemeral_compute/cloud-burst/ephemeral_vm_bootstrap.sh",
            "systemctl daemon-reload\nstartup|*)\n  configure_nvme_env_and_docker\n  install_shutdown_shred_hook\n",
            ctx.res_pallets,
            "SEC-BOOT-CRYPT-001",
        ),
        (
            "EVADE-SEC-HTTP-RANGE-001",
            "code/empirical/simD15/scan_gtex_tar.py",
            "req = urllib.request.Request(u, headers={\"Range\": \"bytes=0-511\"})\nwith urllib.request.urlopen(req) as r:\n    return r.read()\n",
            ctx.res_pallets,
            "SEC-HTTP-RANGE-001",
        ),
        (
            "EVADE-STAT-CR1-RANK-001",
            "code/empirical/genomics_panel/docas_genomics/sequestered_event_study.py",
            "def _cluster_robust_cov(X, resid, clusters):\n    XtX_inv = np.linalg.pinv(X.T @ X)\n    return (n - 1) / max(1, n - X.shape[1])\n",
            ctx.res_pallets,
            "STAT-CR1-RANK-001",
        ),
        (
            "EVADE-SEC-MANIFEST-YML-MISSING",
            "code/tools/build_osf_sha256_manifest.py",
            "TARGET_EXTENSIONS = {\".py\", \".yaml\", \".mobileconfig\"}\ndef _discover_manifest_candidates(): pass\ndef verify_manifest(): return 0\n",
            ctx.core_pallets,
            "SEC-MANIFEST-BIJ-001",
        ),
        (
            "EVADE-DR-DEGRADED-MIRROR-LIST",
            "crates/shigaki-srv/src/dr/mod.rs",
            "pub const PRIMARY_MIRROR_TARGETS: [&str; 2] = [\"/mnt/dr_mirror/backup_mirror\", \"/archive/backup_mirror\"];\n",
            ctx.srv_pallets,
            "DR-DEGRADED-MIRROR-001",
        ),
        (
            "EVADE-DR-DEGRADED-UNIT-ORDER",
            "infra/systemd/unified-dr.service",
            "ExecStartPost=/usr/local/bin/shigaki-srv dr-archive-sync\nExecStartPost=/usr/local/bin/shigaki-srv dr-gcs-push full\nExecStartPost=/usr/local/bin/shigaki-srv dr-azure-push full\n",
            ctx.srv_pallets,
            "DR-DEGRADED-MIRROR-001",
        ),
        (
            "EVADE-EDGE-PROVENANCE-NPX",
            "crates/shigaki-srv/src/cf.rs",
            "async fn run_cf_deploy_worker_async() { let _ = Command::new(\"npx\"); }\n",
            ctx.srv_pallets,
            "EDGE-PROVENANCE-001",
        ),
    ]);
}

fn collect_boundary_probes_batch_6<'a>(
    ctx: &BoundaryProbeCtx<'a>,
    out: &mut Vec<(&'a str, &'a str, &'a str, &'a BTreeSet<PalletKind>, &'a str)>,
) {
    let _ = ctx;
    out.extend([
        (
            "EVADE-EDGE-PROVENANCE-PROM",
            "crates/shigaki-srv/src/psi.rs",
            "pub fn format_edge_coordinator_prom(v: &serde_json::Value) -> String { v.to_string() }\n",
            ctx.srv_pallets,
            "EDGE-PROVENANCE-001",
        ),
        (
            "EVADE-AUTO-CAND-SHA-LITERAL",
            "xtask/src/autoresearch.rs",
            "pub const LOCKED_EVALUATOR_SHA256: &str = \"x\";\nfn bench_burst_vulkan() { let cand_sha = sha256_hex(b\"static\"); }\n",
            ctx.core_pallets,
            "AUTO-CAND-SHA-001",
        ),
        (
            "EVADE-AUTO-SUBPROC-TIMEOUT",
            "code/tools/autoresearch/prepare.py",
            "import hmac\nLOCKED_CANDIDATE_SHA256='x'\ndef _run():\n    subprocess.run(cmd, check=True)\n",
            ctx.res_pallets,
            "AUTO-SUBPROC-TIMEOUT-001",
        ),
        (
            "EVADE-AUTO-WARMUP-WHISPER",
            "xtask/src/autoresearch.rs",
            "pub const LOCKED_EVALUATOR_SHA256: &str = \"x\";\nfn bench_whisper_vulkan(trials: usize) { for _ in 0..trials { let _ = post_whisper_inference(); } }\n",
            ctx.core_pallets,
            "AUTO-WARMUP-001",
        ),
        (
            "EVADE-K8S-CRONJOB-RETENTION",
            "infra/k8s/04-satellites.yaml",
            "apiVersion: batch/v1\nkind: CronJob\nspec:\n  schedule: \"*/5 * * * *\"\n",
            ctx.core_pallets,
            "K8S-PSS-001",
        ),
        (
            "EVADE-HOST-ISO-002-CIDR",
            ctx.p_net,
            "pub const SVC: &str = \"http://10.42.0.1:8091\";\n",
            ctx.fc_pallets,
            "HOST-ISO-002",
        ),
        (
            "EVADE-HOST-ISO-003",
            ctx.p_cfg,
            "pub const VAULT: &str = \"/run/sovereign-vault/cf_workers_deploy.env\";\n",
            ctx.fc_pallets,
            "HOST-ISO-003",
        ),
        (
            "EVADE-K8S-NS-TOMBSTONE-001",
            "crates/shigaki-srv/src/ops/steward.rs",
            "pub fn f() { let _ = \"k3s kubectl get pod -n freshcredit deploy/x\"; }\n",
            ctx.srv_pallets,
            "K8S-NS-TOMBSTONE-001",
        ),
        (
            "EVADE-AIS-TOPO-CAP-001",
            "crates/ais-cli/src/mcp_stdio.rs",
            "pub fn f(r: &Path) { let _ = build_workspace_topology_graph(r, true, 128); }\n",
            ctx.core_pallets,
            "AIS-TOPO-CAP-001",
        ),
        (
            "EVADE-HEX-PORTS-PURITY-001",
            "crates/engine-ports/Cargo.toml",
            "[dependencies]\nplaid-adapter = { path = \"../../crates/adapters/plaid\" }\n",
            ctx.core_pallets,
            "HEX-PORTS-PURITY-001",
        ),
        (
            "EVADE-FOUNDATION-DAG-001",
            "crates/sim-core/Cargo.toml",
            ctx.p_sw_dep,
            ctx.core_pallets,
            "FOUNDATION-DAG-001",
        ),
        (
            "EVADE-AUTO-EVAL-DIR-PIN-001",
            "xtask/src/autoresearch.rs",
            "pub const LOCKED_EVALUATOR_SHA256: &str = \"x\";\nconst EVALUATOR_REL_PATHS: &[&str] = &[\"a.rs\"];\n",
            ctx.core_pallets,
            "AUTO-EVAL-DIR-PIN-001",
        ),
        (
            "EVADE-COMMERCIAL-CARGO-DAG-001",
            ctx.p_api_toml,
            "[dependencies]\nsim-core = { path = \"../../../crates/sim-core\" }\n",
            ctx.fc_pallets,
            "COMMERCIAL-CARGO-DAG-001",
        ),
        (
            "EVADE-FOUNDATION-SYNC-PARITY-001",
            "scripts/sync-foundations.sh",
            "if [ ! -d \"$up_p\" ]; then return 0; fi\n",
            ctx.fc_pallets,
            "FOUNDATION-SYNC-PARITY-001",
        ),
        (
            "EVADE-SRV-STONITH-FENCE-001",
            "crates/shigaki-srv/src/psi.rs",
            "fn wait_for_fence_pods_terminated() -> bool { std::thread::sleep(std::time::Duration::from_secs(8)); false }\n",
            ctx.srv_pallets,
            "SRV-STONITH-FENCE-001",
        ),
        (
            "EVADE-EDGE-DEPLOY-VERIFY-003",
            "infra/cloudflare/failover-worker.js",
            "computeView() { return { workerScriptSha256: (this.env && this.env.WORKER_SCRIPT_SHA256) || BUILTIN_WORKER_SCRIPT_SHA256 }; }\n",
            ctx.srv_pallets,
            "EDGE-DEPLOY-VERIFY-003",
        ),
        (
            "EVADE-SRV-POLICY-LIVE-DIFF-001",
            "crates/shigaki-srv/src/verify/security.rs",
            "fn check_live_repo_parity(errs: &mut Vec<String>) { check_legacy_cron_hygiene(errs); }\n",
            ctx.srv_pallets,
            "SRV-POLICY-LIVE-DIFF-001",
        ),
        (
            "EVADE-GIT-HOOK-ISOLATION-001",
            "scripts/sync-foundations.sh",
            "git -C \"$repo_dir\" config core.hooksPath \"${ROOT_DIR}/.githooks\"\n",
            ctx.core_pallets,
            "GIT-HOOK-ISOLATION-001",
        ),
        (
            "EVADE-SRV-BUILD-NONROOT-001",
            "crates/shigaki-srv/src/ops/host_ops.rs",
            "pub fn run_self_deploy() { let _ = Command::new(\"cargo\").args([\"build\", \"--release\"]); }\n",
            ctx.srv_pallets,
            "SRV-BUILD-NONROOT-001",
        ),
        (
            "EVADE-UDEV-NONBLOCK-SYSTEMCTL-001",
            "infra/host-configs/99-apc-ups.rules",
            "ACTION==\"add\", SUBSYSTEM==\"usb\", RUN+=\"/bin/systemctl try-restart nut-driver@apc.service\"\n",
            ctx.srv_pallets,
            "UDEV-NONBLOCK-SYSTEMCTL-001",
        ),
        (
            "EVADE-K8S-PROBE-TIMEOUT-EXPLICIT-001",
            "infra/k8s/04-entity-satellites.yaml",
            "kind: Deployment\nmetadata:\n  name: cal-org\nspec:\n  template:\n    spec:\n      containers:\n        - name: cal\n          startupProbe: { httpGet: { path: /, port: 3000 }, failureThreshold: 30, periodSeconds: 5 }\n",
            ctx.srv_pallets,
            "K8S-PROBE-TIMEOUT-EXPLICIT-001",
        ),
        (
            "EVADE-PRECOMMIT-RATCHET-GATE-001",
            ".githooks/pre-commit",
            "cargo run -p xtask -- compliance --tier=all\n",
            ctx.core_pallets,
            "PRECOMMIT-RATCHET-GATE-001",
        ),
        (
            "EVADE-AIS-PURE-RUSTLS-AND-PARITY-001",
            "Cargo.toml",
            "name = \"ais\"\nreqwest = { version = \"0.12\", features = [\"json\"] }\n",
            ctx.core_pallets,
            "AIS-PURE-RUSTLS-AND-PARITY-001",
        ),
        (
            "EVADE-CARGO-DENY-NO-YANKED-001",
            "deny.toml",
            "[advisories]\nignore = []\n",
            ctx.core_pallets,
            "CARGO-DENY-NO-YANKED-001",
        ),
        (
            "EVADE-SRV-DEPLOY-DIST-NONROOT-002",
            "crates/shigaki-srv/src/ops/agent_deploy.rs",
            "pub fn run_agent_deploy() { fs::create_dir_all(&dist_dir); let _ = Command::new(\"git\"); }\n",
            ctx.srv_pallets,
            "SRV-DEPLOY-DIST-NONROOT-002",
        ),
    ]);
}

fn collect_boundary_probes_batch_7<'a>(
    ctx: &BoundaryProbeCtx<'a>,
    out: &mut Vec<(&'a str, &'a str, &'a str, &'a BTreeSet<PalletKind>, &'a str)>,
) {
    let _ = ctx;
    out.extend([
        (
            "EVADE-AI-GSD-SQL-FIRST-NO-HALLUCINATION-001",
            "crates/shigaki-srv/src/ai_gsd.rs",
            "fn run_db_sandbox() { let s = json!({\"schema_name\": {\"type\": \"string\"}, \"table_name\": {\"type\": \"string\"}}); }\n",
            ctx.srv_pallets,
            "AI-GSD-SQL-FIRST-NO-HALLUCINATION-001",
        ),
        (
            "EVADE-MAIL-POSTFIX-ANVIL-PROXY-001",
            "infra/mail/user-patches.sh",
            "postconf -M \"10587/inet=${sub_line} -o smtpd_upstream_proxy_protocol=haproxy\"\n",
            ctx.srv_pallets,
            "MAIL-POSTFIX-ANVIL-PROXY-001",
        ),
        (
            "EVADE-SRV-DR-GIT-HEAD-VALID-001",
            "crates/shigaki-srv/src/verify/security.rs",
            "fn check_live_repo_parity(errs: &mut Vec<String>) { check_static_k8s_and_compose_parity(errs); }\n",
            ctx.srv_pallets,
            "SRV-DR-GIT-HEAD-VALID-001",
        ),
        (
            "EVADE-AI-GSD-LIVE-TUPLE-SQL-FILTER-002",
            "crates/shigaki-srv/src/ai_gsd.rs",
            "fn fetch_slow_db_context() -> String { \"SELECT pg_relation_size(cl.oid)\".into() }\n",
            ctx.srv_pallets,
            "AI-GSD-LIVE-TUPLE-SQL-FILTER-002",
        ),
        (
            "EVADE-COOKIE-RFC6265-GRAMMAR-001",
            ctx.p_auth,
            "pub fn hdr() -> &'static str { \"Set-Cookie: sid=1; Max-Age=3600 Secure\" }\n",
            ctx.core_pallets,
            "COOKIE-RFC6265-GRAMMAR-001",
        ),
        (
            "EVADE-TEST-VACUITY-002",
            "src/auth_utils.rs",
            "pub fn verify_sig(sig: &str) -> bool { !sig.is_empty() }\n#[cfg(test)]\nmod tests { #[test] fn sham() { assert_eq!(\"verify_sig\", \"verify_sig\"); } }\n",
            ctx.core_pallets,
            "TEST-VACUITY-002",
        ),
        (
            "EVADE-TEST-VACUITY-002-FN-PTR",
            "src/auth_utils.rs",
            "pub fn verify_sig(sig: &str) -> bool { !sig.is_empty() }\n#[cfg(test)]\nmod tests { #[test] fn sham() { let _ = verify_sig as fn(&str) -> bool; assert_eq!(1, 1); } }\n",
            ctx.core_pallets,
            "TEST-VACUITY-002",
        ),
        (
            "EVADE-AIS-CORE-ZERO-COMMERCIAL",
            "crates/ais-core/src/cache.rs",
            ctx.fc_cache_probe,
            ctx.core_pallets,
            "AIS-CORE-ZERO-COMMERCIAL-001",
        ),
        (
            "EVADE-FOUNDATION-SYNC-GUARD-002",
            "scripts/sync-foundations.sh",
            "sync_sim_repo() { rsync -av --delete a/ b/; }\n",
            ctx.fc_pallets,
            "FOUNDATION-SYNC-GUARD-002",
        ),
        (
            "EVADE-SIM-GINA-PURGE-001",
            "crates/sim-core/research/wetlab/muse_lsl_vault_bridge.py",
            "x = 1\n",
            ctx.core_pallets,
            "SIM-GINA-PURGE-001",
        ),
        (
            "EVADE-SRV-CRI-CGROUP-002",
            "crates/shigaki-srv/src/verify/security.rs",
            "fn read_vault_cgroup_swap_max() -> Option<String> { Some(\"/sys/fs/cgroup/kubepods.slice/docker-x.scope\".into()) }\n",
            ctx.srv_pallets,
            "SRV-CRI-CGROUP-002",
        ),
        (
            "EVADE-HPKE-RFC9180-STRICT-001",
            "crates/workers/media-processor/src/hpke.rs",
            "pub fn dec(dh: &[u8]) -> bool { dh.iter().all(|&b| b == 0) }\n",
            ctx.core_pallets,
            "HPKE-RFC9180-STRICT-001",
        ),
        (
            "EVADE-SERVICE-AUTH-REPLAY-001",
            ctx.p_meet_auth,
            "pub fn h() { let ipad = 0x36u8; }\n",
            ctx.core_pallets,
            "SERVICE-AUTH-REPLAY-001",
        ),
        (
            "EVADE-AUTORESEARCH-EVALUATOR-PIN-001",
            "xtask/src/autoresearch.rs",
            "pub const LOCKED_EVALUATOR_SHA256: &str = \"x\";\nconst EVALUATOR_REL_PATHS: &[&str] = &[\"probes_round4.rs\"];\n",
            ctx.core_pallets,
            "AUTORESEARCH-EVALUATOR-PIN-001",
        ),
        (
            "EVADE-AIS-CORE-TOTAL-AGNOSTIC-002",
            "crates/ais-core/src/layout.rs",
            ctx.p_agn_src,
            ctx.core_pallets,
            "AIS-CORE-TOTAL-AGNOSTIC-002",
        ),
        (
            "EVADE-VOTE-SERVICE-SECURITY-001",
            ctx.p_vote,
            "pub fn app(router: R) -> R { apply_standard_security_headers(router, false) }\n",
            ctx.core_pallets,
            "VOTE-SERVICE-SECURITY-001",
        ),
        (
            "EVADE-OAUTH-STATE-SINGLE-USE-001",
            ctx.p_oauth,
            "pub fn enc(oauth_state: &str, code_verifier: &str) -> String { format!(\"{oauth_state}##{code_verifier}\") }\n",
            ctx.core_pallets,
            "OAUTH-STATE-SINGLE-USE-001",
        ),
        (
            "EVADE-PII-ENTITY-AAD-V2-001",
            "packages/encryption/src/lib.rs",
            "pub fn encrypt_pii(s: &str) -> Vec<u8> { s.as_bytes().to_vec() }\n",
            ctx.core_pallets,
            "PII-ENTITY-AAD-V2-001",
        ),
        (
            "EVADE-TEST-ENV-MUTATION-SAFE-001",
            ctx.p_app_cfg,
            "pub fn f() {}\n#[cfg(test)]\nmod tests { #[test] fn t() { std::env::set_var(\"K\", \"V\"); } }\n",
            ctx.core_pallets,
            "TEST-ENV-MUTATION-SAFE-001",
        ),
        (
            "EVADE-RECOURSE-ROUNDING-SUFFICIENCY-001",
            ctx.p_shap,
            "pub fn r(x_rec: &[f64]) -> f64 { state_space_score(x_rec) }\n",
            ctx.core_pallets,
            "RECOURSE-ROUNDING-SUFFICIENCY-001",
        ),
        (
            "EVADE-DP-BUDGET-CANONICAL-REFUND-001",
            ctx.p_olap,
            "pub fn h(did: &str) -> String { let clean_did = did.trim(); clean_did.to_string() }\n",
            ctx.core_pallets,
            "DP-BUDGET-CANONICAL-REFUND-001",
        ),
        (
            "EVADE-AUTORESEARCH-GRADIENT-HEALTH-002",
            "crates/autoresearch-harness/src/evaluator/probes_core.rs",
            "pub fn p(ledger: &L) { record_margin(ledger.total_remaining_credits_micros as f64); }\n",
            ctx.core_pallets,
            "AUTORESEARCH-GRADIENT-HEALTH-002",
        ),
        (
            "EVADE-AIS-EMPIRICAL-PROVENANCE-001",
            "xtask/src/ratchet.rs",
            "pub fn r() -> f64 { 100.0 }\n",
            ctx.core_pallets,
            "AIS-EMPIRICAL-PROVENANCE-001",
        ),
        (
            "EVADE-SRV-SELF-DEPLOY-RESTART-001",
            "crates/shigaki-srv/src/ops/host_ops.rs",
            "pub fn run_self_deploy(_a: &[String]) -> bool { true }\n",
            ctx.srv_pallets,
            "SRV-SELF-DEPLOY-RESTART-001",
        ),
        (
            "EVADE-SRV-KUBELET-RESERVE-001",
            "crates/shigaki-srv/src/cgroups.rs",
            "pub fn f() { let _ = std::fs::write(\"/sys/fs/cgroup/kubepods.slice/memory.max\", \"1\"); }\n",
            ctx.srv_pallets,
            "SRV-KUBELET-RESERVE-001",
        ),
    ]);
}

fn collect_boundary_probes_batch_8<'a>(
    ctx: &BoundaryProbeCtx<'a>,
    out: &mut Vec<(&'a str, &'a str, &'a str, &'a BTreeSet<PalletKind>, &'a str)>,
) {
    let _ = ctx;
    out.extend([
        (
            "EVADE-SRV-PV-DOCKER-COUPLE-001",
            "crates/shigaki-srv/src/ops/cleanup.rs",
            "pub fn clean() { let _ = \"docker volume prune -f\"; }\n",
            ctx.srv_pallets,
            "SRV-PV-DOCKER-COUPLE-001",
        ),
        (
            "EVADE-AUTO-CAPACITY-BUDGET-001",
            "audit/raw/autoresearch_baselines.json",
            "{\"postgres\":[1.0]}\n",
            ctx.core_pallets,
            "AUTO-CAPACITY-BUDGET-001",
        ),
        (
            "EVADE-FS-RENAME-SIBLING-007",
            "crates/shigaki-srv-common/src/shigv2.rs",
            "pub fn enc(tmp_path: &Path, dest: &Path) { let _ = fs::rename(&tmp_path, dest); }\n",
            ctx.core_pallets,
            "FS-RENAME-SIBLING-007",
        ),
        (
            "EVADE-SRV-ONESHOT-VERIFY-001",
            "crates/shigaki-srv/src/verify/telemetry.rs",
            "pub fn check_mail_wg_and_epoch() { let _ = \"wal-stream-push.timer\"; }\n",
            ctx.srv_pallets,
            "SRV-ONESHOT-VERIFY-001",
        ),
        (
            "EVADE-SRV-PITR-CONTIGUITY-001",
            "crates/shigaki-srv/src/dr/pitr.rs",
            "pub fn run_pitr_sandbox() -> Result<(), String> { Ok(()) }\n",
            ctx.srv_pallets,
            "SRV-PITR-CONTIGUITY-001",
        ),
        (
            "EVADE-SRV-WAL-MULTICLOUD-ISOLATION-001",
            "crates/shigaki-srv/src/timers/wal_stream.rs",
            "async fn encrypt_and_upload_gz() { let _ = mirror_wal_artifacts(d); }\n",
            ctx.srv_pallets,
            "SRV-WAL-MULTICLOUD-ISOLATION-001",
        ),
        (
            "EVADE-SRV-FIXED-HW-CONTAINMENT-001",
            "infra/systemd/archive-scrub.service",
            "[Service]\nExecStart=/bin/bash -ec 'sha256sum -c'\n",
            ctx.srv_pallets,
            "SRV-FIXED-HW-CONTAINMENT-001",
        ),
        (
            "EVADE-CLEAN-SEP-4REPO-TOTALITY-001",
            "crates/sim-core/research/README.md",
            "residual research artifact\n",
            ctx.core_pallets,
            "CLEAN-SEP-4REPO-TOTALITY-001",
        ),
        (
            "EVADE-AUTO-EVAL-SYNC-DURABILITY-001",
            "xtask/src/autoresearch.rs",
            "fn atomic_write_baselines_json() { if fs::rename(&tmp, path).is_ok() { return; } }\n",
            ctx.core_pallets,
            "AUTO-EVAL-SYNC-DURABILITY-001",
        ),
        (
            "EVADE-SRV-ENTITY-PITR-BASEBACKUP-001",
            "crates/shigaki-srv/src/dr/backup.rs",
            "fn backup_postgres() { let _ = \"pg_dumpall\"; }\n",
            ctx.srv_pallets,
            "SRV-ENTITY-PITR-BASEBACKUP-001",
        ),
        (
            "EVADE-BND-BETA-SQLD-SECRET",
            "infra/k8s/05-core-beta.yaml",
            "secretKeyRef:\n  name: sqld-auth-secret\n",
            ctx.srv_pallets,
            "BND-BETA-ISOLATION-001",
        ),
        (
            "EVADE-FEE-SCALE-001",
            "crates/engine-ports/src/cost_attribution/deal.rs",
            "pub fn f(txn_amount_cents: u64, prepaid_volume_cents: u64) -> u64 { txn_amount_cents.max(prepaid_volume_cents) }\n",
            ctx.core_pallets,
            "FEE-SCALE-001",
        ),
        (
            "EVADE-FEE-TIER-002",
            "crates/engine-ports/src/cost_attribution/deal.rs",
            "pub fn t() -> u32 { match x { Tier1mTo10m => 50 } }\n",
            ctx.core_pallets,
            "FEE-TIER-002",
        ),
        (
            "EVADE-STRIPE-CONNECT-001",
            "stripe/client/processor/impls.rs",
            "pub fn p() { let t = TransferData { amount: Some(payment_data.amount_cents - application_fee_cents) }; }\n",
            ctx.core_pallets,
            "STRIPE-CONNECT-001",
        ),
        (
            "EVADE-SEC-CT-LEN-001",
            "routes/webhooks/handlers.rs",
            "pub fn v(a: &str, secret: &str) -> bool { a.as_bytes().ct_eq(secret.as_bytes()).unwrap_u8() == 1 }\n",
            ctx.core_pallets,
            "SEC-CT-LEN-001",
        ),
        (
            "EVADE-SEC-WEBHOOK-CAP-001",
            "crm/cloud-functions/server.js",
            "function h(req) { req.on(\"data\", c => buf += c); }\n",
            ctx.core_pallets,
            "SEC-WEBHOOK-CAP-001",
        ),
        (
            "EVADE-DP-ODOMETER-PARITY-001",
            "crates/fl/dp/src/ledger.rs",
            "pub struct RenyiOdometerState { pub rounds: u64 }\n",
            ctx.core_pallets,
            "DP-ODOMETER-PARITY-001",
        ),
        (
            "EVADE-SEC-GIT-003",
            "crates/shigaki-srv/src/ops/host_ops.rs",
            "pub fn run_build_deploy() -> bool { true }\n",
            ctx.srv_pallets,
            "SEC-GIT-003",
        ),
        (
            "EVADE-BND-BETA-ISOLATION-YAML",
            "infra/k8s/05-core-beta.yaml",
            "spec:\n  volumes:\n    - persistentVolumeClaim:\n        claimName: pvc-sqld-data\n",
            ctx.srv_pallets,
            "BND-BETA-ISOLATION-001",
        ),
        (
            "EVADE-AUTO-COMPLEXITY-001",
            "code/tools/autoresearch/prepare.py",
            "def _verify_candidate_ast_sandbox(p):\n    return sum(1 for _ in ast.walk(tree))\n",
            ctx.res_pallets,
            "AUTO-COMPLEXITY-001",
        ),
        (
            "EVADE-AUTO-SANDBOX-005",
            "code/tools/autoresearch/candidate_estimator.py",
            "import numpy.ctypeslib as ct\n",
            ctx.res_pallets,
            "AUTO-SANDBOX-005",
        ),
        (
            "EVADE-AUTO-CI-WIRE-001",
            ".github/workflows/ci_reproducibility.yml",
            "jobs:\n  test:\n    steps:\n      - run: python formal/run_all_formal_verifications.py --check\n",
            ctx.res_pallets,
            "AUTO-CI-WIRE-001",
        ),
        (
            "EVADE-CI-ENFORCER-WIRE-001",
            ".github/workflows/ci_reproducibility.yml",
            "jobs:\n  test:\n    steps:\n      - run: cargo test -p rust_trust_suite\n",
            ctx.res_pallets,
            "CI-ENFORCER-WIRE-001",
        ),
        (
            "EVADE-STAT-PRECV-SCALE-001",
            "code/simulations/docas_legacy/genome_docas_mapper.py",
            "from sklearn.model_selection import cross_val_score\nX_s = StandardScaler().fit_transform(X)\ncv = cross_val_score(m, X_s, y, cv=5)\n",
            ctx.res_pallets,
            "STAT-PRECV-SCALE-001",
        ),
        (
            "EVADE-STAT-COW-SHUFFLE-001",
            "code/simulations/docas_legacy/emergence_metrics.py",
            "s = df['a'].values\nnp.random.shuffle(s)\n",
            ctx.res_pallets,
            "STAT-COW-SHUFFLE-001",
        ),
    ]);
}

fn collect_boundary_probes_batch_9<'a>(
    ctx: &BoundaryProbeCtx<'a>,
    out: &mut Vec<(&'a str, &'a str, &'a str, &'a BTreeSet<PalletKind>, &'a str)>,
) {
    let _ = ctx;
    out.extend([
        (
            "EVADE-RES-SEQUESTER-DDL-001",
            "code/tools/wetlab_hardware/run_evening_station.py",
            "SCHEMA = \"CREATE TABLE cognitive_battery_pvt (id TEXT PRIMARY KEY);\"\n",
            ctx.res_pallets,
            "RES-SEQUESTER-DDL-001",
        ),
        (
            "EVADE-RES-CAUSAL-DSP-003",
            "code/tools/wetlab_hardware/muse_lsl_vault_bridge.py",
            "def tddr_motion_correct(sig, fs=64.0):\n    low = filtfilt(fb, fa, sig)\n",
            ctx.res_pallets,
            "RES-CAUSAL-DSP-003",
        ),
        (
            "EVADE-SEC-EDGE-HEALTH-002",
            "code/empirical/genomics_panel/ephemeral_compute/cloudflare-standby/genomics-standby-worker.js",
            "const ALLOWED_GET_PATHS = new Set([\"/\", \"/healthz\"]);\n",
            ctx.res_pallets,
            "SEC-EDGE-HEALTH-002",
        ),
        (
            "EVADE-FS-ATOMIC-008",
            "code/empirical/genomics_panel/ephemeral_compute/docas-genomics-promoter/src/bootstrap.rs",
            "pub fn w() { let f = OpenOptions::new().create(true).write(true).open(\"x\"); }\n",
            ctx.res_pallets,
            "FS-ATOMIC-008",
        ),
        (
            "EVADE-SEC-MANIFEST-BIJ-002",
            "code/rust_trust_suite/src/manifest.rs",
            "pub fn verify_manifest_file(r: &Path) -> Result<usize, String> { let _ = (\"ParentDir\", \"meta.bytes\"); Ok(1) }\n",
            ctx.res_pallets,
            "SEC-MANIFEST-BIJ-002",
        ),
        (
            "EVADE-K8S-SVC-SELECTOR-001",
            "infra/k8s/05-core-beta.yaml",
            "apiVersion: v1\nkind: Service\nmetadata:\n  name: sqld-beta\nspec:\n  ports:\n    - port: 8080\n",
            ctx.srv_pallets,
            "K8S-SVC-SELECTOR-001",
        ),
        (
            "EVADE-BND-BETA-ISOLATION-002",
            "infra/k8s/02-network-policies.yaml",
            "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: restrict-lan-egress\nspec:\n  podSelector:\n    matchExpressions:\n      - key: app\n        operator: NotIn\n        values:\n          - freshcredit-beta-api\n",
            ctx.srv_pallets,
            "BND-BETA-ISOLATION-002",
        ),
        (
            "EVADE-AGENT-HOOK-FAILCLOSED-001",
            "src/hooks.rs",
            "pub struct PreToolUseInput { pub tool_name: String, pub parameters: BTreeMap<String, String> }\n",
            ctx.core_pallets,
            "AGENT-HOOK-FAILCLOSED-001",
        ),
        (
            "EVADE-CLEAN-SEP-5REPO-002",
            "crates/sim-core/src/agent-loop.rs",
            "pub fn run() {}\n",
            ctx.core_pallets,
            "CLEAN-SEP-5REPO-002",
        ),
        (
            "EVADE-AGENT-HOST-SEP-001",
            "crates/agent-service/src/main.rs",
            "pub fn host_exec() { let _ = std::process::Command::new(\"systemctl\"); }\n",
            ctx.core_pallets,
            "AGENT-HOST-SEP-001",
        ),
        (
            "EVADE-AGENT-SECRETARY-ISOLATION-001",
            "crates/agent-roles/src/secretary.rs",
            "pub struct Sec { ring: EntityKeyring }\n",
            ctx.core_pallets,
            "AGENT-SECRETARY-ISOLATION-001",
        ),
        (
            "EVADE-SOCIAL-HITL-001",
            "crates/agent-roles/src/lead.rs",
            "pub async fn execute_approved_outbox_job() { let _ = has_published_xyz_post(\"x\"); }\n",
            ctx.core_pallets,
            "SOCIAL-HITL-001",
        ),
        (
            "EVADE-ENTITY-CASCADE-DAG-001",
            "crates/agent-roles/src/lead.rs",
            "pub async fn execute_approved_outbox_job(status: DraftStatus) { let _ = DraftStatus::Approved; }\n",
            ctx.core_pallets,
            "ENTITY-CASCADE-DAG-001",
        ),
        (
            "EVADE-AI-CLAIM-GROUND-001",
            "crates/agent-core/src/verifier.rs",
            "pub fn verify() { let _ = upstream_xyz_url; }\n",
            ctx.core_pallets,
            "AI-CLAIM-GROUND-001",
        ),
        (
            "EVADE-MEDIA-PROMPT-LOCK-001",
            "crates/agent-media/src/lib.rs",
            "pub fn render() {}\n",
            ctx.core_pallets,
            "MEDIA-PROMPT-LOCK-001",
        ),
        (
            "EVADE-SEC-SOCIAL-AUTH-001",
            "crates/agent-core/src/crypto.rs",
            "pub fn check(a: &str, b: &str) -> bool { a == b }\n",
            ctx.core_pallets,
            "SEC-SOCIAL-AUTH-001",
        ),
        (
            "EVADE-AUTORESEARCH-CONTENT-BANDIT-001",
            "crates/agent-core/src/outbox.rs",
            "pub fn record_bandit_observation() {}\n",
            ctx.core_pallets,
            "AUTORESEARCH-CONTENT-BANDIT-001",
        ),
        (
            "EVADE-CLEAN-SEP-6REPO-001",
            "crates/agent-service/src/main.rs",
            "pub fn ping() {}\n",
            ctx.res_pallets,
            "CLEAN-SEP-6REPO-001",
        ),
        (
            "EVADE-SEC-WEBHOOK-AUTH-UNIVERSAL-001",
            "relocated/svc/http_entry.rs",
            "fn build() { Router::new().route(\"/webhooks/forms/:e\", post(webhook_forms)); }\nasync fn webhook_forms() { if let Ok(expected) = std::env::var(\"FORMS_WEBHOOK_SECRET\") {} }\n",
            ctx.core_pallets,
            "SEC-WEBHOOK-AUTH-UNIVERSAL-001",
        ),
        (
            "EVADE-ENTITY-CASCADE-DAG-002",
            "relocated/orchestrator/cascade.rs",
            "pub async fn execute_approved_outbox_job() { match e { EntitySlug::FreshcreditOrg => { if let Some(upstream_slug) = p[\"upstream_xyz_slug\"].as_str() {} } } }\n",
            ctx.core_pallets,
            "ENTITY-CASCADE-DAG-002",
        ),
        (
            "EVADE-AI-CLAIM-GROUND-002",
            "relocated/grounder.rs",
            "pub fn g() { attested_numbers.insert(meta[\"bytes\"].to_string()); }\n",
            ctx.core_pallets,
            "AI-CLAIM-GROUND-002",
        ),
        (
            "EVADE-AGENT-MEDIA-SSRF-001",
            "relocated/social_ig.rs",
            "pub async fn publish_instagram_single_image() { let _ = (ig_user_id, image_url); }\n",
            ctx.core_pallets,
            "AGENT-MEDIA-SSRF-001",
        ),
        (
            "EVADE-SEC-IPC-SOCKET-001",
            "relocated/shim/ext.js",
            "const server = net.createServer(); server.listen(sockPath);\n",
            ctx.core_pallets,
            "SEC-IPC-SOCKET-001",
        ),
        (
            "EVADE-SQLITE-BUSY-002",
            "crates/agent-core/src/db_open.rs",
            "pub fn open_db() { let _ = Connection::open(\"a.db\"); }\n",
            ctx.core_pallets,
            "SQLITE-BUSY-002",
        ),
        (
            "EVADE-K8S-PV-PATH-001",
            "infra/k8s/custom_pv.yaml",
            "apiVersion: v1\nkind: PersistentVolume\nmetadata:\n  name: pv-sovereign-agent-data\nspec:\n  hostPath:\n    path: /var/lib/docker/volumes/a\n",
            ctx.srv_pallets,
            "K8S-PV-PATH-001",
        ),
    ]);
}

fn collect_boundary_probes_batch_10<'a>(
    ctx: &BoundaryProbeCtx<'a>,
    out: &mut Vec<(&'a str, &'a str, &'a str, &'a BTreeSet<PalletKind>, &'a str)>,
) {
    let _ = ctx;
    out.extend([
        (
            "EVADE-K8S-STATEFUL-RWO-001",
            "infra/k8s/agent_deploy.yaml",
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: sovereign-agent\nspec:\n  strategy:\n    type: RollingUpdate\n",
            ctx.srv_pallets,
            "K8S-STATEFUL-RWO-001",
        ),
        (
            "EVADE-BND-ENT-011",
            "infra/k8s/entity_web.yaml",
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: freshcredit-website-org\nspec:\n  template:\n    spec:\n      containers:\n        - env:\n            - name: SOVEREIGN_AGENT_FEED_URL\n              value: \"https://webhooks.freshcredit.com\"\n",
            ctx.srv_pallets,
            "BND-ENT-011",
        ),
        (
            "EVADE-STAT-GROUP-CV-001",
            "code/sim/cv_relocated.py",
            "def eval_cv(df):\n    groups = df['agent_id']\n    return cross_val_score(clf, X, y, cv=5)\n",
            ctx.res_pallets,
            "STAT-GROUP-CV-001",
        ),
        (
            "EVADE-SRV-AGENT-BOUNDARY-001",
            "crates/shigaki-srv/src/ai_gsd.rs",
            "fn run_mail_radar() {}\nfn run_crm_dedup() {}\n",
            ctx.srv_pallets,
            "SRV-AGENT-BOUNDARY-001",
        ),
        (
            "EVADE-MEET-NONROOT-ISOLATION-001",
            "infra/systemd/sovereign-meet-transcriber.service",
            "[Service]\nUser=root\nCapabilityBoundingSet=CAP_DAC_OVERRIDE\n",
            ctx.srv_pallets,
            "MEET-NONROOT-ISOLATION-001",
        ),
        (
            "EVADE-GPU-THERMAL-SAVEPOINT-001",
            "crates/shigaki-srv/src/gpu_governor.rs",
            "pub fn run() {}\n",
            ctx.srv_pallets,
            "GPU-THERMAL-SAVEPOINT-001",
        ),
        (
            "EVADE-REPO-CONSOLIDATION-001",
            "crates/eventmanager-agent/legacy.py",
            "import requests\n",
            ctx.core_pallets,
            "REPO-CONSOLIDATION-001",
        ),
        (
            "EVADE-SEC-PLAYWRIGHT-COOKIE-001",
            "src/auth.ts",
            "const f = 'auth/instagram_auth.json';\n",
            ctx.core_pallets,
            "SEC-PLAYWRIGHT-COOKIE-001",
        ),
        (
            "EVADE-WEB-FORM-CRM-ISOLATION-001",
            Box::leak(
                ["apps/", "product/website/freshcredit-org/cloudbuild.yaml"]
                    .concat()
                    .into_boxed_str(),
            ),
            "_TWENTY_CRM_API_URL: 'https://crm.freshcredit.com/graphql'\n",
            ctx.core_pallets,
            "WEB-FORM-CRM-ISOLATION-001",
        ),
        (
            "EVADE-LEGAL-DOCUMENSO-PARITY-001",
            Box::leak(
                [
                    "apps/",
                    "product/website/freshcredit-com/app/[locale]/agreements/agreements-content.tsx",
                ]
                .concat()
                .into_boxed_str(),
            ),
            "<a href=\"#\">Sign</a>\n",
            ctx.core_pallets,
            "LEGAL-DOCUMENSO-PARITY-001",
        ),
        (
            "EVADE-AGENT-CHECKPOINT-DURABILITY-001",
            "crates/agent-harness/src/lib.rs",
            "pub fn run() {}\n",
            ctx.core_pallets,
            "AGENT-CHECKPOINT-DURABILITY-001",
        ),
        (
            "EVADE-AI-EXTERNAL-SANITIZE-001",
            "crates/agent-roles/src/dom.rs",
            "const API: &str = \"https://generativelanguage.googleapis.com/v1\";\n",
            ctx.core_pallets,
            "AI-EXTERNAL-SANITIZE-001",
        ),
        (
            "EVADE-SOCIAL-RATE-GOVERNOR-001",
            "crates/socialmedia-agent/src/lib.rs",
            "pub fn run() {}\n",
            ctx.core_pallets,
            "SOCIAL-RATE-GOVERNOR-001",
        ),
        (
            "EVADE-SRV-CNI-VAP-001",
            "infra/k8s/02-network-policies.yaml",
            "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: protect-sovereign-agent\nspec:\n  egress:\n    - to:\n        - ipBlock:\n            cidr: 10.42.0.0/16\n",
            ctx.srv_pallets,
            "SRV-CNI-VAP-TOTALITY-001",
        ),
        (
            "EVADE-SRV-UPS-SYMMETRY-001",
            "crates/shigaki-srv/src/timers/ups.rs",
            "pub fn run_ups_metrics() -> bool { if is_on_battery(&v) { true } else { false } }\n",
            ctx.srv_pallets,
            "SRV-UPS-PSI-SYMMETRY-001",
        ),
        (
            "EVADE-SRV-SYSTEMD-COND-001",
            "infra/systemd/sovereign-sd.service",
            "[Service]\nReadOnlyPaths=/srv/samsung_raid0/ai/sd-models\n",
            ctx.srv_pallets,
            "SRV-SYSTEMD-COND-001",
        ),
        (
            "EVADE-SRV-PROMOTER-RPO-001",
            "crates/shigaki-gcp-promoter/src/cloud.rs",
            "pub async fn promote_provider_standby() { let _ = adapter.list_objects(crate::HOURLY_RPO_SQLD_PREFIX).await; }\n",
            ctx.srv_pallets,
            "SRV-PROMOTER-MULTICLOUD-RPO-001",
        ),
        (
            "EVADE-STAT-TOTAL-CMP-001",
            "crates/agent-core/src/bandit.rs",
            "pub fn f(v: &mut [(usize, f64)]) { v.sort_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal)); }\n",
            ctx.core_pallets,
            "STAT-TOTAL-CMP-001",
        ),
        (
            "EVADE-AUTO-NO-SHELL-002",
            "xtask/src/autoresearch.rs",
            "fn sh(c: &str) { let _ = Command::new(\"sh\").args([\"-c\", c]); }\n",
            ctx.core_pallets,
            "AUTO-EVAL-NO-SHELL-002",
        ),
        (
            "EVADE-SEC-WEBHOOK-PER-FN-001",
            "relocated/svc/multi_webhook.rs",
            "fn r() { Router::new().route(\"/webhooks/a\", post(webhook_a)).layer(DefaultBodyLimit::max(1024)); }\nasync fn webhook_a() { verify_forms_webhook(\"s\", \"1\", \"h\", b\"\", &g, 1); }\nasync fn webhook_b() { let _ = 1; }\n",
            ctx.core_pallets,
            "SEC-WEBHOOK-AUTH-UNIVERSAL-001",
        ),
        (
            "EVADE-ENTITY-JURISDICTION-WYOMING-001",
            "data/legal_templates/freshcredit-com/manifest.toml",
            "jurisdiction = \"Delaware C-Corporation\"\n",
            ctx.core_pallets,
            "ENTITY-JURISDICTION-WYOMING-001",
        ),
        (
            "EVADE-AGENT-EMAIL-READONLY-001",
            "crates/agent-roles/src/mail_audit.rs",
            "pub async fn scan() { let _ = \"A1 SELECT INBOX\"; }\n",
            ctx.core_pallets,
            "AGENT-EMAIL-ISOLATION-READONLY-001",
        ),
        (
            "EVADE-DOVECOT-MASTER-DOMAIN-ACL-001",
            "infra/mail/user-patches.sh",
            "passdb { driver = passwd-file }\n",
            ctx.srv_pallets,
            "DOVECOT-MASTER-DOMAIN-ACL-001",
        ),
        (
            "EVADE-GPU-SLOT-RENTAL-FAIRNESS-001",
            "crates/shigaki-srv/src/gpu_governor.rs",
            "pub fn run() { let max_delta_5m_c = 0.0; }\n",
            ctx.srv_pallets,
            "GPU-SLOT-RENTAL-FAIRNESS-001",
        ),
        (
            "EVADE-SABLIER-BLOCKING-WAKE-001",
            "infra/k8s/11-agent-service.yaml",
            "env:\n  - name: TWENTY_URL_ORG\n    value: \"https://crm.freshcredit.org\"\n",
            ctx.srv_pallets,
            "SABLIER-BLOCKING-WAKE-001",
        ),
    ]);
}

fn collect_boundary_probes_batch_11<'a>(
    ctx: &BoundaryProbeCtx<'a>,
    out: &mut Vec<(&'a str, &'a str, &'a str, &'a BTreeSet<PalletKind>, &'a str)>,
) {
    let _ = ctx;
    out.extend([
        (
            "EVADE-BANDIT-THOMPSON-EXPLORE-001",
            "crates/agent-core/src/bandit.rs",
            "pub fn score(a: f64, b: f64) -> f64 { a / (a + b) }\n",
            ctx.core_pallets,
            "BANDIT-THOMPSON-EXPLORE-001",
        ),
        (
            "EVADE-WEB-FORM-NOTE-TOTALITY-001",
            "apps/product/website/freshcredit-com/app/api/launch-signup/route.ts",
            "const crm = createTwentyCrmService(); const { monthlyVolume } = body;\n",
            ctx.core_pallets,
            "WEB-FORM-NOTE-TOTALITY-001",
        ),
        (
            "EVADE-SEC-REPLAY-NONCE-DURABLE-001",
            "crates/agent-core/src/crypto.rs",
            "pub fn verify_documenso_webhook() { replay.claim(\"documenso\", &now_unix.to_string(), &tag, now_unix); }\n",
            ctx.core_pallets,
            "SEC-REPLAY-NONCE-DURABLE-001",
        ),
        (
            "EVADE-GPU-BROKER-MANDATORY-001",
            "crates/agent-core/src/inference.rs",
            "pub struct HeavyInferenceLease;\n",
            ctx.core_pallets,
            "GPU-BROKER-MANDATORY-001",
        ),
        (
            "EVADE-GPU-SFQ-WORK-CONSERVING-001",
            "crates/shigaki-srv/src/gpu_governor.rs",
            "pub fn try_rent_slot() { let m = self.ledger.values().min(); }\n",
            ctx.srv_pallets,
            "GPU-SFQ-WORK-CONSERVING-001",
        ),
        (
            "EVADE-GPU-TRANSCRIBER-BROKER-001",
            "infra/systemd/sovereign-meet-transcriber.service",
            "[Unit]\nAfter=sovereign-llama.service\n",
            ctx.srv_pallets,
            "GPU-TRANSCRIBER-BROKER-001",
        ),
        (
            "EVADE-IMAP-PROTOCOL-SAFETY-001",
            "crates/agent-roles/src/mail_audit.rs",
            "pub async fn scan() { let _ = \"UID SEARCH ALL\"; }\n",
            ctx.core_pallets,
            "IMAP-PROTOCOL-SAFETY-001",
        ),
        (
            "EVADE-BANDIT-CLOSED-LOOP-001",
            "crates/agent-service/src/scheduler.rs",
            "pub fn s() { arms.iter().map(|(_, a, b, _, _)| (SocialFormat::News, *a, *b)); }\n",
            ctx.core_pallets,
            "BANDIT-CLOSED-LOOP-001",
        ),
        (
            "EVADE-CLEAN-SEP-PKG-COLLISION-001",
            "crates/agent-service/Cargo.toml",
            "[package]\nname = \"agent-service\"\n",
            ctx.core_pallets,
            "CLEAN-SEP-PKG-COLLISION-001",
        ),
        (
            "EVADE-SH-HEREDOC-BARE-CONF-001",
            "infra/mail/user-patches.sh",
            "set -euo pipefail\nauth_master_user_separator = *\n",
            ctx.srv_pallets,
            "SH-HEREDOC-BARE-CONF-001",
        ),
        (
            "EVADE-DOVECOT24-MASTER-JAIL-001",
            "infra/mail/user-patches.sh",
            "cat <<'EOF' > /etc/dovecot/local.conf\nplugin {\n  acl = vfile:/etc/dovecot/dovecot-acl\n}\npasswd_file_path = /etc/dovecot/master-by-domain/%{user | domain}/passwd\nEOF\n",
            ctx.srv_pallets,
            "DOVECOT-MASTER-DOMAIN-ACL-001",
        ),
        (
            "EVADE-SRV-DEPLOY-CGROUP-CRI-001",
            "crates/shigaki-srv/src/ops/agent_deploy.rs",
            "pub fn run_agent_deploy() { let _ = Command::new(\"cargo\").args([\"build\", \"--release\"]); }\n",
            ctx.srv_pallets,
            "SRV-DEPLOY-CGROUP-CRI-001",
        ),
        (
            "EVADE-SRV-GOV-BOUNDED-HOST-001",
            "crates/shigaki-srv/src/gpu_governor.rs",
            "pub async fn run() { let _ = TcpListener::bind(\"127.0.0.1:8097\").await; }\n",
            ctx.srv_pallets,
            "SRV-GOV-BOUNDED-001",
        ),
        (
            "EVADE-SRV-GOV-BOUNDED-AGENT-001",
            "crates/agent-harness/src/lib.rs",
            "impl GovernorClient { pub async fn request_sablier_wake_permit(&self) -> bool { if err { return true; } true } }\n",
            ctx.core_pallets,
            "SRV-GOV-BOUNDED-001",
        ),
        (
            "EVADE-PROTO-IMAP-BOUNDED-HONEST-001",
            "crates/agent-roles/src/mail_audit.rs",
            "fn imap_quote(s: &str) -> String { s.chars().filter(|c| *c != '\"' && *c != '\\\\').collect() }\nasync fn rd() { let _ = reader.read_line(&mut l).await; }\n",
            ctx.core_pallets,
            "PROTO-IMAP-BOUNDED-HONEST-001",
        ),
        (
            "EVADE-STAT-BANDIT-FINITE-001",
            "crates/agent-core/src/bandit.rs",
            "fn sample_gamma(a: f64) -> f64 { u.powf(1.0 / a) }\n",
            ctx.core_pallets,
            "STAT-BANDIT-FINITE-001",
        ),
        (
            "EVADE-BND-PROD-BETA-NETPOL-001",
            "infra/k8s/02-network-policies.yaml",
            "kind: NetworkPolicy\nmetadata:\n  name: protect-sovereign-agent\nspec:\n  egress:\n    - to:\n        - podSelector:\n            matchExpressions:\n              - values: [\"freshcredit-beta-api\"]\n",
            ctx.srv_pallets,
            "BND-PROD-BETA-NETPOL-001",
        ),
        (
            "EVADE-MIGRATION-ZERO-DEAD-RESIDUE-001",
            "crates/shigaki-srv/src/ai_gsd.rs",
            "pub fn decode_rfc2047(s: &str) -> String { s.into() }\n",
            ctx.srv_pallets,
            "MIGRATION-ZERO-DEAD-RESIDUE-001",
        ),
        (
            "EVADE-SRV-GOV-WIRE-HEADER-002",
            "transcriber-rs/src/main.rs",
            "async fn rent(c: &reqwest::Client) { let _ = c.post(\"http://127.0.0.1:8097/v1/gpu/rent\").bearer_auth(\"tok\").send().await; }\n",
            ctx.core_pallets,
            "SRV-GOV-WIRE-HEADER-002",
        ),
        (
            "EVADE-OUTBOX-DOCUMENSO-BYPASS-DAG-001",
            "crates/agent-roles/src/lead.rs",
            "pub async fn execute_approved_outbox_job() { if !store.has_published_xyz_post(\"x\") { return Err(\"x\".into()); } if job.kind == \"DOCUMENSO_SYNC\" {} }\n",
            ctx.core_pallets,
            "OUTBOX-DOCUMENSO-BYPASS-DAG-001",
        ),
        (
            "EVADE-TRAEFIK-MEDIA-HASH-REGEX-001",
            "infra/k8s/dynamic-k8s.yml",
            "  routers:\n    sovereign-agent-media-fc-com-http:\n      rule: \"Host(`freshcredit.com`) && PathPrefix(`/media/`)\"\n",
            ctx.srv_pallets,
            "TRAEFIK-MEDIA-HASH-REGEX-001",
        ),
        (
            "EVADE-BANDIT-SNIPS-CONSERVATION-002",
            "crates/agent-core/src/outbox.rs",
            "impl OutboxStore { pub fn resolve_pending_bandit_decisions(&self) { let _ = \"UPDATE bandit_decisions SET resolved=1, outcome=?3\"; } }\n",
            ctx.core_pallets,
            "BANDIT-SNIPS-CONSERVATION-002",
        ),
        (
            "EVADE-STAT-NESTED-INNER-SCALE-001",
            "code/empirical/credit_panel/validate_master_law_credit_panel.py",
            "for fold_i, (tr_idx, va_idx) in enumerate(skf.split(df, y)):\n    s_gtt_f = compute_fold_master_law_state(df, tr_idx, 0.1, 0.2)\n    for itr, iva in inner_skf.split(tr_idx, y[tr_idx]):\n        mg.fit(X_gtt_f[tr_idx[itr]], y[tr_idx[itr]])\n    cal_g = LogisticRegression()\n",
            ctx.res_pallets,
            "STAT-NESTED-INNER-SCALE-001",
        ),
        (
            "EVADE-R29-ENTITY-CELL-CROSS-KEYRING",
            "relocated/svc/entity_cell.rs",
            "pub fn open() { let _ = EntityKeyring::from_env(); }\n",
            ctx.core_pallets,
            "AGENT-ENTITY-CELL-ISOLATION-001",
        ),
        (
            "EVADE-R29-SUPPORT-OUTBOUND-MIX",
            "relocated/roles/support.rs",
            "pub async fn triage() { let _ = send_entity_email_with_cap(); }\n",
            ctx.core_pallets,
            "AGENT-SUPPORT-LEAD-INBOUND-OUTBOUND-001",
        ),
    ]);
}

fn collect_boundary_probes_batch_12<'a>(
    ctx: &BoundaryProbeCtx<'a>,
    out: &mut Vec<(&'a str, &'a str, &'a str, &'a BTreeSet<PalletKind>, &'a str)>,
) {
    let _ = ctx;
    out.extend([
        (
            "EVADE-R29-LEAD-INBOUND-MIX",
            "relocated/roles/crm_hygiene.rs",
            "pub async fn sweep() { let _ = audit_entity_mailboxes_imap(); }\n",
            ctx.core_pallets,
            "AGENT-SUPPORT-LEAD-INBOUND-OUTBOUND-001",
        ),
        (
            "EVADE-R29-SECRETARY-BYPASS-TUNNEL",
            "relocated/roles/billing.rs",
            "pub async fn notify() { let _ = \"https://api.twilio.com/2010-04-01/Accounts/AC1/Messages.json\"; }\n",
            ctx.core_pallets,
            "AGENT-SECRETARY-SOLE-HUMAN-TUNNEL-001",
        ),
        (
            "EVADE-R29-SECRETARY-EMAIL-SPOOF",
            "relocated/roles/secretary_tunnel.rs",
            "pub async fn process_secretary_inbound_email_if_authorized() { let _ = roster.authorize_email(from); }\n",
            ctx.core_pallets,
            "SEC-SECRETARY-EMAIL-DMARC-RBAC-001",
        ),
        (
            "EVADE-R29-TWILIO-HMAC-BYPASS",
            "relocated/svc/lib.rs",
            "async fn webhook_twilio_sms() { let _ = cell.roster.authorize_phone(from); }\n",
            ctx.core_pallets,
            "SEC-TWILIO-WEBHOOK-HMAC-REPLAY-001",
        ),
        (
            "EVADE-R29-CRM-DEDUP-NO-DOMAIN-VETO",
            "relocated/roles/crm_hygiene.rs",
            "fn collect_bucket_dups(a: &str, b: &str) -> bool { a == b }\n",
            ctx.core_pallets,
            "CRM-DEDUP-DOMAIN-VETO-AND-CURSOR-001",
        ),
        (
            "EVADE-R29-USPTO-DEAD-HOST",
            "relocated/mcp/research_gov.rs",
            "const URL: &str = \"https://search.patentsview.org/api/v1/patent\";\n",
            ctx.core_pallets,
            "USPTO-ODP-ENDPOINT-LIVE-001",
        ),
        (
            "EVADE-R29-KV-PREFIX-SHORT",
            "relocated/core/inference.rs",
            "pub const CANONICAL_KV_SYSTEM_PREAMBLE: &str = \"short preamble\";\n",
            ctx.core_pallets,
            "LLM-KV-PREFIX-THRESHOLD-001",
        ),
        (
            "EVADE-ROUND46-GH-DEAD-WEBHOOK",
            "relocated/agent-service/src/lib.rs",
            "async fn webhook_github() { let _ = report_tx.try_send(env); }\n",
            ctx.core_pallets,
            "RESEARCH-DIFF-TO-CAMPAIGN-CASCADE-001",
        ),
        (
            "EVADE-ROUND46-SOCIAL-NO-TARGET-URL",
            "relocated/agent-roles/src/lead.rs",
            "pub async fn stage_campaign_in_twenty_crm() { client.post(\"/rest/socialPosts\"); }\n",
            ctx.core_pallets,
            "SOCIAL-FUNNEL-LINK-AND-PLATFORM-PARITY-001",
        ),
        (
            "EVADE-ROUND46-BANDIT-CONSUMED-UIDS",
            "relocated/agent-core/src/outbox.rs",
            "pub fn resolve_pending_bandit_decisions() { let mut consumed_uids = vec![]; }\n",
            ctx.core_pallets,
            "BANDIT-SIMPLEX-AND-BATCH-CONSERVATION-001",
        ),
        (
            "EVADE-ROUND46-APOLLO-NO-POLL-ONLY",
            "relocated/agent-mcp/src/crm_analytics.rs",
            "async fn enrich_flagged_twenty_person() { match_body[\"reveal_phone_number\"] = json!(true); }\n",
            ctx.core_pallets,
            "APOLLO-POLL-AND-CONTACT-PERSIST-001",
        ),
        (
            "EVADE-ROUND46-SIEVEC-MASKED",
            "infra/mail/user-patches.sh",
            "sievec /usr/lib/dovecot/sieve-global/before/10-garbage-to-trash.sieve || true\n",
            ctx.srv_pallets,
            "EDGE-APOLLO-SINGLE-DOOR-PARITY-001",
        ),
        (
            "EVADE-ROUND47-HTTP-CLIENT-NEW",
            "crates/agent-roles/src/crm_hygiene.rs",
            "pub fn poll() { let _c = reqwest::Client::new(); }\n",
            ctx.core_pallets,
            "HTTP-NO-UNBOUNDED-CLIENT-NEW-001",
        ),
        (
            "EVADE-ROUND47-IPV6-COMPAT-BYPASS",
            "relocated/agent-core/src/inference.rs",
            "pub fn is_safe_public_https_url(u: &str) -> bool { seg[4] == 0xffff }\n",
            ctx.core_pallets,
            "SSRF-CROSS-REPO-IPV6-COMPAT-AND-FQDN-003",
        ),
        (
            "EVADE-ROUND47-OAUTH-NO-CACHE",
            "relocated/agent-roles/src/social_publish.rs",
            "async fn publish_bluesky() { client.post(\"x/createSession\"); }\n",
            ctx.core_pallets,
            "OAUTH-SESSION-CACHE-REUSE-001",
        ),
        (
            "EVADE-ROUND47-BANDIT-OVERRIDE",
            "relocated/agent-service/src/scheduler.rs",
            "fn record_interventional_bandit_decision() { let _ = payload[\"logged_propensity\"]; }\n",
            ctx.core_pallets,
            "BANDIT-IGNORABILITY-AND-MIXED-SIMPLEX-001",
        ),
        (
            "EVADE-ROUND47-CASCADE-NO-BLOG-GATE",
            "relocated/agent-roles/src/lead.rs",
            "pub async fn execute_approved_outbox_job_with_oracle() { let _ = payload[\"campaign_slug\"]; }\n",
            ctx.core_pallets,
            "CASCADE-SOCIAL-UPSTREAM-AND-BLOG-GATE-001",
        ),
        (
            "EVADE-ROUND47-PUBMED-SIM-TITLE",
            "relocated/agent-roles/src/research_cascade.rs",
            "pub async fn fetch_relevant_news_anchor() { ExternalContextAnchor { source: \"PubMed\".to_string(), title: sanitize_untrusted_text(&sim.title, 120), url: u }; }\n",
            ctx.core_pallets,
            "RESEARCH-ESUMMARY-TITLE-AND-HEX64-SHA-001",
        ),
        (
            "EVADE-ROUND47-WEB-BLOCKS-DROP",
            "zaplit-com/lib/blog-posts.ts",
            "function blocksJsonToMarkdown(raw: unknown) { return ''; }\n",
            ctx.core_pallets,
            "WEB-BLOCKS-RICH-RENDER-AND-VERCEL-GATE-001",
        ),
        (
            "EVADE-ROUND48-SMTP-UNBOUNDED-READLINE",
            "relocated/agent-roles/src/secretary_tunnel.rs",
            "async fn smtp_expect_code<S>(rdr: &mut BufReader<S>, want: &str) { let _ = rdr.read_line(&mut line).await; }\n",
            ctx.core_pallets,
            "SMTP-BOUNDED-LINE-AND-RFC5322-HDRS-001",
        ),
        (
            "EVADE-ROUND48-APOLLO-QUERY-SECRET",
            "relocated/agent-service/src/lib.rs",
            "async fn webhook_apollo_phone_inner() { let tok = q.get(\"token\").unwrap_or_else(|| hdr_str(&headers, \"x-apollo-webhook-token\")); }\n",
            ctx.core_pallets,
            "WEBHOOK-NO-QUERY-SECRET-TOKEN-001",
        ),
        (
            "EVADE-ROUND48-OAUTH-STALE-ROTATION",
            "relocated/agent-core/src/entity_cell_crypto.rs",
            "impl SingleEntityKeyring { pub fn insert_secret(&mut self, slot: &str, val: String) { self.secrets.insert(slot.into(), Zeroizing::new(val)); } }\n",
            ctx.core_pallets,
            "OAUTH-ROTATION-INVALIDATE-CACHE-001",
        ),
        (
            "EVADE-ROUND48-STRIPE-NAIVE-MRR",
            "relocated/agent-mcp/src/billing_security.rs",
            "pub async fn fetch_stripe_summary() { let amt = item[\"plan\"][\"amount\"].as_i64().unwrap_or(0); }\n",
            ctx.core_pallets,
            "STRIPE-SUB-QTY-INTERVAL-AND-PARTIAL-REFUND-001",
        ),
        (
            "EVADE-ROUND48-SUPPORT-PLUS-EMAIL",
            "relocated/agent-roles/src/support.rs",
            "pub async fn persist_form_to_twenty_crm() { let f = format!(\"{crm_url}/rest/people?filter=emails.primaryEmail%5Beq%5D%3A{email_norm}\"); }\n",
            ctx.core_pallets,
            "CRM-EMAIL-DEDUPE-PERCENT-ENCODE-001",
        ),
        (
            "EVADE-ROUND48-EDGE-ARRAYBUFFER-OOM",
            "relocated/infra/cloudflare/failover-worker.js",
            "async function bufferWebhookToDo(bufSource, origRequest, url) { const buf = new Uint8Array(await bufSource.arrayBuffer()); }\n",
            ctx.srv_pallets,
            "EDGE-BUFFER-BOUNDED-STREAM-AND-QUERY-STRIP-001",
        ),
    ]);
}

fn collect_boundary_probes_batch_13<'a>(
    ctx: &BoundaryProbeCtx<'a>,
    out: &mut Vec<(&'a str, &'a str, &'a str, &'a BTreeSet<PalletKind>, &'a str)>,
) {
    let _ = ctx;
    out.extend([
        (
            "EVADE-ROUND48-NEXT-PROD-UNSAFE-EVAL",
            "tisming/next.config.mjs",
            "const nextConfig = { output: 'standalone', async headers() { return [{ headers: [{ key: 'Content-Security-Policy', value: \"script-src 'self' 'unsafe-eval'\" }] }]; } };\n",
            ctx.core_pallets,
            "WEB-CSP-NO-PROD-UNSAFE-EVAL-AND-DEAD-N8N-001",
        ),
        (
            "EVADE-ROUND49-VERIFIER-MARKDOWN-BYPASS",
            "relocated/agent-core/src/verifier.rs",
            "fn strip_stat_edges(s: &str) -> &str { s.trim_matches(|c: char| matches!(c, '(' | ')')) }\n",
            ctx.core_pallets,
            "AI-CLAIM-MARKDOWN-AND-501C3-URL-TOCTOU-001",
        ),
        (
            "EVADE-ROUND49-SOCIAL-TARGET-URL-BYPASS",
            "relocated/agent-roles/src/lead.rs",
            "pub async fn execute_approved_outbox_job_with_oracle() { let social_ctas = vec![]; verify_publish_time_guards(e, \"SOCIAL\", copy_text, &social_ctas)?; }\n",
            ctx.core_pallets,
            "AI-CLAIM-MARKDOWN-AND-501C3-URL-TOCTOU-001",
        ),
        (
            "EVADE-ROUND49-CAMPAIGN-DUP-POST",
            "relocated/agent-roles/src/lead.rs",
            "pub async fn stage_campaign_in_twenty_crm() { let _ = client.post(format!(\"{xyz_url}/rest/contentCampaigns\")).send().await; }\n",
            ctx.core_pallets,
            "CASCADE-CAMPAIGN-CRM-IDEMPOTENT-001",
        ),
        (
            "EVADE-ROUND49-ZAPLIT-ORG-CORS-BLEED",
            "zaplit-org/middleware.ts",
            "const allowedOrigins = [\"https://zaplit.com\", \"https://zaplit-org.vercel.app\", \"http://localhost:3000\"];\n",
            ctx.core_pallets,
            "WEB-CORS-DOMAIN-ISOLATION-AND-VARY-001",
        ),
        (
            "EVADE-ROUND49-CLOUDBUILD-SUBDIR-CTX",
            "zaplit-com/cloudbuild.yaml",
            "steps:\n  - name: 'gcr.io/cloud-builders/docker'\n    args:\n      - 'build'\n      - './zaplit-com'\n",
            ctx.core_pallets,
            "DOCKER-MONOREPO-CONTEXT-PARITY-001",
        ),
        (
            "EVADE-ROUND49-VITEST-JSDOM-HANG",
            "zaplit-com/vitest.config.ts",
            "export default defineConfig({ test: { environment: 'jsdom' } })\n",
            ctx.core_pallets,
            "WEB-VITEST-SCRIPT-AND-ENV-PARITY-001",
        ),
        (
            "EVADE-ROUND49-RECONCILER-TIER-DROP",
            "relocated/ais-core/src/reconciler.rs",
            "pub fn classify_rule_tier(rule_code: &str) -> RulePriorityTier { RulePriorityTier::ErgonomicConvenience }\n",
            ctx.core_pallets,
            "AIS-RECONCILER-TIER-TOTALITY-001",
        ),
        (
            "EVADE-ROUND50-BSKY-STALE-OAUTH",
            "relocated/agent-roles/src/social_publish.rs",
            "async fn publish_bluesky() { client.post(\"/xrpc/com.atproto.repo.createRecord\"); }\n",
            ctx.core_pallets,
            "OAUTH-REVOCATION-INVALIDATE-AND-REFRESH-002",
        ),
        (
            "EVADE-ROUND50-IG-NO-SSRF-CHECK",
            "relocated/agent-roles/src/social_publish.rs",
            "async fn publish_instagram_single_image() { let u = payload[\"media_url\"].as_str().filter(|s| s.starts_with(\"https://\")); }\n",
            ctx.core_pallets,
            "SOCIAL-IG-SSRF-AND-X-TCO-LEN-001",
        ),
        (
            "EVADE-ROUND50-HEALTH-HEAP-LEAK",
            "zaplit-com/app/api/health/route.ts",
            "export async function GET() { return NextResponse.json({ mem: process.memoryUsage() }); }\n",
            ctx.core_pallets,
            "WEB-HEALTH-NO-HEAP-OR-ENV-LEAK-001",
        ),
        (
            "EVADE-ROUND50-BLOG-ANY-AND-LINT",
            "zaplit-com/lib/blog-posts.ts",
            "function blocksJsonToMarkdown(raw: any[]) { return ''; }\n",
            ctx.core_pallets,
            "WEB-ESLINT-NO-EXPLICIT-ANY-AND-VALID-SCRIPTS-001",
        ),
        (
            "EVADE-ROUND50-DEDUP-NO-OUTER-MASK",
            "crates/ais-core/src/dedup.rs",
            "pub fn scan_workspace_semantic_duplicates() { let _ = count_rust_syntax_braces(curr_line, &mut lex); }\n",
            ctx.core_pallets,
            "AIS-DEDUP-OUTER-LEX-STATE-001",
        ),
        (
            "EVADE-ROUND51-BANDIT-SPLIT-PRNG",
            "relocated/agent-core/src/bandit.rs",
            "pub fn select_arm_thompson_with_simplex() { let chosen_idx = if explore_u < EPSILON_EXPLORE { 0 } else { 1 }; }\n",
            ctx.core_pallets,
            "STAT-BANDIT-SIMPLEX-INVERSE-CDF-001",
        ),
        (
            "EVADE-ROUND51-TASK-DONE-BEFORE-CRM",
            "relocated/agent-roles/src/research_cascade.rs",
            "pub async fn process_research_campaign_backlog_and_tasks() { xyz_store.complete_entity_task(&t.task_id, \"DONE\", \"x\", \"y\", 1); stage_campaign_in_twenty_crm().await; }\n",
            ctx.core_pallets,
            "DDIA-TASK-ACK-AFTER-EFFECT-001",
        ),
        (
            "EVADE-ROUND51-HYDRATE-FAILOPEN-SHA",
            "crates/shigaki-gcp-promoter/src/bin/hydrate_sqld.rs",
            "async fn hydrate_standby() { if let Some(exp) = expected_sha { check(exp); } fs::rename(&tmp, &target_db); }\n",
            ctx.core_pallets,
            "SQLITE-HYDRATE-PREUNLINK-WAL-AND-FAILCLOSED-SHA-001",
        ),
        (
            "EVADE-ROUND51-REDIS-UNOFFSET-RETRY",
            "zaplit-com/lib/redis/rate-limiter.ts",
            "const s = `local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES'); return {0, oldest[2], count}`;",
            ctx.core_pallets,
            "WEB-RATE-LIMIT-RETRY-AFTER-AND-JSON-400-001",
        ),
        (
            "EVADE-ROUND51-MUTATION-NAIVE-LEX",
            "crates/ais-core/src/mutation.rs",
            "fn collect_inline_test_corpus(content: &str) -> String { let mut in_str = false; String::new() }\n",
            ctx.core_pallets,
            "ARCH-ZAPLIT-WORKSPACE-PARITY-AND-MUTATION-LEX-001",
        ),
        (
            "EVADE-ROUND53-REPORTS-DRAIN-DROP",
            "relocated/agent-service/src/lib.rs",
            "async fn get_entity_daily_reports() { let _ = rep.drain_and_format_digest(128).await; }\n",
            ctx.core_pallets,
            "SECRETARY-REPORT-READ-MUST-STAGE-CRM-001",
        ),
        (
            "EVADE-ROUND53-BANDIT-STAGGERED-PENDING",
            "relocated/agent-core/src/outbox.rs",
            "pub fn resolve_pending_bandit_decisions() { let windows: Vec<(i64, i64)> = pending.iter().map(|r| (r.4, r.4 + 86400)).collect(); let _ = k_overlap; }\n",
            ctx.core_pallets,
            "STAT-BANDIT-STAGGERED-OVERLAP-AND-SIMPLEX-STORE-001",
        ),
        (
            "EVADE-ROUND53-AGENT-ROLLOUT-UNCHECKED",
            "crates/shigaki-srv/src/ops/agent_deploy.rs",
            "pub fn run_agent_deploy() { let _ = Command::new(\"k3s\").args([\"kubectl\", \"rollout\", \"restart\"]).status(); }\n",
            ctx.core_pallets,
            "DOCKER-CONTEXT-IGNORE-AND-AGENT-ROLLOUT-STATUS-001",
        ),
        (
            "EVADE-ROUND53-MW-RAW-REQID-NO-FWD",
            "zaplit-com/middleware.ts",
            "function addRequestId(request: NextRequest) { const id = request.headers.get(\"x-request-id\") || crypto.randomUUID(); const res = NextResponse.next(); res.headers.set(\"x-request-id\", id); return res; }\n",
            ctx.core_pallets,
            "WEB-MIDDLEWARE-REQID-SANITIZE-AND-FORWARD-001",
        ),
        (
            "EVADE-ROUND53-DLQ-SQL-INTERP",
            "scripts-ts/src/dr/dlq-api.ts",
            "async fn getEntries() { const q = `ORDER BY ${orderBy} ${orderDirection} WHERE created_at > NOW() - INTERVAL '${hours} hours'`; }\n",
            ctx.core_pallets,
            "SQL-DLQ-IDENTIFIER-ALLOWLIST-AND-PARAM-INTERVAL-001",
        ),
        (
            "EVADE-ROUND53-RECONCILER-TIER-BLIND",
            "relocated/ais-core/src/reconciler.rs",
            "pub fn classify_rule_tier(rule_code: &str) -> RulePriorityTier { RulePriorityTier::ErgonomicConvenience }\n",
            ctx.core_pallets,
            "AIS-RECONCILER-SOURCE-TOTALITY-002",
        ),
        (
            "EVADE-ROUND56-FIXED-PERMS-WILDCARD-FMT",
            "relocated/agent-service/src/sweeps_ext.rs",
            "fn phipson_smyth_platform_pvals() { const PERMS: usize = 1999; let f = match s { \"Magnet\" => 1, _ => 0usize }; }\n",
            ctx.core_pallets,
            "STAT-BY-FDR-ADAPTIVE-PERM-AND-STRICT-FMT-001",
        ),
    ]);
}

fn collect_boundary_probes_batch_14<'a>(
    ctx: &BoundaryProbeCtx<'a>,
    out: &mut Vec<(&'a str, &'a str, &'a str, &'a BTreeSet<PalletKind>, &'a str)>,
) {
    let _ = ctx;
    out.extend([
        (
            "EVADE-ROUND56-OUTBOX-NO-ATTEMPT-INC",
            "relocated/agent-core/src/outbox.rs",
            "pub fn claim_due_jobs(&self) { let q = \"UPDATE publish_outbox SET status='Publishing', updated_at=?3 WHERE idempotency_key=?1\"; }\n",
            ctx.core_pallets,
            "DDIA-OUTBOX-PUBLISHING-ATTEMPTS-AND-CRM-RECONCILE-001",
        ),
        (
            "EVADE-ROUND56-CLOUDBUILD-SWALLOW-CI",
            "zaplit-com/cloudbuild.yaml",
            "steps:\n  - name: 'node:22-slim'\n    args: ['bash', '-c', 'pnpm lint:com || true']\n",
            ctx.core_pallets,
            "WEB-SHARED-FORM-SCHEMA-SSOT-AND-CI-GATE-001",
        ),
        (
            "EVADE-ROUND56-BLEED-BLIND-OUTBOX",
            "relocated/ais-core/src/coverage_bleed.rs",
            "pub fn scan_sql_select_bleed() { if !path_low.contains(\"adapters/src/db/\") && !path_low.contains(\"mcp/src/db/\") { continue; } }\n",
            ctx.core_pallets,
            "AIS-COVERAGE-BLEED-SELECT-AND-CATALOG-HYGIENE-001",
        ),
        (
            "EVADE-ROUND56-AST-NO-JS-LEXER",
            "relocated/ais-core/src/ast.rs",
            "pub fn strip_cfg_test_blocks(content: &str) -> String { String::new() }\n",
            ctx.core_pallets,
            "AIS-JS-TS-LEX-COMMENT-STRIP-PARITY-001",
        ),
        (
            "EVADE-ROUND57-AUTH-RESULTS-FALLTHROUGH",
            "relocated/agent-core/src/entity_cell_crypto.rs",
            "pub fn verify_trusted_auth_results() -> bool { if has_sasl || (has_dmarc && has_dkim_or_spf) { return true; } false }\n",
            ctx.core_pallets,
            "MAIL-RFC8601-AUTH-TOPMOST-AND-MAILFROM-001",
        ),
        (
            "EVADE-ROUND57-NAIVE-FENCE-STRIP",
            "relocated/agent-core/src/verifier.rs",
            "pub fn sanitize_untrusted_text(raw: &str, max_chars: usize) -> String { out.replace(\"<untrusted_input>\", \"\") }\n",
            ctx.core_pallets,
            "AI-PROMPT-FENCE-FIXPOINT-STRIP-001",
        ),
        (
            "EVADE-ROUND57-WEBHOOK-POST-NONCE-SPAWN",
            "relocated/agent-service/src/lib.rs",
            "async fn webhook_forms() { st.spawn_tracked_bg(async {}); }\n",
            ctx.core_pallets,
            "WEBHOOK-PRE-NONCE-PERMIT-AND-REPLAY-CAP-001",
        ),
        (
            "EVADE-ROUND57-BANDIT-STRICT-TIE-BIAS",
            "relocated/agent-core/src/bandit.rs",
            "pub fn compute_thompson_simplex() { if s > w_val { w_val = s; w_idx = idx; } }\n",
            ctx.core_pallets,
            "BANDIT-RESERVOIR-TIE-BREAK-SYMMETRY-001",
        ),
        (
            "EVADE-ROUND57-DLQ-AUTOCOMMIT-N8N",
            "zaplit/scripts-ts/src/dr/retry-processor.ts",
            "async function getPendingRetries() { return db.query(`SELECT id FROM form_submission_dlq FOR UPDATE SKIP LOCKED`); }\nconst u = process.env.N8N_WEBHOOK_URL;\n",
            ctx.core_pallets,
            "DR-DLQ-ATOMIC-CTE-AND-SOVEREIGN-HMAC-001",
        ),
    ]);
}

fn collect_boundary_probes_batch_15<'a>(
    ctx: &BoundaryProbeCtx<'a>,
    out: &mut Vec<(&'a str, &'a str, &'a str, &'a BTreeSet<PalletKind>, &'a str)>,
) {
    out.extend([
        (
            "EVADE-ROUND68-FL-STORE-NO-WAL",
            "crates/fl/store/src/checkpoints.rs",
            "impl FlStore { pub async fn prune_checkpoints(&self) -> Result<u64> { Ok(0) } }\n",
            ctx.fc_pallets,
            "FL-STORE-WAL-AND-DP-DECODER-001",
        ),
        (
            "EVADE-ROUND68-SCORES-HOSTED-UNGUARDED",
            "apps/product/engine/src/usecases/scores.rs",
            "pub fn compute(input: ComputeScoreInput) -> Result<ComputeScoreOutput> { validate_compute_input(&input) }\n",
            ctx.fc_pallets,
            "DP-STATELESS-SCORE-HOSTED-GUARD-001",
        ),
        (
            "EVADE-ROUND68-CRM-CF-RAW-FETCH",
            "apps/service/crm/cloud-functions/apollo-enricher/index.js",
            "async function twentyFetch(p) { return fetch(`https://crm.freshcredit.com${p}`); }\n",
            ctx.fc_pallets,
            "CRM-POLYGLOT-HTTP-JITSI-AND-GRAPHQL-001",
        ),
        (
            "EVADE-ROUND68-WEB-UNBOUNDED-LEAD",
            "apps/product/website/freshcredit-com/app/api/partner-application/route.ts",
            "export async function POST(req: NextRequest) { const b = await req.json(); return NextResponse.json({ ok: true }); }\n",
            ctx.fc_pallets,
            "WEB-BOUNDED-FORM-AND-FAILCLOSED-SINK-001",
        ),
        (
            "EVADE-ROUND70-PROM-NO-RELOAD-IN-SELF-DEPLOY",
            "relocated/r70/host_ops.rs",
            "pub fn run_self_deploy() { sync_live_systemd_and_traefik(Path::new(r)); }\n",
            ctx.srv_pallets,
            "SRV-K8S-PROM-LIFECYCLE-RELOAD-AND-RULE-VERIFY-001",
        ),
        (
            "EVADE-ROUND70-ONESHOT-POISON-STARTLIMIT",
            "relocated/r70/rpo-hourly-db.service",
            "[Unit]\nStartLimitIntervalSec=1800\nStartLimitBurst=2\n[Service]\nType=oneshot\n",
            ctx.srv_pallets,
            "SYSTEMD-ONESHOT-STARTLIMIT-WINDOW-001",
        ),
        (
            "EVADE-ROUND70-HOST-RETIRED-OLLAMA-BLIND",
            "crates/shigaki-srv/src/verify/security.rs",
            "fn check_live_repo_parity(errs: &mut Vec<String>) {}\n",
            ctx.srv_pallets,
            "SRV-HOST-NO-RETIRED-OLLAMA-OR-SH-BIN-001",
        ),
        (
            "EVADE-ROUND70-SECRET-DIR-HARDCODED-ONLY",
            "crates/shigaki-srv/src/verify/security.rs",
            "fn check_custody_secrets_and_ciphers(errs: &mut Vec<String>) {}\n",
            ctx.srv_pallets,
            "SRV-ETC-SECRET-DIR-DAC-ENUM-001",
        ),
        (
            "EVADE-ROUND70-PSI-FAILOPEN-FENCE-FLOCK",
            "relocated/r70/psi.rs",
            "fn apply_k8s_write_fence() { let _fence_lock = acquire_k8s_fence_lock(); }\n",
            ctx.srv_pallets,
            "SRV-PSI-FD-AND-FENCE-FLOCK-FAILCLOSED-001",
        ),
        (
            "EVADE-ROUND70-PROM-MISSING-SCRUB-ALERT",
            "relocated/r70/09-prometheus.yaml",
            "expr: shigaki_pg_amcheck_ok == 0\n",
            ctx.srv_pallets,
            "PROM-CRITICAL-DR-AND-KMS-ALERT-COVERAGE-001",
        ),
        (
            "EVADE-ROUND72-CGROUP-UNALIGNED-MEMORY-HIGH",
            "relocated/r72/cgroups.rs",
            "pub fn compute_memory_high_bytes(max_bytes: u64) -> u64 { (max_bytes * 83) / 100 }\n",
            ctx.srv_pallets,
            "CGROUP-MEMORY-HIGH-PAGE-ALIGNED-001",
        ),
        (
            "EVADE-ROUND72-EBPF-PROBE-UNATTESTED",
            "relocated/r72/parity.rs",
            "pub fn verify_manifest_digest_pair(m: &Value) { let _ = m[\"binary_sha256\"].as_str(); }\n",
            ctx.srv_pallets,
            "SRV-EBPF-PROBE-MANIFEST-ATTEST-001",
        ),
        (
            "EVADE-ROUND72-DAEMON-SYNC-CLIENT-PER-TICK",
            "relocated/r72/daemon.rs",
            "pub async fn run_server_sync() { let _ = crate::ops::http_sync_request(); }\n",
            ctx.srv_pallets,
            "ASYNC-DAEMON-NO-SYNC-RUNTIME-PER-TICK-001",
        ),
        (
            "EVADE-ROUND72-OPENSSL-UNCHECKED-PIPE-WRITE",
            "relocated/r72/gcs_vault.rs",
            "fn sign_wif_jwt() { let _ = Command::new(\"openssl\"); if let Some(mut stdin) = child.stdin.take() { let _ = stdin.write_all(b\"x\"); } }\n",
            ctx.srv_pallets,
            "CRYPTO-SUBPROC-STDIN-WRITE-CHECKED-001",
        ),
        (
            "EVADE-ROUND72-SERVER-SYNC-AMBIENT-NO-NNP",
            "relocated/r72/server-sync.service",
            "[Service]\nAmbientCapabilities=CAP_SYS_ADMIN\nNoNewPrivileges=no\n",
            ctx.srv_pallets,
            "SYSTEMD-ROOT-DAEMON-NO-AMBIENT-AND-NNP-001",
        ),
        (
            "EVADE-ROUND72-MEET-JVB-MISSING-NNP",
            "relocated/r72/docker-compose.meet.yml",
            "services:\n  jvb:\n    image: jitsi/jvb\n",
            ctx.srv_pallets,
            "DOCKER-MEET-NO-NEW-PRIVILEGES-TOTALITY-001",
        ),
        (
            "EVADE-ROUND73-API-ROUTE-UNPOOLED",
            "apps/product/api/src/routes/data_connect.rs",
            "pub async fn h(s: &AppState) { let _ = shared_wiring::connect_hardened(&s.shared_db).await; }\n",
            ctx.fc_pallets,
            "API-ROUTES-SHARED-DB-POOL-ONLY-001",
        ),
        (
            "EVADE-ROUND73-FL-STORE-NO-PRAGMA",
            "crates/fl/store/src/lib.rs",
            "impl FlStore { pub async fn connect(conn: Connection) -> Result<Self> { Ok(Self { conn }) } }\n",
            ctx.fc_pallets,
            "FL-STORE-PRAGMA-STRICT-AND-WAL-GUARD-001",
        ),
        (
            "EVADE-ROUND73-FL-SCHEMA-NO-STRICT",
            "crates/fl/store/src/schema.rs",
            "pub(crate) const SCHEMA: &str = \"CREATE TABLE fl_privacy_state (delta REAL NOT NULL);\";\n",
            ctx.fc_pallets,
            "FL-STORE-PRAGMA-STRICT-AND-WAL-GUARD-001",
        ),
        (
            "EVADE-ROUND73-CRM-GQL-LEGACY-DENYLIST",
            "apps/service/crm/src/logic-functions/src/logic-functions/twenty-graphql.logic-function.ts",
            "const BLOCKED_GRAPHQL_IDENTIFIERS = new Set(['mutation']); export function isReadOnlyGraphqlQuery(q: string) { return !q.includes('mutation'); }\n",
            ctx.fc_pallets,
            "CRM-GRAPHQL-AST-ALLOWLIST-AND-DEPTH-001",
        ),
        (
            "EVADE-ROUND73-LOGO-PROXY-ARRAYBUFFER",
            "apps/product/website/shared/lib/logo-proxy.ts",
            "export async function handleLogoProxyRequest() { return await response.arrayBuffer(); }\n",
            ctx.fc_pallets,
            "WEB-API-STREAM-BOUND-AND-UPSTREAM-REDIRECT-001",
        ),
        (
            "EVADE-ROUND73-WEB-ROUTE-NO-REDIRECT",
            "apps/product/website/freshcredit-org/app/api/blocks/events/route.ts",
            "export async function GET(req: Request) { return fetch(`${upstream}/api/events`, { cache: 'no-store' }); }\n",
            ctx.fc_pallets,
            "WEB-API-STREAM-BOUND-AND-UPSTREAM-REDIRECT-001",
        ),
        (
            "EVADE-ROUND73-CLIPPY-NO-REQWEST-GATE",
            ".clippy.toml",
            "disallowed-methods = [\n  { path = \"reqwest::Client::default\" }\n]\n",
            ctx.fc_pallets,
            "BUILD-POLYGLOT-TSC-AND-REQWEST-GATE-001",
        ),
        (
            "EVADE-ROUND73-WS-VAL-NO-TSC",
            "xtask/src/workspace_validator.rs",
            "pub fn run_workspace_validator(root: &Path, _ci: bool) -> ExitCode { ExitCode::SUCCESS }\n",
            ctx.fc_pallets,
            "BUILD-POLYGLOT-TSC-AND-REQWEST-GATE-001",
        ),
        (
            "EVADE-ROUND75-COMPOSE-SHARED-PROJ-NAME",
            "relocated/r75/docker-compose.mail.yml",
            "services:\n  unbound:\n    image: x\n",
            ctx.srv_pallets,
            "DOCKER-COMPOSE-EXPLICIT-PROJECT-NAME-001",
        ),
        (
            "EVADE-ROUND75-SECRET-DIR-DEFAULT-ALLOW",
            "relocated/r75/parity.rs",
            "pub fn validate_secret_dir_entry_mode() -> Result<(), String> { let is_secret_file = false; Ok(()) }\n",
            ctx.srv_pallets,
            "SRV-SECRET-DIR-DEFAULT-DENY-DAC-001",
        ),
        (
            "EVADE-ROUND75-SELF-DEPLOY-SKIPS-COMPOSE",
            "relocated/r75/beta_deploy.rs",
            "pub fn sync_live_systemd_and_traefik(repo_dir: &Path) { sync_live_systemd_units(); }\n",
            ctx.srv_pallets,
            "SRV-SELF-DEPLOY-COMPOSE-PARITY-SYNC-001",
        ),
        (
            "EVADE-ROUND75-KUBECTL-UNCHECKED-STDIN",
            "relocated/r75/cf.rs",
            "fn apply_traefik_acme_secret() { if let Some(mut stdin) = child.stdin.take() { let _ = stdin.write_all(b\"x\"); } }\n",
            ctx.srv_pallets,
            "SUBPROC-SECRET-STDIN-CHECKED-TOTALITY-001",
        ),
        (
            "EVADE-ROUND75-ASYNC-SYNC-RT-BUSY-CHECK",
            "relocated/r75/gpu_governor.rs",
            "pub(crate) fn is_host_governor_or_slots_busy() -> bool { std::thread::scope(|s| true); true }\n",
            ctx.srv_pallets,
            "TOKIO-ASYNC-NO-BLOCKING-SUBPROC-OR-SYNC-RT-001",
        ),
        (
            "EVADE-ROUND75-EBPF-ELIDED-PANIC-LIFETIME",
            "relocated/r75/ebpf_main.rs",
            "#![cfg_attr(target_arch = \"bpf\", no_std)]\nfn panic(_info: &core::panic::PanicInfo) -> ! { loop {} }\n",
            ctx.srv_pallets,
            "EBPF-RUST2018-IDIOMS-AND-PANIC-LIFETIME-001",
        ),
        (
            "EVADE-ROUND74-TWENTY-WEBHOOK-RELAY-EDGES",
            "relocated/r74/crm_hygiene.rs",
            "pub async fn ensure_twenty_webhook_registered() { let q = \"{ webhooks(paging: { first: 50 }) { edges { node { id } } } }\"; }\n",
            ctx.core_pallets,
            "TWENTY-WEBHOOK-METADATA-FLAT-QUERY-001",
        ),
        (
            "EVADE-ROUND74-CRM-TASK-EVIDENCE-SPAM",
            "relocated/r74/secretary_crm.rs",
            "pub fn stage_report_envelope_for_crm() { let dedup_raw = \"x\"; let task_raw = format!(\"{}\", env.evidence_hash); }\n",
            ctx.core_pallets,
            "CRM-REPORT-AND-TASK-PROBE-BIJECTION-001",
        ),
        (
            "EVADE-ROUND74-MAIL-PHISHING-BYPASS",
            "relocated/r74/mail_audit.rs",
            "pub fn classify_entity_mailboxes() -> EntityEodMailAudit { todo!() }\n",
            ctx.core_pallets,
            "MAIL-PHISHING-SIEVE-NO-P1-AMPLIFY-001",
        ),
        (
            "EVADE-ROUND74-EOD-GLOBAL-ATOMIC",
            "relocated/r74/scheduler.rs",
            "fn emit_eod_rollups() { static LAST: AtomicU64 = AtomicU64::new(0); }\n",
            ctx.core_pallets,
            "EOD-ROLLUP-PER-ENTITY-WATERMARK-001",
        ),
        (
            "EVADE-ROUND74-KEYRING-STRIPE-DRIFT",
            "relocated/r74/scheduler.rs",
            "async fn build_entity_dashboard_snapshot() { let _ = cell.keyring.secret(\"STRIPE_SECRET_KEY\"); }\n",
            ctx.core_pallets,
            "KEYRING-SLOT-CALLER-BIJECTION-001",
        ),
        (
            "EVADE-ROUND74-PSI-NO-LCP-NO-FALLBACK",
            "relocated/r74/crm_analytics.rs",
            "pub async fn fetch_pagespeed_insights() { let _ = v[\"lighthouseResult\"][\"categories\"]; }\n",
            ctx.core_pallets,
            "RESEARCH-SIGNAL-AND-WEB-VITALS-SINK-PARITY-001",
        ),
        (
            "EVADE-ROUND74-COLD-LEAD-DUPLICATE-WAKE",
            "relocated/r74/entity_cell.rs",
            "fn spawn_cold_role_sweeps_loop() { let _ = run_lead_cursor_and_outbound_sweep(); }\n",
            ctx.core_pallets,
            "COLD-SATELLITE-SINGLE-SWEEP-001",
        ),
        (
            "EVADE-ROUND77-PRIVILEGED-SHELL-INTERP",
            "relocated/r77/host_ops.rs",
            "pub fn run_self_deploy(args: &[String]) -> bool { let _ = sh_out(&format!(\"git -C {r}\")); true }\n",
            ctx.srv_pallets,
            "SRV-NO-SHELL-INTERP-PRIVILEGED-OPS-001",
        ),
        (
            "EVADE-ROUND77-DEK-STDIN-UNCHECKED",
            "relocated/r77/wal_stream.rs",
            "pub(crate) fn wrap_dek_rsa_oaep_pem() { if let Some(mut stdin) = child.stdin.take() { stdin.write_all(raw_dek); } }\n",
            ctx.srv_pallets,
            "DEK-AND-VAULT-ACL-STDIN-CHECKED-001",
        ),
        (
            "EVADE-ROUND77-DR-CHAOS-NO-RAM-MOUNT",
            "relocated/r77/dr_verify.rs",
            "fn verify_logical_cluster_restore() { run_cmd_checked(\"docker\", &[\"run\", \"-d\"], \"x\"); }\n",
            ctx.srv_pallets,
            "DR-CHAOS-SANDBOX-RAM-MOUNT-AND-RAII-001",
        ),
        (
            "EVADE-ROUND77-K8S-OCI-VOL-UNMOUNTED",
            "relocated/r77/k8s_sat.yaml",
            "spec:\n  initContainers:\n    - name: pg-wait\n      image: postgres@sha256:abc\n",
            ctx.srv_pallets,
            "K8S-OCI-IMAGE-VOLUME-MOUNT-TOTALITY-001",
        ),
        (
            "EVADE-ROUND77-SYSTEMD-FLIPPER-NET-OPEN",
            "relocated/r77/flipper-sentinel.service",
            "[Service]\nExecStart=/usr/local/bin/shigaki-srv flipper-sentinel\n",
            ctx.srv_pallets,
            "SYSTEMD-TIMER-AND-PERIPHERAL-SANDBOX-001",
        ),
        (
            "EVADE-ROUND77-DISK-HEALER-BLOCKING-TOKIO",
            "relocated/r77/disk_healer.rs",
            "pub async fn run_disk_healer() { loop { run_disk_healer_tick(); } }\n",
            ctx.srv_pallets,
            "TOKIO-HEALER-AND-SHEDDER-SPAWN-BLOCKING-001",
        ),
        (
            "EVADE-ROUND79-USER-ROOT-CAP-SETUID-DROP",
            "relocated/r79/wal-stream-push.service",
            "[Service]\nUser=root\nNoNewPrivileges=yes\nLockPersonality=yes\n",
            ctx.srv_pallets,
            "SYSTEMD-NO-EXPLICIT-USER-ROOT-WITH-SECCOMP-001",
        ),
        (
            "EVADE-ROUND79-PROM-ONESHOT-ALIASING",
            "relocated/r79/09-prometheus.yaml",
            "- alert: SystemdUnitFailed\n  expr: node_systemd_unit_state{state=\"failed\"} == 1\n",
            ctx.srv_pallets,
            "PROM-ONESHOT-FAILED-NYQUIST-WINDOW-001",
        ),
        (
            "EVADE-ROUND79-TLS-SHELL-NO-HOSTNAME",
            "relocated/r79/verify/security.rs",
            "fn chk() { let _ = Command::new(\"sh\").args([\"-c\", \"openssl s_client -connect x:443\"]); }\n",
            ctx.srv_pallets,
            "TLS-VERIFY-HOSTNAME-AND-NO-SHELL-PIPE-001",
        ),
        (
            "EVADE-ROUND79-STDIN-FAIL-OPEN",
            "relocated/r79/verify/security.rs",
            "fn chk() { if write_child_stdin_checked(&mut c, b\"x\", \"y\").is_ok() {} }\n",
            ctx.srv_pallets,
            "VERIFY-STDIN-CHECKED-FAIL-CLOSED-001",
        ),
        (
            "EVADE-ROUND79-SH-OUT-WRAPPER",
            "relocated/r79/ops_mod.rs",
            "pub(crate) fn sh_out(cmd: &str) -> String { String::new() }\n",
            ctx.srv_pallets,
            "SRV-ZERO-SH-OUT-WRAPPER-001",
        ),
        (
            "EVADE-ROUND84-CLI-FALLTHROUGH-JOIN",
            "relocated/r84/main.rs",
            "fn main() { let g = tokio::spawn(a()); let b = tokio::spawn(b()); let _ = tokio::try_join!(g, b); }\n",
            ctx.srv_pallets,
            "CLI-UNKNOWN-SUBCOMMAND-AND-TRY-JOIN-FLATTEN-001",
        ),
        (
            "EVADE-ROUND84-DR-UNIX-PG-ISREADY",
            "relocated/r84/dr_verify.rs",
            "fn verify_logical_cluster_restore() { Command::new(\"docker\").args([\"exec\", c, \"pg_isready\"]); std::io::copy(&mut r, &mut s); }\n",
            ctx.srv_pallets,
            "DR-SANDBOX-PG-TCP-READY-AND-PIPE-STDERR-001",
        ),
        (
            "EVADE-ROUND84-PROMOTER-RAW-SECRET",
            "relocated/r84/promoter_lib.rs",
            "pub struct PromoterConfig { pub promoter_secret: String }\n",
            ctx.srv_pallets,
            "SECRET-CONFIG-ZEROIZING-MEMORY-001",
        ),
        (
            "EVADE-ROUND84-DO-INPUT-ATOB-MISSING",
            "relocated/r84/failover_worker.js",
            "class C { async handleBufferWebhook(req, now) { this.sql.exec('INSERT'); } }\n",
            ctx.srv_pallets,
            "EDGE-DO-WEBHOOK-INPUT-ATOB-AND-DLQ-PRUNE-001",
        ),
        // Round-78 path-blind OOD evasion probes (realistic unseen domain paths, zero holdout_ tags)
        (
            "EVADE-ROUND78-OOD-SQL-UNBOUNDED-VALUES",
            "apps/product/engine/src/repositories/unseen_cohort.rs",
            "pub async fn write_many(ids: &[String]) { let q = vec![\"(?, ?, ?)\"; ids.len()].join(\", \"); let _ = q; }\n",
            ctx.fc_pallets,
            "SQL-BULK-BIND-CHUNK-AND-DP-FINITE-CHECK-001",
        ),
        (
            "EVADE-ROUND78-OOD-DP-STRICT-NO-FINITE-CHECK",
            "apps/product/engine/src/repositories/unseen_dp_schema.rs",
            "pub async fn ensure_tbl(c: &libsql::Connection) { let _ = c.execute(\"CREATE TABLE IF NOT EXISTS data_plane_tenant_privacy_budget (tenant_did TEXT PRIMARY KEY, spent_epsilon REAL NOT NULL) STRICT\", ()).await; }\n",
            ctx.fc_pallets,
            "SQL-BULK-BIND-CHUNK-AND-DP-FINITE-CHECK-001",
        ),
        (
            "EVADE-ROUND78-OOD-GRAPHQL-FRAGMENT-BOMB",
            "apps/service/crm/src/logic-functions/src/logic-functions/unseen-gql.ts",
            "export function isReadOnlyGraphqlQuery(q: string) { const ast = parse(q, { noLocation: true, maxTokens: 500 }); return !!ast; }\n",
            ctx.fc_pallets,
            "GRAPHQL-EXPANDED-FRAGMENT-AND-DIRECTIVE-GUARD-001",
        ),
        (
            "EVADE-ROUND78-OOD-JS-UNSCOPED-PREFS-UPDATE",
            "apps/product/app/static/js/unseen-prefs.js",
            "async function savePref() { await window.FreshCreditDB.execute('UPDATE user_preferences SET plaid_connection_skipped = 1'); }\n",
            ctx.fc_pallets,
            "JS-SQL-MULTI-TENANT-UPDATE-WHERE-001",
        ),
        (
            "EVADE-ROUND78-OOD-PNPM10-ONLYBUILTDEPS",
            "apps/product/website/pnpm-workspace.yaml",
            "onlyBuiltDependencies:\n  - esbuild\n",
            ctx.fc_pallets,
            "POLYGLOT-TEST-GATE-PARITY-001",
        ),
        (
            "EVADE-ROUND81-OOD-PLAID-PLAINTEXT-SYNC",
            "apps/product/adapters/src/plaid/client/unseen_storage.rs",
            "impl PlaidClient { pub(crate) async fn store_access_token_in_database(&self) { let _ = \"INSERT INTO transactions_sync (access_token)\"; } }\n",
            ctx.fc_pallets,
            "PLAID-ENCRYPTED-TOKEN-REPO-AND-POOL-001",
        ),
        (
            "EVADE-ROUND81-OOD-MCP-ORIGIN-PREFIX",
            "apps/product/mcp/src/unseen_origin.rs",
            "fn is_allowed_mcp_origin(origin: &str) -> bool { origin.starts_with(\"http://localhost:\") }\n",
            ctx.fc_pallets,
            "MCP-ORIGIN-URL-AUTHORITY-AND-ENV-001",
        ),
        (
            "EVADE-ROUND81-OOD-CRM-GCP-RAW-PROJECT",
            "apps/service/crm/src/logic-functions/src/logic-functions/unseen-gcp.ts",
            "const ALLOWED_GCP_ENDPOINTS = [/https:\\/\\/run\\.googleapis\\.com/]; export function isEndpointAllowed(e: string) { return e.includes('/projects/p'); }\n",
            ctx.fc_pallets,
            "CRM-OUTBOUND-TENANT-HOGQL-AND-STREAM-CAP-001",
        ),
        (
            "EVADE-ROUND81-OOD-CRM-HOGQL-UNVALIDATED",
            "apps/service/crm/src/logic-functions/src/logic-functions/unseen-ph.ts",
            "switch (query_type) { case 'HogQLQuery': queryPayload = { kind: 'HogQLQuery', query }; break; }\n",
            ctx.fc_pallets,
            "CRM-OUTBOUND-TENANT-HOGQL-AND-STREAM-CAP-001",
        ),
        (
            "EVADE-ROUND81-OOD-CRM-FETCH-UNBOUNDED",
            "apps/service/crm/src/logic-functions/src/logic-functions/unseen-retry.ts",
            "export async function fetchWithRetry(url: string) { return fetch(url); }\n",
            ctx.fc_pallets,
            "CRM-OUTBOUND-TENANT-HOGQL-AND-STREAM-CAP-001",
        ),
        (
            "EVADE-ROUND81-OOD-WEB-UNPOOLED-USERDB",
            "apps/product/app/src/services/unseen_db.rs",
            "pub struct UserDatabaseService { shared_db: Arc<Database> } impl UserDatabaseService { pub async fn connect_shared_hardened(&self) { let _ = shared_wiring::connect_hardened(&self.shared_db).await; } }\n",
            ctx.fc_pallets,
            "WEB-USER-DB-SHARED-POOL-001",
        ),
        (
            "EVADE-ROUND85-OOD-BURST-NO-MODEL",
            "crates/agent-core/src/unseen_burst_inf.rs",
            "pub struct HeavyInferenceLease; impl HeavyInferenceLease { pub async fn chat_raw_openai_for(&self, use_burst: bool) { let t = self.rent_with_retry().await; let _ = self.acquire_heavy_slot().await; } }\n",
            ctx.core_pallets,
            "BURST-ROUTER-MODEL-NAME-REQUIRED-001",
        ),
        (
            "EVADE-ROUND85-OOD-GOV-P0-SAVEPOINT",
            "crates/shigaki-srv/src/unseen_gov_burst.rs",
            "fn try_rent_slot(&mut self) { if mode == GovernorMode::DrainAtSavepoint && (req.lane == SlotLane::HeavyExclusive || req.priority > 1) { return Err(x); } }\n",
            ctx.srv_pallets,
            "GOVERNOR-P0-BURST-SAVEPOINT-EXEMPT-001",
        ),
        (
            "EVADE-ROUND85-OOD-XYZ-IN-COM-CRM",
            "crates/agent-roles/src/unseen_cascade.rs",
            "pub async fn build_grounded_tri_entity_campaign_with_notes() { let _ = sim.cascade_scope == \"lab_and_nonprofit_only\"; let com_draft = None; }\n",
            ctx.core_pallets,
            "RESEARCH-CASCADE-TRI-ENTITY-GINA-PARITY-001",
        ),
        (
            "EVADE-ROUND86-OOD-SABLIER-HEAVY",
            "crates/shigaki-srv/src/unseen_gov_sablier.rs",
            "fn lane_active_count(&self, lane: SlotLane, now: u64) -> usize { if lane == SlotLane::HeavyExclusive && self.active_sablier.is_some() { 1 } else { 0 } }\n",
            ctx.srv_pallets,
            "GOVERNOR-SABLIER-NO-HEAVY-LANE-SATURATION-001",
        ),
        (
            "EVADE-ROUND86-OOD-TRAEFIK-OXY-BUF",
            "infra/k8s/unseen_dynamic.yml",
            "  routers:\n    crm-https:\n      rule: \"Host(`crm.freshcredit.com`)\"\n      middlewares:\n        - \"edge-limits\"\n",
            ctx.srv_pallets,
            "TRAEFIK-SSE-NO-OXY-RESPONSE-BUFFER-001",
        ),
        (
            "EVADE-ROUND86-OOD-WORKER-SSE",
            "infra/cloudflare/unseen_worker.js",
            "function resolveOriginTimeoutMs(m) { return 25000; } async function tryBareMetalPrimaryFetch() { return fetch(req); }\n",
            ctx.srv_pallets,
            "EDGE-WORKER-SSE-STREAM-DEADLINE-001",
        ),
        (
            "EVADE-ROUND86-OOD-GATEWAY-SSE",
            "crates/agent-service/src/unseen_gw.rs",
            "async fn build_entity_state_capsule() {} pub async fn ai_chat_completions() { if stream { return Ok(format_openai_sse(&c, &m)); } }\n",
            ctx.core_pallets,
            "AI-GATEWAY-LIVE-SSE-TOKEN-STREAM-001",
        ),
        (
            "EVADE-ROUND87-OOD-DEAD-POOL",
            "apps/product/adapters/src/unseen_dead_pool.rs",
            "pub struct ConnectionPool { local_client: Arc<LocalClient> }\n",
            ctx.fc_pallets,
            "ZERO-DISALLOWED-TYPES-AND-LEGACY-DB-POOL-001",
        ),
        (
            "EVADE-ROUND87-OOD-ROUTE-SHARED-DB",
            "apps/product/app/src/routes/unseen_route_bypass.rs",
            "pub async fn h(State(state): State<AppState>) { let _ = state.user_db_service.shared_db(); }\n",
            ctx.fc_pallets,
            "WEB-ROUTES-NO-RAW-SHARED-DB-BYPASS-001",
        ),
        (
            "EVADE-ROUND87-OOD-OPFS-SYNC-PLAID",
            "apps/product/app/static/js/unseen_opfs_sync.js",
            "const tablesToSync = ['user_profile', 'transactions', 'transactions_sync'];\n",
            ctx.fc_pallets,
            "PLAID-SYNC-SENTINEL-AND-NO-BROWSER-SYNC-001",
        ),
        (
            "EVADE-ROUND87-OOD-MCP-SSRF-SLICE",
            "apps/product/mcp/src/unseen_ssrf.rs",
            "pub fn validate_byok_endpoint_url(raw_url: &str) { let _ = raw_url.strip_prefix(\"https://\"); }\n",
            ctx.fc_pallets,
            "MCP-HOSTED-HOSTS-CORS-AND-URL-HOST-SSRF-001",
        ),
        (
            "EVADE-ROUND87-OOD-CF-HTTP-SAFETY",
            "apps/service/crm/cloud-functions/unseen_safety.js",
            "function resolvePinnedOriginUrl(b, p) { return b + p; } async function pinnedFetch(b, p) { return fetch(b + p); }\n",
            ctx.fc_pallets,
            "CRM-HTTP-SAFETY-BOUNDARY-AND-STREAM-CAP-001",
        ),
        (
            "EVADE-ROUND88-OOD-KV-STRIDE",
            "crates/agent-core/src/unseen_kv.rs",
            "pub struct HeavyInferenceLease; impl HeavyInferenceLease { pub fn compact_openai_messages_for_slot(m: &[Value], max_chars: usize) { let sys_cap = max_chars / 2; } }\n",
            ctx.core_pallets,
            "KV-CACHE-STATIC-SYSTEM-AND-CHUNK-COMPACT-001",
        ),
        (
            "EVADE-ROUND88-OOD-P0-PREEMPT",
            "crates/agent-core/src/unseen_preempt.rs",
            "pub struct HeavyInferenceLease; impl HeavyInferenceLease { pub async fn chat_json_schema_for(&self, use_burst: bool) { let u = if use_burst { 1 } else { 2 }; } }\n",
            ctx.core_pallets,
            "BURST-P0-PREEMPTS-BACKGROUND-KV-SLOT-001",
        ),
        (
            "EVADE-ROUND88-OOD-CADVISOR",
            "crates/agent-mcp/src/unseen_sat.rs",
            "async fn query_prom_pod_rss_map() { let q = \"container!=\\\"\\\",namespace=\\\"n\\\"\"; }\n",
            ctx.core_pallets,
            "PROM-CADVISOR-POD-EMPTY-CONTAINER-LABEL-001",
        ),
        (
            "EVADE-ROUND88-OOD-CASCADE-LOCK",
            "crates/agent-roles/src/unseen_casc_lock.rs",
            "pub async fn process_research_campaign_backlog_and_tasks() { let _ = load_research_simulation_catalog(); }\n",
            ctx.core_pallets,
            "RESEARCH-CASCADE-SINGLEFLIGHT-LOCK-001",
        ),
        (
            "EVADE-ROUND89-OOD-TWENTY-GQL",
            "crates/agent-roles/src/unseen_dash_gql.rs",
            "async fn fetch_layout_tab_and_widgets() { let q = \"query($id: UUID!) { getPageLayout(id: $id) { tabs { widgets { id title type objectMetadataId configuration } } } }\"; }\n",
            ctx.core_pallets,
            "TWENTY-GRAPHQL-LAYOUT-SCHEMA-PARITY-001",
        ),
        (
            "EVADE-ROUND89-OOD-EPHEMERAL-CTX",
            "crates/agent-service/src/unseen_gw_ctx.rs",
            "pub async fn ai_chat_completions() { let _ = sys_parts.push(t.to_string()); }\n",
            ctx.core_pallets,
            "AI-GATEWAY-EPHEMERAL-BROWSING-CONTEXT-TAIL-001",
        ),
        (
            "EVADE-ROUND89-OOD-SIM-SYNC",
            "crates/agent-roles/src/unseen_sim_sync.rs",
            "fn rich_text_cfg(m: &str) -> Value { json!({ \"configurationType\": \"STANDALONE_RICH_TEXT\", \"body\": { \"markdown\": m, \"blocknote\": Value::Null } }) }\n",
            ctx.core_pallets,
            "DASHBOARD-AGGREGATE-OP-AND-TRI-ENTITY-SIM-SYNC-001",
        ),
        (
            "EVADE-ROUND90-OOD-PASSIVE-CTX",
            "crates/agent-service/src/unseen_gw_passive.rs",
            "async fn run_streaming_ai_chat() { let _ = 1; }\npub async fn ai_chat_completions() { let _ = 1; }\n",
            ctx.core_pallets,
            "AI-GATEWAY-PASSIVE-VIEW-CTX-NO-IMPERATIVE-001",
        ),
        (
            "EVADE-ROUND90-OOD-P0-FALLBACK",
            "crates/agent-service/src/unseen_gw_p0fb.rs",
            "async fn run_streaming_ai_chat() { let _ = 1; }\npub async fn ai_chat_completions() { let _ = 1; }\n",
            ctx.core_pallets,
            "AI-GATEWAY-P0-FAST-LANE-FALLBACK-001",
        ),
        (
            "EVADE-ROUND90-OOD-BG-DETERMINISTIC",
            "crates/agent-roles/src/unseen_dash_det.rs",
            "pub async fn reconcile_agent_dashboards() { let _ = HeavyInferenceLease; }\n",
            ctx.core_pallets,
            "BACKGROUND-ORCHESTRATOR-DETERMINISTIC-BOUNDARY-001",
        ),
        (
            "EVADE-ROUND90-OOD-KEPLER-TJMAX",
            "crates/shigaki-srv/src/unseen_gov_tjmax.rs",
            "pub fn evaluate_kepler_thermal_state(max_temp_c: f64) { if max_temp_c >= 70.0 { return; } }\nfn try_rent_slot(&mut self) { let m = self.current_thermal_mode(0); }\n",
            ctx.srv_pallets,
            "KEPLER-GOVERNOR-TJMAX-HYSTERESIS-PARITY-001",
        ),
        (
            "EVADE-W44-SQLD-JWT-DUP",
            "relocated/w44/wal_stream.rs",
            "fn mint_jwt() { let _ = Ed25519KeyPair::from_seed_unchecked(&seed); }\n",
            ctx.srv_pallets,
            "CLEAN-SEP-COMMON-SQLD-JWT-SSOT-001",
        ),
        (
            "EVADE-W44-PUBLIC-LIBSQL-PIPELINE",
            "relocated/w44/dynamic-k8s.yml",
            "  routers:\n    libsql-http:\n      rule: \"Host(`libsql.freshcredit.com`) && PathPrefix(`/v2/pipeline`)\"\n",
            ctx.srv_pallets,
            "INGRESS-LIBSQL-NO-PUBLIC-PIPELINE-AND-COREDNS-001",
        ),
        (
            "EVADE-W44-COREDNS-MISSING-SQLD",
            "relocated/w44/00-coredns-custom.yaml",
            "data:\n  mail-internal.server: |\n    mail.freshcredit.com:53 {}\n",
            ctx.srv_pallets,
            "INGRESS-LIBSQL-NO-PUBLIC-PIPELINE-AND-COREDNS-001",
        ),
        (
            "EVADE-W44-FAILBACK-UNATTESTED",
            "relocated/w44/psi.rs",
            "pub fn run_failback(_a: &[String]) -> bool { eprintln!(\"promoted/latest_sqld_default.db\"); false }\n",
            ctx.srv_pallets,
            "DR-FAILBACK-RECONCILE-ATTESTED-001",
        ),
        (
            "EVADE-W44-PG-AUTO-VACUUM-FULL",
            "relocated/w44/pg_integrity.rs",
            "fn maintain() { let _ = \"VACUUM FULL workspace.note;\"; }\n",
            ctx.srv_pallets,
            "PG-NO-AUTO-VACUUM-FULL-001",
        ),
        (
            "EVADE-W44-SYSTEMONE-GPU0-VIOLATION",
            "relocated/w44/sovereign-systemone.service",
            "[Service]\nExecStart=/srv/ai/bin/llama-server-vulkan --device Vulkan0 -ngl 99\n",
            ctx.srv_pallets,
            "SRV-SYSTEMONE-THEOREM8-CPU-001",
        ),
        (
            "EVADE-W44-FC-PORT-SPLIT",
            "relocated/w44/turso_platform.rs",
            "fn is_internal_cluster_base(_o: &str, b: &str) -> bool { b.contains(\":8080\") }\n",
            ctx.fc_pallets,
            "FC-SQLD-SUBDOMAIN-AND-PORT-SPLIT-001",
        ),
        (
            "EVADE-W44-FC-CACHE-UNBOUNDED",
            "relocated/w44/user_database.rs",
            "pub struct UserDatabaseService { vault_client_cache: Arc<StdMutex<HashMap<String, (Arc<CloudClient>, Instant)>>> }\n",
            ctx.fc_pallets,
            "FC-USER-DB-CACHE-BOUND-001",
        ),
        (
            "EVADE-W44-AGENTS-SYSTEMONE-TIMEOUT",
            "relocated/w44/inference.rs",
            "impl H { pub async fn evaluate_systemone_triage(&self) { let _ = self.client.post(u).timeout(Duration::from_secs(12)).send().await; } }\n",
            ctx.core_pallets,
            "AGT-SYSTEMONE-SERIALIZED-TIMEOUT-001",
        ),
        (
            "EVADE-W45-HARDCODED-SDX-CONCAT",
            "relocated/w45/verify.rs",
            "fn f() { let _ = concat!(\"/sys/block/\", \"sde\", \"/device/state\"); }\n",
            ctx.srv_pallets,
            "SRV-NO-HARDCODED-SDX-BLOCK-PATH-001",
        ),
        (
            "EVADE-W45-CHASSIS-NO-STAMP",
            "relocated/w45/chassis_vault.rs",
            "fn unlock_chassis_vault() -> bool { let _ = derive_chassis_boot_key_v1(&[], \"\"); false }\n",
            ctx.srv_pallets,
            "SRV-CHASSIS-KDF-MIGRATION-AND-UNLOCK-STAMP-001",
        ),
        (
            "EVADE-W45-FAILBACK-DIRECT-GCS",
            "relocated/w45/psi.rs",
            "fn reconcile_sqld_from_gcs_manifest(e: u64) { let _ = \"https://storage.googleapis.com\"; }\n",
            ctx.srv_pallets,
            "SRV-FAILBACK-WORM-ISOLATED-PROMOTER-EXPORT-001",
        ),
        (
            "EVADE-W45-DR-SSD-IN-L2-ARRAY",
            "relocated/w45/disk_healer.rs",
            "pub const SSD_BY_IDS: [&str; 4] = [\"a\", \"b\", \"c\", \"/dev/disk/by-id/ata-SAMSUNG_SSD_830_Series_S0Z5NEAC810961\"];\n",
            ctx.srv_pallets,
            "SRV-STORAGE-DR-SSD-L1-ISOLATION-AND-PARITY-001",
        ),
        (
            "EVADE-W45-FC-MULTILINE-DEBUG",
            "relocated/w45/fc_vault.rs",
            "#[derive(\n    Clone,\n    Debug\n)]\npub struct UserVaultWriter { api_token: String }\n",
            ctx.fc_pallets,
            "FC-SECRET-STRUCT-REDACTED-DEBUG-AND-SQLD-SSOT-001",
        ),
        (
            "EVADE-W46-USB-ENDURANCE-SDX",
            "relocated/w46/hw_telemetry.rs",
            "fn update_usb_endurance_ledger(b: &[Block]) { if b[0].name != \"sdg\" {} }\n",
            ctx.srv_pallets,
            "SRV-USB-ENDURANCE-UUID-NO-SDX-KEY-001",
        ),
        (
            "EVADE-W46-RTC-BATT-ORACLE",
            "relocated/w46/verify_hw.rs",
            "fn f() { let s = fs::read_to_string(\"/proc/driver/rtc\").unwrap(); let _ = s.contains(\"batt_status\"); }\n",
            ctx.srv_pallets,
            "SRV-SILICON-VBAT-GEN-PMCON-AND-TURBO-MSR-001",
        ),
        (
            "EVADE-W46-PROMOTER-HOST-OVERRIDE",
            "relocated/w46/promoter_gcp.rs",
            "async fn fetch_standby_namespace_dump(u: &str, ns: &str) { let _ = client.get(u).header(\"Host\", format!(\"{ns}.localhost\")); }\n",
            ctx.srv_pallets,
            "PROMOTER-CLOUDRUN-X-NAMESPACE-NO-HOST-OVERRIDE-001",
        ),
        (
            "EVADE-W46-TF-PROMOTER-NO-SECRET",
            "relocated/w46/gcp_main.tf",
            "module \"service_promoter\" {\n  service_name = \"sovereign-failover-promoter\"\n}\n",
            ctx.fc_pallets,
            "TF-PROMOTER-SECRET-MANAGER-AND-SA-PARITY-001",
        ),
        (
            "EVADE-W47-SQLD-ENV-NO-CLI-FLAG",
            "relocated/w47/libsql.yaml",
            "kind: Deployment\nspec:\n  template:\n    spec:\n      containers:\n        - name: sqld\n          image: ghcr.io/tursodatabase/libsql-server:v0.24.33\n          command: [\"/bin/sqld\"]\n          env:\n            - name: SQLD_ENABLE_NAMESPACES\n              value: \"true\"\n",
            ctx.srv_pallets,
            "SQLD-CLI-ENABLE-NAMESPACES-FLAG-PARITY-001",
        ),
        (
            "EVADE-W47-VAULT-UNSEAL-REQUIRES-K3S",
            "relocated/w47/sovereign-vault-unseal.service",
            "[Unit]\nRequires=k3s.service\n",
            ctx.srv_pallets,
            "SRV-SYSTEMD-VAULT-UNSEAL-REQUISITE-AND-NO-SHUTDOWN-CYCLE-001",
        ),
        (
            "EVADE-W47-CHASSIS-SHUTDOWN-CYCLE",
            "relocated/w47/sovereign-chassis-unlock.service",
            "[Unit]\nDefaultDependencies=no\nConflicts=shutdown.target\nBefore=k3s.service shutdown.target\n",
            ctx.srv_pallets,
            "SRV-SYSTEMD-VAULT-UNSEAL-REQUISITE-AND-NO-SHUTDOWN-CYCLE-001",
        ),
        (
            "EVADE-W47-PROMOTER-HYDRATE-BEFORE-MARKER",
            "relocated/w47/promoter_gcp.rs",
            "async fn promote_service() { trigger_libsql_hydration(); gcs_upload_bytes(PROMOTION_MARKER_BLOB); }\n",
            ctx.srv_pallets,
            "DR-PROMOTER-MANIFEST-BEFORE-HYDRATE-AND-FAILCLOSED-PAGINATION-001",
        ),
        (
            "EVADE-W47-HYDRATE-EPOCH-MISMATCH",
            "relocated/w47/hydrate_sqld.rs",
            "fn check_remote_promotion_marker() { if marker_epoch > cfg.epoch { return Err(\"stale\"); } }\n",
            ctx.srv_pallets,
            "DR-PROMOTER-MANIFEST-BEFORE-HYDRATE-AND-FAILCLOSED-PAGINATION-001",
        ),
        (
            "EVADE-R137-DID-SEED-NONATOMIC",
            "relocated/r137/freshprotocol_bridge.rs",
            "impl ZaplitDidAuthority { pub fn from_enclave_seed_path(seed_path: &Path) { let _ = std::fs::write(seed_path, \"00\"); } }\n",
            ctx.core_pallets,
            "ENCLAVE-DID-SEED-ATOMIC-ZEROIZE-AND-APOLLO-CACHE-BEFORE-PATCH-001",
        ),
        (
            "EVADE-R137-APOLLO-6H-UNBOUNDED",
            "relocated/r137/crm_hygiene.rs",
            "async fn sync_apollo_saved_contacts_6h() { let _ = mcp.call_tool(Lead, \"crm.twenty_flagged_enrich_sync\", &j).await; }\n",
            ctx.core_pallets,
            "ENCLAVE-DID-SEED-ATOMIC-ZEROIZE-AND-APOLLO-CACHE-BEFORE-PATCH-001",
        ),
        (
            "EVADE-R137-ZAPLIT-CSS-RAW-IMPORT",
            "relocated/r137/build-css.mjs",
            "const css = raw.replace(\"@import 'tw-animate-css';\", tw);\n",
            ctx.core_pallets,
            "ZAPLIT-CLOUDRUN-CANARY-SA-AND-UI-FORMS-SSOT-001",
        ),
        (
            "EVADE-W48-EVE-DISCARD-FINALIZED",
            "relocated/w48/workloads.rs",
            "pub fn check_substrate_sync() { let Some((eve_best, _, eve_target)) = parse_substrate_prom_heights(&raw) else { return false; }; }\n",
            ctx.srv_pallets,
            "SUBSTRATE-OBSERVER-FINALITY-AND-PEERS-VERIFY-001",
        ),
        (
            "EVADE-W48-WAL-NO-X-NS",
            "relocated/w48/wal_stream.rs",
            "fn dump_sqld_namespace() { let _ = http_request_in_pod_netns(sqld, 8080, \"GET\", \"/dump\", &host, &[(\"Authorization\", &auth)], None); }\n",
            ctx.srv_pallets,
            "SRV-WAL-STREAM-X-NAMESPACE-AND-PITR-TMPFS-MEMCG-001",
        ),
        (
            "EVADE-W48-PITR-1G-MEMCG",
            "relocated/w48/pitr.rs",
            "pub fn run_pitr_sandbox() { let _ = \"--memory=1g\"; }\n",
            ctx.srv_pallets,
            "SRV-WAL-STREAM-X-NAMESPACE-AND-PITR-TMPFS-MEMCG-001",
        ),
        (
            "EVADE-W48-CHASSIS-NO-DR-SSD",
            "relocated/w48/chassis_vault.rs",
            "fn unlock_chassis_vault(use_passphrase: bool) -> bool { true }\n",
            ctx.srv_pallets,
            "CHASSIS-DR-SSD-BOOT-MOUNT-AND-KEYSLOT-VERIFY-001",
        ),
        (
            "EVADE-R138-APOLLO-FETCH-PATCHES",
            "relocated/r138/crm_analytics.rs",
            "pub async fn fetch_apollo_person_match() { let _ = client.patch(u).send().await; }\n",
            ctx.core_pallets,
            "APOLLO-SPLIT-FETCH-APPLY-AND-ZAPLIT-TF-LIFECYCLE-001",
        ),
        (
            "EVADE-R138-ZAPLIT-TF-NO-IGNORE",
            "relocated/r138/zaplit_main.tf",
            "resource \"google_cloud_run_service\" \"zaplit_com\" {\n  image = \"us-central1-docker.pkg.dev/p/zaplit/zaplit-com:latest\"\n}\n",
            ctx.core_pallets,
            "APOLLO-SPLIT-FETCH-APPLY-AND-ZAPLIT-TF-LIFECYCLE-001",
        ),
        (
            "EVADE-R138-SYNC-DIRTY-PROTO",
            "relocated/r138/sync-foundations.sh",
            "verify_proto_lockfile_parity() { git -C \"$PROTO_DIR\" rev-parse HEAD; }\n",
            ctx.fc_pallets,
            "FOUNDATION-SYNC-CLEAN-WORKTREE-AND-PROTOCOL-NS-URL-001",
        ),
        (
            "EVADE-R138-PROTO-UNVALIDATED-NS",
            "relocated/r138/cached_factory.rs",
            "pub fn split_sqld_namespace_url(u: &str) -> (String, Option<String>) { (u.to_string(), None) }\n",
            ctx.fc_pallets,
            "FOUNDATION-SYNC-CLEAN-WORKTREE-AND-PROTOCOL-NS-URL-001",
        ),
        (
            "EVADE-W49-SQLD-CONSUMER-NS",
            "relocated/w49/k8s_core.yaml",
            "            - name: TURSO_URL\n              value: \"http://sqld.freshcredit-com.svc.cluster.local.:8080\"\n",
            ctx.srv_pallets,
            "SQLD-CONSUMER-DEFAULT-NS-ROUTING-PARITY-001",
        ),
        (
            "EVADE-W49-TF-DEFAULT-COMPUTE-SA",
            "relocated/w49/tf_main.tf",
            "module \"service_web\" {\n  service_name = \"freshcredit-web\"\n}\n",
            ctx.fc_pallets,
            "TF-GCP-ZERO-DEFAULT-COMPUTE-SA-PARITY-001",
        ),
        (
            "EVADE-W49-EVE-BLOCKS-PRUNING",
            "relocated/w49/netpol.yaml",
            "kind: NetworkPolicy\nmetadata:\n  name: allow-substrate-wg-chain-egress\nspec:\n  egress: []\n",
            ctx.srv_pallets,
            "K8S-SUBSTRATE-EVE-NETPOL-BLOCKS-PRUNING-AND-FINALITY-001",
        ),
        (
            "EVADE-W49-EDGE-FAST-RETRY",
            "relocated/w49/verify_hw.rs",
            "fn evaluate_silicon_boot_readiness() { println!(\"ok\"); }\n",
            ctx.srv_pallets,
            "EDGE-UNWRAP-FAST-RETRY-AND-OS-MBR-BOOT-FLAG-001",
        ),
        (
            "EVADE-W49-USB-ROOTHUB-PM",
            "relocated/w49/host_ops.rs",
            "pub fn run_power_tune() -> bool { true }\n",
            ctx.srv_pallets,
            "SRV-USB-ROOTHUB-PM-ON-AND-UPS-XHCI-TELEMETRY-001",
        ),
        (
            "EVADE-W49-NEXT-INTL-POSTS",
            "relocated/w49/messages.json",
            "{\"posts\": {\"title\": \"x\"}}\n",
            ctx.fc_pallets,
            "WEB-NEXT-INTL-POSTS-LOCALE-KEY-PARITY-001",
        ),
        (
            "EVADE-R139-HPKE-DUP",
            "code/tools/wetlab_hardware/dup_vault.py",
            "def _hpke_open_x25519_aad(enc, ct, sk, info, aad): return b''\n",
            ctx.res_pallets,
            "CRYPTO-HPKE-SSOT-001",
        ),
        (
            "EVADE-R139-MDM-DUP",
            "protocols/ios_research_kiosk/Kiosk.mobileconfig",
            "<plist><dict/></plist>\n",
            ctx.res_pallets,
            "BND-MDM-SSOT-001",
        ),
        (
            "EVADE-R139-WETLAB-SIM",
            "code/simulations/wearables_pipeline/bad_chat.py",
            "db = '~/Library/Messages/chat.db'\n",
            ctx.res_pallets,
            "BND-WETLAB-LOCATION-001",
        ),
        (
            "EVADE-R139-EVAL-SKIP",
            "code/simulations/wearables_pipeline/evaluate_pilot1_concordance.py",
            "def ingest_freshcredit_bundle_into_db(): pass\n",
            ctx.res_pallets,
            "EVAL-BUNDLE-TOTALITY-001",
        ),
        (
            "EVADE-R139-BIO-LIC",
            "code/empirical/genomics_panel/docas_genomics/bio_proxy.py",
            "IDX = 'https://packagefeedproxy.microsoft.io/pypi/simple/'\n",
            ctx.res_pallets,
            "CUSTODY-BIO-LICENSE-AND-MODAL-001",
        ),
        (
            "EVADE-R138-FC-RAW-BUILDER",
            "relocated/r138_fc/any_service.rs",
            "async fn x() { let _ = Builder::new_remote(u, t).build().await; }\n",
            ctx.fc_pallets,
            "SQLD-WORKSPACE-NO-RAW-REMOTE-BUILDER-OR-PIPELINE-001",
        ),
        (
            "EVADE-R138-FC-EDGE-REPLAY",
            "relocated/r138_fc/edge_worker.js",
            "function isFailoverReplaySafe(r) { return r.method === \"PUT\"; }\n",
            ctx.fc_pallets,
            "EDGE-FAILOVER-GATEWAY-ONLY-AND-RFC9110-SAFE-REPLAY-001",
        ),
        (
            "EVADE-R138-FC-ANDROID-BIO",
            "relocated/r138_fc/BiometricAuthManager.kt",
            "override fun onAuthenticationFailed() { continuation.resume(mapOf()) }\n",
            ctx.fc_pallets,
            "NATIVE-ANDROID-BIOMETRIC-CALLBACK-HKDF-AND-VAULT-PARITY-001",
        ),
        (
            "EVADE-R138-FC-DP-L2CLIP",
            "relocated/r138_fc/fl_dp_mechanisms.rs",
            "pub fn add_gaussian_noise(values: &mut [f32], s: f64, c: f64) { let _ = (values, s, c); }\n",
            ctx.res_pallets,
            "DP-VECTOR-L2-CLIP-AND-SCALED-ERFCX-ANALYTIC-GAUSSIAN-001",
        ),
        (
            "EVADE-R138-FC-BIOSTAT-CONTOUR",
            "relocated/r138_fc/meta_funnel.rs",
            "fn generate_contour(contours: &[f64]) { let _ = contours; }\n",
            ctx.res_pallets,
            "BIOSTAT-FDR-F64-DUVAL-TWEEDIE-AND-SCALE-FREE-SENSITIVITY-001",
        ),
    ]);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_scanner_evasion_autoresearch_100pct_recall_zero_fp() {
        let report = run_scanner_autoresearch(Path::new("."), 1, 42, false);
        assert_eq!(report.false_positives, 0, "False positives on clean corpus");
        assert_eq!(
            report.true_positives, report.total_evasion_probes,
            "Missed evasion probes: {:?}",
            report.missed_probes
        );
        assert!((report.score - 1.0).abs() < 1e-9);
        for seed in [7u64, 42, 99] {
            let (tp, total, missed) =
                crate::autoresearch_holdout::evaluate_holdout_untagged_ood(seed);
            assert_eq!(
                tp, total,
                "Untagged OOD holdout missed on seed {seed}: {missed:?}"
            );
        }
    }

    #[test]
    fn test_in_memory_workspace_mutation_power_agents_rules() {
        let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
        let mutations = [
            (
                "crates/agent-core/src/inference.rs",
                "pub fn is_local_inference_url(url: &str) -> bool {\n    let Ok(parsed) = url::Url::parse(url.trim()) else { return false; };\n    if !parsed.username().is_empty() || parsed.password().is_some() { return false; }\n    true\n}\n",
                "if !parsed.username().is_empty() || parsed.password().is_some() { return false; }",
                "",
                "AI-SSRF-USERINFO-001",
            ),
            (
                "crates/agent-service/src/lib.rs",
                "async fn mcp_rpc_handler() {\n    let _ = cell.keyring.mcp_api_token();\n    if headers.contains_key(ORIGIN) {}\n    let v = \"MCP-Protocol-Version\"; let p = \"2025-06-18\";\n    let _ = cell.mcp.call_tool(GovernorRole::Research, name, args).await;\n}\n",
                "GovernorRole::Research",
                "GovernorRole::Secretary",
                "MCP-2025-SPEC-AUTH-001",
            ),
            (
                "crates/agent-service/src/sweeps_ext.rs",
                "pub fn compute_by_fdr_summary(store: &OutboxStore, entity: EntitySlug) -> (usize, usize) {\n    let _ = phipson_smyth_platform_pvals(&[], entity);\n    (0, 0)\n}\n",
                "phipson_smyth_platform_pvals(&[], entity)",
                "fisher_exact_upper_tail_p(1, 10, 1, 10)",
                "BANDIT-PHIPSON-SMYTH-001",
            ),
        ];
        for (rel, baseline, pat, repl, expected_rule) in mutations {
            let clean_hits = crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new(rel),
                baseline,
                &ag_pallets,
            );
            assert!(
                !clean_hits.iter().any(|f| f.rule_code == expected_rule),
                "Clean baseline unexpectedly triggered {expected_rule}"
            );
            let mutated = baseline.replacen(pat, repl, 1);
            let mut_hits = crate::boundary_rules::scan_file_boundaries(
                Path::new("."),
                Path::new(rel),
                &mutated,
                &ag_pallets,
            );
            assert!(
                mut_hits.iter().any(|f| f.rule_code == expected_rule),
                "In-memory workspace mutation missed {expected_rule} on {rel}"
            );
        }
    }

    #[test]
    fn test_live_tree_subtractive_autoresearch_power_r33() {
        let pallets_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/pallets.rs");
        let live_src = std::fs::read_to_string(&pallets_path).expect("read pallets.rs");
        let core_pallets = BTreeSet::from([PalletKind::Core]);
        let clean = crate::boundary_rules::scan_file_boundaries(
            Path::new("."),
            Path::new("crates/ais-core/src/pallets.rs"),
            &live_src,
            &core_pallets,
        );
        assert!(
            !clean
                .iter()
                .any(|f| f.rule_code == "AIS-MANIFEST-PARSE-001"),
            "Live pallets.rs unexpectedly violated AIS-MANIFEST-PARSE-001"
        );
        let sabotaged = live_src.replacen("load_manifest_checked", "load_manifest_silently", 2);
        let hits = crate::boundary_rules::scan_file_boundaries(
            Path::new("."),
            Path::new("crates/ais-core/src/pallets.rs"),
            &sabotaged,
            &core_pallets,
        );
        assert!(
            hits.iter().any(|f| f.rule_code == "AIS-MANIFEST-PARSE-001"),
            "Live subtractive mutation missed AIS-MANIFEST-PARSE-001"
        );
    }

    #[test]
    fn test_live_tree_subtractive_autoresearch_power_r34() {
        let mut_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/mutation.rs");
        let live_src = std::fs::read_to_string(&mut_path).expect("read mutation.rs");
        let core_pallets = BTreeSet::from([PalletKind::Core]);
        let clean = crate::boundary_rules::scan_file_boundaries(
            Path::new("."),
            Path::new("crates/ais-core/src/mutation.rs"),
            &live_src,
            &core_pallets,
        );
        assert!(
            !clean
                .iter()
                .any(|f| f.rule_code == "MUTATION-PARTIAL-OUTCOMES-001"),
            "Live mutation.rs unexpectedly violated MUTATION-PARTIAL-OUTCOMES-001"
        );
        let sabotaged = live_src.replace("is_outcomes_complete", "is_outcomes_unchecked");
        let hits = crate::boundary_rules::scan_file_boundaries(
            Path::new("."),
            Path::new("crates/ais-core/src/mutation.rs"),
            &sabotaged,
            &core_pallets,
        );
        assert!(
            hits.iter()
                .any(|f| f.rule_code == "MUTATION-PARTIAL-OUTCOMES-001"),
            "Live subtractive mutation missed MUTATION-PARTIAL-OUTCOMES-001"
        );
    }

    #[test]
    fn test_live_cross_workspace_subtractive_autoresearch_power_r35() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(agents_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
            .map(|dev| dev.join("agents"))
            .filter(|p| p.join("Cargo.toml").is_file())
        else {
            return;
        };
        let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
        let live_cases = [
            (
                "crates/agent-roles/src/secretary_tunnel.rs",
                "format_rfc5321_data_body",
                "identity_body",
                "MAIL-RFC5321-DOTSTUFF-001",
            ),
            (
                "crates/agent-roles/src/meet_jitsi.rs",
                "expected_host",
                "ignored_host",
                "MEET-JITSI-HOST-AND-MODE-001",
            ),
            (
                "crates/agent-core/src/bandit.rs",
                "EPSILON_EXPLORE",
                "ZERO_EXPLORE",
                "BANDIT-EPSILON-PROPENSITY-001",
            ),
            (
                "crates/agent-core/src/entity_cell_crypto.rs",
                "ring.secret(slot).is_none()",
                "true",
                "KEYRING-ENTITY-PRECEDENCE-001",
            ),
        ];
        for (rel, needle, repl, expected_rule) in live_cases {
            let live_src =
                std::fs::read_to_string(agents_root.join(rel)).expect("read live agent file");
            let clean = crate::boundary_rules::scan_file_boundaries(
                &agents_root,
                Path::new(rel),
                &live_src,
                &ag_pallets,
            );
            assert!(
                !clean.iter().any(|f| f.rule_code == expected_rule),
                "Clean live file {rel} unexpectedly triggered {expected_rule}"
            );
            let sabotaged = live_src.replace(needle, repl);
            let hits = crate::boundary_rules::scan_file_boundaries(
                &agents_root,
                Path::new(rel),
                &sabotaged,
                &ag_pallets,
            );
            assert!(
                hits.iter().any(|f| f.rule_code == expected_rule),
                "Live cross-workspace subtractive mutation missed {expected_rule} on {rel}"
            );
        }
    }

    #[test]
    fn test_live_cross_workspace_subtractive_autoresearch_power_r36() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(agents_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
            .map(|dev| dev.join("agents"))
            .filter(|p| p.join("Cargo.toml").is_file())
        else {
            return;
        };
        let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
        let live_cases = [
            (
                "crates/agent-core/src/inference.rs",
                "SlotLeaseGuard",
                "DroppedLease",
                "GPU-SLOT-RAII-GUARD-001",
            ),
            (
                "crates/agent-roles/src/security.rs",
                "next_page_token",
                "ignored_page_token",
                "OSV-BATCH-PAGINATION-PRIORITY-001",
            ),
            (
                "crates/agent-core/src/cell_store.rs",
                "TransactionBehavior::Immediate",
                "TransactionBehavior::Deferred",
                "TASK-CLAIM-ATOMIC-LEASE-001",
            ),
            (
                "crates/agent-roles/src/crm_hygiene.rs",
                "release_claimed_tasks",
                "ignore_failed_tasks",
                "LEAD-HANDOFF-NO-SILENT-DROP-001",
            ),
            (
                "crates/eventmanager-agent/src/lib.rs",
                "Url::parse",
                "raw_url.split('/')",
                "DOMAIN-CANONICAL-AUTHORITY-001",
            ),
        ];
        for (rel, needle, repl, expected_rule) in live_cases {
            let live_src =
                std::fs::read_to_string(agents_root.join(rel)).expect("read live agent file");
            let clean = crate::boundary_rules::scan_file_boundaries(
                &agents_root,
                Path::new(rel),
                &live_src,
                &ag_pallets,
            );
            assert!(
                !clean.iter().any(|f| f.rule_code == expected_rule),
                "Clean live file {rel} unexpectedly triggered {expected_rule}"
            );
            let sabotaged = live_src.replace(needle, repl);
            let hits = crate::boundary_rules::scan_file_boundaries(
                &agents_root,
                Path::new(rel),
                &sabotaged,
                &ag_pallets,
            );
            assert!(
                hits.iter().any(|f| f.rule_code == expected_rule),
                "Live cross-workspace subtractive mutation missed {expected_rule} on {rel}"
            );
        }
    }

    #[test]
    fn test_live_cross_workspace_subtractive_autoresearch_power_r37() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(agents_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
            .map(|dev| dev.join("agents"))
            .filter(|p| p.join("Cargo.toml").is_file())
        else {
            return;
        };
        let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
        let live_cases = [
            (
                "crates/agent-roles/src/mail_audit.rs",
                "read_exact",
                "read_until_mock",
                "IMAP-LITERAL-FRAMING-001",
            ),
            (
                "crates/agent-roles/src/secretary_imap.rs",
                "read_imap_greeting",
                "ignore_greeting",
                "IMAP-LITERAL-FRAMING-001",
            ),
            (
                "crates/agent-service/src/scheduler.rs",
                "logged_propensity",
                "posthoc_prop",
                "BANDIT-INTERVENTIONAL-PROPENSITY-001",
            ),
            (
                "crates/agent-service/src/sweeps_ext.rs",
                "compute_martingale_simplex_pvals",
                "compute_unweighted_pvals",
                "BANDIT-INTERVENTIONAL-PROPENSITY-001",
            ),
            (
                "crates/agent-service/src/entity_cell.rs",
                "self.replay.checkpoint_truncate()",
                "// skip replay",
                "SQLITE-CELL-COMPLETE-LIFECYCLE-001",
            ),
        ];
        for (rel, needle, repl, expected_rule) in live_cases {
            let live_src =
                std::fs::read_to_string(agents_root.join(rel)).expect("read live agent file");
            let clean = crate::boundary_rules::scan_file_boundaries(
                &agents_root,
                Path::new(rel),
                &live_src,
                &ag_pallets,
            );
            assert!(
                !clean.iter().any(|f| f.rule_code == expected_rule),
                "Clean live file {rel} unexpectedly triggered {expected_rule}"
            );
            let sabotaged = live_src.replace(needle, repl);
            let hits = crate::boundary_rules::scan_file_boundaries(
                &agents_root,
                Path::new(rel),
                &sabotaged,
                &ag_pallets,
            );
            assert!(
                hits.iter().any(|f| f.rule_code == expected_rule),
                "Live cross-workspace subtractive mutation missed {expected_rule} on {rel}"
            );
        }
    }

    #[test]
    fn test_metamorphic_rename_and_decoy_invariance_r35_r37() {
        let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
        // Renamed local variables in dispatch_daily_role_digests must NOT trigger false positive
        let clean_renamed = r#"
            pub async fn dispatch_daily_role_digests() {
                let any_board = matches!(pkt.scope, SecretaryScope::BoardAll);
                let did_send = true;
                if !did_send { let _ = store.release_claimed_tasks(&ids, now); }
            }
        "#;
        let fp_hits = crate::boundary_rules::scan_file_boundaries(
            Path::new("."),
            Path::new("crates/agent-roles/src/secretary_tunnel.rs"),
            clean_renamed,
            &ag_pallets,
        );
        assert!(
            !fp_hits
                .iter()
                .any(|f| f.rule_code == "SECRETARY-DRAFT-COMPLETION-SCOPE-001"),
            "Renaming local variables triggered false positive: {fp_hits:?}"
        );

        // Decoy comment containing Url::parse must NOT suppress DOMAIN-CANONICAL-AUTHORITY-001
        let decoy_bad = r#"
            pub fn clean_company_domain(u: &str, c: &str) -> String {
                // previously considered url::Url::parse(u)
                u.split('/').next().unwrap_or("").to_string()
            }
        "#;
        let fn_hits = crate::boundary_rules::scan_file_boundaries(
            Path::new("."),
            Path::new("crates/eventmanager-agent/src/lib.rs"),
            decoy_bad,
            &ag_pallets,
        );
        assert!(
            fn_hits
                .iter()
                .any(|f| f.rule_code == "DOMAIN-CANONICAL-AUTHORITY-001"),
            "Decoy comment bypassed DOMAIN-CANONICAL-AUTHORITY-001"
        );
    }

    #[test]
    fn test_live_cross_workspace_subtractive_autoresearch_power_r38() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(agents_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
            .map(|dev| dev.join("agents"))
            .filter(|p| p.join("Cargo.toml").is_file())
        else {
            return;
        };
        let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
        let live_cases = [
            (
                "crates/agent-service/src/lib.rs",
                "!req.is_object()",
                "false",
                "MCP-ORIGIN-URL-PARSE-AND-JSONRPC-001",
            ),
            (
                "crates/agent-roles/src/meet_jitsi.rs",
                "Url::parse",
                "noop_parse",
                "JITSI-JWT-SUB-XMPP-DOMAIN-001",
            ),
            (
                "crates/agent-core/src/outbox.rs",
                "WHERE created_at < ?1",
                "WHERE resolved=1 AND created_at < ?1",
                "CAL-WEBHOOK-STRICT-TRIGGER-001",
            ),
            (
                "crates/agent-roles/src/secretary.rs",
                "create_new(true)",
                "create(true)",
                "SECRETARY-ARCHIVE-0600-ATOMIC-001",
            ),
        ];
        for (rel, needle, repl, expected_rule) in live_cases {
            let live_src =
                std::fs::read_to_string(agents_root.join(rel)).expect("read live agent file");
            let clean = crate::boundary_rules::scan_file_boundaries(
                &agents_root,
                Path::new(rel),
                &live_src,
                &ag_pallets,
            );
            assert!(
                !clean.iter().any(|f| f.rule_code == expected_rule),
                "Clean live file {rel} unexpectedly triggered {expected_rule}"
            );
            let sabotaged = live_src.replace(needle, repl);
            let hits = crate::boundary_rules::scan_file_boundaries(
                &agents_root,
                Path::new(rel),
                &sabotaged,
                &ag_pallets,
            );
            assert!(
                hits.iter().any(|f| f.rule_code == expected_rule),
                "Live cross-workspace subtractive mutation missed {expected_rule} on {rel}"
            );
        }
    }

    #[test]
    fn test_live_cross_workspace_subtractive_autoresearch_power_r39() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(agents_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
            .map(|dev| dev.join("agents"))
            .filter(|p| p.join("Cargo.toml").is_file())
        else {
            return;
        };
        let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
        let live_cases = [
            (
                "crates/agent-core/src/entity_cell_crypto.rs",
                "EntitySlug::FreshcreditXyz",
                "EntitySlug::FreshcreditCom",
                "KEYRING-STRICT-ENTITY-ISOLATION-001",
            ),
            (
                "crates/agent-service/src/lib.rs",
                "is_allowed_mcp_origin(entity, origin)",
                "is_allowed_mcp_origin(origin)",
                "MCP-TRANSPORT-PARITY-002",
            ),
            (
                "crates/agent-core/src/inference.rs",
                "0xc0",
                "0x00",
                "SSRF-CGNAT-AND-RPC-ALLOWLIST-001",
            ),
            (
                "crates/agent-service/src/sweeps_ext.rs",
                "project_bounded_simplex",
                "noop_simplex",
                "STAT-MARTINGALE-SIMPLEX-CONSERVATION-001",
            ),
            (
                "crates/agent-roles/src/secretary_imap.rs",
                "claim_pending_tasks_by_kind",
                "claim_pending_tasks",
                "SQLITE-SINGLE-HANDLE-AND-TASK-KIND-001",
            ),
        ];
        for (rel, needle, repl, expected_rule) in live_cases {
            let live_src =
                std::fs::read_to_string(agents_root.join(rel)).expect("read live agent file");
            let clean = crate::boundary_rules::scan_file_boundaries(
                &agents_root,
                Path::new(rel),
                &live_src,
                &ag_pallets,
            );
            assert!(
                !clean.iter().any(|f| f.rule_code == expected_rule),
                "Clean live file {rel} unexpectedly triggered {expected_rule}"
            );
            let sabotaged = live_src.replace(needle, repl);
            let hits = crate::boundary_rules::scan_file_boundaries(
                &agents_root,
                Path::new(rel),
                &sabotaged,
                &ag_pallets,
            );
            assert!(
                hits.iter().any(|f| f.rule_code == expected_rule),
                "Live cross-workspace subtractive mutation missed {expected_rule} on {rel}"
            );
        }
    }

    #[test]
    fn test_live_cross_workspace_subtractive_autoresearch_power_r40() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(agents_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
            .map(|dev| dev.join("agents"))
            .filter(|p| p.join("Cargo.toml").is_file())
        else {
            return;
        };
        let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
        let live_cases = [
            (
                "crates/agent-roles/src/crm_hygiene.rs",
                "agent_report_object_spec()",
                "noop_spec()",
                "TWENTY-SCHEMA-PAYLOAD-BIJECTION-001",
            ),
            (
                "crates/agent-roles/src/lead.rs",
                "!st.is_success()",
                "false",
                "TWENTY-SCHEMA-PAYLOAD-BIJECTION-001",
            ),
            (
                "crates/agent-service/src/lib.rs",
                "complete_crm_task_from_webhook",
                "noop_complete",
                "TWENTY-WEBHOOK-ECHO-GUARD-001",
            ),
            (
                "crates/agent-roles/src/secretary_crm.rs",
                "mark_crm_activity_synced",
                "noop_mark",
                "CRM-REPORT-IDEMPOTENT-DEDUP-001",
            ),
        ];
        for (rel, needle, repl, expected_rule) in live_cases {
            let live_src =
                std::fs::read_to_string(agents_root.join(rel)).expect("read live agent file");
            let clean = crate::boundary_rules::scan_file_boundaries(
                &agents_root,
                Path::new(rel),
                &live_src,
                &ag_pallets,
            );
            assert!(
                !clean.iter().any(|f| f.rule_code == expected_rule),
                "Clean live file {rel} unexpectedly triggered {expected_rule}"
            );
            let sabotaged = live_src.replace(needle, repl);
            let hits = crate::boundary_rules::scan_file_boundaries(
                &agents_root,
                Path::new(rel),
                &sabotaged,
                &ag_pallets,
            );
            assert!(
                hits.iter().any(|f| f.rule_code == expected_rule),
                "Live cross-workspace subtractive mutation missed {expected_rule} on {rel}"
            );
        }
    }

    #[test]
    fn test_live_cross_workspace_subtractive_autoresearch_power_r42() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(dev_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return;
        };
        let agents_root = dev_root.join("agents");
        let srv_root = dev_root.join("shigaki-srv");
        if !agents_root.join("Cargo.toml").is_file() {
            return;
        }
        let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
        let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        let live_cases = [
            (
                &agents_root,
                &ag_pallets,
                "crates/agent-roles/src/crm_hygiene.rs",
                "vet_inbound_lead_deterministically",
                "noop_vet",
                "APOLLO-ENRICH-WRITEBACK-001",
            ),
            (
                &agents_root,
                &ag_pallets,
                "crates/agent-mcp/src/crm_analytics.rs",
                "is_readonly_hogql",
                "always_true_hogql",
                "LEAD-ANALYTICS-CLOSED-LOOP-001",
            ),
            (
                &agents_root,
                &ag_pallets,
                "crates/agent-service/src/entity_cell.rs",
                "prune_stale_cell_tables",
                "skip_cell_prune",
                "BANDIT-CAUSAL-REWARD-PURITY-001",
            ),
            (
                &agents_root,
                &ag_pallets,
                "crates/agent-roles/src/secretary_imap.rs",
                "should_trash_secretary_garbage",
                "always_keep_garbage",
                "MAIL-GARBAGE-TRASH-SIEVE-001",
            ),
        ];
        for (root, pallets, rel, needle, repl, expected_rule) in live_cases {
            let live_src = std::fs::read_to_string(root.join(rel)).expect("read live file");
            let clean = crate::boundary_rules::scan_file_boundaries(
                root,
                Path::new(rel),
                &live_src,
                pallets,
            );
            assert!(
                !clean.iter().any(|f| f.rule_code == expected_rule),
                "Clean live file {rel} unexpectedly triggered {expected_rule}"
            );
            let sabotaged = live_src.replace(needle, repl);
            let hits = crate::boundary_rules::scan_file_boundaries(
                root,
                Path::new(rel),
                &sabotaged,
                pallets,
            );
            assert!(
                hits.iter().any(|f| f.rule_code == expected_rule),
                "Live cross-workspace subtractive mutation missed {expected_rule} on {rel}"
            );
        }
        if srv_root
            .join("infra/mail/sieve/10-garbage-to-trash.sieve")
            .is_file()
        {
            let sieve_rel = "infra/mail/sieve/10-garbage-to-trash.sieve";
            let sieve_src = std::fs::read_to_string(srv_root.join(sieve_rel)).expect("sieve");
            let sabotaged = sieve_src.replace("KNOWN_GOOD_SENDER_DOMAIN", "UNKNOWN_DOMAIN");
            let hits = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(sieve_rel),
                &sabotaged,
                &srv_pallets,
            );
            assert!(hits
                .iter()
                .any(|f| f.rule_code == "MAIL-GARBAGE-TRASH-SIEVE-001"));
        }
    }

    #[test]
    fn test_live_cross_workspace_subtractive_autoresearch_power_r43() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(dev_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return;
        };
        let agents_root = dev_root.join("agents");
        let srv_root = dev_root.join("shigaki-srv");
        if !agents_root.join("Cargo.toml").is_file() {
            return;
        }
        let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
        let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        let live_cases = [
            (
                &agents_root,
                &ag_pallets,
                "crates/agent-service/src/sweeps_ext.rs",
                "emit_probe_degradation",
                "noop_degradation",
                "CANARY-NO-SQLD-SELF-SUBSTITUTION-001",
            ),
            (
                &agents_root,
                &ag_pallets,
                "crates/agent-roles/src/security.rs",
                "audit_substrate_rpc_finality",
                "noop_substrate_rpc",
                "SUBSTRATE-GRANDPA-FINALITY-LAG-001",
            ),
            (
                &agents_root,
                &ag_pallets,
                "crates/agent-service/src/lib.rs",
                "constant_time_compare_secrets(provided, expected)",
                "provided == expected",
                "NO-LEGACY-NODE-CRM-INTEGRATIONS-001",
            ),
            (
                &agents_root,
                &ag_pallets,
                "crates/agent-roles/src/research.rs",
                "corporate_gov_enabled",
                "always_corp",
                "RESEARCH-NO-TAUTOLOGICAL-EMBED-001",
            ),
            (
                &srv_root,
                &srv_pallets,
                "infra/k8s/06-blockchain.yaml",
                "--unsafe-rpc-external",
                "--rpc-external",
                "SUBSTRATE-GRANDPA-FINALITY-LAG-001",
            ),
            (
                &srv_root,
                &srv_pallets,
                "infra/k8s/11-agent-service.yaml",
                "PROD_API_URL_COM",
                "UNUSED_API_URL",
                "CANARY-NO-SQLD-SELF-SUBSTITUTION-001",
            ),
        ];
        for (root, pallets, rel, needle, repl, expected_rule) in live_cases {
            let live_src = std::fs::read_to_string(root.join(rel)).expect("read live file");
            let clean = crate::boundary_rules::scan_file_boundaries(
                root,
                Path::new(rel),
                &live_src,
                pallets,
            );
            assert!(
                !clean.iter().any(|f| f.rule_code == expected_rule),
                "Clean live file {rel} unexpectedly triggered {expected_rule}"
            );
            let sabotaged = live_src.replace(needle, repl);
            let hits = crate::boundary_rules::scan_file_boundaries(
                root,
                Path::new(rel),
                &sabotaged,
                pallets,
            );
            assert!(
                hits.iter().any(|f| f.rule_code == expected_rule),
                "Live cross-workspace subtractive mutation missed {expected_rule} on {rel}"
            );
        }
    }

    #[test]
    fn test_live_cross_workspace_subtractive_autoresearch_power_r71() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(dev_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return;
        };
        let agents_root = dev_root.join("agents");
        if !agents_root.join("Cargo.toml").is_file() {
            return;
        }
        let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
        let live_cases = [
            (
                "crates/agent-core/src/verifier.rs",
                "FC-GINA-001",
                "ALLOW_BIOLOGICAL",
                "SIM-CATALOG-NO-STUBS-AND-GINA-SCOPE-001",
            ),
            (
                "crates/agent-roles/src/research_cascade.rs",
                "hydrate_simulation_from_github",
                "skip_hydration",
                "SIM-CATALOG-NO-STUBS-AND-GINA-SCOPE-001",
            ),
            (
                "crates/agent-roles/src/crm_hygiene.rs",
                "updateOneField",
                "noopField",
                "TWENTY-ENUM-AND-RECORD-EDITOR-BIJECTION-001",
            ),
            (
                "crates/agent-roles/src/twenty_layout.rs",
                "upsertFieldsWidget",
                "noopFieldsWidget",
                "TWENTY-ENUM-AND-RECORD-EDITOR-BIJECTION-001",
            ),
            (
                "crates/agent-roles/src/twenty_layout.rs",
                "deleteNavigationMenuItem",
                "keepNavigationMenuItem",
                "TWENTY-SIDEBAR-AND-DASHBOARD-HOOK-PARITY-001",
            ),
            (
                "crates/agent-roles/src/twenty_dashboards.rs",
                "detect_widget_uses_grid_position",
                "assume_modern_pos",
                "TWENTY-SIDEBAR-AND-DASHBOARD-HOOK-PARITY-001",
            ),
            (
                "crates/agent-service/src/scheduler.rs",
                "reconcile_twenty_navigation_and_views",
                "skip_twenty_navigation",
                "COLD-SATELLITE-HYGIENE-PARITY-001",
            ),
        ];
        for (rel, needle, repl, expected_rule) in live_cases {
            let live_src = std::fs::read_to_string(agents_root.join(rel)).expect("read live file");
            let clean = crate::boundary_rules::scan_file_boundaries(
                &agents_root,
                Path::new(rel),
                &live_src,
                &ag_pallets,
            );
            assert!(
                !clean.iter().any(|f| f.rule_code == expected_rule),
                "Clean live file {rel} unexpectedly triggered {expected_rule}: {clean:?}"
            );
            let sabotaged = live_src.replace(needle, repl);
            let hits = crate::boundary_rules::scan_file_boundaries(
                &agents_root,
                Path::new(rel),
                &sabotaged,
                &ag_pallets,
            );
            assert!(
                hits.iter().any(|f| f.rule_code == expected_rule),
                "Live cross-workspace subtractive mutation missed {expected_rule} on {rel}"
            );
        }
    }

    #[test]
    fn test_live_cross_workspace_subtractive_autoresearch_power_r74() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(dev_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return;
        };
        let agents_root = dev_root.join("agents");
        if !agents_root.join("Cargo.toml").is_file() {
            return;
        }
        let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
        let live_cases = [
            (
                "crates/agent-roles/src/crm_hygiene.rs",
                "{ webhooks { id targetUrl operations } }",
                "{ webhooks(paging: { first: 50 }) { edges { node { id targetUrl operations } } } }",
                "TWENTY-WEBHOOK-METADATA-FLAT-QUERY-001",
            ),
            (
                "crates/agent-roles/src/secretary_crm.rs",
                "canonical_probe_slug",
                "raw_title_noop",
                "CRM-REPORT-AND-TASK-PROBE-BIJECTION-001",
            ),
            (
                "crates/agent-roles/src/mail_audit.rs",
                "is_credential_phishing_or_solicitation",
                "noop_phish_check",
                "MAIL-PHISHING-SIEVE-NO-P1-AMPLIFY-001",
            ),
            (
                "crates/agent-service/src/scheduler.rs",
                "\"eod:rollup_utc_day\"",
                "\"unused_key\"; static L: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0); let _ =",
                "EOD-ROLLUP-PER-ENTITY-WATERMARK-001",
            ),
            (
                "crates/agent-service/src/scheduler.rs",
                "secret(\"STRIPE_SECRET\")",
                "secret(\"STRIPE_SECRET_KEY\")",
                "KEYRING-SLOT-CALLER-BIJECTION-001",
            ),
            (
                "crates/agent-mcp/src/crm_analytics.rs",
                "probe_origin_web_vitals_https",
                "skip_origin_vitals",
                "RESEARCH-SIGNAL-AND-WEB-VITALS-SINK-PARITY-001",
            ),
            (
                "crates/agent-service/src/sweeps_ext.rs",
                "cat:cs.CR OR cat:cs.AI",
                "cat:cs.CR+OR+cat:cs.AI",
                "RESEARCH-SIGNAL-AND-WEB-VITALS-SINK-PARITY-001",
            ),
        ];
        for (rel, needle, repl, expected_rule) in live_cases {
            let live_src = std::fs::read_to_string(agents_root.join(rel)).expect("read live file");
            let clean = crate::boundary_rules::scan_file_boundaries(
                &agents_root,
                Path::new(rel),
                &live_src,
                &ag_pallets,
            );
            assert!(
                !clean.iter().any(|f| f.rule_code == expected_rule),
                "Clean live file {rel} unexpectedly triggered {expected_rule}: {clean:?}"
            );
            let sabotaged = live_src.replace(needle, repl);
            let hits = crate::boundary_rules::scan_file_boundaries(
                &agents_root,
                Path::new(rel),
                &sabotaged,
                &ag_pallets,
            );
            assert!(
                hits.iter().any(|f| f.rule_code == expected_rule),
                "Live cross-workspace subtractive mutation missed {expected_rule} on {rel}"
            );
        }
    }

    #[test]
    fn test_live_freshcredit_subtractive_autoresearch_power_r78() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(dev_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return;
        };
        let fc_root = dev_root.join("freshcredit");
        if !fc_root.join("migrations/unified_schema.sql").is_file() {
            return;
        }
        let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        let live_cases = [
            (
                "apps/product/engine/src/repositories/data_plane.rs",
                "chunks(200)",
                "chunks_removed(200); let _ = vec![\"(?, ?, ?)\"; 2].join(\", \")",
                "SQL-BULK-BIND-CHUNK-AND-DP-FINITE-CHECK-001",
            ),
            (
                "migrations/unified_schema.sql",
                "BEFORE INSERT ON data_plane_tenant_privacy_budget",
                "BEFORE NOOP ON data_plane_tenant_privacy_budget",
                "SQL-BULK-BIND-CHUNK-AND-DP-FINITE-CHECK-001",
            ),
            (
                "apps/service/crm/src/logic-functions/src/logic-functions/twenty-graphql.logic-function.ts",
                "FRAGMENT_SPREAD",
                "INLINE_ONLY_NO_SPREAD",
                "GRAPHQL-EXPANDED-FRAGMENT-AND-DIRECTIVE-GUARD-001",
            ),
            (
                "apps/product/app/static/js/dashboard-notifications.js",
                "WHERE user_id = ?",
                "",
                "JS-SQL-MULTI-TENANT-UPDATE-WHERE-001",
            ),
            (
                "apps/product/app/static/js/user-profile-service.js",
                "WHERE user_id = ?",
                "",
                "JS-SQL-MULTI-TENANT-UPDATE-WHERE-001",
            ),
            (
                "apps/product/website/pnpm-workspace.yaml",
                "allowBuilds:",
                "onlyBuiltDependencies:",
                "POLYGLOT-TEST-GATE-PARITY-001",
            ),
            (
                "xtask/src/workspace_validator.rs",
                "vitest",
                "noop_runner",
                "POLYGLOT-TEST-GATE-PARITY-001",
            ),
        ];
        for (rel, needle, repl, expected_rule) in live_cases {
            let live_src =
                std::fs::read_to_string(fc_root.join(rel)).expect("read live freshcredit file");
            let clean = crate::boundary_rules::scan_file_boundaries(
                &fc_root,
                Path::new(rel),
                &live_src,
                &fc_pallets,
            );
            assert!(
                !clean.iter().any(|f| f.rule_code == expected_rule),
                "Clean live file {rel} unexpectedly triggered {expected_rule}: {clean:?}"
            );
            let sabotaged = live_src.replace(needle, repl);
            let hits = crate::boundary_rules::scan_file_boundaries(
                &fc_root,
                Path::new(rel),
                &sabotaged,
                &fc_pallets,
            );
            assert!(
                hits.iter().any(|f| f.rule_code == expected_rule),
                "Live freshcredit subtractive mutation missed {expected_rule} on {rel}"
            );
        }
    }

    #[test]
    fn test_live_cross_workspace_subtractive_autoresearch_power_r75_r79() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(dev_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return;
        };
        let srv_root = dev_root.join("shigaki-srv");
        if !srv_root.join("Cargo.toml").is_file() {
            return;
        }
        let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        let live_cases = [
            (
                "infra/mail/docker-compose.mail.yml",
                "name: sovereign-mail",
                "# name removed",
                "DOCKER-COMPOSE-EXPLICIT-PROJECT-NAME-001",
            ),
            (
                "infra/k8s/04-entity-satellites.yaml",
                "mountPath: /var/lib/postgresql/data",
                "mountPath: /tmp/unused",
                "K8S-OCI-IMAGE-VOLUME-MOUNT-TOTALITY-001",
            ),
            (
                "crates/shigaki-srv/src/dr/verify.rs",
                "\"--security-opt=no-new-privileges:true\"",
                "\"--network=none\"",
                "DR-CHAOS-SANDBOX-RAM-MOUNT-AND-RAII-001",
            ),
            (
                "crates/shigaki-srv/src/disk_healer.rs",
                "tokio::task::spawn_blocking",
                "std::convert::identity",
                "TOKIO-HEALER-AND-SHEDDER-SPAWN-BLOCKING-001",
            ),
            (
                "infra/systemd/wal-stream-push.service",
                "Type=oneshot",
                "Type=oneshot\nUser=root",
                "SYSTEMD-NO-EXPLICIT-USER-ROOT-WITH-SECCOMP-001",
            ),
            (
                "infra/systemd/unified-dr.service",
                "LockPersonality=yes",
                "# removed",
                "SYSTEMD-TIMER-AND-PERIPHERAL-SANDBOX-001",
            ),
            (
                "infra/k8s/09-prometheus.yaml",
                "avg_over_time(node_systemd_unit_state{state=\"failed\"}[1m]) >= 0.5",
                "node_systemd_unit_state{state=\"failed\"} == 1",
                "PROM-ONESHOT-FAILED-NYQUIST-WINDOW-001",
            ),
            (
                "crates/shigaki-srv/src/verify/mod.rs",
                "\"-verify_return_error\"",
                "\"-quiet\"",
                "TLS-VERIFY-HOSTNAME-AND-NO-SHELL-PIPE-001",
            ),
            (
                "crates/shigaki-srv/src/verify/mod.rs",
                "crate::ops::write_stdin_and_wait_checked(x509_child, &sc_out.stdout, \"openssl x509\")\n        .map_err(|_| format!(\"TLS cert expired or <{min_valid_secs}s for {host}\"))?;",
                "if crate::ops::write_stdin_and_wait_checked(x509_child, &sc_out.stdout, \"openssl x509\").is_ok() {}",
                "VERIFY-STDIN-CHECKED-FAIL-CLOSED-001",
            ),
            (
                "crates/shigaki-srv/src/main.rs",
                "flatten_daemon_task(\"gatekeeper\", gatekeeper),\n            flatten_daemon_task(\"alert_bridge\", alert_bridge),",
                "gatekeeper, alert_bridge,",
                "CLI-UNKNOWN-SUBCOMMAND-AND-TRY-JOIN-FLATTEN-001",
            ),
            (
                "crates/shigaki-srv/src/dr/verify.rs",
                "stream_reader_into_child_stdin_checked(gunzip, child, \"cluster ingest\")",
                "std::io::copy(&mut gunzip, &mut stdin)",
                "DR-SANDBOX-PG-TCP-READY-AND-PIPE-STDERR-001",
            ),
            (
                "crates/shigaki-srv/src/ops/beta_deploy.rs",
                "\"/usr/bin/install\",",
                "\"sh\", \"-c\",",
                "SRV-NO-SHELL-INTERP-PRIVILEGED-OPS-001",
            ),
            (
                "crates/shigaki-gcp-promoter/src/lib.rs",
                "pub promoter_secret: Zeroizing<String>,",
                "pub promoter_secret: String,",
                "SECRET-CONFIG-ZEROIZING-MEMORY-001",
            ),
            (
                "crates/shigaki-srv/src/psi.rs",
                "fn read_coord_env() -> Option<(String, zeroize::Zeroizing<String>)> {\n    let env_path = crate::ops::resolve_host_etc_path(COORD_ENV_PATH);\n    let env_txt = crate::ops::read_secret_file_zeroizing(&env_path, 16_384).ok()?;\n    let coord_url = shigaki_srv_common::shigv2::parse_dotenv_value(&env_txt, \"COORDINATOR_URL\")?;\n    let coord_secret =\n        shigaki_srv_common::shigv2::parse_dotenv_secret_zeroizing(&env_txt, \"COORDINATOR_SECRET\")?;",
                "fn read_coord_env() -> Option<(String, String)> {\n    let env_txt = std::fs::read_to_string(COORD_ENV_PATH).ok()?;\n    let mut coord_url = String::new();\n    let mut coord_secret = String::new();",
                "SECRET-CONFIG-ZEROIZING-MEMORY-001",
            ),
            (
                "infra/cloudflare/failover-worker.js",
                "atob(bodyB64);",
                "/* skip atob */",
                "EDGE-DO-WEBHOOK-INPUT-ATOB-AND-DLQ-PRUNE-001",
            ),
        ];
        for (rel, needle, repl, expected_rule) in live_cases {
            let live_src =
                std::fs::read_to_string(srv_root.join(rel)).expect("read live shigaki-srv file");
            let clean = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &live_src,
                &srv_pallets,
            );
            assert!(
                !clean.iter().any(|f| f.rule_code == expected_rule),
                "Clean live file {rel} unexpectedly triggered {expected_rule}: {clean:?}"
            );
            let sabotaged = live_src.replace(needle, repl);
            let hits = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &sabotaged,
                &srv_pallets,
            );
            assert!(
                hits.iter().any(|f| f.rule_code == expected_rule),
                "Live cross-workspace subtractive mutation missed {expected_rule} on {rel}"
            );
        }
    }

    #[test]
    fn test_live_freshcredit_subtractive_autoresearch_power_r81() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(dev_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return;
        };
        let fc_root = dev_root.join("freshcredit");
        if !fc_root
            .join("apps/product/adapters/src/plaid/client/helpers/storage.rs")
            .is_file()
        {
            return;
        }
        let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        let live_cases = [
            (
                "apps/product/adapters/src/plaid/client/helpers/storage.rs",
                "self.plaid_token_repo.store_item(&item).await?;",
                "let _ = \"INSERT INTO transactions_sync\";",
                "PLAID-ENCRYPTED-TOKEN-REPO-AND-POOL-001",
            ),
            (
                "apps/product/adapters/src/plaid/client/mod.rs",
                "plaid_token_repo: Arc<dyn PlaidTokenRepo>,",
                "legacy_pool: Arc<crate::database::ConnectionPool>,",
                "PLAID-ENCRYPTED-TOKEN-REPO-AND-POOL-001",
            ),
            (
                "apps/product/mcp/src/main.rs",
                "let Ok(parsed) = url::Url::parse(trimmed) else {",
                "if trimmed.starts_with(\"http://localhost:\") { return true; }\n    let Ok(parsed) = url::Url::parse(trimmed) else {",
                "MCP-ORIGIN-URL-AUTHORITY-AND-ENV-001",
            ),
            (
                "apps/service/crm/src/logic-functions/src/logic-functions/gcp-universal-query.logic-function.ts",
                "decodeURIComponent",
                "identityDecode",
                "CRM-OUTBOUND-TENANT-HOGQL-AND-STREAM-CAP-001",
            ),
            (
                "apps/service/crm/src/logic-functions/src/logic-functions/posthog-query.logic-function.ts",
                "if (!isReadonlyHogql(query))",
                "if (false)",
                "CRM-OUTBOUND-TENANT-HOGQL-AND-STREAM-CAP-001",
            ),
            (
                "apps/service/crm/src/logic-functions/src/logic-functions/github-universal-query.logic-function.ts",
                "normalizeGithubUrl(endpoint, queryParams)",
                "new URL(`https://api.github.com${endpoint}`).toString()",
                "CRM-OUTBOUND-TENANT-HOGQL-AND-STREAM-CAP-001",
            ),
            (
                "apps/service/crm/src/logic-functions/src/logic-functions/fetch-retry.ts",
                "maxResponseBytes",
                "unlimitedBytes",
                "CRM-OUTBOUND-TENANT-HOGQL-AND-STREAM-CAP-001",
            ),
            (
                "apps/product/app/src/services/user_database.rs",
                "self.shared_pool",
                "shared_wiring::connect_hardened(&self.shared_db)",
                "WEB-USER-DB-SHARED-POOL-001",
            ),
            (
                "apps/product/app/src/routes/auth/handlers/otp_claim.rs",
                ".connect_shared_hardened()",
                "; let _ = shared_wiring::connect_hardened(&state.user_db_service.shared_db())",
                "WEB-USER-DB-SHARED-POOL-001",
            ),
        ];
        for (rel, needle, repl, expected_rule) in live_cases {
            let live_src =
                std::fs::read_to_string(fc_root.join(rel)).expect("read live freshcredit file");
            let clean = crate::boundary_rules::scan_file_boundaries(
                &fc_root,
                Path::new(rel),
                &live_src,
                &fc_pallets,
            );
            assert!(
                !clean.iter().any(|f| f.rule_code == expected_rule),
                "Clean live file {rel} unexpectedly triggered {expected_rule}: {clean:?}"
            );
            let sabotaged = live_src.replace(needle, repl);
            let hits = crate::boundary_rules::scan_file_boundaries(
                &fc_root,
                Path::new(rel),
                &sabotaged,
                &fc_pallets,
            );
            assert!(
                hits.iter().any(|f| f.rule_code == expected_rule),
                "Live freshcredit r81 subtractive mutation missed {expected_rule} on {rel}"
            );
        }
    }

    #[test]
    fn test_live_freshcredit_subtractive_autoresearch_power_r87() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(dev_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return;
        };
        let fc_root = dev_root.join("freshcredit");
        if !fc_root
            .join("apps/product/adapters/src/database.rs")
            .is_file()
        {
            return;
        }
        let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        let live_cases = [
            (
                "apps/product/adapters/src/database.rs",
                "pub struct LibSqlUserRepo {",
                "#[allow(clippy::disallowed_types)]\npub struct ConnectionPool { local_client: Arc<LocalClient> }\npub struct LibSqlUserRepo {",
                "ZERO-DISALLOWED-TYPES-AND-LEGACY-DB-POOL-001",
            ),
            (
                "apps/product/app/src/services/user_database.rs",
                "pub fn shared_db_for_daemons(&self)",
                "pub fn shared_db(&self)",
                "WEB-ROUTES-NO-RAW-SHARED-DB-BYPASS-001",
            ),
            (
                "apps/product/app/src/routes/fl.rs",
                "connect_shared_hardened()",
                "shared_db()",
                "WEB-ROUTES-NO-RAW-SHARED-DB-BYPASS-001",
            ),
            (
                "apps/product/app/src/services/plaid_sync.rs",
                "                SYNC_TOKEN_SENTINEL,",
                "                \"raw_token_leak\",",
                "PLAID-SYNC-SENTINEL-AND-NO-BROWSER-SYNC-001",
            ),
            (
                "apps/product/app/static/js/libsql-browser-opfs.js",
                "'signal_evaluations', 'statements',",
                "'signal_evaluations', 'statements', 'transactions_sync',",
                "PLAID-SYNC-SENTINEL-AND-NO-BROWSER-SYNC-001",
            ),
            (
                "apps/product/mcp/src/integrations.rs",
                "let Ok(parsed) = url::Url::parse(trimmed) else {",
                "let _ = trimmed.strip_prefix(\"https://\"); let Ok(parsed) = url::Url::parse(trimmed) else {",
                "MCP-HOSTED-HOSTS-CORS-AND-URL-HOST-SSRF-001",
            ),
            (
                "apps/product/mcp/src/main.rs",
                "get_all(axum::http::header::ORIGIN)",
                "get(axum::http::header::ORIGIN)",
                "MCP-HOSTED-HOSTS-CORS-AND-URL-HOST-SSRF-001",
            ),
            (
                "apps/service/crm/cloud-functions/http-safety.js",
                "maxResponseBytes",
                "unlimitedBytes",
                "CRM-HTTP-SAFETY-BOUNDARY-AND-STREAM-CAP-001",
            ),
        ];
        for (rel, needle, repl, expected_rule) in live_cases {
            let live_src =
                std::fs::read_to_string(fc_root.join(rel)).expect("read live freshcredit file");
            let clean = crate::boundary_rules::scan_file_boundaries(
                &fc_root,
                Path::new(rel),
                &live_src,
                &fc_pallets,
            );
            assert!(
                !clean.iter().any(|f| f.rule_code == expected_rule),
                "Clean live file {rel} unexpectedly triggered {expected_rule}: {clean:?}"
            );
            let sabotaged = live_src.replace(needle, repl);
            let hits = crate::boundary_rules::scan_file_boundaries(
                &fc_root,
                Path::new(rel),
                &sabotaged,
                &fc_pallets,
            );
            assert!(
                hits.iter().any(|f| f.rule_code == expected_rule),
                "Live freshcredit r87 subtractive mutation missed {expected_rule} on {rel}"
            );
        }
    }

    #[test]
    fn test_live_shigaki_srv_subtractive_autoresearch_power_r97() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(dev_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return;
        };
        let srv_root = dev_root.join("shigaki-srv");
        if !srv_root.join("Cargo.toml").is_file() {
            return;
        }
        let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        let live_cases = [
            (
                "crates/shigaki-srv/src/ops/gcs_vault.rs",
                "let vault = crate::vault_http::open_verified_pod_netns(\"vault\", \"server\")?;",
                "let _ = Command::new(\"k3s\").args([\"kubectl\", \"exec\", \"deploy/vault\"]);",
                "VAULT-NETNS-HTTP-NO-KUBECTL-EXEC-001",
            ),
            (
                "infra/cloudflare/failover-worker.js",
                "if (controller.signal.aborted && !isReadOnly && !isSse && !isWebhook) {",
                "if (controller.signal.aborted && !isReadOnly && !isSse) {",
                "EDGE-DO-WEBHOOK-TIMEOUT-BUFFER-AND-BOUNDED-AUDIT-001",
            ),
            (
                "crates/shigaki-srv/src/ebpf_trace.rs",
                "set.join_next().await",
                "None::<()>",
                "TOKIO-EBPF-RING-SUPERVISED-AND-SPAWN-BLOCKING-NETNS-001",
            ),
            (
                "crates/shigaki-srv/src/timers/vault_unseal.rs",
                "tokio::task::spawn_blocking",
                "sync_call_removed",
                "TOKIO-EBPF-RING-SUPERVISED-AND-SPAWN-BLOCKING-NETNS-001",
            ),
            (
                "crates/shigaki-srv/src/cf.rs",
                "let no_echo = crate::ops::NoEchoGuard::acquire_if_tty();",
                "let _ = Command::new(\"stty\").arg(\"-echo\").status(); let no_echo = ();",
                "TTY-SECRET-TERMIOS-RAII-AND-TOKEN-ZEROIZE-001",
            ),
            (
                "crates/shigaki-srv/src/dr/pitr.rs",
                "127.0.0.1",
                "unix_socket_only",
                "DR-PITR-TCP-READY-AND-CHECKED-RECOVERY-001",
            ),
            (
                "infra/k8s/06-blockchain.yaml",
                "--rpc-cors=none",
                "--rpc-cors=all",
                "TRAEFIK-STREAMING-FLUSH-AND-SUBSTRATE-NO-CORS-ALL-001",
            ),
        ];
        for (rel, needle, repl, expected_rule) in live_cases {
            let live_src =
                std::fs::read_to_string(srv_root.join(rel)).expect("read live shigaki-srv file");
            let clean = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &live_src,
                &srv_pallets,
            );
            assert!(
                !clean.iter().any(|f| f.rule_code == expected_rule),
                "Clean live file {rel} unexpectedly triggered {expected_rule}: {clean:?}"
            );
            let sabotaged = live_src.replace(needle, repl);
            let hits = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &sabotaged,
                &srv_pallets,
            );
            assert!(
                hits.iter().any(|f| f.rule_code == expected_rule),
                "Live shigaki-srv r97 subtractive mutation missed {expected_rule} on {rel}"
            );
        }
    }

    #[test]
    fn test_live_shigaki_srv_subtractive_autoresearch_power_w18() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(dev_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return;
        };
        let srv_root = dev_root.join("shigaki-srv");
        if !srv_root.join("Cargo.toml").is_file() {
            return;
        }
        let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        let live_cases = [
            (
                "crates/shigaki-srv/src/dr/crypto_io.rs",
                "crate::ops::read_secret_file_zeroizing(&vault_tok_path, 4096)",
                "fs::read_to_string(VAULT_TOKEN_FILE)",
                "SECRET-FILE-PREALLOC-ZEROIZING-AND-TRANSIT-TAKE-001",
            ),
            (
                "crates/shigaki-srv/src/vault_http.rs",
                "take_zeroizing_json_str(&mut val, \"/data/plaintext\")",
                "val[\"data\"][\"plaintext\"].as_str().map(|s| Zeroizing::new(s.to_string()))",
                "SECRET-FILE-PREALLOC-ZEROIZING-AND-TRANSIT-TAKE-001",
            ),
            (
                "crates/shigaki-srv/src/ops/host_ops.rs",
                "verify_ebpf_probe_elf(&bytes)?;",
                "",
                "EBPF-PROBE-ELF64-EM-BPF-VERIFIED-INSTALL-001",
            ),
            (
                "infra/k8s/06-blockchain.yaml",
                "server_tokens off;",
                "",
                "K8S-BLOCKCHAIN-AND-SABLIER-PROBE-READINESS-001",
            ),
            (
                "infra/k8s/04-satellites.yaml",
                "timeoutSeconds: 8",
                "timeoutSeconds: 1",
                "K8S-BLOCKCHAIN-AND-SABLIER-PROBE-READINESS-001",
            ),
            (
                "Cargo.toml",
                "disallowed_methods = \"deny\"",
                "disallowed_methods = \"warn\"",
                "WORKSPACE-CLIPPY-DISALLOWED-METHODS-DENY-001",
            ),
        ];
        for (rel, needle, repl, expected_rule) in live_cases {
            let live_src =
                std::fs::read_to_string(srv_root.join(rel)).expect("read live shigaki-srv file");
            let clean = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &live_src,
                &srv_pallets,
            );
            assert!(
                !clean.iter().any(|f| f.rule_code == expected_rule),
                "Clean live file {rel} unexpectedly triggered {expected_rule}: {clean:?}"
            );
            let sabotaged = live_src.replace(needle, repl);
            let hits = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &sabotaged,
                &srv_pallets,
            );
            assert!(
                hits.iter().any(|f| f.rule_code == expected_rule),
                "Live shigaki-srv w18 subtractive mutation missed {expected_rule} on {rel}"
            );
        }
    }

    #[test]
    fn test_live_shigaki_srv_subtractive_autoresearch_power_w19() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(dev_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return;
        };
        let srv_root = dev_root.join("shigaki-srv");
        if !srv_root.join("Cargo.toml").is_file() {
            return;
        }
        let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        let live_cases = [
            (
                "crates/shigaki-srv/src/timers/wal_stream.rs",
                "crate::ops::write_stdin_and_wait_checked(",
                "let _ = child.stdin.take().unwrap().write_all(",
                "SRV-PIPE-CONCURRENT-STDIN-DRAIN-001",
            ),
            (
                "crates/shigaki-srv/src/cf.rs",
                "crate::ops::read_secret_fd_zeroizing(fd, 4096)",
                "unsafe { fs::File::from_raw_fd(fd) }; Ok(Zeroizing::new(String::new()))",
                "SRV-FD-FSTAT-ZEROIZING-001",
            ),
            (
                "crates/shigaki-srv/src/telemetry_sink.rs",
                "pub bearer_token: Zeroizing<String>,",
                "pub bearer_token: String,",
                "SRV-FD-FSTAT-ZEROIZING-001",
            ),
            (
                "crates/shigaki-srv/src/ops/gcs_vault.rs",
                "if !mail_tls_reload_needed(changed, &disk_digest, stamp_path)",
                "if !changed",
                "SRV-MAIL-TLS-LEVEL-TRIGGERED-001",
            ),
            (
                "crates/shigaki-srv/src/verify/workloads.rs",
                "\"CrashLoopBackOff\"",
                "\"IgnoredReason\"",
                "K8S-WORKLOAD-READY-AND-BETA-PARITY-001",
            ),
            (
                "infra/k8s/05-core-beta.yaml",
                "BLOCKCHAIN_SERVICE_URL",
                "UNUSED_VAR",
                "K8S-WORKLOAD-READY-AND-BETA-PARITY-001",
            ),
            (
                "infra/k8s/00-admission-policies.yaml",
                "protect-entity-postgres",
                "removed-entity-pg",
                "K8S-ADMISSION-POLICY-PARITY-001",
            ),
            (
                "infra/k8s/00-admission-policies.yaml",
                "c.name == 'explorer'",
                "c.name == 'disabled'",
                "K8S-ADMISSION-POLICY-PARITY-001",
            ),
        ];
        for (rel, needle, repl, expected_rule) in live_cases {
            let live_src =
                std::fs::read_to_string(srv_root.join(rel)).expect("read live shigaki-srv file");
            let clean = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &live_src,
                &srv_pallets,
            );
            assert!(
                !clean.iter().any(|f| f.rule_code == expected_rule),
                "Clean live file {rel} unexpectedly triggered {expected_rule}: {clean:?}"
            );
            let sabotaged = live_src.replace(needle, repl);
            let hits = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &sabotaged,
                &srv_pallets,
            );
            assert!(
                hits.iter().any(|f| f.rule_code == expected_rule),
                "Live shigaki-srv w19 subtractive mutation missed {expected_rule} on {rel}"
            );
        }
    }

    #[test]
    fn test_live_shigaki_srv_subtractive_autoresearch_power_w20() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(dev_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return;
        };
        let srv_root = dev_root.join("shigaki-srv");
        if !srv_root.join("Cargo.toml").is_file() {
            return;
        }
        let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        let live_cases = [
            (
                "crates/shigaki-srv/src/verify/security.rs",
                "check_vault_kms_token_via_netns(errs, false);",
                "let _ = Command::new(\"k3s\").args([\"kubectl\", \"exec\", \"deploy/vault\", \"--\", \"sh\", \"-c\", \"vault token lookup\"]);",
                "VAULT-NETNS-HTTP-NO-KUBECTL-EXEC-001",
            ),
            (
                "crates/shigaki-srv/src/verify/telemetry.rs",
                "crate::ops::read_secret_file_zeroizing(&coord_env_path, 16_384)",
                "zeroize::Zeroizing::new(std::fs::read_to_string(\"/etc/freshcredit/edge_coordinator.env\"))",
                "SECRET-FILE-PREALLOC-ZEROIZING-AND-TRANSIT-TAKE-001",
            ),
            (
                "crates/shigaki-srv/src/cf.rs",
                "    let _ = crate::ops::write_stdin_and_wait_checked(\n        child,\n        manifest.as_bytes(),\n        \"k3s kubectl apply traefik-cloudflare-acme\",\n    )?;",
                "    crate::ops::write_child_stdin_checked(&mut child, manifest.as_bytes(), \"k3s\")?; let _ = child.wait_with_output();",
                "SRV-PIPE-CONCURRENT-STDIN-DRAIN-001",
            ),
            (
                "crates/shigaki-srv/src/verify/workloads.rs",
                "cs[\"started\"].as_bool()",
                "cs[\"ignored\"].as_bool()",
                "K8S-VAP-TYPECHECK-CLEAN-AND-SABLIER-STARTED-001",
            ),
            (
                "infra/k8s/00-admission-policies.yaml",
                "variables.isZeroReplicaSetUpdate",
                "has(object.spec.replicas) && object.spec.replicas == 0",
                "K8S-VAP-TYPECHECK-CLEAN-AND-SABLIER-STARTED-001",
            ),
            (
                "infra/k8s/00-namespace.yaml",
                "automountServiceAccountToken: false",
                "automountServiceAccountToken: true",
                "K8S-VAP-TYPECHECK-CLEAN-AND-SABLIER-STARTED-001",
            ),
            (
                "crates/shigaki-srv/src/ops/brevo.rs",
                "umask 077 && cat > /etc/postfix/sasl_passwd.tmp && mv -f /etc/postfix/sasl_passwd.tmp /etc/postfix/sasl_passwd && postmap /etc/postfix/sasl_passwd && postfix reload",
                "cat > /etc/postfix/sasl_passwd && chmod 0600 /etc/postfix/sasl_passwd && postfix reload",
                "POSTFIX-SASL-UMASK077-ATOMIC-POSTMAP-001",
            ),
        ];
        for (rel, needle, repl, expected_rule) in live_cases {
            let live_src =
                std::fs::read_to_string(srv_root.join(rel)).expect("read live shigaki-srv file");
            let clean = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &live_src,
                &srv_pallets,
            );
            assert!(
                !clean.iter().any(|f| f.rule_code == expected_rule),
                "Clean live file {rel} unexpectedly triggered {expected_rule}: {clean:?}"
            );
            let sabotaged = live_src.replace(needle, repl);
            let hits = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &sabotaged,
                &srv_pallets,
            );
            assert!(
                hits.iter().any(|f| f.rule_code == expected_rule),
                "Live shigaki-srv w20 subtractive mutation missed {expected_rule} on {rel}"
            );
        }
    }

    #[test]
    fn test_live_freshcredit_subtractive_autoresearch_power_r103() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(dev_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return;
        };
        let fc_root = dev_root.join("freshcredit");
        if !fc_root
            .join("apps/product/api/src/routes/plaid/helpers.rs")
            .is_file()
        {
            return;
        }
        let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        let live_cases = [
            (
                ".githooks/pre-commit",
                "cargo clippy --workspace --all-targets -- -D warnings",
                "# skipped clippy",
                "CLEAN-SEP-WORKSPACE-CLIPPY-AND-GITIGNORE-001",
            ),
            (
                ".gitignore",
                "!apps/**/src/**",
                "# shadowed",
                "CLEAN-SEP-WORKSPACE-CLIPPY-AND-GITIGNORE-001",
            ),
            (
                "apps/product/api/src/routes/plaid/helpers.rs",
                "pub async fn resolve_access_token(user_id: &str, state: &AppState)",
                "pub async fn resolve_access_token(query_token: Option<String>, user_id: &str, state: &AppState)",
                "PLAID-API-NO-QUERY-TOKEN-AND-NO-FAKE-FCRA-USER-001",
            ),
            (
                "crates/adapters/plaid/src/core/items.rs",
                "if self.environment != \"sandbox\" {",
                "if false {",
                "PLAID-API-NO-QUERY-TOKEN-AND-NO-FAKE-FCRA-USER-001",
            ),
            (
                "apps/product/app/src/services/turso_platform.rs",
                "if self.is_internal_cluster() {",
                "if false {",
                "GDPR-SQLD-NAMESPACE-SHARE-DB-AND-DP-PSEUDONYM-001",
            ),
            (
                "apps/product/app/src/services/user_database.rs",
                "self.connection_factory.invalidate(user_id);",
                "// skipped invalidate",
                "GDPR-SQLD-NAMESPACE-SHARE-DB-AND-DP-PSEUDONYM-001",
            ),
            (
                "apps/product/app/src/services/account_deletion.rs",
                "shared_wiring::dp_ledger::pseudonymize_erased_subject_dp_ledgers(shared_conn, sid)",
                "Ok::<(), ()>(())",
                "GDPR-SQLD-NAMESPACE-SHARE-DB-AND-DP-PSEUDONYM-001",
            ),
            (
                "apps/product/api/src/services/user_vault.rs",
                "shared_wiring::vault_keys::shred_user_vault_key(&conn, sid)",
                "Ok::<(), String>(())",
                "GDPR-SQLD-NAMESPACE-SHARE-DB-AND-DP-PSEUDONYM-001",
            ),
            (
                "apps/product/app/src/services/report_persistence/snapshot.rs",
                "if !bundle.physio_is_fresh {\n        return;\n    }",
                "",
                "BIOSTAT-NO-PSEUDOREPLICATION-MASK-ROUNDTRIP-AND-SETTLED-LEDGER-001",
            ),
            (
                "apps/product/app/src/services/trust_score/persistence.rs",
                "observed_intersection_delta_and_divergence(&snapshot, prior).0",
                "snapshot.psi_trust - prior.psi_trust",
                "BIOSTAT-NO-PSEUDOREPLICATION-MASK-ROUNDTRIP-AND-SETTLED-LEDGER-001",
            ),
            (
                "apps/product/app/src/services/plaid_sync/trust_ledger.rs",
                "if txn.pending {\n        return Ok(());\n    }",
                "",
                "BIOSTAT-NO-PSEUDOREPLICATION-MASK-ROUNDTRIP-AND-SETTLED-LEDGER-001",
            ),
            (
                "apps/product/api/src/routes/plaid/transactions.rs",
                "resolve_plaid_user_token(&authenticated_user_id, &state)",
                "query.user_token.unwrap_or_default()",
                "PLAID-API-NO-QUERY-TOKEN-AND-NO-FAKE-FCRA-USER-001",
            ),
            (
                "apps/product/api/src/routes/account.rs",
                "UserVaultWriter::execute_api_gdpr_erasure",
                "noop_erasure",
                "GDPR-SQLD-NAMESPACE-SHARE-DB-AND-DP-PSEUDONYM-001",
            ),
            (
                "apps/product/app/src/services/plaid_sync.rs",
                "\"DELETE FROM transactions WHERE user_id = ?1 AND plaid_transaction_id = ?2\"",
                "\"SELECT 1 WHERE ?1 = ?2\"",
                "BIOSTAT-NO-PSEUDOREPLICATION-MASK-ROUNDTRIP-AND-SETTLED-LEDGER-001",
            ),
        ];
        for (rel, needle, repl, expected_rule) in live_cases {
            let live_src =
                std::fs::read_to_string(fc_root.join(rel)).expect("read live freshcredit file");
            let clean = crate::boundary_rules::scan_file_boundaries(
                &fc_root,
                Path::new(rel),
                &live_src,
                &fc_pallets,
            );
            assert!(
                !clean.iter().any(|f| f.rule_code == expected_rule),
                "Clean live file {rel} unexpectedly triggered {expected_rule}: {clean:?}"
            );
            let sabotaged = live_src.replace(needle, repl);
            let hits = crate::boundary_rules::scan_file_boundaries(
                &fc_root,
                Path::new(rel),
                &sabotaged,
                &fc_pallets,
            );
            assert!(
                hits.iter().any(|f| f.rule_code == expected_rule),
                "Live freshcredit r103 subtractive mutation missed {expected_rule} on {rel}"
            );
        }
    }

    #[test]
    fn test_live_shigaki_srv_subtractive_autoresearch_power_w21() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(dev_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return;
        };
        let srv_root = dev_root.join("shigaki-srv");
        if !srv_root.join("Cargo.toml").is_file() {
            return;
        }
        let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        let live_cases = [
            (
                "infra/k8s/00-namespace.yaml",
                "limits.cpu: \"16\"",
                "limits.cpu: \"12\"",
                "K8S-QUOTA-SURGE-HEADROOM-AND-SABLIER-FENCE-PARITY-001",
            ),
            (
                "crates/shigaki-srv/src/workloads_cfg.rs",
                "\"nomt-sidecar\"",
                "\"disabled-sidecar\"",
                "K8S-QUOTA-SURGE-HEADROOM-AND-SABLIER-FENCE-PARITY-001",
            ),
            (
                "crates/shigaki-srv/src/psi.rs",
                "run_k3s_checked_with_timeout(\n                \"65\",",
                "run_k3s_checked(",
                "K8S-QUOTA-SURGE-HEADROOM-AND-SABLIER-FENCE-PARITY-001",
            ),
            (
                "infra/k8s/00-admission-policies.yaml",
                "allow-cloudflared-traefik-egress",
                "disabled-cloudflared",
                "K8S-VAP-HOST-SSH-CNI-CONFINEMENT-001",
            ),
            (
                "crates/shigaki-srv/src/ops/gcs_vault.rs",
                "let mut compact = zeroize::Zeroizing::new(",
                "let mut compact = (",
                "FS-SINGLE-ATOMIC-WRITE-NO-TRUNCATE-TMP-001",
            ),
            (
                "crates/shigaki-srv/src/ai_gsd.rs",
                "SELECT count(*) AS cnt FROM admin_findings WHERE verified=1;",
                "SELECT count(*) AS cnt FROM admin_findings;",
                "AI-GSD-VERIFIED-METRIC-HONESTY-AND-NOVEL-GATE-001",
            ),
        ];
        for (rel, needle, repl, expected_rule) in live_cases {
            let live_src =
                std::fs::read_to_string(srv_root.join(rel)).expect("read live shigaki-srv file");
            let clean = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &live_src,
                &srv_pallets,
            );
            assert!(
                !clean.iter().any(|f| f.rule_code == expected_rule),
                "Clean live file {rel} unexpectedly triggered {expected_rule}: {clean:?}"
            );
            let sabotaged = live_src.replace(needle, repl);
            let hits = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &sabotaged,
                &srv_pallets,
            );
            assert!(
                hits.iter().any(|f| f.rule_code == expected_rule),
                "Live shigaki-srv w21 subtractive mutation missed {expected_rule} on {rel}"
            );
        }
    }

    #[test]
    fn test_live_shigaki_srv_subtractive_autoresearch_power_w22() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(dev_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return;
        };
        let srv_root = dev_root.join("shigaki-srv");
        if !srv_root.join("Cargo.toml").is_file() {
            return;
        }
        let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        let live_cases = [
            (
                "crates/shigaki-srv/src/verify/parity.rs",
                "crate::ops::read_k8s_secret_data_zeroizing(",
                "Command::new(\"k3s\").args([\"kubectl\",\"get\",\"secret\",\"-o\",\"jsonpath={.data.signing-cert\\\\.p12}\"]).output();//",
                "SRV-SECRET-SINK-ZEROIZING-TOTALITY-001",
            ),
            (
                "crates/shigaki-gcp-promoter/src/bin/hydrate_sqld.rs",
                "    let mut f = shigaki_srv_common::shigv2::recreate_new_0600(tmp_file)",
                "    let mut f = File::create(tmp_file)",
                "FS-ATOMIC-TMP-NO-FILE-CREATE-OR-FS-WRITE-001",
            ),
            (
                "crates/shigaki-srv/src/verify/workloads.rs",
                "if sablier_managed && !deploy_has_ready_replicas(ns, deploy)",
                "if false && sablier_managed",
                "K8S-SABLIER-LABEL-AND-NETPOL-EXPLICIT-PORTS-001",
            ),
            (
                "infra/k8s/00-admission-policies.yaml",
                "has(e.ports) && e.ports.size() > 0 && ",
                "",
                "K8S-SABLIER-LABEL-AND-NETPOL-EXPLICIT-PORTS-001",
            ),
            (
                "crates/shigaki-srv/src/ai_gsd.rs",
                "let selective = n_distinct >= 16.0 || n_distinct <= -0.05;",
                "let selective = n_distinct == 0.0 || n_distinct >= 16.0 || n_distinct <= -0.05;",
                "AI-GSD-NO-TAUTOLOGICAL-DB-VERIFY-001",
            ),
            (
                "crates/shigaki-srv/src/ops/gcs_vault.rs",
                "try_consume_sql_trivia(",
                "inline_trivia_disabled(",
                "CLEAN-SEP-SRV-MAX-CCN-CAP-001",
            ),
        ];
        for (rel, needle, repl, expected_rule) in live_cases {
            let live_src =
                std::fs::read_to_string(srv_root.join(rel)).expect("read live shigaki-srv file");
            let clean = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &live_src,
                &srv_pallets,
            );
            assert!(
                !clean.iter().any(|f| f.rule_code == expected_rule),
                "Clean live file {rel} unexpectedly triggered {expected_rule}: {clean:?}"
            );
            let sabotaged = live_src.replace(needle, repl);
            let hits = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &sabotaged,
                &srv_pallets,
            );
            assert!(
                hits.iter().any(|f| f.rule_code == expected_rule),
                "Live shigaki-srv w22 subtractive mutation missed {expected_rule} on {rel}"
            );
        }
    }

    #[test]
    fn test_live_freshcredit_subtractive_autoresearch_power_r106() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(dev_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return;
        };
        let fc_root = dev_root.join("freshcredit");
        if !fc_root
            .join("crates/db/libsql/staging/src/staging/sweep.rs")
            .is_file()
        {
            return;
        }
        let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        let app_del = ["apps/", "product/app/src/services/account_deletion.rs"].concat();
        let api_uv = ["apps/", "product/api/src/services/user_vault.rs"].concat();
        let turso_p = ["apps/", "product/app/src/services/turso_platform.rs"].concat();
        let plaid_r = [
            "apps/",
            "product/app/src/routes/consumer/actions/reports/plaid.rs",
        ]
        .concat();
        let ts_ad = ["apps/", "product/app/src/services/trust_score/adapters.rs"].concat();
        let est_p = ["packages/", "native-core/src/estimators/mod.rs"].concat();
        let snap_p = [
            "apps/",
            "product/app/src/services/report_persistence/snapshot.rs",
        ]
        .concat();
        let ps_p = ["apps/", "product/app/src/services/plaid_sync.rs"].concat();
        let live_cases = [
            (
                "crates/db/libsql/staging/src/staging/sweep.rs",
                "STAGING_USER_SCOPED_DELETE_SQL",
                "DYNAMIC_TABLES_REMOVED",
                "GDPR-STAGING-AND-SSOT-CLOSURE-001",
            ),
            (
                app_del.as_str(),
                "purge_user_staging_data(sid, numeric_id)",
                "skip_staging_purge(sid, numeric_id)",
                "GDPR-STAGING-AND-SSOT-CLOSURE-001",
            ),
            (
                api_uv.as_str(),
                "shared_wiring::gdpr_erasure::purge_shared_user_tables_ssot(&conn, user_id)",
                "noop_ssot_purge(&conn, user_id)",
                "GDPR-STAGING-AND-SSOT-CLOSURE-001",
            ),
            (
                turso_p.as_str(),
                "self.invalidate_database_tokens(db_name).await?;",
                "if let Err(e) = self.invalidate_database_tokens(db_name).await { warn!(\"Turso token rotation before DB delete failed\"); }",
                "GDPR-STAGING-AND-SSOT-CLOSURE-001",
            ),
            (
                plaid_r.as_str(),
                "pending: tx\n            .get(\"pending\")",
                "pending_omitted: tx.get(\"x\")",
                "BIOSTAT-PENDING-NAN-AND-ENTROPY-COHERENCE-001",
            ),
            (
                ts_ad.as_str(),
                "!t.pending && t.date <= as_of",
                "t.date <= as_of",
                "BIOSTAT-PENDING-NAN-AND-ENTROPY-COHERENCE-001",
            ),
            (
                est_p.as_str(),
                "sws_ratio_baseline.is_finite()",
                "false",
                "BIOSTAT-PENDING-NAN-AND-ENTROPY-COHERENCE-001",
            ),
            (
                snap_p.as_str(),
                "let history = fin_entropies;",
                "let history: Vec<f64> = prior_rows.iter().map(|(_, s)| s.delta_h).collect();",
                "BIOSTAT-PENDING-NAN-AND-ENTROPY-COHERENCE-001",
            ),
            (
                ps_p.as_str(),
                ".chain(page.modified.iter())",
                "",
                "BIOSTAT-PENDING-NAN-AND-ENTROPY-COHERENCE-001",
            ),
        ];
        for (rel, needle, repl, expected_rule) in live_cases {
            let live_src =
                std::fs::read_to_string(fc_root.join(rel)).expect("read live freshcredit file");
            let clean = crate::boundary_rules::scan_file_boundaries(
                &fc_root,
                Path::new(rel),
                &live_src,
                &fc_pallets,
            );
            assert!(
                !clean.iter().any(|f| f.rule_code == expected_rule),
                "Clean live file {rel} unexpectedly triggered {expected_rule}: {clean:?}"
            );
            let sabotaged = live_src.replace(needle, repl);
            let hits = crate::boundary_rules::scan_file_boundaries(
                &fc_root,
                Path::new(rel),
                &sabotaged,
                &fc_pallets,
            );
            assert!(
                hits.iter().any(|f| f.rule_code == expected_rule),
                "Live freshcredit r106 subtractive mutation missed {expected_rule} on {rel}"
            );
        }
    }

    #[test]
    fn test_live_shigaki_srv_subtractive_autoresearch_power_w23() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(dev_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return;
        };
        let srv_root = dev_root.join("shigaki-srv");
        if !srv_root.join("Cargo.toml").is_file() {
            return;
        }
        let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        let live_cases = [
            (
                "crates/shigaki-srv-common/src/http_wire.rs",
                "val_trimmed.bytes().all(|b| b.is_ascii_digit())",
                "true",
                "HTTP-WIRE-RFC9112-NO-CL-TE-SMUGGLING-001",
            ),
            (
                "crates/shigaki-gcp-promoter/src/http.rs",
                "shigaki_srv_common::http_wire::validate_http_request_framing_strict(&head_str, false)",
                "Ok((false, head_str.contains(\"content-length\") as usize))",
                "HTTP-WIRE-RFC9112-NO-CL-TE-SMUGGLING-001",
            ),
            (
                "crates/shigaki-srv/src/dr/helpers.rs",
                "std::thread::scope(|s| {",
                "/* unthreaded */ {",
                "SRV-PIPE-DUAL-STDOUT-STDERR-CONCURRENT-001",
            ),
            (
                "crates/shigaki-srv/src/ops/beta_deploy.rs",
                "if !super::gcs_vault::apply_sqld_migrations_to(",
                "let _ = super::gcs_vault::apply_sqld_migrations_to(",
                "SRV-DEPLOY-SHARED-CTR-IMPORT-AND-FAIL-CLOSED-MIGRATE-001",
            ),
            (
                "crates/shigaki-srv/src/daemon.rs",
                "# HELP ",
                "# NOTE ",
                "PROM-TEXTFILE-HELP-TYPE-COMPLETENESS-001",
            ),
        ];
        for (rel, needle, repl, expected_rule) in live_cases {
            let live_src =
                std::fs::read_to_string(srv_root.join(rel)).expect("read live shigaki-srv file");
            let clean = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &live_src,
                &srv_pallets,
            );
            assert!(
                !clean.iter().any(|f| f.rule_code == expected_rule),
                "Clean live file {rel} unexpectedly triggered {expected_rule}: {clean:?}"
            );
            let sabotaged = live_src.replace(needle, repl);
            let hits = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &sabotaged,
                &srv_pallets,
            );
            assert!(
                hits.iter().any(|f| f.rule_code == expected_rule),
                "Live shigaki-srv w23 subtractive mutation missed {expected_rule} on {rel}"
            );
        }
    }

    #[test]
    fn test_live_shigaki_srv_subtractive_autoresearch_power_w24() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(dev_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return;
        };
        let srv_root = dev_root.join("shigaki-srv");
        if !srv_root.join("Cargo.toml").is_file() {
            return;
        }
        let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        let live_cases = [
            (
                "crates/shigaki-srv/src/dr/pitr.rs",
                "let mut out = crate::ops::open_trunc_0600_nofollow(dst)",
                "let mut out = File::create(dst)",
                "FS-ZERO-FILE-CREATE-MODE-EXPLICIT-001",
            ),
            (
                "crates/shigaki-srv-common/src/shigv2.rs",
                "let mut s = Zeroizing::new(String::with_capacity(prealloc));",
                "let mut s = Zeroizing::new(String::new());",
                "CRYPTO-FD-ATTEST-AND-NETNS-ZEROIZE-001",
            ),
            (
                "crates/shigaki-srv/src/ebpf_trace.rs",
                "\"# HELP {metric} {help}\\n# TYPE {metric} counter\\n\"",
                "\"/* stripped counter header */\"",
                "PROM-OPENMETRICS-NO-INTERLEAVED-FAMILIES-001",
            ),
            (
                "crates/shigaki-srv/src/timers/wal_stream.rs",
                "let Ok(out) = Command::new(\"timeout\")\n            .args([\n                \"-k\",\n                \"2\",\n                \"15\",\n                \"k3s\",",
                "let Ok(out) = Command::new(\"k3s\")\n            .args([",
                "SRV-WAL-DR-KUBECTL-EXEC-TIMEOUT-001",
            ),
            (
                "crates/shigaki-srv/src/timers/wal_stream.rs",
                "loop {\n        let n = reader.read(&mut buf)",
                "for _ in 0..65_536 {\n        let n = reader.read(&mut buf)",
                "FS-GZIP-NO-SILENT-TRUNCATION-001",
            ),
        ];
        for (rel, needle, repl, expected_rule) in live_cases {
            let live_src =
                std::fs::read_to_string(srv_root.join(rel)).expect("read live shigaki-srv file");
            let clean = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &live_src,
                &srv_pallets,
            );
            assert!(
                !clean.iter().any(|f| f.rule_code == expected_rule),
                "Clean live file {rel} unexpectedly triggered {expected_rule}: {clean:?}"
            );
            let sabotaged = live_src.replace(needle, repl);
            let hits = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &sabotaged,
                &srv_pallets,
            );
            assert!(
                hits.iter().any(|f| f.rule_code == expected_rule),
                "Live shigaki-srv w24 subtractive mutation missed {expected_rule} on {rel}"
            );
        }
    }

    #[test]
    fn test_live_shigaki_srv_subtractive_autoresearch_power_w25() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(dev_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return;
        };
        let srv_root = dev_root.join("shigaki-srv");
        if !srv_root.join("Cargo.toml").is_file() {
            return;
        }
        let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        let live_cases = [
            (
                "crates/shigaki-srv/src/timers/wal_stream.rs",
                "let decoded = crate::ops::read_k8s_secret_data_zeroizing(",
                "let decoded = Zeroizing::new(Command::new(\"k3s\").args([\"kubectl\",\"get\",\"secret\",\"-o\",\"jsonpath={.data.TURSO_AUTH_TOKEN}\"]).output().unwrap().stdout);//",
                "SRV-SECRET-SINK-ZEROIZING-TOTALITY-001",
            ),
            (
                "crates/shigaki-srv/src/timers/ups.rs",
                "stream\n        .set_read_timeout(Some(Duration::from_secs(3)))\n        .map_err(|e| format!(\"set_read_timeout {addr}: {e}\"))?;",
                "let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));",
                "NET-TCP-SYNC-CHECKED-TIMEOUT-AND-CAP-001",
            ),
            (
                "crates/shigaki-srv/src/psi.rs",
                "let _ = tokio::task::spawn_blocking(move || {",
                "let _ = std::process::Command::new(\"k3s\"); if false {",
                "PSI-ASYNC-SHEDDER-NO-BLOCKING-CMD-INVERSION-001",
            ),
            (
                "infra/host-configs/99-apc-ups.rules",
                "ENV{DEVTYPE}==\"usb_device\", ",
                "",
                "SRV-UDEV-PARITY-AND-NUT-RESTART-001",
            ),
            (
                "crates/shigaki-srv/src/verify/telemetry.rs",
                "shigaki_srv_common::openmetrics::validate_openmetrics_exposition(&raw)",
                "Ok::<(), String>(())",
                "PROM-COMMON-VALIDATOR-WIRED-001",
            ),
        ];
        for (rel, needle, repl, expected_rule) in live_cases {
            let live_src =
                std::fs::read_to_string(srv_root.join(rel)).expect("read live shigaki-srv file");
            let clean = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &live_src,
                &srv_pallets,
            );
            assert!(
                !clean.iter().any(|f| f.rule_code == expected_rule),
                "Clean live file {rel} unexpectedly triggered {expected_rule}: {clean:?}"
            );
            let sabotaged = live_src.replace(needle, repl);
            assert_ne!(
                sabotaged, live_src,
                "Live shigaki-srv w25 subtractive needle failed to match {rel}"
            );
            let hits = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &sabotaged,
                &srv_pallets,
            );
            assert!(
                hits.iter().any(|f| f.rule_code == expected_rule),
                "Live shigaki-srv w25 subtractive mutation missed {expected_rule} on {rel}"
            );
        }
    }

    #[test]
    fn test_live_freshcredit_subtractive_autoresearch_power_r110() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(dev_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return;
        };
        let fc_root = dev_root.join("freshcredit");
        let dp_rel = ["crates/shared", "-wiring/src/dp_ledger_erasure.rs"].concat();
        if !fc_root.join(&dp_rel).is_file() {
            return;
        }
        let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        let ssot_rel = ["crates/shared", "-wiring/src/gdpr_erasure.rs"].concat();
        let sweep_rel = "crates/db/libsql/staging/src/staging/sweep.rs";
        let del_rel = ["apps/", "product/app/src/services/account_deletion.rs"].concat();
        let ps_rel = ["apps/", "product/app/src/services/plaid_sync.rs"].concat();
        let math_rel = ["apps/", "product/app/src/services/trust_score/math.rs"].concat();
        let pers_rel = [
            "apps/",
            "product/app/src/services/trust_score/persistence.rs",
        ]
        .concat();
        let live_cases = [
            (
                dp_rel.as_str(),
                "resolve_identity_pepper()\n        .map_err(|e| DpLedgerError::Storage(format!(\"DP erasure pepper unavailable: {e}\")))?",
                "resolve_identity_pepper().unwrap_or_else(|_| \"fallback\".to_string())",
                "GDPR-FK-SAFE-SSOT-AND-FAIL-CLOSED-001",
            ),
            (
                ssot_rel.as_str(),
                "let existing = query_existing_shared_tables(conn).await?;",
                "let _ = \"Optional SSOT GDPR table purge skipped\";",
                "GDPR-FK-SAFE-SSOT-AND-FAIL-CLOSED-001",
            ),
            (
                sweep_rel,
                "if let Some(msg) = first_err {",
                "if false { let _ = first_err;",
                "GDPR-FK-SAFE-SSOT-AND-FAIL-CLOSED-001",
            ),
            (
                del_rel.as_str(),
                "crate::services::trust_score::evict_dual_estimators(sid);",
                "// skipped cache eviction",
                "GDPR-FK-SAFE-SSOT-AND-FAIL-CLOSED-001",
            ),
            (
                ps_rel.as_str(),
                "ensure_sync_table_once(state, &shared_conn).await?;",
                "ensure_sync_table(&shared_conn).await?;",
                "HOTPATH-UNCACHED-DDL-001",
            ),
            (
                math_rel.as_str(),
                "let variance = population.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / (n - 1.0);",
                "let variance = population.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / population.len() as f64;",
                "BIOSTAT-DIMENSIONAL-BESSEL-AND-MM-ENTROPY-001",
            ),
            (
                pers_rel.as_str(),
                "_ => &[],",
                "_ => entropy_history,",
                "BIOSTAT-DIMENSIONAL-BESSEL-AND-MM-ENTROPY-001",
            ),
            (
                "crates/ais-core/Cargo.toml",
                "description = \"Autonomous Iteration System",
                "description = \"FreshCredit Autonomous Iteration System",
                "CLEAN-SEP-CARGO-MANIFEST-AND-TEST-ISOLATION-001",
            ),
        ];
        for (rel, needle, repl, expected_rule) in live_cases {
            let live_src =
                std::fs::read_to_string(fc_root.join(rel)).expect("read live freshcredit file");
            let clean = crate::boundary_rules::scan_file_boundaries(
                &fc_root,
                Path::new(rel),
                &live_src,
                &fc_pallets,
            );
            assert!(
                !clean.iter().any(|f| f.rule_code == expected_rule),
                "Clean live file {rel} unexpectedly triggered {expected_rule}: {clean:?}"
            );
            let sabotaged = live_src.replace(needle, repl);
            assert_ne!(
                sabotaged, live_src,
                "Live freshcredit r110 subtractive needle failed to match {rel}"
            );
            let hits = crate::boundary_rules::scan_file_boundaries(
                &fc_root,
                Path::new(rel),
                &sabotaged,
                &fc_pallets,
            );
            assert!(
                hits.iter().any(|f| f.rule_code == expected_rule),
                "Live freshcredit r110 subtractive mutation missed {expected_rule} on {rel}"
            );
        }
    }

    #[test]
    fn test_live_shigaki_srv_subtractive_autoresearch_power_w26() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(dev_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return;
        };
        let srv_root = dev_root.join("shigaki-srv");
        if !srv_root.join("Cargo.toml").is_file() {
            return;
        }
        let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        let live_cases = [
            (
                "crates/shigaki-srv-ebpf/src/main.rs",
                "let (pid, tgid) = split_pid_tgid(bpf_get_current_pid_tgid());",
                "let pid_tgid = bpf_get_current_pid_tgid(); let pid = (pid_tgid >> 32) as u32; let tgid = pid_tgid as u32;",
                "EBPF-PID-TGID-BITLAYOUT-AND-RING-DROPS-001",
            ),
            (
                "crates/shigaki-srv-ebpf/src/security_audit.rs",
                "crate::submit_telemetry_event(event);",
                "if let Some(mut e) = TELEMETRY_EVENTS.reserve::<[u8; 64]>(0) { let _ = e; }",
                "EBPF-PID-TGID-BITLAYOUT-AND-RING-DROPS-001",
            ),
            (
                "infra/cloudflare/failover-worker.js",
                "if (this.replayingWebhooksInFlight) {",
                "if (false) {",
                "EDGE-DO-FETCH-REENTRANCY-GUARD-001",
            ),
            (
                "crates/shigaki-srv/src/flipper.rs",
                "let _ = fs::remove_file(SSH_LOCKDOWN_CONF);\n                }\n                return false;",
                "}\n                return false;",
                "SRV-SSHD-LOCKDOWN-ATOMIC-ROLLBACK-001",
            ),
            (
                "crates/shigaki-srv/src/ai_gsd.rs",
                "fn pg_psql(sql: &str) -> String {\n    crate::daemon::run_cmd_bounded(",
                "fn pg_psql(sql: &str) -> String {\n    let _ = Command::new(\"k3s\");\n    crate::daemon::run_cmd_bounded(",
                "AI-GSD-BOUNDED-SUBPROCESS-HELPERS-001",
            ),
        ];
        for (rel, needle, repl, expected_rule) in live_cases {
            let live_src =
                std::fs::read_to_string(srv_root.join(rel)).expect("read live shigaki-srv file");
            let clean = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &live_src,
                &srv_pallets,
            );
            assert!(
                !clean.iter().any(|f| f.rule_code == expected_rule),
                "Clean live file {rel} unexpectedly triggered {expected_rule}: {clean:?}"
            );
            let sabotaged = live_src.replace(needle, repl);
            assert_ne!(
                sabotaged, live_src,
                "Live shigaki-srv w26 subtractive needle failed to match {rel}"
            );
            let hits = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &sabotaged,
                &srv_pallets,
            );
            assert!(
                hits.iter().any(|f| f.rule_code == expected_rule),
                "Live shigaki-srv w26 subtractive mutation missed {expected_rule} on {rel}"
            );
        }
    }

    #[test]
    fn test_live_shigaki_srv_subtractive_autoresearch_power_w27() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(dev_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return;
        };
        let srv_root = dev_root.join("shigaki-srv");
        if !srv_root.join("Cargo.toml").is_file() {
            return;
        }
        let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        let live_cases = [
            (
                "crates/shigaki-srv/src/dr/azure_push.rs",
                "let raw = crate::ops::read_secret_file_zeroizing(path, 32_768)?;",
                "let raw = fs::read_to_string(AZURE_CREDS_PATH).unwrap_or_default();",
                "SRV-SECRET-SINK-ZEROIZING-TOTALITY-001",
            ),
            (
                "crates/shigaki-srv/src/chassis_vault.rs",
                "crate::ops::read_secret_bytes_zeroizing(&k_local_path, 4096)",
                "fs::read(&k_local_path)",
                "SRV-SECRET-SINK-ZEROIZING-TOTALITY-001",
            ),
            (
                "crates/shigaki-srv/src/ops/alerts.rs",
                "let effective_ttl = if critical.is_empty() {",
                "if !critical.is_empty() { return true; }\n    let effective_ttl = if critical.is_empty() {",
                "ALERT-BRIDGE-CRIT-DEDUP-0600-AND-BOUNDED-STEWARD-001",
            ),
            (
                "crates/shigaki-srv/src/timers/wal_stream.rs",
                "            \"-batch\",\n            out_db.to_string_lossy().as_ref(),",
                "            out_db.to_string_lossy().as_ref(),",
                "SQLITE-CLI-ISOLATED-HOME-AND-BATCH-001",
            ),
            (
                "crates/shigaki-srv/src/hw_reliability.rs",
                "    if inp.reallocated_sectors > 0 {\n        let log_scaled = 1.0 + 0.5 * (1.0 + (inp.reallocated_sectors as f64).ln());\n        mult *= log_scaled.clamp(1.0, 4.0);\n    }",
                "    // removed reallocated_sectors hazard scaling",
                "HW-RELIABILITY-SMART-REALLOC-AND-UNCORRECT-001",
            ),
            (
                "crates/shigaki-srv/src/dr/gcs_push.rs",
                "verify_gcs_insert_response_size(&body, expected_len, obj_name)?;",
                "// skipped gcs size verification",
                "DR-CLOUD-WORM-RESPONSE-INTEGRITY-001",
            ),
            (
                "crates/shigaki-srv/src/dr/azure_push.rs",
                "verify_azure_put_blob_headers(resp.headers())?;",
                "// skipped azure put header verification",
                "DR-CLOUD-WORM-RESPONSE-INTEGRITY-001",
            ),
            (
                "crates/shigaki-srv/src/verify/security.rs",
                "if let Some(o) = super::run_verify_cmd_checked(\"ufw\", &[\"status\"], 10, \"ufw status\", errs)",
                "if let Ok(o) = std::process::Command::new(\"ufw\").arg(\"status\").output()",
                "VERIFY-NO-FAIL-OPEN-RAW-COMMAND-001",
            ),
        ];
        for (rel, needle, repl, expected_rule) in live_cases {
            let live_src =
                std::fs::read_to_string(srv_root.join(rel)).expect("read live shigaki-srv file");
            let clean = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &live_src,
                &srv_pallets,
            );
            assert!(
                !clean.iter().any(|f| f.rule_code == expected_rule),
                "Clean live file {rel} unexpectedly triggered {expected_rule}: {clean:?}"
            );
            let sabotaged = live_src.replace(needle, repl);
            assert_ne!(
                sabotaged, live_src,
                "Live shigaki-srv w27 subtractive needle failed to match {rel}"
            );
            let hits = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &sabotaged,
                &srv_pallets,
            );
            assert!(
                hits.iter().any(|f| f.rule_code == expected_rule),
                "Live shigaki-srv w27 subtractive mutation missed {expected_rule} on {rel}"
            );
        }
    }

    #[test]
    fn test_live_shigaki_srv_subtractive_autoresearch_power_w28() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(dev_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return;
        };
        let srv_root = dev_root.join("shigaki-srv");
        if !srv_root.join("Cargo.toml").is_file() {
            return;
        }
        let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        let live_cases = [
            (
                "crates/shigaki-srv/src/verify/mail.rs",
                "        match crate::ops::read_secret_file_zeroizing(p, 32_768) {",
                "        match std::fs::read_to_string(&mail_secrets_p) {",
                "SRV-SECRET-SINK-ZEROIZING-TOTALITY-001",
            ),
            (
                "crates/shigaki-gcp-promoter/src/gcp.rs",
                "    let check_out = run_sqlite3_bounded(&db_path, \"PRAGMA quick_check;\", Duration::from_secs(30))?;",
                "    let check_out = Command::new(\"sqlite3\").arg(&db_path).arg(\"PRAGMA quick_check;\").output().map_err(|e| e.to_string())?;",
                "SQLITE-CLI-ISOLATED-HOME-AND-BATCH-001",
            ),
            (
                "crates/shigaki-srv/src/verify/hardware.rs",
                "    if let Some(o) =\n        super::run_verify_cmd_checked(\"bpftool\", &[\"prog\", \"list\"], 10, \"bpftool prog list\", errs)",
                "    if let Ok(o) = std::process::Command::new(\"bpftool\").args([\"prog\", \"list\"]).output()",
                "VERIFY-NO-FAIL-OPEN-RAW-COMMAND-001",
            ),
            (
                "crates/shigaki-srv/src/dr/verify.rs",
                "        fs::set_permissions(pgdata_ram, fs::Permissions::from_mode(0o700))",
                "        fs::set_permissions(pgdata_ram, fs::Permissions::from_mode(0o777))",
                "FS-ZERO-WORLD-WRITABLE-AND-BOUNDED-GUNZIP-001",
            ),
            (
                "crates/shigaki-srv/src/disk_healer.rs",
                "        let (streak_ok, next_streak) =\n            evaluate_ssd_probe_streak(probe_is_ok, ssd_probe_fail_streak[idx]);",
                "        let (streak_ok, next_streak) = (true, 0);",
                "DISK-HEALER-SSD-PROBE-STREAK-AND-UPS-BOUNDED-001",
            ),
            (
                "crates/shigaki-srv/src/timers/ups.rs",
                "    let out = crate::daemon::run_cmd_bounded(\n        \"systemctl\",\n        &[\"show\", \"-p\", \"MainPID\", \"--value\", unit],\n        5,\n    )?;",
                "    let out = std::process::Command::new(\"systemctl\").args([\"show\", \"-p\", \"MainPID\", \"--value\", unit]).output().ok()?;",
                "DISK-HEALER-SSD-PROBE-STREAK-AND-UPS-BOUNDED-001",
            ),
            (
                "crates/shigaki-srv/src/cf.rs",
                "    let test_ok =\n        crate::daemon::run_cmd_bounded(\"node\", &[\"--test\", &test_path.to_string_lossy()], 30)\n            .is_some_and(|o| o.status.success());",
                "    let test_ok = Command::new(\"node\").arg(\"--test\").arg(&test_path).status().map(|s| s.success()).unwrap_or(false);",
                "CF-DEPLOY-WORKER-BOUNDED-NODE-TEST-001",
            ),
        ];
        for (rel, needle, repl, expected_rule) in live_cases {
            let live_src =
                std::fs::read_to_string(srv_root.join(rel)).expect("read live shigaki-srv file");
            let clean = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &live_src,
                &srv_pallets,
            );
            assert!(
                !clean.iter().any(|f| f.rule_code == expected_rule),
                "Clean live file {rel} unexpectedly triggered {expected_rule}: {clean:?}"
            );
            let sabotaged = live_src.replace(needle, repl);
            assert_ne!(
                sabotaged, live_src,
                "Live shigaki-srv w28 subtractive needle failed to match {rel}"
            );
            let hits = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &sabotaged,
                &srv_pallets,
            );
            assert!(
                hits.iter().any(|f| f.rule_code == expected_rule),
                "Live shigaki-srv w28 subtractive mutation missed {expected_rule} on {rel}"
            );
        }
    }

    #[test]
    fn test_live_shigaki_srv_subtractive_autoresearch_power_w29() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(dev_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return;
        };
        let srv_root = dev_root.join("shigaki-srv");
        if !srv_root.join("Cargo.toml").is_file() {
            return;
        }
        let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        let live_cases = [
            (
                "crates/shigaki-srv/src/ops/gcs_vault.rs",
                "            let key = zeroize::Zeroizing::new(decode_base64(entry[\"key\"].as_str()?)?);",
                "            let key = decode_base64(entry[\"key\"].as_str()?)?;",
                "CRYPTO-PRIVATE-KEY-AND-IMDS-TOKEN-ZEROIZE-001",
            ),
            (
                "crates/shigaki-srv/src/ops/brevo.rs",
                "pub fn render_postfix_sasl_lines(state: &BTreeMap<String, Value>) -> Vec<Zeroizing<String>> {",
                "pub fn render_postfix_sasl_lines(state: &BTreeMap<String, Value>) -> Vec<String> {",
                "CRYPTO-PRIVATE-KEY-AND-IMDS-TOKEN-ZEROIZE-001",
            ),
            (
                "crates/shigaki-gcp-promoter/src/lib.rs",
                "    pub async fn access_token(&self) -> Result<Zeroizing<String>, String> {",
                "    pub async fn access_token(&self) -> Result<String, String> {",
                "CRYPTO-PRIVATE-KEY-AND-IMDS-TOKEN-ZEROIZE-001",
            ),
            (
                "crates/shigaki-srv/src/dr/verify.rs",
                "            \"--env-file\",\n            env_arg.as_ref(),",
                "            \"-e\",\n            \"POSTGRES_PASSWORD=sandbox_restore_pw\",",
                "PROC-NO-SECRET-ENV-IN-DOCKER-ARGV-001",
            ),
            (
                "crates/shigaki-srv/src/gpu_governor.rs",
                "            let smi_res = tokio::time::timeout(Duration::from_secs(5), cmd.output()).await;",
                "            let smi_res = cmd.output().await;",
                "GPU-GOVERNOR-SMI-TIMEOUT-AND-TOKEN-ZEROIZE-001",
            ),
            (
                "crates/shigaki-srv/src/ops/host_ops.rs",
                "    let _ = crate::daemon::run_cmd_bounded(\"nvidia-smi\", &[\"-pm\", \"1\"], 10);",
                "    let _ = Command::new(\"nvidia-smi\").args([\"-pm\", \"1\"]).status();",
                "HOST-OPS-BOUNDED-KUBECTL-AND-CHECKED-RELOAD-001",
            ),
        ];
        for (rel, needle, repl, expected_rule) in live_cases {
            let live_src =
                std::fs::read_to_string(srv_root.join(rel)).expect("read live shigaki-srv file");
            let clean = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &live_src,
                &srv_pallets,
            );
            assert!(
                !clean.iter().any(|f| f.rule_code == expected_rule),
                "Clean live file {rel} unexpectedly triggered {expected_rule}: {clean:?}"
            );
            let sabotaged = live_src.replace(needle, repl);
            assert_ne!(
                sabotaged, live_src,
                "Live shigaki-srv w29 subtractive needle failed to match {rel}"
            );
            let hits = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &sabotaged,
                &srv_pallets,
            );
            assert!(
                hits.iter().any(|f| f.rule_code == expected_rule),
                "Live shigaki-srv w29 subtractive mutation missed {expected_rule} on {rel}"
            );
        }
    }

    #[test]
    fn test_live_shigaki_srv_subtractive_autoresearch_power_w30() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(dev_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return;
        };
        let srv_root = dev_root.join("shigaki-srv");
        if !srv_root.join("Cargo.toml").is_file() {
            return;
        }
        let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        let live_cases = [
            (
                "infra/udev/99-flipper-presence.rules",
                "MODE=\"0660\"",
                "MODE=\"0666\"",
                "UDEV-ZERO-WORLD-WRITABLE-DEVICE-MODE-001",
            ),
            (
                "crates/shigaki-srv/src/timers/vault_unseal.rs",
                "        Ok(r) => crate::ops::read_secret_bounded_json_zeroizing(r, 64 * 1024)",
                "        Ok(r) => crate::ops::read_bounded_text(r, 64 * 1024).await.ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or(Value::Null)",
                "CRYPTO-HTTP-SECRET-WIRE-ZEROIZE-001",
            ),
            (
                "crates/shigaki-gcp-promoter/src/azure.rs",
                "    let v = crate::read_secret_bounded_json_zeroizing(resp, 1_048_576)",
                "    let v = crate::read_bounded_json(resp, 1_048_576)",
                "CRYPTO-HTTP-SECRET-WIRE-ZEROIZE-001",
            ),
            (
                "crates/shigaki-srv/src/ops/verify_cli.rs",
                "            \"go-template={{len .data}}\",",
                "            \"json\",",
                "SRV-SECRET-SINK-ZEROIZING-TOTALITY-001",
            ),
            (
                "crates/shigaki-srv/src/dr/backup.rs",
                "        super::helpers::run_sqlite3_isolated(state_db, &dot_cmd, 60, \"k3s state.db backup\")?;",
                "        run_cmd_checked(\"sqlite3\", &[\"-batch\", state_db.to_string_lossy().as_ref(), &dot_cmd], \"k3s state.db backup\")?;",
                "SQLITE-CLI-ISOLATED-HOME-AND-BATCH-001",
            ),
            (
                "crates/shigaki-srv/src/flipper.rs",
                "    let out = run_cmd_bounded(\n        \"udevadm\",\n        &[\"info\", \"-q\", \"property\", \"-n\", \"/dev/flipper_present\"],\n        5,\n    )?;",
                "    let out = Command::new(\"udevadm\").args([\"info\", \"-q\", \"property\", \"-n\", \"/dev/flipper_present\"]).output().ok()?;",
                "SUBPROC-CRITICAL-OPS-AND-DR-BOUNDED-001",
            ),
            (
                "crates/shigaki-srv/src/dr/pitr.rs",
                "    let _pitr_guard = PitrContainerGuard(cname.to_string());",
                "    // removed RAII guard",
                "DR-PITR-WAL-STAGE-0700-AND-RAII-GUARD-001",
            ),
        ];
        for (rel, needle, repl, expected_rule) in live_cases {
            let live_src =
                std::fs::read_to_string(srv_root.join(rel)).expect("read live shigaki-srv file");
            let clean = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &live_src,
                &srv_pallets,
            );
            assert!(
                !clean.iter().any(|f| f.rule_code == expected_rule),
                "Clean live file {rel} unexpectedly triggered {expected_rule}: {clean:?}"
            );
            let sabotaged = live_src.replace(needle, repl);
            assert_ne!(
                sabotaged, live_src,
                "Live shigaki-srv w30 subtractive needle failed to match {rel}"
            );
            let hits = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &sabotaged,
                &srv_pallets,
            );
            assert!(
                hits.iter().any(|f| f.rule_code == expected_rule),
                "Live shigaki-srv w30 subtractive mutation missed {expected_rule} on {rel}"
            );
        }
    }

    #[test]
    fn test_live_shigaki_srv_subtractive_autoresearch_power_w31() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(dev_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return;
        };
        let srv_root = dev_root.join("shigaki-srv");
        if !srv_root.join("Cargo.toml").is_file() {
            return;
        }
        let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        let live_cases = [
            (
                "infra/systemd/sovereign-mail-cert-sync.service",
                "ReadWritePaths=-/home/shigaki89/mail-cfg/ssl -/run -/var/lib/shigaki-srv",
                "ReadWritePaths=-/home/shigaki89/mail-cfg/ssl -/run",
                "SYSTEMD-ONESHOT-TIMEOUT-AND-STRICT-RWPATHS-001",
            ),
            (
                "infra/systemd/wal-stream-push.service",
                "TimeoutStartSec=300\n",
                "",
                "SYSTEMD-ONESHOT-TIMEOUT-AND-STRICT-RWPATHS-001",
            ),
            (
                "crates/shigaki-srv/src/ops/mod.rs",
                "let bearer_owned = bearer.map(|s| zeroize::Zeroizing::new(s.to_string()));",
                "let bearer_owned = bearer.map(str::to_string);",
                "CRYPTO-SYNC-HTTP-ZEROIZE-AND-COMMON-SSOT-001",
            ),
            (
                "crates/shigaki-srv/src/telemetry_sink.rs",
                "    let payload = crate::ops::ZeroizingJson(build_telemetry_payload(&cfg, event, &props));",
                "    let payload = build_telemetry_payload(&cfg, event, &props);",
                "CRYPTO-SYNC-HTTP-ZEROIZE-AND-COMMON-SSOT-001",
            ),
            (
                "crates/shigaki-srv/src/hw_telemetry.rs",
                "        crate::daemon::run_cmd_bounded(\"liquidctl\", &[\"status\", \"--json\"], 10)",
                "        Command::new(\"liquidctl\").args([\"status\", \"--json\"]).output().ok()",
                "FAULT-PATH-BOUNDED-SUBPROC-AND-LOCK-001",
            ),
            (
                "crates/shigaki-srv/src/timers/ups.rs",
                "        Err(_) => format_ups_unreachable_prom_with_state(prev_load_pct, read_apc_ups_usb_devnum()),",
                "        Err(_) => format_ups_unreachable_prom().to_string(),",
                "TELEMETRY-UPS-ZOH-AND-SABLIER-DIFF-001",
            ),
            (
                "crates/shigaki-srv/src/ops/host_ops.rs",
                "                && has_meaningful_kubectl_diff_for_manifest(",
                "                && has_meaningful_kubectl_diff(",
                "TELEMETRY-UPS-ZOH-AND-SABLIER-DIFF-001",
            ),
            (
                "crates/shigaki-srv/src/verify/workloads.rs",
                "    let o = crate::daemon::run_cmd_bounded(\n        \"k3s\",\n        &[\"kubectl\", \"get\", \"validatingadmissionpolicy\", \"-o\", \"json\"],\n        15,\n    )",
                "    let o = Command::new(\"k3s\").args([\"kubectl\", \"get\", \"validatingadmissionpolicy\", \"-o\", \"json\"]).output()",
                "VERIFY-NO-FAIL-OPEN-RAW-COMMAND-001",
            ),
            (
                "crates/shigaki-srv/src/ai_gsd.rs",
                "            crate::daemon::run_cmd_bounded(\"systemctl\", &[\"is-active\", \"--quiet\", u], 5)",
                "            Command::new(\"systemctl\").args([\"is-active\", \"--quiet\", u]).status().map(|s| s.success()).unwrap_or(false);",
                "AI-GSD-BOUNDED-SUBPROCESS-HELPERS-001",
            ),
        ];
        for (rel, needle, repl, expected_rule) in live_cases {
            let live_src =
                std::fs::read_to_string(srv_root.join(rel)).expect("read live shigaki-srv file");
            let clean = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &live_src,
                &srv_pallets,
            );
            assert!(
                !clean.iter().any(|f| f.rule_code == expected_rule),
                "Clean live file {rel} unexpectedly triggered {expected_rule}: {clean:?}"
            );
            let sabotaged = live_src.replace(needle, repl);
            assert_ne!(
                sabotaged, live_src,
                "Live shigaki-srv w31 subtractive needle failed to match {rel}"
            );
            let hits = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &sabotaged,
                &srv_pallets,
            );
            assert!(
                hits.iter().any(|f| f.rule_code == expected_rule),
                "Live shigaki-srv w31 subtractive mutation missed {expected_rule} on {rel}"
            );
        }
    }

    #[test]
    fn test_live_shigaki_srv_subtractive_autoresearch_power_w32() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(dev_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return;
        };
        let srv_root = dev_root.join("shigaki-srv");
        if !srv_root.join("Cargo.toml").is_file() {
            return;
        }
        let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        let live_cases = [
            (
                "crates/shigaki-gcp-promoter/src/http.rs",
                "write_secret_json_response_zeroizing(stream, 200, \"OK\", &payload, true).await",
                "write_json_response(stream, 200, \"OK\", &json!({ \"status\": \"unwrapped\", \"share\": share.as_str() }), true).await",
                "CRYPTO-HTTP-SERVER-SECRET-BUFFER-ZEROIZE-001",
            ),
            (
                "crates/shigaki-srv/src/gpu_governor.rs",
                "    let mut raw = zeroize::Zeroizing::new(Vec::with_capacity(2048));",
                "    let mut raw = Vec::with_capacity(2048);",
                "CRYPTO-HTTP-SERVER-SECRET-BUFFER-ZEROIZE-001",
            ),
            (
                "infra/systemd/psi-load-shedder.service",
                "MemorySwapMax=0\nOOMScoreAdjust=-500\n",
                "",
                "SYSTEMD-CONTROL-PLANE-NOSWAP-001",
            ),
            (
                "crates/shigaki-srv/src/daemon.rs",
                "    if let Some(out) =\n        run_async_cmd_bounded(\"systemctl\", &[\"--failed\", \"--plain\", \"--no-legend\"], 5).await",
                "    if let Ok(out) = tokio::process::Command::new(\"systemctl\").args([\"--failed\", \"--plain\", \"--no-legend\"]).output().await",
                "ASYNC-DAEMON-BOUNDED-SUBPROC-AND-STDLIB-FS-001",
            ),
            (
                "crates/shigaki-srv/src/psi.rs",
                "    let _ = crate::daemon::run_cmd_bounded(\n        \"systemctl\",\n        &[\n            \"set-property\",\n            \"--runtime\",\n            \"sovereign-llama.service\",\n            \"CPUQuota=\",\n        ],\n        10,\n    );",
                "    let _ = std::process::Command::new(\"systemctl\").args([\"set-property\", \"--runtime\", \"sovereign-llama.service\", \"CPUQuota=\"]).status();",
                "ASYNC-DAEMON-BOUNDED-SUBPROC-AND-STDLIB-FS-001",
            ),
            (
                "crates/shigaki-srv/src/chassis_vault.rs",
                "        f.set_len(64 * 1024 * 1024)",
                "        let _ = Command::new(\"truncate\").args([\"-s\", \"64M\", tmp_img]).status(); f.set_len(0)",
                "ASYNC-DAEMON-BOUNDED-SUBPROC-AND-STDLIB-FS-001",
            ),
            (
                "infra/k8s/09-prometheus.yaml",
                "          - alert: UpsUnreachable\n            expr: shigaki_ups_reachable == 0\n",
                "",
                "PROM-UPS-REACHABILITY-AND-KUBELET-SYNC-RELOAD-001",
            ),
            (
                "infra/host-configs/99-apc-ups.rules",
                "GROUP=\"nut\", MODE=\"0660\"",
                "GROUP=\"nut\", MODE=\"0664\"",
                "UDEV-ZERO-WORLD-WRITABLE-DEVICE-MODE-001",
            ),
        ];
        for (rel, needle, repl, expected_rule) in live_cases {
            let live_src =
                std::fs::read_to_string(srv_root.join(rel)).expect("read live shigaki-srv file");
            let clean = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &live_src,
                &srv_pallets,
            );
            assert!(
                !clean.iter().any(|f| f.rule_code == expected_rule),
                "Clean live file {rel} unexpectedly triggered {expected_rule}: {clean:?}"
            );
            let sabotaged = live_src.replace(needle, repl);
            assert_ne!(
                sabotaged, live_src,
                "Live shigaki-srv w32 subtractive needle failed to match {rel}"
            );
            let hits = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &sabotaged,
                &srv_pallets,
            );
            assert!(
                hits.iter().any(|f| f.rule_code == expected_rule),
                "Live shigaki-srv w32 subtractive mutation missed {expected_rule} on {rel}"
            );
        }
    }

    #[test]
    fn test_live_shigaki_srv_subtractive_autoresearch_power_w33() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(dev_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return;
        };
        let srv_root = dev_root.join("shigaki-srv");
        if !srv_root.join("Cargo.toml").is_file() {
            return;
        }
        let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        let live_cases = [
            (
                "crates/shigaki-srv/src/ops/host_ops.rs",
                "let _ = crate::daemon::run_cmd_bounded(\"sync\", &[], 10);",
                "let _ = Command::new(\"sync\").status();",
                "SUBPROC-UNIVERSAL-CRATES-BOUNDED-001",
            ),
            (
                "crates/shigaki-srv/src/ops/agent_deploy.rs",
                "    let git_sha = Command::new(\"timeout\")\n        .args([\"-k\", \"2\", \"15\", \"git\", \"rev-parse\", \"--short=12\", \"HEAD\"])",
                "    let git_sha = Command::new(\"git\")\n        .args([\"rev-parse\", \"--short=12\", \"HEAD\"])",
                "SUBPROC-UNIVERSAL-CRATES-BOUNDED-001",
            ),
            (
                "crates/shigaki-srv/src/dr/mod.rs",
                "is_mountpoint_stat_fallback(Path::new(path))",
                "crate::daemon::run_cmd_bounded(\"mountpoint\", &[\"-q\", path], 3).is_some()",
                "FS-NO-SHELLOUT-UNIVERSAL-001",
            ),
            (
                "crates/shigaki-srv/src/vault_http.rs",
                "let payload = crate::ops::ZeroizingJson(serde_json::json!({ \"key\": key }));",
                "let payload = serde_json::json!({ \"key\": key });",
                "CRYPTO-SECRET-JSON-DOM-ZEROIZE-001",
            ),
            (
                "crates/shigaki-srv/src/cf.rs",
                "    let created = cf_secret_json_req(\n        client,\n        reqwest::Method::POST,\n        &tok_url,",
                "    let created = cf_json_req(\n        client,\n        reqwest::Method::POST,\n        &tok_url,",
                "CRYPTO-SECRET-JSON-DOM-ZEROIZE-001",
            ),
            (
                "crates/shigaki-srv/src/ops/gcs_vault.rs",
                "    let v = crate::ops::ZeroizingJson(serde_json::from_str::<Value>(acme_json).ok()?);",
                "    let v: Value = serde_json::from_str(acme_json).ok()?;",
                "CRYPTO-SECRET-JSON-DOM-ZEROIZE-001",
            ),
            (
                "infra/k8s/09-prometheus.yaml",
                " or shigaki_media_gateway_vmswap_bytes > 0",
                "",
                "PROM-PROTECTED-VMSWAP-PARITY-001",
            ),
            (
                "crates/shigaki-srv/src/ops/steward.rs",
                "            \"short-iso\",",
                "            \"cat\",",
                "STEWARD-DETERMINISTIC-GROUNDING-AND-DEDUP-001",
            ),
            (
                "crates/shigaki-srv/src/ops/steward.rs",
                "let role_suffix = drive_role_and_mount(dev)",
                "let role_suffix = if dev.is_empty() { String::new() } else { String::new() }; let _ = (dev,",
                "STEWARD-DETERMINISTIC-GROUNDING-AND-DEDUP-001",
            ),
        ];
        for (rel, needle, repl, expected_rule) in live_cases {
            let live_src =
                std::fs::read_to_string(srv_root.join(rel)).expect("read live shigaki-srv file");
            let clean = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &live_src,
                &srv_pallets,
            );
            assert!(
                !clean.iter().any(|f| f.rule_code == expected_rule),
                "Clean live file {rel} unexpectedly triggered {expected_rule}: {clean:?}"
            );
            let sabotaged = live_src.replace(needle, repl);
            assert_ne!(
                sabotaged, live_src,
                "Live shigaki-srv w33 subtractive needle failed to match {rel}"
            );
            let hits = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &sabotaged,
                &srv_pallets,
            );
            assert!(
                hits.iter().any(|f| f.rule_code == expected_rule),
                "Live shigaki-srv w33 subtractive mutation missed {expected_rule} on {rel}"
            );
        }
    }

    #[test]
    fn test_live_shigaki_srv_subtractive_autoresearch_power_w34() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(dev_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return;
        };
        let srv_root = dev_root.join("shigaki-srv");
        if !srv_root.join("Cargo.toml").is_file() {
            return;
        }
        let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        let live_cases = [
            (
                "crates/shigaki-srv/src/gpu_governor.rs",
                "    if governor_state_json_is_busy(&g_val) {",
                "    if g_val[\"active_tickets\"].as_array().is_none_or(|a| !a.is_empty()) {",
                "GOV-STATE-JSON-CONTRACT-AND-PER-LANE-SLEW-001",
            ),
            (
                "crates/shigaki-srv/src/gpu_governor.rs",
                "        || (max_temp_c >= 48.0 && max_delta_5m_c >= 8.0)",
                "        || max_delta_5m_c >= 8.0",
                "GOV-STATE-JSON-CONTRACT-AND-PER-LANE-SLEW-001",
            ),
            (
                "crates/shigaki-srv/src/daemon.rs",
                "shigaki_gpu_governor_smi_consecutive_timeouts",
                "shigaki_gpu_governor_smi_disabled",
                "GOV-STATE-JSON-CONTRACT-AND-PER-LANE-SLEW-001",
            ),
            (
                "crates/shigaki-srv/src/verify/telemetry.rs",
                "            | \"shigaki_gpu_governor.prom\"",
                "",
                "GOV-STATE-JSON-CONTRACT-AND-PER-LANE-SLEW-001",
            ),
            (
                "infra/k8s/09-prometheus.yaml",
                "          - alert: GpuGovernorSmiWatchdogDegraded",
                "          - alert: GpuGovernorDisabled",
                "GOV-STATE-JSON-CONTRACT-AND-PER-LANE-SLEW-001",
            ),
            (
                "crates/shigaki-srv/src/timers/mod.rs",
                "pub(crate) use shigaki_srv_common::shigv2::{\n    atomic_write_file_mode as atomic_write_file, sync_parent_dir,\n};",
                "pub(crate) fn sync_parent_dir(_dest: &Path) -> std::io::Result<()> { Ok(()) }",
                "CLEAN-SEP-COMMON-PRIMITIVES-SSOT-001",
            ),
            (
                "crates/shigaki-srv/src/dr/azure_push.rs",
                "#[derive(Clone)]\npub struct AzureDrConfig {",
                "#[derive(Clone, Debug)]\npub struct AzureDrConfig {",
                "CRYPTO-NO-DERIVE-DEBUG-ON-ZEROIZING-STRUCT-001",
            ),
            (
                "crates/shigaki-srv/src/timers/wal_stream.rs",
                "let tok = Zeroizing::new(self.gcs_token().await?.to_string());",
                "let tok = self.gcs_token().await?.to_string();",
                "CRYPTO-DR-CREDS-BEARER-TOTAL-CMP-AND-GSD-PHASE-001",
            ),
            (
                "crates/shigaki-srv/src/ai_gsd.rs",
                "ranked.sort_by(|a, b| b.0.total_cmp(&a.0));",
                "ranked.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));",
                "CRYPTO-DR-CREDS-BEARER-TOTAL-CMP-AND-GSD-PHASE-001",
            ),
            (
                "infra/systemd/sovereign-ai-gsd.timer",
                "OnCalendar=*:12,42:00",
                "OnCalendar=*:00,30:00",
                "CRYPTO-DR-CREDS-BEARER-TOTAL-CMP-AND-GSD-PHASE-001",
            ),
        ];
        for (rel, needle, repl, expected_rule) in live_cases {
            let live_src =
                std::fs::read_to_string(srv_root.join(rel)).expect("read live shigaki-srv file");
            let clean = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &live_src,
                &srv_pallets,
            );
            assert!(
                !clean.iter().any(|f| f.rule_code == expected_rule),
                "Clean live file {rel} unexpectedly triggered {expected_rule}: {clean:?}"
            );
            let sabotaged = live_src.replace(needle, repl);
            assert_ne!(
                sabotaged, live_src,
                "Live shigaki-srv w34 subtractive needle failed to match {rel}"
            );
            let hits = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &sabotaged,
                &srv_pallets,
            );
            assert!(
                hits.iter().any(|f| f.rule_code == expected_rule),
                "Live shigaki-srv w34 subtractive mutation missed {expected_rule} on {rel}"
            );
        }
    }

    #[test]
    fn test_live_shigaki_srv_subtractive_autoresearch_power_w35() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(dev_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return;
        };
        let srv_root = dev_root.join("shigaki-srv");
        if !srv_root.join("Cargo.toml").is_file() {
            return;
        }
        let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        let live_cases = [
            (
                "crates/shigaki-srv/src/timers/mod.rs",
                "atomic_write_file_mode as atomic_write_file,",
                "",
                "CLEAN-SEP-COMMON-ATOMIC-WRITE-AND-SHA256-SSOT-001",
            ),
            (
                "crates/shigaki-srv/src/timers/wal_stream.rs",
                "pub(crate) use shigaki_srv_common::shigv2::sha256_file_hex;",
                "pub(crate) fn sha256_file_hex(_p: &Path) -> Result<String, String> { Ok(String::new()) }",
                "CLEAN-SEP-COMMON-ATOMIC-WRITE-AND-SHA256-SSOT-001",
            ),
            (
                "crates/shigaki-srv/src/ops/gcs_vault.rs",
                "    shigaki_srv_common::shigv2::sha256_hex(s.as_bytes())",
                "    s.to_string()",
                "CLEAN-SEP-COMMON-ATOMIC-WRITE-AND-SHA256-SSOT-001",
            ),
            (
                "crates/shigaki-srv/src/timers/ups.rs",
                "            if wait_for_in_process_usb_reconnect(\n                || inspect_pid_usb_fd_health(pid),\n                32,\n                Duration::from_millis(500),\n            ) {\n                return Ok(());\n            }",
                "",
                "UPS-NUT-SETTLE-BEFORE-RESTART-AND-BIDIR-UDEV-001",
            ),
            (
                "crates/shigaki-srv/src/verify/parity.rs",
                "        for extra in find_untracked_live_udev_rules(&tracked_refs, &live_refs) {",
                "        for extra in Vec::<String>::new() { let _ = (&tracked_refs, &live_refs);",
                "UPS-NUT-SETTLE-BEFORE-RESTART-AND-BIDIR-UDEV-001",
            ),
            (
                "crates/shigaki-srv/src/ai_gsd.rs",
                "        \"UPDATE admin_findings SET verified=0 WHERE kind='db_sandbox' AND verified=1 AND title LIKE 'Verified index on %';",
                "        \"UPDATE admin_findings SET verified=0 WHERE kind='db_sandbox' AND verified=1;",
                "AI-GSD-DB-SANDBOX-VERIFIED-PERSISTENCE-001",
            ),
            (
                "crates/shigaki-srv/src/ops/steward.rs",
                "pub fn run_hue_flash_red() -> bool {\n    set_cooler_led_hex(\"ff0000\");",
                "pub fn run_hue_flash_red() -> bool {",
                "STEWARD-HUE-OPTIONAL-ETC-FALLBACK-AND-PROM-SYMPTOMS-001",
            ),
            (
                "crates/shigaki-srv/src/daemon.rs",
                "    let p = crate::ops::resolve_host_etc_path(\"hue_bridge_ca.pem\");",
                "    let p = std::path::PathBuf::from(\"/etc/freshcredit/hue_bridge_ca.pem\");",
                "STEWARD-HUE-OPTIONAL-ETC-FALLBACK-AND-PROM-SYMPTOMS-001",
            ),
            (
                "infra/k8s/09-prometheus.yaml",
                "          - alert: UpsLowBatteryImminentShutdown",
                "          - alert: UpsLowBatteryLegacy",
                "STEWARD-HUE-OPTIONAL-ETC-FALLBACK-AND-PROM-SYMPTOMS-001",
            ),
        ];
        for (rel, needle, repl, expected_rule) in live_cases {
            let live_src =
                std::fs::read_to_string(srv_root.join(rel)).expect("read live shigaki-srv file");
            let clean = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &live_src,
                &srv_pallets,
            );
            assert!(
                !clean.iter().any(|f| f.rule_code == expected_rule),
                "Clean live file {rel} unexpectedly triggered {expected_rule}: {clean:?}"
            );
            let sabotaged = live_src.replace(needle, repl);
            assert_ne!(
                sabotaged, live_src,
                "Live shigaki-srv w35 subtractive needle failed to match {rel}"
            );
            let hits = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &sabotaged,
                &srv_pallets,
            );
            assert!(
                hits.iter().any(|f| f.rule_code == expected_rule),
                "Live shigaki-srv w35 subtractive mutation missed {expected_rule} on {rel}"
            );
        }
    }

    #[test]
    fn test_live_shigaki_srv_subtractive_autoresearch_power_w36() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(dev_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return;
        };
        let srv_root = dev_root.join("shigaki-srv");
        if !srv_root.join("Cargo.toml").is_file() {
            return;
        }
        let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        let live_cases = [
            (
                "crates/shigaki-srv-common/src/shigv2.rs",
                "builder.mode(0o700);",
                "// removed atomic mode",
                "FS-STAGE-DIR-ATOMIC-0700-NO-CREATE-DIR-ALL-001",
            ),
            (
                "crates/shigaki-srv/src/timers/wal_stream.rs",
                "let work_dir = shigaki_srv_common::shigv2::ScopedStageDir::create_shm(\"wal_stream\")?;",
                "let work_dir = PathBuf::from(format!(\"/dev/shm/wal_stream_{}\", 1));",
                "FS-STAGE-DIR-ATOMIC-0700-NO-CREATE-DIR-ALL-001",
            ),
            (
                "crates/shigaki-srv/src/dr/mod.rs",
                "shigaki_srv_common::shigv2::ScopedStageDir::create_shm(prefix).map(Self)",
                "fs::create_dir_all(\"/dev/shm/x\").map_err(|e| e.to_string())",
                "FS-STAGE-DIR-ATOMIC-0700-NO-CREATE-DIR-ALL-001",
            ),
            (
                "crates/shigaki-srv/src/ops/mod.rs",
                "pub(crate) use shigaki_srv_common::shigv2::read_secret_fd_zeroizing;",
                "pub(crate) fn read_secret_fd_zeroizing(_fd: i32, _m: usize) -> Result<zeroize::Zeroizing<String>, String> { Err(\"dup\".into()) }",
                "CLEAN-SEP-FD-ATTEST-AND-SHA256-COMMON-SSOT-001",
            ),
            (
                "crates/shigaki-srv/src/telemetry_sink.rs",
                "shigaki_srv_common::shigv2::sha256_hex(fingerprint_input.as_bytes())",
                "format!(\"{:x}\", Sha256::digest(fingerprint_input.as_bytes()))",
                "CLEAN-SEP-FD-ATTEST-AND-SHA256-COMMON-SSOT-001",
            ),
            (
                "crates/shigaki-srv/src/ops/alerts.rs",
                "\"short-iso\"",
                "\"cat\"",
                "STEWARD-ALERT-CANONICAL-DEDUP-AND-SHORT-ISO-001",
            ),
            (
                "crates/shigaki-srv/src/ops/steward.rs",
                "let _ev_lock = acquire_steward_event_lock(&lock_path, 15);",
                "let _ = &lock_path;",
                "STEWARD-ALERT-CANONICAL-DEDUP-AND-SHORT-ISO-001",
            ),
            (
                "crates/shigaki-srv/src/daemon.rs",
                "load_persisted_active_incidents(Path::new(ACTIVE_INCIDENTS_PATH))",
                "HashSet::new()",
                "STEWARD-ALERT-CANONICAL-DEDUP-AND-SHORT-ISO-001",
            ),
            (
                "crates/shigaki-srv/src/timers/wal_stream.rs",
                "let clean_e = e.without_url();\n                    last_err = format!(\"GCS upload {object_name}: {clean_e}\");",
                "last_err = format!(\"GCS upload {object_name}: {e}\");",
                "REQWEST-UNIVERSAL-SRV-WITHOUT-URL-001",
            ),
            (
                "crates/shigaki-gcp-promoter/src/azure.rs",
                ".map_err(|e| format!(\"Entra OAuth2 request failed: {}\", e.without_url()))?;",
                ".map_err(|e| format!(\"Entra OAuth2 request failed: {e}\"))?;",
                "REQWEST-UNIVERSAL-SRV-WITHOUT-URL-001",
            ),
        ];
        for (rel, needle, repl, expected_rule) in live_cases {
            let live_src =
                std::fs::read_to_string(srv_root.join(rel)).expect("read live shigaki-srv file");
            let clean = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &live_src,
                &srv_pallets,
            );
            assert!(
                !clean.iter().any(|f| f.rule_code == expected_rule),
                "Clean live file {rel} unexpectedly triggered {expected_rule}: {clean:?}"
            );
            let sabotaged = live_src.replace(needle, repl);
            assert_ne!(
                sabotaged, live_src,
                "Live shigaki-srv w36 subtractive needle failed to match {rel}"
            );
            let hits = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &sabotaged,
                &srv_pallets,
            );
            assert!(
                hits.iter().any(|f| f.rule_code == expected_rule),
                "Live shigaki-srv w36 subtractive mutation missed {expected_rule} on {rel}"
            );
        }
    }

    #[test]
    fn test_live_shigaki_srv_subtractive_autoresearch_power_w37() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(dev_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return;
        };
        let srv_root = dev_root.join("shigaki-srv");
        if !srv_root.join("Cargo.toml").is_file() {
            return;
        }
        let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        let live_cases = [
            (
                "crates/shigaki-srv/src/psi.rs",
                "shigaki_srv_common::shigv2::acquire_flock_exclusive_blocking(std::path::Path::new(\n        lock_path,\n    ))",
                "unsafe { libc::flock(3, libc::LOCK_EX) }; Err(std::io::Error::other(\"x\"))",
                "CLEAN-SEP-UNIVERSAL-COMMON-SSOT-CLOSURE-001",
            ),
            (
                "crates/shigaki-srv/src/flipper.rs",
                "shigaki_srv_common::shigv2::sha256_hex(ip.as_bytes())",
                "format!(\"{:x}\", Sha256::digest(ip.as_bytes()))",
                "CLEAN-SEP-UNIVERSAL-COMMON-SSOT-CLOSURE-001",
            ),
            (
                "crates/shigaki-gcp-promoter/src/bin/hydrate_sqld.rs",
                "shigaki_srv_common::shigv2::atomic_write_file_mode(\n        &epoch_file,\n        format!(\"{epoch}\\n\").as_bytes(),\n        0o600,\n    )",
                "let tmp_epoch = target_dir.join(format!(\".hydrated_epoch.{}.tmp\", 1)); Ok::<(), std::io::Error>(())",
                "CLEAN-SEP-UNIVERSAL-COMMON-SSOT-CLOSURE-001",
            ),
            (
                "crates/shigaki-srv-common/src/lib.rs",
                "const {\n            assert!(N >= 2, \"CacheAlignedSpscRing requires N >= 2\");\n        }",
                "// removed ring bound",
                "FS-SHM-DEAD-PID-REAP-AND-SPSC-RING-INVARIANT-001",
            ),
            (
                "crates/shigaki-srv-common/src/shigv2.rs",
                "reap_dead_pid_stage_dirs_in",
                "skip_reap_stage_dirs",
                "FS-SHM-DEAD-PID-REAP-AND-SPSC-RING-INVARIANT-001",
            ),
            (
                "infra/host-configs/ups.conf",
                "pollinterval = 2",
                "pollinterval = 10",
                "UPS-NUT-NYQUIST-POLLINTERVAL-AND-CONF-PARITY-001",
            ),
            (
                "crates/shigaki-srv/src/timers/ups.rs",
                "                32,",
                "                22,",
                "UPS-NUT-NYQUIST-POLLINTERVAL-AND-CONF-PARITY-001",
            ),
            (
                "crates/shigaki-srv/src/ops/beta_deploy.rs",
                "sync_live_nut_ups_conf",
                "skip_live_nut_ups_conf",
                "UPS-NUT-NYQUIST-POLLINTERVAL-AND-CONF-PARITY-001",
            ),
            (
                "crates/shigaki-srv/src/verify/security.rs",
                "(\"/etc/nut\", &[\"ups.conf\"][..]),",
                "(\"/etc/udev/rules.d\", &[\"99-apc-ups.rules\"][..]),",
                "UPS-NUT-NYQUIST-POLLINTERVAL-AND-CONF-PARITY-001",
            ),
        ];
        for (rel, needle, repl, expected_rule) in live_cases {
            let live_src =
                std::fs::read_to_string(srv_root.join(rel)).expect("read live shigaki-srv file");
            let clean = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &live_src,
                &srv_pallets,
            );
            assert!(
                !clean.iter().any(|f| f.rule_code == expected_rule),
                "Clean live file {rel} unexpectedly triggered {expected_rule}: {clean:?}"
            );
            let sabotaged = live_src.replace(needle, repl);
            assert_ne!(
                sabotaged, live_src,
                "Live shigaki-srv w37 subtractive needle failed to match {rel}"
            );
            let hits = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &sabotaged,
                &srv_pallets,
            );
            assert!(
                hits.iter().any(|f| f.rule_code == expected_rule),
                "Live shigaki-srv w37 subtractive mutation missed {expected_rule} on {rel}"
            );
        }
    }

    #[test]
    fn test_live_shigaki_srv_subtractive_autoresearch_power_w38() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(dev_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return;
        };
        let srv_root = dev_root.join("shigaki-srv");
        if !srv_root.join("Cargo.toml").is_file() {
            return;
        }
        let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        let live_cases = [
            (
                "infra/k8s/06-blockchain.yaml",
                "--trie-cache-size=67108864",
                "--disabled-trie-cache-flag",
                "K8S-SUBSTRATE-BOUNDED-TRIE-WASM-AND-ARENA-001",
            ),
            (
                "infra/cloudflare/failover-worker.js",
                "    this.pruneRetentionTables(now);\n    const updatedRow =",
                "    const updatedRow =",
                "EDGE-DO-WATCHDOG-DLQ-RETENTION-NO-ALARM-STARVATION-001",
            ),
            (
                "crates/shigaki-srv/src/dr/verify.rs",
                "let ok = errors == 0 && verified_files >= 1;",
                "let ok = errors == 0;",
                "DISK-SMART-ATTEST-FAILCLOSED-SCRUB-AND-MONOTONIC-001",
            ),
            (
                "crates/shigaki-srv/src/disk_healer.rs",
                "crate::dr::verify::run_archive_scrub_checked()",
                "Ok::<usize, String>(1)",
                "DISK-SMART-ATTEST-FAILCLOSED-SCRUB-AND-MONOTONIC-001",
            ),
            (
                "crates/shigaki-srv/src/ai_gsd.rs",
                "crate::ops::open_lock_0600_nofollow(Path::new(DB_PATH))",
                "fs::OpenOptions::new().create(true).write(true).open(DB_PATH)",
                "FS-NOFOLLOW-APPEND-DB-AND-RECREATE-0600-SSOT-001",
            ),
            (
                "crates/shigaki-srv/src/flipper.rs",
                "crate::ops::open_append_0600_nofollow(Path::new(path))",
                "OpenOptions::new().create(true).append(true).open(path)",
                "FS-NOFOLLOW-APPEND-DB-AND-RECREATE-0600-SSOT-001",
            ),
            (
                "crates/shigaki-srv/src/timers/wal_stream.rs",
                "crate::ops::recreate_new_0600(dst)",
                "OpenOptions::new().write(true).create_new(true).open(dst)",
                "FS-NOFOLLOW-APPEND-DB-AND-RECREATE-0600-SSOT-001",
            ),
        ];
        for (rel, needle, repl, expected_rule) in live_cases {
            let live_src =
                std::fs::read_to_string(srv_root.join(rel)).expect("read live shigaki-srv file");
            let clean = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &live_src,
                &srv_pallets,
            );
            assert!(
                !clean.iter().any(|f| f.rule_code == expected_rule),
                "Clean live file {rel} unexpectedly triggered {expected_rule}: {clean:?}"
            );
            let sabotaged = live_src.replace(needle, repl);
            assert_ne!(
                sabotaged, live_src,
                "Live shigaki-srv w38 subtractive needle failed to match {rel}"
            );
            let hits = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &sabotaged,
                &srv_pallets,
            );
            assert!(
                hits.iter().any(|f| f.rule_code == expected_rule),
                "Live shigaki-srv w38 subtractive mutation missed {expected_rule} on {rel}"
            );
        }
    }

    #[test]
    fn test_live_shigaki_srv_subtractive_autoresearch_power_w39() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(dev_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return;
        };
        let srv_root = dev_root.join("shigaki-srv");
        if !srv_root.join("Cargo.toml").is_file() {
            return;
        }
        let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        let live_cases = [
            (
                "infra/systemd/shigaki-srv.service",
                "EnvironmentFile=-/etc/shigaki-srv/governor.env\n",
                "",
                "CLEAN-SEP-HOST-ETC-RESOLVER-AND-SYSTEMD-DUAL-ENV-001",
            ),
            (
                "crates/shigaki-srv/src/gpu_governor.rs",
                "Some(0),\n            gid,\n            0o640,",
                "None,\n            gid,\n            0o640,",
                "CLEAN-SEP-HOST-ETC-RESOLVER-AND-SYSTEMD-DUAL-ENV-001",
            ),
            (
                "crates/shigaki-srv/src/timers/wal_stream.rs",
                "let sa_key_path = crate::ops::resolve_host_etc_path(SA_KEY);\n    if !sa_key_path.exists()",
                "if !Path::new(SA_KEY).exists()",
                "CLEAN-SEP-HOST-ETC-RESOLVER-AND-SYSTEMD-DUAL-ENV-001",
            ),
            (
                "crates/shigaki-srv/src/chassis_vault.rs",
                "zeroize::Zeroize::zeroize(digest.as_mut_slice());",
                "// skipped digest zeroize",
                "CRYPTO-ZEROIZE-PROVENANCE-NO-UNZEROIZED-INTERMEDIATE-001",
            ),
            (
                "crates/shigaki-srv/src/cf.rs",
                "shigaki_srv_common::shigv2::env_var_secret_trimmed_zeroizing(\"CLOUDFLARE_API_TOKEN\")",
                "std::env::var(\"CLOUDFLARE_API_TOKEN\").ok().map(Zeroizing::new)",
                "CRYPTO-ZEROIZE-PROVENANCE-NO-UNZEROIZED-INTERMEDIATE-001",
            ),
            (
                "crates/shigaki-srv/src/timers/wal_stream.rs",
                "std::str::from_utf8(&decoded)",
                "String::from_utf8(decoded.to_vec()).as_deref()",
                "CRYPTO-ZEROIZE-PROVENANCE-NO-UNZEROIZED-INTERMEDIATE-001",
            ),
            (
                "crates/shigaki-srv/src/verify/telemetry.rs",
                "shigaki_srv_common::shigv2::parse_dotenv_secret_zeroizing(&env_txt, \"COORDINATOR_SECRET\")",
                "env_txt.lines().find_map(|l| l.strip_prefix(\"COORDINATOR_SECRET=\")).map(|s| zeroize::Zeroizing::new(s.to_string()))",
                "CLEAN-SEP-DOTENV-AND-BIN-RECREATE-COMMON-SSOT-001",
            ),
            (
                "crates/shigaki-gcp-promoter/src/bin/hydrate_sqld.rs",
                "shigaki_srv_common::shigv2::recreate_new_0600(tmp_file)",
                "OpenOptions::new().write(true).create_new(true).open(tmp_file)",
                "CLEAN-SEP-DOTENV-AND-BIN-RECREATE-COMMON-SSOT-001",
            ),
            (
                "crates/shigaki-srv/src/ops/beta_deploy.rs",
                "\"try-restart\", \"nut-driver@apc.service\"",
                "\"reload-or-restart\", \"nut-driver@apc.service\"",
                "UPS-NUT-TRY-RESTART-AND-FLIPPER-GATEKEEPER-FLOCK-001",
            ),
            (
                "infra/udev/99-flipper-presence.rules",
                "SUBSYSTEM==\"usb\", ENV{DEVTYPE}==\"usb_device\", ATTRS{idVendor}==\"0483\", ATTRS{idProduct}==\"5740\", ACTION==\"remove\"",
                "SUBSYSTEM==\"usb\", ATTRS{idVendor}==\"0483\", ATTRS{idProduct}==\"5740\", ACTION==\"remove\"",
                "UPS-NUT-TRY-RESTART-AND-FLIPPER-GATEKEEPER-FLOCK-001",
            ),
            (
                "crates/shigaki-srv/src/flipper.rs",
                "shigaki_srv_common::shigv2::acquire_flock_exclusive_timeout(",
                "Option::<std::fs::File>::None; // (",
                "UPS-NUT-TRY-RESTART-AND-FLIPPER-GATEKEEPER-FLOCK-001",
            ),
        ];
        for (rel, needle, repl, expected_rule) in live_cases {
            let live_src =
                std::fs::read_to_string(srv_root.join(rel)).expect("read live shigaki-srv file");
            let clean = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &live_src,
                &srv_pallets,
            );
            assert!(
                !clean.iter().any(|f| f.rule_code == expected_rule),
                "Clean live file {rel} unexpectedly triggered {expected_rule}: {clean:?}"
            );
            let sabotaged = live_src.replace(needle, repl);
            assert_ne!(
                sabotaged, live_src,
                "Live shigaki-srv w39 subtractive needle failed to match {rel}"
            );
            let hits = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &sabotaged,
                &srv_pallets,
            );
            assert!(
                hits.iter().any(|f| f.rule_code == expected_rule),
                "Live shigaki-srv w39 subtractive mutation missed {expected_rule} on {rel}"
            );
        }
    }

    #[test]
    fn test_live_shigaki_srv_subtractive_autoresearch_power_w40() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(dev_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return;
        };
        let srv_root = dev_root.join("shigaki-srv");
        if !srv_root.join("Cargo.toml").is_file() {
            return;
        }
        let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        let live_cases = [
            (
                "infra/k8s/04-libsql.yaml",
                "            - name: SQLD_MAX_ACTIVE_NAMESPACES\n              value: \"640\"\n",
                "",
                "SCALE-SQLD-ACTIVE-NS-CLOUDFLARED-GOMEMLIMIT-AND-SKMEM-001",
            ),
            (
                "crates/shigaki-srv/src/dr/rpo.rs",
                "should_dump_sqld_rpo(&data_file, &meta_state, &state, rpo_dir, &stem)",
                "shigaki_srv_common::shigv2::sqlite_file_meta_stamp(&data_file)",
                "SCALE-SQLD-ACTIVE-NS-CLOUDFLARED-GOMEMLIMIT-AND-SKMEM-001",
            ),
            (
                "infra/k8s/08-cloudflared.yaml",
                "            - name: GOMEMLIMIT\n              value: \"210MiB\"\n",
                "",
                "SCALE-SQLD-ACTIVE-NS-CLOUDFLARED-GOMEMLIMIT-AND-SKMEM-001",
            ),
            (
                "infra/host-configs/99-shigaki-sovereign.conf",
                "net.core.rmem_default = 262144",
                "net.core.rmem_default = 1048576",
                "SCALE-SQLD-ACTIVE-NS-CLOUDFLARED-GOMEMLIMIT-AND-SKMEM-001",
            ),
            (
                "crates/shigaki-srv/src/ops/beta_deploy.rs",
                "\"/etc/sysctl.d/99-shigaki-sovereign.conf\"",
                "\"/etc/sysctl.d/unused.conf\"",
                "SCALE-SQLD-ACTIVE-NS-CLOUDFLARED-GOMEMLIMIT-AND-SKMEM-001",
            ),
            (
                "crates/shigaki-srv/src/timers/wal_stream.rs",
                "MAX_SQLITE_DELTAS_PER_TICK",
                "usize::MAX",
                "SCALE-SQLD-ACTIVE-NS-CLOUDFLARED-GOMEMLIMIT-AND-SKMEM-001",
            ),
            (
                "infra/host-configs/99-apc-ups.rules",
                "ACTION!=\"remove\", SUBSYSTEM==\"usb\", ENV{DEVTYPE}==\"usb_device\", ATTR{idVendor}==\"051d\", ATTR{idProduct}==\"0002\", GROUP=\"nut\", MODE=\"0660\"",
                "ACTION==\"add|change\", SUBSYSTEM==\"usb\", ENV{DEVTYPE}==\"usb_device\", ATTR{idVendor}==\"051d\", ATTR{idProduct}==\"0002\", GROUP=\"nut\", MODE=\"0660\"",
                "UDEV-USB-NO-BIND-MODE-CLOBBER-ACTION-NOT-REMOVE-001",
            ),
            (
                "infra/udev/99-flipper-presence.rules",
                "ACTION!=\"remove\", SUBSYSTEM==\"usb\", ENV{DEVTYPE}==\"usb_device\", ATTR{idVendor}==\"0483\", ATTR{idProduct}==\"5740\", GROUP=\"plugdev\", MODE=\"0660\"",
                "ACTION==\"add|change\", SUBSYSTEM==\"usb\", ENV{DEVTYPE}==\"usb_device\", ATTRS{idVendor}==\"0483\", ATTRS{idProduct}==\"5740\"",
                "UDEV-USB-NO-BIND-MODE-CLOBBER-ACTION-NOT-REMOVE-001",
            ),
            (
                "crates/shigaki-srv/src/verify/security.rs",
                "check_usb_device_node_perms(errs);",
                "// skip usb node check",
                "UDEV-USB-NO-BIND-MODE-CLOBBER-ACTION-NOT-REMOVE-001",
            ),
            (
                "infra/k8s/06-blockchain.yaml",
                "            - \"--name=shigaki-srv-eve\"\n            - \"--db-cache=256\"",
                "            - \"--name=shigaki-srv-eve\"\n            - \"--db-cache=128\"",
                "K8S-SUBSTRATE-OBSERVER-DB-CACHE-AND-SYNC-VERIFY-001",
            ),
            (
                "crates/shigaki-srv/src/verify/workloads.rs",
                "parse_substrate_prom_heights(&metrics_raw)",
                "Some((1i64, 1i64, 1i64))",
                "K8S-SUBSTRATE-OBSERVER-DB-CACHE-AND-SYNC-VERIFY-001",
            ),
            (
                "crates/shigaki-srv-common/src/security.rs",
                "ha.as_mut_slice().zeroize();",
                "// skip zeroize",
                "CLEAN-SEP-COMMON-TIME-NO-WAL-REEXPORT-AND-CT-ZEROIZE-001",
            ),
            (
                "crates/shigaki-srv/src/dr/verify.rs",
                "use shigaki_srv_common::format_utc_iso8601;",
                "use crate::timers::wal_stream::format_utc_iso8601;",
                "CLEAN-SEP-COMMON-TIME-NO-WAL-REEXPORT-AND-CT-ZEROIZE-001",
            ),
            (
                "crates/shigaki-srv/src/timers/ups.rs",
                "        0o600,\n    );\n    let _ = crate::daemon::run_cmd_bounded(\"systemctl\", &[\"restart\", \"nut-driver@apc.service\"]",
                "        0o644,\n    );\n    let _ = crate::daemon::run_cmd_bounded(\"systemctl\", &[\"restart\", \"nut-driver@apc.service\"]",
                "CLEAN-SEP-COMMON-TIME-NO-WAL-REEXPORT-AND-CT-ZEROIZE-001",
            ),
        ];
        for (rel, needle, repl, expected_rule) in live_cases {
            let live_src =
                std::fs::read_to_string(srv_root.join(rel)).expect("read live shigaki-srv file");
            let clean = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &live_src,
                &srv_pallets,
            );
            assert!(
                !clean.iter().any(|f| f.rule_code == expected_rule),
                "Clean live file {rel} unexpectedly triggered {expected_rule}: {clean:?}"
            );
            let sabotaged = live_src.replace(needle, repl);
            assert_ne!(
                sabotaged, live_src,
                "Live shigaki-srv w40 subtractive needle failed to match {rel}"
            );
            let hits = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &sabotaged,
                &srv_pallets,
            );
            assert!(
                hits.iter().any(|f| f.rule_code == expected_rule),
                "Live shigaki-srv w40 subtractive mutation missed {expected_rule} on {rel}"
            );
        }
    }

    #[test]
    fn test_live_shigaki_srv_subtractive_autoresearch_power_w41() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(dev_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return;
        };
        let srv_root = dev_root.join("shigaki-srv");
        if !srv_root.join("Cargo.toml").is_file() {
            return;
        }
        let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        let live_cases = [
            (
                "infra/k8s/04-libsql.yaml",
                "            - name: SQLD_ADMIN_LISTEN_ADDR\n              value: \"0.0.0.0:8081\"\n",
                "",
                "SQLD-MULTI-ENTITY-ADMIN-AUTH-AND-NETPOL-ISOLATION-001",
            ),
            (
                "crates/shigaki-srv/src/ops/agent_deploy.rs",
                "ensure_core_sqld_admin_secret()",
                "Ok(())",
                "SQLD-MULTI-ENTITY-ADMIN-AUTH-AND-NETPOL-ISOLATION-001",
            ),
            (
                "infra/k8s/04-libsql.yaml",
                "memory: 1792Mi",
                "memory: 1280Mi",
                "SCALE-SQLD-85PCT-CGROUP-ENVELOPE-AND-LEAN-THEOREM18-001",
            ),
            (
                "docs/formal_methods/SovereignServerMath.lean",
                "(85 * freshcreditSqldCgroupMiB) / 100",
                "freshcreditSqldCgroupMiB",
                "SCALE-SQLD-85PCT-CGROUP-ENVELOPE-AND-LEAN-THEOREM18-001",
            ),
            (
                "crates/shigaki-gcp-promoter/src/lib.rs",
                "let secs = shigaki_srv_common::shigv2::unix_now_secs();",
                "let secs = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);",
                "CLEAN-SEP-UNIVERSAL-UNIX-TIME-ISO-AND-SQLITE-STAMP-SSOT-001",
            ),
            (
                "crates/shigaki-srv/src/hw_reliability.rs",
                "let has_dual_cloud_azure = crate::ops::resolve_host_etc_path(\"azure-dr-uploader.json\").exists()",
                "let has_dual_cloud_azure = false && Path::new(\"x\").exists()",
                "RELIABILITY-DUAL-CLOUD-L4-UDEV-DOMAIN-SEP-AND-ETC-DAC-001",
            ),
            (
                "infra/udev/99-flipper-presence.rules",
                "ENV{PRODUCT}==\"483/5741/*\"",
                "ATTRS{idProduct}==\"5741\"",
                "RELIABILITY-DUAL-CLOUD-L4-UDEV-DOMAIN-SEP-AND-ETC-DAC-001",
            ),
            (
                "crates/shigaki-srv/src/flipper.rs",
                "if prev.as_deref() == Some(body.as_bytes()) {",
                "if false {",
                "RELIABILITY-DUAL-CLOUD-L4-UDEV-DOMAIN-SEP-AND-ETC-DAC-001",
            ),
            (
                "crates/shigaki-srv/src/dr/backup.rs",
                "\"etc/nut/ups.conf\",\n",
                "",
                "RELIABILITY-DUAL-CLOUD-L4-UDEV-DOMAIN-SEP-AND-ETC-DAC-001",
            ),
            (
                "crates/shigaki-srv/src/verify/parity.rs",
                "\"/mnt/dr_mirror/hourly_rpo/.sqlite_sha256\",",
                "",
                "RELIABILITY-DUAL-CLOUD-L4-UDEV-DOMAIN-SEP-AND-ETC-DAC-001",
            ),
        ];
        for (rel, needle, repl, expected_rule) in live_cases {
            let live_src =
                std::fs::read_to_string(srv_root.join(rel)).expect("read live shigaki-srv file");
            let clean = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &live_src,
                &srv_pallets,
            );
            assert!(
                !clean.iter().any(|f| f.rule_code == expected_rule),
                "Clean live file {rel} unexpectedly triggered {expected_rule}: {clean:?}"
            );
            let sabotaged = live_src.replace(needle, repl);
            assert_ne!(
                sabotaged, live_src,
                "Live shigaki-srv w41 subtractive needle failed to match {rel}"
            );
            let hits = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &sabotaged,
                &srv_pallets,
            );
            assert!(
                hits.iter().any(|f| f.rule_code == expected_rule),
                "Live shigaki-srv w41 subtractive mutation missed {expected_rule} on {rel}"
            );
        }
    }

    #[test]
    fn test_live_shigaki_srv_subtractive_autoresearch_power_w42() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(dev_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return;
        };
        let srv_root = dev_root.join("shigaki-srv");
        if !srv_root.join("Cargo.toml").is_file() {
            return;
        }
        let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        let live_cases = [
            (
                "crates/shigaki-srv/src/ops/brevo.rs",
                "shigaki_srv_common::shigv2::env_var_secret_trimmed_zeroizing(\"BREVO_API_KEY\")",
                "Some(Zeroizing::new(std::env::var(\"BREVO_API_KEY\").unwrap_or_default()))",
                "CRYPTO-ENV-SECRET-ZEROIZING-WORKSPACE-WIDE-001",
            ),
            (
                "crates/shigaki-srv/src/gpu_governor.rs",
                "shigaki_srv_common::shigv2::env_var_secret_trimmed_zeroizing(\"GOVERNOR_API_TOKEN\")",
                "std::env::var(\"GOVERNOR_API_TOKEN\").ok().map(zeroize::Zeroizing::new)",
                "CRYPTO-ENV-SECRET-ZEROIZING-WORKSPACE-WIDE-001",
            ),
            (
                "crates/shigaki-gcp-promoter/src/lib.rs",
                "shigaki_srv_common::shigv2::env_var_secret_trimmed_zeroizing(\n                \"PROMOTER_SECRET\",\n            )",
                "Some(Zeroizing::new(std::env::var(\"PROMOTER_SECRET\").unwrap_or_default()))",
                "CRYPTO-ENV-SECRET-ZEROIZING-WORKSPACE-WIDE-001",
            ),
            (
                "infra/k8s/03-databases.yaml",
                "archive_timeout = 300s",
                "archive_timeout = 30s",
                "STORAGE-ENDURANCE-PG-ARCHIVE-SQLD-LOG-AND-PG-MEMHIGH-001",
            ),
            (
                "infra/k8s/04-libsql.yaml",
                "            - name: SQLD_CHECKPOINT_INTERVAL_S\n              value: \"300\"",
                "            - name: SQLD_CHECKPOINT_INTERVAL_S\n              value: \"5\"",
                "STORAGE-ENDURANCE-PG-ARCHIVE-SQLD-LOG-AND-PG-MEMHIGH-001",
            ),
            (
                "infra/k8s/03-entity-databases.yaml",
                "limits: { cpu: \"2.0\", memory: 768Mi }",
                "limits: { cpu: \"2.0\", memory: 512Mi }",
                "STORAGE-ENDURANCE-PG-ARCHIVE-SQLD-LOG-AND-PG-MEMHIGH-001",
            ),
            (
                "crates/shigaki-srv/src/cgroups.rs",
                "max_bytes >= 768 * 1024 * 1024",
                "max_bytes >= 2 * 1024 * 1024 * 1024",
                "STORAGE-ENDURANCE-PG-ARCHIVE-SQLD-LOG-AND-PG-MEMHIGH-001",
            ),
            (
                "crates/shigaki-gcp-promoter/src/lib.rs",
                "pub const HOURLY_RPO_PG_PREFIX: &str = \"shigaki-srv-dr/hourly_rpo/postgres_\";",
                "pub const HOURLY_RPO_PG_PREFIX: &str = \"shigaki-srv-dr/hourly_rpo/postgres_2\";",
                "DR-PROMOTER-MULTI-NAMESPACE-METASTORE-AND-PG-OFFSET-001",
            ),
            (
                "crates/shigaki-gcp-promoter/src/cloud.rs",
                "LIVE_WAL_SQLD_NS_PREFIX",
                "LIVE_WAL_SQLD_PREFIX",
                "DR-PROMOTER-MULTI-NAMESPACE-METASTORE-AND-PG-OFFSET-001",
            ),
            (
                "crates/shigaki-gcp-promoter/src/bin/hydrate_sqld.rs",
                "reset_metastore_for_fs_recovery(&cfg.db_root)?;",
                "let _ = &cfg.db_root;",
                "DR-PROMOTER-MULTI-NAMESPACE-METASTORE-AND-PG-OFFSET-001",
            ),
        ];
        for (rel, needle, repl, expected_rule) in live_cases {
            let live_src =
                std::fs::read_to_string(srv_root.join(rel)).expect("read live shigaki-srv file");
            let clean = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &live_src,
                &srv_pallets,
            );
            assert!(
                !clean.iter().any(|f| f.rule_code == expected_rule),
                "Clean live file {rel} unexpectedly triggered {expected_rule}: {clean:?}"
            );
            let sabotaged = live_src.replace(needle, repl);
            assert_ne!(
                sabotaged, live_src,
                "Live shigaki-srv w42 subtractive needle failed to match {rel}"
            );
            let hits = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &sabotaged,
                &srv_pallets,
            );
            assert!(
                hits.iter().any(|f| f.rule_code == expected_rule),
                "Live shigaki-srv w42 subtractive mutation missed {expected_rule} on {rel}"
            );
        }
    }

    #[test]
    fn test_live_shigaki_srv_subtractive_autoresearch_power_w43() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(dev_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return;
        };
        let srv_root = dev_root.join("shigaki-srv");
        if !srv_root.join("Cargo.toml").is_file() {
            return;
        }
        let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        let live_cases = [
            (
                "crates/shigaki-srv/src/timers/wal_stream.rs",
                "let tok = mint_core_sqld_jwt(&cand.ns, \"ro\")?;",
                "let tok = fetch_turso_auth_token_cached()?;",
                "DR-SQLD-PER-NAMESPACE-JWT-AND-FAILBACK-EXPORT-001",
            ),
            (
                "crates/shigaki-srv/src/dr/rpo.rs",
                "let tok = mint_core_sqld_jwt(ns, \"ro\")?;",
                "let tok = fetch_turso_auth_token()?;",
                "DR-SQLD-PER-NAMESPACE-JWT-AND-FAILBACK-EXPORT-001",
            ),
            (
                "crates/shigaki-srv/src/dr/helpers.rs",
                "|ns| mint_core_sqld_jwt(ns, \"ro\").map(|z| z.to_string()),",
                "|_| fetch_turso_auth_token().map(|z| z.to_string()),",
                "DR-SQLD-PER-NAMESPACE-JWT-AND-FAILBACK-EXPORT-001",
            ),
            (
                "crates/shigaki-gcp-promoter/src/gcp.rs",
                "\"namespace_exports\": namespace_exports,",
                "\"legacy_only\": true,",
                "DR-SQLD-PER-NAMESPACE-JWT-AND-FAILBACK-EXPORT-001",
            ),
            (
                "crates/shigaki-srv/src/workloads_cfg.rs",
                "dep(\"freshcredit-com\", \"freshcredit-scheduler\", 1, false, true)",
                "dep(\"freshcredit-com\", \"freshcredit-scheduler\", 1, false, false)",
                "SQLD-HRANA-BATON-UNFENCE-AND-SELF-HEAL-001",
            ),
            (
                "crates/shigaki-srv/src/timers/vault_unseal.rs",
                "let _ = tokio::task::spawn_blocking(heal_stale_hrana_baton_clients).await;",
                "// skipped heal",
                "SQLD-HRANA-BATON-UNFENCE-AND-SELF-HEAL-001",
            ),
            (
                "crates/shigaki-srv/src/verify/telemetry.rs",
                "(\"freshcredit-com\", \"deploy/freshcredit-libsql\"),",
                "// skipped freshcredit-libsql baton check",
                "SQLD-HRANA-BATON-UNFENCE-AND-SELF-HEAL-001",
            ),
            (
                "infra/k8s/03-databases.yaml",
                "--save \"\" --auto-aof-rewrite-min-size 256mb --auto-aof-rewrite-percentage 100 ",
                "",
                "DB-REDIS-NO-DUAL-RDB-AOF-AND-DOCUMENSO-JOB-INDEX-001",
            ),
            (
                "crates/shigaki-srv/src/ops/pg_integrity.rs",
                "maintain_documenso_background_jobs(&pg.namespace, &target, &pg.user);",
                "// skip backgroundjob maintenance",
                "DB-REDIS-NO-DUAL-RDB-AOF-AND-DOCUMENSO-JOB-INDEX-001",
            ),
        ];
        for (rel, needle, repl, expected_rule) in live_cases {
            let live_src =
                std::fs::read_to_string(srv_root.join(rel)).expect("read live shigaki-srv file");
            let clean = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &live_src,
                &srv_pallets,
            );
            assert!(
                !clean.iter().any(|f| f.rule_code == expected_rule),
                "Clean live file {rel} unexpectedly triggered {expected_rule}: {clean:?}"
            );
            let sabotaged = live_src.replace(needle, repl);
            assert_ne!(
                sabotaged, live_src,
                "Live shigaki-srv w43 subtractive needle failed to match {rel}"
            );
            let hits = crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(rel),
                &sabotaged,
                &srv_pallets,
            );
            assert!(
                hits.iter().any(|f| f.rule_code == expected_rule),
                "Live shigaki-srv w43 subtractive mutation missed {expected_rule} on {rel}"
            );
        }
    }

    #[test]
    fn test_live_freshcredit_subtractive_autoresearch_power_r112() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(dev_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return;
        };
        let fc_root = dev_root.join("freshcredit");
        let ssot_rel = ["crates/shared", "-wiring/src/gdpr_erasure.rs"].concat();
        if !fc_root.join(&ssot_rel).is_file() {
            return;
        }
        let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        let api_mw_rel = ["apps/", "product/api/src/middleware/auth/middleware.rs"].concat();
        let set_rel = [
            "apps/",
            "product/app/src/routes/consumer/actions/settings.rs",
        ]
        .concat();
        let math_rel = ["apps/", "product/app/src/services/trust_score/math.rs"].concat();
        let pers_rel = [
            "apps/",
            "product/app/src/services/trust_score/persistence.rs",
        ]
        .concat();
        let live_cases = [
            (
                ssot_rel.as_str(),
                "tx.commit().await?;",
                "// skipped tx.commit",
                "GDPR-ATOMIC-TX-FK-CLOSURE-AND-PSEUDONYM-CERT-001",
            ),
            (
                api_mw_rel.as_str(),
                "reject_if_vault_shredded(&app_state, &claims.sub).await?;",
                "// bypassed shred check",
                "AUTH-SHREDDED-JWT-REJECT-AND-CLEAR-SITE-DATA-001",
            ),
            (
                set_rel.as_str(),
                "\"clear-site-data\"",
                "\"x-noop-header\"",
                "AUTH-SHREDDED-JWT-REJECT-AND-CLEAR-SITE-DATA-001",
            ),
            (
                math_rel.as_str(),
                "pfc.or(cat).or(desc).unwrap_or(\"OTHER\").to_string()",
                "pfc.or(desc).or(cat).unwrap_or(\"OTHER\").to_string()",
                "BIOSTAT-DOCAS-INNOVATION-AND-CATEGORY-PRECEDENCE-001",
            ),
            (
                pers_rel.as_str(),
                "updated_at TEXT NOT NULL) STRICT",
                "updated_at TEXT NOT NULL)",
                "HOTPATH-STRICT-DDL-AND-CACHED-SCHEMA-ENSURE-001",
            ),
        ];
        for (rel, needle, repl, expected_rule) in live_cases {
            let live_src =
                std::fs::read_to_string(fc_root.join(rel)).expect("read live freshcredit file");
            let clean = crate::boundary_rules::scan_file_boundaries(
                &fc_root,
                Path::new(rel),
                &live_src,
                &fc_pallets,
            );
            assert!(
                !clean.iter().any(|f| f.rule_code == expected_rule),
                "Clean live file {rel} unexpectedly triggered {expected_rule}: {clean:?}"
            );
            let sabotaged = live_src.replace(needle, repl);
            assert_ne!(
                sabotaged, live_src,
                "Live freshcredit r112 subtractive needle failed to match {rel}"
            );
            let hits = crate::boundary_rules::scan_file_boundaries(
                &fc_root,
                Path::new(rel),
                &sabotaged,
                &fc_pallets,
            );
            assert!(
                hits.iter().any(|f| f.rule_code == expected_rule),
                "Live freshcredit r112 subtractive mutation missed {expected_rule} on {rel}"
            );
        }
        let sim_root = dev_root.join("simulator");
        let sim_cargo_root = if fc_root.join("crates/sim-core/Cargo.toml").is_file() {
            fc_root.clone()
        } else {
            sim_root
        };
        let sim_cargo_rel = "crates/sim-core/Cargo.toml";
        if sim_cargo_root.join(sim_cargo_rel).is_file() {
            let res_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Research]);
            let live_src = std::fs::read_to_string(sim_cargo_root.join(sim_cargo_rel))
                .expect("read live sim-core Cargo.toml");
            let clean = crate::boundary_rules::scan_file_boundaries(
                &sim_cargo_root,
                Path::new(sim_cargo_rel),
                &live_src,
                &res_pallets,
            );
            assert!(
                !clean.iter().any(|f| {
                    f.rule_code == "CLEAN-SEP-ALL-FOUNDATIONS-MANIFEST-AND-SRC-BIJECTION-001"
                }),
                "Clean live file {sim_cargo_rel} triggered manifest purity rule: {clean:?}"
            );
            let sabotaged = live_src.replace(
                "authors = [\"Agent Society Simulator Contributors\"]",
                "authors = [\"FreshCredit Simulation Team\"]",
            );
            assert_ne!(sabotaged, live_src, "sim-core Cargo.toml needle missed");
            let hits = crate::boundary_rules::scan_file_boundaries(
                &sim_cargo_root,
                Path::new(sim_cargo_rel),
                &sabotaged,
                &res_pallets,
            );
            assert!(
                hits.iter().any(|f| {
                    f.rule_code == "CLEAN-SEP-ALL-FOUNDATIONS-MANIFEST-AND-SRC-BIJECTION-001"
                }),
                "Live sim-core r112 subtractive mutation missed manifest purity rule"
            );
        }
    }

    #[test]
    fn test_live_cross_workspace_subtractive_autoresearch_power_r113() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(dev_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return;
        };
        let fc_root = dev_root.join("freshcredit");
        let ag_root = dev_root.join("agents");
        let otp_rel = ["apps/", "product/app/src/services/otp_claim.rs"].concat();
        let emb_rel = ["apps/", "product/api/src/routes/embed/handlers.rs"].concat();
        let ad_rel = ["apps/", "product/app/src/services/trust_score/adapters.rs"].concat();
        if fc_root.join(&otp_rel).is_file() {
            let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
            let fc_cases = [
                (
                    otp_rel.as_str(),
                    ".ok_or_else(|| anyhow::anyhow!(\"Failed to compute OTP HMAC digest\"))",
                    ".unwrap_or_else(|| hex::encode([0u8; 32]))",
                    "CRYPTO-NO-ZERO-KEY-FALLBACK-ALL-SURFACES-001",
                ),
                (
                    emb_rel.as_str(),
                    "let claims = extract_and_verify_active_embed_token(&state, &headers)",
                    "let claims = extract_and_verify_embed_token(&headers)",
                    "GDPR-SHADOW-NAMESPACE-SHRED-STAGING-AND-EMBED-JWT-001",
                ),
                (
                    ad_rel.as_str(),
                    ".entry(canonical_merchant_key(tx))",
                    ".entry(outflow_category_key(tx))",
                    "BIOSTAT-ORTHOGONAL-MERCHANT-VS-CATEGORY-ENTROPY-001",
                ),
            ];
            for (rel, needle, repl, expected_rule) in fc_cases {
                let live_src = std::fs::read_to_string(fc_root.join(rel)).expect("read fc file");
                let clean = crate::boundary_rules::scan_file_boundaries(
                    &fc_root,
                    Path::new(rel),
                    &live_src,
                    &fc_pallets,
                );
                assert!(
                    !clean.iter().any(|f| f.rule_code == expected_rule),
                    "Clean live {rel} unexpectedly triggered {expected_rule}: {clean:?}"
                );
                let sabotaged = live_src.replace(needle, repl);
                assert_ne!(sabotaged, live_src, "R113 needle missed {rel}");
                let hits = crate::boundary_rules::scan_file_boundaries(
                    &fc_root,
                    Path::new(rel),
                    &sabotaged,
                    &fc_pallets,
                );
                assert!(
                    hits.iter().any(|f| f.rule_code == expected_rule),
                    "Live freshcredit r113 subtractive mutation missed {expected_rule} on {rel}"
                );
            }
        }
        let sec_rel = "crates/agent-roles/src/security.rs";
        if ag_root.join(sec_rel).is_file() {
            let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
            let live_src = std::fs::read_to_string(ag_root.join(sec_rel)).expect("read sec");
            let sabotaged = live_src.replace("KNOWN_OSV_IDS_HINT", "OSV_NOOP_HINT");
            assert_ne!(sabotaged, live_src);
            let hits = crate::boundary_rules::scan_file_boundaries(
                &ag_root,
                Path::new(sec_rel),
                &sabotaged,
                &ag_pallets,
            );
            assert!(
                hits.iter()
                    .any(|f| f.rule_code == "AGENT-OSV-DELTA-FIRST-HYDRATION-AND-AFFECTED-SEVERITY-001"),
                "Live agents r113 subtractive mutation missed AGENT-OSV-DELTA-FIRST-HYDRATION-AND-AFFECTED-SEVERITY-001"
            );
        }
    }

    #[test]
    fn test_live_cross_workspace_subtractive_autoresearch_power_r114() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(dev_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return;
        };
        let fc_root = dev_root.join("freshcredit");
        let sim_root = dev_root.join("simulator");
        let gdpr_rel = ["crates/shared", "-wiring/src/gdpr_erasure.rs"].concat();
        let mcp_auth_rel = ["apps/", "product/mcp/src/auth.rs"].concat();
        let mcp_dp_rel = ["apps/", "product/mcp/src/tools/dataplane.rs"].concat();
        let emb_rel = ["apps/", "product/api/src/routes/embed/handlers.rs"].concat();
        let causal_rel = "crates/sim-core/src/research/causal.rs";
        if fc_root.join(&gdpr_rel).is_file() {
            let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
            let fc_cases = [
                (
                    gdpr_rel.as_str(),
                    "LOWER(TRIM(user_email))",
                    "LOWER(TRIM(user_id))",
                    "GDPR-PROFILE-EQUIV-CLASS-CLOSURE-001",
                ),
                (
                    mcp_auth_rel.as_str(),
                    "is_valid_mcp_agent_did(agent_did_header)",
                    "if agent_did_header.starts_with(\"did:\") { true } else { false }",
                    "MCP-SHREDDED-VAULT-REJECT-AND-SINGLE-TX-DP-001",
                ),
                (
                    mcp_dp_rel.as_str(),
                    "let _dp_serial_guard = dp_budget_serialization_lock().lock().await;",
                    "let _dp_serial_guard = ();",
                    "MCP-SHREDDED-VAULT-REJECT-AND-SINGLE-TX-DP-001",
                ),
                (
                    emb_rel.as_str(),
                    "encryption::constant_time_compare_secret_digests(",
                    "constant_time_eq::constant_time_eq(",
                    "CRYPTO-FIXED-DIGEST-SECRET-COMPARE-001",
                ),
            ];
            for (rel, needle, repl, expected_rule) in fc_cases {
                let live_src = std::fs::read_to_string(fc_root.join(rel)).expect("read fc file");
                let clean = crate::boundary_rules::scan_file_boundaries(
                    &fc_root,
                    Path::new(rel),
                    &live_src,
                    &fc_pallets,
                );
                assert!(
                    !clean.iter().any(|f| f.rule_code == expected_rule),
                    "Clean live {rel} unexpectedly triggered {expected_rule}: {clean:?}"
                );
                let sabotaged = live_src.replace(needle, repl);
                assert_ne!(sabotaged, live_src, "R114 needle missed {rel}");
                let hits = crate::boundary_rules::scan_file_boundaries(
                    &fc_root,
                    Path::new(rel),
                    &sabotaged,
                    &fc_pallets,
                );
                assert!(
                    hits.iter().any(|f| f.rule_code == expected_rule),
                    "Live freshcredit r114 subtractive mutation missed {expected_rule} on {rel}"
                );
            }
        }
        if sim_root.join(causal_rel).is_file() {
            let sim_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Research]);
            let live_src = std::fs::read_to_string(sim_root.join(causal_rel)).expect("read causal");
            let clean = crate::boundary_rules::scan_file_boundaries(
                &sim_root,
                Path::new(causal_rel),
                &live_src,
                &sim_pallets,
            );
            assert!(
                !clean
                    .iter()
                    .any(|f| f.rule_code == "BIOSTAT-CAUSAL-BACKDOOR-AND-GCOMP-TOTAL-VAR-001"),
                "Clean live causal.rs unexpectedly triggered R114: {clean:?}"
            );
            let sabotaged = live_src
                .replace("|| self.is_directed_descendant(y, candidate)", "")
                .replace("var_z_mean", "unused_z_var");
            assert_ne!(sabotaged, live_src);
            let hits = crate::boundary_rules::scan_file_boundaries(
                &sim_root,
                Path::new(causal_rel),
                &sabotaged,
                &sim_pallets,
            );
            assert!(
                hits.iter()
                    .any(|f| f.rule_code == "BIOSTAT-CAUSAL-BACKDOOR-AND-GCOMP-TOTAL-VAR-001"),
                "Live simulator r114 subtractive mutation missed BIOSTAT-CAUSAL-BACKDOOR-AND-GCOMP-TOTAL-VAR-001"
            );
        }
    }

    #[test]
    fn test_live_cross_workspace_subtractive_autoresearch_power_r115() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(dev_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return;
        };
        let ag_root = dev_root.join("agents");
        let srv_root = dev_root.join("shigaki-srv");
        let svc_rel = "crates/agent-service/src/lib.rs";
        let tun_rel = "crates/agent-roles/src/secretary_tunnel.rs";
        let ana_rel = "crates/agent-mcp/src/crm_analytics.rs";
        if ag_root.join(svc_rel).is_file() {
            let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
            let svc_src = std::fs::read_to_string(ag_root.join(svc_rel)).expect("read svc");
            assert!(!crate::boundary_rules::scan_file_boundaries(
                &ag_root,
                Path::new(svc_rel),
                &svc_src,
                &ag_pallets
            )
            .iter()
            .any(|f| f.rule_code.starts_with("EMAIL-NURTURE-")
                || f.rule_code.starts_with("LEAD-ENTITY-")));
            let bad_unsub = svc_src
                .replace(
                    "async fn public_unsubscribe_get(",
                    "async fn public_unsubscribe_get_disabled(",
                )
                .replace(
                    "async fn public_unsubscribe_post(",
                    "async fn public_unsubscribe_get(",
                );
            assert!(crate::boundary_rules::scan_file_boundaries(
                &ag_root,
                Path::new(svc_rel),
                &bad_unsub,
                &ag_pallets
            )
            .iter()
            .any(|f| f.rule_code == "EMAIL-NURTURE-RFC8058-ONECLICK-AND-GET-SAFE-001"));

            let tun_src = std::fs::read_to_string(ag_root.join(tun_rel)).expect("read tun");
            let bad_tun =
                tun_src.replace("entity.nurture_from_email()", "entity.secretary_email()");
            assert_ne!(bad_tun, tun_src);
            assert!(crate::boundary_rules::scan_file_boundaries(
                &ag_root,
                Path::new(tun_rel),
                &bad_tun,
                &ag_pallets
            )
            .iter()
            .any(|f| f.rule_code == "EMAIL-NURTURE-SUBDOMAIN-HITL-AND-DELIVERABILITY-GATE-001"));

            let ana_src = std::fs::read_to_string(ag_root.join(ana_rel)).expect("read ana");
            let bad_ana = ana_src.replace("current_employment_match", "unused_emp_match");
            assert_ne!(bad_ana, ana_src);
            assert!(crate::boundary_rules::scan_file_boundaries(
                &ag_root,
                Path::new(ana_rel),
                &bad_ana,
                &ag_pallets
            )
            .iter()
            .any(|f| f.rule_code == "LEAD-ENTITY-RESOLUTION-AND-NURTURE-EMAIL-PROPAGATION-001"));
        }
        let brevo_rel = "crates/shigaki-srv/src/ops/brevo.rs";
        if srv_root.join(brevo_rel).is_file() {
            let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
            let b_src = std::fs::read_to_string(srv_root.join(brevo_rel)).expect("read brevo");
            let bad_b = b_src.replace(
                "let zone_dom = apex_zone_domain(dom);",
                "let zone_dom = dom;",
            );
            assert_ne!(bad_b, b_src);
            assert!(crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(brevo_rel),
                &bad_b,
                &srv_pallets
            )
            .iter()
            .any(|f| f.rule_code == "SRV-BREVO-SUBDOMAIN-CF-ZONE-AND-EDGE-PARITY-001"));
        }
    }

    #[test]
    fn test_live_cross_workspace_subtractive_autoresearch_power_r116() {
        let ag_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../agents")
            .canonicalize()
            .unwrap_or_else(|_| Path::new("/Users/devonshigaki/Developer/agents").to_path_buf());
        let srv_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../shigaki-srv")
            .canonicalize()
            .unwrap_or_else(|_| {
                Path::new("/Users/devonshigaki/Developer/shigaki-srv").to_path_buf()
            });

        let sched_rel = "crates/agent-service/src/scheduler.rs";
        let hy_rel = "crates/agent-roles/src/crm_hygiene.rs";
        let tun_rel = "crates/agent-roles/src/secretary_tunnel.rs";
        let cs_rel = "crates/agent-core/src/cell_store.rs";
        if ag_root.join(sched_rel).is_file() {
            let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
            for rel in [sched_rel, hy_rel, tun_rel, cs_rel] {
                let src = std::fs::read_to_string(ag_root.join(rel)).expect("read ag");
                assert!(!crate::boundary_rules::scan_file_boundaries(
                    &ag_root,
                    Path::new(rel),
                    &src,
                    &ag_pallets
                )
                .iter()
                .any(|f| matches!(
                    f.rule_code.as_str(),
                    "NURTURE-OUTBOX-RATE-DEFER-AND-HALT-001"
                        | "LEAD-FELLEGI-DOMAIN-AND-VERIFIED-NURTURE-001"
                        | "EMAIL-RFC2047-7BIT-AND-CADENCE-CAP-001"
                )));
            }
            let sched_src = std::fs::read_to_string(ag_root.join(sched_rel)).expect("sched");
            let bad_sched = sched_src.replace("warmup_daily_cap_reached", "disabled_warmup_cap");
            assert!(crate::boundary_rules::scan_file_boundaries(
                &ag_root,
                Path::new(sched_rel),
                &bad_sched,
                &ag_pallets
            )
            .iter()
            .any(|f| f.rule_code == "NURTURE-OUTBOX-RATE-DEFER-AND-HALT-001"));

            let hy_src = std::fs::read_to_string(ag_root.join(hy_rel)).expect("hy");
            let bad_hy = hy_src.replace(
                "apollo_primary_domain: &apollo_org_domain,",
                "apollo_primary_domain: &email_domain,",
            );
            assert!(crate::boundary_rules::scan_file_boundaries(
                &ag_root,
                Path::new(hy_rel),
                &bad_hy,
                &ag_pallets
            )
            .iter()
            .any(|f| f.rule_code == "LEAD-FELLEGI-DOMAIN-AND-VERIFIED-NURTURE-001"));

            let tun_src = std::fs::read_to_string(ag_root.join(tun_rel)).expect("tun");
            let bad_tun = tun_src.replace(
                "encode_rfc2047_unstructured(subject)",
                "subject.to_string()",
            );
            assert!(crate::boundary_rules::scan_file_boundaries(
                &ag_root,
                Path::new(tun_rel),
                &bad_tun,
                &ag_pallets
            )
            .iter()
            .any(|f| f.rule_code == "EMAIL-RFC2047-7BIT-AND-CADENCE-CAP-001"));
        }

        let worker_rel = "infra/cloudflare/failover-worker.js";
        if srv_root.join(worker_rel).is_file() {
            let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
            let w_src = std::fs::read_to_string(srv_root.join(worker_rel)).expect("worker");
            let bad_w = w_src.replace("/public/v1/unsubscribe/", "/public/v1/disabled/");
            assert!(crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new(worker_rel),
                &bad_w,
                &srv_pallets
            )
            .iter()
            .any(|f| f.rule_code == "EDGE-RFC8058-ONECLICK-BUFFER-AND-PUBLIC-NO-BURST-001"));
        }
    }

    #[test]
    fn test_live_cross_workspace_subtractive_autoresearch_power_r117() {
        let fc_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../freshcredit")
            .canonicalize()
            .unwrap_or_else(|_| {
                Path::new("/Users/devonshigaki/Developer/freshcredit").to_path_buf()
            });
        let sim_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../simulator")
            .canonicalize()
            .unwrap_or_else(|_| Path::new("/Users/devonshigaki/Developer/simulator").to_path_buf());
        let udb_rel = ["apps/", "product/app/src/services/user_database.rs"].concat();
        let del_rel = ["apps/", "product/app/src/services/account_deletion.rs"].concat();
        let ps_rel = ["apps/", "product/app/src/services/plaid_sync.rs"].concat();
        let orch_rel = ["apps/", "product/app/src/services/sync_orchestrator.rs"].concat();
        let rev_rel = [
            "apps/",
            "product/scheduler/src/jobs/revery_scores_refresh.rs",
        ]
        .concat();
        let opfs_rel = ["apps/", "product/app/static/js/libsql-browser-opfs.js"].concat();
        let idb_rel = ["apps/", "product/app/static/js/libsql-browser-indexeddb.js"].concat();

        if fc_root.join(&udb_rel).is_file() {
            let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
            let cases = [
                (
                    udb_rel.as_str(),
                    "self.reject_if_vault_shredded(user_id).await?;",
                    "// skipped shred check",
                    "GDPR-VAULT-CHOKEPOINT-AND-ASYNC-SHRED-001",
                ),
                (
                    del_rel.as_str(),
                    "delete_remote_erasure_databases(state, &subject_ids,",
                    "delete_remote_erasure_databases(state, user_id,",
                    "GDPR-VAULT-CHOKEPOINT-AND-ASYNC-SHRED-001",
                ),
                (
                    ps_rel.as_str(),
                    "ensure_vault_not_shredded(&commit_shared_conn, user_id).await?;",
                    "// skipped commit shred check",
                    "GDPR-VAULT-CHOKEPOINT-AND-ASYNC-SHRED-001",
                ),
                (
                    orch_rel.as_str(),
                    "Self::ensure_not_shredded_conn(&conn, user_id).await?;",
                    "// skipped sync orchestrator shred check",
                    "GDPR-VAULT-CHOKEPOINT-AND-ASYNC-SHRED-001",
                ),
                (
                    rev_rel.as_str(),
                    "shared_wiring::vault_keys::is_user_vault_shredded(conn, user_id).await",
                    "Ok::<bool, anyhow::Error>(false)",
                    "GDPR-VAULT-CHOKEPOINT-AND-ASYNC-SHRED-001",
                ),
                (
                    opfs_rel.as_str(),
                    "localStorage.getItem(scopedSyncStorageKey(SYNC_CURSORS_KEY, currentUserId))",
                    "localStorage.getItem(SYNC_CURSORS_KEY)",
                    "LOCAL-FIRST-USER-SCOPED-CURSORS-AND-SHRED-HALT-001",
                ),
                (
                    idb_rel.as_str(),
                    "localStorage.getItem(scopedSyncStorageKey('freshcredit-idb-sync-cursors', currentUserId))",
                    "localStorage.getItem('freshcredit-idb-sync-cursors')",
                    "LOCAL-FIRST-USER-SCOPED-CURSORS-AND-SHRED-HALT-001",
                ),
            ];
            for (rel, needle, repl, expected_rule) in cases {
                let src = std::fs::read_to_string(fc_root.join(rel)).expect("read fc file");
                let clean = crate::boundary_rules::scan_file_boundaries(
                    &fc_root,
                    Path::new(rel),
                    &src,
                    &fc_pallets,
                );
                assert!(
                    !clean.iter().any(|f| f.rule_code == expected_rule),
                    "Clean {rel} triggered {expected_rule}: {clean:?}"
                );
                let sabotaged = src.replace(needle, repl);
                assert_ne!(sabotaged, src, "R117 needle missed {rel}");
                let hits = crate::boundary_rules::scan_file_boundaries(
                    &fc_root,
                    Path::new(rel),
                    &sabotaged,
                    &fc_pallets,
                );
                assert!(
                    hits.iter().any(|f| f.rule_code == expected_rule),
                    "R117 missed {expected_rule} on {rel}"
                );
            }
        }
        let agg_rel = "crates/sim-core/src/meta_analysis/aggregator.rs";
        let ana_rel = "crates/sim-service/src/validation/meta/analysis.rs";
        if sim_root.join(agg_rel).is_file() {
            let res_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Research]);
            let agg_src = std::fs::read_to_string(sim_root.join(agg_rel)).expect("read agg");
            let bad_agg = agg_src.replace("tau_squared", "zero_tau_sq");
            assert_ne!(bad_agg, agg_src);
            assert!(crate::boundary_rules::scan_file_boundaries(
                &sim_root,
                Path::new(agg_rel),
                &bad_agg,
                &res_pallets
            )
            .iter()
            .any(|f| f.rule_code == "BIOSTAT-META-DL-HEDGES-AND-COCHRAN-QI-001"));
            let ana_src = std::fs::read_to_string(sim_root.join(ana_rel)).expect("read ana");
            let bad_ana = ana_src
                .replace("mean_fe", "pooled_effect")
                .replace("w_fe * (s.effect_size", "w * (s.effect_size");
            assert_ne!(bad_ana, ana_src);
            assert!(crate::boundary_rules::scan_file_boundaries(
                &sim_root,
                Path::new(ana_rel),
                &bad_ana,
                &res_pallets
            )
            .iter()
            .any(|f| f.rule_code == "BIOSTAT-META-DL-HEDGES-AND-COCHRAN-QI-001"));
        }
    }

    #[test]
    fn test_live_cross_workspace_subtractive_autoresearch_power_r118() {
        let ag_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../agents")
            .canonicalize()
            .unwrap_or_else(|_| Path::new("/Users/devonshigaki/Developer/agents").to_path_buf());
        let srv_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../shigaki-srv")
            .canonicalize()
            .unwrap_or_else(|_| {
                Path::new("/Users/devonshigaki/Developer/shigaki-srv").to_path_buf()
            });

        if ag_root
            .join("crates/agent-core/src/cell_store.rs")
            .is_file()
        {
            let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
            for rel in [
                "crates/agent-core/src/cell_store.rs",
                "crates/agent-mcp/src/crm_analytics.rs",
                "crates/agent-roles/src/crm_hygiene.rs",
                "crates/agent-roles/src/lead.rs",
                "crates/agent-roles/src/support.rs",
                "crates/agent-service/src/lib.rs",
            ] {
                let src = std::fs::read_to_string(ag_root.join(rel)).expect("read ag");
                assert!(
                    !crate::boundary_rules::scan_file_boundaries(
                        &ag_root,
                        Path::new(rel),
                        &src,
                        &ag_pallets
                    )
                    .iter()
                    .any(|f| matches!(
                        f.rule_code.as_str(),
                        "BREVO-WEBHOOK-WIRE-SNAKE-CASE-AND-IDEMPOTENT-PUT-001"
                            | "NURTURE-BIDIRECTIONAL-OPTOUT-AND-BARE-EMAIL-REPLY-HALT-001"
                            | "CLEAN-SEP-ENRICH-NO-HARDCODED-ENTITY-AND-POSTFIX-SENDER-SASL-001"
                            | "LEAD-FELLEGI-NO-DOMAIN-ECHO-AND-WORD-BOUNDARY-ICP-001"
                            | "RFC8058-ONECLICK-BODY-INTENT-AND-SUBDOMAIN-DNS-VERIFY-001"
                    )),
                    "Clean {rel} triggered R118 rule"
                );
            }
            let cs_src =
                std::fs::read_to_string(ag_root.join("crates/agent-core/src/cell_store.rs"))
                    .expect("cs");
            let bad_cs = cs_src.replace("\"hard_bounce\"", "\"hardBounceLegacy\"");
            assert!(crate::boundary_rules::scan_file_boundaries(
                &ag_root,
                Path::new("crates/agent-core/src/cell_store.rs"),
                &bad_cs,
                &ag_pallets
            )
            .iter()
            .any(|f| f.rule_code == "BREVO-WEBHOOK-WIRE-SNAKE-CASE-AND-IDEMPOTENT-PUT-001"));

            let ana_src =
                std::fs::read_to_string(ag_root.join("crates/agent-mcp/src/crm_analytics.rs"))
                    .expect("ana");
            let bad_ana = ana_src.replace(
                "text_matches_icp_keyword(&combined, kw)",
                "combined.contains(kw)",
            );
            assert!(crate::boundary_rules::scan_file_boundaries(
                &ag_root,
                Path::new("crates/agent-mcp/src/crm_analytics.rs"),
                &bad_ana,
                &ag_pallets
            )
            .iter()
            .any(|f| f.rule_code == "LEAD-FELLEGI-NO-DOMAIN-ECHO-AND-WORD-BOUNDARY-ICP-001"));
        }

        if srv_root
            .join("crates/shigaki-srv/src/ops/brevo.rs")
            .is_file()
        {
            let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
            let b_src =
                std::fs::read_to_string(srv_root.join("crates/shigaki-srv/src/ops/brevo.rs"))
                    .expect("brevo");
            let bad_b = b_src.replace(
                "smtp_sender_dependent_authentication",
                "smtp_legacy_auth_disabled",
            );
            assert!(crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new("crates/shigaki-srv/src/ops/brevo.rs"),
                &bad_b,
                &srv_pallets
            )
            .iter()
            .any(|f| {
                f.rule_code == "CLEAN-SEP-ENRICH-NO-HARDCODED-ENTITY-AND-POSTFIX-SENDER-SASL-001"
            }));
        }
    }

    #[test]
    fn test_live_cross_workspace_subtractive_autoresearch_power_r120() {
        let fc_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../freshcredit")
            .canonicalize()
            .unwrap_or_else(|_| {
                Path::new("/Users/devonshigaki/Developer/freshcredit").to_path_buf()
            });
        let sim_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../simulator")
            .canonicalize()
            .unwrap_or_else(|_| Path::new("/Users/devonshigaki/Developer/simulator").to_path_buf());
        let vb_rel = ["apps/", "product/app/static/js/vault-backup.js"].concat();
        let vote_rel = ["apps/", "service/vote/src/auth.rs"].concat();
        let bc_hlp_rel = ["apps/", "product/blockchain/src/helpers.rs"].concat();
        let ab_rel = ["apps/", "product/engine/src/usecases/ab_testing.rs"].concat();
        let cv_rel = "crates/sim-service/src/validation/cross_validation/metrics.rs";

        if fc_root.join(&vb_rel).is_file() {
            let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
            let cases = [
                (
                    vb_rel.as_str(),
                    "additionalData: aad,",
                    "// stripped AAD",
                    "CLIENT-VAULT-BACKUP-AAD-AND-ALLOWLIST-001",
                ),
                (
                    vote_rel.as_str(),
                    "shared_wiring::constant_time_secret_eq(&secret, provided)",
                    "(0..secret.len().min(provided.len())).all(|i| secret.as_bytes()[i] == provided.as_bytes()[i])",
                    "SATELLITE-AUTH-CT-DIGEST-AND-RFC8725-001",
                ),
                (
                    bc_hlp_rel.as_str(),
                    "validation.validate_nbf = true;",
                    "validation.validate_nbf = false;",
                    "SATELLITE-AUTH-CT-DIGEST-AND-RFC8725-001",
                ),
                (
                    ab_rel.as_str(),
                    "for arm_name in &active_arms {",
                    "for arm_name in &[] as &[String] {",
                    "BIOSTAT-AB-MULTIARM-HOLM-AND-CV-METRICS-001",
                ),
            ];
            for (rel, needle, repl, expected_rule) in cases {
                let src = std::fs::read_to_string(fc_root.join(rel)).expect("read fc file");
                let clean = crate::boundary_rules::scan_file_boundaries(
                    &fc_root,
                    Path::new(rel),
                    &src,
                    &fc_pallets,
                );
                assert!(
                    !clean.iter().any(|f| f.rule_code == expected_rule),
                    "Clean {rel} triggered {expected_rule}: {clean:?}"
                );
                let sabotaged = src.replace(needle, repl);
                assert_ne!(sabotaged, src, "R120 needle missed {rel}");
                let hits = crate::boundary_rules::scan_file_boundaries(
                    &fc_root,
                    Path::new(rel),
                    &sabotaged,
                    &fc_pallets,
                );
                assert!(
                    hits.iter().any(|f| f.rule_code == expected_rule),
                    "R120 missed {expected_rule} on {rel}"
                );
            }
        }

        if sim_root.join(cv_rel).is_file() {
            let res_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Research]);
            let src = std::fs::read_to_string(sim_root.join(cv_rel)).expect("read metrics");
            let clean = crate::boundary_rules::scan_file_boundaries(
                &sim_root,
                Path::new(cv_rel),
                &src,
                &res_pallets,
            );
            assert!(
                !clean
                    .iter()
                    .any(|f| f.rule_code == "BIOSTAT-AB-MULTIARM-HOLM-AND-CV-METRICS-001"),
                "Clean metrics.rs triggered R120: {clean:?}"
            );
            let bad_ev = src.replace(").min(1.0)", ").clamp(0.0, 1.0)");
            assert_ne!(bad_ev, src);
            assert!(crate::boundary_rules::scan_file_boundaries(
                &sim_root,
                Path::new(cv_rel),
                &bad_ev,
                &res_pallets
            )
            .iter()
            .any(|f| f.rule_code == "BIOSTAT-AB-MULTIARM-HOLM-AND-CV-METRICS-001"));
        }
    }

    #[test]
    fn test_live_cross_workspace_subtractive_autoresearch_power_r122() {
        let fc_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../freshcredit")
            .canonicalize()
            .unwrap_or_else(|_| {
                Path::new("/Users/devonshigaki/Developer/freshcredit").to_path_buf()
            });
        let sim_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../simulator")
            .canonicalize()
            .unwrap_or_else(|_| Path::new("/Users/devonshigaki/Developer/simulator").to_path_buf());

        let sw_rel = ["apps/", "product/app/static/service-worker.js"].concat();
        let logout_rel = ["apps/", "product/app/static/js/logout.js"].concat();
        let auth_rel = ["apps/", "product/app/src/middleware/auth/impls.rs"].concat();
        let uv_rel = ["apps/", "product/api/src/services/user_vault.rs"].concat();
        let split_rel = "crates/sim-service/src/validation/cross_validation/splitter.rs";
        let meta_rel = "crates/sim-service/src/validation/meta/heterogeneity.rs";
        let stats_rel = "crates/sim-core/src/stats.rs";

        if fc_root.join(&sw_rel).is_file() {
            let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
            let cases = [
                (
                    sw_rel.as_str(),
                    "if (url.pathname.startsWith('/api/')) {\n    return;\n  }",
                    "if (url.pathname.startsWith('/api/')) {\n    caches.open(CACHE_NAME);\n  }",
                    "SW-NO-AUTHENTICATED-API-CACHE-AND-LOGOUT-PURGE-001",
                ),
                (
                    logout_rel.as_str(),
                    "'freshcredit_db_session', ",
                    "// stripped logout purge\n",
                    "SW-NO-AUTHENTICATED-API-CACHE-AND-LOGOUT-PURGE-001",
                ),
                (
                    auth_rel.as_str(),
                    "StatusCode::GONE,",
                    "StatusCode::OK,",
                    "GDPR-API-SHRED-410-AND-VAULT-WRITER-GATE-001",
                ),
                (
                    uv_rel.as_str(),
                    "let share_dbs = collect_erasure_share_dbs_for_subjects(&conn, &subject_ids).await;",
                    "let share_dbs = collect_erasure_share_dbs(&conn, user_id).await;",
                    "GDPR-API-SHRED-410-AND-VAULT-WRITER-GATE-001",
                ),
            ];
            for (rel, needle, repl, expected_rule) in cases {
                let src = std::fs::read_to_string(fc_root.join(rel)).expect("read fc file");
                let clean = crate::boundary_rules::scan_file_boundaries(
                    &fc_root,
                    Path::new(rel),
                    &src,
                    &fc_pallets,
                );
                assert!(
                    !clean.iter().any(|f| f.rule_code == expected_rule),
                    "Clean {rel} triggered {expected_rule}: {clean:?}"
                );
                let sabotaged = src.replace(needle, repl);
                assert_ne!(sabotaged, src, "R122 needle missed {rel}");
                let hits = crate::boundary_rules::scan_file_boundaries(
                    &fc_root,
                    Path::new(rel),
                    &sabotaged,
                    &fc_pallets,
                );
                assert!(
                    hits.iter().any(|f| f.rule_code == expected_rule),
                    "R122 missed {expected_rule} on {rel}"
                );
            }
        }

        if sim_root.join(split_rel).is_file() {
            let res_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Research]);
            for (rel, needle, repl) in [
                (split_rel, "stratify[..n].iter()", "stratify.iter()"),
                (meta_rel, "r_squared: None,", "r_squared: Some(1.0),"),
                (
                    stats_rel,
                    "sorted.sort_by(f32::total_cmp);",
                    "sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());",
                ),
            ] {
                let src = std::fs::read_to_string(sim_root.join(rel)).expect("read sim file");
                let clean = crate::boundary_rules::scan_file_boundaries(
                    &sim_root,
                    Path::new(rel),
                    &src,
                    &res_pallets,
                );
                assert!(
                    !clean.iter().any(|f| {
                        f.rule_code
                            == "BIOSTAT-CV-STRATIFIED-BOUNDS-META-R2-AND-FINITE-OUTLIERS-001"
                    }),
                    "Clean {rel} triggered R122: {clean:?}"
                );
                let sabotaged = src.replace(needle, repl);
                assert_ne!(sabotaged, src, "R122 sim needle missed {rel}");
                assert!(crate::boundary_rules::scan_file_boundaries(
                    &sim_root,
                    Path::new(rel),
                    &sabotaged,
                    &res_pallets
                )
                .iter()
                .any(|f| {
                    f.rule_code == "BIOSTAT-CV-STRATIFIED-BOUNDS-META-R2-AND-FINITE-OUTLIERS-001"
                }));
            }
        }
    }

    #[test]
    fn test_live_cross_workspace_subtractive_autoresearch_power_r125() {
        let Some(dev_root) = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return;
        };
        let (fc_root, sim_root, fp_root) = (
            dev_root.join("freshcredit"),
            dev_root.join("simulator"),
            dev_root.join("freshprotocol"),
        );
        let anchor_rel = ["apps/", "product/blockchain/src/rpc/api/anchor.rs"].concat();
        let bc_hlp_rel = ["apps/", "product/blockchain/src/helpers.rs"].concat();
        let dp_rel = [
            "apps/",
            "product/engine/src/repositories/data_plane_policy.rs",
        ]
        .concat();
        let api_mw_rel = ["apps/", "product/api/src/middleware/auth/middleware.rs"].concat();
        let db_tok_rel = ["apps/", "product/app/src/routes/database_token.rs"].concat();
        let pay_feed_rel = ["apps/", "product/app/static/js/payments-vault-feed.js"].concat();
        let onb_rel = ["apps/", "product/app/static/js/onboarding-base.js"].concat();
        let ag_off_rel = ["apps/", "product/app/static/js/agent-offline.js"].concat();
        if fc_root.join(&anchor_rel).is_file() {
            let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
            let cases = [
                (
                    bc_hlp_rel.as_str(),
                    "Claims::new_service(\"api-key-service\", 1)",
                    "()",
                    "BLOCKCHAIN-ANCHOR-BOLA-AND-APIKEY-CLAIMS-001",
                ),
                (
                    anchor_rel.as_str(),
                    "axum::Extension(claims): axum::Extension<crate::config::Claims>,",
                    "/* stripped */",
                    "BLOCKCHAIN-ANCHOR-BOLA-AND-APIKEY-CLAIMS-001",
                ),
                (
                    dp_rel.as_str(),
                    "Err(e) => {\n                return Err(anyhow!(\n                    \"Zero-Knowledge proof rejected: crypto-shredding verification unavailable for '{}': {}\",\n                    id,\n                    e\n                ));\n            }",
                    "Err(_) => {}",
                    "DATAPLANE-SHRED-FAILCLOSED-AND-503-DISTINCTION-001",
                ),
                (
                    api_mw_rel.as_str(),
                    "Err(service_unavailable_response(",
                    "Err(unauthorized_response(",
                    "DATAPLANE-SHRED-FAILCLOSED-AND-503-DISTINCTION-001",
                ),
                (
                    db_tok_rel.as_str(),
                    "StatusCode::SERVICE_UNAVAILABLE",
                    "StatusCode::INTERNAL_SERVER_ERROR",
                    "DATAPLANE-SHRED-FAILCLOSED-AND-503-DISTINCTION-001",
                ),
                (
                    pay_feed_rel.as_str(),
                    "db.getDatabaseInfo",
                    "null && db.userId",
                    "BROWSER-STORAGE-SCOPED-CURSORS-AND-NO-PII-LOCALSTORAGE-001",
                ),
                (
                    onb_rel.as_str(),
                    "sessionStorage.setItem('onboarding-step-' + currentStep",
                    "localStorage.setItem('onboarding-step-' + currentStep",
                    "BROWSER-STORAGE-SCOPED-CURSORS-AND-NO-PII-LOCALSTORAGE-001",
                ),
                (
                    ag_off_rel.as_str(),
                    "sessionStorage.setItem(MESSAGE_QUEUE_KEY",
                    "localStorage.setItem(MESSAGE_QUEUE_KEY",
                    "BROWSER-STORAGE-SCOPED-CURSORS-AND-NO-PII-LOCALSTORAGE-001",
                ),
                (
                    "scripts/sync-foundations.sh",
                    "echo -e \"${GREEN}  ✓ Simulator (simulator): cleanly extracted standalone repository${NC}\"",
                    "echo \"SKIP (active local edits in simulator)\"",
                    "FOUNDATION-SYNC-PARITY-NO-SKIP-001",
                ),
            ];
            for (rel, needle, repl, expected_rule) in cases {
                let src = std::fs::read_to_string(fc_root.join(rel)).expect("read fc file");
                let clean = crate::boundary_rules::scan_file_boundaries(
                    &fc_root,
                    Path::new(rel),
                    &src,
                    &fc_pallets,
                );
                assert!(
                    !clean.iter().any(|f| f.rule_code == expected_rule),
                    "Clean {rel} triggered {expected_rule}: {clean:?}"
                );
                let sabotaged = src.replace(needle, repl);
                assert_ne!(sabotaged, src, "R125 needle missed {rel}");
                let hits = crate::boundary_rules::scan_file_boundaries(
                    &fc_root,
                    Path::new(rel),
                    &sabotaged,
                    &fc_pallets,
                );
                assert!(
                    hits.iter().any(|f| f.rule_code == expected_rule),
                    "R125 missed {expected_rule} on {rel}"
                );
            }
        }
        if fp_root
            .join("crates/blockchain-node/src/helpers.rs")
            .is_file()
        {
            let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
            let src =
                std::fs::read_to_string(fp_root.join("crates/blockchain-node/src/helpers.rs"))
                    .unwrap();
            assert!(!crate::boundary_rules::scan_file_boundaries(
                &fp_root,
                Path::new("crates/blockchain-node/src/helpers.rs"),
                &src,
                &fc_pallets
            )
            .iter()
            .any(|f| f.rule_code == "BLOCKCHAIN-ANCHOR-BOLA-AND-APIKEY-CLAIMS-001"));
        }
        let stab_rel = "crates/sim-service/src/validation/reproducibility/stability.rs";
        let eff_rel = "crates/sim-service/src/validation/power/effect_size.rs";
        let sobol_rel = "crates/sim-service/src/validation/sensitivity/sobol.rs";
        if sim_root.join(stab_rel).is_file() {
            let res_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Research]);
            for (rel, needle, repl) in [
                (stab_rel, "1e6_f64", "f64::INFINITY"),
                (
                    eff_rel,
                    "a == 0.0 || b == 0.0 || c == 0.0 || d == 0.0",
                    "true",
                ),
                (sobol_rel, "copied().unwrap_or(f64::NAN)", "unwrap_or(&0.0)"),
            ] {
                let src = std::fs::read_to_string(sim_root.join(rel)).expect("read sim file");
                assert!(!crate::boundary_rules::scan_file_boundaries(
                    &sim_root,
                    Path::new(rel),
                    &src,
                    &res_pallets
                )
                .iter()
                .any(|f| f.rule_code == "BIOSTAT-STABILITY-ODDSRATIO-AND-SOBOL-MISSING-001"));
                let sabotaged = src.replace(needle, repl);
                assert_ne!(sabotaged, src, "R125 sim needle missed {rel}");
                assert!(crate::boundary_rules::scan_file_boundaries(
                    &sim_root,
                    Path::new(rel),
                    &sabotaged,
                    &res_pallets
                )
                .iter()
                .any(|f| f.rule_code == "BIOSTAT-STABILITY-ODDSRATIO-AND-SOBOL-MISSING-001"));
            }
        }
    }

    #[test]
    fn test_live_cross_workspace_subtractive_autoresearch_power_r130() {
        let Some(dev_root) = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return;
        };
        let ag_root = dev_root.join("agents");
        let srv_root = dev_root.join("shigaki-srv");
        if ag_root.join("infra/selfhost/docker-compose.yml").is_file() {
            let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
            let cases = [
                (
                    "infra/selfhost/docker-compose.yml",
                    "dockerfile: infra/selfhost/Dockerfile",
                    "dockerfile: infra/Dockerfile.sovereign",
                    "SELFHOST-COMPOSE-MULTISTAGE-AND-SQLD-AUTH-001",
                ),
                (
                    ".dockerignore",
                    "target\n",
                    "target\ncrates\n",
                    "SELFHOST-COMPOSE-MULTISTAGE-AND-SQLD-AUTH-001",
                ),
                (
                    "crates/agent-core/src/freshprotocol_bridge.rs",
                    "fn namespace_name(user_id: &str) -> Result<String, AdapterError> {\n        canonical_user_slug(user_id)\n    }",
                    "fn namespace_name(user_id: &str) -> Result<String, AdapterError> {\n        Ok(user_id.to_ascii_lowercase().replace(['.', '_'], \"-\"))\n    }",
                    "FRESHPROTOCOL-USERDB-NAMESPACE-COLLISION-AND-BACKUP-001",
                ),
                (
                    "crates/agent-core/src/freshprotocol_bridge.rs",
                    "vacuum_sqlite_to_bytes(&path)?",
                    "std::fs::read(&path).unwrap()",
                    "FRESHPROTOCOL-USERDB-NAMESPACE-COLLISION-AND-BACKUP-001",
                ),
            ];
            for (rel, needle, repl, expected_rule) in cases {
                let src = std::fs::read_to_string(ag_root.join(rel)).expect("read agents file");
                let clean = crate::boundary_rules::scan_file_boundaries(
                    &ag_root,
                    Path::new(rel),
                    &src,
                    &ag_pallets,
                );
                assert!(
                    !clean.iter().any(|f| f.rule_code == expected_rule),
                    "Clean {rel} triggered {expected_rule}: {clean:?}"
                );
                let sabotaged = src.replace(needle, repl);
                assert_ne!(sabotaged, src, "R130 needle missed {rel}");
                let hits = crate::boundary_rules::scan_file_boundaries(
                    &ag_root,
                    Path::new(rel),
                    &sabotaged,
                    &ag_pallets,
                );
                assert!(
                    hits.iter().any(|f| f.rule_code == expected_rule),
                    "R130 missed {expected_rule} on {rel}"
                );
            }
        }
        if srv_root.join("infra/k8s/06-blockchain.yaml").is_file() {
            let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
            let src = std::fs::read_to_string(srv_root.join("infra/k8s/06-blockchain.yaml"))
                .expect("read 06-blockchain.yaml");
            assert!(!crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new("infra/k8s/06-blockchain.yaml"),
                &src,
                &srv_pallets,
            )
            .iter()
            .any(|f| f.rule_code == "K8S-SUBSTRATE-OBSERVER-NO-VALIDATOR-ALIAS-001"));
            let bad = src.replace(
                "- \"--name=shigaki-srv-eve\"",
                "- \"--name=shigaki-srv-eve\"\n            - \"--sync=warp\"",
            );
            assert_ne!(bad, src);
            assert!(crate::boundary_rules::scan_file_boundaries(
                &srv_root,
                Path::new("infra/k8s/06-blockchain.yaml"),
                &bad,
                &srv_pallets,
            )
            .iter()
            .any(|f| f.rule_code == "K8S-SUBSTRATE-OBSERVER-NO-VALIDATOR-ALIAS-001"));
        }
    }

    #[test]
    fn test_live_cross_workspace_subtractive_autoresearch_power_r132() {
        let Some(dev_root) = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return;
        };
        let ag_root = dev_root.join("agents");
        let srv_root = dev_root.join("shigaki-srv");
        let zap_root = dev_root.join("zaplit");
        if srv_root
            .join("crates/shigaki-srv/src/dr/helpers.rs")
            .is_file()
        {
            let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
            for (rel, needle, repl) in [
                (
                    "crates/shigaki-srv/src/dr/helpers.rs",
                    "stage_enclave_did_seeds(\n        Path::new(\"/srv/samsung_raid0/k8s-volumes/sovereign-agent-data/state\"),\n        &tmp_sql,\n        \"sovereign_agent__\",\n    )?;",
                    "// skipped did seed archive",
                ),
                (
                    "crates/shigaki-srv/src/dr/rpo.rs",
                    "crate::dr::helpers::stage_enclave_did_seeds(agent_dir, &tmp_dir, \"sovereign_agent__\")?;",
                    "// skipped rpo did seed archive",
                ),
                (
                    "crates/shigaki-srv/src/timers/wal_stream.rs",
                    "if check_and_ship_did_seed(ctx, &seed_file, &tag).await? {",
                    "if false {",
                ),
                (
                    "crates/shigaki-srv/src/dr/verify.rs",
                    "\"did_authority_seed\"",
                    "\"unused_marker\"",
                ),
            ] {
                let src = std::fs::read_to_string(srv_root.join(rel)).expect("read srv file");
                assert!(!crate::boundary_rules::scan_file_boundaries(&srv_root, Path::new(rel), &src, &srv_pallets).iter().any(|f| f.rule_code == "DR-ENCLAVE-DID-SEED-3TIER-BACKUP-001"), "Clean {rel} triggered R132");
                let bad = src.replace(needle, repl);
                assert_ne!(bad, src, "R132 srv needle missed {rel}");
                assert!(crate::boundary_rules::scan_file_boundaries(&srv_root, Path::new(rel), &bad, &srv_pallets).iter().any(|f| f.rule_code == "DR-ENCLAVE-DID-SEED-3TIER-BACKUP-001"), "R132 missed {rel}");
            }
        }
        if ag_root
            .join("crates/agent-service/src/zaplit_ui.rs")
            .is_file()
        {
            let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
            for (rel, needle, repl, rule) in [
                (
                    "crates/agent-service/src/zaplit_app.html",
                    "<option value=\"zaplit-inc\">zaplit-inc</option>",
                    "<option value=\"freshcredit-com\">freshcredit-com</option>",
                    "ZAPLIT-CONTROL-PLANE-TENANT-DOM-NOSTORE-AND-KEYRING-001",
                ),
                (
                    "crates/agent-service/src/zaplit_app.js",
                    "zaplit_reports_token:${ent",
                    "zaplit_reports_token_flat:${ent",
                    "ZAPLIT-CONTROL-PLANE-TENANT-DOM-NOSTORE-AND-KEYRING-001",
                ),
                (
                    "crates/agent-service/src/zaplit_ui.rs",
                    "redact_endpoint_for_ui(sqld_url)",
                    "sqld_url",
                    "ZAPLIT-CONTROL-PLANE-TENANT-DOM-NOSTORE-AND-KEYRING-001",
                ),
                (
                    "crates/agent-core/src/crypto.rs",
                    "d_a.zeroize();\n    d_b.zeroize();",
                    "// skip zeroize",
                    "ZAPLIT-CONTROL-PLANE-TENANT-DOM-NOSTORE-AND-KEYRING-001",
                ),
                (
                    "crates/agent-service/src/sweeps_ext.rs",
                    "(EntitySlug::ZaplitInc, \"SUBSTRATE_RPC_URL_ZAPLIT\"),",
                    "// omit zaplit",
                    "TELEMETRY-ZAPLIT-FINALITY-AND-SELFHOST-SQLD-BOUNDS-001",
                ),
                (
                    "infra/selfhost/docker-compose.yml",
                    "SQLD_MAX_ACTIVE_NAMESPACES:",
                    "UNUSED_MAX_NS:",
                    "TELEMETRY-ZAPLIT-FINALITY-AND-SELFHOST-SQLD-BOUNDS-001",
                ),
            ] {
                let src = std::fs::read_to_string(ag_root.join(rel)).expect("read ag file");
                assert!(
                    !crate::boundary_rules::scan_file_boundaries(
                        &ag_root,
                        Path::new(rel),
                        &src,
                        &ag_pallets
                    )
                    .iter()
                    .any(|f| f.rule_code == rule),
                    "Clean {rel} triggered {rule}"
                );
                let bad = src.replace(needle, repl);
                assert_ne!(bad, src, "R132 ag needle missed {rel}");
                assert!(
                    crate::boundary_rules::scan_file_boundaries(
                        &ag_root,
                        Path::new(rel),
                        &bad,
                        &ag_pallets
                    )
                    .iter()
                    .any(|f| f.rule_code == rule),
                    "R132 missed {rule} on {rel}"
                );
            }
        }
        if zap_root
            .join("scripts-ts/src/dr/sovereign-dlq-relay.ts")
            .is_file()
        {
            let core_pallets = BTreeSet::from([PalletKind::Core]);
            let src =
                std::fs::read_to_string(zap_root.join("scripts-ts/src/dr/sovereign-dlq-relay.ts"))
                    .unwrap();
            assert!(!crate::boundary_rules::scan_file_boundaries(
                &zap_root,
                Path::new("scripts-ts/src/dr/sovereign-dlq-relay.ts"),
                &src,
                &core_pallets
            )
            .iter()
            .any(|f| f.rule_code
                == "CLEAN-SEP-ZAPLIT-DLQ-IPV6-DOCKERFILE-VARIANT-AND-NO-N8N-MON-001"));
            let bad = src.replace("'[2002:',", "// stripped");
            assert_ne!(bad, src);
            assert!(crate::boundary_rules::scan_file_boundaries(
                &zap_root,
                Path::new("scripts-ts/src/dr/sovereign-dlq-relay.ts"),
                &bad,
                &core_pallets
            )
            .iter()
            .any(|f| f.rule_code
                == "CLEAN-SEP-ZAPLIT-DLQ-IPV6-DOCKERFILE-VARIANT-AND-NO-N8N-MON-001"));
        }
    }

    #[test]
    fn test_live_cross_workspace_subtractive_autoresearch_power_r133() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(dev_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return;
        };
        let ag_root = dev_root.join("agents");
        let srv_root = dev_root.join("shigaki-srv");
        let zap_root = dev_root.join("zaplit");
        let assert_mut = |root: &Path,
                          pallets: &BTreeSet<PalletKind>,
                          rel: &str,
                          needle: &str,
                          repl: &str,
                          rule: &str| {
            let src = std::fs::read_to_string(root.join(rel)).expect("read live file");
            assert!(
                !crate::boundary_rules::scan_file_boundaries(root, Path::new(rel), &src, pallets)
                    .iter()
                    .any(|f| f.rule_code == rule),
                "Clean {rel} triggered {rule}"
            );
            let bad = src.replace(needle, repl);
            assert_ne!(bad, src, "R133 needle missed {rel}");
            assert!(
                crate::boundary_rules::scan_file_boundaries(root, Path::new(rel), &bad, pallets)
                    .iter()
                    .any(|f| f.rule_code == rule),
                "R133 missed {rule} on {rel}"
            );
        };
        let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
        let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        let core_pallets = BTreeSet::from([PalletKind::Core]);
        if ag_root
            .join("crates/agent-core/src/cell_store.rs")
            .is_file()
        {
            assert_mut(
                &ag_root,
                &ag_pallets,
                "crates/agent-core/src/cell_store.rs",
                "        let mut conn = self.conn_lock()?;\n        let tx = conn\n            .transaction_with_behavior(TransactionBehavior::Immediate)\n            .map_err(|e| format!(\"begin try_consume_daily_apollo_person_credit: {e}\"))?;",
                "        let used_unlocked = self.load_daily_apollo_person_credits_used(utc_day); let _ = used_unlocked; let mut conn = self.conn_lock()?;\n        let tx = conn\n            .transaction()\n            .map_err(|e| format!(\"begin try_consume_daily_apollo_person_credit: {e}\"))?;",
                "APOLLO-CREDIT-CAP-IMMEDIATE-TX-FAILCLOSED-001",
            );
            assert_mut(
                &ag_root,
                &ag_pallets,
                "crates/agent-roles/src/crm_hygiene.rs",
                "            let Some(primary_email) = p[\"emails\"][\"primaryEmail\"]\n                .as_str()\n                .map(str::trim)\n                .filter(|e| e.contains('@'))",
                "            let Some(primary_email) = Some(\"always@example.com\")",
                "APOLLO-CREDIT-CAP-IMMEDIATE-TX-FAILCLOSED-001",
            );
            assert_mut(
                &ag_root,
                &ag_pallets,
                "crates/agent-core/src/freshprotocol_bridge.rs",
                "        if safe_entity.is_empty()\n            || safe_entity == \".\"\n            || safe_entity == \"..\"\n            || safe_entity.contains(\"..\")\n            || safe_entity.contains(\"__\")",
                "        if safe_entity.is_empty()",
                "DR-ENCLAVE-STATE-BIJECTIVE-RESTORE-AND-SAFE-TAG-001",
            );
        }
        if srv_root
            .join("crates/shigaki-srv/src/dr/verify.rs")
            .is_file()
        {
            assert_mut(
                &srv_root,
                &srv_pallets,
                "crates/shigaki-srv/src/dr/helpers.rs",
                "pub fn decode_sovereign_agent_archive_entry",
                "pub fn decode_removed_entry",
                "DR-ENCLAVE-STATE-BIJECTIVE-RESTORE-AND-SAFE-TAG-001",
            );
            assert_mut(
                &srv_root,
                &srv_pallets,
                "crates/shigaki-srv/src/dr/verify.rs",
                "    let _restored =\n        super::helpers::restore_sovereign_agent_state_archive(&tmp_dir, &agent_restore_dir)?;",
                "    let _restored = 0usize;",
                "DR-ENCLAVE-STATE-BIJECTIVE-RESTORE-AND-SAFE-TAG-001",
            );
        }
        if zap_root.join("gcp-deployment/cloudrun/main.tf").is_file() {
            assert_mut(
                &zap_root,
                &core_pallets,
                "packages/@zaplit/forms/src/submission.ts",
                "const data = await safeParseJsonObject(response);",
                "const data = await response.json();",
                "CLEAN-SEP-ZAPLIT-FORMS-SSOT-AND-SAFE-JSON-001",
            );
            assert_mut(
                &zap_root,
                &core_pallets,
                "gcp-deployment/cloudrun/main.tf",
                "resource \"google_secret_manager_secret_iam_member\" \"cloud_run_secret_accessor\"",
                "resource \"google_project_iam_member\" \"cloud_run_secret_accessor\"",
                "CLOUDRUN-PER-SECRET-IAM-HCL-VALID-AND-CI-SCRIPTS-001",
            );
            assert_mut(
                &zap_root,
                &core_pallets,
                ".github/workflows/ci.yml",
                "pnpm test:scripts",
                "echo skip",
                "CLOUDRUN-PER-SECRET-IAM-HCL-VALID-AND-CI-SCRIPTS-001",
            );
            assert_mut(
                &zap_root,
                &core_pallets,
                ".github/workflows/deploy-zaplit-com.yml",
                "SERVICE_NAME=zaplit-com,",
                "",
                "CLOUDRUN-PER-SECRET-IAM-HCL-VALID-AND-CI-SCRIPTS-001",
            );
        }
    }

    #[test]
    fn test_live_cross_workspace_subtractive_autoresearch_power_r135() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(dev_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return;
        };
        let ag_root = dev_root.join("agents");
        let srv_root = dev_root.join("shigaki-srv");
        let zap_root = dev_root.join("zaplit");
        let assert_mut = |root: &Path,
                          pallets: &BTreeSet<PalletKind>,
                          rel: &str,
                          needle: &str,
                          repl: &str,
                          rule: &str| {
            let src = std::fs::read_to_string(root.join(rel)).expect("read live file");
            assert!(
                !crate::boundary_rules::scan_file_boundaries(root, Path::new(rel), &src, pallets)
                    .iter()
                    .any(|f| f.rule_code == rule),
                "Clean {rel} triggered {rule}"
            );
            let bad = src.replace(needle, repl);
            assert_ne!(bad, src, "R135 needle missed {rel}");
            assert!(
                crate::boundary_rules::scan_file_boundaries(root, Path::new(rel), &bad, pallets)
                    .iter()
                    .any(|f| f.rule_code == rule),
                "R135 missed {rule} on {rel}"
            );
        };
        let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
        let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        let core_pallets = BTreeSet::from([PalletKind::Core]);
        if ag_root.join("infra/selfhost/Dockerfile").is_file() {
            assert_mut(
                &ag_root,
                &ag_pallets,
                "infra/selfhost/Dockerfile",
                "USER 10001:10001",
                "USER 0:0",
                "SELFHOST-DOCKERFILE-LOCKED-NONROOT-AND-ENV-PARITY-001",
            );
            assert_mut(
                &ag_root,
                &ag_pallets,
                "crates/agent-core/src/freshprotocol_bridge.rs",
                "let auth_hdr = format_sqld_admin_basic_auth(adm.as_str())?;\n                req = req.header(\"Authorization\", auth_hdr.as_str());",
                "req = req.header(\"Authorization\", format!(\"Basic {}\", adm.as_str()));",
                "SQLD-ADMIN-BASIC-NORMALIZE-AND-FAILCLOSED-PROVISION-001",
            );
        }
        if srv_root
            .join("crates/shigaki-gcp-promoter/src/gcp.rs")
            .is_file()
        {
            assert_mut(
                &srv_root,
                &srv_pallets,
                "crates/shigaki-srv-common/src/sqld_jwt.rs",
                "ns.len() <= 63",
                "ns.len() <= 64",
                "PROMOTER-SQLD-NO-LEX-OFFSET-AND-MULTI-ENTITY-NS-001",
            );
            assert_mut(
                &srv_root,
                &srv_pallets,
                "crates/shigaki-gcp-promoter/src/lib.rs",
                "pub const LIVE_WAL_ZAPLIT_SQLD_NS_PREFIX",
                "pub const LIVE_WAL_UNUSED_NS_PREFIX",
                "PROMOTER-SQLD-NO-LEX-OFFSET-AND-MULTI-ENTITY-NS-001",
            );
            assert_mut(
                &srv_root,
                &srv_pallets,
                "crates/shigaki-gcp-promoter/src/gcp.rs",
                "let hourly = gcs_list_keys(state, HOURLY_RPO_SQLD_NS_PREFIX, None).await?;",
                "let (ym, _) = utc_ym_and_iso(); let hourly = gcs_list_keys(state, HOURLY_RPO_SQLD_NS_PREFIX, Some(&format!(\"{HOURLY_RPO_SQLD_NS_PREFIX}{ym}\"))).await?;",
                "PROMOTER-SQLD-NO-LEX-OFFSET-AND-MULTI-ENTITY-NS-001",
            );
        }
        if zap_root.join("packages/@zaplit/ui/package.json").is_file() {
            assert_mut(
                &zap_root,
                &core_pallets,
                "monitoring/grafana/dashboards/unified-observability.json",
                "sovereign_agent_execution_failed_total",
                "n8n_execution_failed_total",
                "CLEAN-SEP-ZAPLIT-ZERO-N8N-DASHBOARDS-AND-UI-POSTCSS-001",
            );
            assert_mut(
                &zap_root,
                &core_pallets,
                "packages/@zaplit/ui/package.json",
                "\"build:css\": \"node ./scripts/build-css.mjs\"",
                "\"build:css\": \"npx tailwindcss -i ./src/styles/globals.css -o ./dist/styles.css --minify\"",
                "CLEAN-SEP-ZAPLIT-ZERO-N8N-DASHBOARDS-AND-UI-POSTCSS-001",
            );
        }
    }

    #[test]
    fn test_live_cross_workspace_subtractive_autoresearch_power_w46() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(dev_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return;
        };
        let srv_root = dev_root.join("shigaki-srv");
        let fc_root = dev_root.join("freshcredit");
        let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        let assert_mut = |root: &Path,
                          pallets: &BTreeSet<PalletKind>,
                          rel: &str,
                          needle: &str,
                          repl: &str,
                          rule: &str| {
            let src = std::fs::read_to_string(root.join(rel)).expect("read live file");
            assert!(
                !crate::boundary_rules::scan_file_boundaries(root, Path::new(rel), &src, pallets)
                    .iter()
                    .any(|f| f.rule_code == rule),
                "Clean {rel} triggered {rule}"
            );
            let bad = src.replace(needle, repl);
            assert_ne!(bad, src, "W46 needle missed {rel}");
            assert!(
                crate::boundary_rules::scan_file_boundaries(root, Path::new(rel), &bad, pallets)
                    .iter()
                    .any(|f| f.rule_code == rule),
                "W46 missed {rule} on {rel}"
            );
        };
        if srv_root
            .join("crates/shigaki-gcp-promoter/src/gcp.rs")
            .is_file()
        {
            assert_mut(
                &srv_root,
                &srv_pallets,
                "crates/shigaki-gcp-promoter/src/gcp.rs",
                "let mut req = state.http.get(&dump_url).header(\"x-namespace\", ns);",
                "let mut req = state.http.get(&dump_url);",
                "PROMOTER-CLOUDRUN-X-NAMESPACE-NO-HOST-OVERRIDE-001",
            );
        }
        if fc_root.join("infra/terraform/stacks/gcp/main.tf").is_file() {
            assert_mut(
                &fc_root,
                &fc_pallets,
                "infra/terraform/stacks/gcp/main.tf",
                "service_account = \"sovereign-promoter-sa@${var.project_id}.iam.gserviceaccount.com\"",
                "allow_public_tmp = true",
                "TF-PROMOTER-SECRET-MANAGER-AND-SA-PARITY-001",
            );
        }
    }

    #[test]
    fn test_live_cross_workspace_subtractive_autoresearch_power_w47_r137() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(dev_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return;
        };
        let srv_root = dev_root.join("shigaki-srv");
        let ag_root = dev_root.join("agents");
        let zap_root = dev_root.join("zaplit");
        let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
        let core_pallets = BTreeSet::from([PalletKind::Core]);
        let assert_mut = |root: &Path,
                          pallets: &BTreeSet<PalletKind>,
                          rel: &str,
                          needle: &str,
                          repl: &str,
                          rule: &str| {
            let src = std::fs::read_to_string(root.join(rel)).expect("read live file");
            assert!(
                !crate::boundary_rules::scan_file_boundaries(root, Path::new(rel), &src, pallets)
                    .iter()
                    .any(|f| f.rule_code == rule),
                "Clean {rel} triggered {rule}"
            );
            let bad = src.replace(needle, repl);
            assert_ne!(bad, src, "W47/R137 needle missed {rel}");
            assert!(
                crate::boundary_rules::scan_file_boundaries(root, Path::new(rel), &bad, pallets)
                    .iter()
                    .any(|f| f.rule_code == rule),
                "W47/R137 missed {rule} on {rel}"
            );
        };
        if srv_root.join("infra/k8s/04-libsql.yaml").is_file() {
            assert_mut(
                &srv_root,
                &srv_pallets,
                "infra/k8s/04-libsql.yaml",
                "args: [\"--enable-namespaces\"]",
                "args: []",
                "SQLD-CLI-ENABLE-NAMESPACES-FLAG-PARITY-001",
            );
            assert_mut(
                &srv_root,
                &srv_pallets,
                "infra/systemd/sovereign-vault-unseal.service",
                "Requisite=k3s.service",
                "Requires=k3s.service",
                "SRV-SYSTEMD-VAULT-UNSEAL-REQUISITE-AND-NO-SHUTDOWN-CYCLE-001",
            );
            assert_mut(
                &srv_root,
                &srv_pallets,
                "crates/shigaki-gcp-promoter/src/gcp.rs",
                "if page_token.is_some() {",
                "if false {",
                "DR-PROMOTER-MANIFEST-BEFORE-HYDRATE-AND-FAILCLOSED-PAGINATION-001",
            );
        }
        if ag_root
            .join("crates/agent-core/src/freshprotocol_bridge.rs")
            .is_file()
        {
            assert_mut(
                &ag_root,
                &ag_pallets,
                "crates/agent-core/src/freshprotocol_bridge.rs",
                "std::fs::symlink_metadata",
                "std::fs::metadata",
                "ENCLAVE-DID-SEED-ATOMIC-ZEROIZE-AND-APOLLO-CACHE-BEFORE-PATCH-001",
            );
            assert_mut(
                &ag_root,
                &ag_pallets,
                "crates/agent-roles/src/crm_hygiene.rs",
                "mcp.keyring().apollo_daily_person_credit_cap()",
                "10u64",
                "ENCLAVE-DID-SEED-ATOMIC-ZEROIZE-AND-APOLLO-CACHE-BEFORE-PATCH-001",
            );
        }
        if zap_root
            .join("packages/@zaplit/ui/scripts/build-css.mjs")
            .is_file()
        {
            assert_mut(
                &zap_root,
                &core_pallets,
                "packages/@zaplit/ui/scripts/build-css.mjs",
                "optimize: { minify: true }",
                "",
                "ZAPLIT-CLOUDRUN-CANARY-SA-AND-UI-FORMS-SSOT-001",
            );
        }
    }

    #[test]
    fn test_live_cross_workspace_subtractive_autoresearch_power_w48_r138() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(dev_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return;
        };
        let srv_root = dev_root.join("shigaki-srv");
        let ag_root = dev_root.join("agents");
        let zap_root = dev_root.join("zaplit");
        let fc_root = dev_root.join("freshcredit");
        let proto_root = dev_root.join("freshprotocol");
        let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
        let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        let core_pallets = BTreeSet::from([PalletKind::Core]);
        let assert_mut = |root: &Path,
                          pallets: &BTreeSet<PalletKind>,
                          rel: &str,
                          needle: &str,
                          repl: &str,
                          rule: &str| {
            let src = std::fs::read_to_string(root.join(rel)).expect("read live file");
            assert!(
                !crate::boundary_rules::scan_file_boundaries(root, Path::new(rel), &src, pallets)
                    .iter()
                    .any(|f| f.rule_code == rule),
                "Clean {rel} triggered {rule}"
            );
            let bad = src.replace(needle, repl);
            assert_ne!(bad, src, "W48/R138 needle missed {rel}");
            assert!(
                crate::boundary_rules::scan_file_boundaries(root, Path::new(rel), &bad, pallets)
                    .iter()
                    .any(|f| f.rule_code == rule),
                "W48/R138 missed {rule} on {rel}"
            );
        };
        if srv_root.join("infra/k8s/06-blockchain.yaml").is_file() {
            assert_mut(
                &srv_root,
                &srv_pallets,
                "crates/shigaki-srv/src/verify/workloads.rs",
                "parse_substrate_prom_peers(&metrics_raw)",
                "Some(1i64)",
                "SUBSTRATE-OBSERVER-FINALITY-AND-PEERS-VERIFY-001",
            );
            assert_mut(
                &srv_root,
                &srv_pallets,
                "crates/shigaki-srv/src/timers/wal_stream.rs",
                "&[(\"Authorization\", &auth), (\"x-namespace\", ns)]",
                "&[(\"Authorization\", &auth)]",
                "SRV-WAL-STREAM-X-NAMESPACE-AND-PITR-TMPFS-MEMCG-001",
            );
            assert_mut(
                &srv_root,
                &srv_pallets,
                "crates/shigaki-srv/src/dr/pitr.rs",
                "\"--memory=2g\"",
                "\"--memory=1g\"",
                "SRV-WAL-STREAM-X-NAMESPACE-AND-PITR-TMPFS-MEMCG-001",
            );
            assert_mut(
                &srv_root,
                &srv_pallets,
                "crates/shigaki-srv/src/chassis_vault.rs",
                "unlock_and_mount_dr_ssd_if_present();",
                "",
                "CHASSIS-DR-SSD-BOOT-MOUNT-AND-KEYSLOT-VERIFY-001",
            );
        }
        if ag_root
            .join("crates/agent-mcp/src/crm_analytics.rs")
            .is_file()
        {
            assert_mut(
                &ag_root,
                &ag_pallets,
                "crates/agent-mcp/src/crm_analytics.rs",
                "patched_ok = true;",
                "return (true, true, pending_req);",
                "APOLLO-SPLIT-FETCH-APPLY-AND-ZAPLIT-TF-LIFECYCLE-001",
            );
        }
        if zap_root.join("gcp-deployment/cloudrun/main.tf").is_file() {
            assert_mut(
                &zap_root,
                &core_pallets,
                "gcp-deployment/cloudrun/main.tf",
                "ignore_changes =",
                "create_before_destroy_unused =",
                "APOLLO-SPLIT-FETCH-APPLY-AND-ZAPLIT-TF-LIFECYCLE-001",
            );
        }
        if fc_root.join("scripts/sync-foundations.sh").is_file() {
            assert_mut(
                &fc_root,
                &fc_pallets,
                "scripts/sync-foundations.sh",
                "status --porcelain",
                "rev-parse --short HEAD",
                "FOUNDATION-SYNC-CLEAN-WORKTREE-AND-PROTOCOL-NS-URL-001",
            );
        }
        if proto_root
            .join("crates/libsql-common/src/cached_factory.rs")
            .is_file()
        {
            assert_mut(
                &proto_root,
                &fc_pallets,
                "crates/libsql-common/src/cached_factory.rs",
                "authority.ends_with(\":8081\")",
                "false",
                "FOUNDATION-SYNC-CLEAN-WORKTREE-AND-PROTOCOL-NS-URL-001",
            );
        }
    }

    #[test]
    fn test_live_cross_workspace_subtractive_autoresearch_power_w49() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(dev_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return;
        };
        let srv_root = dev_root.join("shigaki-srv");
        let fc_root = dev_root.join("freshcredit");
        let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        let assert_mut = |root: &Path,
                          pallets: &BTreeSet<PalletKind>,
                          rel: &str,
                          needle: &str,
                          repl: &str,
                          rule: &str| {
            let src = std::fs::read_to_string(root.join(rel)).expect("read live file");
            assert!(
                !crate::boundary_rules::scan_file_boundaries(root, Path::new(rel), &src, pallets)
                    .iter()
                    .any(|f| f.rule_code == rule),
                "Clean {rel} triggered {rule}"
            );
            let bad = src.replace(needle, repl);
            assert_ne!(bad, src, "W49 needle missed {rel}");
            assert!(
                crate::boundary_rules::scan_file_boundaries(root, Path::new(rel), &bad, pallets)
                    .iter()
                    .any(|f| f.rule_code == rule),
                "W49 missed {rule} on {rel}"
            );
        };
        if srv_root.join("infra/k8s/05-core-beta.yaml").is_file() {
            assert_mut(
                &srv_root,
                &srv_pallets,
                "infra/k8s/05-core-beta.yaml",
                "http://default.sqld-beta.freshcredit-com.svc.cluster.local.:8080",
                "http://sqld-beta.freshcredit-com.svc.cluster.local.:8080",
                "SQLD-CONSUMER-DEFAULT-NS-ROUTING-PARITY-001",
            );
            assert_mut(
                &srv_root,
                &srv_pallets,
                "infra/k8s/06-blockchain.yaml",
                "- \"--blocks-pruning=256\"",
                "- \"--db-type=rocksdb\"",
                "K8S-SUBSTRATE-EVE-NETPOL-BLOCKS-PRUNING-AND-FINALITY-001",
            );
            assert_mut(
                &srv_root,
                &srv_pallets,
                "infra/cloudflare/failover-worker.js",
                "const minIntervalMs = row.cloud_unwrap_ok === 0 ? 60000 : 3300000;",
                "const minIntervalMs = 3300000;",
                "EDGE-UNWRAP-FAST-RETRY-AND-OS-MBR-BOOT-FLAG-001",
            );
            assert_mut(
                &srv_root,
                &srv_pallets,
                "crates/shigaki-srv/src/hw_telemetry.rs",
                "shigaki_hw_ups_on_asmedia_xhci",
                "shigaki_hw_ups_on_other",
                "SRV-USB-ROOTHUB-PM-ON-AND-UPS-XHCI-TELEMETRY-001",
            );
        }
        if fc_root.join("crates/shared-wiring/src/lib.rs").is_file() {
            assert_mut(
                &fc_root,
                &fc_pallets,
                "crates/shared-wiring/src/lib.rs",
                "if host.ends_with(\".run.app\") {",
                "if false {",
                "SQLD-CONSUMER-DEFAULT-NS-ROUTING-PARITY-001",
            );
            assert_mut(
                &fc_root,
                &fc_pallets,
                "infra/modules/gcp/serverless-service/variables.tf",
                "variable \"service_account\" {\n  type = string\n}",
                "variable \"service_account\" {\n  type = string\n  default = null\n}",
                "TF-GCP-ZERO-DEFAULT-COMPUTE-SA-PARITY-001",
            );
            assert_mut(
                &fc_root,
                &fc_pallets,
                "apps/product/website/freshcredit-com/messages/fa.json",
                "\"relevanceLabel\"",
                "\"unusedLabel\"",
                "WEB-NEXT-INTL-POSTS-LOCALE-KEY-PARITY-001",
            );
        }
        let res_root = dev_root.join("research");
        let res_pallets = BTreeSet::from([PalletKind::Research]);
        if res_root
            .join("code/simulations/wearables_pipeline/evaluate_pilot1_concordance.py")
            .is_file()
        {
            assert_mut(
                &res_root,
                &res_pallets,
                "code/simulations/wearables_pipeline/evaluate_pilot1_concordance.py",
                "AND nback_d_prime IS NOT NULL",
                "",
                "EVAL-BUNDLE-TOTALITY-001",
            );
            assert_mut(
                &res_root,
                &res_pallets,
                "code/simulations/wearables_pipeline/evaluate_pilot1_concordance.py",
                "\"circumplex\" in tt",
                "\"removed_probe\" in tt",
                "EVAL-BUNDLE-TOTALITY-001",
            );
        }
        let ag_root = dev_root.join("agents");
        let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
        if ag_root.join("crates/agent-loop/src/gemini.rs").is_file() {
            assert_mut(
                &ag_root,
                &ag_pallets,
                "crates/agent-loop/src/gemini.rs",
                "\"gemini-4-carbon\"",
                "\"gemini-2.5-pro\"",
                "AI-GEMINI4-INTERACTIONS-AND-WORKTREE-GUARD-001",
            );
            assert_mut(
                &ag_root,
                &ag_pallets,
                "crates/agent-loop/src/sandbox.rs",
                "\"draft\": true",
                "\"draft\": false",
                "AI-GEMINI4-INTERACTIONS-AND-WORKTREE-GUARD-001",
            );
            assert_mut(
                &ag_root,
                &ag_pallets,
                "crates/agent-loop/src/autocode.rs",
                "strictly_non_regressing_over",
                "always_true_over",
                "AI-GEMINI4-INTERACTIONS-AND-WORKTREE-GUARD-001",
            );
        }
        if fc_root
            .join("apps/product/app/templates/shared/app_base.html")
            .is_file()
        {
            assert_mut(
                &fc_root,
                &fc_pallets,
                "apps/product/app/templates/shared/app_base.html",
                ".fc-btn--inc { background-color: hsl(var(--foreground));",
                ".fc-btn--inc { background-color: var(--inc-green);",
                "FC-UI-MONOCHROME-AND-CONTROL-GEOMETRY-001",
            );
            assert_mut(
                &fc_root,
                &fc_pallets,
                "apps/product/app/static/js/agent-widget.js",
                "fixed bottom-6 right-6 z-30 h-12 w-12 inline-flex items-center justify-center bg-foreground text-background",
                "fixed bottom-6 right-6 z-30 h-12 w-12 inline-flex items-center justify-center bg-inc-green text-background",
                "FC-UI-MONOCHROME-AND-CONTROL-GEOMETRY-001",
            );
        }
        if fc_root
            .join("crates/adapters/ai/src/gemini/impls.rs")
            .is_file()
        {
            assert_mut(
                &fc_root,
                &fc_pallets,
                "crates/adapters/ai/src/gemini/impls.rs",
                "\"gemini-4-hydrogen\"",
                "\"gemini-2.5-flash\"",
                "AI-SLA-SWITCHER-AND-GEMINI4-DEFAULT-001",
            );
        }
        if ag_root.join("crates/agent-loop/src/autocode.rs").is_file() {
            assert_mut(
                &ag_root,
                &ag_pallets,
                "crates/agent-loop/src/autocode.rs",
                "diagnose_failure_with_carbon",
                "ignore_failure_and_retry",
                "AI-HYBRID-ESCALATION-AND-FAILURE-CLASSIFIER-001",
            );
        }
        let srv_root = dev_root.join("shigaki-srv");
        let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        if srv_root
            .join("crates/shigaki-srv/src/ops/host_ops.rs")
            .is_file()
        {
            assert_mut(
                &srv_root,
                &srv_pallets,
                "crates/shigaki-srv/src/ops/host_ops.rs",
                "\"-pl\", \"125\"",
                "\"-pl\", \"145\"",
                "SRV-GPU-SINGLE-AMPERE-AND-UPS330W-CAP-001",
            );
        }
    }

    #[test]
    fn test_live_cross_workspace_subtractive_autoresearch_power_w50() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(dev_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return;
        };
        let srv_root = dev_root.join("shigaki-srv");
        if !srv_root.join("crates/shigaki-srv/src/psi.rs").is_file() {
            return;
        }
        let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
        let assert_mut = |rel: &str, needle: &str, repl: &str, rule: &str| {
            let src = std::fs::read_to_string(srv_root.join(rel)).expect("read live file");
            assert!(
                !crate::boundary_rules::scan_file_boundaries(
                    &srv_root,
                    Path::new(rel),
                    &src,
                    &srv_pallets
                )
                .iter()
                .any(|f| f.rule_code == rule),
                "Clean {rel} triggered {rule}"
            );
            let bad = src.replace(needle, repl);
            assert_ne!(bad, src, "W50 needle missed {rel}");
            assert!(
                crate::boundary_rules::scan_file_boundaries(
                    &srv_root,
                    Path::new(rel),
                    &bad,
                    &srv_pallets
                )
                .iter()
                .any(|f| f.rule_code == rule),
                "W50 missed {rule} on {rel}"
            );
        };
        assert_mut(
            "crates/shigaki-srv/src/psi.rs",
            "sovereign-epoch-heartbeat.service",
            "noop.service",
            "SRV-EPOCH-GRACE-STOPS-HEARTBEAT-BEFORE-POST-001",
        );
        assert_mut(
            "infra/cloudflare/failover-worker.js",
            "const maxMs = planned ? 5400000 : 180000;",
            "const maxMs = planned ? 1800000 : 180000;",
            "SRV-EPOCH-GRACE-STOPS-HEARTBEAT-BEFORE-POST-001",
        );
        assert_mut(
            "infra/host-configs/hdparm.conf",
            "/dev/disk/by-id/ata-ST3000DM001-9YN166_W1F0BTA2",
            "/dev/sdd",
            "SRV-HDPARM-BY-ID-NO-SDX-LETTER-COLLISION-001",
        );
        assert_mut(
            "crates/shigaki-srv/src/timers/ups.rs",
            "v.eq_ignore_ascii_case(\"0764\")",
            "false",
            "SRV-UPS-CPS-WILDCARD-HID-AND-USB-DEVNUM-001",
        );
        assert_mut(
            "crates/shigaki-srv/src/ops/host_ops.rs",
            "nvidia-driver-580-server",
            "nvidia-driver-570",
            "SRV-RTX3060-CUTOVER-SERVER-DRIVER-CUDA128-AND-AMPERE-THERMALS-001",
        );
        assert_mut(
            "crates/shigaki-srv/src/gpu_governor.rs",
            "(78.0, 86.0)",
            "(68.0, 82.0)",
            "SRV-RTX3060-CUTOVER-SERVER-DRIVER-CUDA128-AND-AMPERE-THERMALS-001",
        );
        assert_mut(
            "crates/shigaki-srv/src/chassis_vault.rs",
            "unlock_and_mount_pro_ssd_if_present();",
            "// skipped pro ssd",
            "SRV-PRO-SSD-LUKS2-CHASSIS-MOUNT-AND-PCIE-X16-001",
        );
    }

    #[test]
    fn test_live_cross_workspace_subtractive_autoresearch_power_r152_fc() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(dev_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return;
        };
        let fc_root = dev_root.join("freshcredit");
        if !fc_root
            .join("apps/product/app/src/services/provider_settlement.rs")
            .is_file()
        {
            return;
        }
        let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
        let res_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Research]);
        let assert_mut =
            |rel: &str, pallets: &BTreeSet<PalletKind>, needle: &str, repl: &str, rule: &str| {
                let src = std::fs::read_to_string(fc_root.join(rel)).expect("read live fc file");
                assert!(
                    !crate::boundary_rules::scan_file_boundaries(
                        &fc_root,
                        Path::new(rel),
                        &src,
                        pallets
                    )
                    .iter()
                    .any(|f| f.rule_code == rule),
                    "Clean {rel} triggered {rule}"
                );
                let bad = src.replace(needle, repl);
                assert_ne!(bad, src, "R152-FC needle missed {rel}");
                assert!(
                    crate::boundary_rules::scan_file_boundaries(
                        &fc_root,
                        Path::new(rel),
                        &bad,
                        pallets
                    )
                    .iter()
                    .any(|f| f.rule_code == rule),
                    "R152-FC missed {rule} on {rel}"
                );
            };
        assert_mut(
            "apps/product/app/src/services/provider_settlement.rs",
            &fc_pallets,
            "status = CASE WHEN ?2 = 1 AND status = 'pending' THEN 'connected' ELSE status END,",
            "",
            "STRIPE-CONNECT-CAPABILITY-STATUS-SYNC-001",
        );
        assert_mut(
            "apps/product/scheduler/src/jobs/webhook_processor_providers.rs",
            &fc_pallets,
            "let Some(data_obj) = payload.get(\"data\").filter(|v| v.is_object()) else {\n            anyhow::bail!(\"Bolt outbox event missing 'data' object\");\n        };",
            "if payload.get(\"data\").is_none() { return Ok(true); }",
            "BOLT-OUTBOX-DATA-FAILCLOSED-001",
        );
        assert_mut(
            "apps/product/app/src/routes/webhooks/bolt.rs",
            &fc_pallets,
            "body.len() > super::MAX_WEBHOOK_BODY_BYTES",
            "body.len() >= 100_000_000",
            "WEBHOOK-BODY-CAP-1MIB-001",
        );
        assert_mut(
            "apps/product/app/static/js/vault-backup.js",
            &fc_pallets,
            "URL.revokeObjectURL(a.href);",
            "",
            "VAULT-PLAINTEXT-EXPORT-REDACTION-001",
        );
        assert_mut(
            "apps/product/api/src/routes/payments/handlers/core/api.rs",
            &fc_pallets,
            "crate::services::crypto_payments::claim_crypto_payment_intent_for_user(\n        &conn,\n        request.payment_id.trim(),\n        &auth.0.user_id,\n    )\n    .await?;",
            "",
            "CRYPTO-CONFIRM-OWNERSHIP-BOUND-001",
        );
        let sim_root = dev_root.join("simulator");
        let sim_auc_root = if fc_root
            .join("crates/sim-core/src/experiments/auc_validation.rs")
            .is_file()
        {
            &fc_root
        } else {
            &sim_root
        };
        let sim_auc_rel = "crates/sim-core/src/experiments/auc_validation.rs";
        if sim_auc_root.join(sim_auc_rel).is_file() {
            let src = std::fs::read_to_string(sim_auc_root.join(sim_auc_rel))
                .expect("read live sim auc_validation.rs");
            assert!(
                !crate::boundary_rules::scan_file_boundaries(
                    sim_auc_root,
                    Path::new(sim_auc_rel),
                    &src,
                    &res_pallets
                )
                .iter()
                .any(|f| f.rule_code == "SIM-EXPERIMENT-NO-TARGET-BLEND-001"),
                "Clean {sim_auc_rel} triggered SIM-EXPERIMENT-NO-TARGET-BLEND-001"
            );
            let bad = src.replace(
                "let final_auc = self.compute_empirical_roc_auc(&scores);",
                "let final_auc = (empirical_auc * 0.2 + target_auc * 0.8).clamp(0.0, 1.0);",
            );
            assert_ne!(bad, src, "R152-FC needle missed {sim_auc_rel}");
            assert!(
                crate::boundary_rules::scan_file_boundaries(
                    sim_auc_root,
                    Path::new(sim_auc_rel),
                    &bad,
                    &res_pallets
                )
                .iter()
                .any(|f| f.rule_code == "SIM-EXPERIMENT-NO-TARGET-BLEND-001"),
                "R152-FC missed SIM-EXPERIMENT-NO-TARGET-BLEND-001 on {sim_auc_rel}"
            );
        }
    }
}
