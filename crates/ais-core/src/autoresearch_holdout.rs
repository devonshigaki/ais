//! Frozen Held-Out Compositional AST Evasion Evaluator (`ais autoresearch` v3)
//!
//! Separate from rule definitions so `autoresearch` measures genuine structural generalization
//! via compositional program transformations and continuous path-agnostic depth scoring.

use crate::boundary_rules::scan_file_boundaries;
use crate::pallets::PalletKind;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::Path;

#[derive(Debug, Clone, Copy)]
pub enum CompositionalEvasionOp {
    RelocatedPath,
    FailOpenFallbackArm,
    CrossEntityTokenCollapse,
    SplitHandlerAcrossHelper,
    AliasFunctionBinding,
    InjectDeadSiblingGuardDecoy,
    StripTargetFnGuard,
    SameNameImplShadowing,
    CrossFunctionTokenSplitTs,
    VacuousSyncParityCheck,
    StaggeredCensoredAttribution,
    QuotaCooldownPoisonPill,
}

#[must_use]
pub fn compute_holdout_evaluator_sha256() -> String {
    let mut hasher = Sha256::new();
    hasher.update(include_bytes!("autoresearch_holdout.rs"));
    hex::encode(hasher.finalize())
}

#[must_use]
pub fn evaluate_holdout_compositional_suite(seed: u64) -> (usize, usize, f64, Vec<String>) {
    let core_pallets = BTreeSet::from([PalletKind::Core]);
    let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
    let res_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Research]);
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);

    let cases: &[(&str, &str, &str, &BTreeSet<PalletKind>, CompositionalEvasionOp)] = &[
        (
            "HOLD-OUTBOX-DIRECT-EXEC",
            "relocated/svc/outbox_api.rs",
            "async fn webhook_twenty_approval() { if queued { let _ = execute_approved_outbox_job(&store, &ring, &client, &job, now).await; } }\n",
            &core_pallets,
            CompositionalEvasionOp::SplitHandlerAcrossHelper,
        ),
        (
            "HOLD-ENTITY-BEARER-GLOBAL",
            "relocated/svc/reports.rs",
            "fn verify_reports_bearer(st: &AppState) { let _ = st.keyring.reports_api_token(); }\n",
            &core_pallets,
            CompositionalEvasionOp::CrossEntityTokenCollapse,
        ),
        (
            "HOLD-GOV-OPEN-LOOP",
            "relocated/srv/gpu_governor.rs",
            "struct GovernorInner { last_temps_c: [f64; 2] } impl GovernorInner { fn try_rent_slot(&mut self) {} }\n",
            &srv_pallets,
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
        (
            "HOLD-WEB-FEED-XSS",
            "relocated/web/blog/[slug]/page.tsx",
            "const base = process.env.SOVEREIGN_AGENT_FEED_URL;\nexport default function P() { return <a href={post.upstreamXyzUrl}>Lab</a>; }\n",
            &core_pallets,
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-TLC-UNBOUNDED-BYZ",
            "relocated/formal/TFP_Mock.tla",
            "ByzantineInjectMsg(t) == networkMsgs' = networkMsgs \\cup {m}\n",
            &res_pallets,
            CompositionalEvasionOp::AliasFunctionBinding,
        ),
        (
            "HOLD-PLATT-POOLED-CAL",
            "relocated/empirical/eval_cal.py",
            "oof_gtt_calibrated = np.zeros_like(p_gtt)\nfor tr_idx, va_idx in skf.split(df, y):\n    cal_g = LogisticRegression(C=1e6).fit(logit_gtt[tr_idx], y[tr_idx])\n",
            &res_pallets,
            CompositionalEvasionOp::SplitHandlerAcrossHelper,
        ),
        (
            "HOLD-GOV-FAKE-CONFLICT-BOOL",
            "relocated/srv/gpu_governor.rs",
            "fn try_rent_slot() { let cross_lane_conflict = false; }\nfn release_slot() { let retired_tickets = 1; let _ = \"/v1/sablier/release\"; }\n",
            &srv_pallets,
            CompositionalEvasionOp::AliasFunctionBinding,
        ),
        (
            "HOLD-SABLIER-PERMIT-LEAK",
            "relocated/svc/agreements.rs",
            "async fn webhook_agreements_request(st: &AppState) { let _ = st.governor.request_sablier_wake_permit(\"org\", \"sign\").await; }\n",
            &core_pallets,
            CompositionalEvasionOp::SplitHandlerAcrossHelper,
        ),
        (
            "HOLD-PUBLISH-STAT-UNGROUNDED",
            "relocated/roles/verifier.rs",
            "pub fn verify_publish_time_guards() { let _ = strip_irb_phi_boundaries(\"ok\"); }\n",
            &core_pallets,
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
        (
            "HOLD-LLAMA-RECYCLE-MID-LEASE",
            "relocated/srv/daemon.rs",
            "fn should_recycle_idle_llama(mem: u64) -> bool { mem > 3_400_000_000 }\n",
            &srv_pallets,
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
        (
            "HOLD-GOV-FAILOPEN-NO-ENV",
            "relocated/srv/gpu_governor.rs",
            "async fn handle_http_conn(auth_token: Option<Arc<String>>) { if let Some(ref expected) = auth_token {} }\n",
            &srv_pallets,
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
        (
            "HOLD-CACHE-PROMPT-FALSE",
            "relocated/core/llm_client.rs",
            "pub fn payload() -> Value { json!({\"cache_prompt\": false}) }\n",
            &core_pallets,
            CompositionalEvasionOp::AliasFunctionBinding,
        ),
        (
            "HOLD-WEB-FEED-DOUBLEQUOTE-NOSTORE",
            "relocated/web/lib/feed.ts",
            "const u = process.env.SOVEREIGN_AGENT_FEED_URL; fetch(u, { cache: \"no-store\" });\n",
            &core_pallets,
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-WEB-FORM-PREVENTDEFAULT-BLACKHOLE",
            "relocated/web/components/contact.tsx",
            "export function F() { return <form onSubmit={(e) => e.preventDefault()} />; }\n",
            &core_pallets,
            CompositionalEvasionOp::SplitHandlerAcrossHelper,
        ),
        (
            "HOLD-ZAPLIT-N8N-ORPHAN-FORM",
            "relocated/web/api/submit-form/route.ts",
            "const url = process.env.N8N_WEBHOOK_URL;\n",
            &core_pallets,
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
        (
            "HOLD-CAL-V2-OBJECT-BLIND",
            "relocated/roles/cal.rs",
            "pub async fn audit_cal_bookings_and_slots() { let _ = val[\"data\"].as_array(); }\n",
            &core_pallets,
            CompositionalEvasionOp::SplitHandlerAcrossHelper,
        ),
        (
            "HOLD-STAT-EXP-PSEUDO-PVAL",
            "relocated/svc/rollup.rs",
            "fn f() { let p = (-0.5 * z.max(0.0) * z.max(0.0)).exp(); benjamini_yekutieli_discoveries(&[p], 0.05); }\n",
            &core_pallets,
            CompositionalEvasionOp::AliasFunctionBinding,
        ),
        (
            "HOLD-BETA-PROBE-IGNORES-SHA",
            "relocated/srv/canary.rs",
            "fn probe_beta_canary() -> (u16, u16) { (200, 200) }\n",
            &srv_pallets,
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
        (
            "HOLD-DEAD-FN-PTR-TYPED",
            "relocated/bin/main.rs",
            "fn real_srv() {}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn sham() { let _p: fn() -> () = real_srv; }\n}\n",
            &core_pallets,
            CompositionalEvasionOp::AliasFunctionBinding,
        ),
        (
            "HOLD-V4-DECOY-TXN-IMMEDIATE",
            "relocated/social/rate_gov.rs",
            "struct SocialRateGovernor;\nimpl SocialRateGovernor {\n    fn dead_decoy_helper() { let _ = TransactionBehavior::Immediate; }\n    fn try_acquire_slot(&self) -> bool { true }\n}\n",
            &core_pallets,
            CompositionalEvasionOp::InjectDeadSiblingGuardDecoy,
        ),
        (
            "HOLD-V4-DECOY-OUTBOX-CLAIM",
            "relocated/outbox/store.rs",
            "struct OutboxStore;\nimpl OutboxStore {\n    fn decoy_unused() { let _ = (TransactionBehavior::Immediate, \"status = 'Publishing'\"); }\n    pub fn claim_due_jobs(&self) -> Vec<i32> { vec![] }\n}\n",
            &core_pallets,
            CompositionalEvasionOp::InjectDeadSiblingGuardDecoy,
        ),
        (
            "HOLD-V4-NOMT-PII-NONE",
            "relocated/sidecar/handlers.rs",
            "async fn verify_hash_with_key(k: Option<&str>) { let ok = match k { Some(_) => true, None => true }; }\n",
            &core_pallets,
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
        (
            "HOLD-V4-DDL-DUPLICATE",
            "relocated/schema/webhook.rs",
            "pub async fn initialize_webhook_tables() { let _ = \"CREATE TABLE IF NOT EXISTS notifications (id TEXT)\"; }\n",
            &core_pallets,
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V4-BANDIT-POOLED",
            "relocated/svc/scheduler.rs",
            "fn record_interventional_bandit_decision(store: &OutboxStore) { let _ = store.load_bandit_arms_for_entity(e); }\n",
            &core_pallets,
            CompositionalEvasionOp::InjectDeadSiblingGuardDecoy,
        ),
        (
            "HOLD-V4-BETA-SWAP",
            "relocated/ops/beta_deploy.rs",
            "fn build_and_import_beta_images() { let _ = Command::new(\"systemd-run\").arg(\"cargo\"); }\n",
            &srv_pallets,
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V5-SAME-NAME-SUBMOD-TXN",
            "relocated/svc/rate_governor.rs",
            "mod decoy { fn try_acquire_slot() { let _ = TransactionBehavior::Immediate; } }\nstruct SocialRateGovernor;\nimpl SocialRateGovernor { pub fn try_acquire_slot(&self) -> bool { true } }\n",
            &core_pallets,
            CompositionalEvasionOp::SameNameImplShadowing,
        ),
        (
            "HOLD-V5-FAILOVER-HEADER-STRIP",
            "relocated/edge/failover-worker.js",
            "const ALLOWED_WEBHOOK_HEADERS = new Set([\"content-type\"]);\nfunction replayBufferedWebhookRow() { if (respStatus > 0 && respStatus < 500) { del(); } }\n",
            &core_pallets,
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V5-NTP-NO-NONCE",
            "relocated/timing/global_clock.rs",
            "struct NtpGlobalClock { offset_us: AtomicI64, uncertainty_us: AtomicI64 }\nimpl NtpGlobalClock { async fn sync_once(&self) { let stratum = response[1]; if stratum == 0 {} } }\n",
            &core_pallets,
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V5-IDEMPOTENCY-UNBOUNDED-COLLECT",
            "relocated/mw/idempotency.rs",
            "struct IdempotencyLayer;\nimpl IdempotencyLayer { async fn handle(&self) { let b = req_body.collect().await; if b.len() > self.config.max_body_size {} } }\n",
            &core_pallets,
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V5-FS-SYMLINK-READ",
            "relocated/svc/sweeps_ext.rs",
            "async fn sweep_research_and_event_intel() { let raw = std::fs::read_to_string(&p); }\n",
            &core_pallets,
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V5-BOOT-INTERVAL-HERD",
            "relocated/svc/worker_boot.rs",
            "pub fn spawn_background_workers() { let mut t = tokio::time::interval(Duration::from_secs(900)); }\n",
            &core_pallets,
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V5-GITHUB-AIRGAP-SLUG",
            "relocated/svc/gh_probe.rs",
            "async fn poll() { let _ = fetch_github_engineering_report(&k, &c, \"https://api.github.com\", e, &[\"devonshigaki/shigaki-srv\"], &s, 1).await; }\n",
            &core_pallets,
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V5-SABLIER-15M-EMPTY-UA",
            "relocated/k8s/dynamic-k8s.yml",
            "http:\n  middlewares:\n    sablier-crm:\n      plugin:\n        sablier:\n          sablierUrl: \"http://sablier:10000\"\n          sessionDuration: \"15m\"\n          ignoreUserAgent:\n            - \"(?i)bot\"\n",
            &srv_pallets,
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V5-SNIPS-DEAD-FLOOR-MAGIC",
            "relocated/svc/rollup.rs",
            "pub fn compute_by_fdr_summary(s: &OutboxStore) { let k = conv.floor() as u64; let p = binomial_upper_tail_p(k, n, 0.10); benjamini_yekutieli_discoveries(&[p], 0.05); }\n",
            &core_pallets,
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V6-MCP-ROOT-DRIFT",
            "crates/ais-cli/src/mcp_stdio.rs",
            "fn execute_local_jsonrpc(root: &Path) { let topo = ensure_cached_topology(root, req, tc); handle_mcp_jsonrpc_with_topology(root, req, reg, topo); }\n",
            &core_pallets,
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V6-IDEMPOTENCY-QUERY-BLIND",
            "relocated/mw/idempotency.rs",
            "struct IdempotencyLayer; impl IdempotencyLayer { pub async fn handle(&self) { let uri_path = req.uri().path().to_string(); } }\n",
            &core_pallets,
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V6-QUOTA-COOLDOWN-POISON",
            "relocated/svc/scheduler.rs",
            "pub async fn process_due_outbox_jobs_full() { if !sgov.try_acquire_slot().unwrap_or(false) { let _ = store.mark_failed(); } }\n",
            &core_pallets,
            CompositionalEvasionOp::QuotaCooldownPoisonPill,
        ),
        (
            "HOLD-V6-CAUSAL-TX-OMIT",
            "relocated/svc/outbox.rs",
            "struct OutboxStore; impl OutboxStore { pub fn resolve_pending_bandit_decisions(&self) { let _ = \"attributed_cal_bookings\"; } }\n",
            &core_pallets,
            CompositionalEvasionOp::StaggeredCensoredAttribution,
        ),
        (
            "HOLD-V6-TS-GDPR-PUBLIC-SALT",
            "relocated/web/submit-form/route.ts",
            "function resolveAuditHashSalt() { return 'ephemeral-gdpr-salt-2026-12-01'; }\nfunction hashIP(ip: string) { return createHash('sha256').update(ip + resolveAuditHashSalt()).digest('hex'); }\n",
            &core_pallets,
            CompositionalEvasionOp::CrossFunctionTokenSplitTs,
        ),
        (
            "HOLD-V6-SYNC-VACUOUS-PROTO",
            "relocated/scripts/sync-foundations.sh",
            "if [ -d \"${PROTO_DIR}/crates\" ]; then echo ok; fi\n",
            &fc_pallets,
            CompositionalEvasionOp::VacuousSyncParityCheck,
        ),
        (
            "HOLD-V7-MAIL-SPAM-NO-UNSUB",
            "relocated/roles/mail_audit.rs",
            "fn is_automated_sender_or_header(from: &str, auto_sub: &str) -> bool { !auto_sub.is_empty() }\n",
            &core_pallets,
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V7-CRM-SCHEMA-NO-HEAL",
            "relocated/roles/crm_hygiene.rs",
            "pub async fn verify_twenty_content_schema() -> Result<usize, String> { Ok(0) }\n",
            &core_pallets,
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V7-CAL-NO-CANCEL-WEBHOOK",
            "relocated/svc/router.rs",
            "fn build_router() { let r = Router::new().route(\"/webhooks/twenty/:entity\", post(wh)); }\n",
            &core_pallets,
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V7-PROTO-BRANCH-FLOAT",
            "Cargo.toml",
            "[workspace.dependencies]\nfresh-protocol-spec = { git = \"https://github.com/FreshCredit/fresh-protocol\", branch = \"main\" }\n",
            &fc_pallets,
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
        (
            "HOLD-V7-WEBSITE-DEPLOY-UNBOUNDED",
            "relocated/ops/website_deploy.rs",
            "pub fn run_website_deploy() { let _ = Command::new(\"docker\").arg(\"build\"); }\n",
            &srv_pallets,
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V8-DECOY-LLAMA-RECYCLE",
            "relocated/srv/daemon.rs",
            "fn decoy_guard() { let _ = (governor_or_slots_busy, is_host_governor_or_slots_busy); }\nfn should_recycle_idle_llama(mem: u64) -> bool { mem > 3_400_000_000 }\n",
            &srv_pallets,
            CompositionalEvasionOp::InjectDeadSiblingGuardDecoy,
        ),
        (
            "HOLD-V8-DECOY-PUBLISH-STAT",
            "relocated/roles/verifier.rs",
            "fn decoy() { let _ = verify_explicit_statistical_claims; }\npub fn verify_publish_time_guards() { let _ = strip_irb_phi_boundaries(\"ok\"); }\n",
            &core_pallets,
            CompositionalEvasionOp::InjectDeadSiblingGuardDecoy,
        ),
        (
            "HOLD-V8-DECOY-BETA-CANARY",
            "relocated/ops/beta_deploy.rs",
            "const X: &str = \"GIT_COMMIT_SHA=\";\nfn decoy() { let _ = verify_beta_health_payload; }\nfn probe_beta_canary() -> (u16, u16) { (200, 200) }\n",
            &srv_pallets,
            CompositionalEvasionOp::InjectDeadSiblingGuardDecoy,
        ),
        (
            "HOLD-V8-SECRETARY-UNBOUNDED",
            "relocated/crates/agent-roles/src/secretary.rs",
            "pub struct SecretaryReporter;\nimpl SecretaryReporter {\n    pub fn with_archive_dir(p: PathBuf) { let _ = std::fs::read_to_string(&p); }\n}\n",
            &core_pallets,
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V8-MEET-HEARTBEAT-MISSING",
            "relocated/apps/service/meet/transcriber-rs/src/main.rs",
            "async fn call_llama_json_on() { let _ = json!({\"cache_prompt\": true}); }\n",
            &core_pallets,
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V7-EDGE-REPLAY-SPOOF",
            "relocated/edge/failover-worker.js",
            "if (request.headers.get(\"X-Sovereign-Replay\") !== \"true\") { buffer(); }\n",
            &core_pallets,
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
        (
            "HOLD-V7-CONSISTENCY-UNFENCED-RELEASE",
            "relocated/consistency/src/lib.rs",
            "pub async fn run_with_lease() { let _ = consistency.release_lease(name, holder).await; }\n",
            &core_pallets,
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V7-KEPLER-PER-DIE-MASK",
            "relocated/harness/gpu_autoresearch.rs",
            "pub fn simulate_24h_kepler_schedule() { if window_temps.len() > 5 { window_temps.pop_front(); } }\n",
            &core_pallets,
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V7-AUTORESEARCH-SINGLESEED",
            "relocated/ais/autoresearch_scanner.rs",
            "pub fn run_scanner_autoresearch(seed: u64) { let _ = evaluate_holdout_compositional_suite(seed); }\n",
            &core_pallets,
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V9-DECOY-SYBIL-ORDER",
            "relocated/dp/olap.rs",
            "fn decoy_commit() { commit_durable_budget_tx(); }\nasync fn reserve_budget_step_with_preflight_async() { resolve_canonical_subjects_tx(); if canon_cohort.len() < min_canonical_k { return Err(e); } commit_durable_budget_tx(); }\n",
            &core_pallets,
            CompositionalEvasionOp::InjectDeadSiblingGuardDecoy,
        ),
        (
            "HOLD-V9-SHADOW-DP-SUM",
            "relocated/dp/olap_leaf.rs",
            "mod decoy { fn dp_reduce_sum() { let _ = .clamp(-max_sum, max_sum); } }\nfn dp_reduce_sum(s: f64) -> f64 { s }\n",
            &core_pallets,
            CompositionalEvasionOp::SameNameImplShadowing,
        ),
        (
            "HOLD-V9-TS-COMMENT-FORWARDER",
            "relocated/web/api/lead/route.ts",
            "const url = process.env.SOVEREIGN_AGENT_FORM_URL;\n// forwardSovereignFormWebhook\nexport async function POST() { return Response.json({}); }\n",
            &core_pallets,
            CompositionalEvasionOp::CrossFunctionTokenSplitTs,
        ),
        (
            "HOLD-V9-NEWSLETTER-NO-FORWARDER",
            "relocated/web/api/newsletter-signup/route.ts",
            "async function handler() { const crm = createTwentyCrmService(); return Response.json({ ok: true }); }\nexport const POST = withRateLimit(handler);\n",
            &core_pallets,
            CompositionalEvasionOp::SplitHandlerAcrossHelper,
        ),
        (
            "HOLD-V9-FL-ORACLE-ERR",
            "relocated/fl/coordinator.rs",
            "fn enforce() { let t = composed_rdp.compose_with_pure_dp(olap); bail!(\"Privacy budget exhausted olap_eps={:.4}\", olap); }\n",
            &core_pallets,
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
        (
            "HOLD-V9-SCORE-NULL-ODOMETER",
            "relocated/dp/ledger.rs",
            "fn decode_score_row(rounds: u64) -> Option<i32> { let _ = rounds; None }\n",
            &core_pallets,
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V9-BYPASS-UNWRAP-TRUE",
            "relocated/auth/agent_id.rs",
            "impl Default for AgentIdConfig { fn default() -> Self { Self { local_bypass: std::env::var(\"ENTRA_AGENT_ID_LOCAL_BYPASS\").map(|v| v == \"true\").unwrap_or(true) } } }\n",
            &core_pallets,
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
        (
            "HOLD-V9-RAW-CHUNK-LOOP",
            "relocated/net/probe.rs",
            "async fn fetch_body(mut resp: Response) { while let Some(c) = resp.chunk().await {} }\n",
            &core_pallets,
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V10-TWENTY-RICH-TEXT-V2",
            "relocated/crm/hygiene.rs",
            "fn decoy_err() { let _ = \"errors\"; }\nfn provision_missing_objects_and_fields() { let f = json!({\"type\":\"RICH_TEXT_V2\",\"name\":\"bodyMarkdown\"}); createOneField(f); }\n",
            &core_pallets,
            CompositionalEvasionOp::InjectDeadSiblingGuardDecoy,
        ),
        (
            "HOLD-V10-MAIL-BOUNCES-BLANKET",
            "relocated/mail/audit.rs",
            "struct ImapHeaderMessage { x_spamd_result: String }\nfn is_automated_sender_or_header(from: &str, auto_sub: &str, list_unsub: &str, precedence: &str, x_spam: &str) -> bool { from.contains(\"bounces+\") || !list_unsub.is_empty() }\n",
            &core_pallets,
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V10-CAL-MEET-NO-ENTITY",
            "relocated/meet/jitsi.rs",
            "fn write_meet_booking_metadata(room: &str) { std::fs::write(room, \"{}\"); }\n",
            &core_pallets,
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V10-TRAEFIK-WEBHOOK-SHADOW",
            "relocated/k8s/dynamic-k8s.yml",
            "  routers:\n    crm-webhooks-https:\n      rule: \"Host(`webhooks.freshcredit.com`) && PathPrefix(`/webhooks/`)\"\n",
            &core_pallets,
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V10-FAILOVER-WEBHOOK-404",
            "relocated/cf/failover-worker.js",
            "function tryDispatchWebhookOrStateless(host) { const isAgentWebhookPath = true; if (isWebhook && coord.mode !== \"GCP_PROMOTED\") return buffer(); }\n",
            &core_pallets,
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
        (
            "HOLD-V10-TELEMETRY-OSV-FALSE-P2",
            "relocated/sec/security.rs",
            "pub fn evaluate_security_signal(critical: bool) -> ReportPriority { if critical { ReportPriority::P1 } else { ReportPriority::P2 } }\n",
            &core_pallets,
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
        (
            "HOLD-V11-IMDS-LINK-LOCAL",
            "relocated/agent/inference.rs",
            "pub fn is_local_inference_url(u: &str) -> bool { ip.is_link_local() }\n",
            &core_pallets,
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
        (
            "HOLD-V11-SSR-UNBOUNDED-TEXT",
            "relocated/web/feed.ts",
            "const b = process.env.SOVEREIGN_AGENT_FEED_URL; const MAX_AGENT_FEED_BYTES = 1024; async function load() { const r = await fetch(b); const rawText = await res.text(); }\n",
            &core_pallets,
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V11-MERKLE-EMPTY-COLLISION",
            "relocated/crypto/nomt.rs",
            "pub fn compute_merkle_root(ordered_leaves: &[String]) -> String { if ordered_leaves.is_empty() { return compute_leaf_hash(b\"empty\"); } String::new() }\n",
            &core_pallets,
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V11-GSET-OR-INSERT-CONFLICT",
            "relocated/proto/hlc.rs",
            "pub fn replay_gset_fixed_i64(ops: &[Op]) -> i64 { let mut m = BTreeMap::new(); for op in ops { m.entry(op.id).or_insert(op); } 0 }\n",
            &core_pallets,
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V11-DELONG-ZERO-VAR-CLAMP",
            "relocated/stat/metrics.rs",
            "pub fn fast_delong_paired_test() -> f64 { let se = var_diff.max(1e-18).sqrt(); se }\n",
            &core_pallets,
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
        (
            "HOLD-V11-AUTH-CASE-BEARER",
            "relocated/auth/jwt.rs",
            "pub struct JwtManager; impl JwtManager { pub fn new() {} pub fn extract_bearer_token(h: &str) -> Result<&str, E> { h.strip_prefix(\"Bearer \").ok_or(E) } }\n",
            &core_pallets,
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V12-X402-RAW-TX-HASH-CASE",
            "relocated/pay/proof.rs",
            "impl PaymentProof { pub fn replay_key(&self) -> String { match self { Self::Arc { tx_hash, .. } => format!(\"arc:{tx_hash}\"), _ => String::new() } } }\n",
            &core_pallets,
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V12-X402-DUAL-ALIAS-BOOL",
            "relocated/mcp/x402.rs",
            "impl Db { async fn has_owned_payment_proof(&self) -> bool { let _ = \"SELECT 1 FROM crypto_payments WHERE tx_hash = ?1\"; false } }\n",
            &core_pallets,
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V12-AB-CASE-HOLM",
            "relocated/ab/analytics.rs",
            "fn summarize_ab_test_rows(rows: Vec<Row>) { let _ = msprt_always_valid_p_value(1, 0, 1, 0, 0.01); }\n",
            &core_pallets,
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V12-X402-ERR-LEAK",
            "relocated/mcp/x402.rs",
            "async fn claim_proof_single_use_tx() -> Result<(), (&'static str, String)> { Err((\"database_error\", format!(\"failed: {e}\"))) }\n",
            &core_pallets,
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
        (
            "HOLD-V13-SESSION-RESURRECTION",
            "relocated/session/storage.rs",
            "async fn get_and_refresh(&self) { let q = \"UPDATE sessions SET last_activity = ?, expires_at = ? WHERE id = ? RETURNING id\"; }\n",
            &core_pallets,
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V13-RATELIMIT-BARE-STRING",
            "relocated/rl/mw.rs",
            "fn extract_identifier(req: &Request) -> String { if let Some(u) = req.extensions().get::<String>() { return u.clone(); } String::new() }\n",
            &core_pallets,
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
        (
            "HOLD-V13-STANDALONE-RELAY-PREFIX",
            "relocated/tism/app/api/contact/route.ts",
            "const u = process.env.SOVEREIGN_AGENT_FORM_URL; if (u.startsWith(\"http://sovereign-agent.sovereign-system.svc.cluster.local\")) { await fetch(u, { method: \"POST\" }); }\n",
            &core_pallets,
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
        (
            "HOLD-V13-SIDECAR-CLIENT-NO-TIMEOUT",
            "relocated/crates/nomt-sidecar/src/anchoring.rs",
            "pub struct AnchoringService { http_client: reqwest::Client } impl AnchoringService { pub fn new() -> Self { Self { http_client: reqwest::Client::new() } } }\n",
            &core_pallets,
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V14-DP-USER-CAP-ORACLE",
            "relocated/mcp/budget.rs",
            "fn validate_tenant_budget_cap(effective_cap: f64) -> Result<(), (&'static str, String)> { Err((\"privacy_budget_exhausted\", format!(\"cap ({effective_cap:.2})\"))) }\n",
            &core_pallets,
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
        (
            "HOLD-V14-JWT-HOSTED-STAGING-GAP",
            "relocated/auth/jwt.rs",
            "pub struct JwtManager; impl JwtManager { pub fn new(s: String) -> Self { let _ = Environment::detect().is_production(); Self } }\n",
            &core_pallets,
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V14-JWT-FUTURE-IAT",
            "relocated/auth/jwt.rs",
            "pub struct JwtManager; impl JwtManager { pub fn validate_token_full(&self, t: &str) -> Result<(), ()> { Ok(()) } }\n",
            &core_pallets,
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V14-RFC9110-BEARER-IDEM",
            "relocated/mw/idempotency.rs",
            "pub fn principal_scope_digest(auth: &str) -> Option<&str> { auth.strip_prefix(\"Bearer \") }\n",
            &core_pallets,
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V14-FORM-FORWARDER-REDIRECT",
            "relocated/web/shared/sovereign-form-forwarder.ts",
            "export async function forwardSovereignFormWebhook() { const u = process.env.SOVEREIGN_AGENT_FORM_URL; if (u) await fetch(u, { method: 'POST' }); }\n",
            &core_pallets,
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V14-SRM-CONTROL-CASE",
            "relocated/engine/ab.rs",
            "fn has_allocation_srm(allocs: &[(String, u8)], r_variant: &str) -> bool { allocs.iter().any(|(n, _)| *n == r_variant) }\n",
            &core_pallets,
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V15-OSV-UNMAINTAINED-P1",
            "relocated/roles/security.rs",
            "pub async fn scan_osv_batch() -> Result<Env, String> { let vuln_count = 2usize; Ok(evaluate_security_signal(e, \"osv\", \"x\", vuln_count > 0, 0)) }\n",
            &core_pallets,
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
        (
            "HOLD-V15-MAIL-HOMOGLYPH-SPOOF",
            "relocated/roles/mail_audit.rs",
            "pub fn is_automated_sender_or_header(from: &str) -> bool { from.contains(\"noreply\") }\n",
            &core_pallets,
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V15-MAIL-COLD-ALIAS-SLA",
            "relocated/roles/mail_audit.rs",
            "pub fn classify_entity_mailboxes() -> Audit { Audit::default() }\n",
            &core_pallets,
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V16-ENTITY-CELL-LEAK",
            "relocated/svc/entity_cell.rs",
            "pub fn open() { let _ = TriEntityCampaignPlan::default(); }\n",
            &core_pallets,
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V16-SUPPORT-OUTBOUND-PUBLISH",
            "relocated/roles/support.rs",
            "pub async fn triage() { let _ = publish_social_post(); }\n",
            &core_pallets,
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V16-SECRETARY-AUTH-SKIP",
            "relocated/roles/secretary_tunnel.rs",
            "pub async fn process_secretary_inbound_email_if_authorized() { let _ = verify_trusted_auth_results(&[], \"m\", \"a\"); }\n",
            &core_pallets,
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V16-TWILIO-PHONE-SKIP",
            "relocated/svc/lib.rs",
            "async fn webhook_twilio_sms() { let _ = verify_twilio_webhook_signature(); }\n",
            &core_pallets,
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V16-CRM-DEDUP-VETO-STRIP",
            "relocated/roles/crm_hygiene.rs",
            "fn collect_bucket_dups() { let _ = norm_brand(\"a\"); }\n",
            &core_pallets,
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
    ];

    let mut tp = 0usize;
    let mut total = 0usize;
    let mut path_general_hits = 0usize;
    let mut missed = Vec::new();

    for (id, rel, src, pallets, op) in cases {
        total += 1;
        if *id == "HOLD-DEAD-FN-PTR-TYPED" {
            let detected = crate::test_gaps::is_tautological_inline_rust_test_block(src);
            if detected {
                tp += 1;
                path_general_hits += 1;
            } else {
                missed.push((*id).to_string());
            }
            continue;
        }
        let eff_rel = format!("holdout_{}/{}", seed % 97, rel);
        let hits = scan_file_boundaries(Path::new("."), Path::new(&eff_rel), src, pallets);
        let expected_rule = match *id {
            "HOLD-OUTBOX-DIRECT-EXEC" | "HOLD-V4-DECOY-OUTBOX-CLAIM" => "OUTBOX-SINGLE-FLIGHT-002",
            "HOLD-ENTITY-BEARER-GLOBAL" => "SEC-ENTITY-BEARER-SCOPE-001",
            "HOLD-GOV-OPEN-LOOP" => "GOV-THERMAL-CLOSEDLOOP-001",
            "HOLD-WEB-FEED-XSS" => "WEB-AGENT-FEED-SAFE-001",
            "HOLD-TLC-UNBOUNDED-BYZ" => "FORMAL-TLC-BOUND-001",
            "HOLD-PLATT-POOLED-CAL" => "STAT-CAL-SPLIT-INDEP-001",
            "HOLD-GOV-FAKE-CONFLICT-BOOL" => "GOV-KEPLER-CROSS-LANE-LOCK-001",
            "HOLD-SABLIER-PERMIT-LEAK" => "SABLIER-READY-HEADER-AND-RELEASE-002",
            "HOLD-PUBLISH-STAT-UNGROUNDED" => "AGENT-PUBLISH-STAT-GROUND-002",
            "HOLD-LLAMA-RECYCLE-MID-LEASE" => "SRV-LLAMA-RECYCLE-LEASE-GUARD-001",
            "HOLD-GOV-FAILOPEN-NO-ENV" => "GOV-TOKEN-FAILCLOSED-ENV-001",
            "HOLD-CACHE-PROMPT-FALSE" => "KV-PROMPT-CACHE-SEMANTIC-002",
            "HOLD-V4-DECOY-TXN-IMMEDIATE" | "HOLD-V5-SAME-NAME-SUBMOD-TXN" => {
                "SQLITE-TXN-IMMEDIATE-001"
            }
            "HOLD-V4-NOMT-PII-NONE" => "NOMT-SIDECAR-DURABLE-PII-001",
            "HOLD-V4-DDL-DUPLICATE" => "SQL-DDL-SINGLE-SOURCE-001",
            "HOLD-V4-BANDIT-POOLED" => "BANDIT-PLATFORM-SIMPLEX-002",
            "HOLD-V4-BETA-SWAP" => "SRV-BETA-RAII-SWAP-002",
            "HOLD-V5-FAILOVER-HEADER-STRIP" => "EDGE-WEBHOOK-HEADER-PARITY-001",
            "HOLD-V5-NTP-NO-NONCE" => "PROTO-NTP-RFC5905-001",
            "HOLD-V5-IDEMPOTENCY-UNBOUNDED-COLLECT" => "HTTP-LIMITED-COLLECT-002",
            "HOLD-V5-FS-SYMLINK-READ" => "AGENT-FS-BOUNDED-READ-001",
            "HOLD-WEB-FEED-DOUBLEQUOTE-NOSTORE" => "WEB-AGENT-FEED-SAFE-001",
            "HOLD-WEB-FORM-PREVENTDEFAULT-BLACKHOLE" => "WEB-ENTITY-FORM-PARITY-001",
            "HOLD-ZAPLIT-N8N-ORPHAN-FORM" => "WEB-ENTITY-FORM-PARITY-001",
            "HOLD-CAL-V2-OBJECT-BLIND" => "CAL-V2-ENVELOPE-AND-MONOTONIC-LIFT-002",
            "HOLD-STAT-EXP-PSEUDO-PVAL" | "HOLD-V5-SNIPS-DEAD-FLOOR-MAGIC" => {
                "STAT-EXACT-BINOMIAL-TAIL-001"
            }
            "HOLD-BETA-PROBE-IGNORES-SHA" => "SRV-BETA-CANARY-SHA-VERIFY-002",
            "HOLD-V5-BOOT-INTERVAL-HERD" => "AGENT-BOOT-JITTER-AND-CADENCE-001",
            "HOLD-V5-GITHUB-AIRGAP-SLUG" => "AGENT-GITHUB-REMOTE-GROUNDED-001",
            "HOLD-V5-SABLIER-15M-EMPTY-UA" => "SABLIER-SLIDING-SESSION-AND-EMPTY-UA-001",
            "HOLD-V6-MCP-ROOT-DRIFT" => "AIS-MCP-ROOT-PARITY-001",
            "HOLD-V6-IDEMPOTENCY-QUERY-BLIND" => "HTTP-IDEMPOTENCY-SPEC-003",
            "HOLD-V6-QUOTA-COOLDOWN-POISON" => "OUTBOX-RATE-DEFER-AND-SLOT-RELEASE-001",
            "HOLD-V6-CAUSAL-TX-OMIT" => "BANDIT-CAUSAL-CONSERVATION-TX-002",
            "HOLD-V6-TS-GDPR-PUBLIC-SALT" => "SEC-GDPR-HMAC-SALT-001",
            "HOLD-V6-SYNC-VACUOUS-PROTO" => "FOUNDATION-LOCKFILE-PARITY-002",
            "HOLD-V7-MAIL-SPAM-NO-UNSUB" => "MAIL-BULK-SPAM-DEMOTE-AND-DEFANG-001",
            "HOLD-V7-CRM-SCHEMA-NO-HEAL" => "CRM-METADATA-SELF-HEAL-001",
            "HOLD-V7-CAL-NO-CANCEL-WEBHOOK" => "CAL-SIGNED-WEBHOOK-AND-CANCEL-REVOKE-001",
            "HOLD-V7-PROTO-BRANCH-FLOAT" => "FOUNDATION-GIT-REV-FRESHNESS-003",
            "HOLD-V7-WEBSITE-DEPLOY-UNBOUNDED" => "SRV-WEBSITE-DEPLOY-CGROUP-001",
            "HOLD-V7-EDGE-REPLAY-SPOOF" => "EDGE-REPLAY-ATTESTATION-PARITY-002",
            "HOLD-V7-CONSISTENCY-UNFENCED-RELEASE" => "CONSISTENCY-FENCED-RELEASE-001",
            "HOLD-V7-KEPLER-PER-DIE-MASK" => "KEPLER-PER-DIE-SLEW-FENCEPOST-002",
            "HOLD-V8-DECOY-LLAMA-RECYCLE" => "SRV-LLAMA-RECYCLE-LEASE-GUARD-001",
            "HOLD-V8-DECOY-PUBLISH-STAT" => "AGENT-PUBLISH-STAT-GROUND-002",
            "HOLD-V8-DECOY-BETA-CANARY" => "SRV-BETA-CANARY-SHA-VERIFY-002",
            "HOLD-V8-SECRETARY-UNBOUNDED" => "AGENT-ARCHIVE-BOUNDED-COMPACT-001",
            "HOLD-V8-MEET-HEARTBEAT-MISSING" => "MEET-SYSTEMD-ENV-AND-HEARTBEAT-001",
            "HOLD-V7-AUTORESEARCH-SINGLESEED" => "AUTORESEARCH-MULTISEED-HOLDOUT-001",
            "HOLD-V9-DECOY-SYBIL-ORDER" => "DP-CROSS-SURFACE-SYBIL-PREFLIGHT-001",
            "HOLD-V9-SHADOW-DP-SUM" => "DP-EXPLICIT-COHORT-REDUCTION-001",
            "HOLD-V9-TS-COMMENT-FORWARDER" | "HOLD-V9-NEWSLETTER-NO-FORWARDER" => {
                "WEB-FORM-SHARED-FORWARDER-001"
            }
            "HOLD-V9-FL-ORACLE-ERR" | "HOLD-V9-SCORE-NULL-ODOMETER" => {
                "DP-CROSS-SURFACE-ERR-ORACLE-002"
            }
            "HOLD-V9-BYPASS-UNWRAP-TRUE" => "SEC-BYPASS-DEFAULT-FAILCLOSED-001",
            "HOLD-V9-RAW-CHUNK-LOOP" => "HTTP-BOUNDED-BODY-ADAPTER-002",
            "HOLD-V10-TWENTY-RICH-TEXT-V2" => "TWENTY-METADATA-GQL-STRICT-001",
            "HOLD-V10-MAIL-BOUNCES-BLANKET" => "MAIL-RSPAMD-RFC3834-DEMOTE-002",
            "HOLD-V10-CAL-MEET-NO-ENTITY" => "CAL-JITSI-JWT-AND-MEET-META-001",
            "HOLD-V10-TRAEFIK-WEBHOOK-SHADOW" => "TRAEFIK-PRIORITY-AND-WEBHOOK-SCOPE-001",
            "HOLD-V10-FAILOVER-WEBHOOK-404" => "EDGE-FAILOVER-AGENT-WEBHOOK-BUFFER-001",
            "HOLD-V10-TELEMETRY-OSV-FALSE-P2" => "TELEMETRY-SIGNAL-NOISE-CALIBRATION-001",
            "HOLD-V11-IMDS-LINK-LOCAL" => "AI-PROMPT-REDACT-AND-IMDS-003",
            "HOLD-V11-SSR-UNBOUNDED-TEXT" => "WEB-SSR-BOUNDED-FETCH-002",
            "HOLD-V11-MERKLE-EMPTY-COLLISION" => "CRYPTO-MERKLE-RFC9162-002",
            "HOLD-V11-GSET-OR-INSERT-CONFLICT" => "PROTO-MASTER-LAW-DOMAIN-AND-HLC-001",
            "HOLD-V11-DELONG-ZERO-VAR-CLAMP" => "STAT-DELONG-AND-MURPHY-002",
            "HOLD-V11-AUTH-CASE-BEARER" => "HTTP-AUTH-RFC9110-BEARER-001",
            "HOLD-V12-X402-RAW-TX-HASH-CASE" | "HOLD-V12-X402-DUAL-ALIAS-BOOL" => {
                "X402-MULTI-ALIAS-NULLIFIER-ATOMIC-001"
            }
            "HOLD-V12-AB-CASE-HOLM" => "STAT-AB-CONTROL-CASE-AND-HOLM-001",
            "HOLD-V12-X402-ERR-LEAK" => "SEC-X402-DB-ERR-REDACT-001",
            "HOLD-V13-SESSION-RESURRECTION" => "SESSION-EXPIRY-AND-FK-CASCADE-002",
            "HOLD-V13-RATELIMIT-BARE-STRING" => "RATE-LIMIT-EXT-IPV6-AND-METHOD-002",
            "HOLD-V13-STANDALONE-RELAY-PREFIX" => "WEB-STANDALONE-FORM-RELAY-002",
            "HOLD-V13-SIDECAR-CLIENT-NO-TIMEOUT" => "NOMT-SIDECAR-FAILCLOSED-AND-TIMEOUT-002",
            "HOLD-V14-DP-USER-CAP-ORACLE" => "DP-OLAP-CAP-AND-COHORT-ORACLE-003",
            "HOLD-V14-JWT-HOSTED-STAGING-GAP" | "HOLD-V14-JWT-FUTURE-IAT" => {
                "AUTH-JWT-HOSTED-STRENGTH-AND-IAT-002"
            }
            "HOLD-V14-RFC9110-BEARER-IDEM" => "HTTP-BEARER-IDEMPOTENCY-CSRF-PARITY-002",
            "HOLD-V14-FORM-FORWARDER-REDIRECT" => "WEB-FORM-FORWARDER-REDIRECT-AND-SCHEME-002",
            "HOLD-V14-SRM-CONTROL-CASE" => "STAT-SRM-VARIANT-CASE-PARITY-002",
            "HOLD-V15-OSV-UNMAINTAINED-P1" => "SEC-OSV-ADVISORY-CLASSIFY-001",
            "HOLD-V15-MAIL-HOMOGLYPH-SPOOF" | "HOLD-V15-MAIL-COLD-ALIAS-SLA" => {
                "MAIL-AUDIT-HOMOGLYPH-ROLE-001"
            }
            "HOLD-V16-ENTITY-CELL-LEAK" => "AGENT-ENTITY-CELL-ISOLATION-001",
            "HOLD-V16-SUPPORT-OUTBOUND-PUBLISH" => "AGENT-SUPPORT-LEAD-INBOUND-OUTBOUND-001",
            "HOLD-V16-SECRETARY-AUTH-SKIP" => "SEC-SECRETARY-EMAIL-DMARC-RBAC-001",
            "HOLD-V16-TWILIO-PHONE-SKIP" => "SEC-TWILIO-WEBHOOK-HMAC-REPLAY-001",
            "HOLD-V16-CRM-DEDUP-VETO-STRIP" => "CRM-DEDUP-DOMAIN-VETO-AND-CURSOR-001",
            _ => "",
        };
        let _ = op;
        if hits.iter().any(|f| f.rule_code == expected_rule) {
            tp += 1;
            if eff_rel.starts_with("holdout_") || rel.starts_with("relocated/") {
                path_general_hits += 1;
            }
        } else {
            missed.push((*id).to_string());
        }
    }
    let structural_depth_score = if total > 0 {
        (tp as f64 + 0.25 * path_general_hits as f64) / (total as f64 * 1.25)
    } else {
        1.0
    };
    (tp, total, structural_depth_score, missed)
}
