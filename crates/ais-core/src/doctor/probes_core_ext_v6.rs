use super::DiagnosticTroubleCode;
use crate::pallets::PalletKind;
use crate::reconciler::{classify_rule_tier, RulePriorityTier};
use std::collections::BTreeSet;
use std::path::Path;

fn probe_catches(
    rel_path: &str,
    snippet: &str,
    pallets: &BTreeSet<PalletKind>,
    expected_rule: &str,
) -> bool {
    crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new(rel_path),
        snippet,
        pallets,
    )
    .iter()
    .any(|f| f.rule_code == expected_rule)
}

pub(crate) fn check_dtc_146_v69_crm_queue_meet_iso_psl_cloudrun_and_polyglot_sql(
) -> DiagnosticTroubleCode {
    let core_pallets = BTreeSet::from([PalletKind::Core]);
    let pass = probe_catches(
        "crates/agent-roles/src/secretary_crm.rs",
        "pub async fn flush_staged_crm_activities() { for link in pending { continue; } }\n",
        &core_pallets,
        "CRM-ACTIVITY-QUEUE-NON-STARVATION-001",
    ) && probe_catches(
        "crates/agent-roles/src/meet_jitsi.rs",
        "pub fn write_meet_booking_metadata() { let _ = fs::write(&dest, \"{}\"); }\npub async fn handle_cal_booking_meet_event() { let _ = std::env::var(\"JITSI_BASE_URL\"); }\n",
        &core_pallets,
        "MEET-ENTITY-ISOLATION-AND-ROOM-GUARD-001",
    ) && probe_catches(
        "crates/agent-roles/src/mail_audit.rs",
        "fn org_domain(d: &str) -> String { format!(\"{}.{}\", parts[parts.len()-2], parts[parts.len()-1]) }\n",
        &core_pallets,
        "MAIL-RFC7489-PUBLIC-SUFFIX-ALIGN-001",
    ) && probe_catches(
        "zaplit-com/Dockerfile",
        "RUN corepack prepare pnpm@10.32.1 --activate\nRUN pnpm install --frozen-lockfile --config.strict-dep-builds=false\n",
        &core_pallets,
        "CLOUDRUN-PNPM11-AND-ENV-PRESERVE-001",
    ) && probe_catches(
        "crates/ais-core/src/coverage_bleed.rs",
        "pub fn scan_schema_query_column_bijection() { if is_bleed_skipped_path(rel, &[\"rs\"], &[]) {} }\n",
        &core_pallets,
        "AIS-SQL-BIJECTION-POLYGLOT-TS-JS-001",
    ) && [
        "CRM-ACTIVITY-QUEUE-NON-STARVATION-001",
        "MEET-ENTITY-ISOLATION-AND-ROOM-GUARD-001",
        "MAIL-RFC7489-PUBLIC-SUFFIX-ALIGN-001",
        "CLOUDRUN-PNPM11-AND-ENV-PRESERVE-001",
        "AIS-SQL-BIJECTION-POLYGLOT-TS-JS-001",
    ]
    .into_iter()
    .all(|r| classify_rule_tier(r) == RulePriorityTier::SecurityAndPrivacy);

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-146",
        "AIS v6.9 CRM Queue Non-Starvation, Meet Entity Isolation, RFC 7489 PSL, Cloud Run pnpm@11 & Polyglot TS/JS SQL Bijection Watchman",
        "Asserts all 5 Round-69 rules and reconciler tier classifications",
        pass,
        "AIS v6.9 CRM non-starvation, Meet entity isolation, RFC 7489 PSL, Cloud Run pnpm@11 & polyglot TS/JS SQL bijection verified",
        "One or more AIS v6.9 watchmen failed",
    )
}

pub(crate) fn check_dtc_147_v71_sim_gina_twenty_layout_dashboards_and_cold_satellites(
) -> DiagnosticTroubleCode {
    let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
    let pass = probe_catches(
        "crates/agent-core/src/verifier.rs",
        "fn verify_nonprofit_cta_firewall(d: &DraftVerificationInput) { let _ = d.entity; }\n",
        &ag_pallets,
        "SIM-CATALOG-NO-STUBS-AND-GINA-SCOPE-001",
    ) && probe_catches(
        "crates/agent-roles/src/twenty_layout.rs",
        "async fn ensure_record_page_rich_text_editor() { let _ = 1; }\n",
        &ag_pallets,
        "TWENTY-ENUM-AND-RECORD-EDITOR-BIJECTION-001",
    ) && probe_catches(
        "crates/agent-roles/src/twenty_dashboards.rs",
        "pub async fn reconcile_agent_dashboards() { let _ = \"createPageLayout(\"; }\n",
        &ag_pallets,
        "TWENTY-SIDEBAR-AND-DASHBOARD-HOOK-PARITY-001",
    ) && probe_catches(
        "crates/agent-roles/src/secretary_crm.rs",
        "pub fn stage_report_envelope_for_crm() { let dedup_raw = format!(\"{}\", env.evidence_hash); let report_key = dedup_raw; }\n",
        &ag_pallets,
        "CRM-REPORT-DAILY-UPSERT-NO-SPAM-001",
    ) && probe_catches(
        "crates/agent-service/src/scheduler.rs",
        "async fn heal_twenty_crm_cell() { let _ = 1; }\n",
        &ag_pallets,
        "COLD-SATELLITE-HYGIENE-PARITY-001",
    ) && classify_rule_tier("SIM-CATALOG-NO-STUBS-AND-GINA-SCOPE-001")
        == RulePriorityTier::DataIntegrityAndDDIA
        && classify_rule_tier("TWENTY-ENUM-AND-RECORD-EDITOR-BIJECTION-001")
            == RulePriorityTier::SecurityAndPrivacy
        && classify_rule_tier("TWENTY-SIDEBAR-AND-DASHBOARD-HOOK-PARITY-001")
            == RulePriorityTier::SecurityAndPrivacy
        && classify_rule_tier("CRM-REPORT-DAILY-UPSERT-NO-SPAM-001")
            == RulePriorityTier::DataIntegrityAndDDIA
        && classify_rule_tier("COLD-SATELLITE-HYGIENE-PARITY-001")
            == RulePriorityTier::DataIntegrityAndDDIA;

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-147",
        "AIS v7.1 Simulation Catalog, GINA Scope, Twenty Layout/Dashboards, Daily Report Upsert & Cold Satellite Hygiene Watchman",
        "Asserts all 5 Round-71 rules and reconciler tier classifications",
        pass,
        "AIS v7.1 Simulation catalog, GINA firewall, Twenty layout/dashboards, report upsert & cold-satellite hygiene verified",
        "One or more AIS v7.1 watchmen failed",
    )
}

pub(crate) fn check_dtc_148_v74_twenty_webhook_probe_bijection_mail_phish_eod_keyring_and_vitals(
) -> DiagnosticTroubleCode {
    let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
    let pass = probe_catches(
        "crates/agent-roles/src/crm_hygiene.rs",
        "pub async fn ensure_twenty_webhook_registered() { let q = \"{ webhooks(paging: { first: 50 }) { edges { node { id } } } }\"; }\n",
        &ag_pallets,
        "TWENTY-WEBHOOK-METADATA-FLAT-QUERY-001",
    ) && probe_catches(
        "crates/agent-roles/src/secretary_crm.rs",
        "pub fn stage_report_envelope_for_crm() { let dedup_raw = \"x\"; let task_raw = format!(\"{}\", env.evidence_hash); }\n",
        &ag_pallets,
        "CRM-REPORT-AND-TASK-PROBE-BIJECTION-001",
    ) && probe_catches(
        "crates/agent-roles/src/mail_audit.rs",
        "pub fn classify_entity_mailboxes() -> EntityEodMailAudit { todo!() }\n",
        &ag_pallets,
        "MAIL-PHISHING-SIEVE-NO-P1-AMPLIFY-001",
    ) && probe_catches(
        "crates/agent-service/src/scheduler.rs",
        "fn emit_eod_rollups() { static LAST: AtomicU64 = AtomicU64::new(0); }\n",
        &ag_pallets,
        "EOD-ROLLUP-PER-ENTITY-WATERMARK-001",
    ) && probe_catches(
        "crates/agent-service/src/scheduler.rs",
        "async fn build_entity_dashboard_snapshot() { let _ = cell.keyring.secret(\"STRIPE_SECRET_KEY\"); }\n",
        &ag_pallets,
        "KEYRING-SLOT-CALLER-BIJECTION-001",
    ) && probe_catches(
        "crates/agent-mcp/src/crm_analytics.rs",
        "pub async fn fetch_pagespeed_insights() { let _ = v[\"lighthouseResult\"][\"categories\"]; }\n",
        &ag_pallets,
        "RESEARCH-SIGNAL-AND-WEB-VITALS-SINK-PARITY-001",
    ) && probe_catches(
        "crates/agent-service/src/entity_cell.rs",
        "fn spawn_cold_role_sweeps_loop() { let _ = run_lead_cursor_and_outbound_sweep(); }\n",
        &ag_pallets,
        "COLD-SATELLITE-SINGLE-SWEEP-001",
    ) && [
        "TWENTY-WEBHOOK-METADATA-FLAT-QUERY-001",
        "CRM-REPORT-AND-TASK-PROBE-BIJECTION-001",
        "MAIL-PHISHING-SIEVE-NO-P1-AMPLIFY-001",
        "EOD-ROLLUP-PER-ENTITY-WATERMARK-001",
        "KEYRING-SLOT-CALLER-BIJECTION-001",
        "RESEARCH-SIGNAL-AND-WEB-VITALS-SINK-PARITY-001",
        "COLD-SATELLITE-SINGLE-SWEEP-001",
    ]
    .into_iter()
    .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience);

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-148",
        "AIS v7.4 Flat Twenty Webhooks, Probe-Slug Task Bijection, Mail Phish Sieve, Per-Entity EOD Watermark, Keyring Bijection & WebVitals/Signals Sink Watchman",
        "Asserts all 7 Round-74 rules and reconciler tier classifications",
        pass,
        "AIS v7.4 Twenty webhook/probe bijection, mail phishing sieve, per-entity EOD, keyring bijection & vitals/signals sinks verified",
        "One or more AIS v7.4 watchmen failed",
    )
}

pub(crate) fn check_dtc_149_v73_api_pool_fl_strict_gql_ast_web_stream_and_polyglot_tsc(
) -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let pass = probe_catches(
        "apps/product/api/src/routes/data_connect.rs",
        "pub async fn h(s: &AppState) { let _ = shared_wiring::connect_hardened(&s.shared_db).await; }\n",
        &fc_pallets,
        "API-ROUTES-SHARED-DB-POOL-ONLY-001",
    ) && probe_catches(
        "crates/fl/store/src/lib.rs",
        "impl FlStore { pub async fn connect(conn: Connection) -> Result<Self> { Ok(Self { conn }) } }\n",
        &fc_pallets,
        "FL-STORE-PRAGMA-STRICT-AND-WAL-GUARD-001",
    ) && probe_catches(
        "apps/service/crm/src/logic-functions/src/logic-functions/twenty-graphql.logic-function.ts",
        "const BLOCKED_GRAPHQL_IDENTIFIERS = new Set(['mutation']); export function isReadOnlyGraphqlQuery(q: string) { return !q.includes('mutation'); }\n",
        &fc_pallets,
        "CRM-GRAPHQL-AST-ALLOWLIST-AND-DEPTH-001",
    ) && probe_catches(
        "apps/product/website/shared/lib/logo-proxy.ts",
        "export async function handleLogoProxyRequest() { return response.arrayBuffer(); }\n",
        &fc_pallets,
        "WEB-API-STREAM-BOUND-AND-UPSTREAM-REDIRECT-001",
    ) && probe_catches(
        ".clippy.toml",
        "disallowed-methods = [\n  { path = \"reqwest::Client::default\" }\n]\n",
        &fc_pallets,
        "BUILD-POLYGLOT-TSC-AND-REQWEST-GATE-001",
    ) && [
        "API-ROUTES-SHARED-DB-POOL-ONLY-001",
        "FL-STORE-PRAGMA-STRICT-AND-WAL-GUARD-001",
        "CRM-GRAPHQL-AST-ALLOWLIST-AND-DEPTH-001",
        "WEB-API-STREAM-BOUND-AND-UPSTREAM-REDIRECT-001",
        "BUILD-POLYGLOT-TSC-AND-REQWEST-GATE-001",
    ]
    .into_iter()
    .all(|r| classify_rule_tier(r) == RulePriorityTier::SecurityAndPrivacy);

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-149",
        "AIS v7.3 API Pool Closure, FlStore PRAGMA/STRICT, GraphQL AST Allowlist, Web Stream Bounds & Polyglot Build Gates Watchman",
        "Asserts all 5 Round-73 rules and reconciler tier classifications",
        pass,
        "AIS v7.3 API pool, FlStore PRAGMA/STRICT, GraphQL AST allowlist, web stream/redirect & polyglot tsc/clippy watchmen verified",
        "One or more AIS v7.3 watchmen failed",
    )
}

pub(crate) fn check_dtc_150_v76_wave2_support_mail_billing_webhook_cvss4_and_social_gov(
) -> DiagnosticTroubleCode {
    let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
    let pass = probe_catches(
        "crates/agent-roles/src/support.rs",
        "pub async fn enrich_eod_audit_with_ai_and_crm() { let _ = client.post(\"/rest/notes\"); }\n",
        &ag_pallets,
        "SUPPORT-NO-ORPHAN-EOD-NOTES-001",
    ) && probe_catches(
        "crates/agent-roles/src/mail_audit.rs",
        "pub fn classify_entity_mailboxes() -> EntityEodMailAudit { todo!() }\n",
        &ag_pallets,
        "MAIL-RFC5322-FAKE-REPLY-AND-SEC-TRASH-001",
    ) && probe_catches(
        "crates/agent-roles/src/secretary_imap.rs",
        "fn should_trash_secretary_garbage(msg: &ImapMsg) -> bool { false }\n",
        &ag_pallets,
        "MAIL-RFC5322-FAKE-REPLY-AND-SEC-TRASH-001",
    ) && probe_catches(
        "crates/agent-roles/src/billing.rs",
        "pub async fn run_entity_billing_sweep() { let _ = fetch_pending_documenso_docs().await; }\n",
        &ag_pallets,
        "BILLING-NO-DUPLICATE-DOCUMENSO-WAKE-001",
    ) && probe_catches(
        "crates/agent-roles/src/crm_hygiene.rs",
        "pub async fn ensure_twenty_webhook_registered() { let has_task_op = ops.iter().any(|o| o.as_str() == Some(\"*.*\")); if !has_task_op {} }\n",
        &ag_pallets,
        "TWENTY-WEBHOOK-NO-WILDCARD-ECHO-001",
    ) && probe_catches(
        "crates/agent-roles/src/security.rs",
        "fn classify_cvss_vector(vector: &str) { if vector.starts_with(\"CVSS:4.\") { let _ = 1; } }\n",
        &ag_pallets,
        "CVSS-V4-OFFICIAL-MACROVECTOR-AND-SBOM-BIJECTION-001",
    ) && probe_catches(
        "crates/socialmedia-agent/src/lib.rs",
        "impl SocialRateGovernor { pub fn try_acquire_slot(&self) -> Result<bool, String> { Ok(true) } }\n",
        &ag_pallets,
        "SOCIAL-GOV-COMMIT-AND-STALE-RESERVE-001",
    ) && probe_catches(
        "crates/agent-service/src/scheduler.rs",
        "pub async fn process_due_outbox_jobs_full() { let _ = cell.social_governor.try_acquire_slot(); }\n",
        &ag_pallets,
        "SOCIAL-GOV-COMMIT-AND-STALE-RESERVE-001",
    ) && [
        "SUPPORT-NO-ORPHAN-EOD-NOTES-001",
        "MAIL-RFC5322-FAKE-REPLY-AND-SEC-TRASH-001",
        "BILLING-NO-DUPLICATE-DOCUMENSO-WAKE-001",
        "TWENTY-WEBHOOK-NO-WILDCARD-ECHO-001",
        "CVSS-V4-OFFICIAL-MACROVECTOR-AND-SBOM-BIJECTION-001",
        "SOCIAL-GOV-COMMIT-AND-STALE-RESERVE-001",
    ]
    .into_iter()
    .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience);

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-150",
        "AIS v7.6 Wave-2 Support EOD Note Purge, RFC5322 Fake-Reply & Sec Trash, Billing Single-Poll, Narrow Twenty Webhook, Exact CVSS v4.0 & Social Slot Commit Watchman",
        "Asserts all 6 Round-76 rules and reconciler tier classifications",
        pass,
        "AIS v7.6 Wave-2 support/mail/billing/webhook/CVSSv4/social-governor watchmen verified",
        "One or more AIS v7.6 watchmen failed",
    )
}

pub(crate) fn check_dtc_151_v78_ood_sql_graphql_js_tenant_and_polyglot_gates(
) -> DiagnosticTroubleCode {
    let core_pallets = BTreeSet::from([PalletKind::Core]);
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let ood_rust_dp = ["apps/", "product/engine/src/repositories/unseen_dp.rs"].concat();
    let ood_gql = [
        "apps/",
        "service/crm/src/logic-functions/src/logic-functions/unseen-gql.ts",
    ]
    .concat();
    let ood_js = ["apps/", "product/app/static/js/unseen-prefs.js"].concat();
    let ood_pnpm = ["apps/", "product/website/pnpm-workspace.yaml"].concat();

    let pass = probe_catches(
        "crates/ais-core/src/boundary_rules/clean_separation_r78.rs",
        "fn check_bad(n: &str) -> bool { n.contains(\"holdout_leaked\") }\n",
        &core_pallets,
        "AIS-NO-HOLDOUT-TAG-IN-RULES-001",
    ) && probe_catches(
        &ood_rust_dp,
        "pub async fn batch_up(ids: &[String]) { let p = vec![\"(?, ?)\"; ids.len()].join(\", \"); let _ = p; }\n",
        &fc_pallets,
        "SQL-BULK-BIND-CHUNK-AND-DP-FINITE-CHECK-001",
    ) && probe_catches(
        &ood_rust_dp,
        "pub async fn init(c: &libsql::Connection) { let _ = c.execute(\"CREATE TABLE IF NOT EXISTS score_dp_ledger (user_id TEXT PRIMARY KEY) STRICT\", ()).await; }\n",
        &fc_pallets,
        "SQL-BULK-BIND-CHUNK-AND-DP-FINITE-CHECK-001",
    ) && probe_catches(
        &ood_gql,
        "export function isReadOnlyGraphqlQuery(q: string) { const ast = parse(q, { maxTokens: 500 }); return !!ast; }\n",
        &fc_pallets,
        "GRAPHQL-EXPANDED-FRAGMENT-AND-DIRECTIVE-GUARD-001",
    ) && probe_catches(
        &ood_js,
        "async function dismiss() { await window.FreshCreditDB.execute('UPDATE user_preferences SET onboarding_completed = 1'); }\n",
        &fc_pallets,
        "JS-SQL-MULTI-TENANT-UPDATE-WHERE-001",
    ) && probe_catches(
        &ood_pnpm,
        "onlyBuiltDependencies:\n  - esbuild\n",
        &fc_pallets,
        "POLYGLOT-TEST-GATE-PARITY-001",
    ) && [
        "AIS-NO-HOLDOUT-TAG-IN-RULES-001",
        "SQL-BULK-BIND-CHUNK-AND-DP-FINITE-CHECK-001",
        "GRAPHQL-EXPANDED-FRAGMENT-AND-DIRECTIVE-GUARD-001",
        "JS-SQL-MULTI-TENANT-UPDATE-WHERE-001",
        "POLYGLOT-TEST-GATE-PARITY-001",
    ]
    .into_iter()
    .all(|r| classify_rule_tier(r) == RulePriorityTier::SecurityAndPrivacy);

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-151",
        "AIS v7.8 Path-Blind OOD SQL Chunking/Finite DP Triggers, GraphQL Expanded DAG, Scoped Client SQL & Polyglot Test Gate Watchman",
        "Asserts all 5 Round-78 path-blind OOD rules and anti-leakage holdout rule check",
        pass,
        "AIS v7.8 anti-leakage, SQLite chunk/finite-DP triggers, GraphQL expanded DAG, scoped JS SQL & polyglot test gates verified",
        "One or more AIS v7.8 watchmen failed",
    )
}

pub(crate) fn check_dtc_152_v80_ai_gateway_draft_documenso_gpu_cursor_and_sablier(
) -> DiagnosticTroubleCode {
    let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
    let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let pass = probe_catches(
        "crates/agent-service/src/ai_gateway.rs",
        "fn verify_ai_bearer() -> bool { true }\npub async fn ai_models_list() {}\n",
        &ag_pallets,
        "AI-GATEWAY-PER-ENTITY-CONSTANT-TIME-AUTH-001",
    ) && probe_catches(
        "crates/agent-mcp/src/satellites.rs",
        "pub async fn create_documenso_draft_envelope() { let _ = \"/envelope/distribute\"; }\n",
        &ag_pallets,
        "DOCUMENSO-DRAFT-ONLY-NO-DISTRIBUTE-001",
    ) && probe_catches(
        "apps/service/crm/src/logic-functions/src/logic-functions/documenso-send.ts",
        "export async function run() { return fetch('/envelope/distribute'); }\n",
        &fc_pallets,
        "DOCUMENSO-DRAFT-ONLY-NO-DISTRIBUTE-001",
    ) && probe_catches(
        "crates/agent-core/src/inference.rs",
        "pub struct HeavyInferenceLease; impl HeavyInferenceLease { pub fn with_broker() { let _ = reqwest::Client::builder().build(); } }\n",
        &ag_pallets,
        "GPU1-P0-RESERVATION-AND-NO-STALE-KEEPALIVE-001",
    ) && probe_catches(
        "crates/agent-mcp/src/crm_analytics.rs",
        "pub async fn fetch_twenty_cursor_page() { let _ = \"&after=\"; }\n",
        &ag_pallets,
        "TWENTY-REST-STARTING-AFTER-AND-BANDIT-IDEMPOTENCY-001",
    ) && probe_catches(
        "crates/agent-mcp/src/satellites.rs",
        "pub async fn fetch_entity_resource_usage() { let _ = query_prom_scalar(c, p, \"up\").await; }\n",
        &ag_pallets,
        "PROMETHEUS-AND-GPU-LEDGER-ENTITY-FILTER-001",
    ) && probe_catches(
        "crates/shigaki-srv/src/gpu_governor.rs",
        "async fn handle_sablier_wake() { let _ = inner.current_thermal_mode(now); }\n",
        &srv_pallets,
        "SABLIER-CPU-WAKE-DECOUPLED-AND-TIMEOUT-001",
    ) && [
        "AI-GATEWAY-PER-ENTITY-CONSTANT-TIME-AUTH-001",
        "DOCUMENSO-DRAFT-ONLY-NO-DISTRIBUTE-001",
        "GPU1-P0-RESERVATION-AND-NO-STALE-KEEPALIVE-001",
        "TWENTY-REST-STARTING-AFTER-AND-BANDIT-IDEMPOTENCY-001",
        "PROMETHEUS-AND-GPU-LEDGER-ENTITY-FILTER-001",
        "SABLIER-CPU-WAKE-DECOUPLED-AND-TIMEOUT-001",
    ]
    .into_iter()
    .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience);

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-152",
        "AIS v8.0 Per-Entity AI Gateway, Draft-Only Documenso, GPU1 P0/Keepalive, Twenty REST starting_after, PromQL/Ledger Entity Filter & Decoupled Sablier Wake Watchman",
        "Asserts all 6 Round-80 rules and reconciler tier classifications",
        pass,
        "AIS v8.0 AI gateway auth, draft Documenso, GPU1 P0/keepalive, Twenty starting_after, PromQL/ledger filter & Sablier wake watchmen verified",
        "One or more AIS v8.0 watchmen failed",
    )
}

pub(crate) fn check_dtc_153_v81_plaid_token_mcp_origin_crm_and_web_pool() -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
    let ood_plaid = ["apps/", "product/adapters/src/plaid/unseen_storage.rs"].concat();
    let ood_mcp = ["apps/", "product/mcp/src/unseen_origin.rs"].concat();
    let ood_crm = [
        "apps/",
        "service/crm/src/logic-functions/src/logic-functions/unseen-proxy.ts",
    ]
    .concat();
    let ood_web = ["apps/", "product/app/src/services/unseen_db.rs"].concat();

    let pass = probe_catches(
        &ood_plaid,
        "impl PlaidClient { pub(crate) async fn store_access_token_in_database(&self) { let _ = \"INSERT INTO transactions_sync\"; } }\n",
        &fc_pallets,
        "PLAID-ENCRYPTED-TOKEN-REPO-AND-POOL-001",
    ) && probe_catches(
        &ood_mcp,
        "fn is_allowed_mcp_origin(origin: &str) -> bool { origin.starts_with(\"http://localhost:\") }\n",
        &ag_pallets,
        "MCP-ORIGIN-URL-AUTHORITY-AND-ENV-001",
    ) && probe_catches(
        &ood_crm,
        "const ALLOWED_GCP_ENDPOINTS = [/https:\\/\\/run\\.googleapis\\.com/]; export function isEndpointAllowed(e: string) { return e.includes('/projects/p'); }\n",
        &fc_pallets,
        "CRM-OUTBOUND-TENANT-HOGQL-AND-STREAM-CAP-001",
    ) && probe_catches(
        &ood_crm,
        "switch (query_type) { case 'HogQLQuery': queryPayload = { kind: 'HogQLQuery', query }; break; }\n",
        &fc_pallets,
        "CRM-OUTBOUND-TENANT-HOGQL-AND-STREAM-CAP-001",
    ) && probe_catches(
        &ood_crm,
        "export async function fetchWithRetry(url: string) { return fetch(url); }\n",
        &fc_pallets,
        "CRM-OUTBOUND-TENANT-HOGQL-AND-STREAM-CAP-001",
    ) && probe_catches(
        &ood_web,
        "pub struct UserDatabaseService { shared_db: Arc<Database> } impl UserDatabaseService { pub async fn connect_shared_hardened(&self) { let _ = shared_wiring::connect_hardened(&self.shared_db).await; } }\n",
        &fc_pallets,
        "WEB-USER-DB-SHARED-POOL-001",
    ) && [
        "PLAID-ENCRYPTED-TOKEN-REPO-AND-POOL-001",
        "MCP-ORIGIN-URL-AUTHORITY-AND-ENV-001",
        "CRM-OUTBOUND-TENANT-HOGQL-AND-STREAM-CAP-001",
        "WEB-USER-DB-SHARED-POOL-001",
    ]
    .into_iter()
    .all(|r| classify_rule_tier(r) == RulePriorityTier::SecurityAndPrivacy);

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-153",
        "AIS v8.1 Plaid Encrypted Token Repo, Strict MCP Origin, CRM Tenant/HogQL/Stream Caps & Web Shared Pool Watchman",
        "Asserts all 4 Round-81 path-blind rules and reconciler tier classifications",
        pass,
        "AIS v8.1 PlaidTokenRepo, MCP Url::parse + hosted guard, CRM tenant/HogQL/stream caps & web shared pool watchmen verified",
        "One or more AIS v8.1 watchmen failed",
    )
}

pub(crate) fn check_dtc_154_v83_k8s_label_apollo_twenty_unit_llama_slot_and_mail(
) -> DiagnosticTroubleCode {
    let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
    let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
    let pass = probe_catches(
        "infra/k8s/04-satellites.yaml",
        "metadata:\n  labels:\n    legal-entity: devon-shigaki-personal\n",
        &srv_pallets,
        "K8S-CANONICAL-ENTITY-LABEL-001",
    ) && probe_catches(
        "crates/agent-roles/src/crm_hygiene.rs",
        "async fn sync_apollo_saved_contacts_6h() { let _ = mcp.call_tool(r, \"crm.apollo_contacts_search\", &args).await; }\n",
        &ag_pallets,
        "APOLLO-CORPORATE-NAME-AND-CHANNEL-TAG-001",
    ) && probe_catches(
        "crates/agent-service/src/scheduler.rs",
        "async fn heal_twenty_crm_cell() { if let Ok(healed) = ensure_twenty_content_schema().await { obj_count = healed; } }\n",
        &ag_pallets,
        "TWENTY-SCHEMA-VERIFY-UNIT-PARITY-001",
    ) && probe_catches(
        "crates/agent-core/src/inference.rs",
        "pub struct HeavyInferenceLease; impl HeavyInferenceLease { pub async fn chat_json_schema_for(&self) { let p = json!({\"cache_prompt\": true}); } }\n",
        &ag_pallets,
        "LLAMA-BG-SLOT0-AND-TAIL-CAPSULE-001",
    ) && probe_catches(
        "crates/agent-service/src/lib.rs",
        "pub fn build_router() { let _ = Router::new().route(\"/v1/entities/:entity/ai/v1/chat/completions\", post(h)).layer(DefaultBodyLimit::max(MAX_WEBHOOK_BODY_BYTES)); }\n",
        &ag_pallets,
        "AI-GATEWAY-DEDICATED-BODY-LIMIT-001",
    ) && probe_catches(
        "crates/agent-roles/src/mail_audit.rs",
        "pub fn is_automated_sender_or_header() -> bool { spamd.contains(\"RBL_\") }\n",
        &ag_pallets,
        "MAIL-RSPAMD-FAKE-REPLY-AND-COLON-WS-001",
    ) && [
        "K8S-CANONICAL-ENTITY-LABEL-001",
        "APOLLO-CORPORATE-NAME-AND-CHANNEL-TAG-001",
        "TWENTY-SCHEMA-VERIFY-UNIT-PARITY-001",
        "LLAMA-BG-SLOT0-AND-TAIL-CAPSULE-001",
        "AI-GATEWAY-DEDICATED-BODY-LIMIT-001",
        "MAIL-RSPAMD-FAKE-REPLY-AND-COLON-WS-001",
    ]
    .into_iter()
    .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience);

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-154",
        "AIS v8.3 Canonical K8s Label, Apollo Prospect Gate, Twenty 15-Check Unit Parity, Llama Slot-0/Tail Capsule, AI Body Limit & Rspamd FAKE_REPLY Watchman",
        "Asserts all 6 Round-83 path-blind rules and reconciler tier classifications",
        pass,
        "AIS v8.3 K8s label, Apollo gate, Twenty schema unit/index dedup, llama slot-0/KV prefix, AI route limit & Rspamd mail watchmen verified",
        "One or more AIS v8.3 watchmen failed",
    )
}

pub(crate) fn check_dtc_155_v85_burst_model_p0_savepoint_and_no_xyz_in_com_crm(
) -> DiagnosticTroubleCode {
    let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
    let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
    let pass = probe_catches(
        "crates/agent-core/src/inference.rs",
        "pub struct HeavyInferenceLease; impl HeavyInferenceLease { pub async fn chat_raw_openai_for(&self, use_burst: bool) { let t = self.rent_with_retry().await; let _ = self.acquire_heavy_slot().await; } }\n",
        &ag_pallets,
        "BURST-ROUTER-MODEL-NAME-REQUIRED-001",
    ) && probe_catches(
        "crates/shigaki-srv/src/gpu_governor.rs",
        "fn try_rent_slot(&mut self) { if mode == GovernorMode::DrainAtSavepoint && (req.lane == SlotLane::HeavyExclusive || req.priority > 1) { return Err(x); } }\n",
        &srv_pallets,
        "GOVERNOR-P0-BURST-SAVEPOINT-EXEMPT-001",
    ) && probe_catches(
        "crates/agent-roles/src/research_cascade.rs",
        "pub async fn build_grounded_tri_entity_campaign_with_notes() { let _ = sim.cascade_scope != \"lab_and_nonprofit_only\"; let com_draft = None; }\n",
        &ag_pallets,
        "RESEARCH-CASCADE-TRI-ENTITY-GINA-PARITY-001",
    ) && probe_catches(
        "crates/agent-roles/src/research_cascade.rs",
        "fn entity_social_platforms(keyring: &SingleEntityKeyring) -> Vec<SocialPlatform> { if keyring.social_token(\"LINKEDIN\").is_some() { return vec![SocialPlatform::Linkedin]; } vec![] }\n",
        &ag_pallets,
        "RESEARCH-CASCADE-TRI-ENTITY-GINA-PARITY-001",
    ) && classify_rule_tier("BURST-ROUTER-MODEL-NAME-REQUIRED-001")
        == RulePriorityTier::PerformanceLatency
        && classify_rule_tier("GOVERNOR-P0-BURST-SAVEPOINT-EXEMPT-001")
            == RulePriorityTier::PerformanceLatency
        && classify_rule_tier("RESEARCH-CASCADE-TRI-ENTITY-GINA-PARITY-001")
            == RulePriorityTier::DataIntegrityAndDDIA;

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-155",
        "AIS v8.5 Burst Router Model Name, P0 Savepoint Burst Exemption & Tri-Entity .xyz/.org/.com Research Cascade + GINA Parity Watchman",
        "Asserts all 3 Round-85 path-blind rules and reconciler tier classifications",
        pass,
        "AIS v8.5 Burst router model-name requirement, P0 savepoint burst exemption & tri-entity GINA parity verified",
        "One or more AIS v8.5 watchmen failed",
    )
}

pub(crate) fn check_dtc_156_v86_sse_streaming_sablier_heavy_and_traefik_unbuffered(
) -> DiagnosticTroubleCode {
    let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
    let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
    let pass = probe_catches(
        "crates/shigaki-srv/src/gpu_governor.rs",
        "fn lane_active_count(&self, lane: SlotLane, now: u64) -> usize { if lane == SlotLane::HeavyExclusive && self.active_sablier.is_some() { 1 } else { 0 } }\n",
        &srv_pallets,
        "GOVERNOR-SABLIER-NO-HEAVY-LANE-SATURATION-001",
    ) && probe_catches(
        "infra/k8s/dynamic-k8s.yml",
        "  routers:\n    crm-https:\n      rule: \"Host(`crm.freshcredit.com`)\"\n      middlewares:\n        - \"edge-limits\"\n",
        &srv_pallets,
        "TRAEFIK-SSE-NO-OXY-RESPONSE-BUFFER-001",
    ) && probe_catches(
        "infra/k8s/08-ingress.yaml",
        "          args:\n            - \"--entrypoints.websecure.transport.respondingtimeouts.writetimeout=120s\"\n",
        &srv_pallets,
        "TRAEFIK-SSE-NO-OXY-RESPONSE-BUFFER-001",
    ) && probe_catches(
        "infra/cloudflare/failover-worker.js",
        "function resolveOriginTimeoutMs(m) { return 25000; } async function tryBareMetalPrimaryFetch() { return fetch(req); }\n",
        &srv_pallets,
        "EDGE-WORKER-SSE-STREAM-DEADLINE-001",
    ) && probe_catches(
        "crates/agent-service/src/ai_gateway.rs",
        "async fn build_entity_state_capsule() {} pub async fn ai_chat_completions() { if stream { return Ok(format_openai_sse(&c, &m)); } }\n",
        &ag_pallets,
        "AI-GATEWAY-LIVE-SSE-TOKEN-STREAM-001",
    ) && classify_rule_tier("GOVERNOR-SABLIER-NO-HEAVY-LANE-SATURATION-001")
        == RulePriorityTier::PerformanceLatency
        && classify_rule_tier("TRAEFIK-SSE-NO-OXY-RESPONSE-BUFFER-001")
            == RulePriorityTier::PerformanceLatency
        && classify_rule_tier("EDGE-WORKER-SSE-STREAM-DEADLINE-001")
            == RulePriorityTier::PerformanceLatency
        && classify_rule_tier("AI-GATEWAY-LIVE-SSE-TOKEN-STREAM-001")
            == RulePriorityTier::PerformanceLatency;

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-156",
        "AIS v8.6 Sablier Heavy-Lane Decoupling, Unbuffered Traefik/Edge SSE & Live AI Gateway Token Streaming Watchman",
        "Asserts all 4 Round-86 path-blind streaming & governor rules and reconciler tier classifications",
        pass,
        "AIS v8.6 Sablier HeavyExclusive isolation, Traefik/Cloudflare SSE unbuffered streaming & live AI gateway token streaming verified",
        "One or more AIS v8.6 watchmen failed",
    )
}

pub(crate) fn check_dtc_157_v87_zero_disallowed_pool_route_sync_mcp_ssrf_and_cf_safety(
) -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let pass = probe_catches(
        "apps/product/adapters/src/unseen_db.rs",
        "pub struct ConnectionPool { local_client: Arc<LocalClient> }\n",
        &fc_pallets,
        "ZERO-DISALLOWED-TYPES-AND-LEGACY-DB-POOL-001",
    ) && probe_catches(
        "apps/product/app/src/routes/unseen_route.rs",
        "pub async fn h(s: State<AppState>) { let _ = s.user_db_service.shared_db(); }\n",
        &fc_pallets,
        "WEB-ROUTES-NO-RAW-SHARED-DB-BYPASS-001",
    ) && probe_catches(
        "apps/product/app/static/js/unseen_opfs.js",
        "const tablesToSync = ['user_profile', 'transactions', 'transactions_sync'];\n",
        &fc_pallets,
        "PLAID-SYNC-SENTINEL-AND-NO-BROWSER-SYNC-001",
    ) && probe_catches(
        "apps/product/mcp/src/unseen_integrations.rs",
        "pub fn validate_byok_endpoint_url(u: &str) { let _ = u.strip_prefix(\"https://\"); }\n",
        &fc_pallets,
        "MCP-HOSTED-HOSTS-CORS-AND-URL-HOST-SSRF-001",
    ) && probe_catches(
        "apps/service/crm/cloud-functions/unseen_safety.js",
        "function resolvePinnedOriginUrl(b, p) { return b + p; } async function pinnedFetch(b, p) { return fetch(b + p); }\n",
        &fc_pallets,
        "CRM-HTTP-SAFETY-BOUNDARY-AND-STREAM-CAP-001",
    ) && [
        "ZERO-DISALLOWED-TYPES-AND-LEGACY-DB-POOL-001",
        "WEB-ROUTES-NO-RAW-SHARED-DB-BYPASS-001",
        "PLAID-SYNC-SENTINEL-AND-NO-BROWSER-SYNC-001",
        "MCP-HOSTED-HOSTS-CORS-AND-URL-HOST-SSRF-001",
        "CRM-HTTP-SAFETY-BOUNDARY-AND-STREAM-CAP-001",
    ]
    .into_iter()
    .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience);

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-157",
        "AIS v8.7 Zero Legacy Pool, Compiler-Scoped UserDB, Plaid Sync Sentinel, MCP Url::Host SSRF & CRM HTTP-Safety Watchman",
        "Asserts all 5 Round-87 path-blind hardening rules and SecurityAndPrivacy tier classifications",
        pass,
        "AIS v8.7 zero disallowed_types/ConnectionPool, route pool closure, Plaid sync sentinel, MCP Url::Host/CorsLayer & CRM http-safety verified",
        "One or more AIS v8.7 watchmen failed",
    )
}

pub(crate) fn check_dtc_158_v88_kv_stride_p0_preempt_cadvisor_and_cascade_lock(
) -> DiagnosticTroubleCode {
    let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
    let pass = probe_catches(
        "crates/agent-service/src/ai_gateway.rs",
        "pub async fn ai_chat_completions() {} async fn build_entity_state_capsule() { let _ = rep.entity_reports(entity); }\n",
        &ag_pallets,
        "KV-CACHE-STATIC-SYSTEM-AND-CHUNK-COMPACT-001",
    ) && probe_catches(
        "crates/agent-core/src/inference.rs",
        "pub struct HeavyInferenceLease; impl HeavyInferenceLease { pub fn compact_openai_messages_for_slot(m: &[Value], max_chars: usize) { let sys_cap = max_chars / 2; } pub async fn chat_json_schema_for(&self, use_burst: bool) { let u = if use_burst { 1 } else { 2 }; } }\n",
        &ag_pallets,
        "KV-CACHE-STATIC-SYSTEM-AND-CHUNK-COMPACT-001",
    ) && probe_catches(
        "crates/agent-core/src/inference.rs",
        "pub struct HeavyInferenceLease; impl HeavyInferenceLease { pub async fn chat_json_schema_for(&self, use_burst: bool) { let u = if use_burst { 1 } else { 2 }; } }\n",
        &ag_pallets,
        "BURST-P0-PREEMPTS-BACKGROUND-KV-SLOT-001",
    ) && probe_catches(
        "crates/agent-mcp/src/satellites.rs",
        "async fn query_prom_pod_rss_map() { let q = \"container!=\\\"\\\",namespace=\\\"n\\\"\"; }\n",
        &ag_pallets,
        "PROM-CADVISOR-POD-EMPTY-CONTAINER-LABEL-001",
    ) && probe_catches(
        "crates/agent-roles/src/research_cascade.rs",
        "pub async fn process_research_campaign_backlog_and_tasks() { let _ = load_research_simulation_catalog(); }\n",
        &ag_pallets,
        "RESEARCH-CASCADE-SINGLEFLIGHT-LOCK-001",
    ) && classify_rule_tier("KV-CACHE-STATIC-SYSTEM-AND-CHUNK-COMPACT-001")
        == RulePriorityTier::PerformanceLatency
        && classify_rule_tier("BURST-P0-PREEMPTS-BACKGROUND-KV-SLOT-001")
            == RulePriorityTier::PerformanceLatency
        && classify_rule_tier("PROM-CADVISOR-POD-EMPTY-CONTAINER-LABEL-001")
            == RulePriorityTier::DataIntegrityAndDDIA
        && classify_rule_tier("RESEARCH-CASCADE-SINGLEFLIGHT-LOCK-001")
            == RulePriorityTier::DataIntegrityAndDDIA;

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-158",
        "AIS v8.8 Stride KV Compaction, Static Capsule, P0 Burst Preemption, cAdvisor Empty-Container & Single-Flight Cascade Watchman",
        "Asserts all 4 Round-88 path-blind KV/PromQL/cascade rules and reconciler tier classifications",
        pass,
        "AIS v8.8 KV stride compaction, static system capsule, P0 burst preemption, cAdvisor container=\"\" & cascade single-flight lock verified",
        "One or more AIS v8.8 watchmen failed",
    )
}

pub(crate) fn check_dtc_159_v89_twenty_layout_graphql_ephemeral_ctx_and_sim_sync(
) -> DiagnosticTroubleCode {
    let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
    let pass = probe_catches(
        "crates/agent-roles/src/twenty_dashboards.rs",
        "async fn fetch_layout_tab_and_widgets() { let q = \"query($id: UUID!) { getPageLayout(id: $id) { tabs { widgets { id title type objectMetadataId configuration } } } }\"; }\n",
        &ag_pallets,
        "TWENTY-GRAPHQL-LAYOUT-SCHEMA-PARITY-001",
    ) && probe_catches(
        "crates/agent-service/src/ai_gateway.rs",
        "pub async fn ai_chat_completions() { let _ = sys_parts.push(t.to_string()); }\n",
        &ag_pallets,
        "AI-GATEWAY-EPHEMERAL-BROWSING-CONTEXT-TAIL-001",
    ) && probe_catches(
        "crates/agent-roles/src/twenty_dashboards.rs",
        "fn rich_text_cfg(m: &str) -> Value { json!({ \"configurationType\": \"STANDALONE_RICH_TEXT\", \"body\": { \"markdown\": m, \"blocknote\": Value::Null } }) }\n",
        &ag_pallets,
        "DASHBOARD-AGGREGATE-OP-AND-TRI-ENTITY-SIM-SYNC-001",
    ) && probe_catches(
        "crates/agent-roles/src/research_cascade.rs",
        "pub async fn process_research_campaign_backlog_and_tasks() { let _ = fetch_relevant_news_anchor(xyz_mcp, &sim, Some(lease)).await; }\n",
        &ag_pallets,
        "DASHBOARD-AGGREGATE-OP-AND-TRI-ENTITY-SIM-SYNC-001",
    ) && classify_rule_tier("TWENTY-GRAPHQL-LAYOUT-SCHEMA-PARITY-001")
        == RulePriorityTier::SecurityAndPrivacy
        && classify_rule_tier("AI-GATEWAY-EPHEMERAL-BROWSING-CONTEXT-TAIL-001")
            == RulePriorityTier::PerformanceLatency
        && classify_rule_tier("DASHBOARD-AGGREGATE-OP-AND-TRI-ENTITY-SIM-SYNC-001")
            == RulePriorityTier::DataIntegrityAndDDIA;

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-159",
        "AIS v8.9 Twenty GraphQL Layout Schema Parity, Ephemeral Browsing Context Tail, Rich-Text BlockNote & Tri-Entity Sim Sync Watchman",
        "Asserts all 3 Round-89 path-blind Twenty GraphQL/LCP/dashboard rules and reconciler tier classifications",
        pass,
        "AIS v8.9 Twenty GraphQL layout schema parity, ephemeral browsing-context KV tail, STANDALONE_RICH_TEXT & tri-entity sim sync verified",
        "One or more AIS v8.9 watchmen failed",
    )
}

pub(crate) fn check_dtc_160_v90_passive_ctx_p0_fallback_kepler_tjmax_and_bg_det(
) -> DiagnosticTroubleCode {
    let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
    let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
    let pass = probe_catches(
        "crates/agent-service/src/ai_gateway.rs",
        "async fn run_streaming_ai_chat() { let _ = 1; }\npub async fn ai_chat_completions() { let _ = 1; }\n",
        &ag_pallets,
        "AI-GATEWAY-PASSIVE-VIEW-CTX-NO-IMPERATIVE-001",
    ) && probe_catches(
        "crates/agent-service/src/ai_gateway.rs",
        "async fn run_streaming_ai_chat() { let _ = 1; }\npub async fn ai_chat_completions() { let _ = 1; }\n",
        &ag_pallets,
        "AI-GATEWAY-P0-FAST-LANE-FALLBACK-001",
    ) && probe_catches(
        "crates/agent-roles/src/twenty_dashboards.rs",
        "pub async fn reconcile_agent_dashboards() { let _ = HeavyInferenceLease; }\n",
        &ag_pallets,
        "BACKGROUND-ORCHESTRATOR-DETERMINISTIC-BOUNDARY-001",
    ) && probe_catches(
        "crates/shigaki-srv/src/gpu_governor.rs",
        "pub fn evaluate_kepler_thermal_state(max_temp_c: f64) { if max_temp_c >= 70.0 { return; } }\nfn try_rent_slot(&mut self) { let m = self.current_thermal_mode(0); }\n",
        &srv_pallets,
        "KEPLER-GOVERNOR-TJMAX-HYSTERESIS-PARITY-001",
    ) && classify_rule_tier("AI-GATEWAY-PASSIVE-VIEW-CTX-NO-IMPERATIVE-001")
        == RulePriorityTier::PerformanceLatency
        && classify_rule_tier("AI-GATEWAY-P0-FAST-LANE-FALLBACK-001")
            == RulePriorityTier::PerformanceLatency
        && classify_rule_tier("KEPLER-GOVERNOR-TJMAX-HYSTERESIS-PARITY-001")
            == RulePriorityTier::PerformanceLatency
        && classify_rule_tier("BACKGROUND-ORCHESTRATOR-DETERMINISTIC-BOUNDARY-001")
            == RulePriorityTier::DataIntegrityAndDDIA;

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-160",
        "AIS v9.0 Passive View Context Sanitization, P0 Fast-Lane Fallback, Kepler 82C Tjmax Hysteresis & Deterministic Orchestrator Boundary Watchman",
        "Asserts all 4 Round-90 path-blind AI gateway fallback/sanitization, Kepler thermal hysteresis & deterministic background rules",
        pass,
        "AIS v9.0 passive view sanitization, P0 :8094->:8090 fallback, 82C Kepler Tjmax hysteresis & deterministic orchestrator boundary verified",
        "One or more AIS v9.0 watchmen failed",
    )
}

pub(crate) fn check_dtc_161_v91_auth_failclosed_oauth_vault_unified_cap_bridge_usb_and_ingest(
) -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let pass = probe_catches(
        "unseen/auth_middleware.rs",
        "pub async fn require_auth() { let _ = app_state.protocol_engine.auth().authenticate(&t).await; }\n",
        &fc_pallets,
        "NO-PROTOCOL-AUTH-FALLBACK-AND-FAKE-BLOCKCHAIN-001",
    ) && probe_catches(
        "unseen/finalize_stage.rs",
        "async fn complete_finalize_lifecycle() { let _ = gateway::purge(s, h).await; }\n",
        &fc_pallets,
        "VAULT-OAUTH-DURABILITY-AND-SYNC-ORCHESTRATOR-001",
    ) && probe_catches(
        "unseen/satellites.rs",
        "pub(crate) async fn verify_extended_satellite() { send_pinned_get(provider, &url, &[]).await?; }\n",
        &fc_pallets,
        "UNIFIED-CAPABILITY-AUTH-AND-HONEST-VERIFY-001",
    ) && probe_catches(
        "unseen/native_bridge.js",
        "const METRIC_KEY_MAP = { heartRateVariability: 'hrv_rmssd' };\n",
        &fc_pallets,
        "NATIVE-BRIDGE-UNIT-PARITY-AND-NO-SILENT-DROP-001",
    ) && probe_catches(
        "unseen/usb_transport.rs",
        "pub struct UsbFilesystemTransport; fn f() { let _ = FidelityTier::HardwareRawDirect; }\n",
        &fc_pallets,
        "USB-FILESYSTEM-PROVENANCE-TIER-001",
    ) && probe_catches(
        "unseen/ingest.rs",
        "pub async fn normalize_and_ingest_domain_payload() { match x { _ => return Ok(0), }; }\n",
        &fc_pallets,
        "DATA-INGESTION-NO-SILENT-BLACKHOLE-001",
    ) && [
        "NO-PROTOCOL-AUTH-FALLBACK-AND-FAKE-BLOCKCHAIN-001",
        "VAULT-OAUTH-DURABILITY-AND-SYNC-ORCHESTRATOR-001",
        "UNIFIED-CAPABILITY-AUTH-AND-HONEST-VERIFY-001",
        "NATIVE-BRIDGE-UNIT-PARITY-AND-NO-SILENT-DROP-001",
        "USB-FILESYSTEM-PROVENANCE-TIER-001",
        "DATA-INGESTION-NO-SILENT-BLACKHOLE-001",
    ]
    .into_iter()
    .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience);

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-161",
        "AIS v9.1 Fail-Closed Auth/Blockchain, Vault OAuth Durability, Unified Capability Auth, Native Bridge Parity, USB Provenance & Ingest Watchman",
        "Asserts all 6 Round-91 path-blind integration hardening rules and Security/DDIA tier classifications",
        pass,
        "AIS v9.1 fail-closed auth/blockchain, vault OAuth durability, unified capability auth, native bridge parity, USB provenance & ingest watchmen verified",
        "One or more AIS v9.1 watchmen failed",
    )
}

pub(crate) fn check_dtc_162_v92_governance_enclave_cleanup_mime_and_systemone(
) -> DiagnosticTroubleCode {
    let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
    let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
    let pass = probe_catches(
        "crates/shigaki-srv/src/gpu_governor.rs",
        "fn is_valid_governor_tenant(e: &str) -> bool { let _ = GovernanceSeat::BoardChair; true }\n",
        &srv_pallets,
        "SERVER-TENANT-NEUTRALITY-NO-GOVERNANCE-LEAK-001",
    ) && probe_catches(
        "crates/agent-roles/src/secretary_crm.rs",
        "pub fn select_scope_assignee() { let _ = 1; }\npub fn stage_person_followup_task_for_crm() { let _ = select_scope_assignee(); }\n",
        &ag_pallets,
        "ENTITY-GOVERNANCE-BOARD-VS-TEAM-ROUTING-001",
    ) && probe_catches(
        "crates/agent-service/src/ai_gateway.rs",
        "fn verify_ai_bearer() { let _ = 1; }\n",
        &ag_pallets,
        "DAO-ZERO-HUMAN-EYES-ENCLAVE-ISOLATION-001",
    ) && probe_catches(
        "crates/agent-roles/src/secretary_tunnel.rs",
        "async fn synthesize_secretary_reply() { let m = Some(\"qwen35-4b\"); }\n",
        &ag_pallets,
        "SECRETARY-MIME-DECODE-AND-NO-4B-OOM-001",
    ) && probe_catches(
        "crates/agent-roles/src/secretary_crm.rs",
        "pub fn stage_report_envelope_for_crm() { let task_raw = format!(\"t|{utc_day}\"); }\n",
        &ag_pallets,
        "CRM-GAUGE-TASK-REOPENABLE-AND-SELF-CLEANUP-001",
    ) && probe_catches(
        "crates/agent-roles/src/secretary_tunnel.rs",
        "pub async fn dispatch_daily_priority_reminders() { let _ = send_entity_email_with_cap(); }\n",
        &ag_pallets,
        "SECRETARY-REMINDER-THROTTLE-AND-SYSTEMONE-FALLBACK-001",
    ) && [
        "SERVER-TENANT-NEUTRALITY-NO-GOVERNANCE-LEAK-001",
        "ENTITY-GOVERNANCE-BOARD-VS-TEAM-ROUTING-001",
        "DAO-ZERO-HUMAN-EYES-ENCLAVE-ISOLATION-001",
        "SECRETARY-MIME-DECODE-AND-NO-4B-OOM-001",
        "CRM-GAUGE-TASK-REOPENABLE-AND-SELF-CLEANUP-001",
        "SECRETARY-REMINDER-THROTTLE-AND-SYSTEMONE-FALLBACK-001",
    ]
    .into_iter()
    .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience);

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-162",
        "AIS v9.2 Server Tenant Neutrality, 3-Tier Governance Routing, DAO Enclave Isolation, Secretary MIME/No-4B, Gauge Cleanup & SystemOne Fallback Watchman",
        "Asserts all 6 Round-92 path-blind governance, zero-human-eyes DAO enclave, CRM self-cleanup & Secretary MIME/throttle rules",
        pass,
        "AIS v9.2 server neutrality, 3-tier governance routing, DAO enclave isolation, Secretary MIME/no-4B OOM, gauge cleanup & SystemOne fallback verified",
        "One or more AIS v9.2 watchmen failed",
    )
}

pub(crate) fn check_dtc_163_v93_oauth_shred_dataplane_and_missingness() -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let pass = probe_catches(
        "unseen/oauth_refresh.rs",
        "pub(crate) fn oauth_client_auth_for(s: &str) -> OAuthClientAuth { OAuthClientAuth::FormBody }\n",
        &fc_pallets,
        "OAUTH-RFC6749-BASIC-WHOOP-LEASE-001",
    ) && probe_catches(
        "unseen/vault_store.rs",
        "async fn store_encrypted_plaid_credential() { let _ = freshcredit_security::encrypt_token(\"x\"); }\n",
        &fc_pallets,
        "VAULT-CREDENTIAL-SHRED-AAD-001",
    ) && probe_catches(
        "unseen/opchain.rs",
        "pub async fn append_integrity_op_for_user(tx: &Tx, uid: &str) { let _ = tx.query(\"SELECT op_hash FROM integrity_ops\", ()); }\n",
        &fc_pallets,
        "DATAPLANE-SHARED-SCRUB-AND-OPCHAIN-001",
    ) && probe_catches(
        "unseen/temporal.rs",
        "fn normalize_ts_key(ts: &str) -> String { ts[..19].to_string() }\n",
        &fc_pallets,
        "INGEST-MISSINGNESS-UTC-FHIR-BUNDLE-001",
    ) && [
        "OAUTH-RFC6749-BASIC-WHOOP-LEASE-001",
        "VAULT-CREDENTIAL-SHRED-AAD-001",
        "DATAPLANE-SHARED-SCRUB-AND-OPCHAIN-001",
        "INGEST-MISSINGNESS-UTC-FHIR-BUNDLE-001",
    ]
    .into_iter()
    .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience);

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-163",
        "AIS v9.3 OAuth2 Basic/Offline/Lease, Shred-Bound vc2: AEAD, Shared Scrub/Op-Chain & Missingness/UTC/FHIR Bundle Watchman",
        "Asserts all 4 Round-93 path-blind OAuth2 RFC 6749, crypto-shredded vc2:, shared DB scrub, and missingness/UTC/FHIR Bundle rules",
        pass,
        "AIS v9.3 OAuth2 Basic/Offline/Lease, shred-bound vc2: AEAD, shared scrub/op-chain & missingness/UTC/FHIR Bundle watchmen verified",
        "One or more AIS v9.3 watchmen failed",
    )
}

pub(crate) fn check_dtc_164_v94_roster_bijection_post_send_calendar_probe_and_mail_triage(
) -> DiagnosticTroubleCode {
    let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
    let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
    let pass = probe_catches(
        "crates/shigaki-srv/src/verify/mail.rs",
        "pub fn validate_twenty_channels(rows: &str) -> Result<(), String> { Ok(()) }\n",
        &srv_pallets,
        "ROSTER-MAILBOX-NO-PLACEHOLDER-BIJECTION-001",
    ) && probe_catches(
        "crates/agent-roles/src/secretary_tunnel.rs",
        "pub async fn dispatch_daily_priority_reminders() { let _ = send_entity_email_with_cap(); }\n",
        &ag_pallets,
        "SECRETARY-REMINDER-ASSIGNEE-AND-TIER-GUARD-001",
    ) && probe_catches(
        "crates/agent-roles/src/secretary_tunnel.rs",
        "pub async fn send_entity_sms_with_cap() { if st.as_u16() != 401 { return Err(e); } }\n",
        &ag_pallets,
        "SECRETARY-POST-SEND-COMMIT-AND-SMS-FALLBACK-001",
    ) && probe_catches(
        "crates/agent-roles/src/secretary_tunnel.rs",
        "pub async fn dispatch_calendar_meeting_reminders() { let ext_guests = vec![]; for g in ext_guests { let u = \"?jwt=1\"; } }\n",
        &ag_pallets,
        "CALENDAR-REMINDER-JWT-HOST-ONLY-ISOLATION-001",
    ) && probe_catches(
        "crates/agent-service/src/scheduler.rs",
        "fn emit_probe_degradation() { let t = \"Satellite Probe Degraded (\"; }\n",
        &ag_pallets,
        "PROBE-DEGRADATION-SLUG-PARITY-AND-DAO-SKIP-001",
    ) && probe_catches(
        "crates/agent-service/src/lib.rs",
        "async fn webhook_documenso() { let _ = report_tx.try_send(env); }\n",
        &ag_pallets,
        "WEBHOOK-DIRECT-CRM-STAGE-AND-SYSTEMONE-MAIL-001",
    ) && [
        "ROSTER-MAILBOX-NO-PLACEHOLDER-BIJECTION-001",
        "SECRETARY-REMINDER-ASSIGNEE-AND-TIER-GUARD-001",
        "SECRETARY-POST-SEND-COMMIT-AND-SMS-FALLBACK-001",
        "CALENDAR-REMINDER-JWT-HOST-ONLY-ISOLATION-001",
        "PROBE-DEGRADATION-SLUG-PARITY-AND-DAO-SKIP-001",
        "WEBHOOK-DIRECT-CRM-STAGE-AND-SYSTEMONE-MAIL-001",
    ]
    .into_iter()
    .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience);

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-164",
        "AIS v9.4 Roster/Twenty Anti-Spam Channel, Reminder Assignee/Post-Send Rollback, Calendar JWT Isolation, Probe Recovery & SystemOne Mail Watchman",
        "Asserts all 6 Round-94 path-blind roster/mail bijection, reminder ownership & rollback, guest JWT exclusion, probe recovery & webhook/SystemOne rules",
        pass,
        "AIS v9.4 roster/channel anti-spam, assignee & post-send rollback, guest JWT exclusion, probe recovery & webhook/SystemOne watchmen verified",
        "One or more AIS v9.4 watchmen failed",
    )
}

pub(crate) fn check_dtc_165_v95_ai_gateway_usage_ctx_tool_budget_and_stale_stream(
) -> DiagnosticTroubleCode {
    let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
    let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
    let pass = probe_catches(
        "crates/agent-service/src/ai_gateway.rs",
        "async fn run_streaming_ai_chat() { done_chunk[\"usage\"] = u; }\n",
        &ag_pallets,
        "AI-GATEWAY-USAGE-NO-CACHED-DOUBLECOUNT-001",
    ) && probe_catches(
        "crates/agent-service/src/ai_gateway.rs",
        "pub async fn ai_models_list() { let _ = json!({ \"context_window\": 8192 }); }\n",
        &ag_pallets,
        "AI-GATEWAY-VIRTUAL-SLIDING-CTX-WINDOW-001",
    ) && probe_catches(
        "crates/agent-core/src/inference.rs",
        "pub async fn chat_raw_openai_stream_for() { let slot_budget = if use_burst { 14_000 } else { 4_000 }; }\n",
        &ag_pallets,
        "AI-GATEWAY-TOOL-BUDGET-AND-BURST-SUBTRACT-001",
    ) && probe_catches(
        "crates/agent-service/src/ai_gateway.rs",
        "async fn execute_secretary_tool_call() -> Option<String> { Some(\"10.42.0.1\".into()) }\n",
        &ag_pallets,
        "AI-GATEWAY-SECURITY-POSTURE-NO-HOST-LEAK-001",
    ) && probe_catches(
        "crates/shigaki-srv/src/verify/workloads.rs",
        "pub fn evaluate_postgres_parity(m: &PgParityMetrics) -> bool { m.crm_count >= 5966 }\n",
        &srv_pallets,
        "TWENTY-CHAT-STALE-STREAM-WATCHDOG-001",
    ) && [
        "AI-GATEWAY-USAGE-NO-CACHED-DOUBLECOUNT-001",
        "AI-GATEWAY-VIRTUAL-SLIDING-CTX-WINDOW-001",
        "AI-GATEWAY-TOOL-BUDGET-AND-BURST-SUBTRACT-001",
        "AI-GATEWAY-SECURITY-POSTURE-NO-HOST-LEAK-001",
        "TWENTY-CHAT-STALE-STREAM-WATCHDOG-001",
    ]
    .into_iter()
    .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience);

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-165",
        "AIS v9.5 AI Gateway Cached-Token Strip, Virtual Sliding Context, Burst Tool Budget, Posture Isolation & Stale Chat Stream Watchman",
        "Asserts all 5 Round-95 path-blind AI gateway usage normalization, virtual sliding window, burst tool budget, posture safety & stale chat stream watchdog rules",
        pass,
        "AIS v9.5 AI gateway cached-token normalization, virtual sliding context, burst tool budget, posture isolation & stale chat stream watchmen verified",
        "One or more AIS v9.5 watchmen failed",
    )
}

pub(crate) fn check_dtc_166_v96_fenced_cas_delete_idor_and_4way_bijection() -> DiagnosticTroubleCode
{
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let pass = probe_catches(
        "unseen/oauth_cas.rs",
        "async fn persist_rotated_vault_oauth_tokens() { let _ = \"UPDATE vault_credentials SET status='active' WHERE id=?4\"; }\n",
        &fc_pallets,
        "OAUTH-FENCED-CAS-AND-DISCONNECT-REVOKE-001",
    ) && probe_catches(
        "unseen/plaid_repo.rs",
        "async fn delete_item(&self, item_id: &str) { let _ = \"DELETE FROM plaid_items WHERE item_id = ?1\"; }\n",
        &fc_pallets,
        "MULTI-TENANT-DELETE-OWNER-PUSHDOWN-001",
    ) && probe_catches(
        "unseen/music_persist.rs",
        "async fn persist_music() { let _ = \"INSERT INTO music_feature_vectors (phase_dynamics) VALUES (?1)\"; }\n",
        &fc_pallets,
        "DOMAIN-MISSINGNESS-4WAY-SCHEMA-BIJECTION-001",
    ) && probe_catches(
        "unseen/browser_schema.js",
        "const S = { cognitive_learning_telemetry: `CREATE TABLE IF NOT EXISTS cognitive_learning_telemetry (id TEXT PRIMARY KEY, session_type TEXT NOT NULL)` };\n",
        &fc_pallets,
        "DOMAIN-MISSINGNESS-4WAY-SCHEMA-BIJECTION-001",
    ) && [
        "OAUTH-FENCED-CAS-AND-DISCONNECT-REVOKE-001",
        "MULTI-TENANT-DELETE-OWNER-PUSHDOWN-001",
        "DOMAIN-MISSINGNESS-4WAY-SCHEMA-BIJECTION-001",
    ]
    .into_iter()
    .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience);

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-166",
        "AIS v9.6 Fenced OAuth CAS/Revoke, Tenant Delete Pushdown & Music/Browser 4-Way Schema Bijection Watchman",
        "Asserts all Round-96 path-blind fenced/CAS OAuth rotation, disconnect revocation, tenant-scoped DELETE, and music/browser 4-way schema parity rules",
        pass,
        "AIS v9.6 fenced OAuth CAS/revoke, tenant-scoped DELETE pushdown & music/browser 4-way schema bijection watchmen verified",
        "One or more AIS v9.6 watchmen failed",
    )
}

pub(crate) fn check_dtc_167_v97_plaid_remove_gdpr_shred_sync_honesty_and_biostat_utc(
) -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let pass = probe_catches(
        "unseen/plaid_disconnect.rs",
        "async fn connect_disconnect_plaid_item() { let _ = delete_item(uid, id); }\n",
        &fc_pallets,
        "PLAID-UPSTREAM-REMOVE-AND-GDPR-SHRED-001",
    ) && probe_catches(
        "unseen/gdpr_erase.rs",
        "async fn execute_gdpr_user_erasure() { let _ = \"DELETE FROM plaid_items\"; }\n",
        &fc_pallets,
        "PLAID-UPSTREAM-REMOVE-AND-GDPR-SHRED-001",
    ) && probe_catches(
        "unseen/sync_honest.rs",
        "async fn refresh_vault_oauth_source_inner() -> bool { Ok(true) }\n",
        &fc_pallets,
        "SYNC-NO-PHANTOM-FRESHNESS-AND-STATELESS-ESTIMATOR-001",
    ) && probe_catches(
        "unseen/debias_tz.rs",
        "fn debias_glucose_postprandial(ts: &str) { let _ = &ts[..ts.len().min(19)]; }\n",
        &fc_pallets,
        "BIOSTAT-UTC-OFFSET-AND-BESSEL-MISSINGNESS-001",
    ) && [
        "PLAID-UPSTREAM-REMOVE-AND-GDPR-SHRED-001",
        "SYNC-NO-PHANTOM-FRESHNESS-AND-STATELESS-ESTIMATOR-001",
        "BIOSTAT-UTC-OFFSET-AND-BESSEL-MISSINGNESS-001",
    ]
    .into_iter()
    .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience);

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-167",
        "AIS v9.7 Plaid /item/remove & GDPR Shred, Honest OAuth Sync & Stateless Estimators, and RFC3339/Bessel Biostat Watchman",
        "Asserts Round-97 path-blind upstream Plaid revocation, GDPR crypto-shredding, honest OAuth sync freshness, stateless vault estimators, and RFC3339/Bessel biostat rules",
        pass,
        "AIS v9.7 Plaid /item/remove & GDPR shred, honest OAuth sync & stateless estimators, and RFC3339/Bessel biostat watchmen verified",
        "One or more AIS v9.7 watchmen failed",
    )
}

pub(crate) fn check_dtc_168_v98_crm_gc_lead_grounding_digest_sieve_and_twenty_multi(
) -> DiagnosticTroubleCode {
    let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
    let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
    let pass = probe_catches(
        "unseen/cell_store98.rs",
        "pub fn evict_stale_crm_index_records() { let _ = \"DELETE FROM crm_entity_index\"; }\n",
        &ag_pallets,
        "CRM-INDEX-PASS-EVICTION-APOLLO-SAFE-001",
    ) && probe_catches(
        "unseen/crm_hygiene98.rs",
        "pub fn vet_inbound_lead_deterministically() {}\n",
        &ag_pallets,
        "LEAD-DRAFT-ENTITY-ICP-AND-NO-SELF-IMPERSONATION-001",
    ) && probe_catches(
        "unseen/secretary_tunnel98.rs",
        "pub fn build_role_routed_daily_digests() {}\n",
        &ag_pallets,
        "SECRETARY-DIGEST-COMPACT-AND-COMMERCIAL-SCOPE-001",
    ) && probe_catches(
        "unseen/mail98.rs",
        "fn check_postscreen_and_dovecot() { let _ = 1; }\n",
        &srv_pallets,
        "SRV-DOVECOT24-SIEVE-BEFORE-RUNTIME-VERIFY-001",
    ) && probe_catches(
        "unseen/mail_twenty98.rs",
        "fn check_twenty_crm_mail_channels() { let _ = \"freshcredit-com\"; }\n",
        &srv_pallets,
        "SRV-TWENTY-MULTI-ENTITY-CHANNEL-NO-SILENT-SKIP-001",
    ) && [
        "CRM-INDEX-PASS-EVICTION-APOLLO-SAFE-001",
        "LEAD-DRAFT-ENTITY-ICP-AND-NO-SELF-IMPERSONATION-001",
        "SECRETARY-DIGEST-COMPACT-AND-COMMERCIAL-SCOPE-001",
        "SRV-DOVECOT24-SIEVE-BEFORE-RUNTIME-VERIFY-001",
        "SRV-TWENTY-MULTI-ENTITY-CHANNEL-NO-SILENT-SKIP-001",
    ]
    .into_iter()
    .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience);

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-168",
        "AIS v9.8 Apollo-Safe CRM Index GC, Entity Lead Grounding, Digest Compaction, Dovecot 2.4 Sieve & Multi-Entity Twenty Audit Watchman",
        "Asserts all 5 Round-98 path-blind CRM index eviction, lead identity grounding, digest compaction/scope, Dovecot 2.4 runtime Sieve & multi-entity Twenty channel rules",
        pass,
        "AIS v9.8 CRM index eviction, lead identity grounding, digest compaction/scope, Dovecot 2.4 runtime Sieve & multi-entity Twenty audit watchmen verified",
        "One or more AIS v9.8 watchmen failed",
    )
}

pub(crate) fn check_dtc_169_v99_substrate_host_mail_osv_chmod_and_kubectl_diff(
) -> DiagnosticTroubleCode {
    let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
    let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
    let pass = probe_catches(
        "unseen/sec99.rs",
        "async fn substrate_rpc_call() {}\n",
        &ag_pallets,
        "SUBSTRATE-RPC-CORS-NONE-PROXY-AND-HOST-HEADER-001",
    ) && probe_catches(
        "unseen/mail99.rs",
        "fn classify_entity_mailboxes() { if !matches!(disp, ThreadDisposition::ColdAliasOutreach) { a.push(x); } }\n",
        &ag_pallets,
        "MAIL-AUDIT-ACTIVE-CONTACTS-REPLIED-ONLY-001",
    ) && probe_catches(
        "unseen/osv99.rs",
        "pub async fn scan_osv_batch_with_store() { let _ = env.summary.split_once(']'); }\n",
        &ag_pallets,
        "OSV-DELTA-DIRECT-ID-SET-AND-SLUG-PARITY-001",
    ) && probe_catches(
        "unseen/arch99.rs",
        "pub fn with_archive_dir() { let _ = create_dir_all(&dir); }\n",
        &ag_pallets,
        "SECRETARY-ARCHIVE-EXISTING-CHMOD-0600-001",
    ) && probe_catches(
        "unseen/ops99.rs",
        "fn warn_on_static_k8s_manifest_drift() { let code = 1; }\n",
        &srv_pallets,
        "SRV-KUBECTL-DIFF-IGNORE-OMITEMPTY-GENERATION-001",
    ) && [
        "SUBSTRATE-RPC-CORS-NONE-PROXY-AND-HOST-HEADER-001",
        "MAIL-AUDIT-ACTIVE-CONTACTS-REPLIED-ONLY-001",
        "OSV-DELTA-DIRECT-ID-SET-AND-SLUG-PARITY-001",
        "SECRETARY-ARCHIVE-EXISTING-CHMOD-0600-001",
        "SRV-KUBECTL-DIFF-IGNORE-OMITEMPTY-GENERATION-001",
    ]
    .into_iter()
    .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience);

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-169",
        "AIS v9.9 Substrate --rpc-cors=none Proxy/Host, Mail Tautology, Direct OSV ID Delta, Archive 0600 & K8s Omitempty Diff Watchman",
        "Asserts all 5 Round-99 path-blind Substrate proxy/Host header, mail active-contact tautology, OSV direct ID set/slug parity, archive chmod 0600 & kubectl omitempty diff rules",
        pass,
        "AIS v9.9 Substrate proxy/Host, mail active-contact triage, OSV direct delta/slug parity, archive 0600 & kubectl diff watchmen verified",
        "One or more AIS v9.9 watchmen failed",
    )
}

pub(crate) fn check_dtc_170_v100_anchor_nomt_proxy_ip_twenty_active_and_kswapd(
) -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let proto_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
    let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
    let pass = probe_catches(
        "relocated/blockchain_anchor.rs",
        "const ANCHOR_TIMEOUT: Duration = Duration::from_secs(5);\n",
        &fc_pallets,
        "ANCHOR-FINALITY-TIMEOUT-AND-NOMT-NETPOL-BIJECTION-001",
    ) && probe_catches(
        "unseen/ip100.rs",
        "fn trusted_proxy_hops() { let _ = TRUSTED_PROXY_IPS; }\n",
        &proto_pallets,
        "PROXY-RATELIMIT-CLIENT-IP-ISOLATION-001",
    ) && probe_catches(
        "unseen/hyg100.rs",
        "pub async fn fetch_and_audit_crm_duplicates_with_store() { let _ = st.list_crm_index_companies(); }\n",
        &ag_pallets,
        "TWENTY-ACTIVE-ROW-PARITY-AND-PASS1-HYGIENE-001",
    ) && probe_catches(
        "unseen/ebpf100.rs",
        "fn dispatch_ring_event() { tracing::warn!(\"MEMORY RECLAIM\"); }\n",
        &srv_pallets,
        "EBPF-KSWAPD-PGSTEAL-DELTA-AND-WARN-LOG-COOLDOWN-001",
    ) && [
        "ANCHOR-FINALITY-TIMEOUT-AND-NOMT-NETPOL-BIJECTION-001",
        "PROXY-RATELIMIT-CLIENT-IP-ISOLATION-001",
        "TWENTY-ACTIVE-ROW-PARITY-AND-PASS1-HYGIENE-001",
        "EBPF-KSWAPD-PGSTEAL-DELTA-AND-WARN-LOG-COOLDOWN-001",
    ]
    .into_iter()
    .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience);

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-170",
        "AIS v10.0 Anchor GRANDPA Timeout & NOMT NetPol, Proxy CIDR Rate-Limit, Active Twenty Parity & eBPF pgsteal Watchman",
        "Asserts all 4 Round-100 path-blind anchor/NOMT bijection, proxy CIDR rate-limit bucket isolation, active Twenty parity/pass-1 hygiene & eBPF pgsteal/alert cooldown rules",
        pass,
        "AIS v10.0 anchor/NOMT bijection, proxy CIDR rate-limit isolation, active Twenty parity/hygiene & eBPF pgsteal watchmen verified",
        "One or more AIS v10.0 watchmen failed",
    )
}

pub(crate) fn check_dtc_171_v101_1hop_helper_plaid_webhook_gdpr_closure_and_biostat(
) -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let probes = [
        probe_catches(
            "unseen/plaid_wh99.rs",
            "async fn handle_plaid_webhook() { store_plaid_webhook_event(s, t, &id, &d).await; }\n",
            &fc_pallets,
            "PLAID-WEBHOOK-JWT-DEDUP-AND-REVOCATION-001",
        ),
        probe_catches(
            "unseen/plaid_item99.rs",
            "fn spawn_plaid_webhook_action() { spawn_item_helper(); }\nfn spawn_item_helper() { let _ = \"ERROR\"; }\n",
            &fc_pallets,
            "PLAID-WEBHOOK-JWT-DEDUP-AND-REVOCATION-001",
        ),
        probe_catches(
            "unseen/gdpr_stage99.rs",
            "async fn store_oauth_payload() { encrypt_pii_to_string_with_entity_aad(p, u, s); }\n",
            &fc_pallets,
            "GDPR-CRYPTO-ERASURE-CLOSURE-001",
        ),
        probe_catches(
            "unseen/settings_del99.rs",
            "pub async fn settings_delete() -> Redirect { Redirect::to(\"/consumer/settings?coming_soon=delete\") }\n",
            &fc_pallets,
            "GDPR-CRYPTO-ERASURE-CLOSURE-001",
        ),
        probe_catches(
            "unseen/biostat99.rs",
            "async fn build_gtt_snapshot_bundle() { let _ = PhysioWindow::population_neutral(); }\n",
            &fc_pallets,
            "BIOSTAT-OBSERVED-MODALITY-AND-UTC-HORIZON-001",
        ),
        [
            "PLAID-WEBHOOK-JWT-DEDUP-AND-REVOCATION-001",
            "GDPR-CRYPTO-ERASURE-CLOSURE-001",
            "BIOSTAT-OBSERVED-MODALITY-AND-UTC-HORIZON-001",
        ]
        .into_iter()
        .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience),
    ];
    let pass = probes.into_iter().all(std::convert::identity);

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-171",
        "AIS v10.1 1-Hop Helper Folding, Plaid Webhook JWT/Revocation, GDPR Erasure Closure & Observed-Modality Biostat Watchman",
        "Asserts Round-101 1-hop intra-file helper folding and path-blind Plaid webhook JWT dedup/revocation, GDPR crypto erasure closure, and observed-modality/UTC rules",
        pass,
        "AIS v10.1 1-hop helper resolution, Plaid webhook JWT/revocation, GDPR closure & observed-modality biostat watchmen verified",
        "One or more AIS v10.1 watchmen failed",
    )
}

pub(crate) fn check_dtc_172_v102_protocol_parity_k8s_least_priv_proxy_wg_and_crm_404(
) -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
    let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
    let pass = probe_catches(
        "unseen/Cargo.toml",
        "blockchain-client = { git = \"https://github.com/FreshCredit/fresh-protocol\", tag = \"v0.1.3\" }\n",
        &fc_pallets,
        "PROTOCOL-NO-SYMLINK-CYCLE-AND-TAG-PARITY-001",
    ) && probe_catches(
        "infra/k8s/06-blockchain.yaml",
        "kind: Deployment\nmetadata:\n  name: freshcredit-blockchain-explorer\nspec:\n  template:\n    spec:\n      containers:\n        - name: explorer\n          envFrom:\n            - secretRef:\n                name: core-secrets\n",
        &srv_pallets,
        "K8S-EXPLORER-LEAST-PRIVILEGE-AND-NOMT-KEY-REQUIRED-001",
    ) && probe_catches(
        "infra/k8s/05-core.yaml",
        "kind: Deployment\nmetadata:\n  name: freshcredit-web\nspec:\n  template:\n    spec:\n      containers:\n        - name: web\n          env:\n            - name: TRUSTED_PROXY_CIDRS\n              value: \"10.42.0.0/16\"\n",
        &srv_pallets,
        "PROXY-CIDR-WEB-API-AND-WG-BIJECTION-001",
    ) && probe_catches(
        "unseen/sec102.rs",
        "pub async fn flush_staged_crm_activities() { if is_patch { store.defer_or_fail_crm_activity(); } }\n",
        &ag_pallets,
        "CRM-TASK-404-SELF-HEAL-AND-SLUG-AUTORESOLVE-001",
    ) && probe_catches(
        "unseen/mail102.rs",
        "fn is_unthreaded_external_fake_reply() { let has_reply_pfx = true; }\n",
        &ag_pallets,
        "MAIL-DRIP-RECIPIENT-GUARD-AND-AI-NOTE-SANITIZE-001",
    ) && [
        "PROTOCOL-NO-SYMLINK-CYCLE-AND-TAG-PARITY-001",
        "K8S-EXPLORER-LEAST-PRIVILEGE-AND-NOMT-KEY-REQUIRED-001",
        "PROXY-CIDR-WEB-API-AND-WG-BIJECTION-001",
        "CRM-TASK-404-SELF-HEAL-AND-SLUG-AUTORESOLVE-001",
        "MAIL-DRIP-RECIPIENT-GUARD-AND-AI-NOTE-SANITIZE-001",
    ]
    .into_iter()
    .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience);

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-172",
        "AIS v10.2 Protocol Tag Parity, Explorer Least-Privilege, Web/WG Proxy CIDR, CRM 404 Self-Heal & Mail Drip/AI Grounding Watchman",
        "Asserts all 5 Round-102 protocol parity, K8s Secret least-privilege, Web+WG proxy CIDR, CRM 404 self-heal & mail drip/AI echo sanitization rules",
        pass,
        "AIS v10.2 protocol parity, explorer least-privilege, web/WG proxy CIDR, CRM 404 self-heal & mail drip/AI grounding watchmen verified",
        "One or more AIS v10.2 watchmen failed",
    )
}

pub(crate) fn check_dtc_173_v103_plaid_query_gdpr_sqld_dp_and_biostat_roundtrip(
) -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let probes = [
        probe_catches(
            "unseen/plaid_tok103.rs",
            "pub async fn resolve_access_token(query_token: Option<String>, user_id: &str, state: &AppState) { let _ = query_token.unwrap_or_default(); let _ = state.plaid_tokens.get_access_token(user_id); }\n",
            &fc_pallets,
            "PLAID-API-NO-QUERY-TOKEN-AND-NO-FAKE-FCRA-USER-001",
        ),
        probe_catches(
            "unseen/plaid_fcra103.rs",
            "pub async fn create_user_token(&self, id: &str) { let u = format!(\"{}/user/create\", base); let _ = serde_json::json!({\"consumer_report_user_identity\":{\"first_name\":\"Test\"}}); }\n",
            &fc_pallets,
            "PLAID-API-NO-QUERY-TOKEN-AND-NO-FAKE-FCRA-USER-001",
        ),
        probe_catches(
            "unseen/sqld_del103.rs",
            "pub async fn delete_database_named(&self, db_name: &str) { let u = format!(\"{}/organizations/{}/databases/{}\", self.api_base(), self.organization, db_name); }\n",
            &fc_pallets,
            "GDPR-SQLD-NAMESPACE-SHARE-DB-AND-DP-PSEUDONYM-001",
        ),
        probe_catches(
            "unseen/dp_erase103.rs",
            "pub async fn execute_gdpr_user_erasure(c: &Connection, u: &str) { let _ = \"DELETE FROM kilt_dids\"; }\n",
            &fc_pallets,
            "GDPR-SQLD-NAMESPACE-SHARE-DB-AND-DP-PSEUDONYM-001",
        ),
        probe_catches(
            "unseen/pseudo103.rs",
            "async fn persist_physio_if_present(c: &Connection, bundle: &GttSnapshotBundle) { if let Some(p) = bundle.physio.as_ref() { let _ = p; } }\n",
            &fc_pallets,
            "BIOSTAT-NO-PSEUDOREPLICATION-MASK-ROUNDTRIP-AND-SETTLED-LEDGER-001",
        ),
        probe_catches(
            "unseen/pending103.rs",
            "async fn insert_trust_ledger_entry(c: &Connection, txn: &PlaidTransaction) { let _ = txn.amount; }\n",
            &fc_pallets,
            "BIOSTAT-NO-PSEUDOREPLICATION-MASK-ROUNDTRIP-AND-SETTLED-LEDGER-001",
        ),
        [
            "CLEAN-SEP-WORKSPACE-CLIPPY-AND-GITIGNORE-001",
            "PLAID-API-NO-QUERY-TOKEN-AND-NO-FAKE-FCRA-USER-001",
            "GDPR-SQLD-NAMESPACE-SHARE-DB-AND-DP-PSEUDONYM-001",
            "BIOSTAT-NO-PSEUDOREPLICATION-MASK-ROUNDTRIP-AND-SETTLED-LEDGER-001",
        ]
        .into_iter()
        .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience),
    ];
    let pass = probes.into_iter().all(std::convert::identity);

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-173",
        "AIS v10.3 Plaid Query-Token/FCRA Gate, GDPR sqld Namespace/Share-DB/DP Pseudonym & Biostat Mask/Settled-Ledger Watchman",
        "Asserts Round-103 path-blind Plaid query-token & FCRA gates, GDPR sqld namespace/token-rotation/share-DB/DP-pseudonym rules, and biostat no-pseudoreplication/mask-roundtrip/settled-ledger rules",
        pass,
        "AIS v10.3 Plaid query-token/FCRA, GDPR sqld/share-DB/DP-pseudonym & biostat roundtrip/settled-ledger watchmen verified",
        "One or more AIS v10.3 watchmen failed",
    )
}

pub(crate) fn check_dtc_174_v104_hrana_anchor_sqld_ledger_traefik_v3_and_endpointslice(
) -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
    let probes = [
        probe_catches(
            "apps/product/api/src/services/unseen_sso104.rs",
            "pub async fn consume_sso_link_nonce(c: &Connection) { let _ = c.execute_batch(\"CREATE TABLE t (id TEXT);\").await; }\n",
            &fc_pallets,
            "HRANA-NO-EXECUTE-BATCH-AND-TRIGGER-SAFE-DDL-001",
        ),
        probe_catches(
            "unseen/mig104.rs",
            "async fn apply_migration(&self) { for s in up_sql.split(';') {} }\n",
            &fc_pallets,
            "HRANA-NO-EXECUTE-BATCH-AND-TRIGGER-SAFE-DDL-001",
        ),
        probe_catches(
            "unseen/hash104.rs",
            "pub async fn create_hash(&self) { let tx = anchor_report_hash(id, h, rt); }\n",
            &fc_pallets,
            "ANCHOR-IDEMPOTENT-ALREADY-ANCHORED-AND-HTTP-SEMANTICS-001",
        ),
        probe_catches(
            "unseen/rpc104.rs",
            "async fn anchor_hash() -> impl IntoResponse { create_hash(); (StatusCode::OK, Json(json!({\"success\":false}))).into_response() }\n",
            &fc_pallets,
            "ANCHOR-IDEMPOTENT-ALREADY-ANCHORED-AND-HTTP-SEMANTICS-001",
        ),
        probe_catches(
            "unseen/Cargo.toml",
            "blockchain-client = { git = \"https://github.com/FreshCredit/fresh-protocol\", tag = \"v0.1.6\" }\n",
            &fc_pallets,
            "CLEAN-SEP-PROTOCOL-LOCK-AND-NO-BARE-BATCH-001",
        ),
        probe_catches(
            "crates/shigaki-srv/src/ops/unseen_sqld104.rs",
            "pub fn apply_sqld_migrations_to(repo_dir: &str) -> bool { let p = \"migrations/versioned\"; true }\n",
            &srv_pallets,
            "SQLD-MIGRATION-LEDGER-AND-IDEMPOTENT-ALTER-001",
        ),
        probe_catches(
            "infra/k8s/dynamic-k8s.yml",
            "http:\n  routers:\n    core-web-sse-https:\n      rule: \"Host(`app.freshcredit.com`) && HeadersRegexp(`Accept`, `(?i)text/event-stream`)\"\n",
            &srv_pallets,
            "TRAEFIK-V3-DIRECTORY-WATCH-HEADERREGEXP-SAN-AND-ENDPOINTSLICE-001",
        ),
        probe_catches(
            "infra/k8s/06-blockchain.yaml",
            "apiVersion: v1\nkind: Endpoints\nmetadata:\n  name: nomt-gcp-peer\n",
            &srv_pallets,
            "TRAEFIK-V3-DIRECTORY-WATCH-HEADERREGEXP-SAN-AND-ENDPOINTSLICE-001",
        ),
        [
            "HRANA-NO-EXECUTE-BATCH-AND-TRIGGER-SAFE-DDL-001",
            "ANCHOR-IDEMPOTENT-ALREADY-ANCHORED-AND-HTTP-SEMANTICS-001",
            "SQLD-MIGRATION-LEDGER-AND-IDEMPOTENT-ALTER-001",
            "TRAEFIK-V3-DIRECTORY-WATCH-HEADERREGEXP-SAN-AND-ENDPOINTSLICE-001",
            "CLEAN-SEP-PROTOCOL-LOCK-AND-NO-BARE-BATCH-001",
        ]
        .into_iter()
        .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience),
    ];
    let pass = probes.into_iter().all(std::convert::identity);

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-174",
        "AIS v10.4 Hrana DDL/Trigger-Safe Split, Idempotent Anchoring, SQLd Migration Ledger, Traefik v3 Directory/HeaderRegexp & EndpointSlice Watchman",
        "Asserts Round-104 Hrana single-statement/trigger-safe rules, idempotent create_hash/anchor_hash codes, SQLd schema_migrations ledger, and Traefik v3 / EndpointSlice invariants",
        pass,
        "AIS v10.4 Hrana, anchoring, SQLd ledger, Traefik v3 & EndpointSlice watchmen verified",
        "One or more AIS v10.4 watchmen failed",
    )
}

pub(crate) fn check_dtc_175_v105_hrana_error_classifier_hotpath_alter_and_yanked_serde(
) -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let probes = [
        probe_catches(
            "unseen/pool105.rs",
            "pub fn is_hrana_baton_error_msg(msg: &str) -> bool { let lower = msg.to_ascii_lowercase(); lower.contains(\"hrana\") }\n",
            &fc_pallets,
            "HRANA-ERROR-CLASSIFIER-NO-SQLITE-FALSE-POSITIVE-001",
        ),
        probe_catches(
            "unseen/conn105.rs",
            "async fn handle_if_hrana_baton_error(&self, conn: &mut ExecutorConnection) { if let Some(p) = self.pool() { p.clear_idle().await; } }\n",
            &fc_pallets,
            "HRANA-ERROR-CLASSIFIER-NO-SQLITE-FALSE-POSITIVE-001",
        ),
        probe_catches(
            "unseen/reconn105.rs",
            "async fn reconnect(&self) { let _ = self.last_used_ms; let _ = fresh.execute_batch(\"PRAGMA busy_timeout = 5000;\").await; }\n",
            &fc_pallets,
            "HRANA-ERROR-CLASSIFIER-NO-SQLITE-FALSE-POSITIVE-001",
        ),
        probe_catches(
            "apps/product/adapters/src/db/report_repo/unseen105.rs",
            "async fn run_migrations(&self) { let _ = \"ALTER TABLE generated_reports ADD COLUMN x TEXT\"; }\n",
            &fc_pallets,
            "NO-RUNTIME-HOTPATH-BLIND-ALTER-TABLE-001",
        ),
        probe_catches(
            "Cargo.lock",
            "[[package]]\nname = \"serde_core\"\nversion = \"1.0.229\"\n",
            &fc_pallets,
            "CARGO-LOCK-NO-YANKED-SERDE-229-001",
        ),
        [
            "HRANA-ERROR-CLASSIFIER-NO-SQLITE-FALSE-POSITIVE-001",
            "NO-RUNTIME-HOTPATH-BLIND-ALTER-TABLE-001",
            "AIS-FOUNDATION-SRC-BIJECTION-001",
            "CARGO-LOCK-NO-YANKED-SERDE-229-001",
        ]
        .into_iter()
        .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience),
    ];
    let pass = probes.into_iter().all(std::convert::identity);

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-175",
        "AIS v10.5 Hrana StreamError Classifier, Hot-Path Blind ALTER Guard, AIS Bijection & Yanked Serde Watchman",
        "Asserts Round-105 Hrana StreamError exclusion, zero pool.clear_idle(), single-stmt reconnect PRAGMA, runtime hot-path pragma_table_info guard, and zero yanked serde 1.0.229",
        pass,
        "AIS v10.5 Hrana classifier, hot-path ALTER guard, AIS bijection & yanked serde watchmen verified",
        "One or more AIS v10.5 watchmen failed",
    )
}

pub fn check_dtc_176_v106_gdpr_staging_ssot_and_biostat_pending_entropy() -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let probes = [
        probe_catches(
            "crates/db/libsql/staging/src/staging/unseen106.rs",
            "impl StagingClient { pub async fn purge_user_staging_data(&self, user_id: &str) { let sql = format!(\"DELETE FROM {t} WHERE user_id = ?1\"); } }\n",
            &fc_pallets,
            "GDPR-STAGING-AND-SSOT-CLOSURE-001",
        ),
        probe_catches(
            "apps/product/app/src/services/unseen106_del.rs",
            "pub async fn execute_full_account_deletion(state: &AppState, user_id: &str) { let _ = execute_gdpr_user_erasure(&c, user_id, \"t\", None).await; }\n",
            &fc_pallets,
            "GDPR-STAGING-AND-SSOT-CLOSURE-001",
        ),
        probe_catches(
            "apps/product/api/src/services/unseen106_uv.rs",
            "impl UserVaultWriter { pub async fn execute_api_gdpr_erasure(&self, user_id: &str) { shred_user_vault_key(&c, user_id).await; } }\n",
            &fc_pallets,
            "GDPR-STAGING-AND-SSOT-CLOSURE-001",
        ),
        probe_catches(
            "apps/product/app/src/services/unseen106_turso.rs",
            "impl TursoPlatformClient { pub async fn delete_database_named(&self, db_name: &str) { if let Err(e) = self.invalidate_database_tokens(db_name).await { warn!(\"Turso token rotation before DB delete failed\"); } } }\n",
            &fc_pallets,
            "GDPR-STAGING-AND-SSOT-CLOSURE-001",
        ),
        probe_catches(
            "apps/product/app/src/routes/consumer/unseen106_plaid.rs",
            "pub(crate) fn plaid_transaction_to_domain_json(tx: &Value) { let d = Transaction { id: \"1\".into() }; }\n",
            &fc_pallets,
            "BIOSTAT-PENDING-NAN-AND-ENTROPY-COHERENCE-001",
        ),
        probe_catches(
            "apps/product/app/src/services/trust_score/unseen106_ad.rs",
            "impl FinWindow { pub fn from_transactions_and_balances(txs: &[Transaction], as_of: DateTime<Utc>) { let _ = (cashflow_window(txs, as_of, 30), spending_entropy(txs, as_of, 90)); } }\n",
            &fc_pallets,
            "BIOSTAT-PENDING-NAN-AND-ENTROPY-COHERENCE-001",
        ),
        probe_catches(
            "packages/native-core/src/estimators/unseen106.rs",
            "impl PhysiologicalEstimator { fn infer_tuple_scale(raw_sleep: f64, scale: RatioScale) -> RatioScale { match scale { RatioScale::Auto if raw_sleep > 1.0 => RatioScale::Percent, _ => RatioScale::Fraction } } }\n",
            &fc_pallets,
            "BIOSTAT-PENDING-NAN-AND-ENTROPY-COHERENCE-001",
        ),
        probe_catches(
            "apps/product/app/src/services/report_persistence/unseen106_snap.rs",
            "async fn load_entropy_context(conn: &Connection, txn_count: usize) { let h = recent_fin_entropies(conn); let hist: Vec<f64> = prior_rows.iter().map(|(_, s)| s.delta_h).collect(); let cur = shannon_entropy(&[txn_count as u64, 1]); }\n",
            &fc_pallets,
            "BIOSTAT-PENDING-NAN-AND-ENTROPY-COHERENCE-001",
        ),
        probe_catches(
            "apps/product/app/src/services/unseen106_ps.rs",
            "async fn sync_item_transactions_leased() { maybe_record_pilot_trust_ledger_conn(&c, v, u, &page.added, &page.removed).await; }\n",
            &fc_pallets,
            "BIOSTAT-PENDING-NAN-AND-ENTROPY-COHERENCE-001",
        ),
        [
            "GDPR-STAGING-AND-SSOT-CLOSURE-001",
            "BIOSTAT-PENDING-NAN-AND-ENTROPY-COHERENCE-001",
        ]
        .into_iter()
        .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience),
    ];
    let pass = probes.into_iter().all(std::convert::identity);

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-176",
        "AIS v10.6 GDPR Staging/SSOT/Rotate-FailClosed & Biostat Pending/NaN/Entropy Coherence Watchman",
        "Asserts Round-106 staging allowlist purge, API/Web SSOT erasure, fail-closed Turso /auth/rotate, Plaid pending propagation, PhysiologicalEstimator NaN/SWS scale invariance, and entropy level coherence",
        pass,
        "AIS v10.6 GDPR staging/SSOT/rotate & biostat pending/NaN/entropy watchmen verified",
        "One or more AIS v10.6 watchmen failed",
    )
}

pub fn check_dtc_177_v107_hrana_total_per_db_sim_ups_and_agent_determinism() -> DiagnosticTroubleCode
{
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
    let core_pallets = BTreeSet::from([PalletKind::Core]);
    let probes = [
        probe_catches(
            "apps/product/mcp/src/db/unseen107.rs",
            "impl Db { pub async fn ensure_privacy_budget_schema(&self) -> anyhow::Result<()> { let c = self.hardened_conn().await?; c.execute_batch(\"CREATE TABLE t (x INT);\").await?; Ok(()) } }\n",
            &fc_pallets,
            "HRANA-NO-EXECUTE-BATCH-AND-TRIGGER-SAFE-DDL-002",
        ),
        probe_catches(
            "apps/product/adapters/src/db/unseen107_kilt.rs",
            "impl Repo { async fn ensure_user_id_column(&self) { let _ = conn.execute(\"ALTER TABLE kilt_dids ADD COLUMN user_id TEXT\", ()).await; } }\n",
            &fc_pallets,
            "NO-RUNTIME-HOTPATH-BLIND-ALTER-TABLE-002",
        ),
        probe_catches(
            "apps/product/app/src/services/unseen107_ps.rs",
            "pub async fn ensure_settlement_tables(conn: &libsql::Connection) { static READY: OnceLock<bool> = OnceLock::new(); let _ = conn.execute(\"CREATE TABLE IF NOT EXISTS x (id INT)\", ()).await; }\n",
            &fc_pallets,
            "NO-RUNTIME-HOTPATH-BLIND-ALTER-TABLE-002",
        ),
        probe_catches(
            "Cargo.toml",
            "fresh-protocol = { git = \"https://github.com/FreshCredit/fresh-protocol\", tag = \"v0.1.7\" }\n",
            &fc_pallets,
            "CLEAN-SEP-PROTOCOL-LOCK-AND-NO-BARE-BATCH-001",
        ),
        probe_catches(
            "crates/shigaki-srv/src/timers/unseen107_ups.rs",
            "pub fn run_ups_metrics() -> bool { query_upsd_vars(\"apc\", \"localhost\").is_ok() }\n",
            &srv_pallets,
            "SRV-UPS-FD-ATTESTATION-AND-NOSWAP-001",
        ),
        probe_catches(
            "crates/agent-roles/src/unseen107_crm.rs",
            "pub fn find_crm_duplicate_candidates() { let m: HashMap<String, Vec<String>> = HashMap::new(); }\npub fn stage_crm_activity() { let _ = \"crm_activity_links\"; }\n",
            &core_pallets,
            "AGENT-DETERMINISTIC-HASH-AND-SABLIER-QUIET-001",
        ),
        [
            "HRANA-NO-EXECUTE-BATCH-AND-TRIGGER-SAFE-DDL-002",
            "NO-RUNTIME-HOTPATH-BLIND-ALTER-TABLE-002",
            "SIM-FOUNDATION-SRC-BIJECTION-001",
            "SRV-UPS-FD-ATTESTATION-AND-NOSWAP-001",
            "AGENT-DETERMINISTIC-HASH-AND-SABLIER-QUIET-001",
        ]
        .into_iter()
        .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience),
    ];
    let pass = probes.into_iter().all(std::convert::identity);

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-177",
        "AIS v10.7 Total Hrana execute_batch Ban, Per-DB Schema Guard, UPS USB-FD Attestation & Agent Sablier-Quiet Determinism Watchman",
        "Asserts Round-107 total libsql execute_batch ban, v0.1.8 protocol floor, multi-tenant-safe schema guard, UPS /proc USB FD attestation, and Agent deterministic hashing + Sablier quietness",
        pass,
        "AIS v10.7 Hrana/per-DB-guard/UPS/Agent-determinism watchmen verified",
        "One or more AIS v10.7 watchmen failed",
    )
}

pub fn check_dtc_178_v108_fn_agnostic_alter_tx_nonconst_sablier_and_nut_pollonly(
) -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
    let core_pallets = BTreeSet::from([PalletKind::Core]);
    let probes = [
        probe_catches(
            "apps/product/scheduler/src/jobs/unseen108.rs",
            "async fn arbitrary_renamed_helper(conn: &libsql::Connection) { let _ = conn.execute(\"ALTER TABLE t ADD COLUMN c TEXT\", ()).await; }\n",
            &fc_pallets,
            "NO-RUNTIME-HOTPATH-BLIND-ALTER-TABLE-003",
        ),
        probe_catches(
            "apps/product/app/src/services/unseen108_del.rs",
            "async fn prep_del(conn: &libsql::Connection) { let _ = conn.query(\"PRAGMA table_info('d')\", ()).await; let _ = conn.execute(\"ALTER TABLE d ADD COLUMN created_at TEXT NOT NULL DEFAULT (datetime('now'))\", ()).await; }\n",
            &fc_pallets,
            "NO-RUNTIME-HOTPATH-BLIND-ALTER-TABLE-003",
        ),
        probe_catches(
            "apps/product/adapters/src/db/unseen108_tx.rs",
            "async fn write_it(tx: &libsql::Transaction) { let _ = tx.execute(\"ALTER TABLE report_shares ADD COLUMN x TEXT\", ()).await; }\n",
            &fc_pallets,
            "NO-RUNTIME-HOTPATH-BLIND-ALTER-TABLE-003",
        ),
        probe_catches(
            "apps/product/app/src/services/unseen108_static.rs",
            "async fn arbitrary_schema_fn(conn: &libsql::Connection) { static S: AtomicBool = AtomicBool::new(false); let _ = conn.execute(\"CREATE TABLE IF NOT EXISTS x (id INT)\", ()).await; }\n",
            &fc_pallets,
            "NO-RUNTIME-HOTPATH-BLIND-ALTER-TABLE-003",
        ),
        probe_catches(
            "crates/agent-service/src/unseen108_sched.rs",
            "async fn heal_twenty_crm_cell() { let _ = verify_twenty_content_schema().await; }\n",
            &core_pallets,
            "AGENT-SABLIER-WATERMARK-AND-ZERO-CO-QUIET-001",
        ),
        probe_catches(
            "infra/host-configs/ups.conf.example",
            "[apc]\n    driver = usbhid-ups\n    pollonly\n",
            &srv_pallets,
            "SRV-NUT-INTERRUPT-MODE-NO-POLLONLY-001",
        ),
        [
            "NO-RUNTIME-HOTPATH-BLIND-ALTER-TABLE-003",
            "AGENT-SABLIER-WATERMARK-AND-ZERO-CO-QUIET-001",
            "SRV-NUT-INTERRUPT-MODE-NO-POLLONLY-001",
        ]
        .into_iter()
        .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience),
    ];
    let pass = probes.into_iter().all(std::convert::identity);

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-178",
        "AIS v10.8 Function-Name-Agnostic ALTER/Tx/NonConst/Static Guard, Sablier Watermarks & NUT Interrupt Mode Watchman",
        "Asserts Round-108 function-name-agnostic ALTER TABLE / tx DDL / non-constant DEFAULT() / static conn poisoning guards, Sablier CRM watermarks, and NUT no-pollonly mode",
        pass,
        "AIS v10.8 fn-agnostic ALTER/Sablier/NUT watchmen verified",
        "One or more AIS v10.8 watchmen failed",
    )
}

pub fn check_dtc_179_v109_cross_pallet_alter_crm_recovery_imap_and_lockfile_serde(
) -> DiagnosticTroubleCode {
    let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
    let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
    let core_pallets = BTreeSet::from([PalletKind::Core]);
    let probes = [
        probe_catches(
            "crates/shigaki-srv/src/unseen109_gsd.rs",
            "fn init_db() { let _ = sqlite_exec(\"ALTER TABLE doc_vectors ADD COLUMN vec_blob BLOB;\"); }\n",
            &srv_pallets,
            "SQLITE-NO-UNGUARDED-ALTER-TABLE-ALL-PALLETS-001",
        ),
        probe_catches(
            "crates/agent-core/src/unseen109_outbox.rs",
            "fn open_db(conn: &Connection) { let _ = conn.execute(\"ALTER TABLE bandit_decisions ADD COLUMN entity TEXT\", []); }\n",
            &ag_pallets,
            "SQLITE-NO-UNGUARDED-ALTER-TABLE-ALL-PALLETS-001",
        ),
        probe_catches(
            "crates/agent-roles/src/unseen109_crm.rs",
            "async fn flush_staged_crm_activities() { if is_patch && resp.status().as_u16() == 404 { let _ = store.clear_crm_activity_record_id(&k, 1); } }\n",
            &ag_pallets,
            "AGENT-CRM-PATCH-STALE-ID-AND-LINKED-CLEANUP-001",
        ),
        probe_catches(
            "crates/agent-roles/src/unseen109_mail.rs",
            "pub fn is_unthreaded_fake_reply_to_role(msg: &ImapHeaderMessage, d: &str) -> bool { is_unthreaded_external_fake_reply(msg, d, &HashSet::new()) }\n",
            &ag_pallets,
            "AGENT-IMAP-RFC3501-ANSWERED-UNDELETED-AND-ROLE-SCOPE-001",
        ),
        probe_catches(
            "Cargo.lock",
            "[[package]]\nname = \"serde_json\"\nversion = \"1.0.154\"\n",
            &core_pallets,
            "CARGO-LOCK-MIN-SAFE-SERDE-AND-SBOM-SIBLING-BIJECTION-001",
        ),
        [
            "SQLITE-NO-UNGUARDED-ALTER-TABLE-ALL-PALLETS-001",
            "AGENT-CRM-PATCH-STALE-ID-AND-LINKED-CLEANUP-001",
            "AGENT-IMAP-RFC3501-ANSWERED-UNDELETED-AND-ROLE-SCOPE-001",
            "CARGO-LOCK-MIN-SAFE-SERDE-AND-SBOM-SIBLING-BIJECTION-001",
        ]
        .into_iter()
        .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience),
    ];
    let pass = probes.into_iter().all(std::convert::identity);

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-179",
        "AIS v10.9 Cross-Pallet ALTER Guard, CRM 400/Cleanup Recovery, RFC3501 IMAP Flags & Safe serde_json Watchman",
        "Asserts Round-109 cross-pallet SQLite ALTER guard, CRM PATCH 400/protected-ID recovery, IMAP RFC3501 \\Answered/UNDELETED/role-scoping, and serde_json >= 1.0.157 lockfile floor",
        pass,
        "AIS v10.9 cross-pallet ALTER, CRM recovery, RFC3501 IMAP & serde_json watchmen verified",
        "One or more AIS v10.9 watchmen failed",
    )
}

pub fn check_dtc_180_v110_gdpr_fk_failclosed_hotpath_ddl_biostat_bessel_and_manifest(
) -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let probes = [
        probe_catches(
            "crates/shared-wiring/src/unseen110_dp.rs",
            "pub fn alias_pseudonym(id: &str) -> String { let p = resolve_identity_pepper().unwrap_or_else(|_| \"fallback\".to_string()); p }\n",
            &fc_pallets,
            "GDPR-FK-SAFE-SSOT-AND-FAIL-CLOSED-001",
        ),
        probe_catches(
            "crates/shared-wiring/src/unseen110_ssot.rs",
            "pub const SHARED_USER_ERASE_SQL: &[&str] = &[\"DELETE FROM user_profile WHERE id = ?1\"]; pub async fn purge() { let _ = \"Optional SSOT GDPR table purge skipped\"; }\n",
            &fc_pallets,
            "GDPR-FK-SAFE-SSOT-AND-FAIL-CLOSED-001",
        ),
        probe_catches(
            "apps/product/app/src/services/unseen110_del.rs",
            "pub async fn delete_renamed(s: &AppState) { execute_gdpr_user_erasure(&c, u, t, None).await; let _ = purge_user_staging_data(u, 1).await; }\n",
            &fc_pallets,
            "GDPR-FK-SAFE-SSOT-AND-FAIL-CLOSED-001",
        ),
        probe_catches(
            "apps/product/app/src/services/unseen110_sync.rs",
            "async fn sync_renamed(state: &AppState) { let c = state.user_db_service.connect_shared_hardened().await?; ensure_sync_table(&c).await?; }\n",
            &fc_pallets,
            "HOTPATH-UNCACHED-DDL-001",
        ),
        probe_catches(
            "apps/product/app/src/services/trust_score/unseen110_math.rs",
            "pub fn norm_renamed(val: f64, population: &[f64]) -> f64 { let mean = population.iter().sum::<f64>() / population.len() as f64; let v = population.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / population.len() as f64; (val - mean) / v.sqrt() }\n",
            &fc_pallets,
            "BIOSTAT-DIMENSIONAL-BESSEL-AND-MM-ENTROPY-001",
        ),
        probe_catches(
            "crates/ais-core/Cargo.toml",
            "[package]\ndescription = \"FreshCredit AIS\"\n[dependencies]\nchrono = { workspace = true }\n",
            &fc_pallets,
            "CLEAN-SEP-CARGO-MANIFEST-AND-TEST-ISOLATION-001",
        ),
        [
            "GDPR-FK-SAFE-SSOT-AND-FAIL-CLOSED-001",
            "HOTPATH-UNCACHED-DDL-001",
            "BIOSTAT-DIMENSIONAL-BESSEL-AND-MM-ENTROPY-001",
            "CLEAN-SEP-CARGO-MANIFEST-AND-TEST-ISOLATION-001",
        ]
        .into_iter()
        .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience),
    ];
    let pass = probes.into_iter().all(std::convert::identity);

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-180",
        "AIS v11.0 GDPR FK-Safe Fail-Closed, Hot-Path Cached DDL, Biostat Bessel/MM & Manifest Parity Watchman",
        "Asserts Round-110 GDPR FK-safe SSOT closure, fail-closed pepper/certificate ordering, hot-path DDL caching, Bessel (N-1) / Miller-Madow entropy coherence, and foundation Cargo.toml parity",
        pass,
        "AIS v11.0 GDPR/DDL/Biostat/Manifest watchmen verified",
        "One or more AIS v11.0 watchmen failed",
    )
}

pub fn check_dtc_181_v111_did_keypair_shadow_gdpr_merchant_diversity_and_osv_monotonicity(
) -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
    let probes = [
        probe_catches(
            "apps/product/api/src/routes/embed/unseen111_id.rs",
            "pub fn derive_did_keypair(id: &str, p: &str) -> (SigningKey, VerifyingKey) { let s = compute_raw(p, id.as_bytes()).unwrap_or([0u8; 32]); let sk = SigningKey::from_bytes(&s); (sk, sk.verifying_key()) }\n",
            &fc_pallets,
            "CRYPTO-DERIVE-DID-KEYPAIR-FAIL-CLOSED-ZEROIZE-001",
        ),
        probe_catches(
            "crates/shared-wiring/src/unseen111_gdpr.rs",
            "pub const SHARED_USER_ERASE_SQL: &[(&str, &str)] = &[(\"user_profile\", \"DELETE FROM user_profile WHERE id = ?1\")];\n",
            &fc_pallets,
            "GDPR-MIGRATION-SHARED-TABLE-CLOSURE-AND-SHADOW-VAULT-001",
        ),
        probe_catches(
            "apps/product/app/src/services/trust_score/unseen111_ad.rs",
            "pub fn from_transactions_and_balances() { let merchant_diversity = shannon_entropy(&counts); let _ = merchant_diversity; }\n",
            &fc_pallets,
            "BIOSTAT-MERCHANT-DIVERSITY-OUTFLOW-MM-AND-SINGLE-LOCKFILE-001",
        ),
        probe_catches(
            "crates/agent-roles/src/unseen111_sec.rs",
            "pub async fn scan_osv_batch_with_store() { let _ = CAPTURE_OSV_IDS.with(|s| s.borrow().clone()); }\n",
            &ag_pallets,
            "AGENT-OSV-UNTRUNCATED-WATERMARK-TOTAL-ORDER-AND-FULL-SBOM-001",
        ),
        [
            "CRYPTO-DERIVE-DID-KEYPAIR-FAIL-CLOSED-ZEROIZE-001",
            "GDPR-MIGRATION-SHARED-TABLE-CLOSURE-AND-SHADOW-VAULT-001",
            "BIOSTAT-MERCHANT-DIVERSITY-OUTFLOW-MM-AND-SINGLE-LOCKFILE-001",
            "AGENT-OSV-UNTRUNCATED-WATERMARK-TOTAL-ORDER-AND-FULL-SBOM-001",
        ]
        .into_iter()
        .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience),
    ];
    let pass = probes.into_iter().all(std::convert::identity);

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-181",
        "AIS v11.1 DID Keypair Zeroize, Shadow/Migration GDPR Closure, Merchant Diversity MM & OSV Monotonicity Watchman",
        "Asserts Round-111 DID fail-closed Zeroizing key derivation, shadow/migration GDPR SSOT closure, bounded MM merchant_diversity, and un-truncated OSV watermark + 9-repo SBOM coverage",
        pass,
        "AIS v11.1 DID/GDPR-shadow/merchant-diversity/OSV watchmen verified",
        "One or more AIS v11.1 watchmen failed",
    )
}

pub fn check_dtc_182_v112_atomic_gdpr_shred_jwt_clearsitedata_docas_strict_and_manifests(
) -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let probes = [
        probe_catches(
            "crates/shared-wiring/src/unseen112_gdpr.rs",
            "pub const SHARED_USER_ERASE_SQL: &[(&str, &str)] = &[(\"ucp_orders\", \"DELETE FROM ucp_orders WHERE user_id = ?1\")]; pub async fn purge(conn: &Connection) { let _ = conn.execute(\"DELETE FROM user_profile\", ()).await; }\n",
            &fc_pallets,
            "GDPR-ATOMIC-TX-FK-CLOSURE-AND-PSEUDONYM-CERT-001",
        ),
        probe_catches(
            "apps/product/api/src/middleware/auth/unseen112_mw.rs",
            "pub async fn guard_renamed(State(s): State<AppState>, req: axum::extract::Request, next: Next) -> Result<Response, Response> { let _ = s.jwt_manager.validate_token_full(&tok); Ok(next.run(req).await) }\n",
            &fc_pallets,
            "AUTH-SHREDDED-JWT-REJECT-AND-CLEAR-SITE-DATA-001",
        ),
        probe_catches(
            "apps/product/app/src/routes/consumer/unseen112_set.rs",
            "pub async fn del_renamed(State(s): State<AppState>) -> Response { let _ = execute_full_account_deletion(&s, u, t).await; let h = build_cleared_auth_cookies_headers(); (h, Redirect::to(\"/login\")).into_response() }\n",
            &fc_pallets,
            "AUTH-SHREDDED-JWT-REJECT-AND-CLEAR-SITE-DATA-001",
        ),
        probe_catches(
            "apps/product/app/src/services/trust_score/unseen112_pers.rs",
            "fn finalize_renamed(prior_snapshot: Option<&S>, s: S) -> S { let prior_psi_trust = prior_snapshot.map(|x| x.psi_trust); let (e, v) = docas_expectation_validation(s.psi_trust, prior_psi_trust, &[]); s.lambda_est = fit_lambda(0.1, e, v); s }\n",
            &fc_pallets,
            "BIOSTAT-DOCAS-INNOVATION-AND-CATEGORY-PRECEDENCE-001",
        ),
        probe_catches(
            "apps/product/app/src/services/trust_score/unseen112_ddl.rs",
            "async fn save_renamed(conn: &Connection) { let _ = conn.execute(\"CREATE TABLE IF NOT EXISTS gtt_fin_estimator_state (user_id TEXT PRIMARY KEY)\", ()).await; }\n",
            &fc_pallets,
            "HOTPATH-STRICT-DDL-AND-CACHED-SCHEMA-ENSURE-001",
        ),
        probe_catches(
            "crates/sim-core/Cargo.toml",
            "[package]\nname = \"sim-core\"\nauthors = [\"FreshCredit Simulation Team\"]\n",
            &fc_pallets,
            "CLEAN-SEP-ALL-FOUNDATIONS-MANIFEST-AND-SRC-BIJECTION-001",
        ),
        [
            "GDPR-ATOMIC-TX-FK-CLOSURE-AND-PSEUDONYM-CERT-001",
            "AUTH-SHREDDED-JWT-REJECT-AND-CLEAR-SITE-DATA-001",
            "BIOSTAT-DOCAS-INNOVATION-AND-CATEGORY-PRECEDENCE-001",
            "HOTPATH-STRICT-DDL-AND-CACHED-SCHEMA-ENSURE-001",
            "CLEAN-SEP-ALL-FOUNDATIONS-MANIFEST-AND-SRC-BIJECTION-001",
        ]
        .into_iter()
        .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience),
    ];
    let pass = probes.into_iter().all(std::convert::identity);

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-182",
        "AIS v11.2 Atomic GDPR FK-Closure, Shredded-JWT, Clear-Site-Data, DOCAS Innovation, STRICT DDL & All-Foundation Manifest Watchman",
        "Asserts Round-112 atomic IMMEDIATE GDPR tx + offer_engagements/apple_music/p2p/chat/exports/scim_users closure, shredded-JWT rejection, Clear-Site-Data, non-canceling DOCAS EWMA innovation, STRICT DDL, and sim-* manifest purity",
        pass,
        "AIS v11.2 atomic-GDPR/shred-JWT/Clear-Site-Data/DOCAS/STRICT/manifest watchmen verified",
        "One or more AIS v11.2 watchmen failed",
    )
}

pub fn check_dtc_183_v113_zero_key_shadow_gdpr_embed_jwt_osv_delta_and_orthogonal_diversity(
) -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
    let probes = [
        probe_catches(
            "apps/product/app/src/services/unseen113_otp.rs",
            "pub fn hash_otp_code(p: &str, id: &str) -> String { compute_hex(p, id.as_bytes()).unwrap_or_else(|| hex::encode([0u8; 32])) }\n",
            &fc_pallets,
            "CRYPTO-NO-ZERO-KEY-FALLBACK-ALL-SURFACES-001",
        ),
        probe_catches(
            "apps/product/api/src/routes/embed/unseen113_h.rs",
            "pub async fn create_plaid_link_token_handler(State(s): State<AppState>, h: HeaderMap) { let _ = extract_and_verify_embed_token(&headers).await; }\n",
            &fc_pallets,
            "GDPR-SHADOW-NAMESPACE-SHRED-STAGING-AND-EMBED-JWT-001",
        ),
        probe_catches(
            "apps/product/app/src/services/trust_score/unseen113_ad.rs",
            "pub fn from_transactions_and_balances() { let merchant_diversity = outflow_category_key(tx); let _ = merchant_diversity; }\n",
            &fc_pallets,
            "BIOSTAT-ORTHOGONAL-MERCHANT-VS-CATEGORY-ENTROPY-001",
        ),
        probe_catches(
            "crates/agent-roles/src/unseen113_sec.rs",
            "pub async fn scan_osv_batch_with_store() { let _ = CAPTURE_OSV_ALL_HIT_IDS.scope(c, async {}); }\n",
            &ag_pallets,
            "AGENT-OSV-DELTA-FIRST-HYDRATION-AND-AFFECTED-SEVERITY-001",
        ),
        probe_catches(
            "apps/service/crm/src/logic-functions/package-lock.json",
            "{}\n",
            &fc_pallets,
            "BIOSTAT-MERCHANT-DIVERSITY-OUTFLOW-MM-AND-SINGLE-LOCKFILE-001",
        ),
        [
            "CRYPTO-NO-ZERO-KEY-FALLBACK-ALL-SURFACES-001",
            "GDPR-SHADOW-NAMESPACE-SHRED-STAGING-AND-EMBED-JWT-001",
            "AGENT-OSV-DELTA-FIRST-HYDRATION-AND-AFFECTED-SEVERITY-001",
            "BIOSTAT-ORTHOGONAL-MERCHANT-VS-CATEGORY-ENTROPY-001",
            "CLEAN-SEP-SINGLE-JS-LOCKFILE-ALL-DIRS-001",
        ]
        .into_iter()
        .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience),
    ];
    let pass = probes.into_iter().all(std::convert::identity);

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-183",
        "AIS v11.3 Zero-Key Elimination, Shadow/Embed GDPR, OSV Delta-First Hydration & Orthogonal Merchant Diversity Watchman",
        "Asserts Round-113 zero [0u8; 32] fallbacks, shadow/embed GDPR shred & namespace closure, OSV delta-first hydration + ecosystem severity, and orthogonal merchant_diversity",
        pass,
        "AIS v11.3 zero-key/shadow-embed-GDPR/OSV-delta/orthogonal-diversity watchmen verified",
        "One or more AIS v11.3 watchmen failed",
    )
}

pub fn check_dtc_184_v114_gdpr_alias_mcp_shred_secret_digest_causal_backdoor_and_manifests(
) -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let sim_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Research]);
    let emb_unseen = ["apps/", "product/api/src/routes/embed/unseen114.rs"].concat();
    let mcp_unseen = ["apps/", "product/mcp/src/unseen114_auth.rs"].concat();
    let mcp_dp_unseen = ["apps/", "product/mcp/src/tools/unseen114_dp.rs"].concat();
    let gdpr_unseen = ["crates/shared", "-wiring/src/unseen114_gdpr.rs"].concat();
    let probes = [
        probe_catches(
            &gdpr_unseen,
            "pub const SHARED_USER_ERASE_SQL: &[(&str, &str)] = &[(\"user_profile\", \"DELETE FROM user_profile\")]; pub async fn resolve_erasure_subject_ids() -> Vec<String> { vec![] }\n",
            &fc_pallets,
            "GDPR-PROFILE-EQUIV-CLASS-CLOSURE-001",
        ),
        probe_catches(
            &mcp_unseen,
            "pub async fn mcp_auth_middleware(req: Request, next: Next) -> Response { if agent_did_header.starts_with(\"did:\") {} next.run(req).await }\n",
            &fc_pallets,
            "MCP-SHREDDED-VAULT-REJECT-AND-SINGLE-TX-DP-001",
        ),
        probe_catches(
            &mcp_dp_unseen,
            "async fn run_dp_aggregate_and_noise() { let _ = canonical_cohort_count(c).await; reserve_privacy_budget_no_query_increment_with_preflight(); }\n",
            &fc_pallets,
            "MCP-SHREDDED-VAULT-REJECT-AND-SINGLE-TX-DP-001",
        ),
        probe_catches(
            &emb_unseen,
            "fn verify_partner_credentials_with(provided: &str, expected_key: &str) -> bool { constant_time_eq::constant_time_eq(provided.as_bytes(), expected_key.as_bytes()) }\n",
            &fc_pallets,
            "CRYPTO-FIXED-DIGEST-SECRET-COMPARE-001",
        ),
        probe_catches(
            "crates/sim-core/src/research/unseen114_causal.rs",
            "pub fn identify_confounders(&self, x: &str, y: &str) -> Vec<String> { if !self.graph.edges.is_empty() && self.is_directed_descendant(x, c) { return vec![]; } vec![] }\n",
            &sim_pallets,
            "BIOSTAT-CAUSAL-BACKDOOR-AND-GCOMP-TOTAL-VAR-001",
        ),
        probe_catches(
            "apps/simulator/Cargo.toml",
            "[package]\nname = \"simulator\"\nauthors = [\"FreshCredit Team\"]\n",
            &sim_pallets,
            "CLEAN-SEP-SIM-APP-MANIFEST-AND-AIS-PRECOMMIT-001",
        ),
        [
            "GDPR-PROFILE-EQUIV-CLASS-CLOSURE-001",
            "MCP-SHREDDED-VAULT-REJECT-AND-SINGLE-TX-DP-001",
            "CRYPTO-FIXED-DIGEST-SECRET-COMPARE-001",
            "BIOSTAT-CAUSAL-BACKDOOR-AND-GCOMP-TOTAL-VAR-001",
            "CLEAN-SEP-SIM-APP-MANIFEST-AND-AIS-PRECOMMIT-001",
        ]
        .into_iter()
        .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience),
    ];
    let pass = probes.into_iter().all(std::convert::identity);

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-184",
        "AIS v11.4 GDPR Alias Closure, MCP Shred/Single-TX DP, Fixed-Digest Secret Compare, Causal Backdoor/G-Comp Variance & Manifest Watchman",
        "Asserts Round-114 user_profile alias equivalence GDPR erasure, MCP shredded-vault/DID/single-TX DP, SHA-256 fixed-digest secret comparison, Pearl backdoor/G-comp total variance, and sim/AIS manifest purity",
        pass,
        "AIS v11.4 GDPR-alias/MCP-shred/secret-digest/causal-Gcomp/manifest watchmen verified",
        "One or more AIS v11.4 watchmen failed",
    )
}

pub fn check_dtc_185_v115_nurture_rfc8058_deliverability_lead_disambiguation_and_brevo_subdomain(
) -> DiagnosticTroubleCode {
    let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
    let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
    let probes = [
        probe_catches(
            "crates/agent-service/src/unseen115_unsub.rs",
            "async fn public_unsubscribe_get() { let _ = record_email_suppression(e, \"OPT_OUT\"); }\n",
            &ag_pallets,
            "EMAIL-NURTURE-RFC8058-ONECLICK-AND-GET-SAFE-001",
        ),
        probe_catches(
            "crates/agent-roles/src/unseen115_tun.rs",
            "pub async fn send_entity_nurture_email_with_cap() { let _ = keyring.secretary_email(); }\n",
            &ag_pallets,
            "EMAIL-NURTURE-SUBDOMAIN-HITL-AND-DELIVERABILITY-GATE-001",
        ),
        probe_catches(
            "crates/agent-mcp/src/unseen115_ana.rs",
            "pub fn compute_fellegi_sunter_identity_confidence(ev: &IdentityEvidence) -> f64 { 0.9 }\n",
            &ag_pallets,
            "LEAD-ENTITY-RESOLUTION-AND-NURTURE-EMAIL-PROPAGATION-001",
        ),
        probe_catches(
            "crates/shigaki-srv/src/ops/unseen115_brevo.rs",
            "async fn provision_brevo_async(spec: EntitySpec) { let dom = spec.nurture_subdomain; let _ = format!(\"zones?name={dom}\"); }\n",
            &srv_pallets,
            "SRV-BREVO-SUBDOMAIN-CF-ZONE-AND-EDGE-PARITY-001",
        ),
        [
            "EMAIL-NURTURE-RFC8058-ONECLICK-AND-GET-SAFE-001",
            "EMAIL-NURTURE-SUBDOMAIN-HITL-AND-DELIVERABILITY-GATE-001",
            "LEAD-ENTITY-RESOLUTION-AND-NURTURE-EMAIL-PROPAGATION-001",
            "SRV-BREVO-SUBDOMAIN-CF-ZONE-AND-EDGE-PARITY-001",
        ]
        .into_iter()
        .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience),
    ];
    let pass = probes.into_iter().all(std::convert::identity);

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-185",
        "AIS v11.5 Subdomain Nurture RFC 8058, Deliverability Governor, Lead Disambiguation & Brevo Apex Zone Watchman",
        "Asserts Round-115 prefetch-safe RFC 8058 one-click unsubscribe, @updates. HITL/enclave/deliverability gate, Fellegi-Sunter temporal employment + Stage 2 email propagation, and Brevo apex CF zone + edge parity",
        pass,
        "AIS v11.5 nurture-RFC8058/deliverability/lead-disambiguation/Brevo-subdomain watchmen verified",
        "One or more AIS v11.5 watchmen failed",
    )
}

pub fn check_dtc_186_v116_outbox_defer_fellegi_domain_rfc2047_and_edge_unsub(
) -> DiagnosticTroubleCode {
    let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
    let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
    let probes = [
        probe_catches(
            "crates/agent-service/src/unseen116_sched.rs",
            "async fn process_due_outbox_jobs_full() { if job.kind == \"NURTURE_EMAIL\" { let _ = store.mark_failed(); } }\n",
            &ag_pallets,
            "NURTURE-OUTBOX-RATE-DEFER-AND-HALT-001",
        ),
        probe_catches(
            "crates/agent-roles/src/unseen116_handoff.rs",
            "async fn process_qualified_lead_handoff() { let ev = IdentityEvidence { match_confidence: if is_apollo_saved { \"high\" } else { \"medium\" }, apollo_primary_domain: &email_domain }; stage_nurture_email_in_twenty_crm().await; }\n",
            &ag_pallets,
            "LEAD-FELLEGI-DOMAIN-AND-VERIFIED-NURTURE-001",
        ),
        probe_catches(
            "crates/agent-roles/src/unseen116_rfc2047.rs",
            "pub fn build_nurture_rfc5322_headers() -> (String, String) { let s = format!(\"From: \\\"{d}\\\"\\r\\nSubject: {subj}\"); (\"m\".into(), s) }\n",
            &ag_pallets,
            "EMAIL-RFC2047-7BIT-AND-CADENCE-CAP-001",
        ),
        probe_catches(
            "infra/cloudflare/failover-worker.js",
            "function isPublicBurstGet(h, m, p) { return true; }\nfunction isAgentWebhookPathname(p) { return p.startsWith(\"/webhooks/brevo/\"); }\nfunction isWebhookRoute(h, m, p) { return p.startsWith(\"/webhooks/\"); }\n",
            &srv_pallets,
            "EDGE-RFC8058-ONECLICK-BUFFER-AND-PUBLIC-NO-BURST-001",
        ),
        [
            "NURTURE-OUTBOX-RATE-DEFER-AND-HALT-001",
            "LEAD-FELLEGI-DOMAIN-AND-VERIFIED-NURTURE-001",
            "EMAIL-RFC2047-7BIT-AND-CADENCE-CAP-001",
            "EDGE-RFC8058-ONECLICK-BUFFER-AND-PUBLIC-NO-BURST-001",
        ]
        .into_iter()
        .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience),
    ];
    let pass = probes.into_iter().all(std::convert::identity);

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-186",
        "AIS v11.6 Nurture Outbox Defer/Halt, Fellegi Domain Purity, RFC 2047 + Cadence Cap & Edge RFC 8058 Watchman",
        "Asserts Round-116 transient warmup/cooldown outbox deferral + halt cancel, independent apollo_primary_domain + verified cold nurture + dedup, 7-bit RFC 2047 headers + 72h/4-touch cap, and edge RFC 8058 buffer + no-burst",
        pass,
        "AIS v11.6 nurture-defer/Fellegi-domain/RFC2047-cadence/edge-RFC8058 watchmen verified",
        "One or more AIS v11.6 watchmen failed",
    )
}

pub fn check_dtc_187_v117_clean_crate_dedup_async_shred_local_sync_and_meta_dl(
) -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let res_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Research]);
    let probes = [
        probe_catches(
            "crates/unseen117_dup/Cargo.toml",
            "[package]\nname = \"freshcredit-consistency\"\nversion = \"0.1.0\"\n",
            &fc_pallets,
            "CLEAN-SEP-NO-EXTRACTED-CRATE-REDUPLICATION-001",
        ),
        probe_catches(
            "apps/product/app/src/services/unseen117_udb.rs",
            "impl UserDatabaseService { async fn resolve_vault_connection_info(&self, user_id: &str) { if let Some(info) = self.cached_vault_info(user_id) { return Ok(info); } } }\n",
            &fc_pallets,
            "GDPR-VAULT-CHOKEPOINT-AND-ASYNC-SHRED-001",
        ),
        probe_catches(
            "apps/product/app/src/services/unseen117_sync.rs",
            "impl SyncOrchestrator { pub async fn set_status(&self, user_id: &str) { conn.execute(\"INSERT INTO connection_sync_state\", ()).await; } }\n",
            &fc_pallets,
            "GDPR-VAULT-CHOKEPOINT-AND-ASYNC-SHRED-001",
        ),
        probe_catches(
            "relocated/r117/js/libsql-browser-opfs.js",
            "async function executeCloudQueryViaProxy() { const c = localStorage.getItem(SYNC_CURSORS_KEY); if (response.status === 401 || response.status === 403) { return null; } }\n",
            &fc_pallets,
            "LOCAL-FIRST-USER-SCOPED-CURSORS-AND-SHRED-HALT-001",
        ),
        probe_catches(
            "crates/sim-core/src/meta_analysis/unseen117_agg.rs",
            "impl MetaAggregator { pub fn aggregate_effect_sizes(&self, metric: &str) -> Option<MetaEffectSize> { let w = sample_sizes.iter().map(|&n| if n > 0 { (n as f64) / 4.0 } else { 1.0 }).collect(); None } }\n",
            &res_pallets,
            "BIOSTAT-META-DL-HEDGES-AND-COCHRAN-QI-001",
        ),
        probe_catches(
            "crates/sim-service/src/validation/meta/unseen117_ana.rs",
            "impl MetaAnalyzer { fn build_individual_study_results(studies: &[Study], weights: &[f64], pooled_effect: f64) { let q_contribution = w * (s.effect_size - pooled_effect).powi(2); } }\n",
            &res_pallets,
            "BIOSTAT-META-DL-HEDGES-AND-COCHRAN-QI-001",
        ),
        [
            "CLEAN-SEP-NO-EXTRACTED-CRATE-REDUPLICATION-001",
            "GDPR-VAULT-CHOKEPOINT-AND-ASYNC-SHRED-001",
            "LOCAL-FIRST-USER-SCOPED-CURSORS-AND-SHRED-HALT-001",
            "BIOSTAT-META-DL-HEDGES-AND-COCHRAN-QI-001",
        ]
        .into_iter()
        .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience),
    ];
    let pass = probes.into_iter().all(std::convert::identity);

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-187",
        "AIS v11.7 Extracted-Crate Dedup, Chokepoint/Async Shred, User-Scoped Local Sync & Meta-DL/Cochran-Qi Watchman",
        "Asserts Round-117 zero re-duplication of freshprotocol crates, UserDatabaseService/async-job shred gates, user-scoped browser cursors + VAULT_SHREDDED halt, and DerSimonian-Laird + Cochran Q_i invariants",
        pass,
        "AIS v11.7 clean-crate-dedup/async-shred/local-sync/meta-DL watchmen verified",
        "One or more AIS v11.7 watchmen failed",
    )
}

pub fn check_dtc_188_v118_brevo_wire_optout_reply_halt_fellegi_and_rfc8058_intent(
) -> DiagnosticTroubleCode {
    let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
    let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
    let probes = [
        probe_catches(
            "crates/agent-core/src/unseen118_brevo.rs",
            "pub fn update_nurture_delivery_status(ev: &str) { let _ = match ev { \"hardBounce\" => \"HARD_BOUNCE\", _ => \"EVENT\" }; }\n",
            &ag_pallets,
            "BREVO-WEBHOOK-WIRE-SNAKE-CASE-AND-IDEMPOTENT-PUT-001",
        ),
        probe_catches(
            "crates/agent-core/src/unseen118_halt.rs",
            "pub fn record_lead_engagement_halt(&self, contact_key: &str) { let k = contact_key.trim().to_ascii_lowercase(); }\n",
            &ag_pallets,
            "NURTURE-BIDIRECTIONAL-OPTOUT-AND-BARE-EMAIL-REPLY-HALT-001",
        ),
        probe_catches(
            "crates/agent-mcp/src/unseen118_enrich.rs",
            "fn build_enriched_person_patch() { let _ = score_lead_deterministically(&LeadScoreInput { entity: EntitySlug::FreshcreditCom }); }\n",
            &ag_pallets,
            "CLEAN-SEP-ENRICH-NO-HARDCODED-ENTITY-AND-POSTFIX-SENDER-SASL-001",
        ),
        probe_catches(
            "crates/agent-mcp/src/unseen118_score.rs",
            "pub fn score_lead_deterministically() { let _ = combined.contains(\"ai\"); }\n",
            &ag_pallets,
            "LEAD-FELLEGI-NO-DOMAIN-ECHO-AND-WORD-BOUNDARY-ICP-001",
        ),
        probe_catches(
            "crates/agent-service/src/unseen118_unsub.rs",
            "async fn public_unsubscribe_post() { let _ = record_email_suppression(e, \"OPT_OUT\"); }\n",
            &ag_pallets,
            "RFC8058-ONECLICK-BODY-INTENT-AND-SUBDOMAIN-DNS-VERIFY-001",
        ),
        probe_catches(
            "crates/shigaki-srv/src/ops/unseen118_brevo.rs",
            "fn sync_postfix_sasl() { let _ = \"/etc/postfix/sasl_passwd\"; }\n",
            &srv_pallets,
            "CLEAN-SEP-ENRICH-NO-HARDCODED-ENTITY-AND-POSTFIX-SENDER-SASL-001",
        ),
        [
            "BREVO-WEBHOOK-WIRE-SNAKE-CASE-AND-IDEMPOTENT-PUT-001",
            "NURTURE-BIDIRECTIONAL-OPTOUT-AND-BARE-EMAIL-REPLY-HALT-001",
            "CLEAN-SEP-ENRICH-NO-HARDCODED-ENTITY-AND-POSTFIX-SENDER-SASL-001",
            "LEAD-FELLEGI-NO-DOMAIN-ECHO-AND-WORD-BOUNDARY-ICP-001",
            "RFC8058-ONECLICK-BODY-INTENT-AND-SUBDOMAIN-DNS-VERIFY-001",
        ]
        .into_iter()
        .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience),
    ];
    let pass = probes.into_iter().all(std::convert::identity);

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-188",
        "AIS v11.8 Brevo Wire Snake-Case/PUT, Bidirectional Opt-Out & Reply Halt, Entity Enrich/SASL, Fellegi Word-Boundary & RFC 8058 Intent Watchman",
        "Asserts Round-118 Brevo snake_case + idempotent PUT, bare-email reply halt + live Twenty opt-out check, entity-agnostic enrich + Postfix sender SASL, non-tautological Fellegi + word-boundary ICP, and RFC 8058 One-Click body intent + subdomain DNS verification",
        pass,
        "AIS v11.8 Brevo-wire/opt-out-reply-halt/entity-SASL/Fellegi/RFC8058-intent watchmen verified",
        "One or more AIS v11.8 watchmen failed",
    )
}

pub fn check_dtc_189_v119_phantom_subdomains_edge_loop_besag_social_and_meetings(
) -> DiagnosticTroubleCode {
    let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
    let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
    let probes = [
        probe_catches(
            "zaplit-com/cloudbuild.yaml",
            "SOVEREIGN_AGENT_FEED_URL=https://agents.zaplit.com\n",
            &srv_pallets,
            "CLEAN-SEP-NO-PHANTOM-AGENT-SUBDOMAINS-001",
        ),
        probe_catches(
            "infra/cloudflare/failover-worker.js",
            "async function handleIndependentEntityFetch(request, url, host) { if (!isAgentWebhook && STATELESS_GCP_FALLBACK[host]) { return proxyToFallback(); } }\n",
            &srv_pallets,
            "EDGE-AGENT-PUBLIC-PATHS-NO-STATELESS-LOOP-001",
        ),
        probe_catches(
            "crates/agent-service/src/unseen119_twilio.rs",
            "async fn webhook_twilio_sms() { let full_url = \"https://webhooks.freshcredit.com\"; let _ = check_twilio_webhook_sig(auth_token, &full_url, &form, sig); }\n",
            &ag_pallets,
            "TWILIO-WEBHOOK-HOST-AWARE-HMAC-001",
        ),
        probe_catches(
            "crates/agent-roles/src/unseen119_crm.rs",
            "async fn sync_twenty_people_cursor() { let _ = mcp.call_tool(r, \"crm.people_cursor\", &j).await; }\n",
            &ag_pallets,
            "NURTURE-STAGE24-SUPPRESSION-AND-TWENTY-OPTOUT-SYNC-001",
        ),
        probe_catches(
            "crates/agent-core/src/unseen119_cell.rs",
            "pub fn cancel_scheduled_meeting(&self, booking_uid: &str) { let _ = conn.execute(\"UPDATE scheduled_meetings SET status=?2 WHERE booking_uid=?1\", p); }\n",
            &ag_pallets,
            "CELL-STORE-MEETING-ENTITY-GUARD-001",
        ),
        probe_catches(
            "crates/agent-service/src/unseen119_sweeps.rs",
            "pub fn compute_by_fdr_summary(store: &OutboxStore) -> (usize, usize) { let eligible_p_vals = phipson_smyth_platform_pvals(&d, e, 0.05); (by_hits, snips.len()) }\n",
            &ag_pallets,
            "BANDIT-SEQ-PERM-SUPERUNIFORM-AND-FDR-COUNT-001",
        ),
        probe_catches(
            "crates/agent-roles/src/unseen119_social.rs",
            "async fn publish_bluesky() { let _ = client.post(\"createRecord\"); }\n",
            &ag_pallets,
            "SOCIAL-PUBLISH-URL-SAFE-CLIP-AND-IG-READY-001",
        ),
        probe_catches(
            "crates/agent-service/src/unseen119_repos.rs",
            "pub async fn sweep_platform_health() { let _ = std::env::var(\"GITHUB_AUDIT_REPOS\").unwrap_or_else(|_| vec![\"FreshCredit/simulator\".to_string()]); }\n",
            &ag_pallets,
            "CLEAN-SEP-SWEEPS-KEYRING-AND-ACTIVE-REPOS-001",
        ),
        [
            "CLEAN-SEP-NO-PHANTOM-AGENT-SUBDOMAINS-001",
            "EDGE-AGENT-PUBLIC-PATHS-NO-STATELESS-LOOP-001",
            "TWILIO-WEBHOOK-HOST-AWARE-HMAC-001",
            "NURTURE-STAGE24-SUPPRESSION-AND-TWENTY-OPTOUT-SYNC-001",
            "CELL-STORE-MEETING-ENTITY-GUARD-001",
            "BANDIT-SEQ-PERM-SUPERUNIFORM-AND-FDR-COUNT-001",
            "SOCIAL-PUBLISH-URL-SAFE-CLIP-AND-IG-READY-001",
            "CLEAN-SEP-SWEEPS-KEYRING-AND-ACTIVE-REPOS-001",
        ]
        .into_iter()
        .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience),
    ];
    let pass = probes.into_iter().all(std::convert::identity);

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-189",
        "AIS v11.9 Phantom Subdomains, Edge Public No-Loop, Twilio Host-Aware HMAC, Stage 2-4 Opt-Out Sync, Meeting Entity Guard, Besag-Clifford FDR, Social Wire Limits & Active Sweeps Watchman",
        "Asserts all 8 Round-119 cross-repo, edge failover, statistical Besag-Clifford, wire-protocol, and tenant-isolation rules",
        pass,
        "AIS v11.9 phantom-subdomain/edge-loop/Twilio-HMAC/optout-sync/meeting-guard/Besag-Clifford/social-wire/active-sweeps watchmen verified",
        "One or more AIS v11.9 watchmen failed",
    )
}

pub fn check_dtc_190_v120_vault_backup_satellite_auth_ab_holm_and_cv_metrics(
) -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let res_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Research]);
    let probes = [
        probe_catches(
            "relocated/r120/js/vault-backup.js",
            "var MAGIC = 'FCVB1'; async function sealVaultBackupPayload() { return crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plaintext); }\n",
            &fc_pallets,
            "CLIENT-VAULT-BACKUP-AAD-AND-ALLOWLIST-001",
        ),
        probe_catches(
            "apps/service/vote/src/unseen120_auth.rs",
            "fn verify_secret_header(s: &str, p: &str) -> bool { let sb = s.as_bytes(); let pb = p.as_bytes(); for i in 0..sb.len().min(pb.len()) {} true }\n",
            &fc_pallets,
            "SATELLITE-AUTH-CT-DIGEST-AND-RFC8725-001",
        ),
        probe_catches(
            "apps/product/blockchain/src/unseen120_helpers.rs",
            "pub fn validate_jwt(token: &str) -> bool { let validation = Validation::new(Algorithm::HS256); let _ = BLOCKCHAIN_JWT_ISSUER; true }\n",
            &fc_pallets,
            "SATELLITE-AUTH-CT-DIGEST-AND-RFC8725-001",
        ),
        probe_catches(
            "apps/product/engine/src/usecases/unseen120_ab.rs",
            "pub fn evaluate_ab_test_summary(results: &[OfferAbTestResult]) { let active_arms = active_treatment_arms(results, None); let _ = holm_adjust_p_values(&[]); }\n",
            &fc_pallets,
            "BIOSTAT-AB-MULTIARM-HOLM-AND-CV-METRICS-001",
        ),
        probe_catches(
            "crates/sim-service/src/validation/cross_validation/unseen120_metrics.rs",
            "impl RegressionMetrics { pub fn explained_variance(p: &Predictions) -> f64 { let var_res = 2.0; let var_tot = 1.0; (1.0 - (var_res / var_tot)).clamp(0.0, 1.0) } }\n",
            &res_pallets,
            "BIOSTAT-AB-MULTIARM-HOLM-AND-CV-METRICS-001",
        ),
        probe_catches(
            "crates/sim-service/src/validation/cross_validation/unseen120_roc.rs",
            "impl ClassificationMetrics { pub fn roc_auc(predictions: &Predictions) -> f64 { let label = predictions.true_values[i] >= 0.5; scores.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap()); 0.5 } }\n",
            &res_pallets,
            "BIOSTAT-AB-MULTIARM-HOLM-AND-CV-METRICS-001",
        ),
        [
            "CLIENT-VAULT-BACKUP-AAD-AND-ALLOWLIST-001",
            "SATELLITE-AUTH-CT-DIGEST-AND-RFC8725-001",
            "BIOSTAT-AB-MULTIARM-HOLM-AND-CV-METRICS-001",
        ]
        .into_iter()
        .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience),
    ];
    let pass = probes.into_iter().all(std::convert::identity);

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-190",
        "AIS v12.0 Client Vault Backup AAD/Allowlist, Satellite Auth CT-Digest/RFC8725 & AB Multi-Arm Holm/CV Metrics Watchman",
        "Asserts Round-120 client vault backup AES-GCM AAD + table allowlist + key zeroization, satellite/blockchain SHA-256 CT auth + RFC 8725 nbf/iat, and multi-arm sequential AB Holm FWER + CV roc_auc/explained_variance accuracy",
        pass,
        "AIS v12.0 vault-backup-AAD/satellite-auth/AB-Holm/CV-metrics watchmen verified",
        "One or more AIS v12.0 watchmen failed",
    )
}

pub fn check_dtc_191_v121_toolchain_org_sat_imap_sieve_openalex_stat_and_mcp_mrr(
) -> DiagnosticTroubleCode {
    let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
    let res_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents, PalletKind::Research]);
    let probes = [
        probe_catches(
            "rust-toolchain.toml",
            "[toolchain]\nchannel = \"1.91\"\n",
            &ag_pallets,
            "RUST-WORKSPACE-TOOLCHAIN-COMPONENTS-001",
        ),
        !probe_catches(
            "rust-toolchain.toml",
            "[toolchain]\nchannel = \"1.91\"\n",
            &res_pallets,
            "RUST-WORKSPACE-TOOLCHAIN-COMPONENTS-001",
        ),
        probe_catches(
            "crates/agent-mcp/src/unseen121_sat.rs",
            "fn repos(e: EntitySlug) -> &'static [&'static str] { match e { EntitySlug::FreshcreditOrg => &[\"devonshigaki/freshcredit\"], _ => &[] } }\n",
            &ag_pallets,
            "CLEAN-SEP-ORG-SAT-AND-ENRICH-ENTITY-001",
        ),
        probe_catches(
            "crates/agent-roles/src/unseen121_imap.rs",
            "pub(crate) fn should_trash_secretary_garbage(msg: &ParsedSecretaryMail) -> bool { is_automated_sender_or_header(&msg.from_hdr, \"\", &msg.list_unsub) }\n",
            &ag_pallets,
            "IMAP-HEADER-SIEVE-BIJECTION-001",
        ),
        probe_catches(
            "crates/eventmanager-agent/src/unseen121_oa.rs",
            "pub fn disambiguate_openalex_authors(api_json: &Value, target_institution: Option<&str>) -> Option<AcademicLineageMatch> { results.iter().find(|_| false).or_else(|| results.first())?; None }\n",
            &ag_pallets,
            "AGENT-OPENALEX-FAILCLOSED-DISAMBIG-001",
        ),
        probe_catches(
            "crates/agent-core/src/unseen121_ver.rs",
            "fn verify_statistical_claims_with_mode(text: &str) { let _ = text.strip_prefix(\"p<\"); }\n",
            &ag_pallets,
            "AI-CLAIM-STAT-INEQUALITY-AND-SIGN-001",
        ),
        probe_catches(
            "crates/agent-mcp/src/unseen121_mrr.rs",
            "pub fn summarize_stripe_subscriptions(subs: &[Value]) -> (usize, i64) { (0, 0) }\n",
            &ag_pallets,
            "MCP-LINKEDIN-UGC-REDDIT-REFRESH-AND-STRIPE-NET-MRR-001",
        ),
        [
            "RUST-WORKSPACE-TOOLCHAIN-COMPONENTS-001",
            "CLEAN-SEP-ORG-SAT-AND-ENRICH-ENTITY-001",
            "IMAP-HEADER-SIEVE-BIJECTION-001",
            "AGENT-OPENALEX-FAILCLOSED-DISAMBIG-001",
            "AI-CLAIM-STAT-INEQUALITY-AND-SIGN-001",
            "MCP-LINKEDIN-UGC-REDDIT-REFRESH-AND-STRIPE-NET-MRR-001",
        ]
        .into_iter()
        .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience),
    ];
    let pass = probes.into_iter().all(std::convert::identity);

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-191",
        "AIS v12.1 Toolchain Parity, Org Satellite/Enrich Entity, IMAP Sieve Bijection, OpenAlex Fail-Closed, Stat Inequality/Sign & MCP Analytics/Stripe Net MRR Watchman",
        "Asserts Round-121 agents/shigaki-srv rust-toolchain components, FreshcreditOrg satellite repo + entity-scoped enrich, IMAP header-to-sieve bijection, fail-closed OpenAlex disambiguation, p<=/p>=/p>/signed verifier parsing, and LinkedIn ugcPosts + Reddit 401 refresh + Stripe net MRR",
        pass,
        "AIS v12.1 toolchain/org-sat/imap-sieve/openalex/stat-verifier/mcp-mrr watchmen verified",
        "One or more AIS v12.1 watchmen failed",
    )
}

pub fn check_dtc_192_v122_reverse_dag_sw_cache_gdpr_410_and_biostat_cv() -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let res_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Research]);
    let probes = [
        probe_catches(
            "crates/sim-core/Cargo.toml",
            "[package]\nname = \"sim-core\"\n[dependencies]\nengine-ports = { path = \"../engine-ports\" }\n",
            &res_pallets,
            "CLEAN-SEP-9REPO-REVERSE-DAG-AND-GHOST-DIR-001",
        ),
        probe_catches(
            "apps/product/app/static/service-worker.js",
            "const AGENT_KNOWLEDGE_CACHE = 'agent-knowledge-v1'; self.addEventListener('fetch', () => { if (url.pathname.startsWith('/api/')) { caches.open(CACHE_NAME); } });\n",
            &fc_pallets,
            "SW-NO-AUTHENTICATED-API-CACHE-AND-LOGOUT-PURGE-001",
        ),
        probe_catches(
            "apps/product/app/src/middleware/auth/impls.rs",
            "async fn handle_valid_claims_auth() { if is_web_vault_shredded(&app_state, &claims.sub).await { return Err(redirect_to_login()); } }\n",
            &fc_pallets,
            "GDPR-API-SHRED-410-AND-VAULT-WRITER-GATE-001",
        ),
        probe_catches(
            "apps/product/api/src/services/user_vault.rs",
            "impl UserVaultWriter { pub async fn write_normalized_health(&self) { ensure_healthkit_tables(&conn).await; } }\n",
            &fc_pallets,
            "GDPR-API-SHRED-410-AND-VAULT-WRITER-GATE-001",
        ),
        probe_catches(
            "crates/sim-service/src/validation/cross_validation/splitter.rs",
            "impl StratifiedKFold { fn split(&self) { for (i, label) in stratify.iter().enumerate() { class_indices.insert(label, i); } } }\n",
            &res_pallets,
            "BIOSTAT-CV-STRATIFIED-BOUNDS-META-R2-AND-FINITE-OUTLIERS-001",
        ),
        probe_catches(
            "crates/sim-core/src/stats.rs",
            "pub fn detect_outliers(values: &[f32]) -> Vec<usize> { let mut sorted = values.to_vec(); sorted.sort_by(|a, b| a.partial_cmp(b).unwrap()); let _ = quantile_type7_f32(&sorted, 0.25); vec![] }\n",
            &res_pallets,
            "BIOSTAT-CV-STRATIFIED-BOUNDS-META-R2-AND-FINITE-OUTLIERS-001",
        ),
        [
            "CLEAN-SEP-9REPO-REVERSE-DAG-AND-GHOST-DIR-001",
            "SW-NO-AUTHENTICATED-API-CACHE-AND-LOGOUT-PURGE-001",
            "GDPR-API-SHRED-410-AND-VAULT-WRITER-GATE-001",
            "BIOSTAT-CV-STRATIFIED-BOUNDS-META-R2-AND-FINITE-OUTLIERS-001",
        ]
        .into_iter()
        .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience),
    ];
    let pass = probes.into_iter().all(std::convert::identity);

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-192",
        "AIS v12.2 9-Repo Reverse DAG, SW API Isolation, 410 VAULT_SHREDDED & CV/Meta/Outliers Watchman",
        "Asserts Round-122 reverse-DAG manifest/import isolation, SW /api/* network-only + logout purge, 410 VAULT_SHREDDED middleware & API vault-writer shred guards, and CV/meta/outlier statistical soundness",
        pass,
        "AIS v12.2 reverse-DAG/SW-cache/410-shred/CV-meta-outliers watchmen verified",
        "One or more AIS v12.2 watchmen failed",
    )
}

pub fn check_dtc_193_v123_ai_slot_opendkim_github_ssot_edge_replay_and_sablier(
) -> DiagnosticTroubleCode {
    let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
    let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
    let probes = [
        probe_catches(
            "crates/agent-service/src/unseen123_gw.rs",
            "pub async fn ai_chat_completions() { let tools_val = Value::Array(merged_tools); }\n",
            &ag_pallets,
            "AI-LOCAL-TOOL-COMPACT-AND-SLOT-FLOOR-001",
        ),
        probe_catches(
            "crates/agent-core/src/unseen123_inf.rs",
            "pub async fn chat_raw_openai_stream_for() { let slot_budget = 20_000usize.saturating_sub(tools_chars).max(8_000); }\n",
            &ag_pallets,
            "AI-LOCAL-TOOL-COMPACT-AND-SLOT-FLOOR-001",
        ),
        probe_catches(
            "infra/mail/user-patches.sh",
            "#!/usr/bin/env bash\npostconf -e 'smtp_tls_security_level = encrypt'\n",
            &srv_pallets,
            "MAIL-RFC8058-OPENDKIM-UNSUB-AND-SUBDOMAIN-SIGN-001",
        ),
        probe_catches(
            "crates/agent-roles/src/unseen123_sec.rs",
            "fn entity_canonical_github_repo(e: EntitySlug) -> &'static str { \"zaplit/zaplit\" }\n",
            &ag_pallets,
            "CLEAN-SEP-GITHUB-REPO-SSOT-NO-404-SLUGS-001",
        ),
        probe_catches(
            "crates/shigaki-srv/src/ops/unseen123_dep.rs",
            "fn ensure_agent_host_storage_and_secrets() { let _ = \"sovereign-agent-secrets\"; }\n",
            &srv_pallets,
            "EDGE-REPLAY-SECRET-DEPLOY-PREFLIGHT-001",
        ),
        probe_catches(
            "crates/agent-roles/src/unseen123_crm.rs",
            "async fn sync() { let _ = governor.wake_satellite_blocking(\"x\", \"crm\", \"g\", \"5m\").await; }\n",
            &ag_pallets,
            "AGENT-SABLIER-WAKE-AND-DRAFT-HYGIENE-001",
        ),
        [
            "AI-LOCAL-TOOL-COMPACT-AND-SLOT-FLOOR-001",
            "MAIL-RFC8058-OPENDKIM-UNSUB-AND-SUBDOMAIN-SIGN-001",
            "CLEAN-SEP-GITHUB-REPO-SSOT-NO-404-SLUGS-001",
            "EDGE-REPLAY-SECRET-DEPLOY-PREFLIGHT-001",
            "AGENT-SABLIER-WAKE-AND-DRAFT-HYGIENE-001",
        ]
        .into_iter()
        .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience),
    ];
    let pass = probes.into_iter().all(std::convert::identity);

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-193",
        "AIS v12.3 AI Slot Tool-Compact/Floor, OpenDKIM RFC8058 List-Unsubscribe, GitHub SSOT, Edge Replay Preflight & Sablier/Draft Hygiene Watchman",
        "Asserts Round-123 AI gateway tool-schema compaction + slot floors, OpenDKIM RFC 8058 List-Unsubscribe & @updates.<domain> SigningTable, GitHub repo SSOT without 404 slugs, EDGE_REPLAY_SECRET deploy preflight, and checked Sablier wakes + outbound draft hygiene",
        pass,
        "AIS v12.3 ai-slot/opendkim-rfc8058/github-ssot/edge-replay/sablier-hygiene watchmen verified",
        "One or more AIS v12.3 watchmen failed",
    )
}

pub(super) fn check_dtc_194_v124_crm_stage_a_external_lock_daily7_and_freshprotocol(
) -> DiagnosticTroubleCode {
    use crate::boundary_rules::scan_file_boundaries;
    use crate::pallets::PalletKind;
    use crate::reconciler::{classify_rule_tier, RulePriorityTier};
    use std::collections::BTreeSet;
    use std::path::Path;

    let agents_pallets = BTreeSet::from([PalletKind::Agents, PalletKind::Core]);
    let srv_pallets = BTreeSet::from([PalletKind::SovereignSrv, PalletKind::Core]);
    let probes = [
        !scan_file_boundaries(
            Path::new("."),
            Path::new("crates/agent-roles/src/crm_hygiene.rs"),
            "async fn verify_twenty_content_schema() -> Result<usize, String> { Ok(16) }\n",
            &agents_pallets,
        )
        .is_empty(),
        !scan_file_boundaries(
            Path::new("."),
            Path::new("crates/agent-core/src/entity_cell_crypto.rs"),
            "pub fn is_nurture_subdomain_ready(&self) -> bool { match self.secret(\"NURTURE_ENABLED\") { Some(v) => v == \"1\", None => true } }\n",
            &agents_pallets,
        )
        .is_empty(),
        !scan_file_boundaries(
            Path::new("."),
            Path::new("crates/agent-service/src/zaplit_ui.rs"),
            "pub async fn zaplit_overview_api() -> Json<Value> { Json(json!({})) }\n",
            &agents_pallets,
        )
        .is_empty(),
        !scan_file_boundaries(
            Path::new("."),
            Path::new("infra/k8s/06-blockchain.yaml"),
            "metadata:\n  name: substrate-node-eve\n  namespace: zaplit\nspec:\n  containers:\n    - name: substrate-node\n",
            &srv_pallets,
        )
        .is_empty(),
        [
            "CRM-STAGE-A-ZERO-CREDIT-GUARD-AND-SCHEMA-CHECK-001",
            "OUTBOUND-EXTERNAL-CONTACT-FAILCLOSED-LOCK-001",
            "DAILY-SEVEN-HITL-REPORTS-AND-UI-AUTH-001",
            "FRESHPROTOCOL-DAG-AND-K8S-ZAPLIT-ISOLATION-001",
        ]
        .into_iter()
        .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience),
        super::probes_core_ext::cached_holdout_suite_42().2 >= 1.0,
    ];
    let pass = probes.into_iter().all(std::convert::identity);

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-194",
        "AIS v12.4 CRM Stage-A Zero-Credit Guard, Fail-Closed External Contact Lock, 7 Daily HITL Reports & FreshProtocol/Zaplit Isolation Watchman",
        "Asserts Round-124 Twenty schema leadTier & watermark parity, Stage-A zero-credit quarantine, fail-closed external contact lock, 7 daily HITL report categories + bearer auth, and fresh-protocol-spec DAG + substrate-node-eve isolation",
        pass,
        "AIS v12.4 crm-stage-a/external-lock/daily7/freshprotocol watchmen verified",
        "One or more AIS v12.4 watchmen failed",
    )
}

pub(super) fn check_dtc_195_v125_fc_bola_shred_storage_biostat_and_sync() -> DiagnosticTroubleCode {
    use crate::reconciler::{classify_rule_tier, RulePriorityTier};
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let res_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Research]);
    let probes = [
        probe_catches(
            "relocated/r125/bc_hlp.rs",
            "pub async fn api_key_auth_middleware(req: Request, next: Next) -> Response { if !validate_api_key(\"x\") { return err(); } next.run(req).await }\n",
            &fc_pallets,
            "BLOCKCHAIN-ANCHOR-BOLA-AND-APIKEY-CLAIMS-001",
        ),
        probe_catches(
            "relocated/r125/dp.rs",
            "async fn resolve_live_tenant_roots_and_shred_check() -> Result<()> { match is_user_vault_shredded().await { Ok(true) => Err(()), Ok(false) => Ok(()), Err(_) => {} } Ok(()) }\n",
            &fc_pallets,
            "DATAPLANE-SHRED-FAILCLOSED-AND-503-DISTINCTION-001",
        ),
        probe_catches(
            "relocated/r125/feed.js",
            "const K = 'fc_payments_vault_cursor'; const c = localStorage.getItem(K);\n",
            &fc_pallets,
            "BROWSER-STORAGE-SCOPED-CURSORS-AND-NO-PII-LOCALSTORAGE-001",
        ),
        probe_catches(
            "relocated/r125/stab.rs",
            "impl OddsRatio { fn _marker(&self) {} }\nimpl EffectSize for OddsRatio { fn calculate(&self, freq: &[[usize; 2]; 2]) -> f64 { (freq[0][0] as f64 + 0.5) / (freq[0][1] as f64 + 0.5) } }\n",
            &res_pallets,
            "BIOSTAT-STABILITY-ODDSRATIO-AND-SOBOL-MISSING-001",
        ),
        probe_catches(
            "scripts/sync-foundations.sh",
            "echo \"SKIP (active local edits in simulator)\"\n",
            &fc_pallets,
            "FOUNDATION-SYNC-PARITY-NO-SKIP-001",
        ),
        [
            "BLOCKCHAIN-ANCHOR-BOLA-AND-APIKEY-CLAIMS-001",
            "DATAPLANE-SHRED-FAILCLOSED-AND-503-DISTINCTION-001",
            "BROWSER-STORAGE-SCOPED-CURSORS-AND-NO-PII-LOCALSTORAGE-001",
            "BIOSTAT-STABILITY-ODDSRATIO-AND-SOBOL-MISSING-001",
            "FOUNDATION-SYNC-PARITY-NO-SKIP-001",
        ]
        .into_iter()
        .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience),
    ];
    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-195",
        "AIS v12.5 Blockchain BOLA/Claims, Fail-Closed Shred/503, Scoped Browser Cursors, Biostat & Sync-Parity Watchman",
        "Asserts Round-125 blockchain anchor BOLA + api-key Claims::new_service, data_plane_policy fail-closed + 503 vs 401/410 shred separation, scoped JS cursors + sessionStorage hygiene, stability/OddsRatio/Sobol/Morris/FDR accuracy, and sync-foundations parity",
        probes.into_iter().all(std::convert::identity),
        "AIS v12.5 blockchain-BOLA/503-shred/browser-cursors/biostat/sync-parity watchmen verified",
        "One or more AIS v12.5 watchmen failed",
    )
}

pub(super) fn check_dtc_196_v126_didkey_hrana_crm_tier_csp_eve_and_postfix() -> DiagnosticTroubleCode
{
    use crate::reconciler::{classify_rule_tier, RulePriorityTier};
    let core_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
    let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
    let probes = [
        probe_catches(
            "relocated/r126/fp.rs",
            "#[derive(Debug, Clone)]\npub struct ZaplitDidAuthority { pub root_secret: [u8; 32] }\nimpl ZaplitDidAuthority { fn derive_public_multicodec(&self, s: &str) -> [u8; 34] { [0xed; 34] } }\n",
            &core_pallets,
            "CRYPTO-DIDKEY-CURVE-AND-ASYMMETRIC-VERIFY-001",
        ),
        probe_catches(
            "relocated/r126/fp.rs",
            "impl UserDbAdapter for ZaplitUserDbAdapter { async fn open(&self, u: &str) -> Result<Box<dyn SqlDatabase>, AdapterError> { todo!() } }\n",
            &core_pallets,
            "SQLD-HRANA-NAMESPACE-PROVISION-AND-PIPELINE-001",
        ),
        probe_catches(
            "relocated/r126/crm.rs",
            "async fn audit_company_backlog_record() { let p = json!({\"companyTier\": \"DISQUALIFIED\"}); let _ = store.upsert(\"AUDITED\"); }\n",
            &core_pallets,
            "CRM-TIER-SELECT-AND-2XX-TOMBSTONE-GUARD-001",
        ),
        probe_catches(
            "relocated/r126/cell.rs",
            "pub fn load_daily_hitl_counts(&self, utc_day: u64) -> u64 { let day_start = utc_day * 86_400; day_start }\n",
            &core_pallets,
            "REPORT-ROLLUP-TRAILING-24H-NO-MIDNIGHT-ZERO-001",
        ),
        probe_catches(
            "relocated/r126/ui.rs",
            "fn security_html_headers() -> &'static str { \"script-src 'self' 'unsafe-inline'\" }\n",
            &core_pallets,
            "UI-STRICT-CSP-NO-UNSAFE-INLINE-001",
        ),
        probe_catches(
            "relocated/r126/blockchain.yaml",
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: substrate-node-eve\nspec:\n  template:\n    spec:\n      containers:\n        - name: substrate-node\n          args:\n            - \"--eve\"\n",
            &srv_pallets,
            "K8S-SUBSTRATE-OBSERVER-NO-VALIDATOR-ALIAS-001",
        ),
        probe_catches(
            "relocated/r126/user-patches.sh",
            "postconf -e \"header_checks = pcre:/etc/postfix/sender_header_filter.pcre\"\n",
            &srv_pallets,
            "MAIL-POSTFIX-SMTP-HEADER-CHECKS-NO-CLOBBER-001",
        ),
        [
            "CRYPTO-DIDKEY-CURVE-AND-ASYMMETRIC-VERIFY-001",
            "SQLD-HRANA-NAMESPACE-PROVISION-AND-PIPELINE-001",
            "CRM-TIER-SELECT-AND-2XX-TOMBSTONE-GUARD-001",
            "REPORT-ROLLUP-TRAILING-24H-NO-MIDNIGHT-ZERO-001",
            "UI-STRICT-CSP-NO-UNSAFE-INLINE-001",
            "K8S-SUBSTRATE-OBSERVER-NO-VALIDATOR-ALIAS-001",
            "MAIL-POSTFIX-SMTP-HEADER-CHECKS-NO-CLOBBER-001",
        ]
        .into_iter()
        .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience),
    ];
    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-196",
        "AIS v12.6 Ed25519 did:key, sqld Hrana Namespaces, SELECT CRM Tiers + 2xx Tombstones, Trailing-24h Rollups, Strict CSP, Substrate Observer & Postfix smtp_header_checks Watchman",
        "Asserts Round-126 Ed25519 curve points + asymmetric verify, sqld /v1/namespaces/{ns}/v2/pipeline, SELECT companyTier/personTier + 2xx-gated tombstones, trailing-24h rollups, strict no-unsafe-inline CSP, substrate-node-eve observer flags, and smtp_header_checks isolation",
        probes.into_iter().all(std::convert::identity),
        "AIS v12.6 didkey/hrana/crm-tier/24h-rollup/strict-csp/eve-observer/postfix watchmen verified",
        "One or more AIS v12.6 watchmen failed",
    )
}

pub(super) fn check_dtc_197_v127_integration_lifecycle_and_manifest_parity() -> DiagnosticTroubleCode
{
    use crate::reconciler::{classify_rule_tier, RulePriorityTier};
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let retired_plaid = ["\"https://development.", "plaid.com\""].concat();
    let probes = [
        probe_catches(
            "relocated/r127/plaid_core.rs",
            &format!("fn base() -> &'static str {{ {retired_plaid} }}\n"),
            &fc_pallets,
            "INTEGRATION-PLAID-RETIRED-ENV-AND-CONSENT-001",
        ),
        probe_catches(
            "relocated/r127/plaid_invest.rs",
            "async fn fetch_item_investment_payloads() { let _ = client.get_investments_holdings_with_token(t).await; }\n",
            &fc_pallets,
            "INTEGRATION-PLAID-RETIRED-ENV-AND-CONSENT-001",
        ),
        probe_catches(
            "relocated/r127/kalshi.rs",
            "const H: &str = \"KALSHI-ACCESS-KEY\"; fn parse_private_key(p: &str) -> Result<(), ()> { Ok(()) }\n",
            &fc_pallets,
            "INTEGRATION-KALSHI-ED25519-AND-FP-CONTRACT-001",
        ),
        probe_catches(
            "relocated/r127/orchestrator.rs",
            "async fn refresh_vault_oauth_source_inner() { let _ = query_active_oauth_cred().await; }\n",
            &fc_pallets,
            "INTEGRATION-OAUTH-REFRESH-ORCHESTRATOR-PARITY-001",
        ),
        probe_catches(
            "relocated/r127/ingest.rs",
            "fn fallback_generic_batch() -> &'static str { \"whoop\" }\n",
            &fc_pallets,
            "INTEGRATION-WEARABLE-DOMAIN-ENVELOPE-001",
        ),
        probe_catches(
            "relocated/r127/AndroidManifest.xml",
            "<manifest><uses-permission android:name=\"android.permission.health.READ_HEART_RATE\" /></manifest>\n",
            &fc_pallets,
            "INTEGRATION-ANDROID-HEALTHCONNECT-MANIFEST-PARITY-001",
        ),
        [
            "INTEGRATION-PLAID-RETIRED-ENV-AND-CONSENT-001",
            "INTEGRATION-KALSHI-ED25519-AND-FP-CONTRACT-001",
            "INTEGRATION-OAUTH-REFRESH-ORCHESTRATOR-PARITY-001",
            "INTEGRATION-WEARABLE-DOMAIN-ENVELOPE-001",
            "INTEGRATION-ANDROID-HEALTHCONNECT-MANIFEST-PARITY-001",
        ]
        .into_iter()
        .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience),
    ];
    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-197",
        "AIS v12.7 Integration Lifecycle, Consented Billing, Ed25519/Fixed-Point & Native Manifest Watchman",
        "Asserts Round-127 retired Plaid host + consented product gate, Kalshi Ed25519 + position_fp, OAuth orchestrator metadata/dispatch, wearable domain feature envelopes, and Android Health Connect manifest parity",
        probes.into_iter().all(std::convert::identity),
        "AIS v12.7 integration lifecycle/consent/Ed25519/domain-envelope/manifest watchmen verified",
        "One or more AIS v12.7 watchmen failed",
    )
}

pub(super) fn check_dtc_198_v128_sqld_wire_dr_ingress_crm_cf_and_mail() -> DiagnosticTroubleCode {
    use crate::reconciler::{classify_rule_tier, RulePriorityTier};
    let core_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
    let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
    let probes = [
        probe_catches(
            "relocated/r128/04-libsql.yaml",
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: zaplit-libsql\nspec:\n  template:\n    spec:\n      containers:\n        - name: sqld\n          env:\n            - name: SQLD_ENABLE_NAMESPACES\n              value: \"true\"\n",
            &srv_pallets,
            "SQLD-WIRE-HOST-HEADER-AND-ADMIN-PORT-001",
        ),
        probe_catches(
            "relocated/r128/fp.rs",
            "async fn sqld_hrana_pipeline(client: &Client, url: &str) { let _ = client.post(url).send().await; }\n",
            &core_pallets,
            "SQLD-WIRE-HOST-HEADER-AND-ADMIN-PORT-001",
        ),
        probe_catches(
            "relocated/r128/rpo.rs",
            "fn sync_rpo_sqld() -> Result<(), String> { let _ = sqld_is_ready(); Ok(()) }\n",
            &srv_pallets,
            "DR-BACKUP-ALL-ENTITY-SQLD-STORES-001",
        ),
        probe_catches(
            "relocated/r128/dynamic-k8s.yml",
            "    zaplit-control-plane-https:\n      rule: \"Host(`app.zaplit.com`)\"\n",
            &srv_pallets,
            "INGRESS-APP-ZAPLIT-PATH-ALLOWLIST-AND-TENANT-PIN-001",
        ),
        probe_catches(
            "relocated/r128/crm_hygiene.rs",
            "async fn audit_person_backlog_record() { if resp.status().is_success() { let _ = 1; } }\n",
            &core_pallets,
            "CRM-TIER-PERSISTENT-JOIN-AND-ORPHAN-LINK-001",
        ),
        probe_catches(
            "relocated/r128/cf.rs",
            "async fn run_cf_deploy_worker_async(repo: &Path) -> Result<(), String> { upload_worker_module_content().await?; verify_live_worker_provenance().await }\n",
            &srv_pallets,
            "CF-WORKER-DEPLOY-SYNCS-EDGE-REPLAY-SECRET-001",
        ),
        probe_catches(
            "relocated/r128/haproxy-mx.cfg",
            "frontend ft_brevo_wg_relay\n    bind 10.101.0.1:15870\n",
            &srv_pallets,
            "MAIL-NO-DEAD-HAPROXY-SMTP-RELAY-001",
        ),
        [
            "SQLD-WIRE-HOST-HEADER-AND-ADMIN-PORT-001",
            "DR-BACKUP-ALL-ENTITY-SQLD-STORES-001",
            "INGRESS-APP-ZAPLIT-PATH-ALLOWLIST-AND-TENANT-PIN-001",
            "CRM-TIER-PERSISTENT-JOIN-AND-ORPHAN-LINK-001",
            "CF-WORKER-DEPLOY-SYNCS-EDGE-REPLAY-SECRET-001",
            "MAIL-NO-DEAD-HAPROXY-SMTP-RELAY-001",
        ]
        .into_iter()
        .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience),
    ];
    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-198",
        "AIS v12.8 sqld 0.24.33 Wire Host+EdDSA Auth, Multi-Entity sqld DR, app.zaplit.com Path/Tenant Pinning, Persistent CRM Join, EDGE_REPLAY_SECRET Sync & Mail Cleanup Watchman",
        "Asserts Round-128 sqld admin port/JWT/Host routing, zaplit-sqld 3-tier DR coverage, dynamic-k8s + zaplit_ui app.zaplit.com path & tenant pinning, persistent CRM join/orphan link, cf-deploy-worker EDGE_REPLAY_SECRET sync, and dead :15870 relay removal",
        probes.into_iter().all(std::convert::identity),
        "AIS v12.8 sqld-wire/zaplit-dr/ingress-pin/crm-join/cf-secret/mail-cleanup watchmen verified",
        "One or more AIS v12.8 watchmen failed",
    )
}

pub(super) fn check_dtc_199_v129_sync_revoke_oauth_env_and_biostat() -> DiagnosticTroubleCode {
    use crate::reconciler::{classify_rule_tier, RulePriorityTier};
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let res_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Research]);
    let probes = [
        probe_catches(
            "relocated/r129/sync.rs",
            "async fn discover_sources(&self, user_id: &str) { let _ = conn.query(\"SELECT COUNT(*) FROM accounts WHERE user_id = ?1 AND plaid_access_token IS NOT NULL\", params![user_id]).await; }\n",
            &fc_pallets,
            "SYNC-DISCOVER-SHARED-DB-BROWSER-TABLE-001",
        ),
        probe_catches(
            "relocated/r129/vault.rs",
            "async fn revoke(c: &Connection) { let _ = c.execute(\"UPDATE vault_credentials SET status = 'revoked', access_token_ciphertext = NULL, refresh_token_ciphertext = NULL WHERE user_id = ?1\", ()).await; }\n",
            &fc_pallets,
            "SECURITY-VAULT-REVOKE-COMPLETE-CIPHERTEXT-ZEROIZE-001",
        ),
        probe_catches(
            "relocated/r129/oauth.rs",
            "const LEGACY_OAUTH_REFRESH_TABLE: &[(&str, &str)] = &[(\"ramp\", \"https://demo-api.ramp.com/developer/v1/token\")];\n",
            &fc_pallets,
            "INTEGRATION-OAUTH-HARDCODED-SANDBOX-TOKEN-URL-001",
        ),
        probe_catches(
            "relocated/r129/metrics.rs",
            "pub fn r2(ss_res: f64, ss_tot: f64) -> f64 { (1.0 - (ss_res / ss_tot)).clamp(-1.0, 1.0) }\n",
            &res_pallets,
            "BIOSTAT-OUT-OF-SAMPLE-R2-LOWER-CLAMP-001",
        ),
        probe_catches(
            "relocated/r129/bias.rs",
            "pub fn begg_test(n: usize) -> f64 { let var_tau = (2.0 * (2.0 * n as f64 + 5.0)) / (9.0 * n as f64 * (n as f64 - 1.0)); var_tau }\n",
            &res_pallets,
            "BIOSTAT-KENDALL-TAU-UNTIED-VARIANCE-001",
        ),
        [
            "SYNC-DISCOVER-SHARED-DB-BROWSER-TABLE-001",
            "SECURITY-VAULT-REVOKE-COMPLETE-CIPHERTEXT-ZEROIZE-001",
            "INTEGRATION-OAUTH-HARDCODED-SANDBOX-TOKEN-URL-001",
            "BIOSTAT-OUT-OF-SAMPLE-R2-LOWER-CLAMP-001",
            "BIOSTAT-KENDALL-TAU-UNTIED-VARIANCE-001",
        ]
        .into_iter()
        .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience),
    ];
    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-199",
        "AIS v12.9 Shared-DB Plaid Discovery, Complete Vault Zeroize, Env OAuth URLs & Biostat R2/Kendall Watchman",
        "Asserts Round-129 shared-DB Plaid discovery, complete vault_credentials ciphertext zeroization, env-dispatched OAuth refresh URLs, unclamped out-of-sample R^2, and tie-adjusted Kendall tau-b variance",
        probes.into_iter().all(std::convert::identity),
        "AIS v12.9 sync-discovery/vault-zeroize/oauth-env/r2-kendall watchmen verified",
        "One or more AIS v12.9 watchmen failed",
    )
}

pub(super) fn check_dtc_200_v130_selfhost_multistage_and_freshprotocol_isolation(
) -> DiagnosticTroubleCode {
    use crate::reconciler::{classify_rule_tier, RulePriorityTier};
    let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
    let probes = [
        probe_catches(
            "relocated/r130/docker-compose.yml",
            "services:\n  zaplit-agent:\n    build:\n      dockerfile: infra/Dockerfile.sovereign\n",
            &ag_pallets,
            "SELFHOST-COMPOSE-MULTISTAGE-AND-SQLD-AUTH-001",
        ),
        probe_catches(
            "relocated/r130/.dockerignore",
            "target\ncrates\n",
            &ag_pallets,
            "SELFHOST-COMPOSE-MULTISTAGE-AND-SQLD-AUTH-001",
        ),
        probe_catches(
            "relocated/r130/freshprotocol_bridge.rs",
            "pub struct ZaplitUserDbAdapter { root_dir: PathBuf }\nimpl ZaplitUserDbAdapter { fn namespace_name(user_id: &str) -> Result<String, AdapterError> { Ok(user_id.to_ascii_lowercase().replace(['.', '_'], \"-\")) } }\n",
            &ag_pallets,
            "FRESHPROTOCOL-USERDB-NAMESPACE-COLLISION-AND-BACKUP-001",
        ),
        probe_catches(
            "relocated/r130/freshprotocol_bridge.rs",
            "pub struct ZaplitUserDbAdapter { root_dir: PathBuf }\nimpl UserDbAdapter for ZaplitUserDbAdapter { async fn backup_export(&self, user_id: &str) -> Result<BackupArchive, AdapterError> { let path = self.db_path_for(user_id)?; let bytes = std::fs::read(&path)?; Ok(BackupArchive { filename: String::new(), bytes, sha256: String::new() }) } }\n",
            &ag_pallets,
            "FRESHPROTOCOL-USERDB-NAMESPACE-COLLISION-AND-BACKUP-001",
        ),
        [
            "SELFHOST-COMPOSE-MULTISTAGE-AND-SQLD-AUTH-001",
            "FRESHPROTOCOL-USERDB-NAMESPACE-COLLISION-AND-BACKUP-001",
        ]
        .into_iter()
        .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience),
    ];
    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-200",
        "AIS v13.0 Self-Host Multi-Stage Docker/sqld Auth & FreshProtocol Namespace/VACUUM Backup Isolation Watchman",
        "Asserts Round-130 self-host multi-stage compose + sqld auth and FreshProtocol SHA-256 <=63B namespace isolation, VACUUM INTO + COMMIT;-verified /dump backup export, remote-first anchor reconciliation, and JWT connection_info",
        probes.into_iter().all(std::convert::identity),
        "AIS v13.0 selfhost-multistage & freshprotocol-namespace/backup watchmen verified",
        "One or more AIS v13.0 watchmen failed",
    )
}

pub(super) fn check_dtc_201_v131_separation_webview_redirect_and_biostat() -> DiagnosticTroubleCode
{
    use crate::reconciler::{classify_rule_tier, RulePriorityTier};
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let res_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Research]);
    let legacy_mod = ["plaid", "_legacy"].concat();
    let probes = [
        probe_catches(
            "relocated/r131/staging.rs",
            &format!("pub mod {legacy_mod};\n"),
            &fc_pallets,
            "CLEAN-SEP-NO-LEGACY-TOPLEVEL-STAGING-DIR-001",
        ),
        probe_catches(
            "relocated/r131/mcp.rs",
            "pub fn validate_service_category(c: &str) -> bool { [\"crm\", \"payment\", \"rewards\"].contains(&c) }\n",
            &fc_pallets,
            "MCP-CATEGORY-SCHEMA-VALIDATOR-PARITY-001",
        ),
        probe_catches(
            "relocated/r131/oauth.rs",
            "async fn persist_wearable_vault_credentials(c: &Connection) { let _ = upsert_vault_oauth_record(c).await; }\n",
            &fc_pallets,
            "GDPR-VAULT-OAUTH-UPSERT-SHRED-GATE-001",
        ),
        probe_catches(
            "relocated/r131/FreshCreditWebView.kt",
            "fun onPermissionRequest(r: PermissionRequest) { if (!AllowedOrigins.isAllowed(o)) r.deny() }\n",
            &fc_pallets,
            "ANDROID-WEBVIEW-FIRST-PARTY-BRIDGE-AND-FRAME-ORIGIN-001",
        ),
        probe_catches(
            "relocated/r131/connect-oauth.js",
            "if (isStagingRedirectUrl(redirectUrl)) { window.location.href = redirectUrl; } else if (redirectUrl) { window.location.href = redirectUrl; }\n",
            &fc_pallets,
            "JS-OPEN-REDIRECT-SAME-ORIGIN-GUARD-001",
        ),
        probe_catches(
            "relocated/r131/hypothesis.rs",
            "pub fn generate_from_correlations_with_n(&mut self, c: &[f32]) { let valid: Vec<_> = c.iter().filter(|x| x.abs() >= self.config.correlation_threshold).collect(); let m = valid.len(); }\n",
            &res_pallets,
            "BIOSTAT-FDR-PRE-FILTER-FAMILY-SIZE-001",
        ),
        probe_catches(
            "relocated/r131/stats.rs",
            "pub fn bca_bootstrap_ci() { let f = |d: f64| { if d <= 0.0 { 1.0 } else { 0.5 } }; }\n",
            &res_pallets,
            "BIOSTAT-BCA-DENOM-SIGN-AND-EXACT-RANK-TIES-001",
        ),
        probe_catches(
            "relocated/r131/dist.rs",
            "pub fn chi_square_cdf(x: f64, df: f64) -> f64 { let nu = (df.round() as usize).max(1); nu as f64 }\n",
            &res_pallets,
            "BIOSTAT-EXACT-GAMMA-CHI2-AND-TTEST-POWER-DF-001",
        ),
        [
            "CLEAN-SEP-NO-LEGACY-TOPLEVEL-STAGING-DIR-001",
            "MCP-CATEGORY-SCHEMA-VALIDATOR-PARITY-001",
            "GDPR-VAULT-OAUTH-UPSERT-SHRED-GATE-001",
            "ANDROID-WEBVIEW-FIRST-PARTY-BRIDGE-AND-FRAME-ORIGIN-001",
            "JS-OPEN-REDIRECT-SAME-ORIGIN-GUARD-001",
            "BIOSTAT-FDR-PRE-FILTER-FAMILY-SIZE-001",
            "BIOSTAT-BCA-DENOM-SIGN-AND-EXACT-RANK-TIES-001",
            "BIOSTAT-EXACT-GAMMA-CHI2-AND-TTEST-POWER-DF-001",
        ]
        .into_iter()
        .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience),
    ];
    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-201",
        "AIS v13.1 Cleanup/Migration Lock, Android First-Party Bridge, Same-Origin JS Redirects & Biostat Rigor Watchman",
        "Asserts Round-131 legacy staging removal, MCP analytics schema parity, OAuth upsert shred gate, Android first-party origin + WebMessageListener bridge, JS same-origin redirect guards, pre-filter FDR family size, BCa denom sign + scale-invariant rank ties, and exact gamma chi2 + non-central t power",
        probes.into_iter().all(std::convert::identity),
        "AIS v13.1 cleanup/webview/redirect/shred/biostat watchmen verified",
        "One or more AIS v13.1 watchmen failed",
    )
}

pub(super) fn check_dtc_202_v132_did_seed_dr_ui_keyring_telemetry_and_zaplit_cleanup(
) -> DiagnosticTroubleCode {
    use crate::reconciler::{classify_rule_tier, RulePriorityTier};
    let core_pallets = BTreeSet::from([PalletKind::Core]);
    let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
    let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
    let probes = [
        probe_catches(
            "relocated/r132/helpers.rs",
            "pub(crate) fn backup_sqlite_stores(stage: &Path, snap_dir: &Path) -> Result<(), String> { backup_prefixed_sqlite_dir(stage, snap_dir, \"sovereign_agent__\"); Ok(()) }\n",
            &srv_pallets,
            "DR-ENCLAVE-DID-SEED-3TIER-BACKUP-001",
        ),
        probe_catches(
            "relocated/r132/zaplit_app.html",
            "<select id=\"entitySel\"><option value=\"freshcredit-com\">freshcredit-com</option></select>\n",
            &ag_pallets,
            "ZAPLIT-CONTROL-PLANE-TENANT-DOM-NOSTORE-AND-KEYRING-001",
        ),
        probe_catches(
            "relocated/r132/zaplit_app.js",
            "sessionStorage.getItem('zaplit_reports_token'); document.getElementById('reportsList').innerHTML = 'x';\n",
            &ag_pallets,
            "ZAPLIT-CONTROL-PLANE-TENANT-DOM-NOSTORE-AND-KEYRING-001",
        ),
        probe_catches(
            "relocated/r132/crypto.rs",
            "pub fn constant_time_compare_secrets(a: &str, b: &str) -> bool { let d_a = Sha256::digest(a.as_bytes()); let d_b = Sha256::digest(b.as_bytes()); d_a == d_b }\n",
            &ag_pallets,
            "ZAPLIT-CONTROL-PLANE-TENANT-DOM-NOSTORE-AND-KEYRING-001",
        ),
        probe_catches(
            "relocated/r132/sweeps_ext.rs",
            "pub async fn sweep_platform_health() { let _ = std::env::var(\"SUBSTRATE_RPC_URL_COM\"); }\n",
            &ag_pallets,
            "TELEMETRY-ZAPLIT-FINALITY-AND-SELFHOST-SQLD-BOUNDS-001",
        ),
        probe_catches(
            "relocated/r132/sovereign-dlq-relay.ts",
            "const BLOCKED_RELAY_PREFIXES = ['10.', '192.168.', '[::'];\n",
            &core_pallets,
            "CLEAN-SEP-ZAPLIT-DLQ-IPV6-DOCKERFILE-VARIANT-AND-NO-N8N-MON-001",
        ),
        probe_catches(
            "relocated/r132/monitoring/alert-rules.yml",
            "groups:\n  - name: n8n\n    rules:\n      - alert: x\n        labels:\n          service: n8n\n",
            &core_pallets,
            "CLEAN-SEP-ZAPLIT-DLQ-IPV6-DOCKERFILE-VARIANT-AND-NO-N8N-MON-001",
        ),
        [
            "DR-ENCLAVE-DID-SEED-3TIER-BACKUP-001",
            "ZAPLIT-CONTROL-PLANE-TENANT-DOM-NOSTORE-AND-KEYRING-001",
            "TELEMETRY-ZAPLIT-FINALITY-AND-SELFHOST-SQLD-BOUNDS-001",
            "CLEAN-SEP-ZAPLIT-DLQ-IPV6-DOCKERFILE-VARIANT-AND-NO-N8N-MON-001",
        ]
        .into_iter()
        .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience),
    ];
    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-202",
        "AIS v13.2 DID Seed 3-Tier DR, Zaplit DOM/Cache/Keyring/Zeroize, Zaplit Telemetry & Repo Cleanup Watchman",
        "Asserts Round-132 32B did_authority_seed DR archiving, Zaplit HTML/JS/API tenant DOM + no-store + Sec-Fetch-Site + keyring + SHA-256 zeroize, ZaplitInc finality/sqld sweeps + compose bounds, and DLQ IPv6 + Dockerfile.* digest + monitoring n8n cleanup",
        probes.into_iter().all(std::convert::identity),
        "AIS v13.2 did-seed-dr/zaplit-ui-keyring/telemetry/repo-cleanup watchmen verified",
        "One or more AIS v13.2 watchmen failed",
    )
}

pub(super) fn check_dtc_203_v133_apollo_tx_dr_restore_forms_ssot_and_cloudrun_iam(
) -> DiagnosticTroubleCode {
    use crate::reconciler::{classify_rule_tier, RulePriorityTier};
    let core_pallets = BTreeSet::from([PalletKind::Core]);
    let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
    let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
    let probes = [
        probe_catches(
            "relocated/r133/cell_store.rs",
            "impl OutboxStore { pub fn try_consume_daily_apollo_person_credit(&self, utc_day: u64, daily_cap: u64, now_unix: u64) -> Result<(bool, u64), String> { let used = self.load_daily_apollo_person_credits_used(utc_day); let _ = used; Ok((true, 1)) } }\n",
            &ag_pallets,
            "APOLLO-CREDIT-CAP-IMMEDIATE-TX-FAILCLOSED-001",
        ),
        probe_catches(
            "relocated/r133/crm_hygiene.rs",
            "async fn audit_person_backlog_record() { match d { EligibleForStageC { origin_class } => { let _ = store.try_consume_daily_apollo_person_credit(utc_day, cap, now_unix); } } }\n",
            &ag_pallets,
            "APOLLO-CREDIT-CAP-IMMEDIATE-TX-FAILCLOSED-001",
        ),
        probe_catches(
            "relocated/r133/freshprotocol_bridge.rs",
            "impl ZaplitDidAuthority { pub fn from_enclave_entity_dir(issuer_tag: &str, entity_tag: &str, state_dir: &Path) -> Result<(), ()> { let s: String = entity_tag.chars().collect(); Ok(()) } }\n",
            &ag_pallets,
            "DR-ENCLAVE-STATE-BIJECTIVE-RESTORE-AND-SAFE-TAG-001",
        ),
        probe_catches(
            "relocated/r133/dr_verify.rs",
            "fn verify_sqlite_component(stage: &Path) -> Result<(), String> { let _ = stage; Ok(()) }\n",
            &srv_pallets,
            "DR-ENCLAVE-STATE-BIJECTIVE-RESTORE-AND-SAFE-TAG-001",
        ),
        probe_catches(
            "relocated/r133/hooks/index.ts",
            "export { useFormSubmission } from './use-form-submission';\n",
            &core_pallets,
            "CLEAN-SEP-ZAPLIT-FORMS-SSOT-AND-SAFE-JSON-001",
        ),
        probe_catches(
            "relocated/r133/submission.ts",
            "export async function submitFormDirect(p: unknown) { const response = await fetch(\"/api/submit-form\", { method: \"POST\" }); const data = await response.json(); return data; }\n",
            &core_pallets,
            "CLEAN-SEP-ZAPLIT-FORMS-SSOT-AND-SAFE-JSON-001",
        ),
        probe_catches(
            "relocated/r133/main.tf",
            "resource \"google_project_iam_member\" \"cloud_run_secret_accessor\" { role = \"roles/secretmanager.secretAccessor\" }\n",
            &core_pallets,
            "CLOUDRUN-PER-SECRET-IAM-HCL-VALID-AND-CI-SCRIPTS-001",
        ),
        probe_catches(
            "relocated/r133/ci.yml",
            "jobs:\n  unit-tests:\n    strategy:\n      matrix:\n        app: [com, org]\n    steps:\n      - run: pnpm test:${{ matrix.app }}\n# zaplit-com zaplit-org\n",
            &core_pallets,
            "CLOUDRUN-PER-SECRET-IAM-HCL-VALID-AND-CI-SCRIPTS-001",
        ),
        [
            "APOLLO-CREDIT-CAP-IMMEDIATE-TX-FAILCLOSED-001",
            "DR-ENCLAVE-STATE-BIJECTIVE-RESTORE-AND-SAFE-TAG-001",
            "CLEAN-SEP-ZAPLIT-FORMS-SSOT-AND-SAFE-JSON-001",
            "CLOUDRUN-PER-SECRET-IAM-HCL-VALID-AND-CI-SCRIPTS-001",
        ]
        .into_iter()
        .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience),
    ];
    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-203",
        "AIS v13.3 Apollo Immediate-TX Quota, Bijective Enclave DR Restore, @zaplit/forms SSOT & Cloud Run Least-Privilege IAM/CI Watchman",
        "Asserts Round-133 atomic Immediate SQLite Apollo credit cap + pre-flight email check, enclave did_authority_seed separator + bijective DR restore, @zaplit/forms SSOT/safe JSON parsing, and Cloud Run per-secret IAM + scripts-ts CI/deploy parity",
        probes.into_iter().all(std::convert::identity),
        "AIS v13.3 apollo-tx/dr-restore/forms-ssot/cloudrun-iam-ci watchmen verified",
        "One or more AIS v13.3 watchmen failed",
    )
}

pub(super) fn check_dtc_204_v134_ios_js_sqld_and_biostat_ssot() -> DiagnosticTroubleCode {
    use crate::reconciler::{classify_rule_tier, RulePriorityTier};
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let res_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Research]);
    let probes = [
        probe_catches(
            "relocated/r134/FreshCreditWebView.swift",
            "private static let firstPartyOrigins = [URL(string: \"https://auth.freshcredit.com\")!]\nprivate static let federatedIdpOrigins = []\n",
            &fc_pallets,
            "IOS-WEBVIEW-FIRST-PARTY-ORIGIN-AND-ASYNC-BRIDGE-001",
        ),
        probe_catches(
            "relocated/r134/role-switcher.js",
            "if (response.success) { window.location.href = response.redirect_url; } else { el.innerHTML = `<p>${response.message}</p>`; }\n",
            &fc_pallets,
            "JS-DOM-SINK-AND-REDIRECT-PARITY-001",
        ),
        probe_catches(
            "relocated/r134/sync-foundations.sh",
            "if [ \"${STRICT_FOUNDATION_PARITY:-0}\" = \"1\" ]; then echo hi; fi\n",
            &fc_pallets,
            "CLEAN-SEP-FOUNDATION-STRICT-DEFAULT-PARITY-001",
        ),
        probe_catches(
            "relocated/r134/stability.rs",
            "fn student_t_crit_95(df: usize) -> f64 { match df { 10..=14 => 2.201, _ => 1.96 } }\n",
            &res_pallets,
            "CLEAN-SEP-SIM-DIST-SSOT-NO-STEP-BUCKET-OR-DUP-ERF-001",
        ),
        probe_catches(
            "relocated/r134/heterogeneity.rs",
            "pub fn calculate_model_fit() { let p = if tau_squared > 0.0 { 2.0 } else { 1.0 }; let _ = p; }\n",
            &res_pallets,
            "BIOSTAT-META-MODELFIT-DF-AND-TY-RELATIVE-RSS-001",
        ),
        [
            "IOS-WEBVIEW-FIRST-PARTY-ORIGIN-AND-ASYNC-BRIDGE-001",
            "JS-DOM-SINK-AND-REDIRECT-PARITY-001",
            "CLEAN-SEP-FOUNDATION-STRICT-DEFAULT-PARITY-001",
            "CLEAN-SEP-SIM-DIST-SSOT-NO-STEP-BUCKET-OR-DUP-ERF-001",
            "BIOSTAT-META-MODELFIT-DF-AND-TY-RELATIVE-RSS-001",
        ]
        .into_iter()
        .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience),
    ];
    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-204",
        "AIS v13.4 iOS First-Party Bridge, JS DOM/Redirect Parity, Strict Foundation Default & Biostat SSOT Watchman",
        "Asserts Round-134 iOS first-party origin isolation + async eval re-check, JS role-switcher/embed DOM & bridge parity, strict foundation parity default, removal of step-bucket t-tables/duplicate erf, and continuous meta model-fit / TSS-scaled Toda-Yamamoto guards",
        probes.into_iter().all(std::convert::identity),
        "AIS v13.4 ios-bridge/js-dom/strict-foundation/biostat-ssot watchmen verified",
        "One or more AIS v13.4 watchmen failed",
    )
}

pub(super) fn check_dtc_205_v135_promoter_lex_selfhost_sqld_norm_and_zaplit_n8n(
) -> DiagnosticTroubleCode {
    use crate::reconciler::{classify_rule_tier, RulePriorityTier};
    let core_pallets = BTreeSet::from([PalletKind::Core]);
    let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
    let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
    let probes = [
        probe_catches(
            "relocated/r135/promoter_gcp.rs",
            "async fn find_latest_sqld_key_blobs_by_namespace(state: &AppState) -> Result<(), String> { let _ = gcs_list_keys(state, HOURLY_RPO_SQLD_NS_PREFIX, Some(&format!(\"{HOURLY_RPO_SQLD_NS_PREFIX}{ym}\"))).await?; Ok(()) }\n",
            &srv_pallets,
            "PROMOTER-SQLD-NO-LEX-OFFSET-AND-MULTI-ENTITY-NS-001",
        ),
        probe_catches(
            "relocated/r135/promoter_lib.rs",
            "pub fn is_valid_sqld_namespace(ns: &str) -> bool { !ns.is_empty() && ns.len() <= 64 }\n",
            &srv_pallets,
            "PROMOTER-SQLD-NO-LEX-OFFSET-AND-MULTI-ENTITY-NS-001",
        ),
        probe_catches(
            "relocated/r135/selfhost.Dockerfile",
            "FROM rust:1.91-bookworm AS builder\nRUN cargo build --release --bin agent-service\n",
            &ag_pallets,
            "SELFHOST-DOCKERFILE-LOCKED-NONROOT-AND-ENV-PARITY-001",
        ),
        probe_catches(
            "relocated/r135/freshprotocol_bridge.rs",
            "pub struct ZaplitUserDbAdapter { root_dir: PathBuf }\nimpl ZaplitUserDbAdapter { async fn provision(&self, user_id: &str) -> Result<(), ()> { if let Some(u) = self.namespace_create_url(user_id)? { let _ = self.http_client.post(&u); } Ok(()) } }\n",
            &ag_pallets,
            "SQLD-ADMIN-BASIC-NORMALIZE-AND-FAILCLOSED-PROVISION-001",
        ),
        probe_catches(
            "relocated/r135/monitoring/alert-rules.yml",
            "groups:\n  - name: alerts\n    rules:\n      - alert: N8nHighErrorRate\n",
            &core_pallets,
            "CLEAN-SEP-ZAPLIT-ZERO-N8N-DASHBOARDS-AND-UI-POSTCSS-001",
        ),
        probe_catches(
            "relocated/r135/ui.package.json",
            "{\"scripts\":{\"build:css\":\"npx tailwindcss -i a -o b\"},\"devDependencies\":{\"tailwindcss\":\"^4.2.0\"}}\n",
            &core_pallets,
            "CLEAN-SEP-ZAPLIT-ZERO-N8N-DASHBOARDS-AND-UI-POSTCSS-001",
        ),
        [
            "PROMOTER-SQLD-NO-LEX-OFFSET-AND-MULTI-ENTITY-NS-001",
            "SELFHOST-DOCKERFILE-LOCKED-NONROOT-AND-ENV-PARITY-001",
            "SQLD-ADMIN-BASIC-NORMALIZE-AND-FAILCLOSED-PROVISION-001",
            "CLEAN-SEP-ZAPLIT-ZERO-N8N-DASHBOARDS-AND-UI-POSTCSS-001",
        ]
        .into_iter()
        .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience),
    ];
    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-205",
        "AIS v13.5 Promoter No-Lex-Offset & Zaplit Multi-Entity, Selfhost Dockerfile, sqld Basic Auth Norm & Zaplit N8n/UI-CSS Watchman",
        "Asserts Round-135 zero lexicographic startOffset on sqld RPO listing + zaplit_sqld_* promotion, selfhost Dockerfile @sha256/--locked/USER 10001 + context parity, ZaplitUserDbAdapter::provision Basic normalization & fail-closed remote check, and Zaplit zero-n8n dashboards + PostCSS v4 UI build",
        probes.into_iter().all(std::convert::identity),
        "AIS v13.5 promoter-lex/selfhost/sqld-norm/zaplit-n8n-ui watchmen verified",
        "One or more AIS v13.5 watchmen failed",
    )
}

pub(crate) fn check_dtc_206_v135_fc_js_xss_sqld_bijection_and_biostat() -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let res_pallets = BTreeSet::from([PalletKind::Research, PalletKind::FreshCredit]);
    let probes = [
        probe_catches(
            "relocated/r135_fc/safe-html.js",
            "function escapeHtml(t) { const div = document.createElement('div'); div.textContent = t; return div.innerHTML; }\n",
            &fc_pallets,
            "JS-ESCAPE-HTML-QUOTE-SAFE-AND-CHAT-MARKDOWN-XSS-001",
        ),
        probe_catches(
            "relocated/r135_fc/ai-chat.js",
            "function renderMarkdown(t) { return t.replace(/x/g, '<a href=\"$2\" class=\"p\">$1</a>'); }\n",
            &fc_pallets,
            "JS-ESCAPE-HTML-QUOTE-SAFE-AND-CHAT-MARKDOWN-XSS-001",
        ),
        probe_catches(
            "relocated/r135_fc/data_plane.rs",
            "fn resolve_vault_entry_path(canon_uid: &str) -> String { format!(\"{}/v1/namespaces/{}\", url, safe_uid) }\n",
            &fc_pallets,
            "DATA-PLANE-SQLD-NAMESPACE-JWT-BIJECTION-001",
        ),
        probe_catches(
            "relocated/r135_fc/vault_guard.rs",
            "impl EphemeralVaultGuard { async fn open_remote_connection(&self, url: &str) { let _ = self.try_mint_remote_sqld_token_with(\"ro\", |_| None); } }\n",
            &fc_pallets,
            "DATA-PLANE-SQLD-NAMESPACE-JWT-BIJECTION-001",
        ),
        probe_catches(
            "relocated/r135_fc/bias.rs",
            "fn tie_group_variance_terms(values: &[f64]) { while j < s.len() && (s[j] - s[i]).abs() < 1e-12 { j += 1; } }\n",
            &res_pallets,
            "BIOSTAT-EXACT-HEDGES-G-KENDALL-TRANSITIVE-AND-MICRO-SWEEP-001",
        ),
        probe_catches(
            "relocated/r135_fc/effect_size.rs",
            "pub struct HedgesG; impl EffectSize for HedgesG { fn calculate(&self, d: &EffectSizeData) -> f64 { (1.0 - 3.0 / (4.0 * df - 1.0)).max(0.0) } }\n",
            &res_pallets,
            "BIOSTAT-EXACT-HEDGES-G-KENDALL-TRANSITIVE-AND-MICRO-SWEEP-001",
        ),
        probe_catches(
            "relocated/r135_fc/monte_carlo.rs",
            "fn sample_parameters(bounds: &[(String, f32, f32)]) { if (max - min).abs() < 1e-6 { continue; } }\n",
            &res_pallets,
            "BIOSTAT-EXACT-HEDGES-G-KENDALL-TRANSITIVE-AND-MICRO-SWEEP-001",
        ),
        [
            "JS-ESCAPE-HTML-QUOTE-SAFE-AND-CHAT-MARKDOWN-XSS-001",
            "DATA-PLANE-SQLD-NAMESPACE-JWT-BIJECTION-001",
            "BIOSTAT-EXACT-HEDGES-G-KENDALL-TRANSITIVE-AND-MICRO-SWEEP-001",
        ]
        .into_iter()
        .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience),
    ];
    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-206",
        "AIS v13.5-FC Quote-Safe escapeHtml & Chat Markdown XSS, Data-Plane sqld Namespace-JWT Bijection & Biostat Exact Hedges/Kendall/Sweep Watchman",
        "Asserts FreshCredit Round-135 quote-safe escapeHtml + ai-chat.js/image-fallbacks.js XSS guards, data_plane.rs + vault_guard.rs canonical sqld namespace-JWT bijection, and exact meta/bias + HedgesG + micro-scale Monte Carlo sweep invariants",
        probes.into_iter().all(std::convert::identity),
        "AIS v13.5-FC JS-XSS / data-plane sqld-JWT bijection / biostat watchmen verified",
        "One or more AIS v13.5-FC watchmen failed",
    )
}

pub(crate) fn check_dtc_207_v136_sqld_hrana_macos_uri_biostat_and_lang_graph(
) -> DiagnosticTroubleCode {
    let core_pallets = BTreeSet::from([PalletKind::Core]);
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let res_pallets = BTreeSet::from([PalletKind::Research, PalletKind::FreshCredit]);

    let swift_decls = crate::ast::extract_named_declarations(
        "import WebKit\nstruct AppView {\n  func handleMsg() {}\n}\n",
        crate::ast::SupportedLanguage::Swift,
    );
    let swift_ok = swift_decls
        .iter()
        .any(|d| d.name.as_deref() == Some("handleMsg"));

    let tmp = std::env::temp_dir().join(format!("ais_dtc207_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let _ = std::fs::create_dir_all(tmp.join("crates/d/src"));
    let _ = std::fs::create_dir_all(tmp.join("code"));
    let _ = std::fs::write(
        tmp.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/d\"]\n",
    );
    let _ = std::fs::write(
        tmp.join("crates/d/Cargo.toml"),
        "[package]\nname = \"d\"\nversion = \"0.1.0\"\n",
    );
    let _ = std::fs::write(tmp.join("crates/d/src/main.rs"), "fn main() {}\n");
    let _ = std::fs::write(tmp.join("code/test_main.py"), "import main\n");
    let g = crate::workspace_graph::build_workspace_topology_graph(&tmp, false, 16);
    let _ = std::fs::remove_dir_all(&tmp);
    let no_cross_lang_edge = !g.edges.iter().any(|e| {
        e.kind == crate::workspace_graph::TopologyEdgeKind::Imports
            && e.source == "file:code/test_main.py"
            && e.target == "file:crates/d/src/main.rs"
    });

    let probes = [
        swift_ok,
        no_cross_lang_edge,
        probe_catches(
            "relocated/r136/vault_guard.rs",
            "impl EphemeralVaultGuard { async fn open_remote_connection(&self, url: &str) { let _ = libsql::Builder::new_remote(url.into(), String::new()); } }\n",
            &fc_pallets,
            "SQLD-HRANA-NAMESPACE-HEADER-AND-GDPR-DUAL-NS-001",
        ),
        probe_catches(
            "relocated/r136/ContentView.swift",
            "class Coordinator: WKScriptMessageHandler { func userContentController(_ u: WKUserContentController, didReceive m: WKScriptMessage) { let _ = Self.isAllowedOrigin(url); } }\n",
            &fc_pallets,
            "NATIVE-WEBVIEW-TRI-PLATFORM-ORIGIN-AND-BACKUP-AAD-001",
        ),
        probe_catches(
            "relocated/r136/vote.js",
            "const h = `<img src=\"${escapeHtml(card.avatar_url)}\" />`;\n",
            &core_pallets,
            "JS-URI-ATTR-SCHEME-BEFORE-ESCAPE-HTML-001",
        ),
        probe_catches(
            "relocated/r136/bridge_metrics.rs",
            "pub fn granger_causality_test(x: &[f64], y: &[f64], max_lag: usize) { if f_statistic > 3.0 { } }\n",
            &res_pallets,
            "BIOSTAT-SCALE-INVARIANCE-TOTAL-CMP-AND-OLS-GRANGER-001",
        ),
        probe_catches(
            "relocated/r136/plaid_mod.rs",
            "pub mod handlers;\n",
            &fc_pallets,
            "CLEAN-SEP-LANG-GRAPH-AND-MODULAR-MIGRATION-LOCK-001",
        ),
        [
            "SQLD-HRANA-NAMESPACE-HEADER-AND-GDPR-DUAL-NS-001",
            "NATIVE-WEBVIEW-TRI-PLATFORM-ORIGIN-AND-BACKUP-AAD-001",
            "JS-URI-ATTR-SCHEME-BEFORE-ESCAPE-HTML-001",
            "BIOSTAT-SCALE-INVARIANCE-TOTAL-CMP-AND-OLS-GRANGER-001",
            "CLEAN-SEP-LANG-GRAPH-AND-MODULAR-MIGRATION-LOCK-001",
        ]
        .into_iter()
        .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience),
    ];
    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-207",
        "AIS v13.6 sqld Hrana .namespace(), macOS Bridge/AAD, URI Src XSS, Scale-Invariant Biostatistics & Lang-Partitioned Graph Watchman",
        "Asserts Round-136 sqld Hrana x-namespace routing, macOS/iOS bridge + PilotVault AAD, OWASP Rule 5 URI-attribute validation, OLS Granger + scale-invariant sweeps/Sobol/Morris/CV, modular migration locks, Swift/Kotlin AST lens, and zero cross-language graph edges",
        probes.into_iter().all(std::convert::identity),
        "AIS v13.6 sqld-hrana / native-aad / uri-src / biostat-scale / lang-graph watchmen verified",
        "One or more AIS v13.6 watchmen failed",
    )
}

pub(super) fn check_dtc_208() -> DiagnosticTroubleCode {
    let ag_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::Agents,
    ]);
    let core_pallets = std::collections::BTreeSet::from([crate::pallets::PalletKind::Core]);
    let did_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("crates/agent-core/src/freshprotocol_bridge.rs"),
        "impl ZaplitDidAuthority { pub fn from_enclave_seed_path(seed_path: &Path) { let _ = std::fs::write(seed_path, \"aa\"); } }\n",
        &ag_pallets,
    );
    let apollo_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("crates/agent-roles/src/crm_hygiene.rs"),
        "async fn sync_apollo_saved_contacts_6h() { let _ = mcp.call_tool(Lead, \"crm.twenty_flagged_enrich_sync\", &j).await; }\n",
        &ag_pallets,
    );
    let zaplit_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new(".github/workflows/deploy-zaplit-org.yml"),
        "env:\n  SOVEREIGN_AGENT_FORM_URL: x\nrun: gcloud run deploy zaplit-org\n",
        &core_pallets,
    );
    let pass = did_bad.iter().any(|f| {
        f.rule_code == "ENCLAVE-DID-SEED-ATOMIC-ZEROIZE-AND-APOLLO-CACHE-BEFORE-PATCH-001"
    }) && apollo_bad.iter().any(|f| {
        f.rule_code == "ENCLAVE-DID-SEED-ATOMIC-ZEROIZE-AND-APOLLO-CACHE-BEFORE-PATCH-001"
    }) && zaplit_bad
        .iter()
        .any(|f| f.rule_code == "ZAPLIT-CLOUDRUN-CANARY-SA-AND-UI-FORMS-SSOT-001");
    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-208",
        "AIS v13.7 Enclave DID Seed, Apollo Cache/Credit Gate & Zaplit Cloud Run/UI/Forms Watchman",
        "Asserts Round-137 ENCLAVE-DID-SEED-ATOMIC-ZEROIZE-AND-APOLLO-CACHE-BEFORE-PATCH-001 & ZAPLIT-CLOUDRUN-CANARY-SA-AND-UI-FORMS-SSOT-001",
        pass,
        "AIS v13.7 enclave-seed / apollo-cache / zaplit-canary-ssot watchmen verified",
        "One or more AIS v13.7 watchmen failed",
    )
}

pub(super) fn check_dtc_209() -> DiagnosticTroubleCode {
    use crate::reconciler::{classify_rule_tier, RulePriorityTier};
    let fc_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::FreshCredit,
    ]);
    let res_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::Research,
    ]);
    let probes = [
        !crate::boundary_rules::scan_file_boundaries(
            Path::new("."),
            Path::new("r137_fc/platform_db.rs"),
            "async fn init() { let _ = Builder::new_remote_replica(p, u, t).build().await; }\n",
            &fc_pallets,
        )
        .is_empty(),
        !crate::boundary_rules::scan_file_boundaries(
            Path::new("."),
            Path::new("r137_fc/macos_ContentView.swift"),
            "class Coordinator: WKScriptMessageHandler { func decidePolicyFor(navigationAction: WKNavigationAction) { decisionHandler(.allow) } }\n",
            &fc_pallets,
        )
        .is_empty(),
        !crate::boundary_rules::scan_file_boundaries(
            Path::new("."),
            Path::new("r137_fc/fl_dp_mechanisms.rs"),
            "pub fn add_gaussian_scalar_noise(v: f64, sigma: f64) -> f64 { let eff_sigma = sigma * (1.0 + 1.0 / lattice); eff_sigma }\n",
            &res_pallets,
        )
        .is_empty(),
        !crate::boundary_rules::scan_file_boundaries(
            Path::new("."),
            Path::new("r137_fc/wetlab_ols.rs"),
            "fn fit_ols_qr(y: &[f64], x_mat: &[Vec<f64>]) -> Option<Vec<f64>> { if diag.abs() < 1e-12 { return None; } None }\n",
            &res_pallets,
        )
        .is_empty(),
        !crate::boundary_rules::scan_file_boundaries(
            Path::new("."),
            Path::new("r137_fc/consumer_vault.rs"),
            "fn build_connected_sources() { vec![\"plaid\"] }\n",
            &fc_pallets,
        )
        .is_empty(),
        [
            "SQLD-REPLICA-CLOUDCLIENT-AND-BROWSER-HRANA-NS-001",
            "NATIVE-KEYCHAIN-DP-BOUNDED-BACKUP-AND-FAILCLOSED-NAV-001",
            "DP-DISCRETE-LATTICE-SENSITIVITY-AND-BUDGET-LOCK-001",
            "BIOSTAT-CAUSAL-BACKDOOR-AND-WETLAB-OLS-SCALE-EQUIVARIANCE-001",
            "CLEAN-SEP-FOUNDATION-LOCK-TAG-AND-CROSS-PALLET-DOCTOR-001",
        ]
        .into_iter()
        .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience),
    ];
    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-209",
        "AIS v13.7-FC RemoteReplica V1, Native DP Keychain/Nav, Discrete-Lattice DP, Column-Equilibrated OLS & Cross-Pallet Watchman",
        "Asserts Round-137 RemoteReplica SyncProtocol::V1, browser direct Hrana x-namespace, entitlement-safe DP Keychain + bounded backup reads, CKS lattice sensitivity DP, column-equilibrated OLS/causal/power scale-equivariance, and vault modularization",
        probes.into_iter().all(std::convert::identity),
        "AIS v13.7-FC replica-v1 / keychain-dp / cks-dp / biostat-ols / modular watchmen verified",
        "One or more AIS v13.7-FC watchmen failed",
    )
}

pub(super) fn check_dtc_210() -> DiagnosticTroubleCode {
    let ag_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::Agents,
    ]);
    let fc_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::FreshCredit,
    ]);
    let core_pallets = std::collections::BTreeSet::from([crate::pallets::PalletKind::Core]);
    let apollo_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("crates/agent-mcp/src/crm_analytics.rs"),
        "pub async fn fetch_apollo_person_match() { let _ = client.patch(u).send().await; }\n",
        &ag_pallets,
    );
    let tf_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("gcp-deployment/cloudrun/main.tf"),
        "resource \"google_cloud_run_service\" \"zaplit_com\" {\n  image = \"us-central1-docker.pkg.dev/p/zaplit/zaplit-com:latest\"\n}\n",
        &core_pallets,
    );
    let proto_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("crates/libsql-common/src/cached_factory.rs"),
        "pub fn split_sqld_namespace_url(u: &str) -> (String, Option<String>) { (u.to_string(), None) }\n",
        &fc_pallets,
    );
    let pass = apollo_bad
        .iter()
        .any(|f| f.rule_code == "APOLLO-SPLIT-FETCH-APPLY-AND-ZAPLIT-TF-LIFECYCLE-001")
        && tf_bad
            .iter()
            .any(|f| f.rule_code == "APOLLO-SPLIT-FETCH-APPLY-AND-ZAPLIT-TF-LIFECYCLE-001")
        && proto_bad
            .iter()
            .any(|f| f.rule_code == "FOUNDATION-SYNC-CLEAN-WORKTREE-AND-PROTOCOL-NS-URL-001");
    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-210",
        "AIS v13.8 Apollo Split/Honesty, Zaplit TF Lifecycle & FreshProtocol URL/Sync Parity Watchman",
        "Asserts Round-138 APOLLO-SPLIT-FETCH-APPLY-AND-ZAPLIT-TF-LIFECYCLE-001 & FOUNDATION-SYNC-CLEAN-WORKTREE-AND-PROTOCOL-NS-URL-001",
        pass,
        "AIS v13.8 apollo-split / zaplit-tf-lifecycle / protocol-sync watchmen verified",
        "One or more AIS v13.8 watchmen failed",
    )
}

pub(super) fn check_dtc_211() -> DiagnosticTroubleCode {
    let fc_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::FreshCredit,
    ]);
    let res_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::Research,
    ]);
    let sqld_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("apps/product/app/src/routes/any.rs"),
        "async fn f() { let _ = Builder::new_remote(u, t).build().await; }\n",
        &fc_pallets,
    );
    let edge_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("infra/cloudflare/worker/src/index.js"),
        "function isFailoverReplaySafe(r) { return r.method === \"PUT\"; }\n",
        &fc_pallets,
    );
    let kt_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("apps/product/native/android/app/src/main/java/com/freshcredit/connect/capabilities/auth/BiometricAuthManager.kt"),
        "override fun onAuthenticationFailed() { continuation.resume(mapOf()) }\n",
        &fc_pallets,
    );
    let dp_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("crates/fl/dp/src/mechanisms.rs"),
        "pub fn add_gaussian_noise(values: &mut [f32], s: f64, c: f64) { let _ = (values, s, c); }\n",
        &res_pallets,
    );
    let bio_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("crates/sim-service/src/validation/meta/funnel.rs"),
        "fn generate_contour(contours: &[f64]) { let _ = contours; }\n",
        &res_pallets,
    );
    let pass = sqld_bad
        .iter()
        .any(|f| f.rule_code == "SQLD-WORKSPACE-NO-RAW-REMOTE-BUILDER-OR-PIPELINE-001")
        && edge_bad
            .iter()
            .any(|f| f.rule_code == "EDGE-FAILOVER-GATEWAY-ONLY-AND-RFC9110-SAFE-REPLAY-001")
        && kt_bad
            .iter()
            .any(|f| f.rule_code == "NATIVE-ANDROID-BIOMETRIC-CALLBACK-HKDF-AND-VAULT-PARITY-001")
        && dp_bad
            .iter()
            .any(|f| f.rule_code == "DP-VECTOR-L2-CLIP-AND-SCALED-ERFCX-ANALYTIC-GAUSSIAN-001")
        && bio_bad
            .iter()
            .any(|f| f.rule_code == "BIOSTAT-FDR-F64-DUVAL-TWEEDIE-AND-SCALE-FREE-SENSITIVITY-001");
    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-211",
        "AIS v13.8-FC Workspace-Wide sqld/Edge/Android/DP-erfcx/Biostat-FDR Watchman",
        "Asserts Round-138-FC workspace-wide sqld Builder/CloudClient ban, RFC 9110 edge failover, Android/iOS biometric/HKDF/vault parity, DP L2-clip & scaled-erfcx, and f64 FDR / Duval-Tweedie / scale-free sensitivity",
        pass,
        "AIS v13.8-FC workspace-wide sqld / edge / android / dp-erfcx / biostat watchmen verified",
        "One or more AIS v13.8-FC watchmen failed",
    )
}

pub(super) fn check_dtc_212() -> DiagnosticTroubleCode {
    let fc_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::FreshCredit,
    ]);
    let ag_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::Agents,
    ]);
    let ui_css_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r139_fc/app_base.html"),
        ".fc-btn--inc { background-color: var(--inc-green); }\n.toggle { display: inline-flex; }\n",
        &fc_pallets,
    );
    let ui_js_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r139_fc/agent-widget.js"),
        "const fab = el('button', 'fixed bottom-6 right-6 bg-inc-green text-background');\n",
        &fc_pallets,
    );
    let ag_gemini_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r139_ag/gemini.rs"),
        "pub const U: &str = \"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-pro\";\n",
        &ag_pallets,
    );
    let ag_sandbox_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r139_ag/sandbox.rs"),
        "pub fn push() {}\n",
        &ag_pallets,
    );
    let pass = ui_css_bad
        .iter()
        .any(|f| f.rule_code == "FC-UI-MONOCHROME-AND-CONTROL-GEOMETRY-001")
        && ui_js_bad
            .iter()
            .any(|f| f.rule_code == "FC-UI-MONOCHROME-AND-CONTROL-GEOMETRY-001")
        && ag_gemini_bad
            .iter()
            .any(|f| f.rule_code == "AI-GEMINI4-INTERACTIONS-AND-WORKTREE-GUARD-001")
        && ag_sandbox_bad
            .iter()
            .any(|f| f.rule_code == "AI-GEMINI4-INTERACTIONS-AND-WORKTREE-GUARD-001");
    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-212",
        "AIS v13.9 FreshCredit Monochrome UI/Toggle/Canvas & Gemini 4 Interactions/Worktree Watchman",
        "Asserts Round-139 FC-UI-MONOCHROME-AND-CONTROL-GEOMETRY-001 & AI-GEMINI4-INTERACTIONS-AND-WORKTREE-GUARD-001",
        pass,
        "AIS v13.9 UI monochrome/geometry and Gemini 4 Interactions/worktree guard watchmen verified",
        "One or more AIS v13.9 watchmen failed",
    )
}

pub(super) fn check_dtc_213() -> DiagnosticTroubleCode {
    let fc_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::FreshCredit,
    ]);
    let res_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::Research,
    ]);
    let cc_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r140_fc/app_Cargo.toml"),
        "[dependencies]\nfreshcredit-libsql-cloud = { workspace = true }\n",
        &fc_pallets,
    );
    let http_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r140_fc/handler.rs"),
        "pub async fn h(Json(payload): Json<Req>) -> Result<(), ()> { debug_assert!(!payload.id.is_empty()); Ok(()) }\n",
        &fc_pallets,
    );
    let mcp_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r140_fc/mcp_dataplane.rs"),
        "pub async fn data_plane_inspect_receipt() { if !auth.has_scope(\"read:dataplane\") {} }\n",
        &fc_pallets,
    );
    let fl_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r140_fc/routes_fl.rs"),
        "fn decode_node_update_with_key() { let aad = format!(\"fl:{pool}:{round}\"); }\n",
        &fc_pallets,
    );
    let bio_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r140_fc/meta_heterogeneity.rs"),
        "pub fn reml_estimator() { if info <= 1e-12 { return; } }\n",
        &res_pallets,
    );
    let pass = cc_bad
        .iter()
        .any(|f| f.rule_code == "CLEAN-SEP-ZERO-CLOUDCLIENT-AND-FOUNDATION-PARITY-001")
        && http_bad
            .iter()
            .any(|f| f.rule_code == "HTTP-NO-DEBUG-ASSERT-ON-UNTRUSTED-REQUEST-INPUT-001")
        && mcp_bad
            .iter()
            .any(|f| f.rule_code == "MCP-SANDBOX-SCOPE-ISOLATION-AND-ENV-GATE-001")
        && fl_bad
            .iter()
            .any(|f| f.rule_code == "FL-CANONICAL-LENGTH-PREFIXED-AAD-AND-ONE-HUMAN-ONE-VOTE-001")
        && bio_bad
            .iter()
            .any(|f| f.rule_code == "BIOSTAT-META-EQUILIBRATION-MORRIS-AND-PC-STABLE-F64-001");
    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-213",
        "AIS v14.0-FC CloudClient Purge, HTTP Request Validation, MCP Sandbox Gate, FL AAD & Meta Equilibration Watchman",
        "Asserts Round-140-FC CloudClient removal, AST HTTP extractor debug_assert! ban, MCP sandbox scope isolation, FL canonical v2 AAD + dedup, and median-SE meta-analysis/causal PC-stable rules",
        pass,
        "AIS v14.0-FC watchmen verified",
        "One or more AIS v14.0-FC watchmen failed",
    )
}
pub(crate) fn check_dtc_214() -> DiagnosticTroubleCode {
    let fc_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::FreshCredit,
    ]);
    let res_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::Research,
    ]);
    let lc_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r141_fc/user_database.rs"),
        "pub async fn get_shared_local_client() {}\n",
        &fc_pallets,
    );
    let vb_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r141_fc/vault_backup.rs"),
        "impl Drop for ZeroizingTempFile { fn drop(&mut self) { let _ = remove_file(&self.path); } }\n",
        &fc_pallets,
    );
    let ai_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r141_fc/ai_metrics.rs"),
        "pub fn to_prometheus(&self) -> String { String::new() }\npub fn snapshot(&self) {}\n",
        &fc_pallets,
    );
    let hp_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r141_fc/http_path.rs"),
        "pub async fn h(Path(id): Path<i64>) { debug_assert!(id > 0); }\n",
        &fc_pallets,
    );
    let bio_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r141_fc/fl_pipeline.rs"),
        "pub fn flag_directional_anomalies() { let u_norm = l2_norm(update); }\n",
        &res_pallets,
    );
    let pass = lc_bad
        .iter()
        .any(|f| f.rule_code == "CLEAN-SEP-LOCALCLIENT-ROOT-MANIFEST-AND-TRAVERSAL-001")
        && vb_bad
            .iter()
            .any(|f| f.rule_code == "VAULT-BACKUP-REMOTE-REPLICA-AND-SIDECAR-ZEROIZE-001")
        && ai_bad
            .iter()
            .any(|f| f.rule_code == "AI-METRICS-LCOM-COHESION-TAG-AND-SLA-BOUND-001")
        && hp_bad
            .iter()
            .any(|f| f.rule_code == "HTTP-PATH-HEADER-BODY-NO-DEBUG-ASSERT-001")
        && bio_bad
            .iter()
            .any(|f| f.rule_code == "BIOSTAT-NIST-MOMENTS-SCALE-EQUIV-AND-FL-NORM-SLICE-001");
    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-214",
        "AIS v14.1-FC LocalClient Boundary, Vault Backup Sidecar/Replica, AiMetrics Cohesion, Path/Webhook Runtime Bounds & NIST/FL Watchman",
        "Asserts Round-141-FC LocalClient/root-manifest, vault_backup remote replica/sidecar zeroize, AiMetrics LCOM4/TAG/SLA, Path/HeaderMap/Bytes bounds, and NIST moments/scale/FL slice rules",
        pass,
        "AIS v14.1-FC watchmen verified",
        "One or more AIS v14.1-FC watchmen failed",
    )
}

pub(super) fn check_dtc_215() -> DiagnosticTroubleCode {
    let fc_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::FreshCredit,
    ]);
    let ag_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::Agents,
    ]);
    let srv_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::SovereignSrv,
    ]);
    let core_pallets = std::collections::BTreeSet::from([crate::pallets::PalletKind::Core]);

    let sla_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r142/clients.rs"),
        "fn create_ai_service() { let _ = GeminiService::from_env(); }\n",
        &fc_pallets,
    );
    let hyb_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r142/autocode.rs"),
        "pub async fn run_autocode_cycle() { let _ = 1; }\n",
        &ag_pallets,
    );
    let amp_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r142/host_ops.rs"),
        "pub fn run_rtx3060_cutover() { let _ = (\"-pl\", \"145\"); }\n",
        &srv_pallets,
    );
    let bl_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r142/ais_cli.rs"),
        "fn run_backlog() {}\n",
        &core_pallets,
    );
    let pass = sla_bad
        .iter()
        .any(|f| f.rule_code == "AI-SLA-SWITCHER-AND-GEMINI4-DEFAULT-001")
        && hyb_bad
            .iter()
            .any(|f| f.rule_code == "AI-HYBRID-ESCALATION-AND-FAILURE-CLASSIFIER-001")
        && amp_bad
            .iter()
            .any(|f| f.rule_code == "SRV-GPU-SINGLE-AMPERE-AND-UPS330W-CAP-001")
        && bl_bad
            .iter()
            .any(|f| f.rule_code == "AIS-LIVING-BACKLOG-SORTED-SCHEMA-001");
    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-215",
        "AIS v14.2 SLA Switcher, Hybrid Escalation, RTX 3060 125W UPS Cap & Living Backlog Watchman",
        "Asserts Round-142 SLA switcher/Gemini-4-Hydrogen default, hybrid escalation + failure classifier, single-GPU Ampere governor/125W UPS cap, and sorted AIS backlog schema",
        pass,
        "AIS v14.2 watchmen verified",
        "One or more AIS v14.2 watchmen failed",
    )
}

pub(super) fn check_dtc_216() -> DiagnosticTroubleCode {
    let ag_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::Agents,
    ]);
    let srv_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::SovereignSrv,
    ]);
    let core_pallets = std::collections::BTreeSet::from([crate::pallets::PalletKind::Core]);

    let sov_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r143/autocode.rs"),
        "pub async fn run_autocode_cycle() { let _ = GeminiClient::from_env(); }\n",
        &ag_pallets,
    );
    let pr_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r143/prompts.rs"),
        "pub fn extract_confirmed_findings(s: &str) -> String { s.to_string() }\n",
        &ag_pallets,
    );
    let opp_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r143/ais_cli.rs"),
        "fn run_backlog() { let _ = 1; }\n",
        &core_pallets,
    );
    let mm_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r143/host_ops.rs"),
        "pub fn run_rtx3060_cutover() { let _ = \"-c 32768\"; }\n",
        &srv_pallets,
    );
    let pass = sov_bad
        .iter()
        .any(|f| f.rule_code == "AI-SOVEREIGN-LOCAL-ZERO-GEMINI-FALLBACK-001")
        && pr_bad
            .iter()
            .any(|f| f.rule_code == "AI-PROMPT-MANIFEST-NO-TAIL-LOSS-001")
        && opp_bad
            .iter()
            .any(|f| f.rule_code == "AIS-BACKLOG-OPPORTUNITY-AND-SYMBOL-SPAN-001")
        && mm_bad
            .iter()
            .any(|f| f.rule_code == "SRV-AMPERE-NOMMAP-AND-HEARTBEAT-LEASE-001");
    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-216",
        "AIS v14.3 Sovereign-Local Zero-Gemini, Manifest No-Tail-Loss, OPP/Symbol-Span Backlog & no-mmap/Heartbeat Watchman",
        "Asserts Round-143 SovereignLocal mode, ratified manifest preservation, OPP-*/symbol-span backlog enrichment, and aiops.slice no-mmap + heartbeat guards",
        pass,
        "AIS v14.3 watchmen verified",
        "One or more AIS v14.3 watchmen failed",
    )
}

pub(super) fn check_dtc_217() -> DiagnosticTroubleCode {
    let ag_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::Agents,
    ]);
    let srv_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::SovereignSrv,
    ]);
    let core_pallets = std::collections::BTreeSet::from([crate::pallets::PalletKind::Core]);

    let rtr_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r144/gemini.rs"),
        "pub const M: &str = \"gemini-4-argon\";\n",
        &ag_pallets,
    );
    let wf_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r144/autocode.rs"),
        "fn is_nocturnal_window() -> bool { true }\n",
        &ag_pallets,
    );
    let sec_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r144/sensors.rs"),
        "pub fn poll() { let _ = \"@current\"; }\n",
        &ag_pallets,
    );
    let cli_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r144/ais_cli.rs"),
        "fn run_backlog() { let _ = 1; }\n",
        &core_pallets,
    );
    let ups_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r144/ups.rs"),
        "pub fn estimate_peukert_runtime_secs() -> f64 { 0.0 }\n",
        &srv_pallets,
    );
    let pass = rtr_bad
        .iter()
        .any(|f| f.rule_code == "AIS-ROUTER-NO-RETIRED-MODEL-001")
        && wf_bad
            .iter()
            .any(|f| f.rule_code == "AI-IDLE-WATERFALL-NO-WALLCLOCK-NOCTURNAL-001")
        && sec_bad
            .iter()
            .any(|f| f.rule_code == "SEC-UNTRUSTED-ISSUE-AND-TELEMETRY-GATE-001")
        && cli_bad
            .iter()
            .any(|f| f.rule_code == "AIS-COHESIVE-CONTEXT-PACK-AND-TELEMETRY-001")
        && ups_bad
            .iter()
            .any(|f| f.rule_code == "SRV-UPS-MULTIVENDOR-PEUKERT-SCALING-001");
    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-217",
        "AIS v14.4 Cohesive Context-Pack/Telemetry, Idle-GPU Waterfall, Trusted Issues & Multi-Vendor UPS Peukert Watchman",
        "Asserts Round-144 zero retired model, idle admission waterfall, trusted issue/PostHog project isolation, cohesive AIS CLI, and multi-vendor UPS Peukert scaling",
        pass,
        "AIS v14.4 watchmen verified",
        "One or more AIS v14.4 watchmen failed",
    )
}

pub(super) fn check_dtc_219() -> DiagnosticTroubleCode {
    let ag_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::Agents,
    ]);
    let gem_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r145/gemini.rs"),
        "pub struct GeminiClient; impl GeminiClient { pub async fn verify_paid_tier_canary(&self) {} }\n",
        &ag_pallets,
    );
    let rep_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r145/autocode.rs"),
        "pub async fn run_autocode_cycle() {}\n",
        &ag_pallets,
    );
    let unit_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("infra/autocode/sovereign-autocode.service"),
        "[Service]\nReadWritePaths=/srv/samsung_raid0/cargo_target/autocode\n",
        &ag_pallets,
    );
    let pass = gem_bad
        .iter()
        .any(|f| f.rule_code == "AI-HYBRID-PAID-CANARY-TIER-AND-SPEND-001")
        && rep_bad
            .iter()
            .any(|f| f.rule_code == "AI-MORNING-REPORT-AND-BUDGET-LEDGER-001")
        && unit_bad
            .iter()
            .any(|f| f.rule_code == "SRV-SYSTEMD-OPTIONAL-RW-PATHS-001");
    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-219",
        "AIS v14.5 Paid-Tier Service Check, Dynamic Burst Model, Morning Report & Systemd RW-Path Watchman",
        "Asserts Round-145 service_tier verification, /v1/models burst resolution, generate_morning_report, and optional ReadWritePaths=- guard",
        pass,
        "AIS v14.5 watchmen verified",
        "One or more AIS v14.5 watchmen failed",
    )
}

pub(super) fn check_dtc_218() -> DiagnosticTroubleCode {
    let fc_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::FreshCredit,
    ]);
    let res_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::Research,
    ]);

    let plat_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r142_fc/platform_db.rs"),
        "pub fn user_meta_db_path(&self, id: &str) -> PathBuf { PathBuf::from(\"/app/data\").join(\"platform-meta.db\") }\n",
        &fc_pallets,
    );
    let edge_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r142_fc/edge_worker.js"),
        "export default { async fetch(r) { const b = await r.arrayBuffer(); return new Response(b); } }\n",
        &fc_pallets,
    );
    let auth_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r142_fc/auth_helpers.rs"),
        "const NATIVE_SESSION_TTL_SECS: i64 = 30 * 24 * 60 * 60;\npub fn session_ttl_for(h: &HeaderMap) -> i64 { NATIVE_SESSION_TTL_SECS }\n",
        &fc_pallets,
    );
    let bio_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r142_fc/stability.rs"),
        "fn calculate_r_hat(&self, v: &[f64]) -> f64 { if var_within > 1e-12 { 1.0 } else { 1.0 } }\n",
        &res_pallets,
    );
    let pass = plat_bad
        .iter()
        .any(|f| f.rule_code == "PLATFORM-DB-AND-OFFER-MEDIA-SHARED-DB-001")
        && edge_bad
            .iter()
            .any(|f| f.rule_code == "EDGE-WORKER-STREAMING-PASS-THROUGH-001")
        && auth_bad
            .iter()
            .any(|f| f.rule_code == "AUTH-NO-USER-AGENT-TTL-ESCALATION-001")
        && bio_bad
            .iter()
            .any(|f| f.rule_code == "BIOSTAT-OLAP-BAYESIAN-STABILITY-SCALE-EQUIV-001");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-218",
        "AIS v14.2-FC Platform/Media shared_db, Edge Streaming, Zero-UA TTL & Scale-Equiv Biostat/DP Watchman",
        "Asserts Round-142-FC shared_db platform/media/session storage, ReadableStream edge pass-through, no User-Agent JWT TTL escalation, and scale-equivariant OLAP/Bayesian/Stability/DP",
        pass,
        "AIS v14.2-FC watchmen verified",
        "One or more AIS v14.2-FC watchmen failed",
    )
}

pub(super) fn check_dtc_220() -> DiagnosticTroubleCode {
    let fc_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::FreshCredit,
    ]);
    let res_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::Research,
    ]);

    let wiring_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r143_fc/wiring.rs"),
        "async fn build() { let _ = create_legacy_report_repo(&c).await; }\n",
        &fc_pallets,
    );
    let limit_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r143_fc/http_limit.rs"),
        "pub async fn list(Query(q): Query<Q>) { let limit = q.limit.unwrap_or(50); let mut v = Vec::with_capacity(limit as usize); }\n",
        &fc_pallets,
    );
    let html_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r143_fc/http_html.rs"),
        "fn dl(id: &str) { let h = [(header::CONTENT_TYPE, \"text/html\"), (header::CONTENT_DISPOSITION, \"inline\")]; }\n",
        &fc_pallets,
    );
    let olap_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r143_fc/olap_leaf.rs"),
        "fn reduce_variance(m: &LeafMetrics) -> f64 { compute_variance_value(m.total_sum, m.total_sum_sq, m.total_count) }\n",
        &res_pallets,
    );
    let r2_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r143_fc/sim_stats.rs"),
        "pub fn compute_r2(a: &[f32], p: &[f32]) -> Option<f32> { Some((1.0 - ss_res / ss_tot).clamp(0.0, 1.0)) }\n",
        &res_pallets,
    );

    let pass = wiring_bad
        .iter()
        .any(|f| f.rule_code == "COMPOSITION-ROOT-NO-SPLIT-BRAIN-LOCAL-DB-001")
        && limit_bad
            .iter()
            .any(|f| f.rule_code == "HTTP-SIGNED-LIMIT-VEC-CAPACITY-AND-SQLITE-BOUND-001")
        && html_bad
            .iter()
            .any(|f| f.rule_code == "HTTP-INLINE-HTML-CSP-AND-CONTENT-DISPOSITION-001")
        && olap_bad
            .iter()
            .any(|f| f.rule_code == "BIOSTAT-OLAP-CHAN-VARIANCE-NO-TEXTBOOK-CANCELLATION-001")
        && r2_bad
            .iter()
            .any(|f| f.rule_code == "BIOSTAT-HONEST-R2-NO-SYNTHETIC-METRIC-CLAMP-001");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-220",
        "AIS v14.3-FC Composition Root, GDPR Schema Closure, Signed Limit/CSP, Chan OLAP & Honest R2 Watchman",
        "Asserts Round-143-FC split-brain DB elimination, GDPR shared_db closure, signed limit/CSP guards, Chan-Golub-LeVeque OLAP variance, and unfalsified R2/metrics",
        pass,
        "AIS v14.3-FC watchmen verified",
        "One or more AIS v14.3-FC watchmen failed",
    )
}

pub(super) fn check_dtc_221() -> DiagnosticTroubleCode {
    let ag_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::Agents,
    ]);
    let srv_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::SovereignSrv,
    ]);

    let cur_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r146/agent_loop_main.rs"),
        "fn cmd_autocode() { let p = \"--portfolio\"; }\n",
        &ag_pallets,
    );
    let st_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r146/agent_store.rs"),
        "pub struct AgentStore { conn: i32 }\n",
        &ag_pallets,
    );
    let ui_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r146/zaplit_ui.rs"),
        "pub async fn zaplit_agents_list_api() -> i32 { 0 }\n",
        &ag_pallets,
    );
    let q4_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r146/host_ops.rs"),
        "pub fn run_rtx3060_cutover() -> bool { true }\n",
        &srv_pallets,
    );

    let pass = cur_bad
        .iter()
        .any(|f| f.rule_code == "AI-AUTOCODE-CURSOR-CAP-AND-STALL-001")
        && st_bad
            .iter()
            .any(|f| f.rule_code == "AI-AGENT-ISOLATED-WAL-STORE-AND-DR-SLUG-001")
        && ui_bad
            .iter()
            .any(|f| f.rule_code == "ZAPLIT-CONTROL-PLANE-AGENT-HITL-AUTH-001")
        && q4_bad
            .iter()
            .any(|f| f.rule_code == "SRV-QWEN4-ENGRAM-MMAP-AND-CUTOVER-001");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-221",
        "AIS v14.6 Portfolio Cursor/USD Cap/StallDetector, Isolated WAL AgentStore, Zaplit Agent/HITL Auth & Qwen4 Engram Watchman",
        "Asserts Round-146 1-repo-per-tick cursor + daily USD cap + StallDetector, per-agent WAL/FTS5/DR-slug store, Zaplit agent/HITL API guards, and Qwen4 Engram mmap cutover",
        pass,
        "AIS v14.6 watchmen verified",
        "One or more AIS v14.6 watchmen failed",
    )
}

pub(super) fn check_dtc_223() -> DiagnosticTroubleCode {
    let ag_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::Agents,
    ]);
    let srv_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::SovereignSrv,
    ]);

    let ups_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r147/ups.conf"),
        "[apc]\n    offdelay = 20\n",
        &srv_pallets,
    );
    let moe_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r147/host_ops.rs"),
        "pub const MODELS_RTX3060_INI: &str = \"moe-cache-cpu-share = 0.25\";\n",
        &srv_pallets,
    );
    let ac_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r147/sovereign-autocode.service"),
        "[Service]\nExecStart=/usr/local/bin/agent-loop autocode --dry-run\n",
        &ag_pallets,
    );
    let lp_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r147/scheduler.rs"),
        "async fn run_single_agent_role_sweep() { match role { AgentRoleSlug::SecurityBlue | AgentRoleSlug::SecurityRed => {} } }\n",
        &ag_pallets,
    );

    let pass = ups_bad
        .iter()
        .any(|f| f.rule_code == "SRV-NUT-CPS-OFFDELAY-60S-AND-UNCLIP-001")
        && moe_bad
            .iter()
            .any(|f| f.rule_code == "SRV-IVYBRIDGE-3770K-ZERO-CPU-MOE-SHARE-001")
        && ac_bad
            .iter()
            .any(|f| f.rule_code == "AI-AUTOCODE-PERSIST-APPROVED-BRANCH-AND-STEP-JOURNAL-001")
        && lp_bad
            .iter()
            .any(|f| f.rule_code == "AGENT-LOOPS-NO-VACUOUS-SWEEP-OR-UNGATED-SUPERVISOR-001");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-223",
        "AIS v14.7 CyberPower offdelay>=60s/NUT unclip, Ivy Bridge 0.0 CPU-MoE, Real Autocode Persistence & Non-Vacuous 7-Loop Watchman",
        "Asserts Round-147 CyberPower offdelay>=60s + LogMax unclip, i7-3770K 0.0 MoE share + Qwen3.6 default, autocode commit_and_persist + step_journal, and distinct Red/Blue/CRM/Steward loops",
        pass,
        "AIS v14.7 watchmen verified",
        "One or more AIS v14.7 watchmen failed",
    )
}

pub(super) fn check_dtc_224() -> DiagnosticTroubleCode {
    let core_pallets = std::collections::BTreeSet::from([crate::pallets::PalletKind::Core]);
    let ag_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::Agents,
    ]);
    let srv_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::SovereignSrv,
    ]);

    let tel_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r148/telemetry.rs"),
        "fn parse_json_log_finding() { let _ = \"RUNTIME-500\"; }\n",
        &core_pallets,
    );
    let ac_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r148/autocode.rs"),
        "fn effective_daily_usd_cap(c: f64) -> f64 { c.min(4.0) }\n",
        &ag_pallets,
    );
    let sen_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r148/sensors.rs"),
        "pub async fn evaluate_idle_admission() -> bool { true }\n",
        &ag_pallets,
    );
    let vault_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r148/host_ops.rs"),
        "pub const MODELS_RTX3060_INI: &str = \"gemma-4-12b-it-qat-q4_0.gguf\";\n",
        &srv_pallets,
    );

    let pass = tel_bad
        .iter()
        .any(|f| f.rule_code == "AIS-BACKLOG-TOTAL-CONVERGENCE-AND-TELEMETRY-RULECODE-001")
        && ac_bad.iter().any(|f| {
            f.rule_code == "AI-AUTOCODE-700USD-CONTINUOUS-CARBON-HYDROGEN-AND-RATCHET-001"
        })
        && sen_bad
            .iter()
            .any(|f| f.rule_code == "AI-CHAOS-MONKEY-AND-SCREENSHOT-INBOX-TO-BACKLOG-001")
        && vault_bad
            .iter()
            .any(|f| f.rule_code == "SRV-SOVEREIGN-MODEL-VAULT-GGUF-MAGIC-AND-ARCHIVE-MIRROR-001");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-224",
        "AIS v14.8 Total Backlog Convergence, $700/day Continuous Carbon/Hydrogen Ratchet, Chaos/Screenshot Feeders & Pinned Model Vault Watchman",
        "Asserts Round-148 telemetry rule_code/ratchet backlog convergence, $700/day continuous autocode + completed fingerprint drain, external/GPU admission split + chaos/screenshot feeders, and GGUF magic/archive model vault",
        pass,
        "AIS v14.8 watchmen verified",
        "One or more AIS v14.8 watchmen failed",
    )
}

pub(super) fn check_dtc_222() -> DiagnosticTroubleCode {
    let fc_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::FreshCredit,
    ]);
    let res_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::Research,
    ]);

    let db_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r147_fc/mcp_config.rs"),
        "pub fn from_env() { let u = std::env::var(\"TURSO_URL\"); }\n",
        &fc_pallets,
    );
    let mcp_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r147_fc/mcp_auth.rs"),
        "fn parse_scopes_from_permissions(raw: &str) { match tok { explicit => push_unique(explicit) } }\n",
        &fc_pallets,
    );
    let csv_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r147_fc/csv_export.rs"),
        "fn export_csv() { let h = [(CONTENT_TYPE, \"text/csv\")]; }\n",
        &res_pallets,
    );
    let page_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r147_fc/sim_page.rs"),
        "pub async fn list_results(Query(query): Query<Q>) { let l = query.limit.unwrap_or(50); }\n",
        &res_pallets,
    );
    let bio_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r147_fc/biostat.rs"),
        "fn calculate_r2() { let mean = 50.0; }\n",
        &res_pallets,
    );
    let lean_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r147_fc/lean_r2.lean"),
        "def r2Permille (ss_tot ss_res : Nat) : Nat := (ss_tot - ss_res.min ss_tot) * 1000 / ss_tot\n",
        &res_pallets,
    );

    let pass = db_bad
        .iter()
        .any(|f| f.rule_code == "HOSTED-REMOTE-DB-FAIL-CLOSED-ALL-SURFACES-001")
        && mcp_bad
            .iter()
            .any(|f| f.rule_code == "MCP-ENV-SCOPE-ALLOWLIST-AND-PROD-GUARD-001")
        && csv_bad
            .iter()
            .any(|f| f.rule_code == "HTTP-CSV-FORMULA-DEFANG-AND-DOWNLOAD-CSP-001")
        && page_bad
            .iter()
            .any(|f| f.rule_code == "HTTP-UNBOUNDED-PAGINATION-LIMIT-CLAMP-001")
        && bio_bad
            .iter()
            .any(|f| f.rule_code == "BIOSTAT-CENTERED-SSTOT-AND-HONEST-EXTRACTOR-001")
        && lean_bad
            .iter()
            .any(|f| f.rule_code == "LEAN-SIGNED-R2-AND-DETERMINISTIC-BASELINE-001");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-222",
        "AIS v14.7-FC Hosted DB Closure, MCP Allowlist, CSV CWE-1236, Sim Pagination, Honest SS_tot & Signed Lean R2 Watchman",
        "Asserts Round-147-FC surface-wide hosted DB fail-closed, MCP scope allowlists, CSV formula defang + CSP, bounded sim pagination, centered SS_tot, and signed Lean R2 + SHA-256 baseline hashing",
        pass,
        "AIS v14.7-FC watchmen verified",
        "One or more AIS v14.7-FC watchmen failed",
    )
}

pub(super) fn check_dtc_225() -> DiagnosticTroubleCode {
    let fc_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::FreshCredit,
    ]);
    let res_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::Research,
    ]);

    let stg_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r148_fc/staging_db.rs"),
        "fn run() { let u = std::env::var(\"STAGING_DATABASE_URL\").unwrap_or_else(|_| \"file:data/staging_reports.db\".into()); }\n",
        &fc_pallets,
    );
    let ns_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r148_fc/shared_wiring_ns.rs"),
        "pub async fn open_remote_libsql_with_namespace(url: &str, tok: &str) { let _ = split_sqld_namespace_url(url); }\n",
        &fc_pallets,
    );
    let csv_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r148_fc/csv_cwe1236.rs"),
        "fn escape_csv_cell(cell: &str) -> String { cell.to_string() }\n",
        &res_pallets,
    );
    let dl_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r148_fc/debug_dl.rs"),
        "pub async fn download_database(u: U) { let _ = stream_database_file(&p); }\nfn stream_database_file(p: &str) {}\n",
        &fc_pallets,
    );
    let bio_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r148_fc/bio_tautology.rs"),
        "fn f() { let taus: Vec<f32> = p.iter().map(|&p| (0.8 - 0.3 * p).clamp(0.3, 0.9)).collect(); }\n",
        &res_pallets,
    );
    let perm_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r148_fc/perm_bessel.rs"),
        "fn p() -> f64 { ((perm_count.max(1)) as f64) / (n_perms as f64) }\n",
        &res_pallets,
    );

    let pass = stg_bad
        .iter()
        .any(|f| f.rule_code == "STAGING-DB-SHARED-OR-HOSTED-VALIDATED-001")
        && ns_bad
            .iter()
            .any(|f| f.rule_code == "SHARED-WIRING-SQLD-NAMESPACE-URL-PARITY-001")
        && csv_bad
            .iter()
            .any(|f| f.rule_code == "CSV-CWE1236-LOCALE-SEMICOLON-AND-WHITESPACE-001")
        && dl_bad
            .iter()
            .any(|f| f.rule_code == "DEBUG-DB-DOWNLOAD-ADMIN-AND-NOSNIFF-001")
        && bio_bad
            .iter()
            .any(|f| f.rule_code == "BIOSTAT-NO-FAKE-BOOTSTRAP-OR-BIO-TAUTOLOGY-001")
        && perm_bad
            .iter()
            .any(|f| f.rule_code == "BIOSTAT-PHIPSON-SMYTH-AND-BESSEL-SUMMARY-001");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-225",
        "AIS v14.8-FC Staging Shared-DB Closure, Validated sqld Namespaces, OWASP CWE-1236, Admin DB Download & Biostat Calibration Watchman",
        "Asserts Round-148-FC staging DB fail-closed wiring, try_split_sqld_namespace_url parity, whitespace/semicolon CSV escaping, debug download admin+nosniff+no-store, and Phipson-Smyth/Bessel/non-tautological extractors",
        pass,
        "AIS v14.8-FC watchmen verified",
        "One or more AIS v14.8-FC watchmen failed",
    )
}

pub(super) fn check_dtc_226() -> DiagnosticTroubleCode {
    let ag_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::Agents,
    ]);
    let srv_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::SovereignSrv,
    ]);

    let acl_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r149/user-patches.sh"),
        "INBOX user=drafts-com lwi\n",
        &srv_pallets,
    );
    let imap_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r149/secretary_imap.rs"),
        "pub async fn append_draft_to_mailbox_imaps() { let _ = \"Drafts\"; }\n",
        &ag_pallets,
    );
    let board_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r149/board_governance.rs"),
        "pub fn build_30day_board_update_draft() -> String { \"## 1. Product\".into() }\n",
        &ag_pallets,
    );
    let crm_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r149/crm_hygiene.rs"),
        "async fn audit_person_backlog_record() { let _ = \"primaryEmail\"; }\n",
        &ag_pallets,
    );
    let sat_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r149/satellites.rs"),
        "pub async fn ensure_documenso_4stage_templates() { let _ = \"/api/v2/template/create\"; }\n",
        &ag_pallets,
    );

    let pass = acl_bad
        .iter()
        .any(|f| f.rule_code == "AGENT-ROI-SALES-DRAFT-IMAP-APPEND-ONLY-001")
        && imap_bad
            .iter()
            .any(|f| f.rule_code == "AGENT-ROI-SALES-DRAFT-IMAP-APPEND-ONLY-001")
        && board_bad
            .iter()
            .any(|f| f.rule_code == "AGENT-BOARD-FIRST-MONDAY-AND-30D-PACKET-001")
        && crm_bad
            .iter()
            .any(|f| f.rule_code == "AGENT-CRM-PRINCIPAL-EMAIL-SCRUB-001")
        && sat_bad
            .iter()
            .any(|f| f.rule_code == "AGENT-DOCUMENSO-TEMPLATE-SEED-AND-CANARY-001");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-226",
        "AIS v14.9 Sales ROI Drafts ACL, First-Monday Board Lifecycle, CardDAV Principal Scrub & Documenso/Canary Watchman",
        "Asserts Round-149 drafts-* Dovecot ACL scoping, Board 5-section packet + nested transcript extraction, /principal/ CRM email scrubber, and Documenso v2 template seeding + 8-satellite canary",
        pass,
        "AIS v14.9 watchmen verified",
        "One or more AIS v14.9 watchmen failed",
    )
}

pub(super) fn check_dtc_227() -> DiagnosticTroubleCode {
    let ag_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::Agents,
    ]);
    let fc_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::FreshCredit,
    ]);

    let budget_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r150/agent_loop_main.rs"),
        "fn cmd_autocode() { let _ = select_next_portfolio_index(&sb, &entries); }\n",
        &ag_pallets,
    );
    let diff_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r150/autocode.rs"),
        "async fn run_autocode_cycle() { let _ = run_carbon_multimodal_audit().await; }\n",
        &ag_pallets,
    );
    let imap_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r150/secretary_imap.rs"),
        "pub async fn append_draft_over_imap_stream() { let _ = format_rfc5321_data_body(\"hi\"); }\n",
        &ag_pallets,
    );
    let ph_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r150/posthog.ts"),
        "export function initPostHog() { posthog.init('k', { api_host: '/_fc_t' }); }\n",
        &fc_pallets,
    );
    let wake_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r150/billing.rs"),
        "pub async fn audit_pending_agreements() { let _ = ensure_documenso_4stage_templates().await; }\n",
        &ag_pallets,
    );
    let lean_domain_ok =
        crate::discovery::resolve_file_service_domain(Path::new("docs/formal_methods/Spec.lean"))
            == "docs/formal_methods";

    let pass = budget_bad
        .iter()
        .any(|f| f.rule_code == "AUTOCODE-PORTFOLIO-SHARED-BUDGET-AND-BASE-BRANCH-001")
        && diff_bad
            .iter()
            .any(|f| f.rule_code == "AUTOCODE-BASELINE-NO-FMT-AND-NONEMPTY-DIFF-GATE-001")
        && imap_bad
            .iter()
            .any(|f| f.rule_code == "IMAP-DRAFTS-LITERAL-NO-SMTP-DOTSTUFF-AND-SENDER-NAME-001")
        && ph_bad
            .iter()
            .any(|f| f.rule_code == "POSTHOG-STUB-QUEUE-PROXY-MATCHER-AND-CALIBRATED-FISHER-001")
        && wake_bad
            .iter()
            .any(|f| f.rule_code == "DOCUMENSO-WAKE-ORDER-AND-PER-SEAT-BOARD-RECAP-001")
        && lean_domain_ok;

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-227",
        "AIS v15.0 Shared Portfolio Budget, Non-Empty Diff Gate, IMAP Literal Framing, PostHog Proxy/Fisher & Documenso Wake/Lean Domain Watchman",
        "Asserts Round-150 portfolio shared budget_db_path, dynamic base_branch, baseline no-fmt + empty-diff gate, raw IMAP literal + sender display name, PostHog __SV stub + /_fc_t matcher + calibrated Fisher, Sablier wake order + per-seat Board recap, and docs/formal_methods/ ownership",
        pass,
        "AIS v15.0 watchmen verified",
        "One or more AIS v15.0 watchmen failed",
    )
}

pub(super) fn check_dtc_228() -> DiagnosticTroubleCode {
    let fc_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::FreshCredit,
    ]);
    let res_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::Research,
    ]);

    let stripe_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r149_fc/stripe_connect.rs"),
        "pub async fn get_marketplace_stats() {}\n",
        &fc_pallets,
    );
    let vg_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r149_fc/vault_guard.rs"),
        "async fn open_connection_with_mode(&self, p: &str) {}\n",
        &fc_pallets,
    );
    let edge_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r149_fc/edge_worker.js"),
        "async function tryPrimaryOrigin() { return fetch(u); }\n",
        &fc_pallets,
    );
    let docas_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r149_fc/theft_engine.rs"),
        "fn hit(v: &mut Agent) { v.docas.levels[2] += 0.3; }\n",
        &res_pallets,
    );
    let ext_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r149_fc/sim_extractors.rs"),
        "fn extract_lambda() { let l = 0.53 + (mean_tau - 0.4) * 0.25; }\n",
        &res_pallets,
    );
    let pass = stripe_bad
        .iter()
        .any(|f| f.rule_code == "STRIPE-CONNECT-BOLA-AND-BFLA-001")
        && vg_bad
            .iter()
            .any(|f| f.rule_code == "VAULT-GUARD-HOSTED-FAIL-CLOSED-001")
        && edge_bad
            .iter()
            .any(|f| f.rule_code == "EDGE-WORKER-FAILOVER-BODY-AND-HEADERS-001")
        && docas_bad
            .iter()
            .any(|f| f.rule_code == "SIM-THEFT-DOCAS-CLAMP-AND-CCN-001")
        && ext_bad
            .iter()
            .any(|f| f.rule_code == "BIOSTAT-NO-SYNTHETIC-EXTRACTOR-FORMULAS-001");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-228",
        "AIS v14.9-FC Stripe Connect BOLA/BFLA, Hosted VaultGuard, Edge Worker Body/Headers, Clamped Theft DOCAS & Non-Synthetic Extractors Watchman",
        "Asserts Round-149-FC Stripe Connect ownership/role checks, hosted EphemeralVaultGuard fail-closed check, Cloudflare worker body cancel + header scrub, clamped theft DOCAS, and non-synthetic simulator extractors",
        pass,
        "AIS v14.9-FC watchmen verified",
        "One or more AIS v14.9-FC watchmen failed",
    )
}

pub(super) fn check_dtc_229() -> DiagnosticTroubleCode {
    let ag_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::Agents,
    ]);
    let fc_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::FreshCredit,
    ]);
    let srv_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::SovereignSrv,
    ]);

    let q_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r151/secretary_tunnel.rs"),
        "pub async fn dispatch_daily_role_digests() { let _ = store.claim_pending_tasks_by_kind(\"secretary\", \"LEAD_OUTBOUND_SALES_DRAFT\", 50); }\n",
        &ag_pallets,
    );
    let probe_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r151/security.rs"),
        "pub async fn run_entity_red_team_probe() { let _ = client.get(url).send().await; }\n",
        &ag_pallets,
    );
    let auto_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r151/autocode.rs"),
        "pub async fn run_autocode_cycle() { let _ = plan.ui_surface_touched || cfg.crawl_ui; }\n",
        &ag_pallets,
    );
    let fc_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r151/telemetry_proxy.rs"),
        "pub fn create_router() -> Router { Router::new().route(\"/static/*asset_path\", get(x)) }\n",
        &fc_pallets,
    );
    let srv_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r151/failover-worker.js"),
        "function tryEdgeRedirects() { return new Response(null, { headers: { \"X-Entity-Origin\": \"edge-locale-redirect\" } }); }\n",
        &srv_pallets,
    );

    let pass = q_bad
        .iter()
        .any(|f| f.rule_code == "AGT-QUEUE-BIJECTION-AND-HITL-DISPATCH-R151-001")
        && probe_bad
            .iter()
            .any(|f| f.rule_code == "AGT-PROBE-SAME-ORIGIN-REDIRECT-R151-002")
        && auto_bad
            .iter()
            .any(|f| f.rule_code == "AUTOCODE-FAIR-CURSOR-UNIFORM-CHECK-AND-BLOB-DEDUP-R151-003")
        && fc_bad
            .iter()
            .any(|f| f.rule_code == "FC-POSTHOG-PROXY-PARITY-AND-HOST-ONLY-COOKIE-R151-004")
        && srv_bad
            .iter()
            .any(|f| f.rule_code == "SRV-MULTI-ENTITY-POSTHOG-AND-EDGE-CSP-R151-005");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-229",
        "AIS v15.1 Queue Bijection, 1-Hop Origin Redirect, Autocode Cursor/Blob-Dedup, PostHog Proxy Parity & Edge Redirect CSP Watchman",
        "Asserts Round-151 sole-consumer queues + HITL board dispatch, 1-hop same-origin HTTPS probes, autocode pre-compile cursor + CARGO_PROFILE_DEV_DEBUG=0 + blob-SHA dedup, Axum /array/*asset_path + host-only auth cookies + login PostHog meta, and multi-entity PostHog + edge CSP",
        pass,
        "AIS v15.1 watchmen verified",
        "One or more AIS v15.1 watchmen failed",
    )
}

pub(super) fn check_dtc_230() -> DiagnosticTroubleCode {
    let ag_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::Agents,
    ]);
    let fc_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::FreshCredit,
    ]);
    let srv_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::SovereignSrv,
    ]);

    let enum_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r152/crm_hygiene.rs"),
        "pub const REQUIRED_TWENTY_SCHEMA_CHECKS: usize = 23;\n",
        &ag_pallets,
    );
    let csp_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r152/security.rs"),
        "pub async fn run_entity_red_team_probe() { let has_csp = hdrs.contains_key(\"content-security-policy\"); }\n",
        &ag_pallets,
    );
    let merge_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r152/scheduler.rs"),
        "async fn heal_twenty_crm_cell() { let _ = requeue_sync_failed_crm_activities(\"e\", 1); }\n",
        &ag_pallets,
    );
    let web_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r152/zaplit_next.config.mjs"),
        "const c = { headers: () => [{ key: 'Content-Security-Policy', value: \"default-src 'self'; script-src 'self' 'unsafe-eval';\" }] };\n",
        &fc_pallets,
    );
    let auto_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r152/07-marketing.yaml"),
        "metadata:\n  name: tism-web\nreadinessProbe:\n  tcpSocket:\n    port: 8080\n",
        &srv_pallets,
    );

    let pass = enum_bad
        .iter()
        .any(|f| f.rule_code == "AGT-TWENTY-SELECT-ENUM-BIJECTION-R152-001")
        && csp_bad
            .iter()
            .any(|f| f.rule_code == "AGT-REDTEAM-STRICT-CSP-DIRECTIVES-R152-002")
        && merge_bad
            .iter()
            .any(|f| f.rule_code == "AGT-CRM-NATIVE-MERGE-DEDUP-R152-003")
        && web_bad
            .iter()
            .any(|f| f.rule_code == "WEB-ZAPLIT-TISM-STRICT-CSP-NO-UNSAFE-EVAL-R152-004")
        && auto_bad
            .iter()
            .any(|f| f.rule_code == "AUTOCODE-NONINCREMENTAL-JOBS2-AND-HEALTH-R152-005");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-230",
        "AIS v15.2 Twenty SELECT Enum Bijection, Strict CSP Directives, Native CRM Merge Dedup, Zaplit/Tism CSP & Autocode Non-Incremental Watchman",
        "Asserts Round-152 Twenty SELECT enum verification + UUID option IDs + SYNC_FAILED requeue, directive-level CSP validator, native mergeCompanies/mergePeople dedup, Zaplit/Tism/FreshCredit strict CSP, and CARGO_INCREMENTAL=0 + /api/health probe",
        pass,
        "AIS v15.2 watchmen verified",
        "One or more AIS v15.2 watchmen failed",
    )
}

pub(super) fn check_dtc_232() -> DiagnosticTroubleCode {
    let ag_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::Agents,
    ]);
    let comma_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r153/crm_hygiene.rs"),
        "async fn sync_select_options_if_needed() { m.insert(\"label\".to_string(), opt[\"label\"].clone()); }\n",
        &ag_pallets,
    );
    let san_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r153/inference.rs"),
        "pub fn sanitize_external_llm_prompt(raw: &str) -> String { raw.split_whitespace().collect::<Vec<_>>().join(\" \") }\n",
        &ag_pallets,
    );
    let dead_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r153/sovereign-autocode.service"),
        "Type=oneshot\nTimeoutStartSec=1800\n",
        &ag_pallets,
    );
    let canary_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r153/satellites.rs"),
        "pub async fn run_8satellite_integration_canary() { let _ = fetch_cal_bookings().await.is_ok(); }\n",
        &ag_pallets,
    );
    let sablier_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r153/harness_lib.rs"),
        "pub async fn wake_satellite_blocking(&self) -> bool { self.request_sablier_wake_permit_state(\"e\", \"crm\").await; true }\n",
        &ag_pallets,
    );

    let pass = comma_bad
        .iter()
        .any(|f| f.rule_code == "AGT-TWENTY-SELECT-NO-COMMA-AND-FASTCHECK-R153-001")
        && san_bad
            .iter()
            .any(|f| f.rule_code == "AGT-LLM-SANITIZER-WHITESPACE-AND-SYNTAX-FIDELITY-R153-002")
        && dead_bad
            .iter()
            .any(|f| f.rule_code == "AUTOCODE-WRITEAHEAD-QUARANTINE-AND-DEADLINE-R153-003")
        && canary_bad
            .iter()
            .any(|f| f.rule_code == "AGT-CANARY-CAL-CSRF-PARITY-AND-P3-AUTORESOLVE-R153-004")
        && sablier_bad.iter().any(|f| {
            f.rule_code == "AGT-SABLIER-LEASE-CACHE-AND-UNCONDITIONAL-EPOCH-REQUEUE-R153-005"
        });

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-232",
        "AIS v15.3 Twenty Label Comma Guard, Code-Fidelity Sanitizer, Autocode Write-Ahead Quarantine, Cal CSRF Canary & Sablier Lease Cache Watchman",
        "Asserts Round-153 Twenty SELECT label comma sanitization + autocode --bins/cargo_check, newline-preserving LLM sanitizer, write-ahead autocode quarantine + 2700s deadline, Cal.com /api/auth/csrf canary + P3 auto-resolve, and Sablier active lease cache",
        pass,
        "AIS v15.3 watchmen verified",
        "One or more AIS v15.3 watchmen failed",
    )
}

pub(super) fn check_dtc_231() -> DiagnosticTroubleCode {
    let fc_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::FreshCredit,
    ]);
    let res_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::Research,
    ]);

    let pay_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r150_fc/marketplace_pay.rs"),
        "pub async fn process_payment(Json(r): Json<R>) { let _ = s.process_marketplace_payment(p, r.provider_account_id).await; }\n",
        &fc_pallets,
    );
    let offer_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r150_fc/provider_offers.rs"),
        "pub async fn create_provider_offer() {}\n",
        &fc_pallets,
    );
    let edge_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r150_fc/edge_worker.js"),
        "function sanitizeOriginHeaders(h) { return new Headers(h); }\n",
        &fc_pallets,
    );
    let live_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r150_fc/sim_econ.rs"),
        "fn update_agent_economics(&mut self) { let _ = 1; }\n",
        &res_pallets,
    );
    let game_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r150_fc/extractors_social.rs"),
        "fn extract_gametheory() { let p = Strategy::from_trust(trust); }\n",
        &res_pallets,
    );
    let pass = pay_bad
        .iter()
        .any(|f| f.rule_code == "STRIPE-CONNECT-DESTINATION-REFUND-AND-OFFER-BFLA-001")
        && offer_bad
            .iter()
            .any(|f| f.rule_code == "STRIPE-CONNECT-DESTINATION-REFUND-AND-OFFER-BFLA-001")
        && edge_bad
            .iter()
            .any(|f| f.rule_code == "EDGE-WORKER-XREALIP-SCRUB-001")
        && live_bad
            .iter()
            .any(|f| f.rule_code == "SIM-ECONOMICS-MEANING-PSI-PIPELINE-LIVENESS-001")
        && game_bad
            .iter()
            .any(|f| f.rule_code == "BIOSTAT-NO-GAMETHEORY-OR-GDP-SCALE-TAUTOLOGY-001");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-231",
        "AIS v15.0-FC Marketplace Destination/Refund/Offer BFLA, Worker X-Real-IP Scrub, Sim Pipeline Liveness & GameTheory/GDP Non-Tautology Watchman",
        "Asserts Round-150-FC destination account + USD + refund role checks, create_provider_offer BFLA, X-Real-IP scrubbing, simulation economics/meaning/psi/toggle liveness, and OLS GDP + empirical GameTheory extractors",
        pass,
        "AIS v15.0-FC watchmen verified",
        "One or more AIS v15.0-FC watchmen failed",
    )
}

pub(super) fn check_dtc_233() -> DiagnosticTroubleCode {
    let fc_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::FreshCredit,
    ]);
    let res_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::Research,
    ]);

    let settle_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r151_fc/stripe_ownership.rs"),
        "pub async fn bind_provider_stripe_account(c: &C, a: &str, u: &str) { let _ = c.execute(\"INSERT OR IGNORE INTO provider_stripe_accounts\", ()).await; }\n",
        &fc_pallets,
    );
    let ledger_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r151_fc/credit_ledger.rs"),
        "pub async fn record_drawdown_conn(c: &C) { let tx = c.transaction_with_behavior(Immediate).await; let _ = existing_drawdown_micros(&tx).await; }\n",
        &fc_pallets,
    );
    let edge_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r151_fc/edge_worker.js"),
        "function sanitizeOriginHeaders(h) { const out = new Headers(h); out.delete('X-Real-IP'); return out; }\n",
        &fc_pallets,
    );
    let btok_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r151_fc/payments_admin.rs"),
        "fn build_enable_account_success(t: &str) -> Json<Value> { Json(json!({ \"stripe_bank_account_token\": t })) }\n",
        &fc_pallets,
    );
    let hyp_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r151_fc/sim_hypothesis.rs"),
        "fn run_condition(&self) -> Vec<f32> { batch.individual_results.iter().map(|r| r.avg_docas_magnitude as f32).collect() }\n",
        &res_pallets,
    );
    let meta_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r151_fc/meta_aggregator.rs"),
        "impl MetaAggregator { fn generate_experiment_summaries(&self) -> Vec<S> { vec![] } }\n",
        &res_pallets,
    );
    let pass = settle_bad
        .iter()
        .any(|f| f.rule_code == "STRIPE-CONNECT-CANONICAL-SETTLEMENT-CONVERGENCE-001")
        && ledger_bad
            .iter()
            .any(|f| f.rule_code == "LIBSQL-HARDENED-CONN-AND-TX-WIDE-DRAWDOWN-IDEMPOTENCY-001")
        && edge_bad
            .iter()
            .any(|f| f.rule_code == "EDGE-WORKER-XFF-TRUECLIENTIP-CANONICAL-001")
        && btok_bad
            .iter()
            .any(|f| f.rule_code == "STRIPE-BTOK-NO-EGRESS-AND-VAULT-USER-SCOPED-DDL-001")
        && hyp_bad
            .iter()
            .any(|f| f.rule_code == "SIM-VERIFICATION-MODE-PROPAGATION-AND-HYPOTHESIS-HONESTY-001")
        && meta_bad
            .iter()
            .any(|f| f.rule_code == "SIM-SERVICE-EMPIRICAL-META-AND-LIVE-DOCAS-STATE-001");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-233",
        "AIS v15.1-FC Canonical Settlement, Hardened libSQL/Tx-Drawdown, Edge XFF, btok Redaction & Sim/Service Empirical Honesty Watchman",
        "Asserts Round-151-FC canonical settlement table convergence, busy_timeout + tx-wide drawdown idempotency, Worker True-Client-IP/XFF scrubbing, btok redaction + user-scoped vault DDL, VerificationMode/tau/Welch honesty, and empirical sim-service meta/DOCAS endpoints",
        pass,
        "AIS v15.1-FC watchmen verified",
        "One or more AIS v15.1-FC watchmen failed",
    )
}

pub(crate) fn check_dtc_234() -> DiagnosticTroubleCode {
    let fc_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::FreshCredit,
    ]);
    let res_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::Research,
    ]);

    let mig_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r152_fc/service_Cargo.toml"),
        "[dependencies]\nadapters = { path = \"../../apps/product/adapters\" }\n",
        &fc_pallets,
    );
    let cap_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r152_fc/provider_settlement.rs"),
        "pub async fn update_settlement_capabilities_by_account_id(c: &C) { let _ = c.execute(\"UPDATE provider_settlement_accounts SET charges_enabled = ?2\", ()).await; }\n",
        &fc_pallets,
    );
    let bolt_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r152_fc/webhook_providers.rs"),
        "async fn validate_bolt_outbox_payload(p: &Value) -> Result<bool> { if p.get(\"data\").is_none() { return Ok(true); } Ok(false) }\n",
        &fc_pallets,
    );
    let wh_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r152_fc/webhook_route.rs"),
        "fn verify_hook(body: &[u8]) { if body.len() >= 100_000_000 { panic!(); } }\n",
        &fc_pallets,
    );
    let exp_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r152_fc/vault_backup.js"),
        "async function runPlaintextExport() { var t = await enumerateTables(); return JSON.stringify(t); }\n",
        &fc_pallets,
    );
    let cry_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r152_fc/payments_core_api.rs"),
        "pub async fn confirm_crypto_payment(req: Req) { arc_service.broadcast_raw_transaction(&req.signed_transaction).await; }\n",
        &fc_pallets,
    );
    let sim_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r152_fc/sim_exp.rs"),
        "fn run() -> f64 { let final_auc = (empirical_auc * 0.2 + target_auc * 0.8).clamp(0.0, 1.0); final_auc }\n",
        &res_pallets,
    );

    let pass = mig_bad
        .iter()
        .any(|f| f.rule_code == "CLEAN-SEP-MIGRATION-BOUNDARY-CLOSURE-001")
        && cap_bad
            .iter()
            .any(|f| f.rule_code == "STRIPE-CONNECT-CAPABILITY-STATUS-SYNC-001")
        && bolt_bad
            .iter()
            .any(|f| f.rule_code == "BOLT-OUTBOX-DATA-FAILCLOSED-001")
        && wh_bad
            .iter()
            .any(|f| f.rule_code == "WEBHOOK-BODY-CAP-1MIB-001")
        && exp_bad
            .iter()
            .any(|f| f.rule_code == "VAULT-PLAINTEXT-EXPORT-REDACTION-001")
        && cry_bad
            .iter()
            .any(|f| f.rule_code == "CRYPTO-CONFIRM-OWNERSHIP-BOUND-001")
        && sim_bad
            .iter()
            .any(|f| f.rule_code == "SIM-EXPERIMENT-NO-TARGET-BLEND-001");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-234",
        "AIS v15.2-FC Clean-Separation Migration Closure, Settlement Automaton, 1MiB Webhook Cap, Plaintext Export Redaction, Bound Crypto Confirm & Unblended Sim Watchman",
        "Asserts Round-152-FC clean-separation boundary closure, settlement capability status promotion, fail-closed Bolt outbox data gate, 1 MiB webhook cap, plaintext export redaction + CSV formula neutralization, DB-backed single-use crypto intent confirm, and unblended sim-core experiments",
        pass,
        "AIS v15.2-FC watchmen verified",
        "One or more AIS v15.2-FC watchmen failed",
    )
}

pub(super) fn check_dtc_235() -> DiagnosticTroubleCode {
    let ag_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::Agents,
    ]);
    let srv_pallets = std::collections::BTreeSet::from([
        crate::pallets::PalletKind::Core,
        crate::pallets::PalletKind::SovereignSrv,
    ]);

    let auto_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r154/autocode.rs"),
        "pub(crate) fn compute_target_blob_fp(w: &Path, r: &str, f: &str) -> String { sha256_hex(f.as_bytes()) }\n",
        &ag_pallets,
    );
    let ph_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r154/posthog.rs"),
        "fn run_provision_posthog_inner() { let _ = resolve_matching_project_id(); }\n",
        &srv_pallets,
    );
    let stagea_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r154/crm_analytics.rs"),
        "pub fn classify_twenty_person_stage_a() -> &'static str { \"ok\" }\n",
        &ag_pallets,
    );
    let mail_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r154/mail_audit.rs"),
        "pub fn format_eod_mail_report() { let h = sha256_hex(summary.as_bytes()); }\n",
        &ag_pallets,
    );
    let merge_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r154/crm_hygiene.rs"),
        "pub async fn reconcile_exact_crm_duplicates() { store.upsert_cursor_watermark(&w); }\n",
        &ag_pallets,
    );

    let pass = auto_bad
        .iter()
        .any(|f| f.rule_code == "AUTOCODE-WORKTREE-REL-FP-AND-BIN-TARGET-TEST-R154-001")
        && ph_bad
            .iter()
            .any(|f| f.rule_code == "SRV-POSTHOG-PHC-PHX-PROJECT-SYNC-AND-ENV-COMMENT-R154-002")
        && stagea_bad
            .iter()
            .any(|f| f.rule_code == "AGT-STAGEA-CALENDAR-ID-AND-TRANSITIVE-DEDUP-R154-003")
        && mail_bad
            .iter()
            .any(|f| f.rule_code == "AGT-STEWARD-NO-ALWAYSON-OVERLAP-AND-STABLE-EOD-HASH-R154-004")
        && merge_bad
            .iter()
            .any(|f| f.rule_code == "AGT-DOMAINLESS-BRAND-SURVIVOR-PRIORITY-R154-005");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-235",
        "AIS v15.4 Worktree-Rel Autocode, PostHog phc/phx Sync, Calendar Stage-A & Transitive Dedup, Steward De-Overlap & Domain Survivor Watchman",
        "Asserts Round-154 normalize_worktree_rel_path + cargo metadata target partitioning, PostHog inline comment trim + /flags?v=2 phc sync, *.calendar.google.com Stage-A + multi-domain transitivity, StewardOps de-overlap + stable EOD hash, and domainless brand survivor priority",
        pass,
        "AIS v15.4 watchmen verified",
        "One or more AIS v15.4 watchmen failed",
    )
}

#[must_use]
pub fn check_dtc_236() -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let res_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Research]);
    let main_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r153_fc/main.rs"),
        "async fn main() { serve(listener, app).await.unwrap(); }\n",
        &fc_pallets,
    );
    let prot_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r153_fc/protected.rs"),
        "pub fn provider_routes() -> Router { Router::new() }\n",
        &fc_pallets,
    );
    let nh_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r153_fc/native_health.rs"),
        "pub fn create_routes() { Router::new().route(\"/u\", post(h).layer(DefaultBodyLimit::max(NATIVE_HEALTH_UPLOAD_BODY_LIMIT))).layer(middleware::from_fn(idempotency_middleware_for_mutations)); }\n",
        &fc_pallets,
    );
    let deauth_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r153_fc/stripe_deauth.rs"),
        "async fn handle(ev: &str) { match ev { \"account.updated\" => {}, _ => {} } }\n",
        &fc_pallets,
    );
    let bdb_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r153_fc/browser_db.js"),
        "function loadDbSession() { return JSON.parse(sessionStorage.getItem('k')); }\nfunction getSessionInfo() { return loadDbSession(); }\n",
        &fc_pallets,
    );
    let sw_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r153_fc/shared_wiring.rs"),
        "pub fn split_sqld_namespace_url(raw_url: &str) -> (String, Option<String>) { let trimmed = raw_url.trim(); (trimmed.to_string(), None) }\n",
        &fc_pallets,
    );
    let sim_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r153_fc/sim_exp.rs"),
        "fn run() -> f64 { let x: f64 = rand::random(); x }\n",
        &res_pallets,
    );

    let pass = main_bad
        .iter()
        .any(|f| f.rule_code == "AXUM-CONNECT-INFO-RATE-LIMIT-001")
        && prot_bad
            .iter()
            .any(|f| f.rule_code == "PROTECTED-ROUTER-IDEMPOTENCY-AUTH-ORDER-001")
        && nh_bad
            .iter()
            .any(|f| f.rule_code == "PROTECTED-ROUTER-IDEMPOTENCY-AUTH-ORDER-001")
        && deauth_bad
            .iter()
            .any(|f| f.rule_code == "STRIPE-CONNECT-DEAUTH-REVOCATION-001")
        && bdb_bad
            .iter()
            .any(|f| f.rule_code == "BROWSER-VAULT-SESSION-USER-BIND-001")
        && sw_bad
            .iter()
            .any(|f| f.rule_code == "SHARED-WIRING-SQLD-SPLIT-FAILCLOSED-001")
        && sim_bad
            .iter()
            .any(|f| f.rule_code == "SIM-EXPERIMENT-SEEDED-AND-COHORT-HONESTY-001");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-236",
        "AIS v15.3-FC ConnectInfo Rate-Limit, Protected Idempotency, Stripe Deauth, Scoped Browser DB, Fail-Closed sqld Split & Seeded Sim Watchman",
        "Asserts Round-153-FC negative probes trip AXUM-CONNECT-INFO-RATE-LIMIT-001, PROTECTED-ROUTER-IDEMPOTENCY-AUTH-ORDER-001, STRIPE-CONNECT-DEAUTH-REVOCATION-001, BROWSER-VAULT-SESSION-USER-BIND-001, SHARED-WIRING-SQLD-SPLIT-FAILCLOSED-001, and SIM-EXPERIMENT-SEEDED-AND-COHORT-HONESTY-001",
        pass,
        "AIS v15.3-FC watchmen verified",
        "One or more AIS v15.3-FC watchmen failed",
    )
}

#[must_use]
pub fn check_dtc_237() -> DiagnosticTroubleCode {
    let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
    let core_pallets = BTreeSet::from([PalletKind::Core]);

    let host_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("apps/product/website/Users/devonshigaki/Developer/freshcredit/foo.ts"),
        "export const x = 1;\n",
        &core_pallets,
    );
    let sec_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r155/secretary_imap.rs"),
        "pub(crate) fn should_trash_secretary_garbage() -> bool { is_automated_sender_or_header() }\n",
        &ag_pallets,
    );
    let can_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r155/satellites.rs"),
        "pub async fn run_8satellite_integration_canary() { let _ = client.get(ph).send().await; }\n",
        &ag_pallets,
    );
    let fts_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r155/agent_store.rs"),
        "pub fn search_context_exemplars(&self, q: &str) { let s = \"ORDER BY bm25(context_exemplars_fts)\"; }\n",
        &ag_pallets,
    );
    let web_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r155/zaplit_next.config.mjs"),
        "const nextConfig = { poweredByHeader: false }; export default nextConfig;\n",
        &core_pallets,
    );

    let pass = host_bad
        .iter()
        .any(|f| f.rule_code == "CLEAN-SEP-NO-NESTED-HOST-PATH-POLLUTION-R155-001")
        && sec_bad.iter().any(|f| {
            f.rule_code == "AGT-SECRETARY-VERIFIED-DSN-SUPPRESSION-AND-NO-OTP-EXPUNGE-R155-002"
        })
        && can_bad
            .iter()
            .any(|f| f.rule_code == "AGT-CANARY-AUTH-POSTHOG-TTL-AND-NO-DEAD-GPU-RENT-R155-003")
        && fts_bad
            .iter()
            .any(|f| f.rule_code == "AGT-FTS5-BM25-QUOTED-QUERY-AND-ROLE-RAG-R155-004")
        && web_bad
            .iter()
            .any(|f| f.rule_code == "WEB-ZAPLIT-TISM-FIRST-PARTY-POSTHOG-RUNTIME-META-R155-005");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-237",
        "AIS v15.5 Anti-Pollution, Trusted DSN/OTP Preservation, Authenticated PostHog Canary, Quoted FTS5 BM25 RAG & Marketing Proxy Watchman",
        "Asserts Round-155 negative probes trip CLEAN-SEP-NO-NESTED-HOST-PATH-POLLUTION-R155-001, AGT-SECRETARY-VERIFIED-DSN-SUPPRESSION-AND-NO-OTP-EXPUNGE-R155-002, AGT-CANARY-AUTH-POSTHOG-TTL-AND-NO-DEAD-GPU-RENT-R155-003, AGT-FTS5-BM25-QUOTED-QUERY-AND-ROLE-RAG-R155-004, and WEB-ZAPLIT-TISM-FIRST-PARTY-POSTHOG-RUNTIME-META-R155-005",
        pass,
        "AIS v15.5 watchmen verified",
        "One or more AIS v15.5 watchmen failed",
    )
}

#[must_use]
pub fn check_dtc_238() -> DiagnosticTroubleCode {
    let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
    let core_pallets = BTreeSet::from([PalletKind::Core]);

    let csp_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r156/security.rs"),
        "pub async fn run_entity_red_team_probe() { let _ = validate_production_csp_header(s, false); }\n",
        &ag_pallets,
    );
    let auto_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r156/autocode.rs"),
        "fn resolve_task_from_ais_backlog() { let _ = items.iter().find(|i| !i.is_null()); }\n",
        &ag_pallets,
    );
    let fts_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r156/zaplit_ui.rs"),
        "pub async fn zaplit_agent_trace_api() { let ex = store.search_context_exemplars(role.as_str(), 5); }\n",
        &ag_pallets,
    );
    let web_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r156/posthog-tracker.tsx"),
        "export function PostHogTracker() { const w = window as any; return null; }\n",
        &core_pallets,
    );

    let tmp_root = std::env::temp_dir().join(format!("ais_dtc_238_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_root);
    let _ = std::fs::create_dir_all(tmp_root.join("components"));
    let _ = std::fs::write(
        tmp_root.join("ais.yaml"),
        "version: 1.0.0\nworkspace_layout:\n  domain_prefixes:\n    - \"components/\"\n",
    );
    let root_layout_ok = crate::discovery::resolve_file_service_domain_for(
        &tmp_root,
        Path::new("components/posthog-tracker.tsx"),
    ) == "components/posthog-tracker.tsx";
    let _ = std::fs::remove_dir_all(&tmp_root);

    let pass = root_layout_ok
        && csp_bad
            .iter()
            .any(|f| f.rule_code == "AGT-REDTEAM-W3C-CSP3-NO-SITE-UNSAFE-EVAL-R156-001")
        && auto_bad
            .iter()
            .any(|f| f.rule_code == "AUTOCODE-BACKLOG-SKIP-UNMEASURED-DISC-AND-PROTECTED-R156-002")
        && fts_bad
            .iter()
            .any(|f| f.rule_code == "AGT-FTS5-TRACE-LIST-AND-ATTESTED-SEED-R156-003")
        && web_bad
            .iter()
            .any(|f| f.rule_code == "WEB-POSTHOG-TRACKER-TYPED-WINDOW-NO-ANY-R156-004");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-238",
        "AIS v15.6 W3C CSP3 Unconditional No-Eval, Backlog Measurability, FTS5 Ordered Trace & Out-of-Tree Root Layout Watchman",
        "Asserts resolve_file_service_domain_for honors target --root ais.yaml regardless of cwd and Round-156 probes trip AGT-REDTEAM-W3C-CSP3-NO-SITE-UNSAFE-EVAL-R156-001, AUTOCODE-BACKLOG-SKIP-UNMEASURED-DISC-AND-PROTECTED-R156-002, AGT-FTS5-TRACE-LIST-AND-ATTESTED-SEED-R156-003, and WEB-POSTHOG-TRACKER-TYPED-WINDOW-NO-ANY-R156-004",
        pass,
        "AIS v15.6 watchmen verified",
        "One or more AIS v15.6 watchmen failed",
    )
}

#[must_use]
pub fn check_dtc_240() -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let res_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Research]);

    let rl_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r154_fc/main.rs"),
        "async fn main() { let r = RateLimitLayer::new(cfg); axum::serve(listener, app).await.unwrap(); }\n",
        &fc_pallets,
    );
    let ord_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r154_fc/groups.rs"),
        "pub fn create_routes(state: AppState) { Router::new().layer(middleware::from_fn_with_state(state, require_auth)).layer(middleware::from_fn(idempotency_middleware_for_mutations)); }\n",
        &fc_pallets,
    );
    let csrf_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r154_fc/router.rs"),
        "pub fn provider_routes(state: AppState) { Router::new().nest(\"/provider\", r.layer(middleware::from_fn_with_state(state, csrf_middleware))).merge(other()); }\n",
        &fc_pallets,
    );
    let wir_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r154_fc/app_reach.rs"),
        "fn bad() { let _ = crate::wiring_legacy::is_feature_enabled(); }\n",
        &fc_pallets,
    );
    let str_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r154_fc/stripe_connect.rs"),
        "pub async fn bind_provider_stripe_account() { let q = \"ON CONFLICT(user_id, provider) DO UPDATE SET status = 'pending'\"; }\n",
        &fc_pallets,
    );
    let js_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r154_fc/browser_close.js"),
        "export async function closeDatabase() { dbClient = null; }\n",
        &fc_pallets,
    );
    let sim_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r154_fc/sim_est.rs"),
        "#[allow(dead_code)]\nfn fit_power_law() -> f64 { 1.5 }\n",
        &res_pallets,
    );

    let pass = rl_bad
        .iter()
        .any(|f| f.rule_code == "AXUM-RATE-LIMIT-CONNECT-INFO-002")
        && ord_bad
            .iter()
            .any(|f| f.rule_code == "AXUM-ROUTER-IDEMPOTENCY-CSRF-UPLOAD-ORDER-002")
        && csrf_bad
            .iter()
            .any(|f| f.rule_code == "AXUM-ROUTER-IDEMPOTENCY-CSRF-UPLOAD-ORDER-002")
        && wir_bad
            .iter()
            .any(|f| f.rule_code == "WIRING-FACADE-ENCAPSULATION-002")
        && str_bad
            .iter()
            .any(|f| f.rule_code == "STRIPE-CONNECT-REVOCATION-AND-UUID-AUTH-002")
        && js_bad
            .iter()
            .any(|f| f.rule_code == "BROWSER-DB-CLOSE-SINGLETON-SCRUB-002")
        && sim_bad
            .iter()
            .any(|f| f.rule_code == "SIM-CORE-LIVE-ESTIMATOR-AND-BTREEMAP-002");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-240",
        "AIS v15.4-FC RateLimit ConnectInfo, Router Layer Order/CSRF/Upload, Wiring Encapsulation, Stripe ON CONFLICT/UUID, Browser Close Scrub & Live Estimator Watchman",
        "Asserts Round-154-FC negative probes trip AXUM-RATE-LIMIT-CONNECT-INFO-002, AXUM-ROUTER-IDEMPOTENCY-CSRF-UPLOAD-ORDER-002, WIRING-FACADE-ENCAPSULATION-002, STRIPE-CONNECT-REVOCATION-AND-UUID-AUTH-002, BROWSER-DB-CLOSE-SINGLETON-SCRUB-002, and SIM-CORE-LIVE-ESTIMATOR-AND-BTREEMAP-002",
        pass,
        "AIS v15.4-FC watchmen verified",
        "One or more AIS v15.4-FC watchmen failed",
    )
}

#[must_use]
pub fn check_dtc_239() -> DiagnosticTroubleCode {
    let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
    let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
    let core_pallets = BTreeSet::from([PalletKind::Core]);

    let mail_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r157/mail_audit.rs"),
        "async fn audit_single_mailbox_over_stream(m: &str) { let _ = m; }\npub fn is_credential_phishing_or_solicitation(f: &str, s: &str, d: &str) -> bool { false }\n",
        &ag_pallets,
    );
    let key_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r157/entity_cell_crypto.rs"),
        "impl SingleEntityKeyring { pub fn from_env_for() { let _ = \"POSTHOG_BASE_URL\"; } }\n",
        &ag_pallets,
    );
    let srv_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r157/posthog.rs"),
        "pub fn run_provision_posthog_inner() { let _ = \"sovereign-agent-secrets\"; }\n",
        &srv_pallets,
    );
    let web_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r157/error-boundary.tsx"),
        "export class ErrorBoundary { componentDidCatch(e: Error) { window.Sentry?.captureException(e); } }\n",
        &core_pallets,
    );

    let pass = mail_bad
        .iter()
        .any(|f| f.rule_code == "AGT-MAIL-AUDIT-ADMIN-ISOLATION-AND-RFC7489-DMARC-R157-001")
        && mail_bad
            .iter()
            .any(|f| f.rule_code == "AGT-MAIL-PHISHING-EDOCS-REVIEW-SCAM-FILTER-R157-003")
        && key_bad
            .iter()
            .any(|f| f.rule_code == "AGT-KEYRING-POSTHOG-PHC-CANARY-BIJECTION-R157-002")
        && srv_bad
            .iter()
            .any(|f| f.rule_code == "AGT-KEYRING-POSTHOG-PHC-CANARY-BIJECTION-R157-002")
        && web_bad
            .iter()
            .any(|f| f.rule_code == "WEB-ZAPLIT-ERROR-BOUNDARY-POSTHOG-NO-DEAD-SENTRY-R157-004");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-239",
        "AIS v15.7 Mail-Audit Admin Isolation, RFC 7489 DMARC/Phishing Filter, PostHog phc_ Keyring Bijection & ErrorBoundary Watchman",
        "Asserts Round-157 probes trip AGT-MAIL-AUDIT-ADMIN-ISOLATION-AND-RFC7489-DMARC-R157-001, AGT-KEYRING-POSTHOG-PHC-CANARY-BIJECTION-R157-002, AGT-MAIL-PHISHING-EDOCS-REVIEW-SCAM-FILTER-R157-003, and WEB-ZAPLIT-ERROR-BOUNDARY-POSTHOG-NO-DEAD-SENTRY-R157-004",
        pass,
        "AIS v15.7 watchmen verified",
        "One or more AIS v15.7 watchmen failed",
    )
}

#[must_use]
pub fn check_dtc_241() -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let res_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Research]);

    let turso_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r155_fc/turso_url.rs"),
        "pub fn check_url_path_matches_tenant(p: &str) -> bool { segments.iter().any(|s| s == db) }\n",
        &fc_pallets,
    );
    let nest_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r155_fc/nested_router.rs"),
        "pub fn create_routes(state: AppState) { Router::new().nest(\"/wallet\", r).layer(middleware::from_fn_with_state(state, require_auth)); }\n",
        &fc_pallets,
    );
    let pay_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r155_fc/payments.rs"),
        "async fn u() { let q = \"UPDATE payments SET status = ? WHERE id = ? AND (status NOT IN ('Refunded', 'Cancelled') OR status = ?)\"; }\n",
        &fc_pallets,
    );
    let car_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r155_fc/car.js"),
        "export function computeSalivaryCarMetrics(car) { const c0 = Number(car.cortisol_0_ug_dl); return c0; }\n",
        &fc_pallets,
    );
    let sim_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r155_fc/sim_stat.rs"),
        "fn p(t_stat: f64) -> f64 { let p_value = if t_stat > 2.0 { 0.05 } else { 0.2 }; p_value }\n",
        &res_pallets,
    );

    let pass = turso_bad
        .iter()
        .any(|f| f.rule_code == "TURSO-SYNC-CANONICAL-PIPELINE-PATH-002")
        && nest_bad
            .iter()
            .any(|f| f.rule_code == "NESTED-AUTH-ROUTER-IDEMPOTENCY-002")
        && pay_bad
            .iter()
            .any(|f| f.rule_code == "PAYMENT-STATE-MACHINE-SQL-AND-3DS-002")
        && car_bad
            .iter()
            .any(|f| f.rule_code == "CLIENT-VAULT-CAR-NULL-AND-BACKUP-OWNER-002")
        && sim_bad
            .iter()
            .any(|f| f.rule_code == "SIM-CONTINUOUS-T-PVALUE-AND-EMPIRICAL-SEM-002");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-241",
        "AIS v15.5-FC Canonical Turso Path, Nested Idempotency, Payment FSM/3DS, CAR Null Guard & Continuous P-Value/SEM Watchman",
        "Asserts Round-155-FC negative probes trip TURSO-SYNC-CANONICAL-PIPELINE-PATH-002, NESTED-AUTH-ROUTER-IDEMPOTENCY-002, PAYMENT-STATE-MACHINE-SQL-AND-3DS-002, CLIENT-VAULT-CAR-NULL-AND-BACKUP-OWNER-002, and SIM-CONTINUOUS-T-PVALUE-AND-EMPIRICAL-SEM-002",
        pass,
        "AIS v15.5-FC watchmen verified",
        "One or more AIS v15.5-FC watchmen failed",
    )
}

#[must_use]
pub fn check_dtc_242() -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let res_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Research]);

    let bc_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r156_fc/blockchain_rl.rs"),
        "pub fn build_rate_limit_layer() { let _ = SmartIpKeyExtractor; }\n",
        &fc_pallets,
    );
    let api_bc_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r156_fc/api_bc.rs"),
        "async fn get_hash(_auth: AuthExtractor) { let _ = record.user_id; }\n",
        &fc_pallets,
    );
    let turso_srv_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r156_fc/turso_srv.rs"),
        "async fn resolve_proxy_target() { let u = format!(\"{}/v2/pipeline\", server_url.trim_end_matches('/')); }\n",
        &fc_pallets,
    );
    let sim_ssot_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r156_fc/sim_ssot.rs"),
        "fn t(df: usize) -> f64 { match df { 10..=14 => 2.201, _ => 1.96 } }\n",
        &res_pallets,
    );
    let sim_bleed_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r156_fc/sim_bleed.rs"),
        "fn f() { let _ = shared_wiring::create_database(&cfg); }\n",
        &res_pallets,
    );

    let pass = bc_bad
        .iter()
        .any(|f| f.rule_code == "BLOCKCHAIN-HASH-BOLA-AND-TRUSTED-PROXY-IP-002")
        && api_bc_bad
            .iter()
            .any(|f| f.rule_code == "BLOCKCHAIN-HASH-BOLA-AND-TRUSTED-PROXY-IP-002")
        && turso_srv_bad
            .iter()
            .any(|f| f.rule_code == "CLEAN-SEP-TURSO-SERVER-PIPELINE-AND-SIM-ADAPTER-WALL-002")
        && sim_ssot_bad
            .iter()
            .any(|f| f.rule_code == "SIM-T-CRIT-SSOT-AND-FINITE-ICC-FSTAT-002")
        && sim_bleed_bad
            .iter()
            .any(|f| f.rule_code == "CLEAN-SEP-TURSO-SERVER-PIPELINE-AND-SIM-ADAPTER-WALL-002");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-242",
        "AIS v15.6-FC TrustedProxy RateLimit, Commitment BOLA/Redaction, Turso Server Pipeline SSOT & Sim Stat SSOT / Adapter Wall Watchman",
        "Asserts Round-156-FC negative probes trip BLOCKCHAIN-HASH-BOLA-AND-TRUSTED-PROXY-IP-002, SIM-T-CRIT-SSOT-AND-FINITE-ICC-FSTAT-002, and CLEAN-SEP-TURSO-SERVER-PIPELINE-AND-SIM-ADAPTER-WALL-002",
        pass,
        "AIS v15.6-FC watchmen verified",
        "One or more AIS v15.6-FC watchmen failed",
    )
}

#[must_use]
pub fn check_dtc_243() -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let res_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Research]);

    let pom_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r157_fc/pom_val.rs"),
        "fn f() -> f32 { if n < 2 { return 0.91; } (0.5 + x).clamp(0.88, 0.94) }\n",
        &res_pallets,
    );
    let pauth_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r157_fc/protected_auth.ts"),
        "const pepper = process.env.PASSWORD_HASH_PEPPER || 'freshcredit-protected-auth-secret';\nredirect(`/${locale}/${pageType}/login`);\n",
        &fc_pallets,
    );
    let inv_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r157_fc/billing_inv.rs"),
        "pub(super) fn build_invoices_from_payments_with_prepaid(p: &[R]) { if status == \"completed\" {} }\n",
        &fc_pallets,
    );
    let gauth_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r157_fc/google_auth.ts"),
        "const signUrl = `https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/${serviceAccountEmail}:signJwt`;\n",
        &fc_pallets,
    );

    let pass = pom_bad
        .iter()
        .any(|f| f.rule_code == "POM-VALIDATOR-ANTI-TAUTOLOGY-002")
        && pauth_bad
            .iter()
            .any(|f| f.rule_code == "PROTECTED-AUTH-FAIL-CLOSED-AND-RFC6265-002")
        && inv_bad
            .iter()
            .any(|f| f.rule_code == "BILLING-INVOICE-8STATE-AND-CRM-IAM-002")
        && gauth_bad
            .iter()
            .any(|f| f.rule_code == "BILLING-INVOICE-8STATE-AND-CRM-IAM-002");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-243",
        "AIS v15.7-FC POM Anti-Tautology, Fail-Closed ProtectedAuth, 8-State Invoices & CRM IAM Watchman",
        "Asserts Round-157-FC negative probes trip POM-VALIDATOR-ANTI-TAUTOLOGY-002, PROTECTED-AUTH-FAIL-CLOSED-AND-RFC6265-002, and BILLING-INVOICE-8STATE-AND-CRM-IAM-002",
        pass,
        "AIS v15.7-FC watchmen verified",
        "One or more AIS v15.7-FC watchmen failed",
    )
}

#[must_use]
pub fn check_dtc_244() -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let res_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Research]);

    let exp_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r158_fc/exp_honesty.rs"),
        "fn f() { let ss_treatment = n * (mean_post - mean_pre).powi(2); let mut by_parents: HashMap<u64, Vec<f32>> = HashMap::new(); }\n",
        &res_pallets,
    );
    let portal_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r158_fc/portal_rl.ts"),
        "export async function loginAction() { return { success: true }; }\nredirect(`/${locale}/${pageType}`);\nconst requestCount = results[2];\n",
        &fc_pallets,
    );
    let pay_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r158_fc/pay_cons.rs"),
        "fn f(cents: i64) -> String { format!(\"${:.2}\", f64::from(cents as i32) / 100.0) }\nfn payment_activity_status(s: &PaymentStatus) -> String { match s { _ => \"pending\".into() } }\n",
        &fc_pallets,
    );
    let crm_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r158_fc/crm_oauth.ts"),
        "cachedToken = { token: data.access_token, expiry: Date.now() + (data.expires_in * 1000) };\n",
        &fc_pallets,
    );

    let pass = exp_bad
        .iter()
        .any(|f| f.rule_code == "EXPERIMENT-EXTRACTOR-HONESTY-AND-BTREEMAP-001")
        && portal_bad
            .iter()
            .any(|f| f.rule_code == "PROTECTED-PORTAL-ROUTE-TABLE-AND-UPSTASH-PIPELINE-001")
        && pay_bad
            .iter()
            .any(|f| f.rule_code == "PAYMENT-8STATE-CONSERVATION-AND-I64-CENTS-001")
        && crm_bad
            .iter()
            .any(|f| f.rule_code == "CRM-OAUTH-TOKEN-CACHE-VALIDATION-001");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-244",
        "AIS v15.8-FC Experiment Honesty, Protected Portal Routes / Upstash Pipeline, 8-State Payment Conservation & CRM OAuth Cache Watchman",
        "Asserts Round-158-FC negative probes trip EXPERIMENT-EXTRACTOR-HONESTY-AND-BTREEMAP-001, PROTECTED-PORTAL-ROUTE-TABLE-AND-UPSTASH-PIPELINE-001, PAYMENT-8STATE-CONSERVATION-AND-I64-CENTS-001, and CRM-OAUTH-TOKEN-CACHE-VALIDATION-001",
        pass,
        "AIS v15.8-FC watchmen verified",
        "One or more AIS v15.8-FC watchmen failed",
    )
}

#[must_use]
pub fn check_dtc_245() -> DiagnosticTroubleCode {
    let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);

    let cni_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r159/inference.rs"),
        "pub fn is_chassis_loopback_url(u: &str) -> bool { u.contains(\"127.0.0.1\") }\n",
        &ag_pallets,
    );
    let emb_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r159/satellites.rs"),
        "async fn fetch_embedding_vector() { let _ = json!({ \"model\": \"bge-m3\" }); }\n",
        &ag_pallets,
    );
    let ap_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r159/crm_hygiene.rs"),
        "async fn audit_person_backlog_record() { store.try_consume_daily_apollo_person_credit(); }\n",
        &ag_pallets,
    );
    let calc_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r159/secretary_imap.rs"),
        "async fn flush_single_sales_roi_draft() { estimate_inputs_for_lead(); }\n",
        &ag_pallets,
    );
    let arxiv_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r159/research.rs"),
        "pub async fn fetch_arxiv_signals() { let _ = 1; }\n",
        &ag_pallets,
    );
    let web_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r159/calc_route.ts"),
        "return jsonNoStore({ message: \"Report sent to your email!\" });\n",
        &fc_pallets,
    );
    let ocis_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r159/10-sovereign-drive.yaml"),
        "        - name: ocis-config\n          emptyDir: {}\n",
        &srv_pallets,
    );

    let pass = cni_bad
        .iter()
        .any(|f| f.rule_code == "AGT-CHASSIS-CNI-LOOPBACK-AND-SD-PROBE-R159-001")
        && emb_bad
            .iter()
            .any(|f| f.rule_code == "AGT-EMBED-ENDPOINT-IDEMPOTENT-AND-HERMETIC-CANARY-R159-002")
        && ap_bad
            .iter()
            .any(|f| f.rule_code == "AGT-APOLLO-CREDIT-POST-DEDUCT-AND-COHORT-R159-003")
        && calc_bad
            .iter()
            .any(|f| f.rule_code == "AGT-CALC-CUSTOM-INPUTS-AND-DRAFT-DEDUP-R159-004")
        && arxiv_bad
            .iter()
            .any(|f| f.rule_code == "AGT-ARXIV-SINGLE-FLIGHT-3S-AND-MEDIA-PRESET-R159-005")
        && web_bad
            .iter()
            .any(|f| f.rule_code == "WEB-CALC-ROUTE-FORWARD-AND-HONEST-COPY-R159-006")
        && ocis_bad
            .iter()
            .any(|f| f.rule_code == "SRV-OCIS-PERSISTENT-CONFIG-AND-DUAL-NETPOL-R159-007");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-245",
        "AIS v15.9 Chassis CNI Bridge, Embed Normalization, Apollo Post-Match Credit, Calculator Fidelity, arXiv 3s Spacing & oCIS Persistence Watchman",
        "Asserts Round-159 probes trip AGT-CHASSIS-CNI-LOOPBACK-AND-SD-PROBE-R159-001, AGT-EMBED-ENDPOINT-IDEMPOTENT-AND-HERMETIC-CANARY-R159-002, AGT-APOLLO-CREDIT-POST-DEDUCT-AND-COHORT-R159-003, AGT-CALC-CUSTOM-INPUTS-AND-DRAFT-DEDUP-R159-004, AGT-ARXIV-SINGLE-FLIGHT-3S-AND-MEDIA-PRESET-R159-005, WEB-CALC-ROUTE-FORWARD-AND-HONEST-COPY-R159-006, and SRV-OCIS-PERSISTENT-CONFIG-AND-DUAL-NETPOL-R159-007",
        pass,
        "AIS v15.9 watchmen verified",
        "One or more AIS v15.9 watchmen failed",
    )
}

#[must_use]
pub fn check_dtc_246() -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let res_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Research]);

    let sso_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r159_fc/sso.ts"),
        "async validateSAMLResponse(r: string) { if (!decoded.includes('SignatureValue')) throw new Error(); }\n",
        &fc_pallets,
    );
    let ref_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r159_fc/direct_refund.rs"),
        "pub async fn refund_payment(&self, r: Req) -> Result<Payment> { self.payment_repo.update_payment(&p).await }\n",
        &fc_pallets,
    );
    let crm_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r159_fc/crm_corp.ts"),
        "const p = `/companies/${jurisdiction}/${number}/officers`;\n",
        &fc_pallets,
    );
    let sim_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r159_fc/sim_power.rs"),
        "fn f() { let sd1 = data.group1_std.unwrap_or(1.0); }\n",
        &res_pallets,
    );

    let pass = sso_bad
        .iter()
        .any(|f| f.rule_code == "SAML-TS-CRYPTO-SIG-AND-XSW-001")
        && ref_bad
            .iter()
            .any(|f| f.rule_code == "PAYMENT-DIRECT-REFUND-CONTRA-ROW-AND-FEE-001")
        && crm_bad
            .iter()
            .any(|f| f.rule_code == "CRM-PATH-ENCODE-AND-BILLING-REDACT-001")
        && sim_bad
            .iter()
            .any(|f| f.rule_code == "SIM-EFFECT-SIZE-NO-UNIT-SD-AND-MOD3-001");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-246",
        "AIS v15.9-FC SAML X.509/XSW, Direct Refund Contra-Row, CRM Encoding/Redaction & Effect-Size/Mod3 Watchman",
        "Asserts Round-159-FC negative probes trip SAML-TS-CRYPTO-SIG-AND-XSW-001, PAYMENT-DIRECT-REFUND-CONTRA-ROW-AND-FEE-001, CRM-PATH-ENCODE-AND-BILLING-REDACT-001, and SIM-EFFECT-SIZE-NO-UNIT-SD-AND-MOD3-001",
        pass,
        "AIS v15.9-FC watchmen verified",
        "One or more AIS v15.9-FC watchmen failed",
    )
}

#[must_use]
pub fn check_dtc_247() -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let res_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Research]);

    let wh_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r160_fc/webhook_refund.rs"),
        "async fn handle_charge_refunded(&self, ev: &Value) -> Result<()> { self.payment_service.payment_repo.update_payment(&payment).await?; Ok(()) }\n",
        &fc_pallets,
    );
    let csrf_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r160_fc/csrf.ts"),
        "const queryToken = url.searchParams.get('csrf_token');\n",
        &fc_pallets,
    );
    let crm_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r160_fc/crm_logic.ts"),
        "try { const u = `/rest/${objectName}/${id}`; } catch (error: any) { return { error: error.message }; }\n",
        &fc_pallets,
    );
    let sim_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r160_fc/power_groups.rs"),
        "fn f() -> usize { let total_n = n_target * config.num_groups; total_n }\n",
        &res_pallets,
    );

    let pass = wh_bad
        .iter()
        .any(|f| f.rule_code == "WEBHOOK-REFUND-DELTA-AND-DISPUTE-PARITY-001")
        && csrf_bad
            .iter()
            .any(|f| f.rule_code == "CSRF-NO-QUERY-TOKEN-AND-ASYNC-TENANT-001")
        && crm_bad
            .iter()
            .any(|f| f.rule_code == "CRM-TWENTY-OBJECT-ALLOWLIST-AND-ERROR-REDACT-001")
        && sim_bad
            .iter()
            .any(|f| f.rule_code == "SIM-POWER-EFFECTIVE-GROUPS-AND-UNCLIPPED-SEARCH-001");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-247",
        "AIS v16.0-FC Webhook Refund Delta, Header CSRF / Async Tenant, CRM REST Allowlist & Effective Group Count Watchman",
        "Asserts Round-160-FC negative probes trip WEBHOOK-REFUND-DELTA-AND-DISPUTE-PARITY-001, CSRF-NO-QUERY-TOKEN-AND-ASYNC-TENANT-001, CRM-TWENTY-OBJECT-ALLOWLIST-AND-ERROR-REDACT-001, and SIM-POWER-EFFECTIVE-GROUPS-AND-UNCLIPPED-SEARCH-001",
        pass,
        "AIS v16.0-FC watchmen verified",
        "One or more AIS v16.0-FC watchmen failed",
    )
}

#[must_use]
pub fn check_dtc_248() -> DiagnosticTroubleCode {
    let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
    let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
    let core_pallets = BTreeSet::from([PalletKind::Core]);

    let auto_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r158/autocode.rs"),
        "async fn measure_parity_and_capture() { let _ = (\"--bins\", partition_cargo_packages_by_lib_target); let args = vec![\"check\", \"--lib\", \"--bins\"]; }\n",
        &ag_pallets,
    );
    let conv_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r158/ais_cli_main.rs"),
        "fn run_converge_signals_inner() { let _ = fs::read_to_string(\"/var/lib/shigaki-srv/hardware_live_report.json\"); }\n",
        &core_pallets,
    );
    let srv_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r158/agent_deploy.rs"),
        "const DEFAULT_AGENTS_REPO_DIR: &str = \"/var/lib/shigaki-srv/agents\";\n",
        &srv_pallets,
    );
    let mail_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r158/mail_audit.rs"),
        "fn detect_cross_domain_template_burst_subjects() {}\n",
        &ag_pallets,
    );

    let pass = auto_bad
        .iter()
        .any(|f| f.rule_code == "AUTOCODE-CARGO-CHECK-BIN-TARGET-PARTITION-R158-001")
        && conv_bad
            .iter()
            .any(|f| f.rule_code == "AIS-CONVERGE-REPO-SCOPED-TELEMETRY-AND-POSTHOG-HOST-R158-002")
        && srv_bad
            .iter()
            .any(|f| f.rule_code == "SRV-DEPLOY-CANONICAL-REPO-SETPRIV-AND-MULTI-WEB-R158-003")
        && mail_bad
            .iter()
            .any(|f| f.rule_code == "AGT-MAIL-TOKEN-BURST-BOTNET-FILTER-R158-004");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-248",
        "AIS v15.8 Autocode Bin-Check Partition, Repo-Scoped Signal Convergence, Canonical Deploy SSOT & Token-Burst Mail Filter Watchman",
        "Asserts Round-158 probes trip AUTOCODE-CARGO-CHECK-BIN-TARGET-PARTITION-R158-001, AIS-CONVERGE-REPO-SCOPED-TELEMETRY-AND-POSTHOG-HOST-R158-002, SRV-DEPLOY-CANONICAL-REPO-SETPRIV-AND-MULTI-WEB-R158-003, and AGT-MAIL-TOKEN-BURST-BOTNET-FILTER-R158-004",
        pass,
        "AIS v15.8 watchmen verified",
        "One or more AIS v15.8 watchmen failed",
    )
}

#[must_use]
pub fn check_dtc_249() -> DiagnosticTroubleCode {
    let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);

    let jail_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r160/autocode.rs"),
        "fn exec_tool() { if name == \"read_file\" { let p = worktree.join(rel); } }\n",
        &ag_pallets,
    );
    let vd_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r160/sensors.rs"),
        "pub async fn poll_posthog_project_telemetry() { let q = \"GROUP BY win, event, pathname ORDER BY cnt DESC LIMIT 100\"; }\n",
        &ag_pallets,
    );
    let mail_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r160/mail_audit.rs"),
        "pub fn is_spoofed_brand_or_unaligned() { let _ = auth_low.contains(\"dmarc=pass\"); }\n",
        &ag_pallets,
    );
    let emb_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r160/inference.rs"),
        "pub async fn embed_text(&self, e: &str, t: &str) -> Result<Vec<f32>, String> { Ok(vec![]) }\n",
        &ag_pallets,
    );
    let imap_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r160/secretary_imap.rs"),
        "pub async fn append_draft_to_mailbox_imaps() { draft_exists_over_imap_stream(); }\n",
        &ag_pallets,
    );

    let pass = jail_bad
        .iter()
        .any(|f| f.rule_code == "AUTOCODE-WORKTREE-FAILCLOSED-READ-AND-RG-TERMINATOR-R160-001")
        && vd_bad
            .iter()
            .any(|f| f.rule_code == "AGT-POSTHOG-VISITOR-DAY-UNTRUNCATED-FUNNEL-R160-002")
        && mail_bad
            .iter()
            .any(|f| f.rule_code == "AGT-MAIL-RFC8601-TOPMOST-AUTHSERV-COMMENT-STRIP-R160-003")
        && emb_bad
            .iter()
            .any(|f| f.rule_code == "AGT-CHASSIS-LOOPBACK-EMBED-AND-SYSTEMONE-R160-004")
        && imap_bad
            .iter()
            .any(|f| f.rule_code == "AGT-IMAP-SINGLE-SESSION-DRAFT-DEDUP-APPEND-R160-005");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-249",
        "AIS v16.0 Autocode Worktree Jail/rg Terminator, Visitor-Day Funnel, RFC 8601 Topmost AuthServ, Chassis Embed/SystemOne & Single-Session IMAP Watchman",
        "Asserts Round-160 probes trip AUTOCODE-WORKTREE-FAILCLOSED-READ-AND-RG-TERMINATOR-R160-001, AGT-POSTHOG-VISITOR-DAY-UNTRUNCATED-FUNNEL-R160-002, AGT-MAIL-RFC8601-TOPMOST-AUTHSERV-COMMENT-STRIP-R160-003, AGT-CHASSIS-LOOPBACK-EMBED-AND-SYSTEMONE-R160-004, and AGT-IMAP-SINGLE-SESSION-DRAFT-DEDUP-APPEND-R160-005",
        pass,
        "AIS v16.0 watchmen verified",
        "One or more AIS v16.0 watchmen failed",
    )
}

#[must_use]
pub fn check_dtc_250() -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let res_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Research]);

    let hdr_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r161_fc/sec_headers.ts"),
        "export function generateSecurityHeaders(domain: string) { if (!domain.includes('localhost')) {} }\n",
        &fc_pallets,
    );
    let wh_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r161_fc/stripe_wh.rs"),
        "async fn handle_stripe_charge_refunded(s: &AppState, d: &Value) { reverse_provider_checkout_drawdown(s, \"p\", \"e\").await; }\n",
        &fc_pallets,
    );
    let crm_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r161_fc/crm_bounds.ts"),
        "const u = `https://firms.modaps.eosdis.nasa.gov/api/area/csv/VIIRS_NOAA20_NRT/${bbox}/${dateRange}/${apiKey}`;\n",
        &fc_pallets,
    );
    let sim_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r161_fc/meta_het.rs"),
        "pub fn hedges_estimator(s: &[Study], v: &[f64]) -> f64 { 0.0 }\n",
        &res_pallets,
    );

    let pass = hdr_bad
        .iter()
        .any(|f| f.rule_code == "WEB-HOST-PINNED-CSP-HSTS-AND-SCIM-001")
        && wh_bad
            .iter()
            .any(|f| f.rule_code == "WEBHOOK-POST-SETTLEMENT-REFUND-CLOSURE-001")
        && crm_bad
            .iter()
            .any(|f| f.rule_code == "CRM-FIRMS-TREASURY-ODATA-AND-X-BOUNDS-001")
        && sim_bad
            .iter()
            .any(|f| f.rule_code == "SIM-META-LINFINITY-HEDGES-HS-AND-CV-BOUNDS-001");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-250",
        "AIS v16.1-FC Host-Pinned HSTS/SCIM, Post-Settlement Refund Closure, CRM Spec Bounds & L_inf Meta/CV Watchman",
        "Asserts Round-161-FC negative probes trip WEB-HOST-PINNED-CSP-HSTS-AND-SCIM-001, WEBHOOK-POST-SETTLEMENT-REFUND-CLOSURE-001, CRM-FIRMS-TREASURY-ODATA-AND-X-BOUNDS-001, and SIM-META-LINFINITY-HEDGES-HS-AND-CV-BOUNDS-001",
        pass,
        "AIS v16.1-FC watchmen verified",
        "One or more AIS v16.1-FC watchmen failed",
    )
}

#[must_use]
pub fn check_dtc_251() -> DiagnosticTroubleCode {
    let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
    let core_pallets = BTreeSet::from([PalletKind::Core]);

    let draft_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r161/secretary_imap.rs"),
        "async fn flush_single_sales_roi_draft() { let Some(adv) = advisor.filter(|m| m.team_unit == TeamUnit::SalesAdvisors) else { return false; }; }\n",
        &ag_pallets,
    );
    let placeholder_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r161/crm_hygiene.rs"),
        "pub fn is_grounded_entity_outbound_draft(d: &str) -> bool { d.contains(\"[industry]\") }\n",
        &ag_pallets,
    );
    let autocode_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r161/autocode.rs"),
        "async fn run_local_tool_loop() { let t = gov.rent_gpu_slot().await; while messages.len() > 4 { messages.remove(2); } }\n",
        &ag_pallets,
    );
    let cargo_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r161/ais_cli_main.rs"),
        "fn main() { let _ = Command::new(\"cargo\").status(); }\n",
        &core_pallets,
    );

    let pass = draft_bad
        .iter()
        .any(|f| f.rule_code == "AGT-SALES-DRAFT-TERMINAL-CLAIM-AND-PLACEHOLDER-R161-001")
        && placeholder_bad
            .iter()
            .any(|f| f.rule_code == "AGT-SALES-DRAFT-TERMINAL-CLAIM-AND-PLACEHOLDER-R161-001")
        && autocode_bad
            .iter()
            .any(|f| f.rule_code == "AUTOCODE-GPU-RETRY-NONORPHAN-TOOL-AND-GREP-FALLBACK-R161-002")
        && cargo_bad
            .iter()
            .any(|f| f.rule_code == "AIS-CLI-CARGO-BIN-PATH-RESOLUTION-R161-003");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-251",
        "AIS v16.1 Terminal Sales Draft Claim, Placeholder Grounding, Autocode GPU/History/Grep & CLI Cargo Path Watchman",
        "Asserts Round-161 negative probes trip AGT-SALES-DRAFT-TERMINAL-CLAIM-AND-PLACEHOLDER-R161-001, AUTOCODE-GPU-RETRY-NONORPHAN-TOOL-AND-GREP-FALLBACK-R161-002, and AIS-CLI-CARGO-BIN-PATH-RESOLUTION-R161-003",
        pass,
        "AIS v16.1 watchmen verified",
        "One or more AIS v16.1 watchmen failed",
    )
}

#[must_use]
pub fn check_dtc_252() -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let res_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Research]);

    let bolt_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r162_fc/bolt_wh.rs"),
        "async fn process_bolt_transaction_event(s: &AppState, et: &str, d: &Value) { if et == \"payment\" {} }\n",
        &fc_pallets,
    );
    let web_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r162_fc/web_form.ts"),
        "export async function POST() { return jsonNoStore({ message: personResult.error }, { status: 502 }); }\n",
        &fc_pallets,
    );
    let crm_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r162_fc/crm_gaql.ts"),
        "const q = `SELECT id FROM keyword_view WHERE campaign.id = '${campaignId}'`;\n",
        &fc_pallets,
    );
    let sim_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r162_fc/meta_bias.rs"),
        "pub fn trim_and_fill(c: &MetaAnalysisConfig, s: &[Study]) -> BiasTestResult { BiasTestResult::default() }\n",
        &res_pallets,
    );

    let pass = bolt_bad
        .iter()
        .any(|f| f.rule_code == "BOLT-REFUND-REJECTION-AND-PAYMENT-REF-PARITY-001")
        && web_bad
            .iter()
            .any(|f| f.rule_code == "WEB-FORM-NO-UPSTREAM-LEAK-AND-RETIRED-DOMAIN-001")
        && crm_bad
            .iter()
            .any(|f| f.rule_code == "CRM-GAQL-PATH-ALLOWLIST-AND-ERROR-BODY-REDACT-001")
        && sim_bad
            .iter()
            .any(|f| f.rule_code == "SIM-TRIMFILL-DUVAL-TWEEDIE-VARSR-AND-FUNNEL-PARITY-001");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-252",
        "AIS v16.2-FC Bolt Refund Parity, Web Redaction/No-Store CSRF, CRM GAQL/Body Closure & metafor Trim-and-Fill Watchman",
        "Asserts Round-162-FC negative probes trip BOLT-REFUND-REJECTION-AND-PAYMENT-REF-PARITY-001, WEB-FORM-NO-UPSTREAM-LEAK-AND-RETIRED-DOMAIN-001, CRM-GAQL-PATH-ALLOWLIST-AND-ERROR-BODY-REDACT-001, and SIM-TRIMFILL-DUVAL-TWEEDIE-VARSR-AND-FUNNEL-PARITY-001",
        pass,
        "AIS v16.2-FC watchmen verified",
        "One or more AIS v16.2-FC watchmen failed",
    )
}

#[must_use]
pub fn check_dtc_253() -> DiagnosticTroubleCode {
    let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
    let core_pallets = BTreeSet::from([PalletKind::Core]);

    let cap_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r162/autocode.rs"),
        "async fn run_local_plan() { let u = local.is_online(true).await; let _ = run_local_tool_loop().await; }\n",
        &ag_pallets,
    );
    let seat_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r162/secretary_imap.rs"),
        "async fn flush_single_sales_roi_draft() { let Some(adv) = advisor.filter(|m| m.seat == GovernanceSeat::BoardSecretary) else { return; }; }\n",
        &ag_pallets,
    );
    let git_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r162/autocode_git.rs"),
        "fn sha() { let _ = Command::new(\"git\").arg(\"status\").output(); }\n",
        &core_pallets,
    );
    let diff_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r162/autocode.rs"),
        "async fn run_carbon_multimodal_audit() { let _ = clean_git_cmd().args([\"diff\", \"--stat\"]); }\n",
        &ag_pallets,
    );
    let mail_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r162/mail_audit.rs"),
        "fn is_unthreaded_external_fake_reply() { let all_self_sender_ids = dom == from_org; }\n",
        &ag_pallets,
    );
    let sqlite_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r162/freshprotocol_bridge.rs"),
        "fn open_hardened_sqlite(p: &Path) { let c = Connection::open(p); }\n",
        &ag_pallets,
    );

    let pass = cap_bad
        .iter()
        .any(|f| f.rule_code == "AUTOCODE-CAPABILITY-ROUTING-AND-STALL-ESCALATION-R162-001")
        && seat_bad
            .iter()
            .any(|f| f.rule_code == "AGT-SECRETARY-DRAFT-ENTITY-SEAT-TOTALITY-R162-002")
        && git_bad
            .iter()
            .any(|f| f.rule_code == "GIT-SUBPROCESS-CLEAN-ENV-ISOLATION-R162-003")
        && diff_bad
            .iter()
            .any(|f| f.rule_code == "AUTOCODE-AUDIT-UNIFIED-DIFF-AND-SINGLE-LEASE-JSON-R162-004")
        && mail_bad
            .iter()
            .any(|f| f.rule_code == "AGT-MAIL-RFC5322-SENT-PROVENANCE-FAKE-REPLY-R162-005")
        && sqlite_bad
            .iter()
            .any(|f| f.rule_code == "AGT-SQLITE-HARDENED-PRAGMA-AND-PERM-PARITY-R162-006");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-253",
        "AIS v16.2 Capability Routing, Seat Totality, Clean Git Env, Unified Audit Diff, RFC 5322 Sent Provenance & Hardened SQLite Watchman",
        "Asserts Round-162 negative probes trip all 6 R162 watchmen",
        pass,
        "AIS v16.2 watchmen verified",
        "One or more AIS v16.2 watchmen failed",
    )
}

#[must_use]
pub fn check_dtc_254() -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let res_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Research]);

    let rl_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r163_fc/rate_lim.ts"),
        "export function isRedisAvailable() { return !!process.env.UPSTASH_REDIS_REST_URL; }\n",
        &fc_pallets,
    );
    let cf_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r163_fc/cal_wh.js"),
        "async function writeMeetingMetadata(roomName, m) { const objectName = `metadata/${roomName}.json`; }\n",
        &fc_pallets,
    );
    let vote_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r163_fc/vote_handlers.rs"),
        "pub async fn list_cards(State(state): State<Arc<RwLock<AppState>>>) -> Result<Json<Vec<BaseballCard>>, (StatusCode, String)> { Ok(Json(vec![])) }\n",
        &fc_pallets,
    );
    let sim_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r163_fc/cv_metrics.rs"),
        "pub fn r2(p: &Predictions) -> f64 { (1.0 - (ss_res / ss_tot)).min(1.0) }\n",
        &res_pallets,
    );

    let pass = rl_bad
        .iter()
        .any(|f| f.rule_code == "WEB-REDIS-RATELIMIT-ATOMIC-EVAL-AND-TOKEN-GUARD-001")
        && cf_bad
            .iter()
            .any(|f| f.rule_code == "CRM-CLOUDFN-ROOM-UUID-AND-WEBHOOK-REDACTION-001")
        && vote_bad
            .iter()
            .any(|f| f.rule_code == "VOTE-API-READ-AUTH-PARITY-001")
        && sim_bad
            .iter()
            .any(|f| f.rule_code == "SIM-SCALE-EQUIVARIANT-R2-EXACT-NCF-AND-OUTLIER-IDX-001");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-254",
        "AIS v16.3-FC Atomic Redis Rate-Limit, CloudFn Room/UUID Redaction, Vote Read Auth & Scale-Equivariant Validation Watchman",
        "Asserts Round-163-FC negative probes trip WEB-REDIS-RATELIMIT-ATOMIC-EVAL-AND-TOKEN-GUARD-001, CRM-CLOUDFN-ROOM-UUID-AND-WEBHOOK-REDACTION-001, VOTE-API-READ-AUTH-PARITY-001, and SIM-SCALE-EQUIVARIANT-R2-EXACT-NCF-AND-OUTLIER-IDX-001",
        pass,
        "AIS v16.3-FC watchmen verified",
        "One or more AIS v16.3-FC watchmen failed",
    )
}

#[must_use]
pub fn check_dtc_255() -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let res_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Research]);

    let meet_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r164_fc/meet_auth.rs"),
        "fn is_same_origin_post(o: &str) -> bool { o.split(':').next() == Some(\"meet\") }\n",
        &fc_pallets,
    );
    let media_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r164_fc/media_gw.rs"),
        "impl ReplayGuard { fn claim(&self) -> bool { if let Some(k) = map.iter().min_by_key(|(_, ts)| ts).map(|(k, _)| k.clone()) { map.remove(&k); } true } }\n",
        &fc_pallets,
    );
    let py_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r164_fc/transcribe.py"),
        "def review_with_gemini(t):\n    url = f\"{GEMINI_ENDPOINT}?key={GEMINI_API_KEY}\"\n",
        &fc_pallets,
    );
    let web_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r164_fc/web_form.ts"),
        "export async function POST() { return jsonNoStore({ success: true, crmId: res.id, noteId }); }\n",
        &fc_pallets,
    );
    let exp_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r164_fc/exp_mod.rs"),
        "impl ExperimentConfig { pub fn quick() -> Self { Self { output_dir: \"./test_output\".to_string() } } }\n",
        &res_pallets,
    );
    let sim_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r164_fc/runner_stats.rs"),
        "pub fn bca_bootstrap_ci(d: &[f64]) { if den > 1e-12 {} }\n",
        &res_pallets,
    );

    let pass = meet_bad
        .iter()
        .any(|f| f.rule_code == "MEET-AUTH-ORIGIN-AUTHORITY-AND-CSP-HSTS-R164-FC-001")
        && media_bad
            .iter()
            .any(|f| f.rule_code == "MEDIA-GATEWAY-PREAUTH-ADMISSION-AND-REPLAY-R164-FC-002")
        && py_bad
            .iter()
            .any(|f| f.rule_code == "MEET-TRANSCRIBE-HEADER-KEY-AND-ILIKE-EXACT-R164-FC-003")
        && web_bad
            .iter()
            .any(|f| f.rule_code == "WEB-PUBLIC-FORM-NO-CRM-UUID-LEAK-R164-FC-004")
        && exp_bad
            .iter()
            .any(|f| f.rule_code == "SIM-EXPERIMENT-QUICK-TEMPDIR-ISOLATION-R164-FC-005")
        && sim_bad.iter().any(|f| {
            f.rule_code == "SIM-SCALE-EQUIVARIANT-STABILITY-SENSITIVITY-RUNNER-R164-FC-006"
        });

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-255",
        "AIS v16.4-FC Meet/Media Pre-Auth & Replay, Transcribe ILIKE/Header, Public Form UUID Redaction, Tempdir Isolation & L_inf Stats Watchman",
        "Asserts Round-164-FC negative probes trip all 6 Round-164-FC boundary rules",
        pass,
        "AIS v16.4-FC watchmen verified",
        "One or more AIS v16.4-FC watchmen failed",
    )
}

#[must_use]
pub fn check_dtc_256() -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let res_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Research]);

    let receipt_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r165_fc/worker_receipt.rs"),
        "fn canonical_receipt_message(job_id: &str, user_id: &str, modality: &str) -> String { format!(\"{job_id}|{user_id}|{modality}\") }\n",
        &fc_pallets,
    );
    let srv_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r165_fc/crm_server.js"),
        "const server = http.createServer((req, res) => { const u = new URL(req.url, 'http://localhost'); });\n",
        &fc_pallets,
    );
    let tr_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r165_fc/transcriber_main.rs"),
        "pub fn chunk_transcript(text: &str, max_chars: usize) -> Vec<String> { vec![] }\npub fn extract_room_from_filename(m: &str) -> String { m.to_string() }\n",
        &fc_pallets,
    );
    let meta_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r165_fc/meta_analysis.rs"),
        "pub fn analyze() { let var_scale = se_scale * se_scale; }\n",
        &res_pallets,
    );
    let sobol_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r165_fc/sobol.rs"),
        "pub fn analyze() { confidence_intervals.insert(k, (s1_lower.max(0.0), s1_upper.min(1.0))); }\n",
        &res_pallets,
    );

    let pass = receipt_bad
        .iter()
        .any(|f| f.rule_code == "MEDIA-RECEIPT-KEY-PARITY-AND-LEN-PREFIXED-MAC-R165-FC-001")
        && srv_bad
            .iter()
            .any(|f| f.rule_code == "CRM-WEBHOOK-SERVER-SAFE-URL-AND-HEADERS-R165-FC-002")
        && tr_bad
            .iter()
            .any(|f| f.rule_code == "MEET-TRANSCRIBER-UTF8-CHUNK-JIBRI-SLUG-AND-ILIKE-R165-FC-003")
        && meta_bad
            .iter()
            .any(|f| f.rule_code == "SIM-META-SCALE-INVARIANT-WEIGHTS-AND-LL-R165-FC-004")
        && sobol_bad
            .iter()
            .any(|f| f.rule_code == "SIM-MORRIS-SOBOL-CI-AND-CV-FOLD-EQUIVARIANCE-R165-FC-005");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-256",
        "AIS v16.5-FC Receipt Key Parity/Len-Prefix, CRM Server URL/Headers, Meet Transcriber UTF-8/ILIKE, Meta Weights/LL & Morris/Sobol/CV Watchman",
        "Asserts Round-165-FC negative probes trip all 5 Round-165-FC boundary rules",
        pass,
        "AIS v16.5-FC watchmen verified",
        "One or more AIS v16.5-FC watchmen failed",
    )
}

#[must_use]
pub fn check_dtc_257() -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let res_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Research]);

    let foundation_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r166_fc/foundation_bleed.rs"),
        "fn f() { let _ = shared_wiring::byok_enabled(); }\n",
        &res_pallets,
    );
    let sqld_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r166_fc/sqld_lib.rs"),
        "pub fn namespace_for_user(user_id: &str) -> String { if user_id.starts_with(\"usr_\") { user_id.to_string() } else { \"u\".into() } }\n",
        &fc_pallets,
    );
    let vote_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r166_fc/vote_int.rs"),
        "pub async fn meet_webhook(headers: HeaderMap) { let _ = verify_vote_webhook_auth_with(&headers, |k| std::env::var(k).ok()); }\n",
        &fc_pallets,
    );
    let sim_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r166_fc/cv_metrics2.rs"),
        "impl RegressionMetrics { pub fn rmse(predictions: &Predictions) -> f64 { Self::mse(predictions).sqrt() } }\n",
        &res_pallets,
    );

    let pass = foundation_bad
        .iter()
        .any(|f| f.rule_code == "BND-FOUNDATION-ZERO-BLEED-AND-CUTOVER-R166-FC-001")
        && sqld_bad
            .iter()
            .any(|f| f.rule_code == "SQLD-ADAPTER-SAFE-NAMESPACE-AND-URL-R166-FC-002")
        && vote_bad.iter().any(|f| {
            f.rule_code == "VOTE-WEBHOOK-STATE-AUTH-BOUNDED-STORE-AND-SSE-NOSTORE-R166-FC-003"
        })
        && sim_bad
            .iter()
            .any(|f| f.rule_code == "SIM-CROSS-SCALE-CV-METRICS-AND-META-EQUIVARIANCE-R166-FC-004");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-257",
        "AIS v16.6-FC Foundation Zero-Bleed, sqld Namespace/URL Safety, Vote Webhook/Store & Cross-Scale Sim Watchman",
        "Asserts Round-166-FC negative probes trip all 4 Round-166-FC boundary rules",
        pass,
        "AIS v16.6-FC watchmen verified",
        "One or more AIS v16.6-FC watchmen failed",
    )
}

#[must_use]
pub fn check_dtc_258() -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let res_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Research]);

    let proxy_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r167_fc/telemetry_proxy.rs"),
        "async fn proxy_ingest() { let _ = state.http_client.get(&target).send().await; }\n",
        &fc_pallets,
    );
    let wallet_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r167_fc/wallet_reown.js"),
        "const APPKIT_URL = 'https://esm.sh/@reown/appkit@latest';\n",
        &fc_pallets,
    );
    let bridge_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r167_fc/bridge_handlers.rs"),
        "pub async fn anchor_handler() -> Result<(), (StatusCode, String)> { Err((StatusCode::INTERNAL_SERVER_ERROR, e)) }\n",
        &res_pallets,
    );
    let runner_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r167_fc/runner_stats2.rs"),
        "pub(crate) fn compute_r2(actual: &[f32], predicted: &[f32]) -> Option<f32> { let max_sq: f32 = clean.iter().fold(0.0, f32::max); None }\n",
        &res_pallets,
    );

    let pass = proxy_bad
        .iter()
        .any(|f| f.rule_code == "TELEMETRY-PROXY-SSRF-AND-VAULT-NS-R167-FC-001")
        && wallet_bad
            .iter()
            .any(|f| f.rule_code == "WALLET-REOWN-PIN-AND-VAULT-KDF-BOUNDS-R167-FC-002")
        && bridge_bad.iter().any(|f| {
            f.rule_code == "TESTNET-BRIDGE-REDACT-TIMEOUT-AND-EQUILIBRATED-QR-R167-FC-003"
        })
        && runner_bad
            .iter()
            .any(|f| f.rule_code == "SIM-RUNNER-DECOUPLED-R2-AND-PEARSON-EQUIVARIANCE-R167-FC-004");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-258",
        "AIS v16.7-FC Telemetry Proxy, Browser Vault KDF/Pin, Testnet Bridge & Runner Stats Watchman",
        "Asserts Round-167-FC negative probes trip all 4 Round-167-FC boundary rules",
        pass,
        "AIS v16.7-FC watchmen verified",
        "One or more AIS v16.7-FC watchmen failed",
    )
}

#[must_use]
pub fn check_dtc_259() -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let res_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Research]);

    let slug_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r168_fc/shared_wiring_slug.rs"),
        "fn is_valid_sqld_namespace_slug(ns: &str) -> bool { !ns.is_empty() && ns.len() <= 63 }\n",
        &fc_pallets,
    );
    let csp_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r168_fc/sec_headers.rs"),
        "const CSP_TEMPLATE: &str = \"script-src 'self' https://unpkg.com\";\n",
        &fc_pallets,
    );
    let econ_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r168_fc/econ_comp.rs"),
        "fn run() { let m = json!({\"solow_r2\": data.iter().map(|c| c.gdp_per_capita).collect::<Vec<_>>()}); }\n",
        &res_pallets,
    );
    let egger_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r168_fc/meta_bias_egger.rs"),
        "pub fn egger_test() { let mse = ss_resid / (n - 2.0).max(1.0); }\n",
        &res_pallets,
    );

    let pass = slug_bad
        .iter()
        .any(|f| f.rule_code == "PROTOCOL-SQLD-NAMESPACE-AND-DISPUTE-PARITY-R168-FC-001")
        && csp_bad
            .iter()
            .any(|f| f.rule_code == "CSP-NO-DEAD-OPEN-CDN-HTMX-NOEVAL-AND-SRI-R168-FC-002")
        && econ_bad
            .iter()
            .any(|f| f.rule_code == "SIM-ECON-SOLOW-METRIC-SCALE-AIC-AND-R2-R168-FC-003")
        && egger_bad
            .iter()
            .any(|f| f.rule_code == "SIM-ANOVA-TOTAL-VAR-ICC-PEARSON-SSOT-AND-EGGER-R168-FC-004");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-259",
        "AIS v16.8-FC sqld Slug/Dispute Parity, CSP/SRI Hardening & Econ/ANOVA/Egger Watchman",
        "Asserts Round-168-FC negative probes trip all 4 Round-168-FC boundary rules",
        pass,
        "AIS v16.8-FC watchmen verified",
        "One or more AIS v16.8-FC watchmen failed",
    )
}

#[must_use]
pub fn check_dtc_260() -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let res_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Research]);

    let clip_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r169_fc/dp_clip.rs"),
        "pub fn l2_clip(values: &mut [f32], clip: f64) -> f64 { let shrink = (clip / post_norm) as f32; shrink as f64 }\n",
        &fc_pallets,
    );
    let pna_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r169_fc/sim_main.rs"),
        "fn cors_layer() -> CorsLayer { CorsLayer::new().allow_private_network(AllowPrivateNetwork::yes()) }\n",
        &res_pallets,
    );
    let cert_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r169_fc/sim_report.rs"),
        "pub fn generate_determinism_certificate(&self, seeds: &[u64], checksums: &[String]) { let verified = checksums.windows(2).all(|w| w[0] == w[1]); }\n",
        &res_pallets,
    );
    let ent_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r169_fc/fl_privacy.rs"),
        "pub fn compute_entropy(&self, probs: &[f32]) -> f32 { let p_norm = (p.max(0.0) / sum).clamp(1e-12, 1.0); 0.0 }\n",
        &res_pallets,
    );

    let pass = clip_bad
        .iter()
        .any(|f| f.rule_code == "DP-CLIP-STRICT-IEEE754-POST-NORM-R169-FC-001")
        && pna_bad
            .iter()
            .any(|f| f.rule_code == "SEC-HEADER-XSS-ZERO-AND-SIM-PNA-SSE-R169-FC-002")
        && cert_bad
            .iter()
            .any(|f| f.rule_code == "SIM-REPORT-NONVACUOUS-CERT-AND-POM-SAT-R169-FC-003")
        && ent_bad.iter().any(|f| {
            f.rule_code == "SIM-NEURAL-ENTROPY-ZERO-SUPPORT-AND-SCORING-FINITE-R169-FC-004"
        });

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-260",
        "AIS v16.9-FC DP L2 Closure, PNA/XSS-0, Non-Vacuous Cert & Neural Entropy/Scoring Watchman",
        "Asserts Round-169-FC negative probes trip all 4 Round-169-FC boundary rules",
        pass,
        "AIS v16.9-FC watchmen verified",
        "One or more AIS v16.9-FC watchmen failed",
    )
}

#[must_use]
pub fn check_dtc_261() -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let res_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Research]);

    let csp_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r170_fc/app_sec_headers.rs"),
        "const S: &str = \"script-src 'self' 'wasm-unsafe-eval' 'unsafe-eval'\";\n",
        &fc_pallets,
    );
    let integ_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r170_fc/integrations.rs"),
        "pub async fn stage_items() { let _ = resolve_user(&state, &req).await; }\n",
        &fc_pallets,
    );
    let stripe_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r170_fc/stripe_outbox.rs"),
        "async fn process_stripe_dispute_closed_event() { let s = if st == \"won\" { \"Completed\" } else { \"Disputed\" }; }\n",
        &fc_pallets,
    );
    let fpmm_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r170_fc/pm_amm.rs"),
        "impl ConstantProductAMM { fn buy_yes(&mut self, amount: f64) -> f64 { self.get_output_amount(amount, self.no_reserve, self.yes_reserve) } }\n",
        &res_pallets,
    );

    let pass = csp_bad
        .iter()
        .any(|f| f.rule_code == "CSP-APP-NO-UNSAFE-EVAL-WASM-ONLY-R170-FC-001")
        && integ_bad
            .iter()
            .any(|f| f.rule_code == "API-KEY-SCOPE-SANDBOX-AND-STAGING-BOLA-R170-FC-002")
        && stripe_bad
            .iter()
            .any(|f| f.rule_code == "STRIPE-OUTBOX-SYNC-DISPUTE-AND-REFUND-SSOT-R170-FC-003")
        && fpmm_bad
            .iter()
            .any(|f| f.rule_code == "SIM-META-PI-DF-AND-FPMM-COMPLETE-SET-R170-FC-004");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-261",
        "AIS v17.0-FC W3C CSP3 No-Eval, API-Key Scope/BOLA, Stripe Dispute/Refund SSOT & Meta-PI/FPMM Watchman",
        "Asserts Round-170-FC negative probes trip all 4 Round-170-FC boundary rules",
        pass,
        "AIS v17.0-FC watchmen verified",
        "One or more AIS v17.0-FC watchmen failed",
    )
}

#[must_use]
pub fn check_dtc_262() -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let proxy_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r171_fc/simulator_proxy.rs"),
        "pub fn create_router() { let _ = build_target_url(); }\n",
        &fc_pallets,
    );
    let gemini_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r171_fc/cred_verify.rs"),
        "async fn verify_ai_provider(api_key: &str) { let u = format!(\"https://generativelanguage.googleapis.com/v1/models?key={api_key}\"); }\n",
        &fc_pallets,
    );
    let calib_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r171_fc/pilot_calib.rs"),
        "pub const MIN_CALIBRATION_COHORT_K: usize = 5;\npub fn build_dp_calibration_bundle() {}\n",
        &fc_pallets,
    );
    let cache_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r171_fc/vault_keys_cache.rs"),
        "fn store_shred_cache(user_id: &str, shredded: bool) { if map.len() >= 4096 { map.clear(); } }\n",
        &fc_pallets,
    );

    let pass = proxy_bad
        .iter()
        .any(|f| f.rule_code == "SIM-PLUGGABLE-PROXY-AND-SSE-AUTH-R171-FC-001")
        && gemini_bad
            .iter()
            .any(|f| f.rule_code == "SATELLITE-GEMINI-HEADER-POSTHOG-AND-VAULT-LOOKUP-R171-FC-002")
        && calib_bad
            .iter()
            .any(|f| f.rule_code == "PILOT-CALIBRATION-K25-AND-P2P-MONETIZATION-R171-FC-003")
        && cache_bad
            .iter()
            .any(|f| f.rule_code == "PERF-VAULT-SHRED-TOMBSTONE-AND-PINNED-POOL-R171-FC-004");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-262",
        "AIS v17.1-FC Pluggable Sim Proxy, Satellite/Vault Lookup, Pilot DP k>=25 & Tombstone/Pool Perf Watchman",
        "Asserts Round-171-FC negative probes trip all 4 Round-171-FC boundary rules",
        pass,
        "AIS v17.1-FC watchmen verified",
        "One or more AIS v17.1-FC watchmen failed",
    )
}

pub fn check_dtc_263() -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let proxy_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r172_fc/simulator_proxy.rs"),
        "async fn simulator_proxy() { let _ = forward_proxy_request(); }\n",
        &fc_pallets,
    );
    let dr_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r172_fc/data_requests_routes.rs"),
        "pub async fn pay_data_request() { if rec.target_id.is_some() && rec.target_email.is_some() {} }\n",
        &fc_pallets,
    );
    let calib_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r172_fc/pilot_calib_engine.rs"),
        "fn compute() { fl_dp::add_gaussian_noise(&mut means, sigma, 2.0 / k); }\n",
        &fc_pallets,
    );
    let cache_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r172_fc/vault_keys_cache.rs"),
        "fn store_shred_cache() { if state.tombstones.len() >= 100_000 { state.tombstones.clear(); } }\n",
        &fc_pallets,
    );

    let pass = proxy_bad
        .iter()
        .any(|f| f.rule_code == "SIM-PROXY-BOUNDARY-AND-VISUAL-TARGET-R172-FC-001")
        && dr_bad
            .iter()
            .any(|f| f.rule_code == "DATA-REQUEST-SETTLEMENT-EXPIRY-AND-GDPR-R172-FC-002")
        && calib_bad
            .iter()
            .any(|f| f.rule_code == "PILOT-DP-UNCLIPPED-MEAN-DIM5-AND-ATOMIC-ODO-R172-FC-003")
        && cache_bad
            .iter()
            .any(|f| f.rule_code == "NATIVE-APPLINKS-ROUTING-AND-FIFO-TOMBSTONES-R172-FC-004");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-263",
        "AIS v17.2-FC Proxy RBAC, Verified P2P Pay/GDPR, Unclipped DP Signal & FIFO Tombstone Watchman",
        "Asserts Round-172-FC negative probes trip all 4 Round-172-FC boundary rules",
        pass,
        "AIS v17.2-FC watchmen verified",
        "One or more AIS v17.2-FC watchmen failed",
    )
}

pub fn check_dtc_264() -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let res_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Research]);
    let ci_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r173_fc/cloudbuild.yaml"),
        "steps:\n  - id: 'build-simulator'\n    args: ['-f', 'infra/docker/Dockerfile.simulator', '.']\n",
        &fc_pallets,
    );
    let dr_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r173_fc/data_request_domain.rs"),
        "pub const fn fulfillment_admitted() -> bool { match mode { PricingMode::Free | PricingMode::BountyToOwner => true } }\n",
        &fc_pallets,
    );
    let dp_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r173_fc/sim_endpoints.rs"),
        "pub async fn apply_pilot_calibration_bundle() { if !req.content_sha256.is_empty() {} }\n",
        &res_pallets,
    );
    let wk_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r173_fc/public_routes.rs"),
        "async fn android_asset_links() { let r = \"delegate_permission/common.handle_all_urls\"; }\n",
        &fc_pallets,
    );

    let pass = ci_bad
        .iter()
        .any(|f| f.rule_code == "CLEAN-SEPARATION-INFRA-CI-NO-EXTRACTED-SIM-R173-FC-001")
        && dr_bad
            .iter()
            .any(|f| f.rule_code == "DATA-REQUEST-SINGLE-USE-ESCROW-AND-COUNTERPARTY-R173-FC-002")
        && dp_bad
            .iter()
            .any(|f| f.rule_code == "PILOT-DP-NO-COUNT-ORACLE-AND-CANONICAL-DIGEST-R173-FC-003")
        && wk_bad.iter().any(|f| {
            f.rule_code == "NATIVE-WELL-KNOWN-PASSKEY-MULTICERT-AND-ENTITLEMENTS-R173-FC-004"
        });

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-264",
        "AIS v17.3-FC Extracted CI Separation, Single-Use DR Escrow, DP Anti-Oracle & Passkey Well-Known Watchman",
        "Asserts Round-173-FC negative probes trip all 4 Round-173-FC boundary rules",
        pass,
        "AIS v17.3-FC watchmen verified",
        "One or more AIS v17.3-FC watchmen failed",
    )
}

pub fn check_dtc_265() -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let proxy_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r174_fc/simulator_proxy.rs"),
        "async fn simulator_module_path_proxy() { forward_proxy_request().await }\n",
        &fc_pallets,
    );
    let dp_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r174_fc/pilot_calib_route.rs"),
        "pub async fn get_calibration_bundle() { let _ = repo.step_calibration_atomic(f).await; }\n",
        &fc_pallets,
    );
    let dr_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r174_fc/data_requests_routes.rs"),
        "pub async fn fulfill_data_request() { persist_data_request_fulfillment().await }\n",
        &fc_pallets,
    );
    let perf_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r174_fc/vault_keys_cache.rs"),
        "struct ShredCacheState { entries: HashMap<String, (bool, Instant)> }\n",
        &fc_pallets,
    );

    let pass = proxy_bad
        .iter()
        .any(|f| f.rule_code == "SIM-MODULE-PROXY-MUTATING-RBAC-AND-RFC9110-CONN-R174-FC-001")
        && dp_bad
            .iter()
            .any(|f| f.rule_code == "PILOT-DP-SAFE-GET-COOLDOWN-AND-CANON-WITHDRAWAL-R174-FC-002")
        && dr_bad
            .iter()
            .any(|f| f.rule_code == "DATA-REQUEST-HASHED-SHARE-VERIFY-AND-EXPIRY-R174-FC-003")
        && perf_bad.iter().any(|f| {
            f.rule_code == "PERF-SCHEMA-MEMO-SHRED-CACHE-DNS-CANON-AND-P2P-POLL-R174-FC-004"
        });

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-265",
        "AIS v17.4-FC Module Proxy RBAC, Safe-GET DP Cooldown, Verified DR Share & Perf/Leak Watchman",
        "Asserts Round-174-FC negative probes trip all 4 Round-174-FC boundary rules",
        pass,
        "AIS v17.4-FC watchmen verified",
        "One or more AIS v17.4-FC watchmen failed",
    )
}

pub fn check_dtc_266() -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let dp_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r175_fc/pilot_calib_engine.rs"),
        "fn compute_dp_docas_means_and_priors() { let x = avg_stress.abs(); }\n",
        &fc_pallets,
    );
    let cred_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r175_fc/settings_db.rs"),
        "async fn delete(&self, id: &String) { let sql = \"DELETE FROM api_keys WHERE id = ?\"; }\n",
        &fc_pallets,
    );
    let sim_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r175_fc/simulator_proxy.rs"),
        "fn authorize_module_proxy_request() { let _ = is_safe_read; }\n",
        &fc_pallets,
    );
    let perf_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r175_fc/AndroidManifest.xml"),
        "<manifest><application/></manifest>\n",
        &fc_pallets,
    );

    let pass = dp_bad
        .iter()
        .any(|f| f.rule_code == "PILOT-UNBIASED-DP-PRIORS-AND-SHRUNK-Z-R175-FC-001")
        && cred_bad
            .iter()
            .any(|f| f.rule_code == "PROVIDER-CRED-OWNER-BOLA-AND-DID-HASH-R175-FC-002")
        && sim_bad
            .iter()
            .any(|f| f.rule_code == "SIM-MODULE-TELEMETRY-EVAL-AND-DEPLOY-R175-FC-003")
        && perf_bad
            .iter()
            .any(|f| f.rule_code == "ANDROID-HEALTH-HISTORY-AND-PERF-BOUNDS-R175-FC-004");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-266",
        "AIS v17.5-FC Unbiased Pilot DP, Credential BOLA+DID/HASH, Sim Eval & Perf/Android Watchman",
        "Asserts Round-175-FC negative probes trip all 4 Round-175-FC boundary rules",
        pass,
        "AIS v17.5-FC watchmen verified",
        "One or more AIS v17.5-FC watchmen failed",
    )
}

pub fn check_dtc_267() -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let conn_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r176_fc/conn_cache.rs"),
        "pub(crate) fn get() -> Option<libsql::Connection> { Some(conn.clone()) }\n",
        &fc_pallets,
    );
    let audit_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r176_fc/audit_storage.rs"),
        "pub(crate) fn spawn_audit_record_task() { tokio::spawn(async move {}); }\n",
        &fc_pallets,
    );
    let shred_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r176_fc/api_data_plane.rs"),
        "async fn pre_resolve_tenant_deks() { resolve_single_tenant_dek().await; }\n",
        &fc_pallets,
    );
    let sim_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r176_fc/sim_health_collector.rs"),
        "fn evaluate_alerts() { while alerts_guard.len() > 1000 { alerts_guard.remove(0); } }\n",
        &fc_pallets,
    );

    let pass = conn_bad
        .iter()
        .any(|f| f.rule_code == "SQLITE-CONN-EXCLUSIVE-LEASE-R176-FC-001")
        && audit_bad
            .iter()
            .any(|f| f.rule_code == "BOUNDED-ASYNC-AND-NON-DROPPING-AUDIT-R176-FC-002")
        && shred_bad
            .iter()
            .any(|f| f.rule_code == "BATCH-SHRED-CHECK-NO-NEGATIVE-CACHE-R176-FC-003")
        && sim_bad
            .iter()
            .any(|f| f.rule_code == "SIM-AUTO-WAKE-AND-BOUNDED-STORES-R176-FC-004");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-267",
        "AIS v17.6-FC Exclusive SQLite Pool Lease, Non-Dropping Audit Queue, Batch Shred Check & Sim Wake/VecDeque Watchman",
        "Asserts Round-176-FC negative probes trip all 4 Round-176-FC boundary rules",
        pass,
        "AIS v17.6-FC watchmen verified",
        "One or more AIS v17.6-FC watchmen failed",
    )
}

pub fn check_dtc_268() -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let sim_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r177_fc/sim_ais.yaml"),
        "pallets:\n  - \"core\"\n",
        &fc_pallets,
    );
    let audit_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r177_fc/audit_crud.rs"),
        "impl Repo { async fn create(&self) { let conn = self.executor.acquire_connection().await?; self.find_by_id(&1).await?; } }\n",
        &fc_pallets,
    );
    let outbox_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r177_fc/outbox_relay.rs"),
        "pub struct BlockchainAnchorPublisher;\n",
        &fc_pallets,
    );
    let mcp_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r177_fc/mcp_db_chunk.rs"),
        "impl Db { pub async fn compute_cohort_aggregate(&self) -> Result<(f64, usize)> { Ok((0.0, 0)) } }\n",
        &fc_pallets,
    );

    let pass = sim_bad
        .iter()
        .any(|f| f.rule_code == "CLEAN-SEP-STANDALONE-SIM-MANIFEST-AND-WORKSPACE-R177-FC-001")
        && audit_bad
            .iter()
            .any(|f| f.rule_code == "AUDIT-CHAIN-ATOMIC-IMMEDIATE-AND-NO-NESTED-POOL-R177-FC-002")
        && outbox_bad
            .iter()
            .any(|f| f.rule_code == "OUTBOX-SPLIT-LEASE-AND-BOUNDED-FANOUT-R177-FC-003")
        && mcp_bad
            .iter()
            .any(|f| f.rule_code == "MCP-COHORT-BIND-CHUNK-AND-SIM-VECDEQUE-STORES-R177-FC-004");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-268",
        "AIS v17.7-FC Standalone Sim Manifest, Atomic Audit Chain, Split-Lease Outbox & MCP Chunking Watchman",
        "Asserts Round-177-FC negative probes trip all 4 Round-177-FC boundary rules",
        pass,
        "AIS v17.7-FC watchmen verified",
        "One or more AIS v17.7-FC watchmen failed",
    )
}

pub fn check_dtc_269() -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let zk_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r178_fc/vault_keys.rs"),
        "pub async fn resolve_user_dek_bytes() -> Result<[u8; 32], VaultKeyError> { Err(VaultKeyError::ByokDisabled) }\n",
        &fc_pallets,
    );
    let sync_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r178_fc/turso_sync.rs"),
        "async fn proxy_query() { let _ = 1; }\n",
        &fc_pallets,
    );
    let api_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r178_fc/provider_group.rs"),
        "pub fn create_routes() { Router::new().route(\"/provider-offers\", get(list)); }\n",
        &fc_pallets,
    );
    let arch_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r178_fc/archives.rs"),
        "pub async fn upload_archive_chunk() {}\n",
        &fc_pallets,
    );

    let pass = zk_bad
        .iter()
        .any(|f| f.rule_code == "ZK-DID-CUSTODY-NO-SERVER-UNWRAP-R178-FC-001")
        && sync_bad
            .iter()
            .any(|f| f.rule_code == "CRUD-DELETE-AND-SYNC-BLOCKCHAIN-ANCHOR-R178-FC-002")
        && api_bad
            .iter()
            .any(|f| f.rule_code == "PROVIDER-API-MODELS-WORKFLOWS-BOLA-R178-FC-003")
        && arch_bad
            .iter()
            .any(|f| f.rule_code == "BOUNDED-ARCHIVE-INDEXER-AND-POOLED-VAULT-CONN-R178-FC-004");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-269",
        "AIS v17.8-FC Zero-Knowledge DID Custody, CRUD Anchoring, Provider API & Backpressure Watchman",
        "Asserts Round-178-FC negative probes trip all 4 Round-178-FC boundary rules",
        pass,
        "AIS v17.8-FC watchmen verified",
        "One or more AIS v17.8-FC watchmen failed",
    )
}

pub fn check_dtc_270() -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let batch_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r179_fc/turso_sync.rs"),
        "pub fn create_router() -> Router { Router::new().route(\"/query\", post(proxy_query)) }\n",
        &fc_pallets,
    );
    let idb_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r179_fc/indexeddb.js"),
        "async function pushTableRows() { const x = resolveDirectHranaTarget(); }\n",
        &fc_pallets,
    );
    let arch_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r179_fc/archives.rs"),
        "pub async fn upload_archive_chunk(body: Bytes) {}\n",
        &fc_pallets,
    );
    let wal_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r179_fc/shared_lib.rs"),
        "pub async fn connect_hardened() { conn.execute(\"PRAGMA wal_autocheckpoint = 0;\", ()).await; }\n",
        &fc_pallets,
    );
    let cache_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r179_fc/compliance_mod.rs"),
        "static COMPLIANCE_DIR_HASH: LazyLock<u64> = LazyLock::new(|| 0);\n",
        &fc_pallets,
    );
    let shut_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r179_fc/app_main.rs"),
        "fn spawn_background_workers() { let _integrity_sealer = spawn_integrity_sealer(); }\n",
        &fc_pallets,
    );

    let pass = batch_bad
        .iter()
        .any(|f| f.rule_code == "BROWSER-SYNC-BATCH-VIA-PROXY-NO-DIRECT-HRANA-WRITE-R179-FC-001")
        && idb_bad
            .iter()
            .any(|f| f.rule_code == "ZK-DID-CUSTODY-INDEXEDDB-FALLBACK-PARITY-R179-FC-002")
        && arch_bad
            .iter()
            .any(|f| f.rule_code == "ARCHIVE-PRE-SEMAPHORE-STREAMING-BACKPRESSURE-R179-FC-003")
        && wal_bad
            .iter()
            .any(|f| f.rule_code == "POOLED-IDEMPOTENCY-AND-NONBLOCKING-WAL-CAP-R179-FC-004")
        && cache_bad.iter().any(|f| {
            f.rule_code == "OPENAPI-THREE-TARGET-PARITY-AND-SCANNER-CACHE-HASH-R179-FC-005"
        })
        && shut_bad.iter().any(|f| {
            f.rule_code == "GRACEFUL-SHUTDOWN-SEALER-JOIN-AND-SNAPSHOT-COALESCE-R179-FC-006"
        });

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-270",
        "AIS v17.9-FC Batched Sync, IDB ZK Parity, Streaming Backpressure & Pooled WAL Watchman",
        "Asserts Round-179-FC negative probes trip all 6 Round-179-FC boundary rules",
        pass,
        "AIS v17.9-FC watchmen verified",
        "One or more AIS v17.9-FC watchmen failed",
    )
}

pub fn check_dtc_271() -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let fin_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r180_fc/finalize.rs"),
        "async fn ingest_domain_payload_on_finalize() { normalize_and_ingest_domain_payload(); }\n",
        &fc_pallets,
    );
    let key_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r180_fc/encryption_key.rs"),
        "pub async fn get_vault_key_status() { if !byok_enabled() { return; } }\n",
        &fc_pallets,
    );
    let bak_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r180_fc/vault_backup.js"),
        "async function uploadLinealArchiveToServer() {}\n",
        &fc_pallets,
    );
    let hk_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r180_fc/HealthManager.swift"),
        "func fetchSnapshot() { group.addTask { } }\n",
        &fc_pallets,
    );
    let arc_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r180_fc/arc_adapter.rs"),
        "fn write_receipt() { self.receipt_cache.lock().await.insert(k, v); }\n",
        &fc_pallets,
    );

    let pass = fin_bad
        .iter()
        .any(|f| f.rule_code == "ZK-ENVELOPE-TABLE-AND-FINALIZE-GATE-R180-FC-001")
        && key_bad
            .iter()
            .any(|f| f.rule_code == "KEY-STATUS-DID-ZK-BYOK-INDEPENDENT-R180-FC-002")
        && bak_bad
            .iter()
            .any(|f| f.rule_code == "UI-DID-SEAL-AND-COALESCED-LINEAL-ARCHIVE-R180-FC-003")
        && hk_bad
            .iter()
            .any(|f| f.rule_code == "APPLE-FINANCEKIT-BOUNDED-HEALTHKIT-CHUNKED-OCR-R180-FC-004")
        && arc_bad
            .iter()
            .any(|f| f.rule_code == "ARC-CACHE-BOUND-AND-KILT-NONCE-INDEX-R180-FC-005");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-271",
        "AIS v18.0-FC ZK Envelope, Side-Channel Gate, DID UI Backup, Apple & Cache Watchman",
        "Asserts Round-180-FC negative probes trip all 5 Round-180-FC boundary rules",
        pass,
        "AIS v18.0-FC watchmen verified",
        "One or more AIS v18.0-FC watchmen failed",
    )
}

pub fn check_dtc_272() -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let ws_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r181_fc/Cargo.toml"),
        "[workspace]\nmembers = [\"apps/product/app\"]\n",
        &fc_pallets,
    );
    let dp_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r181_fc/data_plane.rs"),
        "async fn resolve_preloaded_tenant_entry() { if byok { return None; } None }\n",
        &fc_pallets,
    );
    let plaid_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r181_fc/wiring_services.rs"),
        "struct AppPlaidKeyResolver; fn x() { match e { VaultKeyError::ClientDidCustodyOnly(_) => Err(e) } }\n",
        &fc_pallets,
    );
    let bak_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r181_fc/vault_backup.rs"),
        "async fn query_live_integrity_tip() { conn.query(\"SELECT MAX(seq) FROM integrity_ops\", ()); }\n",
        &fc_pallets,
    );
    let cc_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r181_fc/conn_cache.rs"),
        "pub fn checkin() { let mut v = Vec::new(); }\n",
        &fc_pallets,
    );

    let pass = ws_bad
        .iter()
        .any(|f| f.rule_code == "WORKSPACE-DEFAULT-MEMBERS-PRODUCT-ISOLATION-R181-FC-001")
        && dp_bad
            .iter()
            .any(|f| f.rule_code == "WEB-ROUTES-SERVICE-LAYER-SQL-ENCAPSULATION-R181-FC-002")
        && plaid_bad
            .iter()
            .any(|f| f.rule_code == "DID-ZK-OAUTH-STAGING-SEAL-AND-PLAID-TOKEN-ESCROW-R181-FC-003")
        && bak_bad
            .iter()
            .any(|f| f.rule_code == "PER-USER-ANTI-ROLLBACK-O1-WATERMARK-R181-FC-004")
        && cc_bad
            .iter()
            .any(|f| f.rule_code == "INCREMENTAL-PUSH-CURSOR-AND-BOUNDED-CONN-ARCHIVE-R181-FC-005");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-272",
        "AIS v18.1-FC Workspace Isolation, Data-Plane Gate, DID-ZK Escrow/OAuth, O(1) Watermark & Sync/Cache Watchman",
        "Asserts Round-181-FC negative probes trip all 5 Round-181-FC boundary rules",
        pass,
        "AIS v18.1-FC watchmen verified",
        "One or more AIS v18.1-FC watchmen failed",
    )
}

pub fn check_dtc_273() -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let fin_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r182_fc/finalize.rs"),
        "async fn record_approved_metadata() { let label = source.label(approved_item); }\n",
        &fc_pallets,
    );
    let onb_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r182_fc/consumer_onboarding.rs"),
        "const GET_STARTED_STEP_SPECS: [&str; 6] = [\"profile\", \"a\", \"b\", \"c\", \"d\", \"e\"];\n",
        &fc_pallets,
    );
    let ag_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r182_fc/agent_widget.js"),
        "if (action.action === 'native_app_required') { const e = catalogEntryFor(id); }\n",
        &fc_pallets,
    );
    let mob_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r182_fc/catalog_mobile.rs"),
        "struct A { id: &'static str, description: &'static str } const X: A = A { id: \"google_health_connect\", description: \"Live today\" };\n",
        &fc_pallets,
    );
    let mgr_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r182_fc/confirmation_manager.rs"),
        "const SQL: &str = \"CREATE TABLE IF NOT EXISTS agent_confirmations (token TEXT)\";\n",
        &fc_pallets,
    );

    let pass =
        fin_bad.iter().any(|f| {
            f.rule_code == "GLOBAL-LINEAL-BACKUP-LISTENER-AND-ZK-LABEL-REDACT-R182-FC-001"
        }) && onb_bad.iter().any(|f| {
            f.rule_code == "GET-STARTED-FOUR-STEP-SOVEREIGN-FLOW-NO-PURGED-STAGED-GATE-R182-FC-002"
        }) && ag_bad.iter().any(|f| {
            f.rule_code == "AGENT-ACTIONS-FAB-WIRING-AND-CONNECT-CARD-SOURCE-VAR-R182-FC-003"
        }) && mob_bad.iter().any(|f| {
            f.rule_code == "ANDROID-COMING-SOON-AND-OCR-DIGITAL-FILE-CONNECTORS-R182-FC-004"
        }) && mgr_bad.iter().any(|f| {
            f.rule_code == "BOUNDED-BACKUP-WORKER-WINDOW-AND-AGENT-CONFIRMATION-INDEX-R182-FC-005"
        });

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-273",
        "AIS v18.2-FC Lineal Backup, 4-Step Get Started, Agent Setup, Android Coming Soon & Bounds Watchman",
        "Asserts Round-182-FC negative probes trip all 5 Round-182-FC boundary rules",
        pass,
        "AIS v18.2-FC watchmen verified",
        "One or more AIS v18.2-FC watchmen failed",
    )
}

pub fn check_dtc_274() -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let hk_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r183_fc/user_vault.rs"),
        "pub async fn write_normalized_health() { upsert_profile(); }\n",
        &fc_pallets,
    );
    let key_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r183_fc/vault_backup.js"),
        "var PLAINTEXT_EXCLUDED_VAULT_TABLES = new Set(['auth']);\n",
        &fc_pallets,
    );
    let cas_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r183_fc/archives.rs"),
        "async fn finalize_archive_inner() { write_manifest().await; }\n",
        &fc_pallets,
    );
    let sync_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r183_fc/turso_sync.rs"),
        "async fn record_sync_crud_integrity_op() { let _ = 1; }\n",
        &fc_pallets,
    );
    let wf_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r183_fc/workflow_types.rs"),
        "fn score(report: &R) { if !report.accounts.is_empty() {} }\n",
        &fc_pallets,
    );

    let pass = hk_bad
        .iter()
        .any(|f| f.rule_code == "APPLE-HEALTH-DID-ZK-NO-PLAINTEXT-CLOUD-MIRROR-R183-FC-001")
        && key_bad
            .iter()
            .any(|f| f.rule_code == "DID-KEY-NO-PLAINTEXT-EXPORT-AND-RECOVERY-BRIDGE-R183-FC-002")
        && cas_bad.iter().any(|f| {
            f.rule_code == "DURABLE-DIRTY-LINEAL-BACKUP-BATCH-RESTORE-AND-CAS-RETENTION-R183-FC-003"
        })
        && sync_bad.iter().any(|f| {
            f.rule_code == "FULL-CRUD-BLOCKCHAIN-ANCHOR-AND-ZK-TOMBSTONE-CASCADE-R183-FC-004"
        })
        && wf_bad.iter().any(|f| {
            f.rule_code == "ZK-REPORT-MULTI-SOURCE-AND-WORKFLOW-VECTOR-PARITY-R183-FC-005"
        });

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-274",
        "AIS v18.3-FC Server-Blind Health, DID Keyfile, CAS Ring, Full-CRUD & Workflow Parity Watchman",
        "Asserts Round-183-FC negative probes trip all 5 Round-183-FC boundary rules",
        pass,
        "AIS v18.3-FC watchmen verified",
        "One or more AIS v18.3-FC watchmen failed",
    )
}

pub fn check_dtc_275() -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let pull_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r184_fc/libsql_browser.js"),
        "async function pullFromCloudZkEnvelope() { getTableUserIdColumn(tbl); }\nasync function pushToCloudZkEnvelope() {}\n",
        &fc_pallets,
    );
    let fin_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r184_fc/bespoke_finalize.rs"),
        "pub(crate) async fn record_approved_financial_data() { let _ = 1; }\n",
        &fc_pallets,
    );
    let tile_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r184_fc/report_sources.rs"),
        "pub(crate) fn count_approved_records_by_tile() { let _ = financial_tile_from_label(\"x\"); }\n",
        &fc_pallets,
    );
    let cas_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r184_fc/archives.rs"),
        "pub async fn upload_archive_chunk() { let _ = 1; }\n",
        &fc_pallets,
    );
    let tok_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r184_fc/database_token.rs"),
        "async fn try_provision_turso_user_db() { let _ = TursoPlatformClient::new(); }\n",
        &fc_pallets,
    );

    let pass = pull_bad
        .iter()
        .any(|f| f.rule_code == "SYMMETRIC-ZK-PULL-AND-PILOT-SCHEMA-PARITY-R184-FC-001")
        && fin_bad
            .iter()
            .any(|f| f.rule_code == "BESPOKE-FINALIZER-DID-ZK-BLINDNESS-R184-FC-002")
        && tile_bad.iter().any(|f| {
            f.rule_code == "DID-ZK-REPORT-TILE-CLASSIFICATION-AND-VECTOR-PRINT-R184-FC-003"
        })
        && cas_bad
            .iter()
            .any(|f| f.rule_code == "STRIPED-CAS-CHUNK-MANIFEST-AND-ABANDONED-GC-R184-FC-004")
        && tok_bad
            .iter()
            .any(|f| f.rule_code == "BOUNDED-OUTBOX-COMPACTION-AND-CACHED-TOKEN-R184-FC-005");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-275",
        "AIS v18.4-FC Symmetric ZK Pull, Bespoke Finalizer Blindness, Report Tiles & CAS/Outbox Watchman",
        "Asserts Round-184-FC negative probes trip all 5 Round-184-FC boundary rules",
        pass,
        "AIS v18.4-FC watchmen verified",
        "One or more AIS v18.4-FC watchmen failed",
    )
}

pub fn check_dtc_276() -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let keyset_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r185_fc/vault_zk_codec.js"),
        "export function buildZkEnvelopePullQuery(u) { return { sql: 'SELECT * FROM zk_vault_records WHERE user_id = ? AND updated_at > ?' }; }\n",
        &fc_pallets,
    );
    let idb_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r185_fc/libsql_idb.js"),
        "async function pullFromCloudZkEnvelope() { await putRecord(tbl, plainRow); }\n",
        &fc_pallets,
    );
    let schema_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r185_fc/pilot_schema.js"),
        "function getTableCreateStatement(t) { return { accounts: `CREATE TABLE IF NOT EXISTS accounts` }[t]; }\n",
        &fc_pallets,
    );
    let gc_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r185_fc/p2p_signaling.rs"),
        "async fn cleanup_expired(&self) { conn.execute(\"UPDATE p2p_signaling_sessions SET status = 'expired'\", ()).await; }\n",
        &fc_pallets,
    );
    let arc_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r185_fc/pooled_arc.rs"),
        "async fn write(&self) { let conn = shared_wiring::connect_hardened(&self.db).await; }\n",
        &fc_pallets,
    );
    let ast_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r185_fc/ais_ast.rs"),
        "fn extract() { let _ = parse_regex_swift_declaration(t, i, d); }\n",
        &fc_pallets,
    );

    let pass = keyset_bad
        .iter()
        .any(|f| f.rule_code == "ZK-KEYSET-PULL-BOUNDED-PROXY-R185-FC-001")
        && idb_bad
            .iter()
            .any(|f| f.rule_code == "IDB-BATCH-LWW-TOMBSTONE-COMPACT-R185-FC-002")
        && schema_bad
            .iter()
            .any(|f| f.rule_code == "PILOT-SCHEMA-DDL-CLOSURE-R185-FC-003")
        && gc_bad
            .iter()
            .any(|f| f.rule_code == "EPHEMERAL-GC-CHUNKS-SIGNALING-SHARES-R185-FC-004")
        && arc_bad
            .iter()
            .any(|f| f.rule_code == "POOLED-HARDENED-ARC-AND-REPORT-CCN-R185-FC-005")
        && ast_bad
            .iter()
            .any(|f| f.rule_code == "AIS-SWIFT-KOTLIN-BRACE-SPAN-R185-FC-006");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-276",
        "AIS v18.5-FC Keyset Pull, IDB Batch LWW, Schema Closure, Ephemeral GC, Pooled Arc & Swift Span Watchman",
        "Asserts Round-185-FC negative probes trip all 6 Round-185-FC boundary rules",
        pass,
        "AIS v18.5-FC watchmen verified",
        "One or more AIS v18.5-FC watchmen failed",
    )
}

pub(crate) fn check_dtc_277() -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let plaid_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r186_fc/plaid_sync.rs"),
        "pub async fn run_user_plaid_sync(state: &AppState, user_id: &str) { let _ = state.user_db_service.get_user_cloud_client(user_id).await; }\n",
        &fc_pallets,
    );
    let revery_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r186_fc/revery_scores_refresh.rs"),
        "async fn perform_consumer_score_refresh(conn: &Connection) { let _ = upsert_scores(conn).await; }\n",
        &fc_pallets,
    );
    let browser_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r186_fc/browser_skip.js"),
        "const tablesWithoutUserId = ['kilt_dids', 'gtt_model_metadata'];\n",
        &fc_pallets,
    );
    let fanout_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r186_fc/bounded_fanout.rs"),
        "async fn purge(updates: Vec<i64>) { let _ = futures::future::join_all(updates.into_iter().map(|_| async {})).await; }\n",
        &fc_pallets,
    );
    let ble_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r186_fc/BleGattManager.kt"),
        "class BleGattManager { fun read() { val cb = object : BluetoothGattCallback() { override fun onCharacteristicRead(g: BluetoothGatt, c: BluetoothGattCharacteristic, s: Int) {} } } }\n",
        &fc_pallets,
    );

    let pass = plaid_bad
        .iter()
        .any(|f| f.rule_code == "ASYNC-PLAID-OAUTH-DID-ZK-GATE-R186-FC-001")
        && revery_bad
            .iter()
            .any(|f| f.rule_code == "REVERY-AND-SCHEDULER-DID-ZK-BLINDNESS-R186-FC-002")
        && browser_bad
            .iter()
            .any(|f| f.rule_code == "BROWSER-ATTESTATION-SKIP-AND-GC-INDEXES-R186-FC-003")
        && fanout_bad
            .iter()
            .any(|f| f.rule_code == "BOUNDED-FANOUT-AND-POOLED-SCHEDULER-R186-FC-004")
        && ble_bad
            .iter()
            .any(|f| f.rule_code == "MOBILE-BLE-API33-AND-BRIDGE-CCN-R186-FC-005");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-277",
        "AIS v18.6-FC Async DID-ZK Blindness, Attestation Skip, GC Indexes, Bounded Fanout & BLE API 33+ Watchman",
        "Asserts Round-186-FC negative probes trip all 5 Round-186-FC boundary rules",
        pass,
        "AIS v18.6-FC watchmen verified",
        "One or more AIS v18.6-FC watchmen failed",
    )
}

pub(crate) fn check_dtc_278() -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let lease_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r187_fc/x402_core.rs"),
        "struct DurableX402Lease { proof_key: String }\n",
        &fc_pallets,
    );
    let ttl_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r187_fc/ttl_ops.rs"),
        "pub struct LibSqlCleanupOperations { conn: () }\n",
        &fc_pallets,
    );
    let pool_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r187_fc/scheduler_job.rs"),
        "async fn run() { let _ = super::resolve_conn(db, None).await; }\n",
        &fc_pallets,
    );
    let fanout_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r187_fc/bounded_fanout.rs"),
        "async fn accumulate_cohort_metrics(dids: &[String]) { let _ = futures::future::try_join_all(dids.iter()).await; }\n",
        &fc_pallets,
    );
    let sse_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r187_fc/security_dashboard.js"),
        "function connectEventStream() { const es = new EventSource('/stream'); setTimeout(connectEventStream, 5000); }\n",
        &fc_pallets,
    );

    let pass = lease_bad
        .iter()
        .any(|f| f.rule_code == "X402-LEASE-DROP-AND-BROADCAST-LAG-R187-FC-001")
        && ttl_bad
            .iter()
            .any(|f| f.rule_code == "TTL-AND-DAEMON-COVERING-INDEXES-R187-FC-002")
        && pool_bad
            .iter()
            .any(|f| f.rule_code == "SCHEDULER-FLEET-POOLED-AND-SPLIT-LEASE-R187-FC-003")
        && fanout_bad
            .iter()
            .any(|f| f.rule_code == "COHORT-WORKFLOW-ENRICHMENT-BOUNDED-FANOUT-R187-FC-004")
        && sse_bad
            .iter()
            .any(|f| f.rule_code == "BROWSER-SSE-AND-IOS-BATCH-VISION-GUARD-R187-FC-005");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-278",
        "AIS v18.7-FC Lease Drop, Broadcast Lag, TTL Indexes, Scheduler Pooling, Fanout & SSE/Vision Watchman",
        "Asserts Round-187-FC negative probes trip all 5 Round-187-FC boundary rules",
        pass,
        "AIS v18.7-FC watchmen verified",
        "One or more AIS v18.7-FC watchmen failed",
    )
}

pub(crate) fn check_dtc_279() -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let db_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r188_fc/security_response_impls.rs"),
        "async fn cleanup_expired_ip_blocks(c: &Conn) { c.execute(\"DELETE FROM ip_blocks WHERE expires_at < ?\", ()).await; }\n",
        &fc_pallets,
    );
    let conc_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r188_fc/webhook_processor.rs"),
        "async fn claim_pending_events() { let s = \"SELECT id FROM webhook_events WHERE status = 'failed'\"; }\n",
        &fc_pallets,
    );
    let mem_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r188_fc/bounded_fanout.rs"),
        "async fn load(items: Vec<i32>) { let _ = futures::future::join_all(items.into_iter().map(|_| async {})).await; }\n",
        &fc_pallets,
    );
    let mob_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r188_fc/VisionService.kt"),
        "class VisionService { fun scan() { val r = TextRecognition.getClient(o); r.close() } }\n",
        &fc_pallets,
    );
    let perf_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r188_fc/consent_expiration.rs"),
        "async fn run(c: &Conn) { let _ = c.query(\"PRAGMA table_info('consents')\", ()).await; }\n",
        &fc_pallets,
    );

    let pass = db_bad.iter().any(|f| f.rule_code == "DB-R188-FC-001")
        && conc_bad.iter().any(|f| f.rule_code == "CONC-R188-FC-002")
        && mem_bad.iter().any(|f| f.rule_code == "MEM-R188-FC-003")
        && mob_bad.iter().any(|f| f.rule_code == "MOB-R188-FC-004")
        && perf_bad.iter().any(|f| f.rule_code == "PERF-R188-FC-005");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-279",
        "AIS v18.8-FC FK/GDPR/Scheduler Indexes, Webhook Backoff, Dual Cleanup, Android Parity & Perf Watchman",
        "Asserts Round-188-FC negative probes trip all 5 Round-188-FC boundary rules",
        pass,
        "AIS v18.8-FC watchmen verified",
        "One or more AIS v18.8-FC watchmen failed",
    )
}

pub(crate) fn check_dtc_280() -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let db_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r189_fc/unified_schema.sql"),
        "CREATE TABLE IF NOT EXISTS api_keys (id TEXT PRIMARY KEY);\nCREATE INDEX IF NOT EXISTS idx_plaid_items_user_id ON plaid_items(user_id);\n",
        &fc_pallets,
    );
    let conc_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r189_fc/conn_cache.rs"),
        "pub async fn maybe_checkpoint_wal_periodic(conn: &Conn) { let k = std::ptr::from_ref(conn); }\n",
        &fc_pallets,
    );
    let mem_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r189_fc/wallet_core.rs"),
        "fn pair(&self, t: String) { self.sessions.insert(t, s); }\n",
        &fc_pallets,
    );
    let mob_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r189_fc/FreshCreditWebView.swift"),
        "final class Coordinator: NSObject, WKScriptMessageHandler { func bind(c: WKUserContentController) { c.add(self, name: \"freshcredit\") } }\n",
        &fc_pallets,
    );
    let sep_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r189_fc/schema_evolution.rs"),
        "async fn scan() { verify_zero_unindexed_foreign_keys(&conn, &t, &mut d).await; }\n",
        &fc_pallets,
    );

    let pass = db_bad.iter().any(|f| f.rule_code == "DB-R189-FC-001")
        && conc_bad.iter().any(|f| f.rule_code == "CONC-R189-FC-002")
        && mem_bad.iter().any(|f| f.rule_code == "MEM-R189-FC-003")
        && mob_bad.iter().any(|f| f.rule_code == "MOB-R189-FC-004")
        && sep_bad.iter().any(|f| f.rule_code == "SEP-R189-FC-005");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-280",
        "AIS v18.9-FC WAL DB-Sharding, Hot-Path OR Indexes, Cancel-Safe Guards, WebView Lifecycle & Isolation Watchman",
        "Asserts Round-189-FC negative probes trip all 5 Round-189-FC boundary rules",
        pass,
        "AIS v18.9-FC watchmen verified",
        "One or more AIS v18.9-FC watchmen failed",
    )
}

pub(crate) fn check_dtc_281() -> DiagnosticTroubleCode {
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let mob_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r190_fc/CoreMIDIManager.swift"),
        "final class CoreMIDIManager { func setPacketHandler(_ h: @escaping ([UInt8], Double, Double, String) -> Void) {} }\n",
        &fc_pallets,
    );
    let db_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r190_fc/unified_schema.sql"),
        "CREATE TABLE IF NOT EXISTS api_keys (id TEXT PRIMARY KEY);\nCREATE INDEX IF NOT EXISTS idx_disputes_user_id ON disputes(user_id);\n",
        &fc_pallets,
    );
    let conc_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r190_fc/http_client_lib.rs"),
        "pub fn build_default(integration: &'static str) -> Client { build(integration) }\n",
        &fc_pallets,
    );
    let web_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r190_fc/world_id.js"),
        "var obs = new MutationObserver(fn); obs.observe(document.body, {childList: true});\n",
        &fc_pallets,
    );
    let sep_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r190_fc/schema_evolution.rs"),
        "async fn scan() { verify_zero_redundant_btree_indexes(&conn, &t, &mut d).await; }\n",
        &fc_pallets,
    );

    let pass = mob_bad.iter().any(|f| f.rule_code == "MOB-R190-FC-001")
        && db_bad.iter().any(|f| f.rule_code == "DB-R190-FC-002")
        && conc_bad.iter().any(|f| f.rule_code == "CONC-R190-FC-003")
        && web_bad.iter().any(|f| f.rule_code == "WEB-R190-FC-004")
        && sep_bad.iter().any(|f| f.rule_code == "SEP-R190-FC-005");

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-281",
        "AIS v19.0-FC Native Swift Lifecycle, 148/148 GDPR Zero-Scan, Bounded Spawns, HTTP Pool & JS Pagehide Watchman",
        "Asserts Round-190-FC negative probes trip all 5 Round-190-FC boundary rules",
        pass,
        "AIS v19.0-FC watchmen verified",
        "One or more AIS v19.0-FC watchmen failed",
    )
}

pub(crate) fn check_dtc_282() -> DiagnosticTroubleCode {
    let fc = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let a = crate::boundary_rules::scan_file_boundaries(Path::new("."), Path::new("r191_fc/native_health_review.rs"), "async fn persist_approved_health_mirror_and_purge(is_full_approval: bool) { if is_full_approval { clear_native_health_staging(staging_id, user_id); } }\n", &fc);
    let b = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r191_fc/kilt-identity.js"),
        "async function encryptFieldForCloud(x,y) { return crypto.subtle.importKey(); }\n",
        &fc,
    );
    let c = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r191_fc/vault-backup.js"),
        "async function sealAndUploadDidLinealBackup() { return 1; }\n",
        &fc,
    );
    let d = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r191_fc/HealthManager.swift"),
        "class HealthManager { func connect() {} }\n",
        &fc,
    );
    let e = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r191_fc/provider_offers_handlers.rs"),
        "pub async fn get_provider_offer() -> i32 { 1 }\n",
        &fc,
    );
    let pass = a.iter().any(|f| f.rule_code == "PRIV-R191-FC-001")
        && b.iter().any(|f| f.rule_code == "CRYPTO-R191-FC-002")
        && c.iter().any(|f| f.rule_code == "MEM-R191-FC-003")
        && d.iter().any(|f| f.rule_code == "MOB-R191-FC-004")
        && e.iter().any(|f| f.rule_code == "RBAC-R191-FC-005");
    DiagnosticTroubleCode::from_pass("DTC-AIS-282", "AIS v19.1-FC DID-ZK Partial-Purge, Memoized WebCrypto, Streaming Backup, iOS Capabilities & Provider BOLA Watchman", "Asserts Round-191-FC negative probes trip all 5 Round-191-FC rules", pass, "AIS v19.1-FC watchmen verified", "One or more AIS v19.1-FC watchmen failed")
}

pub(crate) fn check_dtc_283() -> DiagnosticTroubleCode {
    let core = BTreeSet::from([PalletKind::Core]);
    let rx_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("crates/policy/src/filter.rs"),
        "fn hit(s: &str, v: &[Regex]) -> bool { v.iter().any(|re| re.is_match(s)) }\n",
        &core,
    );
    let rx_good = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("crates/policy/src/filter.rs"),
        "fn hit(s: &str, set: &RegexSet) -> bool { set.is_match(s) }\n",
        &core,
    );
    let rg_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("crates/auth/src/replay_guard.rs"),
        "struct ReplayGuard; impl ReplayGuard { fn claim(m: &mut HashMap<String,u64>) { if let Some(k) = m.iter().min_by_key(|x| x.1).map(|x| x.0.clone()) { m.remove(&k); } } }\n",
        &core,
    );
    let http_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("crates/agent/src/sensors.rs"),
        "pub async fn poll_metrics() { let _c = Client::builder().build().unwrap(); }\n",
        &core,
    );
    let ui_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("templates/auth/login.html"),
        "<script>document.documentElement.classList.toggle('dark')</script>\n",
        &core,
    );
    let pass = rx_bad
        .iter()
        .any(|f| f.rule_code == "PERF-REGEXSET-DFA-001")
        && !rx_good
            .iter()
            .any(|f| f.rule_code == "PERF-REGEXSET-DFA-001")
        && rg_bad.iter().any(|f| f.rule_code == "PERF-SHARDED-LRU-002")
        && http_bad
            .iter()
            .any(|f| f.rule_code == "BACKEND-SINGLETON-HTTP-001")
        && ui_bad
            .iter()
            .any(|f| f.rule_code == "UI-SINGLETON-TOGGLE-004");
    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-283",
        "AIS R385 Hot-Path RegexSet DFA, Fail-Closed Replay, Per-Poll HTTP Singleton & UI Theme-Toggle Singleton Watchman",
        "Asserts positive/negative probes for PERF-REGEXSET-DFA-001, PERF-SHARDED-LRU-002, BACKEND-SINGLETON-HTTP-001 & UI-SINGLETON-TOGGLE-004",
        pass,
        "All R385 performance & singleton watchmen verified",
        "One or more R385 performance/singleton watchmen failed",
    )
}

pub(crate) fn check_dtc_284() -> DiagnosticTroubleCode {
    let core = BTreeSet::from([PalletKind::Core]);
    let lock_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("crates/agent/src/worker.rs"),
        "fn run() {\n    let g = cache.lock().unwrap();\n    let _o = Command::new(\"git\").output();\n}\n",
        &core,
    );
    let lock_good = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("crates/agent/src/worker.rs"),
        "fn run() {\n    let g = cache.lock().unwrap();\n    drop(g);\n    let _o = Command::new(\"git\").output();\n}\n",
        &core,
    );
    let bleed_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("crates/ais-core/src/opportunities.rs"),
        "struct WorkspaceSourceIndex; impl WorkspaceSourceIndex { pub fn build() {} }\n",
        &core,
    );
    let ast_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("crates/ais-core/src/ast_queries.rs"),
        "fn scan() { let _ = scan_rust_ast_combined(abs_path, \"\", true); }\n",
        &core,
    );
    let sbx_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("crates/agent-loop/src/autocode.rs"),
        "fn fetch_memoized_backlog_items() { let _ = Command::new(\"ais\").args([\"backlog\", \"--converge\", \"--json\"]).output(); }\n",
        &core,
    );
    let mod_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("r386/main.rs"),
        "mod scan_cmd {\n    pub fn run() {}\n}\n",
        &core,
    );
    let pass = lock_bad
        .iter()
        .any(|f| f.rule_code == "CONCURRENCY-LOCK-SUBPROCESS-001")
        && !lock_good
            .iter()
            .any(|f| f.rule_code == "CONCURRENCY-LOCK-SUBPROCESS-001")
        && bleed_bad
            .iter()
            .any(|f| f.rule_code == "AIS-SELF-BLEED-FIXTURE-002")
        && ast_bad
            .iter()
            .any(|f| f.rule_code == "AIS-SELF-BLEED-FIXTURE-002")
        && sbx_bad
            .iter()
            .any(|f| f.rule_code == "SANDBOX-CACHE-PRESERVE-001")
        && mod_bad
            .iter()
            .any(|f| f.rule_code == "RUST-UNMOUNTED-MOD-SHADOW-001");
    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-284",
        "AIS R386 Module-Shadow, Lock-Across-Subprocess, Self-Bleed Fixture & Sandbox Cache Preservation Watchman",
        "Asserts positive/negative probes for RUST-UNMOUNTED-MOD-SHADOW-001, CONCURRENCY-LOCK-SUBPROCESS-001, AIS-SELF-BLEED-FIXTURE-002 & SANDBOX-CACHE-PRESERVE-001",
        pass,
        "All R386 concurrency, isolation & module-totality watchmen verified",
        "One or more R386 watchmen failed",
    )
}

pub(crate) fn check_dtc_285() -> DiagnosticTroubleCode {
    let core = BTreeSet::from([PalletKind::Core]);
    let layout_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("crates/ais-core/src/opportunities.rs"),
        "fn f() { let _l = WorkspaceLayout::cached_or_default(); }\n",
        &core,
    );
    let layout_good = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("crates/ais-core/src/opportunities.rs"),
        "fn f(root: &Path) { let _l = WorkspaceLayout::for_root(root); }\n",
        &core,
    );
    let sort_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("crates/ais-core/src/risk.rs"),
        "fn r(v: &mut [Finding]) { v.sort_by(|a, b| evaluate_risk(b).cmp(&evaluate_risk(a))); }\n",
        &core,
    );
    let sort_good = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("crates/ais-core/src/risk.rs"),
        "fn r(v: &mut [Finding]) { v.sort_by_cached_key(|f| evaluate_risk(f)); }\n",
        &core,
    );
    let flock_bad = crate::boundary_rules::scan_file_boundaries(
        Path::new("."),
        Path::new("crates/ais-core/src/cache.rs"),
        "fn save_layer_cache() { let _ = atomic_write_bytes(&p, b\"{}\"); }\n",
        &core,
    );
    let pass = layout_bad
        .iter()
        .any(|f| f.rule_code == "AIS-HERMETIC-ROOT-LAYOUT-001")
        && !layout_good
            .iter()
            .any(|f| f.rule_code == "AIS-HERMETIC-ROOT-LAYOUT-001")
        && sort_bad
            .iter()
            .any(|f| f.rule_code == "PERF-SORT-CACHED-KEY-003")
        && !sort_good
            .iter()
            .any(|f| f.rule_code == "PERF-SORT-CACHED-KEY-003")
        && flock_bad
            .iter()
            .any(|f| f.rule_code == "CACHE-CROSS-PROC-FLOCK-001");
    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-285",
        "AIS R387 Root-Hermetic Layout, sort_by_cached_key & Cross-Process Layer-Cache Flock Watchman",
        "Asserts positive/negative probes for AIS-HERMETIC-ROOT-LAYOUT-001, PERF-SORT-CACHED-KEY-003 & CACHE-CROSS-PROC-FLOCK-001",
        pass,
        "All R387 hermeticity, sort-complexity & cross-process flock watchmen verified",
        "One or more R387 watchmen failed",
    )
}

pub(crate) fn check_dtc_286() -> DiagnosticTroubleCode {
    use crate::reconciler::{classify_rule_tier, RulePriorityTier};
    use crate::rule_triage::{
        check_compliant_fixture_closure, classify_rule_action_effect,
        coalesce_and_reconcile_backlog_assessments, compute_rule_governance_rice,
        scan_r388_general_rules, RuleActionEffect,
    };

    let mut ssr_hits = Vec::new();
    scan_r388_general_rules(
        Path::new("."),
        Path::new("apps/web/src/routes/auth/login.rs"),
        "apps/web/src/routes/auth/login.rs",
        "pub fn h() { let _ = \"Cache-Control: private, max-age=60\"; }\n",
        &mut ssr_hits,
    );
    let mut write_hits = Vec::new();
    scan_r388_general_rules(
        Path::new("."),
        Path::new("crates/types/src/p.rs"),
        "crates/types/src/p.rs",
        "#[cfg(test)]\nmod t { #[test] fn bad() { let p = Path::new(env!(\"CARGO_MANIFEST_DIR\")).join(\"x\"); std::fs::write(p, \"1\").unwrap(); } }\n",
        &mut write_hits,
    );
    let mut mtime_hits = Vec::new();
    scan_r388_general_rules(
        Path::new("."),
        Path::new("crates/node/src/html.rs"),
        "crates/node/src/html.rs",
        "#[cfg(test)]\nmod t { #[test] fn bad() { let a = Path::new(env!(\"CARGO_MANIFEST_DIR\")).join(\"a\").metadata().unwrap().modified().unwrap(); let b = Path::new(\"b\").metadata().unwrap().modified().unwrap(); assert!(a >= b); } }\n",
        &mut mtime_hits,
    );
    let mut self_hits = Vec::new();
    scan_r388_general_rules(
        Path::new("."),
        Path::new("crates/ais-core/src/boundary_rules/fake.rs"),
        "crates/ais-core/src/boundary_rules/fake.rs",
        "fn x() { Finding::new(\"ZZZ-UNMAPPED-FAKE-999\", Severity::Low, \"x\", p, 1); }\n",
        &mut self_hits,
    );

    let polar_ok = RuleActionEffect::ParallelizeLoop
        .conflicts_polar(RuleActionEffect::PreserveSequential)
        && classify_rule_action_effect("OPP-PERF-CACHE")
            .conflicts_polar(classify_rule_action_effect("SEC-SSR-NO-CACHE-AUTH-NONCE-001"));
    let closure_ok = check_compliant_fixture_closure().is_empty();
    let tiers_ok = [
        "PKG-TS-EXPORT-AND-IMPORT-TRACKED-001",
        "SEC-SSR-NO-CACHE-AUTH-NONCE-001",
        "TEST-NO-SOURCE-TREE-WRITE-001",
        "TEST-NO-GIT-MTIME-ORDER-ASSERT-001",
        "AIS-RULE-BIJECTION-AND-CLOSURE-001",
        "AIS-RULE-TRIAGE-PRODUCTION-ESCAPE-CLUSTER",
    ]
    .into_iter()
    .all(|r| classify_rule_tier(r) != RulePriorityTier::ErgonomicConvenience);
    let rice_ok = compute_rule_governance_rice(10.0, 6.0, 0.95, 1.0)
        > compute_rule_governance_rice(2.0, 1.5, 0.85, 1.5) * 10.0;

    let make = |c: &str, f: &str, l: usize| {
        crate::risk::evaluate_risk(&crate::findings::Finding::new(
            c,
            crate::findings::Severity::Medium,
            c,
            std::path::PathBuf::from(f),
            l,
        ))
    };
    let coalesced = coalesce_and_reconcile_backlog_assessments(
        Path::new("."),
        vec![
            make("METRIC-MI-001", "src/a.rs", 10),
            make("METRIC-CCN-001", "src/a.rs", 10),
            make("P10-FN-SIZE-004", "src/a.rs", 10),
            make("OPP-PERF-CACHE", "src/auth/login.rs", 1),
            make("SEC-SSR-NO-CACHE-AUTH-NONCE-001", "src/auth/login.rs", 4),
        ],
    );

    let pass = ssr_hits
        .iter()
        .any(|f| f.rule_code == "SEC-SSR-NO-CACHE-AUTH-NONCE-001")
        && write_hits
            .iter()
            .any(|f| f.rule_code == "TEST-NO-SOURCE-TREE-WRITE-001")
        && mtime_hits
            .iter()
            .any(|f| f.rule_code == "TEST-NO-GIT-MTIME-ORDER-ASSERT-001")
        && self_hits
            .iter()
            .any(|f| f.rule_code == "AIS-RULE-BIJECTION-AND-CLOSURE-001")
        && polar_ok
        && closure_ok
        && tiers_ok
        && rice_ok
        && coalesced.len() == 2;

    DiagnosticTroubleCode::from_pass(
        "DTC-AIS-286",
        "R388 Rule-RICE Triage, Compliant-Fixture Closure, Action-Polarity Coalescing & Escape-Prevention Watchman",
        "Asserts all 5 R388 general rules, compliant-fixture zero-cross-fire closure, polar conflict detection, Rule-RICE ordering, explicit reconciler tiers, and SplitFunction coalescing + auth cache veto",
        pass,
        "R388 rule-triage RICE engine, compliant closure, coalescing, and 5 general rules verified",
        "One or more R388 rule-triage/closure/coalescing checks failed",
    )
}

