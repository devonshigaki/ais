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
