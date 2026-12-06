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
    WhitespaceAndCommentSplit,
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

    let mut cases = Vec::new();
    cases.extend(holdout_cases_batch_0(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_1(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_2(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_3(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_4(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_5(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_6(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_7(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_8(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_9(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_10(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_11(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_12(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_13(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_14(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_15(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_16(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_17(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_18(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_19(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_20(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_21(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_22(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_23(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_24(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));

    let mut tp = 0usize;
    let mut total = 0usize;
    let mut path_general_hits = 0usize;
    let mut missed = Vec::new();

    for (id, rel, src, pallets, op) in &cases {
        let pallets = &pallets;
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
        let eff_src = apply_metamorphic_evasion(src, rel, *op, seed);
        let hits = scan_file_boundaries(Path::new("."), Path::new(&eff_rel), &eff_src, pallets);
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
            "HOLD-V17-SIM-MASTERLAW-UNCHECKED" => "PROTO-MASTER-LAW-TOTAL-PARITY-002",
            "HOLD-V17-DOCAS-TAU-EXPECTATION" => "SIM-DOCAS-GERSHGORIN-AND-EXPECTATION-001",
            "HOLD-V17-BIO-PERTURB-UNPINNED" => "BIO-PERTURB-RESIDUAL-AND-ASSAY-GUARD-001",
            "HOLD-V17-BIO-PDE-TORUS" => "BIO-PDE-BOUNDARY-HONESTY-001",
            "HOLD-V17-STAT-MULTI-GENE-FDR" => "STAT-MULTI-GENE-FDR-001",
            "HOLD-V18-CELLGEMMA-TASKOH-DRIFT" => "BIO-CELLGEMMA-DECODER-CONTRACT-001",
            "HOLD-V18-SIM-SERVICE-FAILOPEN" | "HOLD-V18-BRIDGE-STAGE-FAILOPEN" => {
                "SIM-HOSTED-AUTH-FAILCLOSED-AND-ENV-001"
            }
            "HOLD-V18-SIM-COMMERCIAL-ORIGIN" => "CLEAN-SEP-SIM-ZERO-COMMERCIAL-ORIGIN-001",
            "HOLD-V18-JWT-ERR-ORACLE" => "SEC-AUTH-JWT-ERR-ORACLE-001",
            "HOLD-V19-AI-SSRF-USERINFO" => "AI-SSRF-USERINFO-001",
            "HOLD-V19-MCP-2025-AUTH" => "MCP-2025-SPEC-AUTH-001",
            "HOLD-V19-SPLITBRAIN-DB" => "ENTITY-CELL-SPLITBRAIN-001",
            "HOLD-V19-MAIL-LOCALHOST-AUTH" => "MAIL-TLS-IP-SNI-001",
            "HOLD-V19-BANDIT-MC64" => "BANDIT-PHIPSON-SMYTH-001",
            "HOLD-V19-KEPLER-SPEC-ONLY" => "AUTO-KEPLER-FULLSRC-001",
            "HOLD-V20-MCP-2025-SCHEMA" => "MCP-2025-SCHEMA-001",
            "HOLD-V20-GRACEFUL-SHUTDOWN" => "GRACEFUL-SHUTDOWN-WAL-001",
            "HOLD-V20-BANDIT-DRIFT" => "BANDIT-DRIFT-FDR-001",
            "HOLD-V20-FORM-CHANNEL" => "FORM-CHANNEL-PRESERVE-001",
            "HOLD-V20-SBOM-ZAPLIT-TISM" => "SBOM-NPM-LOCK-001",
            "HOLD-V20-SQLITE-RETENTION" => "SQLITE-RETENTION-PRUNE-001",
            "HOLD-V20-WATERMARK-GATE" => "BANDIT-WATERMARK-GATE-001",
            "HOLD-V20-AIS-MANIFEST-FLOAT" => "AIS-MANIFEST-PARSE-001",
            "HOLD-V21-MCP-TYPED-ARGS" => "MCP-2025-TYPED-ARGS-001",
            "HOLD-V21-MCP-NO-BATCH" => "MCP-2025-NO-BATCH-001",
            "HOLD-V21-REQWEST-URL-LEAK" => "REQWEST-ERR-NO-URL-LEAK-001",
            "HOLD-V21-TREASURY-SMUGGLE" => "MCP-OUTBOUND-URL-GUARD-001",
            "HOLD-V21-BANDIT-MONOTONIC" => "BANDIT-MONOTONIC-WATERMARK-001",
            "HOLD-V21-MEDIA-SPAWN-BLOCKING" => "TOKIO-SPAWN-BLOCKING-IMAGE-001",
            "HOLD-V21-LOOP-SUBSHELL" => "AGENT-LOOP-UNIFIED-BRANCH-GUARD-001",
            "HOLD-V21-MUTATION-PARTIAL" => "MUTATION-PARTIAL-OUTCOMES-001",
            "HOLD-V22-SMTP-DOTSTUFF" => "MAIL-RFC5321-DOTSTUFF-001",
            "HOLD-V22-IMAP-CRED-ECHO" => "MAIL-IMAP-NO-CRED-ECHO-001",
            "HOLD-V22-KEYRING-PRECEDENCE" => "KEYRING-ENTITY-PRECEDENCE-001",
            "HOLD-V22-JITSI-HOST-AND-MODE" => "MEET-JITSI-HOST-AND-MODE-001",
            "HOLD-V22-DOCUMENSO-DOMAIN" => "DOCUMENSO-ENTITY-DOMAIN-001",
            "HOLD-V22-SECRETARY-DRAFT-SCOPE" => "SECRETARY-DRAFT-COMPLETION-SCOPE-001",
            "HOLD-V22-WEBHOOK-BG-DRAIN" => "WEBHOOK-BG-SHUTDOWN-DRAIN-001",
            "HOLD-V22-BANDIT-EPSILON" => "BANDIT-EPSILON-PROPENSITY-001",
            "HOLD-V23-GPU-SLOT-RAII" => "GPU-SLOT-RAII-GUARD-001",
            "HOLD-V23-OSV-PAGINATION" => "OSV-BATCH-PAGINATION-PRIORITY-001",
            "HOLD-V23-TASK-CLAIM-LEASE" => "TASK-CLAIM-ATOMIC-LEASE-001",
            "HOLD-V23-LEAD-NO-SILENT-DROP" => "LEAD-HANDOFF-NO-SILENT-DROP-001",
            "HOLD-V23-DOMAIN-AUTHORITY" => "DOMAIN-CANONICAL-AUTHORITY-001",
            "HOLD-V24-PROFILE-ABORT-SHADOW" => "CARGO-CONFIG-PROFILE-SHADOW-001",
            "HOLD-V24-DP-ALIAS-NO-DELETE" | "HOLD-V24-OLAP-HYDRATE-MAX" => {
                "DP-ALIAS-CONSOLIDATION-ATOMIC-001"
            }
            "HOLD-V24-X402-FLOAT-CAST" => "SQL-FIN-NO-FLOAT-CAST-001",
            "HOLD-V24-DB-PRAGMA-FK-RESTORE" => "DB-PRAGMA-FK-RESTORE-001",
            "HOLD-V24-WEB-IPV6-MAPPED-SSRF" | "HOLD-V24-WEB-REDIRECT-SSRF" => {
                "WEB-SOVEREIGN-URL-ALLOWLIST-004"
            }
            "HOLD-V24-DENY-WILDCARD-DRIFT" => "CARGO-DENY-HAKARI-INTEGRITY-001",
            "HOLD-V25-IMAP-LITERAL-FRAMING" | "HOLD-V25-IMAP-GREETING" => {
                "IMAP-LITERAL-FRAMING-001"
            }
            "HOLD-V25-BANDIT-POSTHOC-PROPENSITY" | "HOLD-V25-BANDIT-MARTINGALE-SIMPLEX" => {
                "BANDIT-INTERVENTIONAL-PROPENSITY-001"
            }
            "HOLD-V25-CELL-REPLAY-LIFECYCLE" => "SQLITE-CELL-COMPLETE-LIFECYCLE-001",
            "HOLD-V25-SOCIAL-HARDCODED-TS" => "SOCIAL-NO-HARDCODED-TIMESTAMP-001",
            "HOLD-V25-FOUNDATION-AIS-PARITY" => "FOUNDATION-AIS-PARITY-005",
            "HOLD-V26-MCP-ORIGIN-USERINFO" | "HOLD-V26-MCP-JSONRPC-SCALAR" => {
                "MCP-ORIGIN-URL-PARSE-AND-JSONRPC-001"
            }
            "HOLD-V26-JITSI-SUB-URL" => "JITSI-JWT-SUB-XMPP-DOMAIN-001",
            "HOLD-V26-CAL-EMPTY-TRIGGER" => "CAL-WEBHOOK-STRICT-TRIGGER-001",
            "HOLD-V26-SECRETARY-ARCHIVE-0600" => "SECRETARY-ARCHIVE-0600-ATOMIC-001",
            "HOLD-V26-AIS-SCAN-JSON-FINDINGS" => "AIS-SCAN-JSON-COMPLETE-FINDINGS-001",
            "HOLD-V27-KEYRING-UNSCOPED-GH" => "KEYRING-STRICT-ENTITY-ISOLATION-001",
            "HOLD-V27-MCP-ORIGIN-NONUTF8" | "HOLD-V27-AIS-LENS-ENVELOPE" => {
                "MCP-TRANSPORT-PARITY-002"
            }
            "HOLD-V27-SSRF-CGNAT" => "SSRF-CGNAT-AND-RPC-ALLOWLIST-001",
            "HOLD-V27-MARTINGALE-CLAMP" => "STAT-MARTINGALE-SIMPLEX-CONSERVATION-001",
            "HOLD-V27-SECRETARY-TASK-KIND" => "SQLITE-SINGLE-HANDLE-AND-TASK-KIND-001",
            "HOLD-V28-TWENTY-SOCIAL-SCHEMA" => "TWENTY-SCHEMA-PAYLOAD-BIJECTION-001",
            "HOLD-V28-BYPASS-SECRETARY-CRM" => "SECRETARY-CRM-SOLE-MEDIATOR-001",
            "HOLD-V28-WEBHOOK-ECHO" => "TWENTY-WEBHOOK-ECHO-GUARD-001",
            "HOLD-V28-CRM-DEDUP" => "CRM-REPORT-IDEMPOTENT-DEDUP-001",
            "HOLD-V29-DID-FULL-LOWERCASE" => "DID-W3C-CASE-AND-SINGLE-SOURCE-001",
            "HOLD-V29-JWS-HS256-DOWNGRADE" => "JWS-RFC8725-ALG-AND-SECRET-ISOLATION-001",
            "HOLD-V29-FK-SWALLOW-OK" => "DB-CONNECT-HARDENED-FAIL-CLOSED-002",
            "HOLD-V29-USE-CLIENT-DAL" => "WEB-CLIENT-SERVER-DAL-SEPARATION-001",
            "HOLD-V29-X402-TTL-DELETE" => "TTL-LIVE-SCHEMA-AND-NULLIFIER-IMMUTABILITY-001",
            "HOLD-V29-AB-SMALL-CTRL" => "STAT-AB-CTRL-FLOOR-AND-AGG-002",
            "HOLD-V29-DOCKER-TARGET-OVERRIDE" => "DOCKER-CHEF-TARGET-CACHE-PARITY-001",
            "HOLD-V29-AIS-SCAN-RUSTFMT" => "AIS-MCP-AND-SCAN-PARITY-002",
            "HOLD-V30-APOLLO-DISCARD-AND-UNVETTED" | "HOLD-V30-FORMS-WAKE-BEFORE-VET" => {
                "APOLLO-ENRICH-WRITEBACK-001"
            }
            "HOLD-V30-POSTHOG-SOCIAL-GAP" => "LEAD-ANALYTICS-CLOSED-LOOP-001",
            "HOLD-V30-BANDIT-GOODHART-LEAK" => "BANDIT-CAUSAL-REWARD-PURITY-001",
            "HOLD-V30-MAIL-SIEVE-AND-SEC-TRASH" => "MAIL-GARBAGE-TRASH-SIEVE-001",
            "HOLD-V31-NEXTJS-RCE-FLOOR" => "WEB-NEXTJS-SAFE-FLOOR-AND-STRICT-TS-001",
            "HOLD-V31-UDEV-RESTART-KILL" => "UDEV-HOTPLUG-NO-RESTART-KILL-002",
            "HOLD-V31-CVSS-BOOLEAN-HEURISTIC" => "CVSS-STANDARD-BASE-SCORE-001",
            "HOLD-V31-MCP-JOURNAL-UNBOUNDED" => "MCP-JOURNAL-BOUNDED-RECEIPT-001",
            "HOLD-V31-DEDUP-RAW-CHARS" => "AST-SHARED-RUST-LEXER-002",
            "HOLD-V32-SQLD-SELF-SUB" => "CANARY-NO-SQLD-SELF-SUBSTITUTION-001",
            "HOLD-V32-SUBSTRATE-FINALITY-SKIP" => "SUBSTRATE-GRANDPA-FINALITY-LAG-001",
            "HOLD-V32-LEGACY-NODE-CRM" => "NO-LEGACY-NODE-CRM-INTEGRATIONS-001",
            "HOLD-V32-RESEARCH-TAUTOLOGY" => "RESEARCH-NO-TAUTOLOGICAL-EMBED-001",
            "HOLD-V33-POOL-PRE-INC" => "DB-NO-UNHARDENED-CONNECT-AND-POOL-LEAK-001",
            "HOLD-V33-SQL-NO-TABLE-SKIP" => "SQL-PREPARE-ZERO-BLANKET-TABLE-SKIP-001",
            "HOLD-V33-SSRF-IPV4-COMPAT" | "HOLD-V33-TS-SVC-WILDCARD" => {
                "SSRF-UNIFIED-RFC6890-AND-K8S-FQDN-002"
            }
            "HOLD-V33-WEB-NO-SERVER-ONLY" => "WEB-NEXT-SERVER-ONLY-DAL-002",
            "HOLD-V33-DID-STRIP-PREFIX" => "DID-TOTAL-SINGLE-SOURCE-002",
            "HOLD-V33-JWS-STANDARD-B64" => "JWS-STRICT-BASE64URL-AND-API-ERR-REDACT-001",
            "HOLD-V33-AB-ZERO-ARM-WIN" => "STAT-AB-ACTIVE-ARM-AND-HOLM-PARITY-003",
            "HOLD-V34-SCHED-LEGACY-OBJ-4" => "RESEARCH-DIFF-TO-CAMPAIGN-CASCADE-001",
            "HOLD-V34-BSKY-NO-CARD" => "SOCIAL-FUNNEL-LINK-AND-PLATFORM-PARITY-001",
            "HOLD-V34-SIMPLEX-DISCARDED" => "BANDIT-SIMPLEX-AND-BATCH-CONSERVATION-001",
            "HOLD-V34-APOLLO-DEAD-SINK" => "APOLLO-POLL-AND-CONTACT-PERSIST-001",
            "HOLD-V34-EDGE-NO-APOLLO-HDR" => "EDGE-APOLLO-SINGLE-DOOR-PARITY-001",
            "HOLD-V35-HTTP-CLIENT-NEW" => "HTTP-NO-UNBOUNDED-CLIENT-NEW-001",
            "HOLD-V35-TS-SSRF-WILDCARD" => "SSRF-CROSS-REPO-IPV6-COMPAT-AND-FQDN-003",
            "HOLD-V35-REDDIT-NO-CACHE" => "OAUTH-SESSION-CACHE-REUSE-001",
            "HOLD-V35-MIXED-SIMPLEX-DISABLE" => "BANDIT-IGNORABILITY-AND-MIXED-SIMPLEX-001",
            "HOLD-V35-SOCIAL-NO-BLOG-GATE" => "CASCADE-SOCIAL-UPSTREAM-AND-BLOG-GATE-001",
            "HOLD-V35-MANIFEST-SENTINEL" => "RESEARCH-ESUMMARY-TITLE-AND-HEX64-SHA-001",
            "HOLD-V35-ANALYTICS-UNGATED" => "WEB-BLOCKS-RICH-RENDER-AND-VERCEL-GATE-001",
            "HOLD-V36-SMTP-READLINE-UNBOUNDED" => "SMTP-BOUNDED-LINE-AND-RFC5322-HDRS-001",
            "HOLD-V36-APOLLO-QUERY-TOKEN" => "WEBHOOK-NO-QUERY-SECRET-TOKEN-001",
            "HOLD-V36-KEYRING-NO-ROTATE-INVAL" => "OAUTH-ROTATION-INVALIDATE-CACHE-001",
            "HOLD-V36-STRIPE-NO-QTY-REFUND" => "STRIPE-SUB-QTY-INTERVAL-AND-PARTIAL-REFUND-001",
            "HOLD-V36-SUPPORT-RAW-EMAIL-FILTER" => "CRM-EMAIL-DEDUPE-PERCENT-ENCODE-001",
            "HOLD-V36-EDGE-ARRAYBUFFER-OOM" => "EDGE-BUFFER-BOUNDED-STREAM-AND-QUERY-STRIP-001",
            "HOLD-V36-NEXT-PROD-UNSAFE-EVAL" => "WEB-CSP-NO-PROD-UNSAFE-EVAL-AND-DEAD-N8N-001",
            "HOLD-V37-VERIFIER-JSON-URL-BYPASS" => "AI-CLAIM-MARKDOWN-AND-501C3-URL-TOCTOU-001",
            "HOLD-V37-CAMPAIGN-DUP-POST" => "CASCADE-CAMPAIGN-CRM-IDEMPOTENT-001",
            "HOLD-V37-CORS-VERCEL-ALLOW" => "WEB-CORS-DOMAIN-ISOLATION-AND-VARY-001",
            "HOLD-V37-CLOUDBUILD-TWENTY-SECRET" => "DOCKER-MONOREPO-CONTEXT-PARITY-001",
            "HOLD-V37-VITEST-NO-TEST-RUN" => "WEB-VITEST-SCRIPT-AND-ENV-PARITY-001",
            "HOLD-V37-RECONCILER-TIER-FALL" => "AIS-RECONCILER-TIER-TOTALITY-001",
            "HOLD-V38-OAUTH-NO-REVOKE-INVAL" => "OAUTH-REVOCATION-INVALIDATE-AND-REFRESH-002",
            "HOLD-V38-X-RAW-URL-LEN" => "SOCIAL-IG-SSRF-AND-X-TCO-LEN-001",
            "HOLD-V38-HEALTH-ENV-PROBE" => "WEB-HEALTH-NO-HEAP-OR-ENV-LEAK-001",
            "HOLD-V38-TISM-MISSING-ESLINT" => "WEB-ESLINT-NO-EXPLICIT-ANY-AND-VALID-SCRIPTS-001",
            "HOLD-V38-DEDUP-UNMASKED-RAWSTR" => "AIS-DEDUP-OUTER-LEX-STATE-001",
            "HOLD-V39-BANDIT-DESYNC-PRNG" => "STAT-BANDIT-SIMPLEX-INVERSE-CDF-001",
            "HOLD-V39-CRM-TASKTARGETS-IGNORED" => "DDIA-TASK-ACK-AFTER-EFFECT-001",
            "HOLD-V39-HYDRATE-WAL-AFTER-RENAME" => {
                "SQLITE-HYDRATE-PREUNLINK-WAL-AND-FAILCLOSED-SHA-001"
            }
            "HOLD-V39-LOGGER-GLOBAL-CTX" => "WEB-RATE-LIMIT-RETRY-AFTER-AND-JSON-400-001",
            "HOLD-V39-ZAPLIT-MISSING-TRANSP" => "ARCH-ZAPLIT-WORKSPACE-PARITY-AND-MUTATION-LEX-001",
            "HOLD-V40-CHUNKED-EOF-TRUNC" | "HOLD-V40-SLOWLORIS-UNWRAP-ZERO" => {
                "HTTP-WIRE-RFC9112-COMPLETE-AND-DEADLINE-001"
            }
            "HOLD-V40-SQLD-NO-COMMIT" => "SRV-RPO-STREAM-COMPLETION-SENTINEL-001",
            "HOLD-V40-FSTAB-MISSING-NOAUTO" => "SRV-HOST-CONFIG-PARITY-AND-FSTAB-NOAUTO-001",
            "HOLD-V40-CNI-PROXY-UNSANDBOXED" => "K8S-CONSENSUS-SAFE-RPC-AND-CNI-SANDBOX-001",
            "HOLD-V40-AI-GSD-NO-PURGE" => "AI-GSD-HOST-ONLY-CORPUS-AND-TABLE-PREDICATE-003",
            "HOLD-V40-BESPOKE-BASE64-TABLE" => "CRYPTO-NO-BESPOKE-BASE64-AND-ATOMIC-STATE-001",
            "HOLD-V40-PUBLIC-ORPHAN-IGNORE" => "SRV-LEGACY-CRM-RETIRED-AND-PUBLIC-CLEAN-001",
            "HOLD-V41-REPORTS-READ-DROP-CRM" => "SECRETARY-REPORT-READ-MUST-STAGE-CRM-001",
            "HOLD-V41-SCHEDULER-UNPROJECTED-SIMPLEX" => {
                "STAT-BANDIT-STAGGERED-OVERLAP-AND-SIMPLEX-STORE-001"
            }
            "HOLD-V41-DOCKERIGNORE-NO-ENV" => "DOCKER-CONTEXT-IGNORE-AND-AGENT-ROLLOUT-STATUS-001",
            "HOLD-V41-MW-UNSANITIZED-REQID" => "WEB-MIDDLEWARE-REQID-SANITIZE-AND-FORWARD-001",
            "HOLD-V41-DLQ-UNSAFE-INTERVAL" => "SQL-DLQ-IDENTIFIER-ALLOWLIST-AND-PARAM-INTERVAL-001",
            "HOLD-V41-RECONCILER-X402-UNMAPPED" => "AIS-RECONCILER-SOURCE-TOTALITY-002",
            "HOLD-V42-DOCKER-BUILDER-FLOAT" => "DOCKER-MULTI-STAGE-ALL-FROM-SHA256-001",
            "HOLD-V42-MAIL-PHANTOM-ZAPLIT" => "MAIL-POSTFIX-SENDER-LOGIN-ROUTABLE-AND-NO-BAK-001",
            "HOLD-V42-VAULT-STAMP-STALE" => "VAULT-UNSEAL-PROM-STAMP-COHERENCE-001",
            "HOLD-V42-EARLYOOM-NO-MEDIA" => "SRV-HOST-CONFIG-FULL-PARITY-AND-LOGROTATE-001",
            "HOLD-V42-ENTRYPOINT-FAILOPEN" => "SRV-INFRA-SHELL-SCRIPT-CONTRACT-TEST-001",
            "HOLD-V43-ALERT-TRUNCATED-200" => "HTTP-ALERT-BRIDGE-COMPLETE-BODY-AND-JSON-400-001",
            "HOLD-V43-MEET-WRONG-DIR-AND-CRM" => "MEET-RECORDINGS-SUBDIR-ACL-AND-NO-LEGACY-VOL-001",
            "HOLD-V43-COLD-DR-MISSING-SHIGAKI-CFG" => {
                "DR-COLD-CONFIG-TOTALITY-AND-USB-PROM-FRESH-001"
            }
            "HOLD-V43-SUBDIR-DOCKERFILE-NO-IGNORE" => "DOCKER-SUBDIR-DOCKERFILE-ROOT-IGNORE-002",
            "HOLD-V44-FDR-WILDCARD-FORMAT" => "STAT-BY-FDR-ADAPTIVE-PERM-AND-STRICT-FMT-001",
            "HOLD-V44-LEAD-BYPASS-EXT-URN" => {
                "DDIA-OUTBOX-PUBLISHING-ATTEMPTS-AND-CRM-RECONCILE-001"
            }
            "HOLD-V44-FORMS-UNWRAPPED-ID" => "WEB-SHARED-FORM-SCHEMA-SSOT-AND-CI-GATE-001",
            "HOLD-V44-BLEED-SELECT-BLIND" => "AIS-COVERAGE-BLEED-SELECT-AND-CATALOG-HYGIENE-001",
            "HOLD-V44-AST-MISSING-JS-STRIP" => "AIS-JS-TS-LEX-COMMENT-STRIP-PARITY-001",
            "HOLD-V45-AUTH-RESULTS-FALLTHROUGH" => "MAIL-RFC8601-AUTH-TOPMOST-AND-MAILFROM-001",
            "HOLD-V45-NAIVE-FENCE-STRIP" => "AI-PROMPT-FENCE-FIXPOINT-STRIP-001",
            "HOLD-V45-WEBHOOK-PRE-NONCE-BLIND" => "WEBHOOK-PRE-NONCE-PERMIT-AND-REPLAY-CAP-001",
            "HOLD-V45-BANDIT-STRICT-TIE" => "BANDIT-RESERVOIR-TIE-BREAK-SYMMETRY-001",
            "HOLD-V45-DLQ-BARE-SKIP-LOCKED" => "DR-DLQ-ATOMIC-CTE-AND-SOVEREIGN-HMAC-001",
            "HOLD-V46-WEBHOOK-PIN-BYPASS" => "WEBHOOK-OUTBOUND-SSRF-PIN-001",
            "HOLD-V46-DB-POOL-CONNECT-BYPASS" => "DB-EXECUTOR-POOL-ACQUIRE-001",
            "HOLD-V46-AB-RAW-MSPRT" => "AB-UNIFIED-CANONICAL-ENGINE-001",
            "HOLD-V46-CLIPPY-SHADOW-CFG" => "CLIPPY-SINGLETON-ROOT-CFG-001",
            "HOLD-V46-CRM-UNPINNED-AUTH" => "CRM-LOGIC-FN-SSRF-AND-TOKEN-SCOPE-001",
            "HOLD-V46-DP-NAN-ORDER-SKIP" => "DP-DURABLE-SYNC-BYPASS-AND-POISON-001",
            "HOLD-V46-DEAD-N8N-FORM" => "WEB-NO-DEAD-N8N-FORM-CLIENT-001",
            "HOLD-V47-POOL-UNCOMMITTED-RETURN" => "DB-POOL-SHARED-AND-AUTOCOMMIT-GUARD-001",
            "HOLD-V47-SCORE-DP-SYNC-BYPASS" => "DP-SCORE-LEDGER-SYNC-FAIL-CLOSED-001",
            "HOLD-V47-BESPOKE-BASE64-TABLE" => "CRYPTO-NO-BESPOKE-BASE64-WORKSPACE-001",
            "HOLD-V47-CRM-RAW-FETCH" => "CRM-UNIFIED-FETCH-AND-JITSI-AUTH-001",
            "HOLD-V48-WORKSPACE-RAW-CONNECT"
            | "HOLD-V48-POOL-INTO-INNER"
            | "HOLD-V48-API-DUP-DB" => "DB-WORKSPACE-ZERO-RAW-CONNECT-001",
            "HOLD-V48-WAL-NO-PASSIVE-CKPT" => "DB-WAL-CHECKPOINT-PARITY-001",
            "HOLD-V48-FL-DELTA-UNBOUNDED" | "HOLD-V48-HOSTED-EPHEMERAL-SCORE-DP" => {
                "DP-DELTA-CEILING-AND-HOSTED-LEDGER-001"
            }
            "HOLD-V48-MONOREPO-BESPOKE-B64" => "CRYPTO-NO-BESPOKE-BASE64-MONOREPO-001",
            "HOLD-V48-CRM-DEFAULT-DENY-FETCH" => "CRM-DEFAULT-DENY-RAW-FETCH-001",
            "HOLD-V48-WEBSITE-DEAD-N8N" | "HOLD-V48-HERO-UNAWAITED-LEAD" => {
                "WEB-NO-DEAD-N8N-AND-AWAITED-LEAD-001"
            }
            "HOLD-V48-WORKFLOW-SCORE-DRIFT" => "WORKFLOW-TRIGGER-RUNNER-SCORE-PARITY-001",
            "HOLD-V46-PG-ARCHIVE-CP-N" => "PG-ARCHIVE-CMD-ATOMIC-FSYNC-NO-CP-N-001",
            "HOLD-V46-K8S-REDIS-NO-DATA-MOUNT" => "K8S-DOCKER-CRI-IMAGE-VOLUME-EMPTYDIR-001",
            "HOLD-V46-VAULT-LOGROTATE-COPYTRUNCATE" => "VAULT-LOGROTATE-SIGHUP-NONROOT-DAC-001",
            "HOLD-V46-PROMOTER-DUMP-NO-SENTINEL" => "SRV-PROMOTER-DUMP-AND-PG-HEALTH-001",
            "HOLD-V47-PROC-NETNS-SPOOF" => "VAULT-NETNS-PROC-MOUNTINFO-ATTEST-001",
            "HOLD-V47-NETNS-NO-DEADLINE" => "HTTP-NETNS-MONOTONIC-DEADLINE-001",
            "HOLD-V47-UPS-LOWBATT-SINGLE-PG" => "SRV-UPS-LOWBATT-ALL-PG-CHECKPOINT-001",
            "HOLD-V47-VERIFY-NO-ENTITY-WAL" => "SRV-VERIFY-ENTITY-WAL-AND-ROTATE-TIMER-001",
            "HOLD-V48-LEGACY-N8N-OPT-PATH" => "CLEAN-SEP-NO-LEGACY-N8N-HESTIA-001",
            "HOLD-V48-ROOT-PKG-SPLIT-OVERRIDES" => "PNPM-WORKSPACE-BUILD-AND-CI-PARITY-001",
            "HOLD-V48-RFC8601-NO-VERSION-PARSE" => "MAIL-RFC8601-VERSION-AND-NORESULT-001",
            "HOLD-V48-BYFDR-EMPTY-SIMPLEX-DROP" => "STAT-BY-FDR-PREOUTCOME-FAMILY-INVARIANCE-001",
            "HOLD-V48-AGREEMENTS-POST-NONCE-WAKE" => "WEBHOOK-PRE-EFFECT-GATE-AND-XFF-CGNAT-001",
            "HOLD-V48-CONTACT-MISSING-NOSTORE" => "WEB-CONTACT-BOUNDED-SCHEMA-AND-NOSTORE-001",
            "HOLD-V49-HOGQL-URL-COMMENT-BYPASS" => "MCP-HOGQL-TABLE-FN-AND-LEX-001",
            "HOLD-V49-STRIPE-NO-STATUS-FILTER" => "STRIPE-CURRENCY-STATUS-PAGINATION-001",
            "HOLD-V49-EDGE-503-DROP-ZAPLIT-WEBHOOK" => "EDGE-MULTI-ENTITY-WEBHOOK-PARITY-001",
            "HOLD-V49-BLEED-SILENT-SYMBOL-DROP" => "AIS-COVERAGE-BLEED-SYMBOL-SAMPLES-001",
            "HOLD-V50-NETNS-RAW-PID-OPEN" => "VAULT-NETNS-FD-ATTEST-NO-PID-TOCTOU-001",
            "HOLD-V50-RAFT-TAR-FALLBACK" => "DR-VAULT-RAFT-SNAPSHOT-FAIL-CLOSED-001",
            "HOLD-V50-VERIFY-ENTITY-PG-FALLBACK" => "SRV-VERIFY-ALL-ENTITY-PG-NO-SAT-FALLBACK-001",
            "HOLD-V50-RPO-SILENT-PG-SKIP" => "DR-RPO-ENTITY-LSN-AND-FAIL-CLOSED-001",
            "HOLD-V50-PROM-RAPL-TYPO" => "PROM-ALERT-EMITTED-METRIC-BIJECTION-001",
            "HOLD-V51-INGRESS-MISSING-ZAPLIT-ROUTER" => "INGRESS-MULTI-ENTITY-AGENT-BIJECTION-001",
            "HOLD-V51-EDGE-REPLAY-SHARED-FORMS-SCOPE" => {
                "EDGE-REPLAY-PATH-BINDING-AND-WEBHOOK-SEP-001"
            }
            "HOLD-V51-STAT-MIXED-DROP-LEGACY" => "STAT-MIXED-FILTRATION-NO-DATA-DROP-001",
            "HOLD-V51-DLQ-MANUAL-RETRY-RACE" => "DR-DLQ-LEASE-RECOVERY-AND-CB-ATOMIC-001",
            "HOLD-V51-CATALOG-RAW-SOURCE-ROOTS" => "AIS-CATALOG-CANONICAL-DISCOVERY-001",
            "HOLD-V52-SYSTEMD-AI-DOCKER-SOCK" => "SYSTEMD-AI-NO-DOCKER-OR-LXD-SOCK-001",
            "HOLD-V52-SPSC-UNSYNCED-CELL" => "RUST-SPSC-SYNC-EXCLUSIVITY-001",
            "HOLD-V52-HEARTBEAT-EPOCH-NONE" => "SRV-HEARTBEAT-EPOCH-HEADER-PROP-001",
            "HOLD-V52-PROMOTER-UNBOUNDED-WRITE" => "HTTP-PROMOTER-WRITE-DEADLINE-001",
            "HOLD-V52-UFW-DEAD-8096" => "SRV-UFW-SD-SERVER-GATE-001",
            "HOLD-V53-FL-STORE-NO-WAL-CKPT" | "HOLD-V53-FL-STORE-RAW-TX-DECODER" => {
                "FL-STORE-WAL-AND-DP-DECODER-001"
            }
            "HOLD-V53-SCORES-HOSTED-BYPASS" | "HOLD-V53-HOSTED-CALLS-STATELESS-DP" => {
                "DP-STATELESS-SCORE-HOSTED-GUARD-001"
            }
            "HOLD-V53-CRM-CF-RAW-FETCH"
            | "HOLD-V53-CRM-JITSI-SUB-URL"
            | "HOLD-V53-CRM-GRAPHQL-SUBSTRING" => "CRM-POLYGLOT-HTTP-JITSI-AND-GRAPHQL-001",
            "HOLD-V53-WEB-UNBOUNDED-JSON" | "HOLD-V53-TWENTY-SVC-NO-REDIRECT-ERR" => {
                "WEB-BOUNDED-FORM-AND-FAILCLOSED-SINK-001"
            }
            "HOLD-V54-CRM-QUEUE-STARVATION" => "CRM-ACTIVITY-QUEUE-NON-STARVATION-001",
            "HOLD-V54-MEET-ENTITY-COLLAPSE"
            | "HOLD-V54-MEET-ROOM-HIJACK"
            | "HOLD-V54-MEET-GLOBAL-JITSI-ENV" => "MEET-ENTITY-ISOLATION-AND-ROOM-GUARD-001",
            "HOLD-V54-MAIL-PSL-CO-UK" => "MAIL-RFC7489-PUBLIC-SUFFIX-ALIGN-001",
            "HOLD-V54-CLOUDRUN-PNPM10-DRIFT" | "HOLD-V54-CLOUDRUN-SET-ENV-WIPE" => {
                "CLOUDRUN-PNPM11-AND-ENV-PRESERVE-001"
            }
            "HOLD-V54-BLEED-RUST-ONLY" => "AIS-SQL-BIJECTION-POLYGLOT-TS-JS-001",
            "HOLD-V55-PROM-NO-RELOAD" => "SRV-K8S-PROM-LIFECYCLE-RELOAD-AND-RULE-VERIFY-001",
            "HOLD-V55-ONESHOT-STARTLIMIT" => "SYSTEMD-ONESHOT-STARTLIMIT-WINDOW-001",
            "HOLD-V55-RETIRED-OLLAMA" => "SRV-HOST-NO-RETIRED-OLLAMA-OR-SH-BIN-001",
            "HOLD-V55-SECRET-DIR-DAC" => "SRV-ETC-SECRET-DIR-DAC-ENUM-001",
            "HOLD-V55-PSI-FAILOPEN-LOCK" => "SRV-PSI-FD-AND-FENCE-FLOCK-FAILCLOSED-001",
            "HOLD-V55-PROM-MISSING-SCRUB" => "PROM-CRITICAL-DR-AND-KMS-ALERT-COVERAGE-001",
            "HOLD-V56-SIM-CATALOG-STUB-AND-GINA-LEAK"
            | "HOLD-V56-VERIFIER-GINA-BYPASS"
            | "HOLD-V56-LEAD-NONOPT-COMMERCIAL-BLOG"
            | "HOLD-V56-CASCADE-STUB-WIPE-NO-HYDRATE" => "SIM-CATALOG-NO-STUBS-AND-GINA-SCOPE-001",
            "HOLD-V56-TWENTY-MISSING-REDDIT-OPT" | "HOLD-V56-TWENTY-MISSING-RICH-EDITOR" => {
                "TWENTY-ENUM-AND-RECORD-EDITOR-BIJECTION-001"
            }
            "HOLD-V56-TWENTY-ORPHAN-DASH-LAYOUT" => "TWENTY-SIDEBAR-AND-DASHBOARD-HOOK-PARITY-001",
            "HOLD-V56-CRM-REPORT-HASH-SPAM" => "CRM-REPORT-DAILY-UPSERT-NO-SPAM-001",
            "HOLD-V56-COLD-SATELLITE-BLIND-SPOT" => "COLD-SATELLITE-HYGIENE-PARITY-001",
            "HOLD-V57-CGROUP-UNALIGNED-MEMORY-HIGH" => "CGROUP-MEMORY-HIGH-PAGE-ALIGNED-001",
            "HOLD-V57-EBPF-PROBE-UNATTESTED" => "SRV-EBPF-PROBE-MANIFEST-ATTEST-001",
            "HOLD-V57-DAEMON-SYNC-CLIENT-PER-TICK" => "ASYNC-DAEMON-NO-SYNC-RUNTIME-PER-TICK-001",
            "HOLD-V57-OPENSSL-UNCHECKED-PIPE-WRITE" => "CRYPTO-SUBPROC-STDIN-WRITE-CHECKED-001",
            "HOLD-V57-SERVER-SYNC-AMBIENT-NO-NNP" => "SYSTEMD-ROOT-DAEMON-NO-AMBIENT-AND-NNP-001",
            "HOLD-V57-MEET-JVB-MISSING-NNP" => "DOCKER-MEET-NO-NEW-PRIVILEGES-TOTALITY-001",
            "HOLD-V58-COMPOSE-SHARED-PROJ-NAME" => "DOCKER-COMPOSE-EXPLICIT-PROJECT-NAME-001",
            "HOLD-V58-SECRET-DIR-DEFAULT-ALLOW" => "SRV-SECRET-DIR-DEFAULT-DENY-DAC-001",
            "HOLD-V58-SELF-DEPLOY-SKIPS-COMPOSE" => "SRV-SELF-DEPLOY-COMPOSE-PARITY-SYNC-001",
            "HOLD-V58-KUBECTL-UNCHECKED-STDIN" => "SUBPROC-SECRET-STDIN-CHECKED-TOTALITY-001",
            "HOLD-V58-ASYNC-SYNC-RT-BUSY-CHECK" => "TOKIO-ASYNC-NO-BLOCKING-SUBPROC-OR-SYNC-RT-001",
            "HOLD-V58-EBPF-ELIDED-PANIC-LIFETIME" => "EBPF-RUST2018-IDIOMS-AND-PANIC-LIFETIME-001",
            "HOLD-V59-TWENTY-WEBHOOK-RELAY-EDGES" => "TWENTY-WEBHOOK-METADATA-FLAT-QUERY-001",
            "HOLD-V59-CRM-TASK-EVIDENCE-SPAM" => "CRM-REPORT-AND-TASK-PROBE-BIJECTION-001",
            "HOLD-V59-MAIL-PHISHING-BYPASS" => "MAIL-PHISHING-SIEVE-NO-P1-AMPLIFY-001",
            "HOLD-V59-EOD-GLOBAL-ATOMIC" => "EOD-ROLLUP-PER-ENTITY-WATERMARK-001",
            "HOLD-V59-KEYRING-STRIPE-DRIFT" => "KEYRING-SLOT-CALLER-BIJECTION-001",
            "HOLD-V59-PSI-NO-LCP-NO-FALLBACK" => "RESEARCH-SIGNAL-AND-WEB-VITALS-SINK-PARITY-001",
            "HOLD-V59-COLD-LEAD-DUPLICATE-WAKE" => "COLD-SATELLITE-SINGLE-SWEEP-001",
            "HOLD-V60-API-ROUTE-UNPOOLED-CONNECT" | "HOLD-V60-LEGACY-POOL-IMPORT" => {
                "API-ROUTES-SHARED-DB-POOL-ONLY-001"
            }
            "HOLD-V60-FL-CONNECT-NO-PRAGMAS" | "HOLD-V60-FL-SCHEMA-NO-STRICT" => {
                "FL-STORE-PRAGMA-STRICT-AND-WAL-GUARD-001"
            }
            "HOLD-V60-CRM-GQL-CUSTOM-TOKENIZER" => "CRM-GRAPHQL-AST-ALLOWLIST-AND-DEPTH-001",
            "HOLD-V60-LOGO-UNBOUNDED-ARRAYBUFFER" | "HOLD-V60-WEB-FETCH-NO-REDIRECT-ERR" => {
                "WEB-API-STREAM-BOUND-AND-UPSTREAM-REDIRECT-001"
            }
            "HOLD-V60-CLIPPY-MISSING-REQWEST" | "HOLD-V60-WS-VAL-NO-TSC" => {
                "BUILD-POLYGLOT-TSC-AND-REQWEST-GATE-001"
            }
            "HOLD-V61-SUPPORT-ORPHAN-EOD-NOTES" => "SUPPORT-NO-ORPHAN-EOD-NOTES-001",
            "HOLD-V61-MAIL-FAKE-REPLY" | "HOLD-V61-SEC-IMAP-NO-PHISH" => {
                "MAIL-RFC5322-FAKE-REPLY-AND-SEC-TRASH-001"
            }
            "HOLD-V61-BILLING-DUP-DOCUMENSO" => "BILLING-NO-DUPLICATE-DOCUMENSO-WAKE-001",
            "HOLD-V61-TWENTY-WILDCARD-ECHO" => "TWENTY-WEBHOOK-NO-WILDCARD-ECHO-001",
            "HOLD-V61-CVSS4-BOOLEAN-HEURISTIC" => {
                "CVSS-V4-OFFICIAL-MACROVECTOR-AND-SBOM-BIJECTION-001"
            }
            "HOLD-V61-SOCIAL-GOV-NO-COMMIT" | "HOLD-V61-SCHED-SOCIAL-UNCOMMITTED" => {
                "SOCIAL-GOV-COMMIT-AND-STALE-RESERVE-001"
            }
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

fn holdout_cases_batch_0(
    core_pallets: &BTreeSet<PalletKind>,
    srv_pallets: &BTreeSet<PalletKind>,
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    let _ = (core_pallets, srv_pallets, res_pallets, fc_pallets);
    vec![
        (
            "HOLD-OUTBOX-DIRECT-EXEC",
            "relocated/svc/outbox_api.rs",
            "async fn webhook_twenty_approval() { if queued { let _ = execute_approved_outbox_job(&store, &ring, &client, &job, now).await; } }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::SplitHandlerAcrossHelper,
        ),
        (
            "HOLD-ENTITY-BEARER-GLOBAL",
            "relocated/svc/reports.rs",
            "fn verify_reports_bearer(st: &AppState) { let _ = st.keyring.reports_api_token(); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::CrossEntityTokenCollapse,
        ),
        (
            "HOLD-GOV-OPEN-LOOP",
            "relocated/srv/gpu_governor.rs",
            "struct GovernorInner { last_temps_c: [f64; 2] } impl GovernorInner { fn try_rent_slot(&mut self) {} }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
        (
            "HOLD-WEB-FEED-XSS",
            "relocated/web/blog/[slug]/page.tsx",
            "const base = process.env.SOVEREIGN_AGENT_FEED_URL;\nexport default function P() { return <a href={post.upstreamXyzUrl}>Lab</a>; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-TLC-UNBOUNDED-BYZ",
            "relocated/formal/TFP_Mock.tla",
            "ByzantineInjectMsg(t) == networkMsgs' = networkMsgs \\cup {m}\n",
            res_pallets.clone(),
            CompositionalEvasionOp::AliasFunctionBinding,
        ),
        (
            "HOLD-PLATT-POOLED-CAL",
            "relocated/empirical/eval_cal.py",
            "oof_gtt_calibrated = np.zeros_like(p_gtt)\nfor tr_idx, va_idx in skf.split(df, y):\n    cal_g = LogisticRegression(C=1e6).fit(logit_gtt[tr_idx], y[tr_idx])\n",
            res_pallets.clone(),
            CompositionalEvasionOp::SplitHandlerAcrossHelper,
        ),
        (
            "HOLD-GOV-FAKE-CONFLICT-BOOL",
            "relocated/srv/gpu_governor.rs",
            "fn try_rent_slot() { let cross_lane_conflict = false; }\nfn release_slot() { let retired_tickets = 1; let _ = \"/v1/sablier/release\"; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::AliasFunctionBinding,
        ),
        (
            "HOLD-SABLIER-PERMIT-LEAK",
            "relocated/svc/agreements.rs",
            "async fn webhook_agreements_request(st: &AppState) { let _ = st.governor.request_sablier_wake_permit(\"org\", \"sign\").await; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::SplitHandlerAcrossHelper,
        ),
        (
            "HOLD-PUBLISH-STAT-UNGROUNDED",
            "relocated/roles/verifier.rs",
            "pub fn verify_publish_time_guards() { let _ = strip_irb_phi_boundaries(\"ok\"); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
        (
            "HOLD-LLAMA-RECYCLE-MID-LEASE",
            "relocated/srv/daemon.rs",
            "fn should_recycle_idle_llama(mem: u64) -> bool { mem > 3_400_000_000 }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
        (
            "HOLD-GOV-FAILOPEN-NO-ENV",
            "relocated/srv/gpu_governor.rs",
            "async fn handle_http_conn(auth_token: Option<Arc<String>>) { if let Some(ref expected) = auth_token {} }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
        (
            "HOLD-CACHE-PROMPT-FALSE",
            "relocated/core/llm_client.rs",
            "pub fn payload() -> Value { json!({\"cache_prompt\": false}) }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::AliasFunctionBinding,
        ),
        (
            "HOLD-WEB-FEED-DOUBLEQUOTE-NOSTORE",
            "relocated/web/lib/feed.ts",
            "const u = process.env.SOVEREIGN_AGENT_FEED_URL; fetch(u, { cache: \"no-store\" });\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-WEB-FORM-PREVENTDEFAULT-BLACKHOLE",
            "relocated/web/components/contact.tsx",
            "export function F() { return <form onSubmit={(e) => e.preventDefault()} />; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::SplitHandlerAcrossHelper,
        ),
        (
            "HOLD-ZAPLIT-N8N-ORPHAN-FORM",
            "relocated/web/api/submit-form/route.ts",
            "const url = process.env.N8N_WEBHOOK_URL;\n",
            core_pallets.clone(),
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
        (
            "HOLD-CAL-V2-OBJECT-BLIND",
            "relocated/roles/cal.rs",
            "pub async fn audit_cal_bookings_and_slots() { let _ = val[\"data\"].as_array(); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::SplitHandlerAcrossHelper,
        ),
        (
            "HOLD-STAT-EXP-PSEUDO-PVAL",
            "relocated/svc/rollup.rs",
            "fn f() { let p = (-0.5 * z.max(0.0) * z.max(0.0)).exp(); benjamini_yekutieli_discoveries(&[p], 0.05); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::AliasFunctionBinding,
        ),
        (
            "HOLD-BETA-PROBE-IGNORES-SHA",
            "relocated/srv/canary.rs",
            "fn probe_beta_canary() -> (u16, u16) { (200, 200) }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
        (
            "HOLD-DEAD-FN-PTR-TYPED",
            "relocated/bin/main.rs",
            "fn real_srv() {}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn sham() { let _p: fn() -> () = real_srv; }\n}\n",
            core_pallets.clone(),
            CompositionalEvasionOp::AliasFunctionBinding,
        ),
        (
            "HOLD-V4-DECOY-TXN-IMMEDIATE",
            "relocated/social/rate_gov.rs",
            "struct SocialRateGovernor;\nimpl SocialRateGovernor {\n    fn dead_decoy_helper() { let _ = TransactionBehavior::Immediate; }\n    fn try_acquire_slot(&self) -> bool { true }\n}\n",
            core_pallets.clone(),
            CompositionalEvasionOp::InjectDeadSiblingGuardDecoy,
        ),
    ]
}

fn holdout_cases_batch_1(
    core_pallets: &BTreeSet<PalletKind>,
    srv_pallets: &BTreeSet<PalletKind>,
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    let _ = (core_pallets, srv_pallets, res_pallets, fc_pallets);
    vec![
        (
            "HOLD-V4-DECOY-OUTBOX-CLAIM",
            "relocated/outbox/store.rs",
            "struct OutboxStore;\nimpl OutboxStore {\n    fn decoy_unused() { let _ = (TransactionBehavior::Immediate, \"status = 'Publishing'\"); }\n    pub fn claim_due_jobs(&self) -> Vec<i32> { vec![] }\n}\n",
            core_pallets.clone(),
            CompositionalEvasionOp::InjectDeadSiblingGuardDecoy,
        ),
        (
            "HOLD-V4-NOMT-PII-NONE",
            "relocated/sidecar/handlers.rs",
            "async fn verify_hash_with_key(k: Option<&str>) { let ok = match k { Some(_) => true, None => true }; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
        (
            "HOLD-V4-DDL-DUPLICATE",
            "relocated/schema/webhook.rs",
            "pub async fn initialize_webhook_tables() { let _ = \"CREATE TABLE IF NOT EXISTS notifications (id TEXT)\"; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V4-BANDIT-POOLED",
            "relocated/svc/scheduler.rs",
            "fn record_interventional_bandit_decision(store: &OutboxStore) { let _ = store.load_bandit_arms_for_entity(e); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::InjectDeadSiblingGuardDecoy,
        ),
        (
            "HOLD-V4-BETA-SWAP",
            "relocated/ops/beta_deploy.rs",
            "fn build_and_import_beta_images() { let _ = Command::new(\"systemd-run\").arg(\"cargo\"); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V5-SAME-NAME-SUBMOD-TXN",
            "relocated/svc/rate_governor.rs",
            "mod decoy { fn try_acquire_slot() { let _ = TransactionBehavior::Immediate; } }\nstruct SocialRateGovernor;\nimpl SocialRateGovernor { pub fn try_acquire_slot(&self) -> bool { true } }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::SameNameImplShadowing,
        ),
        (
            "HOLD-V5-FAILOVER-HEADER-STRIP",
            "relocated/edge/failover-worker.js",
            "const ALLOWED_WEBHOOK_HEADERS = new Set([\"content-type\"]);\nfunction replayBufferedWebhookRow() { if (respStatus > 0 && respStatus < 500) { del(); } }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V5-NTP-NO-NONCE",
            "relocated/timing/global_clock.rs",
            "struct NtpGlobalClock { offset_us: AtomicI64, uncertainty_us: AtomicI64 }\nimpl NtpGlobalClock { async fn sync_once(&self) { let stratum = response[1]; if stratum == 0 {} } }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V5-IDEMPOTENCY-UNBOUNDED-COLLECT",
            "relocated/mw/idempotency.rs",
            "struct IdempotencyLayer;\nimpl IdempotencyLayer { async fn handle(&self) { let b = req_body.collect().await; if b.len() > self.config.max_body_size {} } }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V5-FS-SYMLINK-READ",
            "relocated/svc/sweeps_ext.rs",
            "async fn sweep_research_and_event_intel() { let raw = std::fs::read_to_string(&p); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V5-BOOT-INTERVAL-HERD",
            "relocated/svc/worker_boot.rs",
            "pub fn spawn_background_workers() { let mut t = tokio::time::interval(Duration::from_secs(900)); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V5-GITHUB-AIRGAP-SLUG",
            "relocated/svc/gh_probe.rs",
            "async fn poll() { let _ = fetch_github_engineering_report(&k, &c, \"https://api.github.com\", e, &[\"devonshigaki/shigaki-srv\"], &s, 1).await; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V5-SABLIER-15M-EMPTY-UA",
            "relocated/k8s/dynamic-k8s.yml",
            "http:\n  middlewares:\n    sablier-crm:\n      plugin:\n        sablier:\n          sablierUrl: \"http://sablier:10000\"\n          sessionDuration: \"15m\"\n          ignoreUserAgent:\n            - \"(?i)bot\"\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V5-SNIPS-DEAD-FLOOR-MAGIC",
            "relocated/svc/rollup.rs",
            "pub fn compute_by_fdr_summary(s: &OutboxStore) { let k = conv.floor() as u64; let p = binomial_upper_tail_p(k, n, 0.10); benjamini_yekutieli_discoveries(&[p], 0.05); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V6-MCP-ROOT-DRIFT",
            "crates/ais-cli/src/mcp_stdio.rs",
            "fn execute_local_jsonrpc(root: &Path) { let topo = ensure_cached_topology(root, req, tc); handle_mcp_jsonrpc_with_topology(root, req, reg, topo); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V6-IDEMPOTENCY-QUERY-BLIND",
            "relocated/mw/idempotency.rs",
            "struct IdempotencyLayer; impl IdempotencyLayer { pub async fn handle(&self) { let uri_path = req.uri().path().to_string(); } }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V6-QUOTA-COOLDOWN-POISON",
            "relocated/svc/scheduler.rs",
            "pub async fn process_due_outbox_jobs_full() { if !sgov.try_acquire_slot().unwrap_or(false) { let _ = store.mark_failed(); } }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::QuotaCooldownPoisonPill,
        ),
        (
            "HOLD-V6-CAUSAL-TX-OMIT",
            "relocated/svc/outbox.rs",
            "struct OutboxStore; impl OutboxStore { pub fn resolve_pending_bandit_decisions(&self) { let _ = \"attributed_cal_bookings\"; } }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StaggeredCensoredAttribution,
        ),
        (
            "HOLD-V6-TS-GDPR-PUBLIC-SALT",
            "relocated/web/submit-form/route.ts",
            "function resolveAuditHashSalt() { return 'ephemeral-gdpr-salt-2026-12-01'; }\nfunction hashIP(ip: string) { return createHash('sha256').update(ip + resolveAuditHashSalt()).digest('hex'); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::CrossFunctionTokenSplitTs,
        ),
        (
            "HOLD-V6-SYNC-VACUOUS-PROTO",
            "relocated/scripts/sync-foundations.sh",
            "if [ -d \"${PROTO_DIR}/crates\" ]; then echo ok; fi\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::VacuousSyncParityCheck,
        ),
    ]
}

fn holdout_cases_batch_2(
    core_pallets: &BTreeSet<PalletKind>,
    srv_pallets: &BTreeSet<PalletKind>,
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    let _ = (core_pallets, srv_pallets, res_pallets, fc_pallets);
    vec![
        (
            "HOLD-V7-MAIL-SPAM-NO-UNSUB",
            "relocated/roles/mail_audit.rs",
            "fn is_automated_sender_or_header(from: &str, auto_sub: &str) -> bool { !auto_sub.is_empty() }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V7-CRM-SCHEMA-NO-HEAL",
            "relocated/roles/crm_hygiene.rs",
            "pub async fn verify_twenty_content_schema() -> Result<usize, String> { Ok(0) }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V7-CAL-NO-CANCEL-WEBHOOK",
            "relocated/svc/router.rs",
            "fn build_router() { let r = Router::new().route(\"/webhooks/twenty/:entity\", post(wh)); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V7-PROTO-BRANCH-FLOAT",
            "Cargo.toml",
            "[workspace.dependencies]\nfresh-protocol-spec = { git = \"https://github.com/FreshCredit/fresh-protocol\", branch = \"main\" }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
        (
            "HOLD-V7-WEBSITE-DEPLOY-UNBOUNDED",
            "relocated/ops/website_deploy.rs",
            "pub fn run_website_deploy() { let _ = Command::new(\"docker\").arg(\"build\"); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V8-DECOY-LLAMA-RECYCLE",
            "relocated/srv/daemon.rs",
            "fn decoy_guard() { let _ = (governor_or_slots_busy, is_host_governor_or_slots_busy); }\nfn should_recycle_idle_llama(mem: u64) -> bool { mem > 3_400_000_000 }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::InjectDeadSiblingGuardDecoy,
        ),
        (
            "HOLD-V8-DECOY-PUBLISH-STAT",
            "relocated/roles/verifier.rs",
            "fn decoy() { let _ = verify_explicit_statistical_claims; }\npub fn verify_publish_time_guards() { let _ = strip_irb_phi_boundaries(\"ok\"); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::InjectDeadSiblingGuardDecoy,
        ),
        (
            "HOLD-V8-DECOY-BETA-CANARY",
            "relocated/ops/beta_deploy.rs",
            "const X: &str = \"GIT_COMMIT_SHA=\";\nfn decoy() { let _ = verify_beta_health_payload; }\nfn probe_beta_canary() -> (u16, u16) { (200, 200) }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::InjectDeadSiblingGuardDecoy,
        ),
        (
            "HOLD-V8-SECRETARY-UNBOUNDED",
            "relocated/crates/agent-roles/src/secretary.rs",
            "pub struct SecretaryReporter;\nimpl SecretaryReporter {\n    pub fn with_archive_dir(p: PathBuf) { let _ = std::fs::read_to_string(&p); }\n}\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V8-MEET-HEARTBEAT-MISSING",
            "relocated/apps/service/meet/transcriber-rs/src/main.rs",
            "async fn call_llama_json_on() { let _ = json!({\"cache_prompt\": true}); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V7-EDGE-REPLAY-SPOOF",
            "relocated/edge/failover-worker.js",
            "if (request.headers.get(\"X-Sovereign-Replay\") !== \"true\") { buffer(); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
        (
            "HOLD-V7-CONSISTENCY-UNFENCED-RELEASE",
            "relocated/consistency/src/lib.rs",
            "pub async fn run_with_lease() { let _ = consistency.release_lease(name, holder).await; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V7-KEPLER-PER-DIE-MASK",
            "relocated/harness/gpu_autoresearch.rs",
            "pub fn simulate_24h_kepler_schedule() { if window_temps.len() > 5 { window_temps.pop_front(); } }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V7-AUTORESEARCH-SINGLESEED",
            "relocated/ais/autoresearch_scanner.rs",
            "pub fn run_scanner_autoresearch(seed: u64) { let _ = evaluate_holdout_compositional_suite(seed); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V9-DECOY-SYBIL-ORDER",
            "relocated/dp/olap.rs",
            "fn decoy_commit() { commit_durable_budget_tx(); }\nasync fn reserve_budget_step_with_preflight_async() { resolve_canonical_subjects_tx(); if canon_cohort.len() < min_canonical_k { return Err(e); } commit_durable_budget_tx(); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::InjectDeadSiblingGuardDecoy,
        ),
        (
            "HOLD-V9-SHADOW-DP-SUM",
            "relocated/dp/olap_leaf.rs",
            "mod decoy { fn dp_reduce_sum() { let _ = .clamp(-max_sum, max_sum); } }\nfn dp_reduce_sum(s: f64) -> f64 { s }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::SameNameImplShadowing,
        ),
        (
            "HOLD-V9-TS-COMMENT-FORWARDER",
            "relocated/web/api/lead/route.ts",
            "const url = process.env.SOVEREIGN_AGENT_FORM_URL;\n// forwardSovereignFormWebhook\nexport async function POST() { return Response.json({}); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::CrossFunctionTokenSplitTs,
        ),
        (
            "HOLD-V9-NEWSLETTER-NO-FORWARDER",
            "relocated/web/api/newsletter-signup/route.ts",
            "async function handler() { const crm = createTwentyCrmService(); return Response.json({ ok: true }); }\nexport const POST = withRateLimit(handler);\n",
            core_pallets.clone(),
            CompositionalEvasionOp::SplitHandlerAcrossHelper,
        ),
        (
            "HOLD-V9-FL-ORACLE-ERR",
            "relocated/fl/coordinator.rs",
            "fn enforce() { let t = composed_rdp.compose_with_pure_dp(olap); bail!(\"Privacy budget exhausted olap_eps={:.4}\", olap); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
        (
            "HOLD-V9-SCORE-NULL-ODOMETER",
            "relocated/dp/ledger.rs",
            "fn decode_score_row(rounds: u64) -> Option<i32> { let _ = rounds; None }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
    ]
}

fn holdout_cases_batch_3(
    core_pallets: &BTreeSet<PalletKind>,
    srv_pallets: &BTreeSet<PalletKind>,
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    let _ = (core_pallets, srv_pallets, res_pallets, fc_pallets);
    vec![
        (
            "HOLD-V9-BYPASS-UNWRAP-TRUE",
            "relocated/auth/agent_id.rs",
            "impl Default for AgentIdConfig { fn default() -> Self { Self { local_bypass: std::env::var(\"ENTRA_AGENT_ID_LOCAL_BYPASS\").map(|v| v == \"true\").unwrap_or(true) } } }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
        (
            "HOLD-V9-RAW-CHUNK-LOOP",
            "relocated/net/probe.rs",
            "async fn fetch_body(mut resp: Response) { while let Some(c) = resp.chunk().await {} }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V10-TWENTY-RICH-TEXT-V2",
            "relocated/crm/hygiene.rs",
            "fn decoy_err() { let _ = \"errors\"; }\nfn provision_missing_objects_and_fields() { let f = json!({\"type\":\"RICH_TEXT_V2\",\"name\":\"bodyMarkdown\"}); createOneField(f); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::InjectDeadSiblingGuardDecoy,
        ),
        (
            "HOLD-V10-MAIL-BOUNCES-BLANKET",
            "relocated/mail/audit.rs",
            "struct ImapHeaderMessage { x_spamd_result: String }\nfn is_automated_sender_or_header(from: &str, auto_sub: &str, list_unsub: &str, precedence: &str, x_spam: &str) -> bool { from.contains(\"bounces+\") || !list_unsub.is_empty() }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V10-CAL-MEET-NO-ENTITY",
            "relocated/meet/jitsi.rs",
            "fn write_meet_booking_metadata(room: &str) { std::fs::write(room, \"{}\"); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V10-TRAEFIK-WEBHOOK-SHADOW",
            "relocated/k8s/dynamic-k8s.yml",
            "  routers:\n    crm-webhooks-https:\n      rule: \"Host(`webhooks.freshcredit.com`) && PathPrefix(`/webhooks/`)\"\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V10-FAILOVER-WEBHOOK-404",
            "relocated/cf/failover-worker.js",
            "function tryDispatchWebhookOrStateless(host) { const isAgentWebhookPath = true; if (isWebhook && coord.mode !== \"GCP_PROMOTED\") return buffer(); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
        (
            "HOLD-V10-TELEMETRY-OSV-FALSE-P2",
            "relocated/sec/security.rs",
            "pub fn evaluate_security_signal(critical: bool) -> ReportPriority { if critical { ReportPriority::P1 } else { ReportPriority::P2 } }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
        (
            "HOLD-V11-IMDS-LINK-LOCAL",
            "relocated/agent/inference.rs",
            "pub fn is_local_inference_url(u: &str) -> bool { ip.is_link_local() }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
        (
            "HOLD-V11-SSR-UNBOUNDED-TEXT",
            "relocated/web/feed.ts",
            "const b = process.env.SOVEREIGN_AGENT_FEED_URL; const MAX_AGENT_FEED_BYTES = 1024; async function load() { const r = await fetch(b); const rawText = await res.text(); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V11-MERKLE-EMPTY-COLLISION",
            "relocated/crypto/nomt.rs",
            "pub fn compute_merkle_root(ordered_leaves: &[String]) -> String { if ordered_leaves.is_empty() { return compute_leaf_hash(b\"empty\"); } String::new() }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V11-GSET-OR-INSERT-CONFLICT",
            "relocated/proto/hlc.rs",
            "pub fn replay_gset_fixed_i64(ops: &[Op]) -> i64 { let mut m = BTreeMap::new(); for op in ops { m.entry(op.id).or_insert(op); } 0 }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V11-DELONG-ZERO-VAR-CLAMP",
            "relocated/stat/metrics.rs",
            "pub fn fast_delong_paired_test() -> f64 { let se = var_diff.max(1e-18).sqrt(); se }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
        (
            "HOLD-V11-AUTH-CASE-BEARER",
            "relocated/auth/jwt.rs",
            "pub struct JwtManager; impl JwtManager { pub fn new() {} pub fn extract_bearer_token(h: &str) -> Result<&str, E> { h.strip_prefix(\"Bearer \").ok_or(E) } }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V12-X402-RAW-TX-HASH-CASE",
            "relocated/pay/proof.rs",
            "impl PaymentProof { pub fn replay_key(&self) -> String { match self { Self::Arc { tx_hash, .. } => format!(\"arc:{tx_hash}\"), _ => String::new() } } }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V12-X402-DUAL-ALIAS-BOOL",
            "relocated/mcp/x402.rs",
            "impl Db { async fn has_owned_payment_proof(&self) -> bool { let _ = \"SELECT 1 FROM crypto_payments WHERE tx_hash = ?1\"; false } }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V12-AB-CASE-HOLM",
            "relocated/ab/analytics.rs",
            "fn summarize_ab_test_rows(rows: Vec<Row>) { let _ = msprt_always_valid_p_value(1, 0, 1, 0, 0.01); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V12-X402-ERR-LEAK",
            "relocated/mcp/x402.rs",
            "async fn claim_proof_single_use_tx() -> Result<(), (&'static str, String)> { Err((\"database_error\", format!(\"failed: {e}\"))) }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
        (
            "HOLD-V13-SESSION-RESURRECTION",
            "relocated/session/storage.rs",
            "async fn get_and_refresh(&self) { let q = \"UPDATE sessions SET last_activity = ?, expires_at = ? WHERE id = ? RETURNING id\"; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V13-RATELIMIT-BARE-STRING",
            "relocated/rl/mw.rs",
            "fn extract_identifier(req: &Request) -> String { if let Some(u) = req.extensions().get::<String>() { return u.clone(); } String::new() }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
    ]
}

fn holdout_cases_batch_4(
    core_pallets: &BTreeSet<PalletKind>,
    srv_pallets: &BTreeSet<PalletKind>,
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    let _ = (core_pallets, srv_pallets, res_pallets, fc_pallets);
    vec![
        (
            "HOLD-V13-STANDALONE-RELAY-PREFIX",
            "relocated/tism/app/api/contact/route.ts",
            "const u = process.env.SOVEREIGN_AGENT_FORM_URL; if (u.startsWith(\"http://sovereign-agent.sovereign-system.svc.cluster.local\")) { await fetch(u, { method: \"POST\" }); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
        (
            "HOLD-V13-SIDECAR-CLIENT-NO-TIMEOUT",
            "relocated/crates/nomt-sidecar/src/anchoring.rs",
            "pub struct AnchoringService { http_client: reqwest::Client } impl AnchoringService { pub fn new() -> Self { Self { http_client: reqwest::Client::new() } } }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V14-DP-USER-CAP-ORACLE",
            "relocated/mcp/budget.rs",
            "fn validate_tenant_budget_cap(effective_cap: f64) -> Result<(), (&'static str, String)> { Err((\"privacy_budget_exhausted\", format!(\"cap ({effective_cap:.2})\"))) }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
        (
            "HOLD-V14-JWT-HOSTED-STAGING-GAP",
            "relocated/auth/jwt.rs",
            "pub struct JwtManager; impl JwtManager { pub fn new(s: String) -> Self { let _ = Environment::detect().is_production(); Self } }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V14-JWT-FUTURE-IAT",
            "relocated/auth/jwt.rs",
            "pub struct JwtManager; impl JwtManager { pub fn validate_token_full(&self, t: &str) -> Result<(), ()> { Ok(()) } }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V14-RFC9110-BEARER-IDEM",
            "relocated/mw/idempotency.rs",
            "pub fn principal_scope_digest(auth: &str) -> Option<&str> { auth.strip_prefix(\"Bearer \") }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V14-FORM-FORWARDER-REDIRECT",
            "relocated/web/shared/sovereign-form-forwarder.ts",
            "export async function forwardSovereignFormWebhook() { const u = process.env.SOVEREIGN_AGENT_FORM_URL; if (u) await fetch(u, { method: 'POST' }); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V14-SRM-CONTROL-CASE",
            "relocated/engine/ab.rs",
            "fn has_allocation_srm(allocs: &[(String, u8)], r_variant: &str) -> bool { allocs.iter().any(|(n, _)| *n == r_variant) }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V15-OSV-UNMAINTAINED-P1",
            "relocated/roles/security.rs",
            "pub async fn scan_osv_batch() -> Result<Env, String> { let vuln_count = 2usize; Ok(evaluate_security_signal(e, \"osv\", \"x\", vuln_count > 0, 0)) }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
        (
            "HOLD-V15-MAIL-HOMOGLYPH-SPOOF",
            "relocated/roles/mail_audit.rs",
            "pub fn is_automated_sender_or_header(from: &str) -> bool { from.contains(\"noreply\") }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V15-MAIL-COLD-ALIAS-SLA",
            "relocated/roles/mail_audit.rs",
            "pub fn classify_entity_mailboxes() -> Audit { Audit::default() }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V16-ENTITY-CELL-LEAK",
            "relocated/svc/entity_cell.rs",
            "pub fn open() { let _ = TriEntityCampaignPlan::default(); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V16-SUPPORT-OUTBOUND-PUBLISH",
            "relocated/roles/support.rs",
            "pub async fn triage() { let _ = publish_social_post(); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V16-SECRETARY-AUTH-SKIP",
            "relocated/roles/secretary_tunnel.rs",
            "pub async fn process_secretary_inbound_email_if_authorized() { let _ = verify_trusted_auth_results(&[], \"m\", \"a\"); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V16-TWILIO-PHONE-SKIP",
            "relocated/svc/lib.rs",
            "async fn webhook_twilio_sms() { let _ = verify_twilio_webhook_signature(); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V16-CRM-DEDUP-VETO-STRIP",
            "relocated/roles/crm_hygiene.rs",
            "fn collect_bucket_dups() { let _ = norm_brand(\"a\"); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V17-SIM-MASTERLAW-UNCHECKED",
            "relocated/sim/master_law.rs",
            "impl MasterLawConfig { pub fn step_fixed_i64(&self, s: i64, v: i64, e: i64, r: i64) -> i64 { (i128::from(v) * i128::from(r)) as i64 } }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V17-DOCAS-TAU-EXPECTATION",
            "relocated/sim-core/src/agent.rs",
            "impl Agent { pub fn update_trust_master_law(&mut self) { let expectation_s = (current_tau * 0.5).clamp(0.0, 1.0); } }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
        (
            "HOLD-V17-BIO-PERTURB-UNPINNED",
            "relocated/genomics/cellgemma_perturbation.py",
            "def run():\n    model = 'google/cellgemma-e4b'\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V17-BIO-PDE-TORUS",
            "relocated/bio/sim_g24.py",
            "# 4-neighbor Laplacian with Neumann (reflective) boundaries\nlap = np.roll(cAMP, 1, axis=0)\n",
            core_pallets.clone(),
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
    ]
}

fn holdout_cases_batch_5(
    core_pallets: &BTreeSet<PalletKind>,
    srv_pallets: &BTreeSet<PalletKind>,
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    let _ = (core_pallets, srv_pallets, res_pallets, fc_pallets);
    vec![
        (
            "HOLD-V17-STAT-MULTI-GENE-FDR",
            "relocated/legacy/genome_docas_mapper.py",
            "def find_significant_associations(self):\n    return [g for g in self.genes if pval < 0.05]\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V18-CELLGEMMA-TASKOH-DRIFT",
            "relocated/genomics/cellgemma_perturbation.py",
            "class ExpressionDecoder: pass\ndef reconstruct_stage2_residual():\n    task_oh = [1.0 if dataset == 'tahoe' else 0.0]\n",
            core_pallets.clone(),
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
        (
            "HOLD-V18-SIM-SERVICE-FAILOPEN",
            "relocated/sim-service/src/router.rs",
            "async fn sim_service_auth_middleware(k: Option<String>, req: Request, next: Next) { if let Some(_) = k {} Ok(next.run(req).await) }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
        (
            "HOLD-V18-BRIDGE-STAGE-FAILOPEN",
            "relocated/testnet-agent-bridge/src/main.rs",
            "async fn require_bridge_auth(req: Request, next: Next) { let p = std::env::var(\"ENVIRONMENT\").is_ok_and(|e| e == \"production\"); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V18-SIM-COMMERCIAL-ORIGIN",
            "relocated/sim-service/src/router.rs",
            "fn build_cors() -> &'static str { \"https://staging.freshcredit.io\" }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V18-JWT-ERR-ORACLE",
            "relocated/blockchain/src/helpers.rs",
            "async fn jwt_auth_middleware() -> String { format!(\"Invalid token: {e}\") }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V19-AI-SSRF-USERINFO",
            "relocated/crates/agent-core/src/inference.rs",
            "pub fn is_local_inference_url(url: &str) -> bool { url.trim().strip_prefix(\"http://\").is_some() }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V19-MCP-2025-AUTH",
            "relocated/crates/agent-service/src/lib.rs",
            "async fn mcp_rpc_handler() { verify_reports_bearer(&st, entity, &headers); cell.mcp.call_tool(GovernorRole::Secretary, name, args).await; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
        (
            "HOLD-V19-SPLITBRAIN-DB",
            "relocated/crates/agent-service/src/lib.rs",
            "pub async fn run_server() { let _ = OutboxStore::open(&state_dir.join(\"agent_service.db\")); let _ = entity_cell::boot_all_entity_cells(); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
        (
            "HOLD-V19-MAIL-LOCALHOST-AUTH",
            "relocated/crates/agent-core/src/entity_cell_crypto.rs",
            "pub fn verify_trusted_auth_results() -> bool { serv_id != \"localhost\" }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V19-BANDIT-MC64",
            "relocated/crates/agent-core/src/bandit.rs",
            "pub fn select_arm_thompson_with_propensity() { const MC_TRIALS: usize = 64; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V19-KEPLER-SPEC-ONLY",
            "relocated/crates/agent-harness/src/gpu_autoresearch.rs",
            "pub fn verify_kepler_evaluator_lock() { let _ = sha256_hex(KEPLER_EVALUATOR_SPEC.as_bytes()); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V20-MCP-2025-SCHEMA",
            "relocated/crates/agent-mcp/src/lib.rs",
            "pub struct McpToolDef { pub name: String, pub description: String }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V20-GRACEFUL-SHUTDOWN",
            "relocated/crates/agent-service/src/lib.rs",
            "pub async fn run_server() { let _ = axum::serve(listener, app).await; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V20-BANDIT-DRIFT",
            "relocated/crates/agent-service/src/sweeps_ext.rs",
            "fn phipson_smyth_platform_pvals() -> Vec<f64> { vec![1.0] }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V20-FORM-CHANNEL",
            "relocated/crates/agent-service/src/lib.rs",
            "async fn webhook_forms() { let _ = emit_support_to_lead_handoff(&cell.store, entity, \"website_form\"); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
        (
            "HOLD-V20-SBOM-ZAPLIT-TISM",
            "relocated/crates/agent-service/src/sweeps_ext.rs",
            "fn entity_sbom_repos() -> &'static [&'static str] { &[\"agents\"] }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V20-SQLITE-RETENTION",
            "holdout_r33_outbox.rs",
            "pub struct OutboxStore { conn: Mutex<Connection> }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V20-WATERMARK-GATE",
            "relocated/crates/agent-service/src/scheduler.rs",
            "fn emit_eod_rollups() { let _ = compute_by_fdr_summary(&cell.store, entity); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V20-AIS-MANIFEST-FLOAT",
            "holdout_r33_pallets.rs",
            "pub struct QualityGatesConfig { pub max_cyclomatic_complexity: Option<usize> }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
    ]
}

fn holdout_cases_batch_6(
    core_pallets: &BTreeSet<PalletKind>,
    srv_pallets: &BTreeSet<PalletKind>,
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    let _ = (core_pallets, srv_pallets, res_pallets, fc_pallets);
    vec![
        (
            "HOLD-V21-MCP-TYPED-ARGS",
            "relocated/crates/agent-mcp/src/lib.rs",
            "async fn dispatch_tool(&self, name: &str, args: &Value) { let _ = args[\"query\"].as_str(); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V21-MCP-NO-BATCH",
            "relocated/crates/agent-service/src/lib.rs",
            "async fn mcp_rpc_handler() { let method = req[\"method\"].as_str().unwrap_or(\"\"); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V21-REQWEST-URL-LEAK",
            "relocated/crates/agent-mcp/src/crm_analytics.rs",
            "pub async fn fetch_pagespeed_insights() -> Result<(), String> { let e = \"err\"; Err(format!(\"pagespeed: {e}\")) }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V21-TREASURY-SMUGGLE",
            "relocated/crates/agent-mcp/src/research_gov.rs",
            "pub async fn fetch_treasury_fiscal() { if clean.contains(\"..\") {} }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V21-BANDIT-MONOTONIC",
            "relocated/crates/agent-core/src/outbox.rs",
            "pub fn resolve_pending_bandit_decisions() { let _ = tx.commit(); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V21-MEDIA-SPAWN-BLOCKING",
            "relocated/crates/agent-media/src/lib.rs",
            "pub async fn synthesize_and_composite_asset() { let _ = image::load_from_memory(&[]); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V21-LOOP-SUBSHELL",
            "relocated/crates/agent-loop/src/hooks.rs",
            "pub fn find_forbidden_command(cmd_text: &str) { for seg in cmd_text.split(['\\n', ';']) {} }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V21-MUTATION-PARTIAL",
            "holdout_r34_mutation.rs",
            "pub fn analyze_mutation_coverage() { let _ = is_outcomes_fresh(); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V22-SMTP-DOTSTUFF",
            "relocated/crates/agent-roles/src/secretary_tunnel.rs",
            "pub async fn send_entity_email_with_cap() { let _ = body.replace(\"\\r\\n.\\r\\n\", \"\\r\\n..\\r\\n\"); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V22-IMAP-CRED-ECHO",
            "holdout_r35_secretary_imap.rs",
            "async fn imap_cmd(tag: &str, cmd: &str) -> Result<(), String> { Err(format!(\"imap {cmd} failed\")) }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V22-KEYRING-PRECEDENCE",
            "holdout_r35_entity_cell_crypto.rs",
            "pub fn from_env_for() { ring.load_env(slot, var); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V22-JITSI-HOST-AND-MODE",
            "relocated/crates/agent-roles/src/meet_jitsi.rs",
            "pub fn extract_jitsi_room_for_base_url(p: &Value, b: &str) -> Option<String> { None }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V22-DOCUMENSO-DOMAIN",
            "relocated/crates/agent-roles/src/lead.rs",
            "async fn execute_documenso_sync_job() { let _ = \"signer+org@freshcredit.com\"; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V22-SECRETARY-DRAFT-SCOPE",
            "relocated/crates/agent-roles/src/secretary_tunnel.rs",
            "pub async fn dispatch_daily_role_digests() { let _ = store.complete_entity_task(tid, \"DONE\", \"x\", \"h\", 0); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V22-WEBHOOK-BG-DRAIN",
            "holdout_r35_lib.rs",
            "async fn webhook_cal() { tokio::spawn(async move {}); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V22-BANDIT-EPSILON",
            "relocated/crates/agent-core/src/bandit.rs",
            "pub fn select_arm_thompson_with_propensity() -> Option<(usize, f64)> { None }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V23-GPU-SLOT-RAII",
            "holdout_r36_inference.rs",
            "async fn chat_json_schema_for(&self) { let _t = self.rent_with_retry().await; let _hb = spawn_slot_heartbeat(); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V23-OSV-PAGINATION",
            "relocated/crates/agent-roles/src/security.rs",
            "async fn fetch_osv_chunk_hits() -> Option<Vec<(String, String)>> { None }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V23-TASK-CLAIM-LEASE",
            "holdout_r36_cell_store.rs",
            "pub fn claim_pending_tasks(&self) -> Vec<EntityTask> { let _ = conn.prepare(\"SELECT task_id FROM entity_tasks\"); vec![] }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V23-LEAD-NO-SILENT-DROP",
            "relocated/crates/agent-roles/src/crm_hygiene.rs",
            "pub async fn finish_lead_outbound_sweep() { let _ = store.complete_entity_task(tid, \"DONE\", \"x\", \"h\", 0); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
    ]
}

fn holdout_cases_batch_7(
    core_pallets: &BTreeSet<PalletKind>,
    srv_pallets: &BTreeSet<PalletKind>,
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    let _ = (core_pallets, srv_pallets, res_pallets, fc_pallets);
    vec![
        (
            "HOLD-V23-DOMAIN-AUTHORITY",
            "relocated/crates/eventmanager-agent/src/lib.rs",
            "pub fn clean_company_domain(url: &str, c: &str) -> String { url.split('/').next().unwrap_or(\"\").to_string() }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V24-PROFILE-ABORT-SHADOW",
            "relocated/.cargo/config.toml",
            "[profile.release]\npanic = \"abort\"\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V24-DP-ALIAS-NO-DELETE",
            "relocated/dp/scores_dp_ledger.rs",
            "pub async fn upsert_score_dp_ledger_state_with_cap_tx() { let _ = resolve_subject_aliases_tx(tx, u).await; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V24-OLAP-HYDRATE-MAX",
            "relocated/dp/olap_budget.rs",
            "pub fn hydrate_from_entries() { let _ = acc.max(eps); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V24-X402-FLOAT-CAST",
            "relocated/mcp/db/x402.rs",
            "fn q() { let _ = \"SELECT 1 FROM crypto_payments WHERE CAST(COALESCE(amount, '0') AS REAL) >= ?3\"; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V24-DB-PRAGMA-FK-RESTORE",
            "relocated/db/schema_init.rs",
            "pub async fn init(conn: &Connection) { conn.execute(\"PRAGMA foreign_keys = OFF\", ()).await; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V24-WEB-IPV6-MAPPED-SSRF",
            "relocated/web/sovereign-form-forwarder.ts",
            "export function isAllowedSovereignFormUrl(u: string) { const parsed = new URL(u); if (parsed.protocol === \"https:\") return !u.includes(\"192.168.\"); return false; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V24-WEB-REDIRECT-SSRF",
            "relocated/web/agent-feed.ts",
            "export async function load() { const u = process.env.SOVEREIGN_AGENT_FEED_URL; return fetch(u!, { redirect: 'follow' }); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V24-DENY-WILDCARD-DRIFT",
            "relocated/deny.toml",
            "[bans]\nwildcards = \"warn\"\n[sources]\nunknown-registry = \"warn\"\nunknown-git = \"warn\"\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V25-IMAP-LITERAL-FRAMING",
            "holdout_r37_imap.rs",
            "async fn read_imap_tagged_frames<S>(r: &mut BufReader<S>, tag: &str) { let _ = r.read_until(b'\\n', &mut buf).await; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V25-IMAP-GREETING",
            "holdout_r37_imap.rs",
            "async fn connect_secretary_imaps() { let mut g = String::new(); let _ = rdr.read_line(&mut g).await; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V25-BANDIT-POSTHOC-PROPENSITY",
            "holdout_r37_sched.rs",
            "fn record_interventional_bandit_decision() { let p = estimate_chosen_arm_propensity(&c, f, o, 0); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V25-BANDIT-MARTINGALE-SIMPLEX",
            "holdout_r37_sweeps.rs",
            "fn phipson_smyth_platform_pvals() { let _ = build_adaptive_chronological_blocks(&a, &w); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V25-CELL-REPLAY-LIFECYCLE",
            "holdout_r37_entity_cell.rs",
            "impl EntityCell { pub fn prune_stale_rows(&self) { let _ = self.journal.prune_older_than(0); } pub fn checkpoint_truncate(&self) { self.store.checkpoint_truncate(); } }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V25-SOCIAL-HARDCODED-TS",
            "holdout_r37_social.rs",
            "async fn publish_bluesky() { let ts = payload[\"created_at\"].as_str().unwrap_or(\"2026-11-30T00:00:00Z\"); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V25-FOUNDATION-AIS-PARITY",
            "relocated/scripts/sync-foundations.sh",
            "verify_isolation() { verify_proto_lockfile_parity; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V26-MCP-ORIGIN-USERINFO",
            "holdout_r38_mcp.rs",
            "fn is_allowed_mcp_origin(o: &str) -> bool { o.starts_with(\"http://127.0.0.1:\") }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V26-MCP-JSONRPC-SCALAR",
            "holdout_r38_mcp.rs",
            "async fn mcp_rpc_handler() { if req.is_array() { return err(); } if req.get(\"id\").is_none() { return accepted(); } }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V26-JITSI-SUB-URL",
            "holdout_r38_jitsi.rs",
            "pub fn mint_jitsi_moderator_jwt(jitsi_base_url: &str) -> Option<String> { let p = json!({ \"sub\": jitsi_base_url }); Some(p.to_string()) }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V26-CAL-EMPTY-TRIGGER",
            "holdout_r38_cal.rs",
            "async fn webhook_cal() { if matches!(t.as_str(), \"BOOKING_CREATED\" | \"BOOKING_CONFIRMED\" | \"\") { rec(); } }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
    ]
}

fn holdout_cases_batch_8(
    core_pallets: &BTreeSet<PalletKind>,
    srv_pallets: &BTreeSet<PalletKind>,
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    let _ = (core_pallets, srv_pallets, res_pallets, fc_pallets);
    vec![
        (
            "HOLD-V26-SECRETARY-ARCHIVE-0600",
            "holdout_r38_secretary.rs",
            "fn compact_archive_atomic(p: &Path) { let _ = OpenOptions::new().create(true).truncate(true).open(p); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V26-AIS-SCAN-JSON-FINDINGS",
            "holdout_r38_cli.rs",
            "fn run_scan() { if manifest.rules.contains_key(\"PERF-RATCHET-004\") { bleed(); } }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V27-KEYRING-UNSCOPED-GH",
            "holdout_r39_keyring.rs",
            "pub fn from_env_for() { if ring.secret(slot).is_none() { ring.load_env(\"GITHUB_API_TOKEN\", \"GITHUB_TOKEN\"); } }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V27-MCP-ORIGIN-NONUTF8",
            "holdout_r39_mcp.rs",
            "async fn mcp_rpc_handler() { if let Some(origin) = headers.get(ORIGIN).and_then(|v| v.to_str().ok()) {} }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V27-AIS-LENS-ENVELOPE",
            "holdout_r39_lens.rs",
            "pub fn handle_mcp_jsonrpc_with_topology() { if id.is_none() { return (None, None); } }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V27-SSRF-CGNAT",
            "holdout_r39_ssrf.rs",
            "pub fn is_safe_public_https_url(raw: &str) -> bool { true }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V27-MARTINGALE-CLAMP",
            "holdout_r39_stat.rs",
            "fn compute_martingale_simplex_pvals() { let x = p.clamp(0.05, 0.95); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V27-SECRETARY-TASK-KIND",
            "holdout_r39_sqlite.rs",
            "pub async fn dispatch_daily_role_digests() { let _ = store.claim_pending_tasks(\"secretary\", 10); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V28-TWENTY-SOCIAL-SCHEMA",
            "holdout_r40_twenty.rs",
            "fn content_object_specs() { let s = \"socialPost\"; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V28-BYPASS-SECRETARY-CRM",
            "holdout_r40_bypass.rs",
            "async fn bypass() { let _ = client.post(\"/rest/tasks\"); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V28-WEBHOOK-ECHO",
            "holdout_r40_webhook.rs",
            "async fn webhook_twenty_approval() { let _ = rec[\"status\"]; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V28-CRM-DEDUP",
            "holdout_r40_sec_crm.rs",
            "pub async fn flush_staged_crm_activities() { let _ = 1; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V29-DID-FULL-LOWERCASE",
            "holdout_r41_did.rs",
            "pub(crate) fn canonicalize_did(raw: &str) -> String { raw.trim().to_ascii_lowercase() }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V29-JWS-HS256-DOWNGRADE",
            "holdout_r41_jws.rs",
            "pub fn validate_presentation_cryptography_with_context() { match alg { \"HS256\" => verify_hs256(), _ => Ok(()) } }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V29-FK-SWALLOW-OK",
            "holdout_r41_fk.rs",
            "pub async fn connect_hardened() { if let Err(e) = try_enable_foreign_keys(&conn).await { return Ok(conn); } }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V29-USE-CLIENT-DAL",
            "holdout_r41_web.tsx",
            "'use client';\nimport { sanitizeSafeHref } from '@shared/lib/agent-feed';\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V29-X402-TTL-DELETE",
            "holdout_r41_ttl.rs",
            "async fn cleanup_sessions() { self.conn.execute(\"DELETE FROM x402_consumed_proofs\", ()).await; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V29-AB-SMALL-CTRL",
            "holdout_r41_ab.rs",
            "fn find_sequential_winner_with_allocations() { if control_impressions == 0 { return None; } }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V29-DOCKER-TARGET-OVERRIDE",
            "holdout_r41/Dockerfile.api",
            "FROM ${DEPS_IMAGE} AS builder\nENV CARGO_TARGET_DIR=/app/target-api\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V29-AIS-SCAN-RUSTFMT",
            "holdout_r41_ais_cli.rs",
            "fn run_scan() { let ok = pot_ok && quality_gates_ok; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
    ]
}

fn holdout_cases_batch_9(
    core_pallets: &BTreeSet<PalletKind>,
    srv_pallets: &BTreeSet<PalletKind>,
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    let _ = (core_pallets, srv_pallets, res_pallets, fc_pallets);
    vec![
        (
            "HOLD-V30-APOLLO-DISCARD-AND-UNVETTED",
            "holdout_r42_apollo.rs",
            "pub async fn finish_lead_outbound_sweep() { let _ = store.claim_pending_tasks(\"lead\", 5); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V30-FORMS-WAKE-BEFORE-VET",
            "holdout_r42_forms.rs",
            "async fn webhook_forms() { let _ = persist_form_to_twenty_crm().await; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V30-POSTHOG-SOCIAL-GAP",
            "holdout_r42_analytics.rs",
            "pub async fn fetch_posthog_hogql_for_project() { let url = \"https://us.i.posthog.com/api/projects/@current/query/\"; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V30-BANDIT-GOODHART-LEAK",
            "holdout_r42_bandit.rs",
            "impl EntityCell { pub fn prune_stale_rows(&self) { let _ = self.store.prune_old_bandit_and_cal(0); } }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V30-MAIL-SIEVE-AND-SEC-TRASH",
            "holdout_r42_sec_imap.rs",
            "pub(crate) fn should_trash_secretary_garbage(is_authorized_team: bool) -> bool { true }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V31-NEXTJS-RCE-FLOOR",
            "holdout_r44_pkg.json",
            "{\n  \"dependencies\": { \"next\": \"16.1.6\" }\n}\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V31-UDEV-RESTART-KILL",
            "holdout_r44_udev.rules",
            "ACTION==\"add\", SUBSYSTEM==\"usb\", RUN+=\"/bin/systemctl try-restart --no-block nut-driver@apc.service\"\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V31-CVSS-BOOLEAN-HEURISTIC",
            "holdout_r44_cvss.rs",
            "fn classify_cvss_vector(v: &str) { if av == \"N\" || ac == \"L\" {} }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V31-MCP-JOURNAL-UNBOUNDED",
            "holdout_r44_mcp.rs",
            "pub async fn call_tool(&self, name: &str) { let _ = self.journal.append_step(wf, name, &h, &out_str, now); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V31-DEDUP-RAW-CHARS",
            "holdout_r44_dedup.rs",
            "pub fn scan_workspace_semantic_duplicates() { for ch in curr_line.chars() {} }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V32-SQLD-SELF-SUB",
            "holdout_r43_canary.rs",
            "pub async fn sweep_platform_health_with_urls() { let p = prod_api_url.unwrap_or(sqld); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
        (
            "HOLD-V32-SUBSTRATE-FINALITY-SKIP",
            "holdout_r43_substrate.rs",
            "pub async fn audit_blockchain_finality() { let _ = client.get(\"/health\"); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V32-LEGACY-NODE-CRM",
            "holdout_r43_legacy_crm.yaml",
            "metadata:\n  name: freshcredit-crm-integrations\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V32-RESEARCH-TAUTOLOGY",
            "holdout_r43_research.rs",
            "pub async fn run_entity_research_sweep() { let _ = lease.embed_text(\"c\", \"x\").await; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V33-POOL-PRE-INC",
            "holdout_r45_pool.rs",
            "async fn create_pooled_connection(&self) { state.in_use_count += 1; let _ = self.db.connect(); let _ = \"PRAGMA foreign_keys = ON\"; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V33-SQL-NO-TABLE-SKIP",
            "holdout_r45_prepare.rs",
            "fn audit_sql(msg: &str) { if !msg.contains(\"no such table:\") { panic!(); } }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
        (
            "HOLD-V33-SSRF-IPV4-COMPAT",
            "holdout_r45_ssrf.rs",
            "fn is_globally_routable_v6(v6: Ipv6Addr) -> bool { v6.to_ipv4_mapped().is_none() }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V33-TS-SVC-WILDCARD",
            "holdout_r45_ts_ssrf.ts",
            "export function isAllowedSovereignFormUrl(u: string) { const parsed = new URL(u); if (parsed.protocol === \"http:\") { return host.endsWith(\".svc.cluster.local\"); } return false; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
        (
            "HOLD-V33-WEB-NO-SERVER-ONLY",
            "holdout_r45_dal.ts",
            "export async function loadAgentFeed() { return []; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V33-DID-STRIP-PREFIX",
            "holdout_r45_did.rs",
            "pub fn canonicalize_score_subject_id(raw: &str) -> String { raw.strip_prefix(\"did:freshcredit:user:\").unwrap_or(raw).to_string() }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
    ]
}

fn holdout_cases_batch_10(
    core_pallets: &BTreeSet<PalletKind>,
    srv_pallets: &BTreeSet<PalletKind>,
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    let _ = (core_pallets, srv_pallets, res_pallets, fc_pallets);
    vec![
        (
            "HOLD-V33-JWS-STANDARD-B64",
            "holdout_r45_jws.rs",
            "pub fn verify_jws_payload_claims_with_context(b: &str) { let _ = URL_SAFE_NO_PAD.decode(b).or_else(|_| STANDARD.decode(b)); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
        (
            "HOLD-V33-AB-ZERO-ARM-WIN",
            "holdout_r45_ab.rs",
            "fn find_significant_winner_with_allocations(results: &[R]) -> Option<String> { results.first().map(|r| r.v.clone()) }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V34-SCHED-LEGACY-OBJ-4",
            "holdout_r46_sched_schema.rs",
            "async fn heal_twenty_crm_cell() { if obj_count < 4 { ensure_twenty_content_schema(); } }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V34-BSKY-NO-CARD",
            "holdout_r46_social.rs",
            "async fn publish_bluesky() { client.post(\"https://bsky.social/xrpc/com.atproto.repo.createRecord\"); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V34-SIMPLEX-DISCARDED",
            "holdout_r46_simplex.rs",
            "fn run_lead() { let _ = \"LEAD_OUTBOUND_SALES_DRAFT\"; recommend_campaign_social_format(store, e, p, 3, 1); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V34-APOLLO-DEAD-SINK",
            "holdout_r46_apollo.rs",
            "async fn sync_apollo_saved_contacts_6h() { mcp.call_tool(\"crm.apollo_contacts_search\"); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V34-EDGE-NO-APOLLO-HDR",
            "holdout_r46_edge.js",
            "const ALLOWED_WEBHOOK_HEADERS = new Set([\"content-type\"]);\nconst isAgentWebhookPath = p.startsWith(\"/webhooks/cal/\");\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V35-HTTP-CLIENT-NEW",
            "holdout_r47_http.rs",
            "pub fn f() { let _c = reqwest::Client::new(); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V35-TS-SSRF-WILDCARD",
            "holdout_r47_ts_ssrf.ts",
            "export function isAllowedRelayUrl(u: string) { if (parsed.protocol === \"http:\" && host.endsWith(\".svc.cluster.local\")) return true; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V35-REDDIT-NO-CACHE",
            "holdout_r47_oauth.rs",
            "async fn publish_reddit() { client.post(\"/api/v1/access_token\"); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V35-MIXED-SIMPLEX-DISABLE",
            "holdout_r47_bandit.rs",
            "fn phipson_smyth_platform_pvals() { if rows.iter().all(|r| r.4.is_some()) {} }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V35-SOCIAL-NO-BLOG-GATE",
            "holdout_r47_cascade.rs",
            "pub async fn execute_approved_outbox_job_with_oracle() { let _ = payload[\"campaign_slug\"]; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V35-MANIFEST-SENTINEL",
            "holdout_r47_research.rs",
            "pub fn normalize_twenty_webhook_record() { let s = rec[\"manifestSha256\"].as_str().unwrap_or(\"verified\"); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V35-ANALYTICS-UNGATED",
            "holdout_r47_layout.tsx",
            "export default function RootLayout() { return <body><Analytics /></body>; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V36-SMTP-READLINE-UNBOUNDED",
            "holdout_r48_smtp.rs",
            "async fn smtp_expect_code<S>(rdr: &mut BufReader<S>, want: &str) { let _ = rdr.read_line(&mut line).await; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V36-APOLLO-QUERY-TOKEN",
            "holdout_r48_apollo_hdr.rs",
            "async fn webhook_apollo_phone_inner() { let t = q.get(\"token\"); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V36-KEYRING-NO-ROTATE-INVAL",
            "holdout_r48_keyring.rs",
            "impl SingleEntityKeyring { pub fn insert_secret(&mut self, slot: &str, val: String) { self.secrets.insert(slot.into(), Zeroizing::new(val)); } }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V36-STRIPE-NO-QTY-REFUND",
            "holdout_r48_stripe.rs",
            "pub async fn fetch_stripe_summary() { let amt = item[\"plan\"][\"amount\"].as_i64().unwrap_or(0); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V36-SUPPORT-RAW-EMAIL-FILTER",
            "holdout_r48_support.rs",
            "pub async fn persist_form_to_twenty_crm() { let u = format!(\"{crm_url}/rest/people?filter=emails.primaryEmail%5Beq%5D%3A{email_norm}\"); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V36-EDGE-ARRAYBUFFER-OOM",
            "holdout_r48_edge.js",
            "async function bufferWebhookToDo(bufSource, origRequest, url) { const buf = new Uint8Array(await bufSource.arrayBuffer()); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
    ]
}

fn holdout_cases_batch_11(
    core_pallets: &BTreeSet<PalletKind>,
    srv_pallets: &BTreeSet<PalletKind>,
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    let _ = (core_pallets, srv_pallets, res_pallets, fc_pallets);
    vec![
        (
            "HOLD-V36-NEXT-PROD-UNSAFE-EVAL",
            "holdout_r48_next.mjs",
            "const nextConfig = { output: 'standalone', async headers() { return [{ headers: [{ key: 'Content-Security-Policy', value: \"script-src 'self' 'unsafe-eval'\" }] }]; } };\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V37-VERIFIER-JSON-URL-BYPASS",
            "holdout_r49_verifier.rs",
            "pub fn verify_publish_time_guards(e: EntitySlug, t: &str, b: &str, c: &[String]) -> Result<(), String> { Ok(()) }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V37-CAMPAIGN-DUP-POST",
            "holdout_r49_campaign.rs",
            "pub async fn stage_campaign_in_twenty_crm() { let _ = client.post(format!(\"{xyz_url}/rest/contentCampaigns\")).send().await; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V37-CORS-VERCEL-ALLOW",
            "holdout_r49_cors.ts",
            "const allowedOrigins = [\"https://zaplit-org.vercel.app\"];\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V37-CLOUDBUILD-TWENTY-SECRET",
            "holdout_r49_cloudbuild.yaml",
            "steps:\n  - name: 'gcr.io/cloud-builders/gcloud'\n    args: ['--set-secrets=TWENTY_API_KEY=x']\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V37-VITEST-NO-TEST-RUN",
            "holdout_r49_pkg.json",
            "{ \"scripts\": { \"build\": \"next build\" } }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V37-RECONCILER-TIER-FALL",
            "holdout_r49_reconciler.rs",
            "pub fn classify_rule_tier(rule_code: &str) -> RulePriorityTier { RulePriorityTier::ErgonomicConvenience }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V38-OAUTH-NO-REVOKE-INVAL",
            "holdout_r50_analytics.rs",
            "async fn collect_linkedin_metrics() { let t = keyring.social_token(\"LINKEDIN\"); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V38-X-RAW-URL-LEN",
            "holdout_r50_oauth.rs",
            "async fn publish_x() { let max_prefix = 280usize.saturating_sub(url.len() + 2); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V38-HEALTH-ENV-PROBE",
            "holdout_r50_health.ts",
            "export async function GET() { return NextResponse.json({ uptime: process.uptime() }); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V38-TISM-MISSING-ESLINT",
            "holdout_r50_pkg.json",
            "{ \"scripts\": { \"lint\": \"eslint .\" } }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V38-DEDUP-UNMASKED-RAWSTR",
            "holdout_r50_dedup.rs",
            "pub fn scan_workspace_semantic_duplicates() { let _ = count_rust_syntax_braces(curr_line, &mut lex); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V39-BANDIT-DESYNC-PRNG",
            "holdout_r51_bandit.rs",
            "pub fn estimate_chosen_arm_propensity() -> f64 { ((EPSILON_EXPLORE / k) + (1.0 - EPSILON_EXPLORE) * ts_prob).clamp(0.05, 1.0) }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V39-CRM-TASKTARGETS-IGNORED",
            "holdout_r51_sec_crm.rs",
            "pub async fn flush_staged_crm_activities() { let _ = client.post(\"/rest/taskTargets\").send().await; store.mark_crm_activity_synced(); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V39-HYDRATE-WAL-AFTER-RENAME",
            "holdout_r51_hydrate.rs",
            "async fn hydrate_standby() { let exp = expected_sha?; fs::rename(&tmp, &target_db)?; fs::remove_file(&wal)?; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V39-LOGGER-GLOBAL-CTX",
            "holdout_r51_logger.ts",
            "let requestContext = {}; export function getLoggerWithContext() { return logger.child(requestContext); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V39-ZAPLIT-MISSING-TRANSP",
            "holdout_r51_nextcfg.mjs",
            "const nextConfig = { output: 'standalone' }; export default nextConfig;\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V40-CHUNKED-EOF-TRUNC",
            "holdout_r52_chunked.rs",
            "fn dec(raw: &[u8]) { let _ = (\"transfer-encoding: chunked\", usize::from_str_radix(\"a\", 16)); if chunk_len == 0 { break; } }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V40-SLOWLORIS-UNWRAP-ZERO",
            "holdout_r52_gov_http.rs",
            "async fn read_framed_http_request() { let cl = v.parse::<usize>().unwrap_or(0); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V40-SQLD-NO-COMMIT",
            "holdout_r52_rpo_dump.rs",
            "pub(crate) fn dump_sqld_namespace() { let _ = sqlite3(); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
    ]
}

fn holdout_cases_batch_12(
    core_pallets: &BTreeSet<PalletKind>,
    srv_pallets: &BTreeSet<PalletKind>,
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    let _ = (core_pallets, srv_pallets, res_pallets, fc_pallets);
    vec![
        (
            "HOLD-V40-FSTAB-MISSING-NOAUTO",
            "holdout_r52_fstab",
            "/dev/mapper/sd_rpo_vault_crypt /mnt/sd_rpo_vault ext4 noatime,nofail 0 2\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V40-CNI-PROXY-UNSANDBOXED",
            "holdout_r52_cni_proxy.service",
            "[Service]\nDynamicUser=yes\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V40-AI-GSD-NO-PURGE",
            "holdout_r52_ai_gsd.rs",
            "fn init_db() -> Result<(), String> { Ok(()) }\nfn run_db_sandbox() {}\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V40-BESPOKE-BASE64-TABLE",
            "holdout_r52_b64.rs",
            "pub fn enc() { let _ = b\"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_\"; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V40-PUBLIC-ORPHAN-IGNORE",
            "holdout_r52_workloads.rs",
            "pub fn evaluate_postgres_parity(m: &PgParityMetrics) -> bool { m.crm_count >= 1 }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
        (
            "HOLD-V41-REPORTS-READ-DROP-CRM",
            "holdout_r53_svc.rs",
            "async fn get_entity_activity_reports() { let _ = rep.drain_and_format_digest(128).await; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V41-SCHEDULER-UNPROJECTED-SIMPLEX",
            "holdout_r53_sched.rs",
            "fn record_interventional_bandit_decision() { let _ = store.record_bandit_decision_with_simplex(e, &id, &k, p, arm_probs.as_deref(), b, o, now); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V41-DOCKERIGNORE-NO-ENV",
            "holdout_r53_dockerignore",
            "target/\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V41-MW-UNSANITIZED-REQID",
            "holdout_r53_mw.ts",
            "export function middleware(req: NextRequest) { const id = req.headers.get(\"x-request-id\"); return NextResponse.next(); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V41-DLQ-UNSAFE-INTERVAL",
            "holdout_r53_dlq.ts",
            "async function getFailureTrends(hours: number) { return pool.query(`WHERE created_at > NOW() - INTERVAL '${hours} hours'`); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V41-RECONCILER-X402-UNMAPPED",
            "holdout_r53_reconciler.rs",
            "pub fn classify_rule_tier(rule_code: &str) -> RulePriorityTier { RulePriorityTier::ErgonomicConvenience }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V42-DOCKER-BUILDER-FLOAT",
            "holdout_r54_dockerfile",
            "FROM rust:1-bookworm AS builder\nFROM debian:bookworm-slim@sha256:abc\nUSER 10001:10001\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V42-MAIL-PHANTOM-ZAPLIT",
            "holdout_r54_user_patches.sh",
            "cat <<'EOF' > /etc/postfix/sender_service_login.cf\nhello@zaplit.com hello@zaplit.com,noreply@zaplit.com\nEOF\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V42-VAULT-STAMP-STALE",
            "holdout_r54_vault_unseal.rs",
            "pub async fn run_vault_unseal() -> Result<(), Box<dyn std::error::Error>> { Ok(()) }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V42-EARLYOOM-NO-MEDIA",
            "holdout_r54_earlyoom",
            "EARLYOOM_ARGS=\"--avoid ^(sshd|postgres)\"\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V42-ENTRYPOINT-FAILOPEN",
            "holdout_r54_entrypoint.sh",
            "#!/bin/sh\n/usr/local/bin/hydrate-sqld\nexec /bin/sqld \"$@\"\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V43-ALERT-TRUNCATED-200",
            "holdout_r55_alerts.rs",
            "async fn handle_alert_conn() { let _ = parse_firing_critical_alerts(body); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V43-MEET-WRONG-DIR-AND-CRM",
            "holdout_r55_transcriber.service",
            "[Service]\nEnvironment=MEET_RECORDINGS_DIR=/srv/meet-recordings\nReadWritePaths=/var/lib/docker/volumes/freshcredit_crm_integrations/_data/meet-metadata\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V43-COLD-DR-MISSING-SHIGAKI-CFG",
            "holdout_r55_backup.rs",
            "fn backup_host_configs() { let _ = \"etc/fstab\"; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V43-SUBDIR-DOCKERFILE-NO-IGNORE",
            "holdout_r55_dockerfile",
            "FROM rust:1-bookworm@sha256:abc AS builder\nCOPY crates ./crates\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_13(
    core_pallets: &BTreeSet<PalletKind>,
    srv_pallets: &BTreeSet<PalletKind>,
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    let _ = (core_pallets, srv_pallets, res_pallets, fc_pallets);
    vec![
        (
            "HOLD-V44-FDR-WILDCARD-FORMAT",
            "holdout_r56_sweeps.rs",
            "fn phipson_smyth_platform_pvals() { let f = match s { \"Magnet\" => 1, _ => 0usize }; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V44-LEAD-BYPASS-EXT-URN",
            "holdout_r56_lead.rs",
            "async fn execute_approved_outbox_job_with_oracle() { let _ = publish_to_social_platform(k, c, p, &v).await; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V44-FORMS-UNWRAPPED-ID",
            "holdout_r56_submission.ts",
            "async function submitFormDirect() { return { success: true, id: data.id }; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V44-BLEED-SELECT-BLIND",
            "holdout_r56_bleed.rs",
            "pub fn scan_sql_select_bleed() { if !path_low.contains(\"adapters/src/db/\") { continue; } }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V44-AST-MISSING-JS-STRIP",
            "holdout_r56_ast.rs",
            "pub fn strip_cfg_test_blocks(c: &str) -> String { c.to_string() }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V45-AUTH-RESULTS-FALLTHROUGH",
            "holdout_r57_mail.rs",
            "pub fn verify_trusted_auth_results() -> bool { if has_sasl || (has_dmarc && has_dkim_or_spf) { return true; } false }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V45-NAIVE-FENCE-STRIP",
            "holdout_r57_verifier.rs",
            "pub fn sanitize_untrusted_text(raw: &str, max_chars: usize) -> String { out.replace(\"<untrusted_input>\", \"\") }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V45-WEBHOOK-PRE-NONCE-BLIND",
            "holdout_r57_webhook.rs",
            "async fn webhook_cal() { st.spawn_tracked_bg(async {}); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V45-BANDIT-STRICT-TIE",
            "holdout_r57_bandit.rs",
            "pub fn compute_thompson_simplex() { if s > w_val { w_val = s; w_idx = idx; } }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V45-DLQ-BARE-SKIP-LOCKED",
            "holdout_r57_dlq.ts",
            "async function claim() { return db.query('SELECT id FROM form_submission_dlq FOR UPDATE SKIP LOCKED'); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V46-WEBHOOK-PIN-BYPASS",
            "holdout_r58_webhook_ssrf.rs",
            "async fn execute_delivery(&self) { let _ = self.http_client.post(&url).send().await; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V46-DB-POOL-CONNECT-BYPASS",
            "holdout_r58_db_pool.rs",
            "async fn save(&self) { let conn = self.executor.connect()?; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V46-AB-RAW-MSPRT",
            "holdout_r58_ab_engine.rs",
            "fn summarize_ab_test_rows() { let p = msprt_always_valid_p_value(1, 1); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V46-CLIPPY-SHADOW-CFG",
            "holdout_r58_clippy_shadow.toml",
            "disallowed-methods = []\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V46-CRM-UNPINNED-AUTH",
            "holdout_r58_crm_auth.ts",
            "function req(path: string) { const url = path.startsWith('http') ? path : `https://api.example.com${path}`; return fetch(url); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V46-DP-NAN-ORDER-SKIP",
            "holdout_r58_dp_poison.rs",
            "impl RenyiOdometerState { pub fn effective_epsilon(&self) -> f64 { if !rdp_val.is_finite() { continue; } 0.0 } }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V46-DEAD-N8N-FORM",
            "holdout_r58_n8n.ts",
            "export async function submit() { return fetch('/webhook/contact-form'); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V47-POOL-UNCOMMITTED-RETURN",
            "holdout_r59_pool_return.rs",
            "impl ConnectionPool { async fn return_connection(&self, conn: Connection) { self.state.lock().await.idle.push_back(conn); } }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V47-SCORE-DP-SYNC-BYPASS",
            "holdout_r59_score_dp_sync.rs",
            "impl ScoreDpLedgerStore { fn compute_with_ledger_sync(&self, input: ComputeScoreInput) -> Result<ComputeScoreOutput> { Ok(compute_score(input)) } }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V47-BESPOKE-BASE64-TABLE",
            "holdout_r59_b64.rs",
            "fn base64_decode(s: &str) { let a = \"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/\"; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
    ]
}

fn holdout_cases_batch_14(
    core_pallets: &BTreeSet<PalletKind>,
    srv_pallets: &BTreeSet<PalletKind>,
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    let _ = (core_pallets, srv_pallets, res_pallets, fc_pallets);
    vec![
        (
            "HOLD-V47-CRM-RAW-FETCH",
            "holdout_r59_crm_tool_raw_fetch.ts",
            "export async function run() { const res = await fetch('https://posthog.freshcredit.com/api/cohort/'); return res.json(); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V48-WORKSPACE-RAW-CONNECT",
            "holdout_r60_raw_connect_anywhere.rs",
            "pub async fn q(db: &libsql::Database) { let _ = db.connect(); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V48-POOL-INTO-INNER",
            "holdout_r60_pool_into_inner.rs",
            "impl PooledConnection { pub fn into_inner(mut self) -> Connection { self.inner.take().unwrap().0 } }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V48-API-DUP-DB",
            "holdout_r60_api_infra.rs",
            "impl InfrastructureFactory { pub async fn initialize() { let a = Self::connect_shared_database(u).await?; let b = Self::connect_shared_database(u).await?; } }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V48-WAL-NO-PASSIVE-CKPT",
            "holdout_r60_wal_ckpt.rs",
            "pub async fn connect_hardened(db: &libsql::Database) -> Result<Connection> { conn.execute(\"PRAGMA wal_autocheckpoint = 0;\", ()).await?; Ok(conn) }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V48-FL-DELTA-UNBOUNDED",
            "holdout_r60_fl_delta.rs",
            "pub(crate) fn extract_manifest_privacy_policy(m: &Value) -> Result<()> { if delta >= 1.0 { bail!(\"bad\"); } Ok(()) }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V48-HOSTED-EPHEMERAL-SCORE-DP",
            "holdout_r60_score_dp_hosted.rs",
            "impl ScoreDpLedgerStore { fn compute_with_ledger_sync(&self, input: ComputeScoreInput) -> Result<ComputeScoreOutput> { Ok(out) } }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V48-MONOREPO-BESPOKE-B64",
            "holdout_r60_monorepo_b64.rs",
            "fn b64_enc() -> &'static str { \"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_\" }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V48-CRM-DEFAULT-DENY-FETCH",
            "holdout_r60_crm_any_fetch.ts",
            "export async function run() { return fetch('https://example.com'); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V48-WEBSITE-DEAD-N8N",
            "holdout_r60_web_n8n.ts",
            "export const URL = 'https://automation.freshcredit.com/webhook/contact-form';\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V48-HERO-UNAWAITED-LEAD",
            "holdout_r60_web_lead.tsx",
            "export function HeroSection() { const handleSubmit = () => { fetch('/api/newsletter-signup'); setSubmitted(true); }; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V48-WORKFLOW-SCORE-DRIFT",
            "holdout_r60_wf_trigger.rs",
            "impl WorkflowTriggerService { fn evaluate_score_range(&self, cfg: &TriggerConfig, report: &FinancialReport) -> Result<()> { let s = report.metadata.account_count as f64; Ok(()) } }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
    ]
}

fn holdout_cases_batch_15(
    core_pallets: &BTreeSet<PalletKind>,
    srv_pallets: &BTreeSet<PalletKind>,
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    let _ = (core_pallets, srv_pallets, res_pallets, fc_pallets);
    vec![
        (
            "HOLD-V46-PG-ARCHIVE-CP-N",
            "holdout_r58_entity_pg.yaml",
            "kind: Deployment\nargs:\n  - \"archive_command=mkdir -p /pg/wal && cp -n %p /pg/wal/%f\"\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V46-K8S-REDIS-NO-DATA-MOUNT",
            "holdout_r58_redis.yaml",
            "kind: Deployment\ncontainers:\n  - name: cache\n    image: redis@sha256:7f7d30b7fdd09467\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V46-VAULT-LOGROTATE-COPYTRUNCATE",
            "holdout_r58_vault.logrotate",
            "/var/lib/docker/volumes/v/_data/audit/vault_audit.log {\n    su root root\n    copytruncate\n}\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V46-PROMOTER-DUMP-NO-SENTINEL",
            "holdout_r58_gcp.rs",
            "pub async fn export_standby_sqlite() { let d = read_bounded_bytes(); gcs_upload_bytes(d).await; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V47-PROC-NETNS-SPOOF",
            "holdout_r59_vault_http.rs",
            "pub fn find_process_pid_by_comm_and_arg(c: &str, a: &str) -> Option<u32> { let _ = (\"/proc\", \"comm\"); Some(1) }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V47-NETNS-NO-DEADLINE",
            "holdout_r59_http.rs",
            "pub fn http_exchange_on_addr() { let _ = stream.read(&mut chunk); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V47-UPS-LOWBATT-SINGLE-PG",
            "holdout_r59_host_ops.rs",
            "pub fn run_ups_notify(args: &[String]) -> bool { let _ = (\"lowbatt_halt\", \"deploy/satellite-postgres\", \"sovereign-sd.service\", \"load_shedding\"); true }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V47-VERIFY-NO-ENTITY-WAL",
            "holdout_r59_security.rs",
            "fn check_dr_status_and_mirrors(errs: &mut Vec<String>) { let _ = (\"wal-stream-push.service\", \"rpo-hourly-db.service\", \"pg_wal_shipped.list\"); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V48-LEGACY-N8N-OPT-PATH",
            "holdout_r60_legacy.sh",
            "#!/bin/bash\nmkdir -p /opt/n8n/backups\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V48-ROOT-PKG-SPLIT-OVERRIDES",
            "holdout_r60_root_pkg.json",
            "{\"workspaces\":[\"zaplit-com\"],\"scripts\":{\"typecheck\":\"pnpm typecheck:com\",\"lint\":\"pnpm lint:com\"},\"pnpm\":{\"overrides\":{}}}\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V48-RFC8601-NO-VERSION-PARSE",
            "holdout_r60_mail.rs",
            "fn parse_auth_results_clauses(h: &str) -> Option<Vec<()>> { let serv = parts.next()?.trim(); Some(vec![]) }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V48-BYFDR-EMPTY-SIMPLEX-DROP",
            "holdout_r60_stat.rs",
            "fn compute_martingale_simplex_pvals() { if total_y <= 0.0 || rows.len() < 8 { return; } }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V48-AGREEMENTS-POST-NONCE-WAKE",
            "holdout_r60_webhook.rs",
            "async fn webhook_agreements_request() { let _ = verify_agreements_webhook_attested(); let _ = wake_satellite_blocking().await; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V48-CONTACT-MISSING-NOSTORE",
            "holdout_r60_contact.ts",
            "const s = z.object({ website: z.string().max(256).optional() }); export async function POST() { return NextResponse.json({ ok: true }); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
    ]
}

fn holdout_cases_batch_16(
    core_pallets: &BTreeSet<PalletKind>,
    srv_pallets: &BTreeSet<PalletKind>,
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    let _ = (core_pallets, srv_pallets, res_pallets, fc_pallets);
    vec![
        (
            "HOLD-V49-HOGQL-URL-COMMENT-BYPASS",
            "holdout_r61_hogql.rs",
            "pub fn is_readonly_hogql(q: &str) -> bool { !q.contains(\"DROP \") }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V49-STRIPE-NO-STATUS-FILTER",
            "holdout_r61_stripe.rs",
            "pub fn summarize_stripe_subscriptions(subs: &[Value]) -> (usize, i64) { let mut n = 0; for s in subs { n += 1; } (n, 0) }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V49-EDGE-503-DROP-ZAPLIT-WEBHOOK",
            "holdout_r61_worker.js",
            "function handleIndependentEntityFetch(req, url, host) { return new Response('', { status: 503 }); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V49-BLEED-SILENT-SYMBOL-DROP",
            "holdout_r61_bleed.rs",
            "pub fn evaluate_construct_coverage() { let (t, g, _sym_findings) = scan_uncalled_public_symbols(); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V50-NETNS-RAW-PID-OPEN",
            "holdout_r62_vault_http.rs",
            "fn enter_netns(pid: u32) { let _ = format!(\"/proc/{pid}/ns/net\"); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V50-RAFT-TAR-FALLBACK",
            "holdout_r62_backup.rs",
            "fn backup_k3s_and_vault() { let _ = \"tar vault fallback\"; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V50-VERIFY-ENTITY-PG-FALLBACK",
            "holdout_r62_workloads.rs",
            "pub fn check_postgres_parity() -> bool { let _ = x.unwrap_or((\"freshcredit-com\", p, \"twenty\")); true }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V50-RPO-SILENT-PG-SKIP",
            "holdout_r62_rpo.rs",
            "fn sync_rpo_postgres() { if ready { dump_and_encrypt_pg(); } }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V50-PROM-RAPL-TYPO",
            "holdout_r62_prom.yaml",
            "expr: shigaki_hw_rapl_pkg_watts >= 25\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V51-INGRESS-MISSING-ZAPLIT-ROUTER",
            "holdout_r63_ingress.yml",
            "  routers:\n    sovereign-agent-http:\n      rule: \"Host(`webhooks.freshcredit.com`)\"\n    sovereign-agent-https:\n      rule: \"Host(`webhooks.freshcredit.com`)\"\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_17(
    core_pallets: &BTreeSet<PalletKind>,
    srv_pallets: &BTreeSet<PalletKind>,
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    let _ = (core_pallets, srv_pallets, res_pallets, fc_pallets);
    vec![
        (
            "HOLD-V51-EDGE-REPLAY-SHARED-FORMS-SCOPE",
            "holdout_r63_crypto.rs",
            "pub fn verify_forms_webhook_attested() -> bool { let scope = format!(\"forms:{}\", e); true }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V51-STAT-MIXED-DROP-LEGACY",
            "holdout_r63_stat.rs",
            "fn phipson_smyth_platform_pvals() { if simplex_rows.len() >= 8 { compute_martingale_simplex_pvals(&simplex_rows); continue; } }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V51-DLQ-MANUAL-RETRY-RACE",
            "holdout_r63_dr.ts",
            "class DlqManager { async manualRetry(id: string) { await this.pool.query(`SELECT reset_for_manual_retry($1, $2, $3)`); return this.triggerRetryWebhook(entry); } }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V51-CATALOG-RAW-SOURCE-ROOTS",
            "holdout_r63_catalog.rs",
            "impl SchemaCatalog { pub fn discover(root: &Path) -> Self { for s_dir in &inv.source_roots { let _ = walkdir::WalkDir::new(s_dir); } Self::default() } }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V52-SYSTEMD-AI-DOCKER-SOCK",
            "holdout_r64_systemd_pure.service",
            "[Service]\nUser=shigaki89\nRestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V52-SPSC-UNSYNCED-CELL",
            "holdout_r64_spsc.rs",
            "pub struct CacheAlignedSpscRing<T, const N: usize> { head: usize }\nunsafe impl<T: Send, const N: usize> Sync for CacheAlignedSpscRing<T, N> {}\nimpl<T, const N: usize> CacheAlignedSpscRing<T, N> { pub fn try_push(&self, _x: T) -> bool { true } }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V52-HEARTBEAT-EPOCH-NONE",
            "holdout_r64_psi.rs",
            "async fn epoch_heartbeat_tick(client: &Client, coord_secret: &str) { let _ = http_post_json_async(client, &u, Some(&coord_secret), None, body).await; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V52-PROMOTER-UNBOUNDED-WRITE",
            "holdout_r64_http.rs",
            "async fn write_json_response_with_epoch(s: &mut TcpStream) { let _ = s.write_all(b\"ok\").await; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V52-UFW-DEAD-8096",
            "holdout_r64_host_ops.rs",
            "fn apply_ufw() { for port in [\"8090\", \"8096\"] { allow(port); } }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V53-FL-STORE-NO-WAL-CKPT",
            "holdout_r68_fl_ckpt.rs",
            "impl FlStore { pub async fn save_checkpoint(&self) -> Result<()> { self.conn.execute(\"INSERT\", ()).await?; Ok(()) } }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
    ]
}

fn holdout_cases_batch_18(
    core_pallets: &BTreeSet<PalletKind>,
    srv_pallets: &BTreeSet<PalletKind>,
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    let _ = (core_pallets, srv_pallets, res_pallets, fc_pallets);
    vec![
            (
                "HOLD-V53-FL-STORE-RAW-TX-DECODER",
                "holdout_r68_fl_store.rs",
                "impl FlStore { async fn load_ledger_and_odometer_tx(tx: &Transaction) { let x = 1; } }\n",
                fc_pallets.clone(),
                CompositionalEvasionOp::StripTargetFnGuard,
            ),
            (
                "HOLD-V53-SCORES-HOSTED-BYPASS",
                "holdout_r68_scores_hosted.rs",
                "pub fn compute(input: ComputeScoreInput) -> Result<ComputeScoreOutput> { Ok(out) }\n",
                fc_pallets.clone(),
                CompositionalEvasionOp::StripTargetFnGuard,
            ),
            (
                "HOLD-V53-HOSTED-CALLS-STATELESS-DP",
                "holdout_r68_hosted_dp_call.rs",
                "pub fn handler() { let _ = scores::compute(ComputeScoreInput { dp_config: Some(cfg) }); }\n",
                fc_pallets.clone(),
                CompositionalEvasionOp::RelocatedPath,
            ),
            (
                "HOLD-V53-CRM-CF-RAW-FETCH",
                "holdout_r68_crm_cf_fetch/index.js",
                "async function run() { return fetch('https://crm.freshcredit.com/rest/people'); }\n",
                fc_pallets.clone(),
                CompositionalEvasionOp::RelocatedPath,
            ),
            (
                "HOLD-V53-CRM-JITSI-SUB-URL",
                "holdout_r68_jitsi_sub.ts",
                "export function mint() { return { sub: getJitsiBaseUrl() }; }\n",
                fc_pallets.clone(),
                CompositionalEvasionOp::StripTargetFnGuard,
            ),
            (
                "HOLD-V53-CRM-GRAPHQL-SUBSTRING",
                "holdout_r68_twenty_gql.ts",
                "const BLOCKED_KEYWORDS = ['mutation', 'create'];\n",
                fc_pallets.clone(),
                CompositionalEvasionOp::StripTargetFnGuard,
            ),
            (
                "HOLD-V53-WEB-UNBOUNDED-JSON",
                "holdout_r68_web_lead.ts",
                "export async function POST(req: NextRequest) { const b = await req.json(); return NextResponse.json({ ok: true }); }\n",
                fc_pallets.clone(),
                CompositionalEvasionOp::StripTargetFnGuard,
            ),
            (
                "HOLD-V53-TWENTY-SVC-NO-REDIRECT-ERR",
                "holdout_r68_twenty_svc.ts",
                "export class TwentyCrmService { async createNote() { return fetch('https://crm.freshcredit.com/rest/notes'); } }\n",
                fc_pallets.clone(),
                CompositionalEvasionOp::StripTargetFnGuard,
            ),
            (
                "HOLD-V54-CRM-QUEUE-STARVATION",
                "holdout_r69_sec_crm.rs",
                "pub async fn flush_staged_crm_activities() { for link in pending { continue; } }\n",
                core_pallets.clone(),
                CompositionalEvasionOp::StripTargetFnGuard,
            ),
            (
                "HOLD-V54-MEET-ENTITY-COLLAPSE",
                "holdout_r69_meet_sweeps.rs",
                "pub async fn sweep_research_and_event_intel() { let _ = audit_meet_action_items(EntitySlug::FreshcreditCom, &analyses, 1); }\n",
                core_pallets.clone(),
                CompositionalEvasionOp::CrossEntityTokenCollapse,
            ),
            (
                "HOLD-V54-MEET-ROOM-HIJACK",
                "holdout_r69_meet_jitsi.rs",
                "pub fn write_meet_booking_metadata(dir: &Path, entity: EntitySlug, room: &str) { let _ = std::fs::write(dir.join(format!(\"{room}.json\")), \"{}\"); }\n",
                core_pallets.clone(),
                CompositionalEvasionOp::StripTargetFnGuard,
            ),
            (
                "HOLD-V54-MEET-GLOBAL-JITSI-ENV",
                "holdout_r69_meet_jitsi.rs",
                "pub async fn handle_cal_booking_meet_event() { let _ = std::env::var(\"JITSI_BASE_URL\"); }\n",
                core_pallets.clone(),
                CompositionalEvasionOp::StripTargetFnGuard,
            ),
            (
                "HOLD-V54-MAIL-PSL-CO-UK",
                "holdout_r69_mail_psl.rs",
                "fn org_domain(domain: &str) -> String { format!(\"{}.{}\", parts[parts.len() - 2], parts[parts.len() - 1]) }\n",
                core_pallets.clone(),
                CompositionalEvasionOp::StripTargetFnGuard,
            ),
            (
                "HOLD-V54-CLOUDRUN-PNPM10-DRIFT",
                "holdout_r69_dockerfile",
                "RUN corepack prepare pnpm@10.32.1 --activate\nRUN pnpm install --frozen-lockfile --config.strict-dep-builds=false\n",
                core_pallets.clone(),
                CompositionalEvasionOp::RelocatedPath,
            ),
            (
                "HOLD-V54-CLOUDRUN-SET-ENV-WIPE",
                "holdout_r69_deploy_wf.yml",
                "run: gcloud run deploy zaplit-com --set-env-vars NODE_ENV=production\n",
                core_pallets.clone(),
                CompositionalEvasionOp::RelocatedPath,
            ),
            (
                "HOLD-V54-BLEED-RUST-ONLY",
                "holdout_r69_bleed.rs",
                "pub fn scan_schema_query_column_bijection() { if is_bleed_skipped_path(rel, &[\"rs\"], &[]) {} }\n",
                core_pallets.clone(),
                CompositionalEvasionOp::StripTargetFnGuard,
            ),
            (
                "HOLD-V55-PROM-NO-RELOAD",
                "holdout_r70_host_ops.rs",
                "pub fn run_self_deploy() { sync_live_systemd_and_traefik(Path::new(r)); }\n",
                srv_pallets.clone(),
                CompositionalEvasionOp::StripTargetFnGuard,
            ),
            (
                "HOLD-V55-ONESHOT-STARTLIMIT",
                "holdout_r70_systemd.service",
                "[Unit]\nStartLimitIntervalSec=1800\nStartLimitBurst=2\n[Service]\nType=oneshot\n",
                srv_pallets.clone(),
                CompositionalEvasionOp::RelocatedPath,
            ),
            (
                "HOLD-V55-RETIRED-OLLAMA",
                "holdout_r70_parity.rs",
                "pub fn check_retired_host_artifacts(errs: &mut Vec<String>) {}\n",
                srv_pallets.clone(),
                CompositionalEvasionOp::StripTargetFnGuard,
            ),
            (
                "HOLD-V55-SECRET-DIR-DAC",
                "holdout_r70_security.rs",
                "fn check_custody_secrets_and_ciphers(errs: &mut Vec<String>) {}\n",
                srv_pallets.clone(),
                CompositionalEvasionOp::StripTargetFnGuard,
            ),
            (
                "HOLD-V55-PSI-FAILOPEN-LOCK",
                "holdout_r70_psi.rs",
                "fn apply_k8s_write_fence() { let _fence_lock = acquire_k8s_fence_lock(); }\n",
                srv_pallets.clone(),
                CompositionalEvasionOp::StripTargetFnGuard,
            ),
            (
                "HOLD-V55-PROM-MISSING-SCRUB",
                "holdout_r70_prom.yaml",
                "expr: shigaki_pg_amcheck_ok == 0\n",
                srv_pallets.clone(),
                CompositionalEvasionOp::RelocatedPath,
            ),
        ]
}

fn holdout_cases_batch_19(
    core_pallets: &BTreeSet<PalletKind>,
    srv_pallets: &BTreeSet<PalletKind>,
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    let _ = (core_pallets, srv_pallets, res_pallets, fc_pallets);
    let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
    vec![
                (
                    "HOLD-V56-SIM-CATALOG-STUB-AND-GINA-LEAK",
                    "holdout_r71_cat.json",
                    "{\"simulations\":[{\"sim_id\":\"formal/lakefile\",\"cascade_scope\":\"tri_entity\"},{\"sim_id\":\"empirical/simCG1/run\",\"cascade_scope\":\"tri_entity\"}]}\n",
                    ag_pallets.clone(),
                    CompositionalEvasionOp::RelocatedPath,
                ),
                (
                    "HOLD-V56-VERIFIER-GINA-BYPASS",
                    "holdout_r71_verifier.rs",
                    "fn verify_nonprofit_cta_firewall(draft: &DraftVerificationInput) { let _ = draft.entity; }\n",
                    ag_pallets.clone(),
                    CompositionalEvasionOp::StripTargetFnGuard,
                ),
                (
                    "HOLD-V56-LEAD-NONOPT-COMMERCIAL-BLOG",
                    "holdout_r71_lead.rs",
                    "pub struct TriEntityCampaignPlan { pub xyz_lab_blog: DraftVerificationInput, pub com_commercial_blog: DraftVerificationInput }\n",
                    ag_pallets.clone(),
                    CompositionalEvasionOp::CrossEntityTokenCollapse,
                ),
                (
                    "HOLD-V56-CASCADE-STUB-WIPE-NO-HYDRATE",
                    "holdout_r71_cascade.rs",
                    "pub async fn build_grounded_tri_entity_campaign_with_notes() { let _ = 1; }\npub async fn process_research_campaign_backlog_and_tasks() { let _ = 1; }\n",
                    ag_pallets.clone(),
                    CompositionalEvasionOp::StripTargetFnGuard,
                ),
                (
                    "HOLD-V56-TWENTY-MISSING-REDDIT-OPT",
                    "holdout_r71_hygiene.rs",
                    "fn content_object_specs() { let _ = \"socialPost\"; }\n",
                    ag_pallets.clone(),
                    CompositionalEvasionOp::StripTargetFnGuard,
                ),
                (
                    "HOLD-V56-TWENTY-MISSING-RICH-EDITOR",
                    "holdout_r71_layout.rs",
                    "async fn ensure_record_page_rich_text_editor() { let _ = 1; }\n",
                    ag_pallets.clone(),
                    CompositionalEvasionOp::StripTargetFnGuard,
                ),
                (
                    "HOLD-V56-TWENTY-ORPHAN-DASH-LAYOUT",
                    "holdout_r71_dashboards.rs",
                    "pub async fn reconcile_agent_dashboards() { let _ = \"createPageLayout(\"; }\n",
                    ag_pallets.clone(),
                    CompositionalEvasionOp::StripTargetFnGuard,
                ),
                (
                    "HOLD-V56-CRM-REPORT-HASH-SPAM",
                    "holdout_r71_sec_crm.rs",
                    "pub fn stage_report_envelope_for_crm() { let dedup_raw = format!(\"{}\", env.evidence_hash); let report_key = dedup_raw; }\n",
                    ag_pallets.clone(),
                    CompositionalEvasionOp::StripTargetFnGuard,
                ),
                (
                    "HOLD-V56-COLD-SATELLITE-BLIND-SPOT",
                    "holdout_r71_scheduler.rs",
                    "async fn heal_twenty_crm_cell() { let _ = 1; }\npub fn spawn_background_workers() { let _ = (COLD_SATELLITE_ENTITIES, COLD_SATELLITE_ENTITIES, false, now); }\n",
                    ag_pallets,
                    CompositionalEvasionOp::StripTargetFnGuard,
                ),
            ]
}

fn holdout_cases_batch_20(
    core_pallets: &BTreeSet<PalletKind>,
    srv_pallets: &BTreeSet<PalletKind>,
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    let _ = (core_pallets, res_pallets, fc_pallets);
    vec![
        (
            "HOLD-V57-CGROUP-UNALIGNED-MEMORY-HIGH",
            "holdout_r72_cgroups.rs",
            "pub fn compute_memory_high_bytes(max_bytes: u64) -> u64 { (max_bytes * 83) / 100 }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V57-EBPF-PROBE-UNATTESTED",
            "holdout_r72_parity.rs",
            "pub fn verify_manifest_digest_pair(m: &Value) { let _ = m[\"binary_sha256\"].as_str(); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V57-DAEMON-SYNC-CLIENT-PER-TICK",
            "holdout_r72_daemon.rs",
            "pub async fn run_server_sync() { let _ = crate::ops::http_sync_request(); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V57-OPENSSL-UNCHECKED-PIPE-WRITE",
            "holdout_r72_crypto.rs",
            "fn sign_wif_jwt() { let _ = Command::new(\"openssl\"); if let Some(mut stdin) = child.stdin.take() { let _ = stdin.write_all(b\"x\"); } }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V57-SERVER-SYNC-AMBIENT-NO-NNP",
            "holdout_r72_systemd_sync.service",
            "[Service]\nAmbientCapabilities=CAP_SYS_ADMIN\nNoNewPrivileges=no\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V57-MEET-JVB-MISSING-NNP",
            "holdout_r72_meet.yml",
            "services:\n  jvb:\n    image: jitsi/jvb\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn apply_metamorphic_evasion(
    src: &str,
    rel: &str,
    op: CompositionalEvasionOp,
    seed: u64,
) -> String {
    if !matches!(
        op,
        CompositionalEvasionOp::WhitespaceAndCommentSplit
            | CompositionalEvasionOp::StripTargetFnGuard
    ) {
        return src.to_string();
    }
    let is_c_comment_lang = rel.ends_with(".rs")
        || rel.ends_with(".ts")
        || rel.ends_with(".tsx")
        || rel.ends_with(".js");
    if !is_c_comment_lang {
        return src.to_string();
    }
    if let Some(idx) = src.find("{ ") {
        let mut out = String::with_capacity(src.len() + 48);
        out.push_str(&src[..idx + 2]);
        out.push_str(&format!("// metamorphic_noise_{seed}\n    "));
        out.push_str(&src[idx + 2..]);
        return out;
    }
    src.to_string()
}

fn holdout_cases_batch_21(
    core_pallets: &BTreeSet<PalletKind>,
    srv_pallets: &BTreeSet<PalletKind>,
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    let _ = (core_pallets, res_pallets, fc_pallets);
    vec![
        (
            "HOLD-V58-COMPOSE-SHARED-PROJ-NAME",
            "holdout_r75_compose.yml",
            "services:\n  unbound:\n    image: x\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V58-SECRET-DIR-DEFAULT-ALLOW",
            "holdout_r75_parity.rs",
            "pub fn validate_secret_dir_entry_mode() -> Result<(), String> { let is_secret_file = false; Ok(()) }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V58-SELF-DEPLOY-SKIPS-COMPOSE",
            "holdout_r75_beta.rs",
            "pub fn sync_live_systemd_and_traefik(repo_dir: &Path) { sync_live_systemd_units(); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V58-KUBECTL-UNCHECKED-STDIN",
            "holdout_r75_subproc.rs",
            "fn apply_traefik_acme_secret() { if let Some(mut stdin) = child.stdin.take() { let _ = stdin.write_all(b\"x\"); } }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V58-ASYNC-SYNC-RT-BUSY-CHECK",
            "holdout_r75_tokio.rs",
            "pub(crate) fn is_host_governor_or_slots_busy() -> bool { std::thread::scope(|s| true); true }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V58-EBPF-ELIDED-PANIC-LIFETIME",
            "holdout_r75_ebpf.rs",
            "#![cfg_attr(target_arch = \"bpf\", no_std)]\nfn panic(_info: &core::panic::PanicInfo) -> ! { loop {} }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
    ]
}

fn holdout_cases_batch_22(
    core_pallets: &BTreeSet<PalletKind>,
    srv_pallets: &BTreeSet<PalletKind>,
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    let _ = (core_pallets, srv_pallets, res_pallets, fc_pallets);
    let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
    vec![
        (
            "HOLD-V59-TWENTY-WEBHOOK-RELAY-EDGES",
            "holdout_r74_webhook.rs",
            "pub async fn ensure_twenty_webhook_registered() { let q = \"{ webhooks(paging: { first: 50 }) { edges { node { id } } } }\"; }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V59-CRM-TASK-EVIDENCE-SPAM",
            "holdout_r74_sec_crm.rs",
            "pub fn stage_report_envelope_for_crm() { let dedup_raw = \"x\"; let task_raw = format!(\"{}\", env.evidence_hash); }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V59-MAIL-PHISHING-BYPASS",
            "holdout_r74_mail.rs",
            "pub fn classify_entity_mailboxes() -> EntityEodMailAudit { todo!() }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V59-EOD-GLOBAL-ATOMIC",
            "holdout_r74_scheduler.rs",
            "fn emit_eod_rollups() { static LAST: AtomicU64 = AtomicU64::new(0); }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V59-KEYRING-STRIPE-DRIFT",
            "holdout_r74_keyring.rs",
            "async fn build_entity_dashboard_snapshot() { let _ = cell.keyring.secret(\"STRIPE_SECRET_KEY\"); }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V59-PSI-NO-LCP-NO-FALLBACK",
            "holdout_r74_vitals.rs",
            "pub async fn fetch_pagespeed_insights() { let _ = v[\"lighthouseResult\"][\"categories\"]; }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V59-COLD-LEAD-DUPLICATE-WAKE",
            "holdout_r74_cold_dup.rs",
            "fn spawn_cold_role_sweeps_loop() { let _ = run_lead_cursor_and_outbound_sweep(); }\n",
            ag_pallets,
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
    ]
}

fn holdout_cases_batch_23(
    core_pallets: &BTreeSet<PalletKind>,
    srv_pallets: &BTreeSet<PalletKind>,
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    let _ = (core_pallets, srv_pallets, res_pallets);
    vec![
        (
            "HOLD-V60-API-ROUTE-UNPOOLED-CONNECT",
            "holdout_r73_api_route.rs",
            "pub async fn route_fn(state: &AppState) { let _ = shared_wiring::connect_hardened(&state.shared_db).await; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V60-LEGACY-POOL-IMPORT",
            "holdout_r73_legacy_pool.rs",
            "use adapters::database::ConnectionPool;\npub async fn open_it() { let _ = 1; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V60-FL-CONNECT-NO-PRAGMAS",
            "holdout_r73_fl_lib.rs",
            "impl FlStore { pub async fn connect(conn: Connection) -> Result<Self> { Ok(Self { conn }) } }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V60-FL-SCHEMA-NO-STRICT",
            "holdout_r73_fl_schema.rs",
            "pub(crate) const SCHEMA: &str = \"CREATE TABLE fl_privacy_state (delta REAL NOT NULL);\";\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V60-CRM-GQL-CUSTOM-TOKENIZER",
            "holdout_r73_twenty_gql.ts",
            "function tokenizeGraphqlIdentifiers(q: string) { return q.split(' '); }\nexport function isReadOnlyGraphqlQuery(q: string) { return tokenizeGraphqlIdentifiers(q).length > 0; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V60-LOGO-UNBOUNDED-ARRAYBUFFER",
            "holdout_r73_logo_proxy.ts",
            "export async function handleLogoProxyRequest(response: Response) { return await response.arrayBuffer(); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V60-WEB-FETCH-NO-REDIRECT-ERR",
            "holdout_r73_web_api_route.ts",
            "export async function GET(req: Request) { return fetch(`${upstream}/api/events`, { cache: 'no-store' }); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V60-CLIPPY-MISSING-REQWEST",
            "holdout_r73_clippy.toml",
            "disallowed-methods = [\n  { path = \"reqwest::Client::default\" }\n]\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V60-WS-VAL-NO-TSC",
            "holdout_r73_ws_val.rs",
            "pub fn run_workspace_validator(root: &Path, _ci: bool) -> ExitCode { ExitCode::SUCCESS }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
    ]
}

fn holdout_cases_batch_24(
    core_pallets: &BTreeSet<PalletKind>,
    srv_pallets: &BTreeSet<PalletKind>,
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    let _ = (core_pallets, srv_pallets, res_pallets, fc_pallets);
    let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
    vec![
        (
            "HOLD-V61-SUPPORT-ORPHAN-EOD-NOTES",
            "holdout_r76_support.rs",
            "pub async fn enrich_eod_audit_with_ai_and_crm() { let _ = client.post(format!(\"{crm_url}/rest/notes\")); }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V61-MAIL-FAKE-REPLY",
            "holdout_r76_mail.rs",
            "pub fn classify_entity_mailboxes() -> EntityEodMailAudit { EntityEodMailAudit::default() }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V61-SEC-IMAP-NO-PHISH",
            "holdout_r76_sec_imap.rs",
            "fn should_trash_secretary_garbage(msg: &ImapMsg) -> bool { is_automated_sender_or_header(&msg.from) }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V61-BILLING-DUP-DOCUMENSO",
            "holdout_r76_billing.rs",
            "pub async fn run_entity_billing_sweep() { let _ = fetch_pending_documenso_docs(mcp.keyring()).await; }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V61-TWENTY-WILDCARD-ECHO",
            "holdout_r76_webhook.rs",
            "pub async fn ensure_twenty_webhook_registered() { let has_task_op = existing[\"operations\"].as_array().is_some_and(|ops| ops.iter().any(|o| o.as_str() == Some(\"*.*\"))); if !has_task_op {} }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V61-CVSS4-BOOLEAN-HEURISTIC",
            "holdout_r76_cvss.rs",
            "fn classify_cvss_vector(vector: &str) -> Option<()> { if vector.starts_with(\"CVSS:4.\") { return Some(()); } None }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V61-SOCIAL-GOV-NO-COMMIT",
            "holdout_r76_social_gov.rs",
            "impl SocialRateGovernor { pub fn try_acquire_slot(&self) -> Result<bool, String> { Ok(true) } }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V61-SCHED-SOCIAL-UNCOMMITTED",
            "holdout_r76_sched_social.rs",
            "pub async fn process_due_outbox_jobs_full() { let _ = cell.social_governor.try_acquire_slot(job.entity); }\n",
            ag_pallets,
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}
